//! One strictly parsed, resolved and approved destination per HTTPS request.
use super::*;
use serde::Deserialize;
use serde_json::json;
use std::collections::HashSet;
use std::net::{IpAddr, Ipv6Addr, SocketAddr, ToSocketAddrs, UdpSocket};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    mpsc,
};
use std::time::Duration;

const BAD: PocketError = PocketError::Sandbox("invalid fetch destination");
const REDIRECTS: usize = 3;
const BODY: usize = 1024 * 1024;
const MAX_ANSWERS: usize = 64;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Args<'a> {
    url: &'a str,
}

pub(super) fn tool(ws: &Arc<Workspace>, fetch: Arc<dyn PinnedFetch>) -> Arc<dyn Tool> {
    register(
        ws,
        spec(
            "web_fetch",
            ToolRisk::Network,
            "Read untrusted public HTTPS text. Each redirect requires separate approval.",
            json!({"url":{"type":"string","maxLength":4096}}),
            &["url"],
        ),
        move |_, ctx, call, scope| {
            let Args { url } = arguments(call)?;
            let dest = parse(url, None)?.pin(ctx)?;
            scope.destination = Some(dest.clone());
            let fetch = fetch.clone();
            Ok(Action::new(128 * 1024, move |ctx, scope| {
                run(fetch.as_ref(), dest, scope, ctx)
            }))
        },
    )
}

struct Url {
    host: String,
    path: String,
}
impl Url {
    fn pin(self, ctx: &PrepareContext<'_>) -> Result<PinnedHop> {
        ctx.control.remaining()?;
        validate_fetch_host(&self.host)?;
        let addresses = if let Ok(ip) = self.host.parse::<IpAddr>() {
            vec![ip]
        } else {
            resolve(format!("{}.", self.host), ctx)?
        };
        let ip = select(&addresses)?;
        PinnedHop::new(self.host, ip, self.path)
    }
}

fn select(addresses: &[IpAddr]) -> Result<IpAddr> {
    select_routable(addresses, |ip| {
        let any = if ip.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
        UdpSocket::bind(any)
            .and_then(|s| s.connect(SocketAddr::new(ip, 443)))
            .is_ok()
    })
}

fn select_routable(addresses: &[IpAddr], route: impl Fn(IpAddr) -> bool) -> Result<IpAddr> {
    if addresses.is_empty() || addresses.len() > MAX_ANSWERS {
        return Err(BAD);
    }
    for ip in addresses {
        let ip = ip.to_canonical();
        if !public_fetch_ip(ip) {
            return Err(BAD);
        }
        // A local address can be bound without sending a datagram, including
        // a public address assigned to a local NIC. Ambiguity fails closed.
        match UdpSocket::bind(SocketAddr::new(ip, 0)) {
            Err(e) if e.kind() == io::ErrorKind::AddrNotAvailable => (),
            #[cfg(unix)]
            Err(e) if e.raw_os_error() == Some(libc::EAFNOSUPPORT) => (),
            #[cfg(windows)]
            Err(e) if matches!(e.raw_os_error(), Some(10047 | 10022)) => (),
            _ => return Err(BAD),
        }
    }
    // Only after the complete set passes policy, ask the kernel for a
    // route. UDP connect chooses a local interface without sending a packet.
    addresses
        .iter()
        .map(IpAddr::to_canonical)
        .find(|&ip| route(ip))
        .ok_or(PocketError::Tool("no route to public address"))
}

fn resolve(fqdn: String, ctx: &PrepareContext<'_>) -> Result<Vec<IpAddr>> {
    // The platform resolver cannot be interrupted. A single slot stays
    // occupied (and charged) until it returns, even if the caller times out.
    static BUSY: AtomicBool = AtomicBool::new(false);
    struct Slot;
    impl Drop for Slot {
        fn drop(&mut self) {
            BUSY.store(false, Ordering::Release)
        }
    }
    loop {
        let left = ctx.control.remaining()?;
        if BUSY
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            break;
        }
        std::thread::sleep(left.min(Duration::from_millis(10)));
    }
    let slot = Slot;
    let permit = ctx.memory.reserve(MIN_WORKER_STACK_BYTES + 32768)?;
    let (send, recv) = mpsc::sync_channel(1);
    std::thread::Builder::new()
        .stack_size(MIN_WORKER_STACK_BYTES)
        .spawn(move || {
            let (_slot, _permit) = (slot, permit);
            let answer = (fqdn.as_str(), 443)
                .to_socket_addrs()
                .map(|it| it.take(MAX_ANSWERS + 1).map(|a| a.ip()).collect());
            let _ = send.send(answer);
        })?;
    loop {
        match recv.recv_timeout(ctx.control.remaining()?.min(Duration::from_millis(25))) {
            Ok(result) => return Ok(result?),
            Err(mpsc::RecvTimeoutError::Timeout) => continue,
            Err(_) => return Err(BAD),
        }
    }
}

fn authority(s: &str) -> Result<String> {
    if s.contains(['@', '%']) || s.is_empty() {
        return Err(BAD);
    }
    let host = if let Some(s) = s.strip_prefix('[') {
        let (ip, port) = s.split_once(']').ok_or(BAD)?;
        if !matches!(port, "" | ":443") {
            return Err(BAD);
        }
        ip.parse::<Ipv6Addr>().map_err(|_| BAD)?.to_string()
    } else {
        let host = s.strip_suffix(":443").unwrap_or(s);
        if host.contains(':') {
            return Err(BAD);
        }
        host.to_ascii_lowercase()
    };
    validate_fetch_host(&host)?;
    Ok(host)
}

fn parse(raw: &str, base: Option<&PinnedHop>) -> Result<Url> {
    if raw.is_empty()
        || raw.len() > 4096
        || raw.contains('\\')
        || !raw.bytes().all(|b| b.is_ascii_graphic())
    {
        return Err(BAD);
    }
    let url = raw.split('#').next().ok_or(BAD)?;
    let absolute = if url
        .get(..8)
        .is_some_and(|s| s.eq_ignore_ascii_case("https://"))
    {
        Some(&url[8..])
    } else if base.is_some() {
        url.strip_prefix("//")
    } else {
        return Err(BAD);
    };
    let (host, path) = if let Some(rest) = absolute {
        let end = rest.find(['/', '?']).unwrap_or(rest.len());
        let tail = &rest[end..];
        (
            authority(&rest[..end])?,
            if tail.starts_with('/') {
                tail.to_owned()
            } else {
                format!("/{tail}")
            },
        )
    } else {
        let b = base.ok_or(BAD)?;
        let old = b.path_query().split('?').next().ok_or(BAD)?;
        let joined = if url.starts_with('/') {
            url.into()
        } else if url.is_empty() {
            b.path_query().into()
        } else if url.starts_with('?') {
            format!("{old}{url}")
        } else {
            if url
                .split(['/', '?'])
                .next()
                .is_some_and(|s| s.contains(':'))
            {
                return Err(BAD);
            }
            let (parent, _) = old.rsplit_once('/').ok_or(BAD)?;
            format!("{parent}/{url}")
        };
        (b.host().to_owned(), joined)
    };
    if path.starts_with("//") || path.len() + host.len() + 8 > 4096 {
        return Err(BAD);
    }
    for (i, _) in path.match_indices('%') {
        if !path
            .as_bytes()
            .get(i + 1..i + 3)
            .is_some_and(|h| h.iter().all(u8::is_ascii_hexdigit))
        {
            return Err(BAD);
        }
    }
    let n = path.find('?').unwrap_or(path.len());
    let mut parts = Vec::new();
    for part in path[1..n].split('/') {
        match part {
            "." => (),
            ".." => {
                parts.pop();
            }
            s => parts.push(s),
        }
    }
    if path[..n].ends_with("/.") || path[..n].ends_with("/..") {
        parts.push("")
    }
    let path = format!("/{}{}", parts.join("/"), &path[n..]);
    Ok(Url { host, path })
}

fn run(
    fetch: &dyn PinnedFetch,
    mut hop: PinnedHop,
    scope: &ApprovalScope,
    ctx: &ToolContext<'_>,
) -> Result<Output> {
    let mut visited = HashSet::new();
    let mut remaining = BODY;
    let mut control = ctx.control;
    for i in 0..=REDIRECTS {
        control.remaining()?;
        if !visited.insert((hop.host().to_owned(), hop.path_query().to_owned())) {
            return Err(BAD);
        }
        if i > 0 {
            let mut redirect = scope.clone();
            redirect.destination = Some(hop.clone());
            ctx.redirects.approve(&redirect, control)?;
            control = ctx.execution_control()?;
            control.remaining()?;
        }
        // Approval can outlive a network-interface change. Recheck the exact
        // approved numeric address immediately before dispatch, without DNS.
        select(&[hop.addr().ip()])?;
        let response = fetch.get_pinned(&hop, control, remaining)?;
        control.remaining()?;
        remaining = remaining
            .checked_sub(response.body.len())
            .ok_or(PocketError::Limit("fetch body"))?;
        match response.status {
            301 | 302 | 303 | 307 | 308 => {
                if i == REDIRECTS {
                    return Err(PocketError::Limit("redirects"));
                }
                let next = parse(response.location.as_deref().ok_or(BAD)?, Some(&hop))?;
                drop(response);
                hop = next.pin(&PrepareContext {
                    control,
                    memory: ctx.memory,
                })?;
            }
            200..=299 => {
                let ty = response
                    .content_type
                    .split(';')
                    .next()
                    .unwrap_or("")
                    .trim()
                    .to_ascii_lowercase();
                let html = matches!(ty.as_str(), "text/html" | "application/xhtml+xml");
                if !(html
                    || ty.starts_with("text/")
                    || matches!(ty.as_str(), "application/json" | "application/xml")
                    || ty.ends_with("+json")
                    || ty.ends_with("+xml"))
                {
                    return Err(PocketError::Tool("non-text fetch response"));
                }
                let text = std::str::from_utf8(&response.body)
                    .map_err(|_| PocketError::Tool("invalid response text"))?;
                let mut out = Output::new(String::with_capacity(limit(ctx)));
                out.push("[Untrusted web content]\n", limit(ctx));
                if html {
                    extract(text, &mut out, limit(ctx))
                } else {
                    out.push(text, limit(ctx))
                }
                control.remaining()?;
                return Ok(out);
            }
            status => return Err(PocketError::Http(status)),
        }
    }
    Err(BAD)
}

fn entity(s: &str) -> Option<char> {
    match s {
        "amp" => Some('&'),
        "lt" => Some('<'),
        "gt" => Some('>'),
        "quot" => Some('"'),
        "apos" => Some('\''),
        "nbsp" => Some(' '),
        "ndash" => Some('–'),
        "mdash" => Some('—'),
        "hellip" => Some('…'),
        "copy" => Some('©'),
        _ => {
            let n = s.strip_prefix('#')?;
            let num = if let Some(hex) = n.strip_prefix(['x', 'X']) {
                u32::from_str_radix(hex, 16).ok()?
            } else {
                n.parse().ok()?
            };
            char::from_u32(num)
        }
    }
}

fn tag_end(text: &str) -> Option<usize> {
    let mut quote = 0;
    for (i, b) in text.bytes().enumerate() {
        if quote != 0 {
            if b == quote {
                quote = 0
            }
        } else if matches!(b, b'"' | b'\'') {
            quote = b
        } else if b == b'>' {
            return Some(i);
        }
    }
    None
}
fn extract(mut text: &str, out: &mut Output, cap: usize) {
    let mut space = false;
    let mut hidden = None;
    while !text.is_empty() && !out.truncated {
        if let Some(name) = hidden {
            let Some(i) = text.find('<') else { break };
            text = &text[i..];
            let tail = &text[1..];
            if !tail.starts_with('/')
                || !tail[1..]
                    .split(['>', ' ', '\n', '\r', '\t'])
                    .next()
                    .is_some_and(|s| s.eq_ignore_ascii_case(name))
            {
                text = tail;
                continue;
            }
            hidden = None;
        }
        if text.starts_with("<!--") {
            let Some((_, next)) = text.split_once("-->") else {
                break;
            };
            text = next;
            continue;
        }
        if text.starts_with('<')
            && text
                .as_bytes()
                .get(1)
                .is_some_and(|b| b.is_ascii_alphabetic() || matches!(b, b'/' | b'!' | b'?'))
        {
            let Some(i) = tag_end(text) else { break };
            let name = text[1..i]
                .split(|c: char| c.is_whitespace() || c == '/')
                .next()
                .unwrap_or("");
            hidden = ["script", "style"]
                .into_iter()
                .find(|s| s.eq_ignore_ascii_case(name));
            text = &text[i + 1..];
            space = true;
            continue;
        }
        let mut ch = text.chars().next().expect("nonempty text");
        text = &text[ch.len_utf8()..];
        if ch == '&' {
            if let Some(end) = text.as_bytes().iter().take(16).position(|b| *b == b';') {
                if let Some(decoded) = entity(&text[..end]) {
                    ch = decoded;
                    text = &text[end + 1..]
                }
            }
        }
        if ch.is_whitespace() || ch.is_control() {
            space = true;
            continue;
        }
        if space && !out.text.ends_with('\n') && !out.text.is_empty() {
            out.push(" ", cap)
        }
        space = false;
        out.push(ch.encode_utf8(&mut [0; 4]), cap);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tools::tests::Fixture;
    use std::collections::VecDeque;
    use std::sync::Mutex;
    use std::time::Instant;

    type Response = (u16, Option<&'static str>, &'static str);
    struct Fake {
        memory: Arc<MemoryBudget>,
        responses: Mutex<VecDeque<Response>>,
        calls: Mutex<Vec<PinnedHop>>,
        deadlines: Mutex<Vec<Instant>>,
        grants: Mutex<Vec<PinnedHop>>,
    }
    impl Fake {
        fn new(f: &Fixture, replies: Vec<Response>) -> Arc<Self> {
            Arc::new(Self {
                memory: f.ws.memory.clone(),
                responses: Mutex::new(replies.into()),
                calls: Mutex::new(Vec::new()),
                deadlines: Mutex::new(Vec::new()),
                grants: Mutex::new(Vec::new()),
            })
        }
    }
    impl PinnedFetch for Fake {
        fn get_pinned(
            &self,
            hop: &PinnedHop,
            control: RunControl<'_>,
            max: usize,
        ) -> Result<FetchResponse> {
            assert_eq!(hop.addr().port(), 443);
            assert!(max <= BODY);
            self.calls.lock().unwrap().push(hop.clone());
            self.deadlines.lock().unwrap().push(control.deadline);
            let (status, location, body) = self
                .responses
                .lock()
                .unwrap()
                .pop_front()
                .expect("unexpected fetch");
            Ok(FetchResponse {
                status,
                location: location.map(String::from),
                content_type: "text/html; charset=UTF-8".into(),
                body: body.as_bytes().to_vec(),
                permit: self.memory.reserve(body.len())?,
            })
        }
    }
    impl RedirectGate for Fake {
        fn approval_wait(&self) -> Duration {
            Duration::from_millis(50 * self.grants.lock().unwrap().len() as u64)
        }

        fn approve(&self, scope: &ApprovalScope, _: RunControl<'_>) -> Result<()> {
            self.grants
                .lock()
                .unwrap()
                .push(scope.destination.clone().unwrap());
            Ok(())
        }
    }

    #[test]
    fn invalid_authority_and_all_nonpublic_members_fail_before_fetch() {
        let f = Fixture::new();
        let fake = Fake::new(&f, vec![]);
        let t = tool(&f.ws, fake.clone());
        for url in [
            "http://8.8.8.8",
            "https://metadata",
            "https://METADATA.Google.Internal",
            "https://a.local",
            "https://x.localhost",
            "https://x.home.arpa",
            "https://user@8.8.8.8",
            "https://8.8.8.8:444",
            "https://169.254.169.254",
            "https://0.42.0.1",
            "https://[::ffff:127.0.0.1]",
            "https://127.1",
            "https://0177.0.0.1",
            "https://8.8.8.8/%Q0",
            "https://8.8.8.8\\@x",
            "https://%38.8.8.8",
            "https://[fe80::1%25lo]",
            "https://[2001:db8::1]",
            "https://168.63.129.16",
        ] {
            assert!(f.plan(&*t, json!({"url":url})).is_err(), "{url}");
        }
        for ip in [
            "0.0.0.0",
            "169.254.169.254",
            "::ffff:127.0.0.1",
            "192.88.99.1",
            "2002::1",
            "3fff:fff::",
        ] {
            assert!(select(&["8.8.8.8".parse().unwrap(), ip.parse().unwrap()]).is_err())
        }
        assert!(fake.calls.lock().unwrap().is_empty());
    }

    #[test]
    fn validates_every_answer_then_selects_the_first_reachable_family() {
        let v6 = "2606:4700:4700::1111".parse().unwrap();
        let v4 = "1.1.1.1".parse().unwrap();
        assert_eq!(select_routable(&[v6, v4], |ip| ip.is_ipv4()).unwrap(), v4);
        assert!(
            select_routable(&[v4, "127.0.0.1".parse().unwrap()], |_| panic!(
                "route before validation"
            ))
            .is_err()
        );
        assert!(select_routable(&[v6, v4], |_| false).is_err());
    }

    #[test]
    fn public_pin_redirects_are_individually_approved_and_html_is_text_only() {
        let f = Fixture::new();
        let fake=Fake::new(&f,vec![(302,Some("../b?q=1#fragment"),"redirect"),(307,Some("//1.1.1.1:443/ok"),""),
            (200,None,"<p title='>'>Hello &amp; &#x4e16;&#30028;</p><!--no--><SCRIPT>bad < x</SCRIPT><style>secret</style><b>ok</b>")]);
        let t = tool(&f.ws, fake.clone());
        let p = f.plan(&*t, json!({"url":"https://8.8.8.8/a/one"})).unwrap();
        assert!(fake.calls.lock().unwrap().is_empty());
        assert_eq!(
            p.scope().destination.as_ref().unwrap().addr(),
            "8.8.8.8:443".parse().unwrap()
        );
        let ctx = ToolContext {
            redirects: &*fake,
            ..f.ctx()
        };
        let r = p.execute(&ctx).unwrap();
        let deadline = ctx.control.deadline;
        assert_eq!(
            *fake.deadlines.lock().unwrap(),
            [
                deadline,
                deadline + Duration::from_millis(50),
                deadline + Duration::from_millis(100)
            ]
        );
        assert_eq!(r.output, "[Untrusted web content]\nHello & 世界 ok");
        let calls = fake.calls.lock().unwrap();
        assert_eq!(calls[1].path_query(), "/b?q=1");
        assert_eq!(calls[2].host(), "1.1.1.1");
        assert_eq!(calls[1..], *fake.grants.lock().unwrap());
    }

    #[test]
    fn redirects_to_loopback_loops_and_missing_approval_never_dial() {
        let f = Fixture::new();
        for location in [
            "https://127.0.0.1/",
            "https://[::ffff:127.0.0.1]/",
            "/",
            "#same",
            "https://1.1.1.1/",
        ] {
            let fake = Fake::new(&f, vec![(302, Some(location), "")]);
            let t = tool(&f.ws, fake.clone());
            assert!(f.run(&*t, json!({"url":"https://8.8.8.8/"})).is_err());
            assert_eq!(fake.calls.lock().unwrap().len(), 1)
        }
    }
}
