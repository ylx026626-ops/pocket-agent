//! Direct pinned GET and route-bound POST share framing, never credentials,
//! DNS policy, connections or TLS resumption state.
mod socket;
use super::*;
use crate::platform::{self, TlsRoute};
use rustls::{pki_types::ServerName, ClientConfig, ClientConnection, Stream};
use std::io::{BufRead, BufReader, Cursor, ErrorKind, Read};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::{mpsc, Mutex, OnceLock};
use std::time::{Duration, Instant};

const SLICE: Duration = Duration::from_millis(250);
const IDLE: Duration = Duration::from_secs(30);
const TTL: Duration = Duration::from_secs(20);
const HEAD_LIMIT: usize = 32 * 1024;
const STREAM_LIMIT: usize = 8 * 1024 * 1024;
const SOCKET_BYTES: usize = 256 * 1024;
const BAD_ROUTE: PocketError = PocketError::Config("invalid network route");
const FRAMING: PocketError = PocketError::Protocol("invalid HTTP framing");

type Origin = CanonicalOrigin;

impl Origin {
    fn parse(profile: &str, cfg: &ProviderConfig) -> Result<Self> {
        if !valid_local_name(profile)
            || cfg.model.trim().is_empty()
            || cfg.model.len() > 256
            || cfg.model.contains(char::is_control)
            || cfg.max_output_tokens == 0
            || cfg.max_output_tokens >= cfg.context_window
            || cfg
                .effort
                .as_deref()
                .is_some_and(|e| e.is_empty() || e.len() > 64 || e.contains(char::is_control))
        {
            return Err(BAD_ROUTE);
        }
        if cfg.kind == ProviderKind::Gemini {
            gemini::path(&cfg.model)?;
        }
        let raw = cfg
            .base_url
            .as_deref()
            .unwrap_or(cfg.kind.canonical_origin());
        canonicalize_origin(raw)
    }
}

fn proxy_addr(value: &str) -> Result<Authority> {
    if value.len() > 2048 {
        return Err(BAD_ROUTE);
    }
    let s = value.strip_suffix('/').unwrap_or(value);
    let addr = if let Some((scheme, addr)) = s.split_once("://") {
        if !scheme.eq_ignore_ascii_case("http") {
            return Err(BAD_ROUTE);
        }
        addr
    } else {
        s
    };
    Authority::parse(addr, 80)
}

fn bypass(addr: &Authority, rules: &str, windows: bool) -> bool {
    rules.split(if windows { ';' } else { ',' }).any(|rule| {
        let rule = rule.trim().to_ascii_lowercase();
        let (name, port) = if let Some(bracketed) = rule.strip_prefix('[') {
            let Some((ip, tail)) = bracketed.split_once(']') else {
                return false;
            };
            if !tail.is_empty() && !tail.starts_with(':') {
                return false;
            }
            (ip, tail.strip_prefix(':'))
        } else if rule.matches(':').count() == 1 {
            let Some((host, port)) = rule.split_once(':') else {
                return false;
            };
            (host, Some(port))
        } else {
            (rule.as_str(), None)
        };
        if port.is_some_and(|p| p.parse::<u16>() != Ok(addr.port)) || name.is_empty() {
            return false;
        }
        let host = addr.host.as_str();
        if name == "*" || name == host {
            return true;
        }
        if let Ok(ip) = host.parse::<IpAddr>() {
            return name.parse::<IpAddr>() == Ok(ip);
        }
        if windows {
            if name == "<local>" {
                return !host.contains('.');
            }
            if let Some((head, tail)) = name.split_once('*') {
                return host.len() >= head.len() + tail.len()
                    && host.starts_with(head)
                    && host.ends_with(tail);
            }
            return false;
        }
        let suffix = name.strip_prefix('.').unwrap_or(name);
        !suffix.is_empty()
            && (host == suffix
                || host
                    .strip_suffix(suffix)
                    .is_some_and(|prefix| prefix.ends_with('.')))
    })
}

#[cfg(windows)]
fn system_proxy(addr: &Authority) -> Result<Option<Authority>> {
    // RegGetValueW opens and closes the subkey. No writable handle or PAC.
    #[link(name = "advapi32")]
    extern "system" {
        fn RegGetValueW(
            key: isize,
            subkey: *const u16,
            name: *const u16,
            flags: u32,
            kind: *mut u32,
            data: *mut std::ffi::c_void,
            bytes: *mut u32,
        ) -> i32;
    }
    let subkey: Vec<u16> = "Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings\0"
        .encode_utf16()
        .collect();
    let read = |name: &str, flag: u32| -> Result<Vec<u16>> {
        let name: Vec<u16> = name.encode_utf16().chain([0]).collect();
        let mut data = vec![0u16; 8192];
        let mut size = (data.len() * 2) as u32;
        // SAFETY: HKCU is a predefined pseudo-handle, both names are terminated,
        // and size describes the writable buffer in bytes for the duration.
        let status = unsafe {
            RegGetValueW(
                0x8000_0001u32 as i32 as isize,
                subkey.as_ptr(),
                name.as_ptr(),
                flag,
                std::ptr::null_mut(),
                data.as_mut_ptr().cast(),
                &mut size,
            )
        };
        if status == 2 {
            return Ok(Vec::new());
        }
        if status != 0 || size % 2 != 0 || size as usize > data.len() * 2 {
            return Err(BAD_ROUTE);
        }
        data.truncate(size as usize / 2);
        Ok(data)
    };
    let enabled = read("ProxyEnable", 0x10)?;
    if enabled.iter().all(|&w| w == 0) {
        return Ok(None);
    }
    let string = |name| String::from_utf16(&read(name, 2)?).map_err(|_| BAD_ROUTE);
    if bypass(addr, string("ProxyOverride")?.trim_end_matches('\0'), true) {
        return Ok(None);
    }
    let server = string("ProxyServer")?;
    let server = server.trim_end_matches('\0').trim();
    if server.is_empty() {
        return Ok(None);
    }
    if !server.contains('=') {
        return proxy_addr(server).map(Some);
    }
    for protocol in ["https", "http"] {
        for item in server.split(';') {
            if let Some((kind, raw)) = item.split_once('=') {
                if kind.trim().eq_ignore_ascii_case(protocol) {
                    return proxy_addr(raw.trim()).map(Some);
                }
            }
        }
    }
    Ok(None)
}

#[cfg(not(windows))]
fn system_proxy(_: &Authority) -> Result<Option<Authority>> {
    Ok(None)
}

fn environment(names: &[&str]) -> Result<Option<String>> {
    for key in names {
        if let Some(value) = std::env::var_os(key).filter(|s| !s.is_empty()) {
            return value.into_string().map(Some).map_err(|_| BAD_ROUTE);
        }
    }
    Ok(None)
}

pub(super) fn route(
    profile: &str,
    cfg: &ProviderConfig,
    cli: Option<&str>,
    config: Option<&str>,
) -> Result<CredentialBinding> {
    let origin = Origin::parse(profile, cfg)?;
    let explicit = cli.or(config).map(proxy_addr).transpose()?;
    let proxy = if !origin.secure
        || environment(&["NO_PROXY", "no_proxy"])?.is_some_and(|r| bypass(&origin.addr, &r, false))
    {
        None
    } else if explicit.is_some() {
        explicit
    } else if let Some(v) =
        environment(&["HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"])?
    {
        Some(proxy_addr(&v)?)
    } else {
        system_proxy(&origin.addr)?
    };
    Ok(CredentialBinding {
        profile: profile.into(),
        kind: cfg.kind,
        base_url: origin.base(),
        proxy: proxy.map(|a| format!("http://{}", a.display(80))),
    })
}

// A stalled OS resolver owns at most one stack. There is one waiting slot,
// and the worker discards expired work before and after calling the OS.
struct Lookup {
    id: u64,
    name: String,
    port: u16,
    deadline: Instant,
    reply: mpsc::SyncSender<io::Result<Vec<SocketAddr>>>,
    stack: MemoryPermit,
}

static DNS: Mutex<(bool, Option<Lookup>)> = Mutex::new((false, None));

// Removing only the matching generation avoids unpinning another caller's stack.
struct QueuedLookup(u64);
impl Drop for QueuedLookup {
    fn drop(&mut self) {
        if let Ok(mut state) = DNS.lock() {
            if state.1.as_ref().is_some_and(|request| request.id == self.0) {
                state.1.take();
            }
        }
    }
}

fn lookup_worker(mut request: Lookup) {
    loop {
        let Lookup {
            id: _,
            name,
            port,
            deadline,
            reply,
            stack,
        } = request;
        let result = (Instant::now() < deadline).then(|| {
            (name.as_str(), port)
                .to_socket_addrs()
                .map(|ips| ips.take(32).collect())
                .map_err(|e| io::Error::from(e.kind()))
        });
        let Ok(mut state) = DNS.lock() else { break };
        let next = state.1.take();
        state.0 = next.is_some();
        drop(stack);
        if let Some(r) = result.filter(|_| Instant::now() < deadline) {
            let _ = reply.try_send(r);
        }
        let Some(next) = next else { break };
        request = next;
    }
}

fn resolve(
    addr: &Authority,
    control: RunControl<'_>,
    memory: &Arc<MemoryBudget>,
) -> Result<Vec<SocketAddr>> {
    control.remaining()?;
    if let Ok(ip) = addr.host.parse::<IpAddr>() {
        return Ok(vec![SocketAddr::new(ip, addr.port)]);
    }
    if addr.host == "localhost" {
        return Ok(vec![
            SocketAddr::from((Ipv4Addr::LOCALHOST, addr.port)),
            SocketAddr::from((Ipv6Addr::LOCALHOST, addr.port)),
        ]);
    }
    let (reply, rx) = mpsc::sync_channel(1);
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(1);
    let id = NEXT.fetch_add(1, Ordering::Relaxed);
    let _queued = QueuedLookup(id);
    let lookup = Lookup {
        id,
        name: addr.host.clone(),
        port: addr.port,
        deadline: control.deadline,
        reply,
        stack: memory.reserve(MIN_WORKER_STACK_BYTES + 8192)?,
    };
    {
        let mut state = DNS
            .lock()
            .map_err(|_| PocketError::Protocol("resolver unavailable"))?;
        if !state.0 {
            std::thread::Builder::new()
                .stack_size(MIN_WORKER_STACK_BYTES)
                .spawn(move || lookup_worker(lookup))?;
            state.0 = true;
        } else if state.1.is_none() {
            state.1 = Some(lookup);
        } else {
            return Err(PocketError::Limit("resolver queue"));
        }
    }
    loop {
        let wait = control.remaining()?.min(SLICE);
        match rx.recv_timeout(wait) {
            Ok(r) => {
                control.remaining()?;
                return Ok(r?);
            }
            Err(mpsc::RecvTimeoutError::Timeout) => continue,
            Err(_) => {
                control.remaining()?;
                return Err(io::Error::from(ErrorKind::NotConnected).into());
            }
        }
    }
}

fn timed_out(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
    )
}

pub(crate) fn check_tcp(
    addr: &Authority,
    control: RunControl<'_>,
    memory: &Arc<MemoryBudget>,
) -> Result<()> {
    let resolved = resolve(addr, control, memory)?;
    connect_via(&resolved, control, socket::dial).map(drop)
}

fn connect_via(
    addrs: &[SocketAddr],
    control: RunControl<'_>,
    mut dial: impl FnMut(SocketAddr, RunControl<'_>) -> Result<TcpStream>,
) -> Result<TcpStream> {
    let deadline = control
        .deadline
        .min(Instant::now() + Duration::from_secs(10));
    let mut last = PocketError::Io(ErrorKind::AddrNotAvailable.into());
    // Try the other family second even when DNS returned a long AAAA prefix.
    let alternate = addrs
        .first()
        .and_then(|first| addrs.iter().position(|a| a.is_ipv4() != first.is_ipv4()));
    let order = (0..addrs.len().min(1))
        .chain(alternate)
        .chain((1..addrs.len()).filter(|i| Some(*i) != alternate));
    for (attempt, i) in order.enumerate() {
        control.remaining()?;
        let now = Instant::now();
        let left = deadline
            .checked_duration_since(now)
            .ok_or(PocketError::Timeout)?;
        let remaining = (addrs.len() - attempt) as u32;
        let slice = if remaining == 1 {
            left
        } else {
            (left / remaining)
                .clamp(Duration::from_secs(2), Duration::from_secs(4))
                .min(left / 2)
        };
        let target = addrs[i];
        let per_addr = RunControl {
            deadline: now + slice,
            ..control
        };
        match dial(target, per_addr) {
            Ok(tcp) => {
                control.remaining()?;
                if tcp.peer_addr()? != target {
                    return Err(PocketError::Denied);
                }
                tcp.set_nodelay(true)?;
                return Ok(tcp);
            }
            Err(PocketError::Cancelled) => return Err(PocketError::Cancelled),
            Err(e) => last = e,
        }
    }
    control.remaining()?;
    Err(last)
}

struct Timed<'a> {
    tcp: &'a TcpStream,
    prefix: Cursor<Vec<u8>>,
    control: RunControl<'a>,
    last: Instant,
}

impl<'a> Timed<'a> {
    fn new(tcp: &'a TcpStream, control: RunControl<'a>) -> Self {
        Self {
            tcp,
            control,
            prefix: Cursor::default(),
            last: Instant::now(),
        }
    }

    fn transfer(
        &mut self,
        write: bool,
        mut op: impl FnMut(&mut &TcpStream) -> io::Result<usize>,
    ) -> io::Result<usize> {
        loop {
            let remaining = self
                .control
                .remaining()
                .map_err(|_| io::Error::from(ErrorKind::TimedOut))?;
            let wait = remaining
                .min(SLICE)
                .min(IDLE.saturating_sub(self.last.elapsed()));
            if wait.is_zero() {
                return Err(ErrorKind::TimedOut.into());
            }
            #[cfg(unix)]
            let result = {
                if write {
                    self.tcp.set_write_timeout(Some(wait))?;
                } else {
                    self.tcp.set_read_timeout(Some(wait))?;
                }
                op(&mut self.tcp)
            };
            #[cfg(windows)]
            let result = {
                match socket::ready(self.tcp, write, false, wait) {
                    Ok(false) => continue,
                    Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                    Err(e) => return Err(e),
                    Ok(true) => {}
                }
                self.control
                    .remaining()
                    .map_err(|_| io::Error::from(ErrorKind::TimedOut))?;
                // Readiness is advisory. Never expire a blocking Winsock I/O.
                self.tcp.set_nonblocking(true)?;
                let result = op(&mut self.tcp);
                self.tcp.set_nonblocking(false)?;
                result
            };
            match result {
                Err(e) if timed_out(&e) => continue,
                Ok(n) => {
                    if n > 0 {
                        self.last = Instant::now();
                    }
                    return Ok(n);
                }
                Err(e) => return Err(e),
            }
        }
    }
}

impl Read for Timed<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.prefix.position() < self.prefix.get_ref().len() as u64 {
            return self.prefix.read(buf);
        }
        self.transfer(false, |s| s.read(buf))
    }
}

impl Write for Timed<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.transfer(true, |s| s.write(buf))
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

trait Duplex: Read + Write {}
impl<T: Read + Write> Duplex for T {}

fn sanitized(e: PocketError, control: RunControl<'_>) -> PocketError {
    match e {
        PocketError::Io(err) => {
            if let Some(cause) = err.get_ref().and_then(|x| x.downcast_ref::<PocketError>()) {
                return match cause {
                    PocketError::Limit(s) => PocketError::Limit(s),
                    PocketError::Cancelled => PocketError::Cancelled,
                    PocketError::Timeout => PocketError::Timeout,
                    PocketError::Tls => PocketError::Tls,
                    _ => FRAMING,
                };
            }
            if let Err(stop) = control.remaining() {
                return stop;
            }
            if err
                .get_ref()
                .is_some_and(|inner| inner.is::<rustls::Error>())
            {
                return PocketError::Tls;
            }
            if timed_out(&err) {
                return PocketError::Timeout;
            }
            io::Error::from(err.kind()).into()
        }
        other => other,
    }
}

// rustls may retain a partially read record even when it reports no plaintext.
// Follow only the outer record lengths, including reads during the response.
#[derive(Default)]
struct RecordProgress {
    header: [u8; 5],
    filled: usize,
    remaining: usize,
}

impl RecordProgress {
    fn observe(&mut self, mut data: &[u8]) {
        while !data.is_empty() {
            if self.remaining == 0 {
                let n = data.len().min(5 - self.filled);
                self.header[self.filled..self.filled + n].copy_from_slice(&data[..n]);
                self.filled += n;
                if self.filled < 5 {
                    return;
                }
                self.remaining = u16::from_be_bytes([self.header[3], self.header[4]]) as usize;
                self.filled = 0;
                data = &data[n..];
            }
            let n = data.len().min(self.remaining);
            self.remaining -= n;
            data = &data[n..];
        }
    }

    fn complete(&self) -> bool {
        self.filled == 0 && self.remaining == 0
    }
}

struct TlsWire<'a, T>(&'a mut T, &'a mut RecordProgress);

impl<T: Read> Read for TlsWire<'_, T> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.0.read(buf)?;
        self.1.observe(&buf[..n]);
        Ok(n)
    }
}

impl<T: Write> Write for TlsWire<'_, T> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

struct Connection {
    tcp: TcpStream,
    tls: Option<ClientConnection>,
    records: RecordProgress,
    _permit: MemoryPermit,
}

impl Connection {
    fn new(
        addrs: &[SocketAddr],
        control: RunControl<'_>,
        memory: &Arc<MemoryBudget>,
    ) -> Result<Self> {
        let permit = memory.reserve(SOCKET_BYTES)?;
        Ok(Self {
            tcp: connect_via(addrs, control, socket::dial)?,
            tls: None,
            records: RecordProgress::default(),
            _permit: permit,
        })
    }

    fn secure(
        &mut self,
        origin: &Authority,
        proxy: bool,
        config: Arc<ClientConfig>,
        control: RunControl<'_>,
    ) -> Result<()> {
        let name = ServerName::try_from(origin.host.clone()).map_err(|_| PocketError::Tls)?;
        let mut io = Timed::new(&self.tcp, control);
        if proxy {
            tunnel(&mut io, &origin.display(0)).map_err(|e| sanitized(e, control))?;
        }
        control.remaining()?;
        let mut tls = ClientConnection::new(config, name).map_err(|_| PocketError::Tls)?;
        tls.set_buffer_limit(Some(64 * 1024));
        while tls.is_handshaking() {
            control.remaining()?;
            tls.complete_io(&mut TlsWire(&mut io, &mut self.records))
                .map_err(|e| sanitized(e.into(), control))?;
        }
        if tls.alpn_protocol().is_some_and(|p| p != b"http/1.1")
            || io.prefix.position() != io.prefix.get_ref().len() as u64
        {
            return Err(PocketError::Tls);
        }
        self.tls = Some(tls);
        Ok(())
    }

    fn exchange<T>(
        &mut self,
        control: RunControl<'_>,
        f: impl FnOnce(&mut dyn Duplex) -> Result<T>,
    ) -> Result<T> {
        control.remaining()?;
        let mut socket = Timed::new(&self.tcp, control);
        let result = if let Some(tls) = &mut self.tls {
            let mut wire = TlsWire(&mut socket, &mut self.records);
            f(&mut Stream::new(tls, &mut wire))
        } else {
            f(&mut socket)
        };
        result.map_err(|e| sanitized(e, control))
    }

    fn idle(&mut self, control: RunControl<'_>) -> bool {
        if control.remaining().is_err() || self.tcp.set_nonblocking(true).is_err() {
            return false;
        }
        let quiet = matches!(self.tcp.take_error(), Ok(None)) && self.probe_idle(control);
        self.tcp.set_nonblocking(false).is_ok() && quiet
    }

    fn probe_idle(&mut self, control: RunControl<'_>) -> bool {
        let Some(tls) = &mut self.tls else {
            return matches!(self.tcp.peek(&mut [0; 1]), Err(e) if e.kind() == ErrorKind::WouldBlock);
        };
        Self::probe_tls(tls, TlsWire(&mut self.tcp, &mut self.records), control)
    }

    fn probe_tls(
        tls: &mut ClientConnection,
        mut wire: TlsWire<'_, impl Read>,
        control: RunControl<'_>,
    ) -> bool {
        let tickets = tls.tls13_tickets_received();
        let mut read = false;
        for _ in 0..8 {
            if control.remaining().is_err() {
                return false;
            }
            let Ok(state) = tls.process_new_packets() else {
                return false;
            };
            if tls.wants_write() || state.plaintext_bytes_to_read() != 0 || state.peer_has_closed()
            {
                return false;
            }
            match tls.read_tls(&mut wire) {
                Ok(0) => return false,
                Ok(_) => read = true,
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) => {
                    return e.kind() == ErrorKind::WouldBlock
                        && wire.1.complete()
                        && (!read || tls.tls13_tickets_received() > tickets)
                }
            }
        }
        false
    }
}

#[derive(Default)]
struct Head {
    status: u16,
    length: Option<usize>,
    chunked: bool,
    encoding: Option<String>,
    content_type: Option<String>,
    location: Option<String>,
    retry_after: Option<String>,
    close: bool,
}

fn token(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_~|".contains(&b) || b == 96
}

fn line<'a>(
    reader: &mut dyn BufRead,
    scratch: &'a mut Vec<u8>,
    budget: &mut usize,
) -> Result<&'a str> {
    scratch.clear();
    loop {
        let chunk = reader.fill_buf()?;
        if chunk.is_empty() {
            return Err(FRAMING);
        }
        let lf = chunk.iter().position(|b| *b == b'\n');
        let n = lf.map_or(chunk.len(), |i| i + 1);
        *budget = budget
            .checked_sub(n)
            .ok_or(PocketError::Limit("HTTP headers"))?;
        scratch.extend_from_slice(&chunk[..n]);
        reader.consume(n);
        if lf.is_some() {
            break;
        }
    }
    let bytes = scratch.strip_suffix(b"\r\n").ok_or(FRAMING)?;
    if bytes.iter().any(|b| b.is_ascii_control() && *b != b'\t') {
        return Err(FRAMING);
    }
    std::str::from_utf8(bytes).map_err(|_| FRAMING)
}

struct Headers {
    bytes: usize,
    fields: usize,
    scratch: Vec<u8>,
}

impl Headers {
    fn new() -> Self {
        Self {
            bytes: HEAD_LIMIT,
            fields: 128,
            scratch: Vec::new(),
        }
    }

    fn fields(&mut self, r: &mut dyn BufRead, h: &mut Head, trailers: bool) -> Result<()> {
        loop {
            let raw = line(r, &mut self.scratch, &mut self.bytes)?;
            if raw.is_empty() {
                return Ok(());
            }
            self.fields = self
                .fields
                .checked_sub(1)
                .ok_or(PocketError::Limit("HTTP fields"))?;
            let (name, value) = raw.split_once(':').ok_or(FRAMING)?;
            if name.is_empty() || !name.bytes().all(token) {
                return Err(FRAMING);
            }
            let name = name.to_ascii_lowercase();
            let value = value.trim_matches([' ', '\t']);
            if trailers {
                if matches!(
                    name.as_str(),
                    "content-length"
                        | "transfer-encoding"
                        | "connection"
                        | "upgrade"
                        | "host"
                        | "content-encoding"
                        | "content-type"
                        | "location"
                        | "trailer"
                ) {
                    return Err(FRAMING);
                }
                continue;
            }
            let slot = match name.as_str() {
                "content-length" => {
                    if h.chunked || h.length.is_some() || !value.bytes().all(|b| b.is_ascii_digit())
                    {
                        return Err(FRAMING);
                    }
                    h.length = Some(value.parse().map_err(|_| FRAMING)?);
                    continue;
                }
                "transfer-encoding" => {
                    if h.chunked || h.length.is_some() || !value.eq_ignore_ascii_case("chunked") {
                        return Err(FRAMING);
                    }
                    h.chunked = true;
                    continue;
                }
                "connection" => {
                    for word in value.split(',').map(|word| word.trim_matches([' ', '\t'])) {
                        if word.is_empty() || !word.bytes().all(token) {
                            return Err(FRAMING);
                        }
                        h.close |= word.eq_ignore_ascii_case("close");
                    }
                    continue;
                }
                // Status 101 was already rejected before parsing fields.
                "content-type" => &mut h.content_type,
                "content-encoding" => &mut h.encoding,
                "location" => &mut h.location,
                "retry-after" => &mut h.retry_after,
                _ => continue,
            };
            if slot.replace(value.into()).is_some() {
                return Err(FRAMING);
            }
        }
    }

    fn response(&mut self, r: &mut dyn BufRead, mut attempt: Option<&mut Attempt>) -> Result<Head> {
        let mut close = false;
        loop {
            let status = line(r, &mut self.scratch, &mut self.bytes)?;
            let mut words = status.splitn(3, ' ');
            let version = words.next().ok_or(FRAMING)?;
            let code = words.next().ok_or(FRAMING)?;
            if !matches!(version, "HTTP/1.1" | "HTTP/1.0")
                || code.len() != 3
                || !code.bytes().all(|b| b.is_ascii_digit())
            {
                return Err(FRAMING);
            }
            let status = code.parse::<u16>().map_err(|_| FRAMING)?;
            if !(100..600).contains(&status) || status == 101 {
                return Err(FRAMING);
            }
            if let Some(a) = attempt.as_deref_mut() {
                if status >= 200 {
                    a.accepted = (200..300).contains(&status);
                    a.response = true;
                }
            }
            let mut head = Head {
                status,
                close: close || version == "HTTP/1.0",
                ..Default::default()
            };
            let legacy = version == "HTTP/1.0";
            self.fields(r, &mut head, false)?;
            if legacy && head.chunked {
                return Err(FRAMING);
            }
            if status < 200 || status == 204 {
                if head.chunked || head.length.is_some() {
                    return Err(FRAMING);
                }
                if status < 200 {
                    close = head.close;
                    continue;
                }
                head.length = Some(0);
            }
            if status == 304 {
                head.length = Some(0);
                head.chunked = false;
            }
            return Ok(head);
        }
    }
}

fn tunnel(io: &mut Timed<'_>, authority: &str) -> Result<()> {
    let request = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n");
    io.write_all(request.as_bytes())?;
    let mut reader = BufReader::new(&mut *io);
    let head = Headers::new().response(&mut reader, None)?;
    match head.status {
        407 => return Err(PocketError::Http(407)),
        200..=299 => {}
        s => return Err(PocketError::Http(s)),
    }
    let prefix = reader.buffer().to_vec();
    io.prefix = Cursor::new(prefix);
    Ok(())
}

fn chunk_size(s: &str) -> Result<usize> {
    let hex = s.bytes().take_while(u8::is_ascii_hexdigit).count();
    let size = usize::from_str_radix(&s[..hex], 16).map_err(|_| FRAMING)?;
    let mut rest = &s[hex..];
    while !rest.is_empty() {
        rest = rest
            .trim_start_matches(' ')
            .strip_prefix(';')
            .ok_or(FRAMING)?
            .trim_start_matches(' ');
        let n = rest.bytes().take_while(|&b| token(b)).count();
        if n == 0 {
            return Err(FRAMING);
        }
        rest = &rest[n..];
        if let Some(value) = rest.trim_start_matches(' ').strip_prefix('=') {
            let value = value.trim_start_matches(' ');
            if let Some(s) = value.strip_prefix('"') {
                let mut escaped = false;
                let end = s
                    .bytes()
                    .position(|b| {
                        if escaped {
                            escaped = false;
                            false
                        } else if b == b'\\' {
                            escaped = true;
                            false
                        } else {
                            b == b'"'
                        }
                    })
                    .ok_or(FRAMING)?;
                rest = &s[end + 1..];
            } else {
                let n = value.bytes().take_while(|&b| token(b)).count();
                if n == 0 {
                    return Err(FRAMING);
                }
                rest = &value[n..];
            }
        }
    }
    Ok(size)
}

struct Body<'a> {
    reader: &'a mut dyn BufRead,
    headers: &'a mut Headers,
    chunked: bool,
    left: Option<usize>,
    crlf: bool,
    cap: usize,
}

impl Body<'_> {
    fn next(&mut self, buf: &mut [u8]) -> Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if self.chunked && self.left == Some(0) {
            if self.crlf {
                let mut end = [0u8; 2];
                self.reader.read_exact(&mut end)?;
                if end != *b"\r\n" {
                    return Err(FRAMING);
                }
            }
            let mut limit = 4096;
            let size = chunk_size(line(self.reader, &mut self.headers.scratch, &mut limit)?)?;
            self.left = Some(size);
            if size == 0 {
                self.headers
                    .fields(self.reader, &mut Head::default(), true)?;
                self.chunked = false;
                return Ok(0);
            }
            self.crlf = true;
        }
        if self.left.is_some_and(|n| n > self.cap) {
            return Err(PocketError::Limit("HTTP body"));
        }
        let n = buf.len().min(self.left.unwrap_or(self.cap + 1));
        if n == 0 {
            return Ok(0);
        }
        let n = self.reader.read(&mut buf[..n])?;
        if let Some(left) = &mut self.left {
            if n == 0 {
                return Err(FRAMING);
            }
            *left -= n;
        }
        self.cap = self
            .cap
            .checked_sub(n)
            .ok_or(PocketError::Limit("HTTP body"))?;
        Ok(n)
    }
}

impl Read for Body<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.next(buf).map_err(|e| match e {
            PocketError::Io(e) => e,
            other => io::Error::other(other),
        })
    }
}

type Sink<'a> = dyn FnMut(&[u8]) -> Result<()> + 'a;

fn pump(
    reader: &mut dyn Read,
    mut remaining: usize,
    control: RunControl<'_>,
    sink: &mut Sink<'_>,
) -> Result<()> {
    let mut buf = [0; 8192];
    loop {
        control.remaining()?;
        let limit = buf.len().min(remaining + 1);
        let n = reader.read(&mut buf[..limit])?;
        if n == 0 {
            return Ok(());
        }
        remaining = remaining
            .checked_sub(n)
            .ok_or(PocketError::Limit("decoded body"))?;
        sink(&buf[..n])?;
    }
}

fn drain(
    r: &mut dyn BufRead,
    headers: &mut Headers,
    head: &Head,
    limit: usize,
    memory: &Arc<MemoryBudget>,
    control: RunControl<'_>,
    sink: &mut Sink<'_>,
) -> Result<()> {
    let encoding = head.encoding.as_deref().unwrap_or("identity");
    let gzip = encoding.eq_ignore_ascii_case("gzip");
    if !gzip && !encoding.eq_ignore_ascii_case("identity") {
        return Err(FRAMING);
    }
    let mut body = Body {
        reader: r,
        headers,
        chunked: head.chunked,
        left: if head.chunked { Some(0) } else { head.length },
        crlf: false,
        cap: if gzip && limit == STREAM_LIMIT {
            limit + 64 * 1024
        } else {
            limit
        },
    };
    if gzip {
        let _scratch = memory.reserve(GZIP_SCRATCH_BYTES)?;
        let mut decoder = flate2::bufread::GzDecoder::new(BufReader::new(body));
        pump(&mut decoder, limit, control, sink)?;
        if !decoder.into_inner().fill_buf()?.is_empty() {
            return Err(FRAMING);
        }
    } else {
        pump(&mut body, limit, control, sink)?;
    }
    control.remaining()?;
    Ok(())
}

#[derive(Default)]
pub(super) struct Attempt {
    submitted: bool,
    response: bool,
    pub(super) accepted: bool,
    pub(super) retry_after: Option<String>,
}

impl Attempt {
    pub(super) fn uncertain(&self) -> bool {
        self.submitted && !self.response
    }

    pub(super) fn retry_status(&self, e: &PocketError) -> Option<u16> {
        if self.accepted {
            return None;
        }
        match e {
            PocketError::Http(s @ (429 | 500..=599)) if self.response => Some(*s),
            _ => None,
        }
    }
}

struct Submission<'a> {
    socket: &'a mut dyn Duplex,
    submitted: &'a mut bool,
}

impl Write for Submission<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let n = self.socket.write(bytes)?;
        *self.submitted |= n != 0;
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.socket.flush()
    }
}

pub(super) struct Reusable(Option<Connection>);

pub(super) struct Client {
    origin: Origin,
    proxy: Option<Authority>,
    path: String,
    kind: ProviderKind,
    memory: Arc<MemoryBudget>,
    config: OnceLock<Arc<ClientConfig>>,
    // One instance per frozen route/key/model. No global pool or ticket store.
    idle: Mutex<Option<(Instant, Connection)>>,
    _permit: MemoryPermit,
}

impl Client {
    pub(super) fn new(
        memory: &Arc<MemoryBudget>,
        route: &CredentialBinding,
        cfg: &ProviderConfig,
    ) -> Result<Self> {
        let origin = Origin::parse(&route.profile, cfg)?;
        if route.kind != cfg.kind
            || route.base_url != origin.base()
            || (!origin.secure && route.proxy.is_some())
        {
            return Err(BAD_ROUTE);
        }
        let proxy = route.proxy.as_deref().map(proxy_addr).transpose()?;
        if route.proxy != proxy.as_ref().map(|p| format!("http://{}", p.display(80))) {
            return Err(BAD_ROUTE);
        }
        let suffix = match cfg.kind {
            ProviderKind::OpenAiChat => "/v1/chat/completions".into(),
            ProviderKind::OpenAiResponses => "/v1/responses".into(),
            ProviderKind::Gemini => gemini::path(&cfg.model)?,
            ProviderKind::Anthropic => "/v1/messages".into(),
        };
        let path = format!("{}{suffix}", origin.prefix);
        Ok(Self {
            origin,
            proxy,
            path,
            kind: cfg.kind,
            memory: memory.clone(),
            config: OnceLock::new(),
            idle: Mutex::new(None),
            _permit: memory.reserve(64 * 1024)?,
        })
    }

    fn acquire(&self, control: RunControl<'_>) -> Result<Connection> {
        let cached = self.idle.lock().map_err(|_| invalid())?.take();
        if let Some((since, mut c)) = cached {
            if since.elapsed() < TTL && c.idle(control) {
                return Ok(c);
            }
        }
        let addr = self.proxy.as_ref().unwrap_or(&self.origin.addr);
        let resolved = resolve(addr, control, &self.memory)?;
        let mut conn = Connection::new(&resolved, control, &self.memory)?;
        if self.origin.secure {
            if self.config.get().is_none() {
                let _ = self.config.set(platform::tls_config(TlsRoute::Provider)?);
            }
            let config = self.config.get().ok_or(PocketError::Tls)?.clone();
            conn.secure(&self.origin.addr, self.proxy.is_some(), config, control)?;
        }
        Ok(conn)
    }

    pub(super) fn recycle(&self, reusable: Reusable) {
        if let Some(c) = reusable.0 {
            if let Ok(mut idle) = self.idle.lock() {
                *idle = Some((Instant::now(), c));
            }
        }
    }

    fn send(
        &self,
        io: &mut dyn Duplex,
        key: &str,
        body: &[u8],
        attempt: &mut Attempt,
    ) -> Result<()> {
        let host = self
            .origin
            .addr
            .display(if self.origin.secure { 443 } else { 80 });
        let auth = match self.kind {
            ProviderKind::OpenAiChat | ProviderKind::OpenAiResponses => "Authorization: Bearer ",
            ProviderKind::Gemini => "x-goog-api-key: ",
            ProviderKind::Anthropic => "anthropic-version: 2023-06-01\r\nx-api-key: ",
        };
        let head = format!("POST {} HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nAccept: text/event-stream\r\nAccept-Encoding: identity\r\nConnection: keep-alive\r\n{auth}",self.path,body.len());
        let n = head.len() + key.len() + 4;
        let _permit = self.memory.reserve(n)?;
        let mut packet = Zeroizing::new(Vec::with_capacity(n));
        packet.extend_from_slice(head.as_bytes());
        packet.extend_from_slice(key.as_bytes());
        packet.extend_from_slice(b"\r\n\r\n");
        let mut submission = Submission {
            socket: io,
            submitted: &mut attempt.submitted,
        };
        submission.write_all(&packet)?;
        drop(packet);
        submission.write_all(body)?;
        submission.flush()?;
        Ok(())
    }

    pub(super) fn post(
        &self,
        key: &str,
        body: &[u8],
        control: RunControl<'_>,
        state: &mut Attempt,
        sink: &mut Sink<'_>,
    ) -> Result<Reusable> {
        let mut conn = self.acquire(control)?;
        let keep = conn
            .exchange(control, |io| {
                self.send(io, key, body, state)?;
                let mut reader = BufReader::new(io);
                // A peer can close between the idle check and the POST.
                // EOF at this point is an ambiguous submission, never a retry.
                if reader.fill_buf()?.is_empty() {
                    return Err(io::Error::from(ErrorKind::UnexpectedEof).into());
                }
                let mut headers = Headers::new();
                let head = headers.response(&mut reader, Some(state))?;
                if head.status != 200 {
                    if matches!(head.status, 429 | 500..=599) {
                        // Error connections are never pooled. Drop immediately,
                        // even if the body is oversized, delayed or truncated.
                        state.retry_after = head.retry_after;
                    }
                    return Err(PocketError::Http(head.status));
                }
                if !head.content_type.as_deref().is_some_and(|s| {
                    s.split(';')
                        .next()
                        .is_some_and(|t| t.trim().eq_ignore_ascii_case("text/event-stream"))
                }) {
                    return Err(PocketError::Protocol("expected event stream"));
                }
                drain(
                    &mut reader,
                    &mut headers,
                    &head,
                    STREAM_LIMIT,
                    &self.memory,
                    control,
                    sink,
                )?;
                if !reader.buffer().is_empty() {
                    return Err(FRAMING);
                }
                Ok(!head.close && (head.chunked || head.length.is_some()))
            })
            .map_err(|e| {
                // No accepted-attempt record can be asserted until a status arrives.
                // Signal uncertainty without disguising cancellation or TLS errors.
                if state.uncertain() && matches!(e, PocketError::Io(_) | PocketError::Protocol(_)) {
                    PocketError::Protocol("generation submission uncertain")
                } else {
                    e
                }
            })?;
        Ok(Reusable((keep && conn.idle(control)).then_some(conn)))
    }
}

pub(super) struct Fetch(pub(super) Arc<MemoryBudget>);

impl Fetch {
    fn receive(
        &self,
        io: &mut dyn Duplex,
        hop: &PinnedHop,
        control: RunControl<'_>,
        max_bytes: usize,
    ) -> Result<FetchResponse> {
        let host = Authority {
            host: hop.host().into(),
            port: hop.addr().port(),
        }
        .display(443);
        let request = format!("GET {} HTTP/1.1\r\nHost: {host}\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n",hop.path_query());
        io.write_all(request.as_bytes())?;
        io.flush()?;
        let mut reader = BufReader::new(io);
        let mut headers = Headers::new();
        let head = headers.response(&mut reader, None)?;
        if head
            .encoding
            .as_deref()
            .is_some_and(|s| !s.eq_ignore_ascii_case("identity"))
        {
            return Err(FRAMING);
        }
        let limit = max_bytes.min(MESSAGE_LIMIT);
        let capacity = head.length.unwrap_or(0);
        if capacity > limit {
            return Err(PocketError::Limit("fetch body"));
        }
        let metadata = head.location.as_ref().map_or(0, String::capacity)
            + head.content_type.as_ref().map_or(0, String::capacity);
        let mut metadata_permit = self.0.reserve(metadata)?;
        let mut permit = self.0.reserve(capacity)?;
        let mut body = Vec::with_capacity(capacity);
        drain(
            &mut reader,
            &mut headers,
            &head,
            limit,
            &self.0,
            control,
            &mut |bytes| {
                let needed = body.len().saturating_add(bytes.len());
                if needed > limit {
                    return Err(PocketError::Limit("fetch body"));
                }
                if needed > body.capacity() {
                    let next = needed.next_power_of_two().max(4096).min(limit);
                    let growth = self.0.reserve(next)?;
                    body.reserve_exact(next - body.len());
                    permit = growth;
                }
                body.extend_from_slice(bytes);
                Ok(())
            },
        )?;
        if !reader.buffer().is_empty() {
            return Err(FRAMING);
        }
        if body.capacity() > body.len().saturating_mul(2) {
            body.shrink_to_fit();
            permit.shrink_to(body.capacity());
        }
        permit.absorb(&mut metadata_permit);
        Ok(FetchResponse {
            status: head.status,
            location: head.location,
            content_type: head.content_type.unwrap_or_default(),
            body,
            permit,
        })
    }
}

impl PinnedFetch for Fetch {
    fn get_pinned(
        &self,
        hop: &PinnedHop,
        control: RunControl<'_>,
        max_bytes: usize,
    ) -> Result<FetchResponse> {
        control.remaining()?;
        let mut conn = Connection::new(&[hop.addr()], control, &self.0)?;
        let origin = Authority {
            host: hop.host().into(),
            port: hop.addr().port(),
        };
        conn.secure(
            &origin,
            false,
            platform::tls_config(TlsRoute::PinnedFetch)?,
            control,
        )?;
        conn.exchange(control, |io| self.receive(io, hop, control, max_bytes))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::llm::tests::{config, control};
    use std::net::TcpListener;
    use std::sync::atomic::AtomicBool;
    use std::thread::{self, JoinHandle};
    use ProviderKind::*;

    const EVENT: &str = "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"你好\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n";
    const MIME: &str = "Content-Type: text/event-stream; charset=utf-8\r\n";

    fn memory() -> Arc<MemoryBudget> {
        Arc::new(MemoryBudget::new(MAX_LIVE_BYTES))
    }

    fn server(f: impl FnOnce(TcpListener) + Send + 'static) -> (SocketAddr, JoinHandle<()>) {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        (addr, thread::spawn(move || f(listener)))
    }

    fn accept(listener: &TcpListener) -> TcpStream {
        listener.set_nonblocking(true).unwrap();
        let deadline = Instant::now() + Duration::from_secs(6);
        loop {
            match listener.accept() {
                Ok((s, _)) => {
                    s.set_nonblocking(false).unwrap();
                    s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
                    s.set_write_timeout(Some(Duration::from_secs(3))).unwrap();
                    return s;
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock && Instant::now() < deadline => {
                    thread::sleep(Duration::from_millis(1))
                }
                Err(e) => panic!("fixture accept: {e}"),
            }
        }
    }

    fn read_request(s: &TcpStream) -> (String, Vec<u8>) {
        let mut reader = BufReader::new(s);
        let mut head = String::new();
        while !head.ends_with("\r\n\r\n") {
            assert!(reader.read_line(&mut head).unwrap() > 0);
            assert!(head.len() <= HEAD_LIMIT);
        }
        let len = head
            .lines()
            .find_map(|s| s.strip_prefix("Content-Length: "))
            .map_or(0, |n| n.parse::<usize>().unwrap());
        let mut body = vec![0; len];
        reader.read_exact(&mut body).unwrap();
        (head, body)
    }

    fn provider(addr: SocketAddr, kind: ProviderKind) -> Box<dyn LlmProvider> {
        let mut cfg = config(kind, "gpt-5");
        cfg.base_url = Some(format!("http://localhost:{}/mock", addr.port()));
        let route = resolve_route("p", &cfg, None, None).unwrap();
        assert!(route.proxy.is_none());
        assert!(route.authorize(Some(&route)).is_err());
        build(memory(), route, &cfg, Zeroizing::new("test-only".into())).unwrap()
    }

    fn run(p: &dyn LlmProvider, emit: &mut Emit<'_>) -> GenerationReport {
        p.stream(
            &LlmRequest {
                messages: &[Message::text(Role::User, "提问")],
                tools: &[],
                control: control(),
            },
            emit,
        )
    }

    fn one_reply(response: String, kind: ProviderKind, emit: &mut Emit<'_>) -> GenerationReport {
        let (addr, join) = server(move |listener| {
            let mut s = accept(&listener);
            read_request(&s);
            s.write_all(response.as_bytes()).unwrap();
        });
        let report = run(&*provider(addr, kind), emit);
        join.join().unwrap();
        report
    }

    fn success(body: &str) -> String {
        format!(
            "HTTP/1.1 200 OK\r\n{MIME}Content-Length: {}\r\n\r\n{body}",
            body.len()
        )
    }

    #[test]
    fn chunked_gzip_and_exact_length_reuse_one_socket() {
        let (addr, join) = server(|listener| {
            let mut s = accept(&listener);
            let (head, body) = read_request(&s);
            assert!(head.starts_with("POST /mock/v1/chat/completions HTTP/1.1\r\n"));
            assert!(head.contains("Authorization: Bearer test-only\r\n"));
            assert!(head.contains("Accept-Encoding: identity\r\n"));
            assert_eq!(
                unique_json(&body).unwrap()["messages"][0]["content"],
                "提问"
            );
            let gzip = memory()
                .fast_gzip(Vec::new(), |w| Ok(w.write_all(EVENT.as_bytes())?))
                .unwrap();
            let mut reply = format!("HTTP/1.1 103 Early Hints\r\n\r\nHTTP/1.1 200 OK\r\n{MIME}Transfer-Encoding: chunked\r\nContent-Encoding: gzip\r\n\r\n").into_bytes();
            for chunk in gzip.chunks(7) {
                write!(reply, "{:x};test=\"a;b\"\r\n", chunk.len()).unwrap();
                reply.extend_from_slice(chunk);
                reply.extend_from_slice(b"\r\n");
            }
            reply.extend_from_slice(b"0\r\nX-OK: true\r\n\r\n");
            s.write_all(&reply).unwrap();
            read_request(&s);
            s.write_all(success(EVENT).as_bytes()).unwrap();
            read_request(&s);
            write!(
                s,
                "HTTP/1.1 200 OK\r\n{MIME}Connection: close\r\n\r\n{EVENT}"
            )
            .unwrap();
        });
        let p = provider(addr, OpenAiChat);
        for _ in 0..3 {
            let mut preview = Vec::new();
            let report = run(&*p, &mut |event| {
                preview.push(event);
                Ok(())
            });
            assert_eq!(report.outcome.unwrap().reason, FinishReason::Stop);
            assert_eq!(preview, [StreamEvent::TextDelta("你好".into())]);
            assert_eq!(report.accounting.len(), 1);
            assert!(report.accounting[0].entry.usage.is_none());
        }
        join.join().unwrap();
    }

    #[test]
    fn connect_has_no_credentials_and_keeps_overread_tunnel_bytes() {
        for status in [200, 407] {
            let (addr, join) = server(move |listener| {
                let mut s = accept(&listener);
                assert_eq!(
                    read_request(&s).0,
                    "CONNECT origin.test:443 HTTP/1.1\r\nHost: origin.test:443\r\n\r\n"
                );
                write!(s, "HTTP/1.1 {status} response\r\n\r\nTLS").unwrap();
            });
            let tcp = connect_via(&[addr], control(), socket::dial).unwrap();
            let mut io = Timed::new(&tcp, control());
            let result = tunnel(&mut io, "origin.test:443");
            if status == 200 {
                result.unwrap();
                let mut bytes = [0; 3];
                io.read_exact(&mut bytes).unwrap();
                assert_eq!(&bytes, b"TLS");
            } else {
                assert!(matches!(result, Err(PocketError::Http(407))));
            }
            join.join().unwrap();
        }
    }

    #[test]
    fn pinned_headers_redirect_and_strict_body_cap_without_changing_public_ip_policy() {
        let m = memory();
        let fetch = Fetch(m.clone());
        let hop = PinnedHop::new(
            "public.example".into(),
            "8.8.8.8".parse().unwrap(),
            "/read?q=1".into(),
        )
        .unwrap();
        // Only the post-handshake HTTP layer is injected. Production dial
        // accepts no address override, even for tests.
        for limit in [4, 3, MESSAGE_LIMIT] {
            let (addr, join) = server(|listener| {
                let mut s = accept(&listener);
                let (head, body) = read_request(&s);
                assert_eq!(head,"GET /read?q=1 HTTP/1.1\r\nHost: public.example\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n");
                assert!(body.is_empty());
                s.write_all(b"HTTP/1.1 302 Found\r\nLocation: /new\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\n\r\n4\r\ntest\r\n0\r\n\r\n").unwrap();
            });
            let mut c = Connection::new(&[addr], control(), &m).unwrap();
            let result = c.exchange(control(), |io| fetch.receive(io, &hop, control(), limit));
            drop(c);
            if limit >= 4 {
                let response = result.unwrap();
                assert_eq!(response.status, 302);
                assert_eq!(response.location.as_deref(), Some("/new"));
                assert_eq!(response.body, b"test");
                assert_eq!(response.body.capacity(), 4);
                assert_eq!(m.used(), response.permit.bytes());
            } else {
                assert!(matches!(result, Err(PocketError::Limit(_))));
            }
            join.join().unwrap();
            assert_eq!(m.used(), 0);
        }
        let cancelled = AtomicBool::new(true);
        assert!(matches!(
            fetch.get_pinned(
                &hop,
                RunControl {
                    cancelled: &cancelled,
                    ..control()
                },
                1
            ),
            Err(PocketError::Cancelled)
        ));
    }

    #[test]
    fn failed_and_incomplete_responses_preserve_late_usage_without_releasing_calls() {
        let item = json!({"type":"function_call","id":"item","call_id":"c","name":"read","arguments":"{","status":"incomplete"});
        let done = json!({"type":"response.output_item.done","output_index":0,"item":item});
        for terminal in [
            "response.incomplete",
            "response.failed",
            "response.completed",
        ] {
            let last = json!({"type":terminal,"response":{
                "incomplete_details":{"reason":"max_output_tokens"},
                "usage":{"input_tokens":13,"output_tokens":7,"total_tokens":20}
            }});
            let reply = success(&format!("data: {done}\n\ndata: {last}\n\n"));
            let report = one_reply(reply, OpenAiResponses, &mut |_| Ok(()));
            assert!(report.outcome.is_err());
            assert_eq!(report.accounting.len(), 1);
            assert_eq!(report.accounting[0].entry.usage.unwrap().input, 13);
        }
    }

    #[test]
    fn proxy_cannot_receive_origin_key_before_tls_authentication() {
        let (addr, join) = server(|listener| {
            let mut s = accept(&listener);
            let (head, _) = read_request(&s);
            assert_eq!(
                head,
                "CONNECT api.openai.com:443 HTTP/1.1\r\nHost: api.openai.com:443\r\n\r\n"
            );
            s.write_all(b"HTTP/1.1 200 Tunnel\r\n\r\n").unwrap();
            let mut hello = [0; 4096];
            let n = s.read(&mut hello).unwrap();
            assert_eq!(hello[0], 22);
            assert!(!hello[..n].windows(9).any(|bytes| bytes == b"test-only"));
            s.write_all(b"not-a-TLS-record").unwrap();
        });
        let cfg = config(OpenAiResponses, "gpt-5");
        let route = CredentialBinding::for_route("p", &cfg, Some(&format!("http://{addr}")));
        let p = build(memory(), route, &cfg, Zeroizing::new("test-only".into())).unwrap();
        let report = run(&*p, &mut |_| panic!());
        join.join().unwrap();
        assert!(
            matches!(report.outcome, Err(PocketError::Tls)),
            "{:?}",
            report.outcome.err()
        );
        assert!(report.accounting.is_empty());
    }

    #[test]
    fn truncated_http_after_terminal_never_releases_a_call_but_preserves_cost() {
        let data = concat!(
            "data: ",
            r#"{"type":"response.completed","response":{"output":[{"type":"function_call","name":"read","call_id":"c","arguments":"{}"}],"usage":{"input_tokens":2,"output_tokens":1}}}"#,
            "\n\n"
        );
        for response in [
            format!("HTTP/1.1 200 OK\r\n{MIME}Content-Length: {}\r\n\r\n{data}",data.len()+1),
            format!("HTTP/1.1 200 OK\r\n{MIME}Transfer-Encoding: chunked\r\n\r\n{:x}\r\n{data}\r\n0\r\nTrailer: unfinished\r\n",data.len()),
        ] {
            let report=one_reply(response,OpenAiResponses,&mut |_|Ok(()));
            assert!(report.outcome.is_err());
            assert_eq!(report.accounting.len(),1);
            assert_eq!(report.accounting[0].entry.cost_pico_usd,Some(12_500_000));
        }
    }

    #[test]
    fn missing_terminal_callback_error_and_invalid_incomplete_retain_accounting() {
        let data = concat!(
            "data: ",
            r#"{"choices":[{"delta":{"content":"x"},"finish_reason":"stop"}]}"#,
            "\n\n",
            "data: ",
            r#"{"choices":[],"usage":{"prompt_tokens":2,"completion_tokens":3}}"#,
            "\n\n"
        );
        let report = one_reply(success(data), OpenAiChat, &mut |_| Ok(()));
        assert!(report.outcome.is_err());
        assert_eq!(report.accounting[0].entry.usage.unwrap().input, 2);
        let data = concat!(
            "event: response.incomplete\r\ndata: ",
            r#"{"response":{"incomplete_details":{"reason":"unknown"},"usage":{"input_tokens":1,"output_tokens":3}}}"#,
            "\r\n\r\n"
        );
        let report = one_reply(success(data), OpenAiResponses, &mut |_| Ok(()));
        assert!(report.outcome.is_err());
        assert_eq!(report.accounting[0].entry.usage.unwrap().output, 3);
        let report = one_reply(success(EVENT), OpenAiChat, &mut |_| {
            Err(PocketError::Cancelled)
        });
        assert!(matches!(report.outcome, Err(PocketError::Cancelled)));
        assert_eq!(report.accounting.len(), 1);
    }

    #[test]
    fn explicit_retry_reconnects_and_accounts_only_accepted_attempt() {
        let (addr, join) = server(|listener| {
            let mut s = accept(&listener);
            read_request(&s);
            s.write_all(
                b"HTTP/1.1 429 Busy\r\nContent-Length: 65536\r\nRetry-After:\t0\r\n\r\nshort",
            )
            .unwrap();
            drop(s);
            let mut s = accept(&listener);
            read_request(&s);
            s.write_all(success(EVENT).as_bytes()).unwrap();
        });
        let mut events = Vec::new();
        let report = run(&*provider(addr, OpenAiChat), &mut |event| {
            events.push(event);
            Ok(())
        });
        join.join().unwrap();
        report.outcome.unwrap();
        assert!(matches!(
            events[0],
            StreamEvent::Retry {
                attempt: 2,
                status: 429,
                ..
            }
        ));
        assert_eq!(report.accounting.len(), 1);
        assert_eq!(report.accounting[0].attempt, 2);
    }

    #[test]
    fn uncertain_submissions_and_rejections_are_not_replayed_or_disclosed() {
        let error = PocketError::Io(ErrorKind::ConnectionReset.into());
        let mut a = Attempt::default();
        assert_eq!(a.retry_status(&error), None);
        assert_eq!(a.retry_status(&PocketError::Timeout), None);
        a.submitted = true;
        assert_eq!(a.retry_status(&error), None);
        a.response = true;
        assert_eq!(a.retry_status(&PocketError::Http(503)), Some(503));
        assert_eq!(a.retry_status(&PocketError::Tls), None);
        for response in [
            "",
            "HTTP/1.1 401 Nope\r\nContent-Length: 6\r\n\r\nsecret",
            "HTTP/1.1 302 Found\r\nLocation: https://other.test\r\nContent-Length: 0\r\n\r\n",
            "HTTP/1.1 503 Busy\r\nRetry-After: 70\r\nContent-Length: 0\r\n\r\n",
        ] {
            let report = one_reply(response.to_owned(), OpenAiChat, &mut |_| panic!());
            assert!(!report.outcome.unwrap_err().to_string().contains("secret"));
            assert!(report.accounting.is_empty());
        }
    }

    #[test]
    fn header_ows_and_upgrade_advertisements_are_legal() {
        for status in [200, 301] {
            let raw = format!("HTTP/1.1 {status} OK\r\nConnection:\tkeep-alive,\tUpgrade\r\nUpgrade: h2c\r\nContent-Length:\t0\t\r\n\r\n");
            assert_eq!(
                Headers::new()
                    .response(&mut raw.as_bytes(), None)
                    .unwrap()
                    .length,
                Some(0)
            );
        }
    }

    #[test]
    fn reject_ambiguous_headers_and_malformed_chunk_boundaries() {
        for raw in [
            "HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\n",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 0\r\n\r\n",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n",
            "HTTP/1.1 200 OK\r\nBad : header\r\n\r\n",
            "HTTP/1.1 200 OK\r\n folded\r\n\r\n",
            "HTTP/1.1 200 OK\n\n",
            "HTTP/1.1 101 Switching Protocols\r\n\r\n",
            "HTTP/1.1 200 OK\r\nContent-Length: +1\r\n\r\n",
        ] {
            assert!(Headers::new().response(&mut raw.as_bytes(), None).is_err());
        }
        for chunks in [
            "x\r\n",
            "1\r\na\n0\r\n\r\n",
            "0\r\nContent-Length: 1\r\n\r\n",
            "0\r\n",
            "1;bad=\"\r\na\r\n0\r\n\r\n",
            "fffffffffffffffff\r\n",
        ] {
            let mut bytes = chunks.as_bytes();
            let head = Head {
                chunked: true,
                ..Default::default()
            };
            assert!(drain(
                &mut bytes,
                &mut Headers::new(),
                &head,
                64,
                &memory(),
                control(),
                &mut |_| Ok(())
            )
            .is_err());
        }
    }

    #[test]
    fn gzip_validates_footer_expansion_and_trailing_input() {
        let m = memory();
        let gzip = m
            .fast_gzip(Vec::new(), |w| Ok(w.write_all(&[0; 4096])?))
            .unwrap();
        let mut bad = gzip.clone();
        bad.push(0);
        for (bytes, cap) in [
            (gzip.as_slice(), 1024),
            (&gzip[..gzip.len() - 2], 4096),
            (&bad[..], 4096),
        ] {
            let head = Head {
                encoding: Some("gzip".into()),
                length: Some(bytes.len()),
                ..Default::default()
            };
            let mut reader = bytes;
            assert!(drain(
                &mut reader,
                &mut Headers::new(),
                &head,
                cap,
                &m,
                control(),
                &mut |_| Ok(())
            )
            .is_err());
            assert_eq!(m.used(), 0);
        }
    }

    #[test]
    fn authority_proxy_bypass_and_frozen_routes() {
        let host = Authority::parse("A.example.Com:443", 80).unwrap();
        assert!(bypass(&host, "invalid, .example.com:443", false));
        assert!(!bypass(&host, ".example.com:80", false));
        assert!(!bypass(
            &Authority::parse("badexample.com", 443).unwrap(),
            "example.com",
            false
        ));
        assert!(bypass(&host, "<local>;*.example.com", true));
        assert!(bypass(
            &Authority::parse("office", 443).unwrap(),
            "<local>",
            true
        ));
        let v6 = Authority::parse("[2001:db8::2]:10443", 80).unwrap();
        assert_eq!(v6.display(443), "[2001:db8::2]:10443");
        assert!(bypass(&v6, "[2001:db8::2]:10443", false));
        for raw in [
            "https://proxy",
            "http://user@proxy",
            "http://x:0",
            "a/b",
            "host:+7",
            "127.1",
            "0x7f.1",
            "a:80\r\n",
        ] {
            assert!(proxy_addr(raw).is_err());
        }
        let mut cfg = config(OpenAiChat, "gpt-5");
        for raw in [
            "http://remote.test",
            "http://localhost.other",
            "http://127.0.0.2",
            "http://127.1",
            "https://evil@other",
            "https://host/../x",
            "https://host/%2e",
            "https://a/b?c",
            "https://host//x",
        ] {
            cfg.base_url = Some(raw.into());
            assert!(resolve_route("p", &cfg, None, None).is_err());
        }
        cfg.base_url = Some("http://127.0.0.1:9999/api/".into());
        let route = resolve_route("p", &cfg, None, None).unwrap();
        assert_eq!(route.base_url, "http://127.0.0.1:9999/api");
        assert!(build(
            memory(),
            route.clone(),
            &cfg,
            Zeroizing::new("invalid\n".into())
        )
        .is_err());
        cfg.base_url = Some("https://other.test".into());
        assert!(build(memory(), route, &cfg, Zeroizing::new("key".into())).is_err());
    }

    #[test]
    fn gemini_calls_never_reuse_ids_after_a_shortened_transcript() {
        let (addr, join) = server(|listener| {
            let mut stream = accept(&listener);
            for _ in 0..2 {
                read_request(&stream);
                let body = r#"{"candidates":[{"content":{"parts":[{"functionCall":{"name":"read","args":{}}}]},"finishReason":"STOP"}]}"#;
                stream
                    .write_all(success(&format!("data: {body}\n\n")).as_bytes())
                    .unwrap();
            }
        });
        let provider = provider(addr, Gemini);
        let call = || {
            run(&*provider, &mut |_| Ok(()))
                .outcome
                .unwrap()
                .message
                .tool_calls()
                .next()
                .unwrap()
                .id
                .clone()
        };
        assert_ne!(call(), call());
        join.join().unwrap();
    }

    #[test]
    fn slow_connect_keeps_the_original_attempt_across_poll_slices() {
        let (addr, join) = server(|listener| {
            drop(accept(&listener));
        });
        let m = memory();
        let tcp = connect_via(&[addr], control(), |target, ctl| {
            assert!(ctl.remaining().unwrap() > SLICE);
            thread::sleep(SLICE + Duration::from_millis(60));
            socket::dial(target, ctl)
        })
        .unwrap();
        assert_eq!(tcp.peer_addr().unwrap(), addr);
        join.join().unwrap();
        assert_eq!(m.used(), 0);
    }

    fn tls13_pair(tickets: usize) -> (ClientConnection, rustls::ServerConnection) {
        use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
        let cert =
            CertificateDer::from(include_bytes!("../../tests/fixtures/tls-localhost.der").to_vec());
        // Public test-only Ed25519 seed, trusted only in this loopback test.
        let mut der = vec![48, 46, 2, 1, 0, 48, 5, 6, 3, 43, 101, 112, 4, 34, 4, 32];
        der.extend([55; 32]);
        let provider = Arc::new(rustls_rustcrypto::provider());
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert.clone()).unwrap();
        let client = ClientConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let mut server_config = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert], PrivatePkcs8KeyDer::from(der).into())
            .unwrap();
        server_config.send_tls13_tickets = tickets;
        let mut server = rustls::ServerConnection::new(Arc::new(server_config)).unwrap();
        let mut tls =
            ClientConnection::new(Arc::new(client), ServerName::try_from("localhost").unwrap())
                .unwrap();
        // Keep post-handshake records separate so idle() must consume them.
        for _ in 0..8 {
            let mut data = Vec::new();
            while tls.wants_write() {
                tls.write_tls(&mut data).unwrap();
            }
            let mut wire = data.as_slice();
            while !wire.is_empty() {
                server.read_tls(&mut wire).unwrap();
                server.process_new_packets().unwrap();
            }
            if !server.is_handshaking() {
                break;
            }
            let mut data = Vec::new();
            while server.wants_write() {
                server.write_tls(&mut data).unwrap();
            }
            let mut wire = data.as_slice();
            while !wire.is_empty() {
                tls.read_tls(&mut wire).unwrap();
                tls.process_new_packets().unwrap();
            }
        }
        assert!(!tls.is_handshaking() && !server.is_handshaking());
        assert!(server.wants_write());
        (tls, server)
    }

    #[test]
    fn tls13_idle_drains_tickets_but_rejects_close_notify() {
        let (tls, mut server) = tls13_pair(2);
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let mut client =
            Connection::new(&[listener.local_addr().unwrap()], control(), &memory()).unwrap();
        let mut peer = accept(&listener);
        client.tls = Some(tls);
        client
            .tcp
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        for closed in [false, true] {
            if closed {
                server.send_close_notify();
            }
            while server.wants_write() {
                server.write_tls(&mut peer).unwrap();
            }
            assert_eq!(client.tcp.peek(&mut [0; 1]).unwrap(), 1);
            assert_eq!(client.idle(control()), !closed);
        }
    }

    #[test]
    fn tls13_idle_caps_ticket_reads_and_retires_partial_records() {
        struct Fragments<'a>(&'a [u8], usize, usize);
        impl Read for Fragments<'_> {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                if self.0.is_empty() {
                    return Err(ErrorKind::WouldBlock.into());
                }
                self.1 += 1;
                let n = self.2.min(buf.len());
                self.0.read(&mut buf[..n])
            }
        }
        let (mut tls, mut server) = tls13_pair(10);
        let mut bytes = Vec::new();
        while server.wants_write() {
            server.write_tls(&mut bytes).unwrap();
        }
        // rustls may coalesce several tickets into a single record.
        let mut source = Fragments(&bytes, 0, bytes.len() / 9);
        let mut progress = RecordProgress::default();
        let cancelled = AtomicBool::new(true);
        assert!(!Connection::probe_tls(
            &mut tls,
            TlsWire(&mut source, &mut progress),
            RunControl {
                cancelled: &cancelled,
                ..control()
            }
        ));
        assert_eq!(source.1, 0);
        assert!(!Connection::probe_tls(
            &mut tls,
            TlsWire(&mut source, &mut progress),
            control()
        ));
        assert_eq!(source.1, 8);
        assert!(!source.0.is_empty());

        for cut in [2, 6] {
            let (mut tls, mut server) = tls13_pair(1);
            let mut data = Vec::new();
            while server.wants_write() {
                server.write_tls(&mut data).unwrap();
            }
            let start = data.len();
            server.send_close_notify();
            server.write_tls(&mut data).unwrap();
            // One complete ticket followed by only part of the alert.
            let mut source = Fragments(&data[..start + cut], 0, 17);
            assert!(!Connection::probe_tls(
                &mut tls,
                TlsWire(&mut source, &mut RecordProgress::default()),
                control()
            ));
            assert_eq!(tls.tls13_tickets_received(), 1);
        }
    }

    #[test]
    fn ipv6_timeout_yields_to_ipv4_without_a_dial_thread() {
        let (addr, join) = server(|listener| {
            drop(accept(&listener));
        });
        let first = SocketAddr::from((Ipv6Addr::LOCALHOST, addr.port()));
        let caller = thread::current().id();
        let mut attempts = Vec::new();
        let tcp = connect_via(&[first, first, addr], control(), |target, ctl| {
            assert_eq!(caller, thread::current().id());
            attempts.push(target);
            if target.is_ipv6() {
                assert!(ctl.remaining()? <= Duration::from_secs(4));
                return Err(PocketError::Timeout);
            }
            socket::dial(target, ctl)
        })
        .unwrap();
        assert_eq!(attempts, [first, addr]);
        assert_eq!(tcp.peer_addr().unwrap(), addr);
        join.join().unwrap();
    }

    #[test]
    fn oversized_error_body_cannot_erase_retry_after_or_status() {
        for status in [429, 503] {
            let report = one_reply(
                format!(
                    "HTTP/1.1 {status} Busy\r\nContent-Length: 9000\r\nRetry-After:\t70\r\n\r\n{}",
                    "x".repeat(9000)
                ),
                OpenAiChat,
                &mut |_| panic!("must honor server delay"),
            );
            assert!(matches!(report.outcome,Err(PocketError::Http(s)) if s == status));
            assert!(!report.submission_uncertain);
            assert!(report.accounting.is_empty());
        }
    }

    #[test]
    fn timeout_and_cancellation_close_pending_reads() {
        let (addr, join) = server(|listener| {
            let s = accept(&listener);
            read_request(&s);
            thread::sleep(Duration::from_millis(400));
        });
        let p = provider(addr, OpenAiChat);
        let report = p.stream(
            &LlmRequest {
                messages: &[],
                tools: &[],
                control: RunControl {
                    deadline: Instant::now() + Duration::from_millis(180),
                    ..control()
                },
            },
            &mut |_| panic!(),
        );
        assert!(report.submission_uncertain);
        assert!(matches!(report.outcome, Err(PocketError::Timeout)));
        join.join().unwrap();
        let stopped = AtomicBool::new(true);
        let control = RunControl {
            cancelled: &stopped,
            ..control()
        };
        assert!(matches!(
            resolve(
                &Authority::parse("example.test", 443).unwrap(),
                control,
                &memory()
            ),
            Err(PocketError::Cancelled)
        ));
    }
}
