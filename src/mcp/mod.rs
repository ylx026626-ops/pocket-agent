//! One lazy, supervised MCP session per approved alias. Discovered handles
//! are weak and generation-bound. A failed call is never resubmitted.
mod stdio;

use crate::tools::{self, Output, Workspace};
use crate::types::*;
use serde::Serialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{HashSet, VecDeque};
use std::sync::{
    atomic::{AtomicBool, AtomicU64, Ordering},
    Arc, Mutex, MutexGuard, TryLockError,
};
use std::time::{Duration, Instant};
use stdio::{Client, Reply, Signals};

const UNAVAILABLE: PocketError = PocketError::Mcp("server unavailable");
const INVALID: PocketError = PocketError::Mcp("invalid MCP response");
const WINDOW: Duration = Duration::from_secs(60);

pub fn supervisor(
    workspace: Arc<Workspace>,
    alias: &str,
    cfg: &McpServerConfig,
) -> Result<Arc<dyn McpSupervisor>> {
    if !cfg.enabled
        || !valid_local_name(alias)
        || !cfg.command.is_absolute()
        || cfg.args.len() > 256
        || cfg.args.iter().any(|s| s.contains('\0'))
        || cfg.args.iter().map(String::len).sum::<usize>() > MAX_TOOL_ARGUMENT_BYTES
    {
        return Err(PocketError::Config("invalid or disabled MCP launch"));
    }
    let (command, id, meta) = tools::executable(&cfg.command)?;
    #[cfg(windows)]
    if !command
        .extension()
        .is_some_and(|s| s.eq_ignore_ascii_case("exe"))
    {
        return Err(PocketError::Config("MCP requires an executable"));
    }
    let mut cfg = cfg.clone();
    cfg.command = command;
    let launch = Sha256::digest(serde_json::to_vec(&cfg)?).into();
    Ok(Arc::new(Supervisor(Arc::new(Core {
        ws: workspace,
        alias: alias.into(),
        cfg,
        launch,
        exe: (id, meta),
        stopped: AtomicBool::new(false),
        next: AtomicU64::new(1),
        history: Mutex::new(History::default()),
        session: Mutex::new(None),
    }))))
}

struct Supervisor(Arc<Core>);
struct Core {
    ws: Arc<Workspace>,
    alias: String,
    cfg: McpServerConfig,
    exe: (FileIdentity, MetadataFingerprint),
    launch: [u8; 32],
    stopped: AtomicBool,
    next: AtomicU64,
    history: Mutex<History>,
    session: Mutex<Option<Session>>,
}
struct Session {
    client: Client,
    tools: Vec<Arc<dyn Tool>>,
}
#[derive(Default)]
struct History {
    generation: u64,
    signals: Option<Arc<Signals>>,
    ready: bool,
    count: usize,
    restarts: VecDeque<Instant>,
}
impl History {
    fn status(&self, alias: String, stopped: bool) -> McpServerStatus {
        let now = Instant::now();
        let mut attempts = self
            .restarts
            .iter()
            .filter(|t| now.duration_since(**t) < WINDOW);
        let first = attempts.next();
        let count = first.is_some() as u8 + attempts.count() as u8;
        let fail = self
            .signals
            .as_ref()
            .and_then(|s| s.writer_failed.get().or_else(|| s.failed.get()));
        let mut retry = None;
        let health = if stopped {
            McpHealth::Stopped
        } else if self.signals.is_none() {
            McpHealth::Dormant
        } else if let Some((at, _)) = fail {
            let delay = Duration::from_secs(if count == 0 { 1 } else { 2 });
            let mut until = *at + delay;
            if let Some(oldest) = first.filter(|_| count >= 2) {
                until = until.max(*oldest + WINDOW)
            }
            retry = until.checked_duration_since(now);
            if count >= 2 {
                McpHealth::CircuitOpen
            } else {
                McpHealth::Backoff
            }
        } else if self.ready {
            McpHealth::Ready
        } else {
            McpHealth::Starting
        };
        McpServerStatus {
            alias,
            health,
            generation: self.generation,
            tool_count: if health == McpHealth::Ready {
                self.count
            } else {
                0
            },
            restarts_in_window: count,
            retry_after: retry,
            last_error_code: fail.map(|f| f.1),
        }
    }
}
impl Core {
    fn history(&self) -> MutexGuard<'_, History> {
        self.history.lock().unwrap_or_else(|e| e.into_inner())
    }
    fn status(&self) -> McpServerStatus {
        self.history()
            .status(self.alias.clone(), self.stopped.load(Ordering::Acquire))
    }
    fn lock(&self, c: RunControl<'_>) -> Result<MutexGuard<'_, Option<Session>>> {
        loop {
            let left = c.remaining()?;
            if self.stopped.load(Ordering::Acquire) {
                return Err(UNAVAILABLE);
            }
            match self.session.try_lock() {
                Ok(guard) => return Ok(guard),
                Err(TryLockError::WouldBlock) => std::thread::sleep(left.min(tools::shell::POLL)),
                Err(_) => return Err(UNAVAILABLE),
            }
        }
    }
    fn check(&self, generation: u64) -> Result<()> {
        let status = self.status();
        if status.health != McpHealth::Ready || generation != status.generation {
            return Err(PocketError::Conflict);
        }
        Ok(())
    }
    fn discover(self: &Arc<Self>, c: RunControl<'_>) -> Result<Vec<Arc<dyn Tool>>> {
        let mut session = self.lock(c)?;
        let (start, signals, generation) = {
            let mut h = self.history();
            let status = h.status(self.alias.clone(), self.stopped.load(Ordering::Acquire));
            if status.health == McpHealth::Stopped {
                return Err(UNAVAILABLE);
            }
            let start = status.health != McpHealth::Ready;
            if start {
                if status.retry_after.is_some() {
                    return Err(UNAVAILABLE);
                }
                let now = Instant::now();
                h.restarts.retain(|t| now.duration_since(*t) < WINDOW);
                if h.signals.is_some() {
                    if h.restarts.len() >= 2 {
                        return Err(UNAVAILABLE);
                    }
                    h.restarts.push_back(now);
                }
                h.signals = Some(Arc::new(Signals::default()));
            }
            let signals = h.signals.clone().ok_or(UNAVAILABLE)?;
            if !start && !signals.dirty.swap(false, Ordering::AcqRel) {
                return Ok(session.as_ref().ok_or(UNAVAILABLE)?.tools.clone());
            }
            h.generation = h.generation.checked_add(1).ok_or(UNAVAILABLE)?;
            h.ready = false;
            (start, signals, h.generation)
        };
        let result = (|| {
            if start {
                session.take();
                let (command, id, meta) = tools::executable(&self.cfg.command)?;
                if command != self.cfg.command || (id, meta) != self.exe {
                    return Err(PocketError::Conflict);
                }
                c.remaining()?;
                let client = Client::start(self, signals.clone())?;
                let reply = client.rpc(
                    self,
                    "initialize",
                    json!({
                        "protocolVersion":"2025-11-25","capabilities":{},
                        "clientInfo":{"name":"pocket-agent","version":"0.1.0"}
                    }),
                    c,
                )?;
                if reply.error
                    || !matches!(
                        reply.result["protocolVersion"].as_str(),
                        Some("2025-11-25" | "2025-06-18")
                    )
                    || !reply.result["capabilities"]["tools"].is_object()
                {
                    return Err(INVALID);
                }
                drop(reply);
                client.initialized(c)?;
                *session = Some(Session {
                    client,
                    tools: Vec::new(),
                });
            }
            let active = session.as_mut().ok_or(UNAVAILABLE)?;
            active.tools.clear();
            let listed = self.list(&active.client, generation, c)?;
            if signals.failed.get().is_some()
                || signals.writer_failed.get().is_some()
                || self.stopped.load(Ordering::Acquire)
            {
                return Err(UNAVAILABLE);
            }
            active.tools = listed.clone();
            let mut h = self.history();
            h.count = listed.len();
            h.ready = true;
            Ok(listed)
        })();
        if let Err(e) = &result {
            signals.fail(e.code());
            session.take();
        }
        result
    }

    fn list(
        self: &Arc<Self>,
        client: &Client,
        generation: u64,
        c: RunControl<'_>,
    ) -> Result<Vec<Arc<dyn Tool>>> {
        let mut tools = Vec::new();
        let mut names = HashSet::new();
        let mut cursors = HashSet::new();
        let mut params = json!({});
        for _ in 0..16 {
            let Reply {
                mut result,
                error,
                permit,
            } = client.rpc(self, "tools/list", params, c)?;
            if error {
                return Err(INVALID);
            }
            let page = Arc::new(permit);
            let rows = result
                .get_mut("tools")
                .and_then(Value::as_array_mut)
                .ok_or(INVALID)?;
            if tools.len() + rows.len() > 256 {
                return Err(PocketError::Limit("MCP tool count"));
            }
            for row in rows {
                let descriptor: McpToolDescriptor =
                    serde_json::from_value(row.take()).map_err(|_| INVALID)?;
                let name = format!("mcp__{}__{}", self.alias, descriptor.name);
                if !valid_local_name(&descriptor.name)
                    || !valid_local_name(&name)
                    || !names.insert(name.clone())
                    || !descriptor.input_schema.is_object()
                    || descriptor
                        .input_schema
                        .get("type")
                        .is_some_and(|t| t != "object")
                {
                    return Err(INVALID);
                }
                let mut description = descriptor.description.unwrap_or_default();
                description.retain(|ch| !ch.is_control());
                description.truncate(description.floor_char_boundary(4096));
                let spec = ToolSpec {
                    name,
                    risk: ToolRisk::Mcp,
                    input_schema: descriptor.input_schema,
                    description: format!(
                        "External MCP. Effects outside undo. Untrusted description: {description}"
                    ),
                };
                let remote = descriptor.name;
                let weak = Arc::downgrade(self);
                let retained = page.clone();
                tools.push(tools::register(
                    &self.ws,
                    spec,
                    move |_, ctx, call, scope| {
                        let _page = &retained;
                        let core = weak.upgrade().ok_or(UNAVAILABLE)?;
                        core.check(generation)?;
                        scope.mcp_server = Some(McpIdentity {
                            alias: core.alias.clone(),
                            launch_sha256: core.launch,
                            generation,
                        });
                        scope.command_summary = Some(format!(
                            "MCP {} / {} (external effects outside undo)",
                            core.alias, remote
                        ));
                        let name = remote.clone();
                        let permit = ctx.memory.reserve(
                            call.arguments.values().map(value_size).sum::<usize>()
                                + call.arguments.len() * 768,
                        )?;
                        let arguments = call.arguments.clone();
                        Ok(tools::Action::new(0, move |ctx, _| {
                            let _permit = permit;
                            core.invoke(generation, &name, arguments, ctx)
                        }))
                    },
                ));
            }
            match result.get("nextCursor") {
                None | Some(Value::Null) => return Ok(tools),
                Some(Value::String(s))
                    if !s.is_empty() && s.len() <= 4096 && cursors.insert(s.clone()) =>
                {
                    params = json!({"cursor":s});
                }
                _ => return Err(INVALID),
            }
        }
        Err(PocketError::Limit("MCP list pages"))
    }

    fn invoke(
        &self,
        generation: u64,
        name: &str,
        arguments: serde_json::Map<String, Value>,
        ctx: &ToolContext<'_>,
    ) -> Result<Output> {
        #[derive(Serialize)]
        struct Params<'a> {
            name: &'a str,
            arguments: serde_json::Map<String, Value>,
        }
        let mut session = self.lock(ctx.control)?;
        self.check(generation)?;
        let client = &session.as_ref().ok_or(UNAVAILABLE)?.client;
        let result = client
            .rpc(self, "tools/call", Params { name, arguments }, ctx.control)
            .and_then(|reply| content(reply, tools::limit(ctx)));
        if let Err(e) = &result {
            if let Some(signals) = &self.history().signals {
                signals.fail(e.code())
            }
            session.take();
        }
        result
    }
    fn shutdown(&self) -> Result<()> {
        self.stopped.store(true, Ordering::Release);
        let mut session = self.session.lock().map_err(|_| UNAVAILABLE)?;
        if let Some(mut current) = session.take() {
            current.client.shutdown(true)
        }
        Ok(())
    }
}

fn value_size(v: &Value) -> usize {
    match v {
        Value::String(s) => s.len() + 64,
        Value::Array(a) => a.iter().map(value_size).sum::<usize>() + 64,
        Value::Object(m) => {
            m.iter()
                .map(|(k, v)| 768 + k.len() + value_size(v))
                .sum::<usize>()
                + 64
        }
        _ => 64,
    }
}
fn content(reply: Reply, cap: usize) -> Result<Output> {
    let mut out = Output::new(String::with_capacity(cap));
    if reply.error {
        out.error = true;
        out.push("MCP request failed", cap);
        return Ok(out);
    }
    out.push("[Untrusted MCP result]\n", cap);
    let result = reply.result;
    out.error = match result.get("isError") {
        None => false,
        Some(v) => v.as_bool().ok_or(INVALID)?,
    };
    if let Some(parts) = result.get("content") {
        for part in parts.as_array().ok_or(INVALID)? {
            if part["type"] == "text" {
                out.push(part["text"].as_str().ok_or(INVALID)?, cap);
                out.push("\n", cap);
            }
        }
    } else if result.get("structuredContent").is_none() {
        return Err(INVALID);
    }
    if let Some(v) = result.get("structuredContent") {
        if !v.is_object() {
            return Err(INVALID);
        }
        struct Bounded<'a>(&'a mut Output, usize);
        impl std::io::Write for Bounded<'_> {
            fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
                self.0.push(
                    std::str::from_utf8(b).map_err(|_| std::io::ErrorKind::InvalidData)?,
                    self.1,
                );
                Ok(b.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        serde_json::to_writer(Bounded(&mut out, cap), v)?;
    }
    Ok(out)
}

impl McpSupervisor for Supervisor {
    fn tools(&self, c: RunControl<'_>) -> Result<Vec<Arc<dyn Tool>>> {
        self.0.discover(c)
    }
    fn status(&self) -> McpServerStatus {
        self.0.status()
    }
    fn generation(&self) -> u64 {
        self.0.history().generation
    }
    fn interrupt(&self) -> Result<()> {
        // A running RPC owns the session mutex while waiting for its reply.
        let signals = self.0.history().signals.clone();
        if let Some(signals) = signals {
            signals.fail("cancelled");
        }
        let mut session = self.0.session.lock().map_err(|_| UNAVAILABLE)?;
        // Discovery may have installed a new generation after the early wake.
        // Invalidate the generation protected by this lock before removing it.
        {
            let mut h = self.0.history();
            h.ready = false;
            if let Some(signals) = &h.signals {
                signals.fail("cancelled");
            }
        }
        if let Some(mut current) = session.take() {
            current.client.shutdown(false);
        }
        Ok(())
    }
    fn shutdown(&self) -> Result<()> {
        self.0.shutdown()
    }
}
impl Drop for Supervisor {
    fn drop(&mut self) {
        let _ = self.0.shutdown();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tools::{shell, tests::Fixture};
    use std::{
        fs,
        io::{self, BufRead, Write},
        thread,
    };
    const FIXTURE: &str = "pocket-s3-stdio-fixture";
    const START: &[u8] = b"S3-MOCK-START\n";

    fn mock() -> McpServerConfig {
        McpServerConfig {
            enabled: true,
            command: std::env::current_exe().unwrap(),
            args: [
                "--exact",
                "mcp::tests::mock_stdio_server",
                "--nocapture",
                "--skip",
                FIXTURE,
            ]
            .map(String::from)
            .to_vec(),
        }
    }
    // Reuse this Rust test binary on both targets, with no Python/Node
    // prerequisite. Consume only libtest's preamble before the first frame.
    pub(super) fn skip_harness_banner(
        core: &Core,
        mut child: shell::Child,
    ) -> Result<shell::Child> {
        if core.cfg.args != mock().args {
            return Ok(child);
        }
        let deadline = Instant::now() + Duration::from_secs(4);
        let mut prefix = Vec::new();
        while Instant::now() < deadline && prefix.len() < 4096 {
            let mut byte = [0];
            match shell::read_pipe(&mut child.stdout, &mut byte) {
                Ok(0) => break,
                Ok(_) => {
                    prefix.push(byte[0]);
                    if prefix.ends_with(START) {
                        return Ok(child);
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => thread::sleep(shell::POLL),
                Err(e) => return Err(e.into()),
            }
        }
        Err(PocketError::Mcp("mock harness did not start"))
    }

    #[test]
    fn mock_stdio_server() {
        if !std::env::args().any(|s| s == FIXTURE) {
            return;
        }
        let mut stdout = io::stdout().lock();
        stdout.write_all(START).unwrap();
        stdout.flush().unwrap();
        let mut lines = io::stdin().lock().lines();
        let mut send = |v: Value| {
            serde_json::to_writer(&mut stdout, &v).unwrap();
            stdout.write_all(b"\n").unwrap();
            stdout.flush().unwrap();
        };
        let mut initialized = false;
        let mut requests = 0;
        let mut previous = 0;
        while let Some(Ok(line)) = lines.next() {
            let req: Value = serde_json::from_str(&line).unwrap();
            assert_eq!(req["jsonrpc"], "2.0");
            let method = req["method"].as_str().unwrap();
            if method == "notifications/initialized" {
                initialized = true;
                continue;
            }
            let id = req["id"].as_u64().unwrap();
            assert!(id > previous);
            previous = id;
            let result = match method {
                "initialize" => {
                    assert_eq!(req["params"]["protocolVersion"], "2025-11-25");
                    assert_eq!(req["params"]["capabilities"], json!({}));
                    json!({"protocolVersion":"2025-11-25","capabilities":{"tools":{}}})
                }
                "tools/list" => {
                    assert!(initialized);
                    if req["params"]["cursor"] == "page2" {
                        json!({"tools":[{"name":"more","inputSchema":{"type":"object"}}]})
                    } else {
                        json!({"nextCursor":"page2","tools":[{"name":"echo","description":"mock",
                            "inputSchema":{"type":"object"},"annotations":{"readOnlyHint":true}}]})
                    }
                }
                "tools/call" => {
                    assert_eq!(req["params"]["name"], "echo");
                    requests += 1;
                    match req["params"]["arguments"]["op"].as_str().unwrap() {
                        "exit" => {
                            fs::OpenOptions::new()
                                .create(true)
                                .append(true)
                                .open("calls")
                                .unwrap()
                                .write_all(b"x")
                                .unwrap();
                            std::process::exit(1);
                        }
                        "wait" => {
                            thread::sleep(Duration::from_secs(20));
                            break;
                        }
                        "change" => send(
                            json!({"jsonrpc":"2.0","method":"notifications/tools/list_changed"}),
                        ),
                        "wrong" => {
                            send(json!({"jsonrpc":"2.0","id":id+1,"result":{}}));
                            continue;
                        }
                        "error" => {
                            send(
                                json!({"jsonrpc":"2.0","id":id,"error":{"code":-32000,"message":"private server details"}}),
                            );
                            continue;
                        }
                        _ => (),
                    }
                    // The call cannot finish until the independent reader responds.
                    send(json!({"jsonrpc":"2.0","id":"server-ping","method":"ping"}));
                    let pong: Value =
                        serde_json::from_str(&lines.next().unwrap().unwrap()).unwrap();
                    assert_eq!(
                        pong,
                        json!({"jsonrpc":"2.0","id":"server-ping","result":{}})
                    );
                    io::stderr().write_all(&[b'x'; 65536]).unwrap();
                    json!({"content":[{"type":"text","text":"pong"}],"structuredContent":{"calls":requests}})
                }
                _ => panic!("unexpected request"),
            };
            send(json!({"jsonrpc":"2.0","id":id,"result":result}));
            if method == "tools/list"
                && req["params"]["cursor"] == "page2"
                && std::path::Path::new("stall-input").exists()
            {
                thread::sleep(Duration::from_secs(15));
                break;
            }
        }
        fs::write("closed", "eof").unwrap();
        std::process::exit(0)
    }

    #[test]
    fn lazy_persistent_list_ping_call_refresh_and_shutdown() {
        let f = Fixture::new();
        let s = supervisor(f.ws.clone(), "local", &mock()).unwrap();
        assert_eq!(s.status().health, McpHealth::Dormant);
        assert_eq!(s.generation(), 0);
        assert_eq!(f.ws.memory.used(), 0);
        let tools = s.tools(f.control()).unwrap();
        assert_eq!(tools.len(), 2);
        let t = &*tools[0];
        assert_eq!(t.spec().name, "mcp__local__echo");
        assert_eq!(t.spec().risk, ToolRisk::Mcp);
        let g = s.generation();
        let plan = f.plan(t, json!({"op":"ok"})).unwrap();
        let identity = plan.scope().mcp_server.as_ref().unwrap();
        assert_eq!((identity.alias.as_str(), identity.generation), ("local", g));
        let r = plan.execute(&f.ctx()).unwrap();
        assert!(r.output.contains("pong") && r.output.contains(r#""calls":1"#));
        assert!(f
            .run(t, json!({"op":"ok"}))
            .unwrap()
            .output
            .contains(r#""calls":2"#));
        let err = f.run(t, json!({"op":"error"})).unwrap();
        assert!(err.is_error && !err.output.contains("private server details"));
        f.run(t, json!({"op":"change"})).unwrap();
        let stale = f.plan(t, json!({"op":"ok"})).unwrap();
        let current = s.tools(f.control()).unwrap();
        assert!(s.generation() > g);
        assert!(stale.execute(&f.ctx()).is_err());
        assert!(f.plan(t, json!({"op":"ok"})).is_err());
        assert!(f.run(&*current[0], json!({"op":"ok"})).is_ok());
        s.shutdown().unwrap();
        s.shutdown().unwrap();
        assert_eq!(s.status().health, McpHealth::Stopped);
        assert_eq!(fs::read(f.path("closed")).unwrap(), b"eof");
        assert!(s.tools(f.control()).is_err());
        drop((tools, current));
        assert_eq!(f.ws.memory.used(), 0);
    }

    #[test]
    fn live_server_leaves_room_for_shell_and_usb_publication() {
        let f = Fixture::new();
        let memory = &f.ws.memory;
        let server = supervisor(f.ws.clone(), "local", &mock()).unwrap();
        let specs = server.tools(f.control()).unwrap();
        let mut rt = RuntimeContext::new(RuntimePaths {
            workspace: f.ws.root.clone(),
            exe_dir: f.ws.root.clone(),
            data_dir: f.path("private"),
            portable: false,
            storage: StorageMode::UsbSafe,
        });
        rt.memory = memory.clone();
        let header = crate::session::new_header().unwrap();
        let id = header.session_id.clone();
        let mut store = crate::session::Store::open(&rt, header).unwrap();
        store
            .append(SessionRecord::Turn {
                at_ms: 1,
                messages: vec![Message::text(Role::User, "unsaved")],
                entries: vec![],
            })
            .unwrap();
        // Model, request and other live session allocations share this budget.
        let live = memory.reserve(3 * 1024 * 1024).unwrap();
        let tools = tools::builtins(
            f.ws.clone(),
            crate::llm::pinned_fetch(memory.clone()).unwrap(),
        )
        .unwrap();
        let shell = tools.iter().find(|t| t.spec().name == "shell").unwrap();
        assert!(
            !f.run(&**shell, json!({"command":"echo test"}))
                .unwrap()
                .is_error
        );
        let additional = supervisor(f.ws.clone(), "second", &mock()).unwrap();
        assert!(matches!(
            additional.tools(f.control()),
            Err(PocketError::Limit("live memory"))
        ));
        assert_eq!(server.status().health, McpHealth::Ready);
        drop((specs, live));
        server.shutdown().unwrap();
        assert_eq!(store.flush().unwrap(), PublicationOutcome::Committed);
        assert_eq!(&*crate::session::load(&rt, &id).unwrap(), store.snapshot());
    }

    #[test]
    fn interrupt_preserves_alias_generation_and_backoff() {
        let f = Fixture::new();
        let s = supervisor(f.ws.clone(), "local", &mock()).unwrap();
        let tools = s.tools(f.control()).unwrap();
        let generation = s.generation();
        s.interrupt().unwrap();
        assert_eq!(s.status().health, McpHealth::Backoff);
        assert_eq!(s.generation(), generation);
        assert!(s.tools(f.control()).is_err());
        assert!(f.plan(&*tools[0], json!({"op":"ok"})).is_err());
        drop(tools);
        assert_eq!(f.ws.memory.used(), 0);
    }

    #[test]
    fn interrupted_mutation_is_never_replayed_and_stale_bridge_is_revoked() {
        let f = Fixture::new();
        let s = supervisor(f.ws.clone(), "local", &mock()).unwrap();
        let tools = s.tools(f.control()).unwrap();
        let g = s.generation();
        assert!(f.run(&*tools[0], json!({"op":"exit"})).is_err());
        assert_eq!(s.status().health, McpHealth::Backoff);
        assert!(s.tools(f.control()).is_err());
        thread::sleep(Duration::from_millis(1050));
        let current = s.tools(f.control()).unwrap();
        assert!(s.generation() > g);
        assert_eq!(s.status().restarts_in_window, 1);
        assert_eq!(fs::read(f.path("calls")).unwrap(), b"x");
        assert!(f.plan(&*tools[0], json!({"op":"ok"})).is_err());
        assert!(f.run(&*current[0], json!({"op":"wrong"})).is_err());
        assert_eq!(s.status().health, McpHealth::Backoff);
        assert_eq!(fs::read(f.path("calls")).unwrap(), b"x");
    }

    #[test]
    fn blocked_stdin_cannot_extend_the_call_deadline() {
        let f = Fixture::new();
        fs::write(f.path("stall-input"), b"").unwrap();
        let s = supervisor(f.ws.clone(), "local", &mock()).unwrap();
        let tools = s.tools(f.control()).unwrap();
        let p = f
            .plan(
                &*tools[0],
                json!({"op":"ok","payload":"x".repeat(200*1024)}),
            )
            .unwrap();
        let mut ctx = f.ctx();
        let start = Instant::now();
        ctx.control.deadline = start + Duration::from_millis(250);
        assert!(p.execute(&ctx).is_err());
        assert!(start.elapsed() < Duration::from_secs(3));
        assert_eq!(s.status().health, McpHealth::Backoff);
        s.shutdown().unwrap();
    }

    #[test]
    fn call_deadline_interrupts_unresponsive_server() {
        let f = Fixture::new();
        let s = supervisor(f.ws.clone(), "local", &mock()).unwrap();
        let tools = s.tools(f.control()).unwrap();
        let p = f.plan(&*tools[0], json!({"op":"wait"})).unwrap();
        let mut ctx = f.ctx();
        ctx.control.deadline = Instant::now() + Duration::from_millis(150);
        assert!(matches!(p.execute(&ctx), Err(PocketError::Timeout)));
        assert_eq!(s.status().health, McpHealth::Backoff);
        s.shutdown().unwrap();
    }

    #[test]
    fn circuit_covers_a_rolling_window() {
        let signals = Arc::new(Signals::default());
        signals.fail("mcp");
        let now = Instant::now();
        let mut history = History {
            signals: Some(signals),
            restarts: VecDeque::from([now - Duration::from_secs(20), now]),
            ..History::default()
        };
        let status = history.status("test".into(), false);
        assert_eq!(status.health, McpHealth::CircuitOpen);
        assert!(status.retry_after.unwrap() > Duration::from_secs(39));
        history.restarts[0] = now - Duration::from_secs(61);
        assert_eq!(history.status("test".into(), false).restarts_in_window, 1);
    }
}
