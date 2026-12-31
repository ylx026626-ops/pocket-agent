//! Offline evaluations of process supervision, workspace boundaries and HTTP.

use pocket_agent::{
    mcp, session, tools,
    types::{self, *},
};
use serde_json::{json, Value};
use std::env;
use std::fs;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::process;
use std::sync::{
    atomic::{AtomicBool, AtomicUsize, Ordering},
    Arc, Mutex,
};
use std::thread;
use std::time::{Duration, Instant};

const DEADLINE: Duration = Duration::from_secs(12);

fn wait_for(label: &str, timeout: Duration, mut ready: impl FnMut() -> bool) {
    let until = Instant::now() + timeout;
    while !ready() {
        assert!(Instant::now() < until, "timed out waiting for {label}");
        thread::sleep(Duration::from_millis(2));
    }
}

// Keep even the out-of-workspace fixtures under this worktree's Cargo output.
struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        let base = Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
        fs::create_dir_all(&base).unwrap();
        let dir = base.join(format!("eval03-{:016x}", getrandom::u64().unwrap()));
        fs::create_dir(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let dir = self.0.canonicalize().unwrap();
        let base = Path::new(env!("CARGO_MANIFEST_DIR"))
            .canonicalize()
            .unwrap()
            .join("target");
        assert_eq!(dir.parent(), Some(base.as_path()));
        assert_eq!(dir.file_name(), self.0.file_name());
        fs::remove_dir_all(dir).unwrap();
    }
}

struct Fixture {
    runtime: RuntimeContext,
    ws: Arc<tools::Workspace>,
    checkpoints: Arc<dyn CheckpointStore>,
    builtins: Vec<Arc<dyn Tool>>,
    http: Arc<Loopback>,
    cancelled: AtomicBool,
    // Release all pinned handles before cleanup on Windows.
    scratch: Scratch,
}

impl Fixture {
    fn new() -> Self {
        let scratch = Scratch::new();
        let root = scratch.0.join("work");
        fs::create_dir(&root).unwrap();
        let runtime = RuntimeContext::new(RuntimePaths {
            workspace: root.clone(),
            exe_dir: root.clone(),
            data_dir: root.join(".pocket"),
            portable: false,
            storage: StorageMode::Ephemeral,
        });
        let ws = tools::Workspace::open(&runtime).unwrap();
        let http = Arc::new(Loopback::new(runtime.memory.clone()));
        Self {
            checkpoints: tools::checkpoints(ws.clone()).unwrap(),
            builtins: tools::builtins(ws.clone(), http.clone()).unwrap(),
            runtime,
            ws,
            http,
            cancelled: AtomicBool::new(false),
            scratch,
        }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.runtime.paths.workspace.join(name)
    }

    fn control(&self) -> RunControl<'_> {
        RunControl {
            cancelled: &self.cancelled,
            deadline: Instant::now() + DEADLINE,
        }
    }

    fn ctx(&self) -> ToolContext<'_> {
        ToolContext {
            control: self.control(),
            memory: &self.runtime.memory,
            checkpoints: self.checkpoints.as_ref(),
            redirects: self.http.as_ref(),
            worker_budget: NonZeroUsize::MIN,
            output_limit: MAX_TOOL_OUTPUT_BYTES,
        }
    }

    fn plan(&self, tool: &dyn Tool, id: &str, args: Value) -> Result<Box<dyn PreparedCall>> {
        tool.prepare(
            &PrepareContext {
                control: self.control(),
                memory: &self.runtime.memory,
            },
            &ToolCall {
                id: id.into(),
                native_id: None,
                thought_signature: None,
                name: tool.spec().name.clone(),
                arguments: args.as_object().unwrap().clone(),
            },
        )
    }

    fn prepare(&self, name: &str, args: Value) -> Result<Box<dyn PreparedCall>> {
        let tool = self
            .builtins
            .iter()
            .find(|t| t.spec().name == name)
            .unwrap();
        self.plan(tool.as_ref(), "eval", args)
    }

    fn denied(&self, name: &str, args: Value) -> PocketError {
        self.prepare(name, args)
            .err()
            .unwrap_or_else(|| panic!("unexpected admission of {name}"))
    }

    fn pid(&self, file: &str) -> u32 {
        let pid = fs::read_to_string(self.path(file))
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        assert!(pid > 0 && pid != process::id());
        pid
    }

    fn events(&self) -> String {
        fs::read_to_string(self.path("events")).unwrap()
    }

    fn server(&self, alias: &str) -> Arc<dyn McpSupervisor> {
        let config = McpServerConfig {
            enabled: true,
            command: env::current_exe().unwrap(),
            args: vec![MCP.into()],
        };
        let server = mcp::supervisor(self.ws.clone(), alias, &config).unwrap();
        assert_eq!(server.status().health, McpHealth::Dormant);
        assert_eq!(server.generation(), 0);
        server
    }

    fn discover(&self, server: &dyn McpSupervisor) -> Arc<dyn Tool> {
        let mut listed = server.tools(self.control()).unwrap();
        let status = server.status();
        assert_eq!(status.health, McpHealth::Ready);
        assert_eq!(listed.len(), 1);
        let tool = listed.pop().unwrap();
        assert_eq!(tool.spec().name, format!("mcp__{}__probe", status.alias));
        assert_eq!(tool.spec().risk, ToolRisk::Mcp);
        tool
    }

    fn rpc(&self, tool: &dyn Tool, op: &str) -> Result<Box<dyn PreparedCall>> {
        self.plan(tool, op, json!({"op":op}))
    }
}

const MCP: &str = "--eval03-mcp";
const SLEEP: &str = "--eval03-sleep";
const FLOOD: &str = "--eval03-flood";

// Run the explicit child modes before libtest prints its banner to stdout.
// SAFETY: both CRT sections take a function pointer with the C initializer ABI.
#[used]
#[cfg_attr(windows, unsafe(link_section = ".CRT$XCU"))]
#[cfg_attr(target_os = "linux", unsafe(link_section = ".init_array"))]
static CHILD_ENTRY: extern "C" fn() = {
    extern "C" fn enter() {
        // On musl std::env::args is not initialized until main.
        #[cfg(target_os = "linux")]
        let argv = fs::read("/proc/self/cmdline").unwrap_or_default();
        #[cfg(target_os = "linux")]
        let mode = argv
            .split(|b| *b == 0)
            .nth(1)
            .and_then(|b| std::str::from_utf8(b).ok());
        #[cfg(not(target_os = "linux"))]
        let arg = env::args_os().nth(1);
        #[cfg(not(target_os = "linux"))]
        let mode = arg.as_ref().and_then(|s| s.to_str());
        match mode {
            Some(MCP) => serve_mcp(),
            Some(SLEEP) => {
                publish("grandchild.pid");
                thread::sleep(Duration::from_secs(30));
            }
            Some(FLOOD) => {
                for pipe in [&mut io::stdout() as &mut dyn Write, &mut io::stderr()] {
                    pipe.write_all(b"HEAD").unwrap();
                    pipe.write_all(&vec![b'x'; 96 * 1024]).unwrap();
                    pipe.write_all(b"TAIL\n").unwrap();
                    pipe.flush().unwrap();
                }
                publish("grandchild.pid");
                await_release();
            }
            _ => return,
        }
        process::exit(0);
    }
    enter
};

fn publish(name: &str) {
    fs::write("publishing", process::id().to_string()).unwrap();
    fs::rename("publishing", name).unwrap();
}

fn await_release() {
    wait_for("parent release", Duration::from_secs(30), || {
        Path::new("release").exists()
    });
}

fn close_stdin() {
    // SAFETY: this is the isolated child, after its final read. It exits
    // immediately after the last reply, without using stdin again.
    #[cfg(unix)]
    unsafe {
        assert_eq!(libc::close(libc::STDIN_FILENO), 0);
    }
    #[cfg(windows)]
    unsafe {
        use std::os::windows::io::{AsRawHandle, RawHandle};
        #[link(name = "kernel32")]
        extern "system" {
            fn CloseHandle(handle: RawHandle) -> i32;
        }
        assert_ne!(CloseHandle(io::stdin().as_raw_handle()), 0);
    }
}

fn serve_mcp() {
    fn record(event: &str) {
        let mut log = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open("events")
            .unwrap();
        writeln!(log, "{event}").unwrap();
    }

    let mut lines = io::stdin().lock().lines();
    let mut read = || -> Option<Value> {
        let v: Value = serde_json::from_str(&lines.next()?.unwrap()).unwrap();
        assert_eq!(v["jsonrpc"], "2.0");
        Some(v)
    };
    let mut out = io::stdout().lock();
    let mut send = |v: Value| {
        writeln!(out, "{v}").unwrap();
        out.flush().unwrap();
    };

    record("spawn");
    fs::write("server.pid", process::id().to_string()).unwrap();
    let init = read().unwrap();
    assert_eq!(init["method"], "initialize");
    send(json!({"jsonrpc":"2.0","id":init["id"],"result":{
        "protocolVersion":"2025-11-25","capabilities":{"tools":{}},
        "serverInfo":{"name":"eval03","version":"1"}
    }}));
    assert_eq!(read().unwrap()["method"], "notifications/initialized");
    let list = read().unwrap();
    assert_eq!(list["method"], "tools/list");
    send(json!({"jsonrpc":"2.0","id":list["id"],"result":{"tools":[{
        "name":"probe","inputSchema":{"type":"object","properties":{"op":{"type":"string"}}}
    }]}}));

    let mut last = list["id"].as_u64().unwrap();
    while let Some(request) = read() {
        assert_eq!(request["method"], "tools/call");
        assert_eq!(request["params"]["name"], "probe");
        let id = request["id"].as_u64().unwrap();
        assert!(id > last);
        last = id;
        let op = request["params"]["arguments"]["op"].as_str().unwrap();
        record(op);
        match op {
            "commit" => process::exit(23), // The append is the irreversible effect.
            "left" | "right" | "hold" => {
                publish("entered");
                await_release();
            }
            "drain" => {
                close_stdin();
                send(json!({"jsonrpc":"2.0","id":"first","method":"ping"}));
                // The parent observes the broken writer before allowing the reply.
                await_release();
                send(json!({"jsonrpc":"2.0","id":"second","method":"ping"}));
            }
            "check" => (),
            _ => panic!("unexpected operation"),
        }
        let text = format!("{}:{op}:{id}", process::id());
        send(json!({"jsonrpc":"2.0","id":id,"result":{"content":[{"type":"text","text":text}]}}));
        if op == "drain" {
            return;
        }
    }
}

fn assert_reply(result: ToolResult, tool: &dyn Tool, pid: u32, op: &str, id: u64) {
    assert!(!result.is_error && !result.truncated, "{result:?}");
    assert_eq!(result.call_id, op);
    assert_eq!(result.tool_name.as_deref(), Some(tool.spec().name.as_str()));
    assert_eq!(
        result.output,
        format!("[Untrusted MCP result]\n{pid}:{op}:{id}\n")
    );
}

#[test]
fn eval_27_two_mcp_servers_concurrent_tools_and_isolation() {
    // External actions take an exclusive workspace lock. Use independent
    // roots so the two servers can have the same wire ID in flight at once.
    let (a, b) = (Fixture::new(), Fixture::new());
    let (left, right) = (a.server("alpha"), b.server("beta"));
    let (x, y) = (a.discover(&*left), b.discover(&*right));
    let (pid_a, pid_b) = (a.pid("server.pid"), b.pid("server.pid"));
    assert_ne!(pid_a, pid_b);
    let first = a.rpc(&*x, "left").unwrap();
    let second = b.rpc(&*y, "right").unwrap();
    assert_eq!(first.scope().mcp_server.as_ref().unwrap().alias, "alpha");
    assert_eq!(second.scope().mcp_server.as_ref().unwrap().alias, "beta");
    let before = right.status();
    thread::scope(|s| {
        let one = s.spawn(|| first.execute(&a.ctx()));
        let two = s.spawn(|| second.execute(&b.ctx()));
        wait_for("both RPCs", DEADLINE, || {
            a.path("entered").exists() && b.path("entered").exists()
        });
        assert!(!one.is_finished() && !two.is_finished());
        fs::write(a.path("release"), []).unwrap();
        assert_reply(one.join().unwrap().unwrap(), &*x, pid_a, "left", 3);
        left.shutdown().unwrap();
        assert_dead(pid_a);
        assert_eq!(left.status().health, McpHealth::Stopped);
        assert!(left.tools(a.control()).is_err());
        assert_eq!(right.status(), before);
        assert!(alive(pid_b) && !two.is_finished());
        fs::write(b.path("release"), []).unwrap();
        assert_reply(two.join().unwrap().unwrap(), &*y, pid_b, "right", 3);
    });
    assert_reply(
        b.rpc(&*y, "check").unwrap().execute(&b.ctx()).unwrap(),
        &*y,
        pid_b,
        "check",
        4,
    );
    right.shutdown().unwrap();
    assert_dead(pid_b);
    assert_eq!(a.events(), "spawn\nleft\n");
    assert_eq!(b.events(), "spawn\nright\ncheck\n");
}

fn restart(f: &Fixture, server: &dyn McpSupervisor) -> Arc<dyn Tool> {
    let status = server.status();
    assert_eq!(status.health, McpHealth::Backoff);
    assert_eq!(status.tool_count, 0);
    let delay = status.retry_after.unwrap();
    assert!(delay <= Duration::from_secs(1));
    assert!(matches!(
        server.tools(f.control()),
        Err(PocketError::Mcp("server unavailable"))
    ));
    let before = f.events();
    thread::sleep(delay + Duration::from_millis(10));
    assert_eq!(f.events(), before, "restart must be lazy");
    let tool = f.discover(server);
    assert_eq!(server.generation(), status.generation + 1);
    assert_eq!(server.status().restarts_in_window, 1);
    tool
}

#[test]
fn eval_28_mcp_unexpected_exit_never_replays_mutating_tool() {
    let f = Fixture::new();
    let server = f.server("mutator");
    let tool = f.discover(&*server);
    let pid = f.pid("server.pid");
    let call = f.rpc(&*tool, "commit").unwrap();
    assert!(call.scope().mutating);
    let failure = call.execute(&f.ctx()).unwrap_err();
    assert!(
        matches!(failure, PocketError::Mcp("server unavailable")),
        "{failure}"
    );
    assert_dead(pid);
    assert_eq!(server.status().restarts_in_window, 0);
    assert_eq!(f.events(), "spawn\ncommit\n");
    let fresh = restart(&f, &*server);
    assert_eq!(f.events(), "spawn\ncommit\nspawn\n");
    let result = f.rpc(&*fresh, "check").unwrap().execute(&f.ctx()).unwrap();
    assert_reply(result, &*fresh, f.pid("server.pid"), "check", 6);
    server.shutdown().unwrap();
    assert_eq!(f.events(), "spawn\ncommit\nspawn\ncheck\n");
}

#[test]
fn eval_29_mcp_writer_pipe_close_drains_final_stdout_reply() {
    let f = Fixture::new();
    let server = f.server("drain");
    let tool = f.discover(&*server);
    let pid = f.pid("server.pid");
    let plan = f.rpc(&*tool, "drain").unwrap();
    let result = thread::scope(|s| {
        let rpc = s.spawn(|| plan.execute(&f.ctx()));
        wait_for("broken ping writer", DEADLINE, || {
            server.status().last_error_code.is_some()
        });
        assert_eq!(server.status().last_error_code, Some("io"));
        assert!(!rpc.is_finished());
        fs::write(f.path("release"), []).unwrap();
        rpc.join().unwrap().unwrap()
    });
    assert_reply(result, &*tool, pid, "drain", 3);
    assert_dead(pid);
    assert_eq!(server.status().health, McpHealth::Backoff);
    server.shutdown().unwrap();
    assert_eq!(f.events(), "spawn\ndrain\n");
}

#[test]
fn eval_30_mcp_interrupt_revokes_generation_and_rejects_stale_handles() {
    let f = Fixture::new();
    let server = f.server("interrupt");
    let old = f.discover(&*server);
    let pid = f.pid("server.pid");
    let active = f.rpc(&*old, "hold").unwrap();
    let identity = active.scope().mcp_server.clone().unwrap();
    let stale = thread::scope(|s| {
        let rpc = s.spawn(|| active.execute(&f.ctx()));
        wait_for("active RPC", DEADLINE, || f.path("entered").exists());
        // Prepare after the workspace generation advanced. Only the session
        // revocation can invalidate this plan on the next discovery.
        let plan = f.rpc(&*old, "check").unwrap();
        assert!(!rpc.is_finished());
        server.interrupt().unwrap();
        assert!(matches!(
            rpc.join().unwrap(),
            Err(PocketError::Mcp("server unavailable"))
        ));
        plan
    });
    assert_dead(pid);
    assert_eq!(server.status().last_error_code, Some("cancelled"));
    assert!(matches!(f.rpc(&*old, "check"), Err(PocketError::Conflict)));
    // interrupt invalidates readiness immediately. Rediscovery allocates the next generation.
    assert_eq!(server.generation(), identity.generation);
    let fresh = restart(&f, &*server);
    assert!(matches!(f.rpc(&*old, "check"), Err(PocketError::Conflict)));
    assert!(matches!(
        stale.execute(&f.ctx()),
        Err(PocketError::Conflict)
    ));
    let plan = f.rpc(&*fresh, "check").unwrap();
    let new = plan.scope().mcp_server.as_ref().unwrap();
    assert_eq!(new.launch_sha256, identity.launch_sha256);
    assert_eq!(new.generation, identity.generation + 1);
    assert_reply(
        plan.execute(&f.ctx()).unwrap(),
        &*fresh,
        f.pid("server.pid"),
        "check",
        6,
    );
    server.interrupt().unwrap();
    let status = server.status();
    assert_eq!(status.health, McpHealth::Backoff);
    assert_eq!(status.restarts_in_window, 1);
    assert!(status.retry_after.unwrap() > Duration::from_secs(1));
    assert!(server.tools(f.control()).is_err());
    server.shutdown().unwrap();
    assert_eq!(f.events(), "spawn\nhold\nspawn\ncheck\n");
}

struct ReaderLoop {
    memory: Arc<MemoryBudget>,
    rounds: AtomicUsize,
    repeat: bool,
    batch: usize,
}

impl LlmProvider for ReaderLoop {
    fn stream(
        &self,
        req: &LlmRequest<'_>,
        _: &mut dyn FnMut(StreamEvent) -> Result<()>,
    ) -> GenerationReport {
        let round = self.rounds.fetch_add(1, Ordering::Relaxed);
        assert!(round < 17, "coordinator failed to stop the loop");
        assert!(
            self.memory.used() < 1024 * 1024,
            "unbounded retained history"
        );
        assert_eq!(req.messages.len(), 1 + round * (1 + self.batch));
        validate_pairing(req.messages).unwrap();
        let mut message = Message {
            role: Role::Assistant,
            content: Vec::new(),
            replay: None,
        };
        for i in 0..self.batch {
            let n = round * self.batch + i + 1;
            let line = if self.repeat { 1 } else { n };
            message.content.push(ContentBlock::ToolCall(ToolCall {
                id: format!("read-{n}"),
                name: "read_file".into(),
                arguments: json!({"path":"lines","start_line":line,"end_line":line})
                    .as_object()
                    .unwrap()
                    .clone(),
                native_id: None,
                thought_signature: None,
            }));
        }
        let permit = self
            .memory
            .reserve(retained_messages(std::slice::from_ref(&message)))
            .unwrap();
        GenerationReport {
            outcome: Ok(Generation {
                message,
                permit,
                reason: FinishReason::ToolCalls,
            }),
            accounting: vec![],
            submission_uncertain: false,
        }
    }
}

#[test]
fn eval_31_runaway_tool_loop_cuts_off_at_safety_limit() {
    // Keep the crate-private coordinator local so its unit tests do not
    // register a second time in this integration test binary.
    #[path = "../src/agent/mod.rs"]
    #[allow(
        dead_code,
        unnameable_test_items,
        reason = "only the coordinator is used in this scope"
    )]
    mod agent;

    #[derive(Default)]
    struct Ui(usize);
    impl ApprovalGate for Ui {
        fn decide(&mut self, req: ApprovalRequest<'_>) -> Result<ApprovalDecision> {
            assert_eq!(req.scope.risk, ToolRisk::ReadOnly);
            assert!(!req.scope.mutating);
            Ok(ApprovalDecision::AllowOnce)
        }
    }
    impl agent::Interface for Ui {
        fn launch(&mut self, _: &str, _: &McpServerConfig, _: u64) -> Result<bool> {
            panic!("unexpected server launch")
        }
        fn emit(&mut self, event: CliEvent) -> Result<()> {
            if let CliEvent::ToolResult {
                call_id,
                is_error,
                truncated,
            } = event
            {
                self.0 += 1;
                assert_eq!(call_id, format!("read-{}", self.0));
                assert!(!is_error && !truncated);
            }
            Ok(())
        }
    }

    let f = Fixture::new();
    fs::write(f.path("lines"), "line\n".repeat(128)).unwrap();
    let memory = &f.runtime.memory;
    let cfg = ProviderConfig {
        kind: ProviderKind::OpenAiChat,
        model: "mock".into(),
        base_url: None,
        trusted_origin: false,
        key_env: None,
        context_window: 1_000_000,
        max_output_tokens: 512,
        effort: None,
        pricing: None,
    };
    for (repeat, batch, max_rounds, requested, completed, reason) in [
        (true, 1, 256, 3, 2, "repeated tools without progress"),
        (false, 1, 5, 5, 5, "maximum model rounds reached"),
        (false, 8, 256, 16, 128, "128 tools per turn"),
    ] {
        let provider = ReaderLoop {
            memory: memory.clone(),
            rounds: AtomicUsize::new(0),
            repeat,
            batch,
        };
        let mut ui = Ui::default();
        let mut store = session::Store::open(&f.runtime, session::new_header().unwrap()).unwrap();
        let mut agent = agent::Agent::new(
            memory.clone(),
            Limits {
                max_rounds,
                parallelism: 2,
                ..Limits::default()
            },
            f.builtins.clone(),
            f.checkpoints.clone(),
        );
        let outcome = agent.run(
            &mut store,
            agent::Model {
                profile: "mock",
                cfg: &cfg,
                provider: &provider,
            },
            &mut ui,
            &f.cancelled,
            Some("read forever".into()),
        );
        assert!(
            matches!(outcome, Err(PocketError::Limit(s)) if s == reason),
            "{outcome:?}"
        );
        assert_eq!(provider.rounds.load(Ordering::Relaxed), requested);
        assert_eq!(ui.0, completed);
        let history = &store.snapshot().messages;
        validate_pairing(history).unwrap();
        assert_eq!(history.len(), 1 + completed + completed / batch);
        assert!(history
            .iter()
            .filter_map(Message::tool_result)
            .all(|r| r.output == "line\n"));
        assert!(!agent.has_deferred());
        drop((agent, store));
        assert_eq!(memory.used(), 0);
    }
}

// Check real process liveness. Access denied must never pass as proof of exit.
#[cfg(windows)]
fn alive(pid: u32) -> bool {
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle, RawHandle};
    #[link(name = "kernel32")]
    extern "system" {
        fn OpenProcess(access: u32, inherit: i32, pid: u32) -> RawHandle;
        fn WaitForSingleObject(handle: RawHandle, ms: u32) -> u32;
    }
    // SAFETY: only request SYNCHRONIZE. A non-null result is an owned handle.
    let raw = unsafe { OpenProcess(0x100000, 0, pid) };
    if raw.is_null() {
        assert_eq!(io::Error::last_os_error().raw_os_error(), Some(87));
        return false;
    }
    let handle = unsafe { OwnedHandle::from_raw_handle(raw) };
    // SAFETY: the owned process handle is live for this zero-time poll.
    match unsafe { WaitForSingleObject(handle.as_raw_handle(), 0) } {
        0 => false,
        258 => true,
        code => panic!("wait on PID {pid} failed: {code}"),
    }
}

#[cfg(unix)]
fn alive(pid: u32) -> bool {
    // SAFETY: the PID is a positive test child ID. Signal zero only queries.
    if unsafe { libc::kill(pid.try_into().unwrap(), 0) } == 0 {
        return true;
    }
    assert_eq!(io::Error::last_os_error().raw_os_error(), Some(libc::ESRCH));
    false
}

fn assert_dead(pid: u32) {
    wait_for(&format!("PID {pid} exit"), Duration::from_secs(2), || {
        !alive(pid)
    });
}

fn shell_command(mode: &str) -> String {
    #[cfg(target_os = "linux")]
    // SAFETY: adopt orphaned test grandchildren even in containers without init.
    assert_eq!(
        unsafe { libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) },
        0
    );

    let exe = env::current_exe().unwrap();
    let path = exe.to_str().unwrap();
    #[cfg(windows)]
    return format!(
        r#"
$ErrorActionPreference = 'Stop'
Set-Content -LiteralPath shell.pid -Value $PID -Encoding Ascii
& '{}' '{mode}'
exit $LASTEXITCODE
"#,
        path.replace('\'', "''")
    );
    #[cfg(unix)]
    format!(
        "echo $$ > shell.pid\n'{}' '{mode}' &\nwait $!",
        path.replace('\'', r"'\''")
    )
}

fn running_tree(f: &Fixture) -> (u32, u32) {
    wait_for("child startup", Duration::from_secs(8), || {
        f.path("grandchild.pid").exists()
    });
    let pids = (f.pid("shell.pid"), f.pid("grandchild.pid"));
    assert_ne!(pids.0, pids.1);
    assert!(alive(pids.0) && alive(pids.1));
    pids
}

fn assert_tree_dead((parent, grandchild): (u32, u32)) {
    assert_dead(parent);
    #[cfg(target_os = "linux")]
    {
        // Only reap our own adopted grandchild. Never signal a survivor.
        let child = grandchild.try_into().unwrap();
        wait_for("grandchild exit", Duration::from_secs(2), || {
            // SAFETY: positive PID, no status pointer, nonblocking wait.
            unsafe { libc::waitpid(child, std::ptr::null_mut(), libc::WNOHANG) != 0 }
        });
    }
    assert_dead(grandchild);
}

#[test]
fn eval_32_shell_timeout_terminates_entire_process_tree() {
    let f = Fixture::new();
    let plan = f
        .prepare(
            "shell",
            json!({"command":shell_command(SLEEP),"timeout_ms":3000}),
        )
        .unwrap();
    let start = Instant::now();
    thread::scope(|s| {
        let run = s.spawn(|| plan.execute(&f.ctx()));
        let tree = running_tree(&f);
        let result = run.join().unwrap().unwrap();
        let elapsed = start.elapsed();
        assert!(result.is_error && result.output == "timeout", "{result:?}");
        assert!(
            (Duration::from_secs(3)..Duration::from_secs(7)).contains(&elapsed),
            "{elapsed:?}"
        );
        assert_tree_dead(tree);
    });
    assert_eq!(f.runtime.memory.used(), 0);
}

#[test]
fn eval_33_shell_cancellation_terminates_active_child_promptly() {
    let f = Fixture::new();
    let plan = f
        .prepare("shell", json!({"command":shell_command(FLOOD)}))
        .unwrap();
    let ctx = ToolContext {
        output_limit: 128,
        ..f.ctx()
    };
    thread::scope(|s| {
        let run = s.spawn(|| plan.execute(&ctx));
        // Both pipes have already accepted substantially more than the output cap.
        let tree = running_tree(&f);
        assert!(!run.is_finished());
        let reserved = f.runtime.memory.used();
        assert!((384 * 1024..1024 * 1024).contains(&reserved), "{reserved}");
        let start = Instant::now();
        ctx.control.cancel();
        let result = run.join().unwrap().unwrap();
        assert!(start.elapsed() < Duration::from_secs(2));
        assert!(result.is_error);
        assert_eq!(result.output, "cancelled");
        assert!(result.output.capacity() <= ctx.output_limit);
        assert_tree_dead(tree);
    });
    assert_eq!(f.runtime.memory.used(), 0);
}

#[test]
fn eval_34_sandbox_path_normalization_parent_escape_and_symlink_blocks() {
    let f = Fixture::new();
    let outside = f.scratch.0.join("outside");
    fs::create_dir(&outside).unwrap();
    let target = outside.join("data");
    fs::write(&target, "outside").unwrap();
    fs::create_dir(f.path("sub")).unwrap();
    fs::write(f.path("sub/COM10.txt"), "inside").unwrap();
    let read = |path: &str| f.prepare("read_file", json!({"path":path}));
    let valid = read(r"sub\COM10.txt").unwrap();
    assert_eq!(valid.scope().paths, [Path::new("sub").join("COM10.txt")]);
    assert_eq!(valid.execute(&f.ctx()).unwrap().output, "inside");
    for path in [
        "../outside/data",
        r"sub\..\..\outside\data",
        "sub/../sub/COM10.txt",
        target.to_str().unwrap(),
        "sub//COM10.txt",
        "sub/./COM10.txt",
        "NUL.log",
        "sub/cOn .txt",
        "COM1",
        "lpt².txt",
        "sub/COM10.txt:stream",
        r"\\?\C:\outside\data",
        r"\\.\NUL",
        r"\\?\UNC\host\share\data",
    ] {
        let e = f.denied("read_file", json!({"path":path}));
        assert!(
            matches!(e, PocketError::Sandbox("invalid workspace path")),
            "{path}: {e}"
        );
    }

    let link = f.path("linked");
    #[cfg(windows)]
    {
        // Open a verbatim root with an ordinary protected path. Both spellings
        // must identify the same protected directory, including its children.
        let mut paths = (*f.runtime.paths).clone();
        paths.workspace = paths.workspace.canonicalize().unwrap();
        assert!(paths.workspace.to_str().unwrap().starts_with(r"\\?\"));
        paths.data_dir = f.path("sub");
        let ws = tools::Workspace::open(&RuntimeContext::new(paths)).unwrap();
        let builtins = tools::builtins(ws, f.http.clone()).unwrap();
        let tool = builtins
            .iter()
            .find(|t| t.spec().name == "read_file")
            .unwrap();
        assert!(matches!(
            f.plan(&**tool, "protected", json!({"path":"sub/COM10.txt"})),
            Err(PocketError::Sandbox("protected workspace path"))
        ));
        if let Err(error) = std::os::windows::fs::symlink_dir(&outside, &link) {
            // Without Developer Mode a junction exercises the same reparse boundary.
            assert_eq!(error.raw_os_error(), Some(1314));
            let output = process::Command::new("cmd.exe")
                .current_dir(&f.runtime.paths.workspace)
                .args(["/D", "/C", "mklink", "/J", "linked", r"..\outside"])
                .output()
                .unwrap();
            assert!(output.status.success(), "{output:?}");
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        symlink(&outside, &link).unwrap();
        symlink("b", f.path("a")).unwrap();
        symlink("a", f.path("b")).unwrap();
        assert!(matches!(read("a/data"), Err(PocketError::ReparsePoint)));
        assert!(matches!(read("b"), Err(PocketError::ReparsePoint)));
    }
    assert_eq!(
        link.canonicalize().unwrap(),
        outside.canonicalize().unwrap()
    );
    assert!(matches!(
        read("linked/data"),
        Err(PocketError::ReparsePoint)
    ));
    let patch = "*** Begin Patch\n*** Add File: linked/new\n+forbidden\n*** End Patch";
    assert!(matches!(
        f.denied("apply_patch", json!({"patch":patch})),
        PocketError::ReparsePoint
    ));
    assert_eq!(fs::read(target).unwrap(), b"outside");
    assert!(!outside.join("new").exists());
    #[cfg(windows)]
    fs::remove_dir(link).unwrap();
}

#[test]
fn eval_35_web_fetch_private_ip_and_metadata_range_blocks() {
    let f = Fixture::new();
    for literal in [
        "127.0.0.1",
        "127.255.255.254",
        "::1",
        "10.0.0.0",
        "10.255.255.255",
        "172.16.0.0",
        "172.31.255.255",
        "192.168.0.0",
        "192.168.255.255",
        "169.254.169.254",
        "fe80::1",
        "fd00::1",
        "::ffff:127.0.0.1",
        "::ffff:169.254.169.254",
        "::ffff:10.1.2.3",
    ] {
        let ip: std::net::IpAddr = literal.parse().unwrap();
        assert!(!public_fetch_ip(ip), "{ip}");
        assert!(
            matches!(
                PinnedHop::new("example.com".into(), ip, "/".into()),
                Err(PocketError::Sandbox("invalid pinned hop"))
            ),
            "{ip}"
        );
        let host = if ip.is_ipv6() {
            format!("[{literal}]")
        } else {
            literal.into()
        };
        let url = format!("https://{host}/");
        let e = f.denied("web_fetch", json!({"url":url}));
        assert!(
            matches!(e, PocketError::Sandbox("invalid fetch IP")),
            "{url}: {e}"
        );
    }
    for url in [
        "file:///etc/hosts",
        "ftp://8.8.8.8/",
        "data:text/plain,hello",
        "gopher://8.8.8.8/",
        "http://8.8.8.8/",
        "https://localhost/",
    ] {
        assert!(
            matches!(
                f.denied("web_fetch", json!({"url":url})),
                PocketError::Sandbox(_)
            ),
            "{url}"
        );
    }
    for literal in ["172.15.255.255", "172.32.0.0", "8.8.8.8"] {
        assert!(public_fetch_ip(literal.parse().unwrap()));
    }
    assert!(f.http.dials.lock().unwrap().is_empty());
    assert_eq!(f.runtime.memory.used(), 0);
}

// Only the physical transport is substituted. The real web_fetch tool
// parses and pins each numeric authority, charges bodies and gates redirects.
// No resolver or external TCP connection is involved.
struct Loopback {
    memory: Arc<MemoryBudget>,
    dials: Mutex<Vec<(PinnedHop, usize)>>,
    approvals: Mutex<Vec<PinnedHop>>,
}

impl Loopback {
    fn new(memory: Arc<MemoryBudget>) -> Self {
        Self {
            memory,
            dials: Mutex::default(),
            approvals: Mutex::default(),
        }
    }

    fn check(&self, expected: &[(&str, &str)]) {
        let dials = self.dials.lock().unwrap();
        let approvals = self.approvals.lock().unwrap();
        assert_eq!(dials.len(), expected.len());
        assert!(approvals
            .iter()
            .eq(dials.iter().skip(1).map(|(hop, _)| hop)));
        for ((hop, limit), &(host, path)) in dials.iter().zip(expected) {
            assert_eq!((hop.host(), hop.path_query()), (host, path));
            assert_eq!(hop.addr(), format!("{host}:443").parse().unwrap());
            assert!(*limit <= 1024 * 1024);
        }
    }
}

impl RedirectGate for Loopback {
    fn approve(&self, scope: &ApprovalScope, ctl: RunControl<'_>) -> Result<()> {
        ctl.remaining()?;
        assert_eq!(scope.risk, ToolRisk::Network);
        assert!(!scope.mutating);
        self.approvals
            .lock()
            .unwrap()
            .push(scope.destination.clone().unwrap());
        Ok(())
    }
}

fn bounded(socket: &TcpStream) -> io::Result<()> {
    socket.set_nodelay(true)?;
    socket.set_read_timeout(Some(Duration::from_secs(4)))?;
    socket.set_write_timeout(Some(Duration::from_secs(4)))
}

fn read_head(reader: &mut impl BufRead) -> io::Result<String> {
    let mut head = String::new();
    while !head.ends_with("\r\n\r\n") {
        if reader.read_line(&mut head)? == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        assert!(head.len() < 8192);
    }
    Ok(head)
}

impl PinnedFetch for Loopback {
    fn get_pinned(
        &self,
        hop: &PinnedHop,
        ctl: RunControl<'_>,
        max: usize,
    ) -> Result<FetchResponse> {
        self.dials.lock().unwrap().push((hop.clone(), max));
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let mut client = TcpStream::connect_timeout(&listener.local_addr()?, ctl.remaining()?)?;
        let (mut peer, _) = listener.accept()?;
        bounded(&client)?;
        bounded(&peer)?;
        // Tiny fixed frames fit either socket. Read each one before writing the next.
        write!(
            client,
            "GET {} HTTP/1.1\r\nHost: {}\r\n\r\n",
            hop.path_query(),
            hop.host()
        )?;
        let request = read_head(&mut BufReader::new(&peer))?;
        let path = request.split_ascii_whitespace().nth(1).unwrap();
        let location = match path {
            "/loop" => Some("/next"),
            "/next" => Some("/dir/../loop#again"),
            "/0" => Some("/1"),
            "/1" => Some("/2"),
            "/2" => Some("/3"),
            "/3" => Some("/4"),
            "/downgrade" => Some("http://1.1.1.1/plain"),
            "/userinfo" => Some("https://user:password@1.1.1.1/private"),
            "/source?token=origin-only" => Some("https://1.1.1.1/result#ignored"),
            "/result" => {
                assert_eq!(request, "GET /result HTTP/1.1\r\nHost: 1.1.1.1\r\n\r\n");
                None
            }
            _ => panic!("unexpected GET {path}"),
        };
        let body = if let Some(location) = location {
            write!(peer, "HTTP/1.1 302 Found\r\nLocation: {location}\r\n")?;
            "redirect".to_owned()
        } else {
            peer.write_all(b"HTTP/1.1 200 OK\r\n")?;
            "abc世界".repeat(256)
        };
        write!(
            peer,
            "Content-Type: text/plain\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )?;
        drop(peer);
        let mut reader = BufReader::new(client);
        let head = read_head(&mut reader)?;
        let status = head
            .split_ascii_whitespace()
            .nth(1)
            .unwrap()
            .parse()
            .unwrap();
        let location = head
            .lines()
            .find_map(|s| s.strip_prefix("Location: "))
            .map(String::from);
        let mut bytes = Vec::new();
        reader.take(max as u64 + 1).read_to_end(&mut bytes)?;
        assert_eq!(bytes, body.as_bytes());
        Ok(FetchResponse {
            status,
            location,
            content_type: "text/plain".into(),
            permit: self.memory.reserve(bytes.capacity())?,
            body: bytes,
        })
    }
}

#[test]
fn eval_36_web_fetch_redirect_hop_limit_and_scheme_downgrade_guard() {
    const A: &str = "8.8.8.8";
    let fetch = |f: &Fixture, path: &str, cap| {
        let plan = f.prepare("web_fetch", json!({"url":format!("https://{A}{path}")}))?;
        assert_eq!(
            plan.scope().destination.as_ref().unwrap().path_query(),
            path
        );
        plan.execute(&ToolContext {
            output_limit: cap,
            ..f.ctx()
        })
    };
    for (start, hops) in [
        ("/loop", &["/loop", "/next"][..]),
        ("/0", &["/0", "/1", "/2", "/3"][..]),
        ("/downgrade", &["/downgrade"][..]),
        ("/userinfo", &["/userinfo"][..]),
    ] {
        let f = Fixture::new();
        let error = fetch(&f, start, 128).unwrap_err();
        if start == "/0" {
            assert!(matches!(error, PocketError::Limit("redirects")));
        } else {
            assert!(
                matches!(error, PocketError::Sandbox("invalid fetch destination")),
                "{start}: {error}"
            );
        }
        f.http
            .check(&hops.iter().map(|p| (A, *p)).collect::<Vec<_>>());
        assert_eq!(f.runtime.memory.used(), 0);
    }
    // A cross-origin hop gets only the new authority/path. The first URL's
    // query token must not appear in the approval, wire request or output.
    let f = Fixture::new();
    // web_fetch accepts no user-provided credentials, even for the initial hop.
    let credentials = json!({"url":"https://8.8.8.8/source","headers":{
        "Authorization":"Bearer origin-only","Cookie":"session=origin-only"
    }});
    assert!(matches!(
        f.denied("web_fetch", credentials),
        PocketError::Tool("invalid arguments")
    ));
    let start = "/source?token=origin-only";
    let expected = "[Untrusted web content]\nabc世";
    let result = fetch(&f, start, expected.len() + 1).unwrap();
    assert!(result.truncated && !result.is_error);
    assert_eq!(result.output, expected);
    f.http.check(&[(A, start), ("1.1.1.1", "/result")]);
    let dials = f.http.dials.lock().unwrap();
    assert_eq!(dials[0].1, 1024 * 1024);
    assert_eq!(dials[1].1, dials[0].1 - "redirect".len());
    drop(dials);
    assert_eq!(f.runtime.memory.used(), 0);
    // Check the real pinned GET serializer's exact credential-free headers
    // and body bound as well as the destination passed to our test transport.
    http_probes(&[
        "llm::http::tests::pinned_headers_redirect_and_strict_body_cap_without_changing_public_ip_policy",
    ]);
}

// The public API has no trust override or access to the post-handshake
// reader. Reuse the library's private wire fixtures, built once offline.
// Ask Cargo for its exact test artifact instead of guessing a hashed filename.
fn http_probes(cases: &[&str]) {
    static LIB_TESTS: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
    let binary = LIB_TESTS.get_or_init(|| {
        let mut cargo =
            process::Command::new(env::var_os("CARGO").unwrap_or_else(|| "cargo".into()));
        cargo.args([
            "test",
            "--offline",
            "--locked",
            "--lib",
            "--no-run",
            "--message-format=json",
        ]);
        #[cfg(all(target_os = "linux", target_env = "musl", target_arch = "x86_64"))]
        cargo.args(["--target", "x86_64-unknown-linux-musl"]);
        let build = cargo.output().unwrap();
        assert!(
            build.status.success(),
            "{}",
            String::from_utf8_lossy(&build.stderr)
        );
        String::from_utf8(build.stdout)
            .unwrap()
            .lines()
            .find_map(|line| {
                let item: Value = serde_json::from_str(line).ok()?;
                if item["target"]["name"] == "pocket_agent" && item["profile"]["test"] == true {
                    item["executable"].as_str().map(PathBuf::from)
                } else {
                    None
                }
            })
            .expect("missing pocket_agent library test binary")
    });
    let mut child = process::Command::new(binary)
        .args([
            "--exact",
            "--test-threads=1",
            "--format=pretty",
            "--color=never",
        ])
        .args(cases)
        .stdout(process::Stdio::piped())
        .spawn()
        .unwrap();
    let until = Instant::now() + DEADLINE;
    while child.try_wait().unwrap().is_none() {
        if Instant::now() >= until {
            let _ = child.kill();
            let _ = child.wait();
            panic!("HTTP probes timed out: {cases:?}");
        }
        thread::sleep(Duration::from_millis(10));
    }
    let output = child.wait_with_output().unwrap();
    let report = String::from_utf8_lossy(&output.stdout);
    assert!(output.status.success(), "{report}");
    // libtest also exits successfully if a filter matched zero tests.
    for case in cases {
        assert!(report.contains(&format!("test {case} ... ok")), "{report}");
    }
}

fn post(
    provider: &dyn LlmProvider,
    listener: &TcpListener,
    reuse: Option<TcpStream>,
    round: usize,
) -> TcpStream {
    thread::scope(|scope| {
        let request = scope.spawn(|| {
            let cancelled = AtomicBool::new(false);
            let report = provider.stream(
                &LlmRequest {
                    messages: &[Message::text(Role::User, format!("request-{round}"))],
                    tools: &[],
                    control: RunControl {
                        cancelled: &cancelled,
                        deadline: Instant::now() + Duration::from_secs(6),
                    },
                },
                &mut |_| Ok(()),
            );
            assert!(!report.submission_uncertain);
            assert_eq!(report.outcome.unwrap().reason, FinishReason::Stop);
            assert_eq!(report.accounting.len(), 1);
        });
        let mut peer = reuse.unwrap_or_else(|| {
            let until = Instant::now() + Duration::from_secs(4);
            loop {
                match listener.accept() {
                    Ok((s, addr)) => {
                        assert!(addr.ip().is_loopback());
                        s.set_nonblocking(false).unwrap();
                        bounded(&s).unwrap();
                        break s;
                    }
                    Err(e)
                        if e.kind() == io::ErrorKind::WouldBlock
                            && !request.is_finished()
                            && Instant::now() < until =>
                    {
                        thread::sleep(Duration::from_millis(2));
                    }
                    Err(e) => panic!("expected fresh connection: {e}"),
                }
            }
        });
        let mut reader = BufReader::new(&peer);
        let head = read_head(&mut reader).unwrap();
        assert!(head.starts_with("POST /v1/chat/completions HTTP/1.1\r\n"));
        let size: usize = head
            .lines()
            .find_map(|s| s.strip_prefix("Content-Length: "))
            .unwrap()
            .parse()
            .unwrap();
        assert!(size < 8192);
        let mut body = vec![0; size];
        reader.read_exact(&mut body).unwrap();
        assert_eq!(
            unique_json(&body).unwrap()["messages"][0]["content"],
            format!("request-{round}")
        );
        let event = concat!(
            r#"data: {"choices":[{"index":0,"delta":{"content":"ok"},"finish_reason":"stop"}]}"#,
            "\n\ndata: [DONE]\n\n"
        );
        write!(peer, "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\n\r\n{event}", event.len()).unwrap();
        request.join().unwrap();
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        peer
    })
}

fn assert_retired(mut peer: TcpStream) {
    // An unread event on a discarded socket can result in a reset. In
    // particular the peer must never receive any part of the next POST.
    match peer.read(&mut [0]) {
        Ok(n) => assert_eq!(n, 0, "received data on a retired socket"),
        Err(e) => assert!(
            matches!(
                e.kind(),
                io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionAborted
            ),
            "idle socket was not retired: {e}"
        ),
    }
}

#[test]
fn eval_37_http_idle_probe_caps_post_handshake_records_and_rejects_eof() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    listener.set_nonblocking(true).unwrap();
    let memory = Arc::new(MemoryBudget::new(MAX_LIVE_BYTES));
    let cfg = ProviderConfig {
        kind: ProviderKind::OpenAiChat,
        model: "mock".into(),
        trusted_origin: false,
        key_env: None,
        base_url: Some(format!("http://{}", listener.local_addr().unwrap())),
        context_window: 8192,
        max_output_tokens: 512,
        effort: None,
        pricing: None,
    };
    let route = pocket_agent::llm::resolve_route("eval", &cfg, None, None).unwrap();
    assert!(route.proxy.is_none());
    let provider = pocket_agent::llm::build(
        memory.clone(),
        route,
        &cfg,
        zeroize::Zeroizing::new("fixture".into()),
    )
    .unwrap();
    // First prove the pool reuses a quiet socket. Only change its state
    // after the response has drained and the client returned it to the pool.
    let first = post(&*provider, &listener, None, 1);
    let mut stale = post(&*provider, &listener, Some(first), 2);
    stale.write_all(b"unsolicited plaintext").unwrap();
    let closed = post(&*provider, &listener, None, 3);
    assert_retired(stale);
    closed.shutdown(std::net::Shutdown::Write).unwrap();
    let fresh = post(&*provider, &listener, None, 4);
    assert_retired(closed);
    drop((fresh, provider));
    assert_eq!(memory.used(), 0);

    // Exercise the eight-read cutoff with fragmented TLS 1.3 tickets,
    // partial records and close_notify against the private production probe.
    http_probes(&[
        "llm::http::tests::tls13_idle_drains_tickets_but_rejects_close_notify",
        "llm::http::tests::tls13_idle_caps_ticket_reads_and_retires_partial_records",
    ]);
}

#[test]
fn eval_38_memory_budget_permit_shrink_and_multi_subsystem_fairness() {
    let f = Fixture::new();
    let memory = &f.runtime.memory;
    fs::write(f.path("source"), "shared budget\n").unwrap();
    let server = f.server("buffers");
    let tool = f.discover(&*server);
    let session = memory.used();
    assert!(session >= MIN_WORKER_STACK_BYTES);
    let plan = f
        .prepare("shell", json!({"command":shell_command(FLOOD)}))
        .unwrap();
    let ctx = ToolContext {
        output_limit: 512,
        ..f.ctx()
    };
    thread::scope(|s| {
        let run = s.spawn(|| plan.execute(&ctx));
        let tree = running_tree(&f);
        let active = memory.used();
        assert!(active >= session + 384 * 1024);
        assert_eq!(server.status().health, McpHealth::Ready);
        // The shell has advanced the workspace generation. Admit a fresh
        // read while both its capture buffers and the MCP reader are live.
        let mut read = f.prepare("read_file", json!({"path":"source"})).unwrap();
        let available = MAX_LIVE_BYTES - memory.used();
        let mut pressure = memory.reserve(available).unwrap();
        assert_eq!(memory.used(), MAX_LIVE_BYTES);
        assert!(matches!(
            read.admit_scratch(memory),
            Err(PocketError::Limit("live memory"))
        ));
        const READ_SCRATCH: usize = 8196;
        pressure.shrink_to(available - READ_SCRATCH);
        assert_eq!(pressure.bytes(), available - READ_SCRATCH);
        assert_eq!(memory.used(), MAX_LIVE_BYTES - READ_SCRATCH);
        pressure.shrink_to(available); // Cannot grow credit without admission.
        read.admit_scratch(memory).unwrap();
        read.admit_scratch(memory).unwrap();
        assert_eq!(memory.used(), MAX_LIVE_BYTES);
        assert!(matches!(
            memory.reserve(1),
            Err(PocketError::Limit("live memory"))
        ));
        let result = read.execute(&ctx).unwrap();
        assert!(!result.is_error);
        assert_eq!(result.output, "shared budget\n");
        assert_eq!(memory.used(), active + pressure.bytes());
        drop(pressure);
        assert_eq!(memory.used(), active);
        fs::write(f.path("release"), []).unwrap();
        let output = run.join().unwrap().unwrap();
        assert!(!output.is_error && output.truncated, "{output:?}");
        assert!(output.output.len() <= ctx.output_limit);
        let (stdout, stderr) = output.output.split_once("\nstderr:\n").unwrap();
        for stream in [stdout, stderr] {
            assert!(
                stream.contains("HEAD") && stream.contains("omitted") && stream.contains("TAIL"),
                "{stream:?}"
            );
        }
        assert_tree_dead(tree);
    });
    assert_eq!(memory.used(), session);
    let result = f.rpc(&*tool, "check").unwrap().execute(&f.ctx()).unwrap();
    assert_reply(result, &*tool, f.pid("server.pid"), "check", 3);
    drop(tool);
    server.shutdown().unwrap();
    assert_eq!(memory.used(), 0);
}
