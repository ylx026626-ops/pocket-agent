//! Exercise the public prepare/execute boundary with real local children and
//! a recording transport. No provider, credentials, or HTTP server required.

use pocket_agent::{mcp, tools, types::*};
use serde_json::{json, Value};
use std::collections::VecDeque;
use std::env;
use std::fs;
use std::io::{self, BufRead, Write};
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::process::{self, Command};
use std::sync::{atomic::AtomicBool, Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        let dir = env::temp_dir().join(format!("pocket-t3-{:016x}", getrandom::u64().unwrap()));
        fs::create_dir(&dir).unwrap();
        Self(dir)
    }

    fn fixture(&self) -> Fixture {
        let root = self.0.join("work");
        fs::create_dir(&root).unwrap();
        Fixture::open(&root)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        // Only remove the freshly created direct child of the system temp dir.
        if let (Ok(dir), Ok(base)) = (self.0.canonicalize(), env::temp_dir().canonicalize()) {
            if dir.parent() == Some(&base) && dir.file_name() == self.0.file_name() {
                let _ = fs::remove_dir_all(dir);
            }
        }
    }
}

struct Fixture {
    runtime: RuntimeContext,
    workspace: Arc<tools::Workspace>,
    checkpoints: Arc<dyn CheckpointStore>,
    builtins: Vec<Arc<dyn Tool>>,
    http: Arc<RecordingHttp>,
    cancelled: AtomicBool,
}

impl Fixture {
    fn open(root: &Path) -> Self {
        let runtime = RuntimeContext::new(RuntimePaths {
            workspace: root.into(),
            exe_dir: root.into(),
            data_dir: root.join(".pocket"),
            portable: false,
            storage: StorageMode::Ephemeral,
        });
        let workspace = tools::Workspace::open(&runtime).unwrap();
        let http = Arc::new(RecordingHttp::default());
        Self {
            runtime,
            checkpoints: tools::checkpoints(workspace.clone()).unwrap(),
            builtins: tools::builtins(workspace.clone(), http.clone()).unwrap(),
            workspace,
            http,
            cancelled: AtomicBool::new(false),
        }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.runtime.paths.workspace.join(name)
    }

    fn control(&self) -> RunControl<'_> {
        RunControl {
            cancelled: &self.cancelled,
            deadline: Instant::now() + Duration::from_secs(12),
        }
    }

    fn ctx(&self) -> ToolContext<'_> {
        ToolContext {
            control: self.control(),
            memory: &self.runtime.memory,
            checkpoints: self.checkpoints.as_ref(),
            redirects: self.http.as_ref(),
            worker_budget: NonZeroUsize::new(2).unwrap(),
            output_limit: MAX_TOOL_OUTPUT_BYTES,
        }
    }

    fn plan(&self, tool: &dyn Tool, args: Value) -> Result<Box<dyn PreparedCall>> {
        tool.prepare(
            &PrepareContext {
                control: self.control(),
                memory: &self.runtime.memory,
            },
            &ToolCall {
                id: "t3".into(),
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
        self.plan(tool.as_ref(), args)
    }

    fn run(&self, name: &str, args: Value) -> Result<ToolResult> {
        self.prepare(name, args)?.execute(&self.ctx())
    }
}

#[derive(Default)]
struct RecordingHttp {
    replies: Mutex<VecDeque<FetchResponse>>,
    dials: Mutex<Vec<(PinnedHop, usize)>>,
    approvals: Mutex<Vec<PinnedHop>>,
}

impl PinnedFetch for RecordingHttp {
    fn get_pinned(
        &self,
        hop: &PinnedHop,
        control: RunControl<'_>,
        max: usize,
    ) -> Result<FetchResponse> {
        control.remaining()?;
        assert_eq!(hop.addr().port(), 443);
        self.dials.lock().unwrap().push((hop.clone(), max));
        Ok(self
            .replies
            .lock()
            .unwrap()
            .pop_front()
            .expect("unexpected dial"))
    }
}

impl RedirectGate for RecordingHttp {
    fn approve(&self, scope: &ApprovalScope, control: RunControl<'_>) -> Result<()> {
        control.remaining()?;
        assert_eq!(scope.risk, ToolRisk::Network);
        self.approvals
            .lock()
            .unwrap()
            .push(scope.destination.clone().unwrap());
        Ok(())
    }
}

// A missing PID is only evidence of death if the OS says it doesn't exist.
// In particular, access denied must never count as a successful teardown.
#[cfg(windows)]
fn alive(pid: u32) -> bool {
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle, RawHandle};
    #[link(name = "kernel32")]
    extern "system" {
        fn OpenProcess(access: u32, inherit: i32, pid: u32) -> RawHandle;
        fn GetExitCodeProcess(handle: RawHandle, code: *mut u32) -> i32;
    }
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    const STILL_ACTIVE: u32 = 259;
    // SAFETY: OpenProcess returns either null or a fresh handle owned here.
    let raw = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if raw.is_null() {
        let err = io::Error::last_os_error();
        assert_eq!(err.raw_os_error(), Some(87), "OpenProcess({pid}): {err}");
        return false;
    }
    let handle = unsafe { OwnedHandle::from_raw_handle(raw) };
    let mut code = 0;
    // SAFETY: the handle is live and the output DWORD is writable.
    let ok = unsafe { GetExitCodeProcess(handle.as_raw_handle(), &mut code) };
    assert_ne!(ok, 0, "GetExitCodeProcess: {}", io::Error::last_os_error());
    code == STILL_ACTIVE
}

#[cfg(unix)]
fn alive(pid: u32) -> bool {
    // SAFETY: positive test PID, signal zero probes existence only.
    if unsafe { libc::kill(pid.try_into().unwrap(), 0) } == 0 {
        return true;
    }
    let err = io::Error::last_os_error();
    assert_eq!(
        err.raw_os_error(),
        Some(libc::ESRCH),
        "kill({pid}, 0): {err}"
    );
    false
}

fn read_pid(path: &Path) -> u32 {
    let pid = fs::read_to_string(path)
        .unwrap()
        .trim()
        .parse::<u32>()
        .unwrap();
    assert!(pid > 0 && pid != process::id());
    pid
}

fn assert_dead(pid: u32) {
    let until = Instant::now() + Duration::from_secs(2);
    while alive(pid) {
        assert!(Instant::now() < until, "PID {pid} survived teardown");
        thread::sleep(Duration::from_millis(10));
    }
}

fn assert_grandchild_dead(pid: u32) {
    #[cfg(target_os = "linux")]
    {
        // A container's PID 1 need not reap orphans. Only collect an already
        // exited, adopted grandchild. Never signal it or reap an MCP child.
        let until = Instant::now() + Duration::from_secs(2);
        let child = pid.try_into().unwrap();
        // SAFETY: a positive test PID, no status pointer, nonblocking wait.
        while unsafe { libc::waitpid(child, std::ptr::null_mut(), libc::WNOHANG) } == 0 {
            assert!(Instant::now() < until, "grandchild {pid} still running");
            thread::sleep(Duration::from_millis(10));
        }
    }
    assert_dead(pid);
}

const SLEEP_MODE: &str = "--pocket-t3-sleeper";

fn grandchild(wait: bool) -> String {
    #[cfg(target_os = "linux")]
    // SAFETY: adopt orphaned grandchildren within this test executable so
    // assert_grandchild_dead can reap zombies even without an init.
    assert_eq!(
        unsafe { libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) },
        0
    );

    // Use the Rust sleeper on both targets to avoid a second shell startup
    // eating the timeout under load. The leader waits only for PID publication.
    let exe = env::current_exe().unwrap();
    let path = exe.to_str().unwrap();
    #[cfg(windows)]
    let mut command = format!(
        r#"
$ErrorActionPreference = 'Stop'
$child = Start-Process -FilePath '{}' -ArgumentList '{SLEEP_MODE}' -NoNewWindow -PassThru
while (-not (Test-Path -LiteralPath grandchild.pid)) {{
    if ($child.HasExited) {{ throw 'child exited before ready' }}
    Start-Sleep -Milliseconds 10
}}
"#,
        path.replace('\'', "''")
    );
    #[cfg(unix)]
    let mut command = format!(
        r#"
'{}' '{SLEEP_MODE}' &
while [ ! -f grandchild.pid ]; do sleep 0.01; done
"#,
        path.replace('\'', r"'\''")
    );
    if wait {
        #[cfg(windows)]
        command.push_str("Wait-Process -Id $child.Id");
        #[cfg(unix)]
        command.push_str("wait");
    }
    command
}

#[test]
fn shell_timeout_kills_the_grandchild() {
    let dir = TempDir::new();
    let f = dir.fixture();
    let start = Instant::now();
    let result = f
        .run(
            "shell",
            json!({"command":grandchild(true), "timeout_ms":2500}),
        )
        .unwrap();
    let elapsed = start.elapsed();
    assert!(result.is_error, "{result:?}");
    assert_eq!(result.output, "timeout");
    assert_grandchild_dead(read_pid(&f.path("grandchild.pid")));
    assert!(
        (Duration::from_secs(2)..Duration::from_secs(5)).contains(&elapsed),
        "{elapsed:?}"
    );
}

#[test]
fn shell_cancel_kills_a_running_grandchild() {
    let dir = TempDir::new();
    let f = dir.fixture();
    let plan = f
        .prepare("shell", json!({"command":grandchild(true)}))
        .unwrap();
    let ctx = f.ctx();
    let path = f.path("grandchild.pid");
    thread::scope(|scope| {
        let run = scope.spawn(|| plan.execute(&ctx));
        let until = Instant::now() + Duration::from_secs(6);
        while !path.exists() && !run.is_finished() && Instant::now() < until {
            thread::sleep(Duration::from_millis(10));
        }
        let pid = read_pid(&path);
        assert!(alive(pid));
        let start = Instant::now();
        ctx.control.cancel();
        let result = run.join().unwrap().unwrap();
        assert!(start.elapsed() < Duration::from_secs(2));
        assert!(result.is_error, "{result:?}");
        assert_eq!(result.output, "cancelled");
        assert_grandchild_dead(pid);
    });
}

#[test]
fn shell_normal_exit_closes_inherited_pipes_and_reaps_the_grandchild() {
    let dir = TempDir::new();
    let f = dir.fixture();
    let start = Instant::now();
    let result = f
        .run("shell", json!({"command":grandchild(false)}))
        .unwrap();
    let elapsed = start.elapsed();
    assert!(!result.is_error, "{result:?}");
    let (stdout, stderr) = result.output.split_once("\nstderr:\n").unwrap();
    assert!(stdout.starts_with("exit 0\nstdout:\n314159"), "{result:?}");
    assert!(stderr.contains("271828"), "{result:?}");
    assert_grandchild_dead(read_pid(&f.path("grandchild.pid")));
    assert!(elapsed < Duration::from_secs(5), "{elapsed:?}");
}

// Isolate process-wide state without mutating the environment of other tests.
fn rerun(cmd: &mut Command, test: &str) {
    let out = cmd
        .args(["--exact", test, "--nocapture"])
        .env("POCKET_T3_PROBE", test)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success() && stdout.contains("probe complete"),
        "{stdout}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn shell_scrubs_parent_secrets() {
    const TEST: &str = "shell_scrubs_parent_secrets";
    const KEYS: [&str; 4] = [
        "OPENAI_API_KEY",
        "ANTHROPIC_API_KEY",
        "GEMINI_API_KEY",
        "POCKET_T3_CUSTOM_SECRET",
    ];
    if env::var("POCKET_T3_PROBE").as_deref() != Ok(TEST) {
        let mut cmd = Command::new(env::current_exe().unwrap());
        rerun(cmd.envs(KEYS.map(|name| (name, "dummy-t3"))), TEST);
        return;
    }
    let dir = TempDir::new();
    let f = dir.fixture();
    let mut command = String::new();
    for name in KEYS {
        assert_eq!(env::var(name).unwrap(), "dummy-t3");
        #[cfg(windows)]
        command.push_str(&format!("if (Test-Path Env:{name}) {{ exit 9 }}\n"));
        #[cfg(unix)]
        command.push_str(&format!("[ -z \"${{{name}+x}}\" ] || exit 9\n"));
    }
    #[cfg(windows)]
    command.push_str("if (!$env:PATH) { exit 10 }; Write-Output 'clean-shell'");
    #[cfg(unix)]
    command.push_str("test -n \"$PATH\" && echo clean-shell");
    let result = f.run("shell", json!({"command":command})).unwrap();
    assert!(
        !result.is_error && result.output.contains("clean-shell"),
        "{result:?}"
    );
    println!("probe complete");
}

const MOCK_MODE: &str = "--pocket-t3-stdio";

// The production MCP reader requires JSON from the very first stdout byte.
// libtest always writes a banner, even with --quiet. Only the two explicit
// re-exec modes handle stdio before the test runner starts.
// SAFETY: both CRT sections contain a pointer with the C initializer ABI.
#[used]
#[cfg_attr(windows, unsafe(link_section = ".CRT$XCU"))]
#[cfg_attr(target_os = "linux", unsafe(link_section = ".init_array"))]
static CHILD_ENTRY: extern "C" fn() = {
    extern "C" fn enter() {
        // On musl Rust's argv storage isn't initialized until main.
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
            Some(MOCK_MODE) => mock_mcp_server(),
            Some(SLEEP_MODE) => {
                println!("314159");
                eprintln!("271828");
                fs::write("ready.tmp", process::id().to_string()).unwrap();
                fs::rename("ready.tmp", "grandchild.pid").unwrap();
                thread::sleep(Duration::from_secs(30));
            }
            _ => return,
        }
        process::exit(0);
    }
    enter
};

fn mock_mcp_server() {
    fn record(event: &str) {
        let mut log = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open("events")
            .unwrap();
        writeln!(log, "{event}").unwrap();
    }

    let mut input = io::stdin().lock().lines();
    let mut output = io::stdout().lock();
    let mut send = |frame: Value| {
        writeln!(output, "{frame}").unwrap();
        output.flush().unwrap();
    };
    let mut receive = || -> Option<Value> {
        let frame: Value = serde_json::from_str(&input.next()?.unwrap()).unwrap();
        assert_eq!(frame["jsonrpc"], "2.0");
        Some(frame)
    };

    fs::write("mcp.pid", process::id().to_string()).unwrap();
    record("spawn");
    let init = receive().unwrap();
    assert_eq!(init["method"], "initialize");
    assert_eq!(init["params"]["protocolVersion"], "2025-11-25");
    send(json!({"jsonrpc":"2.0","id":init["id"],"result":{
        "protocolVersion":"2025-11-25", "capabilities":{"tools":{}},
        "serverInfo":{"name":"t3","version":"1"}
    }}));
    let ready = receive().unwrap();
    assert_eq!(ready["method"], "notifications/initialized");
    assert!(ready.get("id").is_none());
    let list = receive().unwrap();
    assert_eq!(list["method"], "tools/list");
    send(json!({"jsonrpc":"2.0","id":list["id"],"result":{"tools":[
        {"name":"probe","inputSchema":{"type":"object","properties":{"op":{"type":"string"}}}}
    ]}}));

    while let Some(request) = receive() {
        assert_eq!(request["method"], "tools/call");
        assert_eq!(request["params"]["name"], "probe");
        let op = request["params"]["arguments"]["op"].as_str().unwrap();
        // Commit the observable effect before simulating a lost response.
        record(op);
        if op == "ping-closed-stdin" {
            // This isolated mock exits without ever reading stdin again.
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
            send(json!({"jsonrpc":"2.0","method":"ping","id":"closed"}));
            thread::sleep(Duration::from_millis(75));
            send(json!({"jsonrpc":"2.0","method":"ping","id":"also-closed"}));
        }
        if matches!(op, "reply-exit" | "ping-closed-stdin") {
            send(json!({"jsonrpc":"2.0","id":request["id"],"result":{
                "content":[{"type":"text","text":"acknowledged"}]
            }}));
            process::exit(0);
        }
        if op == "crash" {
            process::exit(23);
        }
        assert_eq!(op, "ping");
        // Withhold the tool result until the independent reader answers.
        let start = Instant::now();
        send(json!({"jsonrpc":"2.0","method":"ping","id":"in-flight"}));
        assert_eq!(
            receive().unwrap(),
            json!({"jsonrpc":"2.0","id":"in-flight","result":{}})
        );
        assert!(start.elapsed() < Duration::from_secs(2));
        send(json!({"jsonrpc":"2.0","id":request["id"],"result":{
            "content":[{"type":"text","text":"pong received"}]
        }}));
    }
    record("eof");
}

fn supervisor(f: &Fixture) -> Arc<dyn McpSupervisor> {
    let config = McpServerConfig {
        enabled: true,
        command: env::current_exe().unwrap(),
        args: vec![MOCK_MODE.into()],
    };
    let server = mcp::supervisor(f.workspace.clone(), "t3", &config).unwrap();
    assert_eq!(server.status().health, McpHealth::Dormant);
    assert_eq!(server.generation(), 0);
    assert!(!f.path("events").exists());
    server
}

fn discover(f: &Fixture, server: &dyn McpSupervisor) -> Arc<dyn Tool> {
    let mut tools = server.tools(f.control()).unwrap();
    assert_eq!(server.status().health, McpHealth::Ready);
    assert_eq!(tools.len(), 1);
    let tool = tools.pop().unwrap();
    assert_eq!(tool.spec().name, "mcp__t3__probe");
    assert_eq!(tool.spec().risk, ToolRisk::Mcp);
    tool
}

fn ping(f: &Fixture, tool: &dyn Tool) {
    let plan = f.plan(tool, json!({"op":"ping"})).unwrap();
    let result = plan.execute(&f.ctx()).unwrap();
    assert!(!result.is_error);
    assert_eq!(result.output, "[Untrusted MCP result]\npong received\n");
}

#[test]
fn mcp_reply_then_exit_preserves_acknowledgement() {
    let dir = TempDir::new();
    let f = dir.fixture();
    let server = supervisor(&f);
    let tool = discover(&f, &*server);
    let result = f
        .plan(&*tool, json!({"op":"reply-exit"}))
        .unwrap()
        .execute(&f.ctx())
        .unwrap();
    assert!(result.output.contains("acknowledged"));
    server.shutdown().unwrap();
}

#[test]
fn mcp_broken_ping_writer_drains_final_tool_reply() {
    let dir = TempDir::new();
    let f = dir.fixture();
    let server = supervisor(&f);
    let tool = discover(&f, &*server);
    let result = f
        .plan(&*tool, json!({"op":"ping-closed-stdin"}))
        .unwrap()
        .execute(&f.ctx())
        .unwrap();
    assert!(result.output.contains("acknowledged"));
    server.shutdown().unwrap();
    assert_eq!(
        fs::read_to_string(f.path("events")).unwrap(),
        "spawn\nping-closed-stdin\n"
    );
}

#[test]
fn two_mcp_servers_and_usb_store_leave_nested_search_headroom() {
    use pocket_agent::session::{new_header, Store};
    let dir = TempDir::new();
    let f = dir.fixture();
    let first = supervisor(&f);
    let a = discover(&f, &*first);
    let second = mcp::supervisor(
        f.workspace.clone(),
        "second",
        &McpServerConfig {
            enabled: true,
            command: env::current_exe().unwrap(),
            args: vec![MOCK_MODE.into()],
        },
    )
    .unwrap();
    let b = second.tools(f.control()).unwrap().pop().unwrap();
    let mut rt = RuntimeContext::new(RuntimePaths {
        storage: StorageMode::UsbSafe,
        ..(*f.runtime.paths).clone()
    });
    rt.memory = f.runtime.memory.clone();
    let mut store = Store::open(&rt, new_header().unwrap()).unwrap();
    store
        .append(SessionRecord::Turn {
            at_ms: 1,
            messages: vec![Message::text(Role::User, "unsaved")],
            entries: vec![],
        })
        .unwrap();
    fs::create_dir_all(f.path("a/b/c/d")).unwrap();
    fs::write(f.path("a/b/c/d/nested"), "needle\n").unwrap();
    let mut search = f
        .prepare("search_files", json!({"path":".","query":"needle"}))
        .unwrap();
    search.admit_scratch(&rt.memory).unwrap();
    // One optional literal matcher would leave only 96 KiB for traversal.
    let spare = MIN_WORKER_STACK_BYTES + (224 + 96) * 1024;
    let held = rt
        .memory
        .reserve(MAX_LIVE_BYTES - rt.memory.used() - spare)
        .unwrap();
    let found = search.execute(&f.ctx()).unwrap();
    assert!(found.output.contains("a/b/c/d/nested:1:needle"));
    drop(held);
    ping(&f, &*a);
    ping(&f, &*b);
    assert_eq!(store.flush().unwrap(), PublicationOutcome::Committed);
    drop((a, b, store));
    first.shutdown().unwrap();
    second.shutdown().unwrap();
    assert_eq!(rt.memory.used(), 0);
}

#[test]
fn two_active_mcp_servers_share_search_shell_and_multifile_undo_budget() {
    let dir = TempDir::new();
    let f = dir.fixture();
    let first = supervisor(&f);
    let a = discover(&f, &*first);
    let second = mcp::supervisor(
        f.workspace.clone(),
        "second",
        &McpServerConfig {
            enabled: true,
            command: env::current_exe().unwrap(),
            args: vec![MOCK_MODE.into()],
        },
    )
    .unwrap();
    let b = second.tools(f.control()).unwrap().pop().unwrap();
    ping(&f, &*a);
    ping(&f, &*b);
    let history = f.runtime.memory.reserve(1024 * 1024).unwrap();
    fs::write(f.path("source"), "needle\n").unwrap();
    let found = f
        .run(
            "search_files",
            json!({"path":".","query":"need(le)","mode":"regex"}),
        )
        .unwrap();
    assert!(found.output.contains("source:1:needle"));
    assert!(found.output.capacity() < 1024);
    assert!(
        !f.run("shell", json!({"command":"echo ready"}))
            .unwrap()
            .is_error
    );
    let patch = "*** Begin Patch\n*** Delete File: a\n*** Delete File: b\n*** Delete File: c\n*** End Patch";
    for name in ["a", "b", "c"] {
        fs::write(f.path(name), vec![b'x'; 128 * 1024]).unwrap();
    }
    assert!(
        !f.run("apply_patch", json!({"patch":patch}))
            .unwrap()
            .is_error
    );
    let undo = f
        .checkpoints
        .preview_undo(std::num::NonZeroUsize::MIN)
        .unwrap();
    f.checkpoints.undo(&undo, f.control()).unwrap();
    for name in ["a", "b", "c"] {
        assert_eq!(fs::metadata(f.path(name)).unwrap().len(), 128 * 1024);
    }
    assert!(f.runtime.memory.used() <= MAX_LIVE_BYTES);
    ping(&f, &*a);
    ping(&f, &*b);
    drop((a, b, history));
    first.shutdown().unwrap();
    second.shutdown().unwrap();
    assert_eq!(f.runtime.memory.used(), 0);
}

#[test]
fn mcp_handles_in_flight_ping_then_shutdown_delivers_eof_and_reaps() {
    let dir = TempDir::new();
    let f = dir.fixture();
    let server = supervisor(&f);
    let tool = discover(&f, &*server);
    let pid = read_pid(&f.path("mcp.pid"));
    assert!(alive(pid));
    ping(&f, &*tool);
    ping(&f, &*tool);
    assert!(alive(pid));
    server.shutdown().unwrap();
    assert_dead(pid);
    assert_eq!(server.status().health, McpHealth::Stopped);
    assert!(server.tools(f.control()).is_err());
    assert_eq!(
        fs::read_to_string(f.path("events")).unwrap(),
        "spawn\nping\nping\neof\n"
    );
}

#[test]
fn mcp_crashes_never_replay_and_lazy_restarts_revoke_approvals_then_stop() {
    let dir = TempDir::new();
    let f = dir.fixture();
    let server = supervisor(&f);
    let mut tool = discover(&f, &*server);
    let mut expected = String::from("spawn\n");
    let events = || fs::read_to_string(f.path("events")).unwrap();
    for restarts in 0..=2 {
        let pid = read_pid(&f.path("mcp.pid"));
        assert!(alive(pid));
        let generation = server.generation();
        let stale = f.plan(&*tool, json!({"op":"ping"})).unwrap();
        let old = stale.scope().mcp_server.clone().unwrap();
        assert_eq!(old.generation, generation);
        assert_eq!(old.alias, "t3");

        let call = f.plan(&*tool, json!({"op":"crash"})).unwrap();
        assert!(matches!(call.execute(&f.ctx()), Err(PocketError::Mcp(_))));
        expected.push_str("crash\n");
        assert_dead(pid);
        let status = server.status();
        assert_eq!(status.restarts_in_window, restarts);
        assert_eq!(status.tool_count, 0);
        assert_eq!(events(), expected);
        assert!(server.tools(f.control()).is_err());
        assert_eq!(server.generation(), generation);
        let retry = status.retry_after.unwrap();
        if restarts == 2 {
            assert_eq!(status.health, McpHealth::CircuitOpen);
            assert!(retry > Duration::from_secs(40));
            for _ in 0..8 {
                assert!(server.tools(f.control()).is_err());
            }
            assert_eq!(server.generation(), generation);
            assert_eq!(events(), expected);
            break;
        }

        assert_eq!(status.health, McpHealth::Backoff);
        thread::sleep(retry + Duration::from_millis(30));
        assert_eq!(events(), expected, "respawned without a new request");
        let fresh = discover(&f, &*server);
        expected.push_str("spawn\n");
        assert_eq!(server.generation(), generation + 1);
        assert_eq!(events(), expected, "replayed a failed call on restart");
        // Re-preparing the stale handle also tests the MCP generation check
        // independently of the workspace generation advanced by execution.
        assert!(matches!(
            f.plan(&*tool, json!({"op":"ping"})),
            Err(PocketError::Conflict)
        ));
        assert!(matches!(
            stale.execute(&f.ctx()),
            Err(PocketError::Conflict)
        ));
        let current = f.plan(&*fresh, json!({"op":"ping"})).unwrap();
        let new = current.scope().mcp_server.as_ref().unwrap();
        assert_eq!(new.launch_sha256, old.launch_sha256);
        assert_eq!(new.generation, generation + 1);
        assert!(!current.execute(&f.ctx()).unwrap().is_error);
        expected.push_str("ping\n");
        assert_eq!(events(), expected);
        tool = fresh;
    }
    server.shutdown().unwrap();
}

fn edit(path: &str) -> Value {
    json!({"patch":format!("*** Begin Patch\n*** Update File: {path}\n@@\n-marker\n+edited\n*** End Patch")})
}

fn denied(f: &Fixture, tool: &str, args: Value) -> PocketError {
    f.prepare(tool, args)
        .err()
        .unwrap_or_else(|| panic!("{tool} unexpectedly prepared"))
}

fn assert_only_public_match(f: &Fixture) {
    let result = f
        .run("search_files", json!({"path":".","query":"marker"}))
        .unwrap();
    assert!(!result.is_error && !result.truncated);
    assert_eq!(result.output, "public.txt:1:marker\n");
}

#[test]
fn read_and_patch_refuse_both_names_of_a_hardlink() {
    let dir = TempDir::new();
    let f = dir.fixture();
    let original = f.path("original.txt");
    fs::write(&original, "marker\n").unwrap();
    // Establish that both the file and the patch are valid before linking.
    assert_eq!(
        f.run("read_file", json!({"path":"original.txt"}))
            .unwrap()
            .output,
        "marker\n"
    );
    f.prepare("apply_patch", edit("original.txt")).unwrap();
    fs::hard_link(&original, f.path("alias.txt")).unwrap();
    for path in ["original.txt", "alias.txt"] {
        for (tool, args) in [
            ("read_file", json!({"path":path})),
            ("apply_patch", edit(path)),
        ] {
            assert_eq!(denied(&f, tool, args).code(), "sandbox", "{tool} {path}");
        }
    }
    fs::write(f.path("public.txt"), "marker\n").unwrap();
    assert_only_public_match(&f);
    assert_eq!(fs::read_to_string(original).unwrap(), "marker\n");
}

#[test]
fn workspace_refuses_directory_links_and_skips_them_in_search() {
    let dir = TempDir::new();
    let f = dir.fixture();
    let sibling = dir.0.join("sibling");
    fs::create_dir(&sibling).unwrap();
    fs::write(sibling.join("sample.txt"), "marker\n").unwrap();
    fs::write(f.path("public.txt"), "marker\n").unwrap();
    let link = f.path("linked");
    #[cfg(windows)]
    {
        // Both operands are fixed relative names within this temporary fixture.
        let out = Command::new("cmd.exe")
            .current_dir(&f.runtime.paths.workspace)
            .args(["/D", "/C", "mklink", "/J", "linked", r"..\sibling"])
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
    }
    #[cfg(unix)]
    std::os::unix::fs::symlink(&sibling, &link).unwrap();
    assert_eq!(
        link.canonicalize().unwrap(),
        sibling.canonicalize().unwrap()
    );
    for (tool, args) in [
        ("search_files", json!({"path":"linked","query":"marker"})),
        ("read_file", json!({"path":"linked/sample.txt"})),
        ("apply_patch", edit("linked/sample.txt")),
        (
            "apply_patch",
            json!({"patch":"*** Begin Patch\n*** Add File: linked/new.txt\n+new\n*** End Patch"}),
        ),
    ] {
        assert_eq!(denied(&f, tool, args).code(), "reparse_point", "{tool}");
    }
    assert_only_public_match(&f);
    assert_eq!(fs::read(sibling.join("sample.txt")).unwrap(), b"marker\n");
    assert!(!sibling.join("new.txt").exists());
    #[cfg(windows)]
    fs::remove_dir(link).unwrap();
    #[cfg(unix)]
    fs::remove_file(link).unwrap();
}

#[test]
fn protected_app_data_marker_and_running_executable_are_excluded() {
    const TEST: &str = "protected_app_data_marker_and_running_executable_are_excluded";
    let exe = env::current_exe().unwrap();
    if env::var("POCKET_T3_PROBE").as_deref() != Ok(TEST) {
        // Run a copy so the *real* current_exe and all three text fixtures
        // share one private workspace, without touching the Cargo output tree.
        let dir = TempDir::new();
        let copy = dir.0.join(format!("probe{}", env::consts::EXE_SUFFIX));
        fs::copy(exe, &copy).unwrap();
        fs::create_dir(dir.0.join(".pocket")).unwrap();
        for name in [".pocket-portable", ".pocket/secrets.enc", "public.txt"] {
            fs::write(dir.0.join(name), "marker\n").unwrap();
        }
        rerun(&mut Command::new(copy), TEST);
        return;
    }
    let f = Fixture::open(exe.parent().unwrap());
    for path in [
        ".pocket-portable",
        ".pocket/secrets.enc",
        exe.file_name().unwrap().to_str().unwrap(),
    ] {
        for (tool, args) in [
            ("read_file", json!({"path":path})),
            ("apply_patch", edit(path)),
            ("search_files", json!({"path":path,"query":"marker"})),
        ] {
            // An ordinary "not a directory" or binary-file error is insufficient.
            let err = denied(&f, tool, args);
            assert!(
                matches!(err, PocketError::Sandbox("protected workspace path")),
                "{tool} {path}: {err}"
            );
        }
    }
    assert_only_public_match(&f);
    println!("probe complete");
}

#[test]
fn search_skips_nul_and_git_and_bounds_regex_work() {
    let dir = TempDir::new();
    let f = dir.fixture();
    fs::create_dir(f.path(".git")).unwrap();
    fs::write(f.path(".git/hidden.txt"), "aaab\n").unwrap();
    fs::write(f.path("binary.txt"), b"aaab\n\0").unwrap();
    fs::write(
        f.path("visible.txt"),
        format!("{}\naaab\n", "a".repeat(48 * 1024)),
    )
    .unwrap();
    let start = Instant::now();
    let result = f
        .run(
            "search_files",
            json!({"path":".","query":"(a+)+b","mode":"regex"}),
        )
        .unwrap();
    assert!(!result.is_error && !result.truncated);
    assert_eq!(result.output, "visible.txt:2:aaab\n");
    let err = denied(
        &f,
        "search_files",
        json!({"path":".","query":"a{500000}","mode":"regex"}),
    );
    assert!(matches!(
        err,
        PocketError::Tool("invalid or oversized regex")
    ));
    assert!(start.elapsed() < Duration::from_secs(3));
    assert_eq!(f.runtime.memory.used(), 0);
}

const PUBLIC_URL: &str = "https://8.8.8.8/start";
const BODY_CAP: usize = 1024 * 1024;

impl Fixture {
    fn respond(&self, location: Option<&str>, body: impl Into<Vec<u8>>) {
        let body = body.into();
        self.http.replies.lock().unwrap().push_back(FetchResponse {
            status: if location.is_some() { 302 } else { 200 },
            location: location.map(str::to_owned),
            content_type: "text/html; charset=utf-8".into(),
            permit: self.runtime.memory.reserve(body.len()).unwrap(),
            body,
        });
    }

    fn fetch(&self) -> Result<ToolResult> {
        self.run("web_fetch", json!({"url":PUBLIC_URL}))
    }

    fn assert_dials(&self, paths: &[&str]) {
        let dials = self.http.dials.lock().unwrap();
        assert_eq!(dials.len(), paths.len());
        for ((hop, _), path) in dials.iter().zip(paths) {
            assert_eq!(hop.host(), "8.8.8.8");
            assert_eq!(hop.addr(), "8.8.8.8:443".parse().unwrap());
            assert_eq!(hop.path_query(), *path);
        }
        // The first hop is approved by the caller, every subsequent one
        // requires exactly one separate approval of the actual pinned hop.
        let approvals = self.http.approvals.lock().unwrap();
        assert!(approvals
            .iter()
            .eq(dials.iter().skip(1).map(|(hop, _)| hop)));
    }
}

#[test]
fn web_fetch_rejects_nonpublic_literals_and_resolved_addresses_before_dial() {
    let dir = TempDir::new();
    let f = dir.fixture();
    for literal in [
        "0.0.0.0",
        "0.1.2.3",
        "127.0.0.1",
        "10.0.0.1",
        "100.64.0.1",
        "169.254.169.254",
        "168.63.129.16",
        "172.16.0.1",
        "192.168.1.1",
        "192.0.2.1",
        "198.18.0.1",
        "224.0.0.1",
        "240.0.0.1",
        "::",
        "::1",
        "::ffff:127.0.0.1",
        "::ffff:169.254.169.254",
        "::ffff:10.0.0.1",
        "fc00::1",
        "fd12::1",
        "fe80::1",
        "2001:db8::1",
        "2002:7f00:0001::1",
        "3fff::1",
    ] {
        let ip: std::net::IpAddr = literal.parse().unwrap();
        let url = if ip.is_ipv6() {
            format!("https://[{literal}]/")
        } else {
            format!("https://{literal}/")
        };
        let error = denied(&f, "web_fetch", json!({"url":url}));
        assert!(
            matches!(error, PocketError::Sandbox("invalid fetch IP")),
            "{url}: {error}"
        );
        // Exercise the numeric validation a second time with a valid DNS
        // hostname, so rejecting only the textual authority cannot pass.
        assert!(!public_fetch_ip(ip), "{ip}");
        assert!(
            matches!(
                PinnedHop::new("example.com".into(), ip, "/".into()),
                Err(PocketError::Sandbox("invalid pinned hop"))
            ),
            "{ip}"
        );
    }
    f.assert_dials(&[]);
}

#[test]
fn web_fetch_rejects_local_names_userinfo_and_non_https_before_resolution() {
    let dir = TempDir::new();
    let f = dir.fixture();
    for url in [
        "https://metadata/computeMetadata/v1/",
        "https://localhost/",
        "https://foo.local/",
        "https://metadata.google.internal/",
        "https://foo.home.arpa/",
        "http://example.com/",
        "https://user:pass@example.com/",
    ] {
        let error = denied(&f, "web_fetch", json!({"url":url}));
        assert!(matches!(error, PocketError::Sandbox(_)), "{url}: {error}");
    }
    f.assert_dials(&[]);
}

#[test]
fn web_fetch_resolver_fails_closed_when_its_worker_cannot_be_reserved() {
    let dir = TempDir::new();
    let f = dir.fixture();
    // Enough space to plan a literal, but not for the DNS worker. Reach the
    // real resolver's admission check without depending on external DNS.
    let held = f
        .runtime
        .memory
        .reserve(MAX_LIVE_BYTES - 128 * 1024)
        .unwrap();
    f.prepare("web_fetch", json!({"url":PUBLIC_URL})).unwrap();
    let err = denied(&f, "web_fetch", json!({"url":"https://example.com/"}));
    assert!(matches!(err, PocketError::Limit("live memory")));
    drop(held);
    assert_eq!(f.runtime.memory.used(), 0);
    f.assert_dials(&[]);
}

#[test]
fn web_fetch_blocks_nonpublic_redirect_before_approval_or_second_dial() {
    for location in ["https://169.254.169.254/", "https://127.0.0.1/"] {
        let dir = TempDir::new();
        let f = dir.fixture();
        f.respond(Some(location), "");
        let err = f.fetch().unwrap_err();
        assert!(
            matches!(err, PocketError::Sandbox("invalid fetch IP")),
            "{location}: {err}"
        );
        f.assert_dials(&["/start"]);
    }
}

#[test]
fn web_fetch_rejects_cycles_and_a_fourth_redirect() {
    let dir = TempDir::new();
    let cycle = dir.fixture();
    cycle.respond(Some("/next"), "");
    cycle.respond(Some("/start"), "");
    assert!(matches!(cycle.fetch(), Err(PocketError::Sandbox(_))));
    cycle.assert_dials(&["/start", "/next"]);

    // Use distinct paths to distinguish the redirect budget from cycle detection.
    let other = TempDir::new();
    let chain = other.fixture();
    for location in ["/1", "/2", "/3", "/4"] {
        chain.respond(Some(location), "");
    }
    assert!(matches!(
        chain.fetch(),
        Err(PocketError::Limit("redirects"))
    ));
    chain.assert_dials(&["/start", "/1", "/2", "/3"]);
}

#[test]
fn web_fetch_charges_redirect_bodies_and_rejects_excess_bytes() {
    let dir = TempDir::new();
    let f = dir.fixture();
    f.respond(Some("/end"), vec![0; BODY_CAP - 3]);
    f.respond(None, "abcd");
    assert!(matches!(f.fetch(), Err(PocketError::Limit("fetch body"))));
    f.assert_dials(&["/start", "/end"]);
    let dials = f.http.dials.lock().unwrap();
    assert_eq!(dials[0].1, BODY_CAP);
    assert_eq!(dials[1].1, 3);
    assert_eq!(f.runtime.memory.used(), 0);
}

#[test]
fn web_fetch_pins_public_html_extracts_text_and_caps_at_utf8_boundaries() {
    let html = concat!(
        "<style>private-css</style><script>hidden()</script><!--comment-->",
        "<p title='>'>A &amp; B &lt;ok&gt;</p><b>&#x4e16;&#30028;</b>"
    );
    let expected = "[Untrusted web content]\nA & B <ok> 世界";
    for cap in [expected.len(), expected.len() - 1] {
        let dir = TempDir::new();
        let f = dir.fixture();
        f.respond(None, html);
        let plan = f.prepare("web_fetch", json!({"url":PUBLIC_URL})).unwrap();
        let pin = plan.scope().destination.clone().unwrap();
        f.assert_dials(&[]);
        let result = plan
            .execute(&ToolContext {
                output_limit: cap,
                ..f.ctx()
            })
            .unwrap();
        assert!(!result.is_error);
        assert_eq!(
            result.output,
            &expected[..expected.floor_char_boundary(cap)]
        );
        assert_eq!(result.truncated, cap < expected.len());
        f.assert_dials(&["/start"]);
        assert_eq!(f.http.dials.lock().unwrap()[0].0, pin);
    }
}
