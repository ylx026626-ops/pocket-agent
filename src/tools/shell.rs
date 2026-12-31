//! Shared process lifetime for approved external code. A process group/job
//! contains ordinary descendants. It does not restrict filesystem access.
use super::*;
use serde::Deserialize;
use serde_json::json;
use std::collections::{BTreeMap, VecDeque};
use std::env;
use std::ffi::OsString;
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

const PROCESS: PocketError = PocketError::Tool("managed child failed");
pub(crate) const POLL: Duration = Duration::from_millis(5);
pub(crate) type Environment = BTreeMap<String, OsString>;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Args<'a> {
    command: &'a str,
    cwd: Option<&'a str>,
    timeout_ms: Option<u64>,
}

fn safe_value(value: &str) -> bool {
    value.len() <= 4096 && !value.contains(char::is_control)
}

fn environment(ws: &Workspace) -> Result<Environment> {
    // Construct from an allowlist only. User directories are data, not
    // executable search paths. Never inherit shell startup or loader options.
    let mut result = Environment::new();
    #[cfg(windows)]
    let platform = [
        "SystemDrive",
        "SystemRoot",
        "WINDIR",
        "ComSpec",
        "PATHEXT",
        "USERPROFILE",
        "HOMEDRIVE",
        "HOMEPATH",
        "USERNAME",
        "APPDATA",
        "LOCALAPPDATA",
        "PROGRAMDATA",
        "PUBLIC",
        "TEMP",
        "TMP",
    ];
    #[cfg(unix)]
    let platform = ["HOME", "USER", "LOGNAME", "TMPDIR"];
    for name in ["LANG", "LC_ALL", "TZ", "TERM"].into_iter().chain(platform) {
        if let Ok(value) = env::var(name) {
            if !safe_value(&value) {
                continue;
            }
            if matches!(name, "SystemRoot" | "WINDIR" | "ComSpec") {
                let Ok(absolute) = Path::new(&value).canonicalize() else {
                    continue;
                };
                if !Path::new(&value).is_absolute() || sandbox::under(&absolute, &ws.root) {
                    continue;
                }
            }
            result.insert(name.into(), value.into());
        }
    }
    let path = env::var_os("PATH").unwrap_or_default();
    let mut valid = Vec::new();
    let mut bytes = 0;
    for entry in env::split_paths(&path) {
        let Some(s) = entry.to_str().filter(|s| safe_value(s)) else {
            continue;
        };
        if !entry.is_absolute()
            || !entry.is_dir()
            || !entry
                .canonicalize()
                .is_ok_and(|abs| !sandbox::under(&abs, &ws.root))
        {
            continue;
        }
        // Bound the joined value without cutting a directory in half.
        bytes += s.len()
            + usize::from(!valid.is_empty())
            + if cfg!(windows) && s.contains(';') {
                2
            } else {
                0
            };
        if bytes > 4096 {
            break;
        }
        valid.push(entry);
    }
    result.insert("PATH".into(), env::join_paths(valid).map_err(|_| PROCESS)?);
    Ok(result)
}

fn detect(ws: &Workspace) -> Result<(PathBuf, Vec<String>)> {
    #[cfg(windows)]
    let candidates = {
        let root = PathBuf::from(env::var_os("SystemRoot").ok_or(PROCESS)?);
        let programs = PathBuf::from(
            env::var_os("ProgramFiles").unwrap_or_else(|| r"C:\Program Files".into()), // project-os: allow-drive-path
        );
        let ps: &[&str] = &["-NoLogo", "-NoProfile", "-NonInteractive", "-Command"];
        vec![
            (programs.join(r"PowerShell\7\pwsh.exe"), ps),
            (
                root.join(r"System32\WindowsPowerShell\v1.0\powershell.exe"),
                ps,
            ),
            (
                programs.join(r"Git\bin\bash.exe"),
                &["--noprofile", "--norc", "-c"],
            ),
            (root.join(r"System32\cmd.exe"), &["/D", "/S", "/C"]),
        ]
    };
    #[cfg(unix)]
    let candidates: Vec<(PathBuf, &[&str])> = vec![
        ("/bin/bash".into(), &["--noprofile", "--norc", "-c"]),
        ("/bin/sh".into(), &["-c"]),
    ];
    for (exe, flags) in candidates {
        if let Ok((path, ..)) = executable(&exe) {
            if !sandbox::under(&path, &ws.root) {
                return Ok((path, flags.iter().copied().map(str::to_owned).collect()));
            }
        }
    }
    Err(PocketError::Tool("no trusted shell available"))
}

fn command_summary(exe: &Path, command: &str) -> String {
    const LIMIT: usize = 240;
    const GAP: &str = " ... ";
    let name = exe.file_name().and_then(|s| s.to_str()).unwrap_or("shell");
    let mut preview = String::with_capacity(command.len());
    let mut space = false;
    for c in command.chars() {
        if c.is_control()
            || c.is_whitespace()
            || matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
        {
            space = !preview.is_empty();
            continue;
        }
        if space {
            preview.push(' ');
            space = false;
        }
        preview.push(c);
    }
    if preview.len() <= LIMIT {
        return format!("{name}: {preview}");
    }
    let count = format!(" ({} bytes)", command.len());
    let keep = (LIMIT - GAP.len() - count.len()) / 2;
    let head = &preview[..preview.floor_char_boundary(keep)];
    let tail = &preview[preview.ceil_char_boundary(preview.len() - keep)..];
    format!("{name}: {head}{GAP}{tail}{count}")
}

pub(super) fn tool(ws: &Arc<Workspace>, custom_patterns: Vec<String>) -> Arc<dyn Tool> {
    let spec = spec(
        "shell",
        ToolRisk::Shell,
        "Execute with user rights. External effects outside the workspace cannot be undone.",
        json!({
            "command":{"type":"string"},"cwd":{"type":"string"},
            "timeout_ms":{"type":"integer","minimum":1}
        }),
        &["command"],
    );
    register(ws, spec, move |ws, _, call, scope| {
        prepare(ws, call, scope, &custom_patterns)
    })
}

fn prepare(
    ws: &Arc<Workspace>,
    call: &ToolCall,
    scope: &mut ApprovalScope,
    custom_patterns: &[String],
) -> Result<Action> {
    let input: Args<'_> = arguments(call)?;
    if input.command.trim().is_empty()
        || input.command.contains('\0')
        || input.timeout_ms == Some(0)
    {
        return Err(PROCESS);
    }
    let cwd = input
        .cwd
        .map(|s| sandbox::relative(s, false))
        .transpose()?
        .unwrap_or_default();
    let directory = ws.directory(&cwd)?;
    let id = directory.parent_id();
    let (exe, mut args) = detect(ws)?;
    let identity = executable(&exe)?;
    // Only the display is bounded. Classify exactly the text we will execute.
    scope.danger_reason = danger::classify(input.command, custom_patterns);
    scope.command_summary = Some(command_summary(&exe, input.command));
    args.push(input.command.to_owned());
    let timeout = input.timeout_ms.map(Duration::from_millis);
    scope.paths.push(if cwd.as_os_str().is_empty() {
        PathBuf::from(".")
    } else {
        cwd.clone()
    });
    let ws = ws.clone();
    Ok(Action::new(384 * 1024, move |ctx, _| {
        let dir = ws.directory(&cwd)?;
        if dir.parent_id() != id || executable(&exe)? != identity {
            return Err(PocketError::Conflict);
        }
        let mut c = ctx.control;
        if let Some(d) = timeout {
            c.deadline = c
                .deadline
                .min(Instant::now().checked_add(d).ok_or(PROCESS)?);
        }
        c.remaining()?;
        let child = spawn(&ws, &exe, &args, &dir.path, false)?;
        run(child, c, limit(ctx))
    }))
}

pub(crate) struct Child {
    pub tree: Tree,
    pub stdin: Option<File>,
    pub stdout: File,
    pub stderr: File,
}
pub(crate) struct Tree(Option<os::Process>);
impl Tree {
    pub fn exited(&self) -> io::Result<bool> {
        match &self.0 {
            Some(p) => p.exited(),
            None => Ok(true),
        }
    }
    pub fn finish(&mut self) -> io::Result<i32> {
        self.0.take().map_or(Ok(-1), os::Process::finish)
    }
}
impl Drop for Tree {
    fn drop(&mut self) {
        let _ = self.finish();
    }
}
pub(crate) fn spawn(
    ws: &Workspace,
    exe: &Path,
    args: &[String],
    cwd: &Path,
    interactive: bool,
) -> Result<Child> {
    ws.check_root()?;
    if !exe.is_absolute() || args.iter().any(|s| s.contains('\0')) {
        return Err(PROCESS);
    }
    #[cfg(unix)]
    return Ok(os::launch(
        exe,
        args,
        cwd,
        environment(ws)?,
        interactive,
        &ws.memory,
    )?);
    #[cfg(windows)]
    Ok(os::launch(exe, args, cwd, environment(ws)?, interactive)?)
}

pub(crate) fn read_pipe(file: &mut File, buf: &mut [u8]) -> io::Result<usize> {
    os::read_pipe(file, buf)
}

#[derive(Default)]
struct Capture {
    head: Vec<u8>,
    tail: VecDeque<u8>,
    total: usize,
}
impl Capture {
    fn add(&mut self, bytes: &[u8]) {
        const HALF: usize = 16 * 1024;
        self.total = self.total.saturating_add(bytes.len());
        let n = bytes.len().min(HALF - self.head.len());
        self.head.extend_from_slice(&bytes[..n]);
        let bytes = &bytes[n..];
        let drop = (self.tail.len() + bytes.len()).saturating_sub(HALF);
        self.tail.drain(..drop.min(self.tail.len()));
        self.tail.extend(&bytes[bytes.len().saturating_sub(HALF)..]);
    }
    fn render(mut self, cap: usize) -> (String, bool) {
        let mut raw = self.head;
        raw.extend(self.tail.drain(..));
        let text = String::from_utf8_lossy(&raw);
        if self.total == raw.len() && text.len() <= cap {
            return (text.into_owned(), false);
        }
        let notice = "\n[... omitted ...]\n";
        if cap <= notice.len() {
            return (notice[..cap].into(), true);
        }
        let n = cap - notice.len();
        let a = text.floor_char_boundary(n / 2);
        let b = text.ceil_char_boundary(text.len().saturating_sub(n - n / 2));
        (format!("{}{}{}", &text[..a], notice, &text[b..]), true)
    }
}

// One nonblocking read per pipe per turn. Never let a continuous stream
// starve its sibling, process exit checks or cancellation.
#[derive(Clone, Copy, Eq, PartialEq)]
enum DrainState {
    Read,
    Pending,
    Eof,
}

fn pump(file: &mut File, out: &mut Capture, buf: &mut [u8]) -> io::Result<DrainState> {
    loop {
        match read_pipe(file, buf) {
            Ok(0) => return Ok(DrainState::Eof),
            Ok(n) => {
                out.add(&buf[..n]);
                return Ok(DrainState::Read);
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(DrainState::Pending),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
}

fn run(mut child: Child, c: RunControl<'_>, cap: usize) -> Result<Output> {
    let (mut stdout, mut stderr) = (Capture::default(), Capture::default());
    let mut buf = [0; 8192];
    let mut drain_pair = || -> io::Result<[DrainState; 2]> {
        Ok([
            pump(&mut child.stdout, &mut stdout, &mut buf)?,
            pump(&mut child.stderr, &mut stderr, &mut buf)?,
        ])
    };
    let waited = (|| -> Result<()> {
        loop {
            let left = c.remaining()?;
            if child.tree.exited()? {
                return Ok(());
            }
            if !drain_pair()?.contains(&DrainState::Read) {
                thread::sleep(POLL.min(left));
            }
        }
    })();
    let code = child.tree.finish();
    if let Err(e) = waited {
        return Ok(Output {
            text: e.code().to_owned(),
            error: true,
            truncated: false,
        });
    }
    let code = code?;
    let end = Instant::now() + Duration::from_millis(100);
    let incomplete = loop {
        let states = drain_pair()?;
        if states == [DrainState::Eof; 2] {
            break false;
        }
        if Instant::now() >= end {
            break true;
        }
        if !states.contains(&DrainState::Read) {
            thread::sleep(POLL);
        }
    };
    let header = format!("exit {code}\nstdout:\n");
    let divider = "\nstderr:\n";
    let space = cap.saturating_sub(header.len() + divider.len());
    let (stdout, a) = stdout.render((space / 2).min(32768));
    let (stderr, b) = stderr.render((space - space / 2).min(32768));
    Ok(Output {
        text: format!("{header}{stdout}{divider}{stderr}"),
        error: code != 0,
        truncated: incomplete || a || b,
    })
}

#[cfg(unix)]
mod os {
    use super::*;
    use std::os::fd::{AsRawFd, OwnedFd};
    use std::os::unix::process::CommandExt;
    use std::process::{Command, Stdio};

    use std::sync::{mpsc, Mutex, Weak};

    // Each process owns the shared worker until it is reaped. An exceptional
    // handoff carries that ownership too. No blocking wait or spawn in Drop.
    struct Reaper {
        send: mpsc::Sender<(libc::pid_t, Arc<Reaper>)>,
        _stack: MemoryPermit,
    }
    static REAPER: Mutex<Weak<Reaper>> = Mutex::new(Weak::new());

    fn prepare_reaper(memory: &Arc<MemoryBudget>) -> io::Result<Arc<Reaper>> {
        let mut shared = REAPER.lock().map_err(|_| io::ErrorKind::Other)?;
        // SAFETY: query the process disposition before spawning. An inherited
        // SIG_IGN or SA_NOCLDWAIT would let the kernel recycle our leader PID.
        unsafe {
            let mut current: libc::sigaction = std::mem::zeroed();
            if libc::sigaction(libc::SIGCHLD, std::ptr::null(), &mut current) != 0 {
                return Err(io::Error::last_os_error());
            }
            if !matches!(current.sa_sigaction, libc::SIG_DFL | libc::SIG_IGN) {
                return Err(io::ErrorKind::Unsupported.into());
            }
            if current.sa_sigaction == libc::SIG_IGN || current.sa_flags & libc::SA_NOCLDWAIT != 0 {
                let mut action: libc::sigaction = std::mem::zeroed();
                action.sa_sigaction = libc::SIG_DFL;
                libc::sigemptyset(&mut action.sa_mask);
                if libc::sigaction(libc::SIGCHLD, &action, std::ptr::null_mut()) != 0 {
                    return Err(io::Error::last_os_error());
                }
            }
        }
        if let Some(worker) = shared.upgrade().filter(|w| w._stack.belongs_to(memory)) {
            return Ok(worker);
        }
        const STACK: usize = 128 * 1024;
        let (send, recv) = mpsc::channel::<(libc::pid_t, Arc<Reaper>)>();
        let worker = Arc::new(Reaper {
            send,
            _stack: memory
                .reserve(STACK)
                .map_err(|_| io::ErrorKind::OutOfMemory)?,
        });
        thread::Builder::new().stack_size(STACK).spawn(move || {
            let mut pending = Vec::new();
            loop {
                if pending.is_empty() {
                    let Ok(task) = recv.recv() else { break };
                    pending.push(task);
                }
                pending.extend(recv.try_iter());
                pending.retain(|(pid, _)| {
                    // SAFETY: the channel transferred sole wait ownership.
                    let status =
                        unsafe { libc::waitpid(*pid, std::ptr::null_mut(), libc::WNOHANG) };
                    status == 0
                        || (status < 0
                            && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted)
                });
                if !pending.is_empty() {
                    thread::sleep(POLL);
                }
            }
        })?;
        *shared = Arc::downgrade(&worker);
        Ok(worker)
    }
    pub(super) struct Process(libc::pid_t, Arc<Reaper>);
    impl Process {
        pub fn exited(&self) -> io::Result<bool> {
            loop {
                // SAFETY: initialized output, WNOWAIT leaves the leader
                // unreaped and therefore prevents PID/PGID reuse.
                let mut info = unsafe { std::mem::zeroed::<libc::siginfo_t>() };
                let result = unsafe {
                    libc::waitid(
                        libc::P_PID,
                        self.0 as _,
                        &mut info,
                        libc::WEXITED | libc::WNOWAIT | libc::WNOHANG,
                    )
                };
                if result == 0 {
                    return Ok(unsafe { info.si_pid() } != 0);
                }
                let e = io::Error::last_os_error();
                if e.kind() != io::ErrorKind::Interrupted {
                    return Err(e);
                }
            }
        }
        pub fn finish(mut self) -> io::Result<i32> {
            let pid = self.0;
            if pid <= 0 || pid == unsafe { libc::getpgrp() } {
                self.0 = 0;
                return Err(io::ErrorKind::InvalidInput.into());
            }
            // WNOWAIT pins the PID. Never signal a reaped child.
            if let Err(e) = self.exited() {
                if e.raw_os_error() == Some(libc::ECHILD) {
                    self.0 = 0;
                }
                return Err(e);
            }
            let group = signal(-pid);
            // Group first. Cover a leader that is no longer in that group.
            if group.is_err() || unsafe { libc::getpgid(pid) } != pid {
                signal(pid)?;
            }
            let deadline = Instant::now() + Duration::from_secs(2);
            loop {
                let mut status = 0;
                // SAFETY: sole reaper, writable output, no PID reuse until reap.
                let r = unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) };
                if r == pid {
                    self.0 = 0;
                    group?;
                    return Ok(if libc::WIFEXITED(status) {
                        libc::WEXITSTATUS(status)
                    } else {
                        -1
                    });
                }
                if r < 0 {
                    let e = io::Error::last_os_error();
                    if e.raw_os_error() == Some(libc::ECHILD) {
                        self.0 = 0;
                    }
                    if e.kind() != io::ErrorKind::Interrupted {
                        return Err(e);
                    }
                }
                if Instant::now() >= deadline {
                    return Err(io::ErrorKind::TimedOut.into());
                }
                thread::sleep(POLL);
            }
        }
    }

    fn signal(pid: libc::pid_t) -> io::Result<()> {
        loop {
            // SAFETY: the leader is a known child and is still unreaped.
            if unsafe { libc::kill(pid, libc::SIGKILL) } == 0 {
                return Ok(());
            }
            let e = io::Error::last_os_error();
            if e.raw_os_error() == Some(libc::ESRCH) {
                return Ok(());
            }
            if e.kind() != io::ErrorKind::Interrupted {
                return Err(e);
            }
        }
    }

    impl Drop for Process {
        fn drop(&mut self) {
            let pid = self.0;
            if pid <= 0 {
                return;
            }
            // Exceptional teardown (e.g. an uninterruptible task). Hand the
            // sole remaining wait to a reaper without blocking the coordinator.
            let _ = signal(-pid);
            let _ = signal(pid);
            let _ = self.1.send.send((pid, self.1.clone()));
        }
    }

    fn nonblocking(fd: OwnedFd) -> io::Result<File> {
        let n = fd.as_raw_fd();
        // SAFETY: the parent owns this endpoint. Its peer is unaffected.
        let flags = unsafe { libc::fcntl(n, libc::F_GETFL) };
        if flags < 0 || unsafe { libc::fcntl(n, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(File::from(fd))
    }
    pub fn read_pipe(f: &mut File, b: &mut [u8]) -> io::Result<usize> {
        f.read(b)
    }
    #[cfg(target_os = "linux")]
    fn cloexec(fd: i32) -> io::Result<()> {
        // SAFETY: async-signal-safe, never touches stdio.
        if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
            let e = io::Error::last_os_error();
            if e.raw_os_error() != Some(libc::EBADF) {
                return Err(e);
            }
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    fn mark_open_fds(limit: libc::c_long) -> io::Result<()> {
        // SAFETY: post-fork path uses fixed stack storage, raw syscalls and
        // fcntl only. linux_dirent64 has d_reclen at 16 and d_name at 19.
        let dir = unsafe {
            libc::open(
                c"/proc/self/fd".as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        };
        if dir < 0 {
            if !(3..=65536).contains(&limit) {
                return Err(io::ErrorKind::Unsupported.into());
            }
            for fd in 3..limit as i32 {
                cloexec(fd)?;
            }
            return Ok(());
        }
        let result = (|| {
            let mut buf = [0u8; 4096];
            loop {
                let n = unsafe {
                    libc::syscall(libc::SYS_getdents64, dir, buf.as_mut_ptr(), buf.len())
                };
                if n == 0 {
                    return Ok(());
                }
                if n < 0 {
                    let e = io::Error::last_os_error();
                    if e.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    return Err(e);
                }
                let mut rest = &buf[..n as usize];
                while !rest.is_empty() {
                    if rest.len() < 20 {
                        return Err(io::ErrorKind::InvalidData.into());
                    }
                    let len = u16::from_ne_bytes([rest[16], rest[17]]) as usize;
                    if !(20..=rest.len()).contains(&len) {
                        return Err(io::ErrorKind::InvalidData.into());
                    }
                    let mut fd = 0i32;
                    for &digit in &rest[19..len] {
                        if digit == 0 {
                            break;
                        }
                        if !digit.is_ascii_digit() {
                            fd = -1;
                            break;
                        }
                        fd = fd.saturating_mul(10).saturating_add((digit - b'0') as i32);
                    }
                    if fd >= 3 && fd != dir {
                        cloexec(fd)?;
                    }
                    rest = &rest[len..];
                }
            }
        })();
        unsafe {
            libc::close(dir);
        }
        result
    }

    pub fn launch(
        exe: &Path,
        args: &[String],
        cwd: &Path,
        env: Environment,
        interactive: bool,
        memory: &Arc<MemoryBudget>,
    ) -> io::Result<Child> {
        let reaper = prepare_reaper(memory)?;
        // std::io::pipe uses pipe2(O_CLOEXEC) on Linux. Only the three
        // selected stdio endpoints are duplicated into the child.
        let (out_r, out_w) = io::pipe()?;
        let (err_r, err_w) = io::pipe()?;
        let (input, stdin) = if interactive {
            let (r, w) = io::pipe()?;
            (Stdio::from(r), Some(nonblocking(w.into())?))
        } else {
            (Stdio::null(), None)
        };
        let stdout = nonblocking(out_r.into())?;
        let stderr = nonblocking(err_r.into())?;
        let mut cmd = Command::new(exe);
        cmd.args(args)
            .env_clear()
            .envs(env)
            .current_dir(cwd)
            .stdin(input)
            .stdout(out_w)
            .stderr(err_w)
            .process_group(0);
        #[cfg(target_os = "linux")]
        // SAFETY: determine the fd limit before fork, use only syscalls
        // and async-signal-safe fcntl operations in the child.
        unsafe {
            let limit = libc::sysconf(libc::_SC_OPEN_MAX);
            cmd.pre_exec(move || {
                if libc::syscall(
                    libc::SYS_close_range,
                    3u32,
                    u32::MAX,
                    libc::CLOSE_RANGE_CLOEXEC,
                ) < 0
                {
                    let e = io::Error::last_os_error();
                    if !matches!(
                        e.raw_os_error(),
                        Some(libc::ENOSYS | libc::EINVAL | libc::EPERM)
                    ) {
                        return Err(e);
                    }
                    mark_open_fds(limit)?;
                }
                Ok(())
            });
        }
        let child = cmd.spawn()?;
        // The group is observed and reaped exclusively via waitid/waitpid.
        let tree = Tree(Some(Process(child.id() as libc::pid_t, reaper)));
        drop(child);
        Ok(Child {
            tree,
            stdin,
            stdout,
            stderr,
        })
    }
}

#[cfg(windows)]
mod os {
    use super::*;
    use std::ffi::{c_void, OsStr};
    use std::mem::{size_of, zeroed};
    use std::os::windows::{
        ffi::OsStrExt,
        io::{AsRawHandle, FromRawHandle, OwnedHandle, RawHandle},
    };
    use std::ptr::{null, null_mut};
    use std::sync::Mutex;

    type Handle = RawHandle;
    const KILL_ON_CLOSE: u32 = 0x2000;
    const HANDLE_LIST: usize = 0x00020002;
    const CREATE_SUSPENDED: u32 = 4;
    const EXTENDED_STARTUPINFO_PRESENT: u32 = 0x80000;
    const CREATE_UNICODE_ENVIRONMENT: u32 = 0x400;
    const CREATE_NO_WINDOW: u32 = 0x08000000;
    static LAUNCH: Mutex<()> = Mutex::new(());

    #[repr(C)]
    struct Limits {
        process_time: i64,
        job_time: i64,
        flags: u32,
        min: usize,
        max: usize,
        active: u32,
        affinity: usize,
        priority: u32,
        schedule: u32,
        io: [u64; 6],
        memory: [usize; 4],
    }
    #[repr(C)]
    struct Startup {
        cb: u32,
        reserved: *mut u16,
        desktop: *mut u16,
        title: *mut u16,
        x: u32,
        y: u32,
        width: u32,
        height: u32,
        columns: u32,
        rows: u32,
        fill: u32,
        flags: u32,
        show: u16,
        bytes: u16,
        reserved2: *mut u8,
        stdin: Handle,
        stdout: Handle,
        stderr: Handle,
        attributes: *mut c_void,
    }
    #[repr(C)]
    struct Created {
        process: Handle,
        thread: Handle,
        pid: u32,
        tid: u32,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn CreatePipe(read: *mut Handle, write: *mut Handle, sa: *const c_void, size: u32) -> i32;
        fn SetHandleInformation(handle: Handle, mask: u32, flags: u32) -> i32;
        fn PeekNamedPipe(
            h: Handle,
            buf: *mut u8,
            len: u32,
            read: *mut u32,
            available: *mut u32,
            left: *mut u32,
        ) -> i32;
        fn CreateJobObjectW(sa: *const c_void, name: *const u16) -> Handle;
        fn SetInformationJobObject(job: Handle, class: u32, info: *const Limits, len: u32) -> i32;
        fn InitializeProcThreadAttributeList(
            list: *mut c_void,
            count: u32,
            flags: u32,
            size: *mut usize,
        ) -> i32;
        fn UpdateProcThreadAttribute(
            list: *mut c_void,
            flags: u32,
            attr: usize,
            value: *mut c_void,
            len: usize,
            prev: *mut c_void,
            ret: *mut usize,
        ) -> i32;
        fn DeleteProcThreadAttributeList(list: *mut c_void);
        fn CreateProcessW(
            app: *const u16,
            cmd: *mut u16,
            process_sa: *const c_void,
            thread_sa: *const c_void,
            inherit: i32,
            flags: u32,
            env: *const u16,
            cwd: *const u16,
            startup: *mut Startup,
            info: *mut Created,
        ) -> i32;
        fn AssignProcessToJobObject(job: Handle, process: Handle) -> i32;
        fn ResumeThread(thread: Handle) -> u32;
        fn TerminateJobObject(job: Handle, exit: u32) -> i32;
        fn TerminateProcess(process: Handle, code: u32) -> i32;
        fn WaitForSingleObject(handle: Handle, ms: u32) -> u32;
        fn GetExitCodeProcess(process: Handle, exit: *mut u32) -> i32;
    }

    fn check(ok: i32) -> io::Result<()> {
        if ok == 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }
    fn pipe() -> io::Result<(File, File)> {
        let (mut r, mut w) = (null_mut(), null_mut());
        // SAFETY: both handles are fresh and valid only on success.
        unsafe {
            check(CreatePipe(&mut r, &mut w, null(), 16384))?;
            Ok((File::from_raw_handle(r), File::from_raw_handle(w)))
        }
    }
    pub fn read_pipe(file: &mut File, buf: &mut [u8]) -> io::Result<usize> {
        let mut n = 0;
        // Single reader. Never issue an unbounded read on an inherited pipe.
        let ok = unsafe {
            PeekNamedPipe(
                file.as_raw_handle(),
                null_mut(),
                0,
                null_mut(),
                &mut n,
                null_mut(),
            )
        };
        if ok == 0 {
            let e = io::Error::last_os_error();
            if matches!(e.raw_os_error(), Some(109 | 232 | 233)) {
                return Ok(0);
            }
            return Err(e);
        }
        if n == 0 {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        let len = buf.len().min(n as usize);
        file.read(&mut buf[..len])
    }

    pub(super) struct Process {
        process: OwnedHandle,
        job: OwnedHandle,
    }
    impl Process {
        pub fn exited(&self) -> io::Result<bool> {
            match unsafe { WaitForSingleObject(self.process.as_raw_handle(), 0) } {
                0 => Ok(true),
                258 => Ok(false),
                _ => Err(io::Error::last_os_error()),
            }
        }
        pub fn finish(self) -> io::Result<i32> {
            // Kill all remaining descendants even if the leader already exited.
            unsafe {
                TerminateJobObject(self.job.as_raw_handle(), 1);
            }
            drop(self.job);
            let process = self.process.as_raw_handle();
            if unsafe { WaitForSingleObject(process, 2000) } != 0 {
                return Err(io::ErrorKind::TimedOut.into());
            }
            let mut code = 0;
            check(unsafe { GetExitCodeProcess(process, &mut code) })?;
            Ok(code as i32)
        }
    }

    struct Attributes {
        storage: Vec<usize>,
        initialized: bool,
    }
    impl Attributes {
        fn as_mut_ptr(&mut self) -> *mut std::ffi::c_void {
            self.storage.as_mut_ptr().cast()
        }
    }
    impl Drop for Attributes {
        fn drop(&mut self) {
            // SAFETY: the initialized list still owns its backing buffer.
            if self.initialized {
                unsafe { DeleteProcThreadAttributeList(self.as_mut_ptr()) }
            }
        }
    }
    fn quote(line: &mut String, arg: &str) {
        line.push('"');
        let mut slashes = 0;
        for c in arg.chars() {
            if c == '\\' {
                slashes += 1;
                continue;
            }
            let n = if c == '"' { slashes * 2 + 1 } else { slashes };
            line.extend(std::iter::repeat_n('\\', n));
            line.push(c);
            slashes = 0;
        }
        line.extend(std::iter::repeat_n('\\', slashes * 2));
        line.push('"');
    }
    fn wide(s: &OsStr) -> io::Result<Vec<u16>> {
        let mut w: Vec<_> = s.encode_wide().collect();
        if w.contains(&0) || w.len() >= 32767 {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        w.push(0);
        Ok(w)
    }
    fn local(path: &Path) -> io::Result<&str> {
        let s = path.to_str().ok_or(io::ErrorKind::InvalidInput)?;
        // Only canonical paths supplied by the host, never an argument.
        Ok(s.strip_prefix(r"\\?\")
            .filter(|p| p.as_bytes().get(1) == Some(&b':'))
            .unwrap_or(s))
    }

    pub fn launch(
        exe: &Path,
        args: &[String],
        cwd: &Path,
        env: Environment,
        interactive: bool,
    ) -> io::Result<Child> {
        let app = wide(OsStr::new(local(exe)?))?;
        let cwd = wide(OsStr::new(local(cwd)?))?;
        let mut line = String::new();
        quote(&mut line, local(exe)?);
        let cmd = !interactive
            && exe
                .file_name()
                .is_some_and(|n| n.eq_ignore_ascii_case("cmd.exe"));
        for (i, arg) in args.iter().enumerate() {
            line.push(' ');
            if cmd && i + 1 == args.len() {
                line.push('"');
                line.push_str(arg);
                line.push('"')
            } else if cmd {
                line.push_str(arg)
            } else {
                quote(&mut line, arg)
            }
        }
        let mut line = wide(OsStr::new(&line))?;
        let mut block = Vec::new();
        let mut vars: Vec<_> = env.into_iter().collect();
        vars.sort_by_key(|(k, _)| k.to_ascii_uppercase());
        for (key, value) in vars {
            block.extend(key.encode_utf16());
            block.push(b'=' as u16);
            block.extend(wide(&value)?);
        }
        block.push(0);
        let _guard = LAUNCH.lock().map_err(|_| io::Error::other("launch lock"))?;
        let (stdout, out) = pipe()?;
        let (stderr, err) = pipe()?;
        let (input, stdin) = if interactive {
            let (r, w) = pipe()?;
            (r, Some(w))
        } else {
            (File::open(r"\\.\NUL")?, None)
        };
        let mut handles = [
            input.as_raw_handle(),
            out.as_raw_handle(),
            err.as_raw_handle(),
        ];
        // SAFETY: all structures have Win64 ABI layout. Handle owners,
        // attribute storage and UTF-16 buffers outlive CreateProcessW.
        unsafe {
            for h in handles {
                check(SetHandleInformation(h, 1, 1))?
            }
            let job = CreateJobObjectW(null(), null());
            if job.is_null() {
                return Err(io::Error::last_os_error());
            }
            let job = OwnedHandle::from_raw_handle(job);
            let mut limits: Limits = zeroed();
            limits.flags = KILL_ON_CLOSE;
            check(SetInformationJobObject(
                job.as_raw_handle(),
                9,
                &limits,
                size_of::<Limits>() as u32,
            ))?;
            let mut size = 0;
            InitializeProcThreadAttributeList(null_mut(), 1, 0, &mut size);
            if size == 0 {
                return Err(io::Error::last_os_error());
            }
            let mut attrs = Attributes {
                storage: vec![0usize; size.div_ceil(size_of::<usize>())],
                initialized: false,
            };
            let list = attrs.as_mut_ptr();
            check(InitializeProcThreadAttributeList(list, 1, 0, &mut size))?;
            attrs.initialized = true;
            check(UpdateProcThreadAttribute(
                list,
                0,
                HANDLE_LIST,
                handles.as_mut_ptr().cast(),
                std::mem::size_of_val(&handles),
                null_mut(),
                null_mut(),
            ))?;
            let mut startup: Startup = zeroed();
            startup.cb = size_of::<Startup>() as u32;
            startup.flags = 0x100; // STARTF_USESTDHANDLES
            [startup.stdin, startup.stdout, startup.stderr] = handles;
            startup.attributes = list;
            let mut created: Created = zeroed();
            check(CreateProcessW(
                app.as_ptr(),
                line.as_mut_ptr(),
                null(),
                null(),
                1,
                CREATE_SUSPENDED
                    | EXTENDED_STARTUPINFO_PRESENT
                    | CREATE_UNICODE_ENVIRONMENT
                    | CREATE_NO_WINDOW,
                block.as_ptr(),
                cwd.as_ptr(),
                &mut startup,
                &mut created,
            ))?;
            let process = OwnedHandle::from_raw_handle(created.process);
            let thread = OwnedHandle::from_raw_handle(created.thread);
            drop((input, out, err));
            if AssignProcessToJobObject(job.as_raw_handle(), process.as_raw_handle()) == 0
                || ResumeThread(thread.as_raw_handle()) == u32::MAX
            {
                let e = io::Error::last_os_error();
                TerminateProcess(process.as_raw_handle(), 1);
                WaitForSingleObject(process.as_raw_handle(), 2000);
                return Err(e);
            }
            Ok(Child {
                tree: Tree(Some(Process { job, process })),
                stdin,
                stdout,
                stderr,
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tools::tests::Fixture;
    use std::fs;

    #[test]
    fn real_shell_uses_pinned_cwd_scrubbed_environment_and_two_drains() {
        let f = Fixture::new();
        fs::create_dir(f.path("child")).unwrap();
        let env = environment(&f.ws).unwrap();
        for unsafe_name in [
            "OPENAI_API_KEY",
            "HTTP_PROXY",
            "HTTPS_PROXY",
            "ALL_PROXY",
            "BASH_ENV",
            "PSModulePath",
            "SSH_AUTH_SOCK",
            "LD_PRELOAD",
            "NODE_OPTIONS",
            "PYTHONPATH",
        ] {
            assert!(!env.contains_key(unsafe_name))
        }
        #[cfg(windows)]
        let names = [
            "USERPROFILE",
            "HOMEDRIVE",
            "HOMEPATH",
            "USERNAME",
            "APPDATA",
            "LOCALAPPDATA",
            "PROGRAMDATA",
            "PUBLIC",
            "TEMP",
            "TMP",
        ];
        #[cfg(unix)]
        let names = ["HOME", "USER", "LOGNAME", "TMPDIR"];
        for name in names {
            let expected = env::var(name)
                .ok()
                .filter(|s| safe_value(s))
                .map(OsString::from);
            assert_eq!(env.get(name), expected.as_ref(), "{name}");
        }
        assert!(env.values().all(|v| v.to_str().is_some_and(safe_value)));
        assert!(safe_value(&"a".repeat(4096)));
        assert!(!safe_value(&"a".repeat(4097)));
        assert!(!safe_value("a\nb"));
        assert!(env.contains_key("PATH"));
        for path in env::split_paths(&env["PATH"]) {
            assert!(!sandbox::under(&path.canonicalize().unwrap(), &f.ws.root));
        }
        #[cfg(windows)]
        let command = r#"Write-Output "two words"; Write-Error 'standard-error'; Set-Content -LiteralPath proof -NoNewline -Encoding Ascii -Value ok"#;
        #[cfg(unix)]
        let command =
            r#"printf '%s\n' "two words"; printf 'standard-error\n' >&2; printf ok > proof"#;
        let t = tool(&f.ws, vec![]);
        let p = f
            .plan(&*t, json!({"command":command,"cwd":"child"}))
            .unwrap();
        assert_eq!(p.scope().risk, ToolRisk::Shell);
        assert!(p.scope().mutating);
        assert!(p
            .scope()
            .command_summary
            .as_ref()
            .unwrap()
            .ends_with(&format!(": {command}")));
        assert!(p.scope().danger_reason.is_none());
        assert!(!f.path("child/proof").exists());
        let r = p.execute(&f.ctx()).unwrap();
        assert!(!r.is_error, "{}", r.output);
        assert!(
            r.output.contains("two words") && r.output.contains("standard-error"),
            "{}",
            r.output
        );
        assert_eq!(fs::read(f.path("child/proof")).unwrap(), b"ok");
        assert_eq!(f.ws.memory.used(), 0);
    }

    #[test]
    fn preview_is_single_line_and_only_the_display_is_truncated() {
        let f = Fixture::new();
        let t = tool(&f.ws, vec!["Deploy  Live".into()]);
        let p = f
            .plan(
                &*t,
                json!({"command":"  echo\t \x1bHello\r\n\u{202e}中\u{2066} \u{2069}文  "}),
            )
            .unwrap();
        let summary = p.scope().command_summary.as_deref().unwrap();
        assert!(summary.ends_with(": echo Hello 中 文"));
        assert!(!summary.contains(char::is_control));
        for (suffix, expected) in [
            ("; rm -rf /", None),
            ("; DEPLOY\tlive", Some("custom danger rule: Deploy  Live")),
        ] {
            let command = format!("echo {}{suffix}", "界".repeat(120));
            let p = f.plan(&*t, json!({"command":command})).unwrap();
            let summary = p.scope().command_summary.as_ref().unwrap();
            let preview = summary.split_once(": ").unwrap().1;
            assert!(preview.len() <= 240);
            let (head, tail) = preview.split_once(" ... ").unwrap();
            assert!(head.starts_with("echo 界") && head.ends_with('界'));
            assert!(tail.starts_with('界'));
            assert!(tail.ends_with(&format!(
                "{} ({} bytes)",
                suffix.replace('\t', " "),
                command.len()
            )));
            let reason = p.scope().danger_reason.as_deref().unwrap();
            if let Some(expected) = expected {
                assert_eq!(reason, expected);
            }
        }
    }

    #[test]
    fn approval_preview_keeps_a_trailing_command_and_counts_original_bytes() {
        let exe = Path::new("sh");
        let exact = "x".repeat(240);
        assert_eq!(command_summary(exe, &exact), format!("sh: {exact}"));
        let command = format!("echo {}; rm -rf /", "a".repeat(250));
        let summary = command_summary(exe, &command);
        assert!(summary.starts_with("sh: echo aaa"));
        assert!(summary.contains(" ... "));
        assert!(summary.ends_with(&format!("; rm -rf / ({} bytes)", command.len())));
        let command = format!("echo {};\r\n\x1b\u{202e}  rm -rf /", "🧪".repeat(100));
        let summary = command_summary(exe, &command);
        assert!(summary.contains("🧪 ... 🧪"));
        assert!(summary.ends_with(&format!("; rm -rf / ({} bytes)", command.len())));
        assert!(!summary.contains(['\r', '\n', '\x1b', '\u{202e}']));
    }

    #[test]
    fn truncation_keeps_both_ends_on_utf8_boundaries() {
        let mut cap = Capture::default();
        cap.add(b"HEAD");
        cap.add("中文".repeat(10000).as_bytes());
        cap.add(b"TAIL");
        let (output, truncated) = cap.render(100);
        assert!(truncated && output.len() <= 100);
        assert!(output.starts_with("HEAD") && output.ends_with("TAIL"));
        assert!(output.contains("omitted"));
    }

    fn grandchild(wait: bool) -> String {
        #[cfg(windows)]
        let mut command = String::from(
            r#"
$child = Start-Process -FilePath (Get-Process -Id $PID).Path -ArgumentList '-NoProfile -NonInteractive -Command "Start-Sleep -Seconds 4; Set-Content -LiteralPath late -Value bad"' -NoNewWindow -PassThru
Set-Content -LiteralPath started -Encoding Ascii -Value $child.Id
"#,
        );
        #[cfg(unix)]
        let mut command = String::from("(sleep 3.5; echo bad > late) & echo $! > started\n");
        if wait {
            #[cfg(windows)]
            command.push_str("Start-Sleep -Seconds 30");
            #[cfg(unix)]
            command.push_str("wait");
        }
        command
    }

    #[test]
    fn cancellation_during_execution_is_paired_and_reaped() {
        let f = Fixture::new();
        let shell = tool(&f.ws, vec![]);
        let p = f
            .plan(&*shell, json!({"command":grandchild(true)}))
            .unwrap();
        let started = f.path("started");
        let start = Instant::now();
        let output = thread::scope(|s| {
            s.spawn(|| {
                while !started.exists() && start.elapsed() < Duration::from_secs(6) {
                    thread::sleep(POLL)
                }
                f.control().cancel();
            });
            p.execute(&f.ctx()).unwrap()
        });
        assert!(started.exists());
        assert!(output.is_error);
        assert_eq!(output.output, "cancelled");
        assert_eq!(output.call_id, "test-1");
        assert_eq!(f.ws.memory.used(), 0);
    }

    #[test]
    fn timeout_and_normal_exit_kill_the_actual_grandchild() {
        let f = Fixture::new();
        let shell = tool(&f.ws, vec![]);
        for wait in [true, false] {
            let now = Instant::now();
            let r = f
                .run(
                    &*shell,
                    json!({"command":grandchild(wait),"timeout_ms":if wait{2000}else{6000}}),
                )
                .unwrap();
            assert_eq!(r.is_error, wait, "{}", r.output);
            if wait {
                assert!(r.output.contains("timeout"), "{}", r.output)
            }
            let pid = fs::read_to_string(f.path("started"))
                .unwrap()
                .trim()
                .parse::<u32>()
                .unwrap();
            assert!(pid > 0);
            #[cfg(windows)]
            {
                use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle, RawHandle};
                #[link(name = "kernel32")]
                extern "system" {
                    fn OpenProcess(access: u32, inherit: i32, pid: u32) -> RawHandle;
                    fn WaitForSingleObject(handle: RawHandle, ms: u32) -> u32;
                }
                let handle = unsafe { OpenProcess(0x100000, 0, pid) };
                if !handle.is_null() {
                    let handle = unsafe { OwnedHandle::from_raw_handle(handle) };
                    assert_eq!(
                        unsafe { WaitForSingleObject(handle.as_raw_handle(), 1000) },
                        0
                    )
                } else {
                    assert_eq!(io::Error::last_os_error().raw_os_error(), Some(87))
                }
            }
            #[cfg(target_os = "linux")]
            {
                thread::sleep(Duration::from_millis(100));
                if let Ok(state) = fs::read_to_string(format!("/proc/{pid}/stat")) {
                    assert!(state.contains(") Z ") || state.contains(") X "))
                }
            }
            assert!(!f.path("late").exists());
            assert!(now.elapsed() < Duration::from_secs(5));
            fs::remove_file(f.path("started")).unwrap();
        }
    }
}
