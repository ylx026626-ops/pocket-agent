//! Two bounded workers. Only the reader interprets stdout. It also
//! answers unsolicited requests while the coordinator is idle or blocked.
use super::*;
use crate::tools::shell::{self, Tree, POLL};
use serde::Serialize;
use std::fs::File;
use std::io::{self, Write};
use std::sync::{
    mpsc::{self, Receiver, SyncSender},
    OnceLock,
};
use std::thread::{self, JoinHandle};

const LINE: usize = 1024 * 1024;
const FRAMING: PocketError = PocketError::Mcp("invalid RPC frame");

#[derive(Default)]
pub(super) struct Signals {
    pub failed: OnceLock<(Instant, &'static str)>,
    pub writer_failed: OnceLock<(Instant, &'static str)>,
    pub dirty: AtomicBool,
    closing: AtomicBool,
    waiting: AtomicU64,
    writing: Mutex<Option<Instant>>,
}
impl Signals {
    pub fn fail(&self, code: &'static str) {
        let _ = self.failed.set((Instant::now(), code));
    }
    fn live(&self) -> bool {
        self.failed.get().is_none() && !self.closing.load(Ordering::Acquire)
    }
}

pub(super) struct Reply {
    pub result: Value,
    pub error: bool,
    pub permit: MemoryPermit,
}

const QUEUED: u8 = 0;
const WRITING: u8 = 1;
const CANCELLED: u8 = 2;

#[derive(Default)]
struct FrameState {
    phase: std::sync::atomic::AtomicU8,
    cancelled: AtomicBool,
}

impl FrameState {
    fn cancel(&self) -> bool {
        self.cancelled.store(true, Ordering::Release);
        self.claim(CANCELLED)
    }

    // Only one side may win ownership of an unsent frame.
    fn claim(&self, next: u8) -> bool {
        self.phase
            .compare_exchange(QUEUED, next, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }
}

struct Frame {
    state: Arc<FrameState>,
    bytes: Vec<u8>,
    deadline: Instant,
    flushed: Option<SyncSender<()>>,
    _permit: MemoryPermit,
}

struct Link {
    signals: Arc<Signals>,
    tree: Mutex<Tree>,
    memory: Arc<MemoryBudget>,
    send: SyncSender<Frame>,
}
impl Link {
    fn send(
        &self,
        value: impl Serialize,
        deadline: Instant,
        control: Option<RunControl<'_>>,
        flushed: Option<SyncSender<()>>,
    ) -> Result<Arc<FrameState>> {
        let mut size = Counter::new(LINE);
        serde_json::to_writer(&mut size, &value).map_err(|_| PocketError::Limit("MCP frame"))?;
        let permit = self.memory.reserve(size.len + 1)?;
        let mut bytes = Vec::with_capacity(size.len + 1);
        serde_json::to_writer(&mut bytes, &value)?;
        bytes.push(b'\n');
        let state = Arc::new(FrameState::default());
        if let Some(c) = control {
            c.remaining()?;
        }
        if !self.signals.live() || self.signals.writer_failed.get().is_some() {
            return Err(UNAVAILABLE);
        }
        self.send
            .try_send(Frame {
                state: state.clone(),
                bytes,
                deadline,
                flushed,
                _permit: permit,
            })
            .map_err(|_| UNAVAILABLE)?;
        Ok(state)
    }
    fn stop(&self) {
        if let Ok(mut tree) = self.tree.lock() {
            let _ = tree.finish();
        }
    }
    fn write_loop(&self, mut pipe: File, frames: &Receiver<Frame>) -> Result<()> {
        'frames: while self.signals.live() {
            let frame = match frames.recv_timeout(POLL) {
                Ok(f) => f,
                Err(mpsc::RecvTimeoutError::Timeout) => continue,
                Err(_) => break,
            };
            if !frame.state.claim(WRITING) {
                continue;
            }
            *self.signals.writing.lock().map_err(|_| UNAVAILABLE)? = Some(frame.deadline);
            let mut bytes = frame.bytes.as_slice();
            while !bytes.is_empty() {
                if !self.signals.live() {
                    return Err(UNAVAILABLE);
                }
                if Instant::now() >= frame.deadline {
                    return Err(PocketError::Timeout);
                }
                // Cancellation can win after dequeue, even when the OS
                // returned WouldBlock on the first attempt.
                if bytes.len() == frame.bytes.len() && frame.state.cancelled.load(Ordering::Acquire)
                {
                    *self.signals.writing.lock().map_err(|_| UNAVAILABLE)? = None;
                    continue 'frames;
                }
                match pipe.write(bytes) {
                    Ok(0) => return Err(UNAVAILABLE),
                    Ok(n) => bytes = &bytes[n..],
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => thread::sleep(POLL),
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) => return Err(e.into()),
                }
            }
            pipe.flush()?;
            *self.signals.writing.lock().map_err(|_| UNAVAILABLE)? = None;
            if let Some(done) = frame.flushed {
                let _ = done.try_send(());
            }
        }
        Ok(())
    }

    fn dispatch(&self, line: &[u8], replies: &SyncSender<Reply>) -> Result<()> {
        // Reserve object/array expansion before parsing, including small
        // objects with many keys. Do not count punctuation in string values.
        let mut bytes = 2 * line.len() + 1024;
        let (mut quoted, mut escape, mut depth) = (false, false, 0usize);
        for b in line {
            if escape {
                escape = false;
                continue;
            }
            if quoted && *b == b'\\' {
                escape = true;
                continue;
            }
            if *b == b'"' {
                quoted = !quoted;
                continue;
            }
            if !quoted {
                match b {
                    b'{' | b'[' => {
                        depth += 1;
                        if depth > 48 {
                            return Err(FRAMING);
                        }
                        bytes += 768
                    }
                    b'}' | b']' => depth = depth.saturating_sub(1),
                    b',' | b':' => bytes += 128,
                    _ => (),
                }
            }
        }
        let permit = self.memory.reserve(bytes)?;
        let mut frame = unique_json(line).map_err(|_| FRAMING)?;
        if frame.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
            return Err(FRAMING);
        }
        if let Some(method) = frame.get("method") {
            let method = method.as_str().ok_or(FRAMING)?;
            if frame.get("result").is_some() || frame.get("error").is_some() {
                return Err(FRAMING);
            }
            if let Some(id) = frame.get("id") {
                if !(id.is_i64() || id.is_u64() || id.as_str().is_some_and(|s| s.len() <= 256)) {
                    return Err(FRAMING);
                }
                let answer = if method == "ping" {
                    json!({"jsonrpc":"2.0","id":id,"result":{}})
                } else {
                    json!({"jsonrpc":"2.0","id":id,"error":{"code":-32601,"message":"Method not found"}})
                };
                if let Err(e) =
                    self.send(answer, Instant::now() + Duration::from_secs(2), None, None)
                {
                    // A peer that closed stdin can still send its final response.
                    if self.signals.writer_failed.get().is_none() {
                        return Err(e);
                    }
                }
            } else if method == "notifications/tools/list_changed" {
                self.signals.dirty.store(true, Ordering::Release);
            }
            return Ok(());
        }
        let id = frame
            .get("id")
            .and_then(Value::as_u64)
            .filter(|i| *i != 0)
            .ok_or(FRAMING)?;
        let error = frame.get("error").is_some();
        if error == frame.get("result").is_some()
            || error && (!frame["error"]["code"].is_i64() || !frame["error"]["message"].is_string())
        {
            return Err(FRAMING);
        }
        self.signals
            .waiting
            .compare_exchange(id, 0, Ordering::AcqRel, Ordering::Acquire)
            .map_err(|_| FRAMING)?;
        let result = if error {
            Value::Null
        } else {
            frame["result"].take()
        };
        replies
            .try_send(Reply {
                result,
                error,
                permit,
            })
            .map_err(|_| FRAMING)
    }

    fn read_loop(
        &self,
        mut pipe: File,
        mut stderr: File,
        replies: SyncSender<Reply>,
    ) -> Result<()> {
        let mut line = Vec::new();
        let mut charge = None;
        let mut buf = [0; 8192];
        let mut drain_until = None;
        while self.signals.live() {
            if let Some((at, _)) = self.signals.writer_failed.get() {
                drain_until.get_or_insert(*at + Duration::from_millis(500));
            } else if self
                .signals
                .writing
                .lock()
                .map_err(|_| UNAVAILABLE)?
                .is_some_and(|d| Instant::now() >= d)
            {
                return Err(PocketError::Timeout);
            }
            // An exited leader can still have a complete reply in its pipe.
            // Descendants may hold the pipe open, so never wait indefinitely.
            if drain_until.is_none() && self.tree.lock().map_err(|_| UNAVAILABLE)?.exited()? {
                drain_until = Some(Instant::now() + Duration::from_millis(500));
            }
            if drain_until.is_some_and(|end| Instant::now() >= end) {
                return Err(UNAVAILABLE);
            }
            // Fair, nonblocking stderr drain. Never parse server diagnostics.
            let progress = match shell::read_pipe(&mut stderr, &mut buf) {
                Ok(n) => n > 0,
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                    ) =>
                {
                    false
                }
                Err(e) => return Err(e.into()),
            };
            match shell::read_pipe(&mut pipe, &mut buf) {
                Ok(0) => return Err(UNAVAILABLE),
                Ok(n) => {
                    for part in buf[..n].split_inclusive(|b| *b == b'\n') {
                        let frag = part.strip_suffix(b"\n").unwrap_or(part);
                        let need = line.len() + frag.len();
                        if need > LINE {
                            return Err(FRAMING);
                        }
                        if need > line.capacity() {
                            let cap = need.next_power_of_two().max(8192);
                            let permit = self.memory.reserve(cap)?;
                            line.reserve_exact(cap - line.len());
                            charge = Some(permit);
                        }
                        line.extend_from_slice(frag);
                        if part.ends_with(b"\n") {
                            self.dispatch(&line, &replies)?;
                            line.clear();
                            if line.capacity() > 32768 {
                                line = Vec::new();
                                charge = None;
                            }
                        }
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    if !progress {
                        thread::sleep(POLL);
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e.into()),
            }
        }
        drop(charge);
        Ok(())
    }
}

#[cfg(windows)]
fn cancel_writer(writer: &JoinHandle<()>) {
    use std::os::windows::io::{AsRawHandle, RawHandle};
    #[link(name = "kernel32")]
    extern "system" {
        fn CancelSynchronousIo(thread: RawHandle) -> i32;
    }
    // SAFETY: the join handle owns the worker throughout the call.
    unsafe {
        CancelSynchronousIo(writer.as_raw_handle());
    }
}

pub(super) struct Client {
    link: Arc<Link>,
    receivers: Receiver<Reply>,
    writer: Option<JoinHandle<()>>,
    reader: Option<JoinHandle<()>>,
    _permit: MemoryPermit,
}

impl Client {
    pub fn start(core: &Core, signals: Arc<Signals>) -> Result<Self> {
        let memory = core.ws.memory.clone();
        // Only the reader runs the JSON decoder. The writer just pumps
        // already serialized bytes. Leave room for a model call and tool I/O.
        const WRITE_STACK: usize = 256 * 1024;
        let permit = memory.reserve(128 * 1024)?;
        let read_stack = memory.reserve(MIN_WORKER_STACK_BYTES)?;
        let write_stack = memory.reserve(WRITE_STACK)?;
        drop(memory.reserve(5 * 512 * 1024)?);
        let child = shell::spawn(
            &core.ws,
            &core.cfg.command,
            &core.cfg.args,
            &core.ws.root,
            true,
        )?;
        #[cfg(test)]
        let child = super::tests::skip_harness_banner(core, child)?;
        let stdin = child.stdin.ok_or(UNAVAILABLE)?;
        let (send, frames) = mpsc::sync_channel(8);
        let (replies, receivers) = mpsc::sync_channel(1);
        let link = Arc::new(Link {
            signals,
            tree: Mutex::new(child.tree),
            memory,
            send,
        });
        let mut client = Self {
            link: link.clone(),
            receivers,
            writer: None,
            reader: None,
            _permit: permit,
        };
        let write = link.clone();
        client.writer = Some(
            thread::Builder::new()
                .stack_size(WRITE_STACK)
                .spawn(move || {
                    let _stack = write_stack;
                    if let Err(e) = write.write_loop(stdin, &frames) {
                        // Publish before disconnecting the queue. Only the reader
                        // ends an outstanding RPC after its bounded stdout drain.
                        let _ = write.signals.writer_failed.set((Instant::now(), e.code()));
                    }
                })?,
        );
        client.reader = Some(
            thread::Builder::new()
                .stack_size(MIN_WORKER_STACK_BYTES)
                .spawn(move || {
                    let _stack = read_stack;
                    let result = link.read_loop(child.stdout, child.stderr, replies);
                    if !link.signals.closing.load(Ordering::Acquire) {
                        link.signals
                            .fail(result.err().as_ref().map_or("mcp", PocketError::code));
                        link.stop();
                    }
                })?,
        );
        Ok(client)
    }
    pub fn initialized(&self, c: RunControl<'_>) -> Result<()> {
        c.remaining()?;
        self.link
            .send(
                json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
                c.deadline,
                Some(c),
                None,
            )
            .map(drop)
    }

    pub fn rpc(
        &self,
        core: &Core,
        method: &str,
        params: impl Serialize,
        c: RunControl<'_>,
    ) -> Result<Reply> {
        #[derive(Serialize)]
        struct Request<'a, T> {
            jsonrpc: &'a str,
            id: u64,
            method: &'a str,
            params: T,
        }
        c.remaining()?;
        if core.stopped.load(Ordering::Acquire) || !self.link.signals.live() {
            return Err(UNAVAILABLE);
        }
        let id = core
            .next
            .try_update(Ordering::AcqRel, Ordering::Acquire, |id| id.checked_add(1))
            .map_err(|_| UNAVAILABLE)?;
        self.link
            .signals
            .waiting
            .compare_exchange(0, id, Ordering::AcqRel, Ordering::Acquire)
            .map_err(|_| FRAMING)?;
        let frame = self.link.send(
            Request {
                jsonrpc: "2.0",
                id,
                method,
                params,
            },
            c.deadline,
            Some(c),
            None,
        )?;
        loop {
            let left = match c.remaining() {
                Ok(d) => d,
                Err(e) => {
                    let unsent = frame.cancel();
                    let pending = self.link.signals.waiting.swap(0, Ordering::AcqRel) == id;
                    if pending && !unsent && method != "initialize" {
                        let (sent, ack) = mpsc::sync_channel(1);
                        let timeout = Duration::from_millis(25);
                        let notification = json!({"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":id}});
                        if self
                            .link
                            .send(notification, Instant::now() + timeout, None, Some(sent))
                            .is_ok()
                        {
                            let _ = ack.recv_timeout(timeout);
                        }
                    }
                    return Err(e);
                }
            };
            if core.stopped.load(Ordering::Acquire) {
                frame.cancel();
                return Err(PocketError::Cancelled);
            }
            match self.receivers.recv_timeout(left.min(POLL)) {
                Ok(reply) => return Ok(reply),
                Err(mpsc::RecvTimeoutError::Timeout) if self.link.signals.live() => (),
                _ => {
                    frame.cancel();
                    return self.receivers.try_recv().map_err(|_| UNAVAILABLE);
                }
            }
        }
    }
    pub fn shutdown(&mut self, graceful: bool) {
        if self.link.signals.closing.swap(true, Ordering::AcqRel) {
            return;
        }
        // The writer observes closing, drops stdin and lets the server exit.
        // A blocked OS write is released by the enforced job/group teardown.
        if graceful {
            let end = Instant::now() + Duration::from_millis(500);
            while Instant::now() < end
                && self
                    .link
                    .tree
                    .lock()
                    .is_ok_and(|t| matches!(t.exited(), Ok(false)))
            {
                thread::sleep(POLL);
            }
        }
        self.link.stop();
        if let Some(writer) = self.writer.take() {
            #[cfg(windows)]
            {
                // Cover the race between the liveness check and WriteFile.
                // A detached late exit still owns its stack reservation.
                let end = Instant::now() + Duration::from_millis(500);
                while !writer.is_finished() && Instant::now() < end {
                    cancel_writer(&writer);
                    thread::sleep(POLL);
                }
            }
            if !cfg!(windows) || writer.is_finished() {
                let _ = writer.join();
            }
        }
        if let Some(reader) = self.reader.take() {
            let _ = reader.join();
        }
    }
}
impl Drop for Client {
    fn drop(&mut self) {
        self.shutdown(false)
    }
}

#[test]
fn cancelled_frame_cannot_be_claimed_by_writer() {
    let frame = FrameState::default();
    assert!(frame.cancel());
    assert!(!frame.claim(WRITING));
    let started = FrameState::default();
    assert!(started.claim(WRITING));
    assert!(!started.cancel());
    assert!(started.cancelled.load(Ordering::Acquire));
}
