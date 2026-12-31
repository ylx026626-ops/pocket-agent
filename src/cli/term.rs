//! Fallible terminal I/O. Signal handlers touch only the process cancellation bit.
use crate::types::*;
use std::fmt;
use std::io::{self, BufRead, IsTerminal, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;
use zeroize::Zeroizing;

pub(super) static CANCELLED: AtomicBool = AtomicBool::new(false);
static TERMINATING: AtomicBool = AtomicBool::new(false);

#[derive(Clone, Copy, PartialEq)]
pub(super) enum Mode {
    Local,
    Chat,
    Exec,
    Json,
}

#[derive(Default)]
struct Output {
    buffer: Vec<u8>,
    broken: bool,
    failed: bool,
}

impl Output {
    fn write(
        &mut self,
        mut writer: impl Write,
        args: fmt::Arguments<'_>,
        cancelled: &AtomicBool,
    ) -> Result<()> {
        if self.failed {
            return Err(PocketError::Cancelled);
        }
        self.buffer.clear();
        let result = write!(self.buffer, "{args}")
            .and_then(|_| writer.write_all(&self.buffer))
            .and_then(|_| writer.flush());
        if self.buffer.capacity() > 32 * 1024 {
            self.buffer = Vec::new();
        }
        if let Err(e) = result {
            self.failed = true;
            self.broken = e.kind() == io::ErrorKind::BrokenPipe;
            RunControl {
                cancelled,
                deadline: Instant::now(),
            }
            .cancel();
            return Err(e.into());
        }
        Ok(())
    }
}

pub(super) struct Terminal {
    pub mode: Mode,
    pub approval_mode: ApprovalMode,
    pub yes: bool,
    pub color: bool,
    pub deadline: Option<Instant>,
    output: Output,
    console: Option<os::Console>,
    visible: String,
}

impl Terminal {
    pub fn new(mode: Mode) -> Self {
        Self {
            mode,
            approval_mode: ApprovalMode::Auto,
            yes: false,
            color: false,
            deadline: None,
            output: Output::default(),
            console: None,
            visible: String::new(),
        }
    }

    pub fn enable(&mut self, no_color: bool, yes: bool) -> Result<()> {
        TERMINATING.store(false, Ordering::Release);
        CANCELLED.store(false, Ordering::Release);
        self.yes = yes;
        let mut color = self.mode == Mode::Chat
            && !no_color
            && std::env::var_os("NO_COLOR").is_none()
            && io::stdout().is_terminal();
        self.console = Some(os::Console::install(&mut color)?);
        self.color = color;
        Ok(())
    }

    pub fn restore(&mut self) -> Result<()> {
        if let Some(console) = self.console.take() {
            console.restore()?;
        }
        Ok(())
    }

    pub fn text_delta(&mut self, text: &str) -> Result<()> {
        self.visible.clear();
        if self.color {
            self.visible.push_str("\x1b[96m");
        }
        self.visible.extend(
            text.chars()
                .map(|c| if c == '\n' { c } else { safe_char(c) }),
        );
        if self.color {
            self.visible.push_str("\x1b[0m");
        }
        let result = self.output.write(
            io::stdout().lock(),
            format_args!("{}", self.visible),
            &CANCELLED,
        );
        if self.visible.capacity() > 32 * 1024 {
            self.visible = String::new();
        }
        result
    }

    pub fn broken(&self) -> bool {
        self.output.broken
    }
    pub fn failed(&self) -> bool {
        self.output.failed
    }

    pub fn out(&mut self, args: fmt::Arguments<'_>) -> Result<()> {
        self.output.write(io::stdout().lock(), args, &CANCELLED)
    }

    pub fn line(&mut self, args: fmt::Arguments<'_>) -> Result<()> {
        self.out(format_args!("{args}\n"))
    }

    pub fn err(&mut self, args: fmt::Arguments<'_>) -> Result<()> {
        self.output.write(io::stderr().lock(), args, &CANCELLED)
    }

    pub fn answer(&mut self, prompt: fmt::Arguments<'_>) -> Result<String> {
        if self.mode == Mode::Exec || self.mode == Mode::Json || !interactive() {
            return Ok(String::new());
        }
        self.err(prompt)?;
        let answer = if let Some(deadline) = self.deadline {
            let answer = os::timed_answer(RunControl {
                cancelled: &CANCELLED,
                deadline,
            });
            if cfg!(windows) || answer.is_err() {
                self.err(format_args!("\n"))?;
            }
            answer?
        } else {
            console_line(32)?.unwrap_or_default()
        };
        check_cancel()?;
        Ok(answer.trim().to_ascii_lowercase())
    }

    pub fn confirm(&mut self, prompt: fmt::Arguments<'_>) -> Result<bool> {
        Ok(matches!(
            self.answer(format_args!("{prompt} [y/N] "))?.as_str(),
            "y" | "yes"
        ))
    }

    pub fn secret(&mut self, label: &str, key: bool) -> Result<Zeroizing<String>> {
        if !interactive() || matches!(self.mode, Mode::Exec | Mode::Json) {
            return Err(PocketError::VaultLocked);
        }
        let limit = if key { 8192 } else { 1024 };
        let secret = if key {
            SecretInput::api_key()
        } else {
            SecretInput::passphrase()
        };
        let mut buf = Zeroizing::new(vec![0u8; limit + 2]);
        let guard = os::NoEcho::enter()?;
        let read = self
            .err(format_args!("{label} "))
            .and_then(|_| os::secret_line(&mut buf));
        guard.restore()?;
        self.err(format_args!("\n"))?;
        check_cancel()?;
        finish_secret(&buf[..read?], secret)
    }
}

fn finish_secret(bytes: &[u8], mut secret: SecretInput) -> Result<Zeroizing<String>> {
    let end = bytes
        .iter()
        .position(|b| *b == b'\n')
        .ok_or(PocketError::Limit("secret input incomplete"))?;
    let bytes = &bytes[..end];
    if bytes.contains(&3) {
        return Err(PocketError::Cancelled);
    }
    let text = std::str::from_utf8(bytes).map_err(|_| PocketError::VaultFormat)?;
    secret.push_str(text.strip_suffix('\r').unwrap_or(text))?;
    secret.finish()
}

pub fn check_cancel() -> Result<()> {
    if CANCELLED.load(Ordering::Acquire) || TERMINATING.load(Ordering::Acquire) {
        Err(PocketError::Cancelled)
    } else {
        Ok(())
    }
}

fn interactive() -> bool {
    io::stdin().is_terminal() && io::stderr().is_terminal()
}

pub(super) fn console_line(limit: usize) -> Result<Option<String>> {
    if io::stdin().is_terminal() {
        return os::tty_line(limit, None);
    }
    #[cfg(unix)]
    return read_line(&mut io::stdin().lock(), limit);
    #[cfg(windows)]
    {
        // Keep read-ahead between prompts without blocking on an empty pipe.
        static INPUT: std::sync::OnceLock<std::sync::Mutex<io::BufReader<os::Redirected>>> =
            std::sync::OnceLock::new();
        let mut reader = INPUT
            .get_or_init(|| std::sync::Mutex::new(io::BufReader::new(os::Redirected)))
            .lock()
            .map_err(|_| PocketError::Tool("stdin unavailable"))?;
        let result = read_line(&mut *reader, limit);
        check_cancel()?;
        result
    }
}

#[cfg(windows)]
pub(super) fn exec_input(limit: usize) -> Result<String> {
    if !io::stdin().is_terminal() {
        let result = super::exec::stdin_prompt(os::Redirected);
        check_cancel()?;
        return result;
    }
    let mut prompt = String::new();
    while let Some(line) = os::tty_line(limit.saturating_sub(prompt.len()), None)? {
        prompt.push_str(&line);
        prompt.push('\n');
        if prompt.len() > limit {
            return Err(PocketError::Config("empty or oversized exec prompt"));
        }
    }
    super::exec::stdin_prompt(prompt.as_bytes())
}

/// Drain even an oversized line so its suffix can never be interpreted as consent.
pub(super) fn read_line(input: &mut impl BufRead, limit: usize) -> Result<Option<String>> {
    let mut line = Vec::new();
    let mut overflow = false;
    loop {
        let available = input.fill_buf()?;
        if available.is_empty() {
            if line.is_empty() && !overflow {
                return Ok(None);
            }
            break;
        }
        let end = available.iter().position(|b| *b == b'\n');
        let n = end.unwrap_or(available.len());
        overflow |= n > limit.saturating_sub(line.len());
        if !overflow {
            line.extend_from_slice(&available[..n]);
        }
        input.consume(n + usize::from(end.is_some()));
        if end.is_some() {
            break;
        }
    }
    if overflow {
        return Err(PocketError::Limit("input line too long"));
    }
    if line.last() == Some(&b'\r') {
        line.pop();
    }
    String::from_utf8(line)
        .map(Some)
        .map_err(|_| PocketError::Config("expected UTF-8 input"))
}

// Never let untrusted text program the terminal or spoof an approval line.
pub(super) fn safe(s: &str) -> String {
    s.chars().map(safe_char).collect()
}

fn safe_char(c: char) -> char {
    if c.is_control() || matches!(c,'\u{202a}'..='\u{202e}'|'\u{2066}'..='\u{2069}') {
        '\u{fffd}'
    } else {
        c
    }
}

#[cfg(windows)]
mod os {
    use super::*;
    use std::ffi::c_void;
    use zeroize::Zeroize;

    type Handle = *mut c_void;
    const STD_INPUT: u32 = -10i32 as u32;
    const STD_OUTPUT: u32 = -11i32 as u32;
    const ENABLE_VIRTUAL_TERMINAL_PROCESSING: u32 = 4;
    const ENABLE_PROCESSED_INPUT: u32 = 1;
    const ENABLE_LINE_INPUT: u32 = 2;
    const ENABLE_ECHO_INPUT: u32 = 4;
    const ERROR_OPERATION_ABORTED: i32 = 995;

    // INPUT_RECORD's largest variant is the 16-byte KEY_EVENT_RECORD.
    // Only inspect the payload when the event type is KEY_EVENT (1).
    #[repr(C)]
    #[derive(Default)]
    struct InputRecord {
        kind: u16,
        down: i32,
        repeat: u16,
        virtual_key: u16,
        scan: u16,
        character: u16,
        modifiers: u32,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetStdHandle(which: u32) -> Handle;
        fn GetConsoleMode(handle: Handle, mode: *mut u32) -> i32;
        fn SetConsoleMode(handle: Handle, mode: u32) -> i32;
        fn SetConsoleCtrlHandler(handler: extern "system" fn(u32) -> i32, add: i32) -> i32;
        fn SetLastError(error: u32);
        fn WaitForSingleObject(handle: Handle, timeout: u32) -> u32;
        fn FlushConsoleInputBuffer(handle: Handle) -> i32;
        fn GetFileType(handle: Handle) -> u32;
        fn PeekNamedPipe(
            handle: Handle,
            buf: *mut u8,
            len: u32,
            read: *mut u32,
            avail: *mut u32,
            left: *mut u32,
        ) -> i32;
        fn ReadFile(
            handle: Handle,
            buf: *mut u8,
            len: u32,
            read: *mut u32,
            overlapped: Handle,
        ) -> i32;
        fn ReadConsoleW(
            handle: Handle,
            buffer: *mut u16,
            chars_to_read: u32,
            chars_read: *mut u32,
            input_control: *const c_void,
        ) -> i32;
        fn ReadConsoleInputW(
            handle: Handle,
            record: *mut InputRecord,
            count: u32,
            read: *mut u32,
        ) -> i32;
    }

    pub(super) struct Redirected;
    impl io::Read for Redirected {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            use std::ptr::null_mut;
            if buf.is_empty() {
                return Ok(0);
            }
            // SAFETY: the sole stdin reader borrows the process input handle.
            let handle = unsafe { GetStdHandle(STD_INPUT) };
            let pipe = unsafe { GetFileType(handle) } == 3;
            let mut len = buf.len().min(8192) as u32;
            loop {
                if check_cancel().is_err() {
                    return Err(io::ErrorKind::ConnectionAborted.into());
                }
                if pipe {
                    let mut avail = 0;
                    if unsafe {
                        PeekNamedPipe(handle, null_mut(), 0, null_mut(), &mut avail, null_mut())
                    } == 0
                    {
                        return pipe_end();
                    }
                    if avail == 0 {
                        std::thread::sleep(std::time::Duration::from_millis(25));
                        continue;
                    }
                    len = len.min(avail);
                }
                let mut n = 0;
                if unsafe { ReadFile(handle, buf.as_mut_ptr(), len, &mut n, null_mut()) } == 0 {
                    return pipe_end();
                }
                return Ok(n as usize);
            }
        }
    }

    fn pipe_end() -> io::Result<usize> {
        let err = io::Error::last_os_error();
        if matches!(err.raw_os_error(), Some(109 | 232 | 233)) {
            Ok(0)
        } else {
            Err(err)
        }
    }

    // The single console reader may switch between chat, consent and secrets.
    // A pasted LF can arrive after the next prompt and intervening key-up events.
    static PENDING_CR: AtomicBool = AtomicBool::new(false);

    // A raw Ctrl-C may reach any of the three readers without a CTRL_C_EVENT.
    fn checked_key(code: u16) -> Result<u16> {
        if code == 3 {
            CANCELLED.store(true, Ordering::Release);
            return Err(PocketError::Cancelled);
        }
        Ok(code)
    }

    fn character_event(record: &mut InputRecord, pending_cr: &AtomicBool) -> bool {
        if record.kind != 1 || record.down == 0 || record.character == 0 || record.repeat == 0 {
            return false;
        }
        if pending_cr.swap(record.character == 13, Ordering::Relaxed) && record.character == 10 {
            record.repeat -= 1;
        }
        record.repeat != 0
    }

    fn read_event(handle: Handle, timeout: u32, record: &mut InputRecord) -> Result<bool> {
        match unsafe { WaitForSingleObject(handle, timeout) } {
            0x102 => return Ok(false), // WAIT_TIMEOUT
            0 => {}
            _ => return Err(io::Error::last_os_error().into()),
        }
        // SAFETY: one writable INPUT_RECORD and a borrowed console handle.
        // Reading one event avoids blocking past the deadline after a mouse
        // event, key-up or partially typed line.
        let mut n = 0;
        if unsafe { ReadConsoleInputW(handle, record, 1, &mut n) } == 0 {
            return Err(io::Error::last_os_error().into());
        }
        Ok(n != 0 && character_event(record, &PENDING_CR))
    }

    pub(super) fn tty_line(
        limit: usize,
        control: Option<RunControl<'_>>,
    ) -> Result<Option<String>> {
        if control.is_none() {
            // Let the console edit and echo the line, including IME and wide characters.
            let guard = NoEcho::change(
                STD_INPUT,
                ENABLE_PROCESSED_INPUT | ENABLE_LINE_INPUT | ENABLE_ECHO_INPUT,
                0,
            )?;
            PENDING_CR.store(false, Ordering::Relaxed);
            // SAFETY: the guard borrows stdin and the buffer holds exactly buf.len() UTF-16 units.
            let line = read_console_line(limit, |buf, read| unsafe {
                ReadConsoleW(
                    guard.0,
                    buf.as_mut_ptr(),
                    buf.len() as u32,
                    read,
                    std::ptr::null(),
                )
            })?;
            guard.restore()?;
            return Ok(line);
        }
        let handle = unsafe { GetStdHandle(STD_INPUT) };
        read_tty(limit, control, |record| read_event(handle, 50, record))
    }

    fn read_console_line(
        limit: usize,
        mut read: impl FnMut(&mut [u16], &mut u32) -> i32,
    ) -> Result<Option<String>> {
        let mut chunk = [0u16; 1024];
        let mut wide = Vec::new();
        let mut overflow = false;
        let mut pending_cr = false;
        'line: loop {
            check_cancel()?;
            let mut n = 0;
            // Ctrl-C can succeed with zero units and ERROR_OPERATION_ABORTED.
            // Clear this thread's last error so a real EOF cannot inherit it.
            unsafe { SetLastError(0) };
            let ok = read(&mut chunk, &mut n);
            if ok == 0 || n == 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(ERROR_OPERATION_ABORTED) || check_cancel().is_err() {
                    CANCELLED.store(true, Ordering::Release);
                    return Err(PocketError::Cancelled);
                }
                if ok == 0 {
                    return Err(err.into());
                }
                if wide.is_empty() && !pending_cr && !overflow {
                    return Ok(None);
                }
                break;
            }
            check_cancel()?;
            // Keep draining through LF even when the retained prefix is full.
            let mut push = |unit| {
                if wide.len() < limit {
                    wide.push(unit);
                } else {
                    overflow = true;
                }
            };
            for &unit in &chunk[..n as usize] {
                if unit == 10 {
                    break 'line;
                }
                // Defer CR so a split CRLF never counts against the input limit.
                if pending_cr {
                    push(13);
                }
                pending_cr = unit == 13;
                if !pending_cr {
                    push(unit);
                }
            }
        }
        // A truncated prefix can end in the middle of a surrogate pair.
        if overflow {
            return Err(PocketError::Limit("input line too long"));
        }
        if wide == [26] {
            return Ok(None);
        }
        let line =
            String::from_utf16(&wide).map_err(|_| PocketError::Config("invalid console input"))?;
        if line.len() > limit {
            return Err(PocketError::Limit("input line too long"));
        }
        Ok(Some(line))
    }

    fn read_tty(
        limit: usize,
        control: Option<RunControl<'_>>,
        mut next: impl FnMut(&mut InputRecord) -> Result<bool>,
    ) -> Result<Option<String>> {
        let mut wide = Vec::new();
        let mut overflow = false;
        let echo = io::stderr().is_terminal();
        loop {
            check_cancel()?;
            if let Some(ctl) = control {
                ctl.remaining()?;
            }
            let mut record = InputRecord::default();
            if !next(&mut record)? {
                continue;
            }
            for _ in 0..record.repeat {
                match checked_key(record.character)? {
                    0 => (),
                    8 => {
                        if let Some(c) = wide.pop() {
                            if matches!(c, 0xdc00..=0xdfff) {
                                wide.pop();
                            }
                            if echo {
                                write!(io::stderr(), "\x08 \x08")?;
                            }
                        }
                    }
                    c @ (10 | 13 | 26) => {
                        if echo {
                            writeln!(io::stderr())?;
                        }
                        if c == 26 && wide.is_empty() && !overflow {
                            return Ok(None);
                        }
                        let line = String::from_utf16(&wide)
                            .map_err(|_| PocketError::Config("invalid console input"))?;
                        if overflow || line.len() > limit {
                            return Err(PocketError::Limit("input line too long"));
                        }
                        return Ok(Some(line));
                    }
                    c if wide.len() < limit => {
                        wide.push(c);
                        if echo && !matches!(c, 0xd800..=0xdbff) {
                            let len = if matches!(c, 0xdc00..=0xdfff) { 2 } else { 1 };
                            write!(
                                io::stderr(),
                                "{}",
                                safe(&String::from_utf16_lossy(
                                    &wide[wide.len().saturating_sub(len)..]
                                ))
                            )?;
                        }
                    }
                    _ => overflow = true,
                }
            }
        }
    }

    #[derive(Default)]
    struct Answer {
        text: String,
        overflow: bool,
    }

    impl Answer {
        fn key(&mut self, code: u16, echo: Option<&mut dyn Write>) -> Result<Option<String>> {
            let bytes: &[u8] = match checked_key(code)? {
                26 => return Ok(Some(String::new())),
                10 | 13 => {
                    // Drain oversized lines before denying, including pasted input.
                    return Ok(Some(if self.overflow {
                        String::new()
                    } else {
                        std::mem::take(&mut self.text)
                    }));
                }
                8 if self.text.pop().is_some() => b"\x08 \x08",
                0 | 8 | 0xd800..=0xdbff => return Ok(None),
                _ => {
                    if self.text.len() == 32 {
                        self.overflow = true;
                        return Ok(None);
                    }
                    // One column per character, including a surrogate pair.
                    // Dropping an unexpected character could turn a denial into "y".
                    self.text.push(if (32..=126).contains(&code) {
                        code as u8 as char
                    } else {
                        '?'
                    });
                    &self.text.as_bytes()[self.text.len() - 1..]
                }
            };
            if let Some(out) = echo {
                out.write_all(bytes)?;
                out.flush()?;
            }
            Ok(None)
        }
    }

    pub(super) fn timed_answer(ctl: RunControl<'_>) -> Result<String> {
        let handle = unsafe { GetStdHandle(STD_INPUT) };
        finish_answer(read_answer(handle, ctl), &PENDING_CR, || {
            // SAFETY: this is the borrowed handle used by the sole reader.
            unsafe { FlushConsoleInputBuffer(handle) };
        })
    }

    fn finish_answer(
        result: Result<String>,
        pending_cr: &AtomicBool,
        flush: impl FnOnce(),
    ) -> Result<String> {
        if result.is_err() {
            flush();
            pending_cr.store(false, Ordering::Relaxed);
        }
        result
    }

    fn read_answer(handle: Handle, ctl: RunControl<'_>) -> Result<String> {
        let mut answer = Answer::default();
        let mut stderr = io::stderr();
        let echo = stderr.is_terminal();
        loop {
            let timeout = ctl.remaining()?.as_millis().clamp(1, 50) as u32;
            let mut record = InputRecord::default();
            if !read_event(handle, timeout, &mut record)? {
                continue;
            }
            for _ in 0..record.repeat {
                if let Some(line) = answer.key(record.character, echo.then_some(&mut stderr))? {
                    // Terminal::answer emits the single trailing newline, also on errors.
                    return Ok(line);
                }
            }
        }
    }

    extern "system" fn interrupt(event: u32) -> i32 {
        if event <= 1 {
            CANCELLED.store(true, Ordering::Release);
            1
        } else {
            0
        }
    }

    pub(super) struct NoEcho(Handle, u32);
    impl NoEcho {
        fn change(which: u32, set: u32, clear: u32) -> io::Result<Self> {
            let mut old = 0;
            // Borrow process handles. Only the saved mode is owned by the guard.
            unsafe {
                let h = GetStdHandle(which);
                if GetConsoleMode(h, &mut old) == 0 || SetConsoleMode(h, (old | set) & !clear) == 0
                {
                    return Err(io::Error::last_os_error());
                }
                Ok(Self(h, old))
            }
        }
        pub(super) fn enter() -> io::Result<Self> {
            Self::change(STD_INPUT, 0, ENABLE_ECHO_INPUT)
        }
        pub(super) fn restore(self) -> io::Result<()> {
            if unsafe { SetConsoleMode(self.0, self.1) } == 0 {
                return Err(io::Error::last_os_error());
            }
            std::mem::forget(self);
            Ok(())
        }
    }
    impl Drop for NoEcho {
        fn drop(&mut self) {
            unsafe {
                SetConsoleMode(self.0, self.1);
            }
        }
    }

    pub(super) struct Console(Option<NoEcho>);
    impl Console {
        pub(super) fn restore(mut self) -> io::Result<()> {
            if let Some(vt) = self.0.take() {
                vt.restore()?;
            }
            if unsafe { SetConsoleCtrlHandler(interrupt, 0) } == 0 {
                return Err(io::Error::last_os_error());
            }
            std::mem::forget(self);
            Ok(())
        }
        pub(super) fn install(color: &mut bool) -> io::Result<Self> {
            if unsafe { SetConsoleCtrlHandler(interrupt, 1) } == 0 {
                return Err(io::Error::last_os_error());
            }
            let vt = if *color {
                NoEcho::change(STD_OUTPUT, ENABLE_VIRTUAL_TERMINAL_PROCESSING, 0).ok()
            } else {
                None
            };
            *color = vt.is_some();
            Ok(Self(vt))
        }
    }
    impl Drop for Console {
        fn drop(&mut self) {
            self.0.take();
            unsafe {
                SetConsoleCtrlHandler(interrupt, 0);
            }
        }
    }

    pub(super) fn secret_line(out: &mut [u8]) -> Result<usize> {
        let handle = unsafe { GetStdHandle(STD_INPUT) };
        read_secret(out, |record| read_event(handle, 50, record))
    }

    fn read_secret(
        out: &mut [u8],
        mut next: impl FnMut(&mut InputRecord) -> Result<bool>,
    ) -> Result<usize> {
        let mut wide = Zeroizing::new(Vec::with_capacity(out.len()));
        let mut overflow = false;
        // A bounded wait lets the Ctrl-C handler cancel even with no input.
        'line: loop {
            check_cancel()?;
            let mut record = InputRecord::default();
            let key = next(&mut record)?;
            let code = Zeroizing::new(record.character);
            record.character.zeroize();
            if !key {
                continue;
            }
            for _ in 0..record.repeat {
                match checked_key(*code)? {
                    0 => (),
                    26 => return Err(PocketError::Cancelled),
                    8 => {
                        if matches!(wide.pop(), Some(0xdc00..=0xdfff)) {
                            wide.pop();
                        }
                    }
                    10 | 13 => break 'line,
                    c if wide.len() < out.len() => wide.push(c),
                    _ => overflow = true,
                }
            }
        }
        if overflow {
            return Err(PocketError::Limit("secret input"));
        }
        let mut n = 0;
        for c in char::decode_utf16(wide.iter().copied()) {
            let c = c.map_err(|_| PocketError::VaultFormat)?;
            if c.len_utf8() >= out.len() - n {
                return Err(PocketError::Limit("secret input"));
            }
            n += c.encode_utf8(&mut out[n..]).len();
        }
        out[n] = b'\n';
        Ok(n + 1)
    }

    #[cfg(test)]
    fn console_chunks<'a>(
        chunks: impl IntoIterator<Item = &'a [u16]>,
    ) -> impl FnMut(&mut [u16], &mut u32) -> i32 {
        let mut chunks = chunks.into_iter();
        move |buf, read| {
            let chunk = chunks.next().unwrap_or_default();
            buf[..chunk.len()].copy_from_slice(chunk);
            *read = chunk.len() as u32;
            1
        }
    }

    #[test]
    fn cooked_cjk_preserves_text_and_enforces_utf8_byte_limit() {
        let text = "你好，帮我清理一下，恢复原状";
        let input: Vec<_> = format!("{text}\r\n").encode_utf16().collect();
        let read = |limit| read_console_line(limit, console_chunks(input.chunks(4)));
        assert_eq!(read(text.len()).unwrap().as_deref(), Some(text));
        assert!(matches!(
            read(text.len() - 1),
            Err(PocketError::Limit("input line too long"))
        ));
    }

    #[test]
    fn cooked_surrogate_pair_spans_console_reads() {
        let text = format!("{}🚀", "a".repeat(1023));
        let input: Vec<_> = format!("{text}\n").encode_utf16().collect();
        let line = read_console_line(text.len(), console_chunks(input.chunks(1024))).unwrap();
        assert_eq!(line, Some(text));
    }

    #[test]
    fn cooked_split_line_endings_do_not_count_against_limit() {
        for (input, expected) in [
            ("ab\r\n", "ab"),
            ("ab\n", "ab"),
            ("ab\r", "ab"),
            ("ab", "ab"),
            ("a\rb\r\n", "a\rb"),
            ("\r\n", ""),
            ("\n", ""),
        ] {
            let units: Vec<_> = input.encode_utf16().collect();
            let line = read_console_line(expected.len(), console_chunks(units.chunks(1))).unwrap();
            assert_eq!(line.as_deref(), Some(expected), "{input:?}");
        }
    }

    #[test]
    fn cooked_overflow_drains_through_newline_before_next_prompt() {
        let long: Vec<_> = format!("🚀{}yes\r\n", "a".repeat(2048))
            .encode_utf16()
            .collect();
        let next: Vec<_> = "n\n".encode_utf16().collect();
        let mut read = console_chunks(long.chunks(1024).chain([next.as_slice()]));
        // The retained prefix ends with a high surrogate, but the full line is oversized.
        assert!(matches!(
            read_console_line(1, &mut read),
            Err(PocketError::Limit("input line too long"))
        ));
        assert_eq!(
            read_console_line(1, &mut read).unwrap().as_deref(),
            Some("n")
        );
        assert_eq!(read_console_line(1, &mut read).unwrap(), None);
    }

    #[test]
    fn cooked_eof_ignores_stale_abort_and_recognizes_only_lone_ctrl_z() {
        unsafe { SetLastError(ERROR_OPERATION_ABORTED as u32) };
        assert_eq!(read_console_line(32, |_, _| 1).unwrap(), None);
        for (input, expected) in [
            ("\x1a", None),
            ("\x1a\r\n", None),
            ("a\x1a\n", Some("a\x1a")),
        ] {
            let units: Vec<_> = input.encode_utf16().collect();
            let line = read_console_line(32, console_chunks(units.chunks(1))).unwrap();
            assert_eq!(line.as_deref(), expected);
        }
    }

    #[test]
    fn cooked_invalid_utf16_and_read_errors_are_distinct() {
        for unit in [0xd800, 0xdc00] {
            let input = [unit, 10];
            assert!(matches!(
                read_console_line(32, console_chunks(input.chunks(1))),
                Err(PocketError::Config("invalid console input"))
            ));
        }
        let result = read_console_line(32, |_, _| {
            unsafe { SetLastError(6) };
            0
        });
        assert!(matches!(result, Err(PocketError::Io(e)) if e.raw_os_error() == Some(6)));
    }

    #[test]
    fn approval_echo_backspace_ime_and_termination() {
        let mut answer = Answer::default();
        let mut out = Vec::new();
        for code in [8, 0x4e2d, 8, 0xd83d, 0xde00, 8, 0, 110, 8, 121, 101, 115] {
            assert!(answer.key(code, Some(&mut out)).unwrap().is_none());
        }
        assert_eq!(out, b"?\x08 \x08?\x08 \x08n\x08 \x08yes");
        assert_eq!(
            answer.key(13, Some(&mut out)).unwrap().as_deref(),
            Some("yes")
        );
        assert_eq!(out, b"?\x08 \x08?\x08 \x08n\x08 \x08yes");
        answer.key(121, None).unwrap();
        assert_eq!(answer.key(26, None).unwrap().as_deref(), Some(""));
        for _ in 0..32 {
            assert!(answer.key(32, None).unwrap().is_none());
        }
        assert_eq!(answer.key(10, None).unwrap().as_deref(), Some(""));
    }

    #[test]
    fn approval_never_drops_ime_or_unexpected_controls_before_consent() {
        for (input, expected) in [
            ("不要y\r\n", "??y"),
            ("🧪yes\n", "?yes"),
            ("\x01\t\x1b\x1f\x7fy\n", "?????y"),
            ("否a\n", "?a"),
        ] {
            let mut answer = Answer::default();
            let mut out = Vec::new();
            let line = input
                .encode_utf16()
                .find_map(|c| answer.key(c, Some(&mut out)).unwrap());
            assert_eq!(line.as_deref(), Some(expected));
            assert_eq!(out, expected.as_bytes());
        }
        let mut answer = Answer::default();
        let mut out = Vec::new();
        for code in "否".repeat(33).encode_utf16() {
            assert!(answer.key(code, Some(&mut out)).unwrap().is_none());
        }
        assert_eq!(out, [b'?'; 32]);
        assert_eq!(answer.key(13, None).unwrap().as_deref(), Some(""));
    }

    #[test]
    fn raw_ctrl_c_latches_cancellation_in_all_three_console_readers() {
        // Isolate the process-wide cancellation bit from parallel CLI tests.
        const CHILD: &str = "POCKET_TEST_RAW_CTRL_C";
        if std::env::var_os(CHILD).is_none() {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "cli::term::os::raw_ctrl_c_latches_cancellation_in_all_three_console_readers",
                ])
                .env(CHILD, "1")
                .output()
                .unwrap();
            assert!(
                output.status.success()
                    && String::from_utf8_lossy(&output.stdout).contains("1 passed"),
                "{output:?}"
            );
            return;
        }
        fn ctrl_c() -> impl FnMut(&mut InputRecord) -> Result<bool> {
            let mut key = Some(3);
            move |record| {
                record.character = key.take().expect("reader continued after Ctrl-C");
                record.repeat = 1;
                Ok(true)
            }
        }
        fn cancelled<T>(result: Result<T>) {
            assert!(matches!(result, Err(PocketError::Cancelled)));
            assert!(CANCELLED.swap(false, Ordering::AcqRel));
        }
        cancelled(Answer::default().key(3, None));
        cancelled(read_tty(32, None, ctrl_c()));
        cancelled(read_secret(&mut [0; 32], ctrl_c()));

        // A cooked read may fail or succeed with zero units. Either the handler
        // or ERROR_OPERATION_ABORTED can be the first indication of Ctrl-C.
        for ok in [0, 1] {
            cancelled(read_console_line(32, |_, _| {
                unsafe { SetLastError(ERROR_OPERATION_ABORTED as u32) };
                ok
            }));
            cancelled(read_console_line(32, |_, _| {
                interrupt(0);
                ok
            }));
        }
        interrupt(0);
        cancelled(read_console_line(32, |_, _| panic!("read after Ctrl-C")));
    }

    #[test]
    fn timeout_and_cancel_discard_queued_input_and_reset_pending_cr() {
        for result in [
            Err(PocketError::Timeout),
            Err(PocketError::Cancelled),
            Ok("y".into()),
        ] {
            let pending = AtomicBool::new(true);
            let mut queued = String::from("y\r\n");
            let result = finish_answer(result, &pending, || queued.clear());
            assert_eq!(queued.is_empty(), result.is_err());
            assert_eq!(pending.load(Ordering::Relaxed), result.is_ok());
        }
    }

    #[test]
    fn pasted_crlf_spans_key_up_and_non_character_records() {
        let pending = AtomicBool::new(false);
        let key = |kind, down, character| {
            character_event(
                &mut InputRecord {
                    kind,
                    down,
                    character,
                    repeat: 1,
                    ..InputRecord::default()
                },
                &pending,
            )
        };
        assert!(key(1, 1, 13));
        assert!(!key(1, 0, 13));
        assert!(!key(2, 1, 10));
        assert!(!key(1, 1, 0));
        assert!(!key(1, 1, 10));
        assert!(key(1, 1, 10));
        assert!(key(1, 1, 13));
        assert!(key(1, 1, 65));
        assert!(key(1, 1, 10));
    }
}

#[cfg(unix)]
pub(super) fn wait_stdin() -> Result<()> {
    os::wait_input(None)?;
    check_cancel()
}

#[cfg(any(unix, test))]
fn flush_partial_line(answer: &Result<Option<String>>) -> bool {
    matches!(answer, Err(PocketError::Timeout | PocketError::Cancelled))
}

#[cfg(unix)]
mod os {
    use super::*;
    use std::{mem, ptr};

    extern "C" fn interrupt(signal: libc::c_int) {
        if signal == libc::SIGTERM {
            TERMINATING.store(true, Ordering::Release);
        }
        CANCELLED.store(true, Ordering::Release);
    }

    pub(super) fn wait_input(control: Option<RunControl<'_>>) -> Result<()> {
        let mut fd = libc::pollfd {
            fd: 0,
            events: libc::POLLIN,
            revents: 0,
        };
        loop {
            check_cancel()?;
            let wait = match control {
                Some(ctl) => ctl.remaining()?.as_millis().clamp(1, 50) as i32,
                None => 100,
            };
            let rc = unsafe { libc::poll(&mut fd, 1, wait) };
            if rc > 0 {
                return Ok(());
            }
            if rc < 0 {
                let e = io::Error::last_os_error();
                if e.kind() != io::ErrorKind::Interrupted {
                    return Err(e.into());
                }
            }
        }
    }

    pub(super) fn timed_answer(ctl: RunControl<'_>) -> Result<String> {
        let answer = tty_line(32, Some(ctl));
        if flush_partial_line(&answer) {
            // Limit already drained through the newline. Preserve the next answer.
            unsafe {
                libc::tcflush(0, libc::TCIFLUSH);
            }
        }
        Ok(answer?.unwrap_or_default())
    }

    // Never mix poll(0) with StdinLock's independent read-ahead buffer.
    // Read exactly through the first newline, even on noncanonical ttys.
    fn read_byte(control: Option<RunControl<'_>>) -> Result<Option<u8>> {
        let mut byte = [0u8; 1];
        loop {
            wait_input(control)?;
            // SAFETY: fd 0 is borrowed and byte is a writable one-byte buffer.
            match unsafe { libc::read(0, byte.as_mut_ptr().cast(), 1) } {
                0 => return Ok(None),
                1 => return Ok(Some(byte[0])),
                _ => {
                    let e = io::Error::last_os_error();
                    if !matches!(
                        e.kind(),
                        io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
                    ) {
                        return Err(e.into());
                    }
                }
            }
        }
    }

    pub(super) fn tty_line(
        limit: usize,
        control: Option<RunControl<'_>>,
    ) -> Result<Option<String>> {
        let mut bytes = Vec::new();
        let mut overflow = false;
        loop {
            match read_byte(control)? {
                None if bytes.is_empty() && !overflow => return Ok(None),
                None | Some(b'\n') => break,
                Some(b) if bytes.len() < limit => bytes.push(b),
                _ => overflow = true,
            }
        }
        if overflow {
            return Err(PocketError::Limit("input line too long"));
        }
        if bytes.last() == Some(&b'\r') {
            bytes.pop();
        }
        String::from_utf8(bytes)
            .map(Some)
            .map_err(|_| PocketError::Config("expected UTF-8 input"))
    }

    pub(super) struct Console(libc::sigaction, libc::sigaction);
    impl Console {
        pub(super) fn restore(self) -> io::Result<()> {
            // SAFETY: both saved actions were obtained at installation.
            unsafe {
                if libc::sigaction(libc::SIGINT, &self.0, ptr::null_mut()) != 0
                    || libc::sigaction(libc::SIGTERM, &self.1, ptr::null_mut()) != 0
                {
                    return Err(io::Error::last_os_error());
                }
            }
            mem::forget(self);
            Ok(())
        }
        pub(super) fn install(_: &mut bool) -> io::Result<Self> {
            // The handler has static lifetime, needs no locks, and only stores a bit.
            unsafe {
                let mut action: libc::sigaction = mem::zeroed();
                action.sa_sigaction = interrupt as *const () as libc::sighandler_t;
                libc::sigemptyset(&mut action.sa_mask);
                let mut old: Self = mem::zeroed();
                if libc::sigaction(libc::SIGINT, &action, &mut old.0) != 0 {
                    mem::forget(old);
                    return Err(io::Error::last_os_error());
                }
                if libc::sigaction(libc::SIGTERM, &action, &mut old.1) != 0 {
                    let e = io::Error::last_os_error();
                    libc::sigaction(libc::SIGINT, &old.0, ptr::null_mut());
                    mem::forget(old);
                    return Err(e);
                }
                Ok(old)
            }
        }
    }
    impl Drop for Console {
        fn drop(&mut self) {
            unsafe {
                libc::sigaction(libc::SIGINT, &self.0, ptr::null_mut());
                libc::sigaction(libc::SIGTERM, &self.1, ptr::null_mut());
            }
        }
    }

    pub(super) struct NoEcho(libc::termios);
    impl NoEcho {
        fn set(action: libc::c_int, mode: &libc::termios) -> io::Result<()> {
            loop {
                // SAFETY: mode is initialized from the console's own termios.
                if unsafe { libc::tcsetattr(0, action, mode) } == 0 {
                    return Ok(());
                }
                let e = io::Error::last_os_error();
                if e.kind() != io::ErrorKind::Interrupted {
                    return Err(e);
                }
            }
        }

        pub(super) fn restore(self) -> io::Result<()> {
            Self::set(libc::TCSADRAIN, &self.0)?;
            mem::forget(self);
            Ok(())
        }
        pub(super) fn enter() -> io::Result<Self> {
            unsafe {
                let mut old = mem::zeroed();
                if libc::tcgetattr(0, &mut old) != 0 {
                    return Err(io::Error::last_os_error());
                }
                let mut mode = old;
                // ICANON would silently truncate long keys at the kernel's
                // canonical line limit. Keep ISIG so Ctrl-C remains a signal.
                mode.c_lflag &= !(libc::ECHO | libc::ECHONL | libc::ICANON);
                mode.c_cc[libc::VMIN] = 1;
                mode.c_cc[libc::VTIME] = 0;
                Self::set(libc::TCSAFLUSH, &mode)?;
                Ok(Self(old))
            }
        }
    }
    impl Drop for NoEcho {
        fn drop(&mut self) {
            let _ = Self::set(libc::TCSADRAIN, &self.0);
        }
    }

    pub(super) fn secret_line(out: &mut [u8]) -> Result<usize> {
        let mut n = 0;
        let mut overflow = false;
        loop {
            let b = read_byte(None)?.ok_or(PocketError::Cancelled)?;
            match b {
                3 | 4 => return Err(PocketError::Cancelled),
                8 | 127 => {
                    if n != 0 {
                        n -= 1;
                        while n > 0 && out[n] & 0xc0 == 0x80 {
                            n -= 1;
                        }
                    }
                }
                b'\r' | b'\n' => {
                    if overflow || n == out.len() {
                        return Err(PocketError::Limit("secret input"));
                    }
                    out[n] = b'\n';
                    return Ok(n + 1);
                }
                _ if n < out.len() => {
                    out[n] = b;
                    n += 1;
                }
                _ => overflow = true,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn line_endings_and_multibyte_overflow() {
        let read = |bytes: &[u8]| finish_secret(bytes, SecretInput::passphrase());
        assert_eq!(&*read("  安全 \r\n".as_bytes()).unwrap(), "  安全 ");
        assert_eq!(
            read(format!("{}\n", "x".repeat(1024)).as_bytes())
                .unwrap()
                .len(),
            1024
        );
        assert!(read(format!("{}安\n", "x".repeat(1022)).as_bytes()).is_err());
        assert!(read(b"\r\n").is_err());
        assert!(read(b"\xff\n").is_err());
        assert_eq!(&*read(b"first\nnext\n").unwrap(), "first");
        assert!(matches!(read(b"x\x03\n"), Err(PocketError::Cancelled)));
        assert_eq!(
            finish_secret(
                format!("{}\n", "k".repeat(8192)).as_bytes(),
                SecretInput::api_key()
            )
            .unwrap()
            .len(),
            8192
        );
        assert!(read(b"truncated").is_err());
    }

    #[test]
    fn broken_pipe_latches_cancellation_and_never_retries() {
        struct Closed;
        impl Write for Closed {
            fn write(&mut self, _: &[u8]) -> io::Result<usize> {
                Err(io::ErrorKind::BrokenPipe.into())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let cancelled = AtomicBool::new(false);
        let mut output = Output::default();
        let error = output
            .write(Closed, format_args!("frame\n"), &cancelled)
            .unwrap_err();
        assert!(cancelled.load(Ordering::Acquire) && output.broken);
        assert_eq!(
            super::super::exit_code(Some(&error), output.broken),
            std::process::ExitCode::SUCCESS
        );
        let mut sink = Vec::new();
        assert!(output
            .write(&mut sink, format_args!("done"), &cancelled)
            .is_err());
        assert!(sink.is_empty());
    }

    #[test]
    fn unix_only_flushes_an_interrupted_partial_answer() {
        assert!(flush_partial_line(&Err(PocketError::Timeout)));
        assert!(flush_partial_line(&Err(PocketError::Cancelled)));
        assert!(!flush_partial_line(&Err(PocketError::Limit(
            "input line too long"
        ))));
        assert!(!flush_partial_line(&Ok(Some("y".into()))));
    }

    #[test]
    fn oversized_lines_are_drained_and_control_codes_are_inert() {
        let mut input = &b"12345y\nn\r\n"[..];
        assert!(read_line(&mut input, 4).is_err());
        assert_eq!(read_line(&mut input, 4).unwrap().as_deref(), Some("n"));
        assert!(!safe("\x1b[2J\n").contains(['\x1b', '\n']));
    }
}
