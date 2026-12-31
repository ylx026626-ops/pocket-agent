use super::{term, App, Mode, Terminal, INPUT_LIMIT};
use crate::{agent::Interface, types::*};
use std::io::{self, Read};

#[cfg(unix)]
struct Stdin;

#[cfg(unix)]
impl Read for Stdin {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        loop {
            // Reuse the terminal's bounded poll and cancellation checks. Read
            // the fd directly so StdinLock cannot hide buffered bytes from poll.
            term::wait_stdin().map_err(io::Error::other)?;
            // SAFETY: stdin is borrowed and buf is writable for its whole length.
            let n = unsafe { libc::read(libc::STDIN_FILENO, buf.as_mut_ptr().cast(), buf.len()) };
            if n >= 0 {
                return Ok(n as usize);
            }
            let e = io::Error::last_os_error();
            if !matches!(
                e.kind(),
                io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
            ) {
                return Err(e);
            }
        }
    }
}

pub(super) fn stdin_prompt(input: impl Read) -> Result<String> {
    let mut prompt = String::new();
    input
        .take(INPUT_LIMIT as u64 + 1)
        .read_to_string(&mut prompt)
        .map_err(|e| {
            if e.kind() == io::ErrorKind::InvalidData {
                PocketError::Config("expected UTF-8 prompt")
            } else {
                e.into()
            }
        })?;
    if prompt.len() > INPUT_LIMIT || prompt.trim().is_empty() {
        return Err(PocketError::Config("empty or oversized exec prompt"));
    }
    Ok(prompt)
}

pub(super) fn run(app: &mut App, ui: &mut Terminal, prompt: Option<String>) -> Result<()> {
    let prompt = match prompt {
        Some(p) => p,
        #[cfg(unix)]
        None => {
            let input = stdin_prompt(Stdin);
            term::check_cancel()?;
            input?
        }
        #[cfg(windows)]
        None => term::exec_input(INPUT_LIMIT)?,
    };
    term::check_cancel()?;
    ui.emit(CliEvent::Started {
        version: 1,
        session_id: app.store.snapshot().header.session_id.clone(),
        provider: app.profile.clone(),
        model: app.cfg.providers[&app.profile].model.clone(),
    })?;
    let result = app.request(ui, Some(prompt));
    if ui.mode == Mode::Exec && !ui.failed() {
        return super::both(result, ui.line(format_args!("")));
    }
    result
}

pub(super) fn frame(event: &CliEvent) -> Result<String> {
    let mut line = serde_json::to_string(event)?;
    line.push('\n');
    Ok(line)
}

pub(super) fn finish(
    ui: &mut dyn Interface,
    error: Option<&PocketError>,
    ledger: CostLedger,
) -> Result<()> {
    if let Some(e) = error {
        ui.emit(CliEvent::Error {
            code: e.code().into(),
            message: e.to_string(),
        })?;
    }
    ui.emit(CliEvent::Done {
        ok: error.is_none(),
        ledger,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[derive(Default)]
    struct Sink(String);
    impl ApprovalGate for Sink {
        fn decide(&mut self, _: ApprovalRequest<'_>) -> Result<ApprovalDecision> {
            Ok(ApprovalDecision::Deny)
        }
    }
    impl Interface for Sink {
        fn emit(&mut self, event: CliEvent) -> Result<()> {
            self.0.push_str(&frame(&event)?);
            Ok(())
        }
        fn launch(&mut self, _: &str, _: &McpServerConfig, _: u64) -> Result<bool> {
            Ok(false)
        }
    }

    #[test]
    fn json_lines_roundtrip_without_leaking_error_sources() {
        let mut sink = Sink::default();
        sink.emit(CliEvent::Started {
            version: 1,
            session_id: "b".repeat(32),
            provider: "p".into(),
            model: "m".into(),
        })
        .unwrap();
        sink.emit(CliEvent::TextDelta {
            text: "first\n第二\x1b".into(),
        })
        .unwrap();
        let entry = LedgerEntry {
            provider: "p".into(),
            model: "m".into(),
            usage: None,
            cost_pico_usd: None,
        };
        let mut ledger = CostLedger::default();
        ledger.record(&entry).unwrap();
        sink.emit(CliEvent::Usage(entry)).unwrap();
        finish(
            &mut sink,
            Some(&io::Error::other("sensitive").into()),
            ledger,
        )
        .unwrap();
        assert!(
            !sink.0.contains("sensitive") && !sink.0.contains('\x1b') && sink.0.ends_with('\n')
        );
        let events: Vec<CliEvent> = sink
            .0
            .lines()
            .map(|s| serde_json::from_str(s).unwrap())
            .collect();
        assert_eq!(events.len(), 5);
        assert!(matches!(&events[3],CliEvent::Error{code,..} if code=="io"));
        assert_eq!(events[4], CliEvent::Done { ok: false, ledger });
        let mut success = Sink::default();
        finish(&mut success, None, ledger).unwrap();
        assert_eq!(
            success.0,
            frame(&CliEvent::Done { ok: true, ledger }).unwrap()
        );
    }

    #[test]
    fn uncertain_post_has_one_error_and_one_done() {
        let mut sink = Sink::default();
        let e = PocketError::SubmissionUncertain(Box::new(PocketError::Timeout));
        finish(&mut sink, Some(&e), CostLedger::default()).unwrap();
        let events: Vec<CliEvent> = sink
            .0
            .lines()
            .map(|s| serde_json::from_str(s).unwrap())
            .collect();
        assert!(
            matches!(&events[..], [CliEvent::Error {code,..},CliEvent::Done {ok:false,..}] if code=="submission_uncertain")
        );
    }

    #[test]
    fn input_is_bounded_utf8() {
        assert_eq!(stdin_prompt(&b"a\nb"[..]).unwrap(), "a\nb");
        assert!(stdin_prompt(&[0xff][..]).is_err());
        assert!(stdin_prompt(io::repeat(b'x')).is_err());
        assert!(stdin_prompt(&b" \r\n"[..]).is_err());
    }
}
