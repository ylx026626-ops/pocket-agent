//! Session v1. Only the live Store writes journals. Readers never repair in place.
mod migrate_codex;
mod search;
mod store;

pub use migrate_codex::{default_codex_source, migrate_codex};
pub use search::{search, search_regex, search_with_active};
pub use store::Store;

use crate::config::{self, Directory};
use crate::types::*;
use flate2::bufread::GzDecoder;
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::ops::Deref;
use std::path::Path;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

const BUFFER: usize = 64 * 1024;
const RECORD: usize = 4 * 1024 * 1024;
const EXPANDED: usize = 64 * 1024 * 1024;
const MAX_RESULTS: usize = 1000;

pub fn new_header() -> Result<SessionHeader> {
    let mut id = [0; 16];
    getrandom::fill(&mut id).map_err(|_| PocketError::Io(io::Error::other("RNG")))?;
    let created_at_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| PocketError::Config("system clock"))?
        .as_millis() as u64;
    Ok(SessionHeader {
        version: SESSION_VERSION,
        session_id: format!("{:032x}", u128::from_be_bytes(id)),
        created_at_ms,
    })
}

fn check_id(id: &str) -> Result<()> {
    if valid_session_id(id) {
        Ok(())
    } else {
        Err(PocketError::Protocol("invalid session ID"))
    }
}

// Incremental permits for reusable storage. Grow in chunks, returning whole
// permits when compaction discards the active history.
#[derive(Debug, Default)]
struct Charge {
    permits: Vec<MemoryPermit>,
    bytes: usize,
}

impl Charge {
    fn resize(&mut self, memory: &Arc<MemoryBudget>, needed: usize) -> Result<()> {
        if needed > self.bytes {
            let n = needed - self.bytes;
            let permit = memory.reserve(n.max(4096)).or_else(|_| memory.reserve(n))?;
            self.bytes += permit.bytes();
            self.permits.push(permit);
        } else {
            while let Some(p) = self.permits.last() {
                if self.bytes - p.bytes() < needed {
                    break;
                }
                self.bytes -= p.bytes();
                self.permits.pop();
            }
        }
        Ok(())
    }
}

#[derive(Default)]
struct Line {
    bytes: Vec<u8>,
    charge: Charge,
}

#[derive(PartialEq, Eq)]
enum LineEnd {
    Eof,
    Complete,
    Torn,
    Oversized,
}

impl Line {
    /// Consume up to LF in chunks. Oversized imported lines may be skipped
    /// without ever growing the backing allocation past the record limit.
    fn next(
        &mut self,
        reader: &mut impl BufRead,
        memory: &Arc<MemoryBudget>,
        skip_long: bool,
    ) -> Result<LineEnd> {
        self.bytes.clear();
        let mut over = false;
        loop {
            let chunk = reader.fill_buf()?;
            if chunk.is_empty() {
                return Ok(if over {
                    LineEnd::Oversized
                } else if self.bytes.is_empty() {
                    LineEnd::Eof
                } else {
                    LineEnd::Torn
                });
            }
            let lf = chunk.iter().position(|&b| b == b'\n');
            let n = lf.unwrap_or(chunk.len());
            let needed = self.bytes.len() + n;
            over |= needed > RECORD;
            if !over {
                if needed > self.bytes.capacity() {
                    let capacity = needed.next_multiple_of(4096).min(RECORD);
                    self.charge.resize(memory, capacity)?;
                    self.bytes.reserve_exact(capacity - self.bytes.len());
                }
                self.bytes.extend_from_slice(&chunk[..n]);
            }
            reader.consume(n + usize::from(lf.is_some()));
            if over && (!skip_long || lf.is_some()) {
                return Ok(LineEnd::Oversized);
            }
            if lf.is_some() {
                return Ok(LineEnd::Complete);
            }
        }
    }
}

fn record_len(record: &SessionRecord) -> Result<usize> {
    let mut counter = Counter::new(RECORD);
    serde_json::to_writer(&mut counter, record)
        .map_err(|_| PocketError::Limit("session record"))?;
    Ok(counter.len + 1)
}

fn write_record(mut out: impl Write, record: &SessionRecord) -> Result<()> {
    serde_json::to_writer(&mut out, record).map_err(|e| {
        if e.is_io() {
            PocketError::Io(e.into())
        } else {
            PocketError::Json(e)
        }
    })?;
    Ok(out.write_all(b"\n")?)
}

fn session_dir(rt: &RuntimeContext) -> Result<Option<Directory<'_>>> {
    if rt.paths.storage == StorageMode::Ephemeral
        || rt.persistence.state() == PersistenceState::Ephemeral
    {
        return Err(PocketError::ReadOnly);
    }
    Directory::inspect(rt, true)
}

fn ids(rt: &RuntimeContext, dir: &Directory<'_>) -> Result<(Vec<String>, Charge)> {
    let mut ids = Vec::new();
    let mut charge = Charge::default();
    for entry in fs::read_dir(dir.path())? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        let Some(id) = name
            .strip_suffix(".jsonl.gz")
            .or_else(|| name.strip_suffix(".jsonl"))
        else {
            continue;
        };
        if !valid_session_id(id) {
            let _ = writeln!(
                io::stderr().lock(),
                "Warning: skipping invalid session filename"
            );
            continue;
        }
        charge.resize(&rt.memory, (ids.len() + 1) * 96)?;
        ids.push(id.to_owned());
    }
    ids.sort_unstable();
    ids.dedup();
    Ok((ids, charge))
}

#[derive(Debug)]
pub struct LoadedSession {
    pub snapshot: SessionSnapshot,
    pub partial: bool,
    pub warning: Option<&'static str>,
    _memory: Charge,
}

impl Deref for LoadedSession {
    type Target = SessionSnapshot;
    fn deref(&self) -> &Self::Target {
        &self.snapshot
    }
}

struct Replay<'a, F> {
    id: &'a str,
    memory: &'a Arc<MemoryBudget>,
    snapshot: Option<SessionSnapshot>,
    retained: Charge,
    keep: bool,
    filter: Option<&'a search::Matcher<'a>>,
    count: usize,
    total: usize,
    warning: Option<&'static str>,
    visit: F,
}

impl<F: FnMut(&[Message]) -> Result<()>> Replay<'_, F> {
    fn accept(&mut self, raw: &[u8]) -> Result<()> {
        self.total += raw.len() + 1;
        if self.total > EXPANDED {
            return Err(PocketError::Protocol("session expansion limit"));
        }
        // Screen before parsing, but still validate schema, ledger and pairing
        // on a miss. Bad records must never disappear from corruption reports.
        let candidate = self.filter.is_none_or(|matcher| matcher.candidate(raw));
        let _decode = self.memory.reserve(decode_size(raw))?;
        let record: SessionRecord = serde_json::from_slice(raw)?;
        let Some(snapshot) = &mut self.snapshot else {
            let SessionRecord::Header(header) = record else {
                return Err(PocketError::Protocol("missing header"));
            };
            if header.session_id != self.id {
                return Err(PocketError::Protocol("session filename mismatch"));
            }
            self.retained.resize(self.memory, 512)?;
            self.snapshot = Some(SessionSnapshot::new(header)?);
            return Ok(());
        };
        let context = matches!(record, SessionRecord::Context { .. });
        let start = if context { 0 } else { snapshot.messages.len() };
        let mut overlap = None;
        if self.keep {
            let needed = store::history_bytes(&snapshot.messages) + 512;
            let added = store::record_bytes(&record);
            self.retained
                .resize(self.memory, needed.saturating_add(added))?;
            if let SessionRecord::Turn { messages, .. } = &record {
                if snapshot.messages.len() + messages.len() > snapshot.messages.capacity() {
                    overlap = Some(
                        self.memory
                            .reserve(snapshot.messages.capacity() * size_of::<Message>())?,
                    );
                }
                snapshot.messages.reserve_exact(messages.len());
            }
        }
        snapshot.apply(record)?;
        drop(overlap);
        if self.keep && context {
            self.retained
                .resize(self.memory, store::history_bytes(&snapshot.messages) + 512)?;
        }
        let batch = &snapshot.messages[start..];
        self.count = if context {
            batch.len()
        } else {
            self.count + batch.len()
        };
        if candidate {
            (self.visit)(batch)?;
        }
        if !self.keep {
            snapshot.messages = Vec::new();
        }
        Ok(())
    }

    fn read(&mut self, archive: Option<File>, journal: Option<File>) -> Result<()> {
        let mut journal = journal.map(|f| BufReader::with_capacity(BUFFER, f));
        let mut line = Line::default();
        if let Some(file) = archive {
            let gz = GzDecoder::new(BufReader::with_capacity(BUFFER, file));
            let mut reader = BufReader::with_capacity(BUFFER, gz.take(EXPANDED as u64 + 1));
            let mut duplicate = Line::default();
            loop {
                match line.next(&mut reader, self.memory, false)? {
                    LineEnd::Eof => break,
                    LineEnd::Complete => {}
                    _ => return Err(PocketError::Protocol("invalid archive record boundary")),
                }
                // If both generations survived a crash, compare the complete
                // common prefix byte for byte, including the header.
                if let Some(j) = &mut journal {
                    match duplicate.next(j, self.memory, false)? {
                        LineEnd::Complete if duplicate.bytes != line.bytes => {
                            return Err(PocketError::Protocol("divergent journal"));
                        }
                        LineEnd::Complete => {}
                        LineEnd::Eof => {
                            if self.snapshot.is_none() {
                                self.warning = Some("empty journal");
                            }
                            journal = None;
                        }
                        LineEnd::Torn | LineEnd::Oversized => {
                            self.warning = Some("incomplete journal");
                            journal = None;
                        }
                    }
                }
                self.accept(&line.bytes)?;
            }
            if self.snapshot.is_none() || reader.get_ref().limit() == 0 {
                return Err(PocketError::Protocol("empty or oversized archive"));
            }
            // EOF validates CRC and ISIZE. Inspect the *buffered* compressed
            // input, since gzip may already have prefetched a second member.
            let decoder = reader.into_inner().into_inner();
            if !decoder.into_inner().fill_buf()?.is_empty() {
                return Err(PocketError::Protocol("trailing gzip data"));
            }
        }
        if let Some(mut journal) = journal {
            loop {
                match line.next(&mut journal, self.memory, false)? {
                    LineEnd::Eof => break,
                    LineEnd::Torn => {
                        self.warning = Some("torn journal tail");
                        break;
                    }
                    LineEnd::Oversized => {
                        return Err(PocketError::Protocol("oversized journal record"))
                    }
                    LineEnd::Complete => self.accept(&line.bytes)?,
                }
            }
        }
        Ok(())
    }
}

fn session_file(dir: &Path, id: &str, suffix: &str) -> Result<Option<File>> {
    let path = dir.join(format!("{id}{suffix}"));
    let file = config::open_regular(&path)?.map(|v| v.0);
    // Windows opens case-insensitively. Check the actual filename too.
    #[cfg(windows)]
    if file.is_some() && path.canonicalize()?.file_name() != path.file_name() {
        return Err(PocketError::Protocol("session filename mismatch"));
    }
    Ok(file)
}

fn scan(
    rt: &RuntimeContext,
    dir: &Directory<'_>,
    id: &str,
    keep: bool,
    filter: Option<&search::Matcher<'_>>,
    visit: impl FnMut(&[Message]) -> Result<()>,
) -> Result<(LoadedSession, usize)> {
    check_id(id)?;
    dir.verify()?;
    let archive = session_file(dir.path(), id, ".jsonl.gz")?;
    let journal = session_file(dir.path(), id, ".jsonl")?;
    let _buffers = rt.memory.reserve(if archive.is_some() {
        4 * BUFFER
    } else {
        BUFFER
    })?;
    let mut replay = Replay {
        id,
        memory: &rt.memory,
        snapshot: None,
        retained: Charge::default(),
        keep,
        filter,
        count: 0,
        total: 0,
        warning: None,
        visit,
    };
    if let Err(err) = replay.read(archive, journal) {
        if replay.snapshot.is_none() || matches!(err, PocketError::Limit("live memory")) {
            return Err(err);
        }
        replay.warning = Some(match err {
            PocketError::Protocol(reason) => reason,
            PocketError::Io(_) => "archive read or gzip checksum failed",
            _ => "invalid session record",
        });
    }
    let snapshot = replay
        .snapshot
        .ok_or(PocketError::Protocol("missing session header"))?;
    Ok((
        LoadedSession {
            snapshot,
            partial: replay.warning.is_some(),
            warning: replay.warning,
            _memory: replay.retained,
        },
        replay.count,
    ))
}

/// Explicit inspection of a valid prefix, never an automatic repair.
pub fn load_partial(runtime: &RuntimeContext, id: &str) -> Result<LoadedSession> {
    check_id(id)?;
    let dir = session_dir(runtime)?.ok_or(PocketError::Protocol("missing session"))?;
    Ok(scan(runtime, &dir, id, true, None, |_| Ok(()))?.0)
}

/// Normal replay requires a clean EOF. Use load_partial to inspect corruption.
pub fn load(runtime: &RuntimeContext, id: &str) -> Result<LoadedSession> {
    let loaded = load_partial(runtime, id)?;
    if let Some(reason) = loaded.warning {
        return Err(PocketError::Protocol(reason));
    }
    Ok(loaded)
}

pub fn list(runtime: &RuntimeContext, limit: usize) -> Result<Vec<SessionSummary>> {
    let Some(dir) = session_dir(runtime)? else {
        return Ok(Vec::new());
    };
    if limit == 0 {
        return Ok(Vec::new());
    }
    let (names, _ids) = ids(runtime, &dir)?;
    let limit = limit.min(names.len());
    let _memory = runtime
        .memory
        .reserve((limit + 1) * (size_of::<SessionSummary>() + 64))?;
    let mut results = Vec::with_capacity(limit + 1);
    for id in names {
        let (loaded, message_count) = match scan(runtime, &dir, &id, false, None, |_| Ok(())) {
            Ok(value) => value,
            Err(
                e @ (PocketError::Limit("live memory")
                | PocketError::Conflict
                | PocketError::ReadOnly),
            ) => return Err(e),
            Err(e) => {
                // IDs are validated hexadecimal. Never print raw file data.
                writeln!(
                    io::stderr().lock(),
                    "Warning: skipping unreadable session {id} ({})",
                    e.code()
                )?;
                continue;
            }
        };
        if let Some(warning) = loaded.warning {
            writeln!(
                io::stderr().lock(),
                "Warning: partial session {id} ({warning})"
            )?;
        }
        let summary = SessionSummary {
            header: loaded.snapshot.header,
            updated_at_ms: loaded.snapshot.updated_at_ms,
            message_count,
            ledger: loaded.snapshot.ledger,
            partial: loaded.partial,
        };
        let index =
            results.partition_point(|s: &SessionSummary| s.updated_at_ms >= summary.updated_at_ms);
        if index < limit {
            results.insert(index, summary);
            results.truncate(limit);
        }
    }
    Ok(results)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::tests::Fixture;

    fn turn(text: &str) -> SessionRecord {
        SessionRecord::Turn {
            at_ms: 20,
            messages: vec![Message::text(Role::User, text)],
            entries: vec![LedgerEntry {
                provider: "p".into(),
                model: "m".into(),
                usage: None,
                cost_pico_usd: None,
            }],
        }
    }
    fn header() -> SessionHeader {
        SessionHeader {
            version: SESSION_VERSION,
            session_id: "0123456789abcdef0123456789abcdef".into(),
            created_at_ms: 10,
        }
    }

    fn raw(text: &str) -> Vec<u8> {
        let mut out = Vec::new();
        write_record(&mut out, &SessionRecord::Header(header())).unwrap();
        write_record(&mut out, &turn(text)).unwrap();
        out
    }

    fn gzip(bytes: &[u8]) -> Vec<u8> {
        let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        e.write_all(bytes).unwrap();
        e.finish().unwrap()
    }

    #[test]
    fn usb_safe_defers_every_write_and_preserves_compacted_history() {
        let f = Fixture::new();
        let rt = f.runtime(StorageMode::UsbSafe);
        let mut store = Store::open(&rt, header()).unwrap();
        assert_eq!(store.storage_mode(), StorageMode::UsbSafe);
        assert!(!store.dirty());
        assert_eq!(store.flush().unwrap(), PublicationOutcome::Committed);
        assert_eq!(fs::read_dir(&f.0).unwrap().count(), 0);
        for i in 0..8 {
            store.append(turn(&format!("earlier {i}"))).unwrap();
        }
        store
            .append(SessionRecord::Context {
                at_ms: 21,
                messages: vec![],
            })
            .unwrap();
        store.append(turn("visible")).unwrap();
        assert!(store.dirty());
        assert_eq!(store.snapshot().messages.len(), 1);
        assert_eq!(fs::read_dir(&f.0).unwrap().count(), 0);
        assert_eq!(store.search("earlier", 10).unwrap().len(), 8);
        assert!(list(&rt, 1).unwrap().is_empty());
        assert_eq!(store.flush().unwrap(), PublicationOutcome::Committed);
        assert!(!store.dirty());
        let dir = rt.paths.data_dir.join("sessions");
        let path = dir.join(format!("{}.jsonl.gz", header().session_id));
        assert!(path.is_file());
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
        let id = header().session_id;
        assert_eq!(&*load(&rt, &id).unwrap(), store.snapshot());
        let summary = &list(&rt, 1).unwrap()[0];
        assert_eq!(summary.ledger.requests, 9);
        assert_eq!(summary.updated_at_ms, 21);
        assert_eq!(summary.message_count, 1);
        assert!(!summary.partial);
        assert_eq!(search(&rt, "earlier", 3).unwrap().len(), 3);
        assert_eq!(store.search("visible", 100).unwrap().len(), 1);
        assert_eq!(
            search_with_active(&rt, Some(store.snapshot()), "visible", false, 10)
                .unwrap()
                .len(),
            1
        );
        let before = fs::read(&path).unwrap();
        let file_id = config::open_regular(&path).unwrap().unwrap().1;
        assert_eq!(store.flush().unwrap(), PublicationOutcome::Committed);
        assert_eq!(config::open_regular(&path).unwrap().unwrap().1, file_id);
        store.append(turn("more")).unwrap();
        assert_eq!(fs::read(&path).unwrap(), before);
        assert_eq!(store.flush().unwrap(), PublicationOutcome::Committed);
        assert_eq!(&*load(&rt, &id).unwrap(), store.snapshot());
        drop(store);
        assert_eq!(rt.memory.used(), 0);
    }

    #[test]
    fn ephemeral_and_latched_states_retain_unsaved_turns() {
        for state in [
            PersistenceState::Ephemeral,
            PersistenceState::ReadOnly,
            PersistenceState::Removed,
            PersistenceState::CommitUncertain,
        ] {
            let f = Fixture::new();
            let rt = f.runtime(if state == PersistenceState::Ephemeral {
                StorageMode::Ephemeral
            } else {
                StorageMode::UsbSafe
            });
            let mut store = Store::open(&rt, header()).unwrap();
            rt.persistence.suspend(state);
            store.append(turn("unsaved")).unwrap();
            assert!(matches!(store.flush(), Err(PocketError::ReadOnly)));
            assert_eq!(store.snapshot().messages.len(), 1);
            assert!(store.dirty());
            assert_eq!(rt.persistence.state(), state);
            assert!(!rt.paths.data_dir.exists());
            assert_eq!(
                search_with_active(&rt, Some(store.snapshot()), "unsaved", false, 1)
                    .unwrap()
                    .len(),
                1
            );
        }
    }

    #[test]
    fn search_keeps_ram_hits_and_discards_corrupt_peer_hits() {
        let f = Fixture::new();
        let rt = f.runtime(StorageMode::UsbSafe);
        let dir = rt.paths.data_dir.join("sessions");
        fs::create_dir_all(&dir).unwrap();
        let mut active = header();
        active.session_id = "a".repeat(32);
        let mut store = Store::open(&rt, active).unwrap();
        store.append(turn("needle in RAM")).unwrap();
        fs::write(dir.join("not-an-id.jsonl"), b"bad").unwrap();
        let mut peer = gzip(&raw("needle in a damaged archive"));
        *peer.last_mut().unwrap() ^= 1;
        fs::write(dir.join(format!("{}.jsonl.gz", header().session_id)), peer).unwrap();
        let hits = store.search("needle", 2).unwrap();
        assert_eq!(hits.len(), 1);
        assert!(hits[0].contains("needle in RAM"));
        rt.persistence.suspend(PersistenceState::Removed);
        assert_eq!(store.search("needle", 2).unwrap(), hits);
    }

    #[test]
    fn search_keeps_active_hits_when_inspection_detects_removal() {
        let f = Fixture::new();
        let rt = f.runtime(StorageMode::UsbSafe);
        fs::create_dir_all(rt.paths.data_dir.join("sessions")).unwrap();
        let mut store = Store::open(&rt, header()).unwrap();
        store.append(turn("needle in RAM")).unwrap();
        fs::rename(&rt.paths.data_dir, f.0.join("removed")).unwrap();
        let hits = store.search("needle", 2).unwrap();
        assert_eq!(hits.len(), 1);
        assert!(hits[0].contains("needle in RAM"));
        assert_eq!(rt.persistence.state(), PersistenceState::Removed);
        assert!(!rt.paths.data_dir.exists());
    }

    #[test]
    fn changed_directory_latches_removal_without_recreation() {
        let f = Fixture::new();
        let rt = f.runtime(StorageMode::UsbSafe);
        fs::create_dir(&rt.paths.data_dir).unwrap();
        let mut store = Store::open(&rt, header()).unwrap();
        store.append(turn("retained")).unwrap();
        fs::rename(&rt.paths.data_dir, f.0.join("old")).unwrap();
        assert!(store.flush().is_err());
        assert!(store.dirty());
        assert_eq!(rt.persistence.state(), PersistenceState::Removed);
        assert!(!rt.paths.data_dir.exists());
    }

    #[test]
    fn budget_failure_and_invalid_batch_are_transactional() {
        let f = Fixture::new();
        let mut rt = f.runtime(StorageMode::UsbSafe);
        rt.memory = Arc::new(MemoryBudget::new(32 * 1024));
        let mut store = Store::open(&rt, header()).unwrap();
        let before = store.snapshot().clone();
        assert!(store
            .append_batch(vec![turn("no"), SessionRecord::Header(header())])
            .is_err());
        assert!(matches!(
            store.append(turn(&"x".repeat(BUFFER))),
            Err(PocketError::Limit(_))
        ));
        assert_eq!(&before, store.snapshot());
        assert!(!store.dirty());
        store.append(turn("small")).unwrap();
        assert!(matches!(store.flush(), Err(PocketError::Limit(_))));
        assert!(store.dirty());
        assert_eq!(
            fs::read_dir(rt.paths.data_dir.join("sessions"))
                .unwrap()
                .count(),
            0
        );
        drop(store);
        assert_eq!(rt.memory.used(), 0);
    }

    #[test]
    fn per_turn_batch_retirement_and_torn_tail() {
        let f = Fixture::new();
        let rt = f.runtime(StorageMode::PerTurn);
        let id = header().session_id;
        let mut store = Store::open(&rt, header()).unwrap();
        let dir = rt.paths.data_dir.join("sessions");
        let path = dir.join(format!("{id}.jsonl"));
        store
            .append_batch(vec![turn("first"), turn("second")])
            .unwrap();
        let prefix = fs::read(&path).unwrap();
        assert_eq!(prefix.iter().filter(|&&b| b == b'\n').count(), 3);
        assert_eq!(&*load(&rt, &id).unwrap(), store.snapshot());
        assert_eq!(store.flush().unwrap(), PublicationOutcome::Committed);
        assert!(!path.exists());
        store.append(turn("third")).unwrap();
        let bytes = fs::read(&path).unwrap();
        assert!(bytes.starts_with(&prefix));
        assert_eq!(load(&rt, &id).unwrap().ledger.requests, 3);
        assert_eq!(search(&rt, "second", 9).unwrap().len(), 1);
        let mut torn = bytes.clone();
        torn.extend_from_slice(br#"{"type":"turn","at_ms":5"#);
        fs::write(&path, &torn).unwrap();
        assert!(load(&rt, &id).is_err());
        let partial = load_partial(&rt, &id).unwrap();
        assert_eq!(partial.warning, Some("torn journal tail"));
        assert_eq!(&*partial, store.snapshot());
        assert!(list(&rt, 10).unwrap()[0].partial);
        assert!(matches!(
            Store::open(&rt, header()),
            Err(PocketError::Conflict)
        ));
        assert!(matches!(
            store.append(turn("no append behind tail")),
            Err(PocketError::Conflict)
        ));
        assert!(store.flush().is_err());
        assert!(store.dirty());
        assert_eq!(fs::read(&path).unwrap(), torn);
        fs::write(&path, raw("diverged")).unwrap();
        assert_eq!(
            load_partial(&rt, &id).unwrap().warning,
            Some("divergent journal")
        );
        fs::write(&path, prefix).unwrap();
        assert_eq!(load(&rt, &id).unwrap().messages.len(), 2);
    }

    #[test]
    fn suspended_per_turn_accepts_ram_batches_without_touching_disk() {
        for state in [
            PersistenceState::ReadOnly,
            PersistenceState::Removed,
            PersistenceState::CommitUncertain,
        ] {
            let f = Fixture::new();
            let rt = f.runtime(StorageMode::PerTurn);
            let mut store = Store::open(&rt, header()).unwrap();
            rt.persistence.suspend(state);
            store.append(turn("before")).unwrap();
            store
                .append_batch(vec![
                    SessionRecord::Context {
                        at_ms: 21,
                        messages: vec![],
                    },
                    turn("after"),
                ])
                .unwrap();
            assert!(store.dirty());
            assert_eq!(store.snapshot().ledger.requests, 2);
            assert!(!rt.paths.data_dir.exists());
            assert_eq!(store.search("before", 1).unwrap().len(), 1);
        }
    }

    #[test]
    fn stale_archive_and_name_collisions_never_clobber() {
        let f = Fixture::new();
        let rt = f.runtime(StorageMode::UsbSafe);
        let mut first = Store::open(&rt, header()).unwrap();
        let mut stale = Store::open(&rt, header()).unwrap();
        first.append(turn("one")).unwrap();
        stale.append(turn("two")).unwrap();
        assert_eq!(first.flush().unwrap(), PublicationOutcome::Committed);
        assert!(matches!(stale.flush(), Err(PocketError::Conflict)));
        assert_eq!(&*load(&rt, &header().session_id).unwrap(), first.snapshot());
        assert!(stale.dirty());
        for bad in [
            "../",
            "",
            "0123456789ABCDEF0123456789ABCDEF",
            "0123456789abcdef0123456789abcdeg",
        ] {
            assert!(load(&rt, bad).is_err());
            assert!(Store::open(
                &rt,
                SessionHeader {
                    session_id: bad.into(),
                    ..header()
                }
            )
            .is_err());
        }
        let other = new_header().unwrap();
        let wrong_name = rt
            .paths
            .data_dir
            .join(format!("sessions/{}.jsonl", other.session_id));
        fs::write(wrong_name, raw("mismatch")).unwrap();
        assert!(load_partial(&rt, &other.session_id).is_err());
        let summaries = list(&rt, 2).unwrap();
        assert_eq!(summaries.len(), 1);
        assert_eq!(summaries[0].header, header());
    }

    #[test]
    fn rejects_second_member_trailing_byte_bad_crc_and_truncation() {
        let f = Fixture::new();
        let rt = f.runtime(StorageMode::UsbSafe);
        let id = header().session_id;
        let dir = rt.paths.data_dir.join("sessions");
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join(format!("{id}.jsonl.gz"));
        let good = gzip(&raw("verified"));
        let mut crc = good.clone();
        let offset = crc.len() - 8;
        crc[offset] ^= 1;
        for bad in [
            [good.as_slice(), &good].concat(),
            [good.as_slice(), &[0]].concat(),
            good[..good.len() - 1].to_vec(),
            crc,
        ] {
            fs::write(&path, &bad).unwrap();
            assert!(load(&rt, &id).is_err());
            let partial = load_partial(&rt, &id).unwrap();
            assert!(partial.partial);
            assert_eq!(partial.messages.len(), 1);
            assert!(search(&rt, "verified", 1).unwrap().is_empty());
            assert_eq!(fs::read(&path).unwrap(), bad);
        }
    }

    #[test]
    fn enforces_the_expanded_archive_ceiling_across_small_records() {
        let f = Fixture::new();
        let rt = f.runtime(StorageMode::UsbSafe);
        let id = header().session_id;
        let dir = rt.paths.data_dir.join("sessions");
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join(format!("{id}.jsonl.gz"));
        let mut gzip =
            flate2::write::GzEncoder::new(File::create(path).unwrap(), flate2::Compression::fast());
        write_record(&mut gzip, &SessionRecord::Header(header())).unwrap();
        let record = SessionRecord::Context {
            at_ms: 20,
            messages: vec![Message::text(Role::User, "x".repeat(1024 * 1024))],
        };
        let mut line = Vec::new();
        write_record(&mut line, &record).unwrap();
        for _ in 0..64 {
            gzip.write_all(&line).unwrap();
        }
        gzip.finish().unwrap();
        let partial = load_partial(&rt, &id).unwrap();
        assert!(partial.partial);
        assert_eq!(partial.messages.len(), 1);
        assert!(matches!(
            partial.warning,
            Some("invalid archive record boundary" | "session expansion limit")
        ));
    }

    #[test]
    fn denial_before_publication_latches_and_does_not_discard_ram() {
        let f = Fixture::new();
        let rt = f.runtime(StorageMode::UsbSafe);
        let mut store = Store::open(&rt, header()).unwrap();
        store.append(turn("protected")).unwrap();
        fs::create_dir(&rt.paths.data_dir).unwrap();
        fs::write(rt.paths.data_dir.join("sessions"), b"occupied").unwrap();
        assert!(store.flush().is_err());
        assert_eq!(rt.persistence.state(), PersistenceState::ReadOnly);
        assert!(store.dirty());
        assert_eq!(
            fs::read(rt.paths.data_dir.join("sessions")).unwrap(),
            b"occupied"
        );
        assert!(matches!(store.flush(), Err(PocketError::ReadOnly)));
    }

    #[test]
    fn reusable_buffer_bounds_split_records_and_recovers_next_line() {
        let memory = Arc::new(MemoryBudget::new(MAX_LIVE_BYTES));
        let bytes = [vec![b'x'; RECORD + 1], b"\nvalid\n".to_vec()].concat();
        let mut input = BufReader::with_capacity(BUFFER, bytes.as_slice());
        let mut line = Line::default();
        assert!(line.next(&mut input, &memory, true).unwrap() == LineEnd::Oversized);
        let addr = line.bytes.as_ptr();
        assert!(line.bytes.capacity() <= RECORD);
        assert!(line.next(&mut input, &memory, true).unwrap() == LineEnd::Complete);
        assert_eq!(line.bytes.as_ptr(), addr);
        assert_eq!(line.bytes, b"valid");
    }

    #[test]
    fn search_literals_regex_escapes_and_structural_validation() {
        let f = Fixture::new();
        let rt = f.runtime(StorageMode::UsbSafe);
        let dir = rt.paths.data_dir.join("sessions");
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join(format!("{}.jsonl.gz", header().session_id));
        let original = String::from_utf8(raw("Hello \"quoted\" \\path\n二")).unwrap();
        let escaped = original.replace("Hello", r"H\u0065llo");
        fs::write(&path, gzip(escaped.as_bytes())).unwrap();
        for query in ["Hello", "二", "\"quoted\"", "\\path", "path\n二"] {
            assert_eq!(search(&rt, query, 2).unwrap().len(), 1);
        }
        for negative in ["hello", "at_ms", "messages", "provider", "H.llo", r"\u0065"] {
            assert!(search(&rt, negative, 2).unwrap().is_empty());
        }
        assert_eq!(search_regex(&rt, "^H.llo", 2).unwrap().len(), 1);
        assert!(search_regex(&rt, &"(".repeat(33), 2).is_err());
        assert!(search_regex(&rt, &"a".repeat(4097), 2).is_err());
        let malformed = [original.as_bytes(), b"{}\n"].concat();
        fs::write(path, gzip(&malformed)).unwrap();
        assert!(search(&rt, "absent", 1).unwrap().is_empty());
    }
}
