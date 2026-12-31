use super::*;
use crate::config::Fingerprint;
use crate::platform::atomic::{atomic_write_file_pinned, PublishMode};
use sha2::{Digest, Sha256};

const ARCHIVE_LIMIT: usize = EXPANDED + 1024 * 1024;

// Use the replay decoder's structural cost during the existing length pass.
// Quoting and escapes must survive serde's write boundaries.
struct ReplaySize(Counter, DecodeCost);

impl Write for ReplaySize {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let n = self.0.write(bytes)?;
        self.1.feed(&bytes[..n]);
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn replayable_len(record: &SessionRecord, retained: usize) -> Result<usize> {
    let mut size = ReplaySize(Counter::new(RECORD), DecodeCost::default());
    serde_json::to_writer(&mut size, record).map_err(|_| PocketError::Limit("session record"))?;
    let raw = size.0.len;
    let decode = size.1.size(raw);
    // Archive and journal can coexist after publication. Include both line
    // buffers, decoder, retained strings and nodes, and header charge rounding.
    let lines = 2 * raw.next_multiple_of(4096);
    let history = retained.max(decode - raw);
    if 4 * BUFFER + lines + decode + history + 8192 > MAX_LIVE_BYTES {
        return Err(PocketError::Limit("session record replay"));
    }
    Ok(raw + 1)
}

pub(super) fn history_bytes(messages: &Vec<Message>) -> usize {
    retained_messages(messages) + (messages.capacity() - messages.len()) * size_of::<Message>()
}

pub(super) fn record_bytes(record: &SessionRecord) -> usize {
    match record {
        SessionRecord::Header(header) => header.session_id.capacity(),
        SessionRecord::Turn { messages, .. } | SessionRecord::Context { messages, .. } => {
            history_bytes(messages)
        }
    }
}

pub struct Store {
    rt: RuntimeContext,
    snapshot: SessionSnapshot,
    // Exact compact wire history, including contexts and all earlier turns.
    journal: Vec<u8>,
    journal_charge: Charge,
    history_charge: MemoryPermit,
    journal_hash: Sha256,
    // Keep publication possible even if a later deferred turn fills the budget.
    compression: Option<MemoryPermit>,
    durable: Option<Fingerprint>,
    archive: Option<Fingerprint>,
    dirty: bool,
}

impl Store {
    pub fn open(runtime: &RuntimeContext, header: SessionHeader) -> Result<Self> {
        let snapshot = SessionSnapshot::new(header)?;
        let id = &snapshot.header.session_id;
        if runtime.paths.storage != StorageMode::Ephemeral {
            if let Some(dir) = Directory::inspect(runtime, true)? {
                if session_file(dir.path(), id, ".jsonl")?.is_some()
                    || session_file(dir.path(), id, ".jsonl.gz")?.is_some()
                {
                    return Err(PocketError::Conflict);
                }
            }
        }
        let mut journal_charge = Charge::default();
        journal_charge.resize(&runtime.memory, 512)?;
        let history_charge = runtime.memory.reserve(512)?;
        let compression = if runtime.paths.storage == StorageMode::UsbSafe {
            runtime.memory.reserve(GZIP_SCRATCH_BYTES).ok()
        } else {
            None
        };
        let mut journal = Vec::with_capacity(512);
        write_record(
            &mut journal,
            &SessionRecord::Header(snapshot.header.clone()),
        )?;
        let mut journal_hash = Sha256::new();
        journal_hash.update(&journal);
        Ok(Self {
            journal_hash,
            compression,
            rt: runtime.clone(),
            snapshot,
            journal,
            journal_charge,
            history_charge,
            durable: None,
            archive: None,
            dirty: false,
        })
    }

    pub fn snapshot(&self) -> &SessionSnapshot {
        &self.snapshot
    }
    /// Include earlier turns even after a RAM-only context replacement.
    pub fn search(&self, query: &str, limit: usize) -> Result<Vec<String>> {
        search::search_inner(
            &self.rt,
            Some(&self.snapshot),
            Some(&self.journal),
            query,
            false,
            limit,
        )
    }

    pub fn dirty(&self) -> bool {
        self.dirty
    }
    pub fn storage_mode(&self) -> StorageMode {
        self.rt.paths.storage
    }

    pub fn append(&mut self, record: SessionRecord) -> Result<()> {
        self.append_batch(vec![record])
    }

    /// Validate every closed record before changing either RAM representation.
    /// I/O errors happen *after* acceptance: inspect dirty(), never replay the turn.
    pub fn append_batch(&mut self, mut records: Vec<SessionRecord>) -> Result<()> {
        self.admit_batch(&mut records)
    }

    /// Leave records untouched on rejection. Drain only at RAM commit.
    /// Subsequent durability errors must never cause a replay.
    pub fn admit_batch(&mut self, records: &mut Vec<SessionRecord>) -> Result<()> {
        self.admit_reserved(records, &mut [])
    }

    pub fn admit_reserved(
        &mut self,
        records: &mut Vec<SessionRecord>,
        permits: &mut [MemoryPermit],
    ) -> Result<()> {
        if records.is_empty() {
            return Ok(());
        }
        let mut ledger = self.snapshot.ledger;
        let mut added = 0;
        let mut retained = 0;
        let mut heap = self.history_charge.bytes()
            - 512
            - self.snapshot.messages.capacity() * size_of::<Message>();
        let mut slots = self.snapshot.messages.capacity();
        let mut length = self.snapshot.messages.len();
        let mut overlap = 0;
        let mut scratch = records.capacity() * size_of::<SessionRecord>();
        for record in records.iter() {
            match record {
                SessionRecord::Header(_) => {
                    return Err(PocketError::Protocol("duplicate session header"))
                }
                SessionRecord::Turn {
                    messages, entries, ..
                } => {
                    validate_pairing(messages)?;
                    scratch += entries.capacity() * size_of::<LedgerEntry>();
                    for entry in entries {
                        scratch += entry.provider.capacity() + entry.model.capacity();
                        ledger.record_history(entry)?;
                    }
                }
                SessionRecord::Context { messages, .. } => validate_pairing(messages)?,
            }
            let messages = match record {
                SessionRecord::Context { messages, .. } => {
                    heap = 0;
                    length = 0;
                    slots = messages.capacity();
                    messages
                }
                SessionRecord::Turn { messages, .. } => {
                    let next = length + messages.len();
                    if next > slots {
                        overlap = overlap.max(next * size_of::<Message>());
                        slots = next;
                    }
                    messages
                }
                _ => unreachable!(),
            };
            let bytes = history_bytes(messages);
            added += replayable_len(record, bytes)?;
            retained += bytes;
            length += messages.len();
            heap += bytes - messages.capacity() * size_of::<Message>();
        }
        let start = self.journal.len();
        if added > EXPANDED - start {
            return Err(PocketError::Limit("session size"));
        }
        let memory = &self.rt.memory;
        let needed = start + added;
        // Borrow only credit owned by this budget. Do not alter the owner's
        // permits until validation, allocation and serialization all succeed.
        let credit: usize = permits
            .iter()
            .filter(|p| p.belongs_to(memory))
            .map(MemoryPermit::bytes)
            .sum();
        let mut incoming = memory.reserve((retained + scratch).saturating_sub(credit) + overlap)?;
        if needed > self.journal.capacity() {
            let capacity = needed.next_multiple_of(4096);
            let _overlap = memory.reserve(self.journal.capacity())?;
            self.journal_charge.resize(memory, capacity)?;
            self.journal.reserve_exact(capacity - start);
        }
        for record in records.iter() {
            if let Err(err) = write_record(&mut self.journal, record) {
                self.journal.truncate(start);
                return Err(err);
            }
        }
        for record in records.drain(..) {
            if let SessionRecord::Turn { messages, .. } = &record {
                self.snapshot.messages.reserve_exact(messages.len());
            }
            self.snapshot.apply(record)?;
        }
        self.journal_hash.update(&self.journal[start..]);
        self.dirty = true;
        self.history_charge.absorb(&mut incoming);
        for permit in permits {
            if permit.belongs_to(memory) {
                self.history_charge.absorb(permit);
            }
        }
        let exact = 512 + heap + self.snapshot.messages.capacity() * size_of::<Message>();
        debug_assert!(self.history_charge.bytes() >= exact);
        self.history_charge.shrink_to(exact);
        if self.storage_mode() == StorageMode::PerTurn
            && matches!(self.rt.persistence.state(), PersistenceState::Writable(_))
        {
            self.persist_turn(start)?;
        }
        Ok(())
    }

    fn verify(&self, dir: &Directory<'_>) -> Result<()> {
        dir.verify()?;
        let id = &self.snapshot.header.session_id;
        let archive = dir.path().join(format!("{id}.jsonl.gz"));
        if config::fingerprint(&archive, ARCHIVE_LIMIT)? != self.archive {
            return Err(PocketError::Conflict);
        }
        self.verify_journal(dir)
    }

    fn verify_journal(&self, dir: &Directory<'_>) -> Result<()> {
        let journal = dir
            .path()
            .join(format!("{}.jsonl", self.snapshot.header.session_id));
        if config::fingerprint(&journal, EXPANDED)? != self.durable {
            return Err(PocketError::Conflict);
        }
        Ok(())
    }

    fn persist_turn(&mut self, start: usize) -> Result<()> {
        let rt = self.rt.clone();
        let outcome = config::write_in(&rt, true, |dir| {
            self.verify(dir)?;
            let name = format!("{}.jsonl", self.snapshot.header.session_id);
            let mut file = rt
                .persistence
                .with_write(|| open_journal(dir, &name, self.durable.is_none()))?;
            let id = config::identity(&file)?;
            dir.verify()?;
            // Re-create a complete prefix after each previous /save.
            let offset = match self.durable {
                Some(old)
                    if old.id == id
                        && old.len <= start as u64
                        && file.metadata()?.len() == old.len =>
                {
                    // Include the suffix deferred by prior writer contention.
                    old.len as usize
                }
                Some(_) => return Err(PocketError::Conflict),
                None => 0,
            };
            let batch = &self.journal[offset..];
            // One OS append. A short write suspends the writer, never append
            // a second fragment behind the torn tail.
            rt.persistence.with_write(|| {
                let written = loop {
                    match file.write(batch) {
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                        result => break result?,
                    }
                };
                if written != batch.len() {
                    return Err(io::ErrorKind::WriteZero.into());
                }
                Ok(())
            })?;
            rt.persistence.with_write(|| file.sync_all())?;
            #[cfg(unix)]
            if self.durable.is_none() {
                dir.sync()?;
            }
            self.durable = Some(Fingerprint {
                id,
                len: self.journal.len() as u64,
                digest: self.journal_hash.clone().finalize().into(),
            });
            Ok(PublicationOutcome::Committed)
        })?;
        debug_assert_eq!(outcome, PublicationOutcome::Committed);
        Ok(())
    }

    pub fn flush(&mut self) -> Result<PublicationOutcome> {
        if !self.dirty {
            return Ok(PublicationOutcome::Committed);
        }
        let id = self.snapshot.header.session_id.clone();
        let rt = self.rt.clone();
        let outcome = config::write_in(&rt, true, |dir| {
            let path = dir.path().join(format!("{id}.jsonl.gz"));
            let mode = if self.archive.is_none() {
                PublishMode::CreateNew
            } else {
                PublishMode::Replace
            };
            let mut expected = None;
            let result = atomic_write_file_pinned(
                &rt.persistence,
                &path,
                Some(dir.id()),
                mode,
                || self.verify(dir),
                |out| {
                    let writer = HashedWriter {
                        out,
                        digest: Sha256::new(),
                    };
                    let encode = |gzip: &mut dyn Write| Ok(gzip.write_all(&self.journal)?);
                    let writer = match &self.compression {
                        Some(permit) => permit.compress(writer, encode)?,
                        None => rt.memory.fast_gzip(writer, encode)?,
                    };
                    expected = Some(writer.digest.finalize().into());
                    Ok(())
                },
            )?;
            if result == PublicationOutcome::Committed {
                dir.verify()?;
                let archive =
                    config::fingerprint(&path, ARCHIVE_LIMIT)?.ok_or(PocketError::Conflict)?;
                if expected != Some(archive.digest) {
                    rt.persistence.suspend(PersistenceState::ReadOnly);
                    return Err(PocketError::Conflict);
                }
                if self.durable.is_some() {
                    self.verify_journal(dir)?;
                    let journal = format!("{id}.jsonl");
                    rt.persistence.with_write(|| retire(dir, &journal))?;
                    #[cfg(unix)]
                    dir.sync()?;
                    self.durable = None;
                }
                self.archive = Some(archive);
            }
            Ok(result)
        })?;
        if outcome == PublicationOutcome::Committed {
            self.dirty = false;
        }
        Ok(outcome)
    }
}

#[cfg(windows)]
fn open_journal(dir: &Directory<'_>, name: &str, create: bool) -> io::Result<File> {
    use std::os::windows::fs::OpenOptionsExt;
    File::options()
        .append(true)
        .create_new(create)
        .custom_flags(0x0020_0000)
        .share_mode(1)
        .open(dir.path().join(name))
}

#[cfg(windows)]
fn retire(dir: &Directory<'_>, name: &str) -> io::Result<()> {
    fs::remove_file(dir.path().join(name))
}

#[cfg(unix)]
fn open_journal(dir: &Directory<'_>, name: &str, create: bool) -> io::Result<File> {
    use std::os::fd::{AsRawFd, FromRawFd};
    let leaf = std::ffi::CString::new(name)?;
    let mut flags =
        libc::O_WRONLY | libc::O_APPEND | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK;
    if create {
        flags |= libc::O_CREAT | libc::O_EXCL;
    }
    // SAFETY: verified single leaf and live directory handle. Supply mode for O_CREAT.
    let fd = unsafe {
        libc::openat(
            dir.handle().as_raw_fd(),
            leaf.as_ptr(),
            flags,
            0o600 as libc::c_uint,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: openat returned a fresh owned descriptor.
    Ok(unsafe { File::from_raw_fd(fd) })
}

#[cfg(unix)]
fn retire(dir: &Directory<'_>, name: &str) -> io::Result<()> {
    use std::os::fd::AsRawFd;
    let leaf = std::ffi::CString::new(name)?;
    // SAFETY: verified journal leaf in the pinned parent.
    if unsafe { libc::unlinkat(dir.handle().as_raw_fd(), leaf.as_ptr(), 0) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_unreplayable_record_before_accepting_any_batch_prefix() {
        let f = crate::config::tests::Fixture::new();
        let rt = f.runtime(StorageMode::UsbSafe);
        let mut store = Store::open(&rt, new_header().unwrap()).unwrap();
        let before = store.journal.clone();
        let used = rt.memory.used();
        let turn = |n| SessionRecord::Turn {
            at_ms: 1,
            messages: vec![Message::text(Role::User, "x".repeat(n))],
            entries: vec![],
        };
        let mut records = vec![turn(10), turn(2_400_000)];
        assert!(matches!(
            store.admit_batch(&mut records),
            Err(PocketError::Limit("session record replay"))
        ));
        assert_eq!(records.len(), 2);
        assert_eq!(store.journal, before);
        assert!(store.snapshot.messages.is_empty() && !store.dirty());
        assert_eq!(rt.memory.used(), used);
        let id = store.snapshot.header.session_id.clone();
        store.append(turn(1_048_576)).unwrap();
        assert_eq!(store.flush().unwrap(), PublicationOutcome::Committed);
        drop(store);
        assert_eq!(load(&rt, &id).unwrap().messages.len(), 1);
    }

    #[test]
    fn incremental_digest_and_charge_follow_only_admitted_records() {
        let f = crate::config::tests::Fixture::new();
        let rt = f.runtime(StorageMode::PerTurn);
        let mut store = Store::open(&rt, new_header().unwrap()).unwrap();
        for i in 0..10 {
            if i == 3 {
                assert_eq!(store.flush().unwrap(), PublicationOutcome::Committed);
            }
            let messages = vec![Message::text(Role::User, "a".repeat(i * 193 + 5))];
            let record = if i == 5 {
                SessionRecord::Context { at_ms: 1, messages }
            } else {
                SessionRecord::Turn {
                    at_ms: 2,
                    messages,
                    entries: vec![],
                }
            };
            store.append(record).unwrap();
            let expected: [u8; 32] = Sha256::digest(&store.journal).into();
            assert_eq!(store.durable.unwrap().digest, expected);
            assert_eq!(
                store.history_charge.bytes(),
                512 + history_bytes(&store.snapshot.messages)
            );
            assert!(store
                .append(SessionRecord::Header(new_header().unwrap()))
                .is_err());
            assert_eq!(
                <[u8; 32]>::from(store.journal_hash.clone().finalize()),
                expected
            );
        }
    }

    #[test]
    fn record_admission_transfers_credit_and_saturates_only_the_aggregate() {
        let f = crate::config::tests::Fixture::new();
        let rt = f.runtime(StorageMode::Ephemeral);
        let mut store = Store::open(&rt, new_header().unwrap()).unwrap();
        let mut permits = [rt.memory.reserve(120_000).unwrap()];
        let pressure = rt
            .memory
            .reserve(MAX_LIVE_BYTES - rt.memory.used() - 110_000)
            .unwrap();
        let entry = LedgerEntry {
            provider: "p".into(),
            model: "m".into(),
            usage: Some(TokenUsage {
                input: u64::MAX,
                ..TokenUsage::default()
            }),
            cost_pico_usd: Some(u64::MAX),
        };
        let mut records = vec![SessionRecord::Turn {
            at_ms: 2,
            messages: vec![Message::text(Role::User, "a".repeat(100_000))],
            entries: vec![entry.clone(), entry],
        }];
        assert!(store.admit_batch(&mut records).is_err());
        store.admit_reserved(&mut records, &mut permits).unwrap();
        assert_eq!(permits[0].bytes(), 0);
        assert_eq!(store.snapshot.ledger.requests, 2);
        assert_eq!(store.snapshot.ledger.usage.input, u64::MAX);
        assert_eq!(store.snapshot.ledger.known_cost_pico_usd, u64::MAX);
        let row = store.journal.split(|b| *b == b'\n').nth(1).unwrap();
        let SessionRecord::Turn { entries, .. } = serde_json::from_slice(row).unwrap() else {
            panic!()
        };
        assert_eq!(entries.len(), 2);
        drop((pressure, store));
        assert_eq!(rt.memory.used(), 0);
    }
}
