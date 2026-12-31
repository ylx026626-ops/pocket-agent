//! Serialized, per-file atomic transactions. Recovery is entirely in RAM.
use super::sandbox::{self, Node, Workspace};
use crate::platform::atomic::{atomic_write_file_pinned, PublishMode};
use crate::types::*;
use flate2::{bufread::GzDecoder, write::DeflateEncoder, Compression, Crc};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashSet, VecDeque};
use std::fs::Permissions;
use std::io::{self, Read, Write};
use std::mem::size_of;
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::sync::{Arc, MutexGuard};

pub(super) struct Store {
    pub ws: Arc<Workspace>,
    // Prepared patches carry the pre-approval directory chain into the lock.
    pub approval: Option<(u64, Vec<Vec<FileIdentity>>)>,
}

#[derive(Default)]
pub(super) struct Ring {
    entries: VecDeque<Entry>,
    next_id: u64,
    pub degraded: Vec<PathBuf>,
    recovery: Option<Entry>,
}
struct Entry {
    id: u64,
    files: Vec<Saved>,
    dirs: Vec<(PathBuf, FileIdentity)>,
    unverified_dir: Option<PathBuf>,
    // The metadata charge and the compressed buffers stay admitted through
    // ownership transfer, including while another worker is reserving memory.
    metadata: MemoryPermit,
    images: Vec<MemoryPermit>,
}
impl Entry {
    fn bytes(&self) -> usize {
        self.metadata.bytes() + self.images.iter().map(MemoryPermit::bytes).sum::<usize>()
    }
}
struct Saved {
    path: PathBuf,
    parents: Vec<FileIdentity>,
    before: FileState,
    permissions: Option<Permissions>,
    gzip: Arc<Vec<u8>>,
    after: FileState,
}
impl Ring {
    fn used(&self) -> usize {
        self.entries
            .iter()
            .chain(self.recovery.iter())
            .map(Entry::bytes)
            .sum()
    }
    fn evict(&mut self, count: usize) {
        self.entries.drain(..count);
        // A per-entry metadata charge covers one retained slot and growth
        // overlap. Do not retain spare slots from evicted transactions.
        self.entries.shrink_to_fit();
    }
    fn preview(&self, n: usize, generation: u64) -> Result<UndoPreview> {
        if n == 0 || n > self.entries.len() {
            return Err(PocketError::Tool("undo selection unavailable"));
        }
        if !self.degraded.is_empty() {
            return Err(PocketError::ReadOnly);
        }
        let mut paths = Vec::new();
        let mut ids = Vec::new();
        for e in self.entries.iter().rev().take(n) {
            ids.push(e.id);
            paths.extend(e.files.iter().map(|s| s.path.clone()));
        }
        paths.sort();
        paths.dedup();
        Ok(UndoPreview {
            workspace_generation: generation,
            ids,
            paths,
        })
    }
    // Only rebase the nearest *matching* postimage. An unrelated external
    // edit between two internal transactions must remain an undo conflict.
    fn rebase(&mut self, path: &Path, logical: FileState, now: FileState) {
        if let Some(s) = self
            .entries
            .iter_mut()
            .rev()
            .flat_map(|e| &mut e.files)
            .find(|s| same(&s.path, path))
        {
            if s.after == logical {
                s.after = now
            }
        }
    }
}
fn same(a: &Path, b: &Path) -> bool {
    if cfg!(windows) {
        sandbox::key(a).ok() == sandbox::key(b).ok()
    } else {
        a == b
    }
}

pub(super) struct Image {
    pub state: FileState,
    pub data: Option<Vec<u8>>,
    compressed: Option<Arc<Vec<u8>>>,
    permissions: Option<Permissions>,
    _permit: MemoryPermit,
}
impl Image {
    fn bytes(&self) -> Option<&[u8]> {
        self.data.as_deref()
    }

    /// Decode a single member to a bounded sink. Preflight uses the identical
    /// decoder as publication and validates every byte before the first write.
    fn inflate(&self, mut out: impl Write, c: Option<RunControl<'_>>) -> Result<()> {
        let FileState::Present { len, sha256, .. } = self.state else {
            return Err(PocketError::Conflict);
        };
        let source = self.compressed.as_ref().ok_or(PocketError::Conflict)?;
        let mut decoder = GzDecoder::new(source.as_slice());
        let mut hash = Sha256::new();
        let mut left = len;
        let mut buf = [0u8; 32768];
        while left != 0 {
            if let Some(c) = c {
                c.remaining()?;
            }
            let n = left.min(buf.len() as u64) as usize;
            decoder.read_exact(&mut buf[..n])?;
            hash.update(&buf[..n]);
            out.write_all(&buf[..n])?;
            left -= n as u64;
        }
        if decoder.read(&mut [0])? != 0
            || !decoder.into_inner().is_empty()
            || <[u8; 32]>::from(hash.finalize()) != sha256
        {
            return Err(PocketError::Conflict);
        }
        Ok(())
    }
}

fn digest(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

fn read_state(
    node: &mut Node,
    mut copy: Option<&mut Vec<u8>>,
    control: Option<RunControl<'_>>,
) -> Result<FileState> {
    if node.is_dir() {
        return Err(PocketError::Sandbox("regular file required"));
    }
    let Some(file) = node.leaf.as_mut() else {
        return Ok(FileState::Missing);
    };
    let (identity, metadata) = sandbox::info(file)?;
    let len = file.metadata()?.len();
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 16384];
    let mut n = 0;
    loop {
        if let Some(c) = control {
            c.remaining()?;
        }
        let read = file.read(&mut buf)?;
        if read == 0 {
            break;
        }
        n += read as u64;
        if n > len {
            return Err(PocketError::Conflict);
        }
        hasher.update(&buf[..read]);
        if let Some(out) = copy.as_mut() {
            if n > out.capacity() as u64 {
                return Err(PocketError::Conflict);
            }
            out.extend_from_slice(&buf[..read]);
        }
    }
    if n != len || sandbox::info(file)? != (identity, metadata) || metadata.links != 1 {
        return Err(PocketError::Conflict);
    }
    Ok(FileState::Present {
        identity,
        metadata,
        sha256: hasher.finalize().into(),
        len,
    })
}

pub(super) fn capture(
    ws: &Workspace,
    path: &Path,
    c: RunControl<'_>,
) -> Result<(Image, Vec<FileIdentity>)> {
    c.remaining()?;
    let mut node = ws.walk(path, true)?;
    let meta = node.leaf.as_ref().map(|f| f.metadata()).transpose()?;
    let len = meta.as_ref().map_or(0, |m| m.len() as usize);
    let permit = ws.memory.reserve(len)?;
    let mut data = Vec::with_capacity(len);
    let state = read_state(&mut node, Some(&mut data), Some(c))?;
    Ok((
        Image {
            state,
            compressed: None,
            data: meta.as_ref().map(|_| data),
            permissions: meta.map(|m| m.permissions()),
            _permit: permit,
        },
        node.ancestors(),
    ))
}

// flate2 1.2 has reset on DeflateEncoder, not on its gzip adapter. Keep a
// single compressor and frame independent RFC 1952 members around each reset.
struct Member(Vec<u8>);
impl Write for Member {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        if b.len() > self.0.capacity() - self.0.len() {
            return Err(io::ErrorKind::WriteZero.into());
        }
        self.0.extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
struct BatchGzip {
    encoder: DeflateEncoder<Member>,
    _scratch: MemoryPermit,
}
impl BatchGzip {
    fn bound(data: &[u8]) -> usize {
        data.len() + data.len() / 16 + 128
    }
    fn new(ws: &Workspace) -> Result<Self> {
        let scratch = ws.memory.reserve(GZIP_SCRATCH_BYTES)?;
        Ok(Self {
            encoder: DeflateEncoder::new(Member(Vec::new()), Compression::fast()),
            _scratch: scratch,
        })
    }
    fn encode(
        &mut self,
        ws: &Workspace,
        data: &[u8],
        c: RunControl<'_>,
    ) -> Result<(Vec<u8>, MemoryPermit)> {
        let bound = Self::bound(data).min(MAX_CHECKPOINT_BYTES);
        let _tmp = ws.memory.reserve(bound)?;
        let target = self.encoder.get_mut();
        target.0 = Vec::with_capacity(bound);
        target.write_all(&[31, 139, 8, 0, 0, 0, 0, 0, 4, 255])?;
        let mut crc = Crc::new();
        for chunk in data.chunks(32768) {
            c.remaining()?;
            crc.update(chunk);
            self.encoder
                .write_all(chunk)
                .map_err(|_| PocketError::Limit("checkpoint"))?;
        }
        let mut member = self
            .encoder
            .reset(Member(Vec::new()))
            .map_err(|_| PocketError::Limit("checkpoint"))?;
        member.write_all(&crc.sum().to_le_bytes())?;
        member.write_all(&crc.amount().to_le_bytes())?;
        let permit = ws.memory.reserve(member.0.len())?;
        Ok((member.0.into_boxed_slice().into_vec(), permit))
    }
}

impl Saved {
    fn verified_image(&self, ws: &Workspace, c: RunControl<'_>) -> Result<Image> {
        let mut image = Image {
            state: self.before,
            data: None,
            compressed: None,
            permissions: self.permissions.clone(),
            _permit: ws.memory.reserve(0)?,
        };
        if matches!(self.before, FileState::Present { .. }) {
            image.compressed = Some(self.gzip.clone());
            image.inflate(io::sink(), Some(c))?;
        }
        Ok(image)
    }
}

struct Change {
    path: PathBuf,
    parents: Vec<FileIdentity>,
    old: Image,
    new: Image,
    // The actual fingerprint observed after our publication, never guessed.
    published: Option<FileState>,
}
impl Change {
    fn prepare_dirs(&mut self, ws: &Workspace, entry: &mut Entry, c: RunControl<'_>) -> Result<()> {
        let parent = self.path.parent().ok_or(PocketError::Conflict)?;
        let mut current = PathBuf::new();
        for (i, part) in parent.iter().enumerate() {
            c.remaining()?;
            current.push(part);
            if i + 1 < self.parents.len() {
                continue;
            }
            let node = ws.walk(&current, true)?;
            if node.missing == 1 && node.ancestors() == self.parents {
                let outcome = node.mkdir(&ws.policy)?;
                entry.unverified_dir = Some(current.clone());
                if outcome != PublicationOutcome::Committed {
                    return Err(PocketError::Conflict);
                }
                let new = ws.walk(&current, true)?;
                if !new.is_dir() || !new.ancestors().starts_with(&self.parents) {
                    return Err(PocketError::Conflict);
                }
                entry
                    .dirs
                    .push((entry.unverified_dir.take().unwrap(), new.parent_id()));
            }
            let node = ws.walk(&current, true)?;
            if !node.is_dir()
                || !entry
                    .dirs
                    .iter()
                    .any(|(name, id)| same(name, &current) && *id == node.parent_id())
            {
                return Err(PocketError::Conflict);
            }
            self.parents.push(node.parent_id());
        }
        Ok(())
    }
}

fn metadata_size(changes: &[Change], reverse: bool) -> (usize, usize) {
    let mut bytes = size_of::<Entry>() * 3;
    let mut dirs = 0;
    for change in changes {
        let depth = change.path.iter().count();
        // Newly created directories already exist when capturing the undo backup.
        let missing = if reverse {
            0
        } else {
            depth.saturating_sub(change.parents.len())
        };
        dirs += missing;
        // Include spare path storage for recovery and directory names.
        let path_bytes = change.path.as_os_str().len() * 2 + size_of::<(PathBuf, FileIdentity)>();
        bytes += size_of::<Saved>()
            + size_of::<MemoryPermit>()
            + size_of::<Vec<u8>>()
            + 2 * size_of::<usize>()
            + depth * size_of::<FileIdentity>()
            + (missing + 2) * path_bytes;
    }
    (bytes, dirs)
}

// Compute eviction before publication, but keep all history until it succeeds.
fn apply_evictions(
    ws: &Workspace,
    ring: &Ring,
    work: &[Change],
    entry: &Entry,
    c: RunControl<'_>,
) -> Result<usize> {
    let mut needed = entry.bytes() + metadata_size(work, true).0;
    let mut used = ring.used();
    let postimages = || work.iter().filter_map(|ch| ch.new.bytes());
    let count = usize::from(ring.entries.len() == MAX_CHECKPOINTS);
    if used + needed + postimages().map(BatchGzip::bound).sum::<usize>() <= MAX_CHECKPOINT_BYTES {
        return Ok(count);
    }

    // Near the limit, use the same member encoding and sharing as undo.
    // A shared member costs bytes again if its last owner is evicted.
    let mut shared = [0; MAX_CHECKPOINTS];
    let mut gzip = None;
    for data in postimages() {
        if gzip.is_none() {
            gzip = Some(BatchGzip::new(ws)?);
        }
        let (member, _permit) = gzip.as_mut().unwrap().encode(ws, data, c)?;
        needed += member.len();
        if let Some(i) = ring
            .entries
            .iter()
            .rposition(|e| e.files.iter().any(|f| *f.gzip == member))
        {
            shared[i] += member.len();
        }
    }
    if needed > MAX_CHECKPOINT_BYTES {
        return Err(PocketError::Limit("undo recovery capacity"));
    }
    let mut saved = shared.iter().sum::<usize>();
    for (i, old) in ring.entries.iter().enumerate() {
        if i >= count && used + needed - saved <= MAX_CHECKPOINT_BYTES {
            return Ok(i);
        }
        used -= old.bytes();
        saved -= shared[i];
    }
    Ok(ring.entries.len())
}

fn snapshot(ws: &Workspace, changes: &[Change], id: u64, c: RunControl<'_>) -> Result<Entry> {
    let (mut bytes, dirs) = metadata_size(changes, false);
    if bytes > MAX_CHECKPOINT_BYTES {
        return Err(PocketError::Limit("checkpoint metadata"));
    }
    let meta = ws.memory.reserve(bytes)?;
    let mut files = Vec::with_capacity(changes.len());
    let mut permits = Vec::with_capacity(changes.len());
    let mut gzip = None;
    for change in changes {
        let data = if let Some(raw) = change.old.bytes() {
            if gzip.is_none() {
                gzip = Some(BatchGzip::new(ws)?);
            }
            let (compressed, permit) = gzip.as_mut().unwrap().encode(ws, raw, c)?;
            bytes += permit.bytes();
            if bytes > MAX_CHECKPOINT_BYTES {
                return Err(PocketError::Limit("checkpoint size"));
            }
            permits.push(permit);
            compressed
        } else {
            Vec::new()
        };
        files.push(Saved {
            path: change.path.clone(),
            parents: Vec::with_capacity(change.path.iter().count()),
            before: change.old.state,
            permissions: change.old.permissions.clone(),
            gzip: Arc::new(data),
            after: FileState::Missing,
        });
    }
    drop(gzip);
    Ok(Entry {
        id,
        files,
        unverified_dir: None,
        dirs: Vec::with_capacity(dirs),
        metadata: meta,
        images: permits,
    })
}

fn check(
    ws: &Workspace,
    change: &Change,
    expect: FileState,
    control: Option<RunControl<'_>>,
) -> Result<Node> {
    if let Some(c) = control {
        c.remaining()?;
    }
    let mut node = ws.walk(&change.path, true)?;
    if node.ancestors() != change.parents || read_state(&mut node, None, control)? != expect {
        return Err(PocketError::Conflict);
    }
    Ok(node)
}

// Keep track of the moment a publication becomes visible. A sync failure
// or failed post-check cannot be mistaken for an unchanged current file.
fn publish(
    ws: &Workspace,
    change: &Change,
    expect: FileState,
    want: &Image,
    control: Option<RunControl<'_>>,
    visible: &mut bool,
) -> Result<FileState> {
    let mut node = check(ws, change, expect, control)?;
    let expected = if want.compressed.is_some() {
        match want.state {
            FileState::Present { sha256, len, .. } => Some((sha256, len)),
            _ => return Err(PocketError::Conflict),
        }
    } else {
        want.bytes().map(|data| (digest(data), data.len() as u64))
    };
    let status = if expected.is_some() {
        // MoveFileExW on some volumes cannot replace an open destination.
        // Keep every ancestor pinned and re-open the leaf on each attempt.
        node.leaf.take();
        atomic_write_file_pinned(
            &ws.policy,
            &node.path,
            Some(node.parent_id()),
            if expect == FileState::Missing {
                PublishMode::CreateNew
            } else {
                PublishMode::Replace
            },
            || check(ws, change, expect, control).map(drop),
            |out| {
                if let Some(data) = want.bytes() {
                    for chunk in data.chunks(32768) {
                        if let Some(c) = control {
                            c.remaining()?;
                        }
                        out.write_all(chunk)?;
                    }
                } else {
                    want.inflate(&mut *out, control)?;
                }
                if let Some(p) = &want.permissions {
                    out.set_permissions(p.clone())?
                }
                Ok(())
            },
        )?
    } else if expect != FileState::Missing {
        node.remove(false, &ws.policy)?
    } else {
        return Ok(FileState::Missing);
    };
    *visible = status != PublicationOutcome::Unchanged;
    if status != PublicationOutcome::Committed {
        return Err(PocketError::Conflict);
    }
    let mut after = ws.walk(&change.path, true)?;
    if after.ancestors() != change.parents {
        return Err(PocketError::Conflict);
    }
    let state = read_state(&mut after, None, None)?;
    match (state, expected) {
        (FileState::Missing, None) => Ok(state),
        (FileState::Present { sha256, len, .. }, Some(pair)) if (sha256, len) == pair => Ok(state),
        _ => Err(PocketError::Conflict),
    }
}

fn remove_dir(ws: &Workspace, path: &Path, id: FileIdentity) -> Result<bool> {
    let node = ws.walk(path, true)?;
    if !node.is_dir() || node.parent_id() != id {
        return Err(PocketError::Conflict);
    }
    // Drop the enumeration handle before trying to remove a Windows directory.
    if node.entries()?.next().transpose()?.is_some() {
        return Ok(false);
    }
    if node.remove(true, &ws.policy)? != PublicationOutcome::Committed {
        return Err(PocketError::Conflict);
    }
    Ok(true)
}

// If cleanup of a later directory fails, compensate already removed parents
// before restoring files. Only recreate names we removed ourselves, under
// the exact expected parent. Rebase directory identities in retained history.
fn restore_dir(
    ws: &Workspace,
    ring: &mut Ring,
    work: &mut [Change],
    backup: &mut Entry,
    path: &Path,
    old: FileIdentity,
) -> Result<()> {
    let depth = path.iter().count();
    let owner = work
        .iter()
        .find(|ch| ch.parents.get(depth) == Some(&old))
        .ok_or(PocketError::Conflict)?;
    let missing = ws.walk(path, true)?;
    if missing.missing != 1
        || missing.ancestors() != owner.parents[..depth]
        || missing.mkdir(&ws.policy)? != PublicationOutcome::Committed
    {
        return Err(PocketError::Conflict);
    }
    let dir = ws.walk(path, true)?;
    if !dir.is_dir() || !dir.ancestors().starts_with(&owner.parents[..depth]) {
        return Err(PocketError::Conflict);
    }
    let new = dir.parent_id();
    let rebase = |parents: &mut [FileIdentity]| {
        if parents.get(depth) == Some(&old) {
            parents[depth] = new;
        }
    };
    for item in work {
        rebase(&mut item.parents)
    }
    for entry in ring.entries.iter_mut().chain(std::iter::once(backup)) {
        for saved in &mut entry.files {
            rebase(&mut saved.parents)
        }
        for (_, id) in &mut entry.dirs {
            if *id == old {
                *id = new
            }
        }
    }
    Ok(())
}

fn transact(
    ws: &Workspace,
    ring: &mut Ring,
    work: &mut [Change],
    mut entry: Entry,
    cleanup: &[(PathBuf, FileIdentity)],
    c: RunControl<'_>,
) -> Result<Entry> {
    let mut unresolved = Vec::new();
    let mut removed = Vec::with_capacity(cleanup.len());
    let result = (|| {
        for (i, item) in work.iter_mut().enumerate() {
            c.remaining()?;
            if let Err(e) = item.prepare_dirs(ws, &mut entry, c) {
                if !matches!(ws.policy.state(), PersistenceState::Writable(_)) {
                    unresolved.push(item.path.clone())
                }
                return Err(e);
            }
            entry.files[i].parents.extend_from_slice(&item.parents);
            let mut visible = false;
            match publish(ws, item, item.old.state, &item.new, Some(c), &mut visible) {
                Ok(state) => {
                    item.published = Some(state);
                    entry.files[i].after = state;
                }
                Err(e) => {
                    if visible {
                        unresolved.push(item.path.clone())
                    }
                    return Err(e);
                }
            }
        }
        for (path, id) in cleanup {
            c.remaining()?;
            if remove_dir(ws, path, *id)? {
                removed.push((path, *id));
            }
        }
        c.remaining()?;
        Ok(())
    })();
    if let Err(error) = result {
        compensate(ws, ring, work, entry, removed, unresolved)?;
        return Err(error);
    }
    Ok(entry)
}

fn compensate(
    ws: &Workspace,
    ring: &mut Ring,
    work: &mut [Change],
    mut entry: Entry,
    removed: Vec<(&PathBuf, FileIdentity)>,
    mut unresolved: Vec<PathBuf>,
) -> Result<()> {
    // Ignore cancellation only for compensation. Never overwrite drift
    // observed since our post-check.
    for (path, id) in removed.into_iter().rev() {
        if restore_dir(ws, ring, work, &mut entry, path, id).is_err() {
            unresolved.push(path.clone())
        }
    }
    for item in work.iter().rev() {
        if let Some(after) = item.published {
            match publish(ws, item, after, &item.old, None, &mut false) {
                Ok(now) => ring.rebase(&item.path, item.old.state, now),
                Err(_) => unresolved.push(item.path.clone()),
            }
        }
    }
    if let Some(path) = &entry.unverified_dir {
        // Without a confirmed identity it is unsafe to remove this path.
        unresolved.push(path.clone());
    }
    for (path, id) in entry.dirs.iter().rev() {
        if remove_dir(ws, path, *id).is_err() {
            unresolved.push(path.clone())
        }
    }
    if !unresolved.is_empty() {
        // Recovery has its own slot. Only byte pressure can evict history.
        if entry.id != 0 {
            while ring.used() + entry.bytes() > MAX_CHECKPOINT_BYTES {
                ring.evict(1);
            }
        }
        ring.recovery = Some(entry);
        ring.degraded = unresolved;
    }
    if !ring.degraded.is_empty() || work.iter().any(|w| w.published.is_some()) {
        ws.advance()?;
    }
    Ok(())
}

impl Store {
    fn ring(&self) -> Result<MutexGuard<'_, Ring>> {
        self.ws.ring.lock().map_err(|_| PocketError::ReadOnly)
    }
}

impl CheckpointStore for Store {
    fn stats(&self) -> CheckpointStats {
        let ring = self.ws.ring.lock().unwrap_or_else(|e| e.into_inner());
        CheckpointStats {
            count: ring.entries.len(),
            max_count: MAX_CHECKPOINTS,
            used_bytes: ring.used(),
            max_bytes: MAX_CHECKPOINT_BYTES,
            degraded_paths: ring.degraded.clone(),
        }
    }
    fn apply(&self, changes: &[FileMutation<'_>], c: RunControl<'_>) -> Result<CheckpointId> {
        if changes.is_empty() || changes.len() > 64 {
            return Err(PocketError::Limit("patch paths"));
        }
        let ws = &self.ws;
        let _lock = ws.writer(c)?;
        if let Some((generation, _)) = &self.approval {
            ws.verify(*generation)?
        }
        let mut ring = self.ring()?;
        let _plan = ws
            .memory
            .reserve(changes.len() * size_of::<Change>() + 4096)?;
        let mut work = Vec::new();
        let mut keys = HashSet::new();
        let mut ids = HashSet::new();
        for (i, ch) in changes.iter().enumerate() {
            let path = sandbox::relative(
                ch.path
                    .to_str()
                    .ok_or(PocketError::Sandbox("non-UTF8 path"))?,
                false,
            )?;
            if !keys.insert(sandbox::key(&path)?) {
                return Err(PocketError::Conflict);
            }
            let (old, parents) = capture(ws, &path, c)?;
            if old.state != ch.expected
                || self
                    .approval
                    .as_ref()
                    .is_some_and(|(_, a)| a.get(i) != Some(&parents))
            {
                return Err(PocketError::Conflict);
            }
            if let FileState::Present { identity, .. } = old.state {
                if !ids.insert(identity) {
                    return Err(PocketError::Conflict);
                }
            }
            if old.bytes() == ch.replacement {
                continue;
            }
            let permit = ws.memory.reserve(ch.replacement.map_or(0, <[u8]>::len))?;
            let new = Image {
                state: old.state,
                compressed: None,
                data: ch.replacement.map(<[u8]>::to_vec),
                permissions: old.permissions.clone(),
                _permit: permit,
            };
            work.push(Change {
                path,
                parents,
                old,
                new,
                published: None,
            });
        }
        for k in &keys {
            if Path::new(k)
                .ancestors()
                .skip(1)
                .any(|p| keys.contains(p.to_str().unwrap_or_default()))
            {
                return Err(PocketError::Conflict);
            }
        }
        if work.is_empty() {
            return Ok(ring.next_id);
        }
        let id = ring
            .next_id
            .checked_add(1)
            .ok_or(PocketError::Limit("checkpoint ID"))?;
        let entry = snapshot(ws, &work, id, c)?;
        let evict = apply_evictions(ws, &ring, &work, &entry, c)?;
        let entry = transact(ws, &mut ring, &mut work, entry, &[], c)?;
        ring.evict(evict);
        ring.entries.reserve_exact(1);
        ring.entries.push_back(entry);
        ring.next_id = id;
        ws.advance()?;
        Ok(id)
    }
    fn preview_undo(&self, count: NonZeroUsize) -> Result<UndoPreview> {
        self.ring()?.preview(count.get(), self.ws.generation())
    }
    fn undo(&self, preview: &UndoPreview, c: RunControl<'_>) -> Result<Vec<CheckpointId>> {
        let ws = &self.ws;
        let _lock = ws.writer(c)?;
        let mut ring = self.ring()?;
        let n = preview.ids.len();
        if ring.preview(n, ws.generation())? != *preview {
            return Err(PocketError::Conflict);
        }
        let _plan = ws
            .memory
            .reserve(preview.paths.len() * (size_of::<Change>() + 256))?;
        let mut targets: BTreeMap<String, (FileState, &Saved)> = BTreeMap::new();
        let mut dirs = Vec::new();
        // Walk newest first. Each simulated state must equal the preceding
        // generation's postimage, including its original identity.
        for e in ring.entries.iter().rev().take(n) {
            for (path, id) in &e.dirs {
                c.remaining()?;
                let node = ws.walk(path, true)?;
                if !node.is_dir() || node.parent_id() != *id {
                    return Err(PocketError::Conflict);
                }
                dirs.push((path.clone(), *id));
            }
            for s in e.files.iter().rev() {
                c.remaining()?;
                let key = if cfg!(windows) {
                    sandbox::key(&s.path)?
                } else {
                    s.path.to_string_lossy().into_owned()
                };
                if let Some((_, newer)) = targets.get_mut(&key) {
                    if newer.parents != s.parents || newer.before != s.after {
                        return Err(PocketError::Conflict);
                    }
                    *newer = s;
                } else {
                    targets.insert(key, (s.after, s));
                }
            }
        }
        let _decoder = ws.memory.reserve(64 * 1024)?;
        let mut work = Vec::with_capacity(targets.len());
        for (expected, target) in targets.into_values() {
            let (old, parents) = capture(ws, &target.path, c)?;
            if expected != old.state || target.parents != parents {
                return Err(PocketError::Conflict);
            }
            let new = target.verified_image(ws, c)?;
            work.push(Change {
                path: target.path.clone(),
                parents,
                old,
                new,
                published: None,
            });
        }
        let mut backup = snapshot(ws, &work, 0, c)?;
        if ring.used() + backup.bytes() > MAX_CHECKPOINT_BYTES {
            // Identical members already owned by the frozen ring need only
            // one permit. No entry is removed on the compensation path.
            let mut images = std::mem::take(&mut backup.images).into_iter();
            for file in &mut backup.files {
                if file.gzip.is_empty() {
                    continue;
                }
                let permit = images.next().ok_or(PocketError::Conflict)?;
                if let Some(existing) = ring
                    .entries
                    .iter()
                    .flat_map(|e| &e.files)
                    .find(|s| s.gzip == file.gzip)
                {
                    file.gzip = existing.gzip.clone();
                } else {
                    backup.images.push(permit);
                }
            }
        }
        if ring.recovery.is_some() || ring.used() + backup.bytes() > MAX_CHECKPOINT_BYTES {
            return Err(PocketError::Limit("undo recovery capacity"));
        }
        dirs.sort_by_key(|(p, _)| std::cmp::Reverse(p.iter().count()));
        transact(ws, &mut ring, &mut work, backup, &dirs, c)?;
        let keep = ring.entries.len() - n;
        ring.entries.truncate(keep);
        ring.entries.shrink_to_fit();
        for ch in work {
            if let Some(now) = ch.published {
                ring.rebase(&ch.path, ch.new.state, now)
            }
        }
        ws.advance()?;
        Ok(preview.ids.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tools::{apply_patch, tests::Fixture};
    use serde_json::json;
    use std::fs;

    const MULTI:&str="*** Begin Patch\n*** Update File: a.txt\n@@ head\n-before\n+after\n@@\n-tail\n+changed\n*** End of File\n*** Add File: nested/sub/new.txt\n+hello\n+world\n*** Add File: nested/sub/other\n+\n*** Delete File: gone\n*** End Patch\n";
    const REPLACE:&str="*** Update File: a.txt\n<<<<<<< SEARCH\nafter\n=======\nnew\n>>>>>>> REPLACE\n<<<<<<< SEARCH\nchanged\n=======\nlast\n>>>>>>> REPLACE\n";
    const INITIAL: &str = "\u{feff}head\r\nbefore\r\nuntouched\r\ntail";

    #[test]
    fn multi_file_patch_replacement_and_batched_undo() {
        let f = Fixture::new();
        fs::write(f.path("a.txt"), INITIAL).unwrap();
        fs::write(f.path("gone"), [0, 255, 13, 1]).unwrap();
        f.patch(MULTI).unwrap();
        assert_eq!(
            fs::read_to_string(f.path("a.txt")).unwrap(),
            "\u{feff}head\r\nafter\r\nuntouched\r\nchanged"
        );
        assert_eq!(
            fs::read(f.path("nested/sub/new.txt")).unwrap(),
            b"hello\nworld\n"
        );
        assert!(!f.path("gone").exists());
        let old = f.preview(1);
        f.patch(REPLACE).unwrap();
        assert_eq!(
            fs::read_to_string(f.path("a.txt")).unwrap(),
            "\u{feff}head\r\nnew\r\nuntouched\r\nlast"
        );
        assert!(f.store.undo(&old, f.control()).is_err());
        let stats = f.store.stats();
        assert_eq!(stats.count, 2);
        assert_eq!(f.ws.memory.used(), stats.used_bytes);
        assert_eq!(f.undo(2).unwrap(), [2, 1]);
        assert_eq!(fs::read_to_string(f.path("a.txt")).unwrap(), INITIAL);
        assert_eq!(fs::read(f.path("gone")).unwrap(), [0, 255, 13, 1]);
        assert!(!f.path("nested").exists());
        assert_eq!(f.ws.memory.used(), 0);
    }

    #[test]
    fn repeated_restores_rebase_only_verified_images() {
        let f = Fixture::new();
        fs::write(f.path("a.txt"), INITIAL).unwrap();
        fs::write(f.path("gone"), b"").unwrap();
        f.patch(MULTI).unwrap();
        f.patch(REPLACE).unwrap();
        f.undo(1).unwrap();
        fs::write(f.path("nested/sub/mine"), "keep").unwrap();
        f.undo(1).unwrap();
        assert_eq!(fs::read_to_string(f.path("a.txt")).unwrap(), INITIAL);
        assert_eq!(fs::read(f.path("nested/sub/mine")).unwrap(), b"keep");
        assert_eq!(fs::metadata(f.path("gone")).unwrap().len(), 0);
    }

    #[test]
    fn stale_prepared_patch_and_postimage_drift_do_not_overwrite() {
        let f = Fixture::new();
        fs::write(f.path("a.txt"), INITIAL).unwrap();
        fs::write(f.path("gone"), "gone").unwrap();
        let plan = f
            .plan(&*apply_patch::tool(&f.ws), json!({"patch":MULTI}))
            .unwrap();
        fs::write(f.path("gone"), "mine").unwrap();
        assert!(plan.execute(&f.ctx()).is_err());
        assert!(!f.path("nested").exists());
        f.patch(MULTI).unwrap();
        f.patch(REPLACE).unwrap();
        fs::write(f.path("nested/sub/other"), "external").unwrap();
        let current = fs::read(f.path("a.txt")).unwrap();
        assert!(f.undo(2).is_err());
        assert_eq!(fs::read(f.path("a.txt")).unwrap(), current);
        assert_eq!(f.store.stats().count, 2);
        assert!(!f.path("gone").exists());
    }

    #[test]
    fn malformed_ambiguous_overlapping_and_mixed_patches_are_rejected() {
        let f = Fixture::new();
        fs::write(f.path("a"), "repeat\nrepeat\nlast\n").unwrap();
        for body in [
            "*** Update File: a\n@@\n-repeat\n+x",
            "*** Update File: a\n@@\n- last\n+x",
            "*** Update File: a\n*** Move to: b\n@@\n-last\n+x",
            "*** Update File: a\n@@\n+only",
            "*** Delete File: a\n+unexpected",
            "*** Add File: b\n+x\n*** Add File: B\n+y",
            "*** Add File: b\n+x\n*** Delete File: missing",
            "*** Add File: b\n+x\n*** Add File: b/c\n+y",
        ] {
            assert!(
                f.patch(&format!("*** Begin Patch\n{body}\n*** End Patch"))
                    .is_err(),
                "{body}"
            );
        }
        assert!(f.patch("*** Update File: a\n<<<<<<< SEARCH\nlast\n=======\n1\n>>>>>>> REPLACE\n<<<<<<< SEARCH\nlast\n=======\n2\n>>>>>>> REPLACE").is_err());
        assert!(!f.path("b").exists());
        assert_eq!(f.store.stats().count, 0);
    }

    #[test]
    fn conflict_during_compensation_retains_recovery_and_suspends_writes() {
        let f = Fixture::new();
        let path = PathBuf::from("a");
        fs::write(f.path("a"), "before").unwrap();
        let (old, parents) = capture(&f.ws, &path, f.control()).unwrap();
        fs::write(f.path("a"), "published").unwrap();
        let (new, _) = capture(&f.ws, &path, f.control()).unwrap();
        let mut work = [Change {
            path: path.clone(),
            parents,
            old,
            published: Some(new.state),
            new,
        }];
        let entry = snapshot(&f.ws, &work, 1, f.control()).unwrap();
        // A subsequent external write is neither the old nor our published image.
        fs::write(f.path("a"), "external").unwrap();
        let mut ring = f.ws.ring.lock().unwrap();
        compensate(&f.ws, &mut ring, &mut work, entry, vec![], vec![]).unwrap();
        let recovery = &ring.recovery.as_ref().unwrap().files[0];
        let mut bytes = Vec::new();
        recovery
            .verified_image(&f.ws, f.control())
            .unwrap()
            .inflate(&mut bytes, None)
            .unwrap();
        assert_eq!(bytes, b"before");
        drop(ring);
        assert_eq!(f.store.stats().degraded_paths, [path]);
        assert_eq!(fs::read(f.path("a")).unwrap(), b"external");
        assert!(matches!(
            f.patch("*** Begin Patch\n*** Add File: b\n+x\n*** End Patch"),
            Err(PocketError::ReadOnly)
        ));
        assert!(!f.path("b").exists());
    }

    #[test]
    fn failed_undo_compensation_keeps_all_64_transactions() {
        failed_compensation(0);
    }

    #[test]
    fn failed_apply_compensation_keeps_all_64_transactions() {
        failed_compensation(65);
    }

    fn failed_compensation(recovery_id: u64) {
        let f = Fixture::new();
        let path = PathBuf::from("a");
        fs::write(f.path("a"), "old").unwrap();
        let (old, parents) = capture(&f.ws, &path, f.control()).unwrap();
        fs::write(f.path("a"), "published").unwrap();
        let (new, _) = capture(&f.ws, &path, f.control()).unwrap();
        let mut work = [Change {
            path,
            parents,
            old,
            published: Some(new.state),
            new,
        }];
        let mut ring = f.ws.ring.lock().unwrap();
        for id in 1..=MAX_CHECKPOINTS {
            ring.entries
                .push_back(snapshot(&f.ws, &work, id as u64, f.control()).unwrap());
        }
        let recovery = snapshot(&f.ws, &work, recovery_id, f.control()).unwrap();
        fs::write(f.path("a"), "drift").unwrap();
        compensate(&f.ws, &mut ring, &mut work, recovery, vec![], vec![]).unwrap();
        assert!(ring.recovery.is_some());
        assert_eq!(ring.entries.len(), MAX_CHECKPOINTS);
        assert_eq!(ring.entries.front().unwrap().id, 1);
        assert!(ring.used() <= MAX_CHECKPOINT_BYTES);
    }

    #[test]
    fn edit_too_large_to_reverse_is_rejected_before_publication() {
        let f = Fixture::new();
        let path = Path::new("binary");
        let mut before = vec![0; MAX_CHECKPOINT_BYTES / 2];
        let mut after = before.clone();
        getrandom::fill(&mut before).unwrap();
        getrandom::fill(&mut after).unwrap();
        fs::write(f.path("binary"), &before).unwrap();
        let expected = capture(&f.ws, path, f.control()).unwrap().0.state;
        let change = FileMutation {
            path,
            expected,
            replacement: Some(&after),
        };
        assert!(matches!(
            f.store.apply(&[change], f.control()),
            Err(PocketError::Limit("undo recovery capacity"))
        ));
        assert_eq!(fs::read(f.path("binary")).unwrap(), before);
        assert_eq!(f.store.stats().count, 0);
        assert_eq!(f.ws.memory.used(), 0);
    }

    #[test]
    fn ring_evicts_whole_entries_and_releases_scratch() {
        let f = Fixture::new();
        for n in 0..65 {
            f.patch(&format!(
                "*** Begin Patch\n*** Add File: item{n}\n+{n}\n*** End Patch"
            ))
            .unwrap();
        }
        let stats = f.store.stats();
        assert_eq!(stats.count, 64);
        assert!(stats.used_bytes <= MAX_CHECKPOINT_BYTES);
        assert_eq!(stats.used_bytes, f.ws.memory.used());
        assert_eq!(f.preview(64).ids.last(), Some(&2));
        assert!(f
            .store
            .preview_undo(NonZeroUsize::new(65).unwrap())
            .is_err());
    }

    #[test]
    fn add_empty_and_update_empty_need_no_synthetic_context() {
        let f = Fixture::new();
        let held = f.ws.memory.reserve(MAX_LIVE_BYTES - 300 * 1024).unwrap();
        f.patch("*** Begin Patch\n*** Add File: empty\n*** End Patch")
            .unwrap();
        assert_eq!(fs::read(f.path("empty")).unwrap(), b"");
        drop(held);
        f.patch("*** Begin Patch\n*** Update File: empty\n@@\n+first\n*** End Patch")
            .unwrap();
        assert_eq!(fs::read(f.path("empty")).unwrap(), b"first\n");
        f.undo(1).unwrap();
        assert_eq!(fs::read(f.path("empty")).unwrap(), b"");
    }

    #[test]
    fn gzip_integrity_and_memory_preflight_precede_writes() {
        let f = Fixture::new();
        let reserve = f.ws.memory.reserve(MAX_LIVE_BYTES - 128 * 1024).unwrap();
        fs::write(f.path("a"), "old").unwrap();
        // Replacing an existing file still requires gzip scratch.
        assert!(f
            .patch("*** Begin Patch\n*** Update File: a\n@@\n-old\n+new\n*** End Patch")
            .is_err());
        assert_eq!(fs::read(f.path("a")).unwrap(), b"old");
        drop(reserve);
        f.patch("*** Begin Patch\n*** Delete File: a\n*** End Patch")
            .unwrap();
        let mut ring = f.ws.ring.lock().unwrap();
        let data = &mut ring.entries[0].files[0].gzip;
        assert_eq!(&data[..3], &[31, 139, 8]);
        *Arc::make_mut(data).last_mut().unwrap() ^= 1;
        drop(ring);
        assert!(f.undo(1).is_err());
        assert!(!f.path("a").exists());
        assert_eq!(f.store.stats().count, 1);
    }

    #[cfg(windows)]
    #[test]
    fn failed_undo_restores_prefix_and_can_be_retried() {
        use std::os::windows::fs::OpenOptionsExt;
        let f = Fixture::new();
        f.patch("*** Begin Patch\n*** Add File: a\n+one\n*** Add File: b\n+two\n*** End Patch")
            .unwrap();
        let lock = fs::File::options()
            .read(true)
            .share_mode(1)
            .open(f.path("b"))
            .unwrap();
        let before = f.preview(1);
        assert!(f.store.undo(&before, f.control()).is_err());
        assert_eq!(fs::read(f.path("a")).unwrap(), b"one\n");
        assert_eq!(fs::read(f.path("b")).unwrap(), b"two\n");
        assert!(f.store.stats().degraded_paths.is_empty());
        assert_eq!(f.store.stats().count, 1);
        drop(lock);
        assert!(f.store.undo(&before, f.control()).is_err());
        assert_eq!(f.undo(1).unwrap(), [1]);
        assert!(!f.path("a").exists() && !f.path("b").exists());
    }

    #[cfg(windows)]
    #[test]
    fn blocked_parent_cleanup_recreates_only_removed_subdirectories() {
        use std::os::windows::fs::OpenOptionsExt;
        let f = Fixture::new();
        f.patch("*** Begin Patch\n*** Add File: trees/sub/a\n+first\n*** End Patch")
            .unwrap();
        let lock = fs::File::options()
            .read(true)
            .share_mode(3)
            .custom_flags(0x02000000)
            .open(f.path("trees"))
            .unwrap();
        assert!(f.undo(1).is_err());
        assert!(f.store.stats().degraded_paths.is_empty());
        assert_eq!(fs::read(f.path("trees/sub/a")).unwrap(), b"first\n");
        drop(lock);
        f.undo(1).unwrap();
        assert!(!f.path("trees").exists());
    }

    #[cfg(windows)]
    #[test]
    fn late_sharing_violation_compensates_the_published_prefix() {
        use std::os::windows::fs::OpenOptionsExt;
        let f = Fixture::new();
        fs::write(f.path("a.txt"), INITIAL).unwrap();
        fs::write(f.path("gone"), "locked").unwrap();
        let _lock = fs::File::options()
            .read(true)
            .share_mode(1)
            .open(f.path("gone"))
            .unwrap();
        assert!(f.patch(MULTI).is_err());
        assert_eq!(fs::read_to_string(f.path("a.txt")).unwrap(), INITIAL);
        assert!(!f.path("nested").exists());
        assert_eq!(f.store.stats().count, 0);
        assert!(f.store.stats().degraded_paths.is_empty());
    }
}
