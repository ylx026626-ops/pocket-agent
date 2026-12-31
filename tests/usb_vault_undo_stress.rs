//! Exercise the public persistence and rollback boundaries with disposable, offline fixtures.
use flate2::{bufread::GzDecoder, write::GzEncoder, Compression};
use pocket_agent::{config, session, tools, types::*, vault::Vault};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, VecDeque};
use std::io::{Read, Write};
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{atomic::AtomicBool, Arc};
use std::time::{Duration, Instant, SystemTime};
use std::{env, fs};
use zeroize::Zeroizing;

struct Temp(PathBuf);

impl Temp {
    fn new() -> Self {
        let path =
            std::env::temp_dir().join(format!("pocket-t4-{:016x}", getrandom::u64().unwrap()));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}

impl Drop for Temp {
    fn drop(&mut self) {
        // Only an exclusively created fixture can own this path.
        fs::remove_dir_all(&self.0).unwrap();
    }
}

fn runtime(root: &Path, storage: StorageMode, portable: bool) -> RuntimeContext {
    let exe_dir = root.join("usb");
    let workspace = root.join("work");
    fs::create_dir(&exe_dir).unwrap();
    fs::create_dir(&workspace).unwrap();
    RuntimeContext::new(RuntimePaths {
        data_dir: exe_dir.join(".pocket"),
        exe_dir,
        workspace,
        portable,
        storage,
    })
}

// Include the root itself. A transient create/remove can change its mtime even
// when a comparison of surviving filenames alone would see nothing.
fn tree<T>(root: &Path, inspect: impl Fn(&Path, &fs::Metadata) -> T) -> BTreeMap<PathBuf, T> {
    let mut pending = vec![root.to_owned()];
    let mut entries = BTreeMap::new();
    while let Some(path) = pending.pop() {
        let meta = fs::symlink_metadata(&path).unwrap();
        assert!(meta.is_file() || meta.is_dir(), "unexpected node {path:?}");
        if meta.is_dir() {
            pending.extend(fs::read_dir(&path).unwrap().map(|e| e.unwrap().path()));
        }
        entries.insert(
            path.strip_prefix(root).unwrap().to_owned(),
            inspect(&path, &meta),
        );
    }
    entries
}

#[derive(Debug, PartialEq, Eq)]
struct Stamp {
    len: u64,
    modified: SystemTime,
    // Directories, including empty ones, have no digest.
    sha256: Option<[u8; 32]>,
}

fn snapshot(root: &Path) -> BTreeMap<PathBuf, Stamp> {
    tree(root, |path, meta| Stamp {
        len: meta.len(),
        modified: meta.modified().unwrap(),
        sha256: meta
            .is_file()
            .then(|| Sha256::digest(fs::read(path).unwrap()).into()),
    })
}

fn secret(s: &str) -> Zeroizing<String> {
    Zeroizing::new(s.to_owned())
}

const BUILTINS: [(&str, ProviderKind, &str); 3] = [
    (
        "openai",
        ProviderKind::OpenAiResponses,
        "https://api.openai.com",
    ),
    (
        "gemini",
        ProviderKind::Gemini,
        "https://generativelanguage.googleapis.com",
    ),
    (
        "anthropic",
        ProviderKind::Anthropic,
        "https://api.anthropic.com",
    ),
];

fn provider(kind: ProviderKind, url: &str) -> ProviderConfig {
    ProviderConfig {
        kind,
        base_url: Some(url.into()),
        model: "fixture".into(),
        trusted_origin: false,
        key_env: None,
        context_window: 4096,
        max_output_tokens: 256,
        effort: None,
        pricing: None,
    }
}

fn assert_profiles(vault: &Vault) {
    assert_eq!(
        vault.status().profiles,
        ["anthropic", "gemini", "openai", "relay"]
    );
    for (name, kind, origin) in BUILTINS {
        let cfg = provider(kind, origin);
        let route = CredentialBinding::for_route(name, &cfg, None);
        assert_eq!(
            &*vault.key(&route, &cfg, None).unwrap(),
            &format!("fixture-{name}")
        );
    }

    let cfg = provider(ProviderKind::OpenAiChat, "https://relay.example.com/v1");
    let relay = CredentialBinding::for_route("relay", &cfg, None);
    assert!(matches!(
        vault.key(&relay, &cfg, None),
        Err(PocketError::Denied)
    ));
    let mut different = relay.clone();
    different.base_url = "https://relay.example.com/v2".into();
    assert!(matches!(
        vault.key(&relay, &cfg, Some(&different)),
        Err(PocketError::Denied)
    ));
    assert_eq!(
        &*vault.key(&relay, &cfg, Some(&relay)).unwrap(),
        "fixture-relay"
    );
}

#[test]
fn vault_locked_merge_origin_binding_rotation_and_stale_writer() {
    let dir = Temp::new();
    let rt = runtime(&dir.0, StorageMode::UsbSafe, true);
    let primary = rt.paths.data_dir.join("secrets.enc");
    let backup = rt.paths.data_dir.join("secrets.enc.bak");
    let old = || secret("old fixture phrase");
    let new = || secret("new fixture phrase");
    let mut vault = Vault::open(&rt).unwrap();
    assert_eq!(vault.status(), VaultStatus::default());

    // The first profile creates v1. Every subsequent save must back up the
    // exact previous sealed frame, even if the profile map was locked.
    for (i, name) in ["openai", "gemini", "anthropic", "relay"]
        .into_iter()
        .enumerate()
    {
        let previous = (i > 0).then(|| fs::read(&primary).unwrap());
        if i == 3 {
            vault.lock();
            assert!(!vault.status().unlocked);
            assert!(vault.status().profiles.is_empty());
        }
        assert_eq!(
            vault
                .set(name, secret(&format!("fixture-{name}")), old())
                .unwrap(),
            PublicationOutcome::Committed
        );
        if let Some(previous) = previous {
            assert_eq!(fs::read(&backup).unwrap(), previous);
        } else {
            assert!(!backup.try_exists().unwrap());
            assert_eq!(
                &fs::read(&primary).unwrap()[..12],
                b"PKTVAULT\x01\x01\x01\0"
            );
            vault.unlock(old()).unwrap();
        }
    }
    assert!(!vault.status().unlocked);
    vault.unlock(old()).unwrap();
    assert_profiles(&vault);

    // A second writer publishes a real rotation while the first stays unlocked.
    let before = fs::read(&primary).unwrap();
    let mut writer = Vault::open(&rt).unwrap();
    assert_eq!(
        writer.rotate(old(), new()).unwrap(),
        PublicationOutcome::Committed
    );
    assert_eq!(fs::read(&backup).unwrap(), before);
    assert_ne!(fs::read(&primary).unwrap(), before);
    let rotated = snapshot(&rt.paths.data_dir);
    assert!(matches!(
        vault.set("openai", secret("stale"), old()),
        Err(PocketError::VaultChanged)
    ));
    assert!(vault.status().unlocked);
    assert!(matches!(
        writer.unlock(old()),
        Err(PocketError::WrongPassphrase)
    ));
    let mut fresh = Vault::open(&rt).unwrap();
    assert!(matches!(
        fresh.unlock(old()),
        Err(PocketError::VaultAuthentication)
    ));
    assert!(!fresh.status().unlocked);
    fresh.unlock(new()).unwrap();
    assert_profiles(&fresh);
    assert_eq!(snapshot(&rt.paths.data_dir), rotated);
}

#[test]
fn vault_corrupt_primary_requires_explicit_authenticated_recovery() {
    let dir = Temp::new();
    let rt = runtime(&dir.0, StorageMode::UsbSafe, true);
    let primary = rt.paths.data_dir.join("secrets.enc");
    let backup = rt.paths.data_dir.join("secrets.enc.bak");
    let pass = || secret("recovery fixture");
    let mut writer = Vault::open(&rt).unwrap();
    assert_eq!(
        writer.set("openai", secret("previous"), pass()).unwrap(),
        PublicationOutcome::Committed
    );
    let previous = fs::read(&primary).unwrap();
    assert_eq!(
        writer.set("gemini", secret("latest"), pass()).unwrap(),
        PublicationOutcome::Committed
    );
    let latest = fs::read(&primary).unwrap();
    assert_eq!(fs::read(&backup).unwrap(), previous);
    drop(writer);

    let mut header = latest.clone();
    header[32] ^= 1; // Nonce in the 48-byte authenticated header, still structurally valid.
    let mut tag = latest.clone();
    *tag.last_mut().unwrap() ^= 1;
    let truncated = latest[..latest.len() / 2].to_vec();
    for (damage, bytes, expected) in [
        ("header", header, "vault_authentication"),
        ("tag", tag, "vault_authentication"),
        ("truncation", truncated, "vault_format"),
    ] {
        fs::write(&primary, &bytes).unwrap();
        let damaged = snapshot(&rt.paths.data_dir);
        let mut reader = Vault::open(&rt).unwrap();
        assert_eq!(
            reader.unlock(pass()).unwrap_err().code(),
            expected,
            "{damage}"
        );
        assert_eq!(snapshot(&rt.paths.data_dir), damaged);
        assert_eq!(
            reader
                .set("openai", secret("replacement"), pass())
                .unwrap_err()
                .code(),
            expected,
            "{damage}"
        );
        assert!(reader.status().profiles.is_empty());
        assert!(!reader.status().unlocked);
        assert_eq!(snapshot(&rt.paths.data_dir), damaged);
        assert!(matches!(
            reader.recover_backup(secret("incorrect")),
            Err(PocketError::VaultAuthentication)
        ));
        assert_eq!(snapshot(&rt.paths.data_dir), damaged);
        assert_eq!(
            reader.recover_backup(pass()).unwrap(),
            PublicationOutcome::Committed
        );
        assert_eq!(fs::read(&primary).unwrap(), previous);
        assert_eq!(fs::read(&backup).unwrap(), previous);
        let mut restored = Vault::open(&rt).unwrap();
        restored.unlock(pass()).unwrap();
        assert_eq!(restored.status().profiles, ["openai"]);
        let cfg = provider(ProviderKind::OpenAiResponses, BUILTINS[0].2);
        let route = CredentialBinding::for_route("openai", &cfg, None);
        assert_eq!(&*restored.key(&route, &cfg, None).unwrap(), "previous");
    }
}

// Portable workspaces cannot be under the host's temp or profile directories.
// Re-run just this case in a child with empty host directories, without racing
// other libtest threads by mutating the process environment.
fn isolated_host(name: &str, test: impl FnOnce(&Path)) {
    const CHILD: &str = "POCKET_T4_ISOLATED_CASE";
    if env::var(CHILD).as_deref() == Ok(name) {
        let root = env::current_dir().unwrap();
        assert!(root.join("host").is_dir());
        test(&root);
        println!("checked {name}");
        return;
    }

    let dir = Temp::new();
    let host = dir.0.join("host");
    fs::create_dir(&host).unwrap();
    let mut child = Command::new(env::current_exe().unwrap());
    child
        .current_dir(&dir.0)
        .env(CHILD, name)
        .args(["--exact", name, "--nocapture"]);
    for var in [
        "APPDATA",
        "LOCALAPPDATA",
        "TEMP",
        "TMP",
        "TMPDIR",
        "USERPROFILE",
        "HOME",
    ] {
        let path = host.join(var);
        fs::create_dir(&path).unwrap();
        child.env(var, path);
    }
    let before = snapshot(&host);
    let output = child.output().unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success() && stdout.contains(&format!("checked {name}")),
        "{stdout}\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(snapshot(&host), before);
}

fn turn(header: &SessionHeader, n: u64) -> SessionRecord {
    let id = format!("call_{n}");
    let call = ToolCall {
        id: id.clone(),
        native_id: Some(format!("native_{n}")),
        name: "read_file".into(),
        arguments: serde_json::Map::from_iter([
            ("path".into(), format!("dir/{n}.txt").into()),
            ("offset".into(), n.into()),
        ]),
        thought_signature: None,
    };
    SessionRecord::Turn {
        at_ms: header.created_at_ms + n,
        messages: vec![
            Message::text(Role::User, format!("Read file {n}")),
            Message {
                role: Role::Assistant,
                content: vec![ContentBlock::ToolCall(call)],
                replay: None,
            },
            Message::tool(ToolResult {
                call_id: id,
                tool_name: Some("read_file".into()),
                output: format!("文件 {n}\r\n\"data\"\\end"),
                is_error: false,
                truncated: false,
            }),
            Message::text(Role::Assistant, format!("Read {n}")),
        ],
        entries: vec![LedgerEntry {
            provider: "openai".into(),
            model: "fixture".into(),
            usage: Some(TokenUsage {
                input: 10 * n,
                output: n,
                ..TokenUsage::default()
            }),
            cost_pico_usd: Some(100 * n),
        }],
    }
}

fn jsonl(bytes: &mut Vec<u8>, record: &SessionRecord) {
    serde_json::to_writer(&mut *bytes, record).unwrap();
    bytes.push(b'\n');
}

fn archive_path(rt: &RuntimeContext, id: &str) -> PathBuf {
    rt.paths
        .data_dir
        .join("sessions")
        .join(format!("{id}.jsonl.gz"))
}

fn single_member(bytes: &[u8]) -> Vec<u8> {
    let mut gz = GzDecoder::new(bytes);
    let mut decoded = Vec::new();
    gz.read_to_end(&mut decoded).unwrap(); // Includes CRC and ISIZE validation.
    assert!(gz.into_inner().is_empty(), "extra member or trailing bytes");
    decoded
}

#[test]
fn usb_safe_zero_writes_until_one_flush() {
    isolated_host("usb_safe_zero_writes_until_one_flush", |root| {
        let rt = runtime(root, StorageMode::UsbSafe, true);
        let usb = &rt.paths.exe_dir;
        let before = snapshot(usb);
        let unchanged = || {
            assert!(!rt.paths.data_dir.try_exists().unwrap());
            assert_eq!(snapshot(usb), before);
        };
        unchanged();
        let header = session::new_header().unwrap();
        let id = &header.session_id;
        assert_eq!(id.len(), 32);
        assert!(id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
        let mut store = session::Store::open(&rt, header.clone()).unwrap();
        let edits = Edits::new(&rt);
        assert!(!store.dirty());
        unchanged();

        let mut wire = Vec::new();
        jsonl(&mut wire, &SessionRecord::Header(header.clone()));
        let mut expected = SessionSnapshot::new(header.clone()).unwrap();
        for n in 1..=10 {
            let record = turn(&header, n);
            jsonl(&mut wire, &record);
            expected.apply(record.clone()).unwrap();
            store.append(record).unwrap();
            assert!(store.dirty());
            assert_eq!(store.snapshot(), &expected);
            unchanged();
            if n % 2 == 0 {
                let id = edits.apply(&[("draft/notes.bin", Some(&n.to_le_bytes()))]);
                assert_eq!(id, n / 2);
                unchanged();
                let preview = edits.preview(1);
                assert_eq!(preview.ids, [id]);
                assert_eq!(edits.store.undo(&preview, edits.control()).unwrap(), [id]);
                assert_eq!(fs::read_dir(&rt.paths.workspace).unwrap().count(), 0);
                assert_eq!(edits.store.stats().used_bytes, 0);
                unchanged();
            }
        }
        assert_eq!(expected.messages.len(), 40);
        assert_eq!(expected.ledger.requests, 10);
        assert_eq!(expected.ledger.usage.input, 550);
        assert_eq!(expected.ledger.known_cost_pico_usd, 5500);
        assert_eq!(store.flush().unwrap(), PublicationOutcome::Committed);
        assert!(!store.dirty());
        assert_eq!(store.snapshot(), &expected);
        let path = archive_path(&rt, id);
        // The complete tree also excludes journals, lock files and orphaned temps.
        assert_eq!(
            snapshot(usb).into_keys().collect::<Vec<_>>(),
            [
                PathBuf::new(),
                PathBuf::from(".pocket"),
                PathBuf::from(".pocket/sessions"),
                path.strip_prefix(usb).unwrap().to_owned(),
            ]
        );
        assert_eq!(single_member(&fs::read(path).unwrap()), wire);
        let loaded = session::load(&rt, id).unwrap();
        assert!(!loaded.partial && loaded.warning.is_none());
        assert_eq!(loaded.snapshot, expected);
    });
}

#[test]
fn ephemeral_flush_leaves_only_ram() {
    isolated_host("ephemeral_flush_leaves_only_ram", |root| {
        let before = snapshot(root);
        let output = Command::new(env!("CARGO_BIN_EXE_pocket-agent"))
            .args(["--ephemeral", "doctor"])
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        assert!(String::from_utf8_lossy(&output.stdout)
            .contains("storage=ephemeral persistence=ephemeral"));
        let (rt, _) = config::resolve(root, false, true).unwrap();
        assert_eq!(rt.persistence.state(), PersistenceState::Ephemeral);
        assert!(!rt.paths.data_dir.try_exists().unwrap());
        let header = session::new_header().unwrap();
        let mut store = session::Store::open(&rt, header.clone()).unwrap();
        store.append(turn(&header, 1)).unwrap();
        let dirty = store.snapshot().clone();
        assert!(matches!(store.flush(), Err(PocketError::ReadOnly)));
        assert!(store.dirty());
        assert_eq!(store.snapshot(), &dirty);
        drop(store);
        assert_eq!(snapshot(root), before);
    });
}

#[test]
fn per_turn_torn_tail_preserves_the_exact_prefix_and_damaged_journal() {
    let dir = Temp::new();
    let rt = runtime(&dir.0, StorageMode::PerTurn, true);
    let header = session::new_header().unwrap();
    let id = &header.session_id;
    let journal = rt
        .paths
        .data_dir
        .join("sessions")
        .join(format!("{id}.jsonl"));
    let mut store = session::Store::open(&rt, header.clone()).unwrap();
    let mut bytes = Vec::new();
    jsonl(&mut bytes, &SessionRecord::Header(header.clone()));
    for n in 1..=4 {
        let record = turn(&header, n);
        jsonl(&mut bytes, &record);
        store.append(record).unwrap();
        assert_eq!(fs::read(&journal).unwrap(), bytes);
    }
    let prefix = store.snapshot().clone();
    drop(store);
    assert_eq!(session::load(&rt, id).unwrap().snapshot, prefix);
    let last = serde_json::to_vec(&turn(&header, 5)).unwrap();
    let half = &last[..last.len() / 2];
    fs::OpenOptions::new()
        .append(true)
        .open(&journal)
        .unwrap()
        .write_all(half)
        .unwrap();
    bytes.extend_from_slice(half);
    let damaged = snapshot(&rt.paths.data_dir);
    assert!(matches!(
        session::load(&rt, id),
        Err(PocketError::Protocol("torn journal tail"))
    ));
    assert_eq!(snapshot(&rt.paths.data_dir), damaged);
    let partial = session::load_partial(&rt, id).unwrap();
    assert!(partial.partial);
    assert_eq!(partial.warning, Some("torn journal tail"));
    assert_eq!(partial.snapshot, prefix);
    assert_eq!(fs::read(&journal).unwrap(), bytes);
    assert_eq!(snapshot(&rt.paths.data_dir), damaged);
}

// CheckpointStore::apply requires a complete precondition for an existing file.
// Capture it independently from the open fixture handle on each platform.
#[cfg(unix)]
fn file_info(file: &fs::File) -> (FileIdentity, MetadataFingerprint) {
    use std::os::unix::fs::MetadataExt;
    let m = file.metadata().unwrap();
    (
        FileIdentity {
            volume: m.dev(),
            file: m.ino().into(),
        },
        MetadataFingerprint {
            modified_ns: i128::from(m.mtime()) * 1_000_000_000 + i128::from(m.mtime_nsec()),
            mode_or_attributes: m.mode(),
            links: m.nlink(),
        },
    )
}

#[cfg(windows)]
fn file_info(file: &fs::File) -> (FileIdentity, MetadataFingerprint) {
    use std::os::windows::io::{AsRawHandle, RawHandle};

    #[repr(C)]
    #[derive(Default)]
    struct ByHandleFileInformation {
        attributes: u32,
        created: [u32; 2],
        accessed: [u32; 2],
        written: [u32; 2],
        serial: u32,
        size: [u32; 2],
        links: u32,
        index_high: u32,
        index_low: u32,
    }

    #[repr(C)]
    #[derive(Default)]
    struct FileIdInfo {
        volume: u64,
        id: [u8; 16],
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetFileInformationByHandle(handle: RawHandle, out: *mut ByHandleFileInformation) -> i32;
        fn GetFileInformationByHandleEx(
            handle: RawHandle,
            class: u32,
            out: *mut FileIdInfo,
            size: u32,
        ) -> i32;
    }

    let handle = file.as_raw_handle();
    let mut info = ByHandleFileInformation::default();
    let mut full = FileIdInfo::default();
    // SAFETY: file owns the handle through both calls. The writable repr(C)
    // buffers match BY_HANDLE_FILE_INFORMATION and FileIdInfo (class 18).
    let extended = unsafe {
        assert_ne!(GetFileInformationByHandle(handle, &mut info), 0);
        GetFileInformationByHandleEx(handle, 18, &mut full, size_of::<FileIdInfo>() as u32)
    };
    let identity = if extended != 0 {
        FileIdentity {
            volume: full.volume,
            file: u128::from_le_bytes(full.id),
        }
    } else {
        // FAT volumes may supply only the legacy file index.
        FileIdentity {
            volume: info.serial.into(),
            file: (u128::from(info.index_high) << 32) | u128::from(info.index_low),
        }
    };
    let ticks = (i128::from(info.written[1]) << 32) | i128::from(info.written[0]);
    (
        identity,
        MetadataFingerprint {
            modified_ns: ticks * 100,
            mode_or_attributes: info.attributes,
            links: info.links.into(),
        },
    )
}

fn file_state(path: &Path) -> FileState {
    let mut file = match fs::File::open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return FileState::Missing,
        Err(e) => panic!("open {path:?}: {e}"),
    };
    let (identity, metadata) = file_info(&file);
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes).unwrap();
    FileState::Present {
        identity,
        metadata,
        len: bytes.len() as u64,
        sha256: Sha256::digest(&bytes).into(),
    }
}

struct Edits<'a> {
    rt: &'a RuntimeContext,
    store: Arc<dyn CheckpointStore>,
    cancelled: AtomicBool,
}

impl<'a> Edits<'a> {
    fn new(rt: &'a RuntimeContext) -> Self {
        let ws = tools::Workspace::open(rt).unwrap();
        Self {
            rt,
            store: tools::checkpoints(ws).unwrap(),
            cancelled: AtomicBool::new(false),
        }
    }

    fn control(&self) -> RunControl<'_> {
        RunControl {
            cancelled: &self.cancelled,
            deadline: Instant::now() + Duration::from_secs(30),
        }
    }

    fn apply(&self, changes: &[(&str, Option<&[u8]>)]) -> CheckpointId {
        let root = &self.rt.paths.workspace;
        let batch: Vec<_> = changes
            .iter()
            .map(|&(name, replacement)| FileMutation {
                path: Path::new(name),
                expected: file_state(&root.join(name)),
                replacement,
            })
            .collect();
        let id = self.store.apply(&batch, self.control()).unwrap();
        for &(name, replacement) in changes {
            let path = root.join(name);
            match replacement {
                Some(bytes) => assert_eq!(fs::read(path).unwrap(), bytes, "{name}"),
                None => assert!(!path.try_exists().unwrap(), "{name}"),
            }
        }
        id
    }

    fn preview(&self, count: usize) -> UndoPreview {
        self.store
            .preview_undo(NonZeroUsize::new(count).unwrap())
            .unwrap()
    }

    // Use only when the checkpoint ring is the sole retained runtime allocation.
    fn stats(&self, count: usize) -> CheckpointStats {
        let stats = self.store.stats();
        assert_eq!(stats.count, count);
        assert_eq!(stats.max_count, MAX_CHECKPOINTS);
        assert_eq!(stats.max_bytes, 2 * 1024 * 1024);
        assert!(stats.used_bytes < stats.max_bytes);
        assert_eq!(stats.used_bytes, self.rt.memory.used());
        assert_eq!(stats.used_bytes == 0, count == 0);
        assert!(stats.degraded_paths.is_empty());
        stats
    }
}

fn contents(root: &Path) -> BTreeMap<PathBuf, Option<Vec<u8>>> {
    tree(root, |path, meta| {
        meta.is_file().then(|| fs::read(path).unwrap())
    })
}

#[test]
fn twelve_chained_transactions_undo_three_then_the_remaining_nine() {
    let dir = Temp::new();
    let rt = runtime(&dir.0, StorageMode::UsbSafe, false);
    let work = &rt.paths.workspace;
    fs::write(work.join("existing"), b"\xef\xbb\xbfhead\r\nlast").unwrap();
    fs::write(work.join("remove"), [0, 255, 10, 13, 1]).unwrap();
    fs::write(work.join("empty"), []).unwrap();
    let initial = contents(work);
    let edits = Edits::new(&rt);
    edits.stats(0);

    // Change a second file in every transaction, including the five consecutive
    // updates to c.txt. Each batch must occupy exactly one checkpoint.
    let mut last_size = 0;
    let mut step = |n: u8, changes: &[(&str, Option<&[u8]>)]| {
        let counter = [n];
        let mut batch = changes.to_vec();
        batch.push(("index.bin", Some(&counter)));
        assert_eq!(edits.apply(&batch), u64::from(n));
        let stats = edits.stats(n.into());
        assert!(stats.used_bytes > last_size);
        last_size = stats.used_bytes;
    };
    for n in 1..=6 {
        step(
            n,
            &[("a/b/c.txt", Some(format!("版本 {n}\r\n").as_bytes()))],
        );
    }
    step(7, &[("remove", None)]);
    step(
        8,
        &[
            ("a/b/peer", Some(b"added")),
            ("existing", Some(b"updated\n")),
            ("empty", None),
        ],
    );
    step(9, &[("a/b/c.txt", Some(b"nine\0\xff"))]);
    let at_nine = contents(work);
    let retained = edits.stats(9);

    step(
        10,
        &[("later/sub/new", Some(b"new")), ("a/b/c.txt", Some(b"ten"))],
    );
    step(
        11,
        &[("later/sub/new", Some(b"eleven")), ("a/b/peer", None)],
    );
    step(
        12,
        &[
            ("later/more", Some(b"twelve")),
            ("a/b/c.txt", Some(b"twelve")),
            ("existing", None),
        ],
    );
    let at_twelve = snapshot(work);
    let three = edits.preview(3);
    assert_eq!(three.ids, [12, 11, 10]);
    assert_eq!(
        three.paths,
        [
            "a/b/c.txt",
            "a/b/peer",
            "existing",
            "index.bin",
            "later/more",
            "later/sub/new"
        ]
        .map(PathBuf::from)
    );
    assert_eq!(snapshot(work), at_twelve);
    assert_eq!(
        edits.store.undo(&three, edits.control()).unwrap(),
        three.ids
    );
    assert_eq!(contents(work), at_nine);
    assert!(!work.join("later").try_exists().unwrap());
    assert_eq!(edits.stats(9), retained);

    let rest = edits.preview(9);
    assert_eq!(rest.ids, (1..=9).rev().collect::<Vec<_>>());
    assert_eq!(edits.store.undo(&rest, edits.control()).unwrap(), rest.ids);
    assert_eq!(contents(work), initial);
    edits.stats(0);
    assert!(!rt.paths.data_dir.try_exists().unwrap());
}

fn gzip_len(data: &[u8]) -> usize {
    let mut gz = GzEncoder::new(Vec::new(), Compression::fast());
    // Deflate block choices depend on write boundaries. Feed the standalone
    // gzip encoder the same 32 KiB chunks as the checkpoint compressor.
    for chunk in data.chunks(32 * 1024) {
        gz.write_all(chunk).unwrap();
    }
    gz.finish().unwrap().len()
}

#[test]
fn compressed_history_evicts_whole_entries_by_bytes_before_the_count_limit() {
    let dir = Temp::new();
    let rt = runtime(&dir.0, StorageMode::UsbSafe, false);
    let edits = Edits::new(&rt);
    // A counting prefix and a long repeated suffix give deterministic,
    // compressible images that still fill 2 MiB well before 64 checkpoints.
    let mut a: Vec<_> = (0..65_536u32).flat_map(u32::to_le_bytes).collect();
    a.resize(512 * 1024, b'A');
    let mut b = a.clone();
    b[128 * 1024..].fill(b'B');
    let images = [a, b];
    let compressed = images.each_ref().map(|bytes| gzip_len(bytes));
    for n in compressed {
        assert!(n > MAX_CHECKPOINT_BYTES / MAX_CHECKPOINTS && n < images[0].len() / 2);
    }

    // Missing -> present has no compressed preimage. For the same single
    // path, every update then costs this metadata plus one gzip member.
    assert_eq!(edits.apply(&[("large.bin", Some(&images[0]))]), 1);
    let metadata = edits.stats(1).used_bytes;
    let mut retained = VecDeque::from([metadata]);
    let mut used = metadata;
    let mut newest = 1;
    while newest < MAX_CHECKPOINTS - 1 && newest - retained.len() < 3 {
        let charge = metadata + compressed[(newest - 1) % 2];
        let id = edits.apply(&[("large.bin", Some(&images[newest % 2]))]);
        newest += 1;
        assert_eq!(id, newest as u64);
        retained.push_back(charge);
        used += charge;
        while used > MAX_CHECKPOINT_BYTES {
            used -= retained.pop_front().unwrap();
        }
        assert_eq!(edits.stats(retained.len()).used_bytes, used);
    }
    let evicted = newest - retained.len();
    assert!(evicted >= 3);
    let preview = edits.preview(retained.len());
    assert_eq!(
        preview.ids,
        ((evicted + 1) as u64..=newest as u64)
            .rev()
            .collect::<Vec<_>>()
    );
    assert!(matches!(
        edits
            .store
            .preview_undo(NonZeroUsize::new(retained.len() + 1).unwrap()),
        Err(PocketError::Tool("undo selection unavailable"))
    ));
    assert_eq!(
        edits.store.undo(&preview, edits.control()).unwrap(),
        preview.ids
    );
    assert_eq!(
        fs::read(rt.paths.workspace.join("large.bin")).unwrap(),
        images[(evicted - 1) % 2]
    );
    edits.stats(0);
}

#[test]
fn same_size_external_edit_blocks_the_entire_undo() {
    let dir = Temp::new();
    let rt = runtime(&dir.0, StorageMode::UsbSafe, false);
    let work = &rt.paths.workspace;
    let target = work.join("z-last");
    fs::write(&target, b"original").unwrap();
    let edits = Edits::new(&rt);
    edits.apply(&[("a-first", Some(b"keep me")), ("z-last", Some(b"internal"))]);
    let preview = edits.preview(1);
    let stats = edits.stats(1);
    let modified = fs::metadata(&target).unwrap().modified().unwrap();
    fs::write(&target, b"external").unwrap();
    // Preserve length and last-write time so detection needs the digest.
    fs::File::options()
        .write(true)
        .open(&target)
        .unwrap()
        .set_modified(modified)
        .unwrap();
    assert_eq!(fs::metadata(&target).unwrap().modified().unwrap(), modified);
    let after_drift = snapshot(work);
    assert!(matches!(
        edits.store.undo(&preview, edits.control()),
        Err(PocketError::Conflict)
    ));
    assert_eq!(fs::read(&target).unwrap(), b"external");
    assert_eq!(snapshot(work), after_drift);
    assert_eq!(edits.stats(1), stats);
    assert_eq!(edits.preview(1), preview);
}

#[cfg(windows)]
#[test]
fn late_sharing_failure_compensates_a_multi_step_undo_and_allows_retry() {
    use std::os::windows::fs::OpenOptionsExt;

    let dir = Temp::new();
    let rt = runtime(&dir.0, StorageMode::UsbSafe, false);
    let work = &rt.paths.workspace;
    let edits = Edits::new(&rt);
    edits.apply(&[("a", Some(b"first")), ("z", Some(b"last"))]);
    edits.apply(&[("a", Some(b"second")), ("b", Some(b"middle"))]);
    let preview = edits.preview(2);
    let before = contents(work);
    let stats = edits.stats(2);
    // Permit preflight reads, but prevent deletion of the last sorted target.
    let lock = fs::File::options()
        .read(true)
        .share_mode(1)
        .open(work.join("z"))
        .unwrap();
    assert!(matches!(
        edits.store.undo(&preview, edits.control()),
        Err(PocketError::Io(_))
    ));
    assert_eq!(contents(work), before);
    assert_eq!(edits.stats(2), stats);
    drop(lock);
    let retry = edits.preview(2);
    assert!(retry.workspace_generation > preview.workspace_generation);
    assert_eq!(retry.ids, preview.ids);
    assert!(matches!(
        edits.store.undo(&preview, edits.control()),
        Err(PocketError::Conflict)
    ));
    assert_eq!(edits.store.undo(&retry, edits.control()).unwrap(), [2, 1]);
    assert_eq!(fs::read_dir(work).unwrap().count(), 0);
    edits.stats(0);
}

const SELECTED: &str = "t4-alpha";
const OTHER: &str = "t4-beta";
const ANSWER: &str = r#"Read "quoted" in C:\logs\notes.txt"#;
const SECOND_PROMPT: &str = "line1\nline2 中文";
const LITERAL: &str = r#"literal \"quoted\" line1\nline2 \u4e2d\u6587"#;

fn rollouts(home: &Path) -> PathBuf {
    let source = home.join(".codex/sessions");
    let day = source.join("2026/12/30");
    fs::create_dir_all(&day).unwrap();
    let write = |id: &str, rows: &str| {
        let path = day.join(format!("rollout-2026-12-30T08-00-00-{id}.jsonl"));
        let meta = serde_json::json!({
            "timestamp": "2026-12-30T08:00:00.000Z",
            "type": "session_meta",
            "payload": { "id": id, "cwd": "/fixture", "originator": "codex_cli_rs" },
        });
        fs::write(path, format!("{meta}\n{rows}")).unwrap();
    };
    // Keep the wire escapes in the fixture. The second rollout deliberately
    // contains literal backslashes to distinguish text from its JSON spelling.
    write(
        SELECTED,
        r#"{"type":"response_item","payload":{"type":"message","role":"user","content":[{"type":"input_text","text":"Find Atlas"}]}}
{"type":"event_msg","payload":{"type":"user_message","message":"Find Atlas"}}
{"type":"response_item","payload":{"type":"function_call","name":"read_file","call_id":"read_1","arguments":"{\"path\":\"notes.txt\"}"}}
{"type":"response_item","payload":{"type":"function_call_output","call_id":"read_1","output":"two lines"}}
{"type":"response_item","payload":{"type":"message","role":"assistant","content":[{"type":"output_text","text":"Read \"quoted\" in C:\\logs\\notes.txt"}]}}
{"type":"event_msg","payload":{"type":"user_message","message":"line1\nline2 \u4e2d\u6587"}}
{"type":"event_msg","payload":{"type":"agent_message","message":"收到 🧭"}}
"#,
    );
    write(
        OTHER,
        r#"{"type":"event_msg","payload":{"type":"user_message","message":"literal \\\"quoted\\\" line1\\nline2 \\u4e2d\\u6587"}}
{"type":"event_msg","payload":{"type":"agent_message","message":"Kept the escapes"}}
{"type":"event_msg","payload":{"type":"user_message","message":"Another question"}}
{"type":"event_msg","payload":{"type":"agent_message","message":"Another answer"}}
"#,
    );
    source
}

#[test]
fn suspended_writers_preserve_dirty_ram_without_host_fallback() {
    isolated_host(
        "suspended_writers_preserve_dirty_ram_without_host_fallback",
        |root| {
            let source = rollouts(&root.join("source"));
            let base = runtime(root, StorageMode::UsbSafe, true);
            let before = snapshot(root);
            for reason in [
                PersistenceState::ReadOnly,
                PersistenceState::Removed,
                PersistenceState::CommitUncertain,
            ] {
                let rt = RuntimeContext::new((*base.paths).clone());
                let mut vault = Vault::open(&rt).unwrap();
                let header = session::new_header().unwrap();
                let mut store = session::Store::open(&rt, header.clone()).unwrap();
                for n in 1..=3 {
                    store.append(turn(&header, n)).unwrap();
                }
                let mut expected = store.snapshot().clone();
                rt.persistence.suspend(reason);
                rt.persistence
                    .suspend(PersistenceState::Writable(StorageMode::UsbSafe));
                rt.persistence.suspend(PersistenceState::ReadOnly);
                let intact = |store: &session::Store, expected: &SessionSnapshot| {
                    assert_eq!(rt.persistence.state(), reason);
                    assert!(store.dirty());
                    assert_eq!(store.snapshot(), expected);
                    assert_eq!(snapshot(root), before, "{reason:?}");
                };
                intact(&store, &expected);
                assert!(matches!(store.flush(), Err(PocketError::ReadOnly)));
                intact(&store, &expected);
                assert!(matches!(
                    vault.set("openai", secret("fixture"), secret("fixture phrase")),
                    Err(PocketError::ReadOnly)
                ));
                assert_eq!(vault.status(), VaultStatus::default());
                intact(&store, &expected);
                assert_eq!(
                    session::migrate_codex(&rt, &source, "", None).unwrap(),
                    [SELECTED, OTHER]
                );
                assert!(matches!(
                    session::migrate_codex(&rt, &source, "", Some(SELECTED)),
                    Err(PocketError::ReadOnly)
                ));
                intact(&store, &expected);
                let next = turn(&header, 4);
                expected.apply(next.clone()).unwrap();
                store.append(next).unwrap();
                assert!(matches!(store.flush(), Err(PocketError::ReadOnly)));
                intact(&store, &expected);
            }
            assert_eq!(snapshot(root), before);
        },
    );
}

#[test]
fn migrate_decodes_searches_and_exports_only_the_selected_immutable_rollout() {
    let dir = Temp::new();
    let rt = runtime(&dir.0, StorageMode::UsbSafe, true);
    let home = dir.0.join("home");
    let source = rollouts(&home);
    let codex = home.join(".codex");
    let original = snapshot(&codex);
    assert_eq!(
        original
            .values()
            .filter(|stamp| stamp.sha256.is_some())
            .count(),
        2
    );
    let before = snapshot(&dir.0);
    assert_eq!(
        session::migrate_codex(&rt, &source, "", None).unwrap(),
        [SELECTED, OTHER]
    );
    assert_eq!(snapshot(&dir.0), before);
    for (query, id, excerpt) in [
        ("Atlas", SELECTED, "Find Atlas"),
        (r#""quoted""#, SELECTED, ANSWER),
        (r"C:\logs\notes.txt", SELECTED, ANSWER),
        ("line1\nline2", SELECTED, "line1 line2 中文"),
        ("中文", SELECTED, "line1 line2 中文"),
        ("🧭", SELECTED, "收到 🧭"),
        (r#"\"quoted\""#, OTHER, LITERAL),
        (r"line1\nline2", OTHER, LITERAL),
        (r"\u4e2d\u6587", OTHER, LITERAL),
    ] {
        assert_eq!(
            session::migrate_codex(&rt, &source, query, None).unwrap(),
            [format!("{id} {excerpt}")],
            "query {query:?}"
        );
        assert_eq!(snapshot(&dir.0), before);
    }
    assert!(session::migrate_codex(&rt, &source, "session_meta", None)
        .unwrap()
        .is_empty());
    assert!(!rt.paths.data_dir.try_exists().unwrap());

    let report = session::migrate_codex(&rt, &source, "", Some(SELECTED)).unwrap();
    assert_eq!(snapshot(&codex), original);
    let sessions = session::list(&rt, 10).unwrap();
    assert_eq!(sessions.len(), 1);
    let id = &sessions[0].header.session_id;
    assert!(valid_session_id(id));
    assert_eq!(report, [format!("exported {SELECTED} {id}")]);
    let loaded = session::load(&rt, id).unwrap();
    assert!(!loaded.partial && loaded.warning.is_none());
    let expected = vec![
        Message::text(Role::User, "Find Atlas"),
        Message {
            role: Role::Assistant,
            content: vec![ContentBlock::ToolCall(ToolCall {
                id: "read_1".into(),
                native_id: None,
                name: "read_file".into(),
                arguments: serde_json::Map::from_iter([("path".into(), "notes.txt".into())]),
                thought_signature: None,
            })],
            replay: None,
        },
        Message::tool(ToolResult {
            call_id: "read_1".into(),
            tool_name: Some("read_file".into()),
            output: "two lines".into(),
            is_error: false,
            truncated: false,
        }),
        Message::text(Role::Assistant, ANSWER),
        Message::text(Role::User, SECOND_PROMPT),
        Message::text(Role::Assistant, "收到 🧭"),
    ];
    assert_eq!(loaded.messages, expected);
    assert_eq!(loaded.ledger, CostLedger::default());
    let archive = fs::read(archive_path(&rt, id)).unwrap();
    assert!(single_member(&archive).ends_with(b"\n"));

    // Use the original ID in a second data root. Prove the clean copy is
    // readable before adding either suffix, ruling out filename mismatches.
    let scratch = Temp::new();
    let copy = runtime(&scratch.0, StorageMode::UsbSafe, true);
    let path = archive_path(&copy, id);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(&path, &archive).unwrap();
    assert_eq!(session::load(&copy, id).unwrap().snapshot, loaded.snapshot);
    for suffix in [archive.as_slice(), b"\x00\xffraw trailing bytes"] {
        fs::write(&path, [archive.as_slice(), suffix].concat()).unwrap();
        assert!(matches!(
            session::load(&copy, id),
            Err(PocketError::Protocol("trailing gzip data"))
        ));
    }
    assert_eq!(fs::read(archive_path(&rt, id)).unwrap(), archive);
    assert_eq!(snapshot(&codex), original);
}
