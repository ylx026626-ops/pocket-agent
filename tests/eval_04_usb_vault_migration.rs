//! Offline, public-API persistence checks. All mutable state belongs to a test fixture.
use flate2::{bufread::GzDecoder, write::GzEncoder, Compression};
use pocket_agent::{config, session, tools, types::*, vault::Vault};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{
    atomic::{AtomicBool, AtomicUsize, Ordering},
    Arc,
};
use std::time::{Duration, Instant, SystemTime};
use std::{env, fs};
use zeroize::Zeroizing;

struct Fixture(PathBuf);

impl Fixture {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let name = format!(
            "e4-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        );
        let path = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
        fs::create_dir(&path).unwrap();
        Self(path.canonicalize().unwrap())
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        // Only the exclusively created fixture is owned by this guard.
        fs::remove_dir_all(&self.0).unwrap();
    }
}

fn runtime(root: &Path, storage: StorageMode) -> RuntimeContext {
    let exe_dir = root.join("usb");
    let workspace = root.join("work");
    fs::create_dir_all(&exe_dir).unwrap();
    fs::create_dir_all(&workspace).unwrap();
    RuntimeContext::new(RuntimePaths {
        data_dir: exe_dir.join(".pocket"),
        exe_dir,
        workspace,
        storage,
        portable: true,
    })
}

#[derive(Debug, PartialEq, Eq)]
struct Stamp {
    len: u64,
    modified: SystemTime,
    sha256: Option<[u8; 32]>,
}

// Include empty directories and the root itself to catch transient writes too.
fn snapshot(root: &Path) -> BTreeMap<PathBuf, Stamp> {
    let mut todo = vec![root.to_owned()];
    let mut tree = BTreeMap::new();
    while let Some(path) = todo.pop() {
        let meta = fs::symlink_metadata(&path).unwrap();
        assert!(meta.is_dir() || meta.is_file(), "{path:?}");
        if meta.is_dir() {
            todo.extend(fs::read_dir(&path).unwrap().map(|e| e.unwrap().path()));
        }
        tree.insert(
            path.strip_prefix(root).unwrap().to_owned(),
            Stamp {
                len: meta.len(),
                modified: meta.modified().unwrap(),
                sha256: meta
                    .is_file()
                    .then(|| Sha256::digest(fs::read(path).unwrap()).into()),
            },
        );
    }
    tree
}

// Portable workspaces exclude host directories. Give only this test a synthetic
// home and capture its real stderr without changing the other test threads.
fn isolated(warning: &str, run: impl FnOnce(&Path)) {
    const CHILD: &str = "POCKET_E4_CHILD";
    let thread = std::thread::current();
    let name = thread.name().unwrap();
    if env::var(CHILD).as_deref() == Ok(name) {
        let root = env::current_dir().unwrap().canonicalize().unwrap();
        assert_eq!(
            PathBuf::from(env::var_os("HOME").unwrap()),
            root.join("host")
        );
        run(&root);
        println!("checked {name}");
        return;
    }

    let dir = Fixture::new();
    let host = dir.0.join("host");
    fs::create_dir(&host).unwrap();
    let mut child = Command::new(env::current_exe().unwrap());
    child
        .current_dir(&dir.0)
        .env(CHILD, name)
        .args(["--exact", name, "--nocapture"]);
    for var in [
        "HOME",
        "USERPROFILE",
        "APPDATA",
        "LOCALAPPDATA",
        "TMP",
        "TEMP",
        "TMPDIR",
    ] {
        child.env(var, &host);
    }
    let out = child.output().unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success() && stdout.contains(&format!("checked {name}")),
        "{stdout}\n{stderr}"
    );
    assert_eq!(stderr.trim(), warning);
}

fn cli(args: &[&str]) -> String {
    let out = Command::new(env!("CARGO_BIN_EXE_pocket-agent"))
        .arg("--no-color")
        .args(args)
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    String::from_utf8(out.stdout).unwrap()
}

fn header(n: u64) -> SessionHeader {
    SessionHeader {
        version: SESSION_VERSION,
        session_id: format!("{n:032x}"),
        created_at_ms: 1000,
    }
}

fn turn(n: u64, text: impl Into<String>) -> SessionRecord {
    SessionRecord::Turn {
        at_ms: 1000 + n,
        messages: vec![Message::text(Role::User, text)],
        entries: vec![LedgerEntry {
            provider: "openai".into(),
            model: "fixture".into(),
            usage: Some(TokenUsage {
                input: n,
                ..TokenUsage::default()
            }),
            cost_pico_usd: Some(10 * n),
        }],
    }
}

fn jsonl(records: &[SessionRecord]) -> Vec<u8> {
    let mut bytes = Vec::new();
    for record in records {
        serde_json::to_writer(&mut bytes, record).unwrap();
        bytes.push(b'\n');
    }
    bytes
}

fn archive(rt: &RuntimeContext, id: &str) -> PathBuf {
    rt.paths
        .data_dir
        .join("sessions")
        .join(format!("{id}.jsonl.gz"))
}

fn member(path: &Path) -> Vec<u8> {
    let bytes = fs::read(path).unwrap();
    let mut decoder = GzDecoder::new(bytes.as_slice());
    let mut raw = Vec::new();
    decoder.read_to_end(&mut raw).unwrap();
    assert!(
        decoder.into_inner().is_empty(),
        "extra gzip member or trailing data"
    );
    raw
}

fn published(rt: &RuntimeContext, n: u64, text: &str) -> session::Store {
    let mut store = session::Store::open(rt, header(n)).unwrap();
    store.append(turn(1, text)).unwrap();
    assert_eq!(store.flush().unwrap(), PublicationOutcome::Committed);
    store
}

struct Offline;

impl PinnedFetch for Offline {
    fn get_pinned(&self, _: &PinnedHop, _: RunControl<'_>, _: usize) -> Result<FetchResponse> {
        panic!("unexpected network request")
    }
}

impl RedirectGate for Offline {
    fn approve(&self, _: &ApprovalScope, _: RunControl<'_>) -> Result<()> {
        panic!("unexpected redirect")
    }
}

#[test]
fn eval_39_usb_safe_zero_writes_across_multiturn_tools_and_undo() {
    isolated("", |root| {
        let rt = runtime(root, StorageMode::UsbSafe);
        let data = &rt.paths.data_dir;
        fs::create_dir(data).unwrap();
        fs::write(data.join("config.json"), b"{}").unwrap();
        let before = snapshot(&rt.paths.exe_dir);
        let host = snapshot(&root.join("host"));
        let unchanged = || assert_eq!(snapshot(&rt.paths.exe_dir), before);

        let h = header(39);
        let mut store = session::Store::open(&rt, h.clone()).unwrap();
        assert_eq!(store.storage_mode(), StorageMode::UsbSafe);
        // Both writers observe a missing destination before either publishes.
        let mut contender = session::Store::open(&rt, h.clone()).unwrap();
        contender.append(turn(1, "competing writer")).unwrap();
        let ws = tools::Workspace::open(&rt).unwrap();
        let checkpoints = tools::checkpoints(ws.clone()).unwrap();
        let tools = tools::builtins(ws, Arc::new(Offline)).unwrap();
        let cancel = AtomicBool::new(false);
        let control = RunControl {
            cancelled: &cancel,
            deadline: Instant::now() + Duration::from_secs(30),
        };
        let prepare = PrepareContext {
            control,
            memory: &rt.memory,
        };
        let ctx = ToolContext {
            control,
            memory: &rt.memory,
            output_limit: MAX_TOOL_OUTPUT_BYTES,
            worker_budget: NonZeroUsize::MIN,
            checkpoints: &*checkpoints,
            redirects: &Offline,
        };
        assert!(!store.dirty());
        unchanged();
        let mut records = vec![SessionRecord::Header(h.clone())];
        let path = "notes/draft.txt";
        let add = "*** Begin Patch\n*** Add File: notes/draft.txt\n+draft\n*** End Patch";
        let update = "*** Begin Patch\n*** Update File: notes/draft.txt\n@@\n-draft\n+reviewed\n*** End Patch";
        for (i, (name, arg, value, expected)) in [
            (
                "apply_patch",
                "patch",
                add,
                "Applied 1 file(s). Checkpoint 1.",
            ),
            (
                "apply_patch",
                "patch",
                update,
                "Applied 1 file(s). Checkpoint 2.",
            ),
            ("read_file", "path", path, "reviewed\n"),
        ]
        .into_iter()
        .enumerate()
        {
            let tool = tools.iter().find(|t| t.spec().name == name).unwrap();
            let call = ToolCall {
                id: format!("call_{i}"),
                name: name.into(),
                arguments: serde_json::Map::from_iter([(arg.into(), value.into())]),
                native_id: None,
                thought_signature: None,
            };
            let plan = tool.prepare(&prepare, &call).unwrap();
            unchanged();
            let result = plan.execute(&ctx).unwrap();
            assert!(!result.is_error && !result.truncated);
            assert_eq!(result.output, expected);
            unchanged();
            let record = SessionRecord::Turn {
                at_ms: h.created_at_ms + 1 + i as u64,
                messages: vec![
                    Message::text(Role::User, format!("Run {name} on {path}")),
                    Message {
                        role: Role::Assistant,
                        content: vec![ContentBlock::ToolCall(call)],
                        replay: None,
                    },
                    Message::tool(result),
                    Message::text(Role::Assistant, "Done"),
                ],
                entries: vec![],
            };
            store.append(record.clone()).unwrap();
            records.push(record);
            assert!(store.dirty());
            unchanged();
        }
        // Exercise the same preview and commit sequence as /undo.
        for id in [2, 1] {
            let preview = checkpoints.preview_undo(NonZeroUsize::MIN).unwrap();
            assert_eq!(preview.ids, [id]);
            assert_eq!(preview.paths, [PathBuf::from(path)]);
            unchanged();
            assert_eq!(checkpoints.undo(&preview, control).unwrap(), [id]);
            if id == 2 {
                assert_eq!(fs::read(rt.paths.workspace.join(path)).unwrap(), b"draft\n");
            } else {
                assert_eq!(fs::read_dir(&rt.paths.workspace).unwrap().count(), 0);
            }
            unchanged();
        }
        assert_eq!(checkpoints.stats().used_bytes, 0);
        assert_eq!(store.snapshot().messages.len(), 12);
        assert_eq!(store.flush().unwrap(), PublicationOutcome::Committed);
        assert!(!store.dirty());
        let path = archive(&rt, &h.session_id);
        let after = snapshot(data);
        assert_eq!(
            after.keys().cloned().collect::<Vec<_>>(),
            [
                PathBuf::new(),
                "config.json".into(),
                "sessions".into(),
                path.strip_prefix(data).unwrap().to_owned(),
            ]
        );
        assert_eq!(
            after[Path::new("config.json")],
            before[Path::new(".pocket/config.json")]
        );
        assert_eq!(member(&path), jsonl(&records));
        assert_eq!(
            &*session::load(&rt, &h.session_id).unwrap(),
            store.snapshot()
        );
        assert_eq!(store.flush().unwrap(), PublicationOutcome::Committed);
        assert!(matches!(contender.flush(), Err(PocketError::Conflict)));
        assert!(contender.dirty());
        assert_eq!(snapshot(data), after);
        assert_eq!(snapshot(&root.join("host")), host);
    });
}

#[test]
fn eval_40_deferred_admission_decoupled_prefix_flush_and_dirty_flag() {
    let f = Fixture::new();
    let rt = runtime(&f.0, StorageMode::UsbSafe);
    let h = header(40);
    let id = &h.session_id;
    let path = archive(&rt, id);
    let mut store = session::Store::open(&rt, h.clone()).unwrap();
    let prefix = [turn(1, "first"), turn(2, "second")];
    let suffix = [turn(3, "pending".repeat(1024)), turn(4, "last")];
    let mut pending = suffix.to_vec();
    let mut digest = Sha256::new();
    digest.update(jsonl(&[SessionRecord::Header(h.clone())]));
    assert!(!store.dirty());
    for record in &prefix {
        store.append(record.clone()).unwrap();
        digest.update(jsonl(std::slice::from_ref(record)));
        assert!(store.dirty());
    }
    let accepted = store.snapshot().clone();
    let mut credit = [rt.memory.reserve(8192).unwrap()];
    let pressure = rt
        .memory
        .reserve(MAX_LIVE_BYTES - rt.memory.used())
        .unwrap();
    // Admission must leave both the caller's records and its permits retryable.
    for dirty in [true, false] {
        assert!(matches!(
            store.admit_reserved(&mut pending, &mut credit),
            Err(PocketError::Limit("live memory"))
        ));
        assert_eq!(pending, suffix);
        assert_eq!(credit[0].bytes(), 8192);
        assert_eq!(store.snapshot(), &accepted);
        assert_eq!(store.dirty(), dirty);
        assert_eq!(store.flush().unwrap(), PublicationOutcome::Committed);
        assert!(!store.dirty());
        assert_eq!(Sha256::digest(member(&path)), digest.clone().finalize());
    }
    drop(pressure);
    assert_eq!(&*session::load(&rt, id).unwrap(), &accepted);
    let saved = snapshot(&rt.paths.data_dir);
    store.admit_reserved(&mut pending, &mut credit).unwrap();
    assert!(pending.is_empty() && store.dirty());
    assert_eq!(credit[0].bytes(), 0);
    assert_eq!(snapshot(&rt.paths.data_dir), saved);
    digest.update(jsonl(&suffix));
    assert_eq!(store.flush().unwrap(), PublicationOutcome::Committed);
    assert!(!store.dirty());
    let complete = member(&path);
    assert_eq!(Sha256::digest(&complete), digest.finalize());
    let loaded = session::load(&rt, id).unwrap();
    assert_eq!(&*loaded, store.snapshot());
    assert_eq!(loaded.messages.len(), 4);
    assert_eq!(loaded.ledger.requests, 4);
    assert_eq!(loaded.ledger.known_cost_pico_usd, 100);

    // PerTurn additionally checks the store's running SHA-256 against the
    // previous journal on every append and again before retiring that file.
    let mirror = runtime(&f.0.join("journal"), StorageMode::PerTurn);
    let mut writer = session::Store::open(&mirror, h.clone()).unwrap();
    for record in prefix.into_iter().chain(suffix) {
        writer.append(record).unwrap();
    }
    let journal = archive(&mirror, id).with_extension("");
    assert_eq!(fs::read(&journal).unwrap(), complete);
    assert_eq!(writer.flush().unwrap(), PublicationOutcome::Committed);
    assert!(!journal.try_exists().unwrap());
    assert_eq!(member(&archive(&mirror, id)), complete);
}

#[test]
fn eval_41_ephemeral_mode_zero_disk_and_read_only_sessions_guard() {
    isolated("", |root| {
        let before = snapshot(root);
        assert!(cli(&["--ephemeral", "doctor"]).contains("storage=ephemeral persistence=ephemeral"));
        let (rt, _) = config::resolve(root, false, true).unwrap();
        assert_eq!(rt.persistence.state(), PersistenceState::Ephemeral);
        let h = header(41);
        let id = &h.session_id;
        let mut store = session::Store::open(&rt, h.clone()).unwrap();
        assert_eq!(store.storage_mode(), StorageMode::Ephemeral);
        for n in 1..=3 {
            store.append(turn(n, format!("volatile {n}"))).unwrap();
            let ram = store.snapshot().clone();
            assert_eq!(ram.messages.len(), n as usize);
            assert!(matches!(store.flush(), Err(PocketError::ReadOnly)));
            assert!(store.dirty());
            assert_eq!(store.snapshot(), &ram);
            assert_eq!(snapshot(root), before);
        }
        assert_eq!(
            store.search("volatile", 10).unwrap(),
            [
                format!("{id} volatile 1"),
                format!("{id} volatile 2"),
                format!("{id} volatile 3"),
            ]
        );
        assert!(session::search(&rt, "volatile", 10).unwrap().is_empty());
        assert!(matches!(session::list(&rt, 10), Err(PocketError::ReadOnly)));
        assert!(matches!(session::load(&rt, id), Err(PocketError::ReadOnly)));
        assert!(matches!(
            session::load_partial(&rt, id),
            Err(PocketError::ReadOnly)
        ));
        drop(store);
        assert_eq!(rt.memory.used(), 0);
        assert!(!rt.paths.data_dir.try_exists().unwrap());
        assert_eq!(snapshot(root), before);
    });
}

#[test]
fn eval_42_readonly_and_removed_usb_media_latches_gracefully() {
    isolated(
        "Warning: incomplete search, session directory removed. Showing active session only.",
        |root| {
            let host = snapshot(&root.join("host"));
            for state in [PersistenceState::ReadOnly, PersistenceState::Removed] {
                let base = root.join(format!("{state:?}"));
                let rt = runtime(&base, StorageMode::UsbSafe);
                let h = header(42);
                let id = &h.session_id;
                let mut store = session::Store::open(&rt, h.clone()).unwrap();
                store.append(turn(1, "usb first")).unwrap();
                let data = &rt.paths.data_dir;
                if state == PersistenceState::Removed {
                    assert_eq!(store.flush().unwrap(), PublicationOutcome::Committed);
                    store.append(turn(2, "usb second")).unwrap();
                    let detached = base.join("detached");
                    fs::rename(data, &detached).unwrap();
                    let absent = snapshot(&base);
                    // The first search discovers removal and emits the warning.
                    assert_eq!(
                        store.search("usb", 10).unwrap(),
                        [format!("{id} usb first"), format!("{id} usb second")]
                    );
                    assert_eq!(rt.persistence.state(), state);
                    assert!(matches!(store.flush(), Err(PocketError::ReadOnly)));
                    assert!(store.dirty());
                    assert_eq!(snapshot(&base), absent);
                    fs::rename(detached, data).unwrap();
                } else {
                    // A file occupying the directory slot fails even with elevated permissions.
                    fs::create_dir(data).unwrap();
                    let occupied = data.join("sessions");
                    fs::write(&occupied, b"occupied").unwrap();
                    let blocked = snapshot(&base);
                    assert!(matches!(
                        store.flush(),
                        Err(PocketError::Denied | PocketError::Io(_))
                    ));
                    assert_eq!(rt.persistence.state(), state);
                    assert!(store.dirty());
                    assert_eq!(snapshot(&base), blocked);
                    fs::rename(occupied, data.join("preserved")).unwrap();
                    store.append(turn(2, "usb second")).unwrap();
                }
                // Making the path available again cannot revive a suspended writer.
                let restored = snapshot(&base);
                rt.persistence
                    .suspend(PersistenceState::Writable(StorageMode::UsbSafe));
                store.append(turn(3, "usb third")).unwrap();
                assert!(matches!(store.flush(), Err(PocketError::ReadOnly)));
                assert!(store.dirty());
                assert_eq!(rt.persistence.state(), state);
                assert_eq!(store.snapshot().messages.len(), 3);
                assert_eq!(
                    store.search("usb", 10).unwrap(),
                    [
                        format!("{id} usb first"),
                        format!("{id} usb second"),
                        format!("{id} usb third"),
                    ]
                );
                assert_eq!(snapshot(&base), restored);
            }
            assert_eq!(snapshot(&root.join("host")), host);
        },
    );
}

fn secret(value: &str) -> Zeroizing<String> {
    Zeroizing::new(value.to_owned())
}

fn pass() -> Zeroizing<String> {
    secret("offline-e4")
}

// Independent v1 known-answer fixture. PBKDF2-HMAC-SHA256("offline-e4", 00..0f,
// 600000), ChaCha20-Poly1305 nonce 10..1b, full header as AAD. The sorted
// pairs are gemini/e4-gemini and openai/e4-openai. Copying these sealed bytes
// avoids three expensive setup derivations in each test.
fn install_v1(rt: &RuntimeContext) -> Vec<u8> {
    let mut frame = b"PKTVAULT\x01\x01\x01\0".to_vec();
    frame.extend_from_slice(&600_000u32.to_le_bytes());
    frame.extend(0..28);
    frame.extend_from_slice(&38u32.to_le_bytes());
    frame.extend_from_slice(&[
        0xdd, 0xe2, 0xae, 0xbf, 0x3a, 0x83, 0xfc, 0x2d, 0x69, 0x6f, 0x7f, 0x77, 0x2c, 0x40, 0x5e,
        0x55, 0xae, 0xbc, 0x5a, 0x35, 0xf1, 0x8d, 0x5c, 0xc3, 0x3b, 0x39, 0x79, 0x81, 0x58, 0xf5,
        0x07, 0xe6, 0x98, 0x93, 0x13, 0x7f, 0x3e, 0x8b, 0xcc, 0x9a, 0x14, 0x22, 0xfe, 0x7a, 0x23,
        0xec, 0x43, 0x97, 0x7f, 0x80, 0xbc, 0x0f, 0x22, 0x78,
    ]);
    fs::create_dir(&rt.paths.data_dir).unwrap();
    fs::write(rt.paths.data_dir.join("secrets.enc"), &frame).unwrap();
    frame
}

fn provider(kind: ProviderKind, url: Option<&str>) -> ProviderConfig {
    ProviderConfig {
        kind,
        base_url: url.map(str::to_owned),
        model: "fixture".into(),
        context_window: 4096,
        max_output_tokens: 256,
        trusted_origin: false,
        key_env: None,
        effort: None,
        pricing: None,
    }
}

fn key(vault: &Vault, profile: &str, kind: ProviderKind) -> Result<Zeroizing<String>> {
    let cfg = provider(kind, None);
    vault.key(
        &CredentialBinding::for_route(profile, &cfg, None),
        &cfg,
        None,
    )
}

fn check_pair(vault: &Vault, openai: &str) {
    assert_eq!(vault.status().profiles, ["gemini", "openai"]);
    assert_eq!(
        &*key(vault, "openai", ProviderKind::OpenAiResponses).unwrap(),
        openai
    );
    assert_eq!(
        &*key(vault, "gemini", ProviderKind::Gemini).unwrap(),
        "e4-gemini"
    );
}

#[test]
fn eval_43_vault_v1_roundtrip_tamper_detection_and_bak_recovery() {
    let f = Fixture::new();
    let rt = runtime(&f.0, StorageMode::UsbSafe);
    let primary = rt.paths.data_dir.join("secrets.enc");
    let backup = rt.paths.data_dir.join("secrets.enc.bak");
    let previous = install_v1(&rt);
    assert!(!backup.try_exists().unwrap());
    let mut writer = Vault::open(&rt).unwrap();
    assert_eq!(
        writer.set("openai", secret("e4-rotated"), pass()).unwrap(),
        PublicationOutcome::Committed
    );
    assert_eq!(fs::read(&backup).unwrap(), previous);
    drop(writer);
    let mut rotated = Vault::open(&rt).unwrap();
    rotated.unlock(pass()).unwrap();
    check_pair(&rotated, "e4-rotated");
    drop(rotated);

    let mut bytes = fs::read(&primary).unwrap();
    assert_eq!(bytes[..16], previous[..16]);
    *bytes.last_mut().unwrap() ^= 1; // Only the authentication tag changes.
    fs::write(&primary, bytes).unwrap();
    let damaged = snapshot(&rt.paths.data_dir);
    let mut reader = Vault::open(&rt).unwrap();
    assert!(matches!(
        reader.unlock(pass()),
        Err(PocketError::VaultAuthentication)
    ));
    assert!(!reader.status().unlocked && reader.status().profiles.is_empty());
    assert!(matches!(
        key(&reader, "openai", ProviderKind::OpenAiResponses),
        Err(PocketError::VaultLocked)
    ));
    assert_eq!(snapshot(&rt.paths.data_dir), damaged);

    assert_eq!(
        reader.recover_backup(pass()).unwrap(),
        PublicationOutcome::Committed
    );
    assert_eq!(fs::read(primary).unwrap(), previous);
    assert_eq!(fs::read(backup).unwrap(), previous);
    let mut restored = Vault::open(&rt).unwrap();
    restored.unlock(pass()).unwrap();
    check_pair(&restored, "e4-openai");
}

#[test]
fn eval_44_vault_v1_origin_binding_rejects_cross_host_key_reuse() {
    let f = Fixture::new();
    let rt = runtime(&f.0, StorageMode::UsbSafe);
    install_v1(&rt);
    let before = snapshot(&rt.paths.data_dir);
    let mut vault = Vault::open(&rt).unwrap();
    vault.unlock(pass()).unwrap();
    let kind = ProviderKind::OpenAiResponses;
    let cfg = provider(kind, Some("HTTPS://API.OPENAI.COM:443/"));
    let canonical = CredentialBinding::for_route("openai", &cfg, None);
    assert_eq!(canonical.base_url, "https://api.openai.com");
    assert_eq!(&*vault.key(&canonical, &cfg, None).unwrap(), "e4-openai");

    let relay = provider(kind, Some("https://Relay.Example:8443/api/"));
    let approved = CredentialBinding::for_route("openai", &relay, None);
    assert_eq!(approved.base_url, "https://relay.example:8443/api");
    assert!(matches!(
        vault.key(&approved, &relay, None),
        Err(PocketError::Denied)
    ));
    assert_eq!(
        &*vault.key(&approved, &relay, Some(&approved)).unwrap(),
        "e4-openai"
    );
    for url in [
        "https://relay.example.other:8443/api",
        "http://relay.example:8443/api",
        "https://relay.example:8444/api",
        "https://relay.example/api",
        "https://relay.example:8443/other",
    ] {
        let changed = provider(kind, Some(url));
        let redirected = CredentialBinding::for_route("openai", &changed, None);
        // Neither keeping the old route nor reusing its confirmation is valid.
        assert!(
            matches!(
                vault.key(&approved, &changed, Some(&approved)),
                Err(PocketError::Denied)
            ),
            "{url}"
        );
        assert!(
            matches!(
                vault.key(&redirected, &changed, Some(&approved)),
                Err(PocketError::Denied)
            ),
            "{url}"
        );
    }
    let proxy = CredentialBinding::for_route("openai", &relay, Some("http://proxy.example:8080"));
    assert!(matches!(
        vault.key(&proxy, &relay, Some(&approved)),
        Err(PocketError::Denied)
    ));
    assert_eq!(snapshot(&rt.paths.data_dir), before);
}

#[test]
fn eval_45_vault_v1_delete_profile_and_wrong_passphrase_isolation() {
    let f = Fixture::new();
    let rt = runtime(&f.0, StorageMode::UsbSafe);
    let empty = snapshot(&rt.paths.exe_dir);
    let mut missing = Vault::open(&rt).unwrap();
    assert_eq!(missing.status(), VaultStatus::default());
    assert!(matches!(
        missing.unlock(pass()),
        Err(PocketError::VaultLocked)
    ));
    assert_eq!(snapshot(&rt.paths.exe_dir), empty);

    let original = install_v1(&rt);
    let mut vault = Vault::open(&rt).unwrap();
    assert_eq!(
        vault.delete("gemini", pass()).unwrap(),
        PublicationOutcome::Committed
    );
    assert_eq!(
        fs::read(rt.paths.data_dir.join("secrets.enc.bak")).unwrap(),
        original
    );
    let saved = snapshot(&rt.paths.data_dir);
    let mut fresh = Vault::open(&rt).unwrap();
    assert!(matches!(
        fresh.unlock(secret("wrong")),
        Err(PocketError::VaultAuthentication)
    ));
    assert!(!fresh.status().unlocked && fresh.status().profiles.is_empty());
    assert_eq!(snapshot(&rt.paths.data_dir), saved);
    fresh.unlock(pass()).unwrap();
    assert_eq!(fresh.status().profiles, ["openai"]);
    assert!(matches!(
        key(&fresh, "gemini", ProviderKind::Gemini),
        Err(PocketError::Config("missing vault profile"))
    ));
    assert_eq!(
        &*key(&fresh, "openai", ProviderKind::OpenAiResponses).unwrap(),
        "e4-openai"
    );

    // The authenticated generation distinguishes a wrong re-prompt from
    // the unauthenticated tag failure exercised in eval_43.
    assert!(matches!(
        fresh.delete("openai", secret("wrong")),
        Err(PocketError::WrongPassphrase)
    ));
    assert_eq!(fresh.status().profiles, ["openai"]);
    assert_eq!(
        &*key(&fresh, "openai", ProviderKind::OpenAiResponses).unwrap(),
        "e4-openai"
    );
    assert_eq!(snapshot(&rt.paths.data_dir), saved);

    // A valid empty vault is distinct from a missing or locked vault.
    assert_eq!(
        fresh.delete("openai", pass()).unwrap(),
        PublicationOutcome::Committed
    );
    assert_eq!(
        fresh.status(),
        VaultStatus {
            exists_on_disk: true,
            unlocked: true,
            profiles: vec![],
        }
    );
}

fn gzip(bytes: &[u8]) -> Vec<u8> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::fast());
    encoder.write_all(bytes).unwrap();
    encoder.finish().unwrap()
}

fn bad_crc(mut bytes: Vec<u8>) -> Vec<u8> {
    let trailer = bytes.len() - 8;
    bytes[trailer] ^= 1;
    bytes
}

#[test]
fn eval_46_session_store_rejects_oversized_and_malformed_replay_records() {
    let f = Fixture::new();
    let rt = runtime(&f.0, StorageMode::UsbSafe);
    let valid = published(&rt, 1, "untouched");
    let valid_id = &valid.snapshot().header.session_id;
    let good = fs::read(archive(&rt, valid_id)).unwrap();
    let mut store = published(&rt, 2, "verified prefix");
    let id = header(2).session_id;
    let path = archive(&rt, &id);
    let original = fs::read(&path).unwrap();
    let modified = fs::metadata(&path).unwrap().modified().unwrap();
    let prefix = member(&path);
    let accepted = store.snapshot().clone();

    // This fits the JSONL line cap but cannot be replayed under the live budget.
    let mut batch = vec![turn(2, "must stay pending"), turn(3, "x".repeat(2_400_000))];
    assert!(matches!(
        store.admit_batch(&mut batch),
        Err(PocketError::Limit("session record replay"))
    ));
    assert_eq!(batch.len(), 2);
    assert!(!store.dirty());
    assert_eq!(store.snapshot(), &accepted);
    drop(batch);

    // Keep the prefix valid. A reader must report damage even after seeing it.
    let extend = |line: &[u8]| gzip(&[prefix.as_slice(), line].concat());
    let mut long = serde_json::to_vec(&turn(2, "valid JSON padded past the line limit")).unwrap();
    long.resize(4 * 1024 * 1024 + 1, b' ');
    long.push(b'\n');
    let mut utf8 = jsonl(&[turn(2, "~")]);
    let marker = utf8.iter().position(|&b| b == b'~').unwrap();
    utf8[marker] = 0xff;
    for (bytes, reason) in [
        (extend(&long), "invalid archive record boundary"),
        (extend(&utf8), "invalid session record"),
        (extend(b"{invalid json}\n"), "invalid session record"),
        (
            original[..original.len() - 3].to_vec(),
            "archive read or gzip checksum failed",
        ),
        (
            bad_crc(original.clone()),
            "archive read or gzip checksum failed",
        ),
    ] {
        fs::write(&path, bytes).unwrap();
        let damaged = snapshot(&rt.paths.data_dir);
        assert!(matches!(session::load(&rt, &id), Err(PocketError::Protocol(s)) if s == reason));
        let partial = session::load_partial(&rt, &id).unwrap();
        assert!(partial.partial);
        assert_eq!(partial.warning, Some(reason));
        assert_eq!(partial.snapshot, accepted);
        assert_eq!(&*session::load(&rt, valid_id).unwrap(), valid.snapshot());
        assert_eq!(snapshot(&rt.paths.data_dir), damaged);
    }

    // SHA-256 is a live writer's generation check. Change only gzip MTIME,
    // preserving the inode, length, payload, CRC and filesystem timestamp.
    let mut changed = original.clone();
    changed[4] ^= 1;
    assert_ne!(Sha256::digest(&changed), Sha256::digest(&original));
    let rewrite = |bytes: &[u8]| {
        let mut file = fs::File::options().write(true).open(&path).unwrap();
        file.set_len(bytes.len() as u64).unwrap();
        file.write_all(bytes).unwrap();
        file.set_modified(modified).unwrap();
    };
    rewrite(&changed);
    assert_eq!(fs::metadata(&path).unwrap().modified().unwrap(), modified);
    assert_eq!(member(&path), prefix);
    store.append(turn(2, "retained after conflict")).unwrap();
    let changed_tree = snapshot(&rt.paths.data_dir);
    assert!(matches!(store.flush(), Err(PocketError::Conflict)));
    assert!(store.dirty());
    assert_eq!(snapshot(&rt.paths.data_dir), changed_tree);
    rewrite(&original);
    assert_eq!(store.flush().unwrap(), PublicationOutcome::Committed);
    assert_eq!(&*session::load(&rt, &id).unwrap(), store.snapshot());
    assert_eq!(fs::read(archive(&rt, valid_id)).unwrap(), good);
}

#[test]
fn eval_47_session_search_deduplication_and_corrupt_archive_resilience() {
    let bad_id = header(2).session_id;
    let warning = format!(
        "Warning: skipping unreadable session {bad_id} (archive read or gzip checksum failed)"
    );
    isolated(&warning, |root| {
        let rt = runtime(root, StorageMode::UsbSafe);
        let first = header(1).session_id;
        let last = header(3).session_id;
        let live = header(4).session_id;
        published(&rt, 1, "match first peer");
        published(&rt, 2, "match damaged peer");
        published(&rt, 3, "match last peer");
        let peer = archive(&rt, &first);
        // A surviving journal duplicates the first peer's entire archive.
        fs::write(peer.with_extension(""), member(&peer)).unwrap();
        let bad = archive(&rt, &bad_id);
        fs::write(&bad, bad_crc(fs::read(&bad).unwrap())).unwrap();

        let mut active = published(&rt, 4, "match saved");
        active
            .append(SessionRecord::Context {
                at_ms: 1002,
                messages: active.snapshot().messages.clone(),
            })
            .unwrap();
        active.append(turn(3, "match RAM only")).unwrap();
        let before = snapshot(&rt.paths.data_dir);
        let expected = [
            format!("{live} match saved"),
            format!("{live} match RAM only"),
            format!("{first} match first peer"),
            format!("{last} match last peer"),
        ];
        // The corrupt peer fills the last slot before its CRC fails. Its hit
        // must be withdrawn so the next good archive gets that slot.
        assert_eq!(active.search("match", 4).unwrap(), expected);
        assert_eq!(
            session::search_with_active(&rt, Some(active.snapshot()), "match", false, 2).unwrap(),
            expected[..2]
        );
        assert!(active.dirty());
        assert_eq!(snapshot(&rt.paths.data_dir), before);
    });
}

#[test]
fn eval_48_config_save_reload_parity_and_256kib_size_guard() {
    const LIMIT: usize = 256 * 1024;
    isolated("", |root| {
        let (rt, _) = config::resolve(root, false, false).unwrap();
        assert_eq!(rt.paths.data_dir, root.join("host").join(".pocket"));
        let path = rt.paths.data_dir.join("config.json");
        let mut cfg = Config {
            active_provider: Some("local".into()),
            providers: BTreeMap::from([(
                "local".into(),
                provider(ProviderKind::OpenAiChat, Some("https://relay.example/api")),
            )]),
            storage: Some(StorageMode::UsbSafe),
            mcp_servers: BTreeMap::from([(
                "offline".into(),
                McpServerConfig {
                    command: env::current_exe().unwrap(),
                    args: vec![String::new()],
                    enabled: false,
                },
            )]),
            ..Config::default()
        };
        let small = serde_json::to_vec(&cfg).unwrap();
        assert_eq!(
            config::save(&rt, &cfg).unwrap(),
            PublicationOutcome::Committed
        );
        assert_eq!(config::resolve(root, false, false).unwrap().1, cfg);
        // Measure actual serialized bytes including platform-specific path escaping.
        cfg.mcp_servers.get_mut("offline").unwrap().args[0] = "x".repeat(LIMIT - small.len());
        let exact = serde_json::to_vec(&cfg).unwrap();
        assert_eq!(exact.len(), LIMIT);
        #[cfg(windows)]
        let rt = {
            use std::os::windows::fs::OpenOptionsExt;
            // Allow in-place writes but deny rename. A staged replacement must
            // fail cleanly, leave the original intact and latch the old runtime.
            let reader = fs::File::options()
                .read(true)
                .share_mode(3)
                .open(&path)
                .unwrap();
            assert_eq!(
                config::save(&rt, &cfg).unwrap(),
                PublicationOutcome::Unchanged
            );
            assert_eq!(rt.persistence.state(), PersistenceState::ReadOnly);
            assert_eq!(fs::read(&path).unwrap(), small);
            assert_eq!(snapshot(&rt.paths.data_dir).len(), 2);
            drop(reader);
            config::resolve(root, false, false).unwrap().0
        };
        #[cfg(unix)]
        let mut old = fs::File::open(&path).unwrap();
        assert_eq!(
            config::save(&rt, &cfg).unwrap(),
            PublicationOutcome::Committed
        );
        #[cfg(unix)]
        {
            let mut old_bytes = Vec::new();
            old.read_to_end(&mut old_bytes).unwrap();
            assert_eq!(
                old_bytes, small,
                "the old handle must see the complete previous file"
            );
        }
        assert_eq!(fs::read(&path).unwrap(), exact);
        let (reopened, loaded) = config::resolve(root, false, false).unwrap();
        assert_eq!(loaded, cfg);
        assert_eq!(reopened.paths.storage, StorageMode::UsbSafe);
        let saved = snapshot(&rt.paths.data_dir);
        assert_eq!(saved.len(), 2);

        let mut oversized = cfg.clone();
        oversized.mcp_servers.get_mut("offline").unwrap().args[0].push('x');
        let too_large = serde_json::to_vec(&oversized).unwrap();
        assert_eq!(too_large.len(), LIMIT + 1);
        assert!(matches!(
            config::save(&rt, &oversized),
            Err(PocketError::Limit("config size"))
        ));
        assert_eq!(snapshot(&rt.paths.data_dir), saved);
        let mut invalid = cfg.clone();
        invalid.limits.max_rounds = 0;
        assert!(matches!(
            config::save(&rt, &invalid),
            Err(PocketError::Config(
                "invalid concurrency, rounds or timeout"
            ))
        ));
        assert_eq!(snapshot(&rt.paths.data_dir), saved);
        let mut dense = cfg.clone();
        dense.mcp_servers.get_mut("offline").unwrap().args = vec![String::new(); 55_000];
        assert!(serde_json::to_vec(&dense).unwrap().len() < LIMIT);
        assert!(matches!(
            config::save(&rt, &dense),
            Err(PocketError::Limit("config structure"))
        ));
        assert_eq!(snapshot(&rt.paths.data_dir), saved);

        // Exercise the loader's independent guards in a second, disposable home.
        let other = root.join("bad-home");
        fs::create_dir_all(other.join(".pocket")).unwrap();
        for (bytes, error) in [
            (too_large.as_slice(), "limit (config size)"),
            (
                br#"{"storage":null,"storage":null}"#,
                "config (invalid config JSON)",
            ),
        ] {
            fs::write(other.join(".pocket").join("config.json"), bytes).unwrap();
            let before = snapshot(&other);
            let out = Command::new(env!("CARGO_BIN_EXE_pocket-agent"))
                .env("HOME", &other)
                .env("USERPROFILE", &other)
                .arg("doctor")
                .output()
                .unwrap();
            assert!(!out.status.success());
            assert_eq!(String::from_utf8_lossy(&out.stderr).trim(), error);
            assert_eq!(snapshot(&other), before);
        }
        assert_eq!(config::resolve(root, false, false).unwrap().1, cfg);
        assert_eq!(snapshot(&rt.paths.data_dir), saved);
    });
}

const FIRST: &str = "019bf7b1-2dd4-7c43-8b41-000000000049";
const SECOND: &str = "019bf7b1-2dd4-7c43-8b41-000000000050";

fn rollout(source: &Path, minute: u8, id: &str, rows: &str) {
    let day = source.join("2026/12/30");
    fs::create_dir_all(&day).unwrap();
    let path = day.join(format!("rollout-2026-12-30T10-{minute:02}-00-{id}.jsonl"));
    let meta = serde_json::json!({
        "timestamp": format!("2026-12-30T10:{minute:02}:00.000Z"),
        "type": "session_meta",
        "payload": {"id": id, "cwd": "/fixture", "originator": "codex_cli_rs"},
    });
    fs::write(path, format!("{meta}\n{rows}")).unwrap();
}

#[test]
fn eval_49_migrate_codex_readonly_never_mutates_source_tree() {
    isolated("", |root| {
        let source = root.join("history").join("sessions");
        rollout(
            &source,
            0,
            FIRST,
            r#"{"timestamp":"2026-12-30T10:00:01.000Z","type":"response_item","payload":{"type":"message","role":"user","content":[{"type":"input_text","text":"Check Atlas"}]}}
{"type":"event_msg","payload":{"type":"user_message","message":"Check Atlas"}}
{"type":"response_item","payload":{"type":"function_call","name":"read_file","call_id":"call_1","arguments":"{\"path\":\"notes.txt\"}"}}
{"type":"response_item","payload":{"type":"function_call_output","call_id":"call_1","output":"first\nsecond"}}
{"type":"response_item","payload":{"type":"message","role":"assistant","content":[{"type":"output_text","text":"Reviewed \"Atlas\"."}]}}
{"type":"event_msg","payload":{"type":"user_message","message":"下一步？"}}
{"type":"event_msg","payload":{"type":"agent_message","message":"Done."}}
"#,
        );
        rollout(
            &source,
            1,
            SECOND,
            r#"{"type":"event_msg","payload":{"type":"user_message","message":"Unrelated peer"}}
"#,
        );
        fs::write(source.join("index.txt"), b"unrelated sidecar").unwrap();
        let original = snapshot(&source);
        assert_eq!(original.values().filter(|s| s.sha256.is_some()).count(), 3);
        let before = snapshot(root);
        let list = cli(&["migrate-codex", "--source", "history/sessions", "list"]);
        assert_eq!(list.lines().collect::<Vec<_>>(), [FIRST, SECOND]);
        assert_eq!(snapshot(root), before);
        let hits = cli(&[
            "migrate-codex",
            "--source",
            "history/sessions",
            "search",
            "Atlas",
        ]);
        assert_eq!(
            hits.lines().collect::<Vec<_>>(),
            [
                format!("{FIRST} Check Atlas"),
                format!("{FIRST} Reviewed \"Atlas\"."),
            ]
        );
        assert_eq!(snapshot(root), before);
        let report = cli(&[
            "migrate-codex",
            "--source",
            "history/sessions",
            "export",
            FIRST,
        ]);
        assert_eq!(snapshot(&source), original);

        let (rt, _) = config::resolve(root, false, false).unwrap();
        let sessions = session::list(&rt, 10).unwrap();
        assert_eq!(sessions.len(), 1);
        let id = &sessions[0].header.session_id;
        assert!(valid_session_id(id));
        assert_eq!(report.trim(), format!("exported {FIRST} {id}"));
        assert_eq!(snapshot(&rt.paths.data_dir).len(), 3); // root, sessions, archive
        assert!(member(&archive(&rt, id)).ends_with(b"\n"));
        let loaded = session::load(&rt, id).unwrap();
        assert!(!loaded.partial && loaded.warning.is_none());
        assert_eq!(loaded.ledger, CostLedger::default());
        assert_eq!(
            loaded.messages,
            [
                Message::text(Role::User, "Check Atlas"),
                Message {
                    role: Role::Assistant,
                    content: vec![ContentBlock::ToolCall(ToolCall {
                        id: "call_1".into(),
                        name: "read_file".into(),
                        arguments: serde_json::Map::from_iter([(
                            "path".into(),
                            "notes.txt".into()
                        )]),
                        native_id: None,
                        thought_signature: None,
                    })],
                    replay: None,
                },
                Message::tool(ToolResult {
                    call_id: "call_1".into(),
                    tool_name: Some("read_file".into()),
                    output: "first\nsecond".into(),
                    is_error: false,
                    truncated: false,
                }),
                Message::text(Role::Assistant, "Reviewed \"Atlas\"."),
                Message::text(Role::User, "下一步？"),
                Message::text(Role::Assistant, "Done."),
            ]
        );
        assert_eq!(snapshot(&source), original);
    });
}

#[test]
fn eval_50_migrate_codex_rejects_unsafe_ids_and_ambiguous_exports() {
    let f = Fixture::new();
    let rt = runtime(&f.0, StorageMode::UsbSafe);
    let source = f.0.join("sessions");
    let row = r#"{"type":"event_msg","payload":{"type":"user_message","message":"fixture"}}
"#;
    rollout(&source, 1, FIRST, row);
    rollout(&source, 2, SECOND, row);
    let before = snapshot(&f.0);
    assert_eq!(
        session::migrate_codex(&rt, &source, "", None).unwrap(),
        [FIRST, SECOND]
    );

    // Exercise the crate-private valid_migration_id via the public export boundary.
    let export = |id: &str| session::migrate_codex(&rt, &source, "", Some(id));
    for id in [
        "",
        &"a".repeat(129),
        "a/b",
        r"a\b",
        "..",
        "a..b",
        "会话",
        "a b",
        "a\0b",
    ] {
        assert!(
            matches!(export(id), Err(PocketError::Config("invalid rollout ID"))),
            "{id:?}"
        );
        assert_eq!(snapshot(&f.0), before);
    }
    // Only an exact metadata ID may select a source. Even a shared prefix
    // is simply absent. Two identical metadata IDs instead cause a conflict.
    let prefix = "019bf7b1-2dd4";
    assert!(FIRST.starts_with(prefix) && SECOND.starts_with(prefix));
    for id in [prefix, "missing", "a", &"Z_".repeat(64)] {
        assert!(
            matches!(export(id), Err(PocketError::Config("rollout ID not found"))),
            "{id}"
        );
        assert_eq!(snapshot(&f.0), before);
    }
    let ephemeral = RuntimeContext::new(RuntimePaths {
        storage: StorageMode::Ephemeral,
        ..(*rt.paths).clone()
    });
    assert!(matches!(
        session::migrate_codex(&ephemeral, &source, "", Some(FIRST)),
        Err(PocketError::ReadOnly)
    ));
    assert_eq!(snapshot(&f.0), before);

    rollout(&source, 3, FIRST, row);
    let duplicates = snapshot(&f.0);
    assert!(matches!(export(FIRST), Err(PocketError::Conflict)));
    assert_eq!(snapshot(&f.0), duplicates);
    assert!(!rt.paths.data_dir.try_exists().unwrap());
}
