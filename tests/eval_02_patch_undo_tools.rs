//! Offline evaluations of the real workspace tools, in-memory undo and dispatcher.
use flate2::{write::GzEncoder, Compression};
use pocket_agent::{
    session, tools,
    types::{self, *},
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::VecDeque;
use std::fmt::Write as _;
use std::fs;
use std::io::{Read, Write};
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::sync::{
    atomic::{AtomicBool, AtomicUsize, Ordering},
    Arc, Condvar, Mutex,
};
use std::time::{Duration, Instant};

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

struct Temp(PathBuf);

impl Temp {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let base = std::env::current_dir().unwrap().join("target");
        fs::create_dir_all(&base).unwrap();
        loop {
            let n = NEXT.fetch_add(1, Ordering::Relaxed);
            let path = base.join(format!("eval02-{}-{n}", std::process::id()));
            match fs::create_dir(&path) {
                Ok(()) => return Self(path),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => panic!("create {path:?}: {e}"),
            }
        }
    }
}

impl Drop for Temp {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

struct Fixture {
    rt: RuntimeContext,
    tools: Vec<Arc<dyn Tool>>,
    store: Arc<dyn CheckpointStore>,
    cancelled: AtomicBool,
    // Drop the pinned workspace handles before removing this exclusive directory.
    dir: Temp,
}

impl Fixture {
    fn new() -> Self {
        let dir = Temp::new();
        let rt = RuntimeContext::new(RuntimePaths {
            workspace: dir.0.clone(),
            exe_dir: dir.0.clone(),
            data_dir: dir.0.join(".pocket"),
            portable: false,
            storage: StorageMode::Ephemeral,
        });
        let ws = tools::Workspace::open(&rt).unwrap();
        Self {
            rt,
            tools: tools::builtins(ws.clone(), Arc::new(Offline)).unwrap(),
            store: tools::checkpoints(ws).unwrap(),
            cancelled: AtomicBool::new(false),
            dir,
        }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.0.join(name)
    }

    fn write(&self, name: &str, data: impl AsRef<[u8]>) {
        let path = self.path(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, data).unwrap();
    }

    fn check_file(&self, name: &str, expected: Option<&[u8]>) {
        let path = self.path(name);
        match expected {
            Some(bytes) => {
                let actual = fs::read(path).unwrap();
                assert_eq!(actual.len(), bytes.len(), "{name}");
                assert!(actual == bytes, "contents differ for {name}");
            }
            None => assert!(!path.try_exists().unwrap(), "{name} should be absent"),
        }
    }

    fn control(&self) -> RunControl<'_> {
        RunControl {
            cancelled: &self.cancelled,
            deadline: Instant::now() + Duration::from_secs(30),
        }
    }

    fn context(&self) -> ToolContext<'_> {
        ToolContext {
            control: self.control(),
            memory: &self.rt.memory,
            output_limit: MAX_TOOL_OUTPUT_BYTES,
            worker_budget: NonZeroUsize::new(4).unwrap(),
            checkpoints: self.store.as_ref(),
            redirects: &Offline,
        }
    }

    fn plan(&self, name: &str, args: Value) -> Result<Box<dyn PreparedCall>> {
        let tool = self.tools.iter().find(|t| t.spec().name == name).unwrap();
        tool.prepare(
            &PrepareContext {
                control: self.control(),
                memory: &self.rt.memory,
            },
            &call("eval", name, args),
        )
    }

    fn run(&self, name: &str, args: Value) -> Result<ToolResult> {
        let result = self.plan(name, args)?.execute(&self.context())?;
        assert_eq!(result.call_id, "eval");
        assert_eq!(result.tool_name.as_deref(), Some(name));
        assert!(!result.is_error, "{}", result.output);
        assert!(result.output.len() <= MAX_TOOL_OUTPUT_BYTES);
        Ok(result)
    }

    fn patch(&self, body: &str) -> Result<String> {
        let patch = format!("*** Begin Patch\n{body}*** End Patch\n");
        let result = self.run("apply_patch", json!({"patch":patch}))?;
        assert!(!result.truncated);
        Ok(result.output)
    }

    fn apply(&self, changes: &[(&str, Option<&[u8]>)]) -> Result<CheckpointId> {
        let batch: Vec<_> = changes
            .iter()
            .map(|&(name, replacement)| FileMutation {
                path: Path::new(name),
                expected: file_state(&self.path(name)),
                replacement,
            })
            .collect();
        self.store.apply(&batch, self.control())
    }

    fn stats(&self, count: usize) -> CheckpointStats {
        let stats = self.store.stats();
        assert_eq!(stats.count, count);
        assert_eq!(stats.max_count, 64);
        assert_eq!(stats.max_bytes, 2 * 1024 * 1024);
        assert!(stats.used_bytes <= stats.max_bytes);
        assert_eq!(stats.used_bytes == 0, count == 0);
        assert_eq!(self.rt.memory.used(), stats.used_bytes);
        assert!(stats.degraded_paths.is_empty());
        stats
    }

    fn preview(&self, count: usize) -> UndoPreview {
        self.store
            .preview_undo(NonZeroUsize::new(count).unwrap())
            .unwrap()
    }

    fn unavailable(&self, count: usize) {
        assert!(matches!(
            self.store.preview_undo(NonZeroUsize::new(count).unwrap()),
            Err(PocketError::Tool("undo selection unavailable"))
        ));
    }

    fn undo(&self, ids: &[CheckpointId]) {
        let preview = self.preview(ids.len());
        assert_eq!(preview.ids, ids);
        assert_eq!(self.store.undo(&preview, self.control()).unwrap(), ids);
    }
}

fn call(id: &str, name: &str, args: Value) -> ToolCall {
    ToolCall {
        id: id.into(),
        name: name.into(),
        arguments: args.as_object().unwrap().clone(),
        native_id: None,
        thought_signature: None,
    }
}

// Build the public FileMutation precondition from one open handle, independently
// of the checkpoint engine. The identity includes the full Windows file ID.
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
    struct Info {
        attributes: u32,
        created: [u32; 2],
        accessed: [u32; 2],
        written: [u32; 2],
        volume: u32,
        size: [u32; 2],
        links: u32,
        high: u32,
        low: u32,
    }
    #[repr(C)]
    #[derive(Default)]
    struct FileId {
        volume: u64,
        id: [u8; 16],
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn GetFileInformationByHandle(h: RawHandle, info: *mut Info) -> i32;
        fn GetFileInformationByHandleEx(
            h: RawHandle,
            class: u32,
            info: *mut FileId,
            size: u32,
        ) -> i32;
    }
    let h = file.as_raw_handle();
    let mut info = Info::default();
    let mut full = FileId::default();
    // SAFETY: file owns h and both writable buffers match their Win32 layouts
    // (BY_HANDLE_FILE_INFORMATION and FILE_ID_INFO, class 18).
    let extended = unsafe {
        assert_ne!(GetFileInformationByHandle(h, &mut info), 0);
        GetFileInformationByHandleEx(h, 18, &mut full, size_of::<FileId>() as u32)
    };
    let identity = if extended != 0 {
        FileIdentity {
            volume: full.volume,
            file: u128::from_le_bytes(full.id),
        }
    } else {
        FileIdentity {
            volume: info.volume.into(),
            file: (u128::from(info.high) << 32) | u128::from(info.low),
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
        sha256: Sha256::digest(bytes).into(),
    }
}

#[test]
fn eval_14_multifile_apply_patch_add_update_delete_and_full_undo() {
    let f = Fixture::new();
    let crlf = "\u{feff}header\r\nbefore\r\nend";
    let lf = "alpha\n旧\nomega\n";
    let deleted = b"\xff\0gone\r\n";
    f.write("crlf.txt", crlf);
    f.write("lf.txt", lf);
    f.write("gone.bin", deleted);
    let body = concat!(
        "*** Add File: nested/sub/new.txt\n+one\n+two\n",
        "*** Update File: crlf.txt\n@@ header\n-before\n+after\n+extra\n",
        "*** Update File: lf.txt\n@@\n alpha\n-旧\n+新\n omega\n",
        "*** Delete File: gone.bin\n"
    );
    assert_eq!(f.patch(body).unwrap(), "Applied 4 file(s). Checkpoint 1.");
    f.check_file(
        "crlf.txt",
        Some("\u{feff}header\r\nafter\r\nextra\r\nend".as_bytes()),
    );
    f.check_file("lf.txt", Some("alpha\n新\nomega\n".as_bytes()));
    f.check_file("nested/sub/new.txt", Some(b"one\ntwo\n"));
    f.check_file("gone.bin", None);
    f.stats(1);
    assert_eq!(
        f.preview(1).paths,
        ["crlf.txt", "gone.bin", "lf.txt", "nested/sub/new.txt"].map(PathBuf::from)
    );
    f.undo(&[1]);
    f.check_file("crlf.txt", Some(crlf.as_bytes()));
    f.check_file("lf.txt", Some(lf.as_bytes()));
    f.check_file("gone.bin", Some(deleted));
    f.check_file("nested/sub/new.txt", None);
    assert!(!f.path("nested").try_exists().unwrap());
    f.stats(0);
}

#[test]
fn eval_15_chained_16_step_undo_and_partial_rewind() {
    let f = Fixture::new();
    let names = ["a", "b", "c", "d", "e", "f"];
    let initial = names.map(|name| format!("{name}:0\n"));
    for (name, bytes) in names.iter().zip(&initial) {
        f.write(name, bytes);
    }
    let check = |state: &[String; 6]| {
        for (name, expected) in names.iter().zip(state) {
            f.check_file(name, Some(expected.as_bytes()));
        }
    };
    let edit = |previous: &[String; 6], n: usize| {
        let mut next = previous.clone();
        let mut body = String::new();
        for i in [n % 6, (n + 1) % 6, (n + 3) % 6] {
            let name = names[i];
            next[i] = format!("{name}:{n}\n");
            write!(
                body,
                "*** Update File: {name}\n@@\n-{}+{}",
                previous[i], next[i]
            )
            .unwrap();
        }
        assert_eq!(
            f.patch(&body).unwrap(),
            format!("Applied 3 file(s). Checkpoint {n}.")
        );
        check(&next);
        next
    };
    let mut snapshots = vec![initial];
    for n in 1..=16 {
        snapshots.push(edit(&snapshots[n - 1], n));
        f.stats(n);
    }
    for n in (7..=16).rev() {
        f.undo(&[n as u64]);
        check(&snapshots[n - 1]);
        f.stats(n - 1);
    }
    let branch = edit(&snapshots[6], 17);
    edit(&branch, 18);
    f.stats(8);
    f.unavailable(9);
    f.undo(&[18, 17, 6, 5, 4, 3, 2, 1]);
    check(&snapshots[0]);
    f.stats(0);
}

#[test]
fn eval_16_external_drift_detection_blocks_destructive_undo() {
    let f = Fixture::new();
    f.write("z", "original\n");
    f.patch(concat!(
        "*** Add File: a\n+keep\n",
        "*** Update File: z\n@@\n-original\n+internal\n"
    ))
    .unwrap();
    let preview = f.preview(1);
    let stats = f.stats(1);
    let first = file_state(&f.path("a"));
    let path = f.path("z");
    let modified = fs::metadata(&path).unwrap().modified().unwrap();
    let mut expected = file_state(&path);
    let FileState::Present { sha256, .. } = &mut expected else {
        panic!("patch did not publish z");
    };
    assert_eq!(*sha256, <[u8; 32]>::from(Sha256::digest(b"internal\n")));
    *sha256 = Sha256::digest(b"external\n").into();
    // Keep identity, length and last-write time fixed so only the digest differs.
    f.write("z", "external\n");
    fs::File::options()
        .write(true)
        .open(&path)
        .unwrap()
        .set_modified(modified)
        .unwrap();
    assert_eq!(file_state(&path), expected);
    assert!(matches!(
        f.store.undo(&preview, f.control()),
        Err(PocketError::Conflict)
    ));
    f.check_file("z", Some(b"external\n"));
    assert_eq!(file_state(&path), expected);
    assert_eq!(file_state(&f.path("a")), first);
    assert_eq!(f.stats(1), stats);
    assert_eq!(f.preview(1), preview);
}

// Independent gzip framing with the same input chunk boundaries as the store.
fn gzip_len(bytes: &[u8]) -> usize {
    let mut gzip = GzEncoder::new(Vec::new(), Compression::fast());
    for chunk in bytes.chunks(32 * 1024) {
        gzip.write_all(chunk).unwrap();
    }
    gzip.finish().unwrap().len()
}

#[test]
fn eval_17_zero_byte_and_binary_safe_file_checkpoints() {
    let f = Fixture::new();
    let raw = b"\xff\0\x80\r\n".repeat(16_384);
    let mut edited = raw.clone();
    edited[32_768] ^= 1;
    let stages: [[Option<&[u8]>; 2]; 6] = [
        [None, None],
        [Some(b""), Some(&raw)],
        [Some(&raw), Some(&edited)],
        [Some(&edited), Some(b"")],
        [Some(b""), Some(&raw)],
        [None, None],
    ];
    let names = ["left.bin", "right.bin"];
    let check = |i: usize| {
        for (path, bytes) in names.into_iter().zip(stages[i]) {
            f.check_file(path, bytes);
        }
    };
    let mut charges = vec![0];
    for (i, pair) in stages.windows(2).enumerate() {
        if i == 1 {
            // A digest mismatch alone must reject both empty and binary inputs.
            for name in names {
                let mut expected = file_state(&f.path(name));
                let FileState::Present { sha256, .. } = &mut expected else {
                    panic!("missing {name}");
                };
                sha256[0] ^= 1;
                let change = FileMutation {
                    path: Path::new(name),
                    expected,
                    replacement: None,
                };
                assert!(matches!(
                    f.store.apply(&[change], f.control()),
                    Err(PocketError::Conflict)
                ));
                check(i);
                assert_eq!(f.stats(i).used_bytes, charges[i]);
            }
        }
        let id = f
            .apply(&[(names[0], pair[1][0]), (names[1], pair[1][1])])
            .unwrap();
        assert_eq!(id, (i + 1) as u64);
        check(i + 1);
        let used = f.stats(i + 1).used_bytes;
        // The create-only entry measures metadata for this pair of paths.
        if i > 0 {
            let compressed: usize = pair[0].iter().flatten().map(|b| gzip_len(b)).sum();
            assert_eq!(used - charges[i], charges[1] + compressed);
        }
        charges.push(used);
    }
    assert!(charges[5] < raw.len());
    for i in (1..stages.len()).rev() {
        f.undo(&[i as u64]);
        check(i - 1);
        assert_eq!(f.stats(i - 1).used_bytes, charges[i - 1]);
    }
}

// Fixed xorshift64 streams give reproducible, poorly compressible payloads.
fn noise(mut seed: u64, len: usize) -> Vec<u8> {
    let mut bytes = vec![0; len];
    let (chunks, tail) = bytes.as_chunks_mut::<8>();
    assert!(tail.is_empty());
    for chunk in chunks {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        *chunk = seed.to_le_bytes();
    }
    bytes
}

#[test]
fn eval_18_checkpoint_2mib_budget_eviction_preserves_newest_chain() {
    let f = Fixture::new();
    let mut mixed = noise(19, 380 * 1024);
    mixed.resize(512 * 1024, 0);
    let images = [noise(17, 380 * 1024), mixed];
    let compressed = images.each_ref().map(|bytes| gzip_len(bytes));
    let image = |id: usize| images[id % 2].as_slice();
    let publish = |id: usize| {
        let changes = [("blob", Some(image(id))), ("step", Some(&[id as u8][..]))];
        assert_eq!(f.apply(&changes).unwrap(), id as u64);
        f.check_file("blob", Some(image(id)));
        f.check_file("step", Some(&[id as u8]));
    };

    publish(1);
    let metadata = f.stats(1).used_bytes;
    let mut retained = VecDeque::from([metadata]);
    let mut used = metadata;
    let last = 12;
    for id in 2..=last {
        publish(id);
        let old = id - 1;
        let cost = metadata + compressed[old % 2] + gzip_len(&[old as u8]);
        retained.push_back(cost);
        used += cost;
        // Five large members fit with room for the small step and metadata.
        // Once both blobs are present the reverse blob must share an owner.
        while used > MAX_CHECKPOINT_BYTES {
            used -= retained.pop_front().unwrap();
        }
        assert_eq!(f.stats(retained.len()).used_bytes, used);
        let ids = (id - retained.len() + 1..=id)
            .rev()
            .map(|v| v as u64)
            .collect::<Vec<_>>();
        assert_eq!(f.preview(retained.len()).ids, ids);
        f.unavailable(retained.len() + 1);
    }
    assert_eq!(retained.len(), 5);
    assert!(used + compressed[last % 2] > MAX_CHECKPOINT_BYTES);
    for id in (last + 1 - retained.len()..=last).rev() {
        let cost = retained.pop_back().unwrap();
        f.undo(&[id as u64]);
        f.check_file("blob", Some(image(id - 1)));
        f.check_file("step", Some(&[(id - 1) as u8]));
        used -= cost;
        assert_eq!(f.stats(retained.len()).used_bytes, used);
    }
    f.unavailable(1);
}

#[test]
fn eval_19_oversized_irreversible_edit_rejected_before_publication() {
    let f = Fixture::new();
    let before = noise(23, MAX_CHECKPOINT_BYTES / 2);
    let after = noise(29, MAX_CHECKPOINT_BYTES / 2 + 32 * 1024);
    f.write("large", &before);
    f.patch("*** Add File: first\n+original\n").unwrap();
    let stats = f.stats(1);
    let preview = f.preview(1);
    let files = ["first", "large"].map(|p| file_state(&f.path(p)));

    // Each side fits by itself. Keeping the preimage and backing up the
    // postimage for a compensating undo would exceed the combined ceiling.
    let rejected = f.apply(&[
        ("first", Some(b"changed")),
        ("new/sub/item", Some(b"new")),
        ("large", Some(&after)),
    ]);
    assert!(matches!(
        rejected,
        Err(PocketError::Limit("undo recovery capacity"))
    ));
    // Even a create with no preimage needs space to reverse its publication.
    let oversized = noise(31, MAX_CHECKPOINT_BYTES + 64 * 1024);
    assert!(matches!(
        f.apply(&[("new/oversized", Some(&oversized))]),
        Err(PocketError::Limit("checkpoint"))
    ));
    assert_eq!(["first", "large"].map(|p| file_state(&f.path(p))), files);
    f.check_file("first", Some(b"original\n"));
    f.check_file("large", Some(&before));
    assert!(!f.path("new").try_exists().unwrap());
    assert_eq!(fs::read_dir(&f.dir.0).unwrap().count(), 2);
    assert_eq!(f.stats(1), stats);
    assert_eq!(f.preview(1), preview);
    assert_eq!(f.store.undo(&preview, f.control()).unwrap(), [1]);
    f.check_file("first", None);
    assert_eq!(
        f.patch("*** Add File: first\n+retry\n").unwrap(),
        "Applied 1 file(s). Checkpoint 2."
    );
    f.undo(&[2]);
    f.stats(0);
}

#[test]
fn eval_20_ring_64_capacity_rollover_and_integrity() {
    let f = Fixture::new();
    f.write("counter", "0\n");
    for id in 1..=70 {
        let body = format!("*** Update File: counter\n@@\n-{}\n+{id}\n", id - 1);
        assert_eq!(
            f.patch(&body).unwrap(),
            format!("Applied 1 file(s). Checkpoint {id}.")
        );
        f.check_file("counter", Some(format!("{id}\n").as_bytes()));
        let count = id.min(64);
        let stats = f.stats(count);
        assert!(stats.used_bytes < stats.max_bytes / 2);
        assert_eq!(
            f.preview(count).ids.last(),
            Some(&((id - count + 1) as u64))
        );
    }
    assert_eq!(f.preview(64).ids, (7..=70).rev().collect::<Vec<_>>());
    f.unavailable(65);
    for id in (7..=70).rev() {
        f.undo(&[id]);
        f.check_file("counter", Some(format!("{}\n", id - 1).as_bytes()));
        f.stats(id as usize - 7);
    }
    f.unavailable(1);
    f.check_file("counter", Some(b"6\n"));
}

#[test]
fn eval_21_read_file_line_ranges_utf8_boundaries_and_truncation() {
    let f = Fixture::new();
    // The first character after the ASCII prefix crosses an 8192-byte read.
    let first = format!("{}🧭\r\n", "x".repeat(8191));
    f.write("text", format!("{first}π雪🧭\nlast"));
    f.write("empty", []);
    f.write("long", "文".repeat(MAX_TOOL_OUTPUT_BYTES));
    f.write("zero.bin", b"ok\n\0data");
    f.write("bad.bin", b"ok\n\xff");
    let read = |args| f.run("read_file", args);
    for (args, expected) in [
        (json!({"path":"text","end_line":1}), first.as_str()),
        (
            json!({"path":"text","start_line":2,"end_line":2}),
            "π雪🧭\n",
        ),
        (
            json!({"path":"text","start_line":2,"end_line":99}),
            "π雪🧭\nlast",
        ),
        (json!({"path":"text","start_line":u64::MAX}), ""),
        (json!({"path":"long","start_line":2}), ""),
        (json!({"path":"empty"}), ""),
    ] {
        let result = read(args).unwrap();
        assert_eq!(result.output, expected);
        assert!(!result.truncated);
    }
    let result = read(json!({"path":"long"})).unwrap();
    assert!(result.truncated);
    assert_eq!(result.output, "文".repeat(MAX_TOOL_OUTPUT_BYTES / 3));
    let mut ctx = f.context();
    ctx.output_limit = 7;
    let result = f
        .plan("read_file", json!({"path":"text","start_line":2}))
        .unwrap()
        .execute(&ctx)
        .unwrap();
    assert_eq!(result.output, "π雪");
    assert!(result.truncated);
    for args in [
        json!({"path":"text","start_line":0}),
        json!({"path":"text","start_line":3,"end_line":2}),
    ] {
        assert!(matches!(
            read(args),
            Err(PocketError::Tool("invalid line range"))
        ));
    }
    assert!(matches!(
        read(json!({"path":"zero.bin"})),
        Err(PocketError::Tool("binary file"))
    ));
    assert!(matches!(
        read(json!({"path":"bad.bin"})),
        Err(PocketError::Tool("invalid UTF-8"))
    ));
    f.stats(0);
}

#[test]
fn eval_22_search_files_deep_tree_ranking_and_result_cap() {
    let f = Fixture::new();
    let text = "head\nneedle.42\r\n3\n4\n5\n6\n7\n8\n9\nneedleX42\n";
    // Six decoys and 394 eligible files, all six directories below the root.
    for dir in [".git", "TaRGeT", "node_modules", ".pocket"] {
        f.write(&format!("{dir}/b/c/d/e/f/trap.rs"), text);
    }
    f.write("a/b/c/d/e/f/other.txt", text);
    f.write("a/b/c/d/e/f/binary.rs", format!("{text}\0"));
    let mut paths = Vec::new();
    for i in (0..394).rev() {
        // Ordinary dot directories are searchable, unlike .git and .pocket.
        let group = if i == 0 {
            ".hidden".into()
        } else {
            format!("tree{:02}", i % 20)
        };
        let path = format!("{group}/b/c/d/e/f/item{i:03}.rs");
        f.write(&path, text);
        paths.push(path);
    }
    paths.sort();
    let mut literal = Vec::new();
    let mut regex = Vec::new();
    for path in paths {
        let row = format!("{path}:2:needle.42\n");
        literal.push(row.clone());
        regex.push(row);
        regex.push(format!("{path}:10:needleX42\n"));
    }
    for (mode, query, rows, limit) in [
        ("literal", "needle.42", &literal, 3),
        ("regex", "^needle[.X]42$", &regex, 7),
        ("literal", "needle.42", &literal, literal.len()),
        ("regex", "^needle[.X]42$", &regex, 7),
    ] {
        let result = f
            .run(
                "search_files",
                json!({
                    "path":".", "query":query, "mode":mode, "glob":"**/*.rs", "limit":limit
                }),
            )
            .unwrap();
        assert_eq!(result.output, rows[..limit].concat());
        assert_eq!(result.truncated, rows.len() > limit);
        f.stats(0);
    }
}

#[test]
fn eval_23_search_files_under_tight_memory_budget_falls_back_to_caller() {
    let f = Fixture::new();
    f.write("a/b/c/d/b.txt", "hit\nskip\nhit\n");
    f.write("a/b/c/d/a.txt", "skip\nhit");
    let memory = &f.rt.memory;
    let traversal = 256 * 1024;
    for available in [traversal - 1, traversal] {
        let mut plan = f
            .plan("search_files", json!({"path":".","query":"hit"}))
            .unwrap();
        plan.admit_scratch(memory).unwrap();
        let held = memory
            .reserve(MAX_LIVE_BYTES - memory.used() - available)
            .unwrap();
        assert!(matches!(
            memory.reserve(MIN_WORKER_STACK_BYTES),
            Err(PocketError::Limit("live memory"))
        ));
        let ctx = f.context();
        assert!(ctx.worker_budget.get() > 1);
        let outcome = plan.execute(&ctx);
        // Four nested ReadDirs need exactly 256 KiB beyond mandatory scratch.
        if available < traversal {
            assert!(matches!(outcome, Err(PocketError::Limit("live memory"))));
        } else {
            let result = outcome.unwrap();
            assert!(!result.is_error && !result.truncated);
            assert_eq!(
                result.output,
                "a/b/c/d/a.txt:2:hit\na/b/c/d/b.txt:1:hit\na/b/c/d/b.txt:3:hit\n"
            );
        }
        assert_eq!(memory.used(), held.bytes());
        drop(held);
        f.stats(0);
    }
}

#[test]
fn eval_24_search_files_regex_complex_pattern_bounded_execution() {
    let f = Fixture::new();
    // Long near misses stress ambiguous alternatives without hitting the
    // 64 KiB line-skip path. Short positives follow all the near misses.
    let miss = format!("{}!\n", "a".repeat(16 * 1024));
    f.write(
        "stress",
        format!("{}aaaab\nababc123\naac42\n", miss.repeat(12)),
    );
    let held =
        f.rt.memory
            .reserve(MAX_LIVE_BYTES - 2 * 1024 * 1024)
            .unwrap();
    for (pattern, expected) in [
        ("^(?:a|aa|aaa|aaaa)+b$", "stress:13:aaaab\n"),
        (
            "^(?:(?:a+)+|(?:ab|abab){2,6})c[0-9]{2,4}$",
            "stress:14:ababc123\nstress:15:aac42\n",
        ),
    ] {
        let ctx = f.context();
        let result = f
            .plan(
                "search_files",
                json!({
                    "path":".","mode":"regex","query":pattern,"limit":4
                }),
            )
            .unwrap()
            .execute(&ctx)
            .unwrap();
        ctx.control.remaining().unwrap();
        assert_eq!(result.output, expected);
        assert!(!result.is_error && !result.truncated);
        assert_eq!(f.rt.memory.used(), held.bytes());
    }
    assert!(matches!(
        f.plan(
            "search_files",
            json!({"path":".","mode":"regex","query":"(?:a|ab){50000}"})
        ),
        Err(PocketError::Tool("invalid or oversized regex"))
    ));
    drop(held);
    f.stats(0);
}

// Hold each search result until its paired read finishes. The agent still
// owns scheduling, scratch admission and ordering across worker groups.
#[derive(Default)]
struct Completions {
    finished: Mutex<Vec<(String, std::thread::ThreadId)>>,
    changed: Condvar,
}

struct TracedTool(Arc<dyn Tool>, Arc<Completions>);
struct TracedPlan(Box<dyn PreparedCall>, Arc<Completions>);

impl Tool for TracedTool {
    fn spec(&self) -> &ToolSpec {
        self.0.spec()
    }

    fn prepare(&self, ctx: &PrepareContext<'_>, call: &ToolCall) -> Result<Box<dyn PreparedCall>> {
        Ok(Box::new(TracedPlan(
            self.0.prepare(ctx, call)?,
            self.1.clone(),
        )))
    }
}

impl PreparedCall for TracedPlan {
    fn scope(&self) -> &ApprovalScope {
        self.0.scope()
    }

    fn admit_scratch(&mut self, memory: &Arc<MemoryBudget>) -> Result<()> {
        self.0.admit_scratch(memory)
    }

    fn execute(self: Box<Self>, ctx: &ToolContext<'_>) -> Result<ToolResult> {
        let result = self.0.execute(ctx)?;
        let mut finished = self.1.finished.lock().unwrap();
        if let Some(pair) = result.call_id.strip_prefix("search-") {
            let read = format!("read-{pair}");
            (finished, _) = self
                .1
                .changed
                .wait_timeout_while(finished, ctx.control.remaining()?, |done| {
                    !done.iter().any(|(id, _)| id == &read)
                })
                .unwrap();
            ctx.control.remaining()?;
        }
        finished.push((result.call_id.clone(), std::thread::current().id()));
        self.1.changed.notify_all();
        Ok(result)
    }
}

struct Script<'a> {
    memory: &'a Arc<MemoryBudget>,
    calls: &'a [ToolCall],
}

impl LlmProvider for Script<'_> {
    fn stream(
        &self,
        req: &LlmRequest<'_>,
        _: &mut dyn FnMut(StreamEvent) -> Result<()>,
    ) -> GenerationReport {
        let (reason, message) = if req.messages.len() == 1 {
            (
                FinishReason::ToolCalls,
                Message {
                    role: Role::Assistant,
                    content: self
                        .calls
                        .iter()
                        .cloned()
                        .map(ContentBlock::ToolCall)
                        .collect(),
                    replay: None,
                },
            )
        } else {
            assert!(req
                .messages
                .iter()
                .filter_map(Message::tool_result)
                .map(|r| &r.call_id)
                .eq(self.calls.iter().map(|c| &c.id)));
            (FinishReason::Stop, Message::text(Role::Assistant, "done"))
        };
        let permit = self
            .memory
            .reserve(retained_messages(std::slice::from_ref(&message)))
            .unwrap();
        GenerationReport {
            outcome: Ok(Generation {
                reason,
                message,
                permit,
            }),
            accounting: vec![],
            submission_uncertain: false,
        }
    }
}

#[test]
fn eval_25_parallel_readonly_tools_preserve_deterministic_call_order() {
    // The coordinator is crate-private. A function-local module uses its real
    // implementation without registering its unit tests in this integration suite.
    #[path = "../src/agent/mod.rs"]
    #[expect(dead_code, reason = "only the coordinator is used here")]
    mod agent;

    struct Ui(Vec<String>);
    impl ApprovalGate for Ui {
        fn decide(&mut self, request: ApprovalRequest<'_>) -> Result<ApprovalDecision> {
            assert_eq!(request.scope.risk, ToolRisk::ReadOnly);
            Ok(ApprovalDecision::AllowOnce)
        }
    }
    impl agent::Interface for Ui {
        fn emit(&mut self, event: CliEvent) -> Result<()> {
            if let CliEvent::ToolResult { call_id, .. } = event {
                self.0.push(call_id);
            }
            Ok(())
        }
        fn launch(&mut self, _: &str, _: &McpServerConfig, _: u64) -> Result<bool> {
            panic!("unexpected MCP launch")
        }
    }

    let f = Fixture::new();
    f.write("large", format!("{}tail\n", "skip\n".repeat(20_000)));
    f.write("short", "first\n雪\n");
    f.write("sub/other", "one\ntwo\nthree");
    let calls = [
        call(
            "search-z",
            "search_files",
            json!({"path":".","query":"tail"}),
        ),
        call("read-z", "read_file", json!({"path":"short","end_line":1})),
        call(
            "search-a",
            "search_files",
            json!({"path":"sub","query":"two"}),
        ),
        call(
            "read-a",
            "read_file",
            json!({"path":"large","start_line":20001}),
        ),
        call("search-m", "search_files", json!({"path":".","query":"雪"})),
        call(
            "read-m",
            "read_file",
            json!({"path":"sub/other","start_line":2}),
        ),
    ];
    let outputs = [
        "large:20001:tail\n",
        "first\n",
        "sub/other:2:two\n",
        "tail\n",
        "short:2:雪\n",
        "two\nthree",
    ];
    let trace = Arc::new(Completions::default());
    let tools = f
        .tools
        .iter()
        .filter(|t| t.spec().risk == ToolRisk::ReadOnly)
        .map(|t| Arc::new(TracedTool(t.clone(), trace.clone())) as Arc<dyn Tool>)
        .collect();
    let mut agent = agent::Agent::new(
        f.rt.memory.clone(),
        Limits {
            parallelism: calls.len(),
            max_rounds: 2,
            ..Limits::default()
        },
        tools,
        f.store.clone(),
    );
    let cfg = ProviderConfig {
        kind: ProviderKind::OpenAiChat,
        base_url: None,
        model: "offline".into(),
        trusted_origin: false,
        key_env: None,
        context_window: 32_768,
        max_output_tokens: 512,
        effort: None,
        pricing: None,
    };
    let mut journal = session::Store::open(
        &f.rt,
        SessionHeader {
            version: SESSION_VERSION,
            session_id: "2".repeat(32),
            created_at_ms: 1,
        },
    )
    .unwrap();
    let mut ui = Ui(vec![]);
    agent
        .run(
            &mut journal,
            agent::Model {
                profile: "offline",
                cfg: &cfg,
                provider: &Script {
                    memory: &f.rt.memory,
                    calls: &calls,
                },
            },
            &mut ui,
            &f.cancelled,
            Some("read and search".into()),
        )
        .unwrap();

    let done = trace.finished.lock().unwrap();
    assert_eq!(done.len(), calls.len());
    let index = |c: &ToolCall| done.iter().position(|(id, _)| id == &c.id).unwrap();
    for [search, read] in calls.as_chunks::<2>().0 {
        let (i, j) = (index(read), index(search));
        assert!(i < j);
        assert_ne!(done[i].1, done[j].1);
    }
    let messages = &journal.snapshot().messages;
    validate_pairing(messages).unwrap();
    let results: Vec<_> = messages.iter().filter_map(Message::tool_result).collect();
    assert_eq!(results.len(), calls.len());
    assert_eq!(ui.0.len(), calls.len());
    for (i, c) in calls.iter().enumerate() {
        assert_eq!(ui.0[i], c.id);
        assert_eq!(results[i].call_id, c.id);
        assert_eq!(results[i].tool_name.as_ref(), Some(&c.name));
        assert!(!results[i].is_error && !results[i].truncated);
        assert_eq!(results[i].output, outputs[i]);
    }
    drop(journal);
    assert_eq!(f.rt.memory.used(), 0);
}

#[test]
fn eval_26_apply_patch_atomic_rollback_on_second_hunk_failure() {
    let f = Fixture::new();
    f.write("a", "head\r\nold\r\n");
    f.write("b", "actual\n");
    let before = ["a", "b"].map(|p| file_state(&f.path(p)));
    let body = concat!(
        "*** Update File: a\n@@\n head\n-old\n+new\n",
        "*** Update File: b\n@@\n-wrong\n+replacement\n"
    );
    assert!(matches!(
        f.patch(body),
        Err(PocketError::Tool("missing or ambiguous patch context"))
    ));
    // Planning fails before publication. Even the first file's identity survives.
    assert_eq!(["a", "b"].map(|p| file_state(&f.path(p))), before);
    f.check_file("a", Some(b"head\r\nold\r\n"));
    f.check_file("b", Some(b"actual\n"));
    assert_eq!(fs::read_dir(&f.dir.0).unwrap().count(), 2);
    f.stats(0);
    f.unavailable(1);
    assert_eq!(
        f.patch(&body.replace("-wrong", "-actual")).unwrap(),
        "Applied 2 file(s). Checkpoint 1."
    );
    f.check_file("a", Some(b"head\r\nnew\r\n"));
    f.check_file("b", Some(b"replacement\n"));
    f.undo(&[1]);
    f.check_file("a", Some(b"head\r\nold\r\n"));
    f.check_file("b", Some(b"actual\n"));
    f.stats(0);
}
