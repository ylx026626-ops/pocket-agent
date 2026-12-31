//! Deterministic negative tests through the public interfaces. Only temporary
//! directory names and loopback ports vary, never the bytes under test.
use pocket_agent::types::*;
use std::fs;
use std::time::{Duration, Instant};

const TEST_BUDGET: Duration = Duration::from_secs(30);

struct XorShift64(u64);

impl XorShift64 {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, limit: usize) -> usize {
        (self.next() % limit as u64) as usize
    }
}

struct Fixture {
    rt: RuntimeContext,
}

impl Fixture {
    fn new() -> Self {
        let root =
            std::env::temp_dir().join(format!("pocket-t2-{:016x}", getrandom::u64().unwrap()));
        fs::create_dir(&root).unwrap();
        let root = root.canonicalize().unwrap();
        let fixture = Self {
            rt: RuntimeContext::new(RuntimePaths {
                workspace: root.join("work"),
                data_dir: root.join(".pocket"),
                exe_dir: root,
                portable: false,
                storage: StorageMode::PerTurn,
            }),
        };
        fs::create_dir(&fixture.rt.paths.workspace).unwrap();
        fs::create_dir_all(fixture.rt.paths.data_dir.join("sessions")).unwrap();
        fixture
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        // This root was created exclusively above. Drop workspace pins first.
        fs::remove_dir_all(&self.rt.paths.exe_dir).unwrap();
    }
}

mod vault {
    use super::*;
    use pocket_agent::vault::Vault;
    use zeroize::Zeroizing;

    // Independent v1 test vector for an empty profile map (two zero bytes).
    // Salt 00..0f, nonce 10..1b, AAD = the full header, passphrase below.
    const PASS: &str = "t2-fixture";
    fn frame() -> Vec<u8> {
        let mut bytes = b"PKTVAULT\x01\x01\x01\0".to_vec();
        bytes.extend_from_slice(&600_000u32.to_le_bytes());
        bytes.extend(0..28);
        bytes.extend_from_slice(&2u32.to_le_bytes());
        bytes.extend_from_slice(&[
            0x56, 0xa7, 0xf1, 0x69, 0x3e, 0x48, 0xb5, 0xd6, 0x42, 0x6a, 0xab, 0xc0, 0x03, 0x2b,
            0x35, 0x61, 0xf3, 0x74,
        ]);
        bytes
    }

    fn unlock(rt: &RuntimeContext, bytes: &[u8]) -> Result<()> {
        let path = rt.paths.data_dir.join("secrets.enc");
        fs::write(&path, bytes).unwrap();
        let start = Instant::now();
        let mut vault = Vault::open(rt).unwrap();
        assert!(vault.status().exists_on_disk);
        let result = vault.unlock(Zeroizing::new(PASS.into()));
        assert!(start.elapsed() < TEST_BUDGET);
        assert_eq!(vault.status().unlocked, result.is_ok());
        assert_eq!(rt.memory.used(), 0);
        assert_eq!(fs::read(path).unwrap(), bytes);
        result
    }

    #[test]
    fn valid_v1_frame() {
        unlock(&Fixture::new().rt, &frame()).unwrap();
    }

    fn authentication_error(offset: usize) {
        let mut bytes = frame();
        bytes[offset] ^= 0x80;
        assert!(matches!(
            unlock(&Fixture::new().rt, &bytes),
            Err(PocketError::VaultAuthentication)
        ));
    }

    #[test]
    fn changed_nonce() {
        authentication_error(32);
    }

    #[test]
    fn changed_ciphertext() {
        authentication_error(48);
    }

    #[test]
    fn changed_tag() {
        authentication_error(65);
    }

    #[test]
    fn malformed_frames_fail_before_key_derivation() {
        let fixture = Fixture::new();
        let valid = frame();
        let mut count = 0;
        let mut reject = |bytes: &[u8]| {
            let result = unlock(&fixture.rt, bytes);
            assert!(
                matches!(result, Err(PocketError::VaultFormat)),
                "frame {count}: {result:?}"
            );
            count += 1;
        };

        // Use a nonempty passphrase and otherwise valid frames. A full v1 KDF
        // per iteration count would be much slower than this entire group.
        let start = Instant::now();
        for rounds in [0, 1, 2, 599_999, 600_001, 1_200_000, u32::MAX] {
            let mut bytes = valid.clone();
            bytes[12..16].copy_from_slice(&rounds.to_le_bytes());
            reject(&bytes);
            assert!(matches!(
                vault_key_v1(PASS, &[0; 16], rounds),
                Err(PocketError::VaultFormat)
            ));
            assert!(
                start.elapsed() < Duration::from_secs(2),
                "iterations {rounds}"
            );
        }
        for end in 0..valid.len() {
            reject(&valid[..end]);
        }
        // Magic, version, KDF, AEAD and flags, including high bits.
        for offset in 0..12 {
            for bit in 0..8 {
                let mut bytes = valid.clone();
                bytes[offset] ^= 1 << bit;
                reject(&bytes);
            }
        }
        for n in [0u32, 1, 3, 65_535, 65_536, 65_537, u32::MAX] {
            let mut bytes = valid.clone();
            bytes[44..48].copy_from_slice(&n.to_le_bytes());
            reject(&bytes);
            if matches!(n, 0 | 1 | 65_537) {
                // Match the declared total to isolate the ciphertext size check.
                bytes.resize(64 + n as usize, 0);
                reject(&bytes);
            }
        }
        let mut oversized = valid.clone();
        for _ in 0..8 {
            oversized.push(0);
            reject(&oversized);
        }
        let mut rng = XorShift64(0x7661_756c_742d_7631);
        for n in 48..80 {
            let bytes: Vec<_> = (0..n).map(|_| rng.next() as u8).collect();
            reject(&bytes);
        }
        assert!(count >= 120);
    }
}

mod workspace {
    use super::*;
    use pocket_agent::{llm, tools};
    use serde_json::{json, Value};
    use std::collections::BTreeSet;
    use std::num::NonZeroUsize;
    use std::sync::{atomic::AtomicBool, Arc};

    const SOURCE: &str = "one\ntwo\nthree\n";

    struct Builtins<'a> {
        rt: &'a RuntimeContext,
        tools: Vec<Arc<dyn Tool>>,
        store: Arc<dyn CheckpointStore>,
        cancelled: AtomicBool,
    }

    impl RedirectGate for Builtins<'_> {
        fn approve(&self, _: &ApprovalScope, _: RunControl<'_>) -> Result<()> {
            Err(PocketError::Denied)
        }
    }

    impl<'a> Builtins<'a> {
        fn new(rt: &'a RuntimeContext) -> Self {
            let ws = tools::Workspace::open(rt).unwrap();
            let fetch = llm::pinned_fetch(rt.memory.clone()).unwrap();
            Self {
                rt,
                tools: tools::builtins(ws.clone(), fetch).unwrap(),
                store: tools::checkpoints(ws).unwrap(),
                cancelled: AtomicBool::new(false),
            }
        }

        fn context(&self) -> ToolContext<'_> {
            ToolContext {
                control: RunControl {
                    cancelled: &self.cancelled,
                    deadline: Instant::now() + Duration::from_secs(3),
                },
                memory: &self.rt.memory,
                output_limit: MAX_TOOL_OUTPUT_BYTES,
                worker_budget: NonZeroUsize::MIN,
                checkpoints: &*self.store,
                redirects: self,
            }
        }

        fn prepare(&self, name: &str, args: Value) -> Result<Box<dyn PreparedCall>> {
            let tool = self.tools.iter().find(|t| t.spec().name == name).unwrap();
            tool.prepare(
                &PrepareContext {
                    control: self.context().control,
                    memory: &self.rt.memory,
                },
                &ToolCall {
                    id: "t2".into(),
                    native_id: None,
                    name: name.into(),
                    arguments: args.as_object().unwrap().clone(),
                    thought_signature: None,
                },
            )
        }

        fn run(&self, name: &str, args: Value) -> Result<ToolResult> {
            self.prepare(name, args)?.execute(&self.context())
        }

        fn patch(&self, patch: &str) -> Result<ToolResult> {
            self.run("apply_patch", json!({"patch":patch}))
        }
    }

    fn codex(body: &str) -> String {
        format!("*** Begin Patch\n{body}\n*** End Patch")
    }

    fn add(path: &str) -> String {
        codex(&format!("*** Add File: {path}\n+one\n+two\n+three"))
    }

    fn replace(old: &str, new: &str) -> String {
        format!("*** Update File: a.txt\n<<<<<<< SEARCH\n{old}\n=======\n{new}\n>>>>>>> REPLACE")
    }

    #[test]
    fn malformed_patches_preserve_files_and_checkpoints() {
        let f = Fixture::new();
        let tools = Builtins::new(&f.rt);
        let file = f.rt.paths.workspace.join("a.txt");
        // Execute both grammars on a real file before mutating their syntax.
        assert!(!tools.patch(&add("a.txt")).unwrap().is_error);
        assert!(!tools.patch(&replace("one", "first")).unwrap().is_error);
        assert_eq!(fs::read_to_string(&file).unwrap(), "first\ntwo\nthree\n");
        let restore = codex("*** Update File: a.txt\n@@\n-first\n+one");
        assert!(!tools.patch(&restore).unwrap().is_error);
        assert_eq!(fs::read_to_string(&file).unwrap(), SOURCE);
        let retained = f.rt.memory.used();
        let checkpoints = tools.store.stats().count;
        assert_eq!(checkpoints, 3);

        let update = codex("*** Update File: a.txt\n@@\n-one\n+new");
        let search = replace("one", "new");
        let mut cases = BTreeSet::from([
            String::new(),
            "\n".into(),
            codex(""),
            codex("*** Add File: empty\nmissing-plus-prefix"),
            codex("*** Unknown File: a.txt\n+new"),
            codex("*** Delete File: a.txt\n+unexpected"),
            codex("*** Update File: a.txt\n@@\n+missing-context"),
            codex("*** Update File: a.txt\n@@\n-one\n+one"),
            codex("*** Update File: a.txt\n@@\n-one\n-two\n+new\n@@\n-two\n+overlap"),
            codex("*** Add File: b\n+x\n*** Add File: b\n+y"),
            codex("*** Add File: b\n+x\n*** Add File: B\n+y"),
            codex("*** Add File: b\n+x\n*** Add File: b/c\n+y"),
            codex("*** Delete File: a.txt\n*** Delete File: a.txt"),
            add("../outside"),
            add(r"sub\..\outside"),
            update.replace("*** End Patch", ""),
            update.replace("+new", "+n\0ew"),
            update.replacen('\n', "\r\n", 1),
            search.replace(">>>>>>> REPLACE", ""),
            search.replace("=======", "=======\n======="),
            search.replace("new", "n\0ew"),
            search.replacen('\n', "\r\n", 1),
            replace("absent", "x"),
            replace("one", "one"),
            format!("{search}\n{search}"),
            format!(
                "{}\n<<<<<<< SEARCH\ntwo\n=======\ny\n>>>>>>> REPLACE",
                replace("one\ntwo", "x")
            ),
        ]);

        // Mutate required tokens, never arbitrary replacement text that could
        // produce a different but still valid patch. Every case is distinct.
        let mut rng = XorShift64(0x7061_7463_682d_7631);
        for i in 0..320 {
            let new = format!("value-{i}-{:x}", rng.next());
            let (mut patch, tokens) = if i % 2 == 0 {
                (
                    codex(&format!("*** Update File: a.txt\n@@\n-one\n+{new}")),
                    ["*** Begin Patch", "*** Update File:", "@@", "*** End Patch"],
                )
            } else {
                (
                    replace("one", &new),
                    [
                        "*** Update File:",
                        "<<<<<<< SEARCH",
                        "=======",
                        ">>>>>>> REPLACE",
                    ],
                )
            };
            let token = tokens[rng.below(tokens.len())];
            let index = patch.find(token).unwrap() + rng.below(token.len());
            match (i / 2) % 4 {
                0 => patch.replace_range(index..=index, "!"),
                1 => {
                    patch.remove(index);
                }
                2 => patch.insert(index, '\0'),
                _ => {
                    let breaks: Vec<_> = patch.match_indices('\n').map(|(n, _)| n).collect();
                    patch.insert(breaks[rng.below(breaks.len())], '\r');
                }
            }
            assert!(cases.insert(patch));
        }
        assert!(cases.len() >= 300);
        for (i, patch) in cases.iter().enumerate() {
            let Err(error) = tools.patch(patch) else {
                panic!("accepted malformed patch {i}: {patch:?}");
            };
            assert!(
                matches!(
                    error,
                    PocketError::Tool("invalid patch" | "missing or ambiguous patch context")
                        | PocketError::Sandbox(_)
                ),
                "patch {i}: {error:?} for {patch:?}"
            );
            assert_eq!(tools.store.stats().count, checkpoints, "patch {i}");
            assert_eq!(f.rt.memory.used(), retained, "patch {i}");
        }
        let large = codex(&format!(
            "*** Add File: b\n+{}",
            "x".repeat(MAX_TOOL_ARGUMENT_BYTES)
        ));
        assert!(matches!(
            tools.patch(&large),
            Err(PocketError::Limit("tool arguments"))
        ));
        assert_eq!(f.rt.memory.used(), retained);
        assert_eq!(tools.store.stats().count, checkpoints);
        assert_eq!(fs::read_to_string(file).unwrap(), SOURCE);
        assert_eq!(fs::read_dir(&f.rt.paths.workspace).unwrap().count(), 1);
        assert!(!f.rt.paths.exe_dir.join("outside").exists());
    }

    fn disallowed_paths() -> BTreeSet<String> {
        let mut paths = BTreeSet::new();
        let mut devices = ["CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$", "CLOCK$"]
            .map(str::to_owned)
            .to_vec();
        for stem in ["COM", "LPT"] {
            for digit in "123456789¹²³".chars() {
                devices.push(format!("{stem}{digit}"));
            }
        }
        for name in devices {
            let lower = name.to_ascii_lowercase();
            paths.extend([
                name.clone(),
                lower.clone(),
                format!("{name}.csv"),
                format!("{lower} .md"),
                format!("dir/{name}.txt"),
                format!(r"{lower}.log\file"),
            ]);
        }
        for path in [
            "",
            "cOn.txt",
            "nul .md",
            "x:stream",
            "a.txt::$DATA",
            "dir/sub:log",
            "C:foo",
            r"C:\file",
            r"\\?\C:\x",
            r"\\.\NUL",
            r"\??\C:\x",
            r"\\server\share\x",
            r"\\?\UNC\server\share\x",
            "//server/share/x",
            r"\x",
            "/x",
            "a//b",
            "a/",
            "a/./b",
            "./x",
            r"a\.\b",
            "..",
            "../x",
            r"..\x",
            "a/../b",
            "a.",
            "a ",
            "a./b",
            r"a \b",
            ".pocket",
            ".pocket-portable",
            ".pocket-42.tmp",
        ] {
            paths.insert(path.into());
        }
        for c in ('\0'..='\x1f').chain("\x7f\u{85}<>\"|?*".chars()) {
            paths.insert(format!("dir/a{c}b"));
        }
        let before = paths.len();
        let mut rng = XorShift64(0x7061_7468_732d_7631);
        let bad = [
            ".",
            "..",
            "",
            "Nul.bin",
            "cOm¹",
            "lPt² .log",
            "a:",
            "x.",
            "y ",
            "a\tb",
            "*",
        ];
        for _ in 0..160 {
            let left = ["/", "\\"][rng.below(2)];
            let right = ["/", "\\"][rng.below(2)];
            let middle = bad[rng.below(bad.len())];
            paths.insert(format!(
                "d{:x}{left}{middle}{right}f{:x}",
                rng.next(),
                rng.next()
            ));
        }
        assert!(paths.len() - before >= 100);
        paths
    }

    #[test]
    fn all_three_tools_reject_disallowed_paths_during_preparation() {
        let f = Fixture::new();
        let tools = Builtins::new(&f.rt);
        assert!(!tools.patch(&add("a.txt")).unwrap().is_error);
        assert_eq!(
            tools
                .run("read_file", json!({"path":"a.txt"}))
                .unwrap()
                .output,
            SOURCE
        );
        assert!(tools
            .run("search_files", json!({"path":".","query":"two"}))
            .unwrap()
            .output
            .contains("a.txt"));
        let retained = f.rt.memory.used();
        let paths = disallowed_paths();
        assert!(paths.len() >= 300);
        // Section 5 permits "." only for search_files at the workspace root.
        for path in paths.iter().map(String::as_str).chain(["."]) {
            for (name, args) in [
                ("read_file", json!({"path":path})),
                ("apply_patch", json!({"patch":add(path)})),
                ("search_files", json!({"path":path,"query":"two"})),
            ] {
                if path == "." && name == "search_files" {
                    continue;
                }
                let Err(error) = tools.prepare(name, args) else {
                    panic!("{name} accepted {path:?}");
                };
                // A patch can reject control bytes before extracting the filename.
                assert!(
                    matches!(error, PocketError::Sandbox(_))
                        || (name == "apply_patch"
                            && path.contains(['\0', '\r', '\n'])
                            && matches!(error, PocketError::Tool("invalid patch"))),
                    "{name} {path:?}: {error:?}"
                );
                assert_eq!(f.rt.memory.used(), retained);
            }
        }
        assert_eq!(tools.store.stats().count, 1);
    }
}

mod sessions {
    use super::*;
    use flate2::{write::GzEncoder, Compression};
    use pocket_agent::session;
    use std::io::Write;
    use std::path::{Path, PathBuf};

    const ID: &str = "0123456789abcdef0123456789abcdef";
    const CONTEXT: &str = r#"{"type":"context","at_ms":2,"messages":[]}"#;
    const RECORD: usize = 4 * 1024 * 1024;
    const EXPANDED: usize = 64 * 1024 * 1024;

    fn header(id: &str) -> String {
        format!(r#"{{"type":"header","session_id":"{id}","version":1,"created_at_ms":1}}"#)
    }

    fn path(rt: &RuntimeContext, id: &str, gzip: bool) -> PathBuf {
        let suffix = if gzip { "jsonl.gz" } else { "jsonl" };
        rt.paths
            .data_dir
            .join("sessions")
            .join(format!("{id}.{suffix}"))
    }

    fn member(raw: &[u8]) -> Vec<u8> {
        let mut gzip = GzEncoder::new(Vec::new(), Compression::fast());
        gzip.write_all(raw).unwrap();
        gzip.finish().unwrap()
    }

    fn reject(rt: &RuntimeContext, file: &Path, bytes: &[u8]) -> PocketError {
        fs::write(file, bytes).unwrap();
        let start = Instant::now();
        let error = session::load(rt, ID).expect_err("corrupt session replayed");
        assert!(start.elapsed() < TEST_BUDGET);
        assert_eq!(rt.memory.used(), 0);
        error
    }

    #[test]
    fn invalid_filenames_and_records_in_both_formats() {
        let bad_ids = [
            &ID[1..],
            &format!("{ID}0"),
            &ID.to_uppercase(),
            &"g".repeat(32),
        ];
        let head = header(ID);
        let orphan = SessionRecord::Turn {
            at_ms: 2,
            messages: vec![Message::tool(ToolResult {
                call_id: "unpaired".into(),
                tool_name: Some("read_file".into()),
                output: "result".into(),
                is_error: false,
                truncated: false,
            })],
            entries: vec![],
        };
        let orphan = serde_json::to_string(&orphan).unwrap();
        for gzip in [false, true] {
            let encode = |raw: &[u8]| if gzip { member(raw) } else { raw.to_vec() };
            let f = Fixture::new();
            let rt = &f.rt;
            let file = path(rt, ID, gzip);
            let valid = encode(format!("{head}\n{CONTEXT}\n").as_bytes());
            fs::write(&file, &valid).unwrap();
            assert_eq!(session::load(rt, ID).unwrap().updated_at_ms, 2);
            assert_eq!(rt.memory.used(), 0);

            for bad in bad_ids {
                let invalid = Fixture::new();
                fs::write(path(&invalid.rt, bad, gzip), &valid).unwrap();
                assert!(matches!(
                    session::load(&invalid.rt, bad),
                    Err(PocketError::Protocol("invalid session ID"))
                ));
                // Listing skips invalid names. Direct reads above stay strict.
                assert!(session::list(&invalid.rt, 1).unwrap().is_empty());
                assert_eq!(invalid.rt.memory.used(), 0);
            }
            for id in bad_ids
                .into_iter()
                .chain(["fedcba9876543210fedcba9876543210"])
            {
                let raw = format!("{}\n", header(id));
                assert!(matches!(
                    reject(rt, &file, &encode(raw.as_bytes())),
                    PocketError::Protocol("session filename mismatch")
                ));
            }
            for bad in [
                format!("{head}\n{orphan}\n").into_bytes(),
                format!("{head}\n{head}\n").into_bytes(),
                format!("{head}\n{CONTEXT}").into_bytes(),
                format!("{CONTEXT}\n").into_bytes(),
                format!("{head}\n{{bad}}\n").into_bytes(),
                [head.as_bytes(), b"\n{\"type\":\"\xff\"}\n"].concat(),
                b"\xff\n".to_vec(),
            ] {
                let err = reject(rt, &file, &encode(&bad));
                assert!(
                    matches!(err, PocketError::Protocol(_) | PocketError::Json(_)),
                    "{err:?}"
                );
            }

            let mut huge = format!("{head}\n{CONTEXT}").into_bytes();
            huge.resize(head.len() + 1 + RECORD + 1, b' ');
            huge.push(b'\n');
            let oversized = if gzip { member(&huge) } else { huge };
            let err = reject(rt, &file, &oversized);
            assert!(
                matches!(
                    err,
                    PocketError::Protocol(
                        "oversized journal record" | "invalid archive record boundary"
                    )
                ),
                "{err:?}"
            );
        }
    }

    #[test]
    fn truncated_journal_only_replays_at_record_boundaries() {
        let f = Fixture::new();
        let rt = &f.rt;
        let file = path(rt, ID, false);
        let head = format!("{}\n", header(ID));
        let raw = format!("{head}{CONTEXT}\n");
        let mut rejected = 0;
        for end in 0..=raw.len() {
            let prefix = &raw.as_bytes()[..end];
            if end == head.len() || end == raw.len() {
                fs::write(&file, prefix).unwrap();
                let updated = session::load(rt, ID).unwrap().updated_at_ms;
                assert_eq!(updated, if end == head.len() { 1 } else { 2 });
            } else {
                let err = reject(rt, &file, prefix);
                let reason = if end < head.len() {
                    "missing session header"
                } else {
                    "torn journal tail"
                };
                assert!(
                    matches!(err, PocketError::Protocol(s) if s == reason),
                    "cut {end}: {err:?}"
                );
                rejected += 1;
            }
        }
        assert!(rejected >= 100);
    }

    #[test]
    fn gzip_requires_one_complete_member_and_clean_eof() {
        let f = Fixture::new();
        let rt = &f.rt;
        let file = path(rt, ID, true);
        let gzip = member(format!("{}\n{CONTEXT}\n", header(ID)).as_bytes());
        fs::write(&file, &gzip).unwrap();
        assert_eq!(session::load(rt, ID).unwrap().updated_at_ms, 2);
        let mut count = 0;
        for end in 0..gzip.len() {
            let err = reject(rt, &file, &gzip[..end]);
            assert!(
                matches!(err, PocketError::Protocol(_) | PocketError::Io(_)),
                "cut {end}: {err:?}"
            );
            count += 1;
        }
        for offset in gzip.len() - 8..gzip.len() {
            let mut corrupt = gzip.clone();
            corrupt[offset] ^= 1;
            assert!(matches!(
                reject(rt, &file, &corrupt),
                PocketError::Protocol("archive read or gzip checksum failed")
            ));
            count += 1;
        }
        let mut rng = XorShift64(0x677a_6970_2d76_3031);
        for tail in [gzip.clone(), member(b""), vec![0]]
            .into_iter()
            .chain((2..=24).map(|n| (0..n).map(|_| rng.next() as u8).collect()))
        {
            let mut bytes = gzip.clone();
            bytes.extend_from_slice(&tail);
            assert!(matches!(
                reject(rt, &file, &bytes),
                PocketError::Protocol("trailing gzip data")
            ));
            count += 1;
        }
        assert!(count >= 100);
    }

    #[test]
    fn highly_compressible_archive_exceeds_expansion_cap_by_one_byte() {
        // Each record is valid and small. Padding places LF precisely at
        // byte 64 MiB + 1, isolating the total limit from torn line handling.
        const BLOCK: usize = 64 * 1024;
        let mut gzip = GzEncoder::new(Vec::new(), Compression::fast());
        let mut line = header(ID).into_bytes();
        line.resize(BLOCK, b' ');
        line.push(b'\n');
        gzip.write_all(&line).unwrap();
        line.clear();
        line.extend_from_slice(CONTEXT.as_bytes());
        line.resize(BLOCK - 1, b' ');
        line.push(b'\n');
        for _ in 1..EXPANDED / BLOCK {
            gzip.write_all(&line).unwrap();
        }
        let bytes = gzip.finish().unwrap();
        assert!(bytes.len() < EXPANDED / 100);
        let f = Fixture::new();
        let err = reject(&f.rt, &path(&f.rt, ID, true), &bytes);
        assert!(
            matches!(err, PocketError::Protocol("session expansion limit")),
            "{err:?}"
        );
    }
}

mod streams {
    use super::*;
    use pocket_agent::llm;
    use serde_json::{json, Value};
    use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
    use std::net::{Ipv4Addr, TcpListener};
    use std::sync::{atomic::AtomicBool, Arc};
    use std::thread;
    use zeroize::Zeroizing;
    use ProviderKind::*;

    const TIMEOUT: Duration = Duration::from_secs(3);

    fn serve(listener: &TcpListener, data: &[u8], width: usize, deadline: Instant) {
        let mut stream = loop {
            match listener.accept() {
                Ok((s, _)) => break s,
                Err(e) if e.kind() == ErrorKind::WouldBlock && Instant::now() < deadline => {
                    thread::yield_now();
                }
                Err(e) => panic!("loopback accept: {e}"),
            }
        };
        stream.set_nonblocking(false).unwrap();
        stream.set_read_timeout(Some(TIMEOUT)).unwrap();
        stream.set_write_timeout(Some(TIMEOUT)).unwrap();

        // Drain the bounded POST, so closing the socket cannot discard the reply.
        let mut reader = BufReader::new((&stream).take(16 * 1024));
        let mut headers = String::new();
        while !headers.ends_with("\r\n\r\n") {
            assert_ne!(reader.read_line(&mut headers).unwrap(), 0);
        }
        assert!(headers.starts_with("POST "));
        let len: usize = headers
            .lines()
            .find_map(|s| s.strip_prefix("Content-Length: "))
            .unwrap()
            .parse()
            .unwrap();
        assert!((1..=4096).contains(&len));
        reader.read_exact(&mut vec![0; len]).unwrap();

        // TCP may coalesce writes. HTTP chunk framing forces the public
        // transport to pass at most 'width' bytes at a time to the SSE decoder.
        let mut reply = b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n".to_vec();
        for chunk in data.chunks(width) {
            write!(reply, "{:x}\r\n", chunk.len()).unwrap();
            reply.extend_from_slice(chunk);
            reply.extend_from_slice(b"\r\n");
        }
        reply.extend_from_slice(b"0\r\n\r\n");
        stream.write_all(&reply).unwrap();
    }

    struct Adapter {
        listener: TcpListener,
        provider: Box<dyn LlmProvider>,
        memory: Arc<MemoryBudget>,
    }

    impl Adapter {
        fn new(kind: ProviderKind) -> Self {
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            listener.set_nonblocking(true).unwrap();
            let cfg = ProviderConfig {
                kind,
                model: "fixture".into(),
                base_url: Some(format!("http://{}", listener.local_addr().unwrap())),
                trusted_origin: false,
                key_env: None,
                context_window: 8192,
                max_output_tokens: 512,
                effort: None,
                pricing: None,
            };
            let memory = Arc::new(MemoryBudget::new(MAX_LIVE_BYTES));
            let route = llm::resolve_route("t2", &cfg, None, None).unwrap();
            assert!(route.proxy.is_none());
            let provider = llm::build(
                memory.clone(),
                route,
                &cfg,
                Zeroizing::new("test-only".into()),
            )
            .unwrap();
            Self {
                listener,
                provider,
                memory,
            }
        }

        fn stream(&self, bytes: &[u8], width: usize) -> Result<Generation> {
            let before = self.memory.used();
            let deadline = Instant::now() + TIMEOUT;
            let report = thread::scope(|scope| {
                scope.spawn(|| serve(&self.listener, bytes, width, deadline));
                self.provider.stream(
                    &LlmRequest {
                        messages: &[Message::text(Role::User, "test")],
                        tools: &[],
                        control: RunControl {
                            cancelled: &AtomicBool::new(false),
                            deadline,
                        },
                    },
                    &mut |_| Ok(()),
                )
            });
            // Transport or setup failures must never count as parser rejections.
            assert_eq!(report.accounting.len(), 1);
            assert_eq!(report.accounting[0].attempt, 1);
            let retained = report.outcome.as_ref().map_or(0, |g| g.permit.bytes());
            assert_eq!(self.memory.used(), before + retained);
            report.outcome
        }
    }

    fn tool_stream(kind: ProviderKind, args: &str) -> String {
        // Preserve duplicate keys and malformed syntax verbatim. Gemini uses
        // an inline object, the other three carry fragments as JSON strings.
        let (first, last) = args.split_at(args.floor_char_boundary(args.len() / 2));
        let mut body = String::new();
        let mut event = |v: Value| body.push_str(&format!("data: {v}\n\n"));
        match kind {
            OpenAiChat => {
                event(
                    json!({"choices":[{"delta":{"tool_calls":[{"index":0,"id":"a",
                    "function":{"name":"echo","arguments":first}}]}}]}),
                );
                event(json!({"choices":[{"delta":{"tool_calls":[{"index":0,
                    "function":{"arguments":last}}]},"finish_reason":"tool_calls"}]}));
                body.push_str("data: [DONE]\n\n");
            }
            OpenAiResponses => {
                event(json!({"type":"response.output_item.added","output_index":0,
                    "item":{"type":"function_call","call_id":"a","name":"echo"}}));
                for delta in [first, last] {
                    event(
                        json!({"type":"response.function_call_arguments.delta","output_index":0,"delta":delta}),
                    );
                }
                event(
                    json!({"type":"response.function_call_arguments.done","output_index":0,"arguments":args}),
                );
                event(json!({"type":"response.completed","response":{}}));
            }
            Gemini => {
                let frame = r#"data: {"candidates":[{"content":{"parts":[{"functionCall":{"name":"echo","args":ARGS}}]},"finishReason":"STOP"}]}"#;
                body.push_str(&frame.replace("ARGS", args));
                body.push_str("\n\n");
            }
            Anthropic => {
                event(json!({"type":"message_start","message":{"role":"assistant"}}));
                event(json!({"type":"content_block_start","index":0,
                    "content_block":{"type":"tool_use","id":"a","name":"echo","input":{}}}));
                for delta in [first, last] {
                    event(json!({"type":"content_block_delta","index":0,
                        "delta":{"type":"input_json_delta","partial_json":delta}}));
                }
                event(json!({"type":"content_block_stop","index":0}));
                event(json!({"type":"message_delta","delta":{"stop_reason":"tool_use"}}));
                event(json!({"type":"message_stop"}));
            }
        }
        body
    }

    fn malformed_arguments() -> Vec<String> {
        let mut cases = vec![
            "{".into(),
            "[]".into(),
            "null".into(),
            "42".into(),
            r#""s""#.into(),
            r#"{"x":1,"x":2}"#.into(),
            r#"{"a":[{"x":1,"\u0078":2}]}"#.into(),
            r#"{"x":"\ud800"}"#.into(),
            r#"{"x":1e999}"#.into(),
            r#"{"x":true} {}"#.into(),
            r#"{"x":"雪"#.into(),
            format!(r#"{{"x":{}0{}}}"#, "[".repeat(160), "]".repeat(160)),
            format!("{}0{}", r#"{"x":"#.repeat(160), "}".repeat(160)),
        ];
        let mut rng = XorShift64(0x7373_652d_6a73_6f6e);
        for i in 0..80 {
            let n = rng.next();
            let bad = match i % 8 {
                0 => format!(r#"{{"x":{n},"x":false}}"#),
                1 => format!(r#"{{"k":[{{"a":{n},"a":0}}]}}"#),
                2 => format!(r#"{{"k":{n},}}"#),
                3 => format!(r#"{{"k":{n}"#),
                4 => format!(r#"{{"k":{n}}} true"#),
                5 => format!(r#"{{"k":"\q{n}"}}"#),
                6 => format!(r#"{{"k":[{n},]}}"#),
                _ => format!(r#"{{"{n}":01}}"#),
            };
            cases.push(bad);
        }
        cases
    }

    fn exercise(kind: ProviderKind) {
        let adapter = Adapter::new(kind);
        let valid = tool_stream(kind, r#"{"x":"雪🙂"}"#);
        let args = malformed_arguments();
        let mut rejected = 0;
        for (width, ending) in [(1, "\n"), (2, "\r"), (7, "\r\n")] {
            // CR is byte 14 of the comment. Even the 7-byte chunks split
            // both a multibyte code point and CRLF across separate reads.
            let body = valid.replace('\n', ending);
            let baseline = format!("\u{feff}:🙂雪..\r\n:comment\r{body}");
            {
                let generation = adapter.stream(baseline.as_bytes(), width).unwrap();
                assert_eq!(generation.reason, FinishReason::ToolCalls);
                let mut calls = generation.message.tool_calls();
                let call = calls.next().unwrap();
                assert_eq!(call.name, "echo");
                assert_eq!(call.arguments["x"], "雪🙂");
                assert!(calls.next().is_none());
            }
            for (i, bad) in args.iter().enumerate() {
                let bytes = tool_stream(kind, bad).replace('\n', ending);
                let result = adapter.stream(bytes.as_bytes(), width);
                if kind == Gemini && bad == "null" {
                    let generation = result.unwrap();
                    let calls = generation.message.tool_calls().collect::<Vec<_>>();
                    assert_eq!(calls.len(), 1);
                    assert!(calls[0].arguments.is_empty());
                    continue;
                }
                assert!(
                    matches!(
                        result,
                        Err(PocketError::Protocol("invalid provider stream"))
                    ),
                    "{kind:?} width {width} arguments {i}: {result:?}"
                );
                rejected += 1;
            }
            let pos = body.find('雪').unwrap();
            for bad in [
                b"\xff".as_slice(),
                b"\xc0\xaf",
                b"\xed\xa0\x80",
                b"\xf4\x90\x80\x80",
                b"\xe2\x82",
            ] {
                let bytes = [
                    &body.as_bytes()[..pos],
                    bad,
                    &body.as_bytes()[pos + '雪'.len_utf8()..],
                ]
                .concat();
                let err = adapter.stream(&bytes, width).unwrap_err();
                assert!(
                    matches!(err, PocketError::Protocol("invalid SSE UTF-8")),
                    "{kind:?} {bad:?}: {err:?}"
                );
                rejected += 1;
            }
            for tail in [&body, "event: error\ndata: {}\n\n", "data: unfinished"] {
                let bytes = format!("{body}{tail}");
                let err = adapter.stream(bytes.as_bytes(), width).unwrap_err();
                assert!(
                    matches!(
                        err,
                        PocketError::Protocol("invalid provider stream" | "unterminated SSE event")
                    ),
                    "{kind:?} width {width} trailing data: {err:?}"
                );
                rejected += 1;
            }
        }

        // Keep HTTP framing complete even for truncated events. In particular,
        // the last data line alone cannot dispatch a successful terminal.
        for i in 0..=20 {
            let end = i * (valid.len() - 1) / 20;
            let err = adapter
                .stream(&valid.as_bytes()[..end], [1, 2, 7][i % 3])
                .unwrap_err();
            assert!(
                matches!(
                    err,
                    PocketError::Protocol(
                        "invalid provider stream" | "unterminated SSE event" | "invalid SSE UTF-8"
                    )
                ),
                "{kind:?} cut {end}: {err:?}"
            );
            rejected += 1;
        }
        assert!(rejected >= 300, "{kind:?}");
        let long_line = format!(":{}\n\n{valid}", "x".repeat(256 * 1024));
        assert!(matches!(
            adapter.stream(long_line.as_bytes(), 4096),
            Err(PocketError::Limit("SSE buffer" | "SSE line"))
        ));
        let field = format!("ignored:{}\n", "x".repeat(180 * 1024));
        let long_event = format!("{}\n{valid}", field.repeat(3));
        assert!(matches!(
            adapter.stream(long_event.as_bytes(), 4096),
            Err(PocketError::Limit("SSE event"))
        ));
        let memory = adapter.memory.clone();
        drop(adapter);
        assert_eq!(memory.used(), 0);
    }

    #[test]
    fn assembled_arguments_enforce_the_byte_limit_across_fragments() {
        // The last growth holds the old half-size allocation until realloc completes.
        let memory = Arc::new(MemoryBudget::new(
            MAX_TOOL_ARGUMENT_BYTES + MAX_TOOL_ARGUMENT_BYTES / 2,
        ));
        let mut args = ArgumentBuffer::new(&memory).unwrap();
        let mut raw = b"{\"x\":".to_vec();
        raw.resize(MAX_TOOL_ARGUMENT_BYTES - 2, b' ');
        raw.extend_from_slice(b"1}");
        for fragment in raw.chunks(4093) {
            args.push(fragment).unwrap();
        }
        assert_eq!(memory.used(), MAX_TOOL_ARGUMENT_BYTES);
        assert!(matches!(
            args.push(b" "),
            Err(PocketError::Limit("tool arguments"))
        ));
        assert_eq!(args.finish().unwrap()["x"], 1);
        assert_eq!(memory.used(), 0);
    }

    #[test]
    fn openai_chat() {
        exercise(OpenAiChat);
    }

    #[test]
    fn openai_responses() {
        exercise(OpenAiResponses);
    }

    #[test]
    fn gemini() {
        exercise(Gemini);
    }

    #[test]
    fn anthropic() {
        exercise(Anthropic);
    }
}
