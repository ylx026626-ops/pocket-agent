//! Local rollout reader. Source names and payloads are data, never commands.
use super::search::{excerpt, visible, Matcher};
use super::*;
use crate::platform::atomic::{atomic_write_file_pinned, PublishMode};
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::PathBuf;

pub fn default_codex_source() -> Result<PathBuf> {
    Ok(config::home()?.join(".codex").join("sessions"))
}

#[derive(Default)]
struct Counts {
    skipped: usize,
    links: usize,
    malformed: usize,
}

struct Redactor {
    sensitive: regex_lite::Regex,
    _memory: MemoryPermit,
    _cache: MemoryPermit,
}

impl Redactor {
    fn new(memory: &Arc<MemoryBudget>) -> Result<Self> {
        let permit = memory.reserve(128 * 1024)?;
        let sensitive = bounded_regex(
            r"(?i)(sk-[a-z0-9_-]{4,}|AIza[a-z0-9_-]{8,}|gh[pousr]_|github_pat_|AKIA[A-Z0-9]{12,}|eyJ[a-z0-9_-]+\.[a-z0-9_-]+\.|-----BEGIN [A-Z ]*PRIVATE KEY|bearer\s|authorization|api[_ -]?key|password|passwd|secret|token|cookie|credential|://[^/\s]+@)",
        )?;
        Ok(Self {
            _cache: memory.reserve(regex_cache_bytes(&sensitive))?,
            sensitive,
            _memory: permit,
        })
    }

    fn text(&self, text: &str) -> String {
        if self.sensitive.is_match(text) {
            "[redacted]".into()
        } else {
            text.into()
        }
    }

    fn scrub(&self, value: &mut Value) {
        match value {
            Value::String(s) if self.sensitive.is_match(s) => *s = "[redacted]".into(),
            Value::Object(map) => {
                for (key, v) in map {
                    if self.sensitive.is_match(key) {
                        *v = Value::String("[redacted]".into());
                    } else {
                        self.scrub(v);
                    }
                }
            }
            Value::Array(values) => {
                for v in values {
                    self.scrub(v);
                }
            }
            _ => {}
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
struct Source {
    path: PathBuf,
    identity: FileIdentity,
    len: u64,
    modified: SystemTime,
}

impl Source {
    fn open(path: &Path) -> Result<(Self, File)> {
        config::check_path(path)?;
        let (file, identity) = config::open_regular(path)?.ok_or(PocketError::Conflict)?;
        let meta = file.metadata()?;
        Ok((
            Self {
                path: path.to_owned(),
                identity,
                len: meta.len(),
                modified: meta.modified()?,
            },
            file,
        ))
    }

    fn reopen(&self) -> Result<File> {
        let (current, file) = Self::open(&self.path)?;
        if current != *self {
            return Err(PocketError::Conflict);
        }
        Ok(file)
    }
}

struct Rollout<'a> {
    id: Option<String>,
    pending: BTreeMap<String, (Message, MemoryPermit)>,
    last_text: Option<([u8; 32], bool)>,
    redactor: &'a Redactor,
    counts: &'a mut Counts,
    memory: &'a Arc<MemoryBudget>,
}

impl Rollout<'_> {
    fn message(
        &mut self,
        role: &str,
        content: &Value,
        event: bool,
        candidate: bool,
    ) -> Result<Vec<Message>> {
        use sha2::{Digest, Sha256};
        // Do not elevate imported developer/system instructions to trusted prompts.
        let role = match role {
            "user" => Role::User,
            "assistant" => Role::Assistant,
            _ => {
                self.counts.skipped += 1;
                return Ok(vec![]);
            }
        };
        let mut blocks = Vec::new();
        let mut seen = false;
        let mut digest = Sha256::new();
        digest.update([role as u8]);
        let mut add = |text: &str| {
            seen = true;
            if candidate {
                digest.update(text.as_bytes());
                blocks.push(ContentBlock::Text {
                    text: self.redactor.text(text),
                    thought_signature: None,
                });
            }
        };
        if let Some(text) = content.as_str() {
            add(text);
        } else if let Some(parts) = content.as_array() {
            for part in parts {
                if matches!(
                    part["type"].as_str(),
                    Some("input_text" | "output_text" | "text")
                ) {
                    if let Some(text) = part["text"].as_str() {
                        add(text);
                        continue;
                    }
                }
                self.counts.skipped += 1;
            }
        } else {
            return Err(PocketError::Protocol("invalid rollout content"));
        }
        if !seen {
            self.counts.skipped += 1;
            return Ok(vec![]);
        }
        if !candidate {
            self.last_text = None;
            return Ok(vec![]);
        }
        let digest: [u8; 32] = digest.finalize().into();
        // Codex often emits an event and a response item for the same text.
        if self.last_text == Some((digest, !event)) {
            self.last_text = None;
            return Ok(vec![]);
        }
        self.last_text = Some((digest, event));
        Ok(vec![Message {
            role,
            content: blocks,
            replay: None,
        }])
    }

    fn item(&mut self, row: &Value, candidate: bool) -> Result<Vec<Message>> {
        let malformed = || PocketError::Protocol("malformed rollout");
        let kind = row["type"].as_str().ok_or_else(malformed)?;
        let p = &row["payload"];
        if kind == "session_meta" {
            let id = p["id"]
                .as_str()
                .filter(|id| valid_migration_id(id))
                .ok_or_else(malformed)?;
            if self.id.is_some() {
                return Err(PocketError::Conflict);
            }
            self.id = Some(id.into());
            return Ok(vec![]);
        }
        if self.id.is_none() {
            self.counts.skipped += 1;
            return Ok(vec![]);
        }
        let name = p["type"].as_str().unwrap_or("");
        match (kind, name) {
            ("response_item", "message") => self.message(
                p["role"].as_str().ok_or_else(malformed)?,
                &p["content"],
                false,
                candidate,
            ),
            ("event_msg", "user_message") => self.message("user", &p["message"], true, candidate),
            ("event_msg", "agent_message") => {
                self.message("assistant", &p["message"], true, candidate)
            }
            ("response_item", "function_call" | "custom_tool_call") => {
                let id = p["call_id"]
                    .as_str()
                    .filter(|s| valid_migration_id(s))
                    .ok_or_else(malformed)?;
                let tool = p["name"]
                    .as_str()
                    .filter(|s| valid_migration_id(s))
                    .ok_or_else(malformed)?;
                if self.pending.contains_key(id)
                    || self.pending.len() >= MAX_CALLS_PER_BATCH
                    || self.redactor.sensitive.is_match(id)
                    || self.redactor.sensitive.is_match(tool)
                {
                    return Err(malformed());
                }
                let mut args = if name == "custom_tool_call" {
                    serde_json::json!({"input":p["input"].as_str().ok_or_else(malformed)?})
                } else if let Some(s) = p["arguments"].as_str() {
                    if s.len() > MAX_TOOL_ARGUMENT_BYTES {
                        return Err(malformed());
                    }
                    let _scratch = self.memory.reserve(decode_size(s.as_bytes()))?;
                    unique_json(s.as_bytes())?
                } else {
                    p["arguments"].clone()
                };
                self.redactor.scrub(&mut args);
                let Value::Object(arguments) = args else {
                    return Err(malformed());
                };
                let call = ToolCall {
                    id: id.into(),
                    native_id: None,
                    name: tool.into(),
                    arguments,
                    thought_signature: None,
                };
                let msg = Message {
                    role: Role::Assistant,
                    content: vec![ContentBlock::ToolCall(call)],
                    replay: None,
                };
                msg.validate_finish(FinishReason::ToolCalls)?;
                let batch = vec![msg];
                let permit = self.memory.reserve(store::history_bytes(&batch) + 512)?;
                self.pending
                    .insert(id.into(), (batch.into_iter().next().unwrap(), permit));
                Ok(vec![])
            }
            ("response_item", "function_call_output" | "custom_tool_call_output") => {
                let id = p["call_id"].as_str().ok_or_else(malformed)?;
                let (head, _permit) = self.pending.remove(id).ok_or_else(malformed)?;
                let output = p["output"].as_str().ok_or_else(malformed)?;
                let tool_name = head.tool_calls().next().map(|call| call.name.clone());
                let result = Message::tool(ToolResult {
                    call_id: id.into(),
                    tool_name,
                    output: self.redactor.text(output),
                    is_error: false,
                    truncated: false,
                });
                let pair = vec![head, result];
                validate_pairing(&pair)?;
                Ok(pair)
            }
            _ => {
                self.counts.skipped += 1;
                Ok(vec![])
            }
        }
    }

    fn read(
        &mut self,
        file: File,
        filter: Option<&Matcher<'_>>,
        mut emit: impl FnMut(&str, Vec<Message>) -> Result<()>,
    ) -> Result<()> {
        let _buffer = self.memory.reserve(BUFFER)?;
        let mut reader = BufReader::with_capacity(BUFFER, file);
        let mut line = Line::default();
        loop {
            match line.next(&mut reader, self.memory, true)? {
                LineEnd::Eof => break,
                LineEnd::Torn | LineEnd::Oversized => {
                    self.counts.malformed += 1;
                    continue;
                }
                LineEnd::Complete => {}
            }
            let candidate = filter.is_none_or(|m| m.candidate(&line.bytes));
            let _decode = self.memory.reserve(decode_size(&line.bytes))?;
            let item = unique_json(&line.bytes).and_then(|row| self.item(&row, candidate));
            match item {
                Ok(messages) if candidate && !messages.is_empty() => {
                    let id = self
                        .id
                        .as_deref()
                        .ok_or(PocketError::Protocol("missing rollout ID"))?;
                    emit(id, messages)?;
                }
                Ok(_) => {}
                Err(e @ (PocketError::Limit("live memory") | PocketError::Conflict)) => {
                    return Err(e)
                }
                Err(_) => self.counts.malformed += 1,
            }
        }
        self.counts.skipped += self.pending.len();
        if self.id.is_none() {
            self.counts.malformed += 1;
        }
        Ok(())
    }
}

struct Migration<'a> {
    destination_ids: Vec<FileIdentity>,
    rt: &'a RuntimeContext,
    query: &'a str,
    matcher: Matcher<'a>,
    redactor: Redactor,
    selected: Option<&'a str>,
    source: Option<Source>,
    counts: Counts,
    results: Vec<String>,
    memory: Charge,
}

impl Migration<'_> {
    fn walk(&mut self, dir: &Path, depth: usize) -> Result<()> {
        if depth > 32 {
            return Err(PocketError::Limit("migration depth"));
        }
        let _dir = self.rt.memory.reserve(4096 + dir.as_os_str().len() * 2)?;
        let (_pin, id) = config::directory_handle(dir)?;
        if self.destination_ids.contains(&id) {
            return Err(PocketError::Denied);
        }
        for entry in fs::read_dir(dir)? {
            let path = entry?.path();
            let meta = match config::metadata(&path) {
                Err(PocketError::ReparsePoint) => {
                    self.counts.links += 1;
                    continue;
                }
                other => other?.ok_or(PocketError::Conflict)?,
            };
            if meta.is_dir() {
                self.walk(&path, depth + 1)?;
                continue;
            }
            if !meta.is_file() || path.extension().is_none_or(|ext| ext != "jsonl") {
                continue;
            }
            let (source, file) = match Source::open(&path) {
                Err(PocketError::Denied | PocketError::ReparsePoint) => {
                    self.counts.links += 1;
                    continue;
                }
                other => other?,
            };
            let mut stream = Rollout {
                id: None,
                pending: BTreeMap::new(),
                last_text: None,
                redactor: &self.redactor,
                counts: &mut self.counts,
                memory: &self.rt.memory,
            };
            stream.read(file, Some(&self.matcher), |id, messages| {
                if !self.query.is_empty() {
                    for text in visible(&messages) {
                        if let Some(index) = self.matcher.find(text) {
                            if self.results.len() >= MAX_RESULTS {
                                return Err(PocketError::Limit("migration hits"));
                            }
                            self.memory
                                .resize(&self.rt.memory, (self.results.len() + 1) * 640)?;
                            self.results.push(format!("{id} {}", excerpt(text, index)));
                        }
                    }
                }
                Ok(())
            })?;
            if let Some(id) = stream.id {
                if self.query.is_empty() && self.selected.is_none() {
                    if self.results.len() >= MAX_RESULTS {
                        return Err(PocketError::Limit("migration list"));
                    }
                    self.memory
                        .resize(&self.rt.memory, (self.results.len() + 1) * 192)?;
                    self.results.push(id.clone());
                }
                if self.selected == Some(&id) && self.source.replace(source).is_some() {
                    return Err(PocketError::Conflict);
                }
            }
        }
        Ok(())
    }

    fn export(&self, source: &Source, selected: &str) -> Result<String> {
        let rt = self.rt;
        let header = new_header()?;
        let id = &header.session_id;
        let _buffer = rt.memory.reserve(BUFFER)?;
        let outcome = config::write_in(rt, true, |dir| {
            let path = dir.path().join(format!("{id}.jsonl.gz"));
            atomic_write_file_pinned(
                &rt.persistence,
                &path,
                Some(dir.id()),
                PublishMode::CreateNew,
                || {
                    dir.verify()?;
                    source.reopen()?;
                    if config::metadata(&path)?.is_some()
                        || config::metadata(&dir.path().join(format!("{id}.jsonl")))?.is_some()
                    {
                        return Err(PocketError::Conflict);
                    }
                    Ok(())
                },
                |out| {
                    rt.memory.fast_gzip(out, |gzip| {
                        let mut writer = io::BufWriter::with_capacity(BUFFER, gzip);
                        let first = SessionRecord::Header(header.clone());
                        let mut len = record_len(&first)?;
                        write_record(&mut writer, &first)?;
                        let mut counts = Counts::default();
                        let mut rollout = Rollout {
                            id: None,
                            pending: BTreeMap::new(),
                            last_text: None,
                            redactor: &self.redactor,
                            counts: &mut counts,
                            memory: &rt.memory,
                        };
                        rollout.read(source.reopen()?, None, |id, messages| {
                            if id != selected {
                                return Err(PocketError::Conflict);
                            }
                            validate_pairing(&messages)?;
                            let record = SessionRecord::Turn {
                                at_ms: header.created_at_ms,
                                messages,
                                entries: Vec::new(),
                            };
                            len += record_len(&record)?;
                            if len > EXPANDED {
                                return Err(PocketError::Limit("export size"));
                            }
                            write_record(&mut writer, &record)
                        })?;
                        if rollout.id.as_deref() != Some(selected) {
                            return Err(PocketError::Conflict);
                        }
                        Ok(writer.flush()?)
                    })?;
                    Ok(())
                },
            )
        })?;
        match outcome {
            PublicationOutcome::Committed => Ok(format!("exported {selected} {id}")),
            PublicationOutcome::Unchanged => Err(PocketError::ReadOnly),
            PublicationOutcome::Uncertain => {
                Err(PocketError::Protocol("export durability uncertain"))
            }
        }
    }
}

/// An empty source argument selects the standard Codex rollout directory.
/// Only an explicitly selected, unique session_meta ID permits an export.
fn ancestor_id(path: &Path) -> Result<Option<FileIdentity>> {
    let Some(meta) = config::metadata(path)? else {
        return Ok(None);
    };
    if !meta.is_dir() {
        return Err(PocketError::Denied);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        // Search-only ancestors (e.g. /home mode 0711) need no directory read.
        Ok(Some(FileIdentity {
            volume: meta.dev(),
            file: meta.ino().into(),
        }))
    }
    #[cfg(windows)]
    Ok(Some(config::directory_handle(path)?.1))
}

pub fn migrate_codex(
    runtime: &RuntimeContext,
    source: &Path,
    query: &str,
    export_id: Option<&str>,
) -> Result<Vec<String>> {
    if export_id.is_some_and(|id| !valid_migration_id(id)) {
        return Err(PocketError::Config("invalid rollout ID"));
    }
    let source = if source.as_os_str().is_empty() {
        default_codex_source()?
    } else {
        std::path::absolute(source)?
    };
    config::check_path(&source)?;
    let root = source.canonicalize()?;
    let _pin = config::directory_handle(&root)?;
    // Compare the bounded destination chain with every directory as it
    // is visited, including aliases of nested source directories.
    let mut destination_ids = Vec::new();
    if export_id.is_some() {
        if !matches!(runtime.persistence.state(), PersistenceState::Writable(_)) {
            return Err(PocketError::ReadOnly);
        }
        // Check even a missing destination's existing ancestors before mkdir.
        let dest = runtime.paths.data_dir.join("sessions");
        let mut protected = Vec::new();
        for ancestor in dest.ancestors() {
            if let Some(id) = ancestor_id(ancestor)? {
                destination_ids.push(id);
                if ancestor == dest || ancestor == runtime.paths.data_dir {
                    protected.push(id);
                }
            }
        }
        for ancestor in root.ancestors() {
            if ancestor_id(ancestor)?.is_some_and(|id| protected.contains(&id)) {
                return Err(PocketError::Denied);
            }
        }
    }
    let mut migration = Migration {
        destination_ids,
        rt: runtime,
        query,
        matcher: Matcher::new(&runtime.memory, query, false)?,
        redactor: Redactor::new(&runtime.memory)?,
        selected: export_id,
        source: None,
        counts: Counts::default(),
        results: Vec::new(),
        memory: Charge::default(),
    };
    migration.walk(&root, 0)?;
    migration.results.sort_unstable();
    if let Some(id) = export_id {
        let source = migration
            .source
            .as_ref()
            .ok_or(PocketError::Config("rollout ID not found"))?;
        migration.results.push(migration.export(source, id)?);
    }
    let Counts {
        skipped,
        links,
        malformed,
    } = migration.counts;
    if skipped + links + malformed != 0 {
        migration.results.push(format!(
            "skipped={skipped} links={links} malformed={malformed}"
        ));
    }
    Ok(migration.results)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::tests::Fixture;

    const SAMPLE: &str = r#"{"type":"session_meta","payload":{"id":"codex-session-1"}}
{"type":"response_item","payload":{"type":"message","role":"user","content":[{"type":"input_text","text":"H\u0065llo \"世界\""}]}}
{"type":"event_msg","payload":{"type":"user_message","message":"Hello \"世界\""}}
{"type":"response_item","payload":{"type":"message","role":"assistant","content":[{"type":"output_text","text":"API_KEY=fixture-secret"}]}}
{"type":"response_item","payload":{"type":"function_call","name":"read_file","call_id":"call_1","arguments":"{\"path\":\"a.txt\",\"token\":\"hide-me\"}"}}
{"type":"response_item","payload":{"type":"function_call_output","call_id":"call_1","output":"fixture result"}}
{"type":"response_item","payload":{"type":"reasoning","text":"private"}}
{"type":"response_item","payload":{"type":"function_call","name":"shell","call_id":"unpaired","arguments":"{}"}}
{"type":"other"}
{bad-json}
"#;

    #[test]
    fn read_only_list_search_and_selected_export() {
        let f = Fixture::new();
        let rt = f.runtime(StorageMode::PerTurn);
        let source = f.0.join("rollouts");
        let nested = source.join("2026");
        fs::create_dir_all(&nested).unwrap();
        let path = nested.join("rollout-test.jsonl");
        fs::write(&path, SAMPLE).unwrap();
        fs::write(nested.join("ignore.txt"), b"not a rollout").unwrap();
        let stamp = fs::metadata(&path).unwrap().modified().unwrap();
        let listed = migrate_codex(&rt, &source, "", None).unwrap();
        assert_eq!(listed[0], "codex-session-1");
        assert!(listed[1].contains("skipped=3") && listed[1].contains("malformed=1"));
        let hits = migrate_codex(&rt, &source, "Hello", None).unwrap();
        assert_eq!(hits[0], "codex-session-1 Hello \"世界\"");
        assert_eq!(hits.len(), 2);
        assert!(migrate_codex(&rt, &source, "fixture-secret", None)
            .unwrap()
            .iter()
            .all(|s| !s.contains("fixture-secret")));
        assert!(!rt.paths.data_dir.exists());
        let report = migrate_codex(&rt, &source, "", Some("codex-session-1")).unwrap();
        let sessions = list(&rt, 5).unwrap();
        assert_eq!(sessions.len(), 1);
        let id = &sessions[0].header.session_id;
        assert!(valid_session_id(id) && report[0].ends_with(id));
        let loaded = load(&rt, id).unwrap();
        assert_eq!(loaded.messages.len(), 4);
        assert_eq!(
            loaded.messages[0],
            Message::text(Role::User, "Hello \"世界\"")
        );
        assert_eq!(
            loaded.messages[1],
            Message::text(Role::Assistant, "[redacted]")
        );
        validate_pairing(&loaded.messages).unwrap();
        let call = loaded.messages[2].tool_calls().next().unwrap();
        assert_eq!(call.arguments["token"], "[redacted]");
        assert_eq!(call.arguments["path"], "a.txt");
        assert_eq!(
            loaded.messages[3].tool_result().unwrap().output,
            "fixture result"
        );
        assert_eq!(
            fs::read_dir(rt.paths.data_dir.join("sessions"))
                .unwrap()
                .count(),
            1
        );
        assert_eq!(fs::read_to_string(&path).unwrap(), SAMPLE);
        assert_eq!(fs::metadata(path).unwrap().modified().unwrap(), stamp);
        assert_eq!(fs::read_dir(nested).unwrap().count(), 2);
    }

    #[test]
    fn refuses_ambiguous_missing_unsafe_and_ephemeral_exports() {
        let f = Fixture::new();
        let rt = f.runtime(StorageMode::UsbSafe);
        let dir = f.0.join("in");
        fs::create_dir(&dir).unwrap();
        fs::write(dir.join("first.jsonl"), SAMPLE).unwrap();
        let id = Some("codex-session-1");
        assert!(matches!(
            migrate_codex(&rt, &f.0, "", id),
            Err(PocketError::Denied)
        ));
        assert!(migrate_codex(&rt, &dir, "", Some("../bad")).is_err());
        assert!(migrate_codex(&rt, &dir, "", Some("missing")).is_err());
        let temp = f.runtime(StorageMode::Ephemeral);
        assert!(matches!(
            migrate_codex(&temp, &dir, "", id),
            Err(PocketError::ReadOnly)
        ));
        fs::write(dir.join("second.jsonl"), SAMPLE).unwrap();
        assert!(matches!(
            migrate_codex(&rt, &dir, "", id),
            Err(PocketError::Conflict)
        ));
        assert!(!rt.paths.data_dir.exists());
    }

    #[test]
    fn refuses_export_from_inside_the_data_or_sessions_directory() {
        let f = Fixture::new();
        let rt = f.runtime(StorageMode::UsbSafe);
        for nested in ["imports", "sessions/imports"] {
            let source = rt.paths.data_dir.join(nested);
            fs::create_dir_all(&source).unwrap();
            fs::write(source.join("test.jsonl"), SAMPLE).unwrap();
            assert!(matches!(
                migrate_codex(&rt, &source, "", Some("codex-session-1")),
                Err(PocketError::Denied)
            ));
        }
    }

    #[test]
    fn skips_multi_link_source_and_unterminated_lines() {
        let f = Fixture::new();
        let rt = f.runtime(StorageMode::UsbSafe);
        let path = f.0.join("rollout.jsonl");
        fs::write(&path, SAMPLE).unwrap();
        fs::hard_link(&path, f.0.join("alias.jsonl")).unwrap();
        fs::write(
            f.0.join("torn.jsonl"),
            b"{\"type\":\"session_meta\",\"payload\":{\"id\":\"torn\"}}",
        )
        .unwrap();
        let report = migrate_codex(&rt, &f.0, "", None).unwrap();
        assert_eq!(report.len(), 1);
        assert!(report[0].contains("links=2"));
        assert!(report[0].contains("malformed="));
    }
}
