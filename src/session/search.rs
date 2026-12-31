use super::*;

/// A byte miss is conclusive only for exact, unescaped ASCII. All positives
/// are checked on visible, decoded fields. Structural replay always runs.
pub(super) struct Matcher<'a> {
    query: &'a str,
    fast: bool,
    regex: Option<regex_lite::Regex>,
    _permit: MemoryPermit,
    _cache: MemoryPermit,
}

impl<'a> Matcher<'a> {
    pub fn new(memory: &Arc<MemoryBudget>, query: &'a str, regex: bool) -> Result<Self> {
        if query.len() > 4096 {
            return Err(PocketError::Limit("search query"));
        }
        let permit = memory.reserve(if regex { 128 * 1024 } else { 0 })?;
        let fast = !regex
            && !query.is_empty()
            && query
                .bytes()
                .all(|b| b.is_ascii() && !b.is_ascii_control() && !matches!(b, b'"' | b'\\'));
        let regex = regex.then(|| bounded_regex(query)).transpose()?;
        Ok(Self {
            query,
            fast,
            _cache: memory.reserve(regex.as_ref().map_or(0, regex_cache_bytes))?,
            regex,
            _permit: permit,
        })
    }

    pub fn candidate(&self, raw: &[u8]) -> bool {
        if !self.fast || raw.contains(&b'\\') {
            return true;
        }
        // No JSON conversion, allocation, normalization or case folding.
        // str::contains uses exact UTF-8 bytes. Leave malformed lines to serde.
        std::str::from_utf8(raw)
            .ok()
            .is_none_or(|s| s.contains(self.query))
    }

    pub fn find(&self, text: &str) -> Option<usize> {
        match &self.regex {
            Some(regex) => regex.find(text).map(|m| m.start()),
            None => text.find(self.query),
        }
    }
}

pub(super) fn excerpt(text: &str, index: usize) -> String {
    let start = text.ceil_char_boundary(index.saturating_sub(96));
    let end = text.floor_char_boundary((start + 384).min(text.len()));
    text[start..end]
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

pub(super) fn visible(messages: &[Message]) -> impl Iterator<Item = &str> {
    messages
        .iter()
        .flat_map(|m| &m.content)
        .filter_map(|b| match b {
            ContentBlock::Text { text, .. } | ContentBlock::Refusal(text) => Some(text.as_str()),
            ContentBlock::ToolResult(r) => Some(r.output.as_str()),
            ContentBlock::Reasoning { .. } | ContentBlock::ToolCall(_) => None,
        })
}

pub fn search(runtime: &RuntimeContext, query: &str, limit: usize) -> Result<Vec<String>> {
    search_with_active(runtime, None, query, false, limit)
}

pub fn search_regex(runtime: &RuntimeContext, query: &str, limit: usize) -> Result<Vec<String>> {
    search_with_active(runtime, None, query, true, limit)
}

pub fn search_with_active(
    runtime: &RuntimeContext,
    active: Option<&SessionSnapshot>,
    query: &str,
    regex: bool,
    limit: usize,
) -> Result<Vec<String>> {
    search_inner(runtime, active, None, query, regex, limit)
}

pub(super) fn search_inner(
    runtime: &RuntimeContext,
    active: Option<&SessionSnapshot>,
    journal: Option<&[u8]>,
    query: &str,
    regex: bool,
    limit: usize,
) -> Result<Vec<String>> {
    if query.is_empty() {
        return Err(PocketError::Config("empty search query"));
    }
    if limit > MAX_RESULTS {
        return Err(PocketError::Limit("search hits"));
    }
    if limit == 0 {
        return Ok(Vec::new());
    }
    let matcher = Matcher::new(&runtime.memory, query, regex)?;
    let _hits = runtime.memory.reserve(limit * 512)?;
    let mut hits = Vec::with_capacity(limit);
    let collect = |hits: &mut Vec<String>, id: &str, messages: &[Message]| {
        for text in visible(messages) {
            if hits.len() == limit {
                break;
            }
            if let Some(index) = matcher.find(text) {
                hits.push(format!("{id} {}", excerpt(text, index)));
            }
        }
    };
    if let Some(snapshot) = active {
        check_id(&snapshot.header.session_id)?;
        let id = &snapshot.header.session_id;
        if let Some(bytes) = journal {
            // Already validated by Store. Decode one matching record at a
            // time. Context replacements can repeat the protected suffix.
            for raw in bytes.split(|b| *b == b'\n') {
                if hits.len() == limit {
                    break;
                }
                if raw.is_empty() || !matcher.candidate(raw) {
                    continue;
                }
                let _decode = runtime.memory.reserve(decode_size(raw))?;
                match serde_json::from_slice(raw)? {
                    SessionRecord::Header(_) => (),
                    SessionRecord::Turn { messages, .. } => collect(&mut hits, id, &messages),
                    SessionRecord::Context { messages, .. } => {
                        for text in visible(&messages) {
                            if hits.len() == limit {
                                break;
                            }
                            if let Some(i) = matcher.find(text) {
                                let hit = format!("{id} {}", excerpt(text, i));
                                if !hits.contains(&hit) {
                                    hits.push(hit);
                                }
                            }
                        }
                    }
                }
            }
        } else {
            collect(&mut hits, id, &snapshot.messages);
        }
    }
    if hits.len() == limit
        || runtime.paths.storage == StorageMode::Ephemeral
        || matches!(
            runtime.persistence.state(),
            PersistenceState::Removed | PersistenceState::Ephemeral
        )
    {
        return Ok(hits);
    }
    let dir = match session_dir(runtime) {
        Ok(Some(dir)) => dir,
        Ok(None) => return Ok(hits),
        Err(_) if active.is_some() && runtime.persistence.state() == PersistenceState::Removed => {
            let _ = writeln!(io::stderr().lock(), "Warning: incomplete search, session directory removed. Showing active session only.");
            return Ok(hits);
        }
        Err(e) => return Err(e),
    };
    let (names, _ids) = ids(runtime, &dir)?;
    for id in names {
        if active.is_some_and(|a| a.header.session_id == id) {
            continue;
        }
        // Finish validation of this member even when the final hit was found.
        let before = hits.len();
        let peer = scan(runtime, &dir, &id, false, Some(&matcher), |messages| {
            if hits.len() < limit {
                collect(&mut hits, &id, messages);
            }
            Ok(())
        });
        let warning = match peer {
            Ok((loaded, _)) => loaded.warning,
            Err(PocketError::Limit("live memory")) => {
                return Err(PocketError::Limit("live memory"))
            }
            Err(e) => Some(e.code()),
        };
        if let Some(reason) = warning {
            hits.truncate(before);
            let _ = writeln!(
                io::stderr().lock(),
                "Warning: skipping unreadable session {id} ({reason})"
            );
            continue;
        }
        if hits.len() == limit {
            break;
        }
    }
    Ok(hits)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capture_table_is_admitted_before_first_match() {
        let memory = Arc::new(MemoryBudget::new(768 * 1024));
        assert!(Matcher::new(&memory, "abc", true)
            .unwrap()
            .find("abc")
            .is_some());
        assert!(matches!(
            Matcher::new(&memory, &"(a)".repeat(32), true),
            Err(PocketError::Limit("live memory"))
        ));
        assert_eq!(memory.used(), 0);
    }

    #[test]
    fn raw_miss_only_filters_unambiguous_ascii_literals() {
        let memory = Arc::new(MemoryBudget::new(MAX_LIVE_BYTES));
        let matcher = Matcher::new(&memory, "Hello", false).unwrap();
        assert!(!matcher.candidate(br#"{"text":"other"}"#));
        assert!(matcher.candidate(br#"{"text":"H\u0065llo"}"#));
        assert!(matcher.candidate(br#"{"text":"Hello"}"#));
        for q in ["\"", "\\", "\n", "\u{7f}", "你好"] {
            assert!(Matcher::new(&memory, q, false).unwrap().candidate(b"other"));
        }
        assert!(Matcher::new(&memory, "^H", true)
            .unwrap()
            .candidate(b"other"));
    }
}
