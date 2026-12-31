//! Parse both line grammars in memory. No file is published during planning.
use super::*;
use serde::Deserialize;
use serde_json::json;
use std::collections::HashSet;
use std::path::PathBuf;

const BAD: PocketError = PocketError::Tool("invalid patch");
const MATCH: PocketError = PocketError::Tool("missing or ambiguous patch context");
const UPDATE: &str = "*** Update File: ";
const SEARCH: &str = "<<<<<<< SEARCH";
const SPLIT: &str = "=======";
const END: &str = ">>>>>>> REPLACE";
const EOF: &str = "*** End of File";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Args<'a> {
    patch: &'a str,
}

struct Edit {
    path: PathBuf,
    expected: FileState,
    data: Option<Vec<u8>>,
    _permit: MemoryPermit,
}

pub(super) fn tool(ws: &Arc<Workspace>) -> Arc<dyn Tool> {
    let spec = spec(
        "apply_patch",
        ToolRisk::Write,
        concat!(
            "One undoable transaction. Use *** Begin Patch with Add/Delete/Update File ",
            "and exact @@ hunks, or *** Update File with SEARCH/REPLACE blocks."
        ),
        json!({"patch":{"type":"string"}}),
        &["patch"],
    );
    register(ws, spec, prepare)
}

fn prepare(
    ws: &Arc<Workspace>,
    ctx: &PrepareContext<'_>,
    call: &ToolCall,
    scope: &mut ApprovalScope,
) -> Result<Action> {
    let Args { patch } = arguments(call)?;
    if patch.len() > MAX_TOOL_ARGUMENT_BYTES || patch.contains('\0') {
        return Err(BAD);
    }
    let _scratch = ctx.memory.reserve(4096 + patch.lines().count() * 64)?;
    let mut lines = lines(patch)?;
    let codex = lines.first() == Some(&"*** Begin Patch");
    if codex {
        if lines.pop() != Some("*** End Patch") {
            return Err(BAD);
        }
        lines.remove(0);
    }
    let mut input = lines.as_slice();
    let mut edits = Vec::new();
    let mut parents = Vec::new();
    let mut keys = HashSet::new();
    while let Some((&header, rest)) = input.split_first() {
        if edits.len() == 64 {
            return Err(PocketError::Limit("patch paths"));
        }
        let (kind, raw) = if let Some(p) = header.strip_prefix(UPDATE) {
            ("update", p)
        } else if codex {
            if let Some(p) = header.strip_prefix("*** Add File: ") {
                ("add", p)
            } else if let Some(p) = header.strip_prefix("*** Delete File: ") {
                ("delete", p)
            } else {
                return Err(BAD);
            }
        } else {
            return Err(BAD);
        };
        let path = sandbox::relative(raw, false)?;
        let k = sandbox::key(&path)?;
        if !keys.insert(k) {
            return Err(BAD);
        }
        let (old, ancestors) = checkpoint::capture(ws, &path, ctx.control)?;
        let end = if codex {
            rest.iter().position(|s| s.starts_with("*** ") && *s != EOF)
        } else {
            // Header-like literal lines inside a replacement are data.
            let mut within = false;
            rest.iter().position(|s| {
                if *s == SEARCH {
                    within = true
                }
                if *s == END {
                    within = false
                }
                !within && s.starts_with(UPDATE)
            })
        }
        .unwrap_or(rest.len());
        let (body, next) = rest.split_at(end);
        input = next;
        let bound =
            old.data.as_ref().map_or(0, Vec::len) + body.iter().map(|s| s.len() + 2).sum::<usize>();
        let permit = ctx
            .memory
            .reserve(if kind == "delete" { 0 } else { bound })?;
        let data = match (kind, old.data.as_deref()) {
            ("add", None) => {
                let mut bytes = Vec::with_capacity(bound);
                for s in body {
                    bytes.extend_from_slice(s.strip_prefix('+').ok_or(BAD)?.as_bytes());
                    bytes.push(b'\n');
                }
                Some(bytes)
            }
            ("delete", Some(_)) if body.is_empty() => None,
            ("update", Some(raw)) => Some(update(raw, body, codex, bound, ctx)?),
            _ => return Err(BAD),
        };
        parents.push(ancestors);
        scope.paths.push(path.clone());
        edits.push(Edit {
            path,
            expected: old.state,
            data,
            _permit: permit,
        });
    }
    if edits.is_empty() {
        return Err(BAD);
    }
    for key in &keys {
        if std::path::Path::new(key)
            .ancestors()
            .skip(1)
            .any(|p| keys.contains(&*p.to_string_lossy()))
        {
            return Err(BAD);
        }
    }
    let store = checkpoint::Store {
        ws: ws.clone(),
        approval: Some((scope.workspace_generation, parents)),
    };
    Ok(Action::new(0, move |ctx, _| {
        let changes: Vec<_> = edits
            .iter()
            .map(|e| FileMutation {
                path: &e.path,
                expected: e.expected,
                replacement: e.data.as_deref(),
            })
            .collect();
        let id = store.apply(&changes, ctx.control)?;
        Ok(Output::new(format!(
            "Applied {} file(s). Checkpoint {id}.",
            changes.len()
        )))
    }))
}

fn lines(s: &str) -> Result<Vec<&str>> {
    if s.contains('\0') || s.ends_with('\r') {
        return Err(BAD);
    }
    let mut crlf = None;
    for (i, _) in s.match_indices('\n') {
        let cr = i > 0 && s.as_bytes()[i - 1] == b'\r';
        if crlf.replace(cr).is_some_and(|prev| prev != cr) {
            return Err(BAD);
        }
    }
    let result: Vec<_> = s.lines().collect();
    if result.iter().any(|s| s.contains('\r')) {
        return Err(BAD);
    }
    Ok(result)
}

struct Hunk<'a> {
    anchor: Option<&'a str>,
    old: Vec<&'a str>,
    new: Vec<&'a str>,
    eof: bool,
}

fn hunk<'a>(input: &mut &[&'a str], codex: bool) -> Result<Hunk<'a>> {
    let (&head, body) = input.split_first().ok_or(BAD)?;
    let mut h = Hunk {
        anchor: None,
        old: Vec::new(),
        new: Vec::new(),
        eof: false,
    };
    if codex {
        if head != "@@" {
            h.anchor = Some(head.strip_prefix("@@ ").ok_or(BAD)?)
        }
        let n = body
            .iter()
            .position(|s| s.starts_with("@@"))
            .unwrap_or(body.len());
        let (part, next) = body.split_at(n);
        *input = next;
        for (i, line) in part.iter().enumerate() {
            if *line == EOF && i + 1 == part.len() {
                h.eof = true
            } else if let Some(text) = line.strip_prefix(' ') {
                h.old.push(text);
                h.new.push(text)
            } else if let Some(text) = line.strip_prefix('-') {
                h.old.push(text)
            } else if let Some(text) = line.strip_prefix('+') {
                h.new.push(text)
            } else {
                return Err(BAD);
            }
        }
    } else {
        if head != SEARCH {
            return Err(BAD);
        }
        let mid = body.iter().position(|s| *s == SPLIT).ok_or(BAD)?;
        let end = body.iter().position(|s| *s == END).ok_or(BAD)?;
        if mid >= end || body[..end].contains(&SEARCH) || body[mid + 1..end].contains(&SPLIT) {
            return Err(BAD);
        }
        h.old.extend_from_slice(&body[..mid]);
        h.new.extend_from_slice(&body[mid + 1..end]);
        *input = &body[end + 1..];
    }
    if h.old == h.new {
        return Err(BAD);
    }
    Ok(h)
}

fn update(
    raw: &[u8],
    mut body: &[&str],
    codex: bool,
    bound: usize,
    ctx: &PrepareContext<'_>,
) -> Result<Vec<u8>> {
    if body.is_empty() {
        return Err(BAD);
    }
    let source = std::str::from_utf8(raw).map_err(|_| BAD)?;
    let text = source.strip_prefix('\u{feff}').unwrap_or(source);
    let _index = ctx.memory.reserve(text.lines().count() * 32)?;
    let original = lines(text)?;
    let newline = if text.contains("\r\n") {
        b"\r\n".as_slice()
    } else {
        b"\n".as_slice()
    };
    let mut spans = Vec::new();
    let mut cursor = 0;
    while !body.is_empty() {
        ctx.control.remaining()?;
        let h = hunk(&mut body, codex)?;
        let mut start = if codex { cursor } else { 0 };
        if let Some(anchor) = h.anchor {
            start += original[start..]
                .iter()
                .position(|s| *s == anchor)
                .ok_or(MATCH)?
                + 1;
        }
        if h.old.is_empty() {
            if !raw.is_empty() || !body.is_empty() || !spans.is_empty() {
                return Err(BAD);
            }
            spans.push((0, 0, h.new));
            continue;
        }
        let mut found = None;
        for (i, window) in original[start..].windows(h.old.len()).enumerate() {
            if i % 1024 == 0 {
                ctx.control.remaining()?;
            }
            let pos = start + i;
            if (!h.eof || pos + h.old.len() == original.len())
                && window == h.old
                && found.replace(pos).is_some()
            {
                return Err(MATCH);
            }
        }
        let pos = found.ok_or(MATCH)?;
        cursor = pos + h.old.len();
        spans.push((pos, cursor, h.new));
    }
    spans.sort_unstable_by_key(|span| span.0);
    let mut bytes = Vec::with_capacity(bound);
    bytes.extend_from_slice(&raw[..raw.len() - text.len()]);
    let mut wrote = false;
    let mut emit = |s: &str| {
        if wrote {
            bytes.extend_from_slice(newline)
        }
        bytes.extend_from_slice(s.as_bytes());
        wrote = true;
    };
    cursor = 0;
    for (start, end, new) in spans {
        if start < cursor {
            return Err(MATCH);
        }
        for line in &original[cursor..start] {
            emit(line)
        }
        for line in new {
            emit(line)
        }
        cursor = end;
    }
    for line in &original[cursor..] {
        emit(line)
    }
    if wrote && (raw.is_empty() || text.ends_with('\n')) {
        bytes.extend_from_slice(newline)
    }
    if bytes == raw {
        return Err(BAD);
    }
    Ok(bytes)
}
