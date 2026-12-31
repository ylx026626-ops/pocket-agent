//! Lazy directory traversal feeds the caller and a bounded number of helpers.
//! Only the lexicographically first output slot is retained, regardless of race order.
use super::*;
use regex_lite::Regex;
use serde::Deserialize;
use serde_json::json;
use std::collections::BTreeMap;
use std::fs::{File, ReadDir};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::thread;

const CHUNK: usize = 32 * 1024;
const LINE: usize = 64 * 1024;
const DIR_BUFFER: usize = 64 * 1024;
const MAX_FILE: u64 = 8 * 1024 * 1024;
const BAD: PocketError = PocketError::Tool("invalid search");

#[derive(Default, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Mode {
    #[default]
    Literal,
    Glob,
    Regex,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Args<'a> {
    path: &'a str,
    query: &'a str,
    #[serde(default)]
    mode: Mode,
    glob: Option<&'a str>,
    #[serde(default = "default_limit")]
    limit: usize,
}
fn default_limit() -> usize {
    100
}

fn glob(pattern: &str, path: bool) -> Result<Regex> {
    if pattern.is_empty() || pattern.len() > 4096 {
        return Err(BAD);
    }
    let mut out = String::new();
    if path {
        out.push('^')
    }
    let mut chars = pattern.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '?' => out.push_str("[^/]"),
            '*' if chars.next_if_eq(&'*').is_some() => {
                if chars.next_if_eq(&'/').is_some() {
                    out.push_str("(?:.*/)?")
                } else {
                    out.push_str(".*")
                }
            }
            '*' => out.push_str("[^/]*"),
            c => {
                if "\\.^$|+()[]{}".contains(c) {
                    out.push('\\')
                }
                out.push(c);
            }
        }
    }
    if path {
        out.push('$')
    }
    bounded_regex(&out)
}

enum Matcher {
    Text(String),
    Pattern(Regex),
}
impl Matcher {
    fn matches(&self, s: &str) -> bool {
        match self {
            Self::Text(t) => s.contains(t),
            Self::Pattern(re) => re.is_match(s),
        }
    }
}
fn ignored(path: &Path) -> bool {
    path.iter().any(|p| {
        [".git", "target", "node_modules"]
            .iter()
            .any(|skip| p.eq_ignore_ascii_case(skip))
    })
}

pub(super) fn tool(ws: &Arc<Workspace>) -> Arc<dyn Tool> {
    register(
        ws,
        spec(
            "search_files",
            ToolRisk::ReadOnly,
            "Search UTF-8 lines in a workspace directory. Use . for the root. Optional path glob.",
            json!({"path":{"type":"string"},"query":{"type":"string"},"mode":{"enum":["literal","glob","regex"]},
        "glob":{"type":"string"},"limit":{"type":"integer","minimum":1,"maximum":1000}}),
            &["path", "query"],
        ),
        |ws, ctx, call, scope| {
            let args: Args<'_> = arguments(call)?;
            if !(1..=1000).contains(&args.limit) || args.query.is_empty() || args.query.len() > 4096
            {
                return Err(BAD);
            }
            let path = sandbox::relative(args.path, true)?;
            if ignored(&path) {
                return Err(BAD);
            }
            let dir = ws.directory(&path)?;
            let id = dir.parent_id();
            let compiled = ctx.memory.reserve(2 * 32768 + 32768)?;
            let query = match args.mode {
                Mode::Literal => Matcher::Text(args.query.into()),
                Mode::Regex => Matcher::Pattern(bounded_regex(args.query)?),
                Mode::Glob => Matcher::Pattern(glob(args.query, false)?),
            };
            let filter = args.glob.map(|s| glob(s, true)).transpose()?;
            let max = args.limit;
            scope.paths.push(if path.as_os_str().is_empty() {
                PathBuf::from(".")
            } else {
                path.clone()
            });
            let ws = ws.clone();
            let work = CHUNK
                + LINE
                + 128 * 1024
                + filter.as_ref().map_or(0, regex_cache_bytes)
                + match &query {
                    Matcher::Text(_) => 0,
                    Matcher::Pattern(re) => regex_cache_bytes(re),
                };
            let scratch = work + DIR_BUFFER + 256 * 1024 + MAX_TOOL_OUTPUT_BYTES * 2 + max * 192;
            Ok(Action::new(scratch, move |ctx, _| {
                let _compiled = compiled;
                let dir = ws.directory(&path)?;
                if dir.parent_id() != id {
                    return Err(PocketError::Conflict);
                }
                // regex-lite may retain helper PikeVM caches until Regex::drop.
                let mut helpers = Vec::new();
                let search = Search {
                    ws: &ws,
                    query,
                    filter,
                    walk: Mutex::new(Walk {
                        base: path,
                        stack: vec![(None, dir.entries()?)],
                    }),
                    hits: Mutex::new(Hits {
                        limit: max,
                        cap: limit(ctx),
                        ..Hits::default()
                    }),
                };
                search.run(ctx, work, &mut helpers)?;
                Ok(search.hits.into_inner().map_err(|_| BAD)?.output())
            }))
        },
    )
}

struct Walk {
    base: PathBuf,
    stack: Vec<(Option<MemoryPermit>, ReadDir)>,
}
struct Search<'a> {
    ws: &'a Workspace,
    query: Matcher,
    filter: Option<Regex>,
    walk: Mutex<Walk>,
    hits: Mutex<Hits>,
}
impl Search<'_> {
    fn next(&self, c: RunControl<'_>) -> Result<Option<(String, File)>> {
        let mut walk = self.walk.lock().map_err(|_| BAD)?;
        while let Some((_, dir)) = walk.stack.last_mut() {
            c.remaining()?;
            let Some(item) = dir.next() else {
                walk.stack.pop();
                walk.base.pop();
                continue;
            };
            let Ok(item) = item else { continue };
            let Ok(name) = item.file_name().into_string() else {
                continue;
            };
            if name.contains(['\\', '/'])
                || sandbox::relative(&name, false).is_err()
                || ignored(Path::new(&name))
            {
                continue;
            }
            let rel = walk.base.join(name);
            let node = match self.ws.walk(&rel, false) {
                Ok(n) => n,
                Err(PocketError::Conflict) => return Err(PocketError::Conflict),
                Err(_) => continue,
            };
            if node.is_dir() {
                let charge = self.ws.memory.reserve(DIR_BUFFER)?;
                if let Ok(entries) = node.entries() {
                    walk.base = rel;
                    walk.stack.push((Some(charge), entries));
                }
            } else if let Some(file) = node.leaf {
                let name = rel.to_str().ok_or(BAD)?.replace('\\', "/");
                if file.metadata()?.len() <= MAX_FILE
                    && self.filter.as_ref().is_none_or(|g| g.is_match(&name))
                {
                    return Ok(Some((name, file)));
                }
            }
        }
        Ok(None)
    }
    fn run(
        &self,
        ctx: &ToolContext<'_>,
        work: usize,
        helpers: &mut Vec<MemoryPermit>,
    ) -> Result<()> {
        let n = thread::available_parallelism()
            .map_or(1, |n| n.get().min(MAX_WORKERS))
            .min(ctx.worker_budget.get());
        // Admit optional workers only after protecting four nested ReadDirs.
        // Release the headroom for Walk::next before any worker can run.
        if n <= 1 {
            return self.worker(ctx.control);
        }
        let Ok(headroom) = ctx.memory.reserve(4 * DIR_BUFFER) else {
            return self.worker(ctx.control);
        };
        for _ in 1..n {
            let Ok(permit) = ctx.memory.reserve(work + MIN_WORKER_STACK_BYTES) else {
                break;
            };
            helpers.push(permit);
        }
        drop(headroom);
        thread::scope(|s| {
            let mut threads = Vec::new();
            let c = ctx.control;
            for _ in 0..helpers.len() {
                let worker = thread::Builder::new()
                    .stack_size(MIN_WORKER_STACK_BYTES)
                    .spawn_scoped(s, move || self.worker(c));
                if let Ok(t) = worker {
                    threads.push(t)
                } else {
                    helpers.truncate(threads.len());
                    break;
                }
            }
            let mut result = self.worker(c);
            for t in threads {
                result = result.and(t.join().map_err(|_| BAD)?)
            }
            result
        })
    }
    fn worker(&self, c: RunControl<'_>) -> Result<()> {
        let mut buf = vec![0; CHUNK];
        let mut line = Vec::with_capacity(LINE);
        while let Some((path, file)) = self.next(c)? {
            let mut input = file.take(MAX_FILE);
            let mut prefix = 0;
            while prefix < 4096 {
                c.remaining()?;
                let n = input.read(&mut buf[prefix..4096])?;
                if n == 0 {
                    break;
                }
                prefix += n;
            }
            if buf[..prefix].contains(&0) {
                continue;
            }
            line.clear();
            let mut number = 1;
            let mut long = false;
            let mut n = prefix;
            while n > 0 {
                c.remaining()?;
                for part in buf[..n].split_inclusive(|b| *b == b'\n') {
                    let text = part.strip_suffix(b"\n").unwrap_or(part);
                    let take = text.len().min(LINE - line.len());
                    long |= take < text.len();
                    line.extend_from_slice(&text[..take]);
                    if part.ends_with(b"\n") {
                        self.post(&path, number, &line, long)?;
                        number += 1;
                        line.clear();
                        long = false;
                    }
                }
                n = input.read(&mut buf)?;
            }
            if !line.is_empty() {
                self.post(&path, number, &line, long)?
            }
        }
        Ok(())
    }
    fn post(&self, path: &str, number: usize, line: &[u8], long: bool) -> Result<()> {
        if long {
            self.hits.lock().map_err(|_| BAD)?.truncated = true;
            return Ok(());
        }
        if let Ok(line) = std::str::from_utf8(line.strip_suffix(b"\r").unwrap_or(line)) {
            if self.query.matches(line) {
                self.hits
                    .lock()
                    .map_err(|_| BAD)?
                    .insert(path, number, line);
            }
        }
        Ok(())
    }
}

#[derive(Default)]
struct Hits {
    rows: BTreeMap<(String, usize), String>,
    limit: usize,
    cap: usize,
    bytes: usize,
    truncated: bool,
}
impl Hits {
    fn insert(&mut self, path: &str, n: usize, line: &str) {
        if self.rows.len() >= self.limit || self.bytes >= self.cap {
            if let Some(((worst, number), _)) = self.rows.last_key_value() {
                if (path, n) > (worst.as_str(), *number) {
                    self.truncated = true;
                    return;
                }
            }
        }
        let mut row = format!("{path}:{n}:");
        let len = line.floor_char_boundary(line.len().min(self.cap.saturating_sub(row.len())));
        row.push_str(&line[..len]);
        row.push('\n');
        self.truncated |= len < line.len();
        self.bytes += row.len();
        self.rows.insert((path.into(), n), row);
        // Keep the row straddling the cap so its prefix is deterministic too.
        while let Some((_, last)) = self.rows.last_key_value() {
            if self.rows.len() <= self.limit && self.bytes - last.len() < self.cap {
                break;
            }
            self.bytes -= last.len();
            self.rows.pop_last();
            self.truncated = true;
        }
    }
    fn output(self) -> Output {
        let mut out = Output::new(String::with_capacity(self.cap));
        for row in self.rows.into_values() {
            out.push(&row, self.cap)
        }
        out.truncated |= self.truncated;
        out
    }
}

#[test]
fn full_hits_skip_worse_keys_but_accept_earlier_paths() {
    for (limit, cap) in [(1, 1024), (3, 5)] {
        let mut h = Hits {
            limit,
            cap,
            ..Hits::default()
        };
        h.insert("b", 2, "hit");
        let before = h.bytes;
        for i in 3..10000 {
            h.insert("b", i, "ignored");
        }
        assert_eq!(h.bytes, before);
        assert!(h.truncated);
        h.insert("a", 9, "first");
        assert!(h.output().text.starts_with("a:9:"));
    }
}
