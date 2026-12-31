use super::*;
use serde::Deserialize;
use serde_json::json;
use std::io::Read;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Args<'a> {
    path: &'a str,
    #[serde(default = "first")]
    start_line: u64,
    #[serde(default = "last")]
    end_line: u64,
}
fn first() -> u64 {
    1
}
fn last() -> u64 {
    u64::MAX
}

pub(super) fn tool(ws: &Arc<Workspace>) -> Arc<dyn Tool> {
    register(
        ws,
        spec(
            "read_file",
            ToolRisk::ReadOnly,
            "Read UTF-8 workspace text, with inclusive 1-based lines.",
            json!({"path":{"type":"string"},"start_line":{"type":"integer","minimum":1},"end_line":{"type":"integer","minimum":1}}),
            &["path"],
        ),
        |ws, _, call, scope| {
            let Args {
                path,
                start_line,
                end_line,
            } = arguments(call)?;
            if start_line == 0 || end_line < start_line {
                return Err(PocketError::Tool("invalid line range"));
            }
            let rel = sandbox::relative(path, false)?;
            let node = ws.walk(&rel, false)?;
            let before = sandbox::info(
                node.leaf
                    .as_ref()
                    .ok_or(PocketError::Tool("file required"))?,
            )?;
            let parents = node.ancestors();
            scope.paths.push(rel.clone());
            let ws = ws.clone();
            Ok(Action::new(8196, move |ctx, _| {
                let node = ws.walk(&rel, false)?;
                if node.ancestors() != parents {
                    return Err(PocketError::Conflict);
                }
                let mut file = node.leaf.ok_or(PocketError::Conflict)?;
                if sandbox::info(&file)? != before {
                    return Err(PocketError::Conflict);
                }
                let out = read(&mut file, start_line, end_line, ctx)?;
                if sandbox::info(&file)? != before {
                    return Err(PocketError::Conflict);
                }
                Ok(out)
            }))
        },
    )
}

fn read(file: &mut impl Read, start: u64, end: u64, ctx: &ToolContext<'_>) -> Result<Output> {
    let cap = limit(ctx);
    let mut buf = [0u8; 8196];
    let mut out = Output::new(String::with_capacity(cap));
    let mut line = 1;
    let mut carry = 0;
    let mut first = true;
    loop {
        ctx.control.remaining()?;
        let mut size = carry;
        // Fill the prefix even when the underlying file returns short reads.
        while size < 8192 {
            let n = file.read(&mut buf[size..8192])?;
            if n == 0 {
                break;
            }
            size += n;
        }
        if first && buf[..size].contains(&0) {
            return Err(PocketError::Tool("binary file"));
        }
        first = false;
        let text = match std::str::from_utf8(&buf[..size]) {
            Ok(t) => t,
            Err(e) if e.error_len().is_none() && size == 8192 => {
                std::str::from_utf8(&buf[..e.valid_up_to()])
                    .map_err(|_| PocketError::Tool("invalid UTF-8"))?
            }
            Err(_) => return Err(PocketError::Tool("invalid UTF-8")),
        };
        for part in text.split_inclusive('\n') {
            if line >= start {
                out.push(part, cap)
            }
            if part.ends_with('\n') {
                line = line.saturating_add(1)
            }
            if line > end || out.truncated {
                return Ok(out);
            }
        }
        if size < 8192 {
            return Ok(out);
        }
        carry = size - text.len();
        buf.copy_within(size - carry..size, 0);
    }
}
