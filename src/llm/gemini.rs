use super::*;

pub(super) fn path(model: &str) -> Result<String> {
    let model = gemini_segment(model)?;
    let mut path = String::from("/v1beta/models/");
    for b in model.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            path.push(char::from(b));
        } else {
            use std::fmt::Write;
            write!(path, "%{b:02X}").map_err(|_| invalid())?;
        }
    }
    path.push_str(":streamGenerateContent?alt=sse");
    Ok(path)
}

// The frozen transcript has a scoped opaque signature but no thought flag.
// Keep ordinary signatures verbatim. A tagged tuple keeps thought text out of
// visible Text blocks and can only be replayed as these two typed fields.
const THOUGHT: &str = "\0gemini-thought:";

fn replay(mut part: Value, signature: Option<&str>) -> Result<Value> {
    if let Some(s) = signature {
        if let Some(value) = s.strip_prefix(THOUGHT) {
            let (text, sig): (Option<String>, Option<String>) =
                serde_json::from_str(value).map_err(|_| invalid())?;
            match text {
                Some(text) if part["text"] == "" => part["text"] = text.into(),
                None if part["functionCall"].is_object() => {}
                _ => return Err(invalid()),
            }
            part["thought"] = true.into();
            if let Some(sig) = sig {
                part["thoughtSignature"] = sig.into();
            }
        } else {
            part["thoughtSignature"] = s.into();
        }
    }
    Ok(part)
}

pub(super) fn request(cfg: &ProviderConfig, req: &LlmRequest<'_>) -> Result<Value> {
    let (mut contents, mut system) = (Vec::new(), Vec::new());
    turns(
        req,
        &mut contents,
        &mut system,
        "model",
        "parts",
        |b, call| match b {
            ContentBlock::Text {
                text,
                thought_signature,
            } => replay(json!({"text":text}), thought_signature.as_deref()),
            ContentBlock::Refusal(text) => Ok(json!({"text":text})),
            ContentBlock::ToolCall(c) => {
                let mut f = json!({"name":c.name,"args":c.arguments});
                if let Some(id) = &c.native_id {
                    f["id"] = json!(id);
                }
                let mut part = json!({});
                part["functionCall"] = f;
                replay(part, c.thought_signature.as_deref())
            }
            ContentBlock::ToolResult(result) => {
                let call = call.ok_or_else(invalid)?;
                let name = result.paired_name(call)?;
                let key = if result.is_error { "error" } else { "output" };
                let mut part =
                    json!({"functionResponse":{"name":name,"response":{(key):result.output}}});
                if let Some(id) = &call.native_id {
                    part["functionResponse"]["id"] = json!(id);
                }
                Ok(part)
            }
            _ => Err(invalid()),
        },
    )?;
    let mut body =
        json!({"generationConfig":{"maxOutputTokens":cfg.max_output_tokens,"candidateCount":1}});
    body["contents"] = Value::Array(contents);
    if !system.is_empty() {
        body["systemInstruction"] = json!({"parts":system});
    }
    if !req.tools.is_empty() {
        body["tools"] = json!([{"functionDeclarations":[]}]);
        body["tools"][0]["functionDeclarations"] = Value::Array(req.tools.iter().map(|t| json!({
            "name":t.name,"description":t.description,"parametersJsonSchema":t.input_schema
        })).collect());
    }
    Ok(body)
}

fn usage(v: &Value) -> Result<TokenUsage> {
    let prompt = v["promptTokenCount"].as_u64().ok_or_else(invalid)?;
    let cache_read = pricing::count(v, "cachedContentTokenCount")?;
    let tool = pricing::count(v, "toolUsePromptTokenCount")?;
    let input = prompt
        .checked_sub(cache_read)
        .and_then(|n| n.checked_add(tool))
        .ok_or_else(invalid)?;
    let reasoning = pricing::count(v, "thoughtsTokenCount")?;
    let output = pricing::count(v, "candidatesTokenCount")?
        .checked_add(reasoning)
        .ok_or_else(invalid)?;
    pricing::check_total(
        v,
        "totalTokenCount",
        prompt.checked_add(tool).ok_or_else(invalid)?,
        output,
    )?;
    Ok(TokenUsage {
        input,
        cache_read,
        output,
        reasoning,
        ..Default::default()
    })
}

pub(super) struct Gemini {
    round: usize,
}

impl Gemini {
    pub(super) fn new(round: usize) -> Self {
        Self { round }
    }

    fn part(&self, part: &Value, out: &mut Output, emit: &mut Emit<'_>) -> Result<()> {
        let mut text = optional(&part["text"])?;
        let sig = optional(&part["thoughtSignature"])?;
        if text.is_none() && sig.is_some() && part.get("functionCall").is_none() {
            text = Some("");
        }
        if sig.is_some_and(|s| s.is_empty() || s.starts_with(THOUGHT) || s.len() > MAX_REPLAY_BYTES)
            || text.is_some() == part["functionCall"].is_object()
            || (text.is_some() && part.get("functionCall").is_some())
        {
            return Err(invalid());
        }
        let thought = match &part["thought"] {
            Value::Null => false,
            Value::Bool(b) => *b,
            _ => return Err(invalid()),
        };
        if sig.is_none() {
            if let Some(text) = text {
                // Unsigned private thinking is neither displayed nor replayed.
                return if thought {
                    Ok(())
                } else {
                    out.text(text, false, emit)
                };
            }
        }
        let size = text.map_or(0, str::len) + sig.map_or(0, str::len);
        out.charge(size, 512 + size * 2)?;
        let thought_signature = if thought && sig.is_some() {
            let n = JsonSize::of(&(text, sig))?.len + THOUGHT.len();
            if n > MAX_REPLAY_BYTES {
                return Err(PocketError::Limit("Gemini thought"));
            }
            out.charge(0, n * 2)?;
            Some(format!("{THOUGHT}{}", serde_json::to_string(&(text, sig))?))
        } else {
            sig.map(Into::into)
        };
        if let Some(s) = text {
            if !thought && !s.is_empty() {
                emit(StreamEvent::TextDelta(s.into()))?;
            }
            if !s.is_empty() || thought_signature.is_some() {
                out.blocks.push(ContentBlock::Text {
                    text: if thought { String::new() } else { s.into() },
                    thought_signature,
                });
            }
        } else {
            let f = &part["functionCall"];
            if f.get("partialArgs").is_some()
                || !matches!(f["willContinue"], Value::Null | Value::Bool(false))
                || part.get("partialArgs").is_some()
                || part["willContinue"] == true
            {
                return Err(invalid());
            }
            let ordinal = out.call()?;
            let native = optional(&f["id"])?;
            let name = required(&f["name"])?;
            if native.is_some_and(|s| s.len() > 256) || name.len() > 64 {
                return Err(invalid());
            }
            let id = format!("local-gemini-{}-{}", self.round, ordinal);
            let arguments = if f["args"].is_null() {
                Map::new()
            } else {
                inline_arguments(&f["args"], out)?
            };
            emit(StreamEvent::ToolCallDelta {
                index: ordinal,
                id: Some(id.clone()),
                name: Some(name.into()),
                arguments_fragment: String::new(),
            })?;
            out.blocks.push(ContentBlock::ToolCall(ToolCall {
                id,
                native_id: native.map(Into::into),
                name: name.into(),
                arguments,
                thought_signature,
            }));
        }
        Ok(())
    }

    pub(super) fn event(&mut self, v: &Value, out: &mut Output, emit: &mut Emit<'_>) -> Result<()> {
        if !v["usageMetadata"].is_null() {
            out.usage = None;
            out.usage = Some(usage(&v["usageMetadata"])?);
        }
        let candidates = match &v["candidates"] {
            Value::Null => &[][..],
            Value::Array(a) => a.as_slice(),
            _ => return Err(invalid()),
        };
        if optional(&v["promptFeedback"]["blockReason"])?
            .is_some_and(|r| !matches!(r, "" | "BLOCK_REASON_UNSPECIFIED"))
        {
            if !candidates.is_empty() || out.reason.is_some() || !out.blocks.is_empty() {
                return Err(invalid());
            }
            out.reason = Some(FinishReason::Filtered);
            return Ok(());
        }
        if candidates.is_empty() {
            return Ok(());
        }
        let c = &candidates[0];
        if candidates.len() != 1
            || out.reason.is_some()
            || c.get("index").is_some_and(|n| n.as_u64() != Some(0))
            || optional(&c["content"]["role"])?.is_some_and(|r| r != "model")
        {
            return Err(invalid());
        }
        if !c["content"]["parts"].is_null() {
            for part in c["content"]["parts"].as_array().ok_or_else(invalid)? {
                self.part(part, out, emit)?;
            }
        }
        if let Some(reason) = optional(&c["finishReason"])? {
            out.reason = Some(match reason {
                "STOP" => out.stop(),
                "MAX_TOKENS" => FinishReason::Length,
                "SAFETY"
                | "RECITATION"
                | "BLOCKLIST"
                | "PROHIBITED_CONTENT"
                | "SPII"
                | "IMAGE_SAFETY"
                | "IMAGE_PROHIBITED_CONTENT" => FinishReason::Filtered,
                _ => return Err(invalid()),
            });
        }
        Ok(())
    }
}
