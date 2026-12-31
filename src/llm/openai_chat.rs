use super::*;

pub(super) fn request(cfg: &ProviderConfig, req: &LlmRequest<'_>) -> Result<Value> {
    let mut messages = Vec::new();
    for m in req.messages {
        let mut msg = json!({"role":role(m.role)});
        let mut text = String::new();
        let mut refusal = String::new();
        let mut calls = Vec::new();
        for b in &m.content {
            match b {
                ContentBlock::Text{text:s,..} => text.push_str(s),
                ContentBlock::Refusal(s) => refusal.push_str(s),
                ContentBlock::ToolCall(c) => calls.push(json!({
                    "id":c.id,"type":"function","function":{"name":c.name,"arguments":serde_json::to_string(&c.arguments)?}
                })),
                ContentBlock::ToolResult(r) => {
                    msg["tool_call_id"] = json!(r.call_id);
                    text.push_str(&r.output);
                }
                _ => return Err(invalid()),
            }
        }
        if !text.is_empty() || (calls.is_empty() && refusal.is_empty()) {
            msg["content"] = text.into();
        }
        if !refusal.is_empty() {
            msg["refusal"] = refusal.into();
        }
        if !calls.is_empty() {
            msg["tool_calls"] = Value::Array(calls);
        }
        messages.push(msg);
    }
    let mut body = json!({"model":cfg.model,"stream":true,"stream_options":{"include_usage":true},
        "max_completion_tokens":cfg.max_output_tokens});
    body["messages"] = Value::Array(messages);
    if openai_reasoning(&cfg.model) {
        if let Some(e) = &cfg.effort {
            body["reasoning_effort"] = json!(e);
        }
    }
    if !req.tools.is_empty() {
        body["tools"] = Value::Array(req.tools.iter().map(|t| json!({"type":"function",
            "function":{"name":t.name,"description":t.description,"parameters":t.input_schema}
        })).collect());
    }
    Ok(body)
}

fn usage(v: &Value) -> Result<TokenUsage> {
    let detail = |group: &str, key| {
        if v[group].is_null() || v[group].is_object() {
            pricing::count(&v[group], key)
        } else {
            Err(invalid())
        }
    };
    let prompt = v["prompt_tokens"].as_u64().ok_or_else(invalid)?;
    let output = v["completion_tokens"].as_u64().ok_or_else(invalid)?;
    let cache_read = detail("prompt_tokens_details", "cached_tokens")?;
    let reasoning = detail("completion_tokens_details", "reasoning_tokens")?;
    pricing::check_total(v, "total_tokens", prompt, output)?;
    if reasoning > output {
        return Err(invalid());
    }
    Ok(TokenUsage {
        input: prompt.checked_sub(cache_read).ok_or_else(invalid)?,
        cache_read,
        output,
        reasoning,
        ..Default::default()
    })
}

#[derive(Default)]
struct Call {
    id: Option<String>,
    name: String,
    args: Arguments,
}

#[derive(Default)]
pub(super) struct Chat {
    calls: Vec<Call>,
    done: bool,
}

impl Chat {
    pub(super) fn event(&mut self, v: &Value, out: &mut Output, emit: &mut Emit<'_>) -> Result<()> {
        if self.done {
            return Err(invalid());
        }
        if !v["usage"].is_null() {
            let current = usage(&v["usage"])?;
            if out
                .usage
                .replace(current)
                .is_some_and(|prev| prev != current)
            {
                out.usage = None;
                return Err(invalid());
            }
        }
        let choices = v["choices"].as_array().ok_or_else(invalid)?;
        if choices.is_empty() {
            return Ok(());
        }
        if choices.len() != 1 || out.reason.is_some() {
            return Err(invalid());
        }
        let c = &choices[0];
        if c.get("index").is_some_and(|i| i.as_u64() != Some(0)) {
            return Err(invalid());
        }
        let delta = &c["delta"];
        if !(delta.is_object() || delta.is_null())
            || optional(&delta["role"])?.is_some_and(|r| r != "assistant")
            || !delta["function_call"].is_null()
        {
            return Err(invalid());
        }
        for (field, refusal) in [("content", false), ("refusal", true)] {
            if let Some(text) = optional(&delta[field])? {
                out.text(text, refusal, emit)?;
            }
        }
        if !delta["tool_calls"].is_null() {
            for item in delta["tool_calls"].as_array().ok_or_else(invalid)? {
                let i = index(&item["index"])?;
                if i == self.calls.len() {
                    out.call()?;
                    self.calls.push(Call::default());
                }
                let call = self.calls.get_mut(i).ok_or_else(invalid)?;
                if optional(&item["type"])?.is_some_and(|s| s != "function") {
                    return Err(invalid());
                }
                let id = optional(&item["id"])?;
                set_once(&mut call.id, id)?;
                let f = &item["function"];
                if !f.is_null() && !f.is_object() {
                    return Err(invalid());
                }
                let name = optional(&f["name"])?;
                if let Some(n) = name {
                    if n.len() + call.name.len() > 64 {
                        return Err(invalid());
                    }
                    call.name.push_str(n);
                }
                let arg = optional(&f["arguments"])?.unwrap_or_default();
                if !arg.is_empty() {
                    call.args.push(arg, &out.memory)?;
                }
                emit(StreamEvent::ToolCallDelta {
                    index: i,
                    id: id.map(Into::into),
                    name: name.map(Into::into),
                    arguments_fragment: arg.into(),
                })?;
            }
        }
        if let Some(s) = optional(&c["finish_reason"])? {
            out.reason = Some(match s {
                "stop" => FinishReason::Stop,
                "tool_calls" => FinishReason::ToolCalls,
                "length" => FinishReason::Length,
                "content_filter" => FinishReason::Filtered,
                _ => return Err(invalid()),
            });
        }
        Ok(())
    }

    pub(super) fn done(&mut self, out: &Output) -> Result<()> {
        if self.done || out.reason.is_none() {
            return Err(invalid());
        }
        self.done = true;
        Ok(())
    }

    pub(super) fn finish(self, out: &mut Output) -> Result<()> {
        if !self.done {
            return Err(invalid());
        }
        for c in self.calls {
            let id = c.id.ok_or_else(invalid)?;
            let arguments = c.args.finish(out)?;
            out.blocks.push(ContentBlock::ToolCall(ToolCall {
                native_id: Some(id.clone()),
                id,
                name: c.name,
                arguments,
                thought_signature: None,
            }));
        }
        Ok(())
    }
}
