use super::*;
use sha2::{Digest, Sha256};

pub(super) fn request(cfg: &ProviderConfig, req: &LlmRequest<'_>) -> Result<Value> {
    let mut input = Vec::new();
    for m in req.messages {
        let mut parts = Vec::new();
        let mut items = m
            .replay
            .iter()
            .flat_map(|meta| &meta.response_items)
            .peekable();
        let mut phase = m
            .replay
            .as_ref()
            .filter(|r| r.response_items.is_empty())
            .and_then(|r| r.phase.as_deref());
        let flush = |parts: &mut Vec<Value>, input: &mut Vec<Value>, phase: Option<&str>| {
            if !parts.is_empty() {
                let mut message = json!({"type":"message","role":role(m.role)});
                message["content"] = Value::Array(std::mem::take(parts));
                if let Some(p) = phase {
                    message["phase"] = json!(p);
                }
                input.push(message);
            }
        };
        for (i, b) in m.content.iter().enumerate() {
            if let Some(item) = items.next_if(|item| item.start == i) {
                flush(&mut parts, &mut input, phase);
                phase = item.phase.as_deref();
            }
            match b {
                ContentBlock::Text { text, .. } => {
                    let kind = if m.role == Role::Assistant {
                        "output_text"
                    } else {
                        "input_text"
                    };
                    parts.push(json!({"type":kind,"text":text}));
                }
                ContentBlock::Refusal(s) => parts.push(json!({"type":"refusal","refusal":s})),
                _ => {
                    flush(&mut parts, &mut input, phase);
                    input.push(match b {
                        ContentBlock::Reasoning{id,encrypted_content} => json!({"type":"reasoning",
                            "id":id,"encrypted_content":encrypted_content,"summary":[]}),
                        ContentBlock::ToolCall(c) => json!({"type":"function_call","call_id":c.id,
                            "name":c.name,"arguments":serde_json::to_string(&c.arguments)?}),
                        ContentBlock::ToolResult(r) => json!({"type":"function_call_output","call_id":r.call_id,"output":r.output}),
                        _ => return Err(invalid()),
                    });
                }
            }
        }
        flush(&mut parts, &mut input, phase);
    }
    let mut body = json!({"model":cfg.model,"stream":true,"store":false,"max_output_tokens":cfg.max_output_tokens});
    body["input"] = Value::Array(input);
    if openai_reasoning(&cfg.model) {
        body["include"] = json!(["reasoning.encrypted_content"]);
        if let Some(e) = &cfg.effort {
            body["reasoning"] = json!({"effort":e});
        }
    }
    if !req.tools.is_empty() {
        body["tools"] = Value::Array(req.tools.iter().map(|t| json!({
            "type":"function","name":t.name,"description":t.description,"parameters":t.input_schema,"strict":false
        })).collect());
    }
    Ok(body)
}

struct Part {
    refusal: bool,
    text: String,
    closed: bool,
}

#[derive(Default)]
struct Function {
    ordinal: usize,
    call_id: Option<String>,
    name: Option<String>,
    args: Arguments,
    // ArgumentBuffer deliberately exposes no backing bytes. Compare repeated
    // verbatim snapshots without duplicating the buffer or parsing it twice.
    digest: Sha256,
    closed: bool,
    incomplete: bool,
}

impl Function {
    fn append(&mut self, s: &str, out: &Output) -> Result<()> {
        if self.closed {
            return Err(invalid());
        }
        self.args.push(s, &out.memory)?;
        self.digest.update(s.as_bytes());
        Ok(())
    }

    fn snapshot(&mut self, s: &str, out: &Output) -> Result<()> {
        if self.args.size.len == 0 {
            self.append(s, out)?;
        } else if s.len() != self.args.size.len
            || self.digest.clone().finalize() != Sha256::digest(s.as_bytes())
        {
            return Err(invalid());
        }
        self.closed = true;
        Ok(())
    }
}

enum Body {
    Message(Vec<Part>),
    Function(Box<Function>),
    Reasoning(Option<String>),
}

struct Item {
    phase: Option<String>,
    id: Option<String>,
    body: Body,
    closed: bool,
}

impl Item {
    fn part(&mut self, i: usize, refusal: bool, out: &mut Output) -> Result<&mut Part> {
        let Body::Message(parts) = &mut self.body else {
            return Err(invalid());
        };
        if i == parts.len() {
            out.charge(0, 512)?;
            parts.push(Part {
                refusal,
                text: String::new(),
                closed: false,
            });
        }
        parts
            .get_mut(i)
            .filter(|p| p.refusal == refusal)
            .ok_or_else(invalid)
    }

    fn content(
        &mut self,
        i: usize,
        p: &Value,
        done: bool,
        out: &mut Output,
        emit: &mut Emit<'_>,
    ) -> Result<()> {
        let (refusal, s) = match required(&p["type"])? {
            "output_text" => (false, required(&p["text"])?),
            "refusal" => (true, required(&p["refusal"])?),
            _ => return Err(invalid()),
        };
        self.part(i, refusal, out)?.update(s, true, done, out, emit)
    }

    fn merge(
        &mut self,
        v: &Value,
        done: bool,
        out: &mut Output,
        emit: &mut Emit<'_>,
    ) -> Result<()> {
        match &mut self.body {
            Body::Message(_) => {
                if optional(&v["role"])?.is_some_and(|r| r != "assistant") {
                    return Err(invalid());
                }
                set_once(&mut self.phase, optional(&v["phase"])?)?;
                if !v["content"].is_null() {
                    let parts = v["content"].as_array().ok_or_else(invalid)?;
                    for (i, p) in parts.iter().enumerate() {
                        self.content(i, p, done, out, emit)?;
                    }
                    if done && matches!(&self.body,Body::Message(old) if old.len()!=parts.len()) {
                        return Err(invalid());
                    }
                }
            }
            Body::Reasoning(encrypted) => {
                if let Some(s) = optional(&v["encrypted_content"])? {
                    if s.len() > MAX_REPLAY_BYTES
                        || encrypted.as_deref().is_some_and(|old| old != s)
                    {
                        return Err(invalid());
                    }
                    if encrypted.is_none() && !s.is_empty() {
                        out.charge(s.len(), s.len())?;
                        *encrypted = Some(s.into());
                    }
                }
            }
            Body::Function(f) => {
                // An incomplete item can precede the terminal usage frame.
                // Make it permanently ineligible without losing that frame.
                f.incomplete |= match optional(&v["status"])? {
                    None | Some("completed") => false,
                    Some("in_progress") => done,
                    Some("incomplete" | "failed" | "cancelled") => true,
                    _ => return Err(invalid()),
                };
                if f.incomplete {
                    self.closed = true;
                    return Ok(());
                }
                set_once(&mut f.call_id, optional(&v["call_id"])?)?;
                set_once(&mut f.name, optional(&v["name"])?)?;
                if !done {
                    emit(StreamEvent::ToolCallDelta {
                        index: f.ordinal,
                        id: f.call_id.clone(),
                        name: f.name.clone(),
                        arguments_fragment: String::new(),
                    })?;
                }
                if let Some(s) = optional(&v["arguments"])? {
                    if done {
                        f.snapshot(s, out)?;
                    } else if !s.is_empty() {
                        f.append(s, out)?;
                    }
                }
            }
        }
        self.closed |= done;
        Ok(())
    }
}

impl Part {
    fn update(
        &mut self,
        s: &str,
        snapshot: bool,
        done: bool,
        out: &mut Output,
        emit: &mut Emit<'_>,
    ) -> Result<()> {
        if snapshot && !self.text.is_empty() {
            if self.text != s {
                return Err(invalid());
            }
        } else {
            if self.closed && !s.is_empty() {
                return Err(invalid());
            }
            out.charge(s.len(), s.len() * 2)?;
            self.text.push_str(s);
            if !s.is_empty() {
                emit(StreamEvent::TextDelta(s.into()))?;
            }
        }
        self.closed |= done;
        Ok(())
    }
}

#[derive(Default)]
pub(super) struct Responses {
    items: Vec<Item>,
    ids: std::collections::BTreeMap<String, usize>,
}

impl Responses {
    fn item(
        &mut self,
        i: usize,
        id: Option<&str>,
        kind: &str,
        out: &mut Output,
    ) -> Result<&mut Item> {
        if i == self.items.len() {
            out.charge(0, 1024)?;
            let body = match kind {
                "message" => Body::Message(Vec::new()),
                "function_call" => Body::Function(Box::new(Function {
                    ordinal: out.call()?,
                    ..Default::default()
                })),
                "reasoning" => Body::Reasoning(None),
                _ => return Err(invalid()),
            };
            self.items.push(Item {
                phase: None,
                id: None,
                body,
                closed: false,
            });
        }
        let item = self.items.get_mut(i).ok_or_else(invalid)?;
        if !matches!(
            (&item.body, kind),
            (Body::Message(_), "message")
                | (Body::Function(_), "function_call")
                | (Body::Reasoning(_), "reasoning")
        ) {
            return Err(invalid());
        }
        set_once(&mut item.id, id)?;
        if let Some(id) = id {
            if *self.ids.entry(id.into()).or_insert(i) != i {
                return Err(invalid());
            }
        }
        Ok(item)
    }

    fn snapshot(
        &mut self,
        i: usize,
        v: &Value,
        done: bool,
        out: &mut Output,
        emit: &mut Emit<'_>,
    ) -> Result<()> {
        let item = self.item(i, optional(&v["id"])?, required(&v["type"])?, out)?;
        item.merge(v, done, out, emit)
    }

    pub(super) fn event(
        &mut self,
        v: &mut Value,
        out: &mut Output,
        emit: &mut Emit<'_>,
    ) -> Result<()> {
        let kind = required(&v["type"])?;
        if out.reason.is_some() {
            return Err(invalid());
        }
        match kind {
            "response.failed" => {
                // Failed responses have the same usage schema. Reuse the
                // shared validator on the owned envelope, then always fail.
                v["type"] = "response.incomplete".into();
                out.usage = TokenUsage::from_responses_terminal(v)?;
                return Err(invalid());
            }
            "response.completed" | "response.incomplete" => {
                out.usage = TokenUsage::from_responses_terminal(v)?;
                let response = &v["response"];
                if let Some(items) = response.get("output") {
                    let items = items.as_array().ok_or_else(invalid)?;
                    for (i, item) in items.iter().enumerate() {
                        self.snapshot(i, item, true, out, emit)?;
                    }
                    if self.items.len() != items.len() {
                        return Err(invalid());
                    }
                }
                out.reason = Some(if kind == "response.completed" {
                    if optional(&response["status"])?.is_some_and(|s| s != "completed") {
                        return Err(invalid());
                    }
                    out.stop()
                } else {
                    match required(&response["incomplete_details"]["reason"])? {
                        "max_output_tokens" => FinishReason::Length,
                        "content_filter" => FinishReason::Filtered,
                        _ => return Err(invalid()),
                    }
                });
                return Ok(());
            }
            "response.output_item.added" | "response.output_item.done" => {
                let i = index(&v["output_index"])?;
                if kind.ends_with("added") && i != self.items.len() {
                    return Err(invalid());
                }
                return self.snapshot(i, &v["item"], kind.ends_with("done"), out, emit);
            }
            "response.created"
            | "response.in_progress"
            | "response.queued"
            | "response.output_text.annotation.added" => return Ok(()),
            s if s.starts_with("response.reasoning_") => return Ok(()),
            _ => {}
        }
        let id = optional(&v["item_id"])?;
        let position = v.get("output_index").map(index).transpose()?;
        let mapped = id.and_then(|id| self.ids.get(id).copied());
        let done = kind.ends_with(".done");
        if matches!(
            kind,
            "response.function_call_arguments.delta" | "response.function_call_arguments.done"
        ) {
            let i = position.or(mapped).ok_or_else(invalid)?;
            if id.is_some() && mapped != Some(i) {
                return Err(invalid());
            }
            let item = self.items.get_mut(i).ok_or_else(invalid)?;
            if item.closed {
                return Err(invalid());
            }
            let Body::Function(f) = &mut item.body else {
                return Err(invalid());
            };
            set_once(&mut f.call_id, optional(&v["call_id"])?)?;
            set_once(&mut f.name, optional(&v["name"])?)?;
            if done {
                return f.snapshot(required(&v["arguments"])?, out);
            }
            let s = required(&v["delta"])?;
            f.append(s, out)?;
            return emit(StreamEvent::ToolCallDelta {
                index: f.ordinal,
                id: None,
                name: None,
                arguments_fragment: s.into(),
            });
        }
        let i = position.or(mapped).unwrap_or(0);
        let item = self.item(i, id, "message", out)?;
        if item.closed {
            return Err(invalid());
        }
        let n = v.get("content_index").map(index).transpose()?.unwrap_or(0);
        let refusal = match kind {
            "response.content_part.added" | "response.content_part.done" => {
                return item.content(n, &v["part"], done, out, emit)
            }
            "response.output_text.delta" | "response.output_text.done" => false,
            "response.refusal.delta" | "response.refusal.done" => true,
            _ => return Err(invalid()),
        };
        let field = if !done {
            "delta"
        } else if refusal {
            "refusal"
        } else {
            "text"
        };
        item.part(n, refusal, out)?
            .update(required(&v[field])?, done, done, out, emit)
    }

    pub(super) fn finish(self, out: &mut Output) -> Result<()> {
        if out.reason.is_none() {
            return Err(invalid());
        }
        for item in self.items {
            match item.body {
                Body::Message(parts) => {
                    let start = out.blocks.len();
                    for p in parts {
                        if !p.text.is_empty() {
                            out.blocks.push(text_block(p.text, p.refusal));
                        }
                    }
                    if out.blocks.len() > start {
                        if item.phase.is_some() {
                            out.phase.clone_from(&item.phase);
                        }
                        out.response_items.push(ResponseItem {
                            start,
                            phase: item.phase,
                        });
                    }
                }
                Body::Reasoning(encrypted) => {
                    if let Some(encrypted_content) = encrypted {
                        out.blocks.push(ContentBlock::Reasoning {
                            id: item.id.ok_or_else(invalid)?,
                            encrypted_content,
                        });
                    }
                }
                Body::Function(f) => {
                    if f.incomplete || !f.closed {
                        return Err(invalid());
                    }
                    let id = f.call_id.ok_or_else(invalid)?;
                    let arguments = f.args.finish(out)?;
                    out.blocks.push(ContentBlock::ToolCall(ToolCall {
                        native_id: Some(id.clone()),
                        id,
                        name: f.name.ok_or_else(invalid)?,
                        arguments,
                        thought_signature: None,
                    }));
                }
            }
        }
        Ok(())
    }
}
