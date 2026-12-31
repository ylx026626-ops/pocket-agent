use super::*;

pub(super) fn request(cfg: &ProviderConfig, req: &LlmRequest<'_>) -> Result<Value> {
    let (mut messages, mut system) = (Vec::new(), Vec::new());
    turns(
        req,
        &mut messages,
        &mut system,
        "assistant",
        "content",
        |block, _| {
            Ok(match block {
                ContentBlock::Text { text, .. } | ContentBlock::Refusal(text) => {
                    json!({"type":"text","text":text})
                }
                ContentBlock::ToolCall(c) => {
                    json!({"type":"tool_use","id":c.id,"name":c.name,"input":c.arguments})
                }
                ContentBlock::ToolResult(r) => {
                    json!({"type":"tool_result","tool_use_id":r.call_id,"content":r.output,"is_error":r.is_error})
                }
                _ => return Err(invalid()),
            })
        },
    )?;
    let mut body = json!({"model":cfg.model,"stream":true,"max_tokens":cfg.max_output_tokens});
    if !system.is_empty() {
        body["system"] = Value::Array(system);
    }
    body["messages"] = Value::Array(messages);
    if !req.tools.is_empty() {
        body["tools"] = Value::Array(
            req.tools
                .iter()
                .map(|t| {
                    json!({
                        "name":t.name,"description":t.description,"input_schema":t.input_schema
                    })
                })
                .collect(),
        );
    }
    if let Some(e) = &cfg.effort {
        if [
            "claude-opus-4-5",
            "claude-opus-4-6",
            "claude-opus-4-7",
            "claude-opus-4-8",
            "claude-sonnet-4-6",
            "claude-fable-5",
            "claude-opus-5",
            "claude-sonnet-5",
            "claude-haiku-5-5",
        ]
        .iter()
        .any(|p| {
            cfg.model
                .strip_prefix(p)
                .is_some_and(|tail| tail.is_empty() || tail.starts_with('-'))
        }) {
            body["output_config"] = json!({"effort":e});
        }
    }
    Ok(body)
}

#[derive(Default)]
struct Usage {
    input: Option<u64>,
    output: Option<u64>,
    read: Option<u64>,
    write: Option<u64>,
    five: Option<u64>,
    hour: Option<u64>,
}

impl Usage {
    fn merge(&mut self, v: &Value) -> Result<()> {
        if v.is_null() {
            return Ok(());
        }
        if !v.is_object() || !(v["cache_creation"].is_null() || v["cache_creation"].is_object()) {
            return Err(invalid());
        }
        for (slot, value) in [
            (&mut self.input, v.get("input_tokens")),
            (&mut self.output, v.get("output_tokens")),
            (&mut self.read, v.get("cache_read_input_tokens")),
            (&mut self.write, v.get("cache_creation_input_tokens")),
            (
                &mut self.five,
                v["cache_creation"].get("ephemeral_5m_input_tokens"),
            ),
            (
                &mut self.hour,
                v["cache_creation"].get("ephemeral_1h_input_tokens"),
            ),
        ] {
            if let Some(n) = value.filter(|n| !n.is_null()) {
                *slot = Some(n.as_u64().ok_or_else(invalid)?);
            }
        }
        Ok(())
    }

    fn counts(&self) -> Result<Option<TokenUsage>> {
        let (Some(input), Some(output)) = (self.input, self.output) else {
            return Ok(None);
        };
        let cache_write_5m = self.five.unwrap_or(0);
        let cache_write_1h = self.hour.unwrap_or(0);
        let sum = cache_write_5m
            .checked_add(cache_write_1h)
            .ok_or_else(invalid)?;
        let cache_write_unknown = self
            .write
            .unwrap_or(sum)
            .checked_sub(sum)
            .ok_or_else(invalid)?;
        if self.five.is_some() && self.hour.is_some() && cache_write_unknown != 0 {
            return Err(invalid());
        }
        Ok(Some(TokenUsage {
            input,
            output,
            cache_read: self.read.unwrap_or(0),
            cache_write_5m,
            cache_write_1h,
            cache_write_unknown,
            reasoning: 0,
        }))
    }
}

enum Block {
    Text(String),
    Thinking,
    Tool {
        ordinal: usize,
        call: ToolCall,
        fragments: Arguments,
    },
    Closed(Option<ContentBlock>),
}

#[derive(Default)]
pub(super) struct Anthropic {
    usage: Usage,
    started: bool,
    stopped: bool,
    blocks: Vec<Block>,
}

impl Anthropic {
    pub(super) fn event(&mut self, v: &Value, out: &mut Output, emit: &mut Emit<'_>) -> Result<()> {
        let kind = required(&v["type"])?;
        if kind == "ping" {
            return Ok(());
        }
        if self.stopped {
            return Err(invalid());
        }
        if !self.started {
            if kind != "message_start"
                || !v["message"].is_object()
                || optional(&v["message"]["role"])?.is_some_and(|r| r != "assistant")
            {
                return Err(invalid());
            }
            self.started = true;
            self.usage.merge(&v["message"]["usage"])?;
            out.usage = self.usage.counts()?;
            return Ok(());
        }
        match kind {
            "message_delta" => self.message_delta(v, out),
            "message_stop" => self.stop(out),
            _ if out.reason.is_some() => Err(invalid()),
            "content_block_start" => self.start_block(index(&v["index"])?, v, out, emit),
            "content_block_delta" => self.delta(index(&v["index"])?, v, out, emit),
            "content_block_stop" => self.close_block(index(&v["index"])?, out),
            _ => Err(invalid()),
        }
    }

    fn message_delta(&mut self, v: &Value, out: &mut Output) -> Result<()> {
        out.usage = None;
        self.usage.merge(&v["usage"])?;
        out.usage = self.usage.counts()?;
        if let Some(reason) = optional(&v["delta"]["stop_reason"])? {
            if out.reason.is_some() {
                return Err(invalid());
            }
            out.reason = Some(match reason {
                "end_turn" | "stop_sequence" => FinishReason::Stop,
                "tool_use" => FinishReason::ToolCalls,
                "max_tokens" | "model_context_window_exceeded" => FinishReason::Length,
                "refusal" => FinishReason::Filtered,
                _ => return Err(invalid()),
            });
        }
        Ok(())
    }

    fn stop(&mut self, out: &mut Output) -> Result<()> {
        self.stopped = true;
        if out.reason.is_none() {
            return Err(invalid());
        }
        for block in self.blocks.drain(..) {
            let Block::Closed(block) = block else {
                return Err(invalid());
            };
            out.blocks.extend(block);
        }
        Ok(())
    }

    fn start_block(
        &mut self,
        i: usize,
        v: &Value,
        out: &mut Output,
        emit: &mut Emit<'_>,
    ) -> Result<()> {
        if i != self.blocks.len() {
            return Err(invalid());
        }
        out.charge(0, 768)?;
        let b = &v["content_block"];
        self.blocks.push(match required(&b["type"])? {
            "thinking" | "redacted_thinking" => Block::Thinking,
            "text" => {
                let text = required(&b["text"])?;
                out.charge(text.len(), text.len() * 2)?;
                if !text.is_empty() {
                    emit(StreamEvent::TextDelta(text.into()))?;
                }
                Block::Text(text.into())
            }
            "tool_use" => {
                let ordinal = out.call()?;
                let id = required(&b["id"])?;
                let name = required(&b["name"])?;
                if id.len() > 256 || name.len() > 64 {
                    return Err(invalid());
                }
                emit(StreamEvent::ToolCallDelta {
                    index: ordinal,
                    id: Some(id.into()),
                    name: Some(name.into()),
                    arguments_fragment: String::new(),
                })?;
                Block::Tool {
                    ordinal,
                    call: ToolCall {
                        id: id.into(),
                        native_id: Some(id.into()),
                        name: name.into(),
                        arguments: inline_arguments(&b["input"], out)?,
                        thought_signature: None,
                    },
                    fragments: Arguments::default(),
                }
            }
            _ => return Err(invalid()),
        });
        Ok(())
    }

    fn delta(&mut self, i: usize, v: &Value, out: &mut Output, emit: &mut Emit<'_>) -> Result<()> {
        let block = self.blocks.get_mut(i).ok_or_else(invalid)?;
        let d = &v["delta"];
        match (block, required(&d["type"])?) {
            (Block::Text(text), "text_delta") => {
                let s = required(&d["text"])?;
                out.charge(s.len(), s.len() * 2)?;
                text.push_str(s);
                if !s.is_empty() {
                    emit(StreamEvent::TextDelta(s.into()))?;
                }
            }
            (Block::Thinking, "thinking_delta" | "signature_delta") => {}
            (
                Block::Tool {
                    ordinal,
                    fragments,
                    call,
                },
                "input_json_delta",
            ) if call.arguments.is_empty() => {
                let s = required(&d["partial_json"])?;
                if !s.is_empty() {
                    fragments.push(s, &out.memory)?;
                }
                emit(StreamEvent::ToolCallDelta {
                    index: *ordinal,
                    id: None,
                    name: None,
                    arguments_fragment: s.into(),
                })?;
            }
            _ => return Err(invalid()),
        }
        Ok(())
    }

    fn close_block(&mut self, i: usize, out: &mut Output) -> Result<()> {
        let block = self.blocks.get_mut(i).ok_or_else(invalid)?;
        let result = match std::mem::replace(block, Block::Closed(None)) {
            Block::Text(s) => (!s.is_empty()).then(|| text_block(s, false)),
            Block::Tool {
                mut call,
                fragments,
                ..
            } => {
                if fragments.buffer.is_some() {
                    call.arguments = fragments.finish(out)?;
                }
                Some(ContentBlock::ToolCall(call))
            }
            Block::Thinking => None,
            Block::Closed(_) => return Err(invalid()),
        };
        *block = Block::Closed(result);
        Ok(())
    }

    pub(super) fn finish(self) -> Result<()> {
        if self.stopped {
            Ok(())
        } else {
            Err(invalid())
        }
    }
}
