//! Blocking, route-bound LLM transports. Only a drained HTTP response can
//! promote preview data to a generation. Accounting survives that boundary.
mod anthropic;
mod gemini;
mod http;
pub(crate) use http::check_tcp;
mod openai_chat;
mod openai_responses;
mod pricing;
mod retry;
mod sse;

use crate::types::*;
use serde_json::{json, Map, Value};
use std::io::{self, Write};
use std::sync::Arc;
use zeroize::Zeroizing;

const MESSAGE_LIMIT: usize = 1024 * 1024;
type Emit<'a> = dyn FnMut(StreamEvent) -> Result<()> + 'a;

fn invalid() -> PocketError {
    PocketError::Protocol("invalid provider stream")
}

fn required(v: &Value) -> Result<&str> {
    v.as_str().ok_or_else(invalid)
}

fn optional(v: &Value) -> Result<Option<&str>> {
    if v.is_null() {
        Ok(None)
    } else {
        required(v).map(Some)
    }
}

fn index(v: &Value) -> Result<usize> {
    v.as_u64()
        .and_then(|n| usize::try_from(n).ok())
        .ok_or_else(invalid)
}

fn set_once(slot: &mut Option<String>, value: Option<&str>) -> Result<()> {
    if let Some(s) = value {
        if s.is_empty()
            || s.len() > 256
            || s.contains(char::is_control)
            || slot.as_deref().is_some_and(|old| old != s)
        {
            return Err(invalid());
        }
        if slot.is_none() {
            *slot = Some(s.into());
        }
    }
    Ok(())
}

fn openai_reasoning(model: &str) -> bool {
    ["gpt-5", "gpt-6", "o1", "o3", "o4"].iter().any(|p| {
        model
            .strip_prefix(p)
            .is_some_and(|s| s.is_empty() || s.starts_with(['.', '-']))
    })
}

fn role(role: Role) -> &'static str {
    match role {
        Role::User => "user",
        Role::System => "system",
        Role::Assistant => "assistant",
        Role::Tool => "tool",
    }
}

// Estimate retained strings, map nodes and array capacities before parsing.
// Count only structural punctuation outside strings, also across argument deltas.
#[derive(Default)]
struct JsonSize {
    len: usize,
    nodes: usize,
    quoted: bool,
    escape: bool,
}

impl JsonSize {
    fn add(&mut self, bytes: &[u8]) {
        self.len = self.len.saturating_add(bytes.len());
        for b in bytes {
            if self.escape {
                self.escape = false;
            } else if self.quoted && *b == b'\\' {
                self.escape = true;
            } else if *b == b'"' {
                self.quoted = !self.quoted;
            } else if !self.quoted {
                self.nodes = self.nodes.saturating_add(match *b {
                    b'{' => 720,
                    b'[' => 160,
                    b',' | b':' => 96,
                    _ => 0,
                });
            }
        }
    }

    fn tree(&self) -> usize {
        self.nodes.saturating_add(self.len)
    }

    fn of<T: serde::Serialize + ?Sized>(v: &T) -> Result<Self> {
        let mut counter = Self::default();
        serde_json::to_writer(&mut counter, v).map_err(|_| PocketError::Limit("JSON size"))?;
        Ok(counter)
    }
}

impl Write for JsonSize {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.add(buf);
        if self.tree() > MAX_LIVE_BYTES {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[derive(Default)]
struct Arguments {
    buffer: Option<ArgumentBuffer>,
    size: JsonSize,
}

impl Arguments {
    fn push(&mut self, fragment: &str, memory: &Arc<MemoryBudget>) -> Result<()> {
        if self.buffer.is_none() {
            self.buffer = Some(ArgumentBuffer::new(memory)?);
        }
        self.buffer
            .as_mut()
            .ok_or_else(invalid)?
            .push(fragment.as_bytes())?;
        self.size.add(fragment.as_bytes());
        Ok(())
    }

    fn finish(self, out: &mut Output) -> Result<Map<String, Value>> {
        out.charge(self.size.len, self.size.tree())?;
        let _scratch = out.memory.reserve(self.size.len * 2)?;
        self.buffer
            .ok_or_else(invalid)?
            .finish()
            .map_err(|_| invalid())
    }
}

fn inline_arguments(value: &Value, out: &mut Output) -> Result<Map<String, Value>> {
    // The complete SSE envelope was already decoded by unique_json.
    let map = value.as_object().ok_or_else(invalid)?;
    let size = JsonSize::of(map)?;
    if size.len > MAX_TOOL_ARGUMENT_BYTES {
        return Err(PocketError::Limit("tool arguments"));
    }
    out.charge(size.len, size.tree())?;
    Ok(map.clone())
}

struct Output {
    memory: Arc<MemoryBudget>,
    permit: MemoryPermit,
    retained: usize,
    bytes: usize,
    usage: Option<TokenUsage>,
    reason: Option<FinishReason>,
    phase: Option<String>,
    response_items: Vec<ResponseItem>,
    blocks: Vec<ContentBlock>,
    calls: usize,
}

impl Output {
    fn new(memory: &Arc<MemoryBudget>) -> Result<Self> {
        Ok(Self {
            memory: memory.clone(),
            permit: memory.reserve(4096)?,
            retained: 1024,
            bytes: 0,
            usage: None,
            reason: None,
            phase: None,
            response_items: vec![],
            blocks: Vec::new(),
            calls: 0,
        })
    }

    fn charge(&mut self, bytes: usize, heap: usize) -> Result<()> {
        self.bytes = self.bytes.saturating_add(bytes);
        if self.bytes > MESSAGE_LIMIT {
            return Err(PocketError::Limit("assistant message"));
        }
        self.retained = self.retained.saturating_add(heap);
        if self.retained > self.permit.bytes() {
            // Account for overlap while growing, then carry one permit into history.
            let next = self.retained.saturating_add(4095) & !4095;
            self.permit = self.memory.reserve(next)?;
        }
        Ok(())
    }

    fn call(&mut self) -> Result<usize> {
        if self.calls >= MAX_CALLS_PER_BATCH {
            return Err(PocketError::Limit("tool calls"));
        }
        self.charge(0, 1536)?;
        self.calls += 1;
        Ok(self.calls - 1)
    }

    fn text(&mut self, text: &str, refusal: bool, emit: &mut Emit<'_>) -> Result<()> {
        if text.is_empty() {
            return Ok(());
        }
        self.charge(text.len(), text.len() * 2)?;
        emit(StreamEvent::TextDelta(text.into()))?;
        match (refusal, self.blocks.last_mut()) {
            (
                false,
                Some(ContentBlock::Text {
                    text: prev,
                    thought_signature: None,
                }),
            )
            | (true, Some(ContentBlock::Refusal(prev))) => prev.push_str(text),
            _ => {
                self.charge(0, 384)?;
                self.blocks.push(text_block(text.into(), refusal));
            }
        }
        Ok(())
    }

    fn stop(&self) -> FinishReason {
        if self.calls == 0 {
            FinishReason::Stop
        } else {
            FinishReason::ToolCalls
        }
    }

    fn finish(mut self, profile: &str, cfg: &ProviderConfig) -> Result<Generation> {
        let reason = self.reason.ok_or_else(invalid)?;
        let message = Message {
            role: Role::Assistant,
            content: self.blocks,
            replay: Some(ReplayMetadata {
                provider: cfg.kind,
                profile: profile.into(),
                model: cfg.model.clone(),
                phase: self.phase,
                response_items: self.response_items,
            }),
        };
        message.validate_finish(reason)?;
        if JsonSize::of(&message)?.len > MESSAGE_LIMIT {
            return Err(PocketError::Limit("assistant message"));
        }
        let exact = retained_messages(std::slice::from_ref(&message));
        if exact > self.permit.bytes() {
            let mut deficit = self.memory.reserve(exact - self.permit.bytes())?;
            self.permit.absorb(&mut deficit);
        } else {
            self.permit.shrink_to(exact);
        }
        Ok(Generation {
            reason,
            message,
            permit: self.permit,
        })
    }
}

fn text_block(text: String, refusal: bool) -> ContentBlock {
    if refusal {
        ContentBlock::Refusal(text)
    } else {
        ContentBlock::Text {
            text,
            thought_signature: None,
        }
    }
}

enum Parser {
    Chat(openai_chat::Chat),
    Responses(openai_responses::Responses),
    Gemini(gemini::Gemini),
    Anthropic(anthropic::Anthropic),
}

impl Parser {
    fn new(kind: ProviderKind, round: usize) -> Self {
        match kind {
            ProviderKind::OpenAiChat => Self::Chat(Default::default()),
            ProviderKind::OpenAiResponses => Self::Responses(Default::default()),
            ProviderKind::Gemini => Self::Gemini(gemini::Gemini::new(round)),
            ProviderKind::Anthropic => Self::Anthropic(Default::default()),
        }
    }

    fn event(
        &mut self,
        name: &str,
        data: &[u8],
        out: &mut Output,
        emit: &mut Emit<'_>,
    ) -> Result<()> {
        if name == "error" {
            return Err(invalid());
        }
        if let Self::Chat(chat) = self {
            if data == b"[DONE]" {
                return chat.done(out);
            }
        }
        let mut size = JsonSize::default();
        size.add(data);
        let _frame = out.memory.reserve(size.tree() + 2 * data.len())?;
        let mut v = unique_json(data).map_err(|_| invalid())?;
        if !v.is_object() || !v["error"].is_null() {
            return Err(invalid());
        }
        if matches!(self, Self::Responses(_) | Self::Anthropic(_))
            && !matches!(name, "" | "message")
        {
            if v.get("type").is_none() {
                v["type"] = name.into();
            }
            if v["type"] != name {
                return Err(invalid());
            }
        }
        match self {
            Self::Chat(c) => c.event(&v, out, emit),
            Self::Responses(r) => r.event(&mut v, out, emit),
            Self::Gemini(g) => g.event(&v, out, emit),
            Self::Anthropic(a) => a.event(&v, out, emit),
        }
    }

    fn finish(self, out: &mut Output) -> Result<()> {
        match self {
            Self::Chat(c) => c.finish(out),
            Self::Responses(r) => r.finish(out),
            Self::Gemini(_) => Ok(()),
            Self::Anthropic(a) => a.finish(),
        }
    }
}

// Both native APIs require adjacent user-mapped messages to share one turn.
// Visit each result alongside its verified call, including legacy nameless results.
fn turns(
    request: &LlmRequest<'_>,
    turns: &mut Vec<Value>,
    system: &mut Vec<Value>,
    assistant: &str,
    field: &str,
    mut block: impl FnMut(&ContentBlock, Option<&ToolCall>) -> Result<Value>,
) -> Result<()> {
    let mut paired = None;
    for message in request.messages {
        let name = if message.role == Role::Assistant {
            assistant
        } else {
            "user"
        };
        if message.role == Role::Assistant {
            paired = Some(message.tool_calls());
        }
        if message.role != Role::System && turns.last().is_none_or(|v| v["role"] != name) {
            turns.push(json!({"role":name,(field):[]}));
        }
        for b in &message.content {
            let call = if message.role == Role::Tool {
                Some(
                    paired
                        .as_mut()
                        .and_then(Iterator::next)
                        .ok_or_else(invalid)?,
                )
            } else {
                None
            };
            let part = block(b, call)?;
            if message.role == Role::System {
                system.push(part);
            } else {
                turns.last_mut().ok_or_else(invalid)?[field]
                    .as_array_mut()
                    .ok_or_else(invalid)?
                    .push(part);
            }
        }
    }
    Ok(())
}

fn serialize(cfg: &ProviderConfig, profile: &str, req: &LlmRequest<'_>) -> Result<Value> {
    validate_pairing(req.messages)?;
    if req
        .messages
        .iter()
        .any(|m| m.replay.as_ref().is_some_and(|r| !r.matches(profile, cfg)))
    {
        return Err(PocketError::Config("incompatible replay scope"));
    }
    match cfg.kind {
        ProviderKind::OpenAiResponses => openai_responses::request(cfg, req),
        ProviderKind::OpenAiChat => openai_chat::request(cfg, req),
        ProviderKind::Gemini => gemini::request(cfg, req),
        ProviderKind::Anthropic => anthropic::request(cfg, req),
    }
}

/// Freeze proxy selection before the coordinator requests any credentials.
pub fn resolve_route(
    profile: &str,
    cfg: &ProviderConfig,
    cli_proxy: Option<&str>,
    config_proxy: Option<&str>,
) -> Result<CredentialBinding> {
    http::route(profile, cfg, cli_proxy, config_proxy)
}

pub fn build(
    memory: Arc<MemoryBudget>,
    route: CredentialBinding,
    cfg: &ProviderConfig,
    key: Zeroizing<String>,
) -> Result<Box<dyn LlmProvider>> {
    if !(1..=8192).contains(&key.len()) || !key.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(PocketError::Config("invalid API key"));
    }
    let client = http::Client::new(&memory, &route, cfg)?;
    Ok(Box::new(Provider {
        memory,
        client,
        profile: route.profile,
        cfg: cfg.clone(),
        key,
    }))
}

pub fn pinned_fetch(memory: Arc<MemoryBudget>) -> Result<Arc<dyn PinnedFetch>> {
    Ok(Arc::new(http::Fetch(memory)))
}

struct Provider {
    memory: Arc<MemoryBudget>,
    client: http::Client,
    profile: String,
    cfg: ProviderConfig,
    key: Zeroizing<String>,
}

impl LlmProvider for Provider {
    fn stream(&self, request: &LlmRequest<'_>, emit: &mut Emit<'_>) -> GenerationReport {
        let mut accounting = Vec::new();
        let mut submission_uncertain = false;
        let outcome = self.generate(request, emit, &mut accounting, &mut submission_uncertain);
        GenerationReport {
            submission_uncertain,
            outcome,
            accounting,
        }
    }
}

impl Provider {
    fn payload(&self, req: &LlmRequest<'_>) -> Result<(Vec<u8>, MemoryPermit)> {
        let messages = JsonSize::of(req.messages)?;
        let tools = JsonSize::of(req.tools)?;
        let _tree = self
            .memory
            .reserve(8192 + 2 * (messages.tree() + tools.tree()))?;
        let value = serialize(&self.cfg, &self.profile, req)?;
        let n = JsonSize::of(&value)?.len;
        let permit = self.memory.reserve(n)?;
        let mut bytes = Vec::with_capacity(n);
        serde_json::to_writer(&mut bytes, &value).map_err(|_| invalid())?;
        Ok((bytes, permit))
    }

    fn generate(
        &self,
        req: &LlmRequest<'_>,
        emit: &mut Emit<'_>,
        ledger: &mut Vec<AttemptAccounting>,
        submission_uncertain: &mut bool,
    ) -> Result<Generation> {
        let control = req.control;
        control.remaining()?;
        let (body, _permit) = self.payload(req)?;
        // Context length can shrink on compaction or a profile switch.
        // The runtime's counter spans all provider instances in this session.
        let round = if self.cfg.kind == ProviderKind::Gemini {
            self.memory.next_gemini_round()?
        } else {
            0
        };
        for attempt in 1..=4 {
            control.remaining()?;
            let mut state = http::Attempt::default();
            let mut decoder = sse::Decoder::new(&self.memory);
            let mut parser = Parser::new(self.cfg.kind, round);
            let mut output = Output::new(&self.memory)?;
            let result = self
                .client
                .post(&self.key, &body, control, &mut state, &mut |chunk| {
                    decoder.feed(chunk, &mut |event, data| {
                        control.remaining()?;
                        parser.event(event, data, &mut output, emit)
                    })
                });
            *submission_uncertain = state.uncertain();
            if state.accepted {
                let cost = output
                    .usage
                    .map(|u| pricing::cost(&self.cfg, u))
                    .transpose()
                    .map(Option::flatten);
                ledger.push(AttemptAccounting {
                    attempt,
                    entry: LedgerEntry {
                        provider: self.profile.clone(),
                        model: self.cfg.model.clone(),
                        usage: output.usage,
                        cost_pico_usd: cost.as_ref().ok().copied().flatten(),
                    },
                });
                cost?;
            }
            let connection = match result {
                Ok(c) => c,
                Err(e) => {
                    if let Some(status) = state.retry_status(&e) {
                        if retry::wait(
                            attempt,
                            status,
                            state.retry_after.as_deref(),
                            control,
                            emit,
                        )? {
                            continue;
                        }
                    }
                    return Err(e);
                }
            };
            decoder.finish()?;
            parser.finish(&mut output)?;
            let generation = output.finish(&self.profile, &self.cfg)?;
            control.remaining()?;
            self.client.recycle(connection);
            return Ok(generation);
        }
        Err(invalid())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicBool;
    use std::time::{Duration, Instant};
    use ProviderKind::*;

    pub(super) fn config(kind: ProviderKind, model: &str) -> ProviderConfig {
        ProviderConfig {
            kind,
            model: model.into(),
            base_url: None,
            trusted_origin: false,
            key_env: None,
            context_window: 8192,
            max_output_tokens: 512,
            effort: None,
            pricing: None,
        }
    }

    pub(super) fn control() -> RunControl<'static> {
        static FLAG: AtomicBool = AtomicBool::new(false);
        RunControl {
            cancelled: &FLAG,
            deadline: Instant::now() + Duration::from_secs(5),
        }
    }

    fn history() -> Vec<Message> {
        vec![
            Message::text(Role::System, "system"),
            Message::text(Role::User, "summary"),
            Message::text(Role::User, "query"),
            Message {
                role: Role::Assistant,
                content: vec![ContentBlock::ToolCall(ToolCall {
                    id: "call".into(),
                    native_id: Some("native".into()),
                    name: "read".into(),
                    arguments: Map::from_iter([("path".into(), json!("file"))]),
                    thought_signature: None,
                })],
                replay: None,
            },
            Message::tool(ToolResult {
                call_id: "call".into(),
                tool_name: None,
                output: "data".into(),
                is_error: false,
                truncated: false,
            }),
            Message::text(Role::User, "next"),
        ]
    }

    fn wire(cfg: &ProviderConfig, messages: &[Message]) -> Result<Value> {
        let tools = [ToolSpec {
            name: "read".into(),
            description: "read text".into(),
            input_schema: json!({"type":"object"}),
            risk: ToolRisk::ReadOnly,
        }];
        serialize(
            cfg,
            "p",
            &LlmRequest {
                messages,
                tools: &tools,
                control: control(),
            },
        )
    }

    fn decode(
        kind: ProviderKind,
        events: &[&str],
    ) -> Result<(Generation, Option<TokenUsage>, String)> {
        let memory = Arc::new(MemoryBudget::new(MAX_LIVE_BYTES));
        let mut parser = Parser::new(kind, 3);
        let mut output = Output::new(&memory)?;
        let mut visible = String::new();
        let mut decoder = sse::Decoder::new(&memory);
        for event in events {
            for chunk in format!("data: {event}\r\n\r\n").as_bytes().chunks(3) {
                decoder.feed(chunk, &mut |e, data| {
                    parser.event(e, data, &mut output, &mut |s| {
                        if let StreamEvent::TextDelta(s) = s {
                            visible.push_str(&s);
                        }
                        Ok(())
                    })
                })?;
            }
        }
        decoder.finish()?;
        parser.finish(&mut output)?;
        let usage = output.usage;
        Ok((output.finish("p", &config(kind, "model"))?, usage, visible))
    }

    #[test]
    fn final_generation_tops_up_retained_map_capacity_or_fails_closed() {
        let finish = |limit| {
            let memory = Arc::new(MemoryBudget::new(limit));
            let mut output = Output::new(&memory)?;
            output.reason = Some(FinishReason::ToolCalls);
            output.blocks.push(ContentBlock::ToolCall(ToolCall {
                id: "c".into(),
                name: "read".into(),
                native_id: None,
                thought_signature: None,
                arguments: (0..64).map(|i| (i.to_string(), Value::Null)).collect(),
            }));
            let result = output.finish("p", &config(OpenAiChat, "model"));
            if result.is_err() {
                assert_eq!(memory.used(), 0);
            }
            result
        };
        let generation = finish(MAX_LIVE_BYTES).unwrap();
        let exact = retained_messages(std::slice::from_ref(&generation.message));
        assert!(exact > 4096);
        assert_eq!(generation.permit.bytes(), exact);
        assert_eq!(finish(exact).unwrap().permit.bytes(), exact);
        assert!(matches!(
            finish(exact - 1),
            Err(PocketError::Limit("live memory"))
        ));
    }

    #[test]
    fn openai_serializers_map_tools_and_omit_unconfigured_effort() {
        let h = history();
        let mut cfg = config(OpenAiChat, "gpt-5");
        let v = wire(&cfg, &h).unwrap();
        assert_eq!(v["stream_options"]["include_usage"], true);
        assert_eq!(
            v["messages"][3]["tool_calls"][0]["function"]["arguments"],
            r#"{"path":"file"}"#
        );
        assert_eq!(
            v["messages"][4],
            json!({"role":"tool","tool_call_id":"call","content":"data"})
        );
        assert_eq!(
            v["tools"][0]["function"]["parameters"],
            json!({"type":"object"})
        );
        assert!(v.get("reasoning_effort").is_none());
        cfg.effort = Some("high".into());
        assert_eq!(wire(&cfg, &h).unwrap()["reasoning_effort"], "high");
        cfg.kind = OpenAiResponses;
        let v = wire(&cfg, &h).unwrap();
        assert_eq!(v["reasoning"]["effort"], "high");
        assert_eq!(v["include"][0], "reasoning.encrypted_content");
        assert_eq!(v["store"], false);
        assert_eq!(v["input"][3]["call_id"], "call");
        assert_eq!(
            v["input"][4],
            json!({"type":"function_call_output","call_id":"call","output":"data"})
        );
        assert_eq!(v["tools"][0]["strict"], false);
        cfg.effort = None;
        assert!(wire(&cfg, &h).unwrap().get("reasoning").is_none());
    }

    #[test]
    fn coalesce_native_user_turns_and_resolve_legacy_results() {
        let mut h = history();
        let mut cfg = config(Gemini, "models/gemini-2.5-pro");
        let v = wire(&cfg, &h).unwrap();
        assert_eq!(v["generationConfig"]["candidateCount"], 1);
        assert_eq!(v["systemInstruction"]["parts"][0]["text"], "system");
        assert_eq!(v["contents"].as_array().unwrap().len(), 3);
        assert_eq!(v["contents"][0]["parts"].as_array().unwrap().len(), 2);
        assert_eq!(v["contents"][1]["parts"][0]["functionCall"]["id"], "native");
        assert_eq!(
            v["contents"][2]["parts"],
            json!([
                {"functionResponse":{"name":"read","id":"native","response":{"output":"data"}}},{"text":"next"}
            ])
        );
        assert_eq!(
            v["tools"][0]["functionDeclarations"][0]["parametersJsonSchema"]["type"],
            "object"
        );
        cfg = config(Anthropic, "claude-sonnet-4-6");
        cfg.effort = Some("high".into());
        let v = wire(&cfg, &h).unwrap();
        assert_eq!(v["output_config"]["effort"], "high");
        assert_eq!(v["system"][0]["text"], "system");
        assert_eq!(v["messages"].as_array().unwrap().len(), 3);
        assert_eq!(v["messages"][0]["content"].as_array().unwrap().len(), 2);
        assert_eq!(v["messages"][1]["content"][0]["type"], "tool_use");
        assert_eq!(v["messages"][2]["content"][0]["tool_use_id"], "call");
        assert_eq!(v["messages"][2]["content"][1]["text"], "next");
        assert_eq!(v["tools"][0]["input_schema"]["type"], "object");
        cfg.model = "unsupported".into();
        assert!(wire(&cfg, &h).unwrap().get("output_config").is_none());
        if let ContentBlock::ToolResult(r) = &mut h[4].content[0] {
            r.tool_name = Some("other".into());
        }
        assert!(wire(&config(Gemini, "m"), &h).is_err());
    }

    #[test]
    fn chat_fragments_nullable_fields_refusal_and_final_empty_choices() {
        let events = [
            r#"{"choices":[{"index":0,"delta":{"content":null,"tool_calls":[{"index":0,"id":"a","function":{"name":"re","arguments":"{\"x\":"}},{"index":1,"id":"b","function":{"name":"echo","arguments":"{}"}}]},"finish_reason":null}]}"#,
            r#"{"choices":[{"delta":{"refusal":"no","tool_calls":[{"index":0,"id":null,"function":{"name":"ad","arguments":"3}"}}]},"finish_reason":"tool_calls"}]}"#,
            r#"{"choices":[],"usage":{"prompt_tokens":5,"prompt_tokens_details":{"cached_tokens":2},"completion_tokens":4,"completion_tokens_details":{"reasoning_tokens":3},"total_tokens":9}}"#,
            "[DONE]",
        ];
        let (g, u, _) = decode(OpenAiChat, &events).unwrap();
        assert_eq!(g.reason, FinishReason::ToolCalls);
        assert_eq!(g.message.content[0], ContentBlock::Refusal("no".into()));
        let calls: Vec<_> = g.message.tool_calls().collect();
        assert_eq!(calls[0].name, "read");
        assert_eq!(calls[0].arguments["x"], 3);
        assert_eq!(calls[1].id, "b");
        assert_eq!(
            u.unwrap(),
            TokenUsage {
                input: 3,
                cache_read: 2,
                output: 4,
                reasoning: 3,
                ..Default::default()
            }
        );
        assert!(decode(OpenAiChat, &events[..3]).is_err());
    }

    #[test]
    fn responses_reconcile_order_phase_reasoning_and_call_id() {
        let events = [
            r#"{"type":"response.output_item.added","output_index":0,"item":{"type":"reasoning","id":"r"}}"#,
            r#"{"type":"response.output_item.done","output_index":0,"item":{"type":"reasoning","id":"r","encrypted_content":"opaque"}}"#,
            r#"{"type":"response.output_item.added","output_index":1,"item":{"type":"message","id":"m","phase":"commentary","content":[]}}"#,
            r#"{"type":"response.output_text.delta","item_id":"m","delta":"一🙂"}"#,
            r#"{"type":"response.refusal.delta","output_index":1,"content_index":1,"delta":"no"}"#,
            r#"{"type":"response.output_item.added","output_index":2,"item":{"type":"function_call","id":"item","call_id":"call","name":"read","arguments":""}}"#,
            r#"{"type":"response.function_call_arguments.delta","item_id":"item","delta":"{\"x\":"}"#,
            r#"{"type":"response.function_call_arguments.delta","output_index":2,"item_id":"item","delta":"1}"}"#,
            r#"{"type":"response.function_call_arguments.done","output_index":2,"arguments":"{\"x\":1}"}"#,
            r#"{"type":"response.output_item.done","output_index":2,"item":{"type":"function_call","id":"item","call_id":"call","name":"read","arguments":"{\"x\":1}"}}"#,
            r#"{"type":"response.completed","response":{"output":[{"type":"reasoning","id":"r","encrypted_content":"opaque"},{"type":"message","id":"m","content":[{"type":"output_text","text":"一🙂"},{"type":"refusal","refusal":"no"}]},{"type":"function_call","id":"item","call_id":"call","name":"read","arguments":"{\"x\":1}"}],"usage":{"input_tokens":3,"output_tokens":2}}}"#,
        ];
        let (g, usage, visible) = decode(OpenAiResponses, &events).unwrap();
        assert_eq!(visible, "一🙂no");
        assert_eq!(usage.unwrap().output, 2);
        assert_eq!(g.message.content.len(), 4);
        assert_eq!(g.message.tool_calls().next().unwrap().id, "call");
        let result = history().remove(4);
        let h = [g.message, result];
        let v = wire(&config(OpenAiResponses, "model"), &h).unwrap();
        assert_eq!(v["input"][0]["encrypted_content"], "opaque");
        assert_eq!(v["input"][1]["phase"], "commentary");
        assert_eq!(v["input"][2]["call_id"], "call");
        assert!(wire(&config(OpenAiResponses, "other"), &h).is_err());
        assert!(wire(&config(OpenAiChat, "model"), &h).is_err());
        let mut conflicting = events;
        conflicting[8] =
            r#"{"type":"response.function_call_arguments.done","output_index":2,"arguments":"{}"}"#;
        assert!(decode(OpenAiResponses, &conflicting).is_err());
    }

    #[test]
    fn incomplete_openai_is_accounting_only_when_empty() {
        for (name, reason) in [
            ("max_output_tokens", FinishReason::Length),
            ("content_filter", FinishReason::Filtered),
        ] {
            let v = json!({"type":"response.incomplete","response":{"incomplete_details":{"reason":name},
                "usage":{"input_tokens":10,"output_tokens":6,"output_tokens_details":{"reasoning_tokens":3},"total_tokens":16}}});
            let (g, u, _) = decode(OpenAiResponses, &[&v.to_string()]).unwrap();
            assert_eq!(g.reason, reason);
            assert!(g.into_replay().unwrap().is_none());
            assert_eq!(u.unwrap().reasoning, 3);
        }
    }

    #[test]
    fn gemini_segments_signed_empty_parts_private_thoughts_and_native_ids() {
        for m in [
            "models/",
            "models/models/x",
            "a/b",
            "..",
            "a?b",
            "#c",
            "a%2fb",
            "a\\b",
        ] {
            assert!(gemini::path(m).is_err());
        }
        assert_eq!(
            gemini::path("models/foo").unwrap(),
            "/v1beta/models/foo:streamGenerateContent?alt=sse"
        );
        let events = [
            r#"{"candidates":[{"content":{"parts":[{"text":"","thoughtSignature":"sig"},{"thought":true,"text":"private","thoughtSignature":"sig2"},{"text":"public"},{"functionCall":{"name":"read","args":{}},"thoughtSignature":"sig3"},{"functionCall":{"name":"next","args":{"n":1},"id":"local-gemini-native"}}]},"finishReason":"STOP"}]}"#,
            r#"{"usageMetadata":{"promptTokenCount":7,"toolUsePromptTokenCount":2,"cachedContentTokenCount":3,"thoughtsTokenCount":5,"candidatesTokenCount":4,"totalTokenCount":18}}"#,
        ];
        let (g, u, visible) = decode(Gemini, &events).unwrap();
        assert_eq!(visible, "public");
        assert_eq!(
            u.unwrap(),
            TokenUsage {
                input: 6,
                cache_read: 3,
                reasoning: 5,
                output: 9,
                ..Default::default()
            }
        );
        let mut h = vec![Message::text(Role::User, "question")];
        let results = g
            .message
            .tool_calls()
            .map(|call| {
                Message::tool(ToolResult {
                    call_id: call.id.clone(),
                    tool_name: None,
                    output: "bad".into(),
                    is_error: true,
                    truncated: false,
                })
            })
            .collect::<Vec<_>>();
        h.push(g.message);
        h.extend(results);
        let v = wire(&config(Gemini, "model"), &h).unwrap();
        let parts = &v["contents"][1]["parts"];
        assert_eq!(parts[0], json!({"text":"","thoughtSignature":"sig"}));
        assert_eq!(
            parts[1],
            json!({"text":"private","thought":true,"thoughtSignature":"sig2"})
        );
        assert_eq!(parts[3]["thoughtSignature"], "sig3");
        assert!(parts[3]["functionCall"].get("id").is_none());
        assert_eq!(
            v["contents"][2]["parts"][0]["functionResponse"],
            json!({"name":"read","response":{"error":"bad"}})
        );
        assert_eq!(
            v["contents"][2]["parts"][1]["functionResponse"]["id"],
            "local-gemini-native"
        );
    }

    #[test]
    fn gemini_coalesces_tokens_ignores_unsigned_thoughts_and_preserves_signature_only() {
        let thought = json!({"candidates":[{"content":{"parts":[{"thought":true,"text":"x".repeat(MAX_REPLAY_BYTES + 5)}]}}]}).to_string();
        let events = [
            thought.as_str(),
            r#"{"candidates":[{"content":{"parts":[{"text":"a"}]}}]}"#,
            r#"{"candidates":[{"content":{"parts":[{"text":"b"},{"thoughtSignature":"sig"}]},"finishReason":"STOP"}]}"#,
        ];
        let (g, _, visible) = decode(Gemini, &events).unwrap();
        assert_eq!(visible, "ab");
        assert_eq!(g.message.content.len(), 2);
        assert!(
            matches!(&g.message.content[1], ContentBlock::Text{text, thought_signature: Some(sig)} if text.is_empty() && sig == "sig")
        );
    }

    #[test]
    fn responses_phases_belong_to_items_and_arguments_require_a_mapping() {
        let event = r#"{"type":"response.completed","response":{"output":[{"type":"message","phase":"commentary","content":[{"type":"output_text","text":"a"}]},{"type":"message","phase":"final_answer","content":[{"type":"output_text","text":"b"}]}]}}"#;
        let (g, _, visible) = decode(OpenAiResponses, &[event]).unwrap();
        assert_eq!(visible, "ab");
        assert_eq!(
            g.message.replay.as_ref().unwrap().phase.as_deref(),
            Some("final_answer")
        );
        let replayed: Message =
            serde_json::from_slice(&serde_json::to_vec(&g.message).unwrap()).unwrap();
        let body = wire(&config(OpenAiResponses, "model"), &[replayed]).unwrap();
        let items = body["input"].as_array().unwrap();
        assert_eq!(items.len(), 2);
        assert_eq!(items[0]["phase"], "commentary");
        assert_eq!(items[1]["phase"], "final_answer");
        assert_eq!(items[0]["content"][0]["text"], "a");
        assert_eq!(items[1]["content"][0]["text"], "b");
        let added = r#"{"type":"response.output_item.added","output_index":0,"item":{"type":"function_call","id":"f","name":"r","call_id":"c"}}"#;
        let done =
            r#"{"type":"response.function_call_arguments.done","output_index":0,"arguments":"{}"}"#;
        let end = r#"{"type":"response.completed","response":{}}"#;
        assert!(decode(OpenAiResponses, &[added, done, end]).is_ok());
        let delta =
            r#"{"type":"response.function_call_arguments.delta","output_index":0,"delta":"{}"}"#;
        let incomplete = r#"{"type":"response.output_item.done","output_index":0,"item":{"type":"function_call","id":"f"}}"#;
        assert!(decode(OpenAiResponses, &[added, delta, incomplete, end]).is_err());
        let complete = r#"{"type":"response.output_item.done","output_index":0,"item":{"type":"function_call","id":"f","arguments":"{}"}}"#;
        assert!(decode(OpenAiResponses, &[added, delta, complete, end]).is_ok());
        for event in [
            r#"{"type":"response.function_call_arguments.delta","delta":"{}"}"#,
            r#"{"type":"response.function_call_arguments.delta","item_id":"unknown","delta":"{}"}"#,
        ] {
            assert!(decode(OpenAiResponses, &[added, event, done, end]).is_err());
        }
    }

    #[test]
    fn gemini_null_or_omitted_args_and_optional_null_counts() {
        let event = r#"{"candidates":[{"content":{"parts":[{"functionCall":{"name":"first","args":null}},{"functionCall":{"name":"second"}}]},"finishReason":"STOP"}],"usageMetadata":{"promptTokenCount":1,"cachedContentTokenCount":null,"totalTokenCount":null}}"#;
        let (g, usage, _) = decode(Gemini, &[event]).unwrap();
        assert_eq!(g.message.tool_calls().count(), 2);
        assert!(g.message.tool_calls().all(|call| call.arguments.is_empty()));
        assert_eq!(usage.unwrap().input, 1);
        let event = json!({"type":"response.completed","response":{"usage":{"input_tokens":2,"output_tokens":3,"total_tokens":null,"input_tokens_details":{"cached_tokens":null},"output_tokens_details":{"reasoning_tokens":null}}}});
        assert_eq!(
            TokenUsage::from_responses_terminal(&event)
                .unwrap()
                .unwrap()
                .cache_read,
            0
        );
    }

    #[test]
    fn gemini_prompt_block_and_partial_call_rejection() {
        let (g,u,_) = decode(Gemini,&[r#"{"promptFeedback":{"blockReason":"SAFETY"},"usageMetadata":{"promptTokenCount":7}}"#]).unwrap();
        assert_eq!(u.unwrap().input, 7);
        assert_eq!(g.reason, FinishReason::Filtered);
        assert!(g.into_replay().unwrap().is_none());
        assert!(decode(Gemini,&[r#"{"candidates":[{"content":{"parts":[{"functionCall":{"name":"read","args":{},"willContinue":true}}]},"finishReason":"STOP"}]}"#]).is_err());
    }

    #[test]
    fn anthropic_cumulative_usage_merges_nested_cache_fields_and_interleaved_blocks() {
        let events = [
            r#"{"type":"message_start","message":{"usage":{"input_tokens":12,"output_tokens":1,"cache_read_input_tokens":5,"cache_creation_input_tokens":7,"cache_creation":{"ephemeral_5m_input_tokens":2}}}}"#,
            r#"{"type":"content_block_start","index":0,"content_block":{"type":"thinking","thinking":""}}"#,
            r#"{"type":"content_block_delta","index":0,"delta":{"type":"thinking_delta","thinking":"private"}}"#,
            r#"{"type":"content_block_stop","index":0}"#,
            r#"{"type":"content_block_start","index":1,"content_block":{"type":"text","text":"hi"}}"#,
            r#"{"type":"content_block_start","index":2,"content_block":{"type":"tool_use","name":"read","id":"c","input":{}}}"#,
            r#"{"type":"content_block_delta","index":2,"delta":{"type":"input_json_delta","partial_json":"{\"a\":"}}"#,
            r#"{"type":"content_block_delta","index":1,"delta":{"type":"text_delta","text":"!"}}"#,
            r#"{"type":"content_block_delta","index":2,"delta":{"type":"input_json_delta","partial_json":"true}"}}"#,
            r#"{"type":"content_block_stop","index":2}"#,
            r#"{"type":"content_block_stop","index":1}"#,
            r#"{"type":"message_delta","delta":{"stop_reason":null},"usage":{"cache_creation":{"ephemeral_1h_input_tokens":5}}}"#,
            r#"{"type":"message_delta","delta":{"stop_reason":"tool_use"},"usage":{"output_tokens":8}}"#,
            r#"{"type":"message_stop"}"#,
        ];
        let (g, u, visible) = decode(Anthropic, &events).unwrap();
        assert_eq!(visible, "hi!");
        assert_eq!(g.message.content.len(), 2);
        assert_eq!(g.message.tool_calls().next().unwrap().arguments["a"], true);
        assert_eq!(
            u.unwrap(),
            TokenUsage {
                input: 12,
                cache_read: 5,
                cache_write_5m: 2,
                cache_write_1h: 5,
                output: 8,
                ..Default::default()
            }
        );
        assert!(decode(Anthropic, &events[..events.len() - 1]).is_err());
    }

    #[test]
    fn anthropic_filtered_and_limited_stops_keep_unsplit_cache_counts() {
        for (s, reason) in [
            ("refusal", FinishReason::Filtered),
            ("max_tokens", FinishReason::Length),
            ("model_context_window_exceeded", FinishReason::Length),
        ] {
            let d = json!({"type":"message_delta","delta":{"stop_reason":s},"usage":{"output_tokens":3}});
            let (g,u,_) = decode(Anthropic,&[
                r#"{"type":"message_start","message":{"usage":{"input_tokens":1,"cache_creation_input_tokens":8}}}"#,
                &d.to_string(),r#"{"type":"message_stop"}"#,
            ]).unwrap();
            assert_eq!(g.reason, reason);
            assert_eq!(u.unwrap().cache_write_unknown, 8);
        }
    }

    #[test]
    fn duplicate_argument_keys_fail_before_any_provider_can_return_a_call() {
        assert!(decode(Gemini,&[r#"{"candidates":[{"content":{"parts":[{"functionCall":{"name":"read","args":{"a":[{"b":1,"\u0062":2}]}}}]},"finishReason":"STOP"}]}"#]).is_err());
        assert!(decode(OpenAiResponses,&[r#"{"type":"response.completed","response":{"output":[{"type":"function_call","call_id":"c","name":"read","arguments":"{\"a\":1,\"a\":2}"}]}}"#]).is_err());
        assert!(decode(OpenAiChat,&[r#"{"choices":[{"delta":{"tool_calls":[{"index":0,"id":"c","function":{"name":"read","arguments":"{\"a\":1,\"a\":2}"}}]},"finish_reason":"tool_calls"}]}"#,"[DONE]"]).is_err());
        assert!(decode(Anthropic,&[
            r#"{"type":"message_start","message":{}}"#,
            r#"{"type":"content_block_start","index":0,"content_block":{"type":"tool_use","input":{"a":1,"a":2},"id":"c","name":"x"}}"#,
            r#"{"type":"content_block_stop","index":0}"#,
            r#"{"type":"message_delta","delta":{"stop_reason":"tool_use"}}"#,
            r#"{"type":"message_stop"}"#,
        ]).is_err());
    }
}
