//! Offline provider, replay, compaction and accounting evaluations.
use pocket_agent::{
    llm, session, tools,
    types::{self, *},
};
use serde_json::{json, Value};
use std::collections::VecDeque;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{Ipv4Addr, Shutdown, TcpListener, TcpStream};
use std::process::{Command, Stdio};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, Mutex,
};
use std::thread;
use std::time::{Duration, Instant};
use ProviderKind::*;

const TIMEOUT: Duration = Duration::from_secs(8);
const PROFILE: &str = "offline";
const DONE: &str = "data: [DONE]\r\n\r\n";
const SSE: &str = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n";
const LABEL: &str = "[Untrusted summary of earlier history]\n";

fn memory() -> Arc<MemoryBudget> {
    Arc::new(MemoryBudget::new(MAX_LIVE_BYTES))
}

fn config(kind: ProviderKind) -> ProviderConfig {
    ProviderConfig {
        kind,
        model: match kind {
            OpenAiChat | OpenAiResponses => "gpt-5-mini",
            Gemini => "gemini-2.5-flash",
            Anthropic => "claude-sonnet-4-6",
        }
        .into(),
        base_url: None,
        trusted_origin: false,
        key_env: None,
        context_window: 1_000_000,
        max_output_tokens: 512,
        effort: None,
        pricing: Some(Pricing {
            input: 2,
            cache_read: Some(1),
            cache_write_5m: Some(3),
            cache_write_1h: Some(4),
            output: 5,
        }),
    }
}

fn usage(input: u64, output: u64) -> TokenUsage {
    TokenUsage {
        input,
        output,
        ..Default::default()
    }
}

fn charge(cfg: &ProviderConfig, usage: Option<TokenUsage>, cost: Option<u64>) -> LedgerEntry {
    LedgerEntry {
        provider: PROFILE.into(),
        model: cfg.model.clone(),
        usage,
        cost_pico_usd: cost,
    }
}

fn ledger(requests: u64, usage: TokenUsage, cost: u64) -> CostLedger {
    CostLedger {
        requests,
        usage,
        known_cost_pico_usd: cost,
        ..Default::default()
    }
}

fn events(frames: impl IntoIterator<Item = Value>) -> String {
    let mut body = String::new();
    for frame in frames {
        if let Some(name) = frame["type"].as_str() {
            body.push_str(&format!("event: {name}\r\n"));
        }
        body.push_str(&format!("data: {frame}\r\n\r\n"));
    }
    body
}

fn chat(text: &str) -> String {
    events([
        json!({"choices":[{"delta":{"content":text}}]}),
        json!({"choices":[{"delta":{},"finish_reason":"stop"}]}),
        json!({"choices":[],"usage":{"prompt_tokens":12,"completion_tokens":2,"total_tokens":14}}),
    ]) + DONE
}

fn responses(output: Value, usage: Value) -> Value {
    json!({"type":"response.completed","response":{"status":"completed","output":output,"usage":usage}})
}

fn response_text(phase: &str, text: &str) -> Value {
    json!({"type":"message","role":"assistant","phase":phase,"content":[{"type":"output_text","text":text}]})
}

fn gemini(parts: Value, usage: Value) -> Value {
    json!({"candidates":[{"content":{"role":"model","parts":parts},"finishReason":"STOP"}],"usageMetadata":usage})
}

fn anthropic(text: &str, initial: Value, update: Value) -> String {
    events([
        json!({"type":"message_start","message":{"role":"assistant","usage":initial}}),
        json!({"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}),
        json!({"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":text}}),
        json!({"type":"content_block_stop","index":0}),
        json!({"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":update}),
        json!({"type":"message_stop"}),
    ])
}

enum Reply {
    Complete(String),
    CloseDelimited(String),
    Interrupted(String),
    Chunked(String, usize),
}

impl Reply {
    fn send(&self, socket: &mut TcpStream) {
        match self {
            Self::CloseDelimited(body) => {
                let packet = format!("{SSE}Connection: close\r\n\r\n{body}");
                socket.write_all(packet.as_bytes()).unwrap();
                socket.shutdown(Shutdown::Write).unwrap();
            }
            Self::Complete(body) | Self::Interrupted(body) => {
                let interrupted = matches!(self, Self::Interrupted(_));
                let size = body.len() + usize::from(interrupted);
                let packet = format!("{SSE}Content-Length: {size}\r\n\r\n{body}");
                socket.write_all(packet.as_bytes()).unwrap();
                if interrupted {
                    socket.shutdown(Shutdown::Write).unwrap();
                }
            }
            Self::Chunked(body, width) => {
                // Even if TCP coalesces writes, HTTP decoding still presents the
                // original byte boundaries to the SSE decoder.
                let mut packet =
                    format!("{SSE}Transfer-Encoding: chunked\r\nTrailer: X-Bytes\r\n\r\n")
                        .into_bytes();
                for chunk in body.as_bytes().chunks(*width) {
                    write!(packet, "{:x}\r\n", chunk.len()).unwrap();
                    packet.extend_from_slice(chunk);
                    packet.extend_from_slice(b"\r\n");
                }
                write!(packet, "0\r\nX-Bytes: {}\r\n\r\n", body.len()).unwrap();
                let step = if *width <= 3 { *width } else { packet.len() };
                for bytes in packet.chunks(step) {
                    socket.write_all(bytes).unwrap();
                }
            }
        }
    }
}

struct Server {
    listener: TcpListener,
    cfg: ProviderConfig,
}

impl Server {
    fn new(kind: ProviderKind) -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let mut cfg = config(kind);
        cfg.base_url = Some(format!("http://{}", listener.local_addr().unwrap()));
        Self { listener, cfg }
    }

    fn client(&self, memory: &Arc<MemoryBudget>) -> Box<dyn LlmProvider> {
        let route = llm::resolve_route(PROFILE, &self.cfg, None, None).unwrap();
        assert!(route.proxy.is_none());
        llm::build(
            memory.clone(),
            route,
            &self.cfg,
            zeroize::Zeroizing::new("fake".into()),
        )
        .unwrap()
    }

    fn accept(&self) -> BufReader<TcpStream> {
        let deadline = Instant::now() + TIMEOUT;
        loop {
            match self.listener.accept() {
                Ok((socket, addr)) => {
                    assert!(addr.ip().is_loopback());
                    socket.set_nonblocking(false).unwrap();
                    socket.set_read_timeout(Some(TIMEOUT)).unwrap();
                    socket.set_write_timeout(Some(TIMEOUT)).unwrap();
                    return BufReader::new(socket);
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock && Instant::now() < deadline => {
                    thread::park_timeout(Duration::from_millis(1));
                }
                Err(e) => panic!("missing loopback connection: {e}"),
            }
        }
    }

    fn read(&self, stream: &mut BufReader<TcpStream>) -> Value {
        let mut header = String::new();
        while !header.ends_with("\r\n\r\n") {
            assert_ne!(stream.read_line(&mut header).unwrap(), 0);
            assert!(header.len() <= 8192);
        }
        let path = match self.cfg.kind {
            OpenAiResponses => "/v1/responses".into(),
            OpenAiChat => "/v1/chat/completions".into(),
            Gemini => format!(
                "/v1beta/models/{}:streamGenerateContent?alt=sse",
                self.cfg.model.trim_start_matches("models/")
            ),
            Anthropic => "/v1/messages".into(),
        };
        assert!(header.starts_with(&format!("POST {path} HTTP/1.1\r\n")));
        assert!(header
            .lines()
            .any(|s| s.eq_ignore_ascii_case("Connection: keep-alive")));
        let size: usize = header
            .lines()
            .find_map(|s| s.strip_prefix("Content-Length: "))
            .unwrap()
            .parse()
            .unwrap();
        assert!((1..=1_048_576).contains(&size));
        let mut data = vec![0; size];
        stream.read_exact(&mut data).unwrap();
        unique_json(&data).unwrap()
    }

    fn during<T, R: Send>(
        &self,
        serve: impl FnOnce() -> R + Send,
        run: impl FnOnce() -> T,
    ) -> (T, R) {
        thread::scope(|scope| {
            let worker = scope.spawn(serve);
            let result = run();
            let observed = worker.join().unwrap();
            assert_eq!(
                self.listener.accept().unwrap_err().kind(),
                io::ErrorKind::WouldBlock,
                "unexpected extra connection"
            );
            (result, observed)
        })
    }

    // Accept exactly once, and hold the socket through the client's last idle check.
    fn exchange<T>(&self, replies: &[Reply], run: impl FnOnce() -> T) -> (T, Vec<Value>) {
        let (result, (requests, _socket)) = self.during(
            || {
                let mut socket = self.accept();
                let mut requests = Vec::new();
                for reply in replies {
                    requests.push(self.read(&mut socket));
                    reply.send(socket.get_mut());
                }
                (requests, socket)
            },
            run,
        );
        (result, requests)
    }

    fn sample(&self, reply: Reply) -> (GenerationReport, Vec<StreamEvent>) {
        let budget = memory();
        let provider = self.client(&budget);
        let (result, _) = self.exchange(&[reply], || sample(provider.as_ref()));
        drop(provider);
        let retained = result
            .0
            .outcome
            .as_ref()
            .map_or(0, |g| retained_messages(std::slice::from_ref(&g.message)));
        assert_eq!(budget.used(), retained);
        result
    }
}

fn sample(provider: &dyn LlmProvider) -> (GenerationReport, Vec<StreamEvent>) {
    let mut previews = Vec::new();
    let report = provider.stream(
        &LlmRequest {
            messages: &[Message::text(Role::User, "probe")],
            tools: &[],
            control: RunControl {
                cancelled: &AtomicBool::new(false),
                deadline: Instant::now() + TIMEOUT,
            },
        },
        &mut |event| {
            previews.push(event);
            Ok(())
        },
    );
    (report, previews)
}

fn accepted(report: &GenerationReport, attempt: u32, entry: LedgerEntry) {
    assert!(!report.submission_uncertain);
    assert_eq!(report.accounting, [AttemptAccounting { attempt, entry }]);
}

// The in-memory journal owns committed records outside the coordinator's
// transient budget. Admission still uses the production replay validator.
struct Journal {
    snapshot: SessionSnapshot,
    records: Vec<SessionRecord>,
    reject: bool,
}

#[derive(Default)]
struct Ui(Vec<CliEvent>);

impl Ui {
    fn visible(&self) -> Vec<&str> {
        self.0
            .iter()
            .filter_map(|event| match event {
                CliEvent::TextDelta { text } => Some(text.as_str()),
                _ => None,
            })
            .collect()
    }
}

impl ApprovalGate for Ui {
    fn decide(&mut self, request: ApprovalRequest<'_>) -> Result<ApprovalDecision> {
        assert_eq!(request.spec.name, "echo");
        assert_eq!(request.scope.risk, ToolRisk::ReadOnly);
        Ok(ApprovalDecision::AllowOnce)
    }
}

struct State {
    store: Journal,
    ui: Ui,
    cancelled: Arc<AtomicBool>,
}

impl State {
    fn new() -> Self {
        let snapshot = SessionSnapshot::new(SessionHeader {
            version: SESSION_VERSION,
            session_id: "a".repeat(32),
            created_at_ms: 1,
        })
        .unwrap();
        Self {
            store: Journal {
                snapshot,
                records: vec![],
                reject: false,
            },
            ui: Ui::default(),
            cancelled: Arc::default(),
        }
    }

    fn messages(&self) -> &[Message] {
        &self.store.snapshot.messages
    }

    fn ledger(&self) -> CostLedger {
        self.store.snapshot.ledger
    }
}

struct EchoPlan {
    scope: ApprovalScope,
    id: String,
    value: String,
}

impl PreparedCall for EchoPlan {
    fn scope(&self) -> &ApprovalScope {
        &self.scope
    }
    fn execute(self: Box<Self>, ctx: &ToolContext<'_>) -> Result<ToolResult> {
        ctx.control.remaining()?;
        Ok(ToolResult {
            call_id: self.id,
            tool_name: None,
            output: self.value,
            is_error: false,
            truncated: false,
        })
    }
}

trait Driver {
    fn run(
        &mut self,
        state: &mut State,
        cfg: &ProviderConfig,
        provider: &dyn LlmProvider,
        prompt: Option<&str>,
    ) -> Result<()>;
    fn retry(&mut self, state: &mut State) -> Result<()>;
    fn deferred(&self) -> bool;
}

fn coordinator(budget: &Arc<MemoryBudget>, with_tool: bool) -> impl Driver {
    // Same crate-private source as e2e_llm_protocols. A block-local module
    // keeps its own unit tests out of this integration target's test list.
    #[path = "../src/agent/mod.rs"]
    #[expect(
        dead_code,
        reason = "only the turn and compaction paths are exercised here"
    )]
    mod agent;

    impl agent::Journal for Journal {
        fn snapshot(&self) -> &SessionSnapshot {
            &self.snapshot
        }

        fn admit(&mut self, records: &mut Vec<SessionRecord>) -> Result<()> {
            if self.reject {
                return Err(PocketError::ReadOnly);
            }
            for record in records.drain(..) {
                self.snapshot.apply(record.clone())?;
                self.records.push(record);
            }
            Ok(())
        }
    }

    impl agent::Interface for Ui {
        fn emit(&mut self, event: CliEvent) -> Result<()> {
            self.0.push(event);
            Ok(())
        }

        fn launch(&mut self, _: &str, _: &McpServerConfig, _: u64) -> Result<bool> {
            panic!("unexpected MCP launch")
        }
    }

    struct Echo(ToolSpec);
    impl Tool for Echo {
        fn spec(&self) -> &ToolSpec {
            &self.0
        }

        fn prepare(
            &self,
            _: &PrepareContext<'_>,
            call: &ToolCall,
        ) -> Result<Box<dyn PreparedCall>> {
            let value = call.arguments["value"].as_str().unwrap();
            Ok(Box::new(EchoPlan {
                id: call.id.clone(),
                value: value.into(),
                scope: ApprovalScope {
                    workspace_identity: FileIdentity { volume: 1, file: 1 },
                    workspace_generation: 1,
                    tool: call.name.clone(),
                    risk: self.0.risk,
                    arguments_sha256: agent::digest(&call.arguments)?,
                    paths: vec![],
                    destination: None,
                    command_summary: None,
                    danger_reason: None,
                    mcp_server: None,
                    mutating: false,
                },
            }))
        }
    }

    impl Driver for agent::Agent {
        fn run(
            &mut self,
            state: &mut State,
            cfg: &ProviderConfig,
            provider: &dyn LlmProvider,
            prompt: Option<&str>,
        ) -> Result<()> {
            let model = agent::Model {
                profile: PROFILE,
                cfg,
                provider,
            };
            let result = self.run(
                &mut state.store,
                model,
                &mut state.ui,
                &state.cancelled,
                prompt.map(String::from),
            );
            validate_pairing(state.messages()).unwrap();
            assert_eq!(state.ledger(), self.ledger);
            result
        }

        fn retry(&mut self, state: &mut State) -> Result<()> {
            self.retry_pending(&mut state.store)
        }

        fn deferred(&self) -> bool {
            self.has_deferred()
        }
    }

    let mut builtins: Vec<Arc<dyn Tool>> = vec![];
    if with_tool {
        builtins.push(Arc::new(Echo(ToolSpec {
            name: "echo".into(), description: "Return value".into(),
            input_schema: json!({"type":"object","properties":{"value":{"type":"string"}},"required":["value"]}),
            risk: ToolRisk::ReadOnly,
        })));
    }
    let root = std::env::current_dir().unwrap();
    let rt = RuntimeContext {
        memory: budget.clone(),
        ..RuntimeContext::new(RuntimePaths {
            exe_dir: std::env::current_exe().unwrap().parent().unwrap().into(),
            data_dir: root.join(".pocket"),
            workspace: root,
            storage: StorageMode::Ephemeral,
            portable: false,
        })
    };
    let checkpoints = tools::checkpoints(tools::Workspace::open(&rt).unwrap()).unwrap();
    agent::Agent::new(
        budget.clone(),
        Limits {
            parallelism: 1,
            max_rounds: 6,
            request_timeout_ms: TIMEOUT.as_millis() as u64,
            tool_timeout_ms: TIMEOUT.as_millis() as u64,
            approval_timeout_ms: TIMEOUT.as_millis() as u64,
        },
        builtins,
        checkpoints,
    )
}

fn echo_call(id: &str, value: &str) -> ContentBlock {
    ContentBlock::ToolCall(ToolCall {
        id: id.into(),
        native_id: Some(id.into()),
        name: "echo".into(),
        arguments: serde_json::Map::from_iter([("value".into(), json!(value))]),
        thought_signature: None,
    })
}

fn echo_result(id: &str, output: &str) -> Message {
    Message::tool(ToolResult {
        call_id: id.into(),
        tool_name: Some("echo".into()),
        output: output.into(),
        is_error: false,
        truncated: false,
    })
}

fn text_block(text: &str) -> ContentBlock {
    ContentBlock::Text {
        text: text.into(),
        thought_signature: None,
    }
}

#[test]
fn eval_01_openai_responses_multi_turn_tool_chain_and_phase_preservation() {
    let server = Server::new(OpenAiResponses);
    let budget = memory();
    let provider = server.client(&budget);
    let mut agent = coordinator(&budget, true);
    let mut state = State::new();
    let mut input = vec![
        json!({"type":"message","role":"user","content":[{"type":"input_text","text":"chain"}]}),
    ];
    let mut expected = vec![Message::text(Role::User, "chain")];
    let mut inputs = vec![];
    let mut replies = vec![];
    let mut phases = vec![];
    for (id, value, phase) in [("c1", "east", "opaque/α+1="), ("c2", "west", "opaque/β+2=")] {
        inputs.push(input.clone());
        let first = response_text("commentary", "inspect");
        let second = response_text(phase, value);
        let reasoning = json!({"type":"reasoning","id":format!("r-{id}"),"encrypted_content":format!("sealed-{id}"),"summary":[]});
        let args = json!({"value":value}).to_string();
        let call = json!({"type":"function_call","call_id":id,"name":"echo","arguments":args});
        let body = events([
            json!({"type":"response.output_item.added","output_index":0,"item":{"type":"message","phase":"commentary","content":[]}}),
            json!({"type":"response.output_text.delta","output_index":0,"delta":"inspect"}),
            json!({"type":"response.output_item.done","output_index":1,"item":reasoning}),
            json!({"type":"response.output_item.added","output_index":2,"item":{"type":"message","phase":phase,"content":[]}}),
            json!({"type":"response.output_item.added","output_index":3,"item":{"type":"function_call","call_id":id,"name":"echo"}}),
            json!({"type":"response.function_call_arguments.delta","output_index":3,"delta":"{\"value\":"}),
            json!({"type":"response.output_text.delta","output_index":2,"delta":value}),
            json!({"type":"response.function_call_arguments.delta","output_index":3,"delta":format!("\"{value}\"}}")}),
            responses(
                json!([first, reasoning, second, call]),
                json!({"input_tokens":10,"output_tokens":4}),
            ),
        ]);
        replies.push(Reply::Chunked(body, 17));
        input.extend([
            first,
            reasoning,
            second,
            call,
            json!({"type":"function_call_output","call_id":id,"output":value}),
        ]);
        expected.push(Message {
            role: Role::Assistant,
            content: vec![
                text_block("inspect"),
                ContentBlock::Reasoning {
                    id: format!("r-{id}"),
                    encrypted_content: format!("sealed-{id}"),
                },
                text_block(value),
                echo_call(id, value),
            ],
            replay: None,
        });
        phases.push(vec![(0, "commentary"), (2, phase)]);
        expected.push(echo_result(id, value));
    }
    inputs.push(input);
    replies.push(Reply::Complete(events([
        json!({"type":"response.output_text.delta","output_index":0,"delta":"east + west"}),
        responses(
            json!([response_text("final_answer", "east + west")]),
            json!({"input_tokens":21,"output_tokens":3}),
        ),
    ])));
    expected.push(Message::text(Role::Assistant, "east + west"));
    phases.push(vec![(0, "final_answer")]);
    for (message, items) in expected
        .iter_mut()
        .filter(|m| m.role == Role::Assistant)
        .zip(phases)
    {
        message.replay = Some(ReplayMetadata {
            provider: OpenAiResponses,
            profile: PROFILE.into(),
            model: server.cfg.model.clone(),
            phase: Some(items.last().unwrap().1.into()),
            response_items: items
                .into_iter()
                .map(|(start, phase)| ResponseItem {
                    start,
                    phase: Some(phase.into()),
                })
                .collect(),
        });
    }
    let (result, wire) = server.exchange(&replies, || {
        agent.run(&mut state, &server.cfg, provider.as_ref(), Some("chain"))
    });
    result.unwrap();
    for (request, input) in wire.iter().zip(inputs) {
        assert_eq!(request["input"], Value::Array(input));
        assert_eq!(request["store"], false);
        assert_eq!(request["include"], json!(["reasoning.encrypted_content"]));
    }
    assert_eq!(
        state.ui.visible(),
        ["inspect", "east", "inspect", "west", "east + west"]
    );
    assert_eq!(state.messages(), expected);
    assert_eq!(state.ledger(), ledger(3, usage(41, 11), 137));
    drop(provider);
    assert_eq!(budget.used(), 0);
}

#[test]
fn eval_02_openai_chat_fragmented_utf8_and_tool_arg_chunks() {
    // Split the escaped quote and the two UTF-16 surrogate escapes *between*
    // SSE events, in addition to splitting the raw UTF-8 bytes inside them.
    let fragments = [
        r#"{"value":"广"#,
        "州🌉\\",
        r#""桥\uD83"#,
        r#"D\uDE80","nested":[1,{"路径":"东"}]}"#,
    ];
    let texts = ["北", "京🌧", "\u{fe0f}和", "广州🌉"];
    let mut body = String::from("\u{feff}: welcome\r\n");
    for (i, fragment) in fragments.iter().enumerate() {
        let mut tool = json!({"index":0,"function":{"arguments":fragment}});
        if i == 0 {
            tool["id"] = json!("mixed");
            tool["type"] = json!("function");
            tool["function"]["name"] = json!("ec");
        } else if i == 1 {
            tool["function"]["name"] = json!("ho");
        }
        body += &events([
            json!({"choices":[{"index":0,"delta":{"content":texts[i],"tool_calls":[tool]}}]}),
        ]);
    }
    body += &events([
        json!({"choices":[{"delta":{},"finish_reason":"tool_calls"}]}),
        json!({"choices":[],"usage":{"prompt_tokens":7,"completion_tokens":6}}),
    ]);
    body += DONE;
    for width in [1, 3] {
        let server = Server::new(OpenAiChat);
        let (report, previews) = server.sample(Reply::Chunked(body.clone(), width));
        accepted(&report, 1, charge(&server.cfg, Some(usage(7, 6)), Some(44)));
        let generation = report.outcome.unwrap();
        assert_eq!(generation.reason, FinishReason::ToolCalls);
        let [text, ContentBlock::ToolCall(call)] = &generation.message.content[..] else {
            panic!("missing text or tool call")
        };
        assert_eq!(text, &text_block("北京🌧️和广州🌉"));
        assert_eq!(call.id, "mixed");
        assert_eq!(call.name, "echo");
        assert_eq!(
            json!(call.arguments),
            json!({"value":"广州🌉\"桥🚀","nested":[1,{"路径":"东"}]})
        );
        assert_eq!(previews.len(), 8);
        for (i, [text, tool]) in previews.as_chunks::<2>().0.iter().enumerate() {
            assert_eq!(text, &StreamEvent::TextDelta(texts[i].into()));
            assert!(
                matches!(tool, StreamEvent::ToolCallDelta {index:0, arguments_fragment,..}
                if arguments_fragment == fragments[i])
            );
        }
    }
}

#[test]
fn eval_03_gemini_thought_signature_and_coalesced_parts() {
    let server = Server::new(Gemini);
    let budget = memory();
    let provider = server.client(&budget);
    let mut agent = coordinator(&budget, true);
    let mut state = State::new();
    let thought = json!({"thought":true,"text":"private\nreason","thoughtSignature":"opaque/+=="});
    let signed = json!({"text":"分","thoughtSignature":"v/1"});
    let first = json!({"functionCall":{"name":"echo","id":"f1","args":{"value":"one"}},"thoughtSignature":"sig1"});
    let second =
        json!({"functionCall":{"name":"echo","args":{"value":"two"}},"thoughtSignature":"sig2"});
    let body = events([
        json!({"candidates":[{"content":{"parts":[{"text":"合"},{"thought":true,"text":"discard"}]}}]}),
        json!({"candidates":[{"content":{"parts":[{"text":"并"},thought,{"text":"显"},{"text":"示"},signed]}}]}),
        gemini(
            json!([{"thoughtSignature":"anchor"},first,second]),
            json!({"promptTokenCount":8,"candidatesTokenCount":4,"thoughtsTokenCount":3}),
        ),
    ]);
    assert_eq!(MAX_REPLAY_BYTES, 64 * 1024);
    let boundary = "s".repeat(MAX_REPLAY_BYTES);
    let large = json!({"functionCall":{"name":"echo","id":"f3","args":{"value":"three"}},"thoughtSignature":boundary});
    let replies = [
        Reply::Chunked(body, 29),
        Reply::Chunked(
            events([gemini(
                json!([large]),
                json!({"promptTokenCount":10,"candidatesTokenCount":5}),
            )]),
            4093,
        ),
        Reply::Complete(events([gemini(
            json!([{"text":"结束"}]),
            json!({"promptTokenCount":15,"candidatesTokenCount":2}),
        )])),
    ];
    let (result, wire) = server.exchange(&replies, || {
        agent.run(&mut state, &server.cfg, provider.as_ref(), Some("merge"))
    });
    result.unwrap();
    assert_eq!(state.ui.visible(), ["合", "并", "显", "示", "分", "结束"]);
    assert_eq!(
        wire[1]["contents"],
        json!([
            {"role":"user","parts":[{"text":"merge"}]},
            {"role":"model","parts":[{"text":"合并"},thought,{"text":"显示"},signed,{"text":"","thoughtSignature":"anchor"},first,second]},
            {"role":"user","parts":[
                {"functionResponse":{"name":"echo","id":"f1","response":{"output":"one"}}},
                {"functionResponse":{"name":"echo","response":{"output":"two"}}}
            ]}
        ])
    );
    assert_eq!(
        wire[2]["contents"][3],
        json!({"role":"model","parts":[large]})
    );
    assert_eq!(
        wire[2]["contents"][4],
        json!({"role":"user","parts":[
            {"functionResponse":{"name":"echo","id":"f3","response":{"output":"three"}}}
        ]})
    );
    assert_eq!(state.messages()[2], echo_result("local-gemini-1-0", "one"));
    assert_eq!(state.messages()[3], echo_result("local-gemini-1-1", "two"));
    assert_eq!(
        state.messages()[5],
        echo_result("local-gemini-2-0", "three")
    );
    assert_eq!(
        state.ledger(),
        ledger(
            3,
            TokenUsage {
                reasoning: 3,
                ..usage(33, 14)
            },
            136
        )
    );
    drop(provider);
    assert_eq!(budget.used(), 0);

    // A single oversized signature fails at parsing. Multiple individually
    // legal signatures must also fit the message-wide opaque replay budget.
    for (parts, expected) in [
        (
            json!([{"text":"x","thoughtSignature":format!("{boundary}x")}]),
            "protocol",
        ),
        (json!([{"text":"x","thoughtSignature":"x"},large]), "limit"),
    ] {
        let body = events([gemini(
            parts,
            json!({"promptTokenCount":3,"candidatesTokenCount":1}),
        )]);
        let (report, _) = server.sample(Reply::Complete(body));
        accepted(&report, 1, charge(&server.cfg, Some(usage(3, 1)), Some(11)));
        assert_eq!(report.outcome.unwrap_err().code(), expected);
    }
}

#[test]
fn eval_04_anthropic_extended_usage_and_early_disconnect_accounting() {
    let server = Server::new(Anthropic);
    let initial = json!({"input_tokens":20,"output_tokens":1,"cache_read_input_tokens":8,
        "cache_creation_input_tokens":13,"cache_creation":{"ephemeral_5m_input_tokens":5}});
    let prefix = events([
        json!({"type":"message_start","message":{"role":"assistant","usage":initial}}),
        json!({"type":"content_block_start","index":0,"content_block":{"type":"text","text":"pre"}}),
        json!({"type":"message_delta","usage":{"output_tokens":3,"cache_read_input_tokens":11,
            "cache_creation":{"ephemeral_1h_input_tokens":8}}}),
        json!({"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"view"}}),
        json!({"type":"content_block_stop","index":0}),
    ]);
    let end = events([
        json!({"type":"message_delta","delta":{"stop_reason":"end_turn"},
        "usage":{"output_tokens":9,"cache_creation":{"ephemeral_5m_input_tokens":null}}}),
    ]);
    let complete = prefix.clone() + &end + &events([json!({"type":"message_stop"})]);
    let merged = TokenUsage {
        cache_read: 11,
        cache_write_5m: 5,
        cache_write_1h: 8,
        ..usage(20, 9)
    };
    let partial = TokenUsage {
        output: 3,
        ..merged
    };
    let mut cases = vec![
        (Reply::Complete(complete), Some(merged), Some(143), None),
        (
            Reply::Interrupted(prefix.clone()),
            Some(partial),
            Some(113),
            Some("invalid HTTP framing"),
        ),
        (
            Reply::Interrupted(prefix.clone() + &end),
            Some(merged),
            Some(143),
            Some("invalid HTTP framing"),
        ),
    ];
    for invalid in [
        json!({"output_tokens":12,"cache_creation":{"ephemeral_1h_input_tokens":7}}),
        json!({"cache_read_input_tokens":42,"output_tokens":"nine"}),
        json!({"cache_creation_input_tokens":12}),
    ] {
        let body = prefix.clone() + &events([json!({"type":"message_delta","usage":invalid})]);
        cases.push((
            Reply::Complete(body),
            None,
            None,
            Some("invalid provider stream"),
        ));
    }
    let mut ledger = CostLedger::default();
    for (reply, counts, cost, error) in cases {
        let (report, previews) = server.sample(reply);
        assert_eq!(
            previews,
            [
                StreamEvent::TextDelta("pre".into()),
                StreamEvent::TextDelta("view".into())
            ]
        );
        accepted(&report, 1, charge(&server.cfg, counts, cost));
        ledger.record(&report.accounting[0].entry).unwrap();
        match error {
            None => {
                let generation = report.outcome.unwrap();
                assert_eq!(generation.reason, FinishReason::Stop);
                assert_eq!(generation.message.content, [text_block("preview")]);
            }
            Some(expected) => {
                assert!(matches!(report.outcome,Err(PocketError::Protocol(s)) if s == expected))
            }
        }
    }
    assert_eq!(
        ledger,
        CostLedger {
            requests: 6,
            missing_usage: 3,
            known_cost_pico_usd: 399,
            usage: TokenUsage {
                cache_read: 33,
                cache_write_5m: 15,
                cache_write_1h: 24,
                ..usage(60, 21)
            },
            missing_price: 0,
        }
    );
}

fn successful_stream(kind: ProviderKind) -> String {
    match kind {
        OpenAiResponses => events([responses(
            json!([response_text("final_answer", "clean")]),
            json!({"input_tokens":12,"output_tokens":2}),
        )]),
        OpenAiChat => chat("clean"),
        Gemini => events([gemini(
            json!([{"text":"clean"}]),
            json!({"promptTokenCount":12,"candidatesTokenCount":2}),
        )]),
        Anthropic => anthropic(
            "clean",
            json!({"input_tokens":12,"output_tokens":0}),
            json!({"output_tokens":2}),
        ),
    }
}

fn retry_chain(kind: ProviderKind) {
    let server = Server::new(kind);
    let budget = memory();
    let client = server.client(&budget);
    let serve = || {
        let mut requests = vec![];
        let mut arrivals = vec![];
        for status in [429, 503] {
            let mut socket = server.accept();
            arrivals.push(Instant::now());
            requests.push(server.read(&mut socket));
            // A 1 s floor dominates both jitter ceilings. Withhold the final
            // byte of the oversized body until the client retires the socket:
            // an unbounded drain would stall here. No error data may reach SSE.
            let body = if status == 429 {
                chat("must not escape") + &"x".repeat(17 * 1024)
            } else {
                String::new()
            };
            let size = body.len() + usize::from(status == 429);
            let packet = format!(
                "HTTP/1.1 {status} Busy\r\nRetry-After: 1\r\nContent-Length: {size}\r\n\r\n{body}"
            );
            socket.get_mut().write_all(packet.as_bytes()).unwrap();
            match socket.read(&mut [0; 1]) {
                Ok(0) => {}
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionAborted
                    ) => {}
                other => panic!("error connection was not retired: {other:?}"),
            }
        }
        let mut socket = server.accept();
        arrivals.push(Instant::now());
        let last = server.read(&mut socket);
        assert_eq!(requests, [last.clone(), last]);
        for pair in arrivals.windows(2) {
            assert!(pair[1].duration_since(pair[0]) >= Duration::from_secs(1));
        }
        Reply::Complete(successful_stream(kind)).send(socket.get_mut());
        socket
    };
    let ((report, previews), _idle) = server.during(serve, || sample(client.as_ref()));
    assert_eq!(
        previews,
        [
            StreamEvent::Retry {
                attempt: 2,
                status: 429,
                delay: Duration::from_secs(1)
            },
            StreamEvent::Retry {
                attempt: 3,
                status: 503,
                delay: Duration::from_secs(1)
            },
            StreamEvent::TextDelta("clean".into()),
        ]
    );
    accepted(
        &report,
        3,
        charge(&server.cfg, Some(usage(12, 2)), Some(34)),
    );
    let generation = report.outcome.unwrap();
    assert_eq!(generation.reason, FinishReason::Stop);
    assert_eq!(generation.message.content, [text_block("clean")]);
    drop(generation);
    drop(client);
    assert_eq!(budget.used(), 0);
}

#[test]
fn eval_05_cross_provider_retry_429_and_5xx_large_error_body() {
    thread::scope(|scope| {
        for kind in [OpenAiResponses, OpenAiChat, Gemini, Anthropic] {
            scope.spawn(move || retry_chain(kind));
        }
    });
}

#[test]
fn eval_06_http_keep_alive_reuse_across_five_sequential_turns() {
    let server = Server::new(OpenAiChat);
    let budget = memory();
    let client = server.client(&budget);
    let mut agent = coordinator(&budget, false);
    let mut state = State::new();
    let answers = ["first\nline", "二🌙", "three\r\nthree", "④", "final"];
    let replies: Vec<_> = answers
        .iter()
        .zip([7, 11, 13, 23, 31])
        .map(|(answer, width)| {
            let body = format!(
                ": start-{width}\r\n\r\n{}: end-{width}\r\n\r\n",
                chat(answer)
            );
            Reply::Chunked(body, width)
        })
        .collect();
    let ((), wire) = server.exchange(&replies, || {
        for (i, answer) in answers.iter().enumerate() {
            agent
                .run(
                    &mut state,
                    &server.cfg,
                    client.as_ref(),
                    Some(&format!("prompt-{i}")),
                )
                .unwrap();
            assert_eq!(state.messages().len(), 2 * (i + 1));
            assert_eq!(
                state.messages().last().unwrap().content,
                [text_block(answer)]
            );
            assert_eq!(state.ui.visible(), &answers[..=i]);
            let n = (i + 1) as u64;
            assert_eq!(state.ledger(), ledger(n, usage(n * 12, n * 2), n * 34));
        }
    });
    let mut expected = vec![];
    for (i, request) in wire.iter().enumerate() {
        expected.push(json!({"role":"user","content":format!("prompt-{i}")}));
        assert_eq!(request["messages"].as_array().unwrap(), &expected);
        expected.push(json!({"role":"assistant","content":answers[i]}));
    }
    assert_eq!(state.store.records.len(), 5);
    drop(client);
    assert_eq!(budget.used(), 0);
}

#[test]
fn eval_07_empty_finish_and_missing_done_sentinel_classification() {
    let no_done = chat("preview").strip_suffix(DONE).unwrap().to_owned();
    let unfinished =
        events([json!({"choices":[{"delta":{"content":"preview"},"finish_reason":null}]})]);
    let missing_stop = anthropic(
        "preview",
        json!({"input_tokens":12,"output_tokens":1}),
        json!({"output_tokens":2}),
    );
    let cases = [
        (OpenAiChat, String::new(), "protocol", false),
        (OpenAiChat, chat(""), "pairing", true),
        (OpenAiChat, no_done, "protocol", true),
        (OpenAiChat, unfinished + DONE, "protocol", false),
        (
            OpenAiChat,
            events([json!({"choices":[{"delta":{"content":"x"},"finish_reason":"pending"}]})])
                + DONE,
            "protocol",
            false,
        ),
        (
            OpenAiResponses,
            events([json!({"type":"response.in_progress"})]),
            "protocol",
            false,
        ),
        (
            OpenAiResponses,
            events([responses(
                json!([]),
                json!({"input_tokens":12,"output_tokens":2}),
            )]),
            "pairing",
            true,
        ),
        (
            Gemini,
            events([
                json!({"candidates":[{"content":{"parts":[{"text":"x"}]},"finishReason":"FINISH_REASON_UNSPECIFIED"}]}),
            ]),
            "protocol",
            false,
        ),
        (
            Anthropic,
            missing_stop
                .split_once("event: message_stop")
                .unwrap()
                .0
                .into(),
            "protocol",
            true,
        ),
    ];
    for (kind, body, code, has_usage) in cases {
        let server = Server::new(kind);
        let (report, _) = server.sample(Reply::CloseDelimited(body));
        accepted(
            &report,
            1,
            charge(
                &server.cfg,
                has_usage.then_some(usage(12, 2)),
                has_usage.then_some(34),
            ),
        );
        assert_eq!(report.outcome.unwrap_err().code(), code, "{kind:?}");
    }
    // An explicit incomplete or filtered terminal may legitimately carry
    // usage alone. Neither can enter the next turn as an empty assistant.
    for (kind, body, reason) in [
        (
            OpenAiResponses,
            events([json!({"type":"response.incomplete","response":{
            "output":[],"incomplete_details":{"reason":"max_output_tokens"},
            "usage":{"input_tokens":9,"output_tokens":0}}})]),
            FinishReason::Length,
        ),
        (
            Gemini,
            events([
                json!({"promptFeedback":{"blockReason":"SAFETY"},"usageMetadata":{"promptTokenCount":9}}),
            ]),
            FinishReason::Filtered,
        ),
    ] {
        let server = Server::new(kind);
        let (report, previews) = server.sample(Reply::CloseDelimited(body));
        assert!(previews.is_empty());
        accepted(&report, 1, charge(&server.cfg, Some(usage(9, 0)), Some(18)));
        let generation = report.outcome.unwrap();
        assert_eq!(generation.reason, reason);
        assert!(generation.into_replay().unwrap().is_none());
    }
}

// In-process generations still hold real permits from the same budget as
// Pending. Capture the inputs before each call, including hidden summaries.
struct Seen {
    messages: Vec<Message>,
    tools: usize,
    reserved: usize,
}

struct Script {
    memory: Arc<MemoryBudget>,
    replies: Mutex<VecDeque<(Message, TokenUsage)>>,
    seen: Mutex<Vec<Seen>>,
}

impl Script {
    fn new(memory: &Arc<MemoryBudget>, messages: Vec<Message>) -> Self {
        Self {
            memory: memory.clone(),
            replies: Mutex::new(messages.into_iter().map(|m| (m, usage(10, 2))).collect()),
            seen: Mutex::default(),
        }
    }
}

impl LlmProvider for Script {
    fn stream(
        &self,
        req: &LlmRequest<'_>,
        _: &mut dyn FnMut(StreamEvent) -> Result<()>,
    ) -> GenerationReport {
        validate_pairing(req.messages).unwrap();
        self.seen.lock().unwrap().push(Seen {
            messages: req.messages.to_vec(),
            tools: req.tools.len(),
            reserved: self.memory.used(),
        });
        let (message, counts) = self
            .replies
            .lock()
            .unwrap()
            .pop_front()
            .expect("extra model call");
        let reason = if message.tool_calls().next().is_some() {
            FinishReason::ToolCalls
        } else {
            FinishReason::Stop
        };
        let permit = self
            .memory
            .reserve(retained_messages(std::slice::from_ref(&message)))
            .unwrap();
        let cfg = config(OpenAiChat);
        let cost = cfg.pricing.unwrap().cost_pico_usd(counts).unwrap();
        GenerationReport {
            submission_uncertain: false,
            outcome: Ok(Generation {
                message,
                reason,
                permit,
            }),
            accounting: vec![AttemptAccounting {
                attempt: 1,
                entry: charge(&cfg, Some(counts), cost),
            }],
        }
    }
}

fn batch(id: &str, values: &[&str]) -> Message {
    Message {
        role: Role::Assistant,
        replay: None,
        content: values
            .iter()
            .enumerate()
            .map(|(i, v)| echo_call(&format!("{id}-{i}"), v))
            .collect(),
    }
}

fn answer(s: &str) -> Message {
    Message::text(Role::Assistant, s)
}

fn summary(s: &str) -> Message {
    Message::text(Role::User, [LABEL, s].concat())
}

fn assert_summary(request: &Seen, prefix: &[Message]) {
    assert_eq!(request.tools, 0);
    let (instruction, history) = request.messages.split_last().unwrap();
    assert_eq!(history, prefix);
    validate_pairing(history).unwrap();
    assert_eq!(instruction.role, Role::User);
    assert!(
        matches!(&instruction.content[..],[ContentBlock::Text {text,..}] if text.starts_with("Summarize "))
    );
}

#[test]
fn eval_08_manual_and_auto_compaction_preserves_closed_tool_groups() {
    let budget = memory();
    let mut agent = coordinator(&budget, true);
    let mut cfg = config(OpenAiChat);
    cfg.context_window = 20_000 + cfg.max_output_tokens;
    let mut state = State::new();
    let system = Message::text(Role::System, "preserve this constraint");
    state.store.snapshot.messages.push(system.clone());
    let script = Script::new(
        &budget,
        vec![
            batch("a", &["alpha", "beta"]),
            batch("b", &["alpha+beta"]),
            answer("old"),
            batch("c", &["cat", "dog"]),
            batch("d", &["cat+dog"]),
            answer("memo-A"),
            answer("middle"),
            batch("e", &["east", "west"]),
            batch("f", &["east+west"]),
            answer("new"),
            answer("memo-B"),
        ],
    );
    // Only the second live batch crosses 80%, and only with cache reads.
    let high = TokenUsage {
        cache_read: 13_000,
        ..usage(3_000, 2)
    };
    script.replies.lock().unwrap()[4].1 = high;
    agent.run(&mut state, &cfg, &script, Some("first")).unwrap();
    let old = state.messages().to_vec();
    assert_eq!(paired_ranges(&old).unwrap(), [0..1, 1..2, 2..5, 5..7, 7..8]);
    assert_eq!(state.ledger(), ledger(3, usage(30, 6), 90));
    assert_eq!(budget.used(), 0);

    agent
        .run(&mut state, &cfg, &script, Some("second"))
        .unwrap();
    let middle = state.messages().to_vec();
    let SessionRecord::Turn {
        messages: tail,
        entries,
        ..
    } = &state.store.records[1]
    else {
        panic!("expected closed prefix before automatic context replacement")
    };
    assert_eq!(paired_ranges(tail).unwrap(), [0..1, 1..4, 4..6]);
    assert_eq!(tail[0], Message::text(Role::User, "second"));
    assert_eq!(tail[5], echo_result("d-0", "cat+dog"));
    assert_eq!(
        entries.iter().map(|e| e.usage.unwrap()).collect::<Vec<_>>(),
        [usage(10, 2), high, usage(10, 2)]
    );
    assert_eq!(&middle[..2], &[system.clone(), summary("memo-A")]);
    assert_eq!(&middle[2..8], tail);
    assert_eq!(middle[8], answer("middle"));
    assert_eq!(
        state.ledger(),
        ledger(
            7,
            TokenUsage {
                cache_read: 13_000,
                ..usage(3_060, 14)
            },
            19_190
        )
    );
    assert_eq!(budget.used(), 0);

    agent.run(&mut state, &cfg, &script, Some("third")).unwrap();
    let before = state.messages().to_vec();
    let latest = &before[middle.len()..];
    assert_eq!(paired_ranges(latest).unwrap(), [0..1, 1..4, 4..6, 6..7]);
    assert_eq!(latest[5], echo_result("f-0", "east+west"));
    agent.run(&mut state, &cfg, &script, None).unwrap();
    assert_eq!(&state.messages()[..2], &[system, summary("memo-B")]);
    assert_eq!(&state.messages()[2..], latest);
    assert_eq!(
        state.ledger(),
        ledger(
            11,
            TokenUsage {
                cache_read: 13_000,
                ..usage(3_100, 22)
            },
            19_310
        )
    );
    assert_eq!(state.ui.visible(), ["old", "middle", "new"]);
    let compactions: Vec<_> = state
        .ui
        .0
        .iter()
        .filter_map(|e| match e {
            CliEvent::Compacted { before, after } => Some((*before, *after)),
            _ => None,
        })
        .collect();
    assert_eq!(compactions, [(14, 8), (16, 9)]);
    let seen = script.seen.lock().unwrap();
    assert_eq!(seen.len(), 11);
    assert_summary(&seen[5], &old);
    assert_eq!(seen[6].messages, &middle[..8]);
    assert_eq!(seen[6].tools, 1);
    assert_summary(&seen[10], &middle);
    let contexts: Vec<_> = state
        .store
        .records
        .iter()
        .filter_map(|r| match r {
            SessionRecord::Context { messages, .. } => Some(messages.as_slice()),
            _ => None,
        })
        .collect();
    assert_eq!(contexts, [&middle[..8], state.messages()]);
    assert_eq!(budget.used(), 0);
}

#[test]
fn eval_09_compaction_memory_budget_backpressure_and_refund() {
    let budget = memory();
    assert_eq!(MAX_LIVE_BYTES, 7_000_000);
    let mut agent = coordinator(&budget, false);
    let cfg = config(OpenAiChat);
    let mut state = State::new();
    let old = vec![
        Message::text(Role::User, "a".repeat(4096)),
        answer("old answer"),
        Message::text(Role::User, "b".repeat(24 * 1024)),
        answer("protected answer"),
    ];
    state.store.snapshot.messages = old.clone();
    let replacement = vec![summary("memo"), old[2].clone(), old[3].clone()];
    let script = Script::new(&budget, vec![answer("memo"), answer("memo")]);

    // Before a request can start, a denied snapshot copy cannot bill anything.
    let blocked = budget
        .reserve(MAX_LIVE_BYTES - retained_messages(&old) + 1)
        .unwrap();
    assert!(matches!(
        agent.run(&mut state, &cfg, &script, None),
        Err(PocketError::Limit("live memory"))
    ));
    assert!(script.seen.lock().unwrap().is_empty());
    assert!(state.store.records.is_empty());
    assert_eq!(budget.used(), blocked.bytes());
    drop(blocked);

    // The large protected tail makes publication the peak: Pending's old
    // copy, four entry slots, and both the staged and published replacement.
    let peak =
        retained_messages(&old) + 4 * (256 + cfg.model.len()) + 2 * retained_messages(&replacement);
    let mut pressure = budget.reserve(MAX_LIVE_BYTES - peak + 1).unwrap();
    assert!(matches!(
        agent.run(&mut state, &cfg, &script, None),
        Err(PocketError::Limit("live memory"))
    ));
    assert_eq!(state.messages(), old);
    assert_eq!(state.ledger(), ledger(1, usage(10, 2), 30));
    assert!(
        matches!(&state.store.records[..],[SessionRecord::Turn {messages,entries,..}]
        if messages.is_empty() && entries.len()==1)
    );
    assert!(!agent.deferred());
    assert_eq!(budget.used(), pressure.bytes());

    pressure.shrink_to(pressure.bytes() - 1);
    agent.run(&mut state, &cfg, &script, None).unwrap();
    assert_eq!(state.messages(), replacement);
    assert_eq!(state.ledger(), ledger(2, usage(20, 4), 60));
    assert_eq!(state.store.records.len(), 3);
    assert_eq!(budget.used(), pressure.bytes());
    drop(pressure);
    assert_eq!(budget.used(), 0);
    let seen = script.seen.lock().unwrap();
    assert_eq!(seen.len(), 2);
    for request in seen.iter() {
        assert_summary(request, &old[..2]);
    }
    assert_eq!(seen[0].reserved, seen[1].reserved + 1);
}

#[test]
fn eval_10_submission_uncertain_preserved_across_secondary_errors() {
    for cancel in [false, true] {
        let server = Server::new(OpenAiChat);
        let budget = memory();
        let provider = server.client(&budget);
        let mut agent = coordinator(&budget, false);
        let mut state = State::new();
        state.store.reject = true;
        let cancelled = state.cancelled.clone();
        let disconnect = || {
            let mut socket = server.accept();
            let request = server.read(&mut socket);
            // The whole POST is on the wire. No status has been sent.
            if cancel {
                cancelled.store(true, Ordering::Release);
            }
            socket.get_mut().shutdown(Shutdown::Write).unwrap();
            request
        };
        let ((), request) = server.during(disconnect, || {
            let err = agent
                .run(
                    &mut state,
                    &server.cfg,
                    provider.as_ref(),
                    Some("submit once"),
                )
                .unwrap_err();
            assert_eq!(err.code(), "submission_uncertain");
            let PocketError::Combined(primary, secondary) = err else {
                panic!("missing secondary journal error")
            };
            assert!(matches!(*secondary, PocketError::ReadOnly));
            let PocketError::SubmissionUncertain(cause) = *primary else {
                panic!("lost primary submission error")
            };
            if cancel {
                assert!(matches!(*cause, PocketError::Cancelled));
            } else {
                assert!(matches!(
                    *cause,
                    PocketError::Protocol("generation submission uncertain")
                ));
            }
            assert!(agent.deferred());
            assert!(state.store.records.is_empty());
            assert!(state.ui.0.is_empty());
            assert!(matches!(
                agent.retry(&mut state),
                Err(PocketError::ReadOnly)
            ));
            state.store.reject = false;
            agent.retry(&mut state).unwrap();
            agent.retry(&mut state).unwrap();
            assert!(!agent.deferred());
            assert_eq!(state.messages(), [Message::text(Role::User, "submit once")]);
            assert_eq!(state.ledger(), CostLedger::default());
            assert!(matches!(
                &state.store.records[..],
                [SessionRecord::Turn {entries,..}] if entries.is_empty()
            ));
        });
        assert_eq!(
            request["messages"],
            json!([{"role":"user","content":"submit once"}])
        );
        drop(provider);
        assert_eq!(budget.used(), 0);
    }
}

fn pricing_stream(kind: ProviderKind, u: TokenUsage) -> String {
    let prompt = u.input + u.cache_read;
    let total = prompt + u.output;
    match kind {
        OpenAiResponses => events([responses(
            json!([response_text("final_answer", "priced")]),
            json!({
                "input_tokens":prompt,"input_tokens_details":{"cached_tokens":u.cache_read},
                "output_tokens":u.output,"output_tokens_details":{"reasoning_tokens":u.reasoning},
                "total_tokens":total,
            }),
        )]),
        OpenAiChat => {
            events([
                json!({"choices":[{"delta":{"content":"priced"},"finish_reason":"stop"}]}),
                json!({"choices":[],"usage":{
                    "prompt_tokens":prompt,"prompt_tokens_details":{"cached_tokens":u.cache_read},
                    "completion_tokens":u.output,"completion_tokens_details":{"reasoning_tokens":u.reasoning},
                    "total_tokens":total,
                }}),
            ]) + DONE
        }
        Gemini => events([gemini(
            json!([{"text":"priced"}]),
            json!({
                "promptTokenCount":prompt-2,"toolUsePromptTokenCount":2,"cachedContentTokenCount":u.cache_read,
                "candidatesTokenCount":u.output-u.reasoning,"thoughtsTokenCount":u.reasoning,"totalTokenCount":total,
            }),
        )]),
        Anthropic => anthropic(
            "priced",
            json!({
                "input_tokens":u.input,"cache_read_input_tokens":u.cache_read,"output_tokens":0,
                "cache_creation_input_tokens":u.cache_write_5m + u.cache_write_1h + u.cache_write_unknown,
                "cache_creation":{"ephemeral_5m_input_tokens":u.cache_write_5m,
                    "ephemeral_1h_input_tokens":(u.cache_write_unknown==0).then_some(u.cache_write_1h)}
            }),
            json!({"output_tokens":u.output}),
        ),
    }
}

#[test]
fn eval_11_pricing_table_and_mixed_cache_token_cost_matrix() {
    // Built-in rates in pico-USD per token. Cross each prompt tier by
    // increasing only the cached bucket. Reasoning is already in output.
    let mut totals = CostLedger::default();
    let mut expected_cost = 0;
    let mut check = |kind, model: &str, counts, cost| {
        let mut server = Server::new(kind);
        server.cfg.model = model.into();
        server.cfg.pricing = None;
        let (report, _) = server.sample(Reply::Complete(pricing_stream(kind, counts)));
        accepted(&report, 1, charge(&server.cfg, Some(counts), cost));
        assert_eq!(report.outcome.unwrap().reason, FinishReason::Stop);
        totals.record(&report.accounting[0].entry).unwrap();
        expected_cost += cost.unwrap_or(0);
    };
    for (kind, model, threshold, normal, long) in [
        (
            OpenAiResponses,
            "gpt-6.3-astra",
            272_000,
            [8_000_000, 400_000, 40_000_000],
            [16_000_000, 800_000, 60_000_000],
        ),
        (
            OpenAiChat,
            "gpt-5.4",
            272_000,
            [2_500_000, 250_000, 15_000_000],
            [5_000_000, 500_000, 22_500_000],
        ),
        (
            Gemini,
            "models/gemini-2.5-pro",
            200_000,
            [1_250_000, 125_000, 10_000_000],
            [2_500_000, 250_000, 15_000_000],
        ),
    ] {
        let base = TokenUsage {
            cache_read: 4,
            reasoning: 3,
            ..usage(threshold - 4, 6)
        };
        for (read, [input_rate, read_rate, output_rate]) in [(4, normal), (5, long)] {
            let counts = TokenUsage {
                cache_read: read,
                ..base
            };
            let cost = (threshold - 4) * input_rate + read * read_rate + 6 * output_rate;
            check(kind, model, counts, Some(cost));
        }
        check(kind, &format!("{model}-unlisted"), base, None);
    }
    let writes = TokenUsage {
        cache_read: 7,
        cache_write_5m: 3,
        cache_write_1h: 5,
        ..usage(11, 4)
    };
    check(
        Anthropic,
        "claude-sonnet-4-6",
        writes,
        Some(11 * 3_000_000 + 7 * 300_000 + 3 * 3_750_000 + 5 * 6_000_000 + 4 * 15_000_000),
    );
    check(Anthropic, "claude-sonnet-4-6-unlisted", writes, None);
    check(
        Anthropic,
        "claude-sonnet-4-6",
        TokenUsage {
            cache_write_1h: 0,
            cache_write_unknown: 5,
            ..writes
        },
        None,
    );
    assert_eq!(
        totals,
        CostLedger {
            requests: 12,
            missing_price: 5,
            missing_usage: 0,
            known_cost_pico_usd: expected_cost,
            usage: TokenUsage {
                input: 3 * (271_996 * 2 + 199_996) + 33,
                cache_read: 60,
                cache_write_5m: 9,
                cache_write_1h: 10,
                cache_write_unknown: 5,
                output: 66,
                reasoning: 27,
            },
        }
    );
}

#[test]
fn eval_12_pending_turn_growth_and_zero_leak_refund_over_20_cycles() {
    let budget = memory();
    let cfg = config(OpenAiChat);
    let mut agent = coordinator(&budget, true);
    let mut state = State::new();
    for cycle in 0..20 {
        let before = state.messages().len();
        let count = cycle % 5 + 1;
        let slot = MAX_TOOL_OUTPUT_BYTES.min(MAX_BATCH_OUTPUT_BYTES / count);
        let id = format!("cycle-{cycle}");
        let mut values: Vec<_> = (0..count)
            .map(|i| format!("{id}/{i}{}", "字".repeat((cycle + 1) * (i + 1) * 3)))
            .collect();
        if cycle == 9 || cycle == 19 {
            values[0] = "界".repeat(slot / 3 + 1);
        }
        let args: Vec<_> = values.iter().map(String::as_str).collect();
        let script = Script::new(&budget, vec![batch(&id, &args), answer("done")]);
        let initial = retained_messages(state.messages());
        assert_eq!(budget.used(), 0);
        agent.run(&mut state, &cfg, &script, Some(&id)).unwrap();
        // Check before dropping the provider, coordinator, history or observations.
        assert_eq!(budget.used(), 0, "leak after cycle {cycle}");
        assert!(!agent.deferred());
        let seen = script.seen.lock().unwrap();
        assert_eq!(seen.len(), 2);
        assert!(seen[0].reserved >= initial + size_of::<Message>());
        assert!(seen[1].reserved > seen[0].reserved);
        assert_eq!(seen[0].messages, &state.messages()[..before + 1]);
        assert_eq!(seen[1].messages, &state.messages()[..before + 2 + count]);
        let turn = &state.messages()[before..];
        assert_eq!(
            paired_ranges(turn).unwrap(),
            [0..1, 1..2 + count, 2 + count..3 + count]
        );
        assert_eq!(turn[0], Message::text(Role::User, &id));
        assert_eq!(turn[2 + count], answer("done"));
        for (i, value) in values.iter().enumerate() {
            let result = turn[2 + i].tool_result().unwrap();
            assert_eq!(result.call_id, format!("{id}-{i}"));
            assert_eq!(result.tool_name.as_deref(), Some("echo"));
            assert!(!result.is_error);
            assert_eq!(result.truncated, value.len() > slot);
            assert_eq!(result.output, &value[..value.floor_char_boundary(slot)]);
        }
        let n = (cycle as u64 + 1) * 2;
        assert_eq!(state.ledger(), ledger(n, usage(n * 10, n * 2), n * 30));
        assert_eq!(state.store.records.len(), cycle + 1);
    }
    assert_eq!(state.messages().len(), 120);
    assert_eq!(budget.used(), 0);
}

// The binary requires HTTPS and uses fixed public trust roots. Exercise its
// real process and stdout below. For a successful offline generation, compile
// the same exec path with a loopback App and an in-memory JSON terminal.
use exec_fixture as agent; // src/cli/exec.rs imports crate::agent::Interface.

mod exec_fixture {
    use super::*;

    const INPUT_LIMIT: usize = 256 * 1024;

    mod term {
        pub(super) fn check_cancel() -> super::Result<()> {
            Ok(())
        }
        #[cfg(unix)]
        pub(super) fn wait_stdin() -> super::Result<()> {
            unreachable!("explicit prompt")
        }
        #[cfg(windows)]
        pub(super) fn exec_input(_: usize) -> super::Result<String> {
            unreachable!("explicit prompt")
        }
    }

    #[derive(PartialEq)]
    enum Mode {
        Json,
        Exec,
    }

    pub(super) trait Interface {
        fn emit(&mut self, event: CliEvent) -> Result<()>;
        #[expect(dead_code, reason = "exec does not launch MCP")]
        fn launch(&mut self, alias: &str, cfg: &McpServerConfig, generation: u64) -> Result<bool>;
    }

    struct Terminal {
        mode: Mode,
        output: String,
        frame: fn(&CliEvent) -> Result<String>,
    }

    impl Terminal {
        fn failed(&self) -> bool {
            false
        }
        fn line(&mut self, _: std::fmt::Arguments<'_>) -> Result<()> {
            unreachable!("JSON mode")
        }
    }

    impl Interface for Terminal {
        fn emit(&mut self, event: CliEvent) -> Result<()> {
            self.output.push_str(&(self.frame)(&event)?);
            Ok(())
        }
        fn launch(&mut self, _: &str, _: &McpServerConfig, _: u64) -> Result<bool> {
            unreachable!("no MCP")
        }
    }

    fn both(_: Result<()>, _: Result<()>) -> Result<()> {
        unreachable!("JSON mode")
    }

    struct App {
        profile: String,
        cfg: Config,
        store: State,
        client: Box<dyn LlmProvider>,
        driver: Box<dyn Driver>,
    }

    impl State {
        fn snapshot(&self) -> &SessionSnapshot {
            &self.store.snapshot
        }
    }

    impl App {
        fn request(&mut self, ui: &mut Terminal, prompt: Option<String>) -> Result<()> {
            let result = self.driver.run(
                &mut self.store,
                &self.cfg.providers[&self.profile],
                self.client.as_ref(),
                prompt.as_deref(),
            );
            for event in self.store.ui.0.drain(..) {
                ui.emit(event)?;
            }
            result
        }
    }

    pub(super) fn run(server: &Server, prompt: &str) -> String {
        #[expect(dead_code, reason = "explicit JSON prompt only")]
        mod exec {
            include!("../src/cli/exec.rs");
        }
        let budget = memory();
        let mut app = App {
            profile: PROFILE.into(),
            cfg: Config {
                providers: [(PROFILE.into(), server.cfg.clone())].into(),
                ..Default::default()
            },
            store: State::new(),
            client: server.client(&budget),
            driver: Box::new(coordinator(&budget, false)),
        };
        let mut ui = Terminal {
            mode: Mode::Json,
            output: String::new(),
            frame: exec::frame,
        };
        exec::run(&mut app, &mut ui, Some(prompt.into())).unwrap();
        exec::finish(&mut ui, None, app.store.ledger()).unwrap();
        drop(app);
        assert_eq!(budget.used(), 0);
        ui.output
    }
}

struct TempHome(std::path::PathBuf);

impl TempHome {
    fn new(cfg: &ProviderConfig) -> Self {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
        let path = root.join(format!("eval-01-home-{}", std::process::id()));
        std::fs::create_dir(&path).unwrap();
        let home = Self(path);
        let data = home.0.join(".pocket");
        std::fs::create_dir(&data).unwrap();
        let config = json!({"active_provider":PROFILE,"providers":{(PROFILE):cfg},
            "limits":{"request_timeout_ms":8000}});
        std::fs::write(data.join("config.json"), config.to_string()).unwrap();
        home
    }
}

impl Drop for TempHome {
    fn drop(&mut self) {
        let data = self.0.join(".pocket");
        let _ = std::fs::remove_file(data.join("config.json"));
        let _ = std::fs::remove_dir(data);
        let _ = std::fs::remove_dir(&self.0);
    }
}

fn json_lines(stdout: &[u8]) -> Vec<CliEvent> {
    let text = std::str::from_utf8(stdout).unwrap();
    assert!(text.ends_with('\n'));
    text.lines()
        .map(|line| serde_json::from_value(unique_json(line.as_bytes()).unwrap()).unwrap())
        .collect()
}

#[test]
fn eval_13_cli_exec_json_and_broken_pipe_clean_exit() {
    let server = Server::new(OpenAiChat);
    let prompt = "offline\nprompt";
    let answer = "one\n二🌙\u{1b}";
    let (output, wire) = server.exchange(&[Reply::Chunked(chat(answer), 19)], || {
        exec_fixture::run(&server, prompt)
    });
    assert_eq!(
        wire[0]["messages"],
        json!([{"role":"user","content":prompt}])
    );
    assert!(!output.contains('\u{1b}'));
    assert_eq!(
        json_lines(output.as_bytes()),
        [
            CliEvent::Started {
                version: 1,
                session_id: "a".repeat(32),
                provider: PROFILE.into(),
                model: server.cfg.model.clone()
            },
            CliEvent::TextDelta {
                text: answer.into()
            },
            CliEvent::Usage(charge(&server.cfg, Some(usage(12, 2)), Some(34))),
            CliEvent::Done {
                ok: true,
                ledger: ledger(1, usage(12, 2), 34)
            },
        ]
    );

    let origin = format!("https://{}", server.listener.local_addr().unwrap());
    let cfg = ProviderConfig {
        base_url: Some(origin.clone()),
        key_env: Some("POCKET_EVAL_FAKE".into()),
        ..server.cfg.clone()
    };
    let home = TempHome::new(&cfg);
    for broken in [false, true] {
        let mut child = Command::new(env!("CARGO_BIN_EXE_pocket-agent"))
            .current_dir(&home.0)
            .env("HOME", &home.0)
            .env("USERPROFILE", &home.0)
            .env("NO_PROXY", "*")
            .env("POCKET_EVAL_FAKE", "fake")
            .args([
                "--ephemeral",
                "--no-color",
                "exec",
                "--json",
                "--allow-origin",
                &origin,
                prompt,
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();

        // Gate the response on the first flushed frame. Closing the pipe now
        // exercises a real in-flight request, not just a failed startup write.
        let mut reader = child.stdout.take().unwrap();
        let mut started = String::new();
        BufReader::new(&mut reader).read_line(&mut started).unwrap();
        let frames = json_lines(started.as_bytes());
        assert!(
            matches!(&frames[..],[CliEvent::Started {version:1,session_id,provider,model}]
            if valid_session_id(session_id) && provider==PROFILE && model==&cfg.model),
            "{frames:?}"
        );
        if broken {
            drop(reader);
        } else {
            child.stdout = Some(reader);
        }
        let mut socket = server.accept();
        let mut header = [0; 5];
        socket.read_exact(&mut header).unwrap();
        assert_eq!(header[0], 22);
        let mut hello = vec![0; u16::from_be_bytes([header[3], header[4]]) as usize];
        socket.read_exact(&mut hello).unwrap();
        assert_eq!(hello[0], 1); // TLS ClientHello
        socket
            .get_mut()
            .write_all(&[21, 3, 3, 0, 2, 2, 40])
            .unwrap(); // fatal handshake_failure
        let result = child.wait_with_output().unwrap();
        assert!(result.stderr.is_empty(), "{result:?}");
        if broken {
            assert!(result.status.success(), "{result:?}");
            assert!(result.stdout.is_empty());
        } else {
            assert_eq!(result.status.code(), Some(1), "{result:?}");
            assert_eq!(
                json_lines(&result.stdout),
                [
                    CliEvent::Error {
                        code: "tls".into(),
                        message: "tls".into()
                    },
                    CliEvent::Done {
                        ok: false,
                        ledger: CostLedger::default()
                    },
                ]
            );
        }
    }
    let dir = home.0.clone();
    drop(home);
    assert!(!dir.exists());
}
