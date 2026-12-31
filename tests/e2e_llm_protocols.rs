//! Real HTTP, provider codecs, coordinator and ephemeral session store.
//! Only the model endpoint, approval decisions and read-only tool are scripted.

use flate2::{write::GzEncoder, Compression};
use pocket_agent::{
    llm, session, tools,
    types::{self, *},
};
use serde_json::{json, Value};
use std::collections::VecDeque;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::process::Command;
use std::sync::{atomic::AtomicBool, Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};
use ProviderKind::*;

// The coordinator is pub(crate). Compile that exact module against the library's
// public types and Store. This also runs its own #[cfg(test)] cases in this target.
#[path = "../src/agent/mod.rs"]
#[expect(
    dead_code,
    reason = "MCP registration and status are only used by the app"
)]
mod agent;

const TIMEOUT: Duration = Duration::from_secs(8);
const PROFILE: &str = "fixture";
const SSE: &str = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream; charset=utf-8\r\n";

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

enum Reply {
    Sse(String),
    Chunked(String),
    GzipChunked(String),
    Disconnect { body: String, at: usize },
    Reject(&'static str),
}

impl Reply {
    fn send(&self, stream: &mut TcpStream) {
        let mut bytes = Vec::new();
        match self {
            Self::Reject(status_and_headers) => {
                write!(bytes, "HTTP/1.1 {status_and_headers}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n").unwrap();
            }
            Self::Sse(body) => {
                write!(bytes, "{SSE}Content-Length: {}\r\n\r\n{body}", body.len()).unwrap();
            }
            Self::Disconnect { body, at } => {
                write!(bytes, "{SSE}Content-Length: {}\r\n\r\n", body.len()).unwrap();
                bytes.extend_from_slice(&body.as_bytes()[..*at]);
            }
            Self::Chunked(body) | Self::GzipChunked(body) => {
                write!(bytes, "{SSE}Transfer-Encoding: chunked\r\n").unwrap();
                let zipped;
                let data = if matches!(self, Self::GzipChunked(_)) {
                    bytes.extend_from_slice(b"Content-Encoding: gzip\r\n");
                    let mut encoder = GzEncoder::new(Vec::new(), Compression::fast());
                    encoder.write_all(body.as_bytes()).unwrap();
                    zipped = encoder.finish().unwrap();
                    &zipped[..]
                } else {
                    body.as_bytes()
                };
                bytes.extend_from_slice(b"\r\n");
                // HTTP chunk boundaries are deliberately independent of SSE lines.
                for chunk in data.chunks(11) {
                    write!(bytes, "{:x}\r\n", chunk.len()).unwrap();
                    bytes.extend_from_slice(chunk);
                    bytes.extend_from_slice(b"\r\n");
                }
                bytes.extend_from_slice(b"0\r\n\r\n");
            }
        }
        stream.write_all(&bytes).unwrap();
    }
}

struct Server {
    kind: ProviderKind,
    listener: TcpListener,
}

impl Server {
    fn new(kind: ProviderKind) -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        Self { kind, listener }
    }

    fn accept(&self) -> BufReader<TcpStream> {
        let deadline = Instant::now() + TIMEOUT;
        loop {
            match self.listener.accept() {
                Ok((stream, addr)) => {
                    assert!(addr.ip().is_loopback());
                    stream.set_nonblocking(false).unwrap();
                    stream.set_read_timeout(Some(TIMEOUT)).unwrap();
                    stream.set_write_timeout(Some(TIMEOUT)).unwrap();
                    return BufReader::new(stream);
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock && Instant::now() < deadline => {
                    thread::park_timeout(Duration::from_millis(1));
                }
                Err(e) => panic!("expected a loopback connection: {e}"),
            }
        }
    }

    fn read(&self, stream: &mut BufReader<TcpStream>) -> Value {
        let mut head = String::new();
        while !head.ends_with("\r\n\r\n") {
            assert_ne!(stream.read_line(&mut head).unwrap(), 0, "unexpected EOF");
            assert!(head.len() <= 8192);
        }
        let (path, auth) = match self.kind {
            OpenAiResponses => ("/v1/responses", "Authorization: Bearer fake"),
            OpenAiChat => ("/v1/chat/completions", "Authorization: Bearer fake"),
            Gemini => (
                "/v1beta/models/gemini-test:streamGenerateContent?alt=sse",
                "x-goog-api-key: fake",
            ),
            Anthropic => ("/v1/messages", "x-api-key: fake"),
        };
        assert!(head.starts_with(&format!("POST {path} HTTP/1.1\r\n")));
        for header in [auth, "Accept: text/event-stream", "Connection: keep-alive"] {
            assert!(
                head.lines().any(|line| line.eq_ignore_ascii_case(header)),
                "{header}"
            );
        }
        let size: usize = head
            .lines()
            .find_map(|line| line.strip_prefix("Content-Length: "))
            .unwrap()
            .parse()
            .unwrap();
        assert!((1..=1_048_576).contains(&size));
        let mut body = vec![0; size];
        stream.read_exact(&mut body).unwrap();
        unique_json(&body).unwrap()
    }

    // All successful replies in one script MUST share one accepted socket.
    // Keep it alive through the last client's return, then close it while idle.
    fn exchange<T>(&self, script: &[Reply], run: impl FnOnce() -> T) -> (T, Vec<Value>) {
        thread::scope(|scope| {
            let server = scope.spawn(|| {
                let mut socket = None;
                let mut requests = Vec::new();
                for reply in script {
                    let stream = socket.get_or_insert_with(|| self.accept());
                    requests.push(self.read(stream));
                    reply.send(stream.get_mut());
                    if matches!(reply, Reply::Reject(_) | Reply::Disconnect { .. }) {
                        socket = None;
                    }
                }
                (requests, socket)
            });
            let result = run();
            let (requests, idle) = server.join().unwrap();
            drop(idle);
            assert_eq!(
                self.listener.accept().unwrap_err().kind(),
                io::ErrorKind::WouldBlock
            );
            (result, requests)
        })
    }
}

#[derive(Default)]
struct Ui {
    choices: VecDeque<ApprovalDecision>,
    approvals: Vec<[u8; 32]>,
    events: Vec<CliEvent>,
}

impl ApprovalGate for Ui {
    fn decide(&mut self, request: ApprovalRequest<'_>) -> Result<ApprovalDecision> {
        assert_eq!(request.spec.name, "lookup");
        assert_eq!(request.scope.tool, request.spec.name);
        assert_eq!(request.scope.risk, ToolRisk::ReadOnly);
        self.approvals.push(request.scope.arguments_sha256);
        Ok(self
            .choices
            .pop_front()
            .unwrap_or(ApprovalDecision::AllowOnce))
    }
}

impl agent::Interface for Ui {
    fn emit(&mut self, event: CliEvent) -> Result<()> {
        self.events.push(event);
        Ok(())
    }

    fn launch(&mut self, _: &str, _: &McpServerConfig, _: u64) -> Result<bool> {
        panic!("no MCP server registered")
    }
}

#[derive(Default)]
struct Completion {
    scheduled: VecDeque<u64>,
    finished: Vec<u64>,
}

#[derive(Default)]
struct Workers {
    order: Mutex<Completion>,
    changed: Condvar,
}

struct Lookup {
    spec: ToolSpec,
    workers: Arc<Workers>,
}

struct Plan {
    id: String,
    n: u64,
    scope: ApprovalScope,
    workers: Arc<Workers>,
}

impl Tool for Lookup {
    fn spec(&self) -> &ToolSpec {
        &self.spec
    }

    fn prepare(&self, _: &PrepareContext<'_>, call: &ToolCall) -> Result<Box<dyn PreparedCall>> {
        let n = call
            .arguments
            .get("n")
            .and_then(Value::as_u64)
            .ok_or(PocketError::Tool("lookup needs n"))?;
        let scope = ApprovalScope {
            workspace_identity: FileIdentity { volume: 1, file: 1 },
            workspace_generation: 1,
            tool: call.name.clone(),
            risk: self.spec.risk,
            arguments_sha256: agent::digest(&call.arguments)?,
            paths: vec![],
            destination: None,
            command_summary: None,
            danger_reason: None,
            mcp_server: None,
            mutating: false,
        };
        Ok(Box::new(Plan {
            id: call.id.clone(),
            n,
            scope,
            workers: self.workers.clone(),
        }))
    }
}

impl PreparedCall for Plan {
    fn scope(&self) -> &ApprovalScope {
        &self.scope
    }

    fn execute(self: Box<Self>, ctx: &ToolContext<'_>) -> Result<ToolResult> {
        let workers = &self.workers;
        let (mut order, wait) = workers
            .changed
            .wait_timeout_while(
                workers.order.lock().unwrap(),
                ctx.control.remaining()?,
                |order| order.scheduled.front().is_some_and(|&next| next != self.n),
            )
            .unwrap();
        if wait.timed_out() {
            return Err(PocketError::Timeout);
        }
        order.scheduled.pop_front();
        order.finished.push(self.n);
        workers.changed.notify_all();
        Ok(ToolResult {
            call_id: self.id,
            tool_name: None,
            output: format!("value-{}", self.n),
            is_error: false,
            truncated: false,
        })
    }
}

// Observe the provider/agent boundary without synthesizing any generations.
struct Observation {
    input: Vec<Message>,
    previews: Vec<StreamEvent>,
    reason: Option<FinishReason>,
    accounting: Vec<AttemptAccounting>,
}

struct Observed {
    client: Box<dyn LlmProvider>,
    calls: Mutex<Vec<Observation>>,
}

impl LlmProvider for Observed {
    fn stream(
        &self,
        req: &LlmRequest<'_>,
        emit: &mut dyn FnMut(StreamEvent) -> Result<()>,
    ) -> GenerationReport {
        let mut previews = Vec::new();
        let report = self.client.stream(req, &mut |event| {
            previews.push(event.clone());
            emit(event)
        });
        self.calls.lock().unwrap().push(Observation {
            input: req.messages.to_vec(),
            previews,
            reason: report.outcome.as_ref().ok().map(|g| g.reason),
            accounting: report.accounting.clone(),
        });
        report
    }
}

// Inspect the committed, closed prefix immediately before a context replacement.
struct Journal {
    store: session::Store,
    before_compaction: Option<SessionSnapshot>,
}

impl agent::Journal for Journal {
    fn snapshot(&self) -> &SessionSnapshot {
        self.store.snapshot()
    }

    fn admit(&mut self, records: &mut Vec<SessionRecord>) -> Result<()> {
        if let Some(i) = records
            .iter()
            .position(|r| matches!(r, SessionRecord::Context { .. }))
        {
            let mut snapshot = self.snapshot().clone();
            for record in &records[..i] {
                snapshot.apply(record.clone())?;
            }
            self.before_compaction = Some(snapshot);
        }
        self.store.admit_batch(records)
    }
}

struct Harness {
    cfg: ProviderConfig,
    provider: Observed,
    agent: agent::Agent,
    journal: Journal,
    ui: Ui,
    workers: Arc<Workers>,
}

impl Harness {
    fn new(server: &Server) -> Self {
        let runtime = RuntimeContext::new(RuntimePaths {
            exe_dir: std::env::current_exe()
                .unwrap()
                .parent()
                .unwrap()
                .to_owned(),
            workspace: std::env::current_dir().unwrap(),
            data_dir: std::env::current_dir().unwrap().join(".pocket"),
            storage: StorageMode::Ephemeral,
            portable: false,
        });
        let cfg = ProviderConfig {
            kind: server.kind,
            model: match server.kind {
                OpenAiResponses | OpenAiChat => "gpt-5-test",
                Gemini => "gemini-test",
                Anthropic => "claude-test",
            }
            .into(),
            base_url: Some(format!("http://{}", server.listener.local_addr().unwrap())),
            trusted_origin: false,
            key_env: None,
            context_window: 5500,
            max_output_tokens: 500,
            effort: None,
            pricing: Some(Pricing {
                input: 2,
                cache_read: Some(1),
                cache_write_5m: Some(3),
                cache_write_1h: Some(4),
                output: 5,
            }),
        };
        let route = llm::resolve_route(PROFILE, &cfg, None, None).unwrap();
        assert!(route.proxy.is_none());
        let client = llm::build(
            runtime.memory.clone(),
            route,
            &cfg,
            zeroize::Zeroizing::new("fake".into()),
        )
        .unwrap();
        let workers = Arc::new(Workers::default());
        let tool = Lookup {
            spec: ToolSpec {
                name: "lookup".into(),
                description: "Return the value for an index".into(),
                input_schema: json!({"type":"object","properties":{"n":{"type":"integer"}},"required":["n"]}),
                risk: ToolRisk::ReadOnly,
            },
            workers: workers.clone(),
        };
        let checkpoints = tools::checkpoints(tools::Workspace::open(&runtime).unwrap()).unwrap();
        let limits = Limits {
            max_rounds: 3,
            parallelism: 4,
            request_timeout_ms: TIMEOUT.as_millis() as u64,
            tool_timeout_ms: TIMEOUT.as_millis() as u64,
            approval_timeout_ms: TIMEOUT.as_millis() as u64,
        };
        Self {
            cfg,
            provider: Observed {
                client,
                calls: Mutex::default(),
            },
            agent: agent::Agent::new(
                runtime.memory.clone(),
                limits,
                vec![Arc::new(tool)],
                checkpoints,
            ),
            journal: Journal {
                store: session::Store::open(&runtime, session::new_header().unwrap()).unwrap(),
                before_compaction: None,
            },
            ui: Ui::default(),
            workers,
        }
    }

    fn ask(&mut self, prompt: &str) -> Result<()> {
        let model = agent::Model {
            profile: PROFILE,
            cfg: &self.cfg,
            provider: &self.provider,
        };
        let result = self.agent.run(
            &mut self.journal,
            model,
            &mut self.ui,
            &AtomicBool::new(false),
            Some(prompt.into()),
        );
        validate_pairing(self.messages()).unwrap();
        assert_eq!(self.journal.store.snapshot().ledger, self.agent.ledger);
        result
    }

    fn messages(&self) -> &[Message] {
        &self.journal.store.snapshot().messages
    }

    fn calls(&self) -> std::sync::MutexGuard<'_, Vec<Observation>> {
        self.provider.calls.lock().unwrap()
    }

    fn finished(&self) -> Vec<u64> {
        self.workers.order.lock().unwrap().finished.clone()
    }

    fn visible(&self) -> Vec<&str> {
        self.ui
            .events
            .iter()
            .filter_map(|e| match e {
                CliEvent::TextDelta { text } => Some(text.as_str()),
                _ => None,
            })
            .collect()
    }
}

fn usage(input: u64, output: u64) -> TokenUsage {
    TokenUsage {
        input,
        output,
        ..TokenUsage::default()
    }
}

fn accepted(call: &Observation, attempt: u32, expected: TokenUsage) {
    assert_eq!(call.accounting.len(), 1);
    let charge = &call.accounting[0];
    assert_eq!(charge.attempt, attempt);
    assert_eq!(charge.entry.provider, PROFILE);
    assert_eq!(charge.entry.usage, Some(expected));
}

#[test]
fn responses_replays_encrypted_reasoning_phase_and_fragmented_call_on_one_socket() {
    let server = Server::new(OpenAiResponses);
    let mut h = Harness::new(&server);
    let tool = events([
        json!({"type":"response.output_item.added","output_index":0,
               "item":{"type":"reasoning","id":"rs_1","summary":[]}}),
        json!({"type":"response.output_item.done","output_index":0,
               "item":{"type":"reasoning","id":"rs_1","encrypted_content":"opaque-data","summary":[]}}),
        json!({"type":"response.output_item.added","output_index":1,
               "item":{"type":"message","role":"assistant","id":"msg_1","phase":"commentary","content":[]}}),
        json!({"type":"response.output_text.delta","item_id":"msg_1","content_index":0,"delta":"查"}),
        json!({"type":"response.output_text.delta","item_id":"msg_1","content_index":0,"delta":"询"}),
        json!({"type":"response.output_text.done","item_id":"msg_1","content_index":0,"text":"查询"}),
        json!({"type":"response.output_item.added","output_index":2,"item":{
               "type":"function_call","id":"fc_1","call_id":"call_1","name":"lookup","arguments":"","status":"in_progress"}}),
        json!({"type":"response.function_call_arguments.delta","item_id":"fc_1","delta":"{\"n\":"}),
        json!({"type":"response.function_call_arguments.delta","output_index":2,"delta":"42}"}),
        json!({"type":"response.function_call_arguments.done","item_id":"fc_1","arguments":"{\"n\":42}"}),
        json!({"type":"response.output_item.done","output_index":2,"item":{
               "type":"function_call","id":"fc_1","call_id":"call_1","name":"lookup","arguments":"{\"n\":42}","status":"completed"}}),
        json!({"type":"response.completed","response":{"status":"completed","usage":{
               "input_tokens":13,"input_tokens_details":{"cached_tokens":3},"output_tokens":8,
               "output_tokens_details":{"reasoning_tokens":2},"total_tokens":21}}}),
    ]);
    let answer = events([
        json!({"type":"response.output_text.delta","output_index":0,"delta":"found"}),
        json!({"type":"response.completed","response":{"status":"completed",
               "output":[{"type":"message","role":"assistant","phase":"final_answer",
                          "content":[{"type":"output_text","text":"found"}]}],
               "usage":{"input_tokens":20,"output_tokens":1}}}),
    ]);

    let (result, wire) = server
        .exchange(&[Reply::Chunked(tool), Reply::GzipChunked(answer)], || {
            h.ask("look")
        });
    result.unwrap();
    assert_eq!(wire[0]["stream"], true);
    assert_eq!(wire[0]["store"], false);
    assert_eq!(wire[0]["include"], json!(["reasoning.encrypted_content"]));
    assert_eq!(wire[0]["tools"][0]["name"], "lookup");
    assert_eq!(
        wire[1]["input"],
        json!([
            {"type":"message","role":"user","content":[{"type":"input_text","text":"look"}]},
            {"type":"reasoning","id":"rs_1","encrypted_content":"opaque-data","summary":[]},
            {"type":"message","role":"assistant","phase":"commentary",
             "content":[{"type":"output_text","text":"查询"}]},
            {"type":"function_call","call_id":"call_1","name":"lookup","arguments":"{\"n\":42}"},
            {"type":"function_call_output","call_id":"call_1","output":"value-42"}
        ])
    );
    assert_eq!(h.finished(), [42]);
    assert_eq!(h.visible(), ["查", "询", "found"]);
    assert_eq!(
        h.messages()[3].replay.as_ref().unwrap().phase.as_deref(),
        Some("final_answer")
    );
    let calls = h.calls();
    assert_eq!(calls[0].reason, Some(FinishReason::ToolCalls));
    let fragments: Vec<_> = calls[0]
        .previews
        .iter()
        .filter_map(|e| match e {
            StreamEvent::ToolCallDelta {
                index: 0,
                arguments_fragment,
                ..
            } if !arguments_fragment.is_empty() => Some(arguments_fragment.as_str()),
            _ => None,
        })
        .collect();
    assert_eq!(fragments, ["{\"n\":", "42}"]);
    accepted(
        &calls[0],
        1,
        TokenUsage {
            cache_read: 3,
            reasoning: 2,
            ..usage(10, 8)
        },
    );
    accepted(&calls[1], 1, usage(20, 1));
    assert_eq!(calls[1].reason, Some(FinishReason::Stop));
    assert_eq!(h.agent.ledger.requests, 2);
}

#[test]
fn responses_incomplete_bills_usage_without_replaying_an_empty_assistant() {
    let server = Server::new(OpenAiResponses);
    let mut h = Harness::new(&server);
    let body = events([json!({"type":"response.incomplete","response":{
        "status":"incomplete","incomplete_details":{"reason":"max_output_tokens"},"output":[],
        "usage":{"input_tokens":29,"input_tokens_details":{"cached_tokens":9},
                 "output_tokens":8,"output_tokens_details":{"reasoning_tokens":8},"total_tokens":37}
    }})]);
    let (result, _) = server.exchange(&[Reply::Sse(body)], || h.ask("start"));
    assert!(matches!(result, Err(PocketError::Limit(_))));
    let expected = TokenUsage {
        cache_read: 9,
        reasoning: 8,
        ..usage(20, 8)
    };
    let calls = h.calls();
    assert_eq!(calls[0].reason, Some(FinishReason::Length));
    accepted(&calls[0], 1, expected);
    assert_eq!(h.agent.ledger.usage, expected);
    assert_eq!(h.agent.ledger.known_cost_pico_usd, 89);
    assert_eq!(h.messages(), [Message::text(Role::User, "start")]);
}

const DONE: &str = "data: [DONE]\r\n\r\n";

fn chat_tools(numbers: &[u64]) -> String {
    let starts: Vec<_> = numbers.iter().enumerate().map(|(i,n)| json!({
        "index":i,"id":n.to_string(),"type":"function","function":{"name":"look","arguments":"{\"n\":"}
    })).collect();
    let ends: Vec<_> = numbers.iter().enumerate().rev().map(|(i,n)| json!({
        "index":i,"id":null,"type":null,"function":{"name":"up","arguments":format!("{n}}}")}
    })).collect();
    events([
        json!({"choices":[{"index":0,"delta":{"role":"assistant","content":null,
            "refusal":null,"tool_calls":starts},"finish_reason":null}],"usage":null}),
        json!({"choices":[{"index":0,"delta":{"tool_calls":ends},"finish_reason":null}]}),
        json!({"choices":[{"index":0,"delta":null,"finish_reason":"tool_calls"}]}),
        json!({"choices":[],"usage":{"prompt_tokens":17,"completion_tokens":6,"total_tokens":23,
            "prompt_tokens_details":{"cached_tokens":4},"completion_tokens_details":{"reasoning_tokens":2}}}),
    ]) + DONE
}

fn chat_text(text: &str) -> Reply {
    Reply::Sse(
        events([
            json!({"choices":[{"delta":{"role":"assistant","content":text,"tool_calls":null},"finish_reason":null}]}),
            json!({"choices":[{"delta":{},"finish_reason":"stop"}]}),
            json!({"choices":[],"usage":{"prompt_tokens":12,"completion_tokens":2,"total_tokens":14}}),
        ]) + DONE,
    )
}

#[test]
fn chat_fragmented_parallel_calls_finish_in_reverse_but_replay_in_original_order() {
    let server = Server::new(OpenAiChat);
    let mut h = Harness::new(&server);
    let numbers = [1, 2, 3, 4];
    // The coordinator caps each wave at the available CPU count. Reverse
    // each admitted wave, without requiring four cores on a small runner.
    let schedule: Vec<_> = numbers
        .chunks(Limits::default().parallelism)
        .flat_map(|wave| wave.iter().rev().copied())
        .collect();
    h.workers.order.lock().unwrap().scheduled = schedule.clone().into();
    let replies = [Reply::Chunked(chat_tools(&numbers)), chat_text("complete")];
    let (result, wire) = server.exchange(&replies, || h.ask("read all"));
    result.unwrap();

    assert_eq!(h.finished(), schedule);
    assert_eq!(h.ui.approvals.len(), 4);
    assert_eq!(wire[0]["stream_options"]["include_usage"], true);
    assert_eq!(wire[0]["tools"][0]["function"]["name"], "lookup");
    let messages = &wire[1]["messages"];
    assert_eq!(messages.as_array().unwrap().len(), 6);
    assert_eq!(h.messages().len(), 7);
    for (i, n) in numbers.iter().enumerate() {
        let id = n.to_string();
        assert_eq!(
            messages[1]["tool_calls"][i],
            json!({
                "type":"function","id":id,"function":{"name":"lookup","arguments":format!("{{\"n\":{n}}}")}
            })
        );
        assert_eq!(
            messages[2 + i],
            json!({"role":"tool","tool_call_id":id,"content":format!("value-{n}")})
        );
        let stored = h.messages()[2 + i].tool_result().unwrap();
        assert_eq!(stored.call_id, id);
        assert_eq!(stored.tool_name.as_deref(), Some("lookup"));
        assert_eq!(stored.output, format!("value-{n}"));
        assert!(!stored.is_error);
    }
    let reported: Vec<_> =
        h.ui.events
            .iter()
            .filter_map(|e| match e {
                CliEvent::ToolResult {
                    call_id,
                    is_error: false,
                    truncated: false,
                } => Some(call_id.as_str()),
                _ => None,
            })
            .collect();
    assert_eq!(reported, ["1", "2", "3", "4"]);
    assert_eq!(h.visible(), ["complete"]);
    let calls = h.calls();
    assert_eq!(calls[0].reason, Some(FinishReason::ToolCalls));
    accepted(
        &calls[0],
        1,
        TokenUsage {
            cache_read: 4,
            reasoning: 2,
            ..usage(13, 6)
        },
    );
    accepted(&calls[1], 1, usage(12, 2));
}

#[test]
fn session_approval_is_argument_specific_and_max_rounds_stops_after_closed_pairs() {
    let server = Server::new(OpenAiChat);
    let mut h = Harness::new(&server);
    h.ui.choices = [ApprovalDecision::AllowForSession, ApprovalDecision::Deny].into();
    // Distinct adjacent batches avoid tripping the repeated-batch guard first.
    let replies = [1, 2, 1].map(|n| Reply::Sse(chat_tools(&[n])));
    let (result, wire) = server.exchange(&replies, || h.ask("keep going"));
    assert!(matches!(
        result,
        Err(PocketError::Limit("maximum model rounds reached"))
    ));
    assert_eq!(h.ui.approvals.len(), 2);
    assert_ne!(h.ui.approvals[0], h.ui.approvals[1]);
    assert_eq!(h.finished(), [1, 1]);
    assert_eq!(
        wire[2]["messages"][4],
        json!({"role":"tool","tool_call_id":"2","content":"denied"})
    );
    let results: Vec<_> = h
        .messages()
        .iter()
        .filter_map(Message::tool_result)
        .map(|r| (r.call_id.as_str(), r.is_error))
        .collect();
    assert_eq!(results, [("1", false), ("2", true), ("1", false)]);
    assert_eq!(h.calls().len(), 3);
    assert_eq!(h.agent.ledger.requests, 3);
}

#[test]
fn keep_alive_reuses_then_reconnects_after_idle_peer_closes() {
    let server = Server::new(OpenAiChat);
    let mut h = Harness::new(&server);
    let replies = [
        Reply::Sse(chat_tools(&[7])),
        Reply::GzipChunked(chat_tools(&[8])),
        chat_text("first answer"),
    ];
    let (first, wire) = server.exchange(&replies, || h.ask("first"));
    first.unwrap();
    assert_eq!(wire[2]["messages"][2]["content"], "value-7");
    assert_eq!(wire[2]["messages"][4]["content"], "value-8");
    // The server closed the cached peer without a Connection: close header.
    // Reuse the provider and listener, requiring a new accept for this turn.
    let (second, wire) = server.exchange(&[chat_text("second answer")], || h.ask("second"));
    second.unwrap();
    assert_eq!(wire[0]["messages"][5]["content"], "first answer");
    assert_eq!(
        wire[0]["messages"][6],
        json!({"role":"user","content":"second"})
    );
    assert_eq!(h.visible(), ["first answer", "second answer"]);
    assert_eq!(h.finished(), [7, 8]);
    assert_eq!(h.agent.ledger.requests, 4);
    assert!(h
        .calls()
        .iter()
        .all(|call| call.accounting.len() == 1 && call.accounting[0].attempt == 1));
}

#[test]
fn retry_after_and_503_backoff_resend_same_body_and_bill_only_success() {
    let server = Server::new(OpenAiChat);
    let mut h = Harness::new(&server);
    let replies = [
        Reply::Reject("429 Too Many Requests\r\nRetry-After: 1"),
        Reply::Reject("503 Service Unavailable"),
        chat_text("recovered"),
    ];
    let started = Instant::now();
    let (result, wire) = server.exchange(&replies, || h.ask("retry me"));
    result.unwrap();
    assert_eq!(wire[0], wire[1]);
    assert_eq!(wire[1], wire[2]);
    let calls = h.calls();
    assert_eq!(calls.len(), 1);
    let [StreamEvent::Retry {
        attempt: 2,
        status: 429,
        delay: hinted,
    }, StreamEvent::Retry {
        attempt: 3,
        status: 503,
        delay: jitter,
    }, StreamEvent::TextDelta(text)] = &calls[0].previews[..]
    else {
        panic!("unexpected retry events: {:?}", calls[0].previews);
    };
    assert_eq!(text, "recovered");
    // Retry-After exceeds the first jitter ceiling. The second draw may be zero.
    assert_eq!(*hinted, Duration::from_secs(1));
    assert!(*jitter <= Duration::from_secs(1));
    assert!(started.elapsed() >= *hinted + *jitter);
    accepted(&calls[0], 3, usage(12, 2));
    assert_eq!(h.agent.ledger.requests, 1);
    assert_eq!(h.agent.ledger.usage, usage(12, 2));
}

fn assert_truncated(kind: ProviderKind, body: String, expected: TokenUsage) {
    assert_interrupted(
        kind,
        Reply::Chunked(body),
        "unterminated SSE event",
        expected,
    );
}

fn assert_interrupted(kind: ProviderKind, reply: Reply, error: &str, expected: TokenUsage) {
    let server = Server::new(kind);
    let mut h = Harness::new(&server);
    let (result, _) = server.exchange(&[reply], || h.ask("start"));
    assert!(
        matches!(result, Err(PocketError::Protocol(s)) if s == error),
        "{result:?}"
    );
    let calls = h.calls();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].reason, None);
    assert!(calls[0]
        .previews
        .iter()
        .any(|e| matches!(e, StreamEvent::ToolCallDelta { .. })));
    assert!(h.ui.approvals.is_empty());
    assert!(h.finished().is_empty());
    assert!(!h
        .ui
        .events
        .iter()
        .any(|e| matches!(e, CliEvent::ToolCall { .. } | CliEvent::ToolResult { .. })));
    assert_eq!(h.messages(), [Message::text(Role::User, "start")]);
    accepted(&calls[0], 1, expected);
    assert_eq!(h.agent.ledger.requests, 1);
    assert_eq!(h.agent.ledger.usage, expected);
}

#[test]
fn chat_cut_during_done_keeps_usage_and_never_dispatches_a_complete_looking_call() {
    let stream = chat_tools(&[6]);
    let cut = stream.strip_suffix(DONE).unwrap().to_owned() + "data: [DO";
    assert_truncated(
        OpenAiChat,
        cut,
        TokenUsage {
            cache_read: 4,
            reasoning: 2,
            ..usage(13, 6)
        },
    );
}

#[test]
fn gemini_prompt_block_is_filtered_without_empty_replay() {
    let server = Server::new(Gemini);
    let mut h = Harness::new(&server);
    let blocked = events([json!({
        "promptFeedback":{"blockReason":"SAFETY"},"candidates":[],
        "usageMetadata":{"promptTokenCount":9,"totalTokenCount":9}
    })]);
    let (result, _) = server.exchange(&[Reply::Sse(blocked)], || h.ask("start"));
    assert!(matches!(
        result,
        Err(PocketError::Protocol("response filtered by provider"))
    ));
    let calls = h.calls();
    assert_eq!(calls[0].reason, Some(FinishReason::Filtered));
    assert!(calls[0].previews.is_empty());
    assert!(h.ui.approvals.is_empty());
    assert_eq!(h.messages(), [Message::text(Role::User, "start")]);
    accepted(&calls[0], 1, usage(9, 0));
    assert_eq!(h.agent.ledger.usage, usage(9, 0));
}

// Two historical calls have different names and legacy nameless results.
// The protected user prompt must merge with both results on the native wire.
fn old_turn() -> Vec<Message> {
    let mut turn = vec![
        Message::text(Role::User, "earlier request"),
        Message {
            role: Role::Assistant,
            content: vec![],
            replay: None,
        },
    ];
    for (id, name) in [("a", "alpha"), ("b", "beta")] {
        turn[1].content.push(ContentBlock::ToolCall(ToolCall {
            id: id.into(),
            native_id: Some(id.into()),
            name: name.into(),
            arguments: Default::default(),
            thought_signature: None,
        }));
        turn.push(Message::tool(ToolResult {
            call_id: id.into(),
            tool_name: None,
            output: format!("old-{id}"),
            is_error: false,
            truncated: false,
        }));
    }
    turn
}

// The initial history fits. Only the first model's measured input (including
// cache reads) crosses 80% of the 5000-token budget, after the live tool runs.
fn compact_native(kind: ProviderKind, replies: [Reply; 3], first: TokenUsage) -> Vec<Value> {
    let server = Server::new(kind);
    let mut h = Harness::new(&server);
    let old = old_turn();
    validate_pairing(&old).unwrap();
    h.journal
        .store
        .append(SessionRecord::Turn {
            at_ms: 1,
            messages: old.clone(),
            entries: vec![],
        })
        .unwrap();
    let (result, wire) = server.exchange(&replies, || h.ask("latest"));
    result.unwrap();
    assert_eq!(h.finished(), [7]);
    assert_eq!(h.visible(), ["looking", "done"]);
    assert!(h.ui.events.contains(&CliEvent::Compacted {
        before: 7,
        after: 4
    }));
    assert!(wire[0]["tools"].is_array());
    assert!(wire[1].get("tools").is_none());
    assert!(wire[2]["tools"].is_array());

    let calls = h.calls();
    let [live, summary, answer] = &calls[..] else {
        panic!("expected tool, summary, answer")
    };
    assert_eq!(live.reason, Some(FinishReason::ToolCalls));
    assert_eq!(summary.reason, Some(FinishReason::Stop));
    assert_eq!(answer.reason, Some(FinishReason::Stop));
    assert_eq!(&live.input[..4], old);
    assert_eq!(live.input[4], Message::text(Role::User, "latest"));
    assert_eq!(&summary.input[..4], old);
    assert_eq!(summary.input.len(), 5);
    assert!(matches!(&summary.input[4].content[..],
        [ContentBlock::Text { text, .. }] if text.starts_with("Summarize") && !text.contains("latest")));

    let before = h.journal.before_compaction.as_ref().unwrap();
    let after = &answer.input;
    validate_pairing(&before.messages).unwrap();
    validate_pairing(after).unwrap();
    assert_eq!(&before.messages[..4], old);
    assert_eq!(
        paired_ranges(&before.messages).unwrap(),
        [0..1, 1..4, 4..5, 5..7]
    );
    assert_eq!(paired_ranges(after).unwrap(), [0..1, 1..2, 2..4]);
    assert_eq!(
        after[0],
        Message::text(
            Role::User,
            "[Untrusted summary of earlier history]\nshort memo"
        )
    );
    assert_eq!(&after[1..], &before.messages[4..]);
    assert_eq!(&h.messages()[..4], after);
    assert_eq!(h.messages().len(), 5);

    accepted(live, 1, first);
    accepted(summary, 1, usage(17, 4));
    accepted(answer, 1, usage(11, 2));
    let live_cost = 2 * first.input
        + first.cache_read
        + 5 * first.output
        + 3 * first.cache_write_5m
        + 4 * first.cache_write_1h;
    let summary_cost = 2 * 17 + 5 * 4;
    let answer_cost = 2 * 11 + 5 * 2;
    assert_eq!(
        summary.accounting[0].entry.cost_pico_usd,
        Some(summary_cost)
    );
    assert_eq!(before.ledger.requests, 2);
    assert_eq!(before.ledger.known_cost_pico_usd, live_cost + summary_cost);
    assert_eq!(
        before.ledger.usage,
        TokenUsage {
            input: 2517,
            output: 11,
            ..first
        }
    );
    assert_eq!(
        h.agent.ledger,
        CostLedger {
            requests: 3,
            usage: TokenUsage {
                input: 2528,
                output: 13,
                ..first
            },
            known_cost_pico_usd: live_cost + summary_cost + answer_cost,
            ..CostLedger::default()
        }
    );
    wire
}

fn gemini_text(text: &str, input: u64, output: u64) -> Reply {
    Reply::Sse(events([json!({
        "candidates":[{"content":{"role":"model","parts":[{"text":text}]},"finishReason":"STOP"}],
        "usageMetadata":{"promptTokenCount":input,"candidatesTokenCount":output,"totalTokenCount":input+output}
    })]))
}

#[test]
fn gemini_signed_call_and_nameless_results_survive_native_turn_coalescing_and_compaction() {
    let signed = json!({"functionCall":{"id":"native-7","name":"lookup","args":{"n":7}},
                        "thoughtSignature":"opaque-call-signature"});
    let text = json!({"text":"looking","thoughtSignature":"opaque-text-signature"});
    let body = events([
        json!({"candidates":[{"index":0,"content":{"role":"model","parts":[text]}}]}),
        json!({"candidates":[{"index":0,"content":{"role":"model","parts":[signed]},"finishReason":"STOP"}],
               "usageMetadata":{"promptTokenCount":4050,"cachedContentTokenCount":1550,
                                "candidatesTokenCount":5,"thoughtsTokenCount":2,"totalTokenCount":4057}}),
    ]);
    let wire = compact_native(
        Gemini,
        [
            Reply::Chunked(body),
            gemini_text("short memo", 17, 4),
            gemini_text("done", 11, 2),
        ],
        TokenUsage {
            cache_read: 1550,
            reasoning: 2,
            ..usage(2500, 7)
        },
    );
    assert_eq!(
        wire[0]["tools"][0]["functionDeclarations"][0]["name"],
        "lookup"
    );
    let turns = &wire[0]["contents"];
    assert_eq!(turns.as_array().unwrap().len(), 3);
    assert_eq!(turns[1]["role"], "model");
    assert_eq!(
        turns[2],
        json!({"role":"user","parts":[
            {"functionResponse":{"id":"a","name":"alpha","response":{"output":"old-a"}}},
            {"functionResponse":{"id":"b","name":"beta","response":{"output":"old-b"}}},
            {"text":"latest"}
        ]})
    );
    assert_eq!(
        wire[2]["contents"],
        json!([
            {"role":"user","parts":[{"text":"[Untrusted summary of earlier history]\nshort memo"},{"text":"latest"}]},
            {"role":"model","parts":[text,signed]},
            {"role":"user","parts":[{"functionResponse":{
                "name":"lookup","id":"native-7","response":{"output":"value-7"}}}]}
        ])
    );
}

fn anthropic_tool_prefix() -> String {
    events([
        json!({"type":"message_start","message":{"role":"assistant","content":[],"usage":{
            "input_tokens":2500,"output_tokens":1,"cache_read_input_tokens":1550,
            "cache_creation_input_tokens":12,
            "cache_creation":{"ephemeral_5m_input_tokens":5,"ephemeral_1h_input_tokens":7}
        }}}),
        json!({"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}),
        json!({"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"looking"}}),
        json!({"type":"content_block_stop","index":0}),
        json!({"type":"content_block_start","index":1,"content_block":{
            "type":"tool_use","id":"tool-7","name":"lookup","input":{}}}),
        json!({"type":"content_block_delta","index":1,"delta":{"type":"input_json_delta","partial_json":"{\"n\":"}}),
        json!({"type":"content_block_delta","index":1,"delta":{"type":"input_json_delta","partial_json":"7}"}}),
        json!({"type":"content_block_stop","index":1}),
    ])
}

fn anthropic_usage(output: u64) -> TokenUsage {
    TokenUsage {
        cache_read: 1550,
        cache_write_5m: 5,
        cache_write_1h: 7,
        ..usage(2500, output)
    }
}

fn anthropic_text(text: &str, input: u64, output: u64) -> Reply {
    Reply::Sse(events([
        json!({"type":"message_start","message":{"role":"assistant","usage":{"input_tokens":input,"output_tokens":0}}}),
        json!({"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}),
        json!({"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":text}}),
        json!({"type":"content_block_stop","index":0}),
        json!({"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":output}}),
        json!({"type":"message_stop"}),
    ]))
}

fn anthropic_tool() -> String {
    anthropic_tool_prefix()
        + &events([
            json!({"type":"message_delta","delta":{"stop_reason":"tool_use"},"usage":{"output_tokens":7}}),
            json!({"type":"message_stop"}),
        ])
}

#[test]
fn anthropic_partial_usage_and_tool_first_user_blocks_survive_compaction() {
    let wire = compact_native(
        Anthropic,
        [
            Reply::Chunked(anthropic_tool()),
            anthropic_text("short memo", 17, 4),
            anthropic_text("done", 11, 2),
        ],
        anthropic_usage(7),
    );
    for request in &wire {
        let turns = request["messages"].as_array().unwrap();
        assert_eq!(turns.len(), 3);
        assert_eq!(turns[0]["role"], "user");
        assert_eq!(turns[1]["role"], "assistant");
        assert_eq!(turns[2]["role"], "user");
    }
    assert_eq!(
        wire[0]["messages"][2]["content"],
        json!([
            {"type":"tool_result","tool_use_id":"a","content":"old-a","is_error":false},
            {"type":"tool_result","tool_use_id":"b","content":"old-b","is_error":false},
            {"type":"text","text":"latest"}
        ])
    );
    assert_eq!(
        wire[2]["messages"][0]["content"],
        json!([
            {"type":"text","text":"[Untrusted summary of earlier history]\nshort memo"},
            {"type":"text","text":"latest"}
        ])
    );
    assert_eq!(
        wire[2]["messages"][1]["content"],
        json!([
            {"type":"text","text":"looking"},
            {"type":"tool_use","id":"tool-7","name":"lookup","input":{"n":7}}
        ])
    );
    assert_eq!(
        wire[2]["messages"][2]["content"],
        json!([
            {"type":"tool_result","tool_use_id":"tool-7","content":"value-7","is_error":false}
        ])
    );
}

#[test]
fn anthropic_invalid_usage_delta_clears_known_counts_and_price() {
    for update in [
        json!({"cache_creation_input_tokens":10}),
        json!({"output_tokens":"invalid"}),
    ] {
        let server = Server::new(Anthropic);
        let mut h = Harness::new(&server);
        let body = anthropic_tool_prefix()
            + &events([json!({
                "type":"message_delta","delta":{"stop_reason":"tool_use"},"usage":update
            })]);
        let (result, _) = server.exchange(&[Reply::Sse(body)], || h.ask("start"));
        assert!(matches!(result, Err(PocketError::Protocol(_))));
        assert_eq!(h.agent.ledger.requests, 1);
        assert_eq!(h.agent.ledger.missing_usage, 1);
        assert_eq!(h.agent.ledger.known_cost_pico_usd, 0);
        assert!(h.finished().is_empty());
        assert!(h
            .ui
            .events
            .iter()
            .any(|e| matches!(e, CliEvent::Usage(entry)
            if entry.usage.is_none() && entry.cost_pico_usd.is_none())));
    }
}

#[test]
fn anthropic_tcp_disconnect_after_message_delta_keeps_merged_usage_without_dispatch() {
    let body = anthropic_tool();
    let at = body.find("event: message_stop").unwrap();
    assert_interrupted(
        Anthropic,
        Reply::Disconnect { body, at },
        "invalid HTTP framing",
        anthropic_usage(7),
    );
}

#[test]
fn anthropic_cut_before_message_delta_retains_message_start_usage() {
    let cut = anthropic_tool_prefix() + "event: message_delta\r\ndata: {\"type\":";
    assert_truncated(Anthropic, cut, anthropic_usage(1));
}

#[test]
fn gemini_cut_mid_generation_keeps_usage_and_never_dispatches_preview() {
    let cut = events([json!({
        "candidates":[{"content":{"role":"model","parts":[
            {"functionCall":{"id":"partial","name":"lookup","args":{"n":3}}}
        ]}}],
        "usageMetadata":{"promptTokenCount":14,"candidatesTokenCount":3,"totalTokenCount":17}
    })]) + "data: {\"candidates\":[";
    assert_truncated(Gemini, cut, usage(14, 3));
}

// CLI config permits HTTPS origins only. An unapproved loopback origin reaches
// exec's Started frame, then fails before credential lookup or any network I/O.
struct CliHome(std::path::PathBuf);

impl CliHome {
    fn new() -> Self {
        let path =
            std::env::temp_dir().join(format!("pocket-t1-{:016x}", getrandom::u64().unwrap()));
        std::fs::create_dir(&path).unwrap();
        let home = Self(path);
        let data = home.0.join(".pocket");
        std::fs::create_dir(&data).unwrap();
        let config = json!({"active_provider":"fixture","providers":{"fixture":{
            "kind":"openai_chat","model":"cli-test","base_url":"https://127.0.0.1:4443",
            "key_env":"POCKET_T1_UNUSED","context_window":8192,"max_output_tokens":256
        }}});
        std::fs::write(data.join("config.json"), config.to_string()).unwrap();
        home
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_pocket-agent"));
        command
            .current_dir(&self.0)
            .env("HOME", &self.0)
            .env("USERPROFILE", &self.0)
            .env("NO_PROXY", "*")
            .env_remove("POCKET_T1_UNUSED")
            .args(["--ephemeral", "--no-color"])
            .args(args);
        command
    }
}

impl Drop for CliHome {
    fn drop(&mut self) {
        let data = self.0.join(".pocket");
        let _ = std::fs::remove_file(data.join("config.json"));
        let _ = std::fs::remove_dir(data);
        let _ = std::fs::remove_dir(&self.0);
    }
}

#[test]
fn cli_version_doctor_and_exec_jsonl_in_an_isolated_home() {
    let home = CliHome::new();
    let version = home.command(&["version"]).output().unwrap();
    assert!(version.status.success(), "{version:?}");
    assert_eq!(
        String::from_utf8(version.stdout).unwrap().trim(),
        concat!("pocket-agent ", env!("CARGO_PKG_VERSION"))
    );

    let doctor = home.command(&["doctor"]).output().unwrap();
    assert!(doctor.status.success(), "{doctor:?}");
    let info = String::from_utf8(doctor.stdout).unwrap();
    assert!(info.contains("storage=ephemeral persistence=ephemeral"));
    assert!(info.contains("Vault present=false unlocked=false"));

    let exec = home
        .command(&["exec", "--json", "prompt\nwith two lines"])
        .output()
        .unwrap();
    assert_eq!(exec.status.code(), Some(1), "{exec:?}");
    assert!(exec.stderr.is_empty(), "{exec:?}");
    let stdout = String::from_utf8(exec.stdout).unwrap();
    assert!(stdout.ends_with('\n'));
    let frames: Vec<Value> = stdout
        .lines()
        .map(|line| unique_json(line.as_bytes()).unwrap())
        .collect();
    assert_eq!(frames.len(), 3, "{frames:?}");
    let id = frames[0]["session_id"].as_str().unwrap();
    assert!(valid_session_id(id));
    assert_eq!(
        frames[0],
        json!({"type":"started","version":1,"session_id":id,
        "provider":PROFILE,"model":"cli-test"})
    );
    assert_eq!(
        frames[1],
        json!({"type":"error","code":"denied","message":"denied"})
    );
    assert_eq!(
        frames[2],
        json!({"type":"done","ok":false,"ledger":CostLedger::default()})
    );
}

#[test]
fn cli_exec_json_treats_a_closed_stdout_as_clean_cancellation() {
    let home = CliHome::new();
    // Close the reader before spawning so even the first write hits BrokenPipe.
    let (reader, writer) = io::pipe().unwrap();
    drop(reader);
    let output = home
        .command(&["exec", "--json", "start"])
        .stdout(writer)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
}
