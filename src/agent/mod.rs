//! The coordinator is the only writer, model caller and approval reader.
mod compaction;

use crate::types::*;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::num::NonZeroUsize;
use std::sync::{atomic::AtomicBool, mpsc, Arc};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub(crate) use compaction::transfer;

pub(crate) fn both<T>(first: Result<T>, second: Result<()>) -> Result<T> {
    match (first, second) {
        (Err(a), Err(b)) => Err(PocketError::Combined(Box::new(a), Box::new(b))),
        (result, Ok(())) => result,
        (Ok(_), Err(e)) => Err(e),
    }
}

pub(crate) fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

pub(crate) trait Interface: ApprovalGate {
    fn emit(&mut self, event: CliEvent) -> Result<()>;
    fn prompt_deadline(&mut self, _deadline: Option<Instant>) {}
    // Launch consent precedes discovery. There is no prepared RPC at this point.
    fn launch(&mut self, alias: &str, cfg: &McpServerConfig, generation: u64) -> Result<bool>;
}

pub(crate) trait Journal {
    fn snapshot(&self) -> &SessionSnapshot;
    fn admit(&mut self, records: &mut Vec<SessionRecord>) -> Result<()>;
    fn admit_reserved(
        &mut self,
        records: &mut Vec<SessionRecord>,
        _permits: &mut [MemoryPermit],
    ) -> Result<()> {
        self.admit(records)
    }
}

impl Journal for crate::session::Store {
    fn snapshot(&self) -> &SessionSnapshot {
        self.snapshot()
    }
    fn admit(&mut self, records: &mut Vec<SessionRecord>) -> Result<()> {
        self.admit_batch(records)
    }
    fn admit_reserved(
        &mut self,
        records: &mut Vec<SessionRecord>,
        permits: &mut [MemoryPermit],
    ) -> Result<()> {
        self.admit_reserved(records, permits)
    }
}

pub(crate) struct Model<'a> {
    pub profile: &'a str,
    pub cfg: &'a ProviderConfig,
    pub provider: &'a dyn LlmProvider,
}

pub(crate) struct Server {
    pub alias: String,
    pub config: McpServerConfig,
    pub supervisor: Arc<dyn McpSupervisor>,
}

pub(crate) struct Agent {
    memory: Arc<MemoryBudget>,
    limits: Limits,
    builtins: Vec<Arc<dyn Tool>>,
    pub checkpoints: Arc<dyn CheckpointStore>,
    servers: Vec<Server>,
    grants: Grants,
    launches: HashMap<String, (u64, bool)>,
    measured: Option<compaction::Measurement>,
    deferred: Option<Pending>,
    pub ledger: CostLedger,
}

impl Agent {
    pub fn new(
        memory: Arc<MemoryBudget>,
        mut limits: Limits,
        builtins: Vec<Arc<dyn Tool>>,
        checkpoints: Arc<dyn CheckpointStore>,
    ) -> Self {
        limits.parallelism = limits.parallelism.clamp(1, MAX_WORKERS);
        limits.tool_timeout_ms = limits.tool_timeout_ms.clamp(1, 3_600_000);
        limits.approval_timeout_ms = limits.approval_timeout_ms.clamp(1, 3_600_000);
        limits.request_timeout_ms = limits.request_timeout_ms.clamp(1, 3_600_000);
        Self {
            memory,
            limits,
            builtins,
            checkpoints,
            servers: Vec::new(),
            grants: Grants::default(),
            launches: HashMap::new(),
            measured: None,
            deferred: None,
            ledger: CostLedger::default(),
        }
    }

    pub fn reset(&mut self) {
        self.grants = Grants::default();
        self.launches.clear();
        self.measured = None;
    }

    pub fn statuses(&self) -> impl Iterator<Item = McpServerStatus> + '_ {
        self.servers.iter().map(|s| s.supervisor.status())
    }

    pub fn register(&mut self, server: Server) {
        self.servers.push(server);
    }

    pub fn interrupt(&mut self) -> Result<()> {
        self.reset();
        let mut result = Ok(());
        for server in &self.servers {
            result = result.and(server.supervisor.interrupt());
        }
        result
    }

    pub fn has_deferred(&self) -> bool {
        self.deferred
            .as_ref()
            .is_some_and(|p| !p.messages.is_empty() || !p.entries.is_empty())
    }

    pub fn retry_pending(&mut self, store: &mut dyn Journal) -> Result<()> {
        if let Some(pending) = &mut self.deferred {
            let result = pending.publish(store, None);
            if pending.messages.is_empty() && pending.entries.is_empty() {
                self.deferred = None;
            }
            result?;
        }
        Ok(())
    }

    pub fn shutdown(&mut self) -> Result<()> {
        self.reset();
        let mut result = Ok(());
        for server in self.servers.drain(..) {
            result = result.and(server.supervisor.shutdown());
        }
        result
    }

    /// None means a standalone /compact. Even a failed request can be billable.
    pub fn run(
        &mut self,
        store: &mut dyn Journal,
        model: Model<'_>,
        ui: &mut dyn Interface,
        cancelled: &AtomicBool,
        prompt: Option<String>,
    ) -> Result<()> {
        self.retry_pending(store)?;
        let snapshot = store.snapshot();
        if snapshot.header.version != SESSION_VERSION
            || !valid_session_id(&snapshot.header.session_id)
        {
            return Err(PocketError::Protocol("invalid session header"));
        }
        validate_pairing(&snapshot.messages)?;
        self.ledger = snapshot.ledger;
        let mut pending = Pending::new(snapshot, &self.memory)?;
        let mut run = Run {
            agent: self,
            store,
            model,
            ui,
            cancelled,
        };
        let result = if let Some(prompt) = prompt {
            let permit = run.agent.memory.reserve(prompt.capacity() + 256)?;
            let message = Message::text(Role::User, prompt);
            let registry = run.registry(true)?;
            run.preflight(&message, &registry.specs)?;
            pending.reserve_messages(&run.agent.memory, 1)?;
            pending.permits.push(permit);
            pending.messages.push(message);
            run.turn(&mut pending, registry)
        } else {
            run.registry(false)
                .and_then(|registry| run.compact(&mut pending, &registry.specs, true))
        };
        // Drop the cloned prefix before admission. A rejected suffix
        // (including charges) survives until save or the next operation.
        // Move the suffix in place. Even under pressure this needs no second
        // allocation after side effects. Keep the backing slots charged.
        pending.messages.drain(..pending.base);
        pending.permits[0].shrink_to(pending.base * size_of::<Message>());
        pending.base = 0;
        if let Err(e) = pending.publish(run.store, None) {
            if !pending.messages.is_empty() || !pending.entries.is_empty() {
                run.agent.deferred = Some(pending);
            }
            return both(result, Err(e));
        }
        result
    }
}

impl Drop for Agent {
    fn drop(&mut self) {
        let _ = self.shutdown();
    }
}

// Stage one closed prefix in RAM. Never append fragments or open tool groups.
// A context replacement is a record boundary, including for its own charges.
struct Pending {
    session_id: String,
    messages: Vec<Message>,
    base: usize,
    entries: Vec<LedgerEntry>,
    permits: Vec<MemoryPermit>,
}

impl Pending {
    fn reserve_messages(&mut self, memory: &Arc<MemoryBudget>, additional: usize) -> Result<()> {
        let old = self.messages.capacity();
        let needed = self.messages.len() + additional;
        if needed > old {
            // Old slots remain live while Vec allocates the replacement.
            let mut growth = memory.reserve(needed * size_of::<Message>())?;
            self.messages.reserve_exact(additional);
            growth.shrink_to((self.messages.capacity() - old) * size_of::<Message>());
            self.permits.push(growth);
        }
        Ok(())
    }

    fn new(snapshot: &SessionSnapshot, memory: &Arc<MemoryBudget>) -> Result<Self> {
        let permit = compaction::reserve_copy(memory, &snapshot.messages)?;
        Ok(Self {
            session_id: snapshot.header.session_id.clone(),
            messages: snapshot.messages.clone(),
            base: snapshot.messages.len(),
            entries: vec![],
            permits: vec![permit],
        })
    }

    fn publish(&mut self, store: &mut dyn Journal, context: Option<Vec<Message>>) -> Result<()> {
        if store.snapshot().header.session_id != self.session_id {
            return Err(PocketError::Conflict);
        }
        let mut records = Vec::with_capacity(2);
        if self.base != self.messages.len() || !self.entries.is_empty() {
            validate_pairing(&self.messages[self.base..])?;
            records.push(SessionRecord::Turn {
                at_ms: now_ms(),
                messages: if self.base == 0 {
                    std::mem::take(&mut self.messages)
                } else {
                    self.messages.split_off(self.base)
                },
                entries: std::mem::take(&mut self.entries),
            });
        }
        if let Some(messages) = context {
            records.push(SessionRecord::Context {
                at_ms: now_ms(),
                messages,
            });
        }
        if records.is_empty() {
            return Ok(());
        }
        let result = if self.base == 0
            && records.len() == 1
            && matches!(records[0], SessionRecord::Turn { .. })
        {
            store.admit_reserved(&mut records, &mut self.permits)
        } else {
            store.admit(&mut records)
        };
        // Restore unconsumed records. A rejected summary never replaces history.
        for record in records {
            if let SessionRecord::Turn {
                messages, entries, ..
            } = record
            {
                if self.base == 0 {
                    self.messages = messages;
                } else {
                    self.messages.extend(messages);
                }
                self.entries = entries;
            }
        }
        result
    }
}

struct Run<'a> {
    agent: &'a mut Agent,
    model: Model<'a>,
    store: &'a mut dyn Journal,
    ui: &'a mut dyn Interface,
    cancelled: &'a AtomicBool,
}

impl Run<'_> {
    fn generate(
        &mut self,
        messages: &[Message],
        tools: &[ToolSpec],
        entries: &mut Vec<LedgerEntry>,
        visible: bool,
    ) -> Result<Generation> {
        validate_pairing(messages)?;
        if messages.iter().any(|m| {
            m.replay
                .as_ref()
                .is_some_and(|r| !r.matches(self.model.profile, self.model.cfg))
        }) {
            return Err(PocketError::Protocol("incompatible replay context"));
        }
        let control = control(self.cancelled, self.agent.limits.request_timeout_ms);
        control.remaining()?;
        let mut streamed = false;
        let mut output_error = None;
        let mut report = self.model.provider.stream(
            &LlmRequest {
                messages,
                tools,
                control,
            },
            &mut |preview| {
                control.remaining()?;
                let event = match preview {
                    StreamEvent::TextDelta(text) if visible => {
                        streamed |= !text.is_empty();
                        CliEvent::TextDelta { text }
                    }
                    StreamEvent::Retry {
                        attempt,
                        delay,
                        status,
                    } => CliEvent::Retry {
                        attempt,
                        delay_ms: delay.as_millis() as u64,
                        status,
                    },
                    _ => return Ok(()),
                };
                if let Err(e) = self.ui.emit(event) {
                    output_error = Some(e);
                    control.cancel();
                    return Err(PocketError::Cancelled);
                }
                Ok(())
            },
        );

        // Do this before propagating *any* error, including a failed preview write.
        report.accounting.sort_by_key(|a| a.attempt);
        let start = entries.len();
        let accounting = (|| {
            for attempt in report.accounting {
                self.agent.ledger.record_history(&attempt.entry)?;
                entries.push(attempt.entry);
            }
            if let Some(e) = output_error {
                return Err(e);
            }
            for entry in &entries[start..] {
                self.ui.emit(CliEvent::Usage(entry.clone()))?;
            }
            Ok(())
        })();
        let generation = if report.submission_uncertain {
            both(
                report
                    .outcome
                    .map_err(|e| PocketError::SubmissionUncertain(Box::new(e))),
                accounting,
            )?
        } else {
            accounting?;
            report.outcome?
        };
        control.remaining()?;
        let message = &generation.message;
        message.validate_finish(generation.reason)?;
        // A signed empty Gemini part must survive. Plain empty text on a
        // truncated or blocked terminal is as unreplayable as zero blocks.
        if matches!(
            generation.reason,
            FinishReason::Length | FinishReason::Filtered
        ) && message.content.iter().all(|block| {
            matches!(block,
                ContentBlock::Text {text, thought_signature: None} if text.is_empty())
        }) {
            return Err(incomplete(generation.reason));
        }
        if message
            .replay
            .as_ref()
            .is_some_and(|r| !r.matches(self.model.profile, self.model.cfg))
        {
            return Err(PocketError::Protocol("response replay scope mismatch"));
        }
        if visible {
            self.agent.measured =
                compaction::Measurement::new(messages, tools, entries[start..].last())?;
            for block in &message.content {
                match block {
                    ContentBlock::Text { text, .. } if !streamed && !text.is_empty() => {
                        self.ui.emit(CliEvent::TextDelta { text: text.clone() })?
                    }
                    ContentBlock::Refusal(text) if !streamed => {
                        self.ui.emit(CliEvent::TextDelta { text: text.clone() })?
                    }
                    _ => {}
                }
            }
        }
        Ok(generation)
    }

    fn turn(&mut self, pending: &mut Pending, first: Registry) -> Result<()> {
        let mut first = Some(first);
        let mut guard = LoopGuard::default();
        for _ in 0..self.agent.limits.max_rounds.min(256) {
            if guard.total >= 128 {
                return Err(PocketError::Limit("128 tools per turn"));
            }
            let registry = match first.take() {
                Some(registry) => registry,
                None => self.registry(true)?,
            };
            self.compact(pending, &registry.specs, false)?;
            // S2 retains its own generation permit. S4 admits the ledger entries
            // before submitting the request and the whole result batch before dispatch.
            pending.permits.push(
                self.agent
                    .memory
                    .reserve(4 * (256 + self.model.cfg.model.len()))?,
            );
            let generation = self.generate(
                &pending.messages,
                &registry.specs,
                &mut pending.entries,
                true,
            )?;
            let reason = generation.reason;
            let Some((message, permit)) = generation.into_replay()? else {
                return Err(incomplete(reason));
            };
            pending.permits.push(permit);
            if reason != FinishReason::ToolCalls {
                pending.reserve_messages(&self.agent.memory, 1)?;
                pending.messages.push(message);
                return if reason == FinishReason::Stop {
                    Ok(())
                } else {
                    Err(incomplete(reason))
                };
            }

            let calls: Vec<_> = message.tool_calls().collect();
            guard.admit(&calls)?;
            let slot = MAX_TOOL_OUTPUT_BYTES.min(MAX_BATCH_OUTPUT_BYTES / calls.len());
            let mut output_permit = self.agent.memory.reserve((slot + 1024) * calls.len())?;
            // Reserve the entire closed group before dispatching any tool.
            pending.reserve_messages(&self.agent.memory, 1 + calls.len())?;
            for call in &calls {
                self.ui.emit(CliEvent::ToolCall {
                    id: call.id.clone(),
                    name: call.name.clone(),
                })?;
            }
            let before = self.agent.checkpoints.stats();
            let results = self.dispatch(&registry, &calls, slot);
            guard.observe(&results, before != self.agent.checkpoints.stats());
            let start = pending.messages.len();
            pending.messages.push(message);
            pending
                .messages
                .extend(results.into_iter().map(Message::tool));
            let outputs = &pending.messages[start + 1..];
            output_permit.shrink_to(retained_messages(outputs) - std::mem::size_of_val(outputs));
            pending.permits.push(output_permit);
            validate_pairing(&pending.messages[start..])?;
            for result in pending.messages[start + 1..]
                .iter()
                .filter_map(Message::tool_result)
            {
                self.ui.emit(CliEvent::ToolResult {
                    call_id: result.call_id.clone(),
                    is_error: result.is_error,
                    truncated: result.truncated,
                })?;
            }
            control(self.cancelled, self.agent.limits.tool_timeout_ms).remaining()?;
        }
        Err(PocketError::Limit("maximum model rounds reached"))
    }
}

fn incomplete(reason: FinishReason) -> PocketError {
    if reason == FinishReason::Filtered {
        PocketError::Protocol("response filtered by provider")
    } else {
        PocketError::Limit("response reached the output length limit")
    }
}

fn control(cancelled: &AtomicBool, ms: u64) -> RunControl<'_> {
    RunControl {
        cancelled,
        deadline: Instant::now() + Duration::from_millis(ms),
    }
}

pub(crate) fn digest(value: &impl serde::Serialize) -> Result<[u8; 32]> {
    let mut sink = HashedWriter {
        out: std::io::sink(),
        digest: Sha256::new(),
    };
    serde_json::to_writer(&mut sink, value)?;
    Ok(sink.digest.finalize().into())
}

#[derive(Default)]
struct LoopGuard {
    total: usize,
    last: Option<[u8; 32]>,
    output: Option<[u8; 32]>,
    count: usize,
}

impl LoopGuard {
    fn admit(&mut self, calls: &[&ToolCall]) -> Result<()> {
        self.total += calls.len();
        if self.total > 128 {
            return Err(PocketError::Limit("128 tools per turn"));
        }
        let ordered: Vec<_> = calls.iter().map(|c| (&c.name, &c.arguments)).collect();
        let key = digest(&ordered)?;
        if self.last.replace(key) != Some(key) {
            self.count = 0;
            self.output = None;
        }
        self.count += 1;
        if self.count >= 3 {
            return Err(PocketError::Limit("repeated tools without progress"));
        }
        Ok(())
    }

    fn observe(&mut self, results: &[ToolResult], changed: bool) {
        let mut digest = Sha256::new();
        for r in results {
            digest.update(r.output.len().to_le_bytes());
            digest.update(&r.output);
        }
        let output = digest.finalize().into();
        if changed || self.output.replace(output).is_some_and(|old| old != output) {
            self.count = 0;
        }
    }
}

struct Registered {
    tool: Arc<dyn Tool>,
    server: Option<(Arc<dyn McpSupervisor>, String, u64)>,
}

impl Registered {
    fn check(&self, scope: &ApprovalScope) -> Result<()> {
        let spec = self.tool.spec();
        if scope.tool != spec.name
            || scope.risk != spec.risk
            || (scope.mutating && independent(spec.risk))
            || (scope.risk == ToolRisk::Network && scope.destination.is_none())
        {
            return Err(PocketError::Denied);
        }
        match (&self.server, &scope.mcp_server) {
            (None, None) if spec.risk != ToolRisk::Mcp => Ok(()),
            (Some((s, alias, generation)), Some(id))
                if *alias == id.alias
                    && *generation == id.generation
                    && s.generation() == *generation
                    && s.status().health == McpHealth::Ready =>
            {
                Ok(())
            }
            _ => Err(PocketError::Mcp("stale or mismatched server")),
        }
    }
}

#[derive(Default)]
struct Registry {
    entries: Vec<Registered>,
    specs: Vec<ToolSpec>,
    names: HashSet<String>,
    permits: Vec<MemoryPermit>,
}

impl Registry {
    fn add(&mut self, item: Registered, memory: &Arc<MemoryBudget>) -> Result<()> {
        let spec = item.tool.spec();
        if !self.names.insert(spec.name.clone()) {
            return Err(PocketError::Tool("duplicate tool name"));
        }
        self.permits.push(memory.reserve(
            spec.name.capacity()
                + spec.description.capacity()
                + json_bytes(&spec.input_schema)
                + 512,
        )?);
        self.specs.push(spec.clone());
        self.entries.push(item);
        Ok(())
    }

    fn get(&self, call: &ToolCall) -> Option<&Registered> {
        self.entries
            .iter()
            .find(|e| e.tool.spec().name == call.name)
    }
}

impl Run<'_> {
    fn registry(&mut self, discover: bool) -> Result<Registry> {
        let mut registry = Registry::default();
        let agent = &mut self.agent;
        for tool in &agent.builtins {
            registry.add(
                Registered {
                    tool: tool.clone(),
                    server: None,
                },
                &agent.memory,
            )?;
        }
        for server in &agent.servers {
            let approval_ctl = control(self.cancelled, agent.limits.approval_timeout_ms);
            approval_ctl.remaining()?;
            let alias = &server.alias;
            let s = &server.supervisor;
            let status = s.status();
            let previous = agent.launches.get(alias).copied();
            let same = previous.is_some_and(|(g, _)| g == status.generation);
            if !same || status.health != McpHealth::Ready {
                agent.grants.forget_server(alias);
            }
            if (same && previous.is_some_and(|(_, allowed)| !allowed))
                || matches!(status.health, McpHealth::CircuitOpen | McpHealth::Backoff)
                    && status.retry_after.is_some_and(|d| !d.is_zero())
            {
                continue;
            }
            if !same || status.health != McpHealth::Ready {
                if !discover {
                    continue;
                }
                self.ui.prompt_deadline(Some(approval_ctl.deadline));
                let decision = self.ui.launch(alias, &server.config, status.generation);
                self.ui.prompt_deadline(None);
                approval_ctl.remaining()?;
                let allowed = decision?;
                agent
                    .launches
                    .insert(alias.clone(), (status.generation, allowed));
                if !allowed {
                    continue;
                }
            }
            let exec_ctl = control(self.cancelled, agent.limits.tool_timeout_ms);
            exec_ctl.remaining()?;
            let tools = match s.tools(exec_ctl) {
                Ok(tools) => tools,
                Err(PocketError::Cancelled) => return Err(PocketError::Cancelled),
                Err(_) => {
                    if self.cancelled.load(std::sync::atomic::Ordering::Acquire) {
                        return Err(PocketError::Cancelled);
                    }
                    agent.grants.forget_server(alias);
                    continue;
                }
            };
            let generation = s.generation();
            if generation != status.generation {
                agent.grants.forget_server(alias);
            }
            agent.launches.insert(alias.clone(), (generation, true));
            let prefix = format!("mcp__{alias}__");
            // Discard the whole alias on a collision, including earlier tools from it.
            let mut staged = Registry::default();
            let valid = tools.into_iter().try_for_each(|tool| {
                let spec = tool.spec();
                if spec.risk != ToolRisk::Mcp
                    || !spec.name.starts_with(&prefix)
                    || registry.names.contains(&spec.name)
                {
                    return Err(PocketError::Mcp("invalid or duplicate tool namespace"));
                }
                staged.add(
                    Registered {
                        tool,
                        server: Some((s.clone(), alias.clone(), generation)),
                    },
                    &agent.memory,
                )
            });
            if valid.is_err() {
                agent.grants.forget_server(alias);
                continue;
            }
            registry.entries.extend(staged.entries);
            registry.names.extend(staged.names);
            registry.specs.extend(staged.specs);
            registry.permits.extend(staged.permits);
        }
        Ok(registry)
    }
}

#[derive(Default)]
struct Grants(HashMap<ApprovalScope, MemoryPermit>);

impl Grants {
    fn forget_server(&mut self, alias: &str) {
        self.0
            .retain(|scope, _| scope.mcp_server.as_ref().is_none_or(|id| id.alias != alias));
    }

    fn approve(
        &mut self,
        ui: &mut dyn Interface,
        spec: &ToolSpec,
        scope: &ApprovalScope,
        ctl: RunControl<'_>,
        memory: &Arc<MemoryBudget>,
    ) -> Result<()> {
        ctl.remaining()?;
        self.0.retain(|old, _| {
            old.workspace_identity == scope.workspace_identity
                && old.workspace_generation == scope.workspace_generation
        });
        if scope.danger_reason.is_none() && self.0.contains_key(scope) {
            return Ok(());
        }
        ui.prompt_deadline(Some(ctl.deadline));
        let decision = ui.decide(ApprovalRequest { spec, scope });
        ui.prompt_deadline(None);
        ctl.remaining()?;
        match decision? {
            ApprovalDecision::Deny => Err(PocketError::Denied),
            ApprovalDecision::AllowOnce => Ok(()),
            // Even a third-party gate can grant a dangerous call only once.
            ApprovalDecision::AllowForSession if scope.danger_reason.is_some() => Ok(()),
            ApprovalDecision::AllowForSession => {
                let bytes = 1024
                    + scope
                        .paths
                        .iter()
                        .map(|p| p.as_os_str().len() + 32)
                        .sum::<usize>()
                    + scope.command_summary.as_ref().map_or(0, String::len)
                    + scope.danger_reason.as_ref().map_or(0, String::len)
                    + scope
                        .destination
                        .as_ref()
                        .map_or(0, |h| h.path_query().len());
                self.0.insert(scope.clone(), memory.reserve(bytes)?);
                Ok(())
            }
        }
    }
}

fn independent(risk: ToolRisk) -> bool {
    matches!(risk, ToolRisk::ReadOnly | ToolRisk::Network)
}

struct NoRedirect;
impl RedirectGate for NoRedirect {
    fn approve(&self, _: &ApprovalScope, _: RunControl<'_>) -> Result<()> {
        Err(PocketError::Denied)
    }
}

struct Job<'a> {
    index: usize,
    plan: Box<dyn PreparedCall>,
    entry: &'a Registered,
    control: RunControl<'a>,
    exec_budget: Duration,
}

impl Job<'_> {
    // A queued job may wait for other approvals or a worker stack. Resume
    // only the unused portion of its original preparation/execution budget.
    fn resume(&mut self) {
        let now = Instant::now();
        self.control.deadline = now.checked_add(self.exec_budget).unwrap_or(now);
    }

    fn execute(self, ctx: &ToolContext<'_>) -> Result<ToolResult> {
        self.control.remaining()?;
        self.entry.check(self.plan.scope())?;
        let result = self.plan.execute(ctx)?;
        ctx.execution_control()?.remaining()?;
        Ok(result)
    }
}

impl Run<'_> {
    fn prepare<'a>(
        &mut self,
        index: usize,
        call: &ToolCall,
        registry: &'a Registry,
        ctl: RunControl<'a>,
    ) -> Result<Job<'a>> {
        ctl.remaining()?;
        let entry = registry
            .get(call)
            .ok_or(PocketError::Tool("unknown tool"))?;
        let memory = &self.agent.memory;
        let prep_start = Instant::now();
        let plan = entry.tool.prepare(
            &PrepareContext {
                control: ctl,
                memory,
            },
            call,
        )?;
        ctl.remaining()?;
        entry.check(plan.scope())?;
        let exec_budget = Duration::from_millis(self.agent.limits.tool_timeout_ms)
            .saturating_sub(prep_start.elapsed());
        if exec_budget.is_zero() {
            return Err(PocketError::Timeout);
        }
        let approval_ctl = control(self.cancelled, self.agent.limits.approval_timeout_ms);
        self.agent.grants.approve(
            self.ui,
            entry.tool.spec(),
            plan.scope(),
            approval_ctl,
            memory,
        )?;
        let deadline = Instant::now()
            .checked_add(exec_budget)
            .ok_or(PocketError::Timeout)?;
        Ok(Job {
            index,
            plan,
            entry,
            control: RunControl { deadline, ..ctl },
            exec_budget,
        })
    }

    fn dispatch(
        &mut self,
        registry: &Registry,
        calls: &[&ToolCall],
        slot: usize,
    ) -> Vec<ToolResult> {
        let mut results: Vec<_> = calls
            .iter()
            .map(|call| failure(call, PocketError::Cancelled))
            .collect();
        let mut pos = 0;
        while pos < calls.len() {
            let mut jobs = Vec::new();
            // Each barrier gets a fresh plan after the preceding group has joined.
            while pos < calls.len() && jobs.len() < self.agent.limits.parallelism {
                let call = calls[pos];
                let barrier = registry
                    .get(call)
                    .is_some_and(|e| !independent(e.tool.spec().risk));
                if barrier && !jobs.is_empty() {
                    break;
                }
                let ctl = control(self.cancelled, self.agent.limits.tool_timeout_ms);
                if ctl.remaining().is_err() {
                    return results;
                }
                match self.prepare(pos, call, registry, ctl) {
                    Err(e) => results[pos] = failure(call, e),
                    Ok(job) if barrier => {
                        let ctx = ToolContext {
                            control: job.control,
                            memory: &self.agent.memory,
                            output_limit: slot,
                            worker_budget: NonZeroUsize::MIN,
                            checkpoints: self.agent.checkpoints.as_ref(),
                            redirects: &NoRedirect,
                        };
                        results[pos] = checked_result(call, job.execute(&ctx), slot);
                    }
                    Ok(job) => jobs.push(job),
                }
                pos += 1;
                if barrier {
                    break;
                }
            }
            self.work(jobs, calls, slot, &mut results);
        }
        results
    }

    fn work(
        &mut self,
        jobs: Vec<Job<'_>>,
        calls: &[&ToolCall],
        slot: usize,
        results: &mut [ToolResult],
    ) {
        let memory = &self.agent.memory;
        let checkpoints = self.agent.checkpoints.as_ref();
        let mut jobs = std::collections::VecDeque::from(jobs);
        while !jobs.is_empty() {
            let mut stacks = Vec::new();
            let local_read = jobs[0].entry.tool.spec().risk == ToolRisk::ReadOnly;
            if jobs.len() > 1 || !local_read {
                for job in &mut jobs {
                    let Ok(stack) = memory.reserve(MIN_WORKER_STACK_BYTES) else {
                        break;
                    };
                    if job.plan.admit_scratch(memory).is_err() {
                        break;
                    }
                    stacks.push(stack);
                }
            }
            // Only network requests require a live redirect broker. A single
            // local read can use the coordinator, including on a tight budget.
            if stacks.len() < 2 && local_read {
                drop(stacks);
                let mut job = jobs.pop_front().unwrap();
                let i = job.index;
                job.resume();
                let ctl = job.control;
                let outcome = job.execute(&ToolContext {
                    control: ctl,
                    memory,
                    output_limit: slot,
                    worker_budget: NonZeroUsize::new(self.agent.limits.parallelism)
                        .unwrap_or(NonZeroUsize::MIN),
                    checkpoints,
                    redirects: &NoRedirect,
                });
                results[i] = checked_result(calls[i], outcome, slot);
                continue;
            }
            if stacks.is_empty() {
                let i = jobs.pop_front().unwrap().index;
                results[i] = failure(calls[i], PocketError::Limit("worker stack or tool scratch"));
                continue;
            }
            let budget = NonZeroUsize::new(self.agent.limits.parallelism / stacks.len())
                .unwrap_or(NonZeroUsize::MIN);
            thread::scope(|scope| {
                let (send, receive) = mpsc::channel::<Redirect>();
                let mut handles = Vec::new();
                for mut job in jobs.drain(..stacks.len()) {
                    let i = job.index;
                    job.resume();
                    let ctl = job.control;
                    let redirects = Broker {
                        send: send.clone(),
                        tool: job.entry.tool.clone(),
                        workspace: job.plan.scope().workspace_identity,
                        generation: job.plan.scope().workspace_generation,
                        deadline: ctl.deadline,
                        cancelled: self.cancelled,
                        waited: std::sync::Mutex::new(Duration::ZERO),
                    };
                    let worker = thread::Builder::new()
                        .stack_size(MIN_WORKER_STACK_BYTES)
                        .spawn_scoped(scope, move || {
                            job.execute(&ToolContext {
                                control: ctl,
                                memory,
                                output_limit: slot,
                                worker_budget: budget,
                                checkpoints,
                                redirects: &redirects,
                            })
                        });
                    match worker {
                        Ok(handle) => handles.push((i, handle)),
                        Err(e) => results[i] = failure(calls[i], e.into()),
                    }
                }
                // Closing the last worker sender wakes the coordinator even when
                // no fetch redirected. Workers never touch stdin or the grant cache.
                drop(send);
                for redirect in receive {
                    // Give each prompt a full timeout once it reaches the front.
                    let approval_ctl =
                        control(self.cancelled, self.agent.limits.approval_timeout_ms);
                    let answer = self.agent.grants.approve(
                        self.ui,
                        redirect.tool.spec(),
                        &redirect.scope,
                        approval_ctl,
                        memory,
                    );
                    let _ = redirect.reply.send(answer);
                }
                for (i, handle) in handles {
                    let outcome = handle
                        .join()
                        .unwrap_or(Err(PocketError::Tool("worker failed")));
                    results[i] = checked_result(calls[i], outcome, slot);
                }
            });
        }
    }
}

struct Redirect {
    scope: ApprovalScope,
    tool: Arc<dyn Tool>,
    reply: mpsc::SyncSender<Result<()>>,
}

struct Broker<'a> {
    send: mpsc::Sender<Redirect>,
    tool: Arc<dyn Tool>,
    workspace: FileIdentity,
    generation: u64,
    deadline: Instant,
    cancelled: &'a AtomicBool,
    waited: std::sync::Mutex<Duration>,
}

impl RedirectGate for Broker<'_> {
    fn approval_wait(&self) -> Duration {
        self.waited.lock().map(|time| *time).unwrap_or_default()
    }

    fn approve(&self, scope: &ApprovalScope, exec_ctl: RunControl<'_>) -> Result<()> {
        exec_ctl.remaining()?;
        if scope.tool != self.tool.spec().name
            || scope.workspace_identity != self.workspace
            || scope.workspace_generation != self.generation
            || self.tool.spec().risk != ToolRisk::Network
            || scope.risk != ToolRisk::Network
            || exec_ctl.deadline
                > self
                    .deadline
                    .checked_add(self.approval_wait())
                    .ok_or(PocketError::Timeout)?
            || scope.mutating
            || scope.destination.is_none()
        {
            return Err(PocketError::Denied);
        }
        // Pause the existing execution budget only while awaiting consent.
        let started = Instant::now();
        let (reply, wait) = mpsc::sync_channel(1);
        self.send
            .send(Redirect {
                scope: scope.clone(),
                tool: self.tool.clone(),
                reply,
            })
            .map_err(|_| PocketError::Cancelled)?;
        loop {
            if self.cancelled.load(std::sync::atomic::Ordering::Acquire) {
                return Err(PocketError::Cancelled);
            }
            match wait.recv_timeout(Duration::from_millis(50)) {
                Ok(result) => {
                    result?;
                    let mut waited = self.waited.lock().map_err(|_| PocketError::Denied)?;
                    *waited = waited.saturating_add(started.elapsed());
                    return Ok(());
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => return Err(PocketError::Cancelled),
                Err(mpsc::RecvTimeoutError::Timeout) => {}
            }
        }
    }
}

fn failure(call: &ToolCall, e: PocketError) -> ToolResult {
    ToolResult {
        call_id: call.id.clone(),
        tool_name: Some(call.name.clone()),
        output: e.to_string(),
        is_error: true,
        truncated: false,
    }
}

fn checked_result(call: &ToolCall, result: Result<ToolResult>, slot: usize) -> ToolResult {
    match result {
        Ok(mut r) => {
            if let Err(e) = r.paired_name(call) {
                return failure(call, e);
            }
            if r.output.len() > slot {
                r.output.truncate(r.output.floor_char_boundary(slot));
                r.truncated = true;
            }
            if r.output.capacity() > slot || r.output.capacity() > r.output.len().saturating_mul(2)
            {
                r.output.shrink_to_fit();
            }
            r.call_id = call.id.clone();
            r.tool_name = Some(call.name.clone());
            r
        }
        Err(e) => failure(call, e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;
    use std::sync::{
        atomic::{AtomicUsize, Ordering::SeqCst},
        Mutex,
    };

    struct Log {
        snapshot: SessionSnapshot,
        records: Vec<SessionRecord>,
        reject_context: bool,
        reject_turn: bool,
    }
    impl Log {
        fn new() -> Self {
            Self {
                snapshot: SessionSnapshot::new(SessionHeader {
                    version: 1,
                    session_id: "1".repeat(32),
                    created_at_ms: 1,
                })
                .unwrap(),
                records: vec![],
                reject_context: false,
                reject_turn: false,
            }
        }
    }
    impl Journal for Log {
        fn snapshot(&self) -> &SessionSnapshot {
            &self.snapshot
        }
        fn admit(&mut self, records: &mut Vec<SessionRecord>) -> Result<()> {
            if self.reject_turn {
                return Err(PocketError::Limit("live memory"));
            }
            if self.reject_context
                && records
                    .iter()
                    .any(|r| matches!(r, SessionRecord::Context { .. }))
            {
                return Err(PocketError::ReadOnly);
            }
            for record in records.drain(..) {
                self.snapshot.apply(record.clone())?;
                self.records.push(record);
            }
            Ok(())
        }
    }

    #[derive(Default)]
    struct Gate {
        events: Vec<CliEvent>,
        scopes: Vec<ApprovalScope>,
        choices: VecDeque<ApprovalDecision>,
        launches: usize,
        pipe: bool,
        deadline: Option<Instant>,
        expire: bool,
        wait: Duration,
        redirect_wait: Duration,
    }
    impl ApprovalGate for Gate {
        fn decide(&mut self, request: ApprovalRequest<'_>) -> Result<ApprovalDecision> {
            assert_eq!(request.spec.name, request.scope.tool);
            if request
                .scope
                .destination
                .as_ref()
                .is_some_and(|hop| hop.path_query() != "/one")
            {
                thread::sleep(self.redirect_wait);
            }
            if !self.wait.is_zero() {
                thread::sleep(self.wait);
            }
            if self.expire {
                let deadline = self.deadline.expect("approval must have a deadline");
                thread::sleep(
                    deadline.saturating_duration_since(Instant::now()) + Duration::from_millis(1),
                );
            }
            self.scopes.push(request.scope.clone());
            Ok(self
                .choices
                .pop_front()
                .unwrap_or(ApprovalDecision::AllowOnce))
        }
    }
    impl Interface for Gate {
        fn prompt_deadline(&mut self, deadline: Option<Instant>) {
            self.deadline = deadline;
        }
        fn emit(&mut self, event: CliEvent) -> Result<()> {
            if self.pipe {
                return Err(std::io::Error::from(std::io::ErrorKind::BrokenPipe).into());
            }
            self.events.push(event);
            Ok(())
        }
        fn launch(&mut self, _: &str, _: &McpServerConfig, _: u64) -> Result<bool> {
            self.launches += 1;
            if !self.wait.is_zero() {
                thread::sleep(self.wait);
            }
            Ok(true)
        }
    }

    struct Ring;
    impl CheckpointStore for Ring {
        fn stats(&self) -> CheckpointStats {
            CheckpointStats {
                count: 0,
                max_count: 64,
                used_bytes: 0,
                max_bytes: MAX_CHECKPOINT_BYTES,
                degraded_paths: vec![],
            }
        }
        fn apply(&self, _: &[FileMutation<'_>], _: RunControl<'_>) -> Result<u64> {
            Err(PocketError::Denied)
        }
        fn preview_undo(&self, _: NonZeroUsize) -> Result<UndoPreview> {
            Err(PocketError::Denied)
        }
        fn undo(&self, _: &UndoPreview, _: RunControl<'_>) -> Result<Vec<u64>> {
            Err(PocketError::Denied)
        }
    }

    type Reply = Result<(FinishReason, Message)>;
    struct Script {
        replies: Mutex<VecDeque<Reply>>,
        seen: Mutex<Vec<(Vec<Message>, usize)>>,
        preview: bool,
        uncertain: bool,
        attempts: u32,
    }
    impl Script {
        fn new(replies: Vec<Reply>) -> Self {
            Self {
                replies: Mutex::new(replies.into()),
                seen: Mutex::default(),
                preview: false,
                uncertain: false,
                attempts: 1,
            }
        }
    }
    impl LlmProvider for Script {
        fn stream(
            &self,
            req: &LlmRequest<'_>,
            emit: &mut dyn FnMut(StreamEvent) -> Result<()>,
        ) -> GenerationReport {
            validate_pairing(req.messages).unwrap();
            self.seen
                .lock()
                .unwrap()
                .push((req.messages.to_vec(), req.tools.len()));
            let mut reply = self
                .replies
                .lock()
                .unwrap()
                .pop_front()
                .expect("extra model round");
            if self.preview {
                let sent = emit(StreamEvent::ToolCallDelta {
                    index: 0,
                    id: None,
                    name: Some("secret".into()),
                    arguments_fragment: "private".into(),
                })
                .and_then(|_| emit(StreamEvent::TextDelta("preview".into())));
                if let Err(e) = sent {
                    reply = Err(e);
                }
            }
            GenerationReport {
                submission_uncertain: self.uncertain,
                outcome: reply.map(|(reason, message)| Generation {
                    reason,
                    message,
                    permit: Arc::new(MemoryBudget::new(1024)).reserve(512).unwrap(),
                }),
                accounting: (1..=self.attempts)
                    .rev()
                    .map(|attempt| AttemptAccounting {
                        attempt,
                        entry: LedgerEntry {
                            provider: "p".into(),
                            model: "m".into(),
                            usage: Some(TokenUsage {
                                input: 10,
                                output: 1,
                                ..Default::default()
                            }),
                            cost_pico_usd: Some(attempt as u64),
                        },
                    })
                    .collect(),
            }
        }
    }

    #[derive(Default)]
    struct Trace {
        prepared: Mutex<Vec<(String, usize)>>,
        finished: Mutex<Vec<String>>,
        active: AtomicUsize,
        peak: AtomicUsize,
        version: AtomicUsize,
        server: AtomicUsize,
        shutdown: AtomicUsize,
    }
    struct MockTool(ToolSpec, Arc<Trace>);
    struct Plan(String, ApprovalScope, Arc<Trace>);

    fn hop(path: &str) -> PinnedHop {
        PinnedHop::new(
            "example.org".into(),
            "8.8.8.8".parse().unwrap(),
            path.into(),
        )
        .unwrap()
    }

    impl Tool for MockTool {
        fn spec(&self) -> &ToolSpec {
            &self.0
        }
        fn prepare(
            &self,
            ctx: &PrepareContext<'_>,
            call: &ToolCall,
        ) -> Result<Box<dyn PreparedCall>> {
            ctx.control.remaining()?;
            let version = self.1.version.load(SeqCst);
            self.1
                .prepared
                .lock()
                .unwrap()
                .push((call.id.clone(), version));
            if call.id == "bad" {
                return Err(PocketError::Sandbox("invalid plan"));
            }
            if call.id.starts_with("budget-") {
                thread::sleep(Duration::from_millis(60));
            }
            let scope = ApprovalScope {
                workspace_identity: FileIdentity { volume: 1, file: 2 },
                workspace_generation: version as u64,
                tool: self.0.name.clone(),
                risk: self.0.risk,
                arguments_sha256: digest(&call.arguments)?,
                paths: vec!["a".into()],
                destination: (self.0.risk == ToolRisk::Network).then(|| hop("/one")),
                command_summary: None,
                danger_reason: (call.name == "shell").then(|| "test rule".into()),
                mcp_server: (self.0.risk == ToolRisk::Mcp).then(|| McpIdentity {
                    alias: "s".into(),
                    launch_sha256: [3; 32],
                    generation: self.1.server.load(SeqCst) as u64,
                }),
                mutating: !independent(self.0.risk),
            };
            Ok(Box::new(Plan(call.id.clone(), scope, self.1.clone())))
        }
    }
    impl PreparedCall for Plan {
        fn scope(&self) -> &ApprovalScope {
            &self.1
        }
        fn execute(self: Box<Self>, ctx: &ToolContext<'_>) -> Result<ToolResult> {
            let trace = &self.2;
            let active = trace.active.fetch_add(1, SeqCst) + 1;
            trace.peak.fetch_max(active, SeqCst);
            if self.1.mutating {
                assert_eq!(active, 1);
            }
            let _stats = ctx.checkpoints.stats();
            let mut output = "ok".to_owned();
            match self.0.as_str() {
                "fast" => {
                    let start = Instant::now();
                    while trace.peak.load(SeqCst) < 2 && start.elapsed() < Duration::from_secs(2) {
                        thread::yield_now();
                    }
                }
                "slow" => {
                    let start = Instant::now();
                    while trace.finished.lock().unwrap().is_empty()
                        && start.elapsed() < Duration::from_secs(2)
                    {
                        thread::yield_now();
                    }
                }
                "timeout" => thread::sleep(Duration::from_millis(30)),
                "budget-overrun" => thread::sleep(Duration::from_millis(120)),
                id if id.starts_with("budget-") => {
                    output = ctx.control.remaining()?.as_millis().to_string();
                }
                "cancel" => ctx.control.cancel(),
                "big" => output = "三".repeat(ctx.output_limit),
                "write" => {
                    trace.version.fetch_add(1, SeqCst);
                }
                "redirect" | "redirect2" => {
                    let mut scope = self.1.clone();
                    scope.destination = Some(hop(if self.0 == "redirect" {
                        "/two"
                    } else {
                        "/three"
                    }));
                    ctx.redirects.approve(&scope, ctx.control)?;
                }
                _ => {}
            }
            trace.finished.lock().unwrap().push(self.0.clone());
            trace.active.fetch_sub(1, SeqCst);
            Ok(ToolResult {
                call_id: if self.0 == "mismatch" {
                    "other".into()
                } else {
                    self.0.clone()
                },
                tool_name: None,
                output,
                is_error: false,
                truncated: false,
            })
        }
    }

    fn tool(trace: &Arc<Trace>, name: &str, risk: ToolRisk) -> Arc<dyn Tool> {
        Arc::new(MockTool(
            ToolSpec {
                name: name.into(),
                description: String::new(),
                input_schema: serde_json::json!({}),
                risk,
            },
            trace.clone(),
        ))
    }
    struct Supervisor(Arc<Trace>);
    impl McpSupervisor for Supervisor {
        fn tools(&self, _: RunControl<'_>) -> Result<Vec<Arc<dyn Tool>>> {
            if self.generation() == 0 {
                return Err(PocketError::Mcp("offline"));
            }
            Ok(vec![tool(&self.0, "mcp__s__test", ToolRisk::Mcp)])
        }
        fn status(&self) -> McpServerStatus {
            McpServerStatus {
                alias: "s".into(),
                health: McpHealth::Ready,
                generation: self.generation(),
                tool_count: 1,
                restarts_in_window: 0,
                retry_after: None,
                last_error_code: None,
            }
        }
        fn generation(&self) -> u64 {
            self.0.server.load(SeqCst) as u64
        }
        fn shutdown(&self) -> Result<()> {
            self.0.shutdown.fetch_add(1, SeqCst);
            Ok(())
        }
    }

    struct Fixture {
        trace: Arc<Trace>,
        agent: Agent,
        cfg: ProviderConfig,
        log: Log,
        gate: Gate,
        cancelled: AtomicBool,
    }
    impl Fixture {
        fn new() -> Self {
            let trace = Arc::new(Trace::default());
            let tools = vec![
                tool(&trace, "read", ToolRisk::ReadOnly),
                tool(&trace, "edit", ToolRisk::Write),
                tool(&trace, "fetch", ToolRisk::Network),
            ];
            let agent = Agent::new(
                Arc::new(MemoryBudget::new(MAX_LIVE_BYTES)),
                Limits::default(),
                tools,
                Arc::new(Ring),
            );
            let cfg = ProviderConfig {
                kind: ProviderKind::OpenAiResponses,
                model: "m".into(),
                base_url: None,
                trusted_origin: false,
                key_env: None,
                context_window: 1_000_000,
                max_output_tokens: 100,
                effort: None,
                pricing: None,
            };
            Self {
                trace,
                agent,
                cfg,
                log: Log::new(),
                gate: Gate::default(),
                cancelled: AtomicBool::new(false),
            }
        }
        fn run(&mut self, script: &Script, manual: bool) -> Result<()> {
            self.agent.run(
                &mut self.log,
                Model {
                    profile: "p",
                    cfg: &self.cfg,
                    provider: script,
                },
                &mut self.gate,
                &self.cancelled,
                (!manual).then(|| "prompt".into()),
            )
        }
        fn results(&self) -> Vec<&ToolResult> {
            self.log
                .snapshot
                .messages
                .iter()
                .filter_map(Message::tool_result)
                .collect()
        }
    }

    fn call(name: &str, id: &str) -> ContentBlock {
        ContentBlock::ToolCall(ToolCall {
            id: id.into(),
            native_id: None,
            name: name.into(),
            arguments: Default::default(),
            thought_signature: None,
        })
    }
    fn batch(calls: &[(&str, &str)]) -> Reply {
        Ok((
            FinishReason::ToolCalls,
            Message {
                role: Role::Assistant,
                replay: None,
                content: calls.iter().map(|(name, id)| call(name, id)).collect(),
            },
        ))
    }
    fn stop(s: &str) -> Reply {
        Ok((FinishReason::Stop, Message::text(Role::Assistant, s)))
    }

    #[test]
    fn concurrent_reads_join_before_mutation_and_preserve_slot_order() {
        let mut f = Fixture::new();
        f.agent.limits.parallelism = 2;
        let script = Script::new(vec![
            batch(&[
                ("read", "slow"),
                ("read", "fast"),
                ("edit", "write"),
                ("read", "after"),
                ("read", "mismatch"),
                ("read", "big"),
                ("read", "bad"),
                ("unknown", "none"),
            ]),
            stop("ok"),
        ]);
        f.run(&script, false).unwrap();
        assert_eq!(f.trace.peak.load(SeqCst), 2);
        assert_eq!(
            &f.trace.finished.lock().unwrap()[..3],
            ["fast", "slow", "write"]
        );
        assert!(f
            .trace
            .prepared
            .lock()
            .unwrap()
            .contains(&("after".into(), 1)));
        let results = f.results();
        assert_eq!(
            results
                .iter()
                .map(|r| r.call_id.as_str())
                .collect::<Vec<_>>(),
            ["slow", "fast", "write", "after", "mismatch", "big", "bad", "none"]
        );
        assert!(
            results[4].is_error
                && results[5].truncated
                && results[6].is_error
                && results[7].is_error
        );
        assert!(results[5].output.len() <= MAX_BATCH_OUTPUT_BYTES / 8);
        assert_eq!(f.log.records.len(), 1);
        validate_pairing(&f.log.snapshot.messages).unwrap();
        assert_eq!(f.agent.memory.used(), 0);
    }

    #[test]
    fn deadline_and_cooperative_cancellation_close_all_slots() {
        let mut f = Fixture::new();
        f.agent.limits.tool_timeout_ms = 5;
        f.run(
            &Script::new(vec![batch(&[("read", "timeout")]), stop("ok")]),
            false,
        )
        .unwrap();
        assert_eq!(f.results()[0].output, "timeout");
        let mut f = Fixture::new();
        f.agent.limits.parallelism = 1;
        let script = Script::new(vec![batch(&[("read", "cancel"), ("edit", "write")])]);
        assert!(matches!(f.run(&script, false), Err(PocketError::Cancelled)));
        assert_eq!(f.results().len(), 2);
        assert!(f.results().iter().all(|r| r.is_error));
        assert_eq!(f.trace.version.load(SeqCst), 0);
        assert_eq!(f.log.snapshot.ledger.requests, 1);
    }

    #[test]
    fn deny_cached_scopes_mutation_revocation_and_redirect_consent() {
        use ApprovalDecision::*;
        let mut f = Fixture::new();
        f.gate.choices = VecDeque::from([AllowForSession, Deny, AllowForSession, Deny]);
        f.run(
            &Script::new(vec![
                batch(&[
                    ("edit", "one"),
                    ("edit", "write"),
                    ("edit", "three"),
                    ("fetch", "redirect"),
                ]),
                stop("ok"),
            ]),
            false,
        )
        .unwrap();
        assert_eq!(f.gate.scopes.len(), 4);
        assert_eq!(f.gate.scopes[3].destination, Some(hop("/two")));
        assert_eq!(
            f.results().iter().map(|r| r.is_error).collect::<Vec<_>>(),
            [false, false, true, true]
        );
        assert_eq!(f.trace.finished.lock().unwrap().len(), 2);
        f.agent.reset();
        assert!(f.agent.grants.0.is_empty());
    }

    #[test]
    fn colliding_server_registers_no_partial_tools() {
        struct Named(Arc<Trace>, &'static [&'static str]);
        impl McpSupervisor for Named {
            fn tools(&self, _: RunControl<'_>) -> Result<Vec<Arc<dyn Tool>>> {
                Ok(self
                    .1
                    .iter()
                    .map(|name| tool(&self.0, name, ToolRisk::Mcp))
                    .collect())
            }
            fn status(&self) -> McpServerStatus {
                Supervisor(self.0.clone()).status()
            }
            fn generation(&self) -> u64 {
                1
            }
            fn shutdown(&self) -> Result<()> {
                Ok(())
            }
        }
        let mut f = Fixture::new();
        f.trace.server.store(1, SeqCst);
        let servers: [(&str, &'static [&'static str]); 3] = [
            ("a", &["mcp__a__b__c"]),
            ("a__b", &["mcp__a__b__other", "mcp__a__b__c"]),
            ("healthy", &["mcp__healthy__ok"]),
        ];
        for (alias, names) in servers {
            f.agent.register(Server {
                alias: alias.into(),
                config: McpServerConfig {
                    command: "fixture".into(),
                    args: vec![],
                    enabled: true,
                },
                supervisor: Arc::new(Named(f.trace.clone(), names)),
            });
        }
        let script = Script::new(vec![stop("done")]);
        f.run(&script, false).unwrap();
        assert_eq!(script.seen.lock().unwrap()[0].1, 5);
    }

    #[test]
    fn offline_server_does_not_remove_builtin_tools() {
        let mut f = Fixture::new();
        f.agent.servers.push(Server {
            alias: "s".into(),
            config: McpServerConfig {
                command: "test".into(),
                args: vec![],
                enabled: true,
            },
            supervisor: Arc::new(Supervisor(f.trace.clone())),
        });
        f.run(
            &Script::new(vec![batch(&[("read", "a")]), stop("ok")]),
            false,
        )
        .unwrap();
        assert_eq!(f.results().len(), 1);
        assert!(!f.results()[0].is_error);
    }

    #[test]
    fn mcp_generation_change_revokes_consent_and_shutdown_is_once() {
        let mut f = Fixture::new();
        f.agent.servers.push(Server {
            alias: "s".into(),
            config: McpServerConfig {
                command: "test".into(),
                args: vec![],
                enabled: true,
            },
            supervisor: Arc::new(Supervisor(f.trace.clone())),
        });
        f.gate.choices =
            VecDeque::from([ApprovalDecision::AllowForSession, ApprovalDecision::Deny]);
        for generation in [1, 1, 2] {
            f.trace.server.store(generation, SeqCst);
            f.run(
                &Script::new(vec![batch(&[("mcp__s__test", "rpc")]), stop("ok")]),
                false,
            )
            .unwrap();
        }
        assert_eq!(f.gate.launches, 2);
        assert_eq!(f.gate.scopes.len(), 2);
        assert!(f.results()[2].is_error);
        f.agent.shutdown().unwrap();
        f.agent.shutdown().unwrap();
        assert_eq!(f.trace.shutdown.load(SeqCst), 1);
    }

    #[test]
    fn rounds_repeated_batches_and_total_calls_are_bounded() {
        let mut f = Fixture::new();
        f.agent.limits.max_rounds = 1;
        let script = Script::new(vec![batch(&[("read", "a")])]);
        assert!(matches!(f.run(&script, false), Err(PocketError::Limit(_))));
        assert_eq!(f.results().len(), 1);
        let mut f = Fixture::new();
        let script = Script::new(
            ["a", "b", "c"]
                .into_iter()
                .map(|id| batch(&[("read", id)]))
                .collect(),
        );
        assert!(matches!(f.run(&script, false), Err(PocketError::Limit(_))));
        assert_eq!(f.results().len(), 2);
        assert_eq!(f.log.snapshot.ledger.requests, 3);
        let mut guard = LoopGuard {
            total: 128,
            ..Default::default()
        };
        let (_, msg) = batch(&[("read", "another")]).unwrap();
        assert!(guard.admit(&msg.tool_calls().collect::<Vec<_>>()).is_err());
    }

    #[test]
    fn errors_and_empty_finishes_bill_every_attempt_without_empty_replay() {
        for reply in [
            Err(PocketError::Cancelled),
            Err(PocketError::Http(503)),
            Ok((FinishReason::Length, Message::text(Role::Assistant, ""))),
            Ok((
                FinishReason::Length,
                Message {
                    role: Role::Assistant,
                    content: vec![],
                    replay: None,
                },
            )),
            Ok((
                FinishReason::Filtered,
                Message {
                    role: Role::Assistant,
                    content: vec![],
                    replay: None,
                },
            )),
        ] {
            let mut f = Fixture::new();
            let mut script = Script::new(vec![reply]);
            script.attempts = 2;
            assert!(f.run(&script, false).is_err());
            assert_eq!(
                f.log.snapshot.messages,
                [Message::text(Role::User, "prompt")]
            );
            assert_eq!(f.log.snapshot.ledger.requests, 2);
            assert_eq!(f.log.snapshot.ledger.known_cost_pico_usd, 3);
            assert!(matches!(&f.gate.events[0],CliEvent::Usage(e) if e.cost_pico_usd==Some(1)));
        }
    }

    #[test]
    fn dangerous_scope_is_never_reused_even_with_session_consent() {
        use ApprovalDecision::*;
        let mut f = Fixture::new();
        f.agent
            .builtins
            .push(tool(&f.trace, "shell", ToolRisk::Shell));
        f.gate.choices = VecDeque::from([AllowForSession, Deny]);
        f.run(
            &Script::new(vec![
                batch(&[("shell", "first"), ("shell", "second")]),
                stop("ok"),
            ]),
            false,
        )
        .unwrap();
        assert_eq!(f.gate.scopes.len(), 2);
        assert_eq!(f.gate.scopes[0], f.gate.scopes[1]);
        assert!(f.gate.scopes[0].danger_reason.is_some());
        assert!(f.agent.grants.0.is_empty());
        assert_eq!(f.trace.finished.lock().unwrap().as_slice(), ["first"]);
        assert_eq!(f.results()[1].output, "denied");
    }

    #[test]
    fn approval_wait_does_not_use_launch_or_execution_time() {
        let mut f = Fixture::new();
        f.trace.server.store(1, SeqCst);
        f.agent.register(Server {
            alias: "s".into(),
            config: McpServerConfig {
                command: "fixture".into(),
                args: vec![],
                enabled: true,
            },
            supervisor: Arc::new(Supervisor(f.trace.clone())),
        });
        f.agent.limits.parallelism = 2;
        f.agent.limits.tool_timeout_ms = 50;
        f.agent.limits.approval_timeout_ms = 2_000;
        f.gate.wait = Duration::from_millis(75);
        f.run(
            &Script::new(vec![
                batch(&[("read", "one"), ("fetch", "redirect"), ("edit", "write")]),
                stop("ok"),
            ]),
            false,
        )
        .unwrap();
        assert_eq!(f.gate.launches, 1);
        assert_eq!(f.gate.scopes.len(), 4);
        assert_eq!(f.results().len(), 3);
        assert!(f.results().iter().all(|r| r.output == "ok"));
        assert_eq!(f.trace.version.load(SeqCst), 1);
    }

    #[test]
    fn agent_clamps_all_timeout_limits_for_library_callers() {
        for (input, expected) in [(0, 1), (42, 42), (u64::MAX, 3_600_000)] {
            let agent = Agent::new(
                Arc::new(MemoryBudget::new(MAX_LIVE_BYTES)),
                Limits {
                    tool_timeout_ms: input,
                    approval_timeout_ms: input,
                    request_timeout_ms: input,
                    ..Limits::default()
                },
                vec![],
                Arc::new(Ring),
            );
            assert_eq!(agent.limits.tool_timeout_ms, expected);
            assert_eq!(agent.limits.approval_timeout_ms, expected);
            assert_eq!(agent.limits.request_timeout_ms, expected);
        }
    }

    #[test]
    fn preparation_is_charged_to_barriers_local_reads_and_workers() {
        let mut f = Fixture::new();
        f.agent.limits.parallelism = 2;
        f.agent.limits.tool_timeout_ms = 1_000;
        f.run(
            &Script::new(vec![
                batch(&[
                    ("read", "budget-local"),
                    ("edit", "budget-write"),
                    ("fetch", "budget-network"),
                    ("read", "budget-parallel"),
                ]),
                stop("ok"),
            ]),
            false,
        )
        .unwrap();
        assert_eq!(f.results().len(), 4);
        for r in f.results() {
            assert!(!r.is_error, "{}", r.output);
            assert!(r.output.parse::<u64>().unwrap() <= 945, "{r:?}");
        }
    }

    #[test]
    fn preparation_and_execution_together_can_exhaust_the_budget() {
        let mut f = Fixture::new();
        f.agent.limits.tool_timeout_ms = 150;
        f.run(
            &Script::new(vec![batch(&[("read", "budget-overrun")]), stop("ok")]),
            false,
        )
        .unwrap();
        assert_eq!(
            f.trace.finished.lock().unwrap().as_slice(),
            ["budget-overrun"]
        );
        assert_eq!(f.results()[0].output, "timeout");

        let mut f = Fixture::new();
        f.agent.limits.tool_timeout_ms = 10;
        f.run(
            &Script::new(vec![batch(&[("edit", "budget-expired")]), stop("ok")]),
            false,
        )
        .unwrap();
        assert_eq!(f.results()[0].output, "timeout");
        assert!(f.gate.scopes.is_empty());
        assert!(f.trace.finished.lock().unwrap().is_empty());
    }

    #[test]
    fn concurrent_redirects_get_individual_timeouts_only_when_dequeued() {
        use ApprovalDecision::*;
        let mut f = Fixture::new();
        f.agent.limits.parallelism = 2;
        f.agent.limits.tool_timeout_ms = 100;
        f.agent.limits.approval_timeout_ms = 300;
        // Each decision fits individually. The second worker waits longer
        // than either timeout, including the time behind the first prompt.
        f.gate.redirect_wait = Duration::from_millis(200);
        f.gate.choices = VecDeque::from([AllowOnce, AllowOnce, AllowForSession, AllowForSession]);
        f.run(
            &Script::new(vec![
                batch(&[("fetch", "redirect"), ("fetch", "redirect2")]),
                stop("ok"),
            ]),
            false,
        )
        .unwrap();
        assert_eq!(f.trace.peak.load(SeqCst), 2);
        assert_eq!(f.gate.scopes.len(), 4);
        assert_eq!(f.results().len(), 2);
        assert!(f.results().iter().all(|r| !r.is_error && r.output == "ok"));
        assert_eq!(f.agent.grants.0.len(), 2);
        assert!(f
            .agent
            .grants
            .0
            .keys()
            .all(|s| f.gate.scopes[2..].contains(s)));
    }

    #[test]
    fn queued_redirect_observes_cancellation_without_a_coordinator_reply() {
        let f = Fixture::new();
        let tool = tool(&f.trace, "fetch", ToolRisk::Network);
        let ContentBlock::ToolCall(call) = call("fetch", "redirect") else {
            unreachable!()
        };
        let ctl = control(&f.cancelled, 5_000);
        let plan = tool
            .prepare(
                &PrepareContext {
                    control: ctl,
                    memory: &f.agent.memory,
                },
                &call,
            )
            .unwrap();
        let mut scope = plan.scope().clone();
        scope.destination = Some(hop("/two"));
        let (send, pending) = mpsc::channel();
        let broker = Broker {
            send,
            tool,
            workspace: scope.workspace_identity,
            generation: scope.workspace_generation,
            deadline: ctl.deadline,
            cancelled: &f.cancelled,
            waited: Mutex::new(Duration::ZERO),
        };
        let (done, result) = mpsc::channel();
        thread::scope(|s| {
            s.spawn(|| done.send(broker.approve(&scope, ctl)).unwrap());
            let queued = pending.recv_timeout(Duration::from_secs(2)).unwrap();
            drop(pending);
            ctl.cancel();
            assert!(matches!(
                result.recv_timeout(Duration::from_secs(2)),
                Ok(Err(PocketError::Cancelled))
            ));
            drop(queued);
        });
    }

    #[test]
    fn expired_approval_neither_dispatches_nor_caches_a_grant() {
        let mut f = Fixture::new();
        f.gate.expire = true;
        f.gate.choices.push_back(ApprovalDecision::AllowForSession);
        f.agent.limits.approval_timeout_ms = 20;
        f.run(
            &Script::new(vec![batch(&[("edit", "write")]), stop("ok")]),
            false,
        )
        .unwrap();
        assert!(f.agent.grants.0.is_empty());
        assert!(f.gate.deadline.is_none());
        assert_eq!(f.results()[0].output, "timeout");
        assert!(f.trace.finished.lock().unwrap().is_empty());
    }

    #[test]
    fn uncertain_submission_survives_cancelled_request_and_rejected_journal() {
        let mut f = Fixture::new();
        f.log.reject_turn = true;
        let mut script = Script::new(vec![Err(PocketError::Cancelled)]);
        script.uncertain = true;
        script.attempts = 0;
        let err = f.run(&script, false).unwrap_err();
        assert_eq!(err.code(), "submission_uncertain");
        assert!(matches!(err, PocketError::Combined(primary, secondary)
            if matches!(&*primary, PocketError::SubmissionUncertain(cause) if matches!(**cause, PocketError::Cancelled))
                && matches!(*secondary, PocketError::Limit("live memory"))));
        assert!(f.agent.has_deferred());
        f.log.reject_turn = false;
        f.agent.retry_pending(&mut f.log).unwrap();
        assert_eq!(script.seen.lock().unwrap().len(), 1);
        assert_eq!(f.log.records.len(), 1);
        assert_eq!(f.log.snapshot.ledger.requests, 0);
    }

    #[test]
    fn pending_growth_precharges_old_and_new_slots() {
        let mut log = Log::new();
        log.snapshot.messages = history();
        let size = size_of::<Message>();
        let initial = retained_messages(&log.snapshot.messages);
        let total = log.snapshot.messages.len() + 1;
        let budget = Arc::new(MemoryBudget::new(initial + total * size));
        let mut pending = Pending::new(&log.snapshot, &budget).unwrap();
        let held = budget.reserve(1).unwrap();
        assert!(pending.reserve_messages(&budget, 1).is_err());
        assert_eq!(pending.messages.capacity(), total - 1);
        drop(held);
        pending.reserve_messages(&budget, 1).unwrap();
        assert_eq!(budget.used(), initial + size);
    }

    #[test]
    fn rejected_turn_survives_until_admission_without_another_model_call() {
        let mut f = Fixture::new();
        f.log.reject_turn = true;
        let script = Script::new(vec![stop("stored once")]);
        assert!(matches!(
            f.run(&script, false),
            Err(PocketError::Limit("live memory"))
        ));
        assert!(f.log.records.is_empty());
        assert_eq!(f.agent.ledger.requests, 1);
        assert!(f.run(&script, false).is_err());
        assert_eq!(script.seen.lock().unwrap().len(), 1);
        f.log.reject_turn = false;
        f.agent.retry_pending(&mut f.log).unwrap();
        f.agent.retry_pending(&mut f.log).unwrap();
        assert_eq!(f.log.records.len(), 1);
        assert_eq!(f.log.snapshot.ledger.requests, 1);
        assert_eq!(
            f.log.snapshot.messages[1],
            Message::text(Role::Assistant, "stored once")
        );
        assert_eq!(f.agent.memory.used(), 0);
    }

    #[test]
    fn summary_request_includes_its_own_instruction_in_budget() {
        let mut f = Fixture::new();
        f.cfg.context_window = 1600;
        f.log.snapshot.messages = history();
        let script = Script::new(vec![]);
        assert!(matches!(
            f.run(&script, false),
            Err(PocketError::Limit("summary input exceeds context budget"))
        ));
        assert!(script.seen.lock().unwrap().is_empty());
        assert_eq!(f.log.snapshot.ledger.requests, 0);
    }

    #[test]
    fn streamed_refusal_is_displayed_once() {
        let mut f = Fixture::new();
        let mut script = Script::new(vec![Ok((
            FinishReason::Stop,
            Message {
                role: Role::Assistant,
                content: vec![ContentBlock::Refusal("preview".into())],
                replay: None,
            },
        ))]);
        script.preview = true;
        f.run(&script, false).unwrap();
        assert_eq!(
            f.gate
                .events
                .iter()
                .filter(|v| matches!(v, CliEvent::TextDelta { .. }))
                .count(),
            1
        );
    }

    #[test]
    fn barriers_run_without_an_extra_worker_stack() {
        let mut f = Fixture::new();
        f.agent.memory = Arc::new(MemoryBudget::new(512 * 1024));
        f.run(
            &Script::new(vec![batch(&[("edit", "write")]), stop("ok")]),
            false,
        )
        .unwrap();
        assert!(!f.results()[0].is_error);
        assert_eq!(f.trace.version.load(SeqCst), 1);
    }

    #[test]
    fn stack_pressure_serializes_reads_and_keeps_every_pair_closed() {
        let mut f = Fixture::new();
        f.agent.memory = Arc::new(MemoryBudget::new(MIN_WORKER_STACK_BYTES - 1));
        let script = Script::new(vec![batch(&[("read", "a"), ("read", "b")]), stop("ok")]);
        f.run(&script, false).unwrap();
        assert_eq!(f.trace.finished.lock().unwrap().len(), 2);
        assert_eq!(f.results().len(), 2);
        assert!(f.results().iter().all(|r| !r.is_error));
        validate_pairing(&f.log.snapshot.messages).unwrap();
        assert_eq!(f.agent.memory.used(), 0);
    }

    #[test]
    fn grant_binds_arguments_even_when_name_and_workspace_match() {
        let mut f = Fixture::new();
        f.gate.choices =
            VecDeque::from([ApprovalDecision::AllowForSession, ApprovalDecision::Deny]);
        let (reason, mut msg) = batch(&[("edit", "a"), ("edit", "b"), ("edit", "c")]).unwrap();
        if let ContentBlock::ToolCall(c) = &mut msg.content[1] {
            c.arguments.insert("path".into(), "other".into());
        }
        f.run(&Script::new(vec![Ok((reason, msg)), stop("ok")]), false)
            .unwrap();
        assert_eq!(f.gate.scopes.len(), 2);
        assert_ne!(
            f.gate.scopes[0].arguments_sha256,
            f.gate.scopes[1].arguments_sha256
        );
        assert_eq!(
            f.results().iter().map(|r| r.is_error).collect::<Vec<_>>(),
            [false, true, false]
        );
    }

    #[test]
    fn invalid_terminal_and_broken_preview_never_dispatch() {
        for broken in [false, true] {
            let mut f = Fixture::new();
            f.gate.pipe = broken;
            let mut script = Script::new(vec![batch(&[("edit", "write"), ("edit", "write")])]);
            script.preview = true;
            assert!(f.run(&script, false).is_err());
            assert_eq!(f.cancelled.load(SeqCst), broken);
            assert_eq!(f.log.snapshot.ledger.requests, 1);
            assert!(f.trace.prepared.lock().unwrap().is_empty());
            assert!(f
                .gate
                .events
                .iter()
                .all(|e| !matches!(e, CliEvent::ToolCall { .. })));
        }
    }

    fn history() -> Vec<Message> {
        let (_, mut assistant) = batch(&[("read", "first"), ("read", "second")]).unwrap();
        assistant.replay = Some(ReplayMetadata {
            response_items: vec![],
            provider: ProviderKind::OpenAiResponses,
            profile: "p".into(),
            model: "m".into(),
            phase: Some("analysis".into()),
        });
        assistant.content.insert(
            0,
            ContentBlock::Reasoning {
                id: "r".into(),
                encrypted_content: "z".repeat(4000),
            },
        );
        let mut messages = vec![
            Message::text(Role::System, "keep"),
            Message::text(Role::User, "old"),
            assistant,
        ];
        for id in ["first", "second"] {
            messages.push(Message::tool(ToolResult {
                call_id: id.into(),
                tool_name: None,
                output: "result".into(),
                is_error: false,
                truncated: false,
            }));
        }
        messages
    }

    #[test]
    fn automatic_compaction_counts_opaque_data_preserves_pairs_and_bills_summary() {
        let mut f = Fixture::new();
        f.cfg.context_window = 5500;
        f.log.snapshot.messages = history();
        let mut script = Script::new(vec![stop("short"), stop("answer")]);
        script.preview = true;
        f.run(&script, false).unwrap();
        let requests = script.seen.lock().unwrap();
        assert_eq!(requests.len(), 2);
        assert_eq!(requests[0].1, 0);
        assert_eq!(&requests[0].0[..5], history());
        assert_eq!(requests[1].1, 3);
        assert_eq!(requests[1].0[0], Message::text(Role::System, "keep"));
        assert_eq!(requests[1].0[1].role, Role::User);
        assert_eq!(requests[1].0[2], Message::text(Role::User, "prompt"));
        assert!(matches!(f.log.records[1], SessionRecord::Context { .. }));
        assert_eq!(f.log.snapshot.ledger.requests, 2);
        assert_eq!(
            f.gate
                .events
                .iter()
                .filter(|e| matches!(e, CliEvent::TextDelta { .. }))
                .count(),
            1
        );
        assert_eq!(f.agent.memory.used(), 0);
    }

    #[test]
    fn schema_triggers_user_first_summary_on_anthropic_and_gemini() {
        for kind in [ProviderKind::Anthropic, ProviderKind::Gemini] {
            let mut f = Fixture::new();
            f.cfg.kind = kind;
            f.cfg.context_window = 3100;
            f.log.snapshot.messages = vec![
                Message::text(Role::User, "x".repeat(1200)),
                Message::text(Role::Assistant, "ok"),
            ];
            let mut spec = f.agent.builtins[0].spec().clone();
            spec.input_schema = serde_json::json!({"description":"s".repeat(1000)});
            f.agent.builtins[0] = Arc::new(MockTool(spec, f.trace.clone()));
            let script = Script::new(vec![stop("concise"), stop("answer")]);
            f.run(&script, false).unwrap();
            let seen = script.seen.lock().unwrap();
            assert_eq!(seen.len(), 2);
            assert_eq!(seen[0].1, 0);
            assert_eq!(seen[1].0[0].role, Role::User);
            assert_eq!(seen[1].0[1], Message::text(Role::User, "prompt"));
        }
    }

    #[test]
    fn foreign_scope_and_partial_tool_previews_do_not_reach_execution() {
        let mut f = Fixture::new();
        f.cfg.kind = ProviderKind::Anthropic;
        let foreign = history()[2].clone();
        let mut script = Script::new(vec![Ok((FinishReason::ToolCalls, foreign))]);
        script.preview = true;
        assert!(matches!(
            f.run(&script, false),
            Err(PocketError::Protocol(_))
        ));
        assert!(f.trace.prepared.lock().unwrap().is_empty());
        assert_eq!(f.log.snapshot.ledger.requests, 1);
        assert!(f
            .gate
            .events
            .iter()
            .all(|e| !matches!(e, CliEvent::ToolCall { .. })));
    }

    #[test]
    fn manual_compaction_is_transactional_and_keeps_latest_tool_chain() {
        for fail in 0..3 {
            let mut f = Fixture::new();
            let mut messages = history();
            messages.extend_from_slice(&history()[1..]);
            f.log.snapshot.messages = messages.clone();
            f.log.reject_context = fail == 1;
            let script = Script::new(vec![if fail == 2 {
                Err(PocketError::Timeout)
            } else {
                stop("summary")
            }]);
            let result = f.run(&script, true);
            assert_eq!(result.is_ok(), fail == 0);
            assert_eq!(f.log.snapshot.ledger.requests, 1);
            if fail == 0 {
                assert_eq!(&f.log.snapshot.messages[2..], &messages[5..]);
                assert_eq!(f.log.snapshot.messages[1].role, Role::User);
            } else {
                assert_eq!(f.log.snapshot.messages, messages);
            }
            validate_pairing(&f.log.snapshot.messages).unwrap();
        }
    }

    #[test]
    fn transfer_strips_native_metadata_and_rebinds_results() {
        let mut messages = history();
        messages.push(Message {
            role: Role::Assistant,
            replay: Some(ReplayMetadata {
                response_items: vec![],
                provider: ProviderKind::Gemini,
                profile: "g".into(),
                model: "g".into(),
                phase: None,
            }),
            content: vec![
                ContentBlock::Text {
                    text: "signed".into(),
                    thought_signature: Some("hidden".into()),
                },
                ContentBlock::ToolCall(ToolCall {
                    id: "id".into(),
                    native_id: Some("native".into()),
                    name: "read".into(),
                    arguments: Default::default(),
                    thought_signature: Some("opaque".into()),
                }),
            ],
        });
        messages.push(Message::tool(ToolResult {
            call_id: "id".into(),
            tool_name: None,
            output: "ok".into(),
            is_error: false,
            truncated: false,
        }));
        let (clean, _permit) =
            transfer(&messages, &Arc::new(MemoryBudget::new(MAX_LIVE_BYTES))).unwrap();
        assert!(clean.iter().all(|m| m.replay.is_none()));
        assert!(clean.iter().flat_map(|m| &m.content).all(|c| match c {
            ContentBlock::Reasoning { .. } => false,
            ContentBlock::Text {
                thought_signature, ..
            } => thought_signature.is_none(),
            ContentBlock::ToolCall(c) => c.native_id.is_none() && c.thought_signature.is_none(),
            _ => true,
        }));
        assert_eq!(
            clean[5].tool_calls().next().unwrap().id,
            clean[6].tool_result().unwrap().call_id
        );
        validate_pairing(&clean).unwrap();
    }

    #[test]
    fn protected_input_over_budget_does_not_call_provider() {
        let mut f = Fixture::new();
        f.cfg.context_window = 200;
        let script = Script::new(vec![]);
        assert!(matches!(f.run(&script, false), Err(PocketError::Limit(_))));
        assert!(script.seen.lock().unwrap().is_empty());
        assert!(f.log.snapshot.messages.is_empty());
    }
}
