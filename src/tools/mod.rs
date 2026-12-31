//! A tool binds its validated arguments and capabilities once, before approval.
mod apply_patch;
mod checkpoint;
mod danger;
mod read_file;
mod sandbox;
mod search_files;
pub(crate) mod shell;
mod web_fetch;

use crate::types::*;
pub use sandbox::Workspace;
pub(crate) use sandbox::{executable, under};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::io;
use std::sync::Arc;

pub fn checkpoints(workspace: Arc<Workspace>) -> Result<Arc<dyn CheckpointStore>> {
    Ok(Arc::new(checkpoint::Store {
        ws: workspace,
        approval: None,
    }))
}

pub fn builtins(
    workspace: Arc<Workspace>,
    fetch: Arc<dyn PinnedFetch>,
) -> Result<Vec<Arc<dyn Tool>>> {
    builtins_with_rules(workspace, fetch, [])
}

pub fn builtins_with_rules(
    workspace: Arc<Workspace>,
    fetch: Arc<dyn PinnedFetch>,
    custom_danger_patterns: impl AsRef<[String]>,
) -> Result<Vec<Arc<dyn Tool>>> {
    let patterns = custom_danger_patterns.as_ref();
    validate_danger_patterns(patterns)?;
    Ok(vec![
        read_file::tool(&workspace),
        search_files::tool(&workspace),
        apply_patch::tool(&workspace),
        shell::tool(&workspace, patterns.to_vec()),
        web_fetch::tool(&workspace, fetch),
    ])
}

pub(crate) struct Output {
    pub text: String,
    pub error: bool,
    pub truncated: bool,
}

impl Output {
    pub fn new(text: String) -> Self {
        Self {
            text,
            error: false,
            truncated: false,
        }
    }
    pub fn push(&mut self, s: &str, limit: usize) {
        if self.truncated {
            return;
        }
        let n = s.floor_char_boundary(s.len().min(limit.saturating_sub(self.text.len())));
        self.text.push_str(&s[..n]);
        self.truncated = n < s.len();
    }
}

pub(crate) fn limit(ctx: &ToolContext<'_>) -> usize {
    ctx.output_limit.min(MAX_TOOL_OUTPUT_BYTES)
}

impl<'a> ToolContext<'a> {
    /// Credit cumulative redirect approval time against the initial deadline.
    /// Use the same clock between network hops and at the final result check.
    pub fn execution_control(&self) -> Result<RunControl<'a>> {
        let deadline = self
            .control
            .deadline
            .checked_add(self.redirects.approval_wait())
            .ok_or(PocketError::Timeout)?;
        Ok(RunControl {
            deadline,
            ..self.control
        })
    }
}

type Execute = Box<dyn FnOnce(&ToolContext<'_>, &ApprovalScope) -> Result<Output> + Send>;
pub(crate) struct Action {
    run: Execute,
    scratch: usize,
    permit: Option<MemoryPermit>,
}
impl Action {
    pub(crate) fn new(
        scratch: usize,
        run: impl FnOnce(&ToolContext<'_>, &ApprovalScope) -> Result<Output> + Send + 'static,
    ) -> Self {
        Self {
            run: Box::new(run),
            scratch,
            permit: None,
        }
    }
}
type Planner = dyn Fn(&Arc<Workspace>, &PrepareContext<'_>, &ToolCall, &mut ApprovalScope) -> Result<Action>
    + Send
    + Sync;
struct Registered {
    workspace: Arc<Workspace>,
    spec: ToolSpec,
    plan: Box<Planner>,
}

pub(crate) fn register(
    workspace: &Arc<Workspace>,
    spec: ToolSpec,
    plan: impl Fn(&Arc<Workspace>, &PrepareContext<'_>, &ToolCall, &mut ApprovalScope) -> Result<Action>
        + Send
        + Sync
        + 'static,
) -> Arc<dyn Tool> {
    Arc::new(Registered {
        workspace: workspace.clone(),
        spec,
        plan: Box::new(plan),
    })
}

fn spec(
    name: &str,
    risk: ToolRisk,
    description: &str,
    props: Value,
    required: &[&str],
) -> ToolSpec {
    ToolSpec {
        name: name.into(),
        description: description.into(),
        risk,
        input_schema: serde_json::json!({"type":"object","properties":props,"required":required,"additionalProperties":false}),
    }
}

fn arguments<'a, T: serde::Deserialize<'a>>(call: &'a ToolCall) -> Result<T> {
    T::deserialize(
        serde::de::value::MapDeserializer::<_, serde_json::Error>::new(
            call.arguments.iter().map(|(k, v)| (k.as_str(), v)),
        ),
    )
    .map_err(|_| PocketError::Tool("invalid arguments"))
}

impl Tool for Registered {
    fn spec(&self) -> &ToolSpec {
        &self.spec
    }
    fn prepare(&self, ctx: &PrepareContext<'_>, call: &ToolCall) -> Result<Box<dyn PreparedCall>> {
        ctx.control.remaining()?;
        if call.name != self.spec.name
            || call.id.is_empty()
            || call.id.len() > 256
            || call.id.contains(char::is_control)
        {
            return Err(PocketError::Tool("invalid call"));
        }
        self.workspace.check_root()?;
        let mut hash = HashedWriter {
            out: Counter::new(MAX_TOOL_ARGUMENT_BYTES),
            digest: Sha256::new(),
        };
        serde_json::to_writer(&mut hash, &call.arguments)
            .map_err(|_| PocketError::Limit("tool arguments"))?;
        let permit = ctx.memory.reserve(2048 + 2 * hash.out.len)?;
        let mut scope = ApprovalScope {
            workspace_identity: self.workspace.id,
            workspace_generation: self.workspace.generation(),
            tool: call.name.clone(),
            risk: self.spec.risk,
            arguments_sha256: hash.digest.finalize().into(),
            paths: Vec::new(),
            destination: None,
            command_summary: None,
            danger_reason: None,
            mcp_server: None,
            mutating: matches!(
                self.spec.risk,
                ToolRisk::Write | ToolRisk::Shell | ToolRisk::Mcp
            ),
        };
        let action = (self.plan)(&self.workspace, ctx, call, &mut scope)?;
        ctx.control.remaining()?;
        Ok(Box::new(Prepared {
            workspace: self.workspace.clone(),
            scope,
            action,
            id: call.id.clone(),
            _permit: permit,
        }))
    }
}

struct Prepared {
    workspace: Arc<Workspace>,
    scope: ApprovalScope,
    action: Action,
    id: String,
    _permit: MemoryPermit,
}

impl PreparedCall for Prepared {
    fn scope(&self) -> &ApprovalScope {
        &self.scope
    }
    fn admit_scratch(&mut self, memory: &Arc<MemoryBudget>) -> Result<()> {
        if self.action.permit.is_none() {
            self.action.permit = Some(memory.reserve(self.action.scratch)?);
        }
        Ok(())
    }
    fn execute(mut self: Box<Self>, ctx: &ToolContext<'_>) -> Result<ToolResult> {
        self.admit_scratch(ctx.memory)?;
        ctx.control.remaining()?;
        let ws = &self.workspace;
        // External effects invalidate even a failed call's earlier approvals.
        let external = matches!(self.scope.risk, ToolRisk::Shell | ToolRisk::Mcp);
        let _guard = external.then(|| ws.writer(ctx.control)).transpose()?;
        ws.verify(self.scope.workspace_generation)?;
        if external {
            ws.advance()?;
        }
        let mut out = (self.action.run)(ctx, &self.scope)?;
        if out.text.len() > limit(ctx) {
            out.text.truncate(out.text.floor_char_boundary(limit(ctx)));
            out.truncated = true;
        }
        if out.text.capacity() > limit(ctx)
            || out.text.capacity() > out.text.len().saturating_mul(2)
        {
            out.text.shrink_to_fit();
        }
        Ok(ToolResult {
            call_id: self.id,
            tool_name: Some(self.scope.tool),
            output: out.text,
            is_error: out.error,
            truncated: out.truncated,
        })
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use serde_json::json;
    use std::fs;
    use std::num::NonZeroUsize;
    use std::path::PathBuf;
    use std::sync::atomic::AtomicBool;
    use std::time::{Duration, Instant};

    pub struct Temp(pub PathBuf);
    impl Drop for Temp {
        fn drop(&mut self) {
            // Only the freshly created fixture, after dropping the root pin.
            if self.0.parent() == Some(std::env::temp_dir().as_path())
                && self
                    .0
                    .file_name()
                    .unwrap()
                    .to_string_lossy()
                    .starts_with("pocket-s3-")
            {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
    }
    pub struct Fixture {
        pub ws: Arc<Workspace>,
        pub store: Arc<dyn CheckpointStore>,
        pub cancel: AtomicBool,
        pub dir: Temp,
    }
    impl RedirectGate for Fixture {
        fn approve(&self, _: &ApprovalScope, _: RunControl<'_>) -> Result<()> {
            Err(PocketError::Denied)
        }
    }
    impl Fixture {
        pub fn new() -> Self {
            let path =
                std::env::temp_dir().join(format!("pocket-s3-{:016x}", getrandom::u64().unwrap()));
            fs::create_dir(&path).unwrap();
            let dir = Temp(path);
            let root = dir.0.join("work");
            fs::create_dir(&root).unwrap();
            fs::create_dir(root.join("private")).unwrap();
            let rt = RuntimeContext::new(RuntimePaths {
                workspace: root.clone(),
                data_dir: root.join("private"),
                exe_dir: root,
                portable: false,
                storage: StorageMode::Ephemeral,
            });
            let ws = Workspace::open(&rt).unwrap();
            let store = checkpoints(ws.clone()).unwrap();
            Self {
                ws,
                store,
                cancel: AtomicBool::new(false),
                dir,
            }
        }
        pub fn control(&self) -> RunControl<'_> {
            RunControl {
                cancelled: &self.cancel,
                deadline: Instant::now() + Duration::from_secs(15),
            }
        }
        pub fn ctx(&self) -> ToolContext<'_> {
            ToolContext {
                control: self.control(),
                memory: &self.ws.memory,
                output_limit: MAX_TOOL_OUTPUT_BYTES,
                worker_budget: NonZeroUsize::new(4).unwrap(),
                checkpoints: &*self.store,
                redirects: self,
            }
        }
        pub fn plan(&self, tool: &dyn Tool, args: Value) -> Result<Box<dyn PreparedCall>> {
            tool.prepare(
                &PrepareContext {
                    control: self.control(),
                    memory: &self.ws.memory,
                },
                &ToolCall {
                    id: "test-1".into(),
                    name: tool.spec().name.clone(),
                    native_id: None,
                    thought_signature: None,
                    arguments: args.as_object().unwrap().clone(),
                },
            )
        }
        pub fn run(&self, tool: &dyn Tool, args: Value) -> Result<ToolResult> {
            let result = self.plan(tool, args)?.execute(&self.ctx())?;
            assert_eq!(result.call_id, "test-1");
            assert_eq!(result.tool_name.as_deref(), Some(&*tool.spec().name));
            assert!(result.output.len() <= MAX_TOOL_OUTPUT_BYTES);
            Ok(result)
        }
        pub fn path(&self, s: &str) -> PathBuf {
            self.ws.root.join(s)
        }
        pub fn patch(&self, s: &str) -> Result<ToolResult> {
            self.run(&*apply_patch::tool(&self.ws), json!({"patch":s}))
        }
        pub fn preview(&self, n: usize) -> UndoPreview {
            self.store
                .preview_undo(NonZeroUsize::new(n).unwrap())
                .unwrap()
        }
        pub fn undo(&self, n: usize) -> Result<Vec<u64>> {
            self.store.undo(&self.preview(n), self.control())
        }
    }

    #[test]
    fn all_tools_are_two_stage_and_reject_unknown_arguments() {
        struct Offline;
        impl PinnedFetch for Offline {
            fn get_pinned(
                &self,
                _: &PinnedHop,
                _: RunControl<'_>,
                _: usize,
            ) -> Result<FetchResponse> {
                panic!("unexpected fetch")
            }
        }
        let f = Fixture::new();
        let tools = builtins(f.ws.clone(), Arc::new(Offline)).unwrap();
        assert_eq!(tools.len(), 5);
        for t in tools {
            assert!(f.plan(&*t, json!({"extra":true})).is_err());
            assert_eq!(t.spec().input_schema["additionalProperties"], false);
        }
        let tools =
            builtins_with_rules(f.ws.clone(), Arc::new(Offline), vec!["Deploy Live".into()])
                .unwrap();
        let shell = tools.iter().find(|t| t.spec().name == "shell").unwrap();
        let p = f.plan(&**shell, json!({"command":"deploy  LIVE"})).unwrap();
        assert_eq!(
            p.scope().danger_reason.as_deref(),
            Some("custom danger rule: Deploy Live")
        );
        assert!(builtins_with_rules(f.ws.clone(), Arc::new(Offline), ["".into()]).is_err());
    }

    #[test]
    fn redirect_credit_cannot_overflow_the_execution_deadline() {
        struct Overflow;
        impl RedirectGate for Overflow {
            fn approve(&self, _: &ApprovalScope, _: RunControl<'_>) -> Result<()> {
                Ok(())
            }
            fn approval_wait(&self) -> Duration {
                Duration::MAX
            }
        }
        let f = Fixture::new();
        let ctx = ToolContext {
            redirects: &Overflow,
            ..f.ctx()
        };
        assert!(matches!(ctx.execution_control(), Err(PocketError::Timeout)));
    }

    #[test]
    fn execution_uses_the_new_deadline_after_approval() {
        let f = Fixture::new();
        let t = read_file::tool(&f.ws);
        fs::write(f.path("hello"), b"ok").unwrap();
        let deadline = Instant::now() + Duration::from_millis(100);
        let prepared = t
            .prepare(
                &PrepareContext {
                    control: RunControl {
                        deadline,
                        ..f.control()
                    },
                    memory: &f.ws.memory,
                },
                &ToolCall {
                    id: "test".into(),
                    name: t.spec().name.clone(),
                    native_id: None,
                    thought_signature: None,
                    arguments: json!({"path":"hello"}).as_object().unwrap().clone(),
                },
            )
            .unwrap();
        std::thread::sleep(
            deadline.saturating_duration_since(Instant::now()) + Duration::from_millis(1),
        );
        assert_eq!(prepared.execute(&f.ctx()).unwrap().output, "ok");
    }

    #[test]
    fn read_slice_nul_utf8_caps_and_stale_prepare() {
        let f = Fixture::new();
        let read = read_file::tool(&f.ws);
        let path = f.path("unicode.txt");
        fs::write(&path, format!("{}中\nαβγ\nz", "a".repeat(8191))).unwrap();
        let args = json!({"path":"unicode.txt","start_line":2,"end_line":2});
        assert_eq!(f.run(&*read, args.clone()).unwrap().output, "αβγ\n");
        let mut ctx = f.ctx();
        ctx.output_limit = 5;
        let result = f.plan(&*read, args.clone()).unwrap().execute(&ctx).unwrap();
        assert!(result.truncated);
        assert_eq!(result.output, "αβ");
        let plan = f.plan(&*read, args.clone()).unwrap();
        fs::write(&path, b"short\0file").unwrap();
        assert!(plan.execute(&ctx).is_err());
        assert!(f.run(&*read, args.clone()).is_err());
        fs::write(&path, b"a\n\xff").unwrap();
        assert!(f.run(&*read, args).is_err());
        assert!(f
            .plan(&*read, json!({"path":"unicode.txt","start_line":0}))
            .is_err());
        assert!(f
            .plan(
                &*read,
                json!({"path":"unicode.txt","start_line":3,"end_line":1})
            )
            .is_err());
    }

    #[test]
    fn search_streams_sorts_skips_binary_and_limits_regex() {
        let f = Fixture::new();
        let t = search_files::tool(&f.ws);
        for name in [".git", "node_modules", "target", "d"] {
            fs::create_dir(f.path(name)).unwrap();
            fs::write(f.path(&format!("{name}/b.rs")), "one\nhit\n").unwrap();
        }
        fs::write(f.path("private/x.rs"), "hit").unwrap();
        fs::write(f.path("binary.rs"), b"hit\n\0").unwrap();
        fs::write(
            f.path("a.rs"),
            format!("hit\n{}hit\nhit", "x".repeat(32763)),
        )
        .unwrap();
        fs::write(f.path("long.rs"), format!("{}hit\nhit", "x".repeat(65537))).unwrap();
        let result = f
            .run(
                &*t,
                json!({"path":".","query":"^hit$","mode":"regex","glob":"**/*.rs"}),
            )
            .unwrap();
        assert_eq!(
            result.output,
            "a.rs:1:hit\na.rs:3:hit\nd/b.rs:2:hit\nlong.rs:2:hit\n"
        );
        assert!(result.truncated);
        for _ in 0..3 {
            let r = f
                .run(
                    &*t,
                    json!({"path":".","query":"h?t","mode":"glob","limit":1}),
                )
                .unwrap();
            assert_eq!(r.output, "a.rs:1:hit\n");
            assert!(r.truncated);
        }
        for p in [
            "x".repeat(4097),
            "(".repeat(33) + "x" + &")".repeat(33),
            "x{50000}".into(),
        ] {
            assert!(f
                .plan(&*t, json!({"path":".","query":p,"mode":"regex"}))
                .is_err());
        }
        let r = f
            .run(&*t, json!({"path":".","query":"xxxxhit","glob":"a.rs"}))
            .unwrap();
        assert!(r.output.starts_with("a.rs:2:"));
        assert!(r.output.ends_with("hit\n"));
    }
}
