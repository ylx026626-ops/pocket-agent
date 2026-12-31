use super::{
    agent, check_id, effort, exec, safe, sessions,
    term::{self, Mode, Terminal, CANCELLED},
    vault_action, App, SessionAction, VaultAction, INPUT_LIMIT,
};
use crate::{agent::Interface, types::*};
use std::num::NonZeroUsize;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

const HELP: &str = "/model [PROFILE or NAME]  /profile [ID]  /effort [LEVEL]  /compact
/undo [N]  /save  /sessions  /search TEXT  /mcp  /cost  /approval [auto|ask]
/vault [status|unlock|lock|set [PROFILE]|rotate|delete [PROFILE]|recover]  /usb  /clear  /exit  /help";

#[derive(PartialEq)]
enum Slash<'a> {
    Model(&'a str),
    Profile(&'a str),
    Effort(&'a str),
    Approval(Option<ApprovalMode>),
    Compact,
    Undo(NonZeroUsize),
    Save,
    Sessions,
    Search(&'a str),
    Mcp,
    Cost,
    Vault(VaultAction, Option<&'a str>),
    Usb,
    Clear,
    Exit,
    Help,
}

fn parse(line: &str) -> Result<Slash<'_>> {
    let (cmd, rest) = line
        .trim()
        .split_once(char::is_whitespace)
        .unwrap_or((line.trim(), ""));
    let arg = rest.trim();
    let bad = || PocketError::Config("invalid slash command; see /help");
    Ok(match cmd {
        "/model" => Slash::Model(arg),
        "/profile" => Slash::Profile(arg),
        "/effort" => Slash::Effort(arg),
        "/approval" => Slash::Approval(match arg {
            "" => None,
            "auto" => Some(ApprovalMode::Auto),
            "ask" => Some(ApprovalMode::Ask),
            _ => return Err(bad()),
        }),
        "/search" if !arg.is_empty() => Slash::Search(arg),
        "/vault" => {
            let mut words = arg.split_whitespace();
            let action = VaultAction::parse(words.next().unwrap_or("status"))?;
            let profile = words.next();
            if let Some(id) = profile {
                if !matches!(action, VaultAction::Set | VaultAction::Delete)
                    || words.next().is_some()
                {
                    return Err(bad());
                }
                check_id(id)?;
            }
            Slash::Vault(action, profile)
        }
        "/undo" if arg.is_empty() => Slash::Undo(NonZeroUsize::MIN),
        "/undo" if arg.bytes().all(|b| b.is_ascii_digit()) => Slash::Undo(
            arg.parse::<NonZeroUsize>()
                .ok()
                .filter(|v| v.get() <= MAX_CHECKPOINTS)
                .ok_or_else(bad)?,
        ),
        _ if !arg.is_empty() => return Err(bad()),
        "/compact" => Slash::Compact,
        "/save" => Slash::Save,
        "/sessions" => Slash::Sessions,
        "/mcp" => Slash::Mcp,
        "/cost" => Slash::Cost,
        "/usb" => Slash::Usb,
        "/clear" => Slash::Clear,
        "/exit" => Slash::Exit,
        "/help" => Slash::Help,
        _ => return Err(bad()),
    })
}

fn auto_target(scope: &ApprovalScope) -> String {
    let mut text = if let Some(hop) = &scope.destination {
        format!("https://{}{}", safe(hop.host()), safe(hop.path_query()))
    } else if let Some(mcp) = &scope.mcp_server {
        safe(&mcp.alias)
    } else if let Some(cmd) = &scope.command_summary {
        safe(cmd)
    } else if let Some(path) = scope.paths.first() {
        let mut first = safe(&path.to_string_lossy());
        if scope.paths.len() > 1 {
            first.push_str(&format!(" (+{} more)", scope.paths.len() - 1));
        }
        first
    } else {
        String::new()
    };
    if text.len() > 320 {
        text.truncate(text.floor_char_boundary(320));
        text.push_str("...");
    }
    text
}

fn approval_prompt(risk: ToolRisk, high_risk: bool) -> (&'static str, bool) {
    if high_risk {
        ("Allow this high-risk command ONCE? [y/N] ", true)
    } else if risk == ToolRisk::Shell {
        ("Allow once or deny [y/N] ", true)
    } else {
        (
            "Once, deny, or always this session [y/n/a] (default n) ",
            false,
        )
    }
}

fn consent(answer: &str, once_only: bool) -> ApprovalDecision {
    match answer {
        "y" | "yes" => ApprovalDecision::AllowOnce,
        "a" | "always" if !once_only => ApprovalDecision::AllowForSession,
        _ => ApprovalDecision::Deny,
    }
}

impl ApprovalGate for Terminal {
    fn decide(&mut self, request: ApprovalRequest<'_>) -> Result<ApprovalDecision> {
        use ApprovalDecision::{AllowOnce, Deny};
        let scope = request.scope;
        if scope.risk != request.spec.risk || scope.tool != request.spec.name {
            return Ok(Deny);
        }
        let high_risk = scope.danger_reason.is_some();
        if !high_risk && scope.risk == ToolRisk::ReadOnly && !scope.mutating {
            return Ok(AllowOnce);
        }
        if self.mode != Mode::Chat {
            return Ok(if self.yes && !high_risk {
                AllowOnce
            } else {
                Deny
            });
        }
        if let Some(reason) = &scope.danger_reason {
            self.err(format_args!(
                "\n[HIGH-RISK] {} blocked by safety rule: {}\n",
                safe(&scope.tool),
                safe(reason)
            ))?;
        } else if self.yes || self.approval_mode == ApprovalMode::Auto {
            self.err(format_args!(
                "  [auto] {}: {}\n",
                safe(&scope.tool),
                auto_target(scope)
            ))?;
            return Ok(AllowOnce);
        } else {
            self.err(format_args!("\nApprove {}?\n", safe(&scope.tool)))?;
        }
        let label = if scope.risk == ToolRisk::Shell {
            "cwd"
        } else {
            "path"
        };
        for path in &scope.paths {
            self.err(format_args!(
                "  {label}: {}\n",
                safe(&path.to_string_lossy())
            ))?;
        }
        if let Some(hop) = &scope.destination {
            self.err(format_args!(
                "  https://{}{} pinned to {}\n",
                safe(hop.host()),
                safe(hop.path_query()),
                hop.addr()
            ))?;
        }
        if let Some(mcp) = &scope.mcp_server {
            self.err(format_args!("  server: {}\n", safe(&mcp.alias)))?;
        } else if let Some(summary) = &scope.command_summary {
            self.err(format_args!("  cmd: {}\n", safe(summary)))?;
        }
        if high_risk || matches!(scope.risk, ToolRisk::Shell | ToolRisk::Mcp) {
            self.err(format_args!(
                "External programs run with your rights and cannot be undone.\n"
            ))?;
        }
        let (prompt, once_only) = approval_prompt(scope.risk, high_risk);
        Ok(consent(&self.answer(format_args!("{prompt}"))?, once_only))
    }
}

impl Interface for Terminal {
    fn prompt_deadline(&mut self, deadline: Option<Instant>) {
        self.deadline = deadline;
    }

    fn launch(&mut self, alias: &str, cfg: &McpServerConfig, _generation: u64) -> Result<bool> {
        if self.mode != Mode::Chat {
            return Ok(self.yes);
        }
        if self.yes || self.approval_mode == ApprovalMode::Auto {
            self.err(format_args!("  [auto] launch MCP {}\n", safe(alias)))?;
            return Ok(true);
        }
        self.confirm(format_args!(
            "Launch MCP {} from {}?\nExternal programs run with your rights and cannot be undone.",
            safe(alias),
            safe(&cfg.command.to_string_lossy())
        ))
    }

    fn emit(&mut self, event: CliEvent) -> Result<()> {
        if self.mode == Mode::Json {
            return self.out(format_args!("{}", exec::frame(&event)?));
        }
        match event {
            CliEvent::TextDelta { text } => self.text_delta(&text),
            CliEvent::Error { message, .. } => self.err(format_args!("{}\n", safe(&message))),
            _ if self.mode != Mode::Chat => Ok(()),
            CliEvent::Retry {
                attempt,
                delay_ms,
                status,
            } => self.err(format_args!(
                "\nHTTP {status}, retry {attempt} in {delay_ms} ms\n"
            )),
            CliEvent::ToolCall { name, .. } => self.err(format_args!("\nTool {}\n", safe(&name))),
            CliEvent::ToolResult {
                call_id,
                is_error,
                truncated,
            } if is_error || truncated => self.err(format_args!(
                "Result {} error={is_error} truncated={truncated}\n",
                safe(&call_id)
            )),
            CliEvent::Compacted { before, after } => {
                self.line(format_args!("Context {before} -> {after} messages"))
            }
            _ => Ok(()),
        }
    }
}

pub(super) fn cost(ui: &mut Terminal, ledger: &CostLedger) -> Result<()> {
    let u = ledger.usage;
    let pico = ledger.known_cost_pico_usd;
    ui.line(format_args!("Requests {} input={} cache_read={} cache_write_5m={} cache_write_1h={} cache_write_unknown={} output={} (reasoning={})\nKnown USD {}.{:012} missing_usage={} missing_price={}",
        ledger.requests,u.input,u.cache_read,u.cache_write_5m,u.cache_write_1h,u.cache_write_unknown,u.output,u.reasoning,
        pico/1_000_000_000_000,pico%1_000_000_000_000,ledger.missing_usage,ledger.missing_price))
}

fn undo(
    ui: &mut Terminal,
    checkpoints: &dyn CheckpointStore,
    n: NonZeroUsize,
    timeout: u64,
) -> Result<()> {
    let preview = checkpoints.preview_undo(n)?;
    ui.line(format_args!(
        "Undo {} transactions in generation {}",
        preview.ids.len(),
        preview.workspace_generation
    ))?;
    for id in &preview.ids {
        ui.line(format_args!("  checkpoint {id}"))?;
    }
    for path in &preview.paths {
        ui.line(format_args!("  {}", safe(&path.to_string_lossy())))?;
    }
    if !ui.confirm(format_args!("Restore these paths?"))? {
        return Err(PocketError::Denied);
    }
    let restored = checkpoints.undo(
        &preview,
        RunControl {
            cancelled: &CANCELLED,
            deadline: Instant::now() + Duration::from_millis(timeout),
        },
    )?;
    if restored != preview.ids {
        return Err(PocketError::Conflict);
    }
    for path in &preview.paths {
        ui.line(format_args!("Restored {}", safe(&path.to_string_lossy())))?;
    }
    Ok(())
}

fn switch(app: &mut App, ui: &mut Terminal, value: &str, profile_only: bool) -> Result<()> {
    let current = &app.cfg.providers[&app.profile];
    if value.is_empty() {
        return ui.line(format_args!(
            "Profile {} model {}",
            app.profile,
            safe(&current.model)
        ));
    }
    let mut cfg = app.cfg.clone();
    let mut profile = app.profile.clone();
    if cfg.providers.contains_key(value) {
        profile = value.into();
        cfg.active_provider = Some(profile.clone());
    } else if profile_only {
        return Err(PocketError::Config("unknown profile"));
    } else {
        if value.len() > 256 {
            return Err(PocketError::Config("invalid model"));
        }
        super::override_model(
            cfg.providers
                .get_mut(&profile)
                .ok_or(PocketError::Config("unknown profile"))?,
            value,
        );
    }
    cfg.validate()?;
    let next = &cfg.providers[&profile];
    if profile == app.profile && next == current {
        return Ok(());
    }
    let old = current
        .base_url
        .as_deref()
        .unwrap_or(current.kind.canonical_origin());
    let new = next
        .base_url
        .as_deref()
        .unwrap_or(next.kind.canonical_origin());
    app.agent.reset();
    app.agent.retry_pending(&mut app.store)?;
    let messages = &app.store.snapshot().messages;
    if !messages.is_empty() {
        if canonicalize_origin(old)?.base() != canonicalize_origin(new)?.base()
            && !ui.confirm(format_args!(
                "Transfer visible history and tool data from {} to {}?",
                safe(old),
                safe(new)
            ))?
        {
            return Err(PocketError::Denied);
        }
        let (clean, _permit) = agent::transfer(messages, &app.runtime.memory)?;
        app.store.append(SessionRecord::Context {
            at_ms: agent::now_ms(),
            messages: clean,
        })?;
    }
    app.invalidate_route()?;
    app.cfg = cfg;
    app.profile = profile;
    ui.line(format_args!(
        "Switched to {} / {}",
        app.profile,
        safe(&app.cfg.providers[&app.profile].model)
    ))
}

fn slash(app: &mut App, ui: &mut Terminal, cmd: Slash<'_>) -> Result<()> {
    match cmd {
        Slash::Help => ui.line(format_args!("{HELP}")),
        Slash::Approval(mode) => {
            if let Some(mode) = mode {
                ui.approval_mode = mode;
            }
            let mode = match ui.approval_mode {
                ApprovalMode::Auto => "auto",
                ApprovalMode::Ask if ui.yes => "ask (--yes auto-approves ordinary tools)",
                ApprovalMode::Ask => "ask",
            };
            ui.line(format_args!(
                "Approval mode: {mode} (high-risk blacklist always asks, {} custom rules)",
                app.cfg.danger_patterns.len()
            ))
        }
        Slash::Model(value) => switch(app, ui, value, false),
        Slash::Profile(value) => switch(app, ui, value, true),
        Slash::Effort(value) => {
            if !value.is_empty() {
                let level = effort(value)?;
                app.invalidate_route()?;
                app.cfg
                    .providers
                    .get_mut(&app.profile)
                    .ok_or(PocketError::Config("unknown profile"))?
                    .effort = level;
            }
            ui.line(format_args!(
                "Effort {}",
                safe(
                    app.cfg.providers[&app.profile]
                        .effort
                        .as_deref()
                        .unwrap_or("default")
                )
            ))
        }
        Slash::Compact => app.request(ui, None),
        Slash::Undo(n) => {
            app.agent.reset();
            let result = undo(
                ui,
                app.agent.checkpoints.as_ref(),
                n,
                app.cfg.limits.tool_timeout_ms,
            );
            for path in app.agent.checkpoints.stats().degraded_paths {
                ui.err(format_args!(
                    "Recovery required for {}\n",
                    safe(&path.to_string_lossy())
                ))?;
            }
            result
        }
        Slash::Save => {
            if app.runtime.persistence.state() == PersistenceState::Ephemeral {
                return ui.line(format_args!("Ephemeral session, RAM only"));
            }
            app.save()?;
            ui.line(format_args!("Session saved"))
        }
        Slash::Sessions => {
            ui.line(format_args!(
                "Active {}",
                app.store.snapshot().header.session_id
            ))?;
            sessions(ui, &app.runtime, SessionAction::List)
        }
        Slash::Search(query) => {
            app.agent.retry_pending(&mut app.store)?;
            for hit in app.store.search(query, 100)? {
                ui.line(format_args!("{}", safe(&hit)))?;
            }
            Ok(())
        }
        Slash::Mcp => {
            for s in app.agent.statuses() {
                let health = match s.health {
                    McpHealth::Dormant => "dormant",
                    McpHealth::Starting => "starting",
                    McpHealth::Ready => "ready",
                    McpHealth::Backoff => "backoff",
                    McpHealth::CircuitOpen => "circuit open",
                    McpHealth::Stopped => "stopped",
                };
                ui.line(format_args!(
                    "{} {} generation={} tools={} restarts={} retry_ms={} last_error={}",
                    safe(&s.alias),
                    health,
                    s.generation,
                    s.tool_count,
                    s.restarts_in_window,
                    s.retry_after.unwrap_or_default().as_millis(),
                    safe(s.last_error_code.unwrap_or("-"))
                ))?;
            }
            Ok(())
        }
        Slash::Cost => cost(ui, &app.agent.ledger),
        Slash::Vault(action, profile) => {
            if action != VaultAction::Status {
                app.invalidate();
            }
            vault_action(
                ui,
                &app.runtime,
                &mut app.vault,
                action,
                Some(profile.unwrap_or(&app.profile)),
            )
        }
        Slash::Usb => {
            let stats = app.agent.checkpoints.stats();
            super::doctor::storage(&app.runtime, ui)?;
            ui.line(format_args!(
                "Dirty={} checkpoints={}/{} undo RAM={}/{} bytes degraded={}",
                app.store.dirty() || app.agent.has_deferred(),
                stats.count,
                stats.max_count,
                stats.used_bytes,
                stats.max_bytes,
                stats.degraded_paths.len()
            ))
        }
        Slash::Clear => {
            app.agent.reset();
            app.agent.retry_pending(&mut app.store)?;
            app.store.append(SessionRecord::Context {
                at_ms: agent::now_ms(),
                messages: vec![],
            })?;
            ui.line(format_args!(
                "Context and approvals cleared. Earlier records and charges retained."
            ))
        }
        Slash::Exit => Ok(()),
    }
}

pub(super) fn run(app: &mut App, ui: &mut Terminal) -> Result<()> {
    ui.line(format_args!(
        "PocketAgent  {}  /help for commands",
        app.profile
    ))?;
    let mut warned = false;
    loop {
        CANCELLED.store(false, Ordering::Release);
        term::check_cancel()?;
        ui.out(format_args!("> "))?;
        let Some(line) = term::console_line(INPUT_LIMIT)? else {
            return Ok(());
        };
        let input = line.trim();
        if input.is_empty() {
            continue;
        }
        let result = if input.starts_with('/') {
            match parse(input) {
                Ok(Slash::Exit) => {
                    if app.runtime.persistence.state() != PersistenceState::Ephemeral {
                        if let Err(e) = app.save() {
                            ui.err(format_args!("Save failed. {e}\n"))?;
                            if !ui.confirm(format_args!("Exit and lose any unsaved changes?"))? {
                                continue;
                            }
                        }
                    }
                    return Ok(());
                }
                Ok(cmd) => slash(app, ui, cmd),
                Err(e) => Err(e),
            }
        } else {
            let result = app.request(ui, Some(line));
            if !ui.failed() {
                super::both(result, ui.line(format_args!("")))
            } else {
                result
            }
        };
        if let Err(e) = result {
            if ui.failed() {
                return Err(e);
            }
            ui.err(format_args!("{e}\n"))?;
        }
        if !warned
            && app.store.dirty()
            && !matches!(
                app.runtime.persistence.state(),
                PersistenceState::Writable(_)
            )
        {
            warned = true;
            ui.err(format_args!(
                "Session changes are in RAM only. Storage is not writable.\n"
            ))?;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn approval_commands_and_consent_are_explicit() {
        assert!(matches!(parse("/approval"), Ok(Slash::Approval(None))));
        assert!(matches!(
            parse("/approval auto"),
            Ok(Slash::Approval(Some(ApprovalMode::Auto)))
        ));
        assert!(matches!(
            parse("/approval ask"),
            Ok(Slash::Approval(Some(ApprovalMode::Ask)))
        ));
        assert!(parse("/approval yes").is_err());
        assert!(parse("/approval auto ask").is_err());
        for answer in ["y", "yes"] {
            assert_eq!(consent(answer, true), ApprovalDecision::AllowOnce);
            assert_eq!(consent(answer, false), ApprovalDecision::AllowOnce);
        }
        for answer in ["a", "always"] {
            assert_eq!(consent(answer, true), ApprovalDecision::Deny);
            assert_eq!(consent(answer, false), ApprovalDecision::AllowForSession);
        }
        for answer in ["", "n", "no", "yep", "all", "??y", "?yes", "?a"] {
            assert_eq!(consent(answer, true), ApprovalDecision::Deny);
            assert_eq!(consent(answer, false), ApprovalDecision::Deny);
        }
    }

    #[test]
    fn ask_mode_only_offers_session_consent_when_usable() {
        for high_risk in [false, true] {
            let (prompt, once_only) = approval_prompt(ToolRisk::Shell, high_risk);
            assert!(prompt.ends_with("[y/N] "));
            if !high_risk {
                assert_eq!(prompt, "Allow once or deny [y/N] ");
            }
            assert_eq!(consent("y", once_only), ApprovalDecision::AllowOnce);
            assert_eq!(consent("a", once_only), ApprovalDecision::Deny);
            assert_eq!(consent("always", once_only), ApprovalDecision::Deny);
        }
        for risk in [ToolRisk::Write, ToolRisk::Network, ToolRisk::Mcp] {
            let (prompt, once_only) = approval_prompt(risk, false);
            assert!(prompt.contains("[y/n/a]"));
            assert_eq!(consent("a", once_only), ApprovalDecision::AllowForSession);
        }
    }

    #[test]
    fn launch_auto_only_applies_to_chat() {
        let cfg = McpServerConfig {
            command: "server".into(),
            args: vec![],
            enabled: true,
        };
        let mut ui = Terminal::new(Mode::Chat);
        assert!(ui.launch("local", &cfg, 0).unwrap());
        for mode in [Mode::Exec, Mode::Json, Mode::Local] {
            let mut ui = Terminal::new(mode);
            assert!(!ui.launch("local", &cfg, 0).unwrap());
            ui.yes = true;
            assert!(ui.launch("local", &cfg, 0).unwrap());
        }
    }

    #[test]
    fn command_grammar_and_undo_bounds() {
        for s in [
            "/help",
            "/exit",
            "/sessions",
            "/vault lock",
            "/mcp",
            "/save",
            "/effort low",
            "/clear",
            "/model",
            "/undo 64",
            "/profile p",
        ] {
            assert!(parse(s).is_ok());
        }
        assert!(matches!(
            parse("/vault set new"),
            Ok(Slash::Vault(VaultAction::Set, Some("new")))
        ));
        assert!(parse("/vault set p key").is_err());
        assert!(matches!(parse("/undo"),Ok(Slash::Undo(n)) if n.get()==1));
        assert!(matches!(parse("/undo 2"),Ok(Slash::Undo(n)) if n.get()==2));
        assert!(matches!(parse("/usb"), Ok(Slash::Usb)));
        assert!(matches!(parse("/cost"), Ok(Slash::Cost)));
        assert!(matches!(parse("/compact"), Ok(Slash::Compact)));
        assert!(matches!(parse("/model demo"), Ok(Slash::Model("demo"))));
        assert!(matches!(parse("/search a b"), Ok(Slash::Search("a b"))));
        for s in [
            "/undo 0",
            "/undo -1",
            "/undo 65",
            "/cost now",
            "/usb X",
            "/search",
            "/bad",
        ] {
            assert!(parse(s).is_err());
        }
    }
}
