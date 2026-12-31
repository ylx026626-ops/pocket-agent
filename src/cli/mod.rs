//! Hand-written CLI. Local inspection never constructs an agent or a provider.
mod bench;
mod chat;
mod doctor;
mod exec;
mod term;

use crate::{
    agent::{self, both, Agent, Model, Server},
    config, llm, mcp, session, tools,
    types::*,
    vault::Vault,
};
use std::collections::HashSet;
use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use term::{safe, Mode, Terminal, CANCELLED};

const INPUT_LIMIT: usize = 256 * 1024;
const HELP: &str =
    "pocket-agent [options] [chat | version | doctor [--check-net] | bench [--write]]
  exec [--json] [--allow-origin URL] [PROMPT]   (or bounded UTF-8 stdin)
  vault status | set [PROFILE] | rotate | delete [PROFILE] | recover
  sessions list | search TEXT | show ID
  migrate-codex [--source DIR] [list | search TEXT | export ID]
Options: --portable --ephemeral --workspace DIR --profile ID --model PROFILE_OR_NAME
         --effort LEVEL --proxy URL --no-color --yes -- (literal arguments)
Chat auto-approves ordinary tools by default. Use /approval ask to review them.
--yes approves ordinary tools and MCP launches. High-risk commands always require chat confirmation.
Custom exec origins require an exact --allow-origin or trusted_origin on the selected profile.
--model selects a matching profile, otherwise overrides its model and clears custom pricing.
Vault unlock and lock are chat commands. Recovery restores the authenticated backup.
Sessions show displays validated visible history and costs, including partial-data warnings.";

#[derive(Default)]
struct Options {
    portable: bool,
    ephemeral: bool,
    workspace: Option<PathBuf>,
    profile: Option<String>,
    model: Option<String>,
    effort: Option<String>,
    proxy: Option<String>,
    no_color: bool,
    yes: bool,
    origin: Option<String>,
}

enum Command {
    Help,
    Version,
    Doctor(bool),
    Bench(bool),
    Chat,
    Exec {
        json: bool,
        prompt: Option<String>,
    },
    Vault(VaultAction, Option<String>),
    Sessions(SessionAction),
    Migrate {
        source: Option<PathBuf>,
        query: String,
        export: Option<String>,
    },
}

#[derive(Clone, Copy, PartialEq)]
enum VaultAction {
    Status,
    Unlock,
    Lock,
    Set,
    Rotate,
    Delete,
    Recover,
}

impl VaultAction {
    fn parse(word: &str) -> Result<Self> {
        Ok(match word {
            "status" => Self::Status,
            "unlock" => Self::Unlock,
            "lock" => Self::Lock,
            "set" => Self::Set,
            "rotate" => Self::Rotate,
            "delete" => Self::Delete,
            "recover" => Self::Recover,
            _ => return Err(PocketError::Config("invalid vault action")),
        })
    }
}

enum SessionAction {
    List,
    Search(String),
    Show(String),
}

fn check_id(id: &str) -> Result<()> {
    if !valid_local_name(id) {
        return Err(PocketError::Config("invalid profile id"));
    }
    Ok(())
}

fn effort(level: &str) -> Result<Option<String>> {
    match level {
        "off" | "default" => Ok(None),
        "none" | "minimal" | "low" | "medium" | "high" | "xhigh" | "max" => {
            Ok(Some(level.to_owned()))
        }
        _ => Err(PocketError::Config("invalid effort")),
    }
}

fn word(value: OsString) -> Result<String> {
    value
        .into_string()
        .ok()
        .filter(|s| !s.trim().is_empty() && s.len() <= INPUT_LIMIT)
        .ok_or(PocketError::Config("expected a nonempty UTF-8 argument"))
}

fn parse(args: Vec<OsString>) -> Result<(Options, Command)> {
    let mut opts = Options::default();
    if args
        .iter()
        .take_while(|s| *s != OsStr::new("--"))
        .any(|s| s == "--help" || s == "-h")
    {
        return Ok((opts, Command::Help));
    }
    let mut args = args.into_iter();
    let mut seen = HashSet::new();
    let mut positional = Vec::new();
    let (mut literal, mut json, mut network, mut write) = (false, false, false, false);
    let (mut source, mut query, mut export) = (None, None, None);
    while let Some(arg) = args.next() {
        if !literal && arg == "--" {
            literal = true;
            continue;
        }
        if literal || !arg.as_encoded_bytes().starts_with(b"-") {
            positional.push(word(arg)?);
            continue;
        }
        let option = word(arg)?;
        if !seen.insert(option.clone()) {
            return Err(PocketError::Config("repeated option"));
        }
        let mut value = || {
            args.next()
                .filter(|v| !v.is_empty() && !v.as_encoded_bytes().starts_with(b"--"))
                .ok_or(PocketError::Config("missing option value"))
        };
        match option.as_str() {
            "--portable" => opts.portable = true,
            "--ephemeral" => opts.ephemeral = true,
            "--workspace" => opts.workspace = Some(value()?.into()),
            "--no-color" => opts.no_color = true,
            "--yes" => opts.yes = true,
            "--profile" => {
                let id = word(value()?)?;
                check_id(&id)?;
                opts.profile = Some(id);
            }
            "--model" => {
                let model = word(value()?)?;
                if model.contains(char::is_control) || model.len() > 256 {
                    return Err(PocketError::Config("invalid model"));
                }
                opts.model = Some(model);
            }
            "--effort" => {
                let level = word(value()?)?;
                effort(&level)?;
                opts.effort = Some(level);
            }
            "--proxy" => {
                let proxy = word(value()?)?;
                let host = proxy.strip_prefix("http://").unwrap_or("");
                if host.is_empty()
                    || host.contains(['@', '/', '?', '#', '\\'])
                    || !host.bytes().all(|b| b.is_ascii_graphic())
                {
                    return Err(PocketError::Config(
                        "expected HTTP proxy without credentials",
                    ));
                }
                opts.proxy = Some(proxy);
            }
            "--allow-origin" => {
                let url = word(value()?)?;
                let origin = canonicalize_origin(&url)?;
                if !origin.secure {
                    return Err(PocketError::Config("invalid origin"));
                }
                opts.origin = Some(origin.base());
            }
            "--check-net" => network = true,
            "--write" => write = true,
            "--json" => json = true,
            "--source" => source = Some(PathBuf::from(value()?)),
            "--search" => query = Some(word(value()?)?),
            "--export" => export = Some(word(value()?)?),
            _ => return Err(PocketError::Config("unknown option; see --help")),
        }
    }
    let words: Vec<_> = positional.iter().map(String::as_str).collect();
    let cmd = words.first().copied().unwrap_or("chat");
    if (json || opts.origin.is_some()) && cmd != "exec"
        || network && cmd != "doctor"
        || write && cmd != "bench"
        || (source.is_some() || query.is_some() || export.is_some()) && cmd != "migrate-codex"
    {
        return Err(PocketError::Config("option does not apply to command"));
    }
    let command = match words.as_slice() {
        [] | ["chat"] => Command::Chat,
        ["help"] => Command::Help,
        ["version"] => Command::Version,
        ["doctor"] => Command::Doctor(network),
        ["bench"] => Command::Bench(write),
        ["exec"] => Command::Exec { json, prompt: None },
        ["exec", p] => Command::Exec {
            json,
            prompt: Some((*p).into()),
        },
        ["vault", "unlock" | "lock"] => {
            return Err(PocketError::Config(
                "use /vault unlock or /vault lock in chat",
            ))
        }
        ["vault", action] => Command::Vault(VaultAction::parse(action)?, None),
        ["vault", action @ ("set" | "delete"), id] if opts.profile.is_none() => {
            check_id(id)?;
            Command::Vault(VaultAction::parse(action)?, Some((*id).into()))
        }
        ["sessions", "list"] => Command::Sessions(SessionAction::List),
        ["sessions", "search", q] => Command::Sessions(SessionAction::Search((*q).into())),
        ["sessions", "show", id] if valid_session_id(id) => {
            Command::Sessions(SessionAction::Show((*id).into()))
        }
        ["migrate-codex", rest @ ..] => {
            match rest {
                [] => {}
                ["list"] if query.is_none() && export.is_none() => {}
                ["search", q] if query.is_none() && export.is_none() => query = Some((*q).into()),
                ["export", id] if export.is_none() => export = Some((*id).into()),
                _ => return Err(PocketError::Config("invalid migration action")),
            }
            if export.as_deref().is_some_and(|id| !valid_migration_id(id)) {
                return Err(PocketError::Config("invalid export id"));
            }
            Command::Migrate {
                source,
                query: query.unwrap_or_default(),
                export,
            }
        }
        _ => {
            return Err(PocketError::Config(
                "invalid command or arguments; see --help",
            ))
        }
    };
    if opts.model.is_some()
        && matches!(command, Command::Vault(action, _) if action != VaultAction::Status)
    {
        return Err(PocketError::Config("use --profile for vault mutations"));
    }
    Ok((opts, command))
}

fn exit_code(error: Option<&PocketError>, broken: bool) -> ExitCode {
    if broken {
        return ExitCode::SUCCESS;
    }
    match error {
        None => ExitCode::SUCCESS,
        Some(PocketError::Config(_)) => ExitCode::from(2),
        Some(PocketError::Cancelled) => ExitCode::from(130),
        Some(PocketError::Combined(primary, _) | PocketError::SubmissionUncertain(primary)) => {
            exit_code(Some(primary), false)
        }
        _ => ExitCode::FAILURE,
    }
}

pub(crate) fn read_secret(label: &str, key: bool) -> Result<zeroize::Zeroizing<String>> {
    let mut ui = Terminal::new(Mode::Local);
    ui.enable(true, false)?;
    let value = ui.secret(label, key);
    ui.restore()?;
    value
}

fn configure(cfg: &mut Config, opts: &Options) -> Result<()> {
    if let Some(id) = &opts.profile {
        cfg.active_provider = Some(id.clone());
    }
    let mut literal = opts.model.as_deref();
    if let Some(profile) = literal.filter(|id| cfg.providers.contains_key(*id)) {
        cfg.active_provider = Some(profile.into());
        literal = None;
    }
    if literal.is_some() || opts.effort.is_some() {
        let provider = cfg
            .active_provider
            .as_ref()
            .and_then(|id| cfg.providers.get_mut(id))
            .ok_or(PocketError::Config("select a configured profile"))?;
        if let Some(model) = literal {
            override_model(provider, model);
        }
        if let Some(level) = &opts.effort {
            provider.effort = effort(level)?;
        }
    }
    cfg.validate()
}

fn override_model(provider: &mut ProviderConfig, model: &str) {
    if provider.model != model {
        provider.model = model.into();
        provider.pricing = None;
    }
}

pub fn run(mut args: impl Iterator<Item = OsString>) -> ExitCode {
    let first = args.next();
    let mut rest = args.peekable();
    if first.as_deref() == Some(OsStr::new("version")) && rest.peek().is_none() {
        use std::io::Write;
        return match writeln!(
            std::io::stdout().lock(),
            "pocket-agent {}",
            env!("CARGO_PKG_VERSION")
        ) {
            Err(e) if e.kind() != std::io::ErrorKind::BrokenPipe => ExitCode::FAILURE,
            _ => ExitCode::SUCCESS,
        };
    }
    let args = first.into_iter().chain(rest);
    let args: Vec<_> = args.collect();
    let wants_json = args
        .iter()
        .take_while(|s| *s != OsStr::new("--"))
        .any(|s| s == "--json");
    let parsed = parse(args);
    let json = wants_json && !matches!(parsed, Ok((_, Command::Help)));
    let mut ui = Terminal::new(if json { Mode::Json } else { Mode::Local });
    let mut ledger = CostLedger::default();
    let result = parsed.and_then(|(opts, command)| dispatch(opts, command, &mut ui, &mut ledger));
    let restored = ui.restore();
    let result = both(result, restored);
    let output = if ui.failed() {
        Ok(())
    } else if json {
        exec::finish(&mut ui, result.as_ref().err(), ledger)
    } else if let Err(e) = &result {
        ui.err(format_args!("{e}\n"))
    } else {
        Ok(())
    };
    exit_code(output.err().or_else(|| result.err()).as_ref(), ui.broken())
}

fn dispatch(
    opts: Options,
    command: Command,
    ui: &mut Terminal,
    ledger: &mut CostLedger,
) -> Result<()> {
    ui.mode = match command {
        Command::Version => {
            return ui.line(format_args!("pocket-agent {}", env!("CARGO_PKG_VERSION")))
        }
        Command::Help => return ui.line(format_args!("{HELP}")),
        Command::Chat => Mode::Chat,
        Command::Exec { json: true, .. } => Mode::Json,
        Command::Exec { .. } => Mode::Exec,
        _ => Mode::Local,
    };
    ui.enable(opts.no_color, opts.yes)?;
    let (runtime, mut cfg) = config::resolve(
        opts.workspace.as_deref().unwrap_or(Path::new(".")),
        opts.portable,
        opts.ephemeral,
    )?;
    // Vault profile names can be provisioned before a provider exists.
    if !matches!(command, Command::Vault(..)) {
        configure(&mut cfg, &opts)?;
    }
    match command {
        Command::Doctor(net) => doctor::run(&runtime, &cfg, opts.proxy.as_deref(), net, ui),
        Command::Bench(write) => bench::run(&runtime, &cfg, opts.proxy.as_deref(), write, ui),
        Command::Vault(action, id) => {
            let mut vault = Vault::open(&runtime)?;
            let action = vault_action(
                ui,
                &runtime,
                &mut vault,
                action,
                id.as_deref()
                    .or(opts.profile.as_deref())
                    .or(cfg.active_provider.as_deref()),
            );
            vault.lock();
            action
        }
        Command::Sessions(action) => sessions(ui, &runtime, action),
        Command::Migrate {
            source,
            query,
            export,
        } => {
            let source = match source {
                Some(path) => path,
                None => session::default_codex_source()?,
            };
            if export.is_some() {
                require_write(&runtime)?;
            }
            for hit in session::migrate_codex(&runtime, &source, &query, export.as_deref())? {
                ui.line(format_args!("{}", safe(&hit)))?;
            }
            Ok(())
        }
        Command::Chat | Command::Exec { .. } => {
            let mut app = App::open(runtime, cfg, opts, ui)?;
            let result = match command {
                Command::Exec { prompt, .. } => exec::run(&mut app, ui, prompt),
                _ => chat::run(&mut app, ui),
            };
            *ledger = app.agent.ledger;
            let shutdown = app.shutdown();
            both(result, shutdown)
        }
        _ => Ok(()),
    }
}

fn require_write(runtime: &RuntimeContext) -> Result<()> {
    match runtime.persistence.state() {
        PersistenceState::Writable(_) => Ok(()),
        _ => Err(PocketError::ReadOnly),
    }
}

fn published(outcome: PublicationOutcome) -> Result<()> {
    match outcome {
        PublicationOutcome::Committed => Ok(()),
        PublicationOutcome::Uncertain => Err(PocketError::Tool(
            "commit uncertain; reopen and verify before retrying",
        )),
        PublicationOutcome::Unchanged => {
            Err(PocketError::Tool("publication failed; changes not saved"))
        }
    }
}

fn new_passphrase(ui: &mut Terminal) -> Result<zeroize::Zeroizing<String>> {
    let first = ui.secret("New passphrase", false)?;
    if first != ui.secret("Confirm passphrase", false)? {
        return Err(PocketError::Config("passphrases differ"));
    }
    Ok(first)
}

fn vault_action(
    ui: &mut Terminal,
    rt: &RuntimeContext,
    vault: &mut Vault,
    action: VaultAction,
    id: Option<&str>,
) -> Result<()> {
    match action {
        VaultAction::Status => {
            let status = vault.status();
            return ui.line(format_args!(
                "Vault present={} unlocked={} profiles={}",
                status.exists_on_disk,
                status.unlocked,
                status.profiles.len()
            ));
        }
        VaultAction::Unlock => {
            if vault.uses_keyfile() {
                *vault = Vault::open(rt)?;
            }
            if !vault.uses_keyfile() {
                vault.unlock(ui.secret("Passphrase", false)?)?;
            }
        }
        VaultAction::Lock => vault.lock(),
        VaultAction::Set => {
            require_write(rt)?;
            let profile = id.ok_or(PocketError::Config("supply a profile id"))?;
            check_id(profile)?;
            let pass = if vault.status().exists_on_disk {
                ui.secret("Passphrase", false)?
            } else {
                new_passphrase(ui)?
            };
            let key = ui.secret("API key", true)?;
            published(vault.set(profile, key, pass)?)?;
        }
        VaultAction::Rotate => {
            require_write(rt)?;
            let old = ui.secret("Current passphrase", false)?;
            published(vault.rotate(old, new_passphrase(ui)?)?)?;
        }
        VaultAction::Delete => {
            require_write(rt)?;
            let profile = id.ok_or(PocketError::Config("supply a profile id"))?;
            check_id(profile)?;
            published(vault.delete(profile, ui.secret("Passphrase", false)?)?)?;
        }
        VaultAction::Recover => {
            require_write(rt)?;
            published(vault.recover_backup(ui.secret("Backup passphrase", false)?)?)?;
        }
    }
    ui.line(format_args!("Vault action completed"))
}

fn sessions(ui: &mut Terminal, rt: &RuntimeContext, action: SessionAction) -> Result<()> {
    match action {
        SessionAction::Search(q) => {
            for hit in session::search(rt, &q, 100)? {
                ui.line(format_args!("{}", safe(&hit)))?;
            }
        }
        SessionAction::Show(id) => {
            let loaded = session::load_partial(rt, &id)?;
            ui.line(format_args!(
                "{} created={} updated={} messages={}",
                id,
                loaded.header.created_at_ms,
                loaded.updated_at_ms,
                loaded.messages.len()
            ))?;
            if let Some(warning) = loaded.warning {
                ui.err(format_args!(
                    "Warning: partial session ({})\n",
                    safe(warning)
                ))?;
            }
            for message in &loaded.messages {
                for block in &message.content {
                    let text = match block {
                        ContentBlock::Text { text, .. } | ContentBlock::Refusal(text) => text,
                        ContentBlock::ToolResult(r) => &r.output,
                        _ => continue,
                    };
                    if !text.is_empty() {
                        ui.line(format_args!("{:?}  {}", message.role, safe(text)))?;
                    }
                }
            }
            chat::cost(ui, &loaded.ledger)?;
        }
        SessionAction::List => {
            for s in session::list(rt, 100)? {
                ui.line(format_args!(
                    "{} created={} updated={} messages={} requests={} partial={}",
                    safe(&s.header.session_id),
                    s.header.created_at_ms,
                    s.updated_at_ms,
                    s.message_count,
                    s.ledger.requests,
                    s.partial
                ))?;
            }
        }
    }
    Ok(())
}

fn confirm_route<'a>(
    ui: &mut Terminal,
    route: &'a CredentialBinding,
    origin: Option<&str>,
    trusted_origin: bool,
) -> Result<Option<&'a CredentialBinding>> {
    authorize_route(route, ui.mode, origin, trusted_origin, || {
        ui.confirm(format_args!(
            "Release the key for {} to {} (proxy {})?",
            safe(&route.profile),
            safe(&route.base_url),
            route
                .proxy
                .as_deref()
                .map(safe)
                .unwrap_or_else(|| "direct".into())
        ))
    })
}

fn authorize_route<'a>(
    route: &'a CredentialBinding,
    mode: Mode,
    origin: Option<&str>,
    trusted_origin: bool,
    ask: impl FnOnce() -> Result<bool>,
) -> Result<Option<&'a CredentialBinding>> {
    let confirmed = if route.base_url == route.kind.canonical_origin() {
        None
    } else {
        let allowed = match mode {
            Mode::Chat => trusted_origin || ask()?,
            Mode::Exec | Mode::Json => trusted_origin || origin == Some(&route.base_url),
            Mode::Local => false,
        };
        if !allowed {
            return Err(PocketError::Denied);
        }
        Some(route)
    };
    route.authorize(confirmed)?;
    Ok(confirmed)
}

struct App {
    runtime: RuntimeContext,
    workspace: std::sync::Arc<tools::Workspace>,
    cfg: Config,
    options: Options,
    profile: String,
    vault: Vault,
    store: session::Store,
    agent: Agent,
    client: Option<(CredentialBinding, Box<dyn LlmProvider>)>,
}

impl App {
    fn open(
        runtime: RuntimeContext,
        cfg: Config,
        options: Options,
        ui: &mut Terminal,
    ) -> Result<Self> {
        let profile = cfg
            .active_provider
            .clone()
            .ok_or(PocketError::Config("select a configured profile"))?;
        let header = session::new_header()?;
        let vault = Vault::open(&runtime)?;
        let store = session::Store::open(&runtime, header)?;
        let workspace = tools::Workspace::open(&runtime)?;
        let checkpoints = tools::checkpoints(workspace.clone())?;
        ui.approval_mode = cfg.approval_mode;
        let builtins = tools::builtins_with_rules(
            workspace.clone(),
            llm::pinned_fetch(runtime.memory.clone())?,
            &cfg.danger_patterns,
        )?;
        let agent = Agent::new(runtime.memory.clone(), cfg.limits, builtins, checkpoints);
        let mut app = Self {
            runtime,
            workspace,
            cfg,
            options,
            profile,
            vault,
            store,
            agent,
            client: None,
        };
        app.register_servers(ui)?;
        Ok(app)
    }

    fn register_servers(&mut self, ui: &mut Terminal) -> Result<()> {
        for (alias, config) in &self.cfg.mcp_servers {
            if config.enabled {
                let supervisor = match mcp::supervisor(self.workspace.clone(), alias, config) {
                    Ok(s) => s,
                    Err(e) => {
                        ui.err(format_args!(
                            "Warning: skipping MCP server {} ({})\n",
                            safe(alias),
                            e.code()
                        ))?;
                        continue;
                    }
                };
                self.agent.register(Server {
                    alias: alias.clone(),
                    config: config.clone(),
                    supervisor,
                });
            }
        }
        Ok(())
    }

    fn invalidate(&mut self) {
        self.client = None;
        self.agent.reset();
        self.vault.lock();
    }

    fn invalidate_route(&mut self) -> Result<()> {
        // Discard the old keys on a route change, but respect an explicit /vault lock.
        let reload = self.vault.uses_keyfile() && self.vault.status().unlocked;
        self.invalidate();
        if reload {
            self.vault = Vault::open(&self.runtime)?;
        }
        Ok(())
    }

    fn connect(&mut self, ui: &mut Terminal) -> Result<()> {
        let route = llm::resolve_route(
            &self.profile,
            &self.cfg.providers[&self.profile],
            self.options.proxy.as_deref(),
            self.cfg.proxy.as_deref(),
        )?;
        if let Some((current, _)) = &self.client {
            if *current == route {
                return Ok(());
            }
            self.invalidate_route()?;
        }
        let cfg = &self.cfg.providers[&self.profile];
        if route != CredentialBinding::for_route(&self.profile, cfg, route.proxy.as_deref()) {
            return Err(PocketError::Denied);
        }
        let confirmed = confirm_route(
            ui,
            &route,
            self.options.origin.as_deref(),
            cfg.trusted_origin,
        )?;
        term::check_cancel()?;
        let key = match self.vault.key(&route, cfg, confirmed) {
            Err(PocketError::VaultLocked)
                if ui.mode == Mode::Chat && !self.vault.uses_keyfile() =>
            {
                self.vault.unlock(ui.secret("Passphrase", false)?)?;
                self.vault.key(&route, cfg, confirmed)?
            }
            other => other?,
        };
        term::check_cancel()?;
        let provider = llm::build(self.runtime.memory.clone(), route.clone(), cfg, key)?;
        self.client = Some((route, provider));
        Ok(())
    }

    fn request(&mut self, ui: &mut Terminal, prompt: Option<String>) -> Result<()> {
        self.connect(ui)?;
        let (_, provider) = self.client.as_ref().ok_or(PocketError::VaultLocked)?;
        let model = Model {
            profile: &self.profile,
            cfg: &self.cfg.providers[&self.profile],
            provider: provider.as_ref(),
        };
        let result = self
            .agent
            .run(&mut self.store, model, ui, &CANCELLED, prompt);
        if ui.mode == Mode::Chat && !ui.failed() && term::check_cancel().is_err() {
            let interrupted = self.agent.interrupt();
            let cancelled = if matches!(result, Err(PocketError::Cancelled)) {
                result
            } else {
                both(result, Err(PocketError::Cancelled))
            };
            return both(cancelled, interrupted);
        }
        result
    }

    fn save(&mut self) -> Result<()> {
        let admission = self.agent.retry_pending(&mut self.store).map_err(|e| {
            if self.agent.has_deferred() {
                PocketError::UnsavedSuffix(Box::new(e))
            } else {
                e
            }
        });
        // Publishing a dirty accepted prefix is independent of suffix admission.
        let publication = if self.store.dirty() {
            require_write(&self.runtime)
                .and_then(|()| self.store.flush())
                .and_then(published)
        } else {
            Ok(())
        };
        both(admission, publication)
    }

    fn shutdown(&mut self) -> Result<()> {
        let stopped = self.agent.shutdown();
        self.invalidate();
        let saved = if self.runtime.persistence.state() == PersistenceState::Ephemeral {
            Ok(())
        } else {
            self.save()
        };
        both(saved, stopped)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn parse_args(args: &[&str]) -> Result<(Options, Command)> {
        parse(args.iter().map(OsString::from).collect())
    }

    #[test]
    fn deferred_admission_failure_still_publishes_usb_prefix() {
        struct Reject(SessionSnapshot);
        impl agent::Journal for Reject {
            fn snapshot(&self) -> &SessionSnapshot {
                &self.0
            }
            fn admit(&mut self, _: &mut Vec<SessionRecord>) -> Result<()> {
                Err(PocketError::Limit("live memory"))
            }
        }
        struct Offline;
        impl LlmProvider for Offline {
            fn stream(
                &self,
                _: &LlmRequest<'_>,
                _: &mut dyn FnMut(StreamEvent) -> Result<()>,
            ) -> GenerationReport {
                GenerationReport {
                    outcome: Err(PocketError::Timeout),
                    accounting: vec![],
                    submission_uncertain: false,
                }
            }
        }
        for shutdown in [false, true] {
            let fixture = config::tests::Fixture::new();
            let rt = fixture.runtime(StorageMode::UsbSafe);
            let cfg: Config = serde_json::from_value(serde_json::json!({
                "active_provider":"p", "providers":{"p":{"kind":"openai_chat","model":"m",
                    "context_window":32768,"max_output_tokens":128}}
            }))
            .unwrap();
            let mut ui = Terminal::new(Mode::Exec);
            let mut app = App::open(rt.clone(), cfg, Options::default(), &mut ui).unwrap();
            app.store
                .append(SessionRecord::Turn {
                    at_ms: 1,
                    messages: vec![Message::text(Role::User, "accepted")],
                    entries: vec![],
                })
                .unwrap();
            let snapshot = app.store.snapshot().clone();
            let mut reject = Reject(snapshot.clone());
            let model = Model {
                profile: "p",
                cfg: &app.cfg.providers["p"],
                provider: &Offline,
            };
            let flag = std::sync::atomic::AtomicBool::new(false);
            assert!(app
                .agent
                .run(
                    &mut reject,
                    model,
                    &mut ui,
                    &flag,
                    Some("suffix".repeat(1000))
                )
                .is_err());
            assert!(app.agent.has_deferred());
            let pressure = rt
                .memory
                .reserve(MAX_LIVE_BYTES - rt.memory.used())
                .unwrap();
            let result = if shutdown { app.shutdown() } else { app.save() };
            assert!(matches!(result, Err(PocketError::UnsavedSuffix(_))));
            assert!(!app.store.dirty());
            assert!(app.agent.has_deferred());
            drop(pressure);
            let id = &snapshot.header.session_id;
            assert!(rt
                .paths
                .data_dir
                .join("sessions")
                .join(format!("{id}.jsonl.gz"))
                .is_file());
            assert_eq!(&*session::load(&rt, id).unwrap(), &snapshot);
            app.save().unwrap();
            assert_eq!(session::load(&rt, id).unwrap().messages.len(), 2);
        }
    }

    #[test]
    fn vault_model_and_help_are_unambiguous() {
        assert!(parse_args(&["--model", "work", "vault", "delete"]).is_err());
        assert!(parse_args(&["vault", "set", "--model", "work"]).is_err());
        for flag in ["-h", "--help"] {
            assert!(matches!(
                parse_args(&["--model", flag]).unwrap().1,
                Command::Help
            ));
        }
    }

    #[test]
    fn globals_mixed_with_subcommands_and_literal_prompt() {
        let (o, c) = parse_args(&[
            "--portable",
            "--workspace",
            "目录 with spaces",
            "exec",
            "--json",
            "--ephemeral",
            "--profile",
            "p_1",
            "--model",
            "m",
            "--effort",
            "high",
            "--proxy",
            "http://proxy:8080",
            "--no-color",
            "--yes",
            "--allow-origin",
            "https://example.org/api",
            "--",
            "--json",
        ])
        .unwrap();
        assert!(o.portable && o.ephemeral && o.no_color && o.yes);
        assert_eq!(o.workspace.as_deref(), Some(Path::new("目录 with spaces")));
        assert_eq!(o.proxy.as_deref(), Some("http://proxy:8080"));
        assert_eq!(o.profile.as_deref(), Some("p_1"));
        assert_eq!(o.effort.as_deref(), Some("high"));
        assert_eq!(o.model.as_deref(), Some("m"));
        assert_eq!(o.origin.as_deref(), Some("https://example.org/api"));
        assert!(matches!(c,Command::Exec{json:true,prompt:Some(p)} if p=="--json"));
    }

    #[test]
    fn local_and_agent_commands_parse_without_initialization() {
        let command = |args: &[&str]| parse_args(args).unwrap().1;
        assert!(matches!(command(&[]), Command::Chat));
        assert!(matches!(command(&["chat"]), Command::Chat));
        assert!(matches!(command(&["version"]), Command::Version));
        assert!(matches!(command(&["vault", "--help"]), Command::Help));
        assert!(matches!(command(&["sessions", "-h"]), Command::Help));
        assert!(matches!(
            command(&["--profile", "new", "vault", "set"]),
            Command::Vault(VaultAction::Set, None)
        ));
        assert!(parse_args(&["vault", "unlock"]).is_err());
        assert!(parse_args(&["vault", "lock"]).is_err());
        let (opts, _) =
            parse_args(&["exec", "--allow-origin", "https://EXAMPLE.org:443/path/"]).unwrap();
        assert_eq!(opts.origin.as_deref(), Some("https://example.org/path"));
        assert!(matches!(command(&["--help"]), Command::Help));
        assert!(matches!(command(&["doctor"]), Command::Doctor(false)));
        assert!(matches!(
            command(&["doctor", "--check-net"]),
            Command::Doctor(true)
        ));
        assert!(matches!(command(&["bench"]), Command::Bench(false)));
        assert!(matches!(
            command(&["bench", "--write"]),
            Command::Bench(true)
        ));
        assert!(matches!(
            command(&["exec"]),
            Command::Exec {
                json: false,
                prompt: None
            }
        ));
        for action in ["status", "set", "rotate", "recover", "delete"] {
            assert!(matches!(command(&["vault", action]), Command::Vault(..)));
        }
        assert!(
            matches!(command(&["vault","set","p"]),Command::Vault(VaultAction::Set,Some(p)) if p=="p")
        );
        assert!(matches!(
            command(&["sessions", "list"]),
            Command::Sessions(SessionAction::List)
        ));
        assert!(
            matches!(command(&["sessions","search","q"]),Command::Sessions(SessionAction::Search(q)) if q=="q")
        );
        assert!(matches!(
            command(&["sessions", "show", &"0".repeat(32)]),
            Command::Sessions(SessionAction::Show(_))
        ));
        for args in [
            &["migrate-codex", "list"][..],
            &["migrate-codex", "search", "text"],
            &["migrate-codex", "export", "id-1"],
            &[
                "migrate-codex",
                "--source",
                "dir",
                "--search",
                "q",
                "--export",
                "id",
            ],
        ] {
            assert!(matches!(command(args), Command::Migrate { .. }));
        }
    }

    #[test]
    fn missing_duplicate_ambiguous_and_unsafe_values_are_rejected() {
        for args in [
            &["--unknown"][..],
            &["--workspace"],
            &["--model", "--yes"],
            &["--portable", "--portable"],
            &["--profile", "../x"],
            &["exec", "a", "b"],
            &["--effort", "unknown"],
            &["--proxy", "http://a@b"],
            &["version", "extra"],
            &["vault", "set", "p", "key"],
            &["chat", "--json"],
            &["sessions", "show", "bad"],
            &["migrate-codex", "export", "../x"],
            &["migrate-codex", "export", ""],
            &["doctor", "--write"],
            &["--json", "exec", "--json"],
            &["exec", "--allow-origin", "http://custom"],
            &["--profile", "p", "vault", "delete", "q"],
        ] {
            assert!(parse_args(args).is_err());
        }
    }

    #[test]
    fn profile_selection_precedes_literal_model_override_and_clears_stale_prices() {
        let mut cfg: Config = serde_json::from_value(serde_json::json!({
            "providers":{"p":{"kind":"openai_chat","model":"m","context_window":512,"max_output_tokens":32,
                "pricing":{"input":3,"output":4}}}
        })).unwrap();
        configure(&mut cfg, &parse_args(&["--model", "p"]).unwrap().0).unwrap();
        assert_eq!(cfg.active_provider.as_deref(), Some("p"));
        assert!(cfg.providers["p"].pricing.is_some());
        configure(&mut cfg, &parse_args(&["--model", "other"]).unwrap().0).unwrap();
        assert_eq!(cfg.providers["p"].model, "other");
        assert!(cfg.providers["p"].pricing.is_none());
    }

    #[test]
    fn trusted_origin_skips_only_the_selected_profiles_chat_prompt() {
        let cfg: Config = serde_json::from_value(serde_json::json!({
            "providers": {
                "default": {"kind":"openai_chat","model":"m","base_url":"https://relay.example/api",
                    "context_window":512,"max_output_tokens":32},
                "trusted": {"kind":"openai_chat","model":"m","base_url":"https://relay.example/api",
                    "context_window":512,"max_output_tokens":32,"trusted_origin":true}
            }
        }))
        .unwrap();
        let mut prompts = 0;
        for (id, answer, allowed) in [
            ("default", false, false),
            ("default", true, true),
            ("trusted", false, true),
        ] {
            let profile = &cfg.providers[id];
            let route = CredentialBinding::for_route(id, profile, None);
            let decision =
                authorize_route(&route, Mode::Chat, None, profile.trusted_origin, || {
                    prompts += 1;
                    Ok(answer)
                });
            if allowed {
                assert_eq!(decision.unwrap(), Some(&route));
            } else {
                assert!(matches!(decision, Err(PocketError::Denied)));
            }
        }
        assert_eq!(prompts, 2);
    }

    #[test]
    fn trusted_origin_still_requires_a_valid_route_in_chat_and_exec() {
        let mut route = CredentialBinding {
            kind: ProviderKind::OpenAiChat,
            profile: "p".into(),
            base_url: "https://relay.example/api".into(),
            proxy: None,
        };
        let no_prompt = || panic!("unexpected interactive confirmation");
        for mode in [Mode::Exec, Mode::Json] {
            assert!(matches!(
                authorize_route(&route, mode, None, false, no_prompt),
                Err(PocketError::Denied)
            ));
            assert_eq!(
                authorize_route(&route, mode, None, true, no_prompt).unwrap(),
                Some(&route)
            );
        }
        for bad in ["http://relay.example", "https://relay.example/../other"] {
            route.base_url = bad.into();
            for mode in [Mode::Chat, Mode::Exec, Mode::Json] {
                assert!(matches!(
                    authorize_route(&route, mode, None, true, no_prompt),
                    Err(PocketError::Denied)
                ));
            }
        }
    }

    #[test]
    fn keyfile_route_changes_respect_manual_lock() {
        let fixture = config::tests::Fixture::new();
        let rt = fixture.runtime(StorageMode::UsbSafe);
        std::fs::create_dir(&rt.paths.data_dir).unwrap();
        std::fs::write(rt.paths.data_dir.join("keys.json"), r#"{"p":"fixture"}"#).unwrap();
        let cfg: Config = serde_json::from_value(serde_json::json!({
            "active_provider":"p", "providers":{"p":{"kind":"openai_chat","model":"m",
                "base_url":"https://relay.example/api","trusted_origin":true,
                "context_window":32768,"max_output_tokens":128}}
        }))
        .unwrap();
        let mut ui = Terminal::new(Mode::Chat);
        let options = Options {
            proxy: Some("http://proxy.example".into()),
            ..Options::default()
        };
        let mut app = App::open(rt.clone(), cfg, options, &mut ui).unwrap();
        // Building a client does not send a request.
        app.connect(&mut ui).unwrap();
        app.invalidate_route().unwrap();
        assert!(app.client.is_none() && app.vault.status().unlocked);
        app.invalidate();
        app.invalidate_route().unwrap();
        assert!(matches!(
            app.connect(&mut ui),
            Err(PocketError::VaultLocked)
        ));
        vault_action(&mut ui, &rt, &mut app.vault, VaultAction::Unlock, None).unwrap();
        app.connect(&mut ui).unwrap();
        app.shutdown().unwrap();
        assert!(!app.vault.status().unlocked);
    }

    #[test]
    fn custom_origin_requires_exact_grant_independent_of_yes() {
        let mut ui = Terminal::new(Mode::Json);
        ui.yes = true;
        let mut route = CredentialBinding {
            kind: ProviderKind::Gemini,
            profile: "p".into(),
            base_url: "https://relay.example/api".into(),
            proxy: None,
        };
        assert!(confirm_route(&mut ui, &route, None, false).is_err());
        assert!(confirm_route(&mut ui, &route, Some("https://relay.example"), false).is_err());
        assert_eq!(
            confirm_route(&mut ui, &route, Some(&route.base_url), false).unwrap(),
            Some(&route)
        );
        route.base_url = route.kind.canonical_origin().into();
        assert_eq!(confirm_route(&mut ui, &route, None, false).unwrap(), None);
    }

    #[test]
    fn chat_defaults_to_auto_but_config_can_select_ask() {
        let mut ui = Terminal::new(Mode::Chat);
        assert_eq!(ui.approval_mode, ApprovalMode::Auto);
        let fixture = config::tests::Fixture::new();
        let cfg: Config = serde_json::from_value(serde_json::json!({
            "active_provider":"p", "providers":{"p":{"kind":"openai_chat","model":"m",
                "context_window":32768,"max_output_tokens":128}},
            "approval_mode":"ask", "danger_patterns":["publish"]
        }))
        .unwrap();
        let _app = App::open(
            fixture.runtime(StorageMode::Ephemeral),
            cfg,
            Options::default(),
            &mut ui,
        )
        .unwrap();
        assert_eq!(ui.approval_mode, ApprovalMode::Ask);
    }

    #[test]
    fn chat_auto_and_headless_yes_cannot_override_safety_checks() {
        let spec = ToolSpec {
            name: "shell".into(),
            description: String::new(),
            risk: ToolRisk::Shell,
            input_schema: serde_json::Value::Null,
        };
        let mut scope = ApprovalScope {
            workspace_identity: FileIdentity { volume: 1, file: 1 },
            workspace_generation: 0,
            tool: spec.name.clone(),
            risk: spec.risk,
            arguments_sha256: [0; 32],
            paths: vec![".".into()],
            destination: None,
            command_summary: Some("bash: echo ok".into()),
            danger_reason: None,
            mcp_server: None,
            mutating: true,
        };
        let decide = |ui: &mut Terminal, scope: &ApprovalScope| {
            ui.decide(ApprovalRequest { spec: &spec, scope }).unwrap()
        };
        let mut chat = Terminal::new(Mode::Chat);
        assert_eq!(decide(&mut chat, &scope), ApprovalDecision::AllowOnce);
        chat.approval_mode = ApprovalMode::Ask;
        chat.yes = true;
        assert_eq!(decide(&mut chat, &scope), ApprovalDecision::AllowOnce);
        scope.risk = ToolRisk::ReadOnly;
        assert_eq!(decide(&mut chat, &scope), ApprovalDecision::Deny);
        scope.risk = spec.risk;
        scope.tool = "wrong".into();
        assert_eq!(decide(&mut chat, &scope), ApprovalDecision::Deny);
        scope.tool = spec.name.clone();
        scope.danger_reason = Some("test rule".into());
        // No real stdin is needed. An interactive test runner hits the expired
        // deadline, and a redirected runner gets the default denial.
        chat.deadline = Some(std::time::Instant::now());
        for mode in [ApprovalMode::Auto, ApprovalMode::Ask] {
            chat.approval_mode = mode;
            assert!(matches!(
                chat.decide(ApprovalRequest {
                    spec: &spec,
                    scope: &scope
                }),
                Ok(ApprovalDecision::Deny) | Err(PocketError::Timeout)
            ));
        }
        for mode in [Mode::Exec, Mode::Json, Mode::Local] {
            let mut ui = Terminal::new(mode);
            for yes in [false, true] {
                ui.yes = yes;
                assert_eq!(decide(&mut ui, &scope), ApprovalDecision::Deny);
            }
        }
    }

    #[test]
    fn headless_denies_effects_and_separates_exit_status() {
        let mut ui = Terminal::new(Mode::Json);
        let spec = ToolSpec {
            name: "edit".into(),
            description: String::new(),
            risk: ToolRisk::Write,
            input_schema: serde_json::Value::Null,
        };
        let scope = ApprovalScope {
            workspace_identity: FileIdentity { volume: 0, file: 0 },
            workspace_generation: 0,
            tool: "edit".into(),
            risk: ToolRisk::Write,
            arguments_sha256: [0; 32],
            paths: vec![],
            destination: None,
            command_summary: None,
            danger_reason: None,
            mcp_server: None,
            mutating: true,
        };
        let ask = || ApprovalRequest {
            spec: &spec,
            scope: &scope,
        };
        assert_eq!(ui.decide(ask()).unwrap(), ApprovalDecision::Deny);
        ui.yes = true;
        assert_eq!(ui.decide(ask()).unwrap(), ApprovalDecision::AllowOnce);
        assert_eq!(
            exit_code(Some(&PocketError::Cancelled), false),
            ExitCode::from(130)
        );
        assert_eq!(
            exit_code(Some(&PocketError::Config("bad")), false),
            ExitCode::from(2)
        );
        assert_eq!(
            exit_code(Some(&PocketError::Denied), false),
            ExitCode::FAILURE
        );
    }
}
