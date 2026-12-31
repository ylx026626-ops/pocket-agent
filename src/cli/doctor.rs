use super::{llm, safe, term, Terminal, Vault};
use crate::types::*;
use std::path::Path;
use std::time::Duration;

pub(super) fn storage(rt: &RuntimeContext, ui: &mut Terminal) -> Result<()> {
    let storage = match rt.paths.storage {
        StorageMode::UsbSafe => "usb_safe",
        StorageMode::PerTurn => "per_turn",
        StorageMode::Ephemeral => "ephemeral",
    };
    let state = match rt.persistence.state() {
        PersistenceState::Writable(_) => "writable",
        PersistenceState::ReadOnly => "read_only",
        PersistenceState::Removed => "removed",
        PersistenceState::CommitUncertain => "commit_uncertain",
        PersistenceState::Ephemeral => "ephemeral",
    };
    ui.line(format_args!(
        "Portable={} storage={storage} persistence={state}\nData {}\nWorkspace {}",
        rt.paths.portable,
        safe(&rt.paths.data_dir.to_string_lossy()),
        safe(&rt.paths.workspace.to_string_lossy())
    ))
}

#[cfg(windows)]
fn ram_mb() -> Option<u64> {
    #[repr(C)]
    struct MemoryStatus {
        len: u32,
        load: u32,
        total_phys: u64,
        avail_phys: u64,
        total_page: u64,
        avail_page: u64,
        total_virtual: u64,
        avail_virtual: u64,
        avail_extended: u64,
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn GlobalMemoryStatusEx(status: *mut MemoryStatus) -> i32;
    }
    // The Windows API requires dwLength and initializes all remaining fields.
    unsafe {
        let mut status: MemoryStatus = std::mem::zeroed();
        status.len = size_of::<MemoryStatus>() as u32;
        (GlobalMemoryStatusEx(&mut status) != 0).then_some(status.total_phys / 1_000_000)
    }
}

#[cfg(unix)]
fn ram_mb() -> Option<u64> {
    let pages = unsafe { libc::sysconf(libc::_SC_PHYS_PAGES) };
    let bytes = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    u64::try_from(pages)
        .ok()?
        .checked_mul(u64::try_from(bytes).ok()?)
        .map(|b| b / 1_000_000)
}

fn shell() -> &'static str {
    #[cfg(windows)]
    let choices = {
        use std::{env, path::PathBuf};

        let root = PathBuf::from(
            env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into()), // project-os: allow-drive-path
        );
        let programs = PathBuf::from(
            env::var_os("ProgramFiles").unwrap_or_else(|| r"C:\Program Files".into()), // project-os: allow-drive-path
        );
        [
            ("pwsh", programs.join(r"PowerShell\7\pwsh.exe")),
            (
                "Windows PowerShell",
                root.join(r"System32\WindowsPowerShell\v1.0\powershell.exe"),
            ),
            ("Git Bash", programs.join(r"Git\bin\bash.exe")),
            ("cmd", root.join(r"System32\cmd.exe")),
        ]
    };
    #[cfg(unix)]
    let choices = [("bash", "/bin/bash"), ("sh", "/bin/sh")];
    choices
        .iter()
        .find_map(|(name, path)| Path::new(path).is_file().then_some(*name))
        .unwrap_or("unavailable")
}

pub(super) fn environment(
    rt: &RuntimeContext,
    cfg: &Config,
    proxy: Option<&str>,
    ui: &mut Terminal,
) -> Result<Option<CredentialBinding>> {
    storage(rt, ui)?;
    ui.line(format_args!(
        "CPU={} RAM={} MB shell={} memory_budget={}/{} bytes",
        std::thread::available_parallelism().map_or(1, |p| p.get()),
        ram_mb().map_or_else(|| "unknown".into(), |v| v.to_string()),
        shell(),
        rt.memory.used(),
        MAX_LIVE_BYTES
    ))?;
    let Some(profile) = &cfg.active_provider else {
        ui.line(format_args!("No active profile, proxy unresolved"))?;
        return Ok(None);
    };
    let route = llm::resolve_route(
        profile,
        &cfg.providers[profile],
        proxy,
        cfg.proxy.as_deref(),
    )?;
    let source = if route.proxy.is_none() {
        "direct or bypassed"
    } else if proxy.is_some() {
        "CLI"
    } else if cfg.proxy.is_some() {
        "configuration"
    } else {
        ["HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"]
            .into_iter()
            .find(|name| std::env::var_os(name).is_some())
            .unwrap_or("system")
    };
    ui.line(format_args!("Proxy source {source}"))?;
    Ok(Some(route))
}

pub(super) fn run(
    rt: &RuntimeContext,
    cfg: &Config,
    proxy: Option<&str>,
    net: bool,
    ui: &mut Terminal,
) -> Result<()> {
    let route = environment(rt, cfg, proxy, ui)?;
    let vault = Vault::open(rt)?.status();
    ui.line(format_args!(
        "Vault present={} unlocked={}",
        vault.exists_on_disk, vault.unlocked
    ))?;
    if net {
        let route = route.ok_or(PocketError::Config("network check needs an active profile"))?;
        let _tls = crate::platform::tls_config(crate::platform::TlsRoute::Provider)?;
        // A reachability test only. No credentials, HTTP requests or bypassing
        // the selected proxy to test the downstream server.
        let (url, scheme, port) = match &route.proxy {
            Some(p) => (p.as_str(), "http://", 80),
            None => (route.base_url.as_str(), "https://", 443),
        };
        let authority = url
            .strip_prefix(scheme)
            .and_then(|s| s.split('/').next())
            .filter(|s| !s.is_empty())
            .ok_or(PocketError::Config("invalid check endpoint"))?;
        let addr = Authority::parse(authority, port)?;
        let control = RunControl {
            cancelled: &term::CANCELLED,
            deadline: std::time::Instant::now() + Duration::from_secs(5),
        };
        llm::check_tcp(&addr, control, &rt.memory)?;
        ui.line(format_args!(
            "TLS configuration ready. TCP connection to next hop succeeded. No API request sent."
        ))?;
    }
    Ok(())
}
