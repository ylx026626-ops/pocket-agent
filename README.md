# PocketAgent

English | [简体中文](README_CN.md)

A **~2 MB, 100% pure-Rust, zero-C-dependency** portable AI agent CLI harness built for three real-world environments: **Windows USB flash drives**, **low-RAM Linux servers**, and **zero-trace ephemeral sessions** via a zero-dependency Node.js HTTPS relay.

- **Single tiny binary**: ~2.03 MiB on Windows x64 GNU, ~2.41 MiB static PIE on Linux x86-64 `musl` (0 dynamic library dependencies, no UPX, no Tokio/Reqwest/OpenSSL/SQLite/ripgrep).
- **Sub-millisecond startup & < 2 MiB RSS on Linux**: measured `0.82 ms` median startup and `1.75 MiB` peak RSS across short CLI commands on a 964 MiB GCP `e2-micro` (Debian 13).
- **4 native streaming LLM protocols**: OpenAI Responses, OpenAI Chat Completions (and compatible endpoints), Google Gemini, and Anthropic Messages — built on pure-Rust HTTP/1.1 + `rustls` + `rustls-rustcrypto`.
- **Practical safety & UX**: RAM-first `usb_safe` flash protection, encrypted `Vault v1` (PBKDF2-HMAC-SHA256 + ChaCha20-Poly1305) + optional `keys.json`, default chat `auto` approval with an unbypassable high-risk shell danger blacklist, workspace sandbox, SSRF-hardened `web_fetch`, zero-Git in-memory `/undo [N]`, native Windows `ReadConsoleW` CJK/IME line editing, and a managed `stdio` MCP client.

---

## Highlights & Measured Baseline

| Metric | Windows x64 GNU | Linux x86-64 `musl` (964 MiB `e2-micro`) |
| --- | ---: | ---: |
| Current release binary (0.1.0) | 2,131,456 B (~2.03 MiB) | 2,528,144 B (~2.41 MiB) |
| Runtime dependencies | 7 Windows system DLLs | Static PIE, 0 shared libraries |
| `version` cold start (median, 20 runs) | 8.99 ms | **0.82 ms** |
| `doctor` / `--portable doctor` (median, 20 runs) | 12.86 / 18.67 ms | **1.37 / 1.41 ms** |
| Peak memory across short CLI commands | 5.43 MiB working set | **1,796 KiB (1.75 MiB) RSS** |
| Automated test suite | **385 Rust tests** + **12 Relay tests** (0 failed) | + 21 native Linux isolation tests |

> Cold-start latency and RSS figures are from the Phase 5/6 reference measurements (when binaries were 2.00 MiB / 2.38 MiB before adding `keys.json`, the high-risk shell blacklist, and native Windows `ReadConsoleW`). Memory numbers cover short diagnostic/benchmark runs, not long chats or external tools. See [docs/BENCHMARKS.md](docs/BENCHMARKS.md) and [docs/THREAT_MODEL_AND_SIZE_REPORT.md](docs/THREAT_MODEL_AND_SIZE_REPORT.md) for full methodology.

---

## Three Deployment Modes

| Mode | Entry Point | Data & Trace Footprint |
| --- | --- | --- |
| **Windows USB Portable** | Put `pocket-agent.exe` + empty `.pocket-portable` on a USB drive | Self-contained in `<exe_dir>/.pocket/`, defaults to `usb_safe` (0 random writes during turns) |
| **Linux Server (Static `musl`)** | Copy static `pocket-agent` to any x86-64 Linux host (or use `scripts/deploy_linux.sh`) | Uses `$HOME/.pocket/`, defaults to `per_turn` journal + atomic gzip archive on exit |
| **Zero-Trace Ephemeral Relay** | Self-host `relay/server.mjs` (zero npm deps) behind HTTPS reverse proxy | One-line PowerShell/Bash bootstrap; verifies binary SHA-256, keeps upstream API keys on server, revokes 4h memory token & wipes temp dir on exit |

### 1. Windows USB Portable Quick Start

Place `pocket-agent.exe` and an empty `.pocket-portable` marker file in the same directory on your USB drive, then run from PowerShell:

```powershell
.\pocket-agent.exe version
.\pocket-agent.exe doctor
.\pocket-agent.exe bench
```

Create `.pocket\config.json` (UTF-8 without BOM), store your API key in the encrypted Vault, and start chatting:

```powershell
$dir = Join-Path (Get-Location) '.pocket'
$cfg = Join-Path $dir 'config.json'
if (-not (Test-Path -LiteralPath $cfg)) {
    [void][IO.Directory]::CreateDirectory($dir)
    $model = Read-Host 'Model ID'
    $profile = @{ kind = 'openai_responses'; model = $model; context_window = 32768; max_output_tokens = 2048 }
    $json = @{ storage = 'usb_safe'; active_provider = 'main'; providers = @{ main = $profile } } | ConvertTo-Json -Depth 5
    [IO.File]::WriteAllText($cfg, $json, [Text.UTF8Encoding]::new($false))
}
.\pocket-agent.exe doctor --check-net
.\pocket-agent.exe vault set main
.\pocket-agent.exe chat
```

- In `usb_safe` mode, turns accumulate in RAM with **0 writes to the USB drive** until `/save` or `/exit`. Always exit cleanly before unplugging.
- For read-only USB drives or strict zero-write runs, pass `--portable --ephemeral`.
- Host zero-pollution covers PocketAgent's own config, keys, and sessions; OS prefetch, paging, shell history, and approved workspace edits still leave normal OS traces.

### 2. Linux Server & Scriptable `exec` Mode

On a Linux host without `.pocket-portable`, PocketAgent uses `$HOME/.pocket/`:

```bash
umask 077
mkdir -p "$HOME/.pocket"
cat > "$HOME/.pocket/config.json" <<'JSON'
{
  "active_provider": "main",
  "providers": {
    "main": {
      "kind": "openai_responses",
      "model": "YOUR_MODEL_ID",
      "context_window": 32768,
      "max_output_tokens": 2048
    }
  },
  "limits": { "parallelism": 2 }
}
JSON
./pocket-agent doctor --check-net
./pocket-agent vault set main
./pocket-agent chat
```

For non-interactive pipelines (`exec` reads environment keys and never prompts for Vault unlock):

```bash
printf '%s\n' 'Summarize the README and list key commands' |
  OPENAI_API_KEY="$OPENAI_API_KEY" ./pocket-agent --ephemeral --workspace "$PWD" exec --json
```

To deploy and verify a static Linux release over SSH:

```bash
DEPLOY_HOST=your-server.example.com DEPLOY_USER=your-user bash scripts/deploy_linux.sh
ssh your-user@your-server.example.com 'cd ~/pocket-agent && ./verify_linux.sh'
```

### 3. Self-Hosted Zero-Trace Ephemeral Relay (`relay/`)

`relay/server.mjs` is a zero-dependency Node.js v22+ server that lets you launch PocketAgent on a temporary machine with a single command while **never sending real upstream API keys to the client**:

1. Generate a salted `scrypt` passphrase hash:
   ```bash
   node relay/hash-passphrase.mjs --generate
   ```
2. Place `pocket-agent.exe` and Linux `pocket-agent` in your `bin_dir` (e.g. `/var/lib/pocket-relay/bin/`). Atomic replacement (`mv`) refreshes SHA-256 automatically.
3. Create a private `config.json` (`chmod 600`):
   ```json
   {
     "route_prefix": "/p",
     "public_base_url": "https://relay.example.com/p",
     "passphrase_scrypt": "scrypt$16384$8$1$<salt_hex>$<digest_hex>",
     "bin_dir": "/var/lib/pocket-relay/bin",
     "session_ttl_seconds": 14400,
     "max_sessions": 16,
     "default_provider": "main",
     "upstreams": {
       "main": {
         "url": "https://api.openai.com/v1/chat/completions",
         "api_key": "YOUR_UPSTREAM_API_KEY",
         "model": "YOUR_MODEL_ID",
         "context_window": 128000,
         "max_output_tokens": 8192
       }
     }
   }
   ```
4. Start the relay bound to loopback (`127.0.0.1:18789` by default) behind your HTTPS reverse proxy (e.g. Caddy or Nginx):
   ```bash
   RELAY_CONFIG=/etc/pocket-relay/config.json node relay/server.mjs
   ```
5. On any client machine, bootstrap an ephemeral session:
   - **Windows PowerShell**: `irm https://relay.example.com/p | iex`
   - **Linux / macOS Bash**: `curl -fsSL https://relay.example.com/p/sh | bash`

On exit, the bootstrap script immediately calls `POST /logout` to revoke the session token, truncates temporary `keys.json`, and deletes the temporary `%TEMP%\pa-*` / `/tmp/tmp.*` folder.

---

## Models, Credentials & Trust Boundaries

| Native Streaming Protocol | `kind` | Default Host | Non-Portable Env Var |
| --- | --- | --- | --- |
| OpenAI Responses | `openai_responses` | `api.openai.com` | `OPENAI_API_KEY` |
| OpenAI Chat Completions & compatible relays | `openai_chat` | `api.openai.com` | `OPENAI_API_KEY` |
| Google Gemini | `gemini` | `generativelanguage.googleapis.com` | `GEMINI_API_KEY` |
| Anthropic Messages | `anthropic` | `api.anthropic.com` | `ANTHROPIC_API_KEY` |

- **Credential sources**:
  - **Encrypted Vault (`secrets.enc`)**: PBKDF2-HMAC-SHA256 (600,000 iterations) + ChaCha20-Poly1305; decrypted keys live in `Zeroizing` RAM buffers.
  - **Optional passwordless `keys.json`**: Plain JSON map (`{"profile_id": "api-key"}`) inside `.pocket/keys.json` for trusted machines or ephemeral relay tokens.
  - **Environment variables**: Used in non-portable mode (portable mode intentionally ignores host API key env vars).
- **Custom endpoints (`base_url`)**: Specify an HTTPS origin (and optional path prefix without the protocol version suffix, e.g. omit `/v1` for `openai_chat`). Non-default origins require confirmation in chat or `--allow-origin URL` in `exec`, unless the profile explicitly sets `"trusted_origin": true`.
- **Proxies**: Supports `--proxy http://host:port`, config proxy, standard proxy env vars, Windows system proxy, and `NO_PROXY`.

---

## Built-in Tools, Approval Policy & `/undo`

| Tool | Capabilities & Guardrails |
| --- | --- |
| `read_file` | Line-range text reading with binary guard and UTF-8 safe output cap |
| `search_files` | Pure-Rust multi-threaded literal / glob / regex search; skips `.git`, symlinks, binaries, and common build dirs |
| `apply_patch` | Supports Codex-style `*** Begin Patch` (`Update`/`Add`/`Delete`) and search-replace edits with atomic writes and in-memory checkpoints |
| `shell` | Adaptive PowerShell / Git Bash / cmd / Bash / sh; timeout & output caps; full process-tree kill via Win32 Job Object or POSIX PGID; strips secrets from child env |
| `web_fetch` | Dial-time SSRF protection (blocks loopback, RFC1918, link-local, metadata IPs, IPv4-mapped IPv6), pinned-IP dialing, redirect re-verification, HTML text extraction |
| `mcp` | Managed `stdio` JSON-RPC 2.0 client (`initialize`, `tools/list`, `tools/call`) with restart backoff and `/mcp` inspection |

- **Approval policy**:
  - Interactive `chat` defaults to `approval_mode: "auto"` for ordinary tools (switch anytime with `/approval ask` or `"approval_mode": "ask"` in `config.json`).
  - **High-risk shell danger blacklist**: Destructive disk/partition commands, recursive system-root deletions, credential-file reads, and user-configured `danger_patterns` ALWAYS require an explicit one-time `[y/N]` confirmation in chat (never cached for the session, never bypassed by `--yes`) and are unconditionally denied in headless `exec` mode.
- **Zero-Git `/undo [N]`**: Every built-in file mutation captures a gzip-compressed pre-mutation snapshot in a bounded RAM ring (up to 64 transactions / 2 MiB total). Preview and atomically roll back without Git; note that `shell` and external MCP actions cannot be undone by checkpoints.

---

## CLI & Slash Commands

| CLI Command | Description |
| --- | --- |
| `chat` (default) | Start interactive streaming chat |
| `exec [--json] [--allow-origin URL] [PROMPT]` | One-shot execution (reads up to 256 KiB UTF-8 stdin when `PROMPT` is omitted) |
| `help` · `version` · `doctor [--check-net]` · `bench [--write]` | Diagnostics and read-only (or explicit `--write`) I/O benchmarking |
| `vault status \| set [PROFILE] \| rotate \| delete [PROFILE] \| recover` | Manage encrypted `secrets.enc` |
| `sessions list \| search TEXT \| show ID` | Inspect archived `.jsonl.gz` sessions and usage ledger |
| `migrate-codex [--source DIR] list \| search TEXT \| export ID` | Read-only search/export of Codex rollout sessions into compact archives |

Common flags: `--portable`, `--ephemeral`, `--workspace DIR`, `--profile ID`, `--model PROFILE_OR_NAME`, `--effort LEVEL`, `--proxy URL`, `--no-color`, `--yes`, and `--`. Exit codes: `0` ok, `1` runtime error, `2` config/argument error, `130` cancelled.

| In-Chat Command | Purpose |
| --- | --- |
| `/profile [ID]` · `/model [PROFILE or NAME]` · `/effort [LEVEL]` | Switch profile, model, or reasoning effort |
| `/approval [auto\|ask]` | View or toggle ordinary tool approval mode |
| `/compact` · `/clear` · `/cost` | Compact context, clear active context/approvals, inspect token/cost ledger |
| `/usb` · `/save` · `/sessions` · `/search TEXT` | Check storage policy, flush dirty session, list/search sessions |
| `/undo [N]` · `/mcp` · `/vault [...]` | Roll back patches, inspect MCP servers, unlock/lock/manage Vault |
| `/help` · `/exit` | Show commands, flush & exit cleanly |

---

## Building & Testing from Source

Requires Rust (`edition = 2021`, verified on Rust `1.101.0`) and Node.js `v22+` (only for `relay/`).

> **Important**: Leave `RUSTFLAGS` and `CARGO_ENCODED_RUSTFLAGS` **unset** so Cargo preserves the target flags in [.cargo/config.toml](.cargo/config.toml) (`getrandom_backend="windows_legacy"` on Windows GNU and self-contained `rust-lld` linking on Linux `musl`).

```powershell
# Format, unit + integration + 50 offline eval tests, and strict Clippy
cargo fmt --all -- --check
cargo test --locked
cargo clippy --locked --all-targets -- -D warnings

# Zero-dependency relay unit & security tests (Node.js v22+)
node --test relay/server.test.mjs

# Dual-target release builds (Windows GNU + static Linux musl)
cargo build --release --locked --target x86_64-pc-windows-gnu
cargo build --release --locked --target x86_64-unknown-linux-musl
cargo clippy --locked --target x86_64-unknown-linux-musl --all-targets -- -D warnings
```

On Linux/macOS native hosts, run `cargo build --release --locked` and `cargo test --locked` directly.

---

## Security Audits & Architecture Docs

Following [Phase 1B architecture review](docs/audits/phase1b_architecture_review.md), PocketAgent completed three rounds of multi-model adversarial red-team audits ([Round 1](docs/audits/round1_redteam.md) · [Round 2](docs/audits/round2_redteam.md) · [Round 3](docs/audits/round3_redteam.md)) resolving all P0/P1 findings (**0 open P0 / 0 open P1**), plus a [50-case deterministic offline evaluation suite](evals/README.md).

- [Architecture & Contracts](docs/ARCHITECTURE.md)
- [Technical Specification](docs/SPEC.md)
- [Threat Model & Binary Size Report](docs/THREAT_MODEL_AND_SIZE_REPORT.md)
- [Benchmarks & Verification](docs/BENCHMARKS.md)
- [Linux Deploy Script](scripts/deploy_linux.sh) · [Linux Verify Script](scripts/verify_linux.sh)

## License

Released under the [MIT License](LICENSE).
