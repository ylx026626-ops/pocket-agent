# PocketAgent Core — Rust Technical Specification (SPEC.md)

## 1. Mission
Build **PocketAgent** (`pocket-agent`), a zero-bloat, pure-Rust, CLI-first portable AI Agent Harness engineered for two real-world deployment targets:
1. **USB Boot-Drive Mode (Windows x64)**: Plug into any unfamiliar Windows PC with zero runtime dependencies (no Python, no Node, no VC++ redistributable, no external `rg`), leaving zero trace on the host OS, protecting slow USB flash drives via RAM-first zero-random-IO execution, and safeguarding API keys inside an encrypted local vault.
2. **Cloud Server Mode (Linux x64 static `musl`)**: Drop a single static binary onto any Linux VPS (Ubuntu/Debian/Alpine, including 2 GB RAM instances) over SSH and run with identical CLI, config, and compressed session format.

## 2. Hard Quantitative Budgets (Automated CI/Gate Enforced)
- **Language & Build**: Rust (`stable`, zero C/C++ build dependencies unless strictly cross-verified; `opt-level = "z"`, `lto = "fat"`, `codegen-units = 1`, `panic = "abort"`, `strip = true`).
- **Binary Size (unpacked release binary)**:
  - Windows `pocket-agent.exe`: target **2.0–5.0 MB** (hard ceiling **< 8.0 MB**, no UPX packing required).
  - Linux `pocket-agent-linux` (`musl` static): target **2.5–5.5 MB** (hard ceiling **< 8.0 MB**).
- **Runtime Memory (Windows Private Working Set)**: Idle / active chat **< 15 MB** (target **5–12 MB**, zero GC).
- **Cold Start Latency**: `pocket-agent version` / `pocket-agent doctor` **< 25 ms** (target **< 10 ms**).
- **USB Flash Protection (`usb_safe` mode)**: **0 random writes / 0 temp files / 0 SQLite WAL** on the USB drive during an entire session; sequential append per turn (default) or single atomic gzip flush on `/save` & exit (`usb_safe`), plus `--ephemeral` zero-write RAM-only mode.
- **Zero Host Pollution**: When `.pocket-portable` exists alongside the executable (or `--portable` is passed), 100% of config, vault, and session data stays inside `<exe_dir>/.pocket/`; zero writes to host `%APPDATA%`, `%USERPROFILE%`, or Windows Registry.

## 3. Core Capabilities (Bash-First Minimalist Philosophy)
- **REQ-VAULT-01 (Encrypted Secret Vault)**: Pure-Rust key derivation (Argon2id / PBKDF2-HMAC-SHA256) + AEAD (ChaCha20-Poly1305 / AES-256-GCM) storing provider API keys in `.pocket/secrets.enc`. Prompts once per session on USB, decrypts strictly into RAM, and zeroes sensitive memory buffers on drop/exit. Supports standard env-var mode on trusted cloud servers.
- **REQ-LLM-01 (Multi-Provider Native Streaming)**: Full SSE streaming + tool calling for **OpenAI Responses API**, **OpenAI Chat Completions API** (and compatible relays), **Google Gemini Native API**, and **Anthropic Messages API**, with proxy support (`--proxy`, `HTTPS_PROXY`, system proxy), jittered exponential backoff retries on 429/5xx, and exact token + cost ledger.
- **REQ-AGENT-01 (Parallel Tool Harness & Compaction)**: Bounded parallel tool execution, deterministic tool-result ordering, per-tool timeout, runaway loop guard, and context-window Auto-Compaction that strictly preserves `tool_call`/`tool_result` pairing invariants.
- **REQ-TOOLS-01 (Sharp Bash-First Built-in Toolset)**:
  - `shell`: Adaptive shell detection (PowerShell / Git Bash / cmd on Windows; bash / sh on Linux), Windows Job Object / POSIX PGID full process-tree kill on timeout/cancel, head+tail output cap, scrubbed sensitive env vars.
  - `read_file`: Line-range slicing, binary guard, UTF-8 safe byte cap.
  - `apply_patch`: Both Codex-style `*** Begin Patch` (`Update`/`Add`/`Delete`) and search/replace edits, atomic temp-file + replace writes.
  - `search_files`: Pure-Rust concurrent directory walk + literal/glob/regex search (skips `.git`, `node_modules`, binaries; zero external `rg`).
  - `web_fetch`: Dial-time SSRF protection (blocks loopback/RFC1918/link-local/metadata IPs), byte cap, HTML-to-text extraction.
  - The workspace sandbox canonicalizes symlinks and `..` and checks Windows device and UNC paths.
  - Interactive chat defaults to `approval_mode: "auto"` for ordinary tools. Use `/approval ask` to prompt for writes, network access, MCP and shell commands. Shell approvals apply once `[y/N]`. Other tool prompts also offer session consent `[y/n/a]`.
  - Shell commands matching the built-in blacklist or `danger_patterns` always require explicit one-time confirmation `[y/N]` in chat, even with `--yes`. Headless runs deny these commands and require `--yes` for other actions that need approval.
- **REQ-TOOLS-02 (Zero-Git In-Memory Checkpoint & `/undo`)**: Before any mutating filesystem tool (`apply_patch`, `write_file`, file deletion) modifies the host workspace, the harness SHALL capture a compact gzip-compressed pre-mutation snapshot (or created-file marker) strictly in RAM (bounded ring buffer, zero writes to the USB drive). Running `/undo` or `/undo <N>` SHALL atomically restore the last 1 or N file mutations losslessly, even in directories without Git.
- **REQ-MCP-01 (Standard MCP Client)**: JSON-RPC 2.0 MCP client over `stdio` (`initialize`, `tools/list`, `tools/call`, graceful child shutdown), dynamically bridging external MCP servers into the tool registry.
- **REQ-SESSION-01 (RAM-First Anti-Bloat Session Engine)**: Compact JSONL + `.jsonl.gz` archives, atomic write-then-rename flush (USB sudden-unplug resilient), fast in-memory full-text search across active and archived sessions, plus read-only `migrate-codex` helper to search/export `~/.codex/sessions` into compact portable archives without touching originals.
- **REQ-CLI-01 (Pure CLI + Scriptable Mode + Diagnostics)**:
  - Interactive colored terminal CLI (`chat`) with slash commands (`/model`, `/effort`, `/compact`, `/save`, `/sessions`, `/search`, `/mcp`, `/cost`, `/vault`, `/usb`, `/clear`, `/exit`).
  - Headless JSONL mode (`exec --json`) for automation/pipelines.
  - Built-in diagnostics (`doctor`, `bench`) measuring USB vs host disk I/O speed, auto-recommending `usb_safe`, verifying shell/proxy/RAM footprint.
