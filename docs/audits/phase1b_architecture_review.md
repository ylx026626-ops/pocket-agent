# Phase 1B architecture review · Phase 1C dispositions

2026-12-30 · PocketAgent 0.1.0 · Rust 1.101.0

**Ready for Phase 2 worktrees.** This record consolidates the GPT max and Gemini Neon XHigh findings supplied in the Phase 1C brief. IDs follow the brief's groups. The [architecture](../ARCHITECTURE.md) and compiled module roots freeze the choices. The runtime work in the last column belongs to S1–S4. No new independent audit or production acceptance is implied.

## P0 and P1 resolutions

| Findings | Implemented or frozen in Phase 1C | Integration evidence still required |
|---|---|---|
| GPT P0-01, Gemini P0 · TLS | Client-only provider disables private-key loading and excludes the two TLS 1.2 ChaCha20 suites affected by the reported short-record handling issue. Tests retain TLS 1.3 ChaCha20, TLS 1.2 AES-GCM and P-384/RSA/Ed25519 verification. Explicit TLS errors, no early data. | S2 must verify live application-level handshakes and complete streams against OpenAI, Gemini and Anthropic on Windows and Debian 13 musl. Provider remains **experimental**. |
| GPT P0-02, Gemini P1 · vault | Exact canonical HTTPS origins, session-only custom consent, grant/socket/ticket invalidation on route change. `VaultStatus`, fixed-capacity secret input, pre-KDF 600,000 check, authenticated merge preparation and 65,536-byte aggregate limit including prefixes and reserved tag space outside the limit. | S1/S4 must implement the locked disk reader, authenticated generation comparison, resealing, backup recovery, console handling and consent flow. Never initialize from a failed read. |
| GPT P0-03, P0-04, P0-07, P1-07, Gemini P1 · persistence and RAM | Live `RuntimeContext`, shared write interlock, dirty-state recovery rules, RAII memory admission and explicit portable host-write boundary. One tested atomic writer gates temp creation, streaming, sync, backup and publication. Windows retries only 5/32, Unix directory sync failure latches uncertainty. | S1/S3 must pin and recheck paths, route every write through the appropriate interlock, measure actual memory and verify USB removal and zero app-owned host writes. |
| GPT P0-05, P0-06, P0-08, P0-09, P1-05, P1-06, Gemini P0/P1 · workspace and undo | Single-use `PreparedCall` binds consent to validated identities, generation, paths, host/IP, command and server scope. Exclude internals by ID and canonical components including 8.3 names. Deny `CLOCK$` and reparse points. Full file state, preview generation, degraded paths and stats replace hash-only undo. | S3/S4 must enforce pinned capabilities and revalidation. Restore per file with compensation. Suspend mutation on unresolved failures. No multi-file power-loss atomicity. |
| Same group · child lifetime and MCP | Serialized Windows spawn with real NUL handle, SystemDrive and Job teardown before pipe joins. Linux CLOEXEC, waitid WNOWAIT, kill group before reap. Persistent `McpSupervisor` exposes generation and health, immediate ping, shutdown, no interrupted RPC replay and two restarts per rolling minute. | S3/S4 must exercise normal exit, timeout, cancellation, inherited pipes and stale grants across restart. |
| Same group · fetch | Typed `PinnedHop`, `PinnedFetch` and `FetchResponse`. Pre-DNS host restrictions, mapped IP normalization, static range tests, isolated DNS, direct numeric dialing, origin Host without default port and redirect reapproval. | S2/S3/S4 must reject mixed DNS sets and local interfaces, verify the peer, and enforce fresh approval for changed hops. No provider proxy or credentials. |
| GPT P1-01, P1-02, P1-03, P1-04, P1-08, Gemini P0/P1 · protocols and billing | Native IDs, paired tool names, refusal, scoped replay, nonempty reasoning, empty length/filter terminals and independent attempt charges. Validated Responses incomplete usage. Freeze CR/LF byte framing, nested duplicate rejection, clean HTTP completion, supported effort fields, Anthropic partial usage merges, Gemini path checks and coalesced user turns. | S2/S4 must test all four wire adapters, callback failures, interruption accounting and `Role::User` compaction. |
| Same group · session and CLI | Exact 32 lowercase hex IDs, `SessionSummary`, one-member gzip trailing-byte check, Acquire/Release cancellation, fallible CLI writes and clean BrokenPipe. | S1/S4 must exercise archive recovery, migration, pipelines and every shutdown path. |

## Optimization decisions

| Decision | Bounds and verification |
|---|---|
| 1 · Adopt selectively | Global size profile, fast `sha2`, `miniz_oxide` and `regex-lite` only. `flate2/runtime_detection` enables CRC dispatch. Measure throughput and bytes in Phase 5 before expanding overrides. |
| 2 · Adopt for providers | One clean idle socket per active route, 20 s TTL, eight in-memory TLS sessions, TCP_NODELAY and one request buffer. No ambiguous POST retry. Fetch stays isolated. |
| 3 · Adopt bounded reuse | Stream search with 32–64 KiB reads, 64 KiB lines and 4 KiB NUL check. Cap regex size/nesting. Reuse SSE and 64 KiB JSONL reader scratch. Decode escaped or ambiguous lines to preserve search results. |
| 4 · Adopt lazy initialization | `OnceLock` shares immutable roots and a ticket-free template. Route clients own ticket state. Local commands never initialize TLS. |
| 5 · Adopt with limits | 2 MiB checkpoint ring, level-1 gzip with 350 KiB active scratch and no idle encoder. Supervise one lazy persistent MCP process per enabled alias. |
| Additional controls | One 7,000,000-byte live budget. 256 KiB arguments including patch JSON, 64 KiB per result and 256 KiB per batch. Default workers `min(available_parallelism, 4)`, at least 1 MiB stack per worker. Measure actual RSS and LTO impact later. |

## Verification at the freeze

All required `--locked` gates passed. The [command list](../ARCHITECTURE.md#10-budgets-and-acceptance) includes extra release builds and musl test linking.

| Target | Check / Clippy all targets with warnings denied | Unit tests | Direct / active dependencies | Release scaffold |
|---|---|---|---:|---:|
| Windows x86_64 GNU | Pass / pass | 35 passed, 0 failed or ignored | 13 / 88 | 237,056 bytes |
| Linux x86_64 musl | Pass / pass | Linked with `--no-run` | 14 / 89 | 371,272 bytes |

Counts exclude the root and deduplicate package name and version across normal and build edges. Both trees have zero `cc`, `ring`, `aws-lc-rs`, `openssl-sys`, `tokio` and `reqwest`. The 111 locked dependencies include inactive optional packages such as `rustls-webpki`'s `ring` and its `cc` dependency. Reverse-tree checks confirmed both are inactive.

Windows ran 23 shared type tests, 9 atomic tests, 2 TLS tests and 1 vault merge test. Formatting passed. The Windows scaffold prints `pocket-agent 0.1.0`. The Linux ELF has no PT_INTERP or DT_NEEDED. Linking the tests exposed a missing static musl `renameat2` wrapper. The create-only path now invokes `SYS_renameat2` with `RENAME_NOREPLACE` and fails closed on unsupported systems. WSL could not mount its Ubuntu disk (`HCS/E_ACCESSDENIED`), so Linux execution remains unverified. Scaffold sizes do not establish integrated size, RAM, startup or USB performance.
