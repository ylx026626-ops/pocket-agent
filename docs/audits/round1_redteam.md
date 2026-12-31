# Phase 4 Round 1 audit and fix receipt

Reviewed baseline `0fb49f1` on `main`. This receipt covers the 18 consolidated findings in `temp/task_phase4_r1_fix.md`. The input identifies four GPT max reviews (A, B, C and D) and a Gemini Neon XHigh cross-review. The individual reports were not in the checkout. The crosswalk below retains the identifiers supplied in the consolidation. Shared findings without individual identifiers are grouped by behavior.

## Review crosswalk

| Review | Findings carried into this pass |
| --- | --- |
| A | Cross-session Windows writer exclusion (A01), portable host paths (A02), vault commands and preparation errors (A03, A09), terminal limits and restoration (A06, A07), UTF-8 workspace root (A11), synthetic retries (A13). |
| B | Per-turn writer contention (B-02), Windows writer stop and queued RPC cancellation (B-05, B-06), post-mkdir failure (B-07), migration aliases (B-10), compaction batches (B-11), restart history (B-12). |
| C | Approval revocation (C04), model selection and pricing (C07), refusal and Gemini IDs (C09, C10), retries and fragmented arguments (C12, C13), compaction and input limits (C15, C16), call count and parallelism (C17, C18), vault and session CLI wiring (C19–C21). |
| D | Argument growth and JSON structural admission (D-04, D-05), duplicate output and per-token allocation (D-08), duplicate secret readers (D-12). |
| Gemini Neon XHigh | The cross-review is consolidated with the four specialist reviews. The numbered items include vault recovery (P0-4), Ctrl-C and portable host paths (P1-2, P1-3), suspended storage (P1-6), CLI gaps (P1-7, P1-8) and isolation of MCP discovery faults (P1-11). |

## Fixes by checklist number

### HTTP, TLS and destinations

1. **TCP deadline.** `src/llm/http.rs` gives a single background dial per address the remaining shared ten-second deadline. The caller polls a channel at most every 250 ms. Cancellation drops the receiver. An already running OS connect can live until its deadline, holding its stack permit. The worker sends no application data. The delayed-dial test crosses a poll boundary with a single attempt.
2. **Retryable error bodies.** The client records `Retry-After` at the end of a valid 429 or 5xx head and drops the connection immediately. Oversized, short and stalled error bodies cannot replace the status. Tests cover a 9,000-byte body, a short body claiming 65,536 bytes and an excessive server delay.
3. **HTTP field syntax.** HTAB is valid in values and trimmed with spaces. Token validation, framing conflicts and status 101 still fail closed. Ordinary 200 and 301 upgrade advertisements pass.
4. **Idle connections.** Socket errors, EOF, pending plaintext and invalid rustls state retire the connection. Unread TLS records may contain a TLS 1.3 ticket. Immediate EOF after a POST reports uncertainty without resubmission.
5. **Address selection.** `web_fetch` checks every answer for public and local address policy, including on hosts lacking the address family. A wildcard UDP bind and connect probes routing without sending a packet. The first routable validated IP is pinned. Doctor tries at most 16 next-hop addresses. A fourth redirect is refused. The redirect chain and IPv4-only route tests cover both limits.
6. **Proxy and retry classification.** Empty Windows system proxy settings select a direct route. Both retry gates require explicit 429 or 500–599. `GenerationReport.submission_uncertain` and the CLI diagnostic preserve uncertainty separately from the original timeout or cancellation. No accepted charge is invented.
7. **Credential binding.** `types::canonicalize_origin` validates the authority and prefix, normalizes scheme, host, IP spelling, default port and trailing slash, and preserves path case. Config, HTTP, binding creation, vault lookup and `--allow-origin` use the same interpretation. Profile, provider, full prefix and proxy still participate in authorization. Plain HTTP loopback remains ineligible for vault release.

### Shared memory and accounting

8. **7,000,000-byte budget.** Shell polls both pipes and process exit on the executing thread. The coordinator runs serialized barriers inline. MCP uses a 1 MiB reader for stdout and stderr and a 256 KiB writer for serialized frames. Startup checks for 2.5 MiB of operating room. The DNS worker releases the request's permit before replying and retires without an idle wait. App shutdown stops supervisors and discards provider state before final gzip publication. The checkpoint ring reserves exact slots and releases spare capacity after eviction. Add-only snapshots never initialize gzip. A shared-budget test runs a live server, shell and a 3 MiB reservation, rejects a second server under pressure and verifies the USB archive after shutdown.
9. **Regex memory.** The 32 KiB NFA ceiling and nesting limit remain. The compiled regex may contain 32 explicit captures plus group zero. Both PikeVM state sets and their capture offsets are charged per matching worker before use, including glob filters, session searches and migration redaction. A constrained-budget test rejects a large capture table and checks permit release.
10. **Transactional admission.** `Store::admit_batch` leaves the caller's records intact until validation, memory admission and journal encoding succeed. The agent restores rejected messages and charges and retains a rejected final turn by session ID for later admission. Post-commit I/O errors cannot duplicate it. The compaction prefix and context use one batch. Summary input includes its instruction in the budget, and the generation permit is released before building the replacement. Argument buffers start at 512 bytes and double up to 256 KiB. Config checks decoded structural cost before duplicate-key parsing.

### Provider streams

11. **Anthropic.** Merge and expose initial usage on `message_start`. The formerly ignored disconnect-before-delta integration test runs with the rest of the suite.
12. **Gemini.** Adjacent plain chunks coalesce. Unsigned private text is discarded before replay charging. Signed parts retain their order, including a signature with omitted text. One optional `models/` prefix is accepted consistently. The runtime's monotonic counter survives shorter contexts and provider rebuilds. A loopback test repeats the same short transcript and checks that tool IDs differ.
13. **OpenAI.** Responses validates each message item's phase separately and keeps the last explicit phase in output order for the single replay field. Argument deltas and completions require a known function item with consistent index and ID. Streamed refusals are not emitted a second time. Chat Completions and the other codecs share the bounded argument buffer.

### Publication and child processes

14. **Pinned parent.** Config, vault, session, migration and checkpoint writes supply the approved parent identity. On Unix the atomic writer compares the opened directory descriptor's device and inode before staging and uses that descriptor for publication. Path and generation checks still run before renames. A Unix regression supplies a mismatching parent and forbids entry into the writer.
15. **Platform paths.** Unix teardown signals the group first, covers a moved leader, bounds the foreground wait and transfers outstanding reaping on exceptional exits. Older Linux kernels fall back to close-on-exec descriptor flags and single-component `openat` with no-follow and identity checks. Windows constructs the attribute owner before deriving the list pointer. Workspace startup validates UTF-8 and tolerates inaccessible host environment paths while retaining write exclusions. The Windows writer mutex uses the global directory identity. Portable overlap latches read-only access in place. Vault preparation I/O uses the persistence suspension policy. Newly created directories are tracked before re-walking. Unconfirmed identities require recovery. A zero-byte add and an insertion into an empty file can be undone.
16. **MCP.** A queued frame can be claimed by either cancellation or the writer exactly once. Windows retains the writer handle, calls `CancelSynchronousIo` and bounds its wait. Failed server setup or discovery leaves healthy tools available. Ctrl-C ends interrupted sessions while retaining per-alias history and backoff. Interrupted calls are never replayed.

### Sessions and CLI

17. **Journal continuity.** Interrupted writes retry only on EINTR. The verified old length anchors the complete outstanding suffix after a writer conflict. Already suspended stores accept closed batches in RAM without disk I/O. Clear and profile changes revoke grants before persistence. Migration checks every visited source directory against the existing destination ancestors before any export write.
18. **CLI and terminals.** Authenticated vault deletion reseals the remaining map under the existing backup protocol. Explicit recovery verifies the backup. Chat supports named vault changes and owns unlock and lock. New vault profile names do not require a configured provider. Model selection prefers profile IDs and clears stale custom prices on literal changes. Session inspection loads the requested ID directly, reports valid visible content, charges and partial data, and listing warns about unreadable files. Search includes the live RAM journal and excludes that session's disk copy. A fresh benchmark skips the missing data directory. Subcommand help exits early. Terminal readers share cancellation and explicit restoration, Unix TTY reads use fd 0 after polling, and noncanonical secret input supports long keys with echo and newline echo cleared. Streaming buffers are reused. The coordinator stops before another request at 128 calls and honors explicit parallelism up to eight subject to admission.

## Verification

On `x86_64-pc-windows-gnu` with rustc 1.101.0, the Cargo bin directory was first on PATH and both `RUSTFLAGS` and `CARGO_ENCODED_RUSTFLAGS` were unset. The manifest and lockfile are unchanged.

| Command | Result |
| --- | --- |
| `cargo fmt --all -- --check` | Passed |
| `cargo test --locked` | 242 passed, 0 failed, 0 ignored |
| `cargo clippy --locked --all-targets -- -D warnings` | Passed with no warnings |
| `cargo clippy --locked --target x86_64-unknown-linux-musl --all-targets -- -D warnings` | Passed with no warnings |
| `cargo build --release --locked` | `target/release/pocket-agent.exe` is 2,070,528 bytes, below 5,000,000 |
| `cargo build --release --locked --target x86_64-unknown-linux-musl` | `target/x86_64-unknown-linux-musl/release/pocket-agent` is 2,458,768 bytes, below 5,500,000 |

Cargo reported 162 library tests, 17 isolation and MCP tests, 36 protocol tests, 16 malformed-input tests and 11 USB, vault and undo stress tests. The main binary and doctest targets reported zero cases. These are executions across targets. The protocol target also compiles the coordinator's tests. `anthropic_cut_before_message_delta_retains_message_start_usage` ran and passed.

The Windows release CLI was checked with an isolated synthetic home for nested help, chat-only unlock, a new profile reaching the locked-vault prompt, a fresh write benchmark, a torn session and an unreadable peer. The musl executable was checked for the x86-64 ELF header and absence of a program interpreter. Linux was cross-compiled and linted. Runtime checks used Windows and local fixtures. No live Linux VPS, interactive Unix TTY or external provider was exercised.

## Round 2 and 3

No P0 or P1 item in the supplied checklist is deferred. All five explicitly listed P2 items were addressed in this pass.

| Item | Resolution |
| --- | --- |
| P2-1 | Retry interrupted per-turn writes. |
| P2-2 | Handle nested help before dispatch. |
| P2-3 | Derive the Windows attribute pointer from the initialized owner. |
| P2-5 | Support empty adds and insertion into an empty file. |
| P2-9 | Release the summary generation permit before context replacement. |

The consolidation names no other P2 items. Live Linux and provider checks remain separate validation work.
