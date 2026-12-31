//! Shared data and object-safe interfaces for all four implementation slices.

use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::num::NonZeroUsize;
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

pub type Result<T> = std::result::Result<T, PocketError>;

pub const SESSION_VERSION: u16 = 1;
pub const MAX_WORKERS: usize = 8;
pub const MAX_CALLS_PER_BATCH: usize = 32;
pub const MAX_CHECKPOINTS: usize = 64;
pub const MAX_LIVE_BYTES: usize = 7_000_000;
pub const MAX_CHECKPOINT_BYTES: usize = 2 * 1024 * 1024;
pub const DEFAULT_CHECKPOINT_BYTES: usize = MAX_CHECKPOINT_BYTES;
pub const GZIP_SCRATCH_BYTES: usize = 350 * 1024;
pub const MIN_WORKER_STACK_BYTES: usize = 1024 * 1024;
pub const MAX_TOOL_ARGUMENT_BYTES: usize = 256 * 1024;
pub const MAX_TOOL_OUTPUT_BYTES: usize = 64 * 1024;
pub const MAX_BATCH_OUTPUT_BYTES: usize = 256 * 1024;
pub const MAX_REPLAY_BYTES: usize = 64 * 1024;
pub const MAX_VAULT_PLAINTEXT_BYTES: usize = 65_536;
pub const VAULT_ITERATIONS: u32 = 600_000;

pub fn valid_session_id(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Bounded counting sink for compact JSON, without allocating a second copy.
pub struct Counter {
    pub len: usize,
    limit: usize,
}

impl Counter {
    pub fn new(limit: usize) -> Self {
        Self { len: 0, limit }
    }
}

impl io::Write for Counter {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if data.len() > self.limit - self.len {
            return Err(io::ErrorKind::InvalidData.into());
        }
        self.len += data.len();
        Ok(data.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Hash exactly the bytes accepted by the inner writer (including short writes).
pub struct HashedWriter<W> {
    pub out: W,
    pub digest: sha2::Sha256,
}
impl<W: io::Write> io::Write for HashedWriter<W> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        use sha2::Digest;
        let n = self.out.write(bytes)?;
        self.digest.update(&bytes[..n]);
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.out.flush()
    }
}

pub fn json_bytes(value: &Value) -> usize {
    match value {
        Value::String(s) => s.capacity(),
        Value::Array(a) => {
            a.capacity() * size_of::<Value>() + a.iter().map(json_bytes).sum::<usize>()
        }
        Value::Object(o) => map_bytes(o),
        _ => 0,
    }
}

pub fn map_bytes(map: &Map<String, Value>) -> usize {
    usize::from(!map.is_empty()) * 720
        + map
            .iter()
            .map(|(k, v)| 128 + k.capacity() + json_bytes(v))
            .sum::<usize>()
}

fn optional(s: &Option<String>) -> usize {
    s.as_ref().map_or(0, String::capacity)
}

pub fn retained_messages(messages: &[Message]) -> usize {
    let mut bytes = std::mem::size_of_val(messages);
    for message in messages {
        if let Some(meta) = &message.replay {
            bytes += meta.response_items.capacity() * size_of::<ResponseItem>()
                + meta
                    .response_items
                    .iter()
                    .map(|item| optional(&item.phase))
                    .sum::<usize>();
            bytes += meta.profile.capacity() + meta.model.capacity() + optional(&meta.phase);
        }
        bytes += message.content.capacity() * size_of::<ContentBlock>();
        for block in &message.content {
            bytes += match block {
                ContentBlock::Text {
                    text,
                    thought_signature,
                } => text.capacity() + optional(thought_signature),
                ContentBlock::Refusal(text) => text.capacity(),
                ContentBlock::Reasoning {
                    id,
                    encrypted_content,
                } => id.capacity() + encrypted_content.capacity(),
                ContentBlock::ToolCall(call) => {
                    call.id.capacity()
                        + call.name.capacity()
                        + optional(&call.native_id)
                        + optional(&call.thought_signature)
                        + map_bytes(&call.arguments)
                }
                ContentBlock::ToolResult(result) => {
                    result.call_id.capacity()
                        + optional(&result.tool_name)
                        + result.output.capacity()
                }
            };
        }
    }
    bytes
}

pub(crate) fn valid_local_name(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

pub(crate) fn valid_migration_id(s: &str) -> bool {
    (1..=128).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

/// Only fixed, non-sensitive descriptions belong in errors. Never embed a request,
/// response, command, secret, or untrusted server message in an error description.
#[derive(Debug)]
pub enum PocketError {
    Io(io::Error),
    Json(serde_json::Error),
    Config(&'static str),
    VaultFormat,
    VaultLocked,
    /// A fresh process cannot attribute an invalid tag to one specific cause.
    VaultAuthentication,
    /// Only for a failed re-prompt against an already authenticated RAM copy.
    WrongPassphrase,
    VaultChanged,
    ReadOnly,
    Protocol(&'static str),
    Http(u16),
    Tls,
    Sandbox(&'static str),
    ReparsePoint,
    Denied,
    Cancelled,
    Timeout,
    Limit(&'static str),
    Conflict,
    Tool(&'static str),
    Mcp(&'static str),
    Combined(Box<Self>, Box<Self>),
    UnsavedSuffix(Box<Self>),
    SubmissionUncertain(Box<Self>),
    VaultVerification,
    ParentChanged,
    Pairing(&'static str),
}

impl PocketError {
    /// Stable codes for CLI events. Error sources are for local diagnostics only.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Combined(primary, _) => primary.code(),
            Self::UnsavedSuffix(_) => "unsaved_suffix",
            Self::SubmissionUncertain(_) => "submission_uncertain",
            Self::VaultVerification => "vault_verification",
            Self::ParentChanged => "parent_changed",
            Self::Io(_) => "io",
            Self::Json(_) => "json",
            Self::Config(_) => "config",
            Self::VaultFormat => "vault_format",
            Self::VaultLocked => "vault_locked",
            Self::VaultAuthentication => "vault_authentication",
            Self::WrongPassphrase => "wrong_passphrase",
            Self::VaultChanged => "vault_changed",
            Self::ReadOnly => "read_only",
            Self::Protocol(_) => "protocol",
            Self::Http(_) => "http",
            Self::Tls => "tls",
            Self::Sandbox(_) => "sandbox",
            Self::ReparsePoint => "reparse_point",
            Self::Denied => "denied",
            Self::Cancelled => "cancelled",
            Self::Timeout => "timeout",
            Self::Limit(_) => "limit",
            Self::Conflict => "conflict",
            Self::Tool(_) => "tool",
            Self::Mcp(_) => "mcp",
            Self::Pairing(_) => "pairing",
        }
    }
}

impl fmt::Display for PocketError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Combined(a, b) => return write!(f, "{a}. Also failed: {b}"),
            Self::UnsavedSuffix(e) => return write!(f, "Unsaved session suffix remains in RAM ({e})"),
            Self::SubmissionUncertain(e) => return write!(f, "{e}. Provider acceptance and billing are unknown. The request was not retried."),
            Self::VaultVerification => return f.write_str("Vault published but readback verification failed. Cached keys invalidated. Reopen before retrying."),
            _ => {}
        }
        f.write_str(self.code())?;
        match self {
            Self::Config(detail)
            | Self::Protocol(detail)
            | Self::Sandbox(detail)
            | Self::Limit(detail)
            | Self::Tool(detail)
            | Self::Mcp(detail)
            | Self::Pairing(detail) => write!(f, " ({detail})"),
            Self::Http(status) => write!(f, " ({status})"),
            Self::Io(e) => write!(f, " ({})", e.kind()),
            Self::Json(e) => write!(f, " (line {}, column {})", e.line(), e.column()),
            Self::VaultAuthentication => f.write_str(" (wrong passphrase or altered vault)"),
            Self::ReparsePoint => f.write_str(" (link or cloud placeholder, including OneDrive)"),
            _ => Ok(()),
        }
    }
}

impl std::error::Error for PocketError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            Self::Json(e) => Some(e),
            _ => None,
        }
    }
}

impl From<io::Error> for PocketError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

impl From<serde_json::Error> for PocketError {
    fn from(e: serde_json::Error) -> Self {
        Self::Json(e)
    }
}

// Configuration is public metadata. Decrypted keys live exclusively at the S1/S2 boundary.

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StorageMode {
    UsbSafe,
    PerTurn,
    Ephemeral,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimePaths {
    pub exe_dir: PathBuf,
    pub data_dir: PathBuf,
    pub workspace: PathBuf,
    pub portable: bool,
    pub storage: StorageMode,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PersistenceState {
    Writable(StorageMode),
    ReadOnly,
    Removed,
    CommitUncertain,
    Ephemeral,
}

#[must_use = "only Committed permits retiring the previous generation"]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PublicationOutcome {
    Committed,
    Unchanged,
    Uncertain,
}

/// A live interlock shared by every app-owned writer. A downgrade is latched
/// until the coordinator explicitly opens a new, revalidated runtime.
#[derive(Debug)]
pub struct PersistencePolicy(Mutex<PersistenceState>);

impl PersistencePolicy {
    pub fn new(state: PersistenceState) -> Self {
        let state = match state {
            PersistenceState::Writable(StorageMode::Ephemeral) => PersistenceState::Ephemeral,
            other => other,
        };
        Self(Mutex::new(state))
    }

    pub fn state(&self) -> PersistenceState {
        self.0
            .lock()
            .map(|s| *s)
            .unwrap_or(PersistenceState::ReadOnly)
    }

    pub fn suspend(&self, reason: PersistenceState) {
        if let Ok(mut state) = self.0.lock() {
            if matches!(*state, PersistenceState::Writable(_))
                && !matches!(reason, PersistenceState::Writable(_))
            {
                *state = reason;
            }
        }
    }

    /// Gate one disk operation. Never recurse or prompt from the closure.
    pub fn with_write<T>(&self, write: impl FnOnce() -> io::Result<T>) -> Result<T> {
        let state = self.0.lock().map_err(|_| PocketError::ReadOnly)?;
        if !matches!(*state, PersistenceState::Writable(_)) {
            return Err(PocketError::ReadOnly);
        }
        Ok(write()?)
    }

    /// Hold the interlock from the replace through the durability decision.
    pub(crate) fn publish(
        &self,
        replace: impl FnOnce() -> io::Result<()>,
        sync_parent: impl FnOnce() -> io::Result<()>,
    ) -> Result<PublicationOutcome> {
        let mut state = self.0.lock().map_err(|_| PocketError::ReadOnly)?;
        if !matches!(*state, PersistenceState::Writable(_)) {
            return Err(PocketError::ReadOnly);
        }
        replace()?;
        if sync_parent().is_err() {
            *state = PersistenceState::CommitUncertain;
            return Ok(PublicationOutcome::Uncertain);
        }
        Ok(PublicationOutcome::Committed)
    }
}

/// One counter per runtime, including overlapping copies during handoff.
#[derive(Debug)]
pub struct MemoryBudget {
    gemini_round: AtomicUsize,
    limit: usize,
    used: AtomicUsize,
}

impl MemoryBudget {
    pub fn new(limit: usize) -> Self {
        Self {
            limit: limit.min(MAX_LIVE_BYTES),
            used: AtomicUsize::new(0),
            gemini_round: AtomicUsize::new(0),
        }
    }

    pub(crate) fn next_gemini_round(&self) -> Result<usize> {
        self.gemini_round
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_add(1))
            .map(|n| n + 1)
            .map_err(|_| PocketError::Limit("Gemini call IDs"))
    }

    pub fn used(&self) -> usize {
        self.used.load(Ordering::Acquire)
    }

    fn admit(&self, bytes: usize) -> Result<()> {
        self.used
            .try_update(Ordering::AcqRel, Ordering::Acquire, |used| {
                used.checked_add(bytes).filter(|n| *n <= self.limit)
            })
            .map_err(|_| PocketError::Limit("live memory"))?;
        Ok(())
    }

    pub fn reserve(self: &Arc<Self>, bytes: usize) -> Result<MemoryPermit> {
        self.admit(bytes)?;
        Ok(MemoryPermit {
            budget: Arc::clone(self),
            bytes,
        })
    }

    /// The destination has its own reservation. No compressor survives a batch.
    pub fn fast_gzip<W: io::Write>(
        self: &Arc<Self>,
        out: W,
        encode: impl FnOnce(&mut dyn io::Write) -> Result<()>,
    ) -> Result<W> {
        let scratch = self.reserve(GZIP_SCRATCH_BYTES)?;
        scratch.compress(out, encode)
    }
}

impl MemoryPermit {
    pub(crate) fn compress<W: io::Write>(
        &self,
        out: W,
        encode: impl FnOnce(&mut dyn io::Write) -> Result<()>,
    ) -> Result<W> {
        debug_assert!(self.bytes >= GZIP_SCRATCH_BYTES);
        let mut encoder = flate2::write::GzEncoder::new(out, flate2::Compression::fast());
        encode(&mut encoder)?;
        Ok(encoder.finish()?)
    }
}

/// The owner reserves the compiled expression and per-worker caches separately.
pub fn bounded_regex(pattern: &str) -> Result<regex_lite::Regex> {
    if pattern.len() > 4096 {
        return Err(PocketError::Limit("regex length"));
    }
    let re = regex_lite::RegexBuilder::new(pattern)
        .size_limit(32 * 1024)
        .nest_limit(32)
        .build()
        .map_err(|_| PocketError::Tool("invalid or oversized regex"))?;
    if re.captures_len() > 33 {
        // includes group zero
        return Err(PocketError::Limit("regex captures"));
    }
    Ok(re)
}

/// regex-lite 0.1.9 stores two PikeVM state sets with two offsets
/// per capture per state. Allow 16 bytes minimum per NFA state, plus
/// the sparse sets, scratch rows and traversal stack, per matcher thread.
pub(crate) fn regex_cache_bytes(re: &regex_lite::Regex) -> usize {
    (32 * 1024 / 16 + 1) * (64 + 4 * size_of::<usize>() * re.captures_len())
}

#[must_use = "hold until the admitted allocation has been dropped or transferred"]
#[derive(Debug)]
pub struct MemoryPermit {
    budget: Arc<MemoryBudget>,
    bytes: usize,
}

impl MemoryPermit {
    pub fn bytes(&self) -> usize {
        self.bytes
    }

    pub fn shrink_to(&mut self, bytes: usize) {
        if bytes < self.bytes {
            self.budget
                .used
                .fetch_sub(self.bytes - bytes, Ordering::AcqRel);
            self.bytes = bytes;
        }
    }

    pub(crate) fn belongs_to(&self, budget: &Arc<MemoryBudget>) -> bool {
        Arc::ptr_eq(&self.budget, budget)
    }

    /// Move credit between owners without an uncharged window.
    pub(crate) fn absorb(&mut self, other: &mut Self) {
        assert!(other.belongs_to(&self.budget));
        self.bytes += std::mem::take(&mut other.bytes);
    }
}

impl Drop for MemoryPermit {
    fn drop(&mut self) {
        self.budget.used.fetch_sub(self.bytes, Ordering::AcqRel);
    }
}

#[derive(Debug, Clone)]
pub struct RuntimeContext {
    pub paths: Arc<RuntimePaths>,
    pub persistence: Arc<PersistencePolicy>,
    pub memory: Arc<MemoryBudget>,
}

impl RuntimeContext {
    pub fn new(paths: RuntimePaths) -> Self {
        Self {
            persistence: Arc::new(PersistencePolicy::new(PersistenceState::Writable(
                paths.storage,
            ))),
            paths: Arc::new(paths),
            memory: Arc::new(MemoryBudget::new(MAX_LIVE_BYTES)),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VaultStatus {
    pub exists_on_disk: bool,
    pub unlocked: bool,
    pub profiles: Vec<String>,
}

/// Capture secret input incrementally. The backing allocation never grows.
/// Do not derive Debug or Clone for this buffer.
pub struct SecretInput {
    value: zeroize::Zeroizing<String>,
    limit: usize,
}

impl SecretInput {
    pub fn passphrase() -> Self {
        Self::new(1024)
    }

    pub fn api_key() -> Self {
        Self::new(8192)
    }

    fn new(limit: usize) -> Self {
        Self {
            value: zeroize::Zeroizing::new(String::with_capacity(limit)),
            limit,
        }
    }

    pub fn push_str(&mut self, text: &str) -> Result<()> {
        if text.len() > self.limit - self.value.len() {
            return Err(PocketError::Limit("secret input"));
        }
        self.value.push_str(text);
        Ok(())
    }

    pub fn finish(self) -> Result<zeroize::Zeroizing<String>> {
        if self.value.is_empty() {
            return Err(PocketError::VaultFormat);
        }
        Ok(self.value)
    }
}

/// Validate the encoded count and all length prefixes before allocating a frame.
/// Input is the sorted, merged map. Never copy key bytes to measure it.
pub fn vault_plaintext_len<'a>(
    entries: impl IntoIterator<Item = (&'a str, usize)>,
) -> Result<usize> {
    let mut total = 2;
    let mut last = None;
    for (i, (id, key_len)) in entries.into_iter().enumerate() {
        if i >= 64
            || !valid_local_name(id)
            || !(1..=8192).contains(&key_len)
            || last.is_some_and(|prev| prev >= id)
        {
            return Err(PocketError::VaultFormat);
        }
        last = Some(id);
        total += 3 + id.len() + key_len;
        if total > MAX_VAULT_PLAINTEXT_BYTES {
            return Err(PocketError::Limit("vault plaintext"));
        }
    }
    Ok(total)
}

/// V1 has no negotiable work factor. Reject malformed input before running the KDF.
pub fn vault_key_v1(
    passphrase: &str,
    salt: &[u8; 16],
    iterations: u32,
) -> Result<zeroize::Zeroizing<[u8; 32]>> {
    if iterations != VAULT_ITERATIONS || !(1..=1024).contains(&passphrase.len()) {
        return Err(PocketError::VaultFormat);
    }
    let mut key = zeroize::Zeroizing::new([0; 32]);
    pbkdf2::pbkdf2_hmac::<sha2::Sha256>(
        passphrase.as_bytes(),
        salt,
        VAULT_ITERATIONS,
        key.as_mut(),
    );
    Ok(key)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProviderKind {
    #[serde(rename = "openai_responses")]
    OpenAiResponses,
    #[serde(rename = "openai_chat")]
    OpenAiChat,
    Gemini,
    Anthropic,
}

impl ProviderKind {
    pub fn canonical_origin(self) -> &'static str {
        match self {
            Self::OpenAiResponses | Self::OpenAiChat => "https://api.openai.com",
            Self::Gemini => "https://generativelanguage.googleapis.com",
            Self::Anthropic => "https://api.anthropic.com",
        }
    }

    pub fn key_env(self) -> &'static str {
        match self {
            Self::OpenAiResponses | Self::OpenAiChat => "OPENAI_API_KEY",
            Self::Gemini => "GEMINI_API_KEY",
            Self::Anthropic => "ANTHROPIC_API_KEY",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderConfig {
    pub kind: ProviderKind,
    pub model: String,
    /// Optional HTTPS origin and path prefix, without the API version.
    pub base_url: Option<String>,
    /// Allow this profile's configured HTTPS destination without a per-session prompt.
    #[serde(default)]
    pub trusted_origin: bool,
    /// Name of an environment variable, never its value.
    pub key_env: Option<String>,
    pub context_window: u32,
    pub max_output_tokens: u32,
    pub effort: Option<String>,
    pub pricing: Option<Pricing>,
}

/// Exact, RAM-only destination approved by the coordinator. Use the same
/// validated config for release and dialing. A prefix change also revokes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CredentialBinding {
    pub profile: String,
    pub kind: ProviderKind,
    pub base_url: String,
    pub proxy: Option<String>,
}

const BAD_ROUTE: PocketError = PocketError::Config("invalid network route");

pub(crate) struct Authority {
    pub(crate) host: String,
    pub(crate) port: u16,
}

impl Authority {
    pub(crate) fn parse(raw: &str, default: u16) -> Result<Self> {
        let raw = raw.to_ascii_lowercase();
        let (host, tail) = if let Some(v6) = raw.strip_prefix('[') {
            let (ip, tail) = v6.split_once(']').ok_or(BAD_ROUTE)?;
            (
                ip.parse::<Ipv6Addr>().map_err(|_| BAD_ROUTE)?.to_string(),
                tail,
            )
        } else {
            let (host, tail) = raw.split_at(raw.find(':').unwrap_or(raw.len()));
            if host.len() > 253
                || host.split('.').any(|s| {
                    s.is_empty()
                        || s.len() > 63
                        || s.starts_with('-')
                        || s.ends_with('-')
                        || !s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                })
            {
                return Err(BAD_ROUTE);
            }
            if host.parse::<Ipv4Addr>().is_err()
                && host.split('.').all(|s| {
                    s.bytes().all(|b| b.is_ascii_digit())
                        || s.strip_prefix("0x")
                            .is_some_and(|n| n.bytes().all(|b| b.is_ascii_hexdigit()))
                })
            {
                return Err(BAD_ROUTE);
            }
            (host.to_owned(), tail)
        };
        let port = if tail.is_empty() {
            default
        } else {
            let s = tail.strip_prefix(':').ok_or(BAD_ROUTE)?;
            if !s.bytes().all(|b| b.is_ascii_digit()) {
                return Err(BAD_ROUTE);
            }
            s.parse::<u16>().map_err(|_| BAD_ROUTE)?
        };
        if port == 0 {
            return Err(BAD_ROUTE);
        }
        Ok(Self { host, port })
    }

    pub(crate) fn display(&self, default: u16) -> String {
        let mut host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        if self.port != default {
            host.push_str(&format!(":{}", self.port));
        }
        host
    }
}

pub(crate) struct CanonicalOrigin {
    pub(crate) addr: Authority,
    pub(crate) secure: bool,
    pub(crate) prefix: String,
}

pub(crate) fn canonicalize_origin(raw: &str) -> Result<CanonicalOrigin> {
    if raw.len() > 4096 || !raw.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(BAD_ROUTE);
    }
    let (scheme, rest) = raw.split_once("://").ok_or(BAD_ROUTE)?;
    let secure = scheme.eq_ignore_ascii_case("https");
    if !secure && !scheme.eq_ignore_ascii_case("http") {
        return Err(BAD_ROUTE);
    }
    let (authority, path) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
    let addr = Authority::parse(authority, if secure { 443 } else { 80 })?;
    if !secure && !matches!(addr.host.as_str(), "localhost" | "127.0.0.1") {
        return Err(BAD_ROUTE);
    }
    if path.contains("//")
        || path.split('/').any(|s| matches!(s, "." | ".."))
        || !path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/-._~".contains(&b))
    {
        return Err(BAD_ROUTE);
    }
    Ok(CanonicalOrigin {
        addr,
        secure,
        prefix: path.trim_end_matches('/').into(),
    })
}

impl CanonicalOrigin {
    pub(crate) fn base(&self) -> String {
        let (scheme, port) = if self.secure {
            ("https", 443)
        } else {
            ("http", 80)
        };
        format!("{scheme}://{}{}", self.addr.display(port), self.prefix)
    }
}

impl CredentialBinding {
    pub fn for_route(profile: &str, cfg: &ProviderConfig, proxy: Option<&str>) -> Self {
        Self {
            profile: profile.into(),
            kind: cfg.kind,
            base_url: {
                let raw = cfg
                    .base_url
                    .as_deref()
                    .unwrap_or(cfg.kind.canonical_origin());
                canonicalize_origin(raw)
                    .map(|o| o.base())
                    .unwrap_or_else(|_| raw.to_owned())
            },
            proxy: proxy.map(str::to_owned),
        }
    }

    pub fn authorize(&self, confirmed: Option<&Self>) -> Result<()> {
        let origin = canonicalize_origin(&self.base_url).map_err(|_| PocketError::Denied)?;
        if !valid_local_name(&self.profile) || !origin.secure || self.base_url != origin.base() {
            return Err(PocketError::Denied);
        }
        if self.base_url == self.kind.canonical_origin() || confirmed == Some(self) {
            Ok(())
        } else {
            Err(PocketError::Denied)
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpServerConfig {
    pub command: PathBuf,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub enabled: bool,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalMode {
    #[default]
    Auto,
    Ask,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Limits {
    pub parallelism: usize,
    pub max_rounds: u32,
    pub tool_timeout_ms: u64,
    pub approval_timeout_ms: u64,
    pub request_timeout_ms: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            parallelism: std::thread::available_parallelism().map_or(1, |n| n.get().min(4)),
            max_rounds: 24,
            tool_timeout_ms: 30_000,
            approval_timeout_ms: 120_000,
            request_timeout_ms: 120_000,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub active_provider: Option<String>,
    pub providers: BTreeMap<String, ProviderConfig>,
    pub storage: Option<StorageMode>,
    pub proxy: Option<String>,
    pub approval_mode: ApprovalMode,
    pub danger_patterns: Vec<String>,
    pub limits: Limits,
    pub mcp_servers: BTreeMap<String, McpServerConfig>,
}

pub(crate) fn gemini_segment(model: &str) -> Result<&str> {
    let model = model.strip_prefix("models/").unwrap_or(model);
    if model.is_empty()
        || matches!(model, "." | "..")
        || model.contains(['/', '?', '#', '\\', '%'])
        || model.contains(char::is_control)
        || model.contains(char::is_whitespace)
    {
        return Err(PocketError::Config("invalid Gemini model segment"));
    }
    Ok(model)
}

pub(crate) fn validate_danger_patterns(patterns: &[String]) -> Result<()> {
    if patterns.len() > 64
        || patterns
            .iter()
            .any(|p| p.len() > 256 || p.trim().is_empty() || p.contains(char::is_control))
    {
        return Err(PocketError::Config("invalid danger patterns"));
    }
    Ok(())
}

impl Config {
    /// Structural checks. S1 additionally validates paths and origins.
    pub fn validate(&self) -> Result<()> {
        let limits = self.limits;
        if !(1..=MAX_WORKERS).contains(&limits.parallelism)
            || !(1..=256).contains(&limits.max_rounds)
            || !(1..=3_600_000).contains(&limits.tool_timeout_ms)
            || !(1..=3_600_000).contains(&limits.approval_timeout_ms)
            || !(1..=3_600_000).contains(&limits.request_timeout_ms)
        {
            return Err(PocketError::Config(
                "invalid concurrency, rounds or timeout",
            ));
        }
        validate_danger_patterns(&self.danger_patterns)?;
        if self
            .active_provider
            .as_ref()
            .is_some_and(|id| !self.providers.contains_key(id))
        {
            return Err(PocketError::Config("unknown active provider"));
        }
        for (id, cfg) in &self.providers {
            if !valid_local_name(id)
                || cfg.model.trim().is_empty()
                || cfg.model.contains(char::is_control)
                || cfg.model.len() > 256
                || (cfg.kind == ProviderKind::Gemini && gemini_segment(&cfg.model).is_err())
                || cfg.max_output_tokens == 0
                || cfg.max_output_tokens >= cfg.context_window
            {
                return Err(PocketError::Config("invalid provider or context budget"));
            }
            if let Some(name) = &cfg.key_env {
                if !matches!(name.as_bytes().first(), Some(b'A'..=b'Z' | b'_'))
                    || !name
                        .bytes()
                        .all(|b| matches!(b, b'A'..=b'Z' | b'_' | b'0'..=b'9'))
                {
                    return Err(PocketError::Config("invalid key environment name"));
                }
            }
        }
        if self
            .mcp_servers
            .keys()
            .any(|alias| !valid_local_name(alias))
        {
            return Err(PocketError::Config("invalid MCP alias"));
        }
        Ok(())
    }
}

// Canonical transcript. A tool result occupies its own message, in call order.

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    System,
    User,
    Assistant,
    Tool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolCall {
    pub id: String,
    /// Absent when the provider sent no ID. Never infer this from a local prefix.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub native_id: Option<String>,
    pub name: String,
    #[serde(deserialize_with = "strict_arguments")]
    pub arguments: Map<String, Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thought_signature: Option<String>,
}

/// Decode once, before any conversion to serde_json::Value can erase duplicates.
/// Use the same visitor on every nested object, including objects in arrays.
struct UniqueJson(Value);

impl<'de> Deserialize<'de> for UniqueJson {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        use serde::de::{Error, MapAccess, SeqAccess, Visitor};

        struct JsonVisitor;
        impl<'de> Visitor<'de> for JsonVisitor {
            type Value = UniqueJson;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("JSON with unique keys")
            }
            fn visit_bool<E: Error>(self, v: bool) -> std::result::Result<UniqueJson, E> {
                Ok(UniqueJson(v.into()))
            }
            fn visit_i64<E: Error>(self, v: i64) -> std::result::Result<UniqueJson, E> {
                Ok(UniqueJson(v.into()))
            }
            fn visit_u64<E: Error>(self, v: u64) -> std::result::Result<UniqueJson, E> {
                Ok(UniqueJson(v.into()))
            }
            fn visit_f64<E: Error>(self, v: f64) -> std::result::Result<UniqueJson, E> {
                serde_json::Number::from_f64(v)
                    .map(|n| UniqueJson(n.into()))
                    .ok_or_else(|| E::custom("nonfinite JSON number"))
            }
            fn visit_str<E: Error>(self, v: &str) -> std::result::Result<UniqueJson, E> {
                Ok(UniqueJson(v.into()))
            }
            fn visit_unit<E: Error>(self) -> std::result::Result<UniqueJson, E> {
                Ok(UniqueJson(Value::Null))
            }
            fn visit_seq<A: SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> std::result::Result<UniqueJson, A::Error> {
                let mut values = Vec::new();
                while let Some(UniqueJson(v)) = seq.next_element()? {
                    values.push(v);
                }
                Ok(UniqueJson(Value::Array(values)))
            }
            fn visit_map<A: MapAccess<'de>>(
                self,
                mut map: A,
            ) -> std::result::Result<UniqueJson, A::Error> {
                let mut values = Map::new();
                while let Some(key) = map.next_key::<String>()? {
                    if values.contains_key(&key) {
                        return Err(A::Error::custom("duplicate JSON key"));
                    }
                    values.insert(key, map.next_value::<UniqueJson>()?.0);
                }
                Ok(UniqueJson(Value::Object(values)))
            }
        }
        d.deserialize_any(JsonVisitor)
    }
}

fn strict_arguments<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<Map<String, Value>, D::Error> {
    match UniqueJson::deserialize(d)?.0 {
        Value::Object(map) => Ok(map),
        _ => Err(serde::de::Error::custom("expected argument object")),
    }
}

/// Charge strings and the structural nodes of a tagged serde tree separately.
/// Punctuation inside message text does not multiply its memory estimate.
#[derive(Default)]
pub(crate) struct DecodeCost {
    string: bool,
    escape: bool,
    structure: usize,
}

impl DecodeCost {
    pub(crate) fn size(&self, len: usize) -> usize {
        1024 + len * 2 + self.structure
    }

    pub(crate) fn feed(&mut self, raw: &[u8]) {
        for &b in raw {
            if self.escape {
                self.escape = false;
            } else if b == b'"' {
                self.string = !self.string;
            } else if self.string {
                self.escape = b == b'\\';
            } else {
                self.structure += match b {
                    b'{' => 768,
                    b'[' => 192,
                    b',' | b':' => 128,
                    _ => 0,
                };
            }
        }
    }
}

pub(crate) fn decode_size(raw: &[u8]) -> usize {
    let mut cost = DecodeCost::default();
    cost.feed(raw);
    cost.size(raw.len())
}

/// Reject duplicate keys anywhere in a JSON tree, including inline provider arguments.
pub fn unique_json(bytes: &[u8]) -> Result<Value> {
    Ok(serde_json::from_slice::<UniqueJson>(bytes)?.0)
}

/// S2 owns one per fragmented call until completed. Charge the parsed tree
/// separately and keep that reservation with the resulting generation.
pub struct ArgumentBuffer {
    bytes: Vec<u8>,
    _permit: MemoryPermit,
}

impl ArgumentBuffer {
    pub fn new(memory: &Arc<MemoryBudget>) -> Result<Self> {
        let permit = memory.reserve(512)?;
        Ok(Self {
            bytes: Vec::with_capacity(512),
            _permit: permit,
        })
    }

    pub fn push(&mut self, fragment: &[u8]) -> Result<()> {
        if fragment.len() > MAX_TOOL_ARGUMENT_BYTES - self.bytes.len() {
            return Err(PocketError::Limit("tool arguments"));
        }
        let needed = self.bytes.len() + fragment.len();
        if needed > self.bytes.capacity() {
            let capacity = needed.next_power_of_two().min(MAX_TOOL_ARGUMENT_BYTES);
            let next = self._permit.budget.reserve(capacity)?;
            self.bytes.reserve_exact(capacity - self.bytes.len());
            self._permit = next;
        }
        self.bytes.extend_from_slice(fragment);
        Ok(())
    }

    pub fn finish(self) -> Result<Map<String, Value>> {
        match unique_json(&self.bytes)? {
            Value::Object(map) => Ok(map),
            _ => Err(PocketError::Protocol("expected argument object")),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolResult {
    pub call_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_name: Option<String>,
    pub output: String,
    pub is_error: bool,
    pub truncated: bool,
}

impl ToolResult {
    /// Gemini needs the name even for older transcripts without tool_name.
    pub fn paired_name<'a>(&'a self, call: &'a ToolCall) -> Result<&'a str> {
        if self.call_id != call.id || self.tool_name.as_ref().is_some_and(|n| n != &call.name) {
            return Err(PocketError::Pairing("mismatched tool result"));
        }
        Ok(self.tool_name.as_deref().unwrap_or(&call.name))
    }
}

/// Keep the internally tagged archive flat, including the string newtype.
mod refusal_wire {
    use serde::{Deserialize, Serialize};

    pub fn serialize<S: serde::Serializer>(text: &str, serializer: S) -> Result<S::Ok, S::Error> {
        #[derive(Serialize)]
        struct Refusal<'a> {
            refusal: &'a str,
        }
        Refusal { refusal: text }.serialize(serializer)
    }

    pub fn deserialize<'de, D: serde::Deserializer<'de>>(d: D) -> Result<String, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Refusal {
            refusal: String,
        }
        Ok(Refusal::deserialize(d)?.refusal)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum ContentBlock {
    Text {
        text: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        thought_signature: Option<String>,
    },
    /// Opaque Responses replay item. Never render as text or interpret as commands.
    Reasoning {
        id: String,
        encrypted_content: String,
    },
    #[serde(with = "refusal_wire")]
    Refusal(String),
    ToolCall(ToolCall),
    ToolResult(ToolResult),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResponseItem {
    /// First text or refusal block of one Responses output message.
    pub start: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub phase: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReplayMetadata {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub response_items: Vec<ResponseItem>,
    pub provider: ProviderKind,
    pub profile: String,
    pub model: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub phase: Option<String>,
}

impl ReplayMetadata {
    pub fn matches(&self, profile: &str, cfg: &ProviderConfig) -> bool {
        self.provider == cfg.kind && self.profile == profile && self.model == cfg.model
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Message {
    pub role: Role,
    pub content: Vec<ContentBlock>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replay: Option<ReplayMetadata>,
}

fn valid_id(id: &str) -> bool {
    !id.trim().is_empty() && id.len() <= 256 && !id.contains(char::is_control)
}

impl Message {
    pub fn text(role: Role, text: impl Into<String>) -> Self {
        Self {
            role,
            replay: None,
            content: vec![ContentBlock::Text {
                text: text.into(),
                thought_signature: None,
            }],
        }
    }

    pub fn tool(result: ToolResult) -> Self {
        Self {
            role: Role::Tool,
            replay: None,
            content: vec![ContentBlock::ToolResult(result)],
        }
    }

    pub fn tool_calls(&self) -> impl Iterator<Item = &ToolCall> {
        self.content.iter().filter_map(|block| match block {
            ContentBlock::ToolCall(call) => Some(call),
            _ => None,
        })
    }

    pub fn tool_result(&self) -> Option<&ToolResult> {
        match (self.role, self.content.as_slice(), &self.replay) {
            (Role::Tool, [ContentBlock::ToolResult(result)], None) => Some(result),
            _ => None,
        }
    }

    /// Check the completed assistant message before any approvals or side effects.
    pub fn validate_finish(&self, reason: FinishReason) -> Result<()> {
        if self.role != Role::Assistant {
            return Err(PocketError::Protocol("expected an assistant response"));
        }
        if self.content.is_empty()
            && matches!(reason, FinishReason::Length | FinishReason::Filtered)
        {
            // An accounting-only terminal is never a valid history head.
            return Ok(());
        }
        self.validate_head()?;
        if self.tool_calls().next().is_some() != (reason == FinishReason::ToolCalls) {
            return Err(PocketError::Protocol("finish reason disagrees with calls"));
        }
        Ok(())
    }

    fn validate_head(&self) -> Result<()> {
        if self.role == Role::Tool || self.content.is_empty() {
            return Err(PocketError::Pairing("orphan result or empty message"));
        }
        let scope = self.replay.as_ref().map(|m| m.provider);
        let mut opaque_bytes = 0usize;
        if let Some(meta) = &self.replay {
            if self.role != Role::Assistant
                || !valid_local_name(&meta.profile)
                || !valid_id(&meta.model)
                || meta
                    .phase
                    .as_deref()
                    .is_some_and(|p| scope != Some(ProviderKind::OpenAiResponses) || !valid_id(p))
            {
                return Err(PocketError::Protocol("invalid replay scope"));
            }
            opaque_bytes += meta.phase.as_ref().map_or(0, String::len);
            let mut prev = None;
            for item in &meta.response_items {
                if scope != Some(ProviderKind::OpenAiResponses)
                    || prev.is_some_and(|i| i >= item.start)
                    || !matches!(
                        self.content.get(item.start),
                        Some(ContentBlock::Text { .. } | ContentBlock::Refusal(_))
                    )
                    || item.phase.as_deref().is_some_and(|p| !valid_id(p))
                {
                    return Err(PocketError::Protocol("invalid Responses item boundary"));
                }
                prev = Some(item.start);
                opaque_bytes =
                    opaque_bytes.saturating_add(item.phase.as_ref().map_or(0, String::len));
            }
            if opaque_bytes > MAX_REPLAY_BYTES {
                return Err(PocketError::Limit("opaque replay metadata"));
            }
        }
        let mut seen = HashSet::new();
        let mut native = HashSet::new();
        for block in &self.content {
            let signature = match block {
                ContentBlock::Text {
                    thought_signature, ..
                } => thought_signature.as_deref(),
                ContentBlock::ToolCall(call) => call.thought_signature.as_deref(),
                _ => None,
            };
            if let Some(signature) = signature {
                if signature.is_empty() || scope != Some(ProviderKind::Gemini) {
                    return Err(PocketError::Protocol("invalid signature scope"));
                }
                opaque_bytes = opaque_bytes.saturating_add(signature.len());
            }
            match block {
                ContentBlock::Text {
                    thought_signature: None,
                    ..
                } => continue,
                _ if self.role != Role::Assistant => {
                    return Err(PocketError::Pairing("assistant block in other role"));
                }
                ContentBlock::ToolResult(_) => {
                    return Err(PocketError::Pairing("misplaced result"))
                }
                ContentBlock::ToolCall(call) => {
                    if seen.len() >= MAX_CALLS_PER_BATCH {
                        return Err(PocketError::Limit("tool calls per batch"));
                    }
                    if !valid_id(&call.id)
                        || call
                            .native_id
                            .as_ref()
                            .is_some_and(|id| !valid_id(id) || !native.insert(id))
                        || !valid_local_name(&call.name)
                        || !seen.insert(&call.id)
                    {
                        return Err(PocketError::Pairing("invalid call or duplicate id"));
                    }
                    serde_json::to_writer(Counter::new(MAX_TOOL_ARGUMENT_BYTES), &call.arguments)
                        .map_err(|_| PocketError::Limit("tool arguments"))?;
                }
                ContentBlock::Reasoning {
                    id,
                    encrypted_content,
                } => {
                    if !valid_id(id)
                        || encrypted_content.trim().is_empty()
                        || scope != Some(ProviderKind::OpenAiResponses)
                    {
                        return Err(PocketError::Protocol("invalid encrypted reasoning"));
                    }
                    opaque_bytes = opaque_bytes.saturating_add(encrypted_content.len());
                }
                ContentBlock::Refusal(text) if text.is_empty() => {
                    return Err(PocketError::Protocol("empty refusal"));
                }
                _ => {}
            }
            if opaque_bytes > MAX_REPLAY_BYTES {
                return Err(PocketError::Limit("opaque replay metadata"));
            }
        }
        Ok(())
    }
}

/// Return the first safe split after start. Callers must advance from zero only.
fn group_end(messages: &[Message], start: usize) -> Result<usize> {
    let head = &messages[start];
    head.validate_head()?;
    let mut end = start + 1;
    let mut remaining = MAX_BATCH_OUTPUT_BYTES;
    for call in head.tool_calls() {
        let result = messages
            .get(end)
            .and_then(Message::tool_result)
            .ok_or(PocketError::Pairing("missing or malformed result"))?;
        result.paired_name(call)?;
        if result.output.len() > MAX_TOOL_OUTPUT_BYTES.min(remaining) {
            return Err(PocketError::Limit("tool result bytes"));
        }
        remaining -= result.output.len();
        end += 1;
    }
    Ok(end)
}

/// A compactor can cut only between these indivisible ranges. Reject partial tails.
pub fn paired_ranges(messages: &[Message]) -> Result<Vec<Range<usize>>> {
    let mut ranges = Vec::new();
    let mut start = 0;
    while start < messages.len() {
        let end = group_end(messages, start)?;
        ranges.push(start..end);
        start = end;
    }
    Ok(ranges)
}

/// Check the same invariant without allocating a range list on the request path.
pub fn validate_pairing(messages: &[Message]) -> Result<()> {
    let mut start = 0;
    while start < messages.len() {
        start = group_end(messages, start)?;
    }
    Ok(())
}

// All token buckets are disjoint except reasoning, which is a subset of output.

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TokenUsage {
    pub input: u64,
    pub cache_read: u64,
    pub cache_write_5m: u64,
    pub cache_write_1h: u64,
    /// Cache creation reported without a TTL cannot be priced at either rate.
    pub cache_write_unknown: u64,
    pub output: u64,
    pub reasoning: u64,
}

/// Micro-USD per million tokens. Multiplication by a token count yields pico-USD.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pricing {
    pub input: u64,
    pub cache_read: Option<u64>,
    pub cache_write_5m: Option<u64>,
    pub cache_write_1h: Option<u64>,
    pub output: u64,
}

fn checked_sum(a: u64, b: u64) -> Result<u64> {
    a.checked_add(b)
        .ok_or(PocketError::Limit("ledger overflow"))
}

impl TokenUsage {
    /// Both response.completed and response.incomplete carry response.usage.
    /// Missing usage stays unknown. Never bill an inconsistent terminal snapshot.
    pub fn from_responses_terminal(event: &Value) -> Result<Option<Self>> {
        let invalid = || PocketError::Protocol("invalid Responses terminal usage");
        if !matches!(
            event["type"].as_str(),
            Some("response.completed" | "response.incomplete")
        ) {
            return Err(invalid());
        }
        let response = event["response"].as_object().ok_or_else(invalid)?;
        let Some(usage) = response.get("usage").filter(|u| !u.is_null()) else {
            return Ok(None);
        };
        let detail = |group: &str, key: &str| -> Result<u64> {
            match usage.get(group) {
                None | Some(Value::Null) => Ok(0),
                Some(Value::Object(obj)) => obj
                    .get(key)
                    .filter(|v| !v.is_null())
                    .map_or(Ok(0), |v| v.as_u64().ok_or_else(invalid)),
                _ => Err(invalid()),
            }
        };
        let input = usage["input_tokens"].as_u64().ok_or_else(invalid)?;
        let output = usage["output_tokens"].as_u64().ok_or_else(invalid)?;
        let cache_read = detail("input_tokens_details", "cached_tokens")?;
        let reasoning = detail("output_tokens_details", "reasoning_tokens")?;
        let total = input.checked_add(output).ok_or_else(invalid)?;
        if reasoning > output
            || usage
                .get("total_tokens")
                .filter(|v| !v.is_null())
                .is_some_and(|n| n.as_u64() != Some(total))
        {
            return Err(invalid());
        }
        Ok(Some(Self {
            input: input.checked_sub(cache_read).ok_or_else(invalid)?,
            cache_read,
            output,
            reasoning,
            ..Self::default()
        }))
    }

    fn add_with(self, other: Self, sum: impl Fn(u64, u64) -> Result<u64>) -> Result<Self> {
        if other.reasoning > other.output {
            return Err(PocketError::Protocol("reasoning exceeds output"));
        }
        Ok(Self {
            input: sum(self.input, other.input)?,
            cache_read: sum(self.cache_read, other.cache_read)?,
            cache_write_5m: sum(self.cache_write_5m, other.cache_write_5m)?,
            cache_write_1h: sum(self.cache_write_1h, other.cache_write_1h)?,
            cache_write_unknown: sum(self.cache_write_unknown, other.cache_write_unknown)?,
            output: sum(self.output, other.output)?,
            reasoning: sum(self.reasoning, other.reasoning)?,
        })
    }
}

impl Pricing {
    /// Missing prices for used buckets make the whole request unpriced.
    pub fn cost_pico_usd(&self, usage: TokenUsage) -> Result<Option<u64>> {
        if usage.reasoning > usage.output {
            return Err(PocketError::Protocol("reasoning exceeds output"));
        }
        let mut total = 0;
        for (count, rate) in [
            (usage.input, Some(self.input)),
            (usage.cache_read, self.cache_read),
            (usage.cache_write_5m, self.cache_write_5m),
            (usage.cache_write_1h, self.cache_write_1h),
            (usage.cache_write_unknown, None),
            (usage.output, Some(self.output)),
        ] {
            if count != 0 {
                let Some(rate) = rate else { return Ok(None) };
                let amount = count
                    .checked_mul(rate)
                    .ok_or(PocketError::Limit("price overflow"))?;
                total = checked_sum(total, amount)?;
            }
        }
        Ok(Some(total))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LedgerEntry {
    pub provider: String,
    pub model: String,
    pub usage: Option<TokenUsage>,
    pub cost_pico_usd: Option<u64>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CostLedger {
    pub requests: u64,
    pub usage: TokenUsage,
    pub known_cost_pico_usd: u64,
    pub missing_usage: u64,
    pub missing_price: u64,
}

impl CostLedger {
    /// Strict callers can detect arithmetic overflow without partial updates.
    pub fn record(&mut self, entry: &LedgerEntry) -> Result<()> {
        self.record_with(entry, checked_sum)
    }

    /// An aggregate reaching u64::MAX must never discard a valid billable entry.
    pub fn record_history(&mut self, entry: &LedgerEntry) -> Result<()> {
        self.record_with(entry, |a, b| Ok(a.saturating_add(b)))
    }

    fn record_with(
        &mut self,
        entry: &LedgerEntry,
        sum: impl Fn(u64, u64) -> Result<u64> + Copy,
    ) -> Result<()> {
        let mut next = *self;
        next.requests = sum(next.requests, 1)?;
        if let Some(usage) = entry.usage {
            next.usage = next.usage.add_with(usage, sum)?;
            if let Some(cost) = entry.cost_pico_usd {
                next.known_cost_pico_usd = sum(next.known_cost_pico_usd, cost)?;
            } else {
                next.missing_price = sum(next.missing_price, 1)?;
            }
        } else if entry.cost_pico_usd.is_none() {
            next.missing_usage = sum(next.missing_usage, 1)?;
        } else {
            return Err(PocketError::Protocol("cost without usage"));
        }
        *self = next;
        Ok(())
    }
}

// Provider and tool boundaries. Secrets, OS handles and deadlines never enter serde.

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FinishReason {
    Stop,
    ToolCalls,
    Length,
    Filtered,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StreamEvent {
    TextDelta(String),
    ToolCallDelta {
        index: usize,
        id: Option<String>,
        name: Option<String>,
        arguments_fragment: String,
    },
    Retry {
        attempt: u32,
        delay: Duration,
        status: u16,
    },
}

#[derive(Debug)]
pub struct Generation {
    pub reason: FinishReason,
    pub message: Message,
    /// Keep charged until the store takes ownership or discards this message.
    pub permit: MemoryPermit,
}

impl Generation {
    pub fn into_replay(self) -> Result<Option<(Message, MemoryPermit)>> {
        self.message.validate_finish(self.reason)?;
        Ok((!self.message.content.is_empty()).then_some((self.message, self.permit)))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttemptAccounting {
    pub attempt: u32,
    pub entry: LedgerEntry,
}

#[must_use = "record every accepted attempt even when outcome is Err"]
#[derive(Debug)]
pub struct GenerationReport {
    /// A POST may have reached the provider without a final status. This
    /// never invents a charge or replaces a timeout/cancellation outcome.
    pub submission_uncertain: bool,
    pub outcome: Result<Generation>,
    pub accounting: Vec<AttemptAccounting>,
}

#[derive(Debug, Clone, Copy)]
pub struct RunControl<'a> {
    pub cancelled: &'a AtomicBool,
    pub deadline: Instant,
}

impl RunControl<'_> {
    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
    }

    pub fn remaining(&self) -> Result<Duration> {
        if self.cancelled.load(Ordering::Acquire) {
            return Err(PocketError::Cancelled);
        }
        self.deadline
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
            .ok_or(PocketError::Timeout)
    }
}

pub struct LlmRequest<'a> {
    pub messages: &'a [Message],
    pub tools: &'a [ToolSpec],
    pub control: RunControl<'a>,
}

pub trait LlmProvider: Send + Sync {
    /// Emit previews only. Callback failure cancels I/O and preserves accounting.
    fn stream(
        &self,
        request: &LlmRequest<'_>,
        emit: &mut dyn FnMut(StreamEvent) -> Result<()>,
    ) -> GenerationReport;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolRisk {
    ReadOnly,
    Network,
    Write,
    Shell,
    Mcp,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolSpec {
    pub name: String,
    pub description: String,
    pub input_schema: Value,
    pub risk: ToolRisk,
}

/// JSON shape returned by tools/list. The registry owns the local alias and risk.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct McpToolDescriptor {
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
    pub input_schema: Value,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum McpHealth {
    Dormant,
    Starting,
    Ready,
    Backoff,
    CircuitOpen,
    Stopped,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpServerStatus {
    pub alias: String,
    pub health: McpHealth,
    pub generation: u64,
    pub tool_count: usize,
    pub restarts_in_window: u8,
    pub retry_after: Option<Duration>,
    pub last_error_code: Option<&'static str>,
}

/// One lazy, supervised child per alias. Status never launches a child.
pub trait McpSupervisor: Send + Sync {
    fn tools(&self, control: RunControl<'_>) -> Result<Vec<Arc<dyn Tool>>>;
    fn status(&self) -> McpServerStatus;
    fn generation(&self) -> u64;
    /// Stop current I/O but retain per-alias restart history.
    fn interrupt(&self) -> Result<()> {
        self.shutdown()
    }
    fn shutdown(&self) -> Result<()>;
}

/// Input is a normalized ASCII name or an unbracketed canonical IP literal.
/// Call BEFORE resolution. A DNS name must be queried as an absolute name.
pub fn validate_fetch_host(host: &str) -> Result<()> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        if ip.to_string() == host && public_fetch_ip(ip) {
            return Ok(());
        }
        return Err(PocketError::Sandbox("invalid fetch IP"));
    }
    const LOCAL: [&str; 4] = ["local", "localhost", "internal", "home.arpa"];
    if host.len() > 253
        || !host.contains('.')
        || LOCAL
            .iter()
            .any(|s| host == *s || host.strip_suffix(s).is_some_and(|p| p.ends_with('.')))
        || host.split('.').any(|label| {
            label.is_empty()
                || label.len() > 63
                || label.starts_with('-')
                || label.ends_with('-')
                || !label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
        || host.split('.').all(|label| {
            label.bytes().all(|b| b.is_ascii_digit())
                || label
                    .strip_prefix("0x")
                    .is_some_and(|hex| hex.bytes().all(|b| b.is_ascii_hexdigit()))
        })
    {
        return Err(PocketError::Sandbox("invalid fetch host"));
    }
    Ok(())
}

/// Static constraints only. S3 also rejects local interface addresses and
/// rejects the entire DNS answer if any member is forbidden.
pub fn public_fetch_ip(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => {
            let [a, b, c, _] = v4.octets();
            !matches!(
                (a, b, c),
                (0 | 10 | 127 | 224..=255, _, _)
                    | (100, 64..=127, _)
                    | (169, 254, _)
                    | (172, 16..=31, _)
                    | (192, 0, 0 | 2)
                    | (192, 88, 99)
                    | (192, 168, _)
                    | (198, 18 | 19, _)
                    | (198, 51, 100)
                    | (203, 0, 113)
            ) && v4 != Ipv4Addr::new(168, 63, 129, 16)
        }
        IpAddr::V6(v6) => {
            let [a, b, ..] = v6.segments();
            (0x2000..=0x3fff).contains(&a)
                && !matches!(
                    (a, b),
                    (0x2001, 0..=0x01ff | 0x0db8) | (0x2002, _) | (0x3fff, 0..=0x0fff)
                )
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PinnedHop {
    host: String,
    addr: SocketAddr,
    path_query: String,
}

impl PinnedHop {
    pub fn new(host: String, ip: IpAddr, path_query: String) -> Result<Self> {
        validate_fetch_host(&host)?;
        let ip = ip.to_canonical();
        if !public_fetch_ip(ip)
            || host
                .parse::<IpAddr>()
                .is_ok_and(|literal| literal.to_canonical() != ip)
            || !path_query.starts_with('/')
            || path_query.starts_with("//")
            || path_query.len() > 4096
            || path_query.contains(['#', '\\'])
            || !path_query.bytes().all(|b| b.is_ascii_graphic())
        {
            return Err(PocketError::Sandbox("invalid pinned hop"));
        }
        Ok(Self {
            host,
            addr: SocketAddr::new(ip, 443),
            path_query,
        })
    }

    pub fn host(&self) -> &str {
        &self.host
    }
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }
    pub fn path_query(&self) -> &str {
        &self.path_query
    }
}

#[derive(Debug)]
pub struct FetchResponse {
    pub status: u16,
    pub location: Option<String>,
    pub content_type: String,
    pub body: Vec<u8>,
    pub permit: MemoryPermit,
}

/// S2 implements one direct HTTPS hop. No DNS, redirects, cookies or provider state.
pub trait PinnedFetch: Send + Sync {
    fn get_pinned(
        &self,
        hop: &PinnedHop,
        control: RunControl<'_>,
        max_bytes: usize,
    ) -> Result<FetchResponse>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApprovalDecision {
    AllowOnce,
    Deny,
    AllowForSession,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct McpIdentity {
    pub alias: String,
    pub launch_sha256: [u8; 32],
    pub generation: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ApprovalScope {
    pub workspace_identity: FileIdentity,
    pub workspace_generation: u64,
    pub tool: String,
    pub risk: ToolRisk,
    pub arguments_sha256: [u8; 32],
    pub paths: Vec<PathBuf>,
    pub destination: Option<PinnedHop>,
    pub command_summary: Option<String>,
    pub danger_reason: Option<String>,
    pub mcp_server: Option<McpIdentity>,
    pub mutating: bool,
}

pub struct ApprovalRequest<'a> {
    pub spec: &'a ToolSpec,
    pub scope: &'a ApprovalScope,
}

/// Single coordinator thread only. Worker threads never read terminal input.
pub trait ApprovalGate {
    fn decide(&mut self, request: ApprovalRequest<'_>) -> Result<ApprovalDecision>;
}

/// S4 brokers redirect decisions on the coordinator. No worker reads the TTY.
pub trait RedirectGate: Send + Sync {
    fn approve(&self, scope: &ApprovalScope, control: RunControl<'_>) -> Result<()>;

    /// Time spent waiting for approvals during this call, excluding network I/O.
    fn approval_wait(&self) -> Duration {
        Duration::ZERO
    }
}

pub struct PrepareContext<'a> {
    pub control: RunControl<'a>,
    pub memory: &'a Arc<MemoryBudget>,
}

pub struct ToolContext<'a> {
    pub control: RunControl<'a>,
    pub memory: &'a Arc<MemoryBudget>,
    /// Pre-reserved portion of the batch allowance, including error text.
    pub output_limit: usize,
    /// Total parallelism allotted to this call, including its current worker.
    pub worker_budget: NonZeroUsize,
    pub checkpoints: &'a dyn CheckpointStore,
    pub redirects: &'a dyn RedirectGate,
}

pub trait Tool: Send + Sync {
    fn spec(&self) -> &ToolSpec;
    fn prepare(&self, ctx: &PrepareContext<'_>, call: &ToolCall) -> Result<Box<dyn PreparedCall>>;
}

/// Owns the validated plan and pinned capabilities. One approval, one execution.
pub trait PreparedCall: Send {
    fn scope(&self) -> &ApprovalScope;
    /// Keep mandatory scratch attached to the plan across worker launch.
    fn admit_scratch(&mut self, _memory: &Arc<MemoryBudget>) -> Result<()> {
        Ok(())
    }
    fn execute(self: Box<Self>, ctx: &ToolContext<'_>) -> Result<ToolResult>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FileIdentity {
    /// Volume serial and 128-bit file ID, or st_dev and st_ino.
    pub volume: u64,
    pub file: u128,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MetadataFingerprint {
    pub modified_ns: i128,
    pub mode_or_attributes: u32,
    pub links: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileState {
    Missing,
    Present {
        identity: FileIdentity,
        sha256: [u8; 32],
        len: u64,
        metadata: MetadataFingerprint,
    },
}

/// Paths are workspace-relative. None means delete. Some(&[]) writes an empty file.
pub struct FileMutation<'a> {
    pub path: &'a Path,
    pub expected: FileState,
    pub replacement: Option<&'a [u8]>,
}

pub type CheckpointId = u64;

/// Newest-first selection for approval. Revalidate against the ring under lock.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UndoPreview {
    pub workspace_generation: u64,
    pub ids: Vec<CheckpointId>,
    pub paths: Vec<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckpointStats {
    pub count: usize,
    pub max_count: usize,
    pub used_bytes: usize,
    pub max_bytes: usize,
    /// Nonempty suspends mutations pending explicit recovery.
    pub degraded_paths: Vec<PathBuf>,
}

/// Bound to one validated workspace. S3 owns snapshot capture AND commit so a
/// caller cannot accidentally publish a mutation before reserving its preimage.
pub trait CheckpointStore: Send + Sync {
    fn stats(&self) -> CheckpointStats;
    fn apply(&self, changes: &[FileMutation<'_>], control: RunControl<'_>) -> Result<CheckpointId>;
    fn preview_undo(&self, count: NonZeroUsize) -> Result<UndoPreview>;
    fn undo(&self, preview: &UndoPreview, control: RunControl<'_>) -> Result<Vec<CheckpointId>>;
}

// Compact JSONL persistence and independent, redacted automation events.

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionHeader {
    pub version: u16,
    pub session_id: String,
    pub created_at_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionSummary {
    pub header: SessionHeader,
    pub updated_at_ms: u64,
    pub message_count: usize,
    pub ledger: CostLedger,
    pub partial: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum SessionRecord {
    Header(SessionHeader),
    /// A complete user turn or a closed prefix after interruption.
    Turn {
        at_ms: u64,
        messages: Vec<Message>,
        entries: Vec<LedgerEntry>,
    },
    /// Replaces the active context after compaction/clear. Prior charges stand.
    Context {
        at_ms: u64,
        messages: Vec<Message>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionSnapshot {
    pub header: SessionHeader,
    pub updated_at_ms: u64,
    pub messages: Vec<Message>,
    pub ledger: CostLedger,
}

impl SessionSnapshot {
    pub fn new(header: SessionHeader) -> Result<Self> {
        if header.version != SESSION_VERSION || !valid_session_id(&header.session_id) {
            return Err(PocketError::Protocol("invalid session header"));
        }
        Ok(Self {
            updated_at_ms: header.created_at_ms,
            header,
            messages: Vec::new(),
            ledger: CostLedger::default(),
        })
    }

    /// Replay only validated, complete records. Clock adjustments never reorder turns.
    pub fn apply(&mut self, record: SessionRecord) -> Result<()> {
        let at_ms = match record {
            SessionRecord::Header(_) => {
                return Err(PocketError::Protocol("duplicate session header"))
            }
            SessionRecord::Turn {
                at_ms,
                messages,
                entries,
            } => {
                validate_pairing(&messages)?;
                let mut ledger = self.ledger;
                for entry in &entries {
                    ledger.record_history(entry)?;
                }
                self.messages.extend(messages);
                self.ledger = ledger;
                at_ms
            }
            SessionRecord::Context { at_ms, messages } => {
                validate_pairing(&messages)?;
                self.messages = messages;
                at_ms
            }
        };
        self.updated_at_ms = self.updated_at_ms.max(at_ms);
        Ok(())
    }
}

/// Versioned independently of archive records. Never emit raw tool arguments or output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum CliEvent {
    Started {
        version: u16,
        session_id: String,
        provider: String,
        model: String,
    },
    TextDelta {
        text: String,
    },
    Retry {
        attempt: u32,
        delay_ms: u64,
        status: u16,
    },
    ToolCall {
        id: String,
        name: String,
    },
    ToolResult {
        call_id: String,
        is_error: bool,
        truncated: bool,
    },
    Usage(LedgerEntry),
    Compacted {
        before: usize,
        after: usize,
    },
    Error {
        code: String,
        message: String,
    },
    Done {
        ok: bool,
        ledger: CostLedger,
    },
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn calls() -> Vec<Message> {
        let call = |id: &str| {
            ContentBlock::ToolCall(ToolCall {
                id: id.into(),
                native_id: None,
                name: "read_file".into(),
                arguments: Map::from_iter([("path".into(), json!("a.txt"))]),
                thought_signature: None,
            })
        };
        let result = |id: &str| {
            Message::tool(ToolResult {
                call_id: id.into(),
                tool_name: None,
                output: "line\n二".into(),
                is_error: id == "b",
                truncated: false,
            })
        };
        vec![
            Message::text(Role::User, "read"),
            Message {
                role: Role::Assistant,
                replay: None,
                content: vec![call("a"), call("b")],
            },
            result("a"),
            result("b"),
            Message::text(Role::Assistant, "done"),
        ]
    }

    fn header() -> SessionHeader {
        SessionHeader {
            version: SESSION_VERSION,
            session_id: "0123456789abcdef0123456789abcdef".into(),
            created_at_ms: 10,
        }
    }

    #[test]
    fn config_defaults_and_bounds() {
        let mut config: Config = serde_json::from_value(json!({
            "active_provider": "a",
            "providers": {"a": {"kind":"openai_responses", "model":"m", "context_window":4096, "max_output_tokens":512}},
            "storage":"usb_safe",
            "limits":{"parallelism":2}
        })).unwrap();
        config.validate().unwrap();
        assert_eq!(config.storage, Some(StorageMode::UsbSafe));
        assert_eq!(config.limits.max_rounds, Limits::default().max_rounds);
        let mut bad = serde_json::to_value(&config).unwrap();
        bad["providers"]["a"]["api_key"] = json!("forbidden");
        assert!(serde_json::from_value::<Config>(bad).is_err());
        for parallelism in [0, MAX_WORKERS + 1] {
            config.limits.parallelism = parallelism;
            assert!(config.validate().is_err());
        }
        config.limits = Limits::default();
        config.providers.get_mut("a").unwrap().key_env = Some("NOT=AN_ENV_NAME".into());
        assert!(config.validate().is_err());
        config.providers.get_mut("a").unwrap().key_env = Some("OPENAI_API_KEY".into());
        config.validate().unwrap();
        config.providers.get_mut("a").unwrap().max_output_tokens = 4096;
        assert!(config.validate().is_err());
    }

    #[test]
    fn groups_are_closed_and_ordered() {
        let messages = calls();
        assert_eq!(paired_ranges(&messages).unwrap(), [0..1, 1..4, 4..5]);
        assert_eq!(messages[1].tool_calls().count(), 2);
        assert!(validate_pairing(&[]).is_ok());
        for split in [0, 1, 4, 5] {
            validate_pairing(&messages[..split]).unwrap();
            validate_pairing(&messages[split..]).unwrap();
        }
        for split in [2, 3] {
            assert!(validate_pairing(&messages[..split]).is_err());
            assert!(validate_pairing(&messages[split..]).is_err());
        }
        let mut reordered = messages.clone();
        reordered.swap(2, 3);
        assert!(validate_pairing(&reordered).is_err());
        let mut duplicate = messages.clone();
        duplicate[1].content[1] = messages[1].content[0].clone();
        duplicate[3] = messages[2].clone();
        assert!(validate_pairing(&duplicate).is_err());
        let mut invalid = messages;
        invalid[1].role = Role::User;
        assert!(validate_pairing(&invalid).is_err());
    }

    #[test]
    fn only_finished_valid_calls_are_dispatchable() {
        let messages = calls();
        let mut assistant = messages[1].clone();
        assistant.validate_finish(FinishReason::ToolCalls).unwrap();
        for reason in [
            FinishReason::Length,
            FinishReason::Filtered,
            FinishReason::Stop,
        ] {
            assert!(assistant.validate_finish(reason).is_err());
        }
        assert!(messages[0].validate_finish(FinishReason::Stop).is_err());
        assert!(messages[4]
            .validate_finish(FinishReason::ToolCalls)
            .is_err());
        assistant.content[1] = assistant.content[0].clone();
        assert!(assistant.validate_finish(FinishReason::ToolCalls).is_err());
        let base = assistant.tool_calls().next().unwrap().clone();
        assistant.content = (0..=MAX_CALLS_PER_BATCH)
            .map(|i| {
                ContentBlock::ToolCall(ToolCall {
                    id: i.to_string(),
                    ..base.clone()
                })
            })
            .collect();
        assert!(matches!(
            assistant.validate_finish(FinishReason::ToolCalls),
            Err(PocketError::Limit(_))
        ));
    }

    #[test]
    fn text_only_responses_enforces_aggregate_phase_bytes() {
        let count = MAX_REPLAY_BYTES / 256;
        let mut msg = Message::text(Role::Assistant, "ok");
        msg.content.resize(count, msg.content[0].clone());
        msg.replay = Some(ReplayMetadata {
            provider: ProviderKind::OpenAiResponses,
            profile: "p".into(),
            model: "m".into(),
            phase: None,
            response_items: (0..count)
                .map(|start| ResponseItem {
                    start,
                    phase: Some("p".repeat(256)),
                })
                .collect(),
        });
        msg.validate_finish(FinishReason::Stop).unwrap();
        msg.replay.as_mut().unwrap().phase = Some("p".into());
        assert!(matches!(
            msg.validate_finish(FinishReason::Stop),
            Err(PocketError::Limit("opaque replay metadata"))
        ));
    }

    #[test]
    fn record_roundtrip_and_transactional_replay() {
        let record = SessionRecord::Turn {
            at_ms: 20,
            messages: calls(),
            entries: vec![],
        };
        let line = serde_json::to_string(&record).unwrap();
        assert!(!line.contains('\n'));
        assert!(line.contains(r#""type":"tool_call""#));
        let decoded: SessionRecord = serde_json::from_str(&line).unwrap();
        assert_eq!(decoded, record);
        let mut snapshot = SessionSnapshot::new(header()).unwrap();
        snapshot.apply(decoded).unwrap();
        let before = snapshot.clone();
        assert!(snapshot
            .apply(SessionRecord::Context {
                at_ms: 30,
                messages: calls()[..2].to_vec()
            })
            .is_err());
        assert!(snapshot.apply(SessionRecord::Header(header())).is_err());
        assert_eq!(snapshot, before);
        assert!(SessionSnapshot::new(SessionHeader {
            session_id: "../x".into(),
            ..header()
        })
        .is_err());
    }

    #[test]
    fn jsonl_and_mcp_wire_names_are_stable() {
        let event = CliEvent::ToolResult {
            call_id: "t".into(),
            is_error: true,
            truncated: false,
        };
        let wire = json!({"type":"tool_result","call_id":"t","is_error":true,"truncated":false});
        assert_eq!(serde_json::to_value(&event).unwrap(), wire);
        assert_eq!(serde_json::from_value::<CliEvent>(wire).unwrap(), event);
        let desc: McpToolDescriptor = serde_json::from_value(json!({
            "name":"get", "inputSchema":{"type":"object"}, "annotations":{"readOnlyHint":true}
        }))
        .unwrap();
        assert_eq!(desc.input_schema["type"], "object");
        assert!(
            serde_json::from_value::<ToolCall>(json!({"id":"x","name":"get","arguments":[]}))
                .is_err()
        );
    }

    #[test]
    fn ledger_never_double_counts_reasoning_or_conflates_unknown_with_free() {
        let price = Pricing {
            input: 10,
            cache_read: Some(2),
            cache_write_5m: None,
            cache_write_1h: None,
            output: 30,
        };
        let mut usage = TokenUsage {
            input: 3,
            cache_read: 4,
            output: 2,
            reasoning: 1,
            ..Default::default()
        };
        let mut ledger = CostLedger::default();
        let mut entry = LedgerEntry {
            provider: "p".into(),
            model: "m".into(),
            usage: Some(usage),
            cost_pico_usd: price.cost_pico_usd(usage).unwrap(),
        };
        ledger.record(&entry).unwrap();
        assert_eq!(ledger.known_cost_pico_usd, 98);
        usage.cache_write_5m = 1;
        entry.usage = Some(usage);
        entry.cost_pico_usd = price.cost_pico_usd(usage).unwrap();
        ledger.record(&entry).unwrap();
        entry.usage = None;
        ledger.record(&entry).unwrap();
        assert_eq!(
            (ledger.requests, ledger.missing_price, ledger.missing_usage),
            (3, 1, 1)
        );
        assert_eq!(ledger.usage.output, 4);
        assert_eq!(ledger.known_cost_pico_usd, 98);
        let before = ledger;
        usage.input = u64::MAX;
        assert!(price.cost_pico_usd(usage).is_err());
        entry.usage = Some(usage);
        assert!(ledger.record(&entry).is_err());
        usage.reasoning = 3;
        usage.input = 0;
        entry.usage = Some(usage);
        assert!(ledger.record(&entry).is_err());
        assert_eq!(ledger, before);
    }

    #[test]
    fn unclassified_cache_writes_preserve_counts_without_guessing_price() {
        let price = Pricing {
            input: 10,
            cache_read: Some(2),
            cache_write_5m: Some(20),
            cache_write_1h: Some(30),
            output: 30,
        };
        let usage = TokenUsage {
            cache_write_unknown: 18,
            ..Default::default()
        };
        let entry = LedgerEntry {
            provider: "p".into(),
            model: "m".into(),
            usage: Some(usage),
            cost_pico_usd: price.cost_pico_usd(usage).unwrap(),
        };
        assert_eq!(entry.cost_pico_usd, None);
        let json = serde_json::to_value(CliEvent::Usage(entry.clone())).unwrap();
        assert_eq!(json["type"], "usage");
        assert_eq!(json["usage"]["cache_write_unknown"], 18);
        assert_eq!(
            serde_json::from_value::<CliEvent>(json).unwrap(),
            CliEvent::Usage(entry.clone())
        );
        let mut snapshot = SessionSnapshot::new(header()).unwrap();
        snapshot
            .apply(SessionRecord::Turn {
                at_ms: 20,
                messages: calls(),
                entries: vec![entry],
            })
            .unwrap();
        snapshot
            .apply(SessionRecord::Context {
                at_ms: 18,
                messages: vec![],
            })
            .unwrap();
        assert!(snapshot.messages.is_empty());
        assert_eq!(snapshot.updated_at_ms, 20);
        assert_eq!(snapshot.ledger.usage, usage);
        assert_eq!(snapshot.ledger.missing_price, 1);
    }

    #[test]
    fn cancellation_deadline_and_redaction() {
        let cancelled = AtomicBool::new(false);
        let control = RunControl {
            cancelled: &cancelled,
            deadline: Instant::now(),
        };
        assert!(matches!(control.remaining(), Err(PocketError::Timeout)));
        control.cancel();
        assert!(matches!(control.remaining(), Err(PocketError::Cancelled)));
        let error = PocketError::from(io::Error::other("sensitive"));
        assert!(!error.to_string().contains("sensitive"));
        assert_ne!(
            PocketError::VaultAuthentication.code(),
            PocketError::WrongPassphrase.code()
        );
    }

    #[test]
    fn explicit_pure_rust_tls_builder_supports_both_versions() {
        use rustls::{version, ClientConfig, RootCertStore};
        let roots = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        assert!(!roots.is_empty());
        let base = crate::platform::tls_config(crate::platform::TlsRoute::Provider).unwrap();
        for protocol in [&version::TLS12, &version::TLS13] {
            let client = ClientConfig::builder_with_provider(Arc::clone(base.crypto_provider()))
                .with_protocol_versions(&[protocol])
                .unwrap()
                .with_root_certificates(roots.clone())
                .with_no_client_auth();
            assert!(client.enable_sni);
        }
    }

    #[test]
    fn vault_dependency_contract_authenticates_header() {
        use chacha20poly1305::{AeadInOut, ChaCha20Poly1305, KeyInit, Nonce};
        use zeroize::Zeroizing;

        // Test-only work factor. Production v1 fixes this at 600000 iterations.
        let mut salt = [0; 16];
        getrandom::fill(&mut salt).unwrap();
        let mut key = Zeroizing::new([0u8; 32]);
        pbkdf2::pbkdf2_hmac::<sha2::Sha256>(b"fixture", &salt, 2, key.as_mut());
        let cipher = ChaCha20Poly1305::new_from_slice(key.as_ref()).unwrap();
        let nonce = Nonce::from([2u8; 12]);
        let mut buf = Zeroizing::new(Vec::with_capacity(7 + 16));
        buf.extend_from_slice(b"fixture");
        let original_capacity = buf.capacity();
        cipher
            .encrypt_in_place(&nonce, b"header", &mut *buf)
            .unwrap();
        assert_eq!(buf.capacity(), original_capacity);
        let mut copy = buf.clone();
        assert!(cipher
            .decrypt_in_place(&nonce, b"changed", &mut *copy)
            .is_err());
        cipher
            .decrypt_in_place(&nonce, b"header", &mut *buf)
            .unwrap();
        assert_eq!(buf.as_slice(), b"fixture");
    }

    #[test]
    fn archived_jsonl_is_searchable_after_gzip_roundtrip() {
        use std::io::Read;
        let memory = Arc::new(MemoryBudget::new(GZIP_SCRATCH_BYTES));
        let bytes = memory
            .fast_gzip(Vec::new(), |writer| {
                assert_eq!(memory.used(), GZIP_SCRATCH_BYTES);
                serde_json::to_writer(&mut *writer, &SessionRecord::Header(header()))?;
                writer.write_all(b"\n")?;
                Ok(())
            })
            .unwrap();
        assert_eq!(memory.used(), 0);
        let mut line = String::new();
        let mut decoder = flate2::bufread::GzDecoder::new(&bytes[..]);
        decoder.read_to_string(&mut line).unwrap();
        assert!(decoder.into_inner().is_empty());
        assert!(bounded_regex(r"[0-9a-f]{32}").unwrap().is_match(&line));
        for extra in [&bytes[..], b"junk"] {
            let trailing = [bytes.as_slice(), extra].concat();
            let mut decoder = flate2::bufread::GzDecoder::new(&trailing[..]);
            io::copy(&mut decoder, &mut io::sink()).unwrap();
            assert_eq!(decoder.into_inner(), extra);
        }
        assert_eq!(
            serde_json::from_str::<SessionRecord>(&line).unwrap(),
            SessionRecord::Header(header())
        );
    }

    #[test]
    fn session_id_is_exact_lowercase_hex() {
        assert!(valid_session_id(&header().session_id));
        for id in [
            "a".repeat(31),
            "a".repeat(33),
            "A".repeat(32),
            "g".repeat(32),
            "0".repeat(31) + "/",
            "0".repeat(31) + "\n",
            "é".repeat(16),
        ] {
            assert!(!valid_session_id(&id));
            assert!(SessionSnapshot::new(SessionHeader {
                session_id: id,
                ..header()
            })
            .is_err());
        }
    }

    #[test]
    fn scoped_refusal_reasoning_and_signature_roundtrip() {
        let mut msg = Message {
            role: Role::Assistant,
            content: vec![ContentBlock::Refusal("declined".into())],
            replay: Some(ReplayMetadata {
                provider: ProviderKind::OpenAiResponses,
                profile: "open".into(),
                model: "m".into(),
                response_items: vec![],
                phase: Some("final_answer".into()),
            }),
        };
        msg.validate_finish(FinishReason::Filtered).unwrap();
        let bytes = serde_json::to_vec(&msg).unwrap();
        assert_eq!(serde_json::from_slice::<Message>(&bytes).unwrap(), msg);
        msg.content.push(ContentBlock::Reasoning {
            id: "r".into(),
            encrypted_content: String::new(),
        });
        assert!(msg.validate_finish(FinishReason::Stop).is_err());
        msg.content[1] = ContentBlock::Reasoning {
            id: "r".into(),
            encrypted_content: "opaque".into(),
        };
        msg.validate_finish(FinishReason::Stop).unwrap();
        msg.content = vec![ContentBlock::Text {
            text: String::new(),
            thought_signature: Some("sig".into()),
        }];
        assert!(msg.validate_finish(FinishReason::Stop).is_err());
        let meta = msg.replay.as_mut().unwrap();
        meta.provider = ProviderKind::Gemini;
        meta.phase = None;
        msg.validate_finish(FinishReason::Stop).unwrap();
        msg.content.push(ContentBlock::Text {
            text: String::new(),
            thought_signature: Some("s".repeat(MAX_REPLAY_BYTES)),
        });
        assert!(matches!(
            msg.validate_finish(FinishReason::Stop),
            Err(PocketError::Limit(_))
        ));
    }

    #[test]
    fn empty_terminals_are_accounting_only() {
        let message = Message {
            role: Role::Assistant,
            content: vec![],
            replay: None,
        };
        assert!(validate_pairing(std::slice::from_ref(&message)).is_err());
        let budget = Arc::new(MemoryBudget::new(1));
        for reason in [FinishReason::Length, FinishReason::Filtered] {
            let generation = Generation {
                reason,
                message: message.clone(),
                permit: budget.reserve(1).unwrap(),
            };
            assert!(generation.into_replay().unwrap().is_none());
            assert_eq!(budget.used(), 0);
        }
        for reason in [FinishReason::Stop, FinishReason::ToolCalls] {
            assert!(message.validate_finish(reason).is_err());
        }
    }

    #[test]
    fn incomplete_usage_survives_error_and_is_validated() {
        let mut terminal = json!({"type":"response.incomplete","response":{"usage":{
            "input_tokens":9,"input_tokens_details":{"cached_tokens":3},
            "output_tokens":5,"output_tokens_details":{"reasoning_tokens":2},"total_tokens":14
        }}});
        let usage = TokenUsage::from_responses_terminal(&terminal)
            .unwrap()
            .unwrap();
        assert_eq!(
            (usage.input, usage.cache_read, usage.output, usage.reasoning),
            (6, 3, 5, 2)
        );
        let report = GenerationReport {
            submission_uncertain: false,
            outcome: Err(PocketError::Cancelled),
            accounting: vec![AttemptAccounting {
                attempt: 2,
                entry: LedgerEntry {
                    provider: "a".into(),
                    model: "m".into(),
                    usage: Some(usage),
                    cost_pico_usd: None,
                },
            }],
        };
        let mut ledger = CostLedger::default();
        for attempt in report.accounting {
            ledger.record(&attempt.entry).unwrap();
        }
        assert!(report.outcome.is_err());
        assert_eq!(
            (ledger.requests, ledger.missing_price, ledger.usage),
            (1, 1, usage)
        );
        for bad in [
            json!({"input_tokens":1,"output_tokens":0,"total_tokens":2}),
            json!({"input_tokens":1,"output_tokens":0,"input_tokens_details":{"cached_tokens":2}}),
            json!({"input_tokens":1,"output_tokens":0,"output_tokens_details":{"reasoning_tokens":1}}),
            json!({"input_tokens":-1,"output_tokens":0}),
        ] {
            terminal["response"]["usage"] = bad;
            assert!(TokenUsage::from_responses_terminal(&terminal).is_err());
        }
        terminal["response"]["usage"] = Value::Null;
        assert_eq!(
            TokenUsage::from_responses_terminal(&terminal).unwrap(),
            None
        );
    }

    #[test]
    fn native_ids_names_and_batch_limits_are_checked() {
        let mut messages = calls();
        let first = messages[1].tool_calls().next().unwrap().clone();
        let mut result = messages[2].tool_result().unwrap().clone();
        assert_eq!(result.paired_name(&first).unwrap(), "read_file");
        result.tool_name = Some("shell".into());
        assert!(result.paired_name(&first).is_err());
        for block in &mut messages[1].content {
            if let ContentBlock::ToolCall(call) = block {
                call.native_id = Some("same".into());
            }
        }
        assert!(validate_pairing(&messages).is_err());
        let mut batch = vec![Message {
            role: Role::Assistant,
            replay: None,
            content: vec![],
        }];
        for i in 0..5 {
            let id = i.to_string();
            batch[0].content.push(ContentBlock::ToolCall(ToolCall {
                id: id.clone(),
                ..first.clone()
            }));
            batch.push(Message::tool(ToolResult {
                call_id: id,
                tool_name: Some(first.name.clone()),
                output: "x".repeat(MAX_TOOL_OUTPUT_BYTES),
                ..result.clone()
            }));
            assert_eq!(validate_pairing(&batch).is_ok(), i < 4);
        }
    }

    #[test]
    fn argument_fragments_are_bounded_and_reject_nested_duplicate_keys() {
        let memory = Arc::new(MemoryBudget::new(MAX_TOOL_ARGUMENT_BYTES));
        let mut buf = ArgumentBuffer::new(&memory).unwrap();
        let others = (1..32)
            .map(|_| ArgumentBuffer::new(&memory).unwrap())
            .collect::<Vec<_>>();
        assert_eq!(memory.used(), 32 * 512);
        drop(others);
        buf.push(br#"{"a":["#).unwrap();
        buf.push(br#"1,true,null,-4.5]}"#).unwrap();
        assert_eq!(buf.finish().unwrap()["a"], json!([1, true, null, -4.5]));
        assert_eq!(memory.used(), 0);
        for raw in [
            r#"{"a":1,"a":2}"#,
            r#"{"a":[{"x":1,"\u0078":2}]}"#,
            "[]",
            "{}{}",
        ] {
            let mut buf = ArgumentBuffer::new(&memory).unwrap();
            buf.push(raw.as_bytes()).unwrap();
            assert!(buf.finish().is_err());
        }
        let mut buf = ArgumentBuffer::new(&memory).unwrap();
        assert!(buf.push(&vec![b' '; MAX_TOOL_ARGUMENT_BYTES]).is_err());
        assert_eq!(memory.used(), 512);
        drop(buf);
        let memory = Arc::new(MemoryBudget::new(MAX_TOOL_ARGUMENT_BYTES + 512));
        let mut buf = ArgumentBuffer::new(&memory).unwrap();
        buf.push(&vec![b' '; MAX_TOOL_ARGUMENT_BYTES]).unwrap();
        assert!(buf.push(b"x").is_err());
        assert!(serde_json::from_str::<ToolCall>(
            r#"{"id":"a","name":"get","arguments":{"a":0,"a":1}}"#
        )
        .is_err());
    }

    #[test]
    fn budget_admission_is_shared_checked_and_released() {
        let memory = Arc::new(MemoryBudget::new(MAX_CHECKPOINT_BYTES + GZIP_SCRATCH_BYTES));
        let ring = memory.reserve(MAX_CHECKPOINT_BYTES).unwrap();
        assert!(memory.reserve(usize::MAX).is_err());
        std::thread::scope(|scope| {
            let permit = memory.reserve(GZIP_SCRATCH_BYTES).unwrap();
            scope
                .spawn(|| assert!(memory.reserve(1).is_err()))
                .join()
                .unwrap();
            drop(permit);
        });
        let result = memory.fast_gzip(io::sink(), |_| Err(PocketError::Cancelled));
        assert!(result.is_err());
        assert_eq!(memory.used(), ring.bytes());
        drop(ring);
        assert_eq!(memory.used(), 0);
        assert!(bounded_regex(&"(a)".repeat(33)).is_err());
        assert!(bounded_regex(&"(a)".repeat(32)).is_ok());
        assert!(bounded_regex(&"(".repeat(33)).is_err());
        assert!(bounded_regex(&"x".repeat(4097)).is_err());
    }

    #[test]
    fn runtime_downgrade_cannot_be_bypassed_by_a_clone() {
        let ctx = RuntimeContext::new(RuntimePaths {
            exe_dir: "bin".into(),
            data_dir: ".pocket".into(),
            workspace: "workspace".into(),
            portable: true,
            storage: StorageMode::UsbSafe,
        });
        let copy = ctx.clone();
        ctx.persistence.with_write(|| Ok(())).unwrap();
        copy.persistence.suspend(PersistenceState::Removed);
        ctx.persistence
            .suspend(PersistenceState::Writable(StorageMode::PerTurn));
        assert_eq!(ctx.persistence.state(), PersistenceState::Removed);
        assert!(ctx.persistence.with_write(|| Ok(())).is_err());
        assert!(Arc::ptr_eq(&ctx.memory, &copy.memory));
        let policy = PersistencePolicy::new(PersistenceState::Writable(StorageMode::Ephemeral));
        assert_eq!(policy.state(), PersistenceState::Ephemeral);
        assert!(policy.with_write(|| Ok(())).is_err());
        assert_eq!(
            Limits::default().parallelism,
            std::thread::available_parallelism().map_or(1, |n| n.get().min(4))
        );
    }

    #[test]
    fn secret_input_is_fixed_capacity_even_on_multibyte_overflow() {
        for (mut input, limit) in [
            (SecretInput::passphrase(), 1024),
            (SecretInput::api_key(), 8192),
        ] {
            let address = input.value.as_ptr();
            input.push_str(&"x".repeat(limit - 1)).unwrap();
            assert!(input.push_str("二").is_err());
            input.push_str("x").unwrap();
            assert!(input.push_str("x").is_err());
            let value = input.finish().unwrap();
            assert_eq!(value.as_ptr(), address);
            assert_eq!(value.len(), limit);
        }
        assert!(SecretInput::passphrase().finish().is_err());
    }

    #[test]
    fn vault_limit_includes_all_prefixes_and_kdf_is_fixed() {
        let mut entries = [
            ("a", 8192),
            ("b", 8192),
            ("c", 8192),
            ("d", 8192),
            ("e", 8192),
            ("f", 8192),
            ("g", 8192),
            ("h", 8158),
        ];
        assert_eq!(
            vault_plaintext_len(entries).unwrap(),
            MAX_VAULT_PLAINTEXT_BYTES
        );
        entries[7].1 += 1;
        assert!(matches!(
            vault_plaintext_len(entries),
            Err(PocketError::Limit(_))
        ));
        assert!(vault_plaintext_len([("a", 1), ("a", 1)]).is_err());
        assert!(vault_plaintext_len([("a", 8193)]).is_err());
        for n in [0, 1, 599_999, 600_001, u32::MAX] {
            assert!(matches!(
                vault_key_v1("fixture", &[0; 16], n),
                Err(PocketError::VaultFormat)
            ));
        }
    }

    #[test]
    fn custom_credentials_and_gemini_segments_fail_closed() {
        let mut config: Config = serde_json::from_value(json!({"providers":{"a":{
            "kind":"gemini","model":"m","context_window":32,"max_output_tokens":8
        }}}))
        .unwrap();
        for model in ["a/b", "a?b", "a#b", "a%2fb", ".."] {
            config.providers.get_mut("a").unwrap().model = model.into();
            assert!(config.validate().is_err());
        }
        config.providers.get_mut("a").unwrap().model = "models/gemini-2.5".into();
        config.validate().unwrap();
        let cfg = config.providers.get_mut("a").unwrap();
        cfg.model = "gemini-2.5".into();
        let canonical = CredentialBinding::for_route("a", cfg, None);
        canonical.authorize(None).unwrap();
        cfg.base_url = Some(format!("{}.example", canonical.base_url));
        let custom = CredentialBinding::for_route("a", cfg, None);
        assert!(custom.authorize(None).is_err());
        assert!(custom.authorize(Some(&canonical)).is_err());
        custom.authorize(Some(&custom)).unwrap();
        for url in [
            "http://relay.example",
            "https://",
            "https:///p",
            "https://host@relay.example",
        ] {
            let bad = CredentialBinding {
                base_url: url.into(),
                ..custom.clone()
            };
            assert!(bad.authorize(Some(&bad)).is_err());
        }
        assert!(
            CredentialBinding::for_route("a", cfg, Some("http://proxy.example"))
                .authorize(Some(&custom))
                .is_err()
        );
        assert!(CredentialBinding::for_route("other", cfg, None)
            .authorize(Some(&custom))
            .is_err());
    }

    #[test]
    fn fetch_filters_names_before_dns_and_normalizes_mapped_addresses() {
        for name in [
            "metadata",
            "metadata.google.internal",
            "service.local",
            "a.localhost",
            "home.arpa",
            "a.home.arpa",
            "test.internal.",
            "127.1",
            "0177.0.0.1",
            "0x7f.1",
            "127.0.0.1",
            "a.example:443",
            "a.example\r\n",
            "a..example",
        ] {
            assert!(validate_fetch_host(name).is_err(), "{name}");
        }
        for addr in [
            "0.1.2.3",
            "10.1.2.3",
            "100.64.0.1",
            "100.127.255.255",
            "127.1.2.3",
            "169.254.169.254",
            "168.63.129.16",
            "172.31.0.1",
            "192.168.0.1",
            "192.0.2.1",
            "198.19.0.1",
            "198.51.100.1",
            "203.0.113.1",
            "224.0.0.1",
            "255.255.255.255",
            "::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "fc00::",
            "fe80::",
            "64:ff9b::1",
            "2001:1ff::",
            "2001:db8::1",
            "2002::1",
            "3fff:fff::1",
            "4000::1",
        ] {
            assert!(!public_fetch_ip(addr.parse().unwrap()), "{addr}");
        }
        for addr in [
            "8.8.8.8",
            "2606:4700:4700::1111",
            "2001:200::1",
            "3fff:1000::1",
        ] {
            assert!(public_fetch_ip(addr.parse().unwrap()), "{addr}");
        }
        let hop = |host: &str, path: &str| {
            PinnedHop::new(host.into(), "::ffff:8.8.8.8".parse().unwrap(), path.into())
        };
        assert_eq!(
            hop("public.example", "/a?q=1").unwrap().addr(),
            "8.8.8.8:443".parse().unwrap()
        );
        assert!(hop("1.1.1.1", "/").is_err());
        assert!(hop("public.example", "/bad\r\n").is_err());
        assert!(hop("public.example", "//x").is_err());
    }
}
