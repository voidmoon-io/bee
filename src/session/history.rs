//! Ordinary session continuity records (`--resume`, `--fork`, `/undo`, ACP `session/load`).
//!
//! Stores **conversation history only** under `$XDG_STATE_HOME/bee/sessions/<id>.json` (default
//! `~/.local/state/bee/sessions/`), outside the project root. Policy grants, capability leases,
//! consent logs, and credentials are **never** persisted: on resume a session always starts fresh
//! from the current effective configuration with zero grants.
//!
//! ## Security & validation
//! - Directory is created `0700`, files are written atomically (`0600` temp file + `sync_all` +
//!   `rename`).
//! - Session IDs are restricted to `[A-Za-z0-9_-]{1,128}` so no ID can escape the sessions
//!   directory.
//! - Records are treated as untrusted on load: symlinks (`O_NOFOLLOW`) and non-regular files are
//!   refused, file size is bounded before and during read ([`MAX_RECORD_BYTES`]), unknown JSON
//!   fields are rejected (`deny_unknown_fields`), schema version must match [`SCHEMA_VERSION`],
//!   and message invariants are validated without panicking.
//!
//! ## Compatibility rule on resume / load
//! On resume or ACP `session/load`, the session always adopts the **current** effective
//! configuration (model, system prompt, tool surface, policy, and zero grants). Recorded
//! `(model_id, system_prompt_hash, tools)` are compared against the current session:
//! - Any difference produces explicit warning notices returned to the operator/client.
//! - System prompt comparison normalizes random per-session `<untrusted-data ... nonce="...">`
//!   attributes so unchanged repository guidance does not trigger false mismatch notices.
//! - If the active model's provider differs from a recorded reasoning block's provider, opaque
//!   reasoning blocks (`signature` / `redacted`) from the foreign provider are stripped before
//!   replay so cross-provider resumption never fails on foreign signatures.

use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};
use thiserror::Error;
use time::OffsetDateTime;

use crate::provider::Message;

/// On-disk JSON schema version. Records with a different version are refused explicitly.
pub const SCHEMA_VERSION: u32 = 1;

/// Maximum allowed serialized session record size on read or write (16 MiB).
pub const MAX_RECORD_BYTES: usize = 16 * 1024 * 1024;

/// Maximum number of messages accepted in a single session record.
pub const MAX_MESSAGES: usize = 10_000;

/// Maximum length of a session identifier in bytes.
pub const MAX_SESSION_ID_LEN: usize = 128;

/// Failures when validating, reading, or writing a session record.
#[derive(Debug, Error)]
pub enum HistoryError {
    #[error("invalid session id '{id}': {reason}")]
    InvalidId { id: String, reason: &'static str },
    #[error("session '{id}' not found")]
    NotFound { id: String },
    #[error("session record exceeds maximum size ({limit} bytes)")]
    TooLarge { limit: usize },
    #[error("unsupported session schema version {found} (expected {expected})")]
    UnsupportedVersion { found: u32, expected: u32 },
    #[error("malformed session record: {0}")]
    Malformed(String),
    #[error("session storage I/O error: {0}")]
    Io(String),
}

/// Pure resolver for the sessions directory: `$XDG_STATE_HOME/bee/sessions` when `XDG_STATE_HOME`
/// is set and non-empty, else `$HOME/.local/state/bee/sessions`.
pub fn sessions_dir_from(xdg_state_home: Option<&OsStr>, home: Option<&OsStr>) -> Option<PathBuf> {
    if let Some(xdg) = xdg_state_home.filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(xdg).join("bee").join("sessions"));
    }
    let home = home.filter(|v| !v.is_empty())?;
    Some(
        PathBuf::from(home)
            .join(".local")
            .join("state")
            .join("bee")
            .join("sessions"),
    )
}

/// Default sessions directory from the process environment.
pub fn default_sessions_dir() -> Option<PathBuf> {
    let xdg = std::env::var_os("XDG_STATE_HOME");
    let home = std::env::var_os("HOME");
    sessions_dir_from(xdg.as_deref(), home.as_deref())
}

/// Validate that a session id is safe as a single filename stem inside the sessions directory.
pub fn validate_session_id(id: &str) -> Result<(), HistoryError> {
    if id.is_empty() {
        return Err(HistoryError::InvalidId {
            id: id.to_string(),
            reason: "must not be empty",
        });
    }
    if id.len() > MAX_SESSION_ID_LEN {
        return Err(HistoryError::InvalidId {
            id: id.chars().take(32).collect(),
            reason: "exceeds 128 bytes",
        });
    }
    if !id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(HistoryError::InvalidId {
            id: id.to_string(),
            reason: "may only contain ASCII letters, digits, '-' and '_'",
        });
    }
    Ok(())
}

/// Generate a fresh, filesystem-safe session ID with `prefix` (e.g. `"repl"` or `"acp"`).
pub fn generate_session_id(prefix: &str) -> String {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let clean_prefix: String = prefix
        .bytes()
        .filter(|b| b.is_ascii_alphanumeric() || *b == b'-' || *b == b'_')
        .take(16)
        .map(|b| b as char)
        .collect();
    let prefix = if clean_prefix.is_empty() {
        "session"
    } else {
        clean_prefix.as_str()
    };
    let secs = OffsetDateTime::now_utc().unix_timestamp().max(0);
    let rand = random_hex_16(SEQ.fetch_add(1, Ordering::Relaxed));
    format!("{prefix}-{secs}-{rand}")
}

fn random_hex_16(seq: u64) -> String {
    let mut bytes = [0u8; 8];
    let filled = File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut bytes))
        .is_ok();
    if !filled {
        let nanos = OffsetDateTime::now_utc().unix_timestamp_nanos() as u64;
        let mix =
            nanos ^ ((std::process::id() as u64) << 32) ^ seq.wrapping_mul(0x9e3779b97f4a7c15);
        bytes = mix.to_be_bytes();
    }
    let mut out = String::with_capacity(16);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn rfc3339_now() -> String {
    OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_string())
}

/// Normalize random per-session `nonce="..."` attributes on `<untrusted-data ...>` and
/// `</untrusted-data ...>` envelope tags before hashing a system prompt, so unchanged repository
/// guidance produces the same fingerprint across sessions.
pub fn normalize_system_prompt(system: &str) -> String {
    let mut out = String::with_capacity(system.len());
    let mut rest = system;
    while let Some(pos) = rest.find("untrusted-data") {
        let tag_start = rest[..pos].rfind('<');
        let Some(lt) = tag_start else {
            out.push_str(&rest[..pos + "untrusted-data".len()]);
            rest = &rest[pos + "untrusted-data".len()..];
            continue;
        };
        let Some(gt_rel) = rest[pos..].find('>') else {
            break;
        };
        let tag_end = pos + gt_rel + 1;
        let tag = &rest[lt..tag_end];
        out.push_str(&rest[..lt]);
        if let Some(nonce_pos) = tag.find("nonce=\"") {
            let val_start = nonce_pos + "nonce=\"".len();
            if let Some(quote_rel) = tag[val_start..].find('"') {
                out.push_str(&tag[..val_start]);
                out.push_str("<nonce>");
                out.push_str(&tag[val_start + quote_rel..]);
            } else {
                out.push_str(tag);
            }
        } else {
            out.push_str(tag);
        }
        rest = &rest[tag_end..];
    }
    out.push_str(rest);
    out
}

/// Compute a deterministic SHA-256 hex digest of the normalized system prompt.
pub fn system_prompt_hash(system: &str) -> String {
    let normalized = normalize_system_prompt(system);
    sha256_hex(normalized.as_bytes())
}

/// Minimal FIPS 180-4 SHA-256 implementation so session history stays free of optional features.
fn sha256_hex(input: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let bit_len = (input.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity((input.len() + 9 + 63) & !63);
    padded.extend_from_slice(input);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[4 * i],
                chunk[4 * i + 1],
                chunk[4 * i + 2],
                chunk[4 * i + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }
    let mut out = String::with_capacity(64);
    for word in h {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{word:08x}");
    }
    out
}

/// On-disk session record: conversation history plus non-secret metadata for continuity and
/// compatibility checks. `deny_unknown_fields` ensures tampered keys (grants, leases, secrets)
/// are rejected outright on load.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionRecord {
    pub schema_version: u32,
    pub id: String,
    pub workdir: String,
    pub created_at: String,
    pub updated_at: String,
    pub model_id: String,
    pub system_prompt_hash: String,
    pub tools: Vec<String>,
    pub messages: Vec<Message>,
}

/// The active session's configuration fingerprint for compatibility checking on resume.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionContext {
    pub model_id: String,
    pub system_prompt_hash: String,
    pub tools: Vec<String>,
}

impl SessionContext {
    /// Build a normalized context snapshot from the current model, effective system prompt, and
    /// enabled tool names.
    pub fn new(
        model_id: impl Into<String>,
        effective_system_prompt: &str,
        tools: impl IntoIterator<Item = String>,
    ) -> Self {
        let tools: Vec<String> = tools
            .into_iter()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        SessionContext {
            model_id: model_id.into(),
            system_prompt_hash: system_prompt_hash(effective_system_prompt),
            tools,
        }
    }
}

impl SessionRecord {
    /// Construct a fresh, empty session record for the given working directory and context.
    pub fn new(id: String, workdir: &Path, ctx: &SessionContext) -> Self {
        let now = rfc3339_now();
        let canonical = canonical_workdir(workdir);
        SessionRecord {
            schema_version: SCHEMA_VERSION,
            id,
            workdir: canonical,
            created_at: now.clone(),
            updated_at: now,
            model_id: ctx.model_id.clone(),
            system_prompt_hash: ctx.system_prompt_hash.clone(),
            tools: ctx.tools.clone(),
            messages: Vec::new(),
        }
    }

    /// Update the record's conversation and active context metadata, refreshing `updated_at`.
    pub fn update(&mut self, messages: Vec<Message>, ctx: &SessionContext) {
        self.updated_at = rfc3339_now();
        self.model_id = ctx.model_id.clone();
        self.system_prompt_hash = ctx.system_prompt_hash.clone();
        self.tools = ctx.tools.clone();
        self.messages = messages;
    }
}

/// Differences between a stored session record and the current effective session configuration.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CompatibilityReport {
    /// `(recorded_model_id, current_model_id)` when the model changed.
    pub model_changed: Option<(String, String)>,
    /// True when the normalized system prompt fingerprint differs.
    pub system_prompt_changed: bool,
    /// Tools present now that were not recorded.
    pub tools_added: Vec<String>,
    /// Tools recorded that are not enabled now.
    pub tools_removed: Vec<String>,
}

impl CompatibilityReport {
    pub fn is_exact_match(&self) -> bool {
        self.model_changed.is_none()
            && !self.system_prompt_changed
            && self.tools_added.is_empty()
            && self.tools_removed.is_empty()
    }

    /// Human-readable notices describing every mismatch; empty when everything matches.
    pub fn notices(&self) -> Vec<String> {
        let mut out = Vec::new();
        if let Some((old, new)) = &self.model_changed {
            out.push(format!(
                "session notice: model changed from {old} to {new} (continuing with current model {new})"
            ));
        }
        if self.system_prompt_changed {
            out.push(
                "session notice: system prompt changed since this session was saved (continuing with current system prompt)"
                    .to_string(),
            );
        }
        if !self.tools_added.is_empty() || !self.tools_removed.is_empty() {
            let mut diff = Vec::new();
            if !self.tools_added.is_empty() {
                diff.push(format!("added: {}", self.tools_added.join(", ")));
            }
            if !self.tools_removed.is_empty() {
                diff.push(format!("removed: {}", self.tools_removed.join(", ")));
            }
            out.push(format!(
                "session notice: tool set changed ({}; continuing with current tools)",
                diff.join("; ")
            ));
        }
        out
    }
}

/// Compare a loaded record against the current effective configuration.
pub fn check_compatibility(
    record: &SessionRecord,
    current: &SessionContext,
) -> CompatibilityReport {
    let model_changed = (record.model_id != current.model_id)
        .then(|| (record.model_id.clone(), current.model_id.clone()));
    let system_prompt_changed = record.system_prompt_hash != current.system_prompt_hash;
    let old_tools: BTreeSet<&str> = record.tools.iter().map(String::as_str).collect();
    let new_tools: BTreeSet<&str> = current.tools.iter().map(String::as_str).collect();
    let tools_added = new_tools
        .difference(&old_tools)
        .map(|s| (*s).to_string())
        .collect();
    let tools_removed = old_tools
        .difference(&new_tools)
        .map(|s| (*s).to_string())
        .collect();
    CompatibilityReport {
        model_changed,
        system_prompt_changed,
        tools_added,
        tools_removed,
    }
}

/// Provider prefix of a `"<provider>/<model>"` id.
fn provider_of(model_id: &str) -> &str {
    model_id.split('/').next().unwrap_or("")
}

/// Strip opaque reasoning blocks that belong to a different provider than `current_model_id`, so
/// resuming a conversation onto another provider never replays foreign cryptographic signatures.
/// Returns the number of reasoning blocks stripped.
pub fn sanitize_for_model(
    messages: &mut [Message],
    recorded_model_id: &str,
    current_model_id: &str,
) -> usize {
    let current_provider = provider_of(current_model_id);
    let provider_changed = provider_of(recorded_model_id) != current_provider;
    let mut stripped = 0usize;
    for msg in messages {
        if let Message::Assistant { reasoning, .. } = msg {
            let before = reasoning.len();
            reasoning.retain(|block| {
                if let Some(p) = &block.provider {
                    return p == current_provider;
                }
                // Untagged reasoning blocks with opaque signatures/redacted payloads cannot safely
                // cross a provider boundary.
                !(provider_changed && (block.signature.is_some() || block.redacted.is_some()))
            });
            stripped += before - reasoning.len();
        }
    }
    stripped
}

/// Drop the last exchange (the last user message plus all assistant/tool turns that answered it)
/// from `messages`. When `recorded_start` is a valid index pointing to a `Message::User`, truncates
/// there (preserving multi-steering exchanges as one unit); otherwise truncates at the last
/// `Message::User` in `messages`. Returns the number of messages removed, or `None` if nothing can
/// be undone.
pub fn undo_last_exchange(
    messages: &mut Vec<Message>,
    recorded_start: Option<usize>,
) -> Option<usize> {
    let cut = match recorded_start {
        Some(idx)
            if idx < messages.len() && matches!(messages.get(idx), Some(Message::User { .. })) =>
        {
            idx
        }
        _ => messages
            .iter()
            .rposition(|m| matches!(m, Message::User { .. }))?,
    };
    let dropped = messages.len() - cut;
    messages.truncate(cut);
    Some(dropped)
}

/// Canonicalize `path` when possible, otherwise return it as a string.
pub fn canonical_workdir(path: &Path) -> String {
    fs::canonicalize(path)
        .unwrap_or_else(|_| path.to_path_buf())
        .to_string_lossy()
        .into_owned()
}

/// Compare a stored workdir string against a path, canonicalizing both when possible.
pub fn workdir_matches(recorded: &str, candidate: &Path) -> bool {
    let a = canonical_workdir(Path::new(recorded));
    let b = canonical_workdir(candidate);
    a == b
}

/// Validate an untrusted deserialized [`SessionRecord`] against all invariants.
fn validate_record(record: &SessionRecord, expected_id: &str) -> Result<(), HistoryError> {
    if record.schema_version != SCHEMA_VERSION {
        return Err(HistoryError::UnsupportedVersion {
            found: record.schema_version,
            expected: SCHEMA_VERSION,
        });
    }
    validate_session_id(&record.id)?;
    if record.id != expected_id {
        return Err(HistoryError::Malformed(format!(
            "record id '{}' does not match filename '{}'",
            record.id, expected_id
        )));
    }
    if record.workdir.is_empty() || record.workdir.contains('\0') {
        return Err(HistoryError::Malformed("invalid workdir".into()));
    }
    if record.model_id.is_empty() || record.model_id.contains('\0') {
        return Err(HistoryError::Malformed("invalid model_id".into()));
    }
    if record.messages.len() > MAX_MESSAGES {
        return Err(HistoryError::Malformed(format!(
            "too many messages ({} > {MAX_MESSAGES})",
            record.messages.len()
        )));
    }
    for (idx, msg) in record.messages.iter().enumerate() {
        match msg {
            Message::User { .. } => {}
            Message::Assistant { tool_calls, .. } => {
                for tc in tool_calls {
                    if tc.id.is_empty() || tc.id.contains('\0') {
                        return Err(HistoryError::Malformed(format!(
                            "message {idx} has an invalid tool call id"
                        )));
                    }
                    if tc.name.is_empty() || tc.name.contains('\0') {
                        return Err(HistoryError::Malformed(format!(
                            "message {idx} has an invalid tool call name"
                        )));
                    }
                }
            }
            Message::ToolResult { call_id, name, .. } => {
                if call_id.is_empty() || call_id.contains('\0') {
                    return Err(HistoryError::Malformed(format!(
                        "message {idx} has an invalid tool result call_id"
                    )));
                }
                if name.is_empty() || name.contains('\0') {
                    return Err(HistoryError::Malformed(format!(
                        "message {idx} has an invalid tool result name"
                    )));
                }
            }
        }
    }
    Ok(())
}

/// Persistent store of ordinary session records under a single directory.
#[derive(Debug, Clone)]
pub struct SessionStore {
    dir: PathBuf,
    max_bytes: usize,
}

impl SessionStore {
    /// Open a store rooted at `dir`. The directory is created lazily on first write.
    pub fn new(dir: PathBuf) -> Self {
        SessionStore {
            dir,
            max_bytes: MAX_RECORD_BYTES,
        }
    }

    /// Open the default store (`$XDG_STATE_HOME/bee/sessions` or `~/.local/state/bee/sessions`).
    pub fn default_location() -> Option<Self> {
        default_sessions_dir().map(Self::new)
    }

    /// Override the maximum record byte size (primarily for tests).
    pub fn with_max_bytes(mut self, max_bytes: usize) -> Self {
        self.max_bytes = max_bytes;
        self
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Path for a validated session ID inside this store.
    pub fn path_for(&self, id: &str) -> Result<PathBuf, HistoryError> {
        validate_session_id(id)?;
        Ok(self.dir.join(format!("{id}.json")))
    }

    /// Atomically persist `record` with `0700` directory and `0600` file permissions.
    pub fn save(&self, record: &SessionRecord) -> Result<PathBuf, HistoryError> {
        validate_record(record, &record.id)?;
        let bytes = serde_json::to_vec_pretty(record)
            .map_err(|e| HistoryError::Malformed(format!("cannot serialize record: {e}")))?;
        if bytes.len() > self.max_bytes {
            return Err(HistoryError::TooLarge {
                limit: self.max_bytes,
            });
        }

        ensure_private_dir(&self.dir)?;

        static TMP_SEQ: AtomicU64 = AtomicU64::new(0);
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp_name = format!(".tmp-{}-{}-{seq}.json", record.id, std::process::id());
        let tmp_path = self.dir.join(tmp_name);
        let dest_path = self.path_for(&record.id)?;

        let mut file = create_private_file(&tmp_path)?;
        let write_res = file.write_all(&bytes).and_then(|()| file.sync_all());
        drop(file);
        if let Err(e) = write_res {
            let _ = fs::remove_file(&tmp_path);
            return Err(HistoryError::Io(format!(
                "write {}: {e}",
                tmp_path.display()
            )));
        }
        if let Err(e) = fs::rename(&tmp_path, &dest_path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(HistoryError::Io(format!(
                "rename {} -> {}: {e}",
                tmp_path.display(),
                dest_path.display()
            )));
        }
        Ok(dest_path)
    }

    /// Load and validate the session record for `id`. Refuses symlinks, non-regular files,
    /// oversized files, unknown fields, and unsupported schema versions.
    pub fn load(&self, id: &str) -> Result<SessionRecord, HistoryError> {
        let path = self.path_for(id)?;
        let bytes = read_bounded_regular_file(&path, self.max_bytes, id)?;
        let record: SessionRecord =
            serde_json::from_slice(&bytes).map_err(|e| HistoryError::Malformed(format!("{e}")))?;
        validate_record(&record, id)?;
        Ok(record)
    }

    /// Copy `source_id`'s conversation history into a brand-new session ID and persist it
    /// atomically. The original record is never modified.
    pub fn fork(&self, source_id: &str, prefix: &str) -> Result<SessionRecord, HistoryError> {
        let source = self.load(source_id)?;
        let new_id = generate_session_id(prefix);
        let now = rfc3339_now();
        let forked = SessionRecord {
            schema_version: SCHEMA_VERSION,
            id: new_id,
            workdir: source.workdir,
            created_at: now.clone(),
            updated_at: now,
            model_id: source.model_id,
            system_prompt_hash: source.system_prompt_hash,
            tools: source.tools,
            messages: source.messages,
        };
        self.save(&forked)?;
        Ok(forked)
    }

    /// Find the most recently updated valid session record matching `workdir`.
    /// Malformed or unrelated files in the sessions directory are skipped safely.
    pub fn latest_for_workdir(
        &self,
        workdir: &Path,
    ) -> Result<Option<SessionRecord>, HistoryError> {
        let entries = match fs::read_dir(&self.dir) {
            Ok(rd) => rd,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => {
                return Err(HistoryError::Io(format!(
                    "read {}: {e}",
                    self.dir.display()
                )))
            }
        };
        let mut best: Option<SessionRecord> = None;
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(name_str) = name.to_str() else {
                continue;
            };
            if name_str.starts_with('.') {
                continue;
            }
            let Some(stem) = name_str.strip_suffix(".json") else {
                continue;
            };
            if validate_session_id(stem).is_err() {
                continue;
            }
            let Ok(rec) = self.load(stem) else {
                continue;
            };
            if !workdir_matches(&rec.workdir, workdir) {
                continue;
            }
            let is_newer = match &best {
                None => true,
                Some(cur) => {
                    (&rec.updated_at, &rec.created_at, &rec.id)
                        > (&cur.updated_at, &cur.created_at, &cur.id)
                }
            };
            if is_newer {
                best = Some(rec);
            }
        }
        Ok(best)
    }
}

/// Active session-history handle attached to [`crate::repl::ReplConfig`].
pub struct SessionHistoryHandle {
    store: SessionStore,
    record: Mutex<SessionRecord>,
    /// True once the record exists on disk (either loaded/forked or saved after an exchange).
    persisted: AtomicBool,
    /// Startup notices to show the operator (e.g. resumed/forked banner and compatibility notes).
    pub startup_notices: Vec<String>,
    /// Pre-loaded conversation messages to restore when the REPL starts.
    pub initial_messages: Vec<Message>,
}

impl SessionHistoryHandle {
    /// Start a new, not-yet-persisted session record.
    pub fn fresh(store: SessionStore, id: String, workdir: &Path, ctx: &SessionContext) -> Self {
        SessionHistoryHandle {
            store,
            record: Mutex::new(SessionRecord::new(id, workdir, ctx)),
            persisted: AtomicBool::new(false),
            startup_notices: Vec::new(),
            initial_messages: Vec::new(),
        }
    }

    /// Attach an already-loaded (or freshly forked) session record, checking compatibility against
    /// `current` and sanitizing cross-provider opaque reasoning blocks.
    pub fn restored(
        store: SessionStore,
        mut record: SessionRecord,
        current: &SessionContext,
        mut notices: Vec<String>,
    ) -> Self {
        let compat = check_compatibility(&record, current);
        notices.extend(compat.notices());
        let mut initial_messages = record.messages.clone();
        let stripped =
            sanitize_for_model(&mut initial_messages, &record.model_id, &current.model_id);
        if stripped > 0 {
            notices.push(format!(
                "session notice: stripped {stripped} foreign-provider reasoning block(s) for replay"
            ));
        }
        record.messages = initial_messages.clone();
        SessionHistoryHandle {
            store,
            record: Mutex::new(record),
            persisted: AtomicBool::new(true),
            startup_notices: notices,
            initial_messages,
        }
    }

    pub fn id(&self) -> String {
        self.record
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .id
            .clone()
    }

    /// Save the current conversation history and context metadata atomically.
    pub fn save_messages(
        &self,
        messages: &[Message],
        ctx: &SessionContext,
    ) -> Result<(), HistoryError> {
        let snapshot = {
            let mut rec = self.record.lock().unwrap_or_else(|e| e.into_inner());
            rec.update(messages.to_vec(), ctx);
            rec.clone()
        };
        self.store.save(&snapshot)?;
        self.persisted.store(true, Ordering::Release);
        Ok(())
    }

    /// Save only if this session has already been persisted on disk (used by `/clear` and `/system`
    /// so an untouched empty session does not create a file on disk).
    pub fn save_if_persisted(
        &self,
        messages: &[Message],
        ctx: &SessionContext,
    ) -> Result<(), HistoryError> {
        if !self.persisted.load(Ordering::Acquire) {
            return Ok(());
        }
        self.save_messages(messages, ctx)
    }
}

fn ensure_private_dir(dir: &Path) -> Result<(), HistoryError> {
    if let Some(parent) = dir.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| HistoryError::Io(format!("create {}: {e}", parent.display())))?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        match fs::symlink_metadata(dir) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    return Err(HistoryError::Io(format!(
                        "{} is not a private directory",
                        dir.display()
                    )));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let mut builder = fs::DirBuilder::new();
                builder.mode(0o700);
                builder
                    .create(dir)
                    .map_err(|e| HistoryError::Io(format!("create {}: {e}", dir.display())))?;
                fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
                    .map_err(|e| HistoryError::Io(format!("chmod 0700 {}: {e}", dir.display())))?;
            }
            Err(e) => {
                return Err(HistoryError::Io(format!("stat {}: {e}", dir.display())));
            }
        }
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(dir)
            .map_err(|e| HistoryError::Io(format!("create {}: {e}", dir.display())))?;
    }
    Ok(())
}

fn create_private_file(path: &Path) -> Result<File, HistoryError> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)
        .map_err(|e| HistoryError::Io(format!("create {}: {e}", path.display())))
}

fn read_bounded_regular_file(
    path: &Path,
    max_bytes: usize,
    id: &str,
) -> Result<Vec<u8>, HistoryError> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let file = match opts.open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(HistoryError::NotFound { id: id.to_string() });
        }
        Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
            return Err(HistoryError::Malformed(
                "refusing symlinked session record".into(),
            ));
        }
        Err(e) => {
            return Err(HistoryError::Io(format!("open {}: {e}", path.display())));
        }
    };
    let meta = file
        .metadata()
        .map_err(|e| HistoryError::Io(format!("stat {}: {e}", path.display())))?;
    if !meta.is_file() {
        return Err(HistoryError::Malformed(
            "session record is not a regular file".into(),
        ));
    }
    if meta.len() > max_bytes as u64 {
        return Err(HistoryError::TooLarge { limit: max_bytes });
    }
    let mut buf = Vec::with_capacity(meta.len().min(max_bytes as u64) as usize);
    file.take((max_bytes + 1) as u64)
        .read_to_end(&mut buf)
        .map_err(|e| HistoryError::Io(format!("read {}: {e}", path.display())))?;
    if buf.len() > max_bytes {
        return Err(HistoryError::TooLarge { limit: max_bytes });
    }
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::provider::{Provenance, ReasoningBlock, ToolCall};

    fn sample_ctx() -> SessionContext {
        SessionContext::new(
            "anthropic/claude-sonnet-4-5",
            "You are helpful.",
            vec!["bash".into(), "read_file".into()],
        )
    }

    fn sample_messages() -> Vec<Message> {
        vec![
            Message::User {
                text: "list files".into(),
                attachments: Vec::new(),
            },
            Message::Assistant {
                text: Some("Let me check.".into()),
                tool_calls: vec![ToolCall {
                    id: "tc1".into(),
                    name: "bash".into(),
                    arguments: serde_json::json!({"command": "ls"}),
                    signature: None,
                }],
                reasoning: vec![ReasoningBlock {
                    id: Some("r1".into()),
                    text: Some("checking directory".into()),
                    signature: Some("sig-anthropic-1".into()),
                    redacted: None,
                    provider: Some("anthropic".into()),
                }],
            },
            Message::ToolResult {
                call_id: "tc1".into(),
                name: "bash".into(),
                content: "README.md\n".into(),
                is_error: false,
                provenance: Provenance::Child,
                attachments: Vec::new(),
            },
            Message::Assistant {
                text: Some("Found README.md.".into()),
                tool_calls: Vec::new(),
                reasoning: Vec::new(),
            },
        ]
    }

    #[test]
    fn sha256_matches_standard_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn sessions_dir_prefers_xdg_state_home_then_home() {
        assert_eq!(
            sessions_dir_from(Some(OsStr::new("/tmp/xdg")), Some(OsStr::new("/tmp/home"))),
            Some(PathBuf::from("/tmp/xdg/bee/sessions"))
        );
        assert_eq!(
            sessions_dir_from(Some(OsStr::new("")), Some(OsStr::new("/tmp/home"))),
            Some(PathBuf::from("/tmp/home/.local/state/bee/sessions"))
        );
        assert_eq!(sessions_dir_from(None, None), None);
    }

    #[test]
    fn session_id_validation_rejects_traversal_and_special_chars() {
        assert!(validate_session_id("repl-12345_abc").is_ok());
        assert!(validate_session_id("acp-99").is_ok());
        for bad in [
            "",
            ".",
            "..",
            "../escape",
            "a/b",
            "a\\b",
            "has space",
            "has.dot",
            "has\0nul",
            &"a".repeat(MAX_SESSION_ID_LEN + 1),
        ] {
            assert!(
                matches!(
                    validate_session_id(bad),
                    Err(HistoryError::InvalidId { .. })
                ),
                "expected InvalidId for {bad:?}"
            );
        }
    }

    #[test]
    fn save_and_load_roundtrip_with_private_permissions_and_no_grants() {
        let dir = tempfile::tempdir().unwrap();
        let store_dir = dir.path().join("sessions");
        let workdir = dir.path().join("repo");
        fs::create_dir_all(&workdir).unwrap();
        let store = SessionStore::new(store_dir.clone());
        let ctx = sample_ctx();
        let mut rec = SessionRecord::new("repl-test-1".into(), &workdir, &ctx);
        rec.update(sample_messages(), &ctx);

        let path = store.save(&rec).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dir_mode = fs::metadata(&store_dir).unwrap().permissions().mode() & 0o777;
            let file_mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(dir_mode, 0o700, "sessions dir must be 0700");
            assert_eq!(file_mode, 0o600, "session file must be 0600");
        }

        // Verify JSON contains only conversation + metadata, never policy grants/leases/consents.
        let raw = fs::read_to_string(&path).unwrap();
        let val: serde_json::Value = serde_json::from_str(&raw).unwrap();
        let obj = val.as_object().unwrap();
        for forbidden in [
            "grants", "leases", "consents", "policy", "ceiling", "api_key",
        ] {
            assert!(!obj.contains_key(forbidden), "unexpected key {forbidden}");
        }

        let loaded = store.load("repl-test-1").unwrap();
        assert_eq!(loaded.schema_version, SCHEMA_VERSION);
        assert_eq!(loaded.id, "repl-test-1");
        assert_eq!(loaded.messages.len(), 4);
        assert_eq!(loaded.model_id, ctx.model_id);
        assert_eq!(loaded.tools, ctx.tools);
    }

    #[test]
    fn load_refuses_malformed_oversized_wrong_version_unknown_fields_and_symlinks() {
        let dir = tempfile::tempdir().unwrap();
        let store = SessionStore::new(dir.path().join("sessions")).with_max_bytes(512);
        ensure_private_dir(store.dir()).unwrap();

        // 1. Unknown field (e.g. injected grants)
        let bad_field = serde_json::json!({
            "schema_version": 1,
            "id": "injected",
            "workdir": "/tmp",
            "created_at": "2026-01-01T00:00:00Z",
            "updated_at": "2026-01-01T00:00:00Z",
            "model_id": "mock/m",
            "system_prompt_hash": "abc",
            "tools": [],
            "messages": [],
            "grants": {"/etc": "write"}
        });
        fs::write(
            store.dir().join("injected.json"),
            serde_json::to_vec(&bad_field).unwrap(),
        )
        .unwrap();
        assert!(matches!(
            store.load("injected"),
            Err(HistoryError::Malformed(_))
        ));

        // 2. Unsupported schema version
        let bad_ver = serde_json::json!({
            "schema_version": 99,
            "id": "v99",
            "workdir": "/tmp",
            "created_at": "2026-01-01T00:00:00Z",
            "updated_at": "2026-01-01T00:00:00Z",
            "model_id": "mock/m",
            "system_prompt_hash": "abc",
            "tools": [],
            "messages": []
        });
        fs::write(
            store.dir().join("v99.json"),
            serde_json::to_vec(&bad_ver).unwrap(),
        )
        .unwrap();
        assert!(matches!(
            store.load("v99"),
            Err(HistoryError::UnsupportedVersion {
                found: 99,
                expected: 1
            })
        ));

        // 3. Oversized file
        fs::write(store.dir().join("huge.json"), vec![b' '; 600]).unwrap();
        assert!(matches!(
            store.load("huge"),
            Err(HistoryError::TooLarge { limit: 512 })
        ));

        // 4. Truncated / invalid JSON
        fs::write(store.dir().join("broken.json"), b"{not json").unwrap();
        assert!(matches!(
            store.load("broken"),
            Err(HistoryError::Malformed(_))
        ));

        // 5. Embedded id mismatch
        let mismatch = serde_json::json!({
            "schema_version": 1,
            "id": "other",
            "workdir": "/tmp",
            "created_at": "2026-01-01T00:00:00Z",
            "updated_at": "2026-01-01T00:00:00Z",
            "model_id": "mock/m",
            "system_prompt_hash": "abc",
            "tools": [],
            "messages": []
        });
        fs::write(
            store.dir().join("mismatch.json"),
            serde_json::to_vec(&mismatch).unwrap(),
        )
        .unwrap();
        assert!(matches!(
            store.load("mismatch"),
            Err(HistoryError::Malformed(_))
        ));

        // 6. Symlink refusal
        #[cfg(unix)]
        {
            let outside = dir.path().join("outside.json");
            fs::write(&outside, b"{}").unwrap();
            std::os::unix::fs::symlink(&outside, store.dir().join("link.json")).unwrap();
            assert!(matches!(
                store.load("link"),
                Err(HistoryError::Malformed(_))
            ));
        }
    }

    #[test]
    fn compatibility_check_and_system_prompt_nonce_normalization() {
        let p1 = "Base prompt\n<untrusted-data source=\"repo:AGENTS.md\" nonce=\"aaa111\">\nhi\n</untrusted-data nonce=\"aaa111\">";
        let p2 = "Base prompt\n<untrusted-data source=\"repo:AGENTS.md\" nonce=\"zzz999\">\nhi\n</untrusted-data nonce=\"zzz999\">";
        assert_eq!(system_prompt_hash(p1), system_prompt_hash(p2));

        let p3 = "Base prompt\n<untrusted-data source=\"repo:AGENTS.md\" nonce=\"zzz999\">\nchanged\n</untrusted-data nonce=\"zzz999\">";
        assert_ne!(system_prompt_hash(p1), system_prompt_hash(p3));

        let dir = tempfile::tempdir().unwrap();
        let old_ctx = SessionContext::new(
            "anthropic/claude-sonnet-4-5",
            p1,
            vec!["bash".into(), "read_file".into()],
        );
        let rec = SessionRecord::new("s1".into(), dir.path(), &old_ctx);

        let same = SessionContext::new(
            "anthropic/claude-sonnet-4-5",
            p2,
            vec!["read_file".into(), "bash".into()],
        );
        assert!(check_compatibility(&rec, &same).is_exact_match());

        let diff = SessionContext::new("openai/gpt-5", p3, vec!["bash".into(), "glob".into()]);
        let report = check_compatibility(&rec, &diff);
        assert!(!report.is_exact_match());
        assert_eq!(
            report.model_changed,
            Some(("anthropic/claude-sonnet-4-5".into(), "openai/gpt-5".into()))
        );
        assert!(report.system_prompt_changed);
        assert_eq!(report.tools_added, vec!["glob"]);
        assert_eq!(report.tools_removed, vec!["read_file"]);
        assert_eq!(report.notices().len(), 3);
    }

    #[test]
    fn sanitize_for_model_strips_foreign_provider_reasoning_blocks() {
        let mut msgs = sample_messages();
        // Same provider keeps Anthropic reasoning blocks.
        assert_eq!(
            sanitize_for_model(
                &mut msgs,
                "anthropic/claude-sonnet-4-5",
                "anthropic/claude-opus-4-6"
            ),
            0
        );
        // Switching to OpenAI strips Anthropic's signed reasoning block.
        assert_eq!(
            sanitize_for_model(&mut msgs, "anthropic/claude-sonnet-4-5", "openai/gpt-5"),
            1
        );
        match &msgs[1] {
            Message::Assistant {
                reasoning,
                text,
                tool_calls,
            } => {
                assert!(reasoning.is_empty());
                assert_eq!(text.as_deref(), Some("Let me check."));
                assert_eq!(tool_calls.len(), 1);
            }
            other => panic!("expected assistant message, got {other:?}"),
        }
    }

    #[test]
    fn fork_copies_history_to_new_id_and_leaves_original_untouched() {
        let dir = tempfile::tempdir().unwrap();
        let store = SessionStore::new(dir.path().join("sessions"));
        let ctx = sample_ctx();
        let mut orig = SessionRecord::new("orig-1".into(), dir.path(), &ctx);
        orig.update(sample_messages(), &ctx);
        store.save(&orig).unwrap();

        let mut forked = store.fork("orig-1", "repl").unwrap();
        assert_ne!(forked.id, "orig-1");
        assert_eq!(forked.messages.len(), 4);

        forked.messages.push(Message::User {
            text: "follow-up in fork".into(),
            attachments: Vec::new(),
        });
        store.save(&forked).unwrap();

        let orig_after = store.load("orig-1").unwrap();
        assert_eq!(orig_after.messages.len(), 4);
        let fork_after = store.load(&forked.id).unwrap();
        assert_eq!(fork_after.messages.len(), 5);
    }

    #[test]
    fn latest_for_workdir_filters_by_directory_and_skips_corrupt_files() {
        let dir = tempfile::tempdir().unwrap();
        let repo_a = dir.path().join("repo-a");
        let repo_b = dir.path().join("repo-b");
        fs::create_dir_all(&repo_a).unwrap();
        fs::create_dir_all(&repo_b).unwrap();
        let store = SessionStore::new(dir.path().join("sessions"));
        let ctx = sample_ctx();

        let mut old_a = SessionRecord::new("a-old".into(), &repo_a, &ctx);
        old_a.updated_at = "2026-01-01T00:00:00Z".into();
        store.save(&old_a).unwrap();

        let mut new_a = SessionRecord::new("a-new".into(), &repo_a, &ctx);
        new_a.updated_at = "2026-06-01T00:00:00Z".into();
        store.save(&new_a).unwrap();

        let mut newer_b = SessionRecord::new("b-newer".into(), &repo_b, &ctx);
        newer_b.updated_at = "2026-12-01T00:00:00Z".into();
        store.save(&newer_b).unwrap();

        // Corrupt unrelated file should be ignored by latest_for_workdir.
        fs::write(store.dir().join("corrupt.json"), b"{{{bad").unwrap();

        let latest_a = store.latest_for_workdir(&repo_a).unwrap().unwrap();
        assert_eq!(latest_a.id, "a-new");
        let latest_b = store.latest_for_workdir(&repo_b).unwrap().unwrap();
        assert_eq!(latest_b.id, "b-newer");
    }

    #[test]
    fn undo_last_exchange_drops_user_plus_assistant_and_tool_turns() {
        let mut msgs = sample_messages();
        msgs.push(Message::User {
            text: "second question".into(),
            attachments: Vec::new(),
        });
        msgs.push(Message::Assistant {
            text: Some("second answer".into()),
            tool_calls: Vec::new(),
            reasoning: Vec::new(),
        });

        assert_eq!(undo_last_exchange(&mut msgs, None), Some(2));
        assert_eq!(msgs.len(), 4);

        assert_eq!(undo_last_exchange(&mut msgs, None), Some(4));
        assert!(msgs.is_empty());

        assert_eq!(undo_last_exchange(&mut msgs, None), None);
    }

    #[test]
    fn undo_with_recorded_start_drops_steered_exchange_together() {
        let mut msgs = vec![
            Message::User {
                text: "q1".into(),
                attachments: Vec::new(),
            },
            Message::Assistant {
                text: Some("a1".into()),
                tool_calls: Vec::new(),
                reasoning: Vec::new(),
            },
            Message::User {
                text: "q2".into(),
                attachments: Vec::new(),
            },
            Message::Assistant {
                text: Some("working".into()),
                tool_calls: Vec::new(),
                reasoning: Vec::new(),
            },
            Message::User {
                text: "steering nudge".into(),
                attachments: Vec::new(),
            },
            Message::Assistant {
                text: Some("a2".into()),
                tool_calls: Vec::new(),
                reasoning: Vec::new(),
            },
        ];
        assert_eq!(undo_last_exchange(&mut msgs, Some(2)), Some(4));
        assert_eq!(msgs.len(), 2);
    }
}
