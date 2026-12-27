//! Authoring policy types and TOML deserialization (the source of truth — Principle IV).
//!
//! These types hold authoring TOML plus effective restrictions inherited during derivation. Pattern
//! strings remain raw (tokens like `:project_root` and `~` unresolved); resolution and glob lowering
//! happen in [`crate::compiler`]. The compiled form remains separate from this reviewable policy.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::error::PolicyError;

/// Enforcement mode for a scope.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    /// Block denied operations.
    #[default]
    Enforce,
    /// Allow but emit an "observed" audit record (dry-run, FR-016).
    Observe,
}

impl Mode {
    /// Strictness ordering: `Enforce` (blocks) is stricter than `Observe` (allows).
    /// Used by attenuation — a child may not be looser than its parent.
    pub fn strictness(self) -> u8 {
        match self {
            Mode::Enforce => 1,
            Mode::Observe => 0,
        }
    }
}

impl From<Mode> for bee_common::ScopeMode {
    fn from(m: Mode) -> Self {
        match m {
            Mode::Enforce => bee_common::ScopeMode::Enforce,
            Mode::Observe => bee_common::ScopeMode::Observe,
        }
    }
}

/// Authoring-level file access mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Access {
    Read,
    Write,
    Deny,
}

impl Access {
    /// Convert to the kernel bitflag representation.
    pub fn to_bits(self) -> bee_common::AccessMode {
        use bee_common::AccessMode as M;
        match self {
            // Write implies read.
            Access::Write => M::WRITE.union(M::READ),
            Access::Read => M::READ,
            Access::Deny => M::DENY,
        }
    }

    /// Is `self` an access level less-than-or-equal to `other` (for attenuation)?
    /// Deny is the most restrictive and is `<=` everything.
    pub fn is_subset_of(self, other: Access) -> bool {
        match (self, other) {
            (Access::Deny, _) => true, // adding a deny always narrows
            (Access::Read, Access::Read) => true,
            (Access::Read, Access::Write) => true, // read ⊆ write
            (Access::Write, Access::Write) => true,
            _ => false,
        }
    }
}

/// Executable allowlist.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecPolicy {
    /// Names (resolved via PATH) or absolute paths. A leading `!` pins the binary inode (TOCTOU-hard).
    #[serde(default)]
    pub allow: Vec<String>,
    /// Explicitly allow entries that resolve to a multicall binary (e.g. `busybox`, `uutils`
    /// `coreutils`), acknowledging that kernel exec matching permits every applet in that binary
    /// regardless of `argv[0]` (MOON-326). Default: `false` (fail closed).
    #[serde(default)]
    pub allow_multicall: bool,
}

/// Network egress allowlist.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetPolicy {
    /// `host:port` entries; host is a domain, IP, or CIDR. Deny-all is implicit when non-empty.
    #[serde(default)]
    pub allow: Vec<String>,
}

/// Exfiltration-detection config (parsed now; enforcement deferred to P3).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExfilPolicy {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub sensitive_paths: Vec<String>,
}

/// Restrictions carried across derivation independently of explicit grants.
/// Serialized as well as cloned so a policy round-trip cannot lose inherited restrictions.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EffectiveDefaults {
    #[serde(default)]
    pub deny_unmatched_writes: bool,
}

/// Linux cgroup v2 `cpu.max` bandwidth limit (`<quota_us> <period_us>`).
///
/// Parses from either `"<quota_us> <period_us>"` (e.g. `"50000 100000"`) or a percentage
/// `"<N>%"` (e.g. `"50%"` → `50_000 / 100_000`, `"200%"` → `200_000 / 100_000`), and displays
/// in the exact kernel `cpu.max` format `"{quota_us} {period_us}"`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct CpuMax {
    pub quota_us: u64,
    pub period_us: u64,
}

impl TryFrom<String> for CpuMax {
    type Error = String;

    fn try_from(s: String) -> Result<Self, Self::Error> {
        let t = s.trim();
        let (quota_us, period_us) = if let Some(pct_str) = t.strip_suffix('%') {
            let pct_str = pct_str.trim();
            if pct_str.is_empty() || !pct_str.bytes().all(|b| b.is_ascii_digit()) {
                return Err(format!(
                    "'{s}': expected '<N>%' or '<quota_us> <period_us>'"
                ));
            }
            let pct: u64 = pct_str
                .parse()
                .map_err(|_| format!("'{s}': invalid cpu percentage"))?;
            let quota = pct
                .checked_mul(1_000)
                .ok_or_else(|| format!("'{s}': cpu percentage overflows"))?;
            (quota, 100_000)
        } else {
            let mut parts = t.split_ascii_whitespace();
            let q_str = parts
                .next()
                .ok_or_else(|| format!("'{s}': expected '<quota_us> <period_us>' or '<N>%'"))?;
            let p_str = parts
                .next()
                .ok_or_else(|| format!("'{s}': expected '<quota_us> <period_us>' or '<N>%'"))?;
            if parts.next().is_some() {
                return Err(format!(
                    "'{s}': expected exactly two values '<quota_us> <period_us>'"
                ));
            }
            let quota: u64 = q_str
                .parse()
                .map_err(|_| format!("'{s}': invalid cpu_max quota_us"))?;
            let period: u64 = p_str
                .parse()
                .map_err(|_| format!("'{s}': invalid cpu_max period_us"))?;
            (quota, period)
        };
        if quota_us < 1000 || period_us < 1000 {
            return Err(format!(
                "'{s}': cpu_max quota_us ({quota_us}) and period_us ({period_us}) must each be >= 1000"
            ));
        }
        Ok(CpuMax {
            quota_us,
            period_us,
        })
    }
}

impl From<CpuMax> for String {
    fn from(c: CpuMax) -> String {
        c.to_string()
    }
}

impl std::fmt::Display for CpuMax {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} {}", self.quota_us, self.period_us)
    }
}

/// Cgroup v2 resource limits for a scope (`[policy.limits]`).
///
/// Every limit attenuates downward (child ≤ parent), and omitted child limits inherit the parent's.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResourceLimits {
    /// Maximum number of processes/threads in the scope (`pids.max`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pids_max: Option<u64>,
    /// Maximum memory in bytes (`memory.max`). Accepts integer bytes or human strings like
    /// `"512M"`, `"512MiB"`, `"1G"`, `"1GiB"`, `"256K"`, `"256KiB"`.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_memory_max"
    )]
    pub memory_max: Option<u64>,
    /// CPU bandwidth cap (`cpu.max`), as `"<quota_us> <period_us>"` or `"<N>%"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_max: Option<CpuMax>,
}

impl ResourceLimits {
    /// True when no resource limits are configured.
    pub fn is_empty(&self) -> bool {
        self.pids_max.is_none() && self.memory_max.is_none() && self.cpu_max.is_none()
    }
}

fn parse_byte_size(field: &str, s: &str) -> Result<u64, String> {
    let t = s.trim();
    if t.is_empty() {
        return Err(format!("{field} must not be empty"));
    }
    let split = t
        .bytes()
        .position(|b| !b.is_ascii_digit())
        .unwrap_or(t.len());
    let (num_str, unit) = t.split_at(split);
    if num_str.is_empty() {
        return Err(format!("'{s}': invalid {field} size"));
    }
    let value: u64 = num_str
        .parse()
        .map_err(|_| format!("'{s}': invalid {field} number"))?;
    let mult: u64 = match unit.trim().to_ascii_lowercase().as_str() {
        "" | "b" => 1,
        "k" | "ki" | "kib" => 1024,
        "m" | "mi" | "mib" => 1024 * 1024,
        "g" | "gi" | "gib" => 1024 * 1024 * 1024,
        "t" | "ti" | "tib" => 1024u64 * 1024 * 1024 * 1024,
        "kb" => 1_000,
        "mb" => 1_000_000,
        "gb" => 1_000_000_000,
        "tb" => 1_000_000_000_000,
        other => return Err(format!("'{s}': unknown {field} unit '{other}'")),
    };
    value
        .checked_mul(mult)
        .ok_or_else(|| format!("'{s}': {field} overflows u64"))
}

fn parse_memory_bytes(s: &str) -> Result<u64, String> {
    parse_byte_size("memory_max", s)
}

/// Parse a duration string like `"30s"`, `"15m"`, `"6h"`, `"1d"`, `"1h30m"`, or plain seconds
/// into whole seconds.
pub fn parse_duration_secs(s: &str) -> Result<u64, String> {
    let t = s.trim();
    if t.is_empty() {
        return Err("duration must not be empty".into());
    }
    if t.bytes().all(|b| b.is_ascii_digit()) {
        return t
            .parse::<u64>()
            .map_err(|_| format!("'{s}': invalid duration seconds"));
    }
    let bytes = t.as_bytes();
    let mut i = 0;
    let mut total: u64 = 0;
    while i < bytes.len() {
        let num_start = i;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
        }
        if i == num_start {
            return Err(format!("'{s}': expected digits before duration unit"));
        }
        let num: u64 = t[num_start..i]
            .parse()
            .map_err(|_| format!("'{s}': invalid duration number"))?;
        let unit_start = i;
        while i < bytes.len() && bytes[i].is_ascii_alphabetic() {
            i += 1;
        }
        let unit = &t[unit_start..i];
        let mult: u64 = match unit.to_ascii_lowercase().as_str() {
            "s" | "sec" | "secs" => 1,
            "m" | "min" | "mins" => 60,
            "h" | "hr" | "hrs" => 3_600,
            "d" | "day" | "days" => 86_400,
            other => return Err(format!("'{s}': unknown duration unit '{other}'")),
        };
        let part = num
            .checked_mul(mult)
            .ok_or_else(|| format!("'{s}': duration overflows u64"))?;
        total = total
            .checked_add(part)
            .ok_or_else(|| format!("'{s}': duration overflows u64"))?;
    }
    Ok(total)
}

fn deserialize_duration_secs<'de, D>(deserializer: D) -> Result<Option<u64>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    struct DurationVisitor;

    impl<'de> serde::de::Visitor<'de> for DurationVisitor {
        type Value = Option<u64>;

        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("a non-negative duration in seconds or human string like \"6h\" or \"30m\"")
        }

        fn visit_none<E>(self) -> Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_unit<E>(self) -> Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_some<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
        where
            D: serde::Deserializer<'de>,
        {
            deserializer.deserialize_any(self)
        }

        fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E> {
            Ok(Some(v))
        }

        fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E>
        where
            E: serde::de::Error,
        {
            if v < 0 {
                return Err(E::custom("max_window must not be negative"));
            }
            Ok(Some(v as u64))
        }

        fn visit_str<E>(self, v: &str) -> Result<Self::Value, E>
        where
            E: serde::de::Error,
        {
            parse_duration_secs(v).map(Some).map_err(E::custom)
        }
    }

    deserializer.deserialize_any(DurationVisitor)
}

fn deserialize_scan_bytes<'de, D>(deserializer: D) -> Result<Option<u64>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    struct ScanBytesVisitor;

    impl<'de> serde::de::Visitor<'de> for ScanBytesVisitor {
        type Value = Option<u64>;

        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str(
                "a non-negative byte count or human size string like \"512MiB\" or \"2GiB\"",
            )
        }

        fn visit_none<E>(self) -> Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_unit<E>(self) -> Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_some<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
        where
            D: serde::Deserializer<'de>,
        {
            deserializer.deserialize_any(self)
        }

        fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E> {
            Ok(Some(v))
        }

        fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E>
        where
            E: serde::de::Error,
        {
            if v < 0 {
                return Err(E::custom("scan_bytes must not be negative"));
            }
            Ok(Some(v as u64))
        }

        fn visit_str<E>(self, v: &str) -> Result<Self::Value, E>
        where
            E: serde::de::Error,
        {
            parse_byte_size("scan_bytes", v)
                .map(Some)
                .map_err(E::custom)
        }
    }

    deserializer.deserialize_any(ScanBytesVisitor)
}

/// Default `[policy.siem].max_window` ceiling (1 hour) when omitted on a root policy.
pub const DEFAULT_SIEM_MAX_WINDOW_SECS: u64 = 3_600;
/// Default `[policy.siem].max_rows` cap per query when omitted on a root policy.
pub const DEFAULT_SIEM_MAX_ROWS: u32 = 500;
/// Default `[policy.siem].scan_bytes` budget per session (512 MiB) when omitted on a root policy.
pub const DEFAULT_SIEM_SCAN_BYTES: u64 = 512 * 1024 * 1024;
/// Default `[policy.honeytoken].max_active` cap when omitted on a root policy.
pub const DEFAULT_HONEYTOKEN_MAX_ACTIVE: u32 = 32;

/// `[policy.siem]` — attenuated telemetry query capability (MOON-359).
///
/// Telemetry access is an explicit positive capability: a session with no `[policy.siem]` block
/// cannot query any backend. Unknown keys are a parse error (fail closed).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SiemPolicy {
    /// Configured telemetry backend identifiers this session may query.
    #[serde(default)]
    pub backends: Vec<String>,
    /// Logical log source names this session may query.
    #[serde(default)]
    pub sources: Vec<String>,
    /// Maximum query time window in seconds. Accepts integer seconds or human strings like `"6h"`.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_duration_secs"
    )]
    pub max_window: Option<u64>,
    /// Maximum rows returned per query.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_rows: Option<u32>,
    /// Maximum bytes scanned per session. Accepts integer bytes or human strings like `"2GiB"`.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_scan_bytes"
    )]
    pub scan_bytes: Option<u64>,
}

impl SiemPolicy {
    /// Effective `max_window` ceiling in seconds (configured value or default).
    pub fn effective_max_window(&self) -> u64 {
        self.max_window.unwrap_or(DEFAULT_SIEM_MAX_WINDOW_SECS)
    }

    /// Effective per-query row cap (configured value or default).
    pub fn effective_max_rows(&self) -> u32 {
        self.max_rows.unwrap_or(DEFAULT_SIEM_MAX_ROWS)
    }

    /// Effective per-session scan byte budget (configured value or default).
    pub fn effective_scan_bytes(&self) -> u64 {
        self.scan_bytes.unwrap_or(DEFAULT_SIEM_SCAN_BYTES)
    }

    /// Structural validation of `[policy.siem]`. Fails closed on empty allowlists, malformed or
    /// duplicate identifiers, and zero limits.
    pub fn validate(&self) -> Result<(), String> {
        if self.backends.is_empty() {
            return Err("backends must not be empty when [policy.siem] is present".into());
        }
        if self.sources.is_empty() {
            return Err("sources must not be empty when [policy.siem] is present".into());
        }
        validate_siem_names("backends", &self.backends)?;
        validate_siem_names("sources", &self.sources)?;
        if self.max_window == Some(0) {
            return Err("max_window must be greater than zero".into());
        }
        if self.max_rows == Some(0) {
            return Err("max_rows must be greater than zero".into());
        }
        if self.scan_bytes == Some(0) {
            return Err("scan_bytes must be greater than zero".into());
        }
        Ok(())
    }
}

fn validate_siem_names(field: &str, names: &[String]) -> Result<(), String> {
    let mut seen = std::collections::BTreeSet::new();
    for name in names {
        if name.is_empty()
            || name.trim() != name
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
        {
            return Err(format!(
                "{field} entry '{name}' must be non-empty ASCII [A-Za-z0-9._:-] with no whitespace"
            ));
        }
        if !seen.insert(name.as_str()) {
            return Err(format!("duplicate entry '{name}' in {field}"));
        }
    }
    Ok(())
}

/// `[policy.honeytoken]` — attenuated deception / honeytoken deployment capability (Purple).
///
/// Positive capability (same model as `[policy.siem]`): a session without `[policy.honeytoken]`
/// cannot deploy or retire honeytokens. Unknown keys fail closed at parse time.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HoneytokenPolicy {
    /// Directory or file path prefixes where file-backed decoys may be planted (supports
    /// `:project_root/...` tokens). Empty forbids planting files on disk.
    #[serde(default)]
    pub allowed_paths: Vec<String>,
    /// Allowed honeytoken artifact kinds. Empty permits all kinds supported by the configured
    /// capabilities (`allowed_paths`, `callback_base_url`, `canary_domain`).
    #[serde(default)]
    pub allowed_kinds: Vec<crate::honeytoken::HoneytokenKind>,
    /// Base HTTP(S) callback URL for HTTP canaries (e.g. `"https://canary.example.test"` or
    /// `"http://127.0.0.1:8787"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub callback_base_url: Option<String>,
    /// Base DNS zone for DNS canaries (e.g. `"canary.example.test"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub canary_domain: Option<String>,
    /// Maximum concurrently live (`active` + `triggered`) honeytokens.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_active: Option<u32>,
    /// Whether this scope permits running the embedded HTTP callback listener.
    #[serde(default)]
    pub allow_http_listener: bool,
}

impl HoneytokenPolicy {
    /// Effective live honeytoken cap (configured value or [`DEFAULT_HONEYTOKEN_MAX_ACTIVE`]).
    pub fn effective_max_active(&self) -> u32 {
        self.max_active.unwrap_or(DEFAULT_HONEYTOKEN_MAX_ACTIVE)
    }

    /// True if `kind` is permitted by `allowed_kinds` (empty = all kinds permitted).
    pub fn kind_allowed(&self, kind: crate::honeytoken::HoneytokenKind) -> bool {
        self.allowed_kinds.is_empty() || self.allowed_kinds.contains(&kind)
    }

    /// True if `candidate` lies under at least one entry in `allowed_paths` (normalizing
    /// `:project_root` when `project_root` is provided, and rejecting `..` traversal segments).
    pub fn path_allowed(&self, candidate: &str, project_root: Option<&str>) -> bool {
        let Some(norm_candidate) = normalize_policy_path(candidate, project_root) else {
            return false;
        };
        self.allowed_paths.iter().any(|allowed| {
            let Some(norm_allowed) = normalize_policy_path(allowed, project_root) else {
                return false;
            };
            norm_candidate == norm_allowed
                || norm_candidate
                    .strip_prefix(&norm_allowed)
                    .is_some_and(|rest| rest.starts_with('/'))
        })
    }

    /// Structural validation of `[policy.honeytoken]`. Fails closed on empty capabilities,
    /// zero limits, traversal paths, malformed callback URLs, or invalid canary domains.
    pub fn validate(&self) -> Result<(), String> {
        if self.allowed_paths.is_empty()
            && self.callback_base_url.is_none()
            && self.canary_domain.is_none()
        {
            return Err(
                "[policy.honeytoken] must declare at least one of allowed_paths, \
                 callback_base_url, or canary_domain"
                    .into(),
            );
        }
        if self.max_active == Some(0) {
            return Err("max_active must be greater than zero".into());
        }
        let mut seen_paths = std::collections::BTreeSet::new();
        for p in &self.allowed_paths {
            if p.is_empty()
                || p.trim() != p
                || p.contains('\0')
                || p.contains('\n')
                || p.contains('\r')
                || p.contains('*')
            {
                return Err(format!(
                    "allowed_paths entry '{p}' must be a concrete non-empty path prefix without wildcards or control chars"
                ));
            }
            if p.split('/').any(|seg| seg == "..") {
                return Err(format!(
                    "allowed_paths entry '{p}' must not contain '..' path traversal segments"
                ));
            }
            if !seen_paths.insert(p.as_str()) {
                return Err(format!("duplicate entry '{p}' in allowed_paths"));
            }
        }
        let mut seen_kinds = std::collections::BTreeSet::new();
        for kind in &self.allowed_kinds {
            if !seen_kinds.insert(*kind) {
                return Err(format!("duplicate entry '{kind}' in allowed_kinds"));
            }
        }
        if let Some(url) = &self.callback_base_url {
            validate_callback_base_url(url)?;
        }
        if let Some(domain) = &self.canary_domain {
            validate_canary_domain(domain)?;
        }
        Ok(())
    }
}

/// Normalize a concrete path string for prefix containment checks. Rejects empty strings, NUL,
/// and `..` traversal components.
fn normalize_policy_path(raw: &str, project_root: Option<&str>) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains('\0') || trimmed.contains(['\n', '\r']) {
        return None;
    }
    let expanded = if let Some(root) = project_root.filter(|r| !r.is_empty()) {
        if trimmed == ":project_root" {
            root.to_string()
        } else if let Some(rest) = trimmed.strip_prefix(":project_root/") {
            format!("{}/{}", root.trim_end_matches('/'), rest)
        } else {
            trimmed.to_string()
        }
    } else {
        trimmed.to_string()
    };
    let is_abs = expanded.starts_with('/');
    let mut parts: Vec<&str> = Vec::new();
    for seg in expanded.split('/') {
        match seg {
            "" | "." => continue,
            ".." => return None,
            other => parts.push(other),
        }
    }
    if parts.is_empty() {
        return is_abs.then(|| "/".to_string());
    }
    let joined = parts.join("/");
    if is_abs {
        Some(format!("/{joined}"))
    } else {
        Some(joined)
    }
}

fn validate_callback_base_url(url: &str) -> Result<(), String> {
    let t = url.trim();
    if t != url || t.is_empty() || t.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(format!(
            "callback_base_url '{url}' must not contain whitespace or control characters"
        ));
    }
    let rest = t
        .strip_prefix("https://")
        .or_else(|| t.strip_prefix("http://"))
        .ok_or_else(|| format!("callback_base_url '{url}' must start with http:// or https://"))?;
    if rest.contains('#') || rest.contains('?') {
        return Err(format!(
            "callback_base_url '{url}' must not include query string or fragment"
        ));
    }
    let authority = rest.split('/').next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return Err(format!(
            "callback_base_url '{url}' must specify a host without embedded credentials"
        ));
    }
    Ok(())
}

fn validate_canary_domain(domain: &str) -> Result<(), String> {
    let t = domain.trim();
    if t != domain
        || t.is_empty()
        || t.len() > 190
        || t.starts_with('.')
        || t.ends_with('.')
        || !t.contains('.')
    {
        return Err(format!(
            "canary_domain '{domain}' must be a valid DNS zone like 'canary.example.test' (<= 190 chars)"
        ));
    }
    for label in t.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(format!(
                "canary_domain '{domain}' contains invalid DNS label '{label}'"
            ));
        }
    }
    Ok(())
}

fn deserialize_memory_max<'de, D>(deserializer: D) -> Result<Option<u64>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    struct MemoryMaxVisitor;

    impl<'de> serde::de::Visitor<'de> for MemoryMaxVisitor {
        type Value = Option<u64>;

        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("a non-negative byte count or human size string like \"512M\" or \"1GiB\"")
        }

        fn visit_none<E>(self) -> Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_unit<E>(self) -> Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_some<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
        where
            D: serde::Deserializer<'de>,
        {
            deserializer.deserialize_any(self)
        }

        fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E> {
            Ok(Some(v))
        }

        fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E>
        where
            E: serde::de::Error,
        {
            if v < 0 {
                return Err(E::custom("memory_max must not be negative"));
            }
            Ok(Some(v as u64))
        }

        fn visit_str<E>(self, v: &str) -> Result<Self::Value, E>
        where
            E: serde::de::Error,
        {
            parse_memory_bytes(v).map(Some).map_err(E::custom)
        }
    }

    deserializer.deserialize_any(MemoryMaxVisitor)
}

/// A declarative sandbox policy for one scope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub name: String,
    #[serde(default)]
    pub defaults: EffectiveDefaults,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub mode: Mode,
    /// Path → access. Most-specific match wins at enforcement time; `deny` beats a grant at a tie.
    #[serde(default)]
    pub filesystem: BTreeMap<String, Access>,
    #[serde(default)]
    pub exec: ExecPolicy,
    #[serde(default)]
    pub network: NetPolicy,
    #[serde(default)]
    pub exfiltration: ExfilPolicy,
    /// HTTP(S) interception target scope (019-http-intercept). Present with non-empty `targets` ⇒
    /// tool children reach only the session's interception proxy, and the proxy reaches only these
    /// hosts (contracts/policy-http.md).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http: Option<HttpPolicy>,
    /// Telemetry / SIEM query capability (MOON-359). Absent ⇒ the session cannot query any
    /// telemetry backend.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub siem: Option<SiemPolicy>,
    /// Deception / honeytoken deployment capability (Purple). Absent ⇒ the session cannot deploy
    /// or retire honeytokens.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub honeytoken: Option<HoneytokenPolicy>,
    /// Wire raw-packet lab scope (ADR 0005). Absent ⇒ the session cannot start labs or send raw
    /// frames. Distinct from `[policy.network]`, the IP egress allowlist.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wire: Option<WirePolicy>,
    /// Cgroup v2 resource limits (`pids.max`, `memory.max`, `cpu.max`).
    #[serde(default)]
    pub limits: ResourceLimits,
}

pub use crate::pattern::HostPattern;

/// `host:port` — a DNS name or IP literal and one port, the same shape as a `network.allow` entry.
/// The host is normalised (lowercase, no trailing dot, no IPv6 brackets) so equality is semantic.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct HostPort {
    pub host: String,
    pub port: u16,
}

impl TryFrom<String> for HostPort {
    type Error = String;

    fn try_from(s: String) -> Result<Self, Self::Error> {
        let t = s.trim();
        let (host, port) = t
            .rsplit_once(':')
            .ok_or_else(|| format!("'{s}' must be host:port"))?;
        let bracketed = host.strip_prefix('[').and_then(|h| h.strip_suffix(']'));
        // An unbracketed IPv6 literal (`fe80::1`) would otherwise split on its own last colon and
        // parse silently as a different host and port.
        if bracketed.is_none() && host.contains(':') {
            return Err(format!(
                "'{s}': an IPv6 address must be bracketed, as [addr]:port"
            ));
        }
        let host = crate::pattern::normalize_host(bracketed.unwrap_or(host));
        if host.is_empty() || host.contains('*') || host.contains('/') {
            return Err(format!("'{s}': invalid host"));
        }
        let port: u16 = port.parse().map_err(|_| format!("'{s}': invalid port"))?;
        if port == 0 {
            return Err(format!("'{s}': port 0"));
        }
        Ok(HostPort { host, port })
    }
}

impl From<HostPort> for String {
    fn from(h: HostPort) -> String {
        h.to_string()
    }
}

impl std::fmt::Display for HostPort {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.host.contains(':') {
            write!(f, "[{}]:{}", self.host, self.port)
        } else {
            write!(f, "{}:{}", self.host, self.port)
        }
    }
}

/// `[policy.http]` — the interception target scope (data-model.md §HttpPolicy). Unknown keys are a
/// parse error naming the key (fail closed: a typo'd `inspect` must not silently inspect nothing).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HttpPolicy {
    /// Hosts that may be **tested**. Non-empty ⇔ interception is active.
    #[serde(default)]
    pub targets: Vec<HostPort>,
    /// Hosts that may be **reached** through the proxy as tunnels only; never testable.
    #[serde(default)]
    pub egress: Vec<HostPort>,
    /// Hosts (⊆ `targets`) whose TLS the proxy decrypts.
    #[serde(default)]
    pub inspect: Vec<HostPattern>,
    /// Hosts (⊆ `inspect`) whose upstream certificate is not verified.
    #[serde(default)]
    pub insecure_upstream: Vec<HostPattern>,
    /// Request methods the proxy forwards to a target (harness-factory 09). Absent ⇒
    /// [`DEFAULT_HTTP_METHODS`]: a state-changing method is a capability the operator grants, not a
    /// restraint the model is asked to show. Widened only through consent, bounded by the ceiling.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub methods: Option<Vec<HttpMethod>>,
    #[serde(default)]
    pub limits: HttpLimits,
}

impl HttpPolicy {
    /// Whether interception is active: there is something to test.
    pub fn is_active(&self) -> bool {
        !self.targets.is_empty()
    }

    /// The methods in force: the listed ones, or [`DEFAULT_HTTP_METHODS`] when `methods` is absent.
    pub fn methods(&self) -> Vec<HttpMethod> {
        match &self.methods {
            Some(m) => m.clone(),
            None => default_http_methods(),
        }
    }
}

/// The methods a `[policy.http]` without `methods` allows: the ones RFC 9110 §9.2.1 calls safe and
/// that carry no request content by convention. `TRACE` is safe too, but it reflects the request
/// (credentials included) and is left out.
pub const DEFAULT_HTTP_METHODS: [&str; 3] = ["GET", "HEAD", "OPTIONS"];

/// [`DEFAULT_HTTP_METHODS`] as policy values.
pub fn default_http_methods() -> Vec<HttpMethod> {
    DEFAULT_HTTP_METHODS
        .iter()
        .map(|m| HttpMethod((*m).to_string()))
        .collect()
}

/// One request method in `[policy.http].methods`: an RFC 9110 token, upper-cased when parsed. A
/// request's method is compared byte for byte, so `get` on the wire is not `GET` and is refused —
/// the comparison can only refuse more than the policy names, never less.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct HttpMethod(String);

impl HttpMethod {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for HttpMethod {
    type Error = String;

    fn try_from(s: String) -> Result<Self, Self::Error> {
        // RFC 9110 §5.6.2 tchar.
        let tchar = |b: u8| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b);
        if s.is_empty() || !s.bytes().all(tchar) {
            return Err(format!("'{s}' is not an HTTP method token"));
        }
        Ok(HttpMethod(s.to_ascii_uppercase()))
    }
}

impl From<HttpMethod> for String {
    fn from(m: HttpMethod) -> String {
        m.0
    }
}

impl std::fmt::Display for HttpMethod {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// Pacing, volume and wait limits for `[policy.http]`. Every one attenuates downward (child ≤
/// parent), the two upstream timeouts included: they bound how long forwarded traffic may hold a
/// proxy connection open, so a child may shorten them and never lengthen them. They are capped at
/// [`MAX_CONNECT_TIMEOUT_S`] and [`MAX_RESPONSE_TIMEOUT_S`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct HttpLimits {
    pub rps: u32,
    pub concurrency: u32,
    pub max_requests_per_run: u32,
    pub max_body_bytes: u64,
    pub store_cap_bytes: u64,
    /// Seconds the proxy allows for the upstream TCP connect, and again for the TLS handshake, on
    /// forwarded and tunnelled connections.
    pub connect_timeout_s: u32,
    /// Seconds a forwarded request may go with neither upload progress nor response headers. The
    /// clock restarts while the request body is still being sent, so an upload that keeps moving
    /// is not counted (the proxy separately requires a minimum upload rate); once the body is sent
    /// it is the time to the first response byte. Raise it for long-poll endpoints. A response
    /// body that is streaming is never cut off by it.
    pub response_timeout_s: u32,
}

/// The largest `connect_timeout_s` a policy may set.
pub const MAX_CONNECT_TIMEOUT_S: u32 = 300;
/// The largest `response_timeout_s` a policy may set: an hour, enough for any long-poll endpoint
/// and still a timeout.
pub const MAX_RESPONSE_TIMEOUT_S: u32 = 3600;

impl Default for HttpLimits {
    fn default() -> Self {
        HttpLimits {
            rps: 10,
            concurrency: 4,
            max_requests_per_run: 2000,
            max_body_bytes: 16 * 1024 * 1024,
            store_cap_bytes: 2 * 1024 * 1024 * 1024,
            connect_timeout_s: 15,
            response_timeout_s: 60,
        }
    }
}

/// Default frames-per-second ceiling for `[policy.wire]` (ADR 0005 §4).
pub const DEFAULT_WIRE_PPS: u32 = 2_000;
/// Hard ceiling for `[policy.wire].pps`.
pub const MAX_WIRE_PPS: u32 = 100_000;
/// Default per-run frame cap for `[policy.wire]` (ADR 0005 §4).
pub const DEFAULT_WIRE_MAX_FRAMES_PER_RUN: u32 = 20_000;
/// Hard ceiling for `[policy.wire].max_frames_per_run`.
pub const MAX_WIRE_MAX_FRAMES_PER_RUN: u32 = 1_000_000;

fn default_wire_pps() -> u32 {
    DEFAULT_WIRE_PPS
}

fn default_wire_max_frames_per_run() -> u32 {
    DEFAULT_WIRE_MAX_FRAMES_PER_RUN
}

/// `[policy.wire]` — lab-first raw-packet scope (ADR 0005 §4).
///
/// Distinct from `[policy.network]` (the IP egress allowlist). Unknown keys (such as `targets`)
/// and non-lab target names (IPs, host:port, domains, paths) are refused at parse/validation time.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WirePolicy {
    /// Named lab profiles this session may start (e.g. `["netns-basic"]`).
    #[serde(default)]
    pub labs: Vec<String>,
    /// Frames per second across all labs.
    #[serde(default = "default_wire_pps")]
    pub pps: u32,
    /// Maximum planned frames one `net_fuzz` / batch run may submit.
    #[serde(default = "default_wire_max_frames_per_run")]
    pub max_frames_per_run: u32,
    /// Allow flood-class DoS probes (Rapid Reset, CONTINUATION, HPACK bombs).
    #[serde(default)]
    pub dos_probes: bool,
    /// Allow kernel-crash strategies against labs that share the host kernel (ADR 0005 §5).
    #[serde(default)]
    pub host_kernel_strategies: bool,
}

impl Default for WirePolicy {
    fn default() -> Self {
        Self {
            labs: Vec::new(),
            pps: DEFAULT_WIRE_PPS,
            max_frames_per_run: DEFAULT_WIRE_MAX_FRAMES_PER_RUN,
            dos_probes: false,
            host_kernel_strategies: false,
        }
    }
}

impl WirePolicy {
    /// Whether Wire is active: at least one lab profile is granted.
    pub fn is_active(&self) -> bool {
        !self.labs.is_empty()
    }

    /// True if `name` is a syntactically valid lab profile identifier (never an IP, `host:port`,
    /// domain name, URL, or filesystem path).
    pub fn is_valid_lab_name(name: &str) -> bool {
        let bytes = name.as_bytes();
        !bytes.is_empty()
            && bytes.len() <= 64
            && bytes[0].is_ascii_lowercase()
            && bytes
                .iter()
                .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
    }

    /// Structural validation of `[policy.wire]` (ADR 0005 §4).
    pub fn validate(&self) -> Result<(), String> {
        if self.pps == 0 {
            return Err("pps must be greater than zero".into());
        }
        if self.pps > MAX_WIRE_PPS {
            return Err(format!("pps ({}) must be at most {MAX_WIRE_PPS}", self.pps));
        }
        if self.max_frames_per_run == 0 {
            return Err("max_frames_per_run must be greater than zero".into());
        }
        if self.max_frames_per_run > MAX_WIRE_MAX_FRAMES_PER_RUN {
            return Err(format!(
                "max_frames_per_run ({}) must be at most {MAX_WIRE_MAX_FRAMES_PER_RUN}",
                self.max_frames_per_run
            ));
        }
        let mut seen = std::collections::BTreeSet::new();
        for lab in &self.labs {
            if !Self::is_valid_lab_name(lab) {
                return Err(format!(
                    "lab '{lab}' is not a valid lab profile name (expected lowercase ASCII \
                     identifier like 'netns-basic'; non-lab targets are not permitted)"
                ));
            }
            if !seen.insert(lab.as_str()) {
                return Err(format!("duplicate lab profile '{lab}'"));
            }
        }
        Ok(())
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Doc {
    policy: Policy,
}

impl Policy {
    /// A write grant opts a root into write allowlisting. Derived policies also retain that
    /// decision independently of whether any of their remaining rules grant writes.
    pub fn denies_unmatched_writes(&self) -> bool {
        self.defaults.deny_unmatched_writes || self.filesystem.values().any(|a| *a == Access::Write)
    }

    /// Parse and structurally validate a policy from a TOML string.
    pub fn from_toml(s: &str) -> Result<Policy, PolicyError> {
        let doc: Doc = toml::from_str(s).map_err(|e| PolicyError::Toml(e.to_string()))?;
        let policy = doc.policy;
        policy.validate()?;
        Ok(policy)
    }

    /// Read and parse a policy from a file path.
    pub fn from_path(p: &std::path::Path) -> Result<Policy, PolicyError> {
        let s = std::fs::read_to_string(p)
            .map_err(|e| PolicyError::Io(format!("{}: {e}", p.display())))?;
        Policy::from_toml(&s)
    }

    /// Structural validation independent of the host environment.
    pub fn validate(&self) -> Result<(), PolicyError> {
        if self.name.trim().is_empty() {
            return Err(PolicyError::Invalid("policy.name must not be empty".into()));
        }
        for entry in &self.network.allow {
            if !entry.contains(':') {
                return Err(PolicyError::Invalid(format!(
                    "network rule '{entry}' must be host:port"
                )));
            }
        }
        if self.limits.pids_max == Some(0) {
            return Err(PolicyError::Invalid(
                "policy.limits.pids_max must be greater than zero".into(),
            ));
        }
        if self.limits.memory_max == Some(0) {
            return Err(PolicyError::Invalid(
                "policy.limits.memory_max must be greater than zero".into(),
            ));
        }
        if let Some(cpu) = self.limits.cpu_max {
            if cpu.quota_us < 1000 || cpu.period_us < 1000 {
                return Err(PolicyError::Invalid(
                    "policy.limits.cpu_max quota_us and period_us must each be >= 1000".into(),
                ));
            }
        }
        if let Some(siem) = &self.siem {
            siem.validate()
                .map_err(|e| PolicyError::Invalid(format!("policy.siem: {e}")))?;
        }
        if let Some(ht) = &self.honeytoken {
            ht.validate()
                .map_err(|e| PolicyError::Invalid(format!("policy.honeytoken: {e}")))?;
        }
        if let Some(wire) = &self.wire {
            wire.validate()
                .map_err(|e| PolicyError::Invalid(format!("policy.wire: {e}")))?;
        }
        Ok(())
    }
}
