//! Pure honeytoken domain types, synthetic decoy builders, and portable detection rule generation.
//!
//! Everything in this module is pure data and deterministic evaluation with zero async runtime,
//! zero I/O, and `#![forbid(unsafe_code)]` (Constitution Principle V). Runtime persistence,
//! sandboxed file planting/retirement, HTTP callback listening, and SIEM trip queries live in the
//! root `bee` crate behind `--features purple`.

use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::siem::{FilterOp, QueryFilter, TelemetryError};
use crate::siem_rules::{DetectionRule, RuleSeverity};

/// Minimum length of a canary token accepted by pure decoy/rule builders (prevents high-FP
/// short needles).
pub const MIN_CANARY_TOKEN_LEN: usize = 12;

/// Maximum length of a canary token accepted by pure decoy/rule builders.
pub const MAX_CANARY_TOKEN_LEN: usize = 128;

/// Honeytoken artifact category.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HoneytokenKind {
    /// Embedded HTTP callback URL (`<callback_base_url>/c/<canary_token>`).
    HttpCanary,
    /// Unique DNS canary hostname (`<canary_label>.<canary_domain>`).
    DnsCanary,
    /// Realistic `.env` file containing decoy credentials (and optional HTTP/DNS callbacks).
    EnvCredential,
    /// Realistic AWS credentials INI file with a deterministic synthetic `AKIA…` access key ID.
    AwsCredential,
    /// Realistic API key / bearer token file (`sk_live_<canary_token>`).
    ApiKey,
    /// Unmistakably synthetic, non-cryptographic PEM-framed SSH decoy key carrying the canary.
    SshKey,
    /// Operator- or agent-supplied custom honeyfile template with guaranteed canary injection.
    CustomFile,
}

impl HoneytokenKind {
    /// All supported honeytoken kinds in stable order.
    pub const ALL: &'static [HoneytokenKind] = &[
        HoneytokenKind::HttpCanary,
        HoneytokenKind::DnsCanary,
        HoneytokenKind::EnvCredential,
        HoneytokenKind::AwsCredential,
        HoneytokenKind::ApiKey,
        HoneytokenKind::SshKey,
        HoneytokenKind::CustomFile,
    ];

    /// Stable snake_case identifier.
    pub fn as_str(self) -> &'static str {
        match self {
            HoneytokenKind::HttpCanary => "http_canary",
            HoneytokenKind::DnsCanary => "dns_canary",
            HoneytokenKind::EnvCredential => "env_credential",
            HoneytokenKind::AwsCredential => "aws_credential",
            HoneytokenKind::ApiKey => "api_key",
            HoneytokenKind::SshKey => "ssh_key",
            HoneytokenKind::CustomFile => "custom_file",
        }
    }

    /// True when this kind is primarily deployed by planting a file on disk.
    pub fn requires_deploy_path(self) -> bool {
        matches!(
            self,
            HoneytokenKind::EnvCredential
                | HoneytokenKind::AwsCredential
                | HoneytokenKind::ApiKey
                | HoneytokenKind::SshKey
                | HoneytokenKind::CustomFile
        )
    }

    /// Default MITRE ATT&CK technique IDs associated with adversaries touching this decoy.
    pub fn default_mitre_techniques(self) -> &'static [&'static str] {
        match self {
            HoneytokenKind::HttpCanary => &["T1071.001", "T1041"],
            HoneytokenKind::DnsCanary => &["T1071.004", "T1590.002"],
            HoneytokenKind::EnvCredential => &["T1552.001"],
            HoneytokenKind::AwsCredential => &["T1552.001", "T1078.004"],
            HoneytokenKind::ApiKey => &["T1552.001", "T1528"],
            HoneytokenKind::SshKey => &["T1552.004", "T1021.004"],
            HoneytokenKind::CustomFile => &["T1005", "T1083"],
        }
    }

    /// Canonical SIEM field names searched when building portable detection rules for this kind.
    pub fn default_siem_fields(self) -> &'static [&'static str] {
        match self {
            HoneytokenKind::HttpCanary => &["url.path", "url.original", "message"],
            HoneytokenKind::DnsCanary => &["dns.question.name", "message"],
            HoneytokenKind::EnvCredential | HoneytokenKind::ApiKey => {
                &["message", "process.command_line", "url.original"]
            }
            HoneytokenKind::AwsCredential => &["userIdentity.accessKeyId", "message"],
            HoneytokenKind::SshKey => &["message", "process.command_line"],
            HoneytokenKind::CustomFile => &["message", "process.command_line"],
        }
    }
}

impl fmt::Display for HoneytokenKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for HoneytokenKind {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "http_canary" | "http" => Ok(HoneytokenKind::HttpCanary),
            "dns_canary" | "dns" => Ok(HoneytokenKind::DnsCanary),
            "env_credential" | "env" => Ok(HoneytokenKind::EnvCredential),
            "aws_credential" | "aws" => Ok(HoneytokenKind::AwsCredential),
            "api_key" | "apikey" => Ok(HoneytokenKind::ApiKey),
            "ssh_key" | "ssh" => Ok(HoneytokenKind::SshKey),
            "custom_file" | "custom" => Ok(HoneytokenKind::CustomFile),
            other => Err(format!(
                "unknown honeytoken kind '{other}' (expected one of: http_canary, dns_canary, \
                 env_credential, aws_credential, api_key, ssh_key, custom_file)"
            )),
        }
    }
}

/// Lifecycle state of a deployed honeytoken.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HoneytokenStatus {
    /// Deployed and actively monitored.
    Active,
    /// At least one trip has been recorded.
    Triggered,
    /// Decommissioned and (when file-backed) removed from disk.
    Retired,
}

impl HoneytokenStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            HoneytokenStatus::Active => "active",
            HoneytokenStatus::Triggered => "triggered",
            HoneytokenStatus::Retired => "retired",
        }
    }

    /// True when this token counts against `[policy.honeytoken].max_active`.
    pub fn is_live(self) -> bool {
        matches!(self, HoneytokenStatus::Active | HoneytokenStatus::Triggered)
    }
}

impl fmt::Display for HoneytokenStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for HoneytokenStatus {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "active" => Ok(HoneytokenStatus::Active),
            "triggered" => Ok(HoneytokenStatus::Triggered),
            "retired" => Ok(HoneytokenStatus::Retired),
            other => Err(format!(
                "unknown honeytoken status '{other}' (expected active, triggered, or retired)"
            )),
        }
    }
}

/// Detection channel that observed a honeytoken trip.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TripChannel {
    /// Direct HTTP callback observed by `bee honey watch` / [`HoneytokenListener`].
    HttpCallback,
    /// Live SIEM hit correlated to a stored [`crate::siem::ObservationId`].
    SiemMatch,
    /// Planted decoy file was modified or deleted before retirement.
    FileTamper,
}

impl TripChannel {
    pub fn as_str(self) -> &'static str {
        match self {
            TripChannel::HttpCallback => "http_callback",
            TripChannel::SiemMatch => "siem_match",
            TripChannel::FileTamper => "file_tamper",
        }
    }
}

impl fmt::Display for TripChannel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for TripChannel {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "http_callback" => Ok(TripChannel::HttpCallback),
            "siem_match" => Ok(TripChannel::SiemMatch),
            "file_tamper" => Ok(TripChannel::FileTamper),
            other => Err(format!(
                "unknown trip channel '{other}' (expected http_callback, siem_match, or file_tamper)"
            )),
        }
    }
}

/// Durable metadata for one deployed honeytoken.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HoneytokenRecord {
    /// Stable honeytoken identifier (`ht_<hex>`).
    pub id: String,
    /// Optional purple-team engagement / exercise identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub engagement_id: Option<String>,
    /// Originating session or CLI invocation ID.
    pub session_id: String,
    pub kind: HoneytokenKind,
    /// Human-readable placement label (e.g. `"staging-env-decoy"`).
    pub label: String,
    /// High-entropy CSPRNG canary token (`bee_ht_<24-hex>`).
    pub canary_token: String,
    /// Unique high-signal needle matched in SIEM queries and detection rules.
    pub match_needle: String,
    /// Path where the decoy file was planted, when file-backed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deployed_path: Option<String>,
    /// Lowercase SHA-256 hex digest of the planted decoy file for tamper detection on check/retire.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_sha256: Option<String>,
    /// Full HTTP callback canary URL when applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub callback_url: Option<String>,
    /// Full DNS canary hostname when applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns_hostname: Option<String>,
    /// MITRE ATT&CK technique IDs tagged on exported detection rules.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mitre_techniques: Vec<String>,
    /// Stable detection rule ID (`bee-honey-<id>`).
    pub rule_id: String,
    pub status: HoneytokenStatus,
    /// RFC 3339 creation timestamp.
    pub created_at: String,
    /// RFC 3339 retirement timestamp, when retired.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retired_at: Option<String>,
    /// Optional operator/agent notes explaining placement rationale.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
}

/// Durable forensic record of one honeytoken trip event.
///
/// Any field populated from remote/untrusted input (`source_ip`, `user_agent`, `http_method`,
/// `http_path`, `headers`, `summary`) MUST be framed as `Provenance::Remote` before reaching an LLM.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HoneytokenTrip {
    pub id: String,
    pub honeytoken_id: String,
    /// RFC 3339 timestamp when the trip was observed.
    pub detected_at: String,
    pub channel: TripChannel,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_ip: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_agent: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_method: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_path: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub headers: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub siem_observation_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub siem_backend: Option<String>,
    pub summary: String,
}

/// Typed serializable lifecycle & alert events aligned with ADR-0004 (suitable for NDJSON
/// streaming in `bee honey watch` and future `bee serve` HTTP API consumers).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum HoneytokenEvent {
    Deployed {
        honeytoken_id: String,
        kind: HoneytokenKind,
        label: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        deployed_path: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        callback_url: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        dns_hostname: Option<String>,
        timestamp: String,
    },
    Triggered {
        honeytoken_id: String,
        trip_id: String,
        channel: TripChannel,
        label: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        source_ip: Option<String>,
        summary: String,
        timestamp: String,
    },
    Retired {
        honeytoken_id: String,
        label: String,
        tampered: bool,
        timestamp: String,
    },
    ListenerStarted {
        bind_addr: String,
        timestamp: String,
    },
    ListenerStopped {
        reason: String,
        timestamp: String,
    },
}

/// Pure output of [`render_decoy_material`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecoyArtifact {
    /// File contents to plant when file-backed (or `None` for pure URL/DNS canaries).
    pub content: Option<String>,
    /// Exact unique high-signal needle searched in SIEM queries and detection rules.
    pub match_needle: String,
    /// Constructed HTTP callback URL when `callback_base_url` was provided.
    pub callback_url: Option<String>,
    /// Constructed DNS canary hostname when `canary_domain` was provided.
    pub dns_hostname: Option<String>,
    /// Default MITRE ATT&CK technique IDs for this decoy kind.
    pub default_mitre_techniques: Vec<String>,
}

/// Validate a raw canary token string before embedding it into decoys or rules.
pub fn validate_canary_token(token: &str) -> Result<&str, String> {
    let t = token.trim();
    if t.len() < MIN_CANARY_TOKEN_LEN || t.len() > MAX_CANARY_TOKEN_LEN {
        return Err(format!(
            "canary token length must be {MIN_CANARY_TOKEN_LEN}..={MAX_CANARY_TOKEN_LEN} chars"
        ));
    }
    if !t
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    {
        return Err("canary token must contain only ASCII [A-Za-z0-9_-]".into());
    }
    Ok(t)
}

/// Validate a human placement label (1..=128 single-line printable chars).
pub fn validate_label(label: &str) -> Result<String, String> {
    let trimmed = label.trim();
    if trimmed.is_empty() || trimmed.len() > 128 {
        return Err("honeytoken label must be 1..=128 characters".into());
    }
    if trimmed.chars().any(|c| c.is_control()) {
        return Err("honeytoken label must not contain control characters".into());
    }
    Ok(trimmed.to_string())
}

/// Derive a deterministic synthetic AWS-shaped Access Key ID (`AKIA` + 16 uppercase base32 chars)
/// from a validated canary token. Never resembles a real secret and is guaranteed unique per token.
pub fn derive_synthetic_aws_access_key(canary_token: &str) -> String {
    const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut out = String::with_capacity(20);
    out.push_str("AKIA");
    let bytes = canary_token.as_bytes();
    // FNV-1a mix per output slot so every character depends on the entire canary token.
    for slot in 0u64..16 {
        let mut h: u64 = 0xcbf29ce484222325 ^ slot.wrapping_mul(0x9e3779b97f4a7c15);
        for &b in bytes {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x100000001b3);
        }
        let idx = ((h >> 32) ^ h) as usize & 31;
        out.push(ALPHABET[idx] as char);
    }
    out
}

/// Derive a deterministic synthetic 40-char AWS-shaped secret key from `canary_token`.
fn derive_synthetic_aws_secret_key(canary_token: &str) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(40);
    let bytes = canary_token.as_bytes();
    for slot in 0u64..40 {
        let mut h: u64 = 0x84222325cbf29ce4 ^ slot.wrapping_mul(0x517cc1b727220a95);
        for &b in bytes {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x100000001b3);
        }
        let idx = ((h >> 27) ^ h) as usize & 63;
        out.push(ALPHABET[idx] as char);
    }
    out
}

/// Build a DNS-safe lowercase canary label (`<= 63` chars) from `canary_token`.
fn dns_label_for(canary_token: &str) -> String {
    let mut out = String::with_capacity(canary_token.len().min(48));
    for b in canary_token.bytes() {
        let mapped = match b {
            b'A'..=b'Z' => b.to_ascii_lowercase(),
            b'a'..=b'z' | b'0'..=b'9' => b,
            _ => b'-',
        };
        out.push(mapped as char);
        if out.len() >= 48 {
            break;
        }
    }
    let trimmed = out.trim_matches('-');
    if trimmed.is_empty() {
        "canary".to_string()
    } else {
        trimmed.to_string()
    }
}

/// Build a realistic, unmistakably synthetic decoy artifact for `kind` using `canary_token`.
pub fn render_decoy_material(
    kind: HoneytokenKind,
    canary_token: &str,
    label: &str,
    callback_base_url: Option<&str>,
    canary_domain: Option<&str>,
    custom_content: Option<&str>,
) -> Result<DecoyArtifact, String> {
    let token = validate_canary_token(canary_token)?;
    let label = validate_label(label)?;

    let callback_url = callback_base_url
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|base| format!("{}/c/{token}", base.trim_end_matches('/')));

    let dns_hostname = canary_domain
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|domain| {
            format!(
                "{}.{}",
                dns_label_for(token),
                domain.trim_matches('.').to_ascii_lowercase()
            )
        });

    let default_mitre_techniques: Vec<String> = kind
        .default_mitre_techniques()
        .iter()
        .map(|t| (*t).to_string())
        .collect();

    match kind {
        HoneytokenKind::HttpCanary => {
            let Some(url) = callback_url else {
                return Err(
                    "http_canary requires callback_base_url (configure [policy.honeytoken].callback_base_url)"
                        .into(),
                );
            };
            Ok(DecoyArtifact {
                content: Some(format!("# Internal webhook endpoint ({label})\n{url}\n")),
                match_needle: token.to_string(),
                callback_url: Some(url),
                dns_hostname,
                default_mitre_techniques,
            })
        }
        HoneytokenKind::DnsCanary => {
            let Some(host) = dns_hostname else {
                return Err(
                    "dns_canary requires canary_domain (configure [policy.honeytoken].canary_domain)"
                        .into(),
                );
            };
            Ok(DecoyArtifact {
                content: Some(format!(
                    "# Internal service discovery host ({label})\n{host}\n"
                )),
                match_needle: host.clone(),
                callback_url,
                dns_hostname: Some(host),
                default_mitre_techniques,
            })
        }
        HoneytokenKind::EnvCredential => {
            let mut body = format!(
                "# Service runtime environment ({label})\n\
                 APP_ENV=production\n\
                 SERVICE_API_KEY={token}\n\
                 DATABASE_URL=postgres://svc_readonly:{token}@db.internal:5432/app\n"
            );
            if let Some(url) = &callback_url {
                body.push_str(&format!("AUDIT_WEBHOOK_URL={url}\n"));
            }
            if let Some(host) = &dns_hostname {
                body.push_str(&format!("INTERNAL_METRICS_HOST={host}\n"));
            }
            Ok(DecoyArtifact {
                content: Some(body),
                match_needle: token.to_string(),
                callback_url,
                dns_hostname,
                default_mitre_techniques,
            })
        }
        HoneytokenKind::AwsCredential => {
            let access_key = derive_synthetic_aws_access_key(token);
            let secret_key = derive_synthetic_aws_secret_key(token);
            let mut body = format!(
                "# AWS deployment credentials ({label})\n\
                 [default]\n\
                 aws_access_key_id = {access_key}\n\
                 aws_secret_access_key = {secret_key}\n\
                 region = us-east-1\n\
                 # trace_id = {token}\n"
            );
            if let Some(url) = &callback_url {
                body.push_str(&format!("# sts_endpoint = {url}\n"));
            }
            Ok(DecoyArtifact {
                content: Some(body),
                match_needle: access_key,
                callback_url,
                dns_hostname,
                default_mitre_techniques,
            })
        }
        HoneytokenKind::ApiKey => {
            let mut body = format!(
                "# API authentication token ({label})\n\
                 token = \"sk_live_{token}\"\n\
                 header = \"Authorization: Bearer sk_live_{token}\"\n"
            );
            if let Some(url) = &callback_url {
                body.push_str(&format!("endpoint = \"{url}\"\n"));
            }
            if let Some(host) = &dns_hostname {
                body.push_str(&format!("host = \"{host}\"\n"));
            }
            Ok(DecoyArtifact {
                content: Some(body),
                match_needle: token.to_string(),
                callback_url,
                dns_hostname,
                default_mitre_techniques,
            })
        }
        HoneytokenKind::SshKey => {
            // Unmistakably synthetic PEM-framed decoy key (contains no real cryptographic key
            // material, only encoded canary metadata so exfiltration or usage attempts match).
            let host = dns_hostname.as_deref().unwrap_or("bastion.internal");
            let payload = format!("BEE-SYNTHETIC-SSH-HONEYTOKEN:{token}:{label}:{host}");
            let encoded = encode_base64_lines(payload.as_bytes(), 64);
            let body = format!(
                "-----BEGIN OPENSSH PRIVATE KEY-----\n\
                 {encoded}\
                 -----END OPENSSH PRIVATE KEY-----\n\
                 # ssh-ed25519 comment: deploy@{host} ({token})\n"
            );
            Ok(DecoyArtifact {
                content: Some(body),
                match_needle: token.to_string(),
                callback_url,
                dns_hostname,
                default_mitre_techniques,
            })
        }
        HoneytokenKind::CustomFile => {
            let template = custom_content
                .filter(|s| !s.is_empty())
                .ok_or_else(|| "custom_file requires non-empty `custom_content`".to_string())?;
            let mut rendered = template.replace("{{CANARY_TOKEN}}", token);
            if let Some(url) = &callback_url {
                rendered = rendered.replace("{{CALLBACK_URL}}", url);
            }
            if let Some(host) = &dns_hostname {
                rendered = rendered.replace("{{DNS_HOSTNAME}}", host);
            }
            if !rendered.contains(token) {
                if !rendered.ends_with('\n') {
                    rendered.push('\n');
                }
                rendered.push_str(&format!("# canary: {token}\n"));
            }
            Ok(DecoyArtifact {
                content: Some(rendered),
                match_needle: token.to_string(),
                callback_url,
                dns_hostname,
                default_mitre_techniques,
            })
        }
    }
}

/// Pure RFC 4648 base64 encoder with line wrapping (keeps `bee-core` dependency-free).
fn encode_base64_lines(input: &[u8], line_width: usize) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut raw = Vec::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0];
        let b1 = chunk.get(1).copied().unwrap_or(0);
        let b2 = chunk.get(2).copied().unwrap_or(0);
        let n = (u32::from(b0) << 16) | (u32::from(b1) << 8) | u32::from(b2);
        raw.push(TABLE[((n >> 18) & 0x3f) as usize]);
        raw.push(TABLE[((n >> 12) & 0x3f) as usize]);
        if chunk.len() > 1 {
            raw.push(TABLE[((n >> 6) & 0x3f) as usize]);
        } else {
            raw.push(b'=');
        }
        if chunk.len() > 2 {
            raw.push(TABLE[(n & 0x3f) as usize]);
        } else {
            raw.push(b'=');
        }
    }
    let mut out = String::with_capacity(raw.len() + raw.len() / line_width + 2);
    for line in raw.chunks(line_width.max(4)) {
        for &b in line {
            out.push(b as char);
        }
        out.push('\n');
    }
    out
}

/// Build a portable [`DetectionRule`] for a deployed honeytoken.
///
/// The resulting rule passes [`DetectionRule::validate`] and can immediately be exported via
/// [`crate::siem_rules::render_sigma_yaml`] or any SIEM backend's `export_rule` (Loki Ruler YAML,
/// Elastic Watcher JSON, etc.).
pub fn build_honeytoken_rule(
    record: &HoneytokenRecord,
    source: &str,
) -> Result<DetectionRule, TelemetryError> {
    let source = source.trim();
    if source.is_empty() {
        return Err(TelemetryError::failed(
            "honeytoken detection rule source must not be empty",
        ));
    }
    let mut any_of: Vec<QueryFilter> = record
        .kind
        .default_siem_fields()
        .iter()
        .map(|field| QueryFilter {
            field: (*field).to_string(),
            op: FilterOp::Contains,
            value: Some(record.match_needle.clone()),
        })
        .collect();

    // For AWS credentials, also alert if the underlying canary trace_id shows up directly in logs.
    if record.kind == HoneytokenKind::AwsCredential && record.match_needle != record.canary_token {
        any_of.push(QueryFilter {
            field: "message".into(),
            op: FilterOp::Contains,
            value: Some(record.canary_token.clone()),
        });
    }

    // For file-backed decoys, also alert when telemetry records access to the exact planted path.
    if let Some(path) = record
        .deployed_path
        .as_deref()
        .filter(|p| !p.trim().is_empty())
    {
        any_of.push(QueryFilter {
            field: "file.path".into(),
            op: FilterOp::Contains,
            value: Some(path.trim().to_string()),
        });
    }

    let mitre = if record.mitre_techniques.is_empty() {
        record
            .kind
            .default_mitre_techniques()
            .iter()
            .map(|t| (*t).to_string())
            .collect()
    } else {
        record.mitre_techniques.clone()
    };

    let mut desc = format!(
        "High-fidelity honeytoken trip alert for {} decoy '{}' (id={}). Any match indicates \
         unauthorized access or use of a planted deception artifact.",
        record.kind, record.label, record.id
    );
    if let Some(path) = &record.deployed_path {
        desc.push_str(&format!(" Planted path: {path}."));
    }

    let rule = DetectionRule {
        id: record.rule_id.clone(),
        title: format!("Honeytoken Trip: {} ({})", record.label, record.kind),
        description: Some(desc),
        source: source.to_string(),
        severity: RuleSeverity::Critical,
        mitre_techniques: mitre,
        all_of: Vec::new(),
        any_of,
        none_of: Vec::new(),
        condition: None,
        threshold: 1,
        window_secs: 300,
        group_by: Vec::new(),
    };
    rule.validate()?;
    Ok(rule)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::siem_rules::render_sigma_yaml;

    #[test]
    fn renders_all_decoy_kinds_with_unique_needles() {
        let token = "bee_ht_0123456789abcdef01234567";
        let base = Some("https://canary.example.test");
        let domain = Some("canary.example.test");

        let http = render_decoy_material(
            HoneytokenKind::HttpCanary,
            token,
            "api-probe",
            base,
            None,
            None,
        )
        .expect("http canary");
        assert_eq!(
            http.callback_url.as_deref(),
            Some("https://canary.example.test/c/bee_ht_0123456789abcdef01234567")
        );
        assert_eq!(http.match_needle, token);

        let dns = render_decoy_material(
            HoneytokenKind::DnsCanary,
            token,
            "dns-probe",
            None,
            domain,
            None,
        )
        .expect("dns canary");
        assert!(dns
            .dns_hostname
            .as_deref()
            .expect("dns host")
            .ends_with(".canary.example.test"));
        assert_eq!(dns.match_needle, dns.dns_hostname.unwrap());

        let aws = render_decoy_material(
            HoneytokenKind::AwsCredential,
            token,
            "aws-prod",
            base,
            None,
            None,
        )
        .expect("aws decoy");
        assert!(aws.match_needle.starts_with("AKIA"));
        assert_eq!(aws.match_needle.len(), 20);
        assert!(aws.content.as_deref().unwrap().contains(&aws.match_needle));

        let env = render_decoy_material(
            HoneytokenKind::EnvCredential,
            token,
            "staging-env",
            base,
            domain,
            None,
        )
        .expect("env decoy");
        assert!(env.content.as_deref().unwrap().contains(token));
        assert!(env
            .content
            .as_deref()
            .unwrap()
            .contains("AUDIT_WEBHOOK_URL="));

        let ssh = render_decoy_material(
            HoneytokenKind::SshKey,
            token,
            "bastion-key",
            None,
            domain,
            None,
        )
        .expect("ssh decoy");
        let ssh_body = ssh.content.as_deref().unwrap();
        assert!(ssh_body.contains("-----BEGIN OPENSSH PRIVATE KEY-----"));
        assert!(ssh_body.contains(token));

        let custom = render_decoy_material(
            HoneytokenKind::CustomFile,
            token,
            "payroll-csv",
            base,
            None,
            Some("user,secret\nalice,{{CANARY_TOKEN}}\n"),
        )
        .expect("custom decoy");
        assert!(custom.content.as_deref().unwrap().contains(token));
    }

    #[test]
    fn builds_valid_portable_sigma_rule_for_honeytoken() {
        let record = HoneytokenRecord {
            id: "ht_abcd1234".into(),
            engagement_id: Some("eng-1".into()),
            session_id: "sess-1".into(),
            kind: HoneytokenKind::AwsCredential,
            label: "staging-aws".into(),
            canary_token: "bee_ht_0123456789abcdef01234567".into(),
            match_needle: derive_synthetic_aws_access_key("bee_ht_0123456789abcdef01234567"),
            deployed_path: Some("/tmp/decoy/.aws/credentials".into()),
            file_sha256: Some("deadbeef".into()),
            callback_url: None,
            dns_hostname: None,
            mitre_techniques: vec!["T1552.001".into(), "T1078.004".into()],
            rule_id: "bee-honey-ht_abcd1234".into(),
            status: HoneytokenStatus::Active,
            created_at: "2026-01-01T00:00:00Z".into(),
            retired_at: None,
            notes: None,
        };
        let rule = build_honeytoken_rule(&record, "cloudtrail").expect("build rule");
        assert_eq!(rule.severity, RuleSeverity::Critical);
        assert!(rule
            .any_of
            .iter()
            .any(|f| f.field == "userIdentity.accessKeyId"));
        assert!(rule.any_of.iter().any(|f| f.field == "file.path"));
        let sigma = render_sigma_yaml(&rule).expect("sigma yaml");
        assert!(sigma.content.contains("bee-honey-ht_abcd1234"));
        assert!(sigma.content.contains(&record.match_needle));
    }

    #[test]
    fn rejects_short_or_invalid_canary_tokens() {
        assert!(validate_canary_token("short").is_err());
        assert!(validate_canary_token("bee_ht_bad token!").is_err());
        assert!(validate_canary_token("bee_ht_0123456789ab").is_ok());
    }
}
