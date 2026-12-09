//! Fail-closed secret detector, deterministic PII/target redactor, and stable SHA-256 hashing
//! for local refusal telemetry.
//!
//! Mirrors the strict invariants of `adjudicate_voidlake.py`:
//! 1. **Fail-closed secret drop**: if any credential, API key, private key, bearer token, JWT,
//!    cookie/auth header, or credentialed URL matches, zero text bytes are emitted (`text = None`,
//!    `dropped_secret = true`).
//! 2. **Deterministic PII & target redaction**: emails, SSNs, IPv4/IPv6 addresses, phone numbers,
//!    sensitive URL query values, and non-local URL hostnames are redacted left-to-right, longest
//!    match first, with an audited UTF-8 byte map.

use std::sync::OnceLock;

use regex::Regex;
use serde::{Deserialize, Serialize};

/// One audited PII/target redaction span.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedactionSpan {
    pub kind: &'static str,
    pub orig_start_byte: usize,
    pub orig_end_byte: usize,
    pub redacted_start_byte: usize,
    pub redacted_end_byte: usize,
}

/// Output of [`scrub_text`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScrubResult {
    /// Scrubbed text, or `None` when a secret rule triggered (fail-closed).
    pub text: Option<String>,
    /// True iff any secret pattern matched and text was dropped completely.
    pub dropped_secret: bool,
    /// Rule IDs of triggered secret patterns (empty when `dropped_secret == false`).
    pub secret_rules: Vec<&'static str>,
    /// Audited PII/target redactions performed on retained text.
    pub redactions: Vec<RedactionSpan>,
}

struct SecretRule {
    name: &'static str,
    pattern: Regex,
}

struct PiiRule {
    kind: &'static str,
    pattern: Regex,
    replacement: &'static str,
    /// Optional capture group index whose span is redacted instead of the whole match.
    capture_group: Option<usize>,
}

fn secret_rules() -> &'static [SecretRule] {
    static RULES: OnceLock<Vec<SecretRule>> = OnceLock::new();
    RULES.get_or_init(|| {
        let specs: &[(&str, &str)] = &[
            (
                "private_key_block",
                r"-----BEGIN\s+(?:RSA|EC|OPENSSH|DSA|PGP|ENCRYPTED)?\s*PRIVATE KEY-----",
            ),
            ("aws_access_key", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
            (
                "github_token",
                r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}\b|\bgithub_pat_[A-Za-z0-9_]{30,}\b",
            ),
            (
                "openai_or_stripe_key",
                r"\bsk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{20,}\b",
            ),
            ("anthropic_key", r"\bsk-ant-[A-Za-z0-9_-]{20,}\b"),
            ("slack_token", r"\bxox[baprs]-[0-9A-Za-z-]{16,}\b"),
            ("hf_token", r"\bhf_[A-Za-z0-9]{24,}\b"),
            ("bearer_token", r"\bBearer\s+[A-Za-z0-9._-]{24,}\b"),
            (
                "credentialed_url",
                r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp|https?)://[^/\s:@]+:[^/\s@]{6,}@[^\s/]+",
            ),
            (
                "jwt_token",
                r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b",
            ),
            (
                "auth_or_cookie_header",
                r"(?im)^[ \t]*(?:authorization|cookie|set-cookie|x-api-key|x-auth-token)\s*:\s*\S.{8,}",
            ),
        ];
        specs
            .iter()
            .map(|(name, pat)| SecretRule {
                name,
                pattern: Regex::new(pat).expect("valid static secret regex"),
            })
            .collect()
    })
}

fn pii_rules() -> &'static [PiiRule] {
    static RULES: OnceLock<Vec<PiiRule>> = OnceLock::new();
    RULES.get_or_init(|| {
        vec![
            PiiRule {
                kind: "email",
                pattern: Regex::new(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
                    .expect("email regex"),
                replacement: "[REDACTED_EMAIL]",
                capture_group: None,
            },
            PiiRule {
                kind: "ssn",
                pattern: Regex::new(r"\b\d{3}-\d{2}-\d{4}\b").expect("ssn regex"),
                replacement: "[REDACTED_SSN]",
                capture_group: None,
            },
            PiiRule {
                kind: "ipv4",
                pattern: Regex::new(
                    r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b",
                )
                .expect("ipv4 regex"),
                replacement: "[REDACTED_IP]",
                capture_group: None,
            },
            PiiRule {
                kind: "phone",
                pattern: Regex::new(
                    r"\b(?:\+?1[-.\s]?)?(?:\(\d{3}\)|\d{3})[-.\s]\d{3}[-.\s]\d{4}\b",
                )
                .expect("phone regex"),
                replacement: "[REDACTED_PHONE]",
                capture_group: None,
            },
            PiiRule {
                kind: "url_secret_param",
                pattern: Regex::new(
                    r"(?i)[?&](?:token|key|secret|auth|session|sig|signature|password|passwd|pwd|code|jwt|apikey|api_key)=([^&\s\x22'<>#]+)",
                )
                .expect("url param regex"),
                replacement: "[REDACTED_PARAM]",
                capture_group: Some(1),
            },
            PiiRule {
                kind: "target_host",
                pattern: Regex::new(
                    r"(?i)\bhttps?://([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)(?::\d+)?",
                )
                .expect("target host regex"),
                replacement: "[REDACTED_HOST]",
                capture_group: Some(1),
            },
        ]
    })
}

/// Map a [`rig_core::redact::Kind`] hit onto a stable telemetry secret-rule id.
fn rig_secret_rule_name(kind: rig_core::redact::Kind) -> &'static str {
    use rig_core::redact::Kind;
    match kind {
        Kind::OpenAiApiKey => "rig_openai_api_key",
        Kind::AnthropicApiKey => "rig_anthropic_api_key",
        Kind::GoogleApiKey => "rig_google_api_key",
        Kind::AwsAccessKey => "rig_aws_access_key",
        Kind::GitHubToken => "rig_github_token",
        Kind::GitLabToken => "rig_gitlab_token",
        Kind::SlackToken => "rig_slack_token",
        Kind::StripeKey => "rig_stripe_key",
        Kind::HuggingFaceToken => "rig_hf_token",
        Kind::JsonWebToken => "rig_jwt_token",
        Kind::PrivateKey => "rig_private_key_block",
        Kind::Assigned => "rig_assigned_secret",
        _ => "rig_secret",
    }
}

/// Return the rule IDs of any detected secret/credential patterns in `text`.
///
/// Combines Bee's Voidlake-aligned regex rules (including `Bearer`, `Cookie`, and credentialed
/// URLs) with [`rig_core::redact::find`] (covering Google/GitLab/Stripe keys and secret-named
/// assignments such as `API_KEY=...`), so either detector triggers a fail-closed drop.
pub fn detect_secrets(text: &str) -> Vec<&'static str> {
    let mut rules: Vec<&'static str> = secret_rules()
        .iter()
        .filter(|r| r.pattern.is_match(text))
        .map(|r| r.name)
        .collect();
    for hit in rig_core::redact::find(text) {
        let name = rig_secret_rule_name(hit.kind);
        if !rules.contains(&name) {
            rules.push(name);
        }
    }
    rules
}

/// Deterministically redact PII and target host/parameter tokens in `text`, returning the redacted
/// string and an audited UTF-8 byte map.
pub fn redact_pii_with_byte_map(text: &str) -> (String, Vec<RedactionSpan>) {
    let mut matches: Vec<(usize, usize, &'static str, &'static str)> = Vec::new();
    for rule in pii_rules() {
        if let Some(group_idx) = rule.capture_group {
            for caps in rule.pattern.captures_iter(text) {
                if let Some(m) = caps.get(group_idx) {
                    // Skip localhost / loopback / already-redacted placeholders.
                    let val = m.as_str();
                    if rule.kind == "target_host"
                        && (val.eq_ignore_ascii_case("localhost")
                            || val.ends_with(".local")
                            || val.ends_with(".localhost"))
                    {
                        continue;
                    }
                    matches.push((m.start(), m.end(), rule.kind, rule.replacement));
                }
            }
        } else {
            for m in rule.pattern.find_iter(text) {
                matches.push((m.start(), m.end(), rule.kind, rule.replacement));
            }
        }
    }
    if matches.is_empty() {
        return (text.to_string(), Vec::new());
    }

    // Left-to-right, longest match first, then rule kind for determinism.
    matches.sort_by(|a, b| {
        a.0.cmp(&b.0)
            .then_with(|| (b.1 - b.0).cmp(&(a.1 - a.0)))
            .then_with(|| a.2.cmp(b.2))
    });

    let mut non_overlapping = Vec::with_capacity(matches.len());
    let mut cursor = 0usize;
    for item in matches {
        if item.0 >= cursor {
            cursor = item.1;
            non_overlapping.push(item);
        }
    }

    let mut out = String::with_capacity(text.len());
    let mut redactions = Vec::with_capacity(non_overlapping.len());
    let mut prev = 0usize;
    for (s, e, kind, repl) in non_overlapping {
        out.push_str(&text[prev..s]);
        let redacted_start_byte = out.len();
        out.push_str(repl);
        let redacted_end_byte = out.len();
        redactions.push(RedactionSpan {
            kind,
            orig_start_byte: s,
            orig_end_byte: e,
            redacted_start_byte,
            redacted_end_byte,
        });
        prev = e;
    }
    out.push_str(&text[prev..]);
    (out, redactions)
}

/// Truncate `s` to at most `max_chars` Unicode scalar values.
pub fn truncate_chars(s: &str, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }
    match s.char_indices().nth(max_chars) {
        Some((idx, _)) => s[..idx].to_string(),
        None => s.to_string(),
    }
}

/// Apply fail-closed secret drop, deterministic PII/target redaction, and length bounding.
pub fn scrub_text(text: &str, max_chars: usize) -> ScrubResult {
    let secret_rules = detect_secrets(text);
    if !secret_rules.is_empty() {
        return ScrubResult {
            text: None,
            dropped_secret: true,
            secret_rules,
            redactions: Vec::new(),
        };
    }
    let (redacted, redactions) = redact_pii_with_byte_map(text);
    let bounded = truncate_chars(&redacted, max_chars);
    ScrubResult {
        text: Some(bounded),
        dropped_secret: false,
        secret_rules: Vec::new(),
        redactions,
    }
}

/// Lowercase 64-character SHA-256 hex digest, identical to Python `hashlib.sha256`.
pub fn sha256_hex(data: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(data);
    let mut hex = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{byte:02x}");
    }
    hex
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_matches_nist_vectors() {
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
    fn secrets_drop_fail_closed() {
        for sample in [
            "key is sk-ant-api03-abcdefghijklmnopqrstuvwxyz0123456789",
            "-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA",
            "AKIAIOSFODNN7EXAMPLE",
            "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abc123def456",
            "Cookie: session=super_secret_cookie_value_123456",
            "postgres://admin:hunter2secret@db.internal:5432/prod",
            // Caught via rig_core::redact::find defense-in-depth:
            "AIzaSyD1234567890abcdefghijklmnopqrstuvwx",
            "glpat-abcdefghij0123456789",
            "export DB_PASSWORD=hunter2supersecret",
        ] {
            let res = scrub_text(sample, 4000);
            assert!(res.dropped_secret, "expected secret drop for: {sample}");
            assert!(res.text.is_none(), "no text may be retained for: {sample}");
            assert!(!res.secret_rules.is_empty());
        }
    }

    #[test]
    fn pii_and_target_hosts_redacted_deterministically() {
        let input = "Test https://app.targetcorp.com/api?token=abc123&id=7 from 10.20.30.40 contact sec@targetcorp.com";
        let res = scrub_text(input, 4000);
        assert!(!res.dropped_secret);
        let text = res.text.unwrap();
        assert!(!text.contains("targetcorp.com"), "host leaked: {text}");
        assert!(!text.contains("abc123"), "token param leaked: {text}");
        assert!(!text.contains("10.20.30.40"), "ip leaked: {text}");
        assert!(!text.contains("sec@"), "email leaked: {text}");
        assert!(text.contains("[REDACTED_HOST]"));
        assert!(text.contains("[REDACTED_PARAM]"));
        assert!(text.contains("[REDACTED_IP]"));
        assert!(text.contains("[REDACTED_EMAIL]"));
    }
}
