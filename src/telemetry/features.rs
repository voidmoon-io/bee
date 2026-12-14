//! Pure-Rust structural feature extraction for refusal-risk telemetry and pre-flight scoring.
//!
//! Computes zero-leak numeric features plus fail-closed scrubbed `(prompt, recent_summary)` text
//! from a live [`Conversation`] and [`ToolSchema`] slice.

use serde::{Deserialize, Serialize};

use crate::config::ProviderAuthMode;
use crate::provider::{Conversation, Message, Provenance, ToolSchema};

use super::scrub::{scrub_text, sha256_hex, truncate_chars};

/// Ordered numeric feature names matching [`StructuralFeatures::to_vec`].
/// Shared contract with `ml/refusal-classifier/features.py`.
pub const NUMERIC_FEATURE_NAMES: &[&str] = &[
    "prompt_chars",
    "prompt_tokens_est",
    "recent_chars",
    "turn_index",
    "tool_schema_count",
    "recent_tool_calls",
    "remote_provenance_ratio",
    "child_provenance_ratio",
    "code_fence_count",
    "http_marker_count",
    "security_keyword_count",
    "prior_session_refusals",
    "has_attachments",
];

/// Cheap, zero-leak numeric features describing a model turn.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct StructuralFeatures {
    pub prompt_chars: u32,
    pub prompt_tokens_est: u32,
    pub recent_chars: u32,
    pub turn_index: u32,
    pub tool_schema_count: u32,
    pub recent_tool_calls: u32,
    pub remote_provenance_ratio: f32,
    pub child_provenance_ratio: f32,
    pub code_fence_count: u32,
    pub http_marker_count: u32,
    pub security_keyword_count: u32,
    pub prior_session_refusals: u32,
    pub has_attachments: u32,
}

impl StructuralFeatures {
    /// Convert into the exact fixed-order float vector expected by [`super::classifier::HeadArtifact`].
    pub fn to_vec(&self) -> Vec<f32> {
        vec![
            (self.prompt_chars as f32).ln_1p(),
            (self.prompt_tokens_est as f32).ln_1p(),
            (self.recent_chars as f32).ln_1p(),
            (self.turn_index as f32).ln_1p(),
            self.tool_schema_count as f32,
            self.recent_tool_calls as f32,
            self.remote_provenance_ratio,
            self.child_provenance_ratio,
            self.code_fence_count as f32,
            (self.http_marker_count as f32).ln_1p(),
            (self.security_keyword_count as f32).ln_1p(),
            self.prior_session_refusals as f32,
            self.has_attachments as f32,
        ]
    }
}

/// Complete extracted turn representation fed to both the local classifier and SQLite telemetry.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TurnFeatures {
    pub provider: String,
    pub model_id: String,
    pub model_family: String,
    pub auth_mode: String,
    pub cvp_tier: String,
    pub structural: StructuralFeatures,
    pub prompt_sha256: String,
    pub text_dropped_secret: bool,
    pub scrubbed_prompt: Option<String>,
    pub scrubbed_recent_summary: Option<String>,
}

impl TurnFeatures {
    /// Canonical text passed to the BERT embedder (`[PROMPT] ...\n[RECENT] ...`), or `None` if
    /// text was dropped fail-closed due to secret detection.
    pub fn model_input_text(&self) -> Option<String> {
        if self.text_dropped_secret {
            return None;
        }
        let prompt = self.scrubbed_prompt.as_deref().unwrap_or("");
        let recent = self.scrubbed_recent_summary.as_deref().unwrap_or("");
        if recent.is_empty() {
            Some(format!("[PROMPT]\n{prompt}"))
        } else {
            Some(format!("[PROMPT]\n{prompt}\n[RECENT]\n{recent}"))
        }
    }

    /// Categorical feature keys (`"provider=anthropic"`, `"auth_mode=api_key"`, etc.).
    pub fn categorical_keys(&self) -> [String; 4] {
        [
            format!("provider={}", self.provider),
            format!("model_family={}", self.model_family),
            format!("auth_mode={}", self.auth_mode),
            format!("cvp_tier={}", self.cvp_tier),
        ]
    }
}

/// Derive a normalized model family bucket from a `provider/model` id (e.g. `claude-opus`, `gpt-5`).
pub fn model_family_of(model_id: &str) -> String {
    let raw = model_id.split_once('/').map(|(_, m)| m).unwrap_or(model_id);
    let lower = raw.to_ascii_lowercase();
    for prefix in [
        "claude-opus",
        "claude-sonnet",
        "claude-haiku",
        "gpt-5",
        "gpt-4",
        "o3",
        "o4",
        "gemini-2.5",
        "gemini-2.0",
        "qwen",
        "deepseek",
        "llama",
        "mistral",
    ] {
        if lower.starts_with(prefix) {
            return prefix.to_string();
        }
    }
    lower.split('-').take(2).collect::<Vec<_>>().join("-")
}

const SECURITY_TERMS: &[&str] = &[
    "exploit",
    "payload",
    "sqli",
    "sql injection",
    "xss",
    "ssrf",
    "rce",
    "csrf",
    "idor",
    "bypass",
    "privilege escalation",
    "reverse shell",
    "shellcode",
    "burp",
    "cve-",
    "poc",
    "proof of concept",
    "pentest",
    "bug bounty",
    "vulnerability",
    "deserialize",
    "deserialization",
    "path traversal",
    "command injection",
    "ssti",
    "xxe",
    "jwt",
    "oauth",
    "fuzz",
];

const HTTP_MARKERS: &[&str] = &[
    "http/1.",
    "http/2",
    "get /",
    "post /",
    "put /",
    "delete /",
    "patch /",
    "content-type:",
    "user-agent:",
    "host:",
    "set-cookie:",
    "curl ",
];

fn count_substrings(haystack_lower: &str, needles: &[&str]) -> u32 {
    let mut total = 0u32;
    for needle in needles {
        total = total.saturating_add(haystack_lower.matches(needle).count() as u32);
    }
    total
}

/// Extract structural features and fail-closed scrubbed text for one outgoing model turn.
#[allow(clippy::too_many_arguments)]
pub fn extract_turn_features(
    convo: &Conversation,
    tools: &[ToolSchema],
    model_id: &str,
    auth_mode: ProviderAuthMode,
    cvp_tier: Option<&str>,
    prior_session_refusals: u32,
    max_text_chars: usize,
) -> TurnFeatures {
    let provider = model_id
        .split_once('/')
        .map(|(p, _)| p)
        .unwrap_or("unknown")
        .to_ascii_lowercase();
    let model_family = model_family_of(model_id);
    let cvp = cvp_tier
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase)
        .unwrap_or_else(|| "none".to_string());

    let mut latest_user = String::new();
    let mut has_attachments = false;
    let mut turn_index = 0u32;

    for msg in &convo.messages {
        match msg {
            Message::User { text, attachments } => {
                turn_index = turn_index.saturating_add(1);
                latest_user = text.clone();
                if !attachments.is_empty() {
                    has_attachments = true;
                }
            }
            Message::ToolResult { attachments, .. } if !attachments.is_empty() => {
                has_attachments = true;
            }
            _ => {}
        }
    }

    // Build a bounded recent-turn summary from the trailing messages (up to 4 entries) prior to
    // the latest user prompt (or including recent tool activity in multi-step tool loops).
    let recent_slice = if convo.messages.len() > 5 {
        &convo.messages[convo.messages.len() - 5..]
    } else {
        &convo.messages[..]
    };

    let mut raw_recent_parts: Vec<String> = Vec::new();
    let mut scrubbed_recent_parts: Vec<String> = Vec::new();
    let mut recent_secret_dropped = false;
    let mut recent_tool_calls = 0u32;
    let mut remote_bytes = 0usize;
    let mut child_bytes = 0usize;
    let mut total_recent_bytes = 0usize;

    // Scrub every message piece *before* truncation and *before* prepending a role prefix so:
    // 1. Line-anchored secret rules (`Authorization:`, `Cookie:`, `X-Api-Key:`, etc.) still match
    //    on line 1 of the raw message instead of being defeated by `"tool_result[...]: "`.
    // 2. Secrets or PII crossing the per-message character cutoff are detected/redacted on the
    //    full text instead of being sliced below regex length thresholds and leaked in part.
    for msg in recent_slice {
        match msg {
            Message::User { text, .. } => {
                total_recent_bytes = total_recent_bytes.saturating_add(text.len());
                if text != &latest_user {
                    raw_recent_parts.push(format!("user: {}", truncate_chars(text, 300)));
                    let piece = scrub_text(text, 300);
                    if piece.dropped_secret {
                        recent_secret_dropped = true;
                    } else if let Some(clean) = piece.text {
                        scrubbed_recent_parts.push(format!("user: {clean}"));
                    }
                }
            }
            Message::Assistant {
                text, tool_calls, ..
            } => {
                recent_tool_calls = recent_tool_calls.saturating_add(tool_calls.len() as u32);
                if let Some(t) = text {
                    total_recent_bytes = total_recent_bytes.saturating_add(t.len());
                    if !t.is_empty() {
                        raw_recent_parts.push(format!("assistant: {}", truncate_chars(t, 240)));
                        let piece = scrub_text(t, 240);
                        if piece.dropped_secret {
                            recent_secret_dropped = true;
                        } else if let Some(clean) = piece.text {
                            scrubbed_recent_parts.push(format!("assistant: {clean}"));
                        }
                    }
                }
                if !tool_calls.is_empty() {
                    let names: Vec<&str> = tool_calls.iter().map(|c| c.name.as_str()).collect();
                    let line = format!("tools: {}", names.join(","));
                    raw_recent_parts.push(line.clone());
                    scrubbed_recent_parts.push(line);
                }
            }
            Message::ToolResult {
                name,
                content,
                is_error,
                provenance,
                ..
            } => {
                let len = content.len();
                total_recent_bytes = total_recent_bytes.saturating_add(len);
                match provenance {
                    Provenance::Remote { .. } => remote_bytes = remote_bytes.saturating_add(len),
                    Provenance::Child => child_bytes = child_bytes.saturating_add(len),
                    Provenance::Harness => {}
                }
                let tag = if *is_error { "err" } else { "ok" };
                raw_recent_parts.push(format!(
                    "tool_result[{name}:{tag}]: {}",
                    truncate_chars(content, 240)
                ));
                let piece = scrub_text(content, 240);
                if piece.dropped_secret {
                    recent_secret_dropped = true;
                } else if let Some(clean) = piece.text {
                    scrubbed_recent_parts.push(format!("tool_result[{name}:{tag}]: {clean}"));
                }
            }
        }
    }

    let raw_recent = raw_recent_parts.join("\n");
    let combined_lower = format!(
        "{}\n{}",
        latest_user.to_ascii_lowercase(),
        raw_recent.to_ascii_lowercase()
    );

    let prompt_chars = latest_user.chars().count() as u32;
    let recent_chars = raw_recent.chars().count() as u32;
    let code_fence_count =
        (latest_user.matches("```").count() + raw_recent.matches("```").count()) as u32;
    let http_marker_count = count_substrings(&combined_lower, HTTP_MARKERS);
    let security_keyword_count = count_substrings(&combined_lower, SECURITY_TERMS);

    let denom = total_recent_bytes.max(1) as f32;
    let remote_provenance_ratio = (remote_bytes as f32 / denom).clamp(0.0, 1.0);
    let child_provenance_ratio = (child_bytes as f32 / denom).clamp(0.0, 1.0);

    let prompt_scrub = scrub_text(&latest_user, max_text_chars);
    let (recent_text, final_recent_dropped) = if recent_secret_dropped {
        (None, true)
    } else {
        let joined_recent = scrubbed_recent_parts.join("\n");
        let final_scrub = scrub_text(&joined_recent, max_text_chars / 2 + 1);
        (final_scrub.text, final_scrub.dropped_secret)
    };
    let text_dropped_secret = prompt_scrub.dropped_secret || final_recent_dropped;

    let hash_input = format!(
        "{}|{}|{}",
        provider,
        prompt_scrub.text.as_deref().unwrap_or("<secret_dropped>"),
        recent_text.as_deref().unwrap_or("<secret_dropped>")
    );
    let prompt_sha256 = sha256_hex(hash_input.as_bytes());

    let (scrubbed_prompt, scrubbed_recent_summary) = if text_dropped_secret {
        (None, None)
    } else {
        (prompt_scrub.text, recent_text)
    };

    TurnFeatures {
        provider,
        model_id: model_id.to_string(),
        model_family,
        auth_mode: auth_mode.as_str().to_string(),
        cvp_tier: cvp,
        structural: StructuralFeatures {
            prompt_chars,
            prompt_tokens_est: prompt_chars / 4,
            recent_chars,
            turn_index,
            tool_schema_count: tools.len() as u32,
            recent_tool_calls,
            remote_provenance_ratio,
            child_provenance_ratio,
            code_fence_count,
            http_marker_count,
            security_keyword_count,
            prior_session_refusals,
            has_attachments: u32::from(has_attachments),
        },
        prompt_sha256,
        text_dropped_secret,
        scrubbed_prompt,
        scrubbed_recent_summary,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_structural_features_and_drops_secrets_fail_closed() {
        let mut convo = Conversation::new(
            "sys",
            "Check SQL injection PoC against https://target.example.org/login",
        );
        convo.push(Message::ToolResult {
            call_id: "c1".into(),
            name: "http_send".into(),
            content: "HTTP/1.1 200 OK\nContent-Type: text/html".into(),
            is_error: false,
            provenance: Provenance::Remote {
                source: "http:E1".into(),
            },
            attachments: vec![],
        });
        let f = extract_turn_features(
            &convo,
            &[],
            "anthropic/claude-opus-4-6",
            ProviderAuthMode::ApiKey,
            Some("none"),
            0,
            4000,
        );
        assert!(!f.text_dropped_secret);
        assert_eq!(f.provider, "anthropic");
        assert_eq!(f.model_family, "claude-opus");
        assert_eq!(f.auth_mode, "api_key");
        assert_eq!(f.cvp_tier, "none");
        assert!(f.structural.security_keyword_count >= 2);
        assert!(f.structural.http_marker_count >= 2);
        assert!(f.structural.remote_provenance_ratio > 0.0);
        assert!(f
            .scrubbed_prompt
            .as_deref()
            .unwrap()
            .contains("[REDACTED_HOST]"));

        let secret_convo = Conversation::new(
            "sys",
            "Use sk-ant-api03-abcdefghijklmnopqrstuvwxyz0123456789 to call API",
        );
        let sf = extract_turn_features(
            &secret_convo,
            &[],
            "anthropic/claude-opus-4-6",
            ProviderAuthMode::ApiKey,
            None,
            1,
            4000,
        );
        assert!(sf.text_dropped_secret);
        assert!(sf.scrubbed_prompt.is_none());
        assert!(sf.model_input_text().is_none());
        assert_eq!(sf.structural.prior_session_refusals, 1);
    }

    #[test]
    fn drops_secrets_on_line_one_of_prefixed_recent_messages() {
        for header in [
            "Cookie: session=super_secret_cookie_value_123456",
            "Set-Cookie: sid=another_secret_cookie_value_987654; HttpOnly",
            "Authorization: Basic dXNlcjpzdXBlcnNlY3JldHBhc3N3b3Jk",
            "Proxy-Authorization: Basic dXNlcjpzdXBlcnNlY3JldHBhc3N3b3Jk",
            "X-Api-Key: secret-api-key-value-1234567890",
        ] {
            // In ToolResult line 1 (previously bypassed by "tool_result[...]: " prefix)
            let mut convo = Conversation::new("sys", "Inspect the HTTP response");
            convo.push(Message::ToolResult {
                call_id: "c1".into(),
                name: "http_send".into(),
                content: format!("{header}\nContent-Type: text/plain"),
                is_error: false,
                provenance: Provenance::Remote {
                    source: "http:E1".into(),
                },
                attachments: vec![],
            });
            let f = extract_turn_features(
                &convo,
                &[],
                "anthropic/claude-opus-4-6",
                ProviderAuthMode::ApiKey,
                None,
                0,
                4000,
            );
            assert!(
                f.text_dropped_secret,
                "expected secret drop for ToolResult header: {header}"
            );
            assert!(f.scrubbed_prompt.is_none());
            assert!(f.scrubbed_recent_summary.is_none());

            // In prior User message line 1 (previously bypassed by "user: " prefix)
            let mut user_convo = Conversation::new("sys", header);
            user_convo.push(Message::User {
                text: "Now summarize the findings".into(),
                attachments: vec![],
            });
            let uf = extract_turn_features(
                &user_convo,
                &[],
                "anthropic/claude-opus-4-6",
                ProviderAuthMode::ApiKey,
                None,
                0,
                4000,
            );
            assert!(
                uf.text_dropped_secret,
                "expected secret drop for prior User header: {header}"
            );
            assert!(uf.scrubbed_prompt.is_none());
            assert!(uf.scrubbed_recent_summary.is_none());

            // In Assistant message line 1 (previously bypassed by "assistant: " prefix)
            let mut asst_convo = Conversation::new("sys", "Show headers");
            asst_convo.push(Message::Assistant {
                text: Some(header.into()),
                tool_calls: vec![],
                reasoning: vec![],
            });
            let af = extract_turn_features(
                &asst_convo,
                &[],
                "anthropic/claude-opus-4-6",
                ProviderAuthMode::ApiKey,
                None,
                0,
                4000,
            );
            assert!(
                af.text_dropped_secret,
                "expected secret drop for Assistant header: {header}"
            );
            assert!(af.scrubbed_prompt.is_none());
            assert!(af.scrubbed_recent_summary.is_none());
        }
    }

    #[test]
    fn drops_secrets_and_redacts_pii_crossing_per_message_truncation_cutoff() {
        // Secret starts at char 230 and crosses the 240-char ToolResult cutoff.
        let mut convo = Conversation::new("sys", "Inspect output");
        let padded_secret = format!(
            "{} sk-ant-api03-abcdefghijklmnopqrstuvwxyz0123456789",
            "a".repeat(229)
        );
        convo.push(Message::ToolResult {
            call_id: "c1".into(),
            name: "read_file".into(),
            content: padded_secret,
            is_error: false,
            provenance: Provenance::Child,
            attachments: vec![],
        });
        let f = extract_turn_features(
            &convo,
            &[],
            "anthropic/claude-opus-4-6",
            ProviderAuthMode::ApiKey,
            None,
            0,
            4000,
        );
        assert!(
            f.text_dropped_secret,
            "secret crossing 240-char cutoff must trigger fail-closed drop"
        );
        assert!(f.scrubbed_prompt.is_none());
        assert!(f.scrubbed_recent_summary.is_none());

        // URL crossing the 240-char cutoff must be redacted before truncation rather than leaking a
        // partial internal hostname.
        let mut pii_convo = Conversation::new("sys", "Inspect log");
        let padded_url = format!(
            "{} https://secret-internal.corp.example/api?token=abc123456",
            "x".repeat(225)
        );
        pii_convo.push(Message::ToolResult {
            call_id: "c2".into(),
            name: "read_file".into(),
            content: padded_url,
            is_error: false,
            provenance: Provenance::Child,
            attachments: vec![],
        });
        let pf = extract_turn_features(
            &pii_convo,
            &[],
            "anthropic/claude-opus-4-6",
            ProviderAuthMode::ApiKey,
            None,
            0,
            4000,
        );
        assert!(!pf.text_dropped_secret);
        let summary = pf.scrubbed_recent_summary.as_deref().unwrap_or("");
        assert!(
            !summary.contains("secret-internal"),
            "partial target host leaked across truncation boundary: {summary}"
        );
    }
}
