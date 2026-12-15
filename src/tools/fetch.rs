//! The `web_fetch` tool (`--features fetch`): scoped, read-only HTTP(S) GET fetch.
//!
//! Execs `bee fetch-worker` inside the tool scope through [`run_child`] with [`FetchRequest`] on
//! stdin, so the kernel scope's network policy mediates every socket. Results are marked
//! [`Provenance::Remote`] so [`crate::provider::framing::frame_tool_result`] wraps them in the
//! nonced `<untrusted-data>` envelope identically to MCP results.

use serde::Deserialize;
use serde_json::json;

use crate::fetch::{
    validate_url_syntax, AllowedTarget, FetchRequest, FetchResponse, DEFAULT_TEXT_CAP_BYTES,
    DEFAULT_TIMEOUT_SECS, MAX_REDIRECTS, MAX_TEXT_CAP_BYTES, MAX_TIMEOUT_SECS, WORKER_FAILED,
    WORKER_REFUSED,
};
use crate::provider::{Provenance, ToolSchema};
use crate::sandbox::Sandbox;
use crate::tools::exec::{bee_executable, run_child};
use crate::tools::runtime::ToolFailure;
use crate::tools::{Tool, ToolResult};
use crate::transcript::DEFAULT_OUTPUT_CAP;

#[derive(Deserialize)]
struct Args {
    url: String,
    #[serde(default)]
    max_bytes: Option<usize>,
    #[serde(default)]
    timeout_secs: Option<u64>,
}

/// Read-only `web_fetch` tool (`GET` only, `http`/`https` only, scoped via `bee fetch-worker`).
#[derive(Default)]
pub struct WebFetchTool {
    allowed_non_public: Vec<AllowedTarget>,
}

impl WebFetchTool {
    pub fn new(allowed_non_public: Vec<AllowedTarget>) -> Self {
        Self { allowed_non_public }
    }
}

#[async_trait::async_trait]
impl Tool for WebFetchTool {
    fn name(&self) -> &'static str {
        "web_fetch"
    }

    fn effect_class(&self) -> crate::tools::EffectClass {
        crate::tools::EffectClass::ExternalEffect
    }

    fn is_parallel_safe(&self) -> bool {
        true
    }

    fn schema(&self) -> ToolSchema {
        ToolSchema {
            name: "web_fetch".to_string(),
            description: format!(
                "Fetch a web page or text document via HTTP(S) GET inside the tool scope. \
                 Only `http` and `https` URLs without embedded credentials are permitted. \
                 Follows at most {MAX_REDIRECTS} redirects (re-validating every hop and blocking \
                 HTTPS-to-HTTP downgrades), refuses loopback/private/link-local/CGNAT/metadata \
                 addresses unless explicitly named by policy, reduces HTML to readable text, and \
                 returns bounded output framed as untrusted remote data."
            ),
            parameters: json!({
                "type": "object",
                "properties": {
                    "url": {
                        "type": "string",
                        "description": "The http:// or https:// URL to fetch (no credentials)."
                    },
                    "max_bytes": {
                        "type": "integer",
                        "minimum": 0,
                        "maximum": MAX_TEXT_CAP_BYTES,
                        "description": format!("Maximum text bytes to return (default {DEFAULT_TEXT_CAP_BYTES}, max {MAX_TEXT_CAP_BYTES}). 0 asks only for the HTTP status, whatever it is, without downloading the body.")
                    },
                    "timeout_secs": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": MAX_TIMEOUT_SECS,
                        "description": format!("Overall request timeout in seconds (default {DEFAULT_TIMEOUT_SECS}, max {MAX_TIMEOUT_SECS}).")
                    }
                },
                "required": ["url"]
            }),
        }
    }

    async fn call(&self, arguments: serde_json::Value, sandbox: &Sandbox) -> ToolResult {
        let args: Args = match serde_json::from_value(arguments) {
            Ok(a) => a,
            Err(e) => return ToolResult::invalid_args("web_fetch", e),
        };

        let (_, initial_host, _) = match validate_url_syntax(&args.url) {
            Ok(v) => v,
            Err(e) => return ToolResult::error(format!("web_fetch: {e}")),
        };

        let exe = match bee_executable() {
            Ok(p) => p.to_string_lossy().into_owned(),
            Err(e) => {
                return ToolResult::error(format!("web_fetch: cannot locate bee executable: {e}"))
            }
        };

        let status_only = args.max_bytes == Some(0);
        let req = FetchRequest {
            status_only,
            url: args.url,
            allowed_non_public: self.allowed_non_public.clone(),
            max_bytes: args.max_bytes,
            timeout_secs: args.timeout_secs,
            max_raw_bytes: None,
        };
        let body = match serde_json::to_vec(&req) {
            Ok(b) => b,
            Err(e) => return ToolResult::error(format!("web_fetch: encoding request: {e}")),
        };

        let mut raw = run_child(
            sandbox,
            &exe,
            &["fetch-worker".to_string()],
            Some(body),
            DEFAULT_OUTPUT_CAP,
        )
        .await;

        if raw.is_error || raw.truncated {
            // Whether the server could not be reached or the request was never allowed out: a caller
            // watching a site must not take the second for the first.
            let message = raw.content.trim().to_string();
            raw.failure = match raw.exit_code {
                Some(WORKER_REFUSED) => Some(ToolFailure::not_granted(message, None)),
                Some(WORKER_FAILED) => Some(ToolFailure::unavailable(message, None)),
                _ => None,
            }
            .map(Box::new);
            return raw.with_provenance(Provenance::Remote {
                source: format!("web:{initial_host}"),
            });
        }

        let parsed: FetchResponse = match serde_json::from_str(&raw.content) {
            Ok(p) => p,
            Err(e) => {
                return ToolResult::error(format!("web_fetch: invalid worker output: {e}"))
                    .with_provenance(Provenance::Remote {
                        source: format!("web:{initial_host}"),
                    })
            }
        };

        let mut text = format!("URL: {}\nStatus: {}", parsed.final_url, parsed.status);
        if let Some(ct) = &parsed.content_type {
            text.push_str(&format!("\nContent-Type: {ct}"));
        }
        text.push_str("\n\n");
        text.push_str(&parsed.content);
        if parsed.truncated {
            text.push_str("\n[truncated]");
        }

        raw.content = text;
        raw.data = Some(json!({
            "url": parsed.final_url,
            "status": parsed.status,
            "content_type": parsed.content_type,
            "text": parsed.content,
            "truncated": parsed.truncated,
        }));
        raw.truncated = parsed.truncated;
        raw.with_provenance(Provenance::Remote {
            source: format!("web:{}", parsed.final_host),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn schema_is_parallel_safe_and_get_only() {
        let tool = WebFetchTool::default();
        assert_eq!(tool.name(), "web_fetch");
        assert!(tool.is_parallel_safe());
        let schema = tool.schema();
        assert!(schema.parameters["properties"]["url"].is_object());
        assert!(schema.parameters["properties"].get("method").is_none());
        assert!(schema.parameters["properties"].get("body").is_none());
    }

    #[tokio::test]
    async fn refuses_non_http_and_credentialed_urls_before_spawning() {
        let tool = WebFetchTool::default();
        let sandbox = Sandbox::host(Vec::new());
        for bad in [
            "file:///etc/passwd",
            "ftp://example.com/a",
            "https://user:secret@example.com/doc",
        ] {
            let res = tool.call(json!({"url": bad}), &sandbox).await;
            assert!(res.is_error, "expected error for {bad}: {}", res.content);
        }
    }
}
