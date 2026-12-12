//! `McpToolProxy` — a [`crate::tools::Tool`] that forwards a call to a connected MCP server via its
//! `rmcp` peer (004-mcp-client, T009/T010). Like `RenderTool` (003) it ignores the `&Sandbox`: the
//! MCP *server* is what the kernel sandboxes (for stdio) or the domain gate controls (for remote) —
//! this in-process proxy does no I/O of its own (research R6).

use std::collections::{BTreeSet, HashSet};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use async_trait::async_trait;
use rmcp::model::{
    CallToolRequestParams, CallToolResult, ContentBlock, PaginatedRequestParams,
    ReadResourceRequestParams, ReadResourceResult, Resource, ResourceContents, Tool as RmcpTool,
};
use rmcp::service::{Peer, RoleClient, ServiceError};
use serde::Serialize;
use serde_json::{json, Value};

use crate::provider::ToolSchema;
use crate::sandbox::Sandbox;
use crate::tools::{Tool, ToolResult};

/// Upper bounds when `mcp__{server}__list_resources` paginates all pages automatically.
const RESOURCE_LIST_PAGES: usize = 32;
const RESOURCE_LIST_MAX: usize = 1024;

/// Intern a namespaced MCP tool name (`mcp__{server}__{tool}`) once per process so `Tool::name` and
/// `ToolRegistry` receive `&'static str` without leaking duplicate strings across `tools/list_changed`
/// refreshes.
fn intern_mcp_name(name: String) -> &'static str {
    static INTERNED: OnceLock<Mutex<HashSet<&'static str>>> = OnceLock::new();
    let set = INTERNED.get_or_init(|| Mutex::new(HashSet::new()));
    let mut guard = set.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(&existing) = guard.get(name.as_str()) {
        return existing;
    }
    let leaked: &'static str = Box::leak(name.into_boxed_str());
    guard.insert(leaked);
    leaked
}

fn json_value_kind(v: &Value) -> &'static str {
    match v {
        Value::Array(_) => "array",
        Value::String(_) => "string",
        Value::Number(_) => "number",
        Value::Bool(_) => "bool",
        Value::Null => "null",
        Value::Object(_) => "object",
    }
}

fn peer_error_to_tool_result(server: &str, tool_name: &str, err: ServiceError) -> ToolResult {
    let msg = if super::oauth::is_auth_failure(&err) {
        format!(
            "MCP server '{server}' rejected its sign-in (expired or revoked) — {}",
            super::oauth::login_hint(server)
        )
    } else {
        match &err {
            // The server answered with a JSON-RPC error: a committed result like any other.
            ServiceError::McpError(_) => format!("MCP tool '{tool_name}': {err}"),
            ServiceError::TransportClosed | ServiceError::TransportSend(_) => {
                return outcome_unknown(format!(
                    "MCP server '{server}' disconnected before '{tool_name}' replied"
                ));
            }
            // Cancelled, timed out, or an unreadable reply: the request was sent and nothing
            // says what the server did with it.
            _ => return outcome_unknown(format!("MCP tool '{tool_name}': {err}")),
        }
    };
    ToolResult::error(msg)
}

/// A dispatched call with no usable reply. Distinct from a tool-reported error: the server may
/// have performed the call, so a durable session must not treat it as a committed failure.
fn outcome_unknown(message: String) -> ToolResult {
    crate::tools::ToolFailure::outcome_unknown(message).into_tool_result()
}

/// Build the model-facing [`ToolSchema`] for an MCP tool, namespacing its name to
/// `mcp__{server}__{tool}` (FR-036) and passing the server's JSON-Schema through verbatim.
pub fn tool_schema(server: &str, tool: &RmcpTool) -> ToolSchema {
    ToolSchema {
        name: format!("mcp__{server}__{}", tool.name),
        description: tool
            .description
            .as_ref()
            .map(|d| d.to_string())
            .unwrap_or_default(),
        parameters: Value::Object((*tool.input_schema).clone()),
    }
}

/// A short label for a non-text content block, so the model sees *something* meaningful.
fn content_kind(b: &ContentBlock) -> &'static str {
    match b {
        ContentBlock::Text(_) => "text",
        ContentBlock::Image(_) => "image",
        ContentBlock::Audio(_) => "audio",
        ContentBlock::Resource(_) => "resource",
        ContentBlock::ResourceLink(_) => "resource_link",
        _ => "unknown",
    }
}

/// Map an rmcp [`CallToolResult`] into bee's [`ToolResult`] (T009): flatten text blocks into
/// `content`, mark non-text blocks, fall back to `structured_content`, carry `is_error`, and apply
/// the same output cap as built-in tools (FR-038/SC-024).
pub fn call_tool_result_to_tool_result(res: CallToolResult, cap: usize) -> ToolResult {
    let is_error = res.is_error.unwrap_or(false);
    let mut parts: Vec<String> = Vec::with_capacity(res.content.len());
    for block in &res.content {
        match block.as_text() {
            Some(t) => parts.push(t.text.clone()),
            None => parts.push(format!("[non-text content: {}]", content_kind(block))),
        }
    }
    let mut text = parts.join("\n");
    if text.is_empty() {
        if let Some(sc) = &res.structured_content {
            text = sc.to_string();
        }
    }
    // Reuse the built-in truncation path so MCP results cap identically (FR-015/FR-038).
    crate::transcript::tool_result_from_output(text, None, is_error, cap)
}

/// Map an rmcp [`ReadResourceResult`] into bee's [`ToolResult`], flattening text contents and
/// summarizing binary blobs without dumping raw base64 into context, capped at `cap`.
pub fn read_resource_result_to_tool_result(res: ReadResourceResult, cap: usize) -> ToolResult {
    let mut parts: Vec<String> = Vec::with_capacity(res.contents.len());
    for item in &res.contents {
        match item {
            ResourceContents::TextResourceContents { text, .. } => {
                parts.push(text.clone());
            }
            ResourceContents::BlobResourceContents {
                uri,
                mime_type,
                blob,
                ..
            } => {
                let mime = mime_type.as_deref().unwrap_or("application/octet-stream");
                parts.push(format!(
                    "[binary resource: {uri} ({mime}, {} base64 chars)]",
                    blob.len()
                ));
            }
            _ => parts.push("[unsupported resource content]".to_string()),
        }
    }
    crate::transcript::tool_result_from_output(parts.join("\n"), None, false, cap)
}

#[derive(Serialize)]
struct ResourceSummary<'a> {
    uri: &'a str,
    name: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    title: &'a Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    description: &'a Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    mime_type: &'a Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    size: Option<u64>,
}

impl<'a> From<&'a Resource> for ResourceSummary<'a> {
    fn from(r: &'a Resource) -> Self {
        ResourceSummary {
            uri: &r.uri,
            name: &r.name,
            title: &r.title,
            description: &r.description,
            mime_type: &r.mime_type,
            size: r.size,
        }
    }
}

#[derive(Serialize)]
struct ResourceListPayload<'a> {
    resources: Vec<ResourceSummary<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    next_cursor: Option<String>,
}

/// Format an MCP resource list (and optional pagination cursor) into a capped [`ToolResult`].
pub fn format_resources_list(
    resources: &[Resource],
    next_cursor: Option<String>,
    cap: usize,
) -> ToolResult {
    let payload = ResourceListPayload {
        resources: resources.iter().map(ResourceSummary::from).collect(),
        next_cursor,
    };
    let text = serde_json::to_string(&payload).unwrap_or_else(|_| "{\"resources\":[]}".into());
    crate::transcript::tool_result_from_output(text, None, false, cap)
}

/// A single MCP tool exposed to the model, routing through the owning server's `rmcp` peer.
pub struct McpToolProxy {
    /// The interned, `'static`, namespaced name (`mcp__{server}__{tool}`). Required because both
    /// the `Tool` trait and the registry `BTreeMap` key on `&'static str` (research R6).
    name: &'static str,
    /// The server name, for a clean "disconnected" message.
    server: String,
    /// The tool name as the server knows it (un-namespaced), sent in `call_tool`.
    bare_tool: String,
    schema: ToolSchema,
    peer: Peer<RoleClient>,
    timeout: Duration,
}

impl McpToolProxy {
    /// Build a proxy for `bare_tool` on `server`. `schema` must already carry the namespaced name
    /// (see [`tool_schema`]). `peer` is a cheap clone of the server's `rmcp` peer.
    pub fn new(
        server: &str,
        bare_tool: String,
        schema: ToolSchema,
        peer: Peer<RoleClient>,
        timeout: Duration,
    ) -> Self {
        let name = intern_mcp_name(format!("mcp__{server}__{bare_tool}"));
        McpToolProxy {
            name,
            server: server.to_string(),
            bare_tool,
            schema,
            peer,
            timeout,
        }
    }
}

#[async_trait]
impl Tool for McpToolProxy {
    fn name(&self) -> &'static str {
        self.name
    }

    fn effect_class(&self) -> crate::tools::EffectClass {
        crate::tools::EffectClass::ExternalEffect
    }

    fn mcp_server(&self) -> Option<&str> {
        Some(&self.server)
    }

    fn schema(&self) -> ToolSchema {
        self.schema.clone()
    }

    async fn call(&self, arguments: Value, _sandbox: &Sandbox) -> ToolResult {
        // MCP arguments must be a JSON object (or absent). A non-object is a malformed call (FR-016).
        let args = match arguments {
            Value::Object(map) => Some(map),
            Value::Null => None,
            other => {
                return ToolResult::invalid_args(
                    self.name,
                    format!("expected a JSON object, got {}", json_value_kind(&other)),
                );
            }
        };

        let mut params = CallToolRequestParams::new(self.bare_tool.clone());
        params.arguments = args;

        match tokio::time::timeout(self.timeout, self.peer.call_tool(params)).await {
            // The server's reply is a remote peer's bytes: framed as untrusted data (019 P1).
            Ok(Ok(res)) => {
                call_tool_result_to_tool_result(res, crate::transcript::DEFAULT_OUTPUT_CAP)
                    .with_provenance(crate::provider::Provenance::Remote {
                        source: format!("mcp:{}", self.server),
                    })
            }
            Ok(Err(e)) => peer_error_to_tool_result(&self.server, self.name, e),
            Err(_) => outcome_unknown(format!(
                "MCP tool '{}': no reply after {}s",
                self.name,
                self.timeout.as_secs()
            )),
        }
    }
}

/// Read-only MCP `resources/list` tool exposed as `mcp__{server}__list_resources` when a connected
/// server advertises the `resources` capability.
pub struct McpListResourcesProxy {
    name: &'static str,
    server: String,
    schema: ToolSchema,
    peer: Peer<RoleClient>,
    timeout: Duration,
}

impl McpListResourcesProxy {
    pub fn new(server: &str, peer: Peer<RoleClient>, timeout: Duration) -> Self {
        let full_name = format!("mcp__{server}__list_resources");
        let name = intern_mcp_name(full_name.clone());
        let schema = ToolSchema {
            name: full_name,
            description: format!("List available MCP resources exposed by server '{server}'."),
            parameters: json!({
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "cursor": {
                        "type": "string",
                        "description": "Optional pagination cursor returned by a previous list_resources call."
                    }
                }
            }),
        };
        McpListResourcesProxy {
            name,
            server: server.to_string(),
            schema,
            peer,
            timeout,
        }
    }

    async fn fetch_resources(&self, cursor: Option<String>) -> Result<ToolResult, ServiceError> {
        if let Some(c) = cursor {
            let params = PaginatedRequestParams::default().with_cursor(Some(c));
            let page = self.peer.list_resources(Some(params)).await?;
            return Ok(format_resources_list(
                &page.resources,
                page.next_cursor,
                crate::transcript::DEFAULT_OUTPUT_CAP,
            ));
        }

        let mut cursor: Option<String> = None;
        let mut seen = BTreeSet::new();
        let mut resources = Vec::new();
        let mut next_out = None;
        for _ in 0..RESOURCE_LIST_PAGES {
            let params = cursor
                .take()
                .map(|c| PaginatedRequestParams::default().with_cursor(Some(c)));
            let page = self.peer.list_resources(params).await?;
            let remaining = RESOURCE_LIST_MAX.saturating_sub(resources.len());
            if page.resources.len() > remaining {
                resources.extend(page.resources.into_iter().take(remaining));
                next_out = page.next_cursor;
                break;
            }
            resources.extend(page.resources);
            match page.next_cursor {
                None => break,
                Some(next) => {
                    if next.len() > 4096 || !seen.insert(next.clone()) {
                        next_out = Some(next);
                        break;
                    }
                    cursor = Some(next);
                }
            }
        }
        if next_out.is_none() {
            next_out = cursor;
        }
        Ok(format_resources_list(
            &resources,
            next_out,
            crate::transcript::DEFAULT_OUTPUT_CAP,
        ))
    }
}

#[async_trait]
impl Tool for McpListResourcesProxy {
    fn name(&self) -> &'static str {
        self.name
    }

    fn effect_class(&self) -> crate::tools::EffectClass {
        crate::tools::EffectClass::ExternalEffect
    }

    fn mcp_server(&self) -> Option<&str> {
        Some(&self.server)
    }

    fn is_parallel_safe(&self) -> bool {
        true
    }

    fn schema(&self) -> ToolSchema {
        self.schema.clone()
    }

    async fn call(&self, arguments: Value, _sandbox: &Sandbox) -> ToolResult {
        let cursor = match arguments {
            Value::Null => None,
            Value::Object(map) => {
                let mut cursor = None;
                for (k, v) in map {
                    if k != "cursor" {
                        return ToolResult::invalid_args(
                            self.name,
                            format!("unknown argument '{k}'"),
                        );
                    }
                    match v {
                        Value::Null => {}
                        Value::String(s) if !s.is_empty() => cursor = Some(s),
                        Value::String(_) => {}
                        other => {
                            return ToolResult::invalid_args(
                                self.name,
                                format!(
                                    "`cursor` must be a string, got {}",
                                    json_value_kind(&other)
                                ),
                            );
                        }
                    }
                }
                cursor
            }
            other => {
                return ToolResult::invalid_args(
                    self.name,
                    format!("expected a JSON object, got {}", json_value_kind(&other)),
                );
            }
        };

        match tokio::time::timeout(self.timeout, self.fetch_resources(cursor)).await {
            Ok(Ok(res)) => res.with_provenance(crate::provider::Provenance::Remote {
                source: format!("mcp:{}", self.server),
            }),
            Ok(Err(e)) => peer_error_to_tool_result(&self.server, self.name, e),
            Err(_) => ToolResult::error(format!(
                "MCP tool '{}': timed out after {}s",
                self.name,
                self.timeout.as_secs()
            )),
        }
    }
}

/// Read-only MCP `resources/read` tool exposed as `mcp__{server}__read_resource` when a connected
/// server advertises the `resources` capability.
pub struct McpReadResourceProxy {
    name: &'static str,
    server: String,
    schema: ToolSchema,
    peer: Peer<RoleClient>,
    timeout: Duration,
}

impl McpReadResourceProxy {
    pub fn new(server: &str, peer: Peer<RoleClient>, timeout: Duration) -> Self {
        let full_name = format!("mcp__{server}__read_resource");
        let name = intern_mcp_name(full_name.clone());
        let schema = ToolSchema {
            name: full_name,
            description: format!(
                "Read the contents of an MCP resource by URI from server '{server}'."
            ),
            parameters: json!({
                "type": "object",
                "additionalProperties": false,
                "required": ["uri"],
                "properties": {
                    "uri": {
                        "type": "string",
                        "minLength": 1,
                        "description": "The URI of the resource to read."
                    }
                }
            }),
        };
        McpReadResourceProxy {
            name,
            server: server.to_string(),
            schema,
            peer,
            timeout,
        }
    }
}

#[async_trait]
impl Tool for McpReadResourceProxy {
    fn name(&self) -> &'static str {
        self.name
    }

    fn effect_class(&self) -> crate::tools::EffectClass {
        crate::tools::EffectClass::ExternalEffect
    }

    fn mcp_server(&self) -> Option<&str> {
        Some(&self.server)
    }

    fn is_parallel_safe(&self) -> bool {
        true
    }

    fn schema(&self) -> ToolSchema {
        self.schema.clone()
    }

    async fn call(&self, arguments: Value, _sandbox: &Sandbox) -> ToolResult {
        let map = match arguments {
            Value::Object(map) => map,
            other => {
                return ToolResult::invalid_args(
                    self.name,
                    format!("expected a JSON object, got {}", json_value_kind(&other)),
                );
            }
        };
        let mut uri: Option<String> = None;
        for (k, v) in map {
            if k != "uri" {
                return ToolResult::invalid_args(self.name, format!("unknown argument '{k}'"));
            }
            match v {
                Value::String(s) if !s.trim().is_empty() => uri = Some(s),
                Value::String(_) => {
                    return ToolResult::invalid_args(self.name, "`uri` must not be empty");
                }
                other => {
                    return ToolResult::invalid_args(
                        self.name,
                        format!("`uri` must be a string, got {}", json_value_kind(&other)),
                    );
                }
            }
        }
        let Some(uri) = uri else {
            return ToolResult::invalid_args(self.name, "missing required string `uri`");
        };

        let params = ReadResourceRequestParams::new(uri);
        match tokio::time::timeout(self.timeout, self.peer.read_resource(params)).await {
            Ok(Ok(res)) => {
                read_resource_result_to_tool_result(res, crate::transcript::DEFAULT_OUTPUT_CAP)
                    .with_provenance(crate::provider::Provenance::Remote {
                        source: format!("mcp:{}", self.server),
                    })
            }
            Ok(Err(e)) => peer_error_to_tool_result(&self.server, self.name, e),
            Err(_) => ToolResult::error(format!(
                "MCP tool '{}': timed out after {}s",
                self.name,
                self.timeout.as_secs()
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rmcp::model::CallToolResult;

    fn kind(result: &ToolResult) -> Option<crate::tools::ToolFailureKind> {
        result.failure.as_ref().map(|f| f.kind)
    }

    #[test]
    fn a_lost_reply_is_an_unknown_outcome_and_a_server_error_is_a_result() {
        use crate::tools::ToolFailureKind::OutcomeUnknown;
        for lost in [
            ServiceError::TransportClosed,
            ServiceError::Cancelled { reason: None },
            ServiceError::Timeout {
                timeout: Duration::from_secs(1),
            },
            ServiceError::UnexpectedResponse,
        ] {
            let result = peer_error_to_tool_result("srv", "mcp__srv__t", lost);
            assert!(result.is_error);
            assert_eq!(kind(&result), Some(OutcomeUnknown), "{}", result.content);
            assert!(
                result.content.contains("may or may not"),
                "{}",
                result.content
            );
        }
        // The server answered: an ordinary, committed error.
        let reported = peer_error_to_tool_result(
            "srv",
            "mcp__srv__t",
            ServiceError::McpError(rmcp::model::ErrorData::internal_error("boom", None)),
        );
        assert!(reported.is_error);
        assert_eq!(kind(&reported), None);
        assert!(reported.content.contains("boom"), "{}", reported.content);
    }

    #[test]
    fn maps_text_success() {
        let res = CallToolResult::success(vec![
            ContentBlock::text("hello"),
            ContentBlock::text("world"),
        ]);
        let tr = call_tool_result_to_tool_result(res, 1024);
        assert_eq!(tr.content, "hello\nworld");
        assert!(!tr.is_error);
    }

    #[test]
    fn maps_error_flag() {
        let res = CallToolResult::error(vec![ContentBlock::text("boom")]);
        let tr = call_tool_result_to_tool_result(res, 1024);
        assert!(tr.is_error);
        assert_eq!(tr.content, "boom");
    }

    #[test]
    fn falls_back_to_structured_content() {
        let res = CallToolResult::structured(serde_json::json!({"rows": 3}));
        let tr = call_tool_result_to_tool_result(res, 1024);
        assert!(tr.content.contains("rows"));
    }

    #[test]
    fn truncates_large_content() {
        let big = "x".repeat(200);
        let res = CallToolResult::success(vec![ContentBlock::text(big)]);
        let tr = call_tool_result_to_tool_result(res, 50);
        assert!(tr.truncated);
        assert_eq!(tr.original_len, Some(200));
    }

    #[test]
    fn maps_text_and_blob_resource_contents_with_truncation() {
        let res: ReadResourceResult = serde_json::from_value(serde_json::json!({
            "contents": [
                {
                    "uri": "memo://note",
                    "mimeType": "text/plain",
                    "text": "hello resource"
                },
                {
                    "uri": "memo://img",
                    "mimeType": "image/png",
                    "blob": "QUJDRA=="
                }
            ]
        }))
        .unwrap();
        let tr = read_resource_result_to_tool_result(res, 1024);
        assert!(!tr.is_error);
        assert!(tr.content.contains("hello resource"));
        assert!(tr
            .content
            .contains("[binary resource: memo://img (image/png, 8 base64 chars)]"));

        let huge: ReadResourceResult = serde_json::from_value(serde_json::json!({
            "contents": [{ "uri": "memo://big", "text": "y".repeat(300) }]
        }))
        .unwrap();
        let capped = read_resource_result_to_tool_result(huge, 64);
        assert!(capped.truncated);
        assert_eq!(capped.original_len, Some(300));
    }

    #[test]
    fn formats_resources_list_payload() {
        let r = Resource::new("memo://a", "Alpha").with_description("First memo");
        let tr = format_resources_list(&[r], Some("c2".into()), 1024);
        assert!(!tr.is_error);
        let v: Value = serde_json::from_str(&tr.content).unwrap();
        assert_eq!(v["resources"][0]["uri"], "memo://a");
        assert_eq!(v["resources"][0]["name"], "Alpha");
        assert_eq!(v["resources"][0]["description"], "First memo");
        assert_eq!(v["next_cursor"], "c2");
    }
}
