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
    ToolAnnotations,
};
use rmcp::service::{Peer, RoleClient, ServiceError};
use serde::Serialize;
use serde_json::{json, Value};

use crate::provider::{media, Attachment, ToolSchema};
use crate::sandbox::Sandbox;
use crate::tools::{Tool, ToolResult};

use super::transport::StderrTail;

/// How long to wait for a crashing stdio child's stderr pipe to flush on error diagnostics.
const STDERR_SETTLE_WAIT: Duration = Duration::from_millis(50);

/// Whether MCP `ToolAnnotations` declare a read-only, non-destructive tool.
pub fn is_read_only_annotation(annotations: Option<&ToolAnnotations>) -> bool {
    annotations.is_some_and(|a| a.read_only_hint == Some(true) && a.destructive_hint != Some(true))
}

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

#[cfg(test)]
fn peer_error_to_tool_result(server: &str, tool_name: &str, err: ServiceError) -> ToolResult {
    peer_error_to_tool_result_with_suffix(server, tool_name, err, "")
}

async fn peer_error_to_tool_result_with_stderr(
    server: &str,
    tool_name: &str,
    err: ServiceError,
    stderr: Option<&StderrTail>,
) -> ToolResult {
    let suffix = match (&err, stderr) {
        (ServiceError::McpError(_), _) => String::new(),
        (_, Some(tail)) => tail.format_suffix_settled(STDERR_SETTLE_WAIT).await,
        (_, None) => String::new(),
    };
    peer_error_to_tool_result_with_suffix(server, tool_name, err, &suffix)
}

fn peer_error_to_tool_result_with_suffix(
    server: &str,
    tool_name: &str,
    err: ServiceError,
    stderr_suffix: &str,
) -> ToolResult {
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
                    "MCP server '{server}' disconnected before '{tool_name}' replied{stderr_suffix}"
                ));
            }
            // Cancelled, timed out, or an unreadable reply: the request was sent and nothing
            // says what the server did with it.
            _ => {
                return outcome_unknown(format!("MCP tool '{tool_name}': {err}{stderr_suffix}"));
            }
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
/// `content`, map supported multimodal image/PDF blocks onto `ToolResult::attachments` (respecting
/// [`media::MAX_MEDIA_BYTES`]), mark unsupported non-text blocks, fall back to `structured_content`,
/// carry `is_error`, and apply the same output cap as built-in tools (FR-038/SC-024).
pub fn call_tool_result_to_tool_result(res: CallToolResult, cap: usize) -> ToolResult {
    let is_error = res.is_error.unwrap_or(false);
    let mut parts: Vec<String> = Vec::with_capacity(res.content.len());
    let mut attachments: Vec<Attachment> = Vec::new();
    let mut remaining_media = media::MAX_MEDIA_BYTES;

    for block in &res.content {
        match block {
            ContentBlock::Text(t) => parts.push(t.text.clone()),
            ContentBlock::Image(img) => {
                match media::base64_decode_bounded(&img.data, remaining_media) {
                    Ok(bytes) => {
                        if let Some(kind) = media::detect_magic(&bytes).filter(|k| k.is_image()) {
                            remaining_media = remaining_media.saturating_sub(bytes.len());
                            let name = format!("mcp-image-{}", attachments.len() + 1);
                            parts.push(media::describe_bytes(kind, &name, &bytes));
                            attachments.push(Attachment {
                                kind,
                                data_base64: media::base64_encode(&bytes),
                                byte_len: bytes.len(),
                                name: Some(name),
                            });
                        } else {
                            parts.push(format!(
                                "[non-text content: image ({}, unsupported format)]",
                                img.mime_type
                            ));
                        }
                    }
                    Err(media::Base64Error::TooLarge { .. }) => {
                        parts.push(format!(
                            "[image omitted: exceeds {}-byte media limit]",
                            media::MAX_MEDIA_BYTES
                        ));
                    }
                    Err(media::Base64Error::Invalid) => {
                        parts.push("[image omitted: invalid base64 payload]".to_string());
                    }
                }
            }
            ContentBlock::Audio(audio) => {
                if audio.mime_type.is_empty() {
                    parts.push("[non-text content: audio]".to_string());
                } else {
                    parts.push(format!("[non-text content: audio ({})]", audio.mime_type));
                }
            }
            ContentBlock::Resource(embedded) => match &embedded.resource {
                ResourceContents::TextResourceContents { text, .. } => parts.push(text.clone()),
                ResourceContents::BlobResourceContents {
                    uri,
                    mime_type,
                    blob,
                    ..
                } => match media::base64_decode_bounded(blob, remaining_media) {
                    Ok(bytes) => {
                        if let Some(kind) = media::detect_magic(&bytes) {
                            remaining_media = remaining_media.saturating_sub(bytes.len());
                            parts.push(media::describe_bytes(kind, uri, &bytes));
                            attachments.push(Attachment {
                                kind,
                                data_base64: media::base64_encode(&bytes),
                                byte_len: bytes.len(),
                                name: Some(uri.clone()),
                            });
                        } else {
                            let mime = mime_type.as_deref().unwrap_or("application/octet-stream");
                            parts.push(format!(
                                "[binary resource: {uri} ({mime}, {} bytes)]",
                                bytes.len()
                            ));
                        }
                    }
                    Err(media::Base64Error::TooLarge { .. }) => {
                        parts.push(format!(
                            "[binary resource omitted: {uri} exceeds {}-byte media limit]",
                            media::MAX_MEDIA_BYTES
                        ));
                    }
                    Err(media::Base64Error::Invalid) => {
                        parts.push(format!(
                            "[binary resource omitted: {uri} has invalid base64 payload]"
                        ));
                    }
                },
                _ => parts.push("[non-text content: resource]".to_string()),
            },
            other => parts.push(format!("[non-text content: {}]", content_kind(other))),
        }
    }
    let mut text = parts.join("\n");
    if text.is_empty() {
        if let Some(sc) = &res.structured_content {
            text = sc.to_string();
        }
    }
    // Reuse the built-in truncation path so MCP results cap identically (FR-015/FR-038).
    let mut out = crate::transcript::tool_result_from_output(text, None, is_error, cap);
    out.attachments = attachments;
    out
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
    /// True when the MCP server advertised `read_only_hint == Some(true)` (and not destructive).
    read_only: bool,
    /// True for remote HTTP/SSE MCP transports (which do not share a stdio server `tgid`).
    remote: bool,
    /// Optional bounded stderr tail for stdio MCP servers.
    stderr: Option<StderrTail>,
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
            read_only: false,
            remote: false,
            stderr: None,
        }
    }

    /// Mark whether this proxy's MCP tool is read-only (from [`is_read_only_annotation`]).
    pub fn with_read_only(mut self, read_only: bool) -> Self {
        self.read_only = read_only;
        self
    }

    /// Apply MCP [`ToolAnnotations`] hints (`read_only_hint == Some(true)` and not destructive).
    pub fn with_annotations(mut self, annotations: Option<&ToolAnnotations>) -> Self {
        self.read_only = is_read_only_annotation(annotations);
        self
    }

    /// Mark whether this proxy talks to a remote (non-stdio) MCP transport.
    pub fn with_remote(mut self, remote: bool) -> Self {
        self.remote = remote;
        self
    }

    /// Attach the owning stdio server's bounded stderr tail for disconnect/timeout diagnostics.
    pub fn with_stderr(mut self, stderr: Option<StderrTail>) -> Self {
        self.stderr = stderr;
        self
    }
}

#[async_trait]
impl Tool for McpToolProxy {
    fn name(&self) -> &'static str {
        self.name
    }

    fn effect_class(&self) -> crate::tools::EffectClass {
        if self.read_only {
            crate::tools::EffectClass::PureRead
        } else {
            crate::tools::EffectClass::ExternalEffect
        }
    }

    fn mcp_server(&self) -> Option<&str> {
        Some(&self.server)
    }

    fn is_stdio_mcp(&self) -> bool {
        !self.remote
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
            Ok(Err(e)) => {
                peer_error_to_tool_result_with_stderr(
                    &self.server,
                    self.name,
                    e,
                    self.stderr.as_ref(),
                )
                .await
            }
            Err(_) => {
                let suffix = match &self.stderr {
                    Some(tail) => tail.format_suffix_settled(STDERR_SETTLE_WAIT).await,
                    None => String::new(),
                };
                outcome_unknown(format!(
                    "MCP tool '{}': no reply after {}s{suffix}",
                    self.name,
                    self.timeout.as_secs()
                ))
            }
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
    remote: bool,
    stderr: Option<StderrTail>,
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
            remote: false,
            stderr: None,
        }
    }

    pub fn with_remote(mut self, remote: bool) -> Self {
        self.remote = remote;
        self
    }

    pub fn with_stderr(mut self, stderr: Option<StderrTail>) -> Self {
        self.stderr = stderr;
        self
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

    fn is_stdio_mcp(&self) -> bool {
        !self.remote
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
            Ok(Err(e)) => {
                peer_error_to_tool_result_with_stderr(
                    &self.server,
                    self.name,
                    e,
                    self.stderr.as_ref(),
                )
                .await
            }
            Err(_) => {
                let suffix = match &self.stderr {
                    Some(tail) => tail.format_suffix_settled(STDERR_SETTLE_WAIT).await,
                    None => String::new(),
                };
                outcome_unknown(format!(
                    "MCP tool '{}': timed out after {}s{suffix}",
                    self.name,
                    self.timeout.as_secs()
                ))
            }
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
    remote: bool,
    stderr: Option<StderrTail>,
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
            remote: false,
            stderr: None,
        }
    }

    pub fn with_remote(mut self, remote: bool) -> Self {
        self.remote = remote;
        self
    }

    pub fn with_stderr(mut self, stderr: Option<StderrTail>) -> Self {
        self.stderr = stderr;
        self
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

    fn is_stdio_mcp(&self) -> bool {
        !self.remote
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
            Ok(Err(e)) => {
                peer_error_to_tool_result_with_stderr(
                    &self.server,
                    self.name,
                    e,
                    self.stderr.as_ref(),
                )
                .await
            }
            Err(_) => {
                let suffix = match &self.stderr {
                    Some(tail) => tail.format_suffix_settled(STDERR_SETTLE_WAIT).await,
                    None => String::new(),
                };
                outcome_unknown(format!(
                    "MCP tool '{}': timed out after {}s{suffix}",
                    self.name,
                    self.timeout.as_secs()
                ))
            }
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

    #[test]
    fn maps_image_audio_and_embedded_pdf_blocks_within_media_budget() {
        // Minimal valid PNG header (24 bytes with 2x3 IHDR).
        let mut png = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
        png.extend_from_slice(&13u32.to_be_bytes());
        png.extend_from_slice(b"IHDR");
        png.extend_from_slice(&2u32.to_be_bytes());
        png.extend_from_slice(&3u32.to_be_bytes());
        let png_b64 = media::base64_encode(&png);

        let pdf = b"%PDF-1.7\n1 0 obj\n<< /Type /Page >>\nendobj\n";
        let pdf_b64 = media::base64_encode(pdf);

        let res = CallToolResult::success(vec![
            ContentBlock::text("screenshot attached"),
            ContentBlock::image(png_b64.clone(), "image/png"),
            ContentBlock::audio("AAAA", "audio/wav"),
            ContentBlock::resource(ResourceContents::BlobResourceContents {
                uri: "doc://report.pdf".into(),
                mime_type: Some("application/pdf".into()),
                blob: pdf_b64.clone(),
                meta: None,
            }),
        ]);
        let tr = call_tool_result_to_tool_result(res, 4096);
        assert!(!tr.is_error);
        assert_eq!(tr.attachments.len(), 2);
        assert_eq!(tr.attachments[0].kind, crate::provider::MediaKind::ImagePng);
        assert_eq!(tr.attachments[0].byte_len, png.len());
        assert_eq!(tr.attachments[0].data_base64, png_b64);
        assert_eq!(tr.attachments[1].kind, crate::provider::MediaKind::Pdf);
        assert_eq!(tr.attachments[1].name.as_deref(), Some("doc://report.pdf"));
        assert!(tr.content.contains("screenshot attached"), "{}", tr.content);
        assert!(tr.content.contains("2x3"), "{}", tr.content);
        assert!(
            tr.content.contains("[non-text content: audio (audio/wav)]"),
            "{}",
            tr.content
        );

        // Oversized image exceeding MAX_MEDIA_BYTES is omitted instead of attached.
        let huge = vec![0u8; media::MAX_MEDIA_BYTES + 16];
        let huge_res = CallToolResult::success(vec![ContentBlock::image(
            media::base64_encode(&huge),
            "image/png",
        )]);
        let huge_tr = call_tool_result_to_tool_result(huge_res, 4096);
        assert!(huge_tr.attachments.is_empty());
        assert!(
            huge_tr.content.contains("exceeds"),
            "expected budget omission note: {}",
            huge_tr.content
        );
    }

    #[test]
    fn read_only_annotations_respect_destructive_guard() {
        let ro = ToolAnnotations::new().read_only(true);
        assert!(is_read_only_annotation(Some(&ro)));

        let ro_destructive = ToolAnnotations::new().read_only(true).destructive(true);
        assert!(!is_read_only_annotation(Some(&ro_destructive)));

        let rw = ToolAnnotations::new().read_only(false);
        assert!(!is_read_only_annotation(Some(&rw)));
        assert!(!is_read_only_annotation(None));
    }

    #[tokio::test]
    async fn remote_read_only_mcp_can_parallelize_and_resource_timeouts_are_outcome_unknown() {
        use rmcp::ServiceExt;
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

        let (client, server) = tokio::io::duplex(4096);
        tokio::spawn(async move {
            let (r, mut w) = tokio::io::split(server);
            let mut lines = BufReader::new(r).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                let v: serde_json::Value = serde_json::from_str(&line).unwrap();
                let Some(id) = v.get("id") else { continue };
                if v["method"] == "initialize" {
                    let resp = serde_json::json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "protocolVersion": "2025-06-18",
                            "capabilities": { "tools": {}, "resources": {} },
                            "serverInfo": { "name": "stall-srv", "version": "1.0" }
                        }
                    });
                    let _ = w.write_all(format!("{resp}\n").as_bytes()).await;
                    let _ = w.flush().await;
                }
                // Deliberately ignore resources/list and resources/read so they time out.
            }
        });

        let svc = ().serve(client).await.unwrap();
        let peer = svc.peer().clone();

        let schema = |n: &str| ToolSchema {
            name: n.into(),
            description: String::new(),
            parameters: json!({"type": "object"}),
        };
        let mut reg = crate::tools::ToolRegistry::new();
        reg.insert(Box::new(
            McpToolProxy::new(
                "rem",
                "get".into(),
                schema("mcp__rem__get"),
                peer.clone(),
                Duration::from_secs(1),
            )
            .with_annotations(Some(&ToolAnnotations::new().read_only(true)))
            .with_remote(true),
        ));
        reg.insert(Box::new(
            McpToolProxy::new(
                "rem",
                "mutate".into(),
                schema("mcp__rem__mutate"),
                peer.clone(),
                Duration::from_secs(1),
            )
            .with_remote(true),
        ));
        reg.insert(Box::new(
            McpToolProxy::new(
                "loc",
                "get".into(),
                schema("mcp__loc__get"),
                peer.clone(),
                Duration::from_secs(1),
            )
            .with_annotations(Some(&ToolAnnotations::new().read_only(true)))
            .with_remote(false),
        ));
        reg.insert(Box::new(
            McpListResourcesProxy::new("rem", peer.clone(), Duration::from_millis(50))
                .with_remote(true),
        ));
        reg.insert(Box::new(
            McpReadResourceProxy::new("rem", peer.clone(), Duration::from_millis(50))
                .with_remote(true),
        ));
        reg.insert(Box::new(
            McpListResourcesProxy::new("loc", peer.clone(), Duration::from_millis(50))
                .with_remote(false),
        ));

        let tc = |name: &str| crate::provider::ToolCall {
            id: "c".into(),
            name: name.into(),
            arguments: json!({}),
            signature: None,
        };
        assert!(crate::call::can_parallelize(&reg, &tc("mcp__rem__get")));
        assert!(crate::call::can_parallelize(
            &reg,
            &tc("mcp__rem__list_resources")
        ));
        assert!(crate::call::can_parallelize(
            &reg,
            &tc("mcp__rem__read_resource")
        ));
        assert!(!crate::call::can_parallelize(&reg, &tc("mcp__rem__mutate")));
        assert!(!crate::call::can_parallelize(&reg, &tc("mcp__loc__get")));
        assert!(!crate::call::can_parallelize(
            &reg,
            &tc("mcp__loc__list_resources")
        ));

        let sb = Sandbox::host(vec![]);
        let list_res = reg.execute(&tc("mcp__rem__list_resources"), &sb).await;
        assert!(list_res.is_error);
        assert_eq!(
            kind(&list_res),
            Some(crate::tools::ToolFailureKind::OutcomeUnknown),
            "{}",
            list_res.content
        );

        let read_res = reg
            .execute(
                &crate::provider::ToolCall {
                    id: "c2".into(),
                    name: "mcp__rem__read_resource".into(),
                    arguments: json!({"uri": "memo://x"}),
                    signature: None,
                },
                &sb,
            )
            .await;
        assert!(read_res.is_error);
        assert_eq!(
            kind(&read_res),
            Some(crate::tools::ToolFailureKind::OutcomeUnknown),
            "{}",
            read_res.content
        );

        let _ = svc.cancel().await;
    }
}
