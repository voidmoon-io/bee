//! MCP server configuration (004-mcp-client, `[[mcp.servers]]`). Pure declarative data
//! (Constitution IV) — **no `rmcp` dependency**, so it compiles in every build and lets the
//! fail-closed guard detect an `[mcp]` section even when the crate was built without `--features
//! mcp` (research R11). The runtime that consumes it (`bridge`, `transport`, `proxy`) is gated.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// How the harness talks to an MCP server.
///
/// `Sse` is a **deprecated alias** kept for config compatibility: rmcp 2.x removed the SSE client,
/// so it routes to the Streamable-HTTP client with a warning (research R2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum McpTransport {
    /// Child process over stdin/stdout — spawned as a sandboxed bee child (kernel-enforced).
    Stdio,
    /// Deprecated alias for `StreamableHttp` (rmcp 2.x has no SSE client).
    Sse,
    /// Remote HTTP, domain-gated at connection time.
    StreamableHttp,
}

impl McpTransport {
    /// True for transports that reach a remote host (and are therefore domain-gated).
    pub fn is_remote(self) -> bool {
        matches!(self, McpTransport::Sse | McpTransport::StreamableHttp)
    }
}

/// How bee authenticates to a remote MCP server, beyond the static `token_env` bearer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum McpAuth {
    /// OAuth 2.1 (authorization code + PKCE). The operator signs in with `bee mcp login <name>`;
    /// a session only ever loads, refreshes, and uses the stored credentials (MOON-333).
    Oauth,
}

/// Optional `oauth` table of a server with `auth = "oauth"`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpOAuthConfig {
    /// A pre-registered client id. When absent, `bee mcp login` registers one dynamically.
    #[serde(default)]
    pub client_id: Option<String>,
    /// Scopes to request. When absent, the scopes the server advertises are requested.
    #[serde(default)]
    pub scopes: Option<Vec<String>>,
}

/// One `[[mcp.servers]]` entry.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpServerConfig {
    /// Routing key; becomes the `mcp__{name}__…` tool prefix. `^[a-z0-9_-]+$`, no `__`.
    pub name: String,
    pub transport: McpTransport,

    // --- stdio ---
    /// Program to spawn (required for stdio).
    #[serde(default)]
    pub command: Option<String>,
    #[serde(default)]
    pub args: Vec<String>,
    /// Env vars added atop the stripped environment (never silently re-adds a secret).
    #[serde(default)]
    pub env: BTreeMap<String, String>,

    // --- remote ---
    /// Endpoint URL (required for remote); its host is checked against the domain allowlist.
    #[serde(default)]
    pub url: Option<String>,
    /// **Name** of the env var holding the Bearer token (never the token itself; FR-041).
    #[serde(default)]
    pub token_env: Option<String>,
    /// `auth = "oauth"` opts a remote server into OAuth 2.1. Mutually exclusive with `token_env`.
    #[serde(default)]
    pub auth: Option<McpAuth>,
    /// Settings for `auth = "oauth"`; only valid together with it.
    #[serde(default)]
    pub oauth: Option<McpOAuthConfig>,

    // --- tool filtering (convenience, not a security boundary) ---
    /// If set, only these bare tool names are exposed.
    #[serde(default)]
    pub allowed_tools: Option<Vec<String>>,
    /// Bare tool names never exposed; overrides `allowed_tools` on conflict.
    #[serde(default)]
    pub denied_tools: Option<Vec<String>>,
    /// When true, this server's tools are omitted from the top-level LLM tool catalog and exposed
    /// only through PsychoScript `codemode` (discoverable via `mcp_list_tools` / `mcp_describe_tool`),
    /// avoiding prompt token bloat for large MCP servers (MOON-345).
    #[serde(default)]
    pub codemode: bool,
    /// Optional per-server tool-call timeout override (seconds). Falls back to
    /// `[mcp] tool_timeout_secs` when omitted. Useful for slower analysis servers such as
    /// `zword-mcp` without loosening the global timeout for other servers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_timeout_secs: Option<u64>,
}

impl McpServerConfig {
    /// Whether a bare tool name survives this server's `allowed_tools`/`denied_tools` filter (FR-039).
    /// `denied_tools` wins over `allowed_tools`.
    pub fn tool_allowed(&self, tool: &str) -> bool {
        if let Some(allow) = &self.allowed_tools {
            if !allow.iter().any(|t| t == tool) {
                return false;
            }
        }
        if let Some(deny) = &self.denied_tools {
            if deny.iter().any(|t| t == tool) {
                return false;
            }
        }
        true
    }

    /// Whether this server signs in with OAuth (`auth = "oauth"`).
    pub fn uses_oauth(&self) -> bool {
        self.auth == Some(McpAuth::Oauth)
    }

    /// Effective per-tool-call timeout for this server: its own `tool_timeout_secs` if configured,
    /// otherwise the policy-wide `tool_timeout_secs`.
    pub fn effective_tool_timeout(&self, policy: &super::policy::McpPolicy) -> std::time::Duration {
        self.tool_timeout_secs
            .map(std::time::Duration::from_secs)
            .unwrap_or_else(|| policy.tool_timeout())
    }

    /// Semantic validation for one server entry. Returns a human-readable error string on failure
    /// (the caller wraps it in `ConfigError::Invalid`).
    pub fn validate(&self) -> Result<(), String> {
        // Name: non-empty, [a-z0-9_-], and no `__` so `mcp__{name}__{tool}` splits unambiguously.
        if self.name.is_empty() {
            return Err("mcp server name is required".into());
        }
        if self.name.contains("__") {
            return Err(format!(
                "mcp server name '{}' must not contain '__'",
                self.name
            ));
        }
        if !self
            .name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-')
        {
            return Err(format!(
                "mcp server name '{}' must match [a-z0-9_-]",
                self.name
            ));
        }
        match self.transport {
            McpTransport::Stdio => {
                if self.command.as_deref().unwrap_or("").trim().is_empty() {
                    return Err(format!(
                        "mcp server '{}': stdio transport requires `command`",
                        self.name
                    ));
                }
            }
            McpTransport::Sse | McpTransport::StreamableHttp => {
                if self.url.as_deref().unwrap_or("").trim().is_empty() {
                    return Err(format!(
                        "mcp server '{}': remote transport requires `url`",
                        self.name
                    ));
                }
            }
        }
        if let Some(secs) = self.tool_timeout_secs {
            if secs < 1 {
                return Err(format!(
                    "mcp server '{}': `tool_timeout_secs` must be >= 1",
                    self.name
                ));
            }
        }
        self.validate_auth()
    }

    fn validate_auth(&self) -> Result<(), String> {
        let name = &self.name;
        if !self.uses_oauth() {
            if self.oauth.is_some() {
                return Err(format!(
                    "mcp server '{name}': an `oauth` table requires `auth = \"oauth\"`"
                ));
            }
            return Ok(());
        }
        if !self.transport.is_remote() {
            return Err(format!(
                "mcp server '{name}': `auth = \"oauth\"` is only for remote servers, not stdio"
            ));
        }
        if self.token_env.is_some() {
            return Err(format!(
                "mcp server '{name}': `auth = \"oauth\"` and `token_env` are mutually exclusive \
                 — use one way of authenticating"
            ));
        }
        if let Some(oauth) = &self.oauth {
            if oauth
                .client_id
                .as_deref()
                .is_some_and(|id| id.trim().is_empty())
            {
                return Err(format!(
                    "mcp server '{name}': `oauth.client_id` must not be empty"
                ));
            }
            if let Some(scopes) = &oauth.scopes {
                if scopes
                    .iter()
                    .any(|s| s.is_empty() || s.chars().any(|c| c.is_whitespace()))
                {
                    return Err(format!(
                        "mcp server '{name}': each `oauth.scopes` entry must be one non-empty scope"
                    ));
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tool_filter_denied_overrides_allowed() {
        let mut c = McpServerConfig {
            name: "fs".into(),
            transport: McpTransport::Stdio,
            command: Some("srv".into()),
            args: vec![],
            env: BTreeMap::new(),
            url: None,
            token_env: None,
            auth: None,
            oauth: None,
            allowed_tools: Some(vec!["read".into(), "write".into()]),
            denied_tools: Some(vec!["write".into()]),
            codemode: false,
            tool_timeout_secs: None,
        };
        assert!(c.tool_allowed("read"));
        assert!(!c.tool_allowed("write")); // denied wins
        assert!(!c.tool_allowed("exec")); // not in allowlist
        c.allowed_tools = None;
        assert!(c.tool_allowed("exec")); // no allowlist → allow all but denied
        assert!(!c.tool_allowed("write"));
    }

    #[test]
    fn stdio_requires_command_remote_requires_url() {
        let stdio_bad = McpServerConfig {
            name: "fs".into(),
            transport: McpTransport::Stdio,
            command: None,
            args: vec![],
            env: BTreeMap::new(),
            url: None,
            token_env: None,
            auth: None,
            oauth: None,
            allowed_tools: None,
            denied_tools: None,
            codemode: false,
            tool_timeout_secs: None,
        };
        assert!(stdio_bad.validate().is_err());

        let remote_bad = McpServerConfig {
            transport: McpTransport::StreamableHttp,
            url: None,
            ..stdio_bad.clone()
        };
        assert!(remote_bad.validate().is_err());
    }

    #[test]
    fn rejects_name_with_double_underscore() {
        let c = McpServerConfig {
            name: "a__b".into(),
            transport: McpTransport::Stdio,
            command: Some("srv".into()),
            args: vec![],
            env: BTreeMap::new(),
            url: None,
            token_env: None,
            auth: None,
            oauth: None,
            allowed_tools: None,
            denied_tools: None,
            codemode: false,
            tool_timeout_secs: None,
        };
        assert!(c.validate().is_err());
    }

    fn parse_server(toml_text: &str) -> McpServerConfig {
        toml::from_str(toml_text).expect("server entry parses")
    }

    #[test]
    fn oauth_server_parses_and_validates() {
        let c = parse_server(
            r#"
            name = "linear"
            transport = "streamable_http"
            url = "https://mcp.linear.app/mcp"
            auth = "oauth"
            [oauth]
            client_id = "pre-registered"
            scopes = ["read", "write"]
            "#,
        );
        assert!(c.uses_oauth());
        let oauth = c.oauth.as_ref().unwrap();
        assert_eq!(oauth.client_id.as_deref(), Some("pre-registered"));
        assert_eq!(oauth.scopes.as_deref().unwrap(), ["read", "write"]);
        c.validate().unwrap();

        let bare = parse_server(
            r#"
            name = "linear"
            transport = "streamable_http"
            url = "https://mcp.linear.app/mcp"
            auth = "oauth"
            "#,
        );
        bare.validate().unwrap();
        assert!(bare.oauth.is_none());
    }

    #[test]
    fn oauth_and_token_env_are_mutually_exclusive() {
        let c = parse_server(
            r#"
            name = "linear"
            transport = "streamable_http"
            url = "https://mcp.linear.app/mcp"
            auth = "oauth"
            token_env = "LINEAR_TOKEN"
            "#,
        );
        let err = c.validate().unwrap_err();
        assert!(err.contains("mutually exclusive"), "{err}");
    }

    #[test]
    fn oauth_rejects_stdio_stray_table_and_bad_values() {
        let stdio = parse_server(
            r#"
            name = "fs"
            transport = "stdio"
            command = "srv"
            auth = "oauth"
            "#,
        );
        assert!(stdio.validate().unwrap_err().contains("only for remote"));

        let stray = parse_server(
            r#"
            name = "x"
            transport = "streamable_http"
            url = "https://x.test/mcp"
            [oauth]
            client_id = "abc"
            "#,
        );
        assert!(stray.validate().unwrap_err().contains("requires `auth"));

        let empty_id = parse_server(
            r#"
            name = "x"
            transport = "streamable_http"
            url = "https://x.test/mcp"
            auth = "oauth"
            [oauth]
            client_id = " "
            "#,
        );
        assert!(empty_id.validate().is_err());

        let bad_scope = parse_server(
            r#"
            name = "x"
            transport = "streamable_http"
            url = "https://x.test/mcp"
            auth = "oauth"
            [oauth]
            scopes = ["read write"]
            "#,
        );
        assert!(bad_scope.validate().is_err());

        assert!(toml::from_str::<McpServerConfig>(
            r#"
            name = "x"
            transport = "streamable_http"
            url = "https://x.test/mcp"
            auth = "basic"
            "#
        )
        .is_err());
        assert!(toml::from_str::<McpServerConfig>(
            r#"
            name = "x"
            transport = "streamable_http"
            url = "https://x.test/mcp"
            auth = "oauth"
            [oauth]
            client_secret = "nope"
            "#
        )
        .is_err());
    }

    #[test]
    fn codemode_flag_defaults_false_and_parses_true() {
        let default_srv = parse_server(
            r#"
            name = "linear"
            transport = "streamable_http"
            url = "https://mcp.linear.app/mcp"
            "#,
        );
        assert!(!default_srv.codemode);
        default_srv.validate().unwrap();

        let cm_srv = parse_server(
            r#"
            name = "linear"
            transport = "streamable_http"
            url = "https://mcp.linear.app/mcp"
            codemode = true
            "#,
        );
        assert!(cm_srv.codemode);
        cm_srv.validate().unwrap();
    }

    #[test]
    fn per_server_tool_timeout_parses_validates_and_falls_back() {
        let policy = super::super::policy::McpPolicy::default();
        let default_srv = parse_server(
            r#"
            name = "zword"
            transport = "stdio"
            command = "/usr/local/bin/zword-mcp"
            "#,
        );
        assert_eq!(default_srv.tool_timeout_secs, None);
        assert_eq!(
            default_srv.effective_tool_timeout(&policy),
            std::time::Duration::from_secs(30)
        );
        default_srv.validate().unwrap();

        let slow_srv = parse_server(
            r#"
            name = "zword"
            transport = "stdio"
            command = "/usr/local/bin/zword-mcp"
            tool_timeout_secs = 120
            "#,
        );
        assert_eq!(slow_srv.tool_timeout_secs, Some(120));
        assert_eq!(
            slow_srv.effective_tool_timeout(&policy),
            std::time::Duration::from_secs(120)
        );
        slow_srv.validate().unwrap();

        let zero_srv = parse_server(
            r#"
            name = "zword"
            transport = "stdio"
            command = "/usr/local/bin/zword-mcp"
            tool_timeout_secs = 0
            "#,
        );
        let err = zero_srv.validate().unwrap_err();
        assert!(err.contains("tool_timeout_secs"), "{err}");
    }
}
