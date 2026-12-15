//! Forge tools (`.scratch/forge-tools/PRD.md`): native GitHub and Linear API access.
//!
//! The model-facing tools (`gh_read`, `gh_list`, `gh_search`, …) live in [`crate::tools::forge`].
//! They build [`ApiRequest`]s here and exec `bee forge-worker` through the sandbox with a
//! [`WorkerRequest`] on stdin — the same seam as `file-worker` and `fetch-worker` — so every socket
//! the worker opens is mediated by the tool scope.
//!
//! **The credential.** The token travels on the worker's stdin only: never argv, never the
//! environment, never a result. A `bash` child cannot read it, and it never reaches the transcript
//! or a receipt. The worker attaches it only to requests for the fixed API host of its
//! [`Service`]: a request names a *path*, never a host, so no argument can send the token
//! elsewhere. Redirects are followed only on that same host.
//!
//! **No proxy.** The client ignores `HTTP(S)_PROXY`. An interception session (019) points those at
//! comb, which may record headers; the token must not pass through it.

pub mod cache;
pub mod creds;
pub mod github;
pub mod linear;
pub mod push;

use std::io::{Read, Write};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Largest request accepted on stdin (paths, queries, and GraphQL bodies are small).
const MAX_REQUEST_BYTES: u64 = 1024 * 1024;
/// Most API calls one worker run executes.
pub const MAX_CALLS_PER_RUN: usize = 16;
/// Largest response body kept per call. A bigger body is cut and marked `truncated`.
pub const MAX_BODY_BYTES: usize = 4 * 1024 * 1024;
/// Default and maximum overall timeout of one worker run.
const DEFAULT_TIMEOUT_SECS: u64 = 30;
const MAX_TIMEOUT_SECS: u64 = 120;
/// Same-host redirect hops followed (renamed repositories answer 301).
const MAX_REDIRECTS: usize = 3;

/// The remote service a request is for. Fixes the host the token may be sent to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Service {
    Github,
    Linear,
}

impl Service {
    pub const fn host(self) -> &'static str {
        match self {
            Service::Github => "api.github.com",
            Service::Linear => "api.linear.app",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Method {
    Get,
    Post,
    Patch,
    Put,
    Delete,
}

/// How the secret goes into the `Authorization` header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum AuthScheme {
    /// `Authorization: Bearer <secret>` (GitHub tokens, OAuth access tokens).
    #[default]
    Bearer,
    /// `Authorization: <secret>` (Linear personal API keys).
    Raw,
}

/// A secret and how to present it. `Debug` never prints the secret.
#[derive(Clone, Serialize, Deserialize)]
pub struct Credential {
    pub secret: String,
    #[serde(default)]
    pub scheme: AuthScheme,
}

impl std::fmt::Debug for Credential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Credential")
            .field("secret", &"[REDACTED]")
            .field("scheme", &self.scheme)
            .finish()
    }
}

/// One API call. Built by the harness, never by the model directly.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ApiRequest {
    pub service: Service,
    pub method: Method,
    /// Absolute path on the service host, e.g. `/repos/o/r/issues/1`. No query, no fragment.
    pub path: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub query: Vec<(String, String)>,
    /// `Accept` header; defaults to `application/vnd.github+json` / `application/json`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accept: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body: Option<Value>,
    /// A cached ETag: a `304` answer costs nothing against GitHub's rate limit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub if_none_match: Option<String>,
}

impl ApiRequest {
    pub fn get(service: Service, path: impl Into<String>) -> Self {
        Self {
            service,
            method: Method::Get,
            path: path.into(),
            query: Vec::new(),
            accept: None,
            body: None,
            if_none_match: None,
        }
    }

    pub fn query(mut self, key: &str, value: impl Into<String>) -> Self {
        self.query.push((key.to_string(), value.into()));
        self
    }

    pub fn accept(mut self, accept: &str) -> Self {
        self.accept = Some(accept.to_string());
        self
    }

    pub fn patch_json(service: Service, path: impl Into<String>, body: Value) -> Self {
        Self {
            method: Method::Patch,
            body: Some(body),
            ..Self::get(service, path)
        }
    }

    pub fn post_json(service: Service, path: impl Into<String>, body: Value) -> Self {
        Self {
            method: Method::Post,
            body: Some(body),
            ..Self::get(service, path)
        }
    }
}

/// What stdin carries: the calls and the credential for each service they use.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkerRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub github: Option<Credential>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub linear: Option<Credential>,
    pub calls: Vec<ApiRequest>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_secs: Option<u64>,
}

/// A response body: parsed JSON when the server sent JSON, otherwise text (diffs, raw files).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum ApiBody {
    Empty,
    Json(Value),
    Text(String),
}

/// One call's outcome. `error` is set when no HTTP status was obtained at all.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ApiResponse {
    pub status: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub etag: Option<String>,
    /// The raw `Link` header (GitHub pagination).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ratelimit_remaining: Option<u64>,
    /// Unix seconds when the rate limit resets.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ratelimit_reset: Option<u64>,
    /// `Retry-After` seconds, on a secondary rate limit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry_after: Option<u64>,
    /// GitHub's `X-OAuth-Scopes`, so `doctor` can show what the token holds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scopes: Option<String>,
    pub body: ApiBody,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub truncated: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl ApiResponse {
    fn transport_error(msg: impl Into<String>) -> Self {
        Self {
            status: 0,
            etag: None,
            link: None,
            ratelimit_remaining: None,
            ratelimit_reset: None,
            retry_after: None,
            scopes: None,
            body: ApiBody::Empty,
            truncated: false,
            error: Some(msg.into()),
        }
    }

    pub fn is_success(&self) -> bool {
        (200..300).contains(&self.status)
    }

    pub fn json(&self) -> Option<&Value> {
        match &self.body {
            ApiBody::Json(v) => Some(v),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkerResponse {
    pub responses: Vec<ApiResponse>,
}

/// Why a path is refused before anything is sent.
pub fn validate_path(path: &str) -> Result<(), String> {
    if !path.starts_with('/') || path.starts_with("//") {
        return Err(format!("path must be absolute on the API host: {path:?}"));
    }
    if path.len() > 2048 {
        return Err("path too long".into());
    }
    if path
        .chars()
        .any(|c| c.is_control() || c.is_whitespace() || matches!(c, '?' | '#' | '\\' | '@'))
    {
        return Err(format!("path holds a forbidden character: {path:?}"));
    }
    if path.split('/').any(|seg| seg == ".." || seg == ".") {
        return Err(format!("path holds a dot segment: {path:?}"));
    }
    Ok(())
}

/// Serve one [`WorkerRequest`] from `stdin`, writing a [`WorkerResponse`] to `stdout`.
/// Exit 0 when every call got an answer (any HTTP status), 1 for a refused request, 2 otherwise.
pub fn run_worker(stdin: &mut impl Read, stdout: &mut impl Write, stderr: &mut impl Write) -> u8 {
    let _ = crate::set_non_dumpable();
    let mut buf = Vec::new();
    if let Err(e) = stdin.take(MAX_REQUEST_BYTES + 1).read_to_end(&mut buf) {
        let _ = writeln!(stderr, "forge-worker: reading request: {e}");
        return 2;
    }
    if buf.len() as u64 > MAX_REQUEST_BYTES {
        let _ = writeln!(stderr, "forge-worker: request too large");
        return 1;
    }
    let req: WorkerRequest = match serde_json::from_slice(&buf) {
        Ok(r) => r,
        Err(e) => {
            // serde's message can quote input; the input holds the token. Report the position only.
            let _ = writeln!(
                stderr,
                "forge-worker: invalid request JSON at line {} column {}",
                e.line(),
                e.column()
            );
            return 1;
        }
    };
    if req.calls.is_empty() || req.calls.len() > MAX_CALLS_PER_RUN {
        let _ = writeln!(
            stderr,
            "forge-worker: between 1 and {MAX_CALLS_PER_RUN} calls per run"
        );
        return 1;
    }
    for call in &req.calls {
        if let Err(e) = validate_path(&call.path) {
            let _ = writeln!(stderr, "forge-worker: {e}");
            return 1;
        }
    }
    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            let _ = writeln!(stderr, "forge-worker: runtime init failed: {e}");
            return 2;
        }
    };
    let responses = match rt.block_on(execute(req)) {
        Ok(r) => r,
        Err(e) => {
            let _ = writeln!(stderr, "forge-worker: {e}");
            return 2;
        }
    };
    match serde_json::to_string(&WorkerResponse { responses }) {
        Ok(json) => {
            if writeln!(stdout, "{json}")
                .and_then(|()| stdout.flush())
                .is_err()
            {
                return 2;
            }
            0
        }
        Err(e) => {
            let _ = writeln!(stderr, "forge-worker: encoding response: {e}");
            2
        }
    }
}

fn build_client(timeout: Duration) -> Result<reqwest::Client, String> {
    reqwest::Client::builder()
        .no_proxy()
        .timeout(timeout)
        .connect_timeout(Duration::from_secs(10))
        .user_agent(concat!("bee/", env!("CARGO_PKG_VERSION")))
        .https_only(true)
        .redirect(reqwest::redirect::Policy::custom(|attempt| {
            let url = attempt.url();
            let same_host = url.scheme() == "https"
                && url.port_or_known_default() == Some(443)
                && url
                    .host_str()
                    .is_some_and(|h| h == Service::Github.host() || h == Service::Linear.host());
            let first_host = attempt.previous().first().and_then(|u| u.host_str());
            if attempt.previous().len() > MAX_REDIRECTS
                || !same_host
                || first_host != url.host_str()
            {
                attempt.stop()
            } else {
                attempt.follow()
            }
        }))
        .build()
        .map_err(|e| format!("building HTTP client: {e}"))
}

async fn execute(req: WorkerRequest) -> Result<Vec<ApiResponse>, String> {
    let timeout = Duration::from_secs(
        req.timeout_secs
            .unwrap_or(DEFAULT_TIMEOUT_SECS)
            .clamp(1, MAX_TIMEOUT_SECS),
    );
    let client = build_client(timeout)?;
    let mut set = tokio::task::JoinSet::new();
    for (idx, call) in req.calls.into_iter().enumerate() {
        let cred = match call.service {
            Service::Github => req.github.clone(),
            Service::Linear => req.linear.clone(),
        };
        let client = client.clone();
        set.spawn(async move { (idx, one_call(&client, call, cred).await) });
    }
    let mut out: Vec<Option<ApiResponse>> = Vec::new();
    while let Some(joined) = set.join_next().await {
        let (idx, resp) = joined.map_err(|e| format!("call task failed: {e}"))?;
        if out.len() <= idx {
            out.resize(idx + 1, None);
        }
        out[idx] = Some(resp);
    }
    Ok(out
        .into_iter()
        .map(|r| r.unwrap_or_else(|| ApiResponse::transport_error("call did not run")))
        .collect())
}

fn header_str(headers: &reqwest::header::HeaderMap, name: &str) -> Option<String> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string)
}

fn header_u64(headers: &reqwest::header::HeaderMap, name: &str) -> Option<u64> {
    header_str(headers, name).and_then(|v| v.trim().parse().ok())
}

async fn one_call(
    client: &reqwest::Client,
    call: ApiRequest,
    cred: Option<Credential>,
) -> ApiResponse {
    let base = format!("https://{}{}", call.service.host(), call.path);
    let parsed = if call.query.is_empty() {
        reqwest::Url::parse(&base)
    } else {
        reqwest::Url::parse_with_params(&base, &call.query)
    };
    let url = match parsed {
        Ok(u) if u.host_str() == Some(call.service.host()) => u,
        Ok(_) => return ApiResponse::transport_error("refused: URL left the service host"),
        Err(e) => return ApiResponse::transport_error(format!("invalid URL: {e}")),
    };
    let method = match call.method {
        Method::Get => reqwest::Method::GET,
        Method::Post => reqwest::Method::POST,
        Method::Patch => reqwest::Method::PATCH,
        Method::Put => reqwest::Method::PUT,
        Method::Delete => reqwest::Method::DELETE,
    };
    let default_accept = match call.service {
        Service::Github => "application/vnd.github+json",
        Service::Linear => "application/json",
    };
    let mut rb = client
        .request(method, url)
        .header("Accept", call.accept.as_deref().unwrap_or(default_accept));
    if call.service == Service::Github {
        rb = rb.header("X-GitHub-Api-Version", "2022-11-28");
    }
    if let Some(cred) = &cred {
        let value = match cred.scheme {
            AuthScheme::Bearer => format!("Bearer {}", cred.secret),
            AuthScheme::Raw => cred.secret.clone(),
        };
        rb = rb.header("Authorization", value);
    }
    if let Some(tag) = &call.if_none_match {
        rb = rb.header("If-None-Match", tag);
    }
    if let Some(body) = &call.body {
        rb = rb.json(body);
    }
    let resp = match rb.send().await {
        Ok(r) => r,
        // reqwest errors carry the URL (no secret: the token is a header) — keep the text short.
        Err(e) => {
            return ApiResponse::transport_error(format!(
                "request failed: {}",
                with_causes(&e.without_url())
            ))
        }
    };
    let status = resp.status().as_u16();
    let headers = resp.headers().clone();
    let is_json = header_str(&headers, "content-type").is_some_and(|ct| content_type_is_json(&ct));
    let (bytes, truncated) = match read_capped(resp, MAX_BODY_BYTES).await {
        Ok(v) => v,
        Err(e) => return ApiResponse::transport_error(format!("reading body: {e}")),
    };
    let body = if bytes.is_empty() {
        ApiBody::Empty
    } else if is_json && !truncated {
        match serde_json::from_slice(&bytes) {
            Ok(v) => ApiBody::Json(v),
            Err(_) => ApiBody::Text(String::from_utf8_lossy(&bytes).into_owned()),
        }
    } else {
        ApiBody::Text(String::from_utf8_lossy(&bytes).into_owned())
    };
    ApiResponse {
        status,
        etag: header_str(&headers, "etag"),
        link: header_str(&headers, "link"),
        ratelimit_remaining: header_u64(&headers, "x-ratelimit-remaining"),
        ratelimit_reset: header_u64(&headers, "x-ratelimit-reset"),
        retry_after: header_u64(&headers, "retry-after"),
        scopes: header_str(&headers, "x-oauth-scopes"),
        body,
        truncated,
        error: None,
    }
}

/// Whether an HTTP `Content-Type` header describes a structured JSON API envelope rather than a
/// raw file payload.
///
/// GitHub's raw file media types (`application/vnd.github.raw+json`,
/// `application/vnd.github.v3.raw+json`, etc.) return raw file bytes whose contents may happen to
/// be valid JSON (e.g. `package.json` or array fixture files) and must remain `ApiBody::Text` so
/// `gh_read` never misclassifies them as directory listings or metadata envelopes.
fn content_type_is_json(content_type: &str) -> bool {
    let media = content_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if media.starts_with("application/vnd.github") && media.contains(".raw") {
        return false;
    }
    media == "application/json" || media.ends_with("+json")
}

async fn read_capped(mut resp: reqwest::Response, cap: usize) -> Result<(Vec<u8>, bool), String> {
    let mut out = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| e.without_url().to_string())?
    {
        let room = cap.saturating_sub(out.len());
        if chunk.len() > room {
            out.extend_from_slice(&chunk[..room]);
            return Ok((out, true));
        }
        out.extend_from_slice(&chunk);
    }
    Ok((out, false))
}

/// `e` and what caused it: reqwest's own text says only that sending failed, not whether the name did
/// not resolve, the connection was refused or the certificate was bad.
pub(crate) fn with_causes(e: &reqwest::Error) -> String {
    let mut text = e.to_string();
    let mut cause = std::error::Error::source(e);
    while let Some(c) = cause {
        let line = c.to_string();
        if !text.contains(&line) {
            text.push_str(": ");
            text.push_str(&line);
        }
        cause = c.source();
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_must_stay_on_the_host() {
        assert!(validate_path("/repos/o/r/issues/1").is_ok());
        for bad in [
            "repos/o/r",
            "//evil.example/x",
            "/repos/../user",
            "/a?b=1",
            "/a#f",
            "/a b",
            "/@evil.example",
            "/a\\b",
            "/a/./b",
        ] {
            assert!(validate_path(bad).is_err(), "{bad} should be refused");
        }
    }

    #[test]
    fn credential_debug_redacts_the_secret() {
        let c = Credential {
            secret: "ghp_SECRET".into(),
            scheme: AuthScheme::Bearer,
        };
        assert!(!format!("{c:?}").contains("SECRET"));
    }

    #[test]
    fn invalid_json_error_does_not_echo_input() {
        let mut stdin: &[u8] = br#"{"github":{"secret":"ghp_SECRET"}, oops"#;
        let (mut out, mut err) = (Vec::new(), Vec::new());
        assert_eq!(run_worker(&mut stdin, &mut out, &mut err), 1);
        assert!(!String::from_utf8_lossy(&err).contains("SECRET"));
    }

    #[test]
    fn refuses_bad_paths_before_any_network() {
        let req = WorkerRequest {
            github: None,
            linear: None,
            calls: vec![ApiRequest::get(Service::Github, "//evil.example/")],
            timeout_secs: None,
        };
        let body = serde_json::to_vec(&req).unwrap();
        let (mut out, mut err) = (Vec::new(), Vec::new());
        assert_eq!(run_worker(&mut body.as_slice(), &mut out, &mut err), 1);
        assert!(out.is_empty());
    }

    #[test]
    fn raw_github_media_types_are_not_parsed_as_json_envelopes() {
        for raw_ct in [
            "application/vnd.github.raw+json",
            "application/vnd.github.raw+json; charset=utf-8",
            "application/vnd.github.v3.raw+json",
            "application/vnd.github.v3.raw",
            "text/plain; charset=utf-8",
        ] {
            assert!(
                !content_type_is_json(raw_ct),
                "{raw_ct} must stay ApiBody::Text"
            );
        }
        for json_ct in [
            "application/json",
            "application/json; charset=utf-8",
            "application/vnd.github+json; charset=utf-8",
            "application/problem+json",
        ] {
            assert!(
                content_type_is_json(json_ct),
                "{json_ct} must parse as JSON"
            );
        }
    }
}
