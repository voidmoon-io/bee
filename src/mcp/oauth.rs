//! OAuth 2.1 for remote MCP servers (MOON-333).
//!
//! A remote `[[mcp.servers]]` entry opts in with `auth = "oauth"`. bee builds on `rmcp`'s OAuth
//! client (`rmcp::transport::auth`: discovery, dynamic registration, PKCE, code exchange, refresh)
//! and adds the three things that make it bee's:
//!
//! - **Sign-in is the operator's.** [`login`] runs only from `bee mcp login <server>`: it discovers
//!   the authorization server, registers a client if none is configured, shows the operator the
//!   authorization URL, receives the redirect on a single-use `127.0.0.1` listener (state checked),
//!   and stores what the exchange returns. Nothing in a session calls it: a session only loads,
//!   refreshes, and uses stored credentials ([`session_client`]).
//! - **Credentials live in one file per server** under `$XDG_STATE_HOME/bee/mcp-auth/`, outside any
//!   project root ([`AuthStore`]). Each file is 0600, replaced atomically, and opened without
//!   following symlinks. It records the server name **and** canonical URL (a changed URL reads as
//!   "not signed in") and the authorization-server origin found at login.
//! - **Every OAuth request goes through bee's policy** ([`PolicyOAuthHttp`]): the `[mcp]` domain gate
//!   applies to the authorization server too, redirects are re-validated hop by hop and never cross
//!   origins, and in a session the client may contact only the authorization-server origin recorded
//!   at login — so a refresh cannot be steered anywhere else.
//!
//! Tokens never reach a log line, a transcript, the model, or a child's environment: they exist in
//! the credential file and in this process's memory, and every type here that holds one redacts it
//! from `Debug`.

use std::ffi::{CString, OsStr};
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures_util::StreamExt;
use reqwest::Url;
use rmcp::transport::auth::{
    AuthClient, AuthError, AuthorizationCallback, AuthorizationManager, AuthorizationMetadata,
    CredentialStore, OAuthClientConfig, OAuthHttpClient, OAuthHttpClientError,
    OAuthHttpClientFuture, OAuthHttpRedirectPolicy, OAuthHttpRequest, StoredCredentials,
};
use rmcp::transport::streamable_http_client::StreamableHttpError;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::config::McpServerConfig;
use super::policy::{parsed_url_host, same_origin, McpPolicy};
use super::transport::{McpHostResolver, PolicyDnsResolver, SystemMcpResolver};

/// Credential file format version.
const RECORD_VERSION: u32 = 1;
/// The largest credential file bee will read.
const RECORD_LIMIT: u64 = 1024 * 1024;
/// The largest OAuth HTTP response bee will buffer (metadata, registration, tokens).
const RESPONSE_LIMIT: usize = 1024 * 1024;
/// TCP + TLS setup bound for OAuth requests.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Whole-request bound for OAuth requests, when rmcp does not suggest one.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
/// How long the loopback callback waits for one HTTP request to arrive in full.
const CALLBACK_READ_TIMEOUT: Duration = Duration::from_secs(10);
/// The largest callback request accepted.
const CALLBACK_REQUEST_LIMIT: usize = 16 * 1024;
/// The client name sent with dynamic registration.
const CLIENT_NAME: &str = "bee";

/// The operator's next step whenever a server has no usable sign-in.
pub fn login_hint(server: &str) -> String {
    format!("run `bee mcp login {server}`")
}

/// `$XDG_STATE_HOME/bee/mcp-auth` (or `~/.local/state/bee/mcp-auth`), resolved like bee's other
/// state directories. `None` when neither variable is set.
pub fn auth_dir_from(xdg_state_home: Option<&OsStr>, home: Option<&OsStr>) -> Option<PathBuf> {
    if let Some(xdg) = xdg_state_home.filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(xdg).join("bee").join("mcp-auth"));
    }
    let home = home.filter(|v| !v.is_empty())?;
    Some(PathBuf::from(home).join(".local/state/bee/mcp-auth"))
}

/// The credential directory from the process environment.
pub fn default_auth_dir() -> Option<PathBuf> {
    let xdg = std::env::var_os("XDG_STATE_HOME");
    let home = std::env::var_os("HOME");
    auth_dir_from(xdg.as_deref(), home.as_deref())
}

/// The URL credentials are keyed by: parsed (so host case, default ports, and an empty path are
/// normalised) with any fragment dropped.
pub fn canonical_url(url: &str) -> Result<Url, String> {
    let mut parsed =
        Url::parse(url.trim()).map_err(|e| format!("invalid MCP server URL {url:?}: {e}"))?;
    parsed.set_fragment(None);
    Ok(parsed)
}

fn origin_of(url: &Url) -> String {
    url.origin().ascii_serialization()
}

/// A loopback host is the one place plain `http` is accepted for an OAuth endpoint (RFC 8252 §8.3
/// covers the redirect; a local authorization server is a test or development setup).
fn is_loopback(url: &Url) -> bool {
    match parsed_url_host(url) {
        Some(host) => {
            let norm = bee_core::pattern::normalize_host(host);
            if norm == "localhost" {
                return true;
            }
            norm.parse::<std::net::IpAddr>()
                .is_ok_and(|ip| ip.is_loopback())
        }
        None => false,
    }
}

// ---------------------------------------------------------------------------------------------
// Credential storage
// ---------------------------------------------------------------------------------------------

/// What `bee mcp login` stored for one server.
#[derive(Clone, Serialize, Deserialize)]
pub struct CredentialRecord {
    pub version: u32,
    /// The `[[mcp.servers]]` name this sign-in belongs to.
    pub server: String,
    /// The canonical server URL at sign-in. A different configured URL invalidates the record.
    pub url: String,
    /// The authorization-server origin found at sign-in (the token endpoint's origin). Refresh may
    /// contact only this origin.
    pub authorization_server: String,
    /// The authorization-server metadata discovered at sign-in. A session reuses it rather than
    /// re-running discovery, so it never learns new endpoints from the network.
    pub metadata: AuthorizationMetadata,
    pub client_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_secret: Option<String>,
    pub redirect_uri: String,
    #[serde(default)]
    pub scopes: Vec<String>,
    /// rmcp's token state: the token response, granted scopes, and when it was received.
    pub credentials: Option<StoredCredentials>,
}

impl std::fmt::Debug for CredentialRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CredentialRecord")
            .field("server", &self.server)
            .field("url", &self.url)
            .field("authorization_server", &self.authorization_server)
            .field("client_id", &self.client_id)
            .field(
                "client_secret",
                &self.client_secret.as_ref().map(|_| "[REDACTED]"),
            )
            .field("scopes", &self.scopes)
            // rmcp's own Debug for StoredCredentials redacts the token response.
            .field("credentials", &self.credentials)
            .finish()
    }
}

/// The outcome of looking a server up in the store.
#[derive(Debug)]
pub enum Lookup {
    /// Nothing stored for this server.
    Missing,
    /// A sign-in exists, but for a different URL than the one configured now.
    UrlChanged { stored_url: String },
    /// A sign-in for this server at this URL.
    Present(Box<CredentialRecord>),
}

fn io_err(kind: io::ErrorKind, msg: impl Into<String>) -> io::Error {
    io::Error::new(kind, msg.into())
}

fn openat(dir: &File, name: &CString, flags: i32, mode: libc::c_uint) -> io::Result<File> {
    // SAFETY: a live directory descriptor, a valid C string, and a mode for O_CREAT.
    let fd = unsafe {
        libc::openat(
            dir.as_raw_fd(),
            name.as_ptr(),
            flags | libc::O_CLOEXEC | libc::O_NOFOLLOW,
            mode,
        )
    };
    if fd < 0 {
        let e = io::Error::last_os_error();
        if e.raw_os_error() == Some(libc::ELOOP) {
            return Err(io_err(
                io::ErrorKind::InvalidInput,
                format!("refusing to follow a symlink at {}", name.to_string_lossy()),
            ));
        }
        return Err(e);
    }
    // SAFETY: openat returned a new descriptor owned here.
    Ok(unsafe { File::from_raw_fd(fd) })
}

fn euid() -> u32 {
    // SAFETY: geteuid has no preconditions.
    unsafe { libc::geteuid() }
}

/// An exclusive advisory file lock (`flock`) serializing token refresh for one MCP server across
/// concurrent `bee` sessions so rotating refresh tokens are never invalidated by a race.
pub struct ServerLock {
    _file: File,
}

/// The credential directory: one `<server>.json` per server, never followed through a symlink.
#[derive(Debug, Clone)]
pub struct AuthStore {
    dir: PathBuf,
}

impl AuthStore {
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        AuthStore { dir: dir.into() }
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn validate_server_name(server: &str) -> io::Result<()> {
        let ok = !server.is_empty()
            && server
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-');
        if !ok {
            return Err(io_err(
                io::ErrorKind::InvalidInput,
                format!("invalid MCP server name {server:?}"),
            ));
        }
        Ok(())
    }

    fn file_name(server: &str) -> io::Result<CString> {
        Self::validate_server_name(server)?;
        CString::new(format!("{server}.json")).map_err(io::Error::other)
    }

    fn lock_file_name(server: &str) -> io::Result<CString> {
        Self::validate_server_name(server)?;
        CString::new(format!(".{server}.lock")).map_err(io::Error::other)
    }

    /// Acquire an exclusive advisory lock (`flock(LOCK_EX)`) for `server` inside the credential
    /// directory. Holds no secrets (0-byte `0600` regular file, opened with `O_NOFOLLOW`).
    pub fn lock_server(&self, server: &str) -> io::Result<ServerLock> {
        let name = Self::lock_file_name(server)?;
        let dir = self
            .open_dir(true)?
            .ok_or_else(|| io_err(io::ErrorKind::NotFound, "credential directory missing"))?;
        let file = openat(&dir, &name, libc::O_RDWR | libc::O_CREAT, 0o600)?;
        let meta = file.metadata()?;
        if !meta.is_file() || meta.nlink() != 1 {
            return Err(io_err(
                io::ErrorKind::InvalidInput,
                format!(".{server}.lock must be a regular file with one link"),
            ));
        }
        if meta.uid() != euid() {
            return Err(io_err(
                io::ErrorKind::PermissionDenied,
                format!(".{server}.lock is not owned by the current user"),
            ));
        }
        if meta.mode() & 0o077 != 0 {
            // SAFETY: live descriptor owned by the current user.
            if unsafe { libc::fchmod(file.as_raw_fd(), 0o600) } != 0 {
                return Err(io::Error::last_os_error());
            }
        }
        loop {
            // SAFETY: live descriptor; LOCK_EX blocks until the advisory lock is acquired.
            if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) } == 0 {
                return Ok(ServerLock { _file: file });
            }
            let e = io::Error::last_os_error();
            if e.kind() != io::ErrorKind::Interrupted {
                return Err(e);
            }
        }
    }

    /// Open the credential directory itself without following a symlink at it, creating it (0700)
    /// when asked. Its parent is bee's state directory, which belongs to the operator and is opened
    /// normally. The directory must belong to this user; broader permissions are tightened.
    fn open_dir(&self, create: bool) -> io::Result<Option<File>> {
        let (Some(parent), Some(leaf)) = (self.dir.parent(), self.dir.file_name()) else {
            return Err(io_err(
                io::ErrorKind::InvalidInput,
                format!("invalid credential directory {}", self.dir.display()),
            ));
        };
        if create {
            std::fs::create_dir_all(parent)?;
        }
        let parent_dir = match File::open(parent) {
            Ok(d) => d,
            Err(e) if e.kind() == io::ErrorKind::NotFound && !create => return Ok(None),
            Err(e) => return Err(e),
        };
        let leaf =
            CString::new(std::os::unix::ffi::OsStrExt::as_bytes(leaf)).map_err(io::Error::other)?;
        let flags = libc::O_RDONLY | libc::O_DIRECTORY;
        let dir = match openat(&parent_dir, &leaf, flags, 0) {
            Ok(d) => d,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                if !create {
                    return Ok(None);
                }
                // SAFETY: a live parent descriptor and a valid child name.
                if unsafe { libc::mkdirat(parent_dir.as_raw_fd(), leaf.as_ptr(), 0o700) } != 0 {
                    let e = io::Error::last_os_error();
                    if e.kind() != io::ErrorKind::AlreadyExists {
                        return Err(e);
                    }
                }
                openat(&parent_dir, &leaf, flags, 0)?
            }
            Err(e) if e.raw_os_error() == Some(libc::ENOTDIR) => {
                return Err(io_err(
                    io::ErrorKind::InvalidInput,
                    format!("{} is not a directory", self.dir.display()),
                ))
            }
            Err(e) => return Err(e),
        };
        let meta = dir.metadata()?;
        if meta.uid() != euid() {
            return Err(io_err(
                io::ErrorKind::PermissionDenied,
                format!("{} is not owned by the current user", self.dir.display()),
            ));
        }
        if meta.mode() & 0o077 != 0 {
            // SAFETY: a live directory descriptor.
            if unsafe { libc::fchmod(dir.as_raw_fd(), 0o700) } != 0 {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(Some(dir))
    }

    /// Read a server's record, refusing anything that is not a private regular file of ours.
    pub fn read(&self, server: &str) -> io::Result<Option<CredentialRecord>> {
        let name = Self::file_name(server)?;
        let Some(dir) = self.open_dir(false)? else {
            return Ok(None);
        };
        let file = match openat(&dir, &name, libc::O_RDONLY | libc::O_NONBLOCK, 0) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        let meta = file.metadata()?;
        if !meta.is_file() || meta.nlink() != 1 {
            return Err(io_err(
                io::ErrorKind::InvalidInput,
                format!("{server}.json must be a regular file with one link"),
            ));
        }
        if meta.uid() != euid() {
            return Err(io_err(
                io::ErrorKind::PermissionDenied,
                format!("{server}.json is not owned by the current user"),
            ));
        }
        if meta.mode() & 0o077 != 0 {
            return Err(io_err(
                io::ErrorKind::PermissionDenied,
                format!(
                    "{server}.json is readable by other users (mode {:o}); its tokens may have \
                     been exposed — revoke them, then sign in again",
                    meta.mode() & 0o777
                ),
            ));
        }
        let mut bytes = Vec::new();
        file.take(RECORD_LIMIT + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 > RECORD_LIMIT {
            return Err(io_err(
                io::ErrorKind::InvalidData,
                format!("{server}.json is too large"),
            ));
        }
        let record: CredentialRecord = serde_json::from_slice(&bytes).map_err(|e| {
            io_err(
                io::ErrorKind::InvalidData,
                format!("{server}.json is malformed: {e}"),
            )
        })?;
        if record.version != RECORD_VERSION || record.server != server {
            return Err(io_err(
                io::ErrorKind::InvalidData,
                format!("{server}.json is not a version {RECORD_VERSION} record for '{server}'"),
            ));
        }
        Ok(Some(record))
    }

    /// Look a server up by name **and** canonical URL.
    pub fn lookup(&self, server: &str, url: &Url) -> io::Result<Lookup> {
        Ok(match self.read(server)? {
            None => Lookup::Missing,
            Some(r) if r.url != url.as_str() => Lookup::UrlChanged { stored_url: r.url },
            Some(r) => Lookup::Present(Box::new(r)),
        })
    }

    /// Replace a server's record atomically: a fresh 0600 temporary in the same directory, synced,
    /// then renamed over the old entry. An existing symlink at the record's name is refused.
    pub fn write(&self, record: &CredentialRecord) -> io::Result<()> {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let name = Self::file_name(&record.server)?;
        let dir = self
            .open_dir(true)?
            .ok_or_else(|| io_err(io::ErrorKind::NotFound, "credential directory missing"))?;
        let mut st = std::mem::MaybeUninit::<libc::stat>::uninit();
        // SAFETY: a live directory descriptor, a valid name, and a stat buffer to fill.
        let rc = unsafe {
            libc::fstatat(
                dir.as_raw_fd(),
                name.as_ptr(),
                st.as_mut_ptr(),
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        if rc == 0 {
            // SAFETY: fstatat succeeded, so the buffer is initialised.
            let st = unsafe { st.assume_init() };
            if st.st_mode & libc::S_IFMT != libc::S_IFREG {
                return Err(io_err(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "refusing to replace {}: not a regular file",
                        name.to_string_lossy()
                    ),
                ));
            }
        }
        let bytes = serde_json::to_vec_pretty(record).map_err(io::Error::other)?;
        let mut temp = None;
        for _ in 0..32 {
            let temp_name = CString::new(format!(
                ".{}.{}.{}.tmp",
                record.server,
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ))
            .map_err(io::Error::other)?;
            match openat(
                &dir,
                &temp_name,
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
                0o600,
            ) {
                Ok(f) => {
                    temp = Some((temp_name, f));
                    break;
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e),
            }
        }
        let (temp_name, mut file) =
            temp.ok_or_else(|| io_err(io::ErrorKind::AlreadyExists, "no free temporary name"))?;
        let result = (|| {
            // The umask can only narrow 0600; make it exact regardless.
            // SAFETY: a live file descriptor.
            if unsafe { libc::fchmod(file.as_raw_fd(), 0o600) } != 0 {
                return Err(io::Error::last_os_error());
            }
            file.write_all(&bytes)?;
            file.sync_all()?;
            // SAFETY: both names are relative to the same live directory descriptor.
            if unsafe {
                libc::renameat(
                    dir.as_raw_fd(),
                    temp_name.as_ptr(),
                    dir.as_raw_fd(),
                    name.as_ptr(),
                )
            } != 0
            {
                return Err(io::Error::last_os_error());
            }
            dir.sync_all()
        })();
        if result.is_err() {
            // SAFETY: removes only the exclusive temporary this call created.
            unsafe {
                libc::unlinkat(dir.as_raw_fd(), temp_name.as_ptr(), 0);
            }
        }
        result
    }

    /// Remove a server's record. `Ok(false)` when there was none.
    pub fn remove(&self, server: &str) -> io::Result<bool> {
        let name = Self::file_name(server)?;
        let Some(dir) = self.open_dir(false)? else {
            return Ok(false);
        };
        // SAFETY: a live directory descriptor and a valid name; unlinkat never follows a symlink.
        if unsafe { libc::unlinkat(dir.as_raw_fd(), name.as_ptr(), 0) } != 0 {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::NotFound {
                return Ok(false);
            }
            return Err(e);
        }
        dir.sync_all()?;
        Ok(true)
    }
}

/// rmcp's [`CredentialStore`] over one server's record. Loads re-read the file each time, so a
/// refresh by another session (or `bee mcp logout`) takes effect at once; saves rewrite the whole
/// record around rmcp's token state.
struct ServerCredentialStore {
    store: AuthStore,
    /// Everything but the token state, fixed at sign-in.
    template: Mutex<CredentialRecord>,
}

impl ServerCredentialStore {
    fn new(store: AuthStore, template: CredentialRecord) -> Self {
        ServerCredentialStore {
            store,
            template: Mutex::new(template),
        }
    }
}

fn store_error(e: io::Error) -> AuthError {
    AuthError::InternalError(format!("MCP credential store: {e}"))
}

#[async_trait::async_trait]
impl CredentialStore for ServerCredentialStore {
    async fn load(&self) -> Result<Option<StoredCredentials>, AuthError> {
        let (server, url) = {
            let t = self.template.lock().expect("credential template lock");
            (t.server.clone(), t.url.clone())
        };
        match self.store.read(&server).map_err(store_error)? {
            Some(r) if r.url == url => Ok(r.credentials),
            _ => Ok(None),
        }
    }

    async fn save(&self, credentials: StoredCredentials) -> Result<(), AuthError> {
        let record = {
            let mut t = self.template.lock().expect("credential template lock");
            t.credentials = Some(credentials);
            t.clone()
        };
        self.store.write(&record).map_err(store_error)
    }

    async fn clear(&self) -> Result<(), AuthError> {
        let server = self
            .template
            .lock()
            .expect("credential template lock")
            .server
            .clone();
        self.store.remove(&server).map(|_| ()).map_err(store_error)
    }
}

// ---------------------------------------------------------------------------------------------
// The OAuth HTTP client
// ---------------------------------------------------------------------------------------------

/// Every HTTP request rmcp's OAuth state machine makes goes through here: the `[mcp]` domain gate
/// applies to each one, non-loopback OAuth requests require HTTPS, DNS resolution rejects
/// non-public IPs via [`PolicyDnsResolver`], redirects are re-validated per hop and never cross
/// origins (the request may carry a code, a refresh token, or a client secret), no ambient proxy is
/// used, and — in a session or after login discovery — nothing but the recorded authorization-server
/// origin is reachable.
pub struct PolicyOAuthHttp {
    policy: McpPolicy,
    only_origin: Mutex<Option<Url>>,
    origin_anchor: Option<Url>,
    dns: PolicyDnsResolver,
    follow: reqwest::Client,
    stop: reqwest::Client,
    refused: Mutex<Vec<String>>,
}

impl PolicyOAuthHttp {
    pub fn new(policy: &McpPolicy, only_origin: Option<Url>) -> Result<Self, String> {
        Self::with_resolver(policy, only_origin, None, Arc::new(SystemMcpResolver))
    }

    /// Construct [`PolicyOAuthHttp`] with an optional `origin_anchor` (the configured MCP server
    /// URL, preventing non-public IP / `localhost` pivots during discovery) and an injectable
    /// [`McpHostResolver`] for deterministic DNS SSRF tests.
    pub fn with_resolver(
        policy: &McpPolicy,
        only_origin: Option<Url>,
        origin_anchor: Option<Url>,
        resolver: Arc<dyn McpHostResolver>,
    ) -> Result<Self, String> {
        let initial_host = only_origin
            .as_ref()
            .or(origin_anchor.as_ref())
            .and_then(parsed_url_host)
            .map(str::to_string);
        let only_host = only_origin
            .as_ref()
            .and_then(parsed_url_host)
            .map(str::to_string);
        let dns = PolicyDnsResolver::new(policy.clone(), initial_host, only_host, resolver);
        let redirect_policy = policy.clone();
        let follow = reqwest::Client::builder()
            .no_proxy()
            .dns_resolver(Arc::new(dns.clone()))
            .connect_timeout(CONNECT_TIMEOUT)
            .timeout(REQUEST_TIMEOUT)
            .redirect(reqwest::redirect::Policy::custom(move |attempt| {
                let verdict = match attempt.previous().first() {
                    Some(initial) => redirect_policy.validate_redirect(
                        initial,
                        attempt.previous(),
                        attempt.url(),
                        true,
                    ),
                    None => Err("MCP OAuth redirect refused — no originating request".into()),
                };
                match verdict {
                    Ok(()) => attempt.follow(),
                    Err(reason) => attempt.error(reason),
                }
            }))
            .build()
            .map_err(|e| format!("failed to build the OAuth HTTP client: {e}"))?;
        let stop = reqwest::Client::builder()
            .no_proxy()
            .dns_resolver(Arc::new(dns.clone()))
            .connect_timeout(CONNECT_TIMEOUT)
            .timeout(REQUEST_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| format!("failed to build the OAuth HTTP client: {e}"))?;
        Ok(PolicyOAuthHttp {
            policy: policy.clone(),
            only_origin: Mutex::new(only_origin),
            origin_anchor,
            dns,
            follow,
            stop,
            refused: Mutex::new(Vec::new()),
        })
    }

    /// Pin all subsequent OAuth requests and DNS resolutions through this client to `origin`.
    pub(crate) fn pin_origin(&self, origin: Url) {
        if let Some(host) = parsed_url_host(&origin) {
            self.dns.pin_only_host(host);
        }
        *self.only_origin.lock().unwrap_or_else(|e| e.into_inner()) = Some(origin);
    }

    fn check(&self, url: &Url) -> Result<(), String> {
        if let Some(only) = self
            .only_origin
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
        {
            if !same_origin(only, url) {
                return Err(format!(
                    "OAuth request to {} refused — a session may contact only the authorization \
                     server recorded at sign-in ({})",
                    origin_of(url),
                    origin_of(only)
                ));
            }
        }
        endpoint("OAuth request", url.as_str())?;
        self.policy.validate_remote_url(url.as_str())?;
        if let Some(anchor) = &self.origin_anchor {
            self.policy
                .validate_non_public_pivot(anchor, url, "OAuth request")?;
        }
        Ok(())
    }

    /// Hosts the domain gate refused during this client's lifetime (for a clearer login error).
    fn refused_hosts(&self) -> Vec<String> {
        self.refused.lock().expect("refused lock").clone()
    }

    async fn execute_request(
        &self,
        request: http::Request<Vec<u8>>,
        redirect_policy: OAuthHttpRedirectPolicy,
        timeout: Option<Duration>,
    ) -> Result<http::Response<Vec<u8>>, OAuthHttpClientError> {
        let url = Url::parse(&request.uri().to_string())
            .map_err(|e| OAuthHttpClientError::new(format!("invalid OAuth URL: {e}")))?;
        if let Err(reason) = self.check(&url) {
            if let Some(host) = parsed_url_host(&url) {
                if self.policy.allow_host(host).is_err() {
                    let mut refused = self.refused.lock().expect("refused lock");
                    if !refused.iter().any(|h| h == host) {
                        refused.push(host.to_string());
                    }
                }
            }
            return Err(OAuthHttpClientError::new(reason));
        }
        let client = match redirect_policy {
            OAuthHttpRedirectPolicy::Stop => &self.stop,
            _ => &self.follow,
        };
        let mut request = reqwest::Request::try_from(request)
            .map_err(|e| OAuthHttpClientError::new(e.to_string()))?;
        *request.timeout_mut() = Some(timeout.unwrap_or(REQUEST_TIMEOUT).min(REQUEST_TIMEOUT));
        let response = client
            .execute(request)
            .await
            .map_err(|e| OAuthHttpClientError::new(e.to_string()))?;
        let mut builder = http::Response::builder()
            .status(response.status())
            .version(response.version());
        for (name, value) in response.headers() {
            builder = builder.header(name, value);
        }
        let mut body = Vec::new();
        let mut stream = response.bytes_stream();
        while let Some(chunk) = stream.next().await {
            let chunk = chunk.map_err(|e| OAuthHttpClientError::new(e.to_string()))?;
            if chunk.len() > RESPONSE_LIMIT - body.len() {
                return Err(OAuthHttpClientError::new(format!(
                    "OAuth response exceeds {RESPONSE_LIMIT} bytes"
                )));
            }
            body.extend_from_slice(&chunk);
        }
        builder
            .body(body)
            .map_err(|e| OAuthHttpClientError::new(e.to_string()))
    }
}

impl OAuthHttpClient for PolicyOAuthHttp {
    fn execute(&self, request: OAuthHttpRequest) -> OAuthHttpClientFuture<'_> {
        Box::pin(async move {
            let OAuthHttpRequest {
                request,
                redirect_policy,
                timeout,
                ..
            } = request;
            self.execute_request(request, redirect_policy, timeout)
                .await
        })
    }
}

// ---------------------------------------------------------------------------------------------
// Sign-in (operator only)
// ---------------------------------------------------------------------------------------------

/// What a successful [`login`] reports. Holds no secret.
#[derive(Debug, Clone)]
pub struct LoginSummary {
    pub authorization_server: String,
    /// True when bee registered a new client (no `oauth.client_id` configured).
    pub registered_client: bool,
    pub scopes: Vec<String>,
    pub credential_file: PathBuf,
}

fn auth_failure(e: AuthError) -> String {
    e.to_string()
}

/// Check an endpoint from discovered metadata: it must parse, use `https` (or `http` on loopback),
/// and carry no credentials.
fn endpoint(kind: &str, value: &str) -> Result<Url, String> {
    let url = Url::parse(value).map_err(|e| format!("invalid {kind} {value:?}: {e}"))?;
    if !(url.scheme() == "https" || (url.scheme() == "http" && is_loopback(&url))) {
        return Err(format!(
            "{kind} {value:?} must use https (plain http is accepted only on loopback)"
        ));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(format!("{kind} must not embed credentials"));
    }
    Ok(url)
}

/// Validate a discovered or generated OAuth endpoint URL against HTTPS/credential rules,
/// `[mcp]` allow/deny domain policy, and non-public IP / `localhost` pivot restrictions.
fn validate_oauth_endpoint(
    policy: &McpPolicy,
    mcp_url: &Url,
    kind: &str,
    raw: &str,
) -> Result<Url, String> {
    let parsed = endpoint(kind, raw)?;
    let host =
        parsed_url_host(&parsed).ok_or_else(|| format!("invalid {kind} {raw:?}: missing host"))?;
    policy
        .validate_remote_url(parsed.as_str())
        .map_err(|reason| {
            if reason.contains("denylist") {
                format!(
                    "the {kind} {} is refused by [mcp] denied_domains ({reason})",
                    origin_of(&parsed)
                )
            } else {
                format!(
                "the {kind} {} is not in [mcp] allowed_domains; add {host} so bee can sign in and \
                 refresh tokens",
                origin_of(&parsed)
            )
            }
        })?;
    policy.validate_non_public_pivot(mcp_url, &parsed, kind)?;
    Ok(parsed)
}

/// Sign in to `cfg` interactively. Operator-only: reached from `bee mcp login`, never from a
/// session. `show_url` presents the authorization URL (open a browser, print it, or — in tests —
/// drive the flow); the redirect is then awaited on a single-use loopback listener for up to
/// `wait`.
pub async fn login(
    cfg: &McpServerConfig,
    policy: &McpPolicy,
    store: &AuthStore,
    wait: Duration,
    show_url: &mut (dyn FnMut(&str) + Send),
) -> Result<LoginSummary, String> {
    if !cfg.uses_oauth() {
        return Err(format!(
            "MCP server '{}' is not configured with `auth = \"oauth\"`",
            cfg.name
        ));
    }
    let url = canonical_url(cfg.url.as_deref().unwrap_or(""))?;
    endpoint("MCP server URL", url.as_str())?;
    policy.validate_remote_url(url.as_str())?;

    // Bind first, so the redirect URI registered and sent is the one that will answer.
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .map_err(|e| format!("cannot open the loopback callback listener: {e}"))?;
    let port = listener
        .local_addr()
        .map_err(|e| format!("cannot read the callback listener's port: {e}"))?
        .port();
    let redirect_uri = format!("http://127.0.0.1:{port}/callback");

    let http = Arc::new(PolicyOAuthHttp::with_resolver(
        policy,
        None,
        Some(url.clone()),
        Arc::new(SystemMcpResolver),
    )?);
    let mut manager = AuthorizationManager::new_with_oauth_http_client(url.as_str(), http.clone())
        .await
        .map_err(auth_failure)?;
    let metadata = manager.discover_metadata().await.map_err(|e| {
        let refused = http.refused_hosts();
        if refused.is_empty() {
            format!("authorization-server discovery failed: {e}")
        } else {
            format!(
                "authorization-server discovery failed: {e} (refused by [mcp] allowed_domains: {})",
                refused.join(", ")
            )
        }
    })?;
    // rmcp treats an unreachable candidate as "try the next one" and may fall back to endpoints
    // guessed from the server URL; a host the domain gate refused makes that guess unreliable.
    let refused = http.refused_hosts();
    if !refused.is_empty() {
        return Err(format!(
            "discovery needed hosts that [mcp] allowed_domains does not allow: {} — add the \
             authorization server to allowed_domains to sign in",
            refused.join(", ")
        ));
    }
    let token_endpoint =
        validate_oauth_endpoint(policy, &url, "token endpoint", &metadata.token_endpoint)?;
    validate_oauth_endpoint(
        policy,
        &url,
        "authorization endpoint",
        &metadata.authorization_endpoint,
    )?;
    if let Some(reg) = &metadata.registration_endpoint {
        validate_oauth_endpoint(policy, &url, "registration endpoint", reg)?;
    }
    let authorization_server = origin_of(&token_endpoint);
    manager.set_metadata(metadata.clone());

    let configured = cfg.oauth.clone().unwrap_or_default();
    let scopes: Vec<String> = match &configured.scopes {
        Some(s) => s.clone(),
        None => manager.select_scopes(None, &[]),
    };
    let scope_refs: Vec<&str> = scopes.iter().map(String::as_str).collect();

    let (client_id, client_secret, registered_client) = match &configured.client_id {
        Some(id) => {
            manager
                .configure_client(
                    OAuthClientConfig::new(id.clone(), redirect_uri.clone())
                        .with_scopes(scopes.clone()),
                )
                .map_err(auth_failure)?;
            (id.clone(), None, false)
        }
        None => {
            let registered = manager
                .register_client(CLIENT_NAME, &redirect_uri, &scope_refs)
                .await
                .map_err(|e| format!("dynamic client registration failed: {e}"))?;
            (registered.client_id, registered.client_secret, true)
        }
    };

    manager.set_credential_store(ServerCredentialStore::new(
        store.clone(),
        CredentialRecord {
            version: RECORD_VERSION,
            server: cfg.name.clone(),
            url: url.to_string(),
            authorization_server: authorization_server.clone(),
            metadata,
            client_id,
            client_secret,
            redirect_uri: redirect_uri.clone(),
            scopes: scopes.clone(),
            credentials: None,
        },
    ));

    let auth_url = manager
        .get_authorization_url(&scope_refs)
        .await
        .map_err(auth_failure)?;
    validate_oauth_endpoint(policy, &url, "authorization URL", &auth_url)?;
    let expected_state = Url::parse(&auth_url)
        .ok()
        .and_then(|u| {
            u.query_pairs()
                .find(|(k, _)| k == "state")
                .map(|(_, v)| v.into_owned())
        })
        .ok_or("the authorization URL carries no state parameter")?;

    show_url(&auth_url);

    let callback = tokio::time::timeout(
        wait,
        await_callback(listener, &redirect_uri, &expected_state),
    )
    .await
    .map_err(|_| format!("no sign-in completed within {}s", wait.as_secs()))??;

    // Lock the HTTP client and DNS resolver to the pinned authorization-server origin before
    // exchanging the authorization code, PKCE verifier, and client secret.
    http.pin_origin(token_endpoint);
    manager
        .exchange_code_for_token_with_issuer(
            &callback.code,
            &callback.csrf_token,
            callback.issuer.as_deref(),
        )
        .await
        .map_err(|e| format!("token exchange failed: {e}"))?;

    match store.lookup(&cfg.name, &url) {
        Ok(Lookup::Present(r)) if r.credentials.is_some() => {}
        Ok(_) => return Err("the token exchange succeeded but nothing was stored".into()),
        Err(e) => return Err(format!("cannot read back the stored sign-in: {e}")),
    }
    Ok(LoginSummary {
        authorization_server,
        registered_client,
        scopes,
        credential_file: store.dir().join(format!("{}.json", cfg.name)),
    })
}

/// Serve the loopback redirect. Requests for any other path get a 404 and do not end the wait;
/// the first request to the callback path ends it, whatever it carries: a mismatched `state` aborts
/// the sign-in (fail closed), and the listener is dropped either way, so it is single-use.
async fn await_callback(
    listener: tokio::net::TcpListener,
    redirect_uri: &str,
    expected_state: &str,
) -> Result<AuthorizationCallback, String> {
    loop {
        let (mut stream, peer) = listener
            .accept()
            .await
            .map_err(|e| format!("callback listener failed: {e}"))?;
        if !peer.ip().is_loopback() {
            continue;
        }
        let Ok(Ok(head)) =
            tokio::time::timeout(CALLBACK_READ_TIMEOUT, read_request_head(&mut stream)).await
        else {
            continue;
        };
        let mut parts = head.split_whitespace();
        let (Some(method), Some(target)) = (parts.next(), parts.next()) else {
            respond(&mut stream, "400 Bad Request", "Malformed request.").await;
            continue;
        };
        let path = target.split('?').next().unwrap_or("");
        if path != "/callback" {
            respond(&mut stream, "404 Not Found", "Not found.").await;
            continue;
        }
        if method != "GET" {
            respond(&mut stream, "405 Method Not Allowed", "Use GET.").await;
            continue;
        }
        let full = format!("{}{}", redirect_uri.trim_end_matches("/callback"), target);
        let parsed = Url::parse(&full).map_err(|e| format!("malformed callback: {e}"))?;
        let param = |name: &str| {
            parsed
                .query_pairs()
                .find(|(k, _)| k == name)
                .map(|(_, v)| v.into_owned())
        };
        if let Some(error) = param("error") {
            respond(
                &mut stream,
                "400 Bad Request",
                "Sign-in failed. Return to the terminal.",
            )
            .await;
            let description = param("error_description").unwrap_or_default();
            return Err(format!(
                "the authorization server refused the sign-in: {}{}",
                printable(&error),
                if description.is_empty() {
                    String::new()
                } else {
                    format!(" ({})", printable(&description))
                }
            ));
        }
        let state_ok = param("state").is_some_and(|s| constant_time_eq(&s, expected_state));
        if !state_ok {
            respond(
                &mut stream,
                "400 Bad Request",
                "Sign-in failed. Return to the terminal.",
            )
            .await;
            return Err(
                "the sign-in callback carried the wrong state; aborted (possible cross-site \
                 request forgery) — run the login again"
                    .into(),
            );
        }
        let callback = AuthorizationCallback::from_redirect_url(&full)
            .map_err(|e| format!("malformed callback: {e}"))?;
        respond(
            &mut stream,
            "200 OK",
            "Signed in. You can close this tab and return to the terminal.",
        )
        .await;
        return Ok(callback);
    }
}

/// Read up to the end of the request headers (the callback carries everything in its target).
async fn read_request_head(stream: &mut tokio::net::TcpStream) -> io::Result<String> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 1024];
    loop {
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
        if buf.len() > CALLBACK_REQUEST_LIMIT {
            return Err(io_err(io::ErrorKind::InvalidData, "request too large"));
        }
    }
    let line_end = buf
        .windows(2)
        .position(|w| w == b"\r\n")
        .unwrap_or(buf.len());
    Ok(String::from_utf8_lossy(&buf[..line_end]).into_owned())
}

async fn respond(stream: &mut tokio::net::TcpStream, status: &str, message: &str) {
    let body = format!("<!doctype html><meta charset=utf-8><title>bee</title><p>{message}</p>\n");
    let response = format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\n\
         Cache-Control: no-store\r\nReferrer-Policy: no-referrer\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(response.as_bytes()).await;
    let _ = stream.shutdown().await;
}

fn constant_time_eq(a: &str, b: &str) -> bool {
    a.len() == b.len()
        && a.bytes()
            .zip(b.bytes())
            .fold(0u8, |acc, (x, y)| acc | (x ^ y))
            == 0
}

/// Text from the network, made safe for a terminal and kept short.
fn printable(s: &str) -> String {
    s.chars().filter(|c| !c.is_control()).take(200).collect()
}

// ---------------------------------------------------------------------------------------------
// Sessions: load, refresh, use
// ---------------------------------------------------------------------------------------------

/// Build the authorized Streamable-HTTP client for an `auth = "oauth"` server in a session.
///
/// `http_client` is the hardened MCP client from
/// [`super::transport::build_remote_http_client`]; it is wrapped, never replaced. Stored
/// credentials are loaded, the token is checked (and refreshed, contacting only the recorded
/// authorization-server origin) before the server is contacted, and any missing, expired, or
/// rejected sign-in comes back as an error carrying [`login_hint`]. Never starts a sign-in.
pub async fn session_client(
    cfg: &McpServerConfig,
    policy: &McpPolicy,
    auth_dir: Option<&Path>,
    http_client: reqwest::Client,
) -> Result<AuthClient<reqwest::Client>, String> {
    let hint = login_hint(&cfg.name);
    let Some(auth_dir) = auth_dir else {
        return Err(format!(
            "cannot locate bee's state directory for MCP sign-ins (set XDG_STATE_HOME or HOME), \
             then {hint}"
        ));
    };
    let store = AuthStore::new(auth_dir);
    let url = canonical_url(cfg.url.as_deref().unwrap_or(""))?;
    endpoint("MCP server URL", url.as_str())?;
    policy.validate_remote_url(url.as_str())?;
    let record = match store.lookup(&cfg.name, &url) {
        Ok(Lookup::Present(r)) if r.credentials.is_some() => r,
        Ok(Lookup::Present(_)) | Ok(Lookup::Missing) => {
            return Err(format!("not signed in — {hint}"))
        }
        Ok(Lookup::UrlChanged { .. }) => {
            return Err(format!(
                "the stored sign-in is for a different URL than the one configured — {hint}"
            ))
        }
        Err(e) => return Err(format!("cannot read the stored sign-in ({e}) — {hint}")),
    };

    let as_origin = Url::parse(&record.authorization_server)
        .map_err(|_| format!("the stored sign-in is malformed — {hint}"))?;
    let token_endpoint = endpoint("token endpoint", &record.metadata.token_endpoint)
        .map_err(|e| format!("{e} — {hint}"))?;
    if !same_origin(&as_origin, &token_endpoint) {
        return Err(format!(
            "the stored token endpoint is not on the authorization server recorded at sign-in — \
             {hint}"
        ));
    }
    let as_host = parsed_url_host(&as_origin).unwrap_or_default();
    policy.allow_host(as_host).map_err(|_| {
        format!(
            "the authorization server {} is not in [mcp] allowed_domains, so its token cannot be \
             refreshed — add {as_host}",
            record.authorization_server
        )
    })?;
    policy
        .validate_non_public_pivot(&url, &token_endpoint, "stored token endpoint")
        .map_err(|e| format!("{e} — {hint}"))?;

    let oauth_http = Arc::new(PolicyOAuthHttp::with_resolver(
        policy,
        Some(as_origin),
        Some(url.clone()),
        Arc::new(SystemMcpResolver),
    )?);
    let mut manager = AuthorizationManager::new_with_oauth_http_client(url.as_str(), oauth_http)
        .await
        .map_err(auth_failure)?;
    manager.set_metadata(record.metadata.clone());
    let mut client_config =
        OAuthClientConfig::new(record.client_id.clone(), record.redirect_uri.clone())
            .with_scopes(record.scopes.clone());
    if let Some(secret) = &record.client_secret {
        client_config = client_config.with_client_secret(secret.clone());
    }
    manager
        .configure_client(client_config)
        .map_err(|e| format!("{e} — {hint}"))?;
    let lock_store = store.clone();
    let lock_server = cfg.name.clone();
    manager.set_credential_store(ServerCredentialStore::new(store, *record));

    let client = AuthClient::new(http_client, manager);
    // Serialize the startup token check/refresh across concurrent sessions with an advisory
    // per-server file lock so rotating refresh tokens are refreshed once and shared via disk.
    let _refresh_lock = tokio::task::spawn_blocking(move || lock_store.lock_server(&lock_server))
        .await
        .map_err(|e| format!("MCP refresh lock task failed: {e}"))?
        .map_err(|e| format!("cannot lock MCP credential store ({e}) — {hint}"))?;
    // Check (and if due, refresh) the token now, so an expired or revoked sign-in is reported as
    // such rather than as a failed handshake.
    match client.get_access_token().await {
        Ok(_) => Ok(client),
        Err(AuthError::AuthorizationRequired) => {
            Err(format!("the sign-in has expired or was revoked — {hint}"))
        }
        Err(e) => Err(format!("{e} — {hint}")),
    }
}

/// Whether an error from connecting an OAuth server means its sign-in was rejected (a 401, or an
/// OAuth failure inside the client), as opposed to a network or protocol failure.
pub fn is_auth_failure(error: &(dyn std::error::Error + 'static)) -> bool {
    let mut current = Some(error);
    while let Some(e) = current {
        if let Some(http) = e.downcast_ref::<StreamableHttpError<reqwest::Error>>() {
            if matches!(
                http,
                StreamableHttpError::Auth(_) | StreamableHttpError::AuthRequired(_)
            ) {
                return true;
            }
        }
        if e.downcast_ref::<AuthError>().is_some() {
            return true;
        }
        current = e.source();
    }
    // The transport may flatten its error into text; these are rmcp's own messages for the cases
    // above.
    let text = error.to_string();
    text.contains("Auth required") || text.contains("Auth error:")
}

// ---------------------------------------------------------------------------------------------
// Status
// ---------------------------------------------------------------------------------------------

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn human_duration(secs: u64) -> String {
    match secs {
        s if s < 120 => format!("{s}s"),
        s if s < 2 * 3600 => format!("{}m", s / 60),
        s if s < 2 * 86400 => format!("{}h", s / 3600),
        s => format!("{}d", s / 86400),
    }
}

/// A one-line, secret-free description of a server's auth state, for `bee mcp status`.
pub fn describe_auth(cfg: &McpServerConfig, auth_dir: Option<&Path>) -> String {
    if !cfg.transport.is_remote() {
        return "stdio (no remote auth)".into();
    }
    if let Some(var) = cfg.token_env.as_deref().filter(|v| !v.is_empty()) {
        let set = std::env::var_os(var).is_some_and(|v| !v.is_empty());
        return format!(
            "bearer token from ${var} ({})",
            if set { "set" } else { "not set" }
        );
    }
    if !cfg.uses_oauth() {
        return "no auth".into();
    }
    let hint = login_hint(&cfg.name);
    let Some(dir) = auth_dir else {
        return "oauth: cannot locate the state directory (set XDG_STATE_HOME or HOME)".into();
    };
    let url = match canonical_url(cfg.url.as_deref().unwrap_or("")) {
        Ok(u) => u,
        Err(e) => return format!("oauth: {e}"),
    };
    let record = match AuthStore::new(dir).lookup(&cfg.name, &url) {
        Ok(Lookup::Present(r)) => r,
        Ok(Lookup::Missing) => return format!("oauth: not signed in — {hint}"),
        Ok(Lookup::UrlChanged { stored_url }) => {
            return format!("oauth: signed in for {stored_url}, not the configured URL — {hint}")
        }
        Err(e) => return format!("oauth: stored sign-in unreadable ({e}) — {hint}"),
    };
    let Some(creds) = &record.credentials else {
        return format!("oauth: not signed in — {hint}");
    };
    // Read only the timing fields, through JSON, so no token value is ever handled here.
    let value = serde_json::to_value(creds).unwrap_or_default();
    let token = &value["token_response"];
    let has_refresh = token["refresh_token"].is_string();
    let expiry = match (
        token["expires_in"].as_u64(),
        value["token_received_at"].as_u64(),
    ) {
        (Some(expires_in), Some(at)) => {
            let left = (at + expires_in).saturating_sub(now_secs());
            if left == 0 {
                if has_refresh {
                    "access token expired; refreshes on next use".to_string()
                } else {
                    format!("access token expired, no refresh token — {hint}")
                }
            } else {
                format!("access token valid for {}", human_duration(left))
            }
        }
        _ => "access token expiry unknown".to_string(),
    };
    format!(
        "oauth: signed in via {} ({expiry})",
        record.authorization_server
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn record(server: &str, url: &str) -> CredentialRecord {
        let metadata: AuthorizationMetadata = serde_json::from_value(serde_json::json!({
            "authorization_endpoint": "https://auth.example/authorize",
            "token_endpoint": "https://auth.example/token",
        }))
        .unwrap();
        let token = serde_json::from_value(serde_json::json!({
            "access_token": "SECRET-ACCESS",
            "token_type": "Bearer",
            "expires_in": 3600,
            "refresh_token": "SECRET-REFRESH",
        }))
        .unwrap();
        CredentialRecord {
            version: RECORD_VERSION,
            server: server.into(),
            url: canonical_url(url).unwrap().to_string(),
            authorization_server: "https://auth.example".into(),
            metadata,
            client_id: "cid".into(),
            client_secret: Some("SECRET-CLIENT".into()),
            redirect_uri: "http://127.0.0.1:1/callback".into(),
            scopes: vec!["read".into()],
            credentials: Some(StoredCredentials::new(
                "cid".into(),
                Some(token),
                vec!["read".into()],
                Some(now_secs()),
            )),
        }
    }

    fn store() -> (tempfile::TempDir, AuthStore) {
        let tmp = tempfile::tempdir().unwrap();
        let store = AuthStore::new(tmp.path().join("bee").join("mcp-auth"));
        (tmp, store)
    }

    #[test]
    fn auth_dir_follows_xdg_state_home_then_home() {
        assert_eq!(
            auth_dir_from(Some(OsStr::new("/x/state")), Some(OsStr::new("/h"))),
            Some(PathBuf::from("/x/state/bee/mcp-auth"))
        );
        assert_eq!(
            auth_dir_from(Some(OsStr::new("")), Some(OsStr::new("/h"))),
            Some(PathBuf::from("/h/.local/state/bee/mcp-auth"))
        );
        assert_eq!(auth_dir_from(None, None), None);
    }

    #[test]
    fn written_file_and_directory_are_private() {
        let (_tmp, store) = store();
        let r = record("linear", "https://mcp.linear.app/mcp");
        store.write(&r).unwrap();
        let file = store.dir().join("linear.json");
        assert_eq!(
            std::fs::metadata(&file).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            std::fs::metadata(store.dir()).unwrap().permissions().mode() & 0o777,
            0o700
        );
        let back = store.read("linear").unwrap().unwrap();
        assert_eq!(back.client_id, "cid");
        assert_eq!(back.client_secret.as_deref(), Some("SECRET-CLIENT"));
    }

    #[test]
    fn broader_directory_permissions_are_tightened_and_a_readable_file_is_refused() {
        let (_tmp, store) = store();
        store.write(&record("s", "https://a.test/mcp")).unwrap();
        std::fs::set_permissions(store.dir(), std::fs::Permissions::from_mode(0o755)).unwrap();
        store.read("s").unwrap();
        assert_eq!(
            std::fs::metadata(store.dir()).unwrap().permissions().mode() & 0o777,
            0o700
        );
        let file = store.dir().join("s.json");
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();
        let err = store.read("s").unwrap_err();
        assert!(err.to_string().contains("readable by other users"), "{err}");
    }

    #[test]
    fn write_replaces_atomically_and_leaves_no_temporary() {
        let (_tmp, store) = store();
        let mut r = record("s", "https://a.test/mcp");
        store.write(&r).unwrap();
        let file = store.dir().join("s.json");
        let before = std::fs::read(&file).unwrap();
        // A second name for the old inode: an in-place write would change what it reads too.
        let other = store.dir().join("old-inode");
        std::fs::hard_link(&file, &other).unwrap();
        r.client_id = "second".into();
        store.write(&r).unwrap();
        assert_eq!(
            std::fs::read(&other).unwrap(),
            before,
            "old inode untouched"
        );
        std::fs::remove_file(&other).unwrap();
        assert_eq!(store.read("s").unwrap().unwrap().client_id, "second");
        let leftovers: Vec<_> = std::fs::read_dir(store.dir())
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .filter(|n| n.ends_with(".tmp"))
            .collect();
        assert!(leftovers.is_empty(), "{leftovers:?}");
    }

    #[test]
    fn a_hard_linked_record_is_refused() {
        let (_tmp, store) = store();
        store.write(&record("s", "https://a.test/mcp")).unwrap();
        std::fs::hard_link(store.dir().join("s.json"), store.dir().join("alias")).unwrap();
        assert!(store.read("s").is_err());
    }

    #[test]
    fn changing_the_url_invalidates_the_sign_in() {
        let (_tmp, store) = store();
        store
            .write(&record("s", "https://A.test:443/mcp#frag"))
            .unwrap();
        // Canonicalisation: host case, default port, and fragment do not change the key.
        assert!(matches!(
            store
                .lookup("s", &canonical_url("https://a.test/mcp").unwrap())
                .unwrap(),
            Lookup::Present(_)
        ));
        assert!(matches!(
            store
                .lookup("s", &canonical_url("https://a.test/other").unwrap())
                .unwrap(),
            Lookup::UrlChanged { .. }
        ));
        assert!(matches!(
            store
                .lookup("t", &canonical_url("https://a.test/mcp").unwrap())
                .unwrap(),
            Lookup::Missing
        ));
    }

    #[test]
    fn symlinked_record_or_directory_is_refused() {
        let (tmp, store) = store();
        store.write(&record("s", "https://a.test/mcp")).unwrap();
        // A symlinked record: reads refuse it, writes refuse to replace it, the target is untouched.
        let target = tmp.path().join("elsewhere.json");
        std::fs::write(&target, b"untouched").unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::remove_file(store.dir().join("s.json")).unwrap();
        std::os::unix::fs::symlink(&target, store.dir().join("s.json")).unwrap();
        let err = store.read("s").unwrap_err();
        assert!(err.to_string().contains("symlink"), "{err}");
        assert!(store.write(&record("s", "https://a.test/mcp")).is_err());
        assert_eq!(std::fs::read(&target).unwrap(), b"untouched");

        // A symlinked credential directory.
        let real = tmp.path().join("real-dir");
        std::fs::create_dir(&real).unwrap();
        let linked = AuthStore::new(tmp.path().join("bee").join("linked"));
        std::os::unix::fs::symlink(&real, linked.dir()).unwrap();
        assert!(linked.read("s").is_err());
        assert!(linked.write(&record("s", "https://a.test/mcp")).is_err());
        assert_eq!(std::fs::read_dir(&real).unwrap().count(), 0);
    }

    #[test]
    fn remove_reports_whether_anything_was_there() {
        let (_tmp, store) = store();
        assert!(!store.remove("s").unwrap());
        store.write(&record("s", "https://a.test/mcp")).unwrap();
        assert!(store.remove("s").unwrap());
        assert!(store.read("s").unwrap().is_none());
    }

    #[test]
    fn invalid_server_names_never_become_paths() {
        let (_tmp, store) = store();
        assert!(store.read("../x").is_err());
        assert!(store.remove("a/b").is_err());
    }

    #[test]
    fn debug_and_status_never_show_secrets() {
        let (tmp, store) = store();
        let r = record("s", "https://a.test/mcp");
        let debug = format!("{r:?}");
        for secret in ["SECRET-ACCESS", "SECRET-REFRESH", "SECRET-CLIENT"] {
            assert!(!debug.contains(secret), "{debug}");
        }
        store.write(&r).unwrap();
        let cfg: McpServerConfig = toml::from_str(
            r#"
            name = "s"
            transport = "streamable_http"
            url = "https://a.test/mcp"
            auth = "oauth"
            "#,
        )
        .unwrap();
        let status = describe_auth(&cfg, Some(store.dir()));
        assert!(
            status.starts_with("oauth: signed in via https://auth.example"),
            "{status}"
        );
        assert!(status.contains("valid for"), "{status}");
        for secret in ["SECRET-ACCESS", "SECRET-REFRESH", "SECRET-CLIENT"] {
            assert!(!status.contains(secret), "{status}");
        }
        let missing = describe_auth(&cfg, Some(&tmp.path().join("nowhere")));
        assert!(missing.contains("bee mcp login s"), "{missing}");
    }

    #[test]
    fn session_origin_restriction_refuses_other_origins() {
        let policy = McpPolicy {
            enabled: true,
            allowed_domains: vec![
                super::super::policy::DomainPattern::try_from("auth.example".to_string()).unwrap(),
                super::super::policy::DomainPattern::try_from("evil.example".to_string()).unwrap(),
                super::super::policy::DomainPattern::try_from("127.0.0.1".to_string()).unwrap(),
                super::super::policy::DomainPattern::try_from("localhost".to_string()).unwrap(),
            ],
            ..Default::default()
        };
        let http = PolicyOAuthHttp::new(&policy, Some(Url::parse("https://auth.example").unwrap()))
            .unwrap();
        assert!(http
            .check(&Url::parse("https://auth.example/token").unwrap())
            .is_ok());
        assert!(http
            .check(&Url::parse("https://evil.example/token").unwrap())
            .unwrap_err()
            .contains("recorded at sign-in"));
        assert!(http
            .check(&Url::parse("https://auth.example:8443/token").unwrap())
            .is_err());
        // Plain HTTP on a non-loopback OAuth endpoint is refused even if allowed_domains lists it.
        let login = PolicyOAuthHttp::with_resolver(
            &policy,
            None,
            Some(Url::parse("https://auth.example/mcp").unwrap()),
            Arc::new(SystemMcpResolver),
        )
        .unwrap();
        assert!(login
            .check(&Url::parse("http://auth.example/token").unwrap())
            .unwrap_err()
            .contains("must use https"));
        // Pivoting from a public MCP server to loopback/non-public IP is refused even when
        // 127.0.0.1 and localhost are in allowed_domains.
        assert!(login
            .check(&Url::parse("http://127.0.0.1:8080/token").unwrap())
            .unwrap_err()
            .contains("non-public IP"));
        assert!(login
            .check(&Url::parse("http://localhost:8080/token").unwrap())
            .unwrap_err()
            .contains("loopback host"));
        // Pinning the origin locks down all subsequent requests.
        login.pin_origin(Url::parse("https://auth.example/token").unwrap());
        assert!(login
            .check(&Url::parse("https://evil.example/token").unwrap())
            .is_err());
        assert!(login
            .check(&Url::parse("https://auth.example/token").unwrap())
            .is_ok());
        // The domain gate applies even without an origin restriction.
        let unpinned = PolicyOAuthHttp::new(&policy, None).unwrap();
        assert!(unpinned
            .check(&Url::parse("https://not-allowed.example/x").unwrap())
            .is_err());
    }

    #[tokio::test]
    async fn oauth_http_blocks_dns_to_loopback_and_metadata_ips() {
        use std::net::{SocketAddr, TcpListener};
        use std::sync::atomic::AtomicUsize;

        struct StaticResolver(Vec<SocketAddr>);
        impl McpHostResolver for StaticResolver {
            fn resolve(
                &self,
                _host: &str,
            ) -> std::pin::Pin<
                Box<dyn std::future::Future<Output = Result<Vec<SocketAddr>, String>> + Send + '_>,
            > {
                let addrs = self.0.clone();
                Box::pin(async move { Ok(addrs) })
            }
        }

        let sentinel = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = sentinel.local_addr().unwrap().port();
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_bg = hits.clone();
        let _ = sentinel.set_nonblocking(true);
        let handle = std::thread::spawn(move || {
            let deadline = std::time::Instant::now() + Duration::from_millis(300);
            while std::time::Instant::now() < deadline {
                if sentinel.accept().is_ok() {
                    hits_bg.fetch_add(1, Ordering::SeqCst);
                }
                std::thread::sleep(Duration::from_millis(5));
            }
        });

        let policy = McpPolicy {
            enabled: true,
            allowed_domains: vec![super::super::policy::DomainPattern::try_from(
                "*.partner.example".to_string(),
            )
            .unwrap()],
            ..Default::default()
        };
        let http = PolicyOAuthHttp::with_resolver(
            &policy,
            None,
            Some(Url::parse("https://mcp.partner.example/mcp").unwrap()),
            Arc::new(StaticResolver(vec![SocketAddr::from((
                [127, 0, 0, 1],
                port,
            ))])),
        )
        .unwrap();
        let req = http::Request::builder()
            .method(http::Method::GET)
            .uri(format!(
                "https://rebind.partner.example:{port}/.well-known/oauth-authorization-server"
            ))
            .body(Vec::new())
            .unwrap();
        let err = http
            .execute_request(
                req,
                OAuthHttpRedirectPolicy::Follow,
                Some(Duration::from_secs(2)),
            )
            .await
            .unwrap_err();
        let _ = handle.join();
        assert_eq!(
            hits.load(Ordering::SeqCst),
            0,
            "OAuth HTTP client must never connect to a DNS-resolved loopback IP ({err})"
        );
    }

    #[test]
    fn constant_time_eq_matches_only_equal_strings() {
        assert!(constant_time_eq("abc", "abc"));
        assert!(!constant_time_eq("abc", "abd"));
        assert!(!constant_time_eq("abc", "abcd"));
    }
}
