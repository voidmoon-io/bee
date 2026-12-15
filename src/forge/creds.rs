//! Where the forge tools' credentials come from.
//!
//! **GitHub**, first match wins:
//! 1. `GH_TOKEN`, then `GITHUB_TOKEN` in bee's own environment;
//! 2. `gh auth token --hostname github.com` — the operator's existing `gh` login (which reads gh's
//!    keyring or `hosts.yml`).
//!
//! Resolved by the harness on the host, on first use, and held in memory for the process. The value
//! is never written anywhere by bee and never put in a child's environment: it reaches only
//! `bee forge-worker`'s stdin ([`super`]).

use std::sync::Mutex;
use std::time::Duration;

use super::{AuthScheme, Credential};

/// Where a GitHub credential was found, for `bee doctor` and error hints. Never the value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GithubSource {
    GhTokenEnv,
    GithubTokenEnv,
    GhCli,
}

impl GithubSource {
    pub const fn describe(self) -> &'static str {
        match self {
            GithubSource::GhTokenEnv => "GH_TOKEN",
            GithubSource::GithubTokenEnv => "GITHUB_TOKEN",
            GithubSource::GhCli => "gh auth token",
        }
    }
}

#[derive(Debug, Clone)]
pub struct GithubCredential {
    pub credential: Credential,
    pub source: GithubSource,
}

/// The hint every "no GitHub credential" failure carries.
pub const GITHUB_HINT: &str =
    "Run `gh auth login` (bee reuses the gh CLI's login), or set GH_TOKEN in bee's environment.";

static GITHUB: Mutex<Option<GithubCredential>> = Mutex::new(None);

/// The GitHub credential, resolving it on first use. `Err` explains what was tried.
pub async fn github() -> Result<GithubCredential, String> {
    if let Some(found) = GITHUB.lock().ok().and_then(|g| g.clone()) {
        return Ok(found);
    }
    let found = resolve_github(|k| std::env::var(k).ok(), gh_auth_token).await?;
    if let Ok(mut slot) = GITHUB.lock() {
        *slot = Some(found.clone());
    }
    Ok(found)
}

/// Drop the cached credential (after a `401`, so the next call re-reads `gh`'s current login).
pub fn forget_github() {
    if let Ok(mut slot) = GITHUB.lock() {
        *slot = None;
    }
}

/// Whether a GitHub credential is *likely* available, without running anything: an env token, or
/// `gh` on `PATH`. Used to decide whether to offer the GitHub tools by default.
pub fn github_probably_available() -> bool {
    let env_set = |k: &str| std::env::var(k).is_ok_and(|v| !v.trim().is_empty());
    env_set("GH_TOKEN") || env_set("GITHUB_TOKEN") || which("gh")
}

fn which(bin: &str) -> bool {
    std::env::var_os("PATH").is_some_and(|path| {
        std::env::split_paths(&path).any(|dir| {
            let p = dir.join(bin);
            p.is_file()
        })
    })
}

async fn resolve_github<E, F, Fut>(env: E, gh: F) -> Result<GithubCredential, String>
where
    E: Fn(&str) -> Option<String>,
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = Result<String, String>>,
{
    for (var, source) in [
        ("GH_TOKEN", GithubSource::GhTokenEnv),
        ("GITHUB_TOKEN", GithubSource::GithubTokenEnv),
    ] {
        if let Some(v) = env(var)
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
        {
            return Ok(GithubCredential {
                credential: Credential {
                    secret: v,
                    scheme: AuthScheme::Bearer,
                },
                source,
            });
        }
    }
    match gh().await {
        Ok(token) => Ok(GithubCredential {
            credential: Credential {
                secret: token,
                scheme: AuthScheme::Bearer,
            },
            source: GithubSource::GhCli,
        }),
        Err(why) => Err(format!(
            "no GitHub credential: GH_TOKEN and GITHUB_TOKEN are unset and {why}. {GITHUB_HINT}"
        )),
    }
}

/// `gh auth token --hostname github.com`, bounded to 10 s. Its stderr is summarized, never its
/// stdout (which is the token).
async fn gh_auth_token() -> Result<String, String> {
    let mut cmd = tokio::process::Command::new("gh");
    cmd.args(["auth", "token", "--hostname", "github.com"])
        .stdin(std::process::Stdio::null())
        .kill_on_drop(true);
    let out = match tokio::time::timeout(Duration::from_secs(10), cmd.output()).await {
        Err(_) => return Err("`gh auth token` timed out".into()),
        Ok(Err(e)) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err("the gh CLI is not installed".into())
        }
        Ok(Err(e)) => return Err(format!("`gh auth token` could not run ({e})")),
        Ok(Ok(out)) => out,
    };
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let first = stderr.lines().next().unwrap_or("").trim();
        let first: String = first.chars().take(200).collect();
        return Err(format!("`gh auth token` failed: {first}"));
    }
    let token = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if token.is_empty() || token.contains(char::is_whitespace) {
        return Err("`gh auth token` printed no usable token".into());
    }
    Ok(token)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env_of(pairs: &'static [(&'static str, &'static str)]) -> impl Fn(&str) -> Option<String> {
        move |k| {
            pairs
                .iter()
                .find(|(n, _)| *n == k)
                .map(|(_, v)| v.to_string())
        }
    }

    #[tokio::test]
    async fn gh_token_env_wins_and_gh_is_not_run() {
        let got = resolve_github(
            env_of(&[("GH_TOKEN", " a "), ("GITHUB_TOKEN", "b")]),
            || async { panic!("gh must not run when an env token exists") },
        )
        .await
        .unwrap();
        assert_eq!(got.credential.secret, "a");
        assert_eq!(got.source, GithubSource::GhTokenEnv);
    }

    #[tokio::test]
    async fn empty_env_falls_through_to_gh() {
        let got = resolve_github(env_of(&[("GH_TOKEN", "  ")]), || async {
            Ok("gho_x".to_string())
        })
        .await
        .unwrap();
        assert_eq!(got.source, GithubSource::GhCli);
        assert_eq!(got.credential.secret, "gho_x");
    }

    #[tokio::test]
    async fn failure_names_what_was_tried_and_how_to_fix() {
        let err = resolve_github(env_of(&[]), || async {
            Err("the gh CLI is not installed".to_string())
        })
        .await
        .unwrap_err();
        assert!(err.contains("GH_TOKEN"));
        assert!(err.contains("gh CLI is not installed"));
        assert!(err.contains("gh auth login"));
    }
}

// ── Linear ───────────────────────────────────────────────────────────────────────────────────────
//
// The `bee mcp login linear` OAuth token is audience-bound to mcp.linear.app: api.linear.app answers
// it with 401 (checked 2026-12-12). The GraphQL API needs a personal API key.

/// Where a Linear credential was found. Never the value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinearSource {
    ApiKeyEnv,
    KeyFile,
}

impl LinearSource {
    pub const fn describe(self) -> &'static str {
        match self {
            LinearSource::ApiKeyEnv => "LINEAR_API_KEY",
            LinearSource::KeyFile => "the key saved by `bee auth linear`",
        }
    }
}

#[derive(Debug, Clone)]
pub struct LinearCredential {
    pub credential: Credential,
    pub source: LinearSource,
}

/// The hint every "no Linear credential" failure carries.
pub const LINEAR_HINT: &str =
    "Create a personal API key in Linear (Settings → Security & access → \
Personal API keys), then run `bee auth linear` and paste it, or set LINEAR_API_KEY.";

/// `$XDG_STATE_HOME/bee/auth/linear-api-key` (else `~/.local/state/…`).
pub fn linear_key_path() -> Option<std::path::PathBuf> {
    use std::path::PathBuf;
    if let Some(x) = std::env::var_os("XDG_STATE_HOME").filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(x).join("bee/auth/linear-api-key"));
    }
    std::env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .map(|h| PathBuf::from(h).join(".local/state/bee/auth/linear-api-key"))
}

fn credential_for(key: String) -> Credential {
    // Personal keys (`lin_api_…`) go in the header as-is; anything else is an OAuth token.
    let scheme = if key.starts_with("lin_api_") {
        AuthScheme::Raw
    } else {
        AuthScheme::Bearer
    };
    Credential {
        secret: key,
        scheme,
    }
}

const MAX_LINEAR_KEY_FILE_BYTES: u64 = 4096;
static NEXT_KEY_TMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Read the key file, refusing one that is not a private regular file of ours.
///
/// Opens with `O_NOFOLLOW | O_CLOEXEC` and validates ownership/mode via `fstat` on the opened
/// descriptor (with a bounded read) to eliminate symlink/swap TOCTOU races.
pub fn read_linear_key_file(path: &std::path::Path) -> Result<Option<String>, String> {
    use std::io::Read;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

    let file = match std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
    {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
            return Err(format!(
                "{} must be a regular file owned by you",
                path.display()
            ));
        }
        Err(e) => return Err(format!("cannot read {}: {e}", path.display())),
    };
    let meta = file
        .metadata()
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    // SAFETY: geteuid has no preconditions.
    let me = unsafe { libc::geteuid() };
    if !meta.file_type().is_file() || meta.uid() != me {
        return Err(format!(
            "{} must be a regular file owned by you",
            path.display()
        ));
    }
    if meta.mode() & 0o077 != 0 {
        return Err(format!(
            "{} is readable by other users (mode {:o}); revoke the key in Linear and save a new one",
            path.display(),
            meta.mode() & 0o777
        ));
    }
    let mut bytes = Vec::new();
    file.take(MAX_LINEAR_KEY_FILE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    if bytes.len() as u64 > MAX_LINEAR_KEY_FILE_BYTES {
        return Err(format!(
            "{} exceeds maximum key file size ({MAX_LINEAR_KEY_FILE_BYTES} bytes)",
            path.display()
        ));
    }
    let text =
        String::from_utf8(bytes).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    Ok(Some(text.trim().to_string()).filter(|k| !k.is_empty()))
}

/// Save `key` to the key file: a fresh 0600 file in a 0700 directory, renamed into place.
pub fn save_linear_key(path: &std::path::Path, key: &str) -> Result<(), String> {
    use std::io::Write;
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
    let dir = path.parent().ok_or("key path has no directory")?;
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .map_err(|e| format!("creating {}: {e}", dir.display()))?;
    let seq = NEXT_KEY_TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let tmp = path.with_extension(format!("tmp{}.{seq}", std::process::id()));
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)
        .map_err(|e| format!("writing {}: {e}", tmp.display()))?;
    if let Err(e) = f
        .write_all(key.trim().as_bytes())
        .and_then(|()| f.sync_all())
    {
        drop(f);
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("writing {}: {e}", tmp.display()));
    }
    drop(f);
    if let Err(e) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("saving {}: {e}", path.display()));
    }
    Ok(())
}

/// Whether a Linear credential is likely available without reading it: the env var, or a saved key.
pub fn linear_probably_available() -> bool {
    std::env::var("LINEAR_API_KEY").is_ok_and(|v| !v.trim().is_empty())
        || linear_key_path().is_some_and(|p| p.is_file())
}

/// The Linear credential: `LINEAR_API_KEY`, else the key file.
pub fn linear() -> Result<LinearCredential, String> {
    if let Some(key) = std::env::var("LINEAR_API_KEY")
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
    {
        return Ok(LinearCredential {
            credential: credential_for(key),
            source: LinearSource::ApiKeyEnv,
        });
    }
    let path = linear_key_path().ok_or_else(|| format!("no Linear credential. {LINEAR_HINT}"))?;
    match read_linear_key_file(&path)? {
        Some(key) => Ok(LinearCredential {
            credential: credential_for(key),
            source: LinearSource::KeyFile,
        }),
        None => Err(format!(
            "no Linear credential: LINEAR_API_KEY is unset and {} does not exist. {LINEAR_HINT}",
            path.display()
        )),
    }
}

#[cfg(test)]
mod linear_tests {
    use super::*;

    #[test]
    fn key_file_round_trips_privately_and_refuses_loose_modes() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("auth/linear-api-key");
        assert_eq!(read_linear_key_file(&path).unwrap(), None);
        save_linear_key(&path, " lin_api_abc \n").unwrap();
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            read_linear_key_file(&path).unwrap().as_deref(),
            Some("lin_api_abc")
        );
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(read_linear_key_file(&path)
            .unwrap_err()
            .contains("readable by other users"));
    }

    #[test]
    fn personal_keys_are_sent_raw_and_oauth_tokens_as_bearer() {
        assert_eq!(credential_for("lin_api_x".into()).scheme, AuthScheme::Raw);
        assert_eq!(
            credential_for("lin_oauth_x".into()).scheme,
            AuthScheme::Bearer
        );
    }

    #[test]
    fn key_file_rejects_symlinks_and_oversized_files() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let tmp = tempfile::tempdir().unwrap();
        let target = tmp.path().join("real-key");
        save_linear_key(&target, "lin_api_real").unwrap();
        let link = tmp.path().join("link-key");
        symlink(&target, &link).unwrap();
        assert!(read_linear_key_file(&link)
            .unwrap_err()
            .contains("must be a regular file"));

        let huge = tmp.path().join("huge-key");
        std::fs::write(&huge, "a".repeat(MAX_LINEAR_KEY_FILE_BYTES as usize + 16)).unwrap();
        std::fs::set_permissions(&huge, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(read_linear_key_file(&huge)
            .unwrap_err()
            .contains("exceeds maximum key file size"));
    }
}
