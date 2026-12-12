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
