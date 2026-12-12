//! `git_push` (`.scratch/forge-tools/PRD.md` slice 06): the one tool that hands the GitHub token to
//! git.
//!
//! Local commits stay in `bash` (they need no token), but `bash` children are credential-stripped,
//! so pushing goes through here. The tool resolves the branch and the remote on the host, refuses
//! protected branches, then execs `bee git-push-worker` through the sandbox with the token on stdin
//! ([`crate::forge::push`]); git gets the token from an askpass reading an inherited pipe. A push of
//! commits the remote already has reports `changed: false`.

use serde::Deserialize;
use serde_json::{json, Value};

use crate::forge::creds;
use crate::forge::push::{PushRequest, PushResponse};
use crate::provider::{Provenance, ToolSchema};
use crate::sandbox::Sandbox;
use crate::tools::runtime::{
    EffectClass, ToolContext, ToolFailure, TypedOutput, TypedTool, TypedToolAdapter,
};
use crate::tools::Tool;

/// Branches `git_push` never pushes to (plus the remote's default branch).
pub const PROTECTED_BRANCHES: &[&str] = &["main", "master", "release/*"];

const GIT_CAP: usize = 64 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PushArgs {
    #[serde(default)]
    pub branch: Option<String>,
    #[serde(default)]
    pub remote: Option<String>,
    #[serde(default)]
    pub dir: Option<String>,
    #[serde(default = "yes")]
    pub set_upstream: bool,
    #[serde(default)]
    pub force_with_lease: bool,
}

fn yes() -> bool {
    true
}

/// `owner/repo` of a github.com remote URL (https, `git@github.com:`, or `ssh://`).
pub fn github_slug(url: &str) -> Option<(String, String)> {
    let url = url.trim();
    let rest = url
        .strip_prefix("https://github.com/")
        .or_else(|| url.strip_prefix("http://github.com/"))
        .or_else(|| url.strip_prefix("git@github.com:"))
        .or_else(|| url.strip_prefix("ssh://git@github.com/"))
        .or_else(|| {
            url.strip_prefix("https://")
                .and_then(|r| r.split_once('@'))
                .and_then(|(_, r)| r.strip_prefix("github.com/"))
        })?;
    let rest = rest.trim_end_matches('/').trim_end_matches(".git");
    let (owner, repo) = rest.split_once('/')?;
    let ok = |s: &str| {
        !s.is_empty()
            && s.chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    };
    (ok(owner) && ok(repo) && !repo.contains('/')).then(|| (owner.to_string(), repo.to_string()))
}

/// Whether `branch` matches a protected pattern (`*` matches the rest).
pub fn is_protected(branch: &str, extra_default: Option<&str>) -> bool {
    PROTECTED_BRANCHES
        .iter()
        .any(|p| match p.strip_suffix('*') {
            Some(prefix) => branch.starts_with(prefix),
            None => branch == *p,
        })
        || extra_default == Some(branch)
}

fn valid_name(s: &str) -> bool {
    !s.is_empty()
        && !s.starts_with('-')
        && !s.contains("..")
        && !s.ends_with('/')
        && !s.ends_with(".lock")
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '-' | '_' | '.' | '+'))
}

async fn git(sandbox: &Sandbox, dir: Option<&str>, args: &[&str]) -> Result<String, String> {
    let mut full: Vec<String> = Vec::new();
    if let Some(d) = dir {
        full.push("-C".into());
        full.push(d.into());
    }
    full.extend(args.iter().map(|s| s.to_string()));
    let res = crate::tools::exec::run_child(sandbox, "git", &full, None, GIT_CAP).await;
    if res.is_error {
        Err(res.content.trim().chars().take(400).collect())
    } else {
        Ok(res.content.trim().to_string())
    }
}

pub struct GitPush;

#[async_trait::async_trait]
impl TypedTool for GitPush {
    type Input = PushArgs;
    type Output = Value;

    fn name(&self) -> &'static str {
        "git_push"
    }
    fn effect_class(&self) -> EffectClass {
        EffectClass::ExternalEffect
    }
    fn schema(&self) -> ToolSchema {
        ToolSchema {
            name: "git_push".into(),
            description: "Push a local branch to its GitHub remote using the operator's GitHub \
                credential (bash children have no credentials, so `git push` in bash fails). \
                Commit with bash first. Refuses main, master, release/*, and the remote's default \
                branch: push a feature branch and open a PR with gh_ensure_pr. Pushing commits the \
                remote already has reports unchanged. A rejected (non-fast-forward) push is never \
                forced unless force_with_lease is true."
                .into(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "branch": {"type": "string", "description": "Local branch to push. Default: the current branch."},
                    "remote": {"type": "string", "description": "Remote name. Default: origin."},
                    "dir": {"type": "string", "description": "Repository directory. Default: the working directory."},
                    "set_upstream": {"type": "boolean", "description": "Track the pushed branch. Default true."},
                    "force_with_lease": {"type": "boolean", "description": "Overwrite the remote branch only if it is where we last saw it. Default false."}
                },
                "additionalProperties": false
            }),
        }
    }

    async fn execute(
        &self,
        a: PushArgs,
        _ctx: &ToolContext,
        sandbox: &Sandbox,
    ) -> Result<TypedOutput<Value>, ToolFailure> {
        const TOOL: &str = "git_push";
        let dir = a.dir.as_deref();
        let remote = a.remote.clone().unwrap_or_else(|| "origin".into());
        if !valid_name(&remote) || remote.contains('/') {
            return Err(ToolFailure::invalid_args(
                TOOL,
                "remote must be a remote name, e.g. origin",
            ));
        }
        let branch = match &a.branch {
            Some(b) => b.trim().trim_start_matches("refs/heads/").to_string(),
            None => git(sandbox, dir, &["rev-parse", "--abbrev-ref", "HEAD"])
                .await
                .map_err(|e| {
                    ToolFailure::precondition(
                        format!("not a git repository, or no commits: {e}"),
                        "Pass dir, or commit first.",
                    )
                })?,
        };
        if branch == "HEAD" {
            return Err(ToolFailure::precondition(
                "HEAD is detached",
                "Create a branch first: git switch -c <name>.",
            ));
        }
        if !valid_name(&branch) {
            return Err(ToolFailure::invalid_args(
                TOOL,
                format!("`{branch}` is not a branch name"),
            ));
        }
        git(
            sandbox,
            dir,
            &["rev-parse", "--verify", &format!("refs/heads/{branch}")],
        )
        .await
        .map_err(|_| {
            ToolFailure::precondition(
                format!("no local branch `{branch}`"),
                "Check the name with `git branch`.",
            )
        })?;
        let url = git(sandbox, dir, &["remote", "get-url", &remote])
            .await
            .map_err(|_| {
                ToolFailure::precondition(format!("no remote `{remote}`"), "Check `git remote -v`.")
            })?;
        let (owner, repo) = github_slug(&url).ok_or_else(|| {
            ToolFailure::invalid_args(
                TOOL,
                format!("remote `{remote}` is not a github.com repository; git_push only pushes to GitHub"),
            )
        })?;
        let default = git(
            sandbox,
            dir,
            &[
                "symbolic-ref",
                "--short",
                &format!("refs/remotes/{remote}/HEAD"),
            ],
        )
        .await
        .ok()
        .and_then(|s| s.split_once('/').map(|(_, b)| b.to_string()));
        if is_protected(&branch, default.as_deref()) {
            return Err(ToolFailure::not_granted(
                format!("git_push refuses protected branch `{branch}`"),
                Some("Push a feature branch, then open a PR with gh_ensure_pr.".into()),
            ));
        }
        let token = creds::github()
            .await
            .map_err(|e| ToolFailure::unavailable(e, Some(creds::GITHUB_HINT.into())))?
            .credential
            .secret;
        let req = PushRequest {
            token,
            dir: a.dir.clone(),
            remote: remote.clone(),
            branch: branch.clone(),
            push_url: format!("https://github.com/{owner}/{repo}.git"),
            set_upstream: a.set_upstream,
            force_with_lease: a.force_with_lease,
        };
        let body = serde_json::to_vec(&req)
            .map_err(|e| ToolFailure::execution_failed(format!("encoding request: {e}"), false))?;
        drop(req);
        let exe = crate::tools::exec::bee_executable().map_err(|e| {
            ToolFailure::unavailable(format!("cannot locate bee executable: {e}"), None)
        })?;
        let res = crate::tools::exec::run_child(
            sandbox,
            &exe.to_string_lossy(),
            &["git-push-worker".to_string()],
            Some(body),
            256 * 1024,
        )
        .await;
        if res.is_error {
            // The push may have happened before the worker died.
            return Err(ToolFailure::outcome_unknown(format!(
                "git_push: worker failed: {}",
                res.content.chars().take(300).collect::<String>()
            )));
        }
        let resp: PushResponse = serde_json::from_str(&res.content).map_err(|_| {
            ToolFailure::outcome_unknown("git_push: unreadable worker output; check the remote")
        })?;
        let out = resp.output.trim().to_string();
        let slug = format!("{owner}/{repo}");
        if resp.exit_code != 0 {
            let lower = out.to_ascii_lowercase();
            return Err(if lower.contains("stale info") {
                ToolFailure::precondition(
                        format!("force_with_lease refused: bee has no current record of `{remote}/{branch}`:\n{out}"),
                        "The lease only protects commits you have seen. Fetch the branch first (git fetch <remote> <branch>), check what it holds, then push again.",
                    )
            } else if lower.contains("rejected") || lower.contains("non-fast-forward") {
                ToolFailure::precondition(
                    format!("push of `{branch}` to {slug} was rejected:\n{out}"),
                    "The remote has commits you lack: fetch and rebase (bash), then push again. Use force_with_lease only to overwrite your own branch.",
                )
            } else if lower.contains("authentication failed")
                || lower.contains("403")
                || lower.contains("permission")
            {
                creds::forget_github();
                ToolFailure::not_granted(
                    format!("GitHub refused the push of `{branch}` to {slug}:\n{out}"),
                    Some(
                        "The token needs push access (repo scope). `bee auth github` shows it."
                            .into(),
                    ),
                )
            } else {
                ToolFailure::execution_failed(
                    format!("git push failed ({}):\n{out}", resp.exit_code),
                    false,
                )
            });
        }
        let action = if out.contains("Everything up-to-date") {
            "unchanged"
        } else if out.contains("[new branch]") {
            "created"
        } else if out.contains("(forced update)") {
            "forced"
        } else {
            "updated"
        };
        let data = json!({
            "repo": slug, "remote": remote, "branch": branch, "action": action,
            "url": format!("https://github.com/{owner}/{repo}/tree/{branch}"),
        });
        let summary = format!(
            "pushed `{branch}` to {slug}: {action} (changed: {})\n{out}",
            action != "unchanged"
        );
        Ok(TypedOutput::ok(data, summary)
            .with_changed(action != "unchanged")
            .with_provenance(Provenance::Remote {
                source: format!("github:{slug}"),
            }))
    }
}

pub fn build() -> Box<dyn Tool> {
    Box::new(TypedToolAdapter(GitPush))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn github_slugs_parse_every_remote_form() {
        for u in [
            "https://github.com/o/r.git",
            "https://github.com/o/r",
            "git@github.com:o/r.git",
            "ssh://git@github.com/o/r.git",
            "https://x-access-token@github.com/o/r.git",
        ] {
            assert_eq!(github_slug(u), Some(("o".into(), "r".into())), "{u}");
        }
        assert_eq!(github_slug("https://gitlab.com/o/r.git"), None);
        assert_eq!(github_slug("https://github.com/o/r/extra"), None);
    }

    #[test]
    fn protected_branches_include_the_remote_default() {
        assert!(is_protected("main", None));
        assert!(is_protected("release/1.2", None));
        assert!(is_protected("trunk", Some("trunk")));
        assert!(!is_protected("feat/x", Some("trunk")));
        assert!(valid_name("feat/x-1.2"));
        assert!(!valid_name("-f"));
        assert!(!valid_name("a..b"));
        assert!(!valid_name("a b"));
    }
}
