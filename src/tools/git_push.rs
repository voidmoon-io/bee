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
use crate::forge::push::{GitOp, PushRequest, PushResponse};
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
    /// The call's time limit in seconds (#203); see [`network_timeout`].
    #[serde(default)]
    pub timeout_secs: Option<u64>,
}

fn yes() -> bool {
    true
}

/// The longest a `git_fetch`/`git_push` call may ask for: a large first fetch of a big repository
/// takes minutes, and the call ends when the network does anyway.
pub const MAX_NETWORK_TIMEOUT_SECS: u64 = 1800;

/// The time limit a `git_fetch`/`git_push` call asked for with `timeout_secs`, clamped to
/// `1..=MAX_NETWORK_TIMEOUT_SECS`; `None` keeps the session's ordinary tool limit (#203).
pub fn network_timeout(arguments: &Value) -> Option<std::time::Duration> {
    arguments
        .get("timeout_secs")
        .and_then(Value::as_u64)
        .map(|s| std::time::Duration::from_secs(s.clamp(1, MAX_NETWORK_TIMEOUT_SECS)))
}

const TIMEOUT_SCHEMA_DESCRIPTION: &str = "Time limit in seconds (max 1800). Default: the \
    session's ordinary tool limit, often 30s, too short for a first fetch of a large repository.";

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
                .filter(|(userinfo, _)| !userinfo.is_empty() && !userinfo.contains('/'))
                .and_then(|(_, r)| r.strip_prefix("github.com/"))
        })?;
    let rest = rest.trim_end_matches('/').trim_end_matches(".git");
    let (owner, repo) = rest.split_once('/')?;
    let ok = |s: &str| {
        !s.is_empty()
            && s != "."
            && s != ".."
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
    full.extend([
        "-c".into(),
        "core.hooksPath=/dev/null".into(),
        "-c".into(),
        "core.fsmonitor=false".into(),
        "-c".into(),
        "core.pager=cat".into(),
    ]);
    full.extend(args.iter().map(|s| s.to_string()));
    let res = crate::tools::exec::run_child(sandbox, "git", &full, None, GIT_CAP).await;
    if res.is_error {
        Err(res.content.trim().chars().take(400).collect())
    } else {
        Ok(res.content.trim().to_string())
    }
}

/// Runs `bee git-push-worker` through the sandbox with `req` (token included) on stdin.
async fn run_git_worker(
    sandbox: &Sandbox,
    tool: &str,
    req: PushRequest,
) -> Result<PushResponse, ToolFailure> {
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
        // The remote may have been changed before the worker died.
        return Err(ToolFailure::outcome_unknown(format!(
            "{tool}: worker failed: {}",
            res.content.chars().take(300).collect::<String>()
        )));
    }
    serde_json::from_str(&res.content).map_err(|_| {
        ToolFailure::outcome_unknown(format!(
            "{tool}: unreadable worker output; check the remote"
        ))
    })
}

/// The remote's `owner/repo` on github.com, from `git remote get-url`.
async fn github_remote(
    sandbox: &Sandbox,
    tool: &str,
    dir: Option<&str>,
    remote: &str,
) -> Result<(String, String), ToolFailure> {
    let url = git(sandbox, dir, &["remote", "get-url", remote])
        .await
        .map_err(|_| {
            ToolFailure::precondition(format!("no remote `{remote}`"), "Check `git remote -v`.")
        })?;
    github_slug(&url).ok_or_else(|| {
        ToolFailure::invalid_args(
            tool,
            format!(
                "remote `{remote}` is not a github.com repository; {tool} only works with GitHub"
            ),
        )
    })
}

pub struct GitPush;

#[async_trait::async_trait]
impl TypedTool for GitPush {
    type Input = PushArgs;
    type Output = Value;

    fn name(&self) -> &'static str {
        "git_push"
    }
    fn call_timeout(&self, arguments: &Value) -> Option<std::time::Duration> {
        network_timeout(arguments)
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
                    "force_with_lease": {"type": "boolean", "description": "Overwrite the remote branch only if it is where we last saw it. Default false."},
                    "timeout_secs": {"type": "integer", "minimum": 1, "maximum": MAX_NETWORK_TIMEOUT_SECS, "description": TIMEOUT_SCHEMA_DESCRIPTION}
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
        let (owner, repo) = github_remote(sandbox, TOOL, dir, &remote).await?;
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
            op: GitOp::Push,
            token,
            dir: a.dir.clone(),
            remote: remote.clone(),
            branch: branch.clone(),
            push_url: format!("https://github.com/{owner}/{repo}.git"),
            set_upstream: a.set_upstream,
            force_with_lease: a.force_with_lease,
        };
        let resp = run_git_worker(sandbox, TOOL, req).await?;
        let out = resp.output.trim().to_string();
        let slug = format!("{owner}/{repo}");
        if resp.exit_code != 0 {
            let lower = out.to_ascii_lowercase();
            return Err(
                if lower.contains("refused unsafe") || lower.contains("invalid push request") {
                    ToolFailure::not_granted(
                    format!("git_push refused unsafe repository configuration:\n{out}"),
                    Some(
                        "Remove untrusted url.*/credential.*/http.*/protocol.*/core.* overrides from .git/config before pushing."
                            .into(),
                    ),
                )
                } else if lower.contains("stale info") {
                    ToolFailure::precondition(
                        format!("force_with_lease refused: bee has no current record of `{remote}/{branch}`:\n{out}"),
                        "The lease only protects commits you have seen. Fetch the branch first with git_fetch, check what it holds, then push again.",
                    )
                } else if lower.contains("rejected") || lower.contains("non-fast-forward") {
                    ToolFailure::precondition(
                    format!("push of `{branch}` to {slug} was rejected:\n{out}"),
                    "The remote has commits you lack: git_fetch the branch, rebase onto it in bash, then push again. Use force_with_lease only to overwrite your own branch.",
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
                },
            );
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

// ── git_fetch ────────────────────────────────────────────────────────────────────────────────────

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FetchArgs {
    #[serde(default)]
    pub branch: Option<String>,
    #[serde(default)]
    pub remote: Option<String>,
    #[serde(default)]
    pub dir: Option<String>,
    /// The call's time limit in seconds (#203); see [`network_timeout`].
    #[serde(default)]
    pub timeout_secs: Option<u64>,
}

/// `refname sha` for every ref under `prefix`.
async fn refs_under(
    sandbox: &Sandbox,
    dir: Option<&str>,
    prefix: &str,
) -> std::collections::BTreeMap<String, String> {
    git(
        sandbox,
        dir,
        &["for-each-ref", "--format=%(refname) %(objectname)", prefix],
    )
    .await
    .unwrap_or_default()
    .lines()
    .filter_map(|l| l.split_once(' '))
    .map(|(r, s)| (r.to_string(), s.to_string()))
    .collect()
}

fn short(sha: &str) -> &str {
    sha.get(..12).unwrap_or(sha)
}

pub struct GitFetch;

#[async_trait::async_trait]
impl TypedTool for GitFetch {
    type Input = FetchArgs;
    type Output = Value;

    fn name(&self) -> &'static str {
        "git_fetch"
    }
    fn call_timeout(&self, arguments: &Value) -> Option<std::time::Duration> {
        network_timeout(arguments)
    }
    fn effect_class(&self) -> EffectClass {
        EffectClass::ConvergentWrite
    }
    fn schema(&self) -> ToolSchema {
        ToolSchema {
            name: "git_fetch".into(),
            description: "Fetch from a GitHub remote using the operator's GitHub credential (bash                 children have no credentials, so `git fetch` in bash fails for private repos and                 ssh remotes). Updates only the remote-tracking refs (origin/<branch>); it never                 touches your branches or working tree, so merge or rebase in bash afterwards.                 Reports which tracking refs moved and, for one branch, how far your local branch                 is ahead of or behind it."
                .into(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "branch": {"type": "string", "description": "Remote branch to fetch. Default: every branch."},
                    "remote": {"type": "string", "description": "Remote name. Default: origin."},
                    "dir": {"type": "string", "description": "Repository directory. Default: the working directory."},
                    "timeout_secs": {"type": "integer", "minimum": 1, "maximum": MAX_NETWORK_TIMEOUT_SECS, "description": TIMEOUT_SCHEMA_DESCRIPTION}
                },
                "additionalProperties": false
            }),
        }
    }

    async fn execute(
        &self,
        a: FetchArgs,
        _ctx: &ToolContext,
        sandbox: &Sandbox,
    ) -> Result<TypedOutput<Value>, ToolFailure> {
        const TOOL: &str = "git_fetch";
        let dir = a.dir.as_deref();
        let remote = a.remote.clone().unwrap_or_else(|| "origin".into());
        if !valid_name(&remote) || remote.contains('/') {
            return Err(ToolFailure::invalid_args(
                TOOL,
                "remote must be a remote name, e.g. origin",
            ));
        }
        let branch = a
            .branch
            .as_deref()
            .map(|b| b.trim().trim_start_matches("refs/heads/").to_string())
            .unwrap_or_default();
        if !branch.is_empty() && !valid_name(&branch) {
            return Err(ToolFailure::invalid_args(
                TOOL,
                format!("`{branch}` is not a branch name"),
            ));
        }
        git(sandbox, dir, &["rev-parse", "--git-dir"])
            .await
            .map_err(|e| {
                ToolFailure::precondition(format!("not a git repository: {e}"), "Pass dir.")
            })?;
        let (owner, repo) = github_remote(sandbox, TOOL, dir, &remote).await?;
        let slug = format!("{owner}/{repo}");
        let prefix = if branch.is_empty() {
            format!("refs/remotes/{remote}/")
        } else {
            format!("refs/remotes/{remote}/{branch}")
        };
        let before = refs_under(sandbox, dir, &prefix).await;
        // A public repository fetches without a credential, so a missing one is not fatal here.
        let token = match creds::github().await {
            Ok(c) => c.credential.secret,
            Err(_) => String::new(),
        };
        let had_token = !token.is_empty();
        let req = PushRequest {
            op: GitOp::Fetch,
            token,
            dir: a.dir.clone(),
            remote: remote.clone(),
            branch: branch.clone(),
            push_url: format!("https://github.com/{owner}/{repo}.git"),
            set_upstream: false,
            force_with_lease: false,
        };
        let resp = run_git_worker(sandbox, TOOL, req).await?;
        let out = resp.output.trim().to_string();
        if resp.exit_code != 0 {
            let lower = out.to_ascii_lowercase();
            return Err(
                if lower.contains("refused unsafe") || lower.contains("invalid push request") {
                    ToolFailure::not_granted(
                    format!("git_fetch refused unsafe repository configuration:\n{out}"),
                    Some(
                        "Remove untrusted url.*/credential.*/http.*/protocol.*/core.* overrides from .git/config before fetching."
                            .into(),
                    ),
                )
                } else if lower.contains("couldn't find remote ref") {
                    ToolFailure::precondition(
                    format!("{slug} has no branch `{branch}`"),
                    "Check the name with gh_list (kind: branches), or omit branch to fetch all.",
                )
                } else if lower.contains("authentication failed")
                    || lower.contains("could not read password")
                    || lower.contains("repository not found")
                    || lower.contains("403")
                {
                    if had_token {
                        creds::forget_github();
                    }
                    ToolFailure::not_granted(
                        format!("GitHub refused the fetch from {slug}:\n{out}"),
                        Some(if had_token {
                            "The token cannot read this repository. `bee auth github` shows it."
                                .into()
                        } else {
                            creds::GITHUB_HINT.into()
                        }),
                    )
                } else {
                    ToolFailure::execution_failed(
                        format!("git fetch failed ({}):\n{out}", resp.exit_code),
                        true,
                    )
                },
            );
        }
        let after = refs_under(sandbox, dir, &prefix).await;
        let mut moved = Vec::new();
        for (r, sha) in &after {
            let name = r
                .strip_prefix(&format!("refs/remotes/{remote}/"))
                .unwrap_or(r);
            match before.get(r) {
                Some(old) if old == sha => {}
                Some(old) => moved.push(json!({"branch": name, "from": old, "to": sha})),
                None => moved.push(json!({"branch": name, "from": null, "to": sha})),
            }
        }
        let changed = !moved.is_empty();
        let mut data = json!({
            "repo": slug, "remote": remote, "branches": after.len(), "moved": moved,
        });
        let mut summary = if branch.is_empty() {
            let new = moved.iter().filter(|m| m["from"].is_null()).count();
            format!(
                "fetched {} branch(es) from {slug}: {} updated, {new} new (changed: {changed})",
                after.len(),
                moved.len() - new
            )
        } else {
            let to = after.get(&prefix).map(String::as_str).unwrap_or("");
            data["branch"] = json!(branch);
            data["sha"] = json!(to);
            let what = match before.get(&prefix) {
                None => format!("new at {}", short(to)),
                Some(old) if old == to => format!("unchanged at {}", short(to)),
                Some(old) => format!("{} -> {}", short(old), short(to)),
            };
            format!("fetched `{remote}/{branch}` from {slug}: {what} (changed: {changed})")
        };
        for m in moved.iter().take(20).filter(|_| branch.is_empty()) {
            let from = m["from"].as_str().map(short).unwrap_or("new");
            let to = m["to"].as_str().map(short).unwrap_or("");
            summary.push_str(&format!(
                "\n  {remote}/{}: {from} -> {to}",
                m["branch"].as_str().unwrap_or("")
            ));
        }
        if branch.is_empty() && moved.len() > 20 {
            summary.push_str(&format!("\n  [{} more]", moved.len() - 20));
        }
        if !branch.is_empty()
            && git(
                sandbox,
                dir,
                &[
                    "rev-parse",
                    "--verify",
                    "-q",
                    &format!("refs/heads/{branch}"),
                ],
            )
            .await
            .is_ok()
        {
            if let Ok(counts) = git(
                sandbox,
                dir,
                &[
                    "rev-list",
                    "--left-right",
                    "--count",
                    &format!("refs/heads/{branch}...{prefix}"),
                ],
            )
            .await
            {
                let mut it = counts
                    .split_whitespace()
                    .filter_map(|n| n.parse::<u64>().ok());
                if let (Some(ahead), Some(behind)) = (it.next(), it.next()) {
                    data["ahead"] = json!(ahead);
                    data["behind"] = json!(behind);
                    summary.push_str(&format!(
                        "\nlocal `{branch}` is {ahead} ahead, {behind} behind `{remote}/{branch}`"
                    ));
                }
            }
        }
        Ok(TypedOutput::ok(data, summary)
            .with_changed(changed)
            .with_provenance(Provenance::Remote {
                source: format!("github:{slug}"),
            }))
    }
}

pub fn build_fetch() -> Box<dyn Tool> {
    Box::new(TypedToolAdapter(GitFetch))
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
        assert_eq!(
            github_slug("https://gitlab.example/user@github.com/o/r.git"),
            None
        );
        assert_eq!(github_slug("https://@github.com/o/r.git"), None);
        assert_eq!(github_slug("https://github.com/./r.git"), None);
        assert_eq!(github_slug("https://github.com/o/.."), None);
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
