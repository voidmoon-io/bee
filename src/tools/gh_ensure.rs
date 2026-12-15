//! Convergent GitHub writes (`.scratch/forge-tools/PRD.md` slice 05): `gh_ensure_comment`,
//! `gh_ensure_issue`, `gh_ensure_pr`.
//!
//! Each tool states the end result instead of an action, like `write_file`: run it twice and the
//! second call reports `changed: false`. A comment or issue is found again by a hidden
//! `<!-- bee:<key> -->` marker in its body ([`super::remote_text::marker`]); a pull request is found by
//! its head branch. A write whose answer is lost is `outcome_unknown`, and a retry is safe, because
//! the retry finds what the first call made.

use serde::Deserialize;
use serde_json::{json, Map, Value};

use crate::forge::{ApiRequest, Method, Service};
use crate::provider::ToolSchema;
use crate::sandbox::Sandbox;
use crate::tools::forge::{
    apply_cursor, array_of, check, issue_target, json_of, next_cursor, remote, GithubApi,
};
use crate::tools::remote_text::{check_key, has_marker, marked, same_text};
use crate::tools::runtime::{
    EffectClass, ToolContext, ToolFailure, ToolFailureKind, TypedOutput, TypedTool,
    TypedToolAdapter,
};
use crate::tools::Tool;

/// The convergent GitHub write tools.
pub const GITHUB_ENSURE_TOOLS: &[&str] = &["gh_ensure_comment", "gh_ensure_issue", "gh_ensure_pr"];

/// Pages of 100 scanned when looking for a marked comment.
const MAX_COMMENT_PAGES: usize = 10;

fn s<'a>(v: &'a Value, k: &str) -> &'a str {
    v.get(k).and_then(Value::as_str).unwrap_or("")
}

/// A write whose worker failed may still have landed: never claim it did not.
fn lost(tool: &'static str, what: String) -> impl FnOnce(ToolFailure) -> ToolFailure {
    move |e| {
        if e.kind == ToolFailureKind::ExecutionFailed {
            ToolFailure::outcome_unknown(format!(
                "{tool}: {what}: {}. Retrying is safe: the retry finds what landed.",
                e.message
            ))
        } else {
            e
        }
    }
}

async fn send(
    api: &GithubApi,
    sandbox: &Sandbox,
    tool: &'static str,
    req: ApiRequest,
    what: &str,
) -> Result<Value, ToolFailure> {
    let resp = api
        .call(sandbox, vec![req])
        .await
        .map_err(lost(tool, what.to_string()))?;
    let r = check(&resp[0], what)?;
    Ok(r.json().cloned().unwrap_or(Value::Null))
}

/// Every item of a paginated list, up to `max_pages`; `true` when more pages were left unread.
async fn get_all(
    api: &GithubApi,
    sandbox: &Sandbox,
    first: ApiRequest,
    max_pages: usize,
    what: &str,
) -> Result<(Vec<Value>, bool), ToolFailure> {
    let mut items = Vec::new();
    let mut req = first.clone();
    for _ in 0..max_pages {
        let resp = api.call(sandbox, vec![req]).await?;
        check(&resp[0], what)?;
        items.extend(array_of(&resp[0]));
        match next_cursor(resp[0].link.as_deref()) {
            Some(c) => req = apply_cursor(first.clone(), &c)?,
            None => return Ok((items, false)),
        }
    }
    Ok((items, true))
}

fn delete(path: String) -> ApiRequest {
    ApiRequest {
        method: Method::Delete,
        ..ApiRequest::get(Service::Github, path)
    }
}

// ── gh_ensure_comment ────────────────────────────────────────────────────────────────────────────

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommentArgs {
    #[serde(rename = "ref")]
    pub target: String,
    pub key: String,
    #[serde(default)]
    pub body: Option<String>,
    #[serde(default)]
    pub absent: bool,
}

pub struct GhEnsureComment(pub GithubApi);

#[async_trait::async_trait]
impl TypedTool for GhEnsureComment {
    type Input = CommentArgs;
    type Output = Value;

    fn name(&self) -> &'static str {
        "gh_ensure_comment"
    }
    fn effect_class(&self) -> EffectClass {
        EffectClass::IdempotentAppend
    }
    fn schema(&self) -> ToolSchema {
        ToolSchema {
            name: "gh_ensure_comment".into(),
            description: "Make sure an issue or pull request has exactly one comment for `key` with \
                this `body`: creates it, updates it if the text differs, or reports unchanged. \
                Use it for status reports a run keeps current (CI summaries, review results, \
                progress) instead of posting a new comment each time. The key is stored as a hidden \
                `<!-- bee:key -->` marker. `absent: true` deletes the keyed comment."
                .into(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "ref": {"type": "string", "description": "The issue or PR: `owner/repo#12` or its URL."},
                    "key": {"type": "string", "description": "Names this comment across runs, e.g. \"ci-status\". Letters, digits, . _ : / -"},
                    "body": {"type": "string", "description": "Markdown body. Required unless absent."},
                    "absent": {"type": "boolean", "description": "Delete the keyed comment instead. Default false."}
                },
                "required": ["ref", "key"],
                "additionalProperties": false
            }),
        }
    }

    async fn execute(
        &self,
        a: CommentArgs,
        _ctx: &ToolContext,
        sandbox: &Sandbox,
    ) -> Result<TypedOutput<Value>, ToolFailure> {
        const TOOL: &str = "gh_ensure_comment";
        let (owner, repo, number) = issue_target(TOOL, &a.target)?;
        check_key(TOOL, &a.key)?;
        let body = match (&a.body, a.absent) {
            (_, true) => None,
            (Some(b), false) if !b.trim().is_empty() => Some(marked(b, &a.key)),
            _ => {
                return Err(ToolFailure::invalid_args(
                    TOOL,
                    "body is required (or pass absent: true)",
                ))
            }
        };
        let slug = format!("{owner}/{repo}#{number}");
        let list = ApiRequest::get(
            Service::Github,
            format!("/repos/{owner}/{repo}/issues/{number}/comments"),
        )
        .query("per_page", "100");
        let (comments, more) = get_all(&self.0, sandbox, list, MAX_COMMENT_PAGES, &slug).await?;
        let found: Vec<&Value> = comments
            .iter()
            .filter(|c| has_marker(s(c, "body"), &a.key))
            .collect();
        let existing = found.first().copied();
        let dupes = found.len().saturating_sub(1);
        let prov = remote(format!("github:{owner}/{repo}"));
        let mut data = json!({"repo": format!("{owner}/{repo}"), "number": number, "key": a.key});
        let (action, url) = match (existing, body) {
            (None, None) => {
                if more {
                    return Err(ToolFailure::precondition(
                        format!("{slug} has more than {} comments; bee read only the first {}, so it cannot confirm `{}` is absent", MAX_COMMENT_PAGES * 100, MAX_COMMENT_PAGES * 100, a.key),
                        "Check or delete the comment by hand.",
                    ));
                }
                ("absent", String::new())
            }
            (Some(c), None) => {
                let id = c.get("id").and_then(Value::as_u64).unwrap_or(0);
                send(
                    &self.0,
                    sandbox,
                    TOOL,
                    delete(format!("/repos/{owner}/{repo}/issues/comments/{id}")),
                    &format!("{slug} comment {id}"),
                )
                .await?;
                ("deleted", String::new())
            }
            (Some(c), Some(want)) if same_text(s(c, "body"), &want) => {
                data["comment_id"] = c.get("id").cloned().unwrap_or(Value::Null);
                ("unchanged", s(c, "html_url").to_string())
            }
            (Some(c), Some(want)) => {
                let id = c.get("id").and_then(Value::as_u64).unwrap_or(0);
                let v = send(
                    &self.0,
                    sandbox,
                    TOOL,
                    ApiRequest::patch_json(
                        Service::Github,
                        format!("/repos/{owner}/{repo}/issues/comments/{id}"),
                        json!({ "body": want }),
                    ),
                    &format!("{slug} comment {id}"),
                )
                .await?;
                data["comment_id"] = json!(id);
                ("updated", s(&v, "html_url").to_string())
            }
            (None, Some(want)) => {
                if more {
                    return Err(ToolFailure::precondition(
                        format!("{slug} has more than {} comments; bee read only the first {}, so it cannot rule out an existing `{}` comment", MAX_COMMENT_PAGES * 100, MAX_COMMENT_PAGES * 100, a.key),
                        "Post with a new key, or update the comment by hand.",
                    ));
                }
                let v = send(
                    &self.0,
                    sandbox,
                    TOOL,
                    ApiRequest::post_json(
                        Service::Github,
                        format!("/repos/{owner}/{repo}/issues/{number}/comments"),
                        json!({ "body": want }),
                    ),
                    &format!("{slug} new comment"),
                )
                .await?;
                data["comment_id"] = v.get("id").cloned().unwrap_or(Value::Null);
                ("created", s(&v, "html_url").to_string())
            }
        };
        data["action"] = json!(action);
        data["url"] = json!(url);
        let mut summary = format!(
            "{slug} comment `{}`: {action} (changed: {})",
            a.key,
            !matches!(action, "unchanged" | "absent")
        );
        if !url.is_empty() {
            summary.push_str(&format!("\nURL: {url}"));
        }
        if dupes > 0 {
            summary.push_str(&format!(
                "\n[{dupes} more comment(s) carry this key; only the oldest was used]"
            ));
        }
        Ok(TypedOutput::ok(data, summary)
            .with_changed(!matches!(action, "unchanged" | "absent"))
            .with_provenance(prov))
    }
}

// ── gh_ensure_issue ──────────────────────────────────────────────────────────────────────────────

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IssueArgs {
    pub repo: String,
    pub key: String,
    pub title: String,
    #[serde(default)]
    pub body: String,
    #[serde(default)]
    pub labels: Vec<String>,
    #[serde(default)]
    pub state: Option<String>,
}

pub struct GhEnsureIssue(pub GithubApi);

/// The issues in `found` (search hits and recent issues) that carry `key`'s marker, by number.
fn marked_issues(lists: &[Vec<Value>], key: &str) -> Vec<Value> {
    let mut out: Vec<Value> = Vec::new();
    for v in lists.iter().flatten() {
        if v.get("pull_request").is_some() || !has_marker(s(v, "body"), key) {
            continue;
        }
        let n = v.get("number").and_then(Value::as_u64);
        if !out
            .iter()
            .any(|o| o.get("number").and_then(Value::as_u64) == n)
        {
            out.push(v.clone());
        }
    }
    out
}

#[async_trait::async_trait]
impl TypedTool for GhEnsureIssue {
    type Input = IssueArgs;
    type Output = Value;

    fn name(&self) -> &'static str {
        "gh_ensure_issue"
    }
    fn effect_class(&self) -> EffectClass {
        EffectClass::IdempotentAppend
    }
    fn schema(&self) -> ToolSchema {
        ToolSchema {
            name: "gh_ensure_issue".into(),
            description: "Make sure a GitHub issue exists for `key` with this title and body: \
                creates it, or updates the one an earlier call made (title, body, missing labels, \
                state), or reports unchanged. Safe to call every run: it never files a duplicate. \
                The key is stored as a hidden `<!-- bee:key -->` marker in the body. Labels are \
                only added, never removed."
                .into(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "repo": {"type": "string", "description": "`owner/repo` or its URL."},
                    "key": {"type": "string", "description": "Names this issue across runs, e.g. \"finding/sqli-login\". Letters, digits, . _ : / -"},
                    "title": {"type": "string"},
                    "body": {"type": "string", "description": "Markdown body."},
                    "labels": {"type": "array", "items": {"type": "string"}, "description": "Labels the issue must have (existing repo labels)."},
                    "state": {"type": "string", "enum": ["open", "closed"], "description": "Leave out to keep the current state (new issues open)."}
                },
                "required": ["repo", "key", "title"],
                "additionalProperties": false
            }),
        }
    }

    async fn execute(
        &self,
        a: IssueArgs,
        _ctx: &ToolContext,
        sandbox: &Sandbox,
    ) -> Result<TypedOutput<Value>, ToolFailure> {
        const TOOL: &str = "gh_ensure_issue";
        let (owner, repo) = crate::forge::github::parse_repo(&a.repo)
            .map_err(|e| ToolFailure::invalid_args(TOOL, e))?;
        check_key(TOOL, &a.key)?;
        if a.title.trim().is_empty() || a.title.contains('\n') {
            return Err(ToolFailure::invalid_args(
                TOOL,
                "title must be one non-empty line",
            ));
        }
        if let Some(st) = &a.state {
            if !matches!(st.as_str(), "open" | "closed") {
                return Err(ToolFailure::invalid_args(
                    TOOL,
                    "state must be open or closed",
                ));
            }
        }
        let slug = format!("{owner}/{repo}");
        let want_body = marked(&a.body, &a.key);
        // Search finds old issues; the newest-first listing covers the search index's lag.
        let search = ApiRequest::get(Service::Github, "/search/issues")
            .query(
                "q",
                format!("repo:{slug} is:issue in:body \"bee:{}\"", a.key),
            )
            .query("per_page", "20");
        let recent = ApiRequest::get(Service::Github, format!("/repos/{slug}/issues"))
            .query("state", "all")
            .query("sort", "created")
            .query("direction", "desc")
            .query("per_page", "100");
        let resp = self.0.call(sandbox, vec![search, recent]).await?;
        let hits = json_of(&resp[0], &format!("{slug} issue search"))?
            .get("items")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        check(&resp[1], &slug)?;
        let found = marked_issues(&[hits, array_of(&resp[1])], &a.key);
        if found.len() > 1 {
            let nums: Vec<String> = found
                .iter()
                .map(|v| format!("#{}", v.get("number").and_then(Value::as_u64).unwrap_or(0)))
                .collect();
            return Err(ToolFailure::ambiguous(
                format!(
                    "{slug}: issues {} all carry key `{}`",
                    nums.join(", "),
                    a.key
                ),
                "Close the duplicates (or remove their marker line), then retry.",
            ));
        }
        let prov = remote(format!("github:{slug}"));
        let (action, issue) = match found.into_iter().next() {
            None => {
                let mut body = json!({"title": a.title, "body": want_body});
                if !a.labels.is_empty() {
                    body["labels"] = json!(a.labels);
                }
                let mut v = send(
                    &self.0,
                    sandbox,
                    TOOL,
                    ApiRequest::post_json(Service::Github, format!("/repos/{slug}/issues"), body),
                    &format!("{slug} new issue"),
                )
                .await?;
                if a.state.as_deref() == Some("closed") {
                    let n = v.get("number").and_then(Value::as_u64).unwrap_or(0);
                    v = send(
                        &self.0,
                        sandbox,
                        TOOL,
                        ApiRequest::patch_json(
                            Service::Github,
                            format!("/repos/{slug}/issues/{n}"),
                            json!({"state": "closed"}),
                        ),
                        &format!("{slug}#{n}"),
                    )
                    .await?;
                }
                ("created", v)
            }
            Some(cur) => {
                let n = cur.get("number").and_then(Value::as_u64).unwrap_or(0);
                let mut patch = Map::new();
                if s(&cur, "title") != a.title {
                    patch.insert("title".into(), json!(a.title));
                }
                if !same_text(s(&cur, "body"), &want_body) {
                    patch.insert("body".into(), json!(want_body));
                }
                let have: Vec<String> = cur
                    .get("labels")
                    .and_then(Value::as_array)
                    .map(|ls| ls.iter().map(|l| s(l, "name").to_string()).collect())
                    .unwrap_or_default();
                let missing: Vec<&String> = a
                    .labels
                    .iter()
                    .filter(|l| !have.iter().any(|h| h.eq_ignore_ascii_case(l)))
                    .collect();
                if !missing.is_empty() {
                    let mut all = have.clone();
                    all.extend(missing.into_iter().cloned());
                    patch.insert("labels".into(), json!(all));
                }
                if let Some(st) = &a.state {
                    if s(&cur, "state") != st {
                        patch.insert("state".into(), json!(st));
                    }
                }
                if patch.is_empty() {
                    ("unchanged", cur)
                } else {
                    let v = send(
                        &self.0,
                        sandbox,
                        TOOL,
                        ApiRequest::patch_json(
                            Service::Github,
                            format!("/repos/{slug}/issues/{n}"),
                            Value::Object(patch),
                        ),
                        &format!("{slug}#{n}"),
                    )
                    .await?;
                    ("updated", v)
                }
            }
        };
        let number = issue.get("number").and_then(Value::as_u64).unwrap_or(0);
        let url = s(&issue, "html_url").to_string();
        let data = json!({
            "repo": slug, "number": number, "key": a.key, "action": action,
            "state": s(&issue, "state"), "url": url,
        });
        Ok(TypedOutput::ok(
            data,
            format!(
                "{slug}#{number} (`{}`): {action} (changed: {})\nURL: {url}",
                a.key,
                action != "unchanged"
            ),
        )
        .with_changed(action != "unchanged")
        .with_provenance(prov))
    }
}

// ── gh_ensure_pr ─────────────────────────────────────────────────────────────────────────────────

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrArgs {
    pub repo: String,
    pub head: String,
    #[serde(default)]
    pub base: Option<String>,
    pub title: String,
    #[serde(default)]
    pub body: String,
    #[serde(default)]
    pub draft: bool,
}

pub struct GhEnsurePr(pub GithubApi);

#[async_trait::async_trait]
impl TypedTool for GhEnsurePr {
    type Input = PrArgs;
    type Output = Value;

    fn name(&self) -> &'static str {
        "gh_ensure_pr"
    }
    fn effect_class(&self) -> EffectClass {
        EffectClass::ConvergentWrite
    }
    fn schema(&self) -> ToolSchema {
        ToolSchema {
            name: "gh_ensure_pr".into(),
            description: "Make sure an open pull request from branch `head` exists with this title \
                and body, like write_file for PRs: opens it, updates the open one for `head` \
                (title, body, base), or reports unchanged. Push the branch first (git_push or \
                bash). `base` defaults to the repository's default branch. `draft` applies when the \
                PR is opened."
                .into(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "repo": {"type": "string", "description": "`owner/repo` the PR targets."},
                    "head": {"type": "string", "description": "Branch with the changes: `branch`, or `owner:branch` from a fork."},
                    "base": {"type": "string", "description": "Branch to merge into. Default: the repo's default branch."},
                    "title": {"type": "string"},
                    "body": {"type": "string", "description": "Markdown description."},
                    "draft": {"type": "boolean", "description": "Open as a draft. Default false."}
                },
                "required": ["repo", "head", "title"],
                "additionalProperties": false
            }),
        }
    }

    async fn execute(
        &self,
        a: PrArgs,
        _ctx: &ToolContext,
        sandbox: &Sandbox,
    ) -> Result<TypedOutput<Value>, ToolFailure> {
        const TOOL: &str = "gh_ensure_pr";
        let (owner, repo) = crate::forge::github::parse_repo(&a.repo)
            .map_err(|e| ToolFailure::invalid_args(TOOL, e))?;
        if a.title.trim().is_empty() || a.title.contains('\n') {
            return Err(ToolFailure::invalid_args(
                TOOL,
                "title must be one non-empty line",
            ));
        }
        let head = a.head.trim();
        if head.is_empty() || head.contains(char::is_whitespace) {
            return Err(ToolFailure::invalid_args(
                TOOL,
                "head must be a branch name",
            ));
        }
        let slug = format!("{owner}/{repo}");
        let qualified = if head.contains(':') {
            head.to_string()
        } else {
            format!("{owner}:{head}")
        };
        let lookup = ApiRequest::get(Service::Github, format!("/repos/{slug}/pulls"))
            .query("head", qualified.clone())
            .query("state", "open")
            .query("per_page", "5");
        let resp = self.0.call(sandbox, vec![lookup]).await?;
        check(&resp[0], &slug)?;
        let open = array_of(&resp[0]);
        let prov = remote(format!("github:{slug}"));
        let mut note = String::new();
        let (action, pr) = match open.into_iter().next() {
            Some(cur) => {
                let n = cur.get("number").and_then(Value::as_u64).unwrap_or(0);
                let mut patch = Map::new();
                if s(&cur, "title") != a.title {
                    patch.insert("title".into(), json!(a.title));
                }
                if !same_text(s(&cur, "body"), &a.body) {
                    patch.insert("body".into(), json!(a.body));
                }
                let cur_base = cur.get("base").map(|b| s(b, "ref")).unwrap_or("");
                if let Some(b) = &a.base {
                    if cur_base != b {
                        patch.insert("base".into(), json!(b));
                    }
                }
                if a.draft != cur.get("draft").and_then(Value::as_bool).unwrap_or(false) {
                    note =
                        "\n[draft state differs; GitHub's REST API cannot change it on an open PR]"
                            .into();
                }
                if patch.is_empty() {
                    ("unchanged", cur)
                } else {
                    let v = send(
                        &self.0,
                        sandbox,
                        TOOL,
                        ApiRequest::patch_json(
                            Service::Github,
                            format!("/repos/{slug}/pulls/{n}"),
                            Value::Object(patch),
                        ),
                        &format!("{slug}#{n}"),
                    )
                    .await?;
                    ("updated", v)
                }
            }
            None => {
                let base = match &a.base {
                    Some(b) => b.clone(),
                    None => {
                        let r = self
                            .0
                            .call(
                                sandbox,
                                vec![ApiRequest::get(Service::Github, format!("/repos/{slug}"))],
                            )
                            .await?;
                        let info = json_of(&r[0], &slug)?;
                        let b = s(info, "default_branch").to_string();
                        if b.is_empty() {
                            return Err(ToolFailure::invalid_args(
                                TOOL,
                                format!("{slug} reports no default branch; pass base"),
                            ));
                        }
                        b
                    }
                };
                let v = send(
                    &self.0,
                    sandbox,
                    TOOL,
                    ApiRequest::post_json(
                        Service::Github,
                        format!("/repos/{slug}/pulls"),
                        json!({"title": a.title, "head": head, "base": base, "body": a.body, "draft": a.draft}),
                    ),
                    &format!("{slug} new PR from {head}"),
                )
                .await
                .map_err(|e| pr_hint(e, head))?;
                ("created", v)
            }
        };
        let number = pr.get("number").and_then(Value::as_u64).unwrap_or(0);
        let url = s(&pr, "html_url").to_string();
        let base = pr
            .get("base")
            .map(|b| s(b, "ref"))
            .unwrap_or("")
            .to_string();
        let data = json!({
            "repo": slug, "number": number, "head": head, "base": base,
            "action": action, "draft": pr.get("draft").cloned().unwrap_or(Value::Null), "url": url,
        });
        Ok(TypedOutput::ok(
            data,
            format!(
                "{slug}#{number} ({head} → {base}): {action} (changed: {})\nURL: {url}{note}",
                action != "unchanged"
            ),
        )
        .with_changed(action != "unchanged")
        .with_provenance(prov))
    }
}

/// GitHub's 422s for a new PR are terse; say what to do.
fn pr_hint(mut e: ToolFailure, head: &str) -> ToolFailure {
    if e.kind != ToolFailureKind::InvalidArgs {
        return e;
    }
    let m = e.message.to_ascii_lowercase();
    if m.contains("no commits between") {
        e.hint = Some(format!(
            "`{head}` has no commits that base lacks: commit and push first."
        ));
    } else if m.contains("head") && m.contains("invalid") {
        e.hint = Some(format!(
            "`{head}` is not on GitHub yet: push the branch first (git push -u origin {head})."
        ));
    } else if e.hint.is_none() {
        e.hint = Some("Check head and base with gh_list kind=branches.".into());
    }
    e
}

/// Build a convergent GitHub write tool by name.
pub fn build(name: &str) -> Option<Box<dyn Tool>> {
    let api = GithubApi::default;
    match name {
        "gh_ensure_comment" => Some(Box::new(TypedToolAdapter(GhEnsureComment(api())))),
        "gh_ensure_issue" => Some(Box::new(TypedToolAdapter(GhEnsureIssue(api())))),
        "gh_ensure_pr" => Some(Box::new(TypedToolAdapter(GhEnsurePr(api())))),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::forge::{ApiBody, ApiResponse, AuthScheme, Credential, WorkerRequest};
    use crate::tools::forge::{CredSource, Transport};
    use std::sync::{Arc, Mutex};

    /// Answers calls in order and records them.
    struct Seq {
        answers: Mutex<Vec<ApiResponse>>,
        seen: Mutex<Vec<ApiRequest>>,
    }

    #[async_trait::async_trait]
    impl Transport for Seq {
        async fn run(
            &self,
            _s: &Sandbox,
            req: WorkerRequest,
        ) -> Result<Vec<ApiResponse>, ToolFailure> {
            let mut out = Vec::new();
            for c in req.calls {
                self.seen.lock().unwrap().push(c);
                let mut a = self.answers.lock().unwrap();
                assert!(!a.is_empty(), "unexpected extra call");
                out.push(a.remove(0));
            }
            Ok(out)
        }
    }

    fn resp(status: u16, body: Value) -> ApiResponse {
        ApiResponse {
            status,
            etag: None,
            link: None,
            ratelimit_remaining: None,
            ratelimit_reset: None,
            retry_after: None,
            scopes: None,
            body: ApiBody::Json(body),
            truncated: false,
            error: None,
        }
    }

    fn api(answers: Vec<ApiResponse>) -> (GithubApi, Arc<Seq>) {
        let seq = Arc::new(Seq {
            answers: Mutex::new(answers),
            seen: Mutex::new(Vec::new()),
        });
        let cred = Credential {
            secret: "tok".into(),
            scheme: AuthScheme::Bearer,
        };
        (
            GithubApi::new(seq.clone(), CredSource::Fixed(cred), None),
            seq,
        )
    }

    fn sb() -> Sandbox {
        Sandbox::host(Vec::new())
    }

    fn comment_args(body: &str) -> CommentArgs {
        CommentArgs {
            target: "o/r#5".into(),
            key: "ci".into(),
            body: Some(body.into()),
            absent: false,
        }
    }

    #[tokio::test]
    async fn comment_is_created_then_updated_then_unchanged() {
        let (a, seen) = api(vec![
            resp(200, json!([{"id": 1, "body": "unrelated"}])),
            resp(201, json!({"id": 9, "html_url": "u9"})),
        ]);
        let out = GhEnsureComment(a)
            .execute(comment_args("all green"), &ToolContext::default(), &sb())
            .await
            .unwrap();
        assert_eq!(out.changed, Some(true));
        assert_eq!(out.data["action"], "created");
        {
            let seen = seen.seen.lock().unwrap();
            assert_eq!(seen[1].method, Method::Post);
            assert_eq!(seen[1].path, "/repos/o/r/issues/5/comments");
        }

        let marked_body = marked("all green", "ci");
        let (a, seen) = api(vec![
            resp(
                200,
                json!([{"id": 9, "body": marked_body, "html_url": "u9"}]),
            ),
            resp(200, json!({"id": 9, "html_url": "u9"})),
        ]);
        let out = GhEnsureComment(a)
            .execute(comment_args("2 failing"), &ToolContext::default(), &sb())
            .await
            .unwrap();
        assert_eq!(out.data["action"], "updated");
        assert_eq!(
            seen.seen.lock().unwrap()[1].path,
            "/repos/o/r/issues/comments/9"
        );

        let (a, seen) = api(vec![resp(
            200,
            json!([{"id": 9, "body": format!("{marked_body}\n"), "html_url": "u9"}]),
        )]);
        let out = GhEnsureComment(a)
            .execute(comment_args("all green"), &ToolContext::default(), &sb())
            .await
            .unwrap();
        assert_eq!(out.changed, Some(false));
        assert_eq!(seen.seen.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn absent_deletes_the_keyed_comment_only() {
        let (a, seen) = api(vec![
            resp(
                200,
                json!([{"id": 3, "body": "x"}, {"id": 4, "body": marked("old", "ci")}]),
            ),
            resp(204, Value::Null),
        ]);
        let args = CommentArgs {
            body: None,
            absent: true,
            ..comment_args("")
        };
        let out = GhEnsureComment(a)
            .execute(args, &ToolContext::default(), &sb())
            .await
            .unwrap();
        assert_eq!(out.data["action"], "deleted");
        let seen = seen.seen.lock().unwrap();
        assert_eq!(seen[1].method, Method::Delete);
        assert_eq!(seen[1].path, "/repos/o/r/issues/comments/4");
    }

    #[tokio::test]
    async fn a_lost_create_is_outcome_unknown() {
        struct Broken;
        #[async_trait::async_trait]
        impl Transport for Broken {
            async fn run(
                &self,
                _s: &Sandbox,
                req: WorkerRequest,
            ) -> Result<Vec<ApiResponse>, ToolFailure> {
                if req.calls[0].method == Method::Get {
                    Ok(vec![resp(200, json!([]))])
                } else {
                    Err(ToolFailure::execution_failed("worker died", true))
                }
            }
        }
        let cred = Credential {
            secret: "t".into(),
            scheme: AuthScheme::Bearer,
        };
        let api = GithubApi::new(Arc::new(Broken), CredSource::Fixed(cred), None);
        let err = GhEnsureComment(api)
            .execute(comment_args("hi"), &ToolContext::default(), &sb())
            .await
            .unwrap_err();
        assert_eq!(err.kind, ToolFailureKind::OutcomeUnknown);
    }

    fn issue_args() -> IssueArgs {
        IssueArgs {
            repo: "o/r".into(),
            key: "finding/1".into(),
            title: "SQLi in login".into(),
            body: "details".into(),
            labels: vec!["security".into()],
            state: None,
        }
    }

    #[tokio::test]
    async fn issue_is_created_when_no_marker_exists() {
        let (a, seen) = api(vec![
            resp(200, json!({"items": []})),
            resp(200, json!([{"number": 2, "body": "other", "title": "x"}])),
            resp(201, json!({"number": 7, "html_url": "u7", "state": "open"})),
        ]);
        let out = GhEnsureIssue(a)
            .execute(issue_args(), &ToolContext::default(), &sb())
            .await
            .unwrap();
        assert_eq!(out.data["action"], "created");
        let seen = seen.seen.lock().unwrap();
        let body = match &seen[2].body {
            Some(b) => b.clone(),
            None => panic!("no body"),
        };
        assert_eq!(body["labels"], json!(["security"]));
        assert!(body["body"]
            .as_str()
            .unwrap()
            .ends_with("<!-- bee:finding/1 -->"));
    }

    #[tokio::test]
    async fn issue_found_by_marker_converges_and_only_adds_labels() {
        let cur = json!({"number": 7, "title": "SQLi in login", "body": marked("details", "finding/1"),
            "state": "open", "html_url": "u7", "labels": [{"name": "bug"}]});
        let (a, seen) = api(vec![
            resp(200, json!({"items": [cur.clone()]})),
            resp(200, json!([cur.clone()])),
            resp(200, json!({"number": 7, "html_url": "u7", "state": "open"})),
        ]);
        let out = GhEnsureIssue(a)
            .execute(issue_args(), &ToolContext::default(), &sb())
            .await
            .unwrap();
        assert_eq!(out.data["action"], "updated");
        {
            let seen = seen.seen.lock().unwrap();
            assert_eq!(seen[2].path, "/repos/o/r/issues/7");
            assert_eq!(
                seen[2].body.as_ref().unwrap(),
                &json!({"labels": ["bug", "security"]})
            );
        }
        let mut done = cur.clone();
        done["labels"] = json!([{"name": "bug"}, {"name": "security"}]);
        let (a, _) = api(vec![
            resp(200, json!({"items": []})),
            resp(200, json!([done])),
        ]);
        let out = GhEnsureIssue(a)
            .execute(issue_args(), &ToolContext::default(), &sb())
            .await
            .unwrap();
        assert_eq!(out.changed, Some(false));
    }

    #[tokio::test]
    async fn duplicate_markers_are_ambiguous() {
        let one = json!({"number": 1, "body": marked("a", "finding/1")});
        let two = json!({"number": 2, "body": marked("b", "finding/1")});
        let (a, _) = api(vec![
            resp(200, json!({"items": [one]})),
            resp(200, json!([two])),
        ]);
        let err = GhEnsureIssue(a)
            .execute(issue_args(), &ToolContext::default(), &sb())
            .await
            .unwrap_err();
        assert_eq!(err.kind, ToolFailureKind::Ambiguous);
    }

    fn pr_args() -> PrArgs {
        PrArgs {
            repo: "o/r".into(),
            head: "feat/x".into(),
            base: None,
            title: "Add x".into(),
            body: "why".into(),
            draft: false,
        }
    }

    #[tokio::test]
    async fn pr_is_opened_against_the_default_branch() {
        let (a, seen) = api(vec![
            resp(200, json!([])),
            resp(200, json!({"default_branch": "main"})),
            resp(
                201,
                json!({"number": 12, "html_url": "u12", "base": {"ref": "main"}, "draft": false}),
            ),
        ]);
        let out = GhEnsurePr(a)
            .execute(pr_args(), &ToolContext::default(), &sb())
            .await
            .unwrap();
        assert_eq!(out.data["action"], "created");
        let seen = seen.seen.lock().unwrap();
        assert!(seen[0].query.contains(&("head".into(), "o:feat/x".into())));
        assert_eq!(seen[2].body.as_ref().unwrap()["base"], "main");
    }

    #[tokio::test]
    async fn open_pr_is_updated_then_unchanged() {
        let cur = json!({"number": 12, "title": "old", "body": "why", "base": {"ref": "main"}, "draft": false, "html_url": "u12"});
        let (a, seen) = api(vec![
            resp(200, json!([cur.clone()])),
            resp(
                200,
                json!({"number": 12, "title": "Add x", "base": {"ref": "main"}, "html_url": "u12"}),
            ),
        ]);
        let out = GhEnsurePr(a)
            .execute(pr_args(), &ToolContext::default(), &sb())
            .await
            .unwrap();
        assert_eq!(out.data["action"], "updated");
        assert_eq!(
            seen.seen.lock().unwrap()[1].body.as_ref().unwrap(),
            &json!({"title": "Add x"})
        );
        let mut same = cur;
        same["title"] = json!("Add x");
        let (a, _) = api(vec![resp(200, json!([same]))]);
        let out = GhEnsurePr(a)
            .execute(pr_args(), &ToolContext::default(), &sb())
            .await
            .unwrap();
        assert_eq!(out.changed, Some(false));
    }

    #[tokio::test]
    async fn no_commits_between_gets_a_push_hint() {
        let (a, _) = api(vec![
            resp(200, json!([])),
            resp(
                422,
                json!({"message": "Validation Failed: No commits between main and feat/x"}),
            ),
        ]);
        let args = PrArgs {
            base: Some("main".into()),
            ..pr_args()
        };
        let err = GhEnsurePr(a)
            .execute(args, &ToolContext::default(), &sb())
            .await
            .unwrap_err();
        assert!(err.hint.unwrap().contains("commit and push"));
    }

    #[tokio::test]
    async fn ensure_comment_absent_refuses_when_comments_exceed_page_limit() {
        let page: Vec<Value> = (0..100)
            .map(|i| json!({"id": i, "body": "unrelated", "html_url": "u"}))
            .collect();
        let mut responses = Vec::new();
        for p in 1..=MAX_COMMENT_PAGES {
            let mut r = resp(200, Value::Array(page.clone()));
            r.link = Some(format!(
                "<https://api.github.com/repos/o/r/issues/1/comments?page={}>; rel=\"next\"",
                p + 1
            ));
            responses.push(r);
        }
        let (a, _) = api(responses);
        let err = GhEnsureComment(a)
            .execute(
                CommentArgs {
                    target: "o/r#1".into(),
                    key: "audit-note".into(),
                    body: None,
                    absent: true,
                },
                &ToolContext::default(),
                &sb(),
            )
            .await
            .unwrap_err();
        assert_eq!(
            err.kind,
            crate::tools::runtime::ToolFailureKind::PreconditionFailed
        );
        assert!(err.message.contains("cannot confirm"));
    }
}
