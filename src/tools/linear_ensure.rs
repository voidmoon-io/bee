//! Convergent Linear writes (`.scratch/forge-tools/PRD.md` slice 05): `linear_ensure_issue`,
//! `linear_ensure_comment`.
//!
//! Like the GitHub ensure tools ([`super::gh_ensure`]): the call states the end result, a hidden
//! `<!-- bee:<key> -->` marker finds what an earlier call made, and a repeat reports
//! `changed: false`. Linear's description filter is exact (no search-index lag), so a just-created
//! issue is found again immediately.

use serde::Deserialize;
use serde_json::{json, Map, Value};

use crate::forge::linear::{
    self as lin, COMMENTS_QUERY, COMMENT_CREATE, COMMENT_UPDATE, ENSURE_ISSUE_CONTEXT,
    ISSUE_CREATE, ISSUE_ENSURE_UPDATE,
};
use crate::provider::ToolSchema;
use crate::sandbox::Sandbox;
use crate::tools::linear::{remote, vars, LinearApi};
use crate::tools::remote_text::{check_key, has_marker, marked, marker, same_text};
use crate::tools::runtime::{
    EffectClass, ToolContext, ToolFailure, ToolFailureKind, TypedOutput, TypedTool,
    TypedToolAdapter,
};
use crate::tools::Tool;

/// The convergent Linear write tools.
pub const LINEAR_ENSURE_TOOLS: &[&str] = &["linear_ensure_issue", "linear_ensure_comment"];

/// Comment pages (100 each) scanned for a marked comment.
const MAX_COMMENT_PAGES: usize = 10;

fn s<'a>(v: &'a Value, k: &str) -> &'a str {
    v.get(k).and_then(Value::as_str).unwrap_or("")
}

fn nodes<'a>(v: &'a Value, path: &[&str]) -> Vec<&'a Value> {
    let mut cur = v;
    for p in path {
        cur = match cur.get(p) {
            Some(c) => c,
            None => return Vec::new(),
        };
    }
    cur.get("nodes")
        .and_then(Value::as_array)
        .map(|a| a.iter().collect())
        .unwrap_or_default()
}

/// Run a mutation; a lost answer is `outcome_unknown`, `success: false` a failure.
async fn mutate(
    api: &LinearApi,
    sandbox: &Sandbox,
    tool: &str,
    doc: &str,
    vars: Map<String, Value>,
    field: &str,
    what: &str,
) -> Result<Value, ToolFailure> {
    let data = api.query(sandbox, doc, vars, what).await.map_err(|e| {
        if e.kind == ToolFailureKind::ExecutionFailed {
            ToolFailure::outcome_unknown(format!(
                "{tool}: {what}: {}. Retrying is safe: the retry finds what landed.",
                e.message
            ))
        } else {
            e
        }
    })?;
    let out = data.get(field).cloned().unwrap_or(Value::Null);
    if out.get("success").and_then(Value::as_bool) != Some(true) {
        return Err(ToolFailure::execution_failed(
            format!("{tool}: {what}: Linear reported success=false"),
            false,
        ));
    }
    Ok(out)
}

// ── linear_ensure_issue ──────────────────────────────────────────────────────────────────────────

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IssueArgs {
    pub team: String,
    pub key: String,
    pub title: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub state: Option<String>,
    #[serde(default)]
    pub labels: Vec<String>,
    #[serde(default)]
    pub priority: Option<u8>,
}

pub struct LinearEnsureIssue(pub LinearApi);

/// The workflow state `want` names, by name (case-insensitive) or by type (`backlog`,
/// `unstarted`, `started`, `completed`, `canceled`, `triage`).
fn pick_state<'a>(states: &[&'a Value], want: &str) -> Option<&'a Value> {
    states
        .iter()
        .find(|st| s(st, "name").eq_ignore_ascii_case(want))
        .or_else(|| {
            states
                .iter()
                .find(|st| s(st, "type").eq_ignore_ascii_case(want))
        })
        .copied()
}

#[async_trait::async_trait]
impl TypedTool for LinearEnsureIssue {
    type Input = IssueArgs;
    type Output = Value;

    fn name(&self) -> &'static str {
        "linear_ensure_issue"
    }
    fn effect_class(&self) -> EffectClass {
        EffectClass::IdempotentAppend
    }
    fn schema(&self) -> ToolSchema {
        ToolSchema {
            name: "linear_ensure_issue".into(),
            description: "Make sure a Linear issue exists for `key` in `team` with this title and \
                description: creates it, or updates the one an earlier call made (title, \
                description, state, priority, missing labels), or reports unchanged. Safe to call \
                every run: it never files a duplicate. The key is stored as a hidden \
                `<!-- bee:key -->` marker in the description. Labels are only added, never removed; \
                they must already exist."
                .into(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "team": {"type": "string", "description": "Team key, e.g. \"MOON\"."},
                    "key": {"type": "string", "description": "Names this issue across runs, e.g. \"feedback/gh_search-hint\". Letters, digits, . _ : / -"},
                    "title": {"type": "string"},
                    "description": {"type": "string", "description": "Markdown description."},
                    "state": {"type": "string", "description": "Workflow state name (\"In Progress\") or type (backlog, unstarted, started, completed, canceled). Leave out to keep the current one (new issues get the team default)."},
                    "labels": {"type": "array", "items": {"type": "string"}, "description": "Label names the issue must have."},
                    "priority": {"type": "integer", "minimum": 0, "maximum": 4, "description": "0 none, 1 urgent, 2 high, 3 medium, 4 low."}
                },
                "required": ["team", "key", "title"],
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
        const TOOL: &str = "linear_ensure_issue";
        check_key(TOOL, &a.key)?;
        let team_key = a.team.trim().to_ascii_uppercase();
        if team_key.is_empty() {
            return Err(ToolFailure::invalid_args(
                TOOL,
                "team is required, e.g. \"MOON\"",
            ));
        }
        if a.title.trim().is_empty() || a.title.contains('\n') {
            return Err(ToolFailure::invalid_args(
                TOOL,
                "title must be one non-empty line",
            ));
        }
        if a.priority.is_some_and(|p| p > 4) {
            return Err(ToolFailure::invalid_args(TOOL, "priority must be 0-4"));
        }
        let ctx = self
            .0
            .query(
                sandbox,
                ENSURE_ISSUE_CONTEXT,
                vars(&[
                    ("team", json!({"key": {"eq": team_key}})),
                    ("labels", json!({"name": {"in": a.labels}})),
                    (
                        "find",
                        json!({"team": {"key": {"eq": team_key}}, "description": {"contains": marker(&a.key)}}),
                    ),
                ]),
                &format!("team {team_key}"),
            )
            .await?;
        let team = nodes(&ctx, &["teams"])
            .into_iter()
            .next()
            .ok_or_else(|| ToolFailure::not_found(format!("no Linear team with key {team_key}")))?;
        let team_id = s(team, "id").to_string();
        let states = nodes(team, &["states"]);
        let state = match &a.state {
            None => None,
            Some(want) => Some(pick_state(&states, want).ok_or_else(|| {
                let names: Vec<&str> = states.iter().map(|st| s(st, "name")).collect();
                ToolFailure::invalid_args(
                    TOOL,
                    format!(
                        "team {team_key} has no state `{want}`; its states: {}",
                        names.join(", ")
                    ),
                )
            })?),
        };
        let mut label_ids = Vec::new();
        let mut missing = Vec::new();
        let label_nodes = nodes(&ctx, &["issueLabels"]);
        for want in &a.labels {
            let hit = label_nodes.iter().find(|l| {
                s(l, "name").eq_ignore_ascii_case(want)
                    && l.get("team")
                        .and_then(|t| t.get("id"))
                        .and_then(Value::as_str)
                        .is_none_or(|t| t == team_id)
            });
            match hit {
                Some(l) => label_ids.push(s(l, "id").to_string()),
                None => missing.push(want.as_str()),
            }
        }
        if !missing.is_empty() {
            return Err(ToolFailure::invalid_args(
                TOOL,
                format!(
                    "no label {} in team {team_key} or the workspace; see linear_list kind=labels",
                    missing.join(", ")
                ),
            ));
        }
        let found: Vec<&Value> = nodes(&ctx, &["issues"])
            .into_iter()
            .filter(|i| has_marker(s(i, "description"), &a.key))
            .collect();
        if found.len() > 1 {
            let ids: Vec<&str> = found.iter().map(|i| s(i, "identifier")).collect();
            return Err(ToolFailure::ambiguous(
                format!("issues {} all carry key `{}`", ids.join(", "), a.key),
                "Cancel the duplicates (or remove their marker line), then retry.",
            ));
        }
        let want_desc = lin::as_stored(&marked(&a.description, &a.key));
        let (action, issue) = match found.first() {
            None => {
                let mut input =
                    json!({"teamId": team_id, "title": a.title, "description": want_desc});
                if let Some(st) = state {
                    input["stateId"] = json!(s(st, "id"));
                }
                if !label_ids.is_empty() {
                    input["labelIds"] = json!(label_ids);
                }
                if let Some(p) = a.priority {
                    input["priority"] = json!(p);
                }
                let out = mutate(
                    &self.0,
                    sandbox,
                    TOOL,
                    ISSUE_CREATE,
                    vars(&[("input", input)]),
                    "issueCreate",
                    &format!("new {team_key} issue"),
                )
                .await?;
                ("created", out.get("issue").cloned().unwrap_or(Value::Null))
            }
            Some(cur) => {
                let mut input = Map::new();
                if s(cur, "title") != a.title {
                    input.insert("title".into(), json!(a.title));
                }
                if !same_text(s(cur, "description"), &want_desc) {
                    input.insert("description".into(), json!(want_desc));
                }
                if let Some(st) = state {
                    let cur_state = cur.get("state").map(|c| s(c, "id")).unwrap_or("");
                    if cur_state != s(st, "id") {
                        input.insert("stateId".into(), json!(s(st, "id")));
                    }
                }
                let have: Vec<&str> = nodes(cur, &["labels"]).iter().map(|l| s(l, "id")).collect();
                let add: Vec<&String> = label_ids
                    .iter()
                    .filter(|id| !have.contains(&id.as_str()))
                    .collect();
                if !add.is_empty() {
                    input.insert("addedLabelIds".into(), json!(add));
                }
                if let Some(p) = a.priority {
                    if cur.get("priority").and_then(Value::as_f64) != Some(f64::from(p)) {
                        input.insert("priority".into(), json!(p));
                    }
                }
                if input.is_empty() {
                    ("unchanged", (*cur).clone())
                } else {
                    let ident = s(cur, "identifier").to_string();
                    let out = mutate(
                        &self.0,
                        sandbox,
                        TOOL,
                        ISSUE_ENSURE_UPDATE,
                        vars(&[("id", json!(s(cur, "id"))), ("input", Value::Object(input))]),
                        "issueUpdate",
                        &ident,
                    )
                    .await?;
                    ("updated", out.get("issue").cloned().unwrap_or(Value::Null))
                }
            }
        };
        let ident = s(&issue, "identifier").to_string();
        let url = s(&issue, "url").to_string();
        let state_name = issue.get("state").map(|st| s(st, "name")).unwrap_or("");
        let data = json!({
            "team": team_key, "identifier": ident, "key": a.key, "action": action,
            "state": state_name, "url": url,
        });
        Ok(TypedOutput::ok(
            data,
            format!(
                "{ident} (`{}`): {action} (changed: {})\nURL: {url}",
                a.key,
                action != "unchanged"
            ),
        )
        .with_changed(action != "unchanged")
        .with_provenance(remote()))
    }
}

// ── linear_ensure_comment ────────────────────────────────────────────────────────────────────────

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommentArgs {
    #[serde(rename = "ref")]
    pub target: String,
    pub key: String,
    pub body: String,
}

pub struct LinearEnsureComment(pub LinearApi);

#[async_trait::async_trait]
impl TypedTool for LinearEnsureComment {
    type Input = CommentArgs;
    type Output = Value;

    fn name(&self) -> &'static str {
        "linear_ensure_comment"
    }
    fn effect_class(&self) -> EffectClass {
        EffectClass::IdempotentAppend
    }
    fn schema(&self) -> ToolSchema {
        ToolSchema {
            name: "linear_ensure_comment".into(),
            description: "Make sure a Linear issue has exactly one comment for `key` with this \
                `body`: creates it, updates it if the text differs, or reports unchanged. Use it \
                for status a run keeps current instead of posting a new comment each time. The key \
                is stored as a hidden `<!-- bee:key -->` marker."
                .into(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "ref": {"type": "string", "description": "The issue: `MOON-123` or its URL."},
                    "key": {"type": "string", "description": "Names this comment across runs, e.g. \"status\". Letters, digits, . _ : / -"},
                    "body": {"type": "string", "description": "Markdown body."}
                },
                "required": ["ref", "key", "body"],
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
        const TOOL: &str = "linear_ensure_comment";
        check_key(TOOL, &a.key)?;
        if a.body.trim().is_empty() {
            return Err(ToolFailure::invalid_args(TOOL, "body must not be empty"));
        }
        let id = match lin::parse_ref(&a.target).map_err(|e| ToolFailure::invalid_args(TOOL, e))? {
            lin::LinRef::Issue(id) => id,
            _ => {
                return Err(ToolFailure::invalid_args(
                    TOOL,
                    "only issues take comments: pass `MOON-123` or an issue URL",
                ))
            }
        };
        let want = lin::as_stored(&marked(&a.body, &a.key));
        let mut after: Option<String> = None;
        let mut existing: Option<Value> = None;
        let mut dupes = 0usize;
        let mut complete = false;
        for _ in 0..MAX_COMMENT_PAGES {
            let data = self
                .0
                .query(
                    sandbox,
                    COMMENTS_QUERY,
                    vars(&[("id", json!(id)), ("after", json!(after))]),
                    &id,
                )
                .await?;
            let issue = data.get("issue").filter(|v| !v.is_null()).ok_or_else(|| {
                ToolFailure::not_found(format!("{id}: no such issue, or not visible to this key"))
            })?;
            for c in nodes(issue, &["comments"]) {
                if has_marker(s(c, "body"), &a.key) {
                    if existing.is_none() {
                        existing = Some(c.clone());
                    } else {
                        dupes += 1;
                    }
                }
            }
            let page = issue.get("comments").and_then(|c| c.get("pageInfo"));
            let more = page
                .and_then(|p| p.get("hasNextPage"))
                .and_then(Value::as_bool)
                .unwrap_or(false);
            if !more {
                complete = true;
                break;
            }
            after = page
                .and_then(|p| p.get("endCursor"))
                .and_then(Value::as_str)
                .map(String::from);
        }
        let (action, comment_id, url) = match existing {
            Some(c) if same_text(s(&c, "body"), &want) => {
                ("unchanged", s(&c, "id").to_string(), String::new())
            }
            Some(c) => {
                let cid = s(&c, "id").to_string();
                let out = mutate(
                    &self.0,
                    sandbox,
                    TOOL,
                    COMMENT_UPDATE,
                    vars(&[("id", json!(cid)), ("input", json!({"body": want}))]),
                    "commentUpdate",
                    &format!("{id} comment"),
                )
                .await?;
                let url = out.get("comment").map(|c| s(c, "url")).unwrap_or("");
                ("updated", cid, url.to_string())
            }
            None if !complete => {
                return Err(ToolFailure::precondition(
                    format!(
                    "{id} has more than {} comments; bee cannot rule out an existing `{}` comment",
                    MAX_COMMENT_PAGES * 100,
                    a.key
                ),
                    "Use a new key, or update the comment by hand.",
                ))
            }
            None => {
                let out = mutate(
                    &self.0,
                    sandbox,
                    TOOL,
                    COMMENT_CREATE,
                    vars(&[("input", json!({"issueId": id, "body": want}))]),
                    "commentCreate",
                    &format!("{id} new comment"),
                )
                .await?;
                let c = out.get("comment").cloned().unwrap_or(Value::Null);
                ("created", s(&c, "id").to_string(), s(&c, "url").to_string())
            }
        };
        let mut summary = format!(
            "{id} comment `{}`: {action} (changed: {})",
            a.key,
            !matches!(action, "unchanged" | "absent")
        );
        if !url.is_empty() {
            summary.push_str(&format!("\nURL: {url}"));
        }
        if dupes > 0 {
            summary.push_str(&format!(
                "\n[{dupes} more comment(s) carry this key; only the first was used]"
            ));
        }
        let data = json!({"issue": id, "key": a.key, "action": action, "comment_id": comment_id, "url": url});
        Ok(TypedOutput::ok(data, summary)
            .with_changed(action != "unchanged")
            .with_provenance(remote()))
    }
}

/// Build a convergent Linear write tool by name.
pub fn build(name: &str) -> Option<Box<dyn Tool>> {
    match name {
        "linear_ensure_issue" => Some(Box::new(TypedToolAdapter(LinearEnsureIssue(
            LinearApi::default(),
        )))),
        "linear_ensure_comment" => Some(Box::new(TypedToolAdapter(LinearEnsureComment(
            LinearApi::default(),
        )))),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::forge::{ApiBody, ApiResponse, AuthScheme, Credential, WorkerRequest};
    use crate::tools::forge::Transport;
    use crate::tools::linear::LinearCreds;
    use std::sync::{Arc, Mutex};

    struct Seq {
        answers: Mutex<Vec<Value>>,
        seen: Mutex<Vec<Value>>,
    }

    #[async_trait::async_trait]
    impl Transport for Seq {
        async fn run(
            &self,
            _s: &Sandbox,
            req: WorkerRequest,
        ) -> Result<Vec<ApiResponse>, ToolFailure> {
            self.seen
                .lock()
                .unwrap()
                .push(req.calls[0].body.clone().unwrap());
            let body = self.answers.lock().unwrap().remove(0);
            Ok(vec![ApiResponse {
                status: 200,
                etag: None,
                link: None,
                ratelimit_remaining: None,
                ratelimit_reset: None,
                retry_after: None,
                scopes: None,
                body: ApiBody::Json(json!({ "data": body })),
                truncated: false,
                error: None,
            }])
        }
    }

    fn api(answers: Vec<Value>) -> (LinearApi, Arc<Seq>) {
        let seq = Arc::new(Seq {
            answers: Mutex::new(answers),
            seen: Mutex::new(Vec::new()),
        });
        let cred = Credential {
            secret: "lin_api_k".into(),
            scheme: AuthScheme::Raw,
        };
        (LinearApi::new(seq.clone(), LinearCreds::Fixed(cred)), seq)
    }

    fn sb() -> Sandbox {
        Sandbox::host(Vec::new())
    }

    fn team() -> Value {
        json!({"nodes": [{"id": "team-1", "key": "MOON", "states": {"nodes": [
            {"id": "s-back", "name": "Backlog", "type": "backlog"},
            {"id": "s-prog", "name": "In Progress", "type": "started"}
        ]}}]})
    }

    fn labels() -> Value {
        json!({"nodes": [
            {"id": "l-fb", "name": "feedback", "team": null},
            {"id": "l-other", "name": "feedback", "team": {"id": "team-2"}}
        ]})
    }

    fn args() -> IssueArgs {
        IssueArgs {
            team: "moon".into(),
            key: "feedback/x".into(),
            title: "Fix x".into(),
            description: "- [x] seen".into(),
            state: Some("backlog".into()),
            labels: vec!["Feedback".into()],
            priority: Some(3),
        }
    }

    #[tokio::test]
    async fn issue_is_created_with_resolved_ids_and_stored_markdown() {
        let (a, seen) = api(vec![
            json!({"teams": team(), "issueLabels": labels(), "issues": {"nodes": []}}),
            json!({"issueCreate": {"success": true, "issue": {"id": "i1", "identifier": "MOON-9", "url": "u", "state": {"name": "Backlog"}}}}),
        ]);
        let out = LinearEnsureIssue(a)
            .execute(args(), &ToolContext::default(), &sb())
            .await
            .unwrap();
        assert_eq!(out.data["action"], "created");
        assert_eq!(out.data["identifier"], "MOON-9");
        let seen = seen.seen.lock().unwrap();
        assert_eq!(
            seen[0]["variables"]["find"]["description"]["contains"],
            "<!-- bee:feedback/x -->"
        );
        let input = &seen[1]["variables"]["input"];
        assert_eq!(input["teamId"], "team-1");
        assert_eq!(input["stateId"], "s-back");
        assert_eq!(input["labelIds"], json!(["l-fb"]));
        assert_eq!(input["priority"], 3);
        assert_eq!(
            input["description"],
            "- [X] seen\n\n<!-- bee:feedback/x -->"
        );
    }

    #[tokio::test]
    async fn issue_found_by_marker_converges() {
        let cur = json!({"id": "i1", "identifier": "MOON-9", "url": "u", "title": "Old",
            "description": "- [X] seen\n\n<!-- bee:feedback/x -->", "priority": 3.0,
            "state": {"id": "s-back", "name": "Backlog", "type": "backlog"}, "labels": {"nodes": [{"id": "l-fb", "name": "feedback"}]}});
        let (a, seen) = api(vec![
            json!({"teams": team(), "issueLabels": labels(), "issues": {"nodes": [cur.clone()]}}),
            json!({"issueUpdate": {"success": true, "issue": {"id": "i1", "identifier": "MOON-9", "url": "u", "state": {"name": "Backlog"}}}}),
        ]);
        let out = LinearEnsureIssue(a)
            .execute(args(), &ToolContext::default(), &sb())
            .await
            .unwrap();
        assert_eq!(out.data["action"], "updated");
        assert_eq!(
            seen.seen.lock().unwrap()[1]["variables"]["input"],
            json!({"title": "Fix x"})
        );
        let mut same = cur;
        same["title"] = json!("Fix x");
        let (a, _) = api(vec![
            json!({"teams": team(), "issueLabels": labels(), "issues": {"nodes": [same]}}),
        ]);
        let out = LinearEnsureIssue(a)
            .execute(args(), &ToolContext::default(), &sb())
            .await
            .unwrap();
        assert_eq!(out.changed, Some(false));
    }

    #[tokio::test]
    async fn unknown_state_or_label_is_refused_before_writing() {
        let (a, seen) = api(vec![
            json!({"teams": team(), "issueLabels": {"nodes": []}, "issues": {"nodes": []}}),
        ]);
        let err = LinearEnsureIssue(a)
            .execute(args(), &ToolContext::default(), &sb())
            .await
            .unwrap_err();
        assert_eq!(err.kind, ToolFailureKind::InvalidArgs);
        assert!(err.message.contains("Feedback"));
        assert_eq!(seen.seen.lock().unwrap().len(), 1);
        let (a, _) = api(vec![
            json!({"teams": team(), "issueLabels": labels(), "issues": {"nodes": []}}),
        ]);
        let err = LinearEnsureIssue(a)
            .execute(
                IssueArgs {
                    state: Some("Doing".into()),
                    ..args()
                },
                &ToolContext::default(),
                &sb(),
            )
            .await
            .unwrap_err();
        assert!(err.message.contains("Backlog, In Progress"));
    }

    #[tokio::test]
    async fn comment_is_created_then_unchanged() {
        let page = |nodes: Value| json!({"issue": {"comments": {"nodes": nodes, "pageInfo": {"hasNextPage": false, "endCursor": null}}}});
        let (a, seen) = api(vec![
            page(json!([{"id": "c0", "body": "hi"}])),
            json!({"commentCreate": {"success": true, "comment": {"id": "c1", "url": "cu"}}}),
        ]);
        let args = CommentArgs {
            target: "MOON-9".into(),
            key: "status".into(),
            body: "running".into(),
        };
        let out = LinearEnsureComment(a)
            .execute(args, &ToolContext::default(), &sb())
            .await
            .unwrap();
        assert_eq!(out.data["action"], "created");
        assert_eq!(
            seen.seen.lock().unwrap()[1]["variables"]["input"]["issueId"],
            "MOON-9"
        );
        let (a, _) = api(vec![page(
            json!([{"id": "c1", "body": "running\n\n<!-- bee:status -->"}]),
        )]);
        let args = CommentArgs {
            target: "MOON-9".into(),
            key: "status".into(),
            body: "running".into(),
        };
        let out = LinearEnsureComment(a)
            .execute(args, &ToolContext::default(), &sb())
            .await
            .unwrap();
        assert_eq!(out.changed, Some(false));
    }
}
