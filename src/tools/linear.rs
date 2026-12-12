//! Linear read tools (`.scratch/forge-tools/PRD.md` slice 03): `linear_read`, `linear_list`.
//!
//! The same shape as the GitHub tools: `linear_read` is `read_file` for an issue, project, or
//! document (one `ref`, `offset`/`limit`, the continuation note); `linear_list` lists issues,
//! projects, teams, cycles, labels, workflow states, users, or documents with filters and a cursor.
//! Structured `data` for codemode, [`Provenance::Remote`] for everything Linear returns.
//!
//! Calls go through `bee forge-worker` ([`crate::forge`]) with the personal API key on stdin
//! ([`creds::linear`]). Under an enforcing policy the tool scope must allow `api.linear.app:443`.

use std::sync::Arc;

use serde::Deserialize;
use serde_json::{json, Map, Value};

use crate::forge::linear::{self as lin, GqlError, LinRef};
use crate::forge::{creds, ApiRequest, ApiResponse, Credential, Service, WorkerRequest};
use crate::provider::{Provenance, ToolSchema};
use crate::sandbox::Sandbox;
use crate::tools::forge::{Transport, WorkerTransport};
use crate::tools::runtime::{
    EffectClass, ToolContext, ToolFailure, ToolFailureKind, TypedOutput, TypedTool,
    TypedToolAdapter,
};
use crate::tools::{Tool, ToolContract};

pub const LINEAR_READ_TOOLS: &[&str] = &["linear_read", "linear_list"];

/// Most comment pages (100 each) `linear_read` fetches for one issue.
const MAX_COMMENT_PAGES: usize = 5;

/// Where the Linear credential comes from.
#[derive(Clone)]
pub enum LinearCreds {
    Discover,
    Fixed(Credential),
}

#[derive(Clone)]
pub struct LinearApi {
    transport: Arc<dyn Transport>,
    creds: LinearCreds,
}

impl Default for LinearApi {
    fn default() -> Self {
        Self {
            transport: Arc::new(WorkerTransport),
            creds: LinearCreds::Discover,
        }
    }
}

pub(crate) fn remote() -> Provenance {
    Provenance::Remote {
        source: "linear".into(),
    }
}

impl LinearApi {
    pub fn new(transport: Arc<dyn Transport>, creds: LinearCreds) -> Self {
        Self { transport, creds }
    }

    fn credential(&self) -> Result<Credential, ToolFailure> {
        match &self.creds {
            LinearCreds::Fixed(c) => Ok(c.clone()),
            LinearCreds::Discover => creds::linear()
                .map(|c| c.credential)
                .map_err(|e| ToolFailure::unavailable(e, Some(creds::LINEAR_HINT.into()))),
        }
    }

    /// Run one GraphQL document; returns its `data`.
    pub async fn query(
        &self,
        sandbox: &Sandbox,
        doc: &str,
        vars: Map<String, Value>,
        what: &str,
    ) -> Result<Value, ToolFailure> {
        let cred = self.credential()?;
        let req = WorkerRequest {
            github: None,
            linear: Some(cred),
            calls: vec![ApiRequest::post_json(
                Service::Linear,
                "/graphql",
                lin::gql(doc, vars),
            )],
            timeout_secs: None,
        };
        let mut resp = self.transport.run(sandbox, req).await?;
        let resp = resp.pop().ok_or_else(|| {
            ToolFailure::execution_failed("forge worker returned no response", true)
        })?;
        interpret(&resp, what)
    }
}

/// Map a Linear answer to its `data`, or a typed failure.
pub fn interpret(resp: &ApiResponse, what: &str) -> Result<Value, ToolFailure> {
    if resp.status == 0 {
        return Err(ToolFailure::unavailable(
            format!("{what}: could not reach Linear ({})", resp.error.as_deref().unwrap_or("no answer")),
            Some("Check the network. Under an enforcing policy the tool scope must allow api.linear.app:443.".into()),
        ));
    }
    let body = resp.json().cloned().unwrap_or(Value::Null);
    if let Some(err) = lin::classify_errors(&body) {
        return Err(match err {
            GqlError::Auth(m) => ToolFailure::not_granted(
                format!("{what}: Linear rejected the credential: {m}"),
                Some(creds::LINEAR_HINT.into()),
            ),
            GqlError::NotFound(m) => ToolFailure::not_found(format!("{what}: {m}")),
            GqlError::RateLimited(m) => ToolFailure {
                kind: ToolFailureKind::Unavailable,
                message: format!("{what}: Linear rate limit reached: {m}"),
                retryable: true,
                hint: Some("Wait a minute, or fetch less per call.".into()),
            },
            GqlError::Invalid(m) => ToolFailure::invalid_args("linear", format!("{what}: {m}")),
            GqlError::Other(m) => {
                ToolFailure::execution_failed(format!("{what}: {m}"), resp.status >= 500)
            }
        });
    }
    match resp.status {
        200..=299 => body
            .get("data")
            .cloned()
            .filter(|d| !d.is_null())
            .ok_or_else(|| {
                ToolFailure::execution_failed(format!("{what}: Linear sent no data"), true)
            }),
        401 | 403 => Err(ToolFailure::not_granted(
            format!("{what}: Linear rejected the credential ({})", resp.status),
            Some(creds::LINEAR_HINT.into()),
        )),
        429 => Err(ToolFailure {
            kind: ToolFailureKind::Unavailable,
            message: format!("{what}: Linear rate limit reached"),
            retryable: true,
            hint: None,
        }),
        s => Err(ToolFailure::execution_failed(
            format!("{what}: Linear answered {s}"),
            s >= 500,
        )),
    }
}

fn read_contract() -> ToolContract {
    ToolContract {
        version: 1,
        recovery: crate::session::durable::RecoveryPolicy::RetrySafe { max_attempts: 2 },
    }
}

pub(crate) fn vars(pairs: &[(&str, Value)]) -> Map<String, Value> {
    pairs
        .iter()
        .map(|(k, v)| ((*k).to_string(), v.clone()))
        .collect()
}

// ── linear_read ──────────────────────────────────────────────────────────────────────────────────

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReadArgs {
    #[serde(rename = "ref")]
    pub target: String,
    #[serde(default)]
    pub offset: Option<usize>,
    #[serde(default)]
    pub limit: Option<usize>,
}

pub struct LinearRead(pub LinearApi);

impl LinearRead {
    async fn render(&self, sandbox: &Sandbox, r: &LinRef) -> Result<(String, Value), ToolFailure> {
        match r {
            LinRef::Issue(id) => {
                let data = self
                    .0
                    .query(sandbox, lin::ISSUE_QUERY, vars(&[("id", json!(id))]), id)
                    .await?;
                let issue = data.get("issue").filter(|v| !v.is_null()).ok_or_else(|| {
                    ToolFailure::not_found(format!(
                        "{id}: no such issue, or not visible to this key"
                    ))
                })?;
                let mut comments = issue
                    .pointer("/comments/nodes")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                let mut page = issue
                    .pointer("/comments/pageInfo")
                    .cloned()
                    .unwrap_or(Value::Null);
                let mut pages = 1;
                while page
                    .get("hasNextPage")
                    .and_then(Value::as_bool)
                    .unwrap_or(false)
                    && pages < MAX_COMMENT_PAGES
                {
                    let after = page.get("endCursor").cloned().unwrap_or(Value::Null);
                    let more = self
                        .0
                        .query(
                            sandbox,
                            lin::COMMENTS_QUERY,
                            vars(&[("id", json!(id)), ("after", after)]),
                            id,
                        )
                        .await?;
                    comments.extend(
                        more.pointer("/issue/comments/nodes")
                            .and_then(Value::as_array)
                            .cloned()
                            .unwrap_or_default(),
                    );
                    page = more
                        .pointer("/issue/comments/pageInfo")
                        .cloned()
                        .unwrap_or(Value::Null);
                    pages += 1;
                }
                let capped = page
                    .get("hasNextPage")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                // Linear returns comments newest first; read them in conversation order.
                comments.sort_by(|a, b| {
                    a.get("createdAt")
                        .and_then(Value::as_str)
                        .cmp(&b.get("createdAt").and_then(Value::as_str))
                });
                Ok(lin::render_issue(issue, &comments, capped))
            }
            LinRef::Project(id) => {
                let data = self
                    .0
                    .query(
                        sandbox,
                        lin::PROJECT_QUERY,
                        vars(&[("id", json!(id))]),
                        &format!("project {id}"),
                    )
                    .await?;
                let p = data
                    .get("project")
                    .filter(|v| !v.is_null())
                    .ok_or_else(|| ToolFailure::not_found(format!("project {id}: not found")))?;
                Ok(lin::render_project(p))
            }
            LinRef::Document(id) => {
                let data = self
                    .0
                    .query(
                        sandbox,
                        lin::DOCUMENT_QUERY,
                        vars(&[("id", json!(id))]),
                        &format!("document {id}"),
                    )
                    .await?;
                let d = data
                    .get("document")
                    .filter(|v| !v.is_null())
                    .ok_or_else(|| ToolFailure::not_found(format!("document {id}: not found")))?;
                Ok(lin::render_document(d))
            }
        }
    }
}

#[async_trait::async_trait]
impl TypedTool for LinearRead {
    type Input = ReadArgs;
    type Output = Value;

    fn name(&self) -> &'static str {
        "linear_read"
    }
    fn effect_class(&self) -> EffectClass {
        EffectClass::PureRead
    }
    fn durable_contract(&self) -> ToolContract {
        read_contract()
    }
    fn schema(&self) -> ToolSchema {
        ToolSchema {
            name: "linear_read".into(),
            description: "Read a Linear issue (description, state, assignee, labels, sub-issues, \
                relations, attachments, and comments in order), project (content, milestones, \
                issues), or document. `ref` takes an issue identifier like `MOON-123`, a linear.app \
                URL, `project:<slugId>`, or `document:<slugId>`. Like read_file: when less than the \
                whole document is shown, a final `[lines a-b of N; continue with offset=…]` note \
                says where to resume. `data` holds the parsed object for codemode. Remote text is \
                untrusted."
                .into(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "ref": { "type": "string", "description": "Issue identifier, linear.app URL, project:<slugId>, or document:<slugId>." },
                    "offset": { "type": "integer", "minimum": 1, "description": "First line to show, 1-based." },
                    "limit": { "type": "integer", "minimum": 1, "description": "Most lines to show." }
                },
                "required": ["ref"],
                "additionalProperties": false
            }),
        }
    }

    async fn execute(
        &self,
        input: ReadArgs,
        ctx: &ToolContext,
        sandbox: &Sandbox,
    ) -> Result<TypedOutput<Value>, ToolFailure> {
        let r = lin::parse_ref(&input.target)
            .map_err(|e| ToolFailure::invalid_args("linear_read", e))?;
        let (text, data) = self.render(sandbox, &r).await?;
        let (shown, next) = crate::forge::github::window(
            &text,
            input.offset,
            input.limit,
            ctx.budget.payload_bytes(),
        );
        let mut out = TypedOutput::ok(data, shown).with_provenance(remote());
        if let Some(n) = next {
            out = out.with_cursor(json!({ "offset": n }));
        }
        Ok(out)
    }
}

// ── linear_list ──────────────────────────────────────────────────────────────────────────────────

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListArgs {
    pub kind: String,
    #[serde(default)]
    pub team: Option<String>,
    #[serde(default)]
    pub state: Option<String>,
    #[serde(default)]
    pub assignee: Option<String>,
    #[serde(default)]
    pub label: Option<String>,
    #[serde(default)]
    pub project: Option<String>,
    #[serde(default)]
    pub cycle: Option<u32>,
    #[serde(default)]
    pub query: Option<String>,
    #[serde(default)]
    pub limit: Option<u32>,
    #[serde(default)]
    pub cursor: Option<String>,
}

pub struct LinearList(pub LinearApi);

#[async_trait::async_trait]
impl TypedTool for LinearList {
    type Input = ListArgs;
    type Output = Value;

    fn name(&self) -> &'static str {
        "linear_list"
    }
    fn effect_class(&self) -> EffectClass {
        EffectClass::PureRead
    }
    fn durable_contract(&self) -> ToolContract {
        read_contract()
    }
    fn schema(&self) -> ToolSchema {
        ToolSchema {
            name: "linear_list".into(),
            description: "List Linear issues, projects, teams, cycles, labels, states (workflow \
                states), users, or documents, most recently updated first, one line each. Filters: \
                `team` (key or name), `state` (a state name like \"In Review\", or a type: triage, \
                backlog, unstarted, started, completed, canceled), `assignee` (\"me\", \"none\", a \
                name or email), `label`, `project` (name or slugId), `cycle` (number), and `query` \
                (text in titles/descriptions or names). A kind refuses filters it cannot take. When \
                more remain, the result ends with a cursor note; pass it back as `cursor`. Read one \
                item with linear_read."
                .into(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "kind": { "type": "string", "enum": lin::list_kind_names() },
                    "team": { "type": "string" },
                    "state": { "type": "string", "description": "A workflow state name (\"In Progress\", \"In Review\") or a state type: backlog, unstarted, started (every in-flight state, e.g. In Progress and In Review), completed, canceled, triage." },
                    "assignee": { "type": "string" },
                    "label": { "type": "string" },
                    "project": { "type": "string" },
                    "cycle": { "type": "integer", "minimum": 1 },
                    "query": { "type": "string" },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 100, "description": "Items per page (default 50)." },
                    "cursor": { "type": "string" }
                },
                "required": ["kind"],
                "additionalProperties": false
            }),
        }
    }

    async fn execute(
        &self,
        a: ListArgs,
        ctx: &ToolContext,
        sandbox: &Sandbox,
    ) -> Result<TypedOutput<Value>, ToolFailure> {
        let kind = lin::list_kind(&a.kind).ok_or_else(|| {
            ToolFailure::invalid_args(
                "linear_list",
                format!(
                    "unknown kind {:?}; expected one of {}",
                    a.kind,
                    lin::list_kind_names().join(", ")
                ),
            )
        })?;
        let filters = lin::Filters {
            team: a.team.clone(),
            state: a.state.clone(),
            assignee: a.assignee.clone(),
            label: a.label.clone(),
            project: a.project.clone(),
            cycle: a.cycle,
            query: a.query.clone(),
        };
        let filter = lin::build_filter(kind.name, &filters)
            .map_err(|e| ToolFailure::invalid_args("linear_list", e))?;
        let mut v = vars(&[("first", json!(a.limit.unwrap_or(50).clamp(1, 100)))]);
        if let Some(c) = &a.cursor {
            v.insert("after".into(), json!(c));
        }
        if let Some(f) = filter {
            v.insert("filter".into(), f);
        }
        let data = self
            .0
            .query(sandbox, kind.query, v, &format!("{} list", kind.name))
            .await?;
        let conn = data.get(kind.field).cloned().unwrap_or(Value::Null);
        let items = conn
            .get("nodes")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let cursor = conn
            .get("pageInfo")
            .filter(|p| {
                p.get("hasNextPage")
                    .and_then(Value::as_bool)
                    .unwrap_or(false)
            })
            .and_then(|p| p.get("endCursor"))
            .and_then(Value::as_str)
            .map(str::to_string);
        let (lines, rows): (Vec<String>, Vec<Value>) =
            items.iter().map(|i| lin::list_item(kind.name, i)).unzip();
        let mut text = if lines.is_empty() {
            format!("No {} match.", kind.name)
        } else {
            lines.join("\n")
        };
        if text.len() > ctx.budget.payload_bytes() {
            text = crate::forge::github::window(&text, None, None, ctx.budget.payload_bytes()).0;
        }
        if let Some(c) = &cursor {
            text.push_str(&format!("\n[more {}: cursor={c}]", kind.name));
        }
        let mut out = TypedOutput::ok(
            json!({"kind": kind.name, "items": rows, "next_cursor": cursor}),
            text,
        )
        .with_provenance(remote());
        if let Some(c) = cursor {
            out = out.with_cursor(json!({ "cursor": c }));
        }
        Ok(out)
    }
}

// ── linear_edit / linear_ensure_line ─────────────────────────────────────────────────────────────

pub const LINEAR_EDIT_TOOLS: &[&str] = &["linear_edit", "linear_ensure_line"];

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EditArgs {
    #[serde(rename = "ref")]
    pub target: String,
    #[serde(default)]
    pub field: Option<String>,
    pub old_string: String,
    pub new_string: String,
    #[serde(default)]
    pub replace_all: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnsureArgs {
    #[serde(rename = "ref")]
    pub target: String,
    #[serde(default)]
    pub field: Option<String>,
    #[serde(default)]
    pub line: Option<String>,
    #[serde(default)]
    pub regexp: Option<String>,
    #[serde(default)]
    pub search_string: Option<String>,
    #[serde(default)]
    pub state: crate::fileops::LineState,
    #[serde(default)]
    pub insert_after: Option<String>,
    #[serde(default)]
    pub insert_before: Option<String>,
}

/// Fetch a Linear text field, run `op`, and store the result. Shared by both edit tools.
async fn linear_write(
    api: &LinearApi,
    sandbox: &Sandbox,
    tool: &str,
    raw_ref: &str,
    field: Option<&str>,
    multiline_only: bool,
    op: &super::remote_text::Op,
) -> Result<TypedOutput<Value>, ToolFailure> {
    use super::remote_text;
    let r = lin::parse_ref(raw_ref).map_err(|e| ToolFailure::invalid_args(tool, e))?;
    let (target, id) = lin::text_target(&r);
    let field = field.unwrap_or(target.fields[0]);
    if !target.fields.contains(&field) {
        return Err(ToolFailure::invalid_args(
            tool,
            format!(
                "a {} has editable fields {}",
                target.entity,
                target.fields.join(", ")
            ),
        ));
    }
    if multiline_only && matches!(field, "title" | "name") {
        return Err(ToolFailure::invalid_args(
            tool,
            format!("{field} is a single line; use linear_edit"),
        ));
    }
    let label = format!("{id} {field}");
    let data = api
        .query(sandbox, target.fetch, vars(&[("id", json!(id))]), id)
        .await?;
    let entity = data
        .get(target.entity)
        .filter(|v| !v.is_null())
        .ok_or_else(|| {
            ToolFailure::not_found(format!(
                "{id}: no such {}, or not visible to this key",
                target.entity
            ))
        })?;
    let uuid = entity
        .get("id")
        .and_then(Value::as_str)
        .unwrap_or(id)
        .to_string();
    let url = entity
        .get("url")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let current = entity
        .get(field)
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let outcome = remote_text::run(tool, &label, &current, op)?;
    let Some(new_text) = outcome.new_text else {
        let d = remote_text::data("linear", id, field, false, &current, json!({ "url": url }));
        return Ok(TypedOutput::ok(d, outcome.summary)
            .with_changed(false)
            .with_provenance(remote()));
    };
    if matches!(field, "title" | "name") && (new_text.trim().is_empty() || new_text.contains('\n'))
    {
        return Err(ToolFailure::invalid_args(
            tool,
            format!("a {field} must be one non-empty line"),
        ));
    }
    let result = api
        .query(
            sandbox,
            target.update,
            vars(&[("id", json!(uuid)), ("input", json!({ field: new_text }))]),
            &label,
        )
        .await
        .map_err(|e| {
            if e.kind == ToolFailureKind::ExecutionFailed {
                // The mutation may have landed before the failure: never claim it did not.
                ToolFailure::outcome_unknown(format!("{tool}: {label}: {}", e.message))
            } else {
                e
            }
        })?;
    let payload = result
        .get(target.mutation_field)
        .cloned()
        .unwrap_or(Value::Null);
    if !payload
        .get("success")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        return Err(ToolFailure::execution_failed(
            format!("{tool}: {label}: Linear reported the update did not succeed"),
            true,
        ));
    }
    let stored = payload
        .get(target.entity)
        .and_then(|e| e.get(field))
        .and_then(Value::as_str)
        .unwrap_or(&new_text)
        .to_string();
    let mut summary = format!("{}\nURL: {url}", outcome.summary);
    if stored != new_text {
        summary
            .push_str("\n[Linear normalized the markdown on save; re-read before the next edit]");
    }
    let d = remote_text::data("linear", id, field, true, &stored, json!({ "url": url }));
    Ok(TypedOutput::ok(d, summary)
        .with_changed(true)
        .with_diff(remote_text::diff(&label, &current, &stored))
        .with_provenance(remote()))
}

pub struct LinearEdit(pub LinearApi);

#[async_trait::async_trait]
impl TypedTool for LinearEdit {
    type Input = EditArgs;
    type Output = Value;

    fn name(&self) -> &'static str {
        "linear_edit"
    }
    fn effect_class(&self) -> EffectClass {
        EffectClass::ConvergentWrite
    }
    fn schema(&self) -> ToolSchema {
        let mut props = super::remote_text::edit_properties();
        props["ref"] = json!({ "type": "string", "description": "Issue identifier (`MOON-123`), linear.app URL, project:<slugId>, or document:<slugId>." });
        props["field"] = json!({ "type": "string", "enum": ["description", "title", "content", "name"],
            "description": "Issue: description (default) or title. Document: content (default) or title. Project: content (default), description, or name." });
        ToolSchema {
            name: "linear_edit".into(),
            description: "Replace exact text in a Linear issue description (or title), document, or \
                project, like edit_file: `old_string` must match exactly and, unless `replace_all`, \
                once. Idempotent: repeating an edit that already landed reports unchanged. The \
                current text is fetched fresh, so an edit based on stale text fails instead of \
                overwriting someone else's change. Use linear_read to see the text first."
                .into(),
            parameters: json!({
                "type": "object",
                "properties": props,
                "required": ["ref", "old_string", "new_string"],
                "additionalProperties": false
            }),
        }
    }

    async fn execute(
        &self,
        a: EditArgs,
        _ctx: &ToolContext,
        sandbox: &Sandbox,
    ) -> Result<TypedOutput<Value>, ToolFailure> {
        let op = super::remote_text::Op::Edit(super::remote_text::EditArgs {
            old_string: lin::as_stored(&a.old_string),
            new_string: lin::as_stored(&a.new_string),
            replace_all: a.replace_all,
        });
        linear_write(
            &self.0,
            sandbox,
            "linear_edit",
            &a.target,
            a.field.as_deref(),
            false,
            &op,
        )
        .await
    }
}

pub struct LinearEnsureLine(pub LinearApi);

#[async_trait::async_trait]
impl TypedTool for LinearEnsureLine {
    type Input = EnsureArgs;
    type Output = Value;

    fn name(&self) -> &'static str {
        "linear_ensure_line"
    }
    fn effect_class(&self) -> EffectClass {
        EffectClass::ConvergentWrite
    }
    fn schema(&self) -> ToolSchema {
        let mut props = super::remote_text::ensure_properties();
        props["ref"] = json!({ "type": "string", "description": "Issue identifier (`MOON-123`), linear.app URL, project:<slugId>, or document:<slugId>." });
        props["field"] = json!({ "type": "string", "enum": ["description", "content"], "description": "Default: the issue description, or the document/project content." });
        ToolSchema {
            name: "linear_ensure_line".into(),
            description: "Make sure one line is present in, or absent from, a Linear issue \
                description, document, or project content, like ensure_line (Ansible lineinfile): \
                ideal for checklist items and status lines. Idempotent: running it again reports \
                unchanged. state=present: with `regexp` or `search_string`, the last matching line \
                becomes `line`; otherwise `line` is inserted unless an identical line exists. \
                state=absent: removes every matching line."
                .into(),
            parameters: json!({
                "type": "object",
                "properties": props,
                "required": ["ref"],
                "additionalProperties": false
            }),
        }
    }

    async fn execute(
        &self,
        a: EnsureArgs,
        _ctx: &ToolContext,
        sandbox: &Sandbox,
    ) -> Result<TypedOutput<Value>, ToolFailure> {
        let op = super::remote_text::Op::Ensure(super::remote_text::EnsureArgs {
            line: a.line.as_deref().map(lin::as_stored),
            regexp: a.regexp,
            search_string: a.search_string,
            state: a.state,
            insert_after: a.insert_after,
            insert_before: a.insert_before,
        });
        linear_write(
            &self.0,
            sandbox,
            "linear_ensure_line",
            &a.target,
            a.field.as_deref(),
            true,
            &op,
        )
        .await
    }
}

pub fn build(name: &str) -> Option<Box<dyn Tool>> {
    match name {
        "linear_read" => Some(Box::new(TypedToolAdapter(LinearRead(LinearApi::default())))),
        "linear_list" => Some(Box::new(TypedToolAdapter(LinearList(LinearApi::default())))),
        "linear_edit" => Some(Box::new(TypedToolAdapter(LinearEdit(LinearApi::default())))),
        "linear_ensure_line" => Some(Box::new(TypedToolAdapter(LinearEnsureLine(
            LinearApi::default(),
        )))),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::forge::{ApiBody, AuthScheme};
    use std::sync::Mutex;

    struct Fake {
        answers: Mutex<Vec<ApiResponse>>,
        seen: Mutex<Vec<(Value, Option<Credential>)>>,
    }

    fn ok(body: Value) -> ApiResponse {
        ApiResponse {
            status: 200,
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

    #[async_trait::async_trait]
    impl Transport for Fake {
        async fn run(
            &self,
            _s: &Sandbox,
            req: WorkerRequest,
        ) -> Result<Vec<ApiResponse>, ToolFailure> {
            let call = &req.calls[0];
            assert_eq!(call.service, Service::Linear);
            assert_eq!(call.path, "/graphql");
            self.seen
                .lock()
                .unwrap()
                .push((call.body.clone().unwrap(), req.linear.clone()));
            Ok(vec![self.answers.lock().unwrap().remove(0)])
        }
    }

    fn api(answers: Vec<ApiResponse>) -> (LinearApi, Arc<Fake>) {
        let fake = Arc::new(Fake {
            answers: Mutex::new(answers),
            seen: Mutex::new(Vec::new()),
        });
        let cred = Credential {
            secret: "lin_api_k".into(),
            scheme: AuthScheme::Raw,
        };
        (LinearApi::new(fake.clone(), LinearCreds::Fixed(cred)), fake)
    }

    fn sb() -> Sandbox {
        Sandbox::host(Vec::new())
    }

    #[tokio::test]
    async fn reads_an_issue_and_pages_comments_in_order() {
        let issue = json!({"data": {"issue": {
            "identifier": "MOON-1", "title": "Plugins", "state": {"name": "Todo", "type": "unstarted"},
            "team": {"key": "MOON"}, "url": "u", "description": "do it",
            "comments": {"nodes": [{"id": "c2", "body": "second", "createdAt": "2026-01-02T00:00:00Z", "user": {"displayName": "b"}}],
                         "pageInfo": {"hasNextPage": true, "endCursor": "X"}}
        }}});
        let more = json!({"data": {"issue": {"comments": {
            "nodes": [{"id": "c1", "body": "first", "createdAt": "2026-01-01T00:00:00Z", "user": {"displayName": "a"}}],
            "pageInfo": {"hasNextPage": false}
        }}}});
        let (api, fake) = api(vec![ok(issue), ok(more)]);
        let out = LinearRead(api)
            .execute(
                ReadArgs {
                    target: "moon-1".into(),
                    offset: None,
                    limit: None,
                },
                &ToolContext::default(),
                &sb(),
            )
            .await
            .unwrap();
        let first = out.summary.find("first").unwrap();
        let second = out.summary.find("second").unwrap();
        assert!(first < second, "comments read oldest first");
        assert_eq!(out.data["comments"].as_array().unwrap().len(), 2);
        assert!(matches!(out.provenance, Provenance::Remote { .. }));
        let seen = fake.seen.lock().unwrap();
        assert_eq!(seen[0].0["variables"]["id"], "MOON-1");
        assert_eq!(seen[1].0["variables"]["after"], "X");
        assert_eq!(seen[0].1.as_ref().unwrap().scheme, AuthScheme::Raw);
    }

    #[tokio::test]
    async fn missing_issue_and_bad_key_are_typed() {
        let (api, _) = api(vec![
            ok(json!({"data": {"issue": null}})),
            ApiResponse {
                status: 401,
                ..ok(
                    json!({"errors": [{"message": "Authentication required", "extensions": {"code": "AUTHENTICATION_ERROR"}}]}),
                )
            },
        ]);
        let read = LinearRead(api);
        let e = read
            .execute(
                ReadArgs {
                    target: "MOON-9".into(),
                    offset: None,
                    limit: None,
                },
                &ToolContext::default(),
                &sb(),
            )
            .await
            .unwrap_err();
        assert_eq!(e.kind, ToolFailureKind::NotFound);
        let e = read
            .execute(
                ReadArgs {
                    target: "MOON-9".into(),
                    offset: None,
                    limit: None,
                },
                &ToolContext::default(),
                &sb(),
            )
            .await
            .unwrap_err();
        assert_eq!(e.kind, ToolFailureKind::NotGranted);
        assert!(e.hint.unwrap().contains("bee auth linear"));
    }

    #[tokio::test]
    async fn list_sends_the_filter_and_returns_a_cursor() {
        let page = json!({"data": {"issues": {
            "nodes": [{"identifier": "MOON-373", "title": "Plugins M1", "state": {"name": "Backlog", "type": "backlog"}, "updatedAt": "2026-12-12T15:15:27Z", "labels": {"nodes": [{"name": "Feature"}]}}],
            "pageInfo": {"hasNextPage": true, "endCursor": "CUR"}
        }}});
        let (api, fake) = api(vec![ok(page)]);
        let args: ListArgs =
            serde_json::from_value(json!({"kind": "issues", "team": "MOON", "state": "backlog"}))
                .unwrap();
        let out = LinearList(api)
            .execute(args, &ToolContext::default(), &sb())
            .await
            .unwrap();
        assert!(out.summary.contains("MOON-373 [Backlog] Plugins M1"));
        assert!(out.summary.ends_with("cursor=CUR]"));
        let body = &fake.seen.lock().unwrap()[0].0;
        assert_eq!(
            body["variables"]["filter"]["and"][1]["state"]["type"]["eq"],
            "backlog"
        );
    }

    #[tokio::test]
    async fn linear_edit_mutates_by_uuid_and_converges() {
        let fetched = json!({"data": {"issue": {"id": "uuid-1", "identifier": "MOON-1", "url": "u", "description": "Plan\n- [ ] ship\n"}}});
        let updated = json!({"data": {"issueUpdate": {"success": true, "issue": {"description": "Plan\n- [X] ship\n"}}}});
        let (api, fake) = api(vec![ok(fetched), ok(updated)]);
        let args = EditArgs {
            target: "MOON-1".into(),
            field: None,
            old_string: "- [ ] ship".into(),
            new_string: "- [x] ship".into(),
            replace_all: false,
        };
        let out = LinearEdit(api)
            .execute(args, &ToolContext::default(), &sb())
            .await
            .unwrap();
        assert_eq!(out.changed, Some(true));
        assert!(out.diff.is_some());
        {
            let seen = fake.seen.lock().unwrap();
            assert_eq!(seen[1].0["variables"]["id"], "uuid-1");
            assert_eq!(
                seen[1].0["variables"]["input"]["description"],
                "Plan\n- [X] ship\n"
            );
        }

        let already = json!({"data": {"issue": {"id": "uuid-1", "identifier": "MOON-1", "url": "u", "description": "Plan\n- [X] ship\n"}}});
        let (api, fake) = super::tests::api(vec![ok(already)]);
        let args = EditArgs {
            target: "MOON-1".into(),
            field: None,
            old_string: "- [ ] ship".into(),
            new_string: "- [x] ship".into(),
            replace_all: false,
        };
        let out = LinearEdit(api)
            .execute(args, &ToolContext::default(), &sb())
            .await
            .unwrap();
        assert_eq!(out.changed, Some(false));
        assert_eq!(
            fake.seen.lock().unwrap().len(),
            1,
            "no mutation when already applied"
        );
    }

    #[tokio::test]
    async fn ensure_line_refuses_single_line_fields() {
        let (api, _) = api(vec![]);
        let args: EnsureArgs =
            serde_json::from_value(json!({"ref": "MOON-1", "field": "title", "line": "x"}))
                .unwrap();
        // `title` is not in the ensure_line schema enum, but a model may still send it.
        let e = LinearEnsureLine(api)
            .execute(args, &ToolContext::default(), &sb())
            .await
            .unwrap_err();
        assert_eq!(e.kind, ToolFailureKind::InvalidArgs);
    }

    #[test]
    fn tools_are_codemode_eligible_pure_reads() {
        for name in LINEAR_READ_TOOLS {
            let t = build(name).unwrap();
            assert_eq!(t.effect_class(), EffectClass::PureRead);
            assert!(t.codemode_eligible());
        }
    }
}
