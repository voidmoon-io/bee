//! Linear addressing, GraphQL documents, and rendering for the `linear_*` tools.
//!
//! Pure functions only, like [`super::github`]. Every query here is checked against Linear's
//! published schema (`packages/sdk/src/schema.graphql` in `linear/linear`) by
//! `tests::queries_only_use_schema_fields` when that file is available.

use serde_json::{json, Map, Value};

/// Something `linear_read` can read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LinRef {
    /// `MOON-123` (Linear resolves identifiers in `issue(id:)`).
    Issue(String),
    /// A project's `slugId` (the hex tail of its URL) or UUID.
    Project(String),
    /// A document's `slugId` or UUID.
    Document(String),
}

const REF_FORMS: &str = "Accepted forms: an issue identifier like `MOON-123`; a linear.app issue, \
project, or document URL; `project:<slugId>`; `document:<slugId>`.";

fn issue_identifier(s: &str) -> Option<String> {
    let up = s.trim().to_ascii_uppercase();
    let (team, num) = up.split_once('-')?;
    let ok = !team.is_empty()
        && team.len() <= 10
        && team.chars().next().is_some_and(|c| c.is_ascii_alphabetic())
        && team.chars().all(|c| c.is_ascii_alphanumeric())
        && !num.is_empty()
        && num.len() <= 9
        && num.chars().all(|c| c.is_ascii_digit())
        && num != "0";
    ok.then_some(up)
}

fn valid_slug_id(s: &str) -> bool {
    !s.is_empty() && s.len() <= 64 && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
}

/// `project-name-1a2b3c4d` → `1a2b3c4d`.
fn slug_tail(s: &str) -> &str {
    s.rsplit('-').next().unwrap_or(s)
}

pub fn parse_ref(input: &str) -> Result<LinRef, String> {
    let s = input.trim();
    if let Some(id) = issue_identifier(s) {
        return Ok(LinRef::Issue(id));
    }
    for (prefix, make) in [
        ("project:", LinRef::Project as fn(String) -> LinRef),
        ("document:", LinRef::Document as fn(String) -> LinRef),
    ] {
        if let Some(rest) = s.strip_prefix(prefix) {
            let rest = rest.trim();
            if !valid_slug_id(rest) {
                return Err(format!("not a valid id in {s:?}"));
            }
            return Ok(make(rest.to_string()));
        }
    }
    let tail = s
        .strip_prefix("https://linear.app/")
        .or_else(|| s.strip_prefix("linear.app/"))
        .ok_or_else(|| format!("cannot read {s:?}. {REF_FORMS}"))?;
    let tail = tail.split(['?', '#']).next().unwrap_or("");
    let segs: Vec<&str> = tail.split('/').filter(|x| !x.is_empty()).collect();
    match segs.as_slice() {
        [_ws, "issue", id, ..] => issue_identifier(id)
            .map(LinRef::Issue)
            .ok_or_else(|| format!("not an issue identifier in {s:?}")),
        [_ws, "project", slug, ..] if valid_slug_id(slug_tail(slug)) => {
            Ok(LinRef::Project(slug_tail(slug).to_string()))
        }
        [_ws, "document", slug, ..] if valid_slug_id(slug_tail(slug)) => {
            Ok(LinRef::Document(slug_tail(slug).to_string()))
        }
        _ => Err(format!("unsupported Linear URL {s:?}. {REF_FORMS}")),
    }
}

// ── GraphQL documents ────────────────────────────────────────────────────────────────────────────

pub const ISSUE_QUERY: &str = r#"query BeeIssue($id: String!) {
  issue(id: $id) {
    id identifier title description url priority priorityLabel estimate
    createdAt updatedAt startedAt completedAt canceledAt dueDate
    state { name type }
    team { key name }
    assignee { name displayName }
    creator { name displayName }
    project { name url }
    cycle { number name }
    parent { identifier title }
    labels { nodes { name } }
    children(first: 50) { nodes { identifier title state { name } } }
    relations(first: 50) { nodes { type relatedIssue { identifier title } } }
    inverseRelations(first: 50) { nodes { type issue { identifier title } } }
    attachments(first: 50) { nodes { title url } }
    comments(first: 100) { nodes { id body createdAt user { name displayName } parent { id } } pageInfo { hasNextPage endCursor } }
  }
}"#;

pub const COMMENTS_QUERY: &str = r#"query BeeIssueComments($id: String!, $after: String) {
  issue(id: $id) {
    comments(first: 100, after: $after) { nodes { id body createdAt user { name displayName } parent { id } } pageInfo { hasNextPage endCursor } }
  }
}"#;

pub const PROJECT_QUERY: &str = r#"query BeeProject($id: String!) {
  project(id: $id) {
    id name description content url slugId state progress startDate targetDate createdAt updatedAt
    lead { name displayName }
    teams { nodes { key } }
    projectMilestones { nodes { name targetDate } }
    issues(first: 100) { nodes { identifier title state { name } assignee { displayName } } }
  }
}"#;

pub const DOCUMENT_QUERY: &str = r#"query BeeDocument($id: String!) {
  document(id: $id) {
    id title content url slugId createdAt updatedAt
    creator { name displayName }
    project { name }
  }
}"#;

/// A document whose text `linear_edit` / `linear_ensure_line` can change: how to fetch it, how to
/// store it, and which fields hold editable text (the first is the default).
pub struct TextTarget {
    pub entity: &'static str,
    pub fetch: &'static str,
    pub update: &'static str,
    pub mutation_field: &'static str,
    pub fields: &'static [&'static str],
}

pub const ISSUE_TEXT: TextTarget = TextTarget {
    entity: "issue",
    fetch: r#"query BeeIssueText($id: String!) {
  issue(id: $id) { id identifier url title description updatedAt }
}"#,
    update: r#"mutation BeeIssueUpdate($id: String!, $input: IssueUpdateInput!) {
  issueUpdate(id: $id, input: $input) { success issue { id identifier url title description updatedAt } }
}"#,
    mutation_field: "issueUpdate",
    fields: &["description", "title"],
};

pub const DOCUMENT_TEXT: TextTarget = TextTarget {
    entity: "document",
    fetch: r#"query BeeDocumentText($id: String!) {
  document(id: $id) { id url title content updatedAt }
}"#,
    update: r#"mutation BeeDocumentUpdate($id: String!, $input: DocumentUpdateInput!) {
  documentUpdate(id: $id, input: $input) { success document { id url title content updatedAt } }
}"#,
    mutation_field: "documentUpdate",
    fields: &["content", "title"],
};

pub const PROJECT_TEXT: TextTarget = TextTarget {
    entity: "project",
    fetch: r#"query BeeProjectText($id: String!) {
  project(id: $id) { id url name description content updatedAt }
}"#,
    update: r#"mutation BeeProjectUpdate($id: String!, $input: ProjectUpdateInput!) {
  projectUpdate(id: $id, input: $input) { success project { id url name description content updatedAt } }
}"#,
    mutation_field: "projectUpdate",
    fields: &["content", "description", "name"],
};

/// Rewrites text the way Linear stores it, so a convergent edit compares against what a later read
/// returns: Linear saves a checked task-list item `- [x]` as `- [X]`.
pub fn as_stored(text: &str) -> String {
    text.split('\n')
        .map(|line| {
            let body = line.trim_start();
            let indent = &line[..line.len() - body.len()];
            for bullet in ["- ", "* ", "+ "] {
                if let Some(rest) = body.strip_prefix(bullet) {
                    if let Some(rest) = rest.strip_prefix("[x]") {
                        return format!("{indent}{bullet}[X]{rest}");
                    }
                }
            }
            line.to_string()
        })
        .collect::<Vec<_>>()
        .join("\n")
}

pub fn text_target(r: &LinRef) -> (&'static TextTarget, &str) {
    match r {
        LinRef::Issue(id) => (&ISSUE_TEXT, id),
        LinRef::Document(id) => (&DOCUMENT_TEXT, id),
        LinRef::Project(id) => (&PROJECT_TEXT, id),
    }
}

/// `linear_ensure_issue`'s lookup, in one round trip: the team with its workflow states, the
/// requested labels, and any issue already carrying the key's marker.
pub const ENSURE_ISSUE_CONTEXT: &str = r#"query BeeEnsureIssueContext($team: TeamFilter!, $labels: IssueLabelFilter!, $find: IssueFilter!) {
  teams(filter: $team, first: 2) { nodes { id key states { nodes { id name type } } } }
  issueLabels(filter: $labels, first: 100) { nodes { id name team { id } } }
  issues(filter: $find, first: 3) { nodes { id identifier url title description priority state { id name type } labels { nodes { id name } } } }
}"#;

pub const ISSUE_CREATE: &str = r#"mutation BeeIssueCreate($input: IssueCreateInput!) {
  issueCreate(input: $input) { success issue { id identifier url title state { name } } }
}"#;

pub const ISSUE_ENSURE_UPDATE: &str = r#"mutation BeeIssueEnsureUpdate($id: String!, $input: IssueUpdateInput!) {
  issueUpdate(id: $id, input: $input) { success issue { id identifier url title state { name } } }
}"#;

pub const COMMENT_CREATE: &str = r#"mutation BeeCommentCreate($input: CommentCreateInput!) {
  commentCreate(input: $input) { success comment { id url } }
}"#;

pub const COMMENT_UPDATE: &str = r#"mutation BeeCommentUpdate($id: String!, $input: CommentUpdateInput!) {
  commentUpdate(id: $id, input: $input) { success comment { id url } }
}"#;

/// A `linear_list` kind: its GraphQL document and the filter input type it takes (if any).
pub struct ListKind {
    pub name: &'static str,
    pub query: &'static str,
    pub field: &'static str,
}

pub const LIST_KINDS: &[ListKind] = &[
    ListKind {
        name: "issues",
        field: "issues",
        query: r#"query BeeIssues($first: Int, $after: String, $filter: IssueFilter) {
  issues(first: $first, after: $after, filter: $filter, orderBy: updatedAt) {
    nodes { identifier title url priorityLabel createdAt updatedAt state { name type } assignee { displayName } team { key } labels { nodes { name } } project { name } }
    pageInfo { hasNextPage endCursor }
  }
}"#,
    },
    ListKind {
        name: "projects",
        field: "projects",
        query: r#"query BeeProjects($first: Int, $after: String, $filter: ProjectFilter) {
  projects(first: $first, after: $after, filter: $filter, orderBy: updatedAt) {
    nodes { name slugId url state progress targetDate updatedAt lead { displayName } }
    pageInfo { hasNextPage endCursor }
  }
}"#,
    },
    ListKind {
        name: "teams",
        field: "teams",
        query: r#"query BeeTeams($first: Int, $after: String, $filter: TeamFilter) {
  teams(first: $first, after: $after, filter: $filter) {
    nodes { key name description }
    pageInfo { hasNextPage endCursor }
  }
}"#,
    },
    ListKind {
        name: "cycles",
        field: "cycles",
        query: r#"query BeeCycles($first: Int, $after: String, $filter: CycleFilter) {
  cycles(first: $first, after: $after, filter: $filter) {
    nodes { number name startsAt endsAt progress team { key } }
    pageInfo { hasNextPage endCursor }
  }
}"#,
    },
    ListKind {
        name: "labels",
        field: "issueLabels",
        query: r#"query BeeLabels($first: Int, $after: String, $filter: IssueLabelFilter) {
  issueLabels(first: $first, after: $after, filter: $filter) {
    nodes { name color team { key } }
    pageInfo { hasNextPage endCursor }
  }
}"#,
    },
    ListKind {
        name: "states",
        field: "workflowStates",
        query: r#"query BeeStates($first: Int, $after: String, $filter: WorkflowStateFilter) {
  workflowStates(first: $first, after: $after, filter: $filter) {
    nodes { name type position team { key } }
    pageInfo { hasNextPage endCursor }
  }
}"#,
    },
    ListKind {
        name: "users",
        field: "users",
        query: r#"query BeeUsers($first: Int, $after: String, $filter: UserFilter) {
  users(first: $first, after: $after, filter: $filter) {
    nodes { name displayName email active }
    pageInfo { hasNextPage endCursor }
  }
}"#,
    },
    ListKind {
        name: "documents",
        field: "documents",
        query: r#"query BeeDocuments($first: Int, $after: String, $filter: DocumentFilter) {
  documents(first: $first, after: $after, filter: $filter, orderBy: updatedAt) {
    nodes { title slugId url updatedAt project { name } }
    pageInfo { hasNextPage endCursor }
  }
}"#,
    },
];

pub fn list_kind(name: &str) -> Option<&'static ListKind> {
    LIST_KINDS.iter().find(|k| k.name == name)
}

pub fn list_kind_names() -> Vec<&'static str> {
    LIST_KINDS.iter().map(|k| k.name).collect()
}

/// `linear_list` filters, as given by the model.
#[derive(Debug, Default, Clone)]
pub struct Filters {
    pub team: Option<String>,
    pub state: Option<String>,
    pub assignee: Option<String>,
    pub label: Option<String>,
    pub project: Option<String>,
    pub cycle: Option<u32>,
    pub query: Option<String>,
}

const STATE_TYPES: &[&str] = &[
    "triage",
    "backlog",
    "unstarted",
    "started",
    "completed",
    "canceled",
];

fn team_filter(t: &str) -> Value {
    json!({ "or": [ { "key": { "eqIgnoreCase": t } }, { "name": { "eqIgnoreCase": t } } ] })
}

/// The GraphQL `filter` variable for `kind`, or an error naming filters that kind cannot take.
pub fn build_filter(kind: &str, f: &Filters) -> Result<Option<Value>, String> {
    let mut and: Vec<Value> = Vec::new();
    let mut unsupported: Vec<&str> = Vec::new();
    let mut take = |name: &'static str, present: bool, allowed: bool| {
        if present && !allowed {
            unsupported.push(name);
        }
        present && allowed
    };
    let is = |k: &[&str]| k.contains(&kind);
    if take(
        "team",
        f.team.is_some(),
        is(&["issues", "cycles", "labels", "states", "projects"]),
    ) {
        let t = f.team.as_deref().unwrap_or_default();
        and.push(match kind {
            "projects" => json!({ "accessibleTeams": { "some": team_filter(t) } }),
            "teams" => team_filter(t),
            _ => json!({ "team": team_filter(t) }),
        });
    }
    if take("state", f.state.is_some(), is(&["issues", "projects"])) {
        let st = f.state.as_deref().unwrap_or_default();
        let lower = st.to_ascii_lowercase();
        and.push(match kind {
            "projects" => json!({ "state": { "eqIgnoreCase": st } }),
            _ if STATE_TYPES.contains(&lower.as_str()) => {
                json!({ "state": { "type": { "eq": lower } } })
            }
            _ => json!({ "state": { "name": { "eqIgnoreCase": st } } }),
        });
    }
    if take("assignee", f.assignee.is_some(), is(&["issues"])) {
        let a = f.assignee.as_deref().unwrap_or_default();
        and.push(match a.to_ascii_lowercase().as_str() {
            "me" => json!({ "assignee": { "isMe": { "eq": true } } }),
            "none" | "unassigned" => json!({ "assignee": { "null": true } }),
            _ => json!({ "assignee": { "or": [
                { "displayName": { "eqIgnoreCase": a } },
                { "name": { "containsIgnoreCase": a } },
                { "email": { "eqIgnoreCase": a } }
            ] } }),
        });
    }
    if take("label", f.label.is_some(), is(&["issues"])) {
        and.push(json!({ "labels": { "some": { "name": { "eqIgnoreCase": f.label } } } }));
    }
    if take("project", f.project.is_some(), is(&["issues", "documents"])) {
        let p = f.project.as_deref().unwrap_or_default();
        and.push(json!({ "project": { "or": [
            { "name": { "containsIgnoreCase": p } },
            { "slugId": { "eq": p } }
        ] } }));
    }
    if take("cycle", f.cycle.is_some(), is(&["issues"])) {
        and.push(json!({ "cycle": { "number": { "eq": f.cycle } } }));
    }
    if take("query", f.query.is_some(), true) {
        let q = f.query.as_deref().unwrap_or_default();
        and.push(match kind {
            "issues" => json!({ "or": [
                { "title": { "containsIgnoreCase": q } },
                { "description": { "containsIgnoreCase": q } }
            ] }),
            "documents" => json!({ "title": { "containsIgnoreCase": q } }),
            "users" => json!({ "or": [
                { "name": { "containsIgnoreCase": q } },
                { "displayName": { "containsIgnoreCase": q } },
                { "email": { "containsIgnoreCase": q } }
            ] }),
            _ => json!({ "name": { "containsIgnoreCase": q } }),
        });
    }
    if !unsupported.is_empty() {
        return Err(format!("`{kind}` does not take {}", unsupported.join(", ")));
    }
    Ok(match and.len() {
        0 => None,
        1 => and.pop(),
        _ => Some(json!({ "and": and })),
    })
}

// ── rendering ────────────────────────────────────────────────────────────────────────────────────

fn st<'a>(v: &'a Value, key: &str) -> &'a str {
    v.get(key).and_then(Value::as_str).unwrap_or("")
}

fn person(v: Option<&Value>) -> Option<String> {
    let v = v.filter(|x| !x.is_null())?;
    let d = st(v, "displayName");
    Some(if d.is_empty() {
        st(v, "name").to_string()
    } else {
        d.to_string()
    })
}

fn nodes(v: &Value, key: &str) -> Vec<Value> {
    v.get(key)
        .and_then(|c| c.get("nodes"))
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default()
}

use super::github::short_time;

pub fn comment_data(c: &Value) -> Value {
    json!({
        "id": c.get("id"),
        "author": person(c.get("user")),
        "created_at": st(c, "createdAt"),
        "body": st(c, "body"),
        "parent_id": c.get("parent").and_then(|p| p.get("id")),
    })
}

pub fn render_issue(i: &Value, comments: &[Value], capped: bool) -> (String, Value) {
    let state = i.get("state").cloned().unwrap_or(Value::Null);
    let labels: Vec<String> = nodes(i, "labels")
        .iter()
        .map(|l| st(l, "name").to_string())
        .collect();
    let assignee = person(i.get("assignee"));
    let mut out = format!(
        "# {}: {}\n\nState: {} ({}) · Priority: {} · Team: {}",
        st(i, "identifier"),
        st(i, "title"),
        st(&state, "name"),
        st(&state, "type"),
        st(i, "priorityLabel"),
        i.get("team").map(|t| st(t, "key")).unwrap_or(""),
    );
    out.push_str(&format!(
        "\nAssignee: {} · Creator: {}",
        assignee.as_deref().unwrap_or("none"),
        person(i.get("creator")).as_deref().unwrap_or("?")
    ));
    if let Some(p) = i.get("project").filter(|p| !p.is_null()) {
        out.push_str(&format!(" · Project: {}", st(p, "name")));
    }
    if let Some(c) = i.get("cycle").filter(|c| !c.is_null()) {
        out.push_str(&format!(
            " · Cycle {}",
            c.get("number").and_then(Value::as_u64).unwrap_or(0)
        ));
    }
    if let Some(p) = i.get("parent").filter(|p| !p.is_null()) {
        out.push_str(&format!(
            "\nParent: {} {}",
            st(p, "identifier"),
            st(p, "title")
        ));
    }
    if !labels.is_empty() {
        out.push_str(&format!("\nLabels: {}", labels.join(", ")));
    }
    out.push_str(&format!(
        "\nCreated {} · Updated {}",
        short_time(st(i, "createdAt")),
        short_time(st(i, "updatedAt"))
    ));
    if let Some(d) = i.get("dueDate").and_then(Value::as_str) {
        out.push_str(&format!(" · Due {d}"));
    }
    out.push_str(&format!("\nURL: {}\n\n", st(i, "url")));
    let desc = st(i, "description");
    out.push_str(if desc.trim().is_empty() {
        "_(no description)_"
    } else {
        desc.trim_end()
    });
    out.push('\n');

    let children = nodes(i, "children");
    if !children.is_empty() {
        out.push_str(&format!("\n## Sub-issues ({})\n", children.len()));
        for c in &children {
            out.push_str(&format!(
                "- {} [{}] {}\n",
                st(c, "identifier"),
                c.get("state").map(|s| st(s, "name")).unwrap_or(""),
                st(c, "title")
            ));
        }
    }
    let mut relations: Vec<Value> = nodes(i, "relations")
        .iter()
        .map(|r| {
            let other = r.get("relatedIssue").cloned().unwrap_or(Value::Null);
            json!({"type": st(r, "type"), "direction": "outgoing", "issue": st(&other, "identifier"), "title": st(&other, "title")})
        })
        .collect();
    relations.extend(nodes(i, "inverseRelations").iter().map(|r| {
        let other = r.get("issue").cloned().unwrap_or(Value::Null);
        json!({"type": st(r, "type"), "direction": "incoming", "issue": st(&other, "identifier"), "title": st(&other, "title")})
    }));
    if !relations.is_empty() {
        out.push_str("\n## Relations\n");
        for r in &relations {
            let ty = r["type"].as_str().unwrap_or("");
            let verb = match (ty, r["direction"].as_str()) {
                ("blocks", Some("outgoing")) => "blocks",
                ("blocks", _) => "blocked by",
                ("duplicate", Some("outgoing")) => "duplicate of",
                ("duplicate", _) => "duplicated by",
                _ => "related to",
            };
            out.push_str(&format!(
                "- {verb} {} {}\n",
                r["issue"].as_str().unwrap_or(""),
                r["title"].as_str().unwrap_or("")
            ));
        }
    }
    let attachments: Vec<Value> = nodes(i, "attachments")
        .iter()
        .map(|a| json!({"title": st(a, "title"), "url": st(a, "url")}))
        .collect();
    if !attachments.is_empty() {
        out.push_str("\n## Attachments\n");
        for a in &attachments {
            out.push_str(&format!(
                "- {} — {}\n",
                a["title"].as_str().unwrap_or(""),
                a["url"].as_str().unwrap_or("")
            ));
        }
    }
    if !comments.is_empty() {
        out.push_str(&format!("\n## Comments ({})\n", comments.len()));
        for c in comments {
            let reply = if c.get("parent").is_some_and(|p| !p.is_null()) {
                "↳ "
            } else {
                ""
            };
            out.push_str(&format!(
                "\n### {reply}{} · {}\n{}\n",
                person(c.get("user")).as_deref().unwrap_or("?"),
                short_time(st(c, "createdAt")),
                st(c, "body").trim_end()
            ));
        }
    }
    if capped {
        out.push_str("\n[only the first comments were fetched; open the URL for the rest]\n");
    }
    let data = json!({
        "kind": "issue",
        "id": i.get("id"),
        "identifier": st(i, "identifier"),
        "title": st(i, "title"),
        "description": st(i, "description"),
        "url": st(i, "url"),
        "state": st(&state, "name"),
        "state_type": st(&state, "type"),
        "priority": i.get("priority"),
        "priority_label": st(i, "priorityLabel"),
        "estimate": i.get("estimate"),
        "team": i.get("team").map(|t| st(t, "key")),
        "assignee": assignee,
        "creator": person(i.get("creator")),
        "project": i.get("project").filter(|p| !p.is_null()).map(|p| st(p, "name")),
        "cycle": i.get("cycle").and_then(|c| c.get("number")),
        "parent": i.get("parent").filter(|p| !p.is_null()).map(|p| st(p, "identifier")),
        "labels": labels,
        "created_at": st(i, "createdAt"),
        "updated_at": st(i, "updatedAt"),
        "completed_at": i.get("completedAt"),
        "canceled_at": i.get("canceledAt"),
        "due_date": i.get("dueDate"),
        "children": children.iter().map(|c| json!({"identifier": st(c, "identifier"), "title": st(c, "title"),
            "state": c.get("state").map(|s| st(s, "name"))})).collect::<Vec<_>>(),
        "relations": relations,
        "attachments": attachments,
        "comments": comments.iter().map(comment_data).collect::<Vec<_>>(),
    });
    (out, data)
}

pub fn render_project(p: &Value) -> (String, Value) {
    let teams: Vec<String> = nodes(p, "teams")
        .iter()
        .map(|t| st(t, "key").to_string())
        .collect();
    let progress = p.get("progress").and_then(Value::as_f64).unwrap_or(0.0);
    let mut out = format!(
        "# Project: {}\n\nState: {} · Progress: {:.0}% · Lead: {} · Teams: {}\nStart: {} · Target: {}\nURL: {}\n",
        st(p, "name"),
        st(p, "state"),
        progress * 100.0,
        person(p.get("lead")).as_deref().unwrap_or("none"),
        teams.join(", "),
        p.get("startDate").and_then(Value::as_str).unwrap_or("—"),
        p.get("targetDate").and_then(Value::as_str).unwrap_or("—"),
        st(p, "url"),
    );
    let summary = st(p, "description");
    if !summary.is_empty() {
        out.push_str(&format!("\n{summary}\n"));
    }
    let content = st(p, "content");
    if !content.trim().is_empty() {
        out.push_str(&format!("\n{}\n", content.trim_end()));
    }
    let milestones = nodes(p, "projectMilestones");
    if !milestones.is_empty() {
        out.push_str("\n## Milestones\n");
        for m in &milestones {
            out.push_str(&format!(
                "- {} (target {})\n",
                st(m, "name"),
                m.get("targetDate").and_then(Value::as_str).unwrap_or("—")
            ));
        }
    }
    let issues = nodes(p, "issues");
    if !issues.is_empty() {
        out.push_str(&format!("\n## Issues ({})\n", issues.len()));
        for i in &issues {
            out.push_str(&format!(
                "- {} [{}] {}{}\n",
                st(i, "identifier"),
                i.get("state").map(|s| st(s, "name")).unwrap_or(""),
                st(i, "title"),
                person(i.get("assignee"))
                    .map(|a| format!(" — {a}"))
                    .unwrap_or_default()
            ));
        }
    }
    let data = json!({
        "kind": "project", "id": p.get("id"), "name": st(p, "name"), "slug_id": st(p, "slugId"),
        "url": st(p, "url"), "state": st(p, "state"), "progress": progress, "lead": person(p.get("lead")),
        "teams": teams, "start_date": p.get("startDate"), "target_date": p.get("targetDate"),
        "description": summary, "content": content,
        "milestones": milestones.iter().map(|m| json!({"name": st(m, "name"), "target_date": m.get("targetDate")})).collect::<Vec<_>>(),
        "issues": issues.iter().map(|i| json!({"identifier": st(i, "identifier"), "title": st(i, "title"),
            "state": i.get("state").map(|s| st(s, "name")), "assignee": person(i.get("assignee"))})).collect::<Vec<_>>(),
    });
    (out, data)
}

pub fn render_document(d: &Value) -> (String, Value) {
    let out = format!(
        "# {}\n\nBy {} · Updated {}{}\nURL: {}\n\n{}\n",
        st(d, "title"),
        person(d.get("creator")).as_deref().unwrap_or("?"),
        short_time(st(d, "updatedAt")),
        d.get("project")
            .filter(|p| !p.is_null())
            .map(|p| format!(" · Project: {}", st(p, "name")))
            .unwrap_or_default(),
        st(d, "url"),
        st(d, "content").trim_end()
    );
    let data = json!({
        "kind": "document", "id": d.get("id"), "title": st(d, "title"), "slug_id": st(d, "slugId"),
        "url": st(d, "url"), "content": st(d, "content"), "creator": person(d.get("creator")),
        "project": d.get("project").filter(|p| !p.is_null()).map(|p| st(p, "name")),
        "created_at": st(d, "createdAt"), "updated_at": st(d, "updatedAt"),
    });
    (out, data)
}

/// One `linear_list` row: a line for the model and a compact object for codemode.
pub fn list_item(kind: &str, v: &Value) -> (String, Value) {
    match kind {
        "issues" => {
            let labels: Vec<String> = nodes(v, "labels")
                .iter()
                .map(|l| st(l, "name").to_string())
                .collect();
            let state = v.get("state").map(|s| st(s, "name")).unwrap_or("");
            let assignee = person(v.get("assignee"));
            (
                format!(
                    "{} [{state}] {} — {} · {}{}",
                    st(v, "identifier"),
                    st(v, "title"),
                    assignee.as_deref().unwrap_or("unassigned"),
                    short_time(st(v, "updatedAt")),
                    if labels.is_empty() {
                        String::new()
                    } else {
                        format!(" · {}", labels.join(", "))
                    }
                ),
                json!({"identifier": st(v, "identifier"), "title": st(v, "title"), "url": st(v, "url"),
                       "state": state, "state_type": v.get("state").map(|s| st(s, "type")),
                       "priority_label": st(v, "priorityLabel"), "assignee": assignee,
                       "team": v.get("team").map(|t| st(t, "key")), "labels": labels,
                       "project": v.get("project").filter(|p| !p.is_null()).map(|p| st(p, "name")),
                       "created_at": st(v, "createdAt"), "updated_at": st(v, "updatedAt")}),
            )
        }
        "projects" => (
            format!(
                "project:{} {} [{}] {:.0}%{}",
                st(v, "slugId"),
                st(v, "name"),
                st(v, "state"),
                v.get("progress").and_then(Value::as_f64).unwrap_or(0.0) * 100.0,
                person(v.get("lead"))
                    .map(|l| format!(" — {l}"))
                    .unwrap_or_default()
            ),
            json!({"name": st(v, "name"), "slug_id": st(v, "slugId"), "url": st(v, "url"), "state": st(v, "state"),
                   "progress": v.get("progress"), "target_date": v.get("targetDate"), "lead": person(v.get("lead"))}),
        ),
        "teams" => (
            format!("{} — {}", st(v, "key"), st(v, "name")),
            json!({"key": st(v, "key"), "name": st(v, "name"), "description": v.get("description")}),
        ),
        "cycles" => (
            format!(
                "{} cycle {} {} ({} → {})",
                v.get("team").map(|t| st(t, "key")).unwrap_or(""),
                v.get("number").and_then(Value::as_u64).unwrap_or(0),
                st(v, "name"),
                short_time(st(v, "startsAt")),
                short_time(st(v, "endsAt"))
            ),
            json!({"number": v.get("number"), "name": v.get("name"), "team": v.get("team").map(|t| st(t, "key")),
                   "starts_at": st(v, "startsAt"), "ends_at": st(v, "endsAt"), "progress": v.get("progress")}),
        ),
        "labels" => (
            format!(
                "{}{}",
                st(v, "name"),
                v.get("team")
                    .filter(|t| !t.is_null())
                    .map(|t| format!(" ({})", st(t, "key")))
                    .unwrap_or_else(|| " (workspace)".into())
            ),
            json!({"name": st(v, "name"), "color": st(v, "color"), "team": v.get("team").filter(|t| !t.is_null()).map(|t| st(t, "key"))}),
        ),
        "states" => (
            format!(
                "{} {} ({})",
                v.get("team").map(|t| st(t, "key")).unwrap_or(""),
                st(v, "name"),
                st(v, "type")
            ),
            json!({"name": st(v, "name"), "type": st(v, "type"), "position": v.get("position"), "team": v.get("team").map(|t| st(t, "key"))}),
        ),
        "users" => (
            format!(
                "{} ({}) <{}>{}",
                st(v, "displayName"),
                st(v, "name"),
                st(v, "email"),
                if v.get("active").and_then(Value::as_bool).unwrap_or(true) {
                    ""
                } else {
                    " · inactive"
                }
            ),
            json!({"name": st(v, "name"), "display_name": st(v, "displayName"), "email": st(v, "email"), "active": v.get("active")}),
        ),
        "documents" => (
            format!(
                "document:{} {} · {}",
                st(v, "slugId"),
                st(v, "title"),
                short_time(st(v, "updatedAt"))
            ),
            json!({"title": st(v, "title"), "slug_id": st(v, "slugId"), "url": st(v, "url"),
                   "updated_at": st(v, "updatedAt"), "project": v.get("project").filter(|p| !p.is_null()).map(|p| st(p, "name"))}),
        ),
        _ => (v.to_string(), v.clone()),
    }
}

/// The GraphQL request body.
pub fn gql(query: &str, variables: Map<String, Value>) -> Value {
    json!({ "query": query, "variables": Value::Object(variables) })
}

/// A GraphQL `errors` array, classified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GqlError {
    Auth(String),
    NotFound(String),
    RateLimited(String),
    Invalid(String),
    Other(String),
}

pub fn classify_errors(body: &Value) -> Option<GqlError> {
    let errs = body.get("errors")?.as_array()?;
    let first = errs.first()?;
    let msg: String = errs
        .iter()
        .filter_map(|e| e.get("message").and_then(Value::as_str))
        .collect::<Vec<_>>()
        .join("; ")
        .chars()
        .take(400)
        .collect();
    let code = first
        .get("extensions")
        .and_then(|x| x.get("code"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let lower = msg.to_ascii_lowercase();
    Some(match code {
        "AUTHENTICATION_ERROR" | "FORBIDDEN" => GqlError::Auth(msg),
        "RATELIMITED" => GqlError::RateLimited(msg),
        "GRAPHQL_VALIDATION_FAILED" | "BAD_USER_INPUT" | "INVALID_INPUT" => GqlError::Invalid(msg),
        _ if lower.contains("not found") => GqlError::NotFound(msg),
        _ => GqlError::Other(msg),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_identifiers_and_urls() {
        assert_eq!(
            parse_ref("moon-373").unwrap(),
            LinRef::Issue("MOON-373".into())
        );
        assert_eq!(
            parse_ref("https://linear.app/voidmoon/issue/MOON-373/bee-plugins-m1").unwrap(),
            LinRef::Issue("MOON-373".into())
        );
        assert_eq!(
            parse_ref("https://linear.app/voidmoon/project/bug-bounty-1a2b3c4d5e6f/overview")
                .unwrap(),
            LinRef::Project("1a2b3c4d5e6f".into())
        );
        assert_eq!(
            parse_ref("https://linear.app/voidmoon/document/runbook-abc123").unwrap(),
            LinRef::Document("abc123".into())
        );
        assert_eq!(
            parse_ref("project:abc123").unwrap(),
            LinRef::Project("abc123".into())
        );
        for bad in [
            "MOON-0",
            "MOON-x",
            "123-4",
            "https://linear.app/voidmoon/settings",
            "project:a b",
            "hello",
        ] {
            assert!(parse_ref(bad).is_err(), "{bad} should be refused");
        }
    }

    #[test]
    fn filters_compose_with_and_and_refuse_what_a_kind_cannot_take() {
        let f = Filters {
            team: Some("MOON".into()),
            state: Some("started".into()),
            assignee: Some("me".into()),
            label: Some("Feature".into()),
            ..Filters::default()
        };
        let v = build_filter("issues", &f).unwrap().unwrap();
        let and = v["and"].as_array().unwrap();
        assert_eq!(and.len(), 4);
        assert_eq!(and[1]["state"]["type"]["eq"], "started");
        assert_eq!(and[2]["assignee"]["isMe"]["eq"], true);
        let named = build_filter(
            "issues",
            &Filters {
                state: Some("In Review".into()),
                ..Filters::default()
            },
        )
        .unwrap()
        .unwrap();
        assert_eq!(named["state"]["name"]["eqIgnoreCase"], "In Review");
        assert!(build_filter(
            "users",
            &Filters {
                label: Some("x".into()),
                ..Filters::default()
            }
        )
        .unwrap_err()
        .contains("label"));
        assert_eq!(build_filter("teams", &Filters::default()).unwrap(), None);
    }

    #[test]
    fn graphql_errors_are_classified() {
        let auth = json!({"errors": [{"message": "Authentication required", "extensions": {"code": "AUTHENTICATION_ERROR"}}]});
        assert!(matches!(classify_errors(&auth), Some(GqlError::Auth(_))));
        let nf = json!({"errors": [{"message": "Entity not found: Issue"}]});
        assert!(matches!(classify_errors(&nf), Some(GqlError::NotFound(_))));
        assert_eq!(classify_errors(&json!({"data": {}})), None);
    }

    #[test]
    fn issue_render_shows_relations_in_both_directions() {
        let i = json!({
            "identifier": "MOON-1", "title": "T", "state": {"name": "Todo", "type": "unstarted"},
            "team": {"key": "MOON"}, "priorityLabel": "High", "url": "u", "description": "d",
            "labels": {"nodes": [{"name": "Feature"}]},
            "relations": {"nodes": [{"type": "blocks", "relatedIssue": {"identifier": "MOON-2", "title": "B"}}]},
            "inverseRelations": {"nodes": [{"type": "blocks", "issue": {"identifier": "MOON-3", "title": "C"}}]}
        });
        let (text, data) = render_issue(&i, &[], false);
        assert!(text.contains("- blocks MOON-2 B"));
        assert!(text.contains("- blocked by MOON-3 C"));
        assert_eq!(data["labels"][0], "Feature");
    }

    /// Validates every query's selections, arguments, and variable types against Linear's schema.
    /// Set `LINEAR_SCHEMA` to a copy of `packages/sdk/src/schema.graphql`; skipped otherwise.
    #[test]
    fn queries_only_use_schema_fields() {
        let Ok(path) = std::env::var("LINEAR_SCHEMA") else {
            return;
        };
        let schema = std::fs::read_to_string(path).unwrap();
        // The checker itself must catch mistakes.
        assert!(!schema_check::check(
            &schema,
            "query X($id: String!) { issue(id: $id) { identifier nope } }"
        )
        .is_empty());
        assert!(!schema_check::check(
            &schema,
            "query X($id: String!) { issue(bogus: $id) { identifier } }"
        )
        .is_empty());
        assert!(!schema_check::check(
            &schema,
            "query X($f: NoSuchFilter) { issues(filter: $f) { nodes { id } } }"
        )
        .is_empty());
        assert!(!schema_check::check_input(
            &schema,
            "IssueFilter",
            &json!({"state": {"nmae": {"eq": "x"}}})
        )
        .is_empty());
        assert!(!schema_check::check(
            &schema,
            "mutation X($id: String!) { issueUpdate(id: $id) { nope } }"
        )
        .is_empty());
        let mut docs: Vec<&str> = vec![
            ISSUE_QUERY,
            COMMENTS_QUERY,
            PROJECT_QUERY,
            DOCUMENT_QUERY,
            ENSURE_ISSUE_CONTEXT,
            ISSUE_CREATE,
            ISSUE_ENSURE_UPDATE,
            COMMENT_CREATE,
            COMMENT_UPDATE,
        ];
        for (input, v) in [
            ("TeamFilter", json!({"key": {"eq": "T"}})),
            ("IssueLabelFilter", json!({"name": {"in": ["a"]}})),
            (
                "IssueFilter",
                json!({"team": {"key": {"eq": "T"}}, "description": {"contains": "m"}}),
            ),
            (
                "IssueCreateInput",
                json!({"teamId": "t", "title": "x", "description": "d", "stateId": "s", "labelIds": ["l"], "priority": 2}),
            ),
            (
                "IssueUpdateInput",
                json!({"title": "x", "description": "d", "stateId": "s", "addedLabelIds": ["l"], "priority": 2}),
            ),
            ("CommentCreateInput", json!({"issueId": "i", "body": "b"})),
            ("CommentUpdateInput", json!({"body": "b"})),
        ] {
            let errors = schema_check::check_input(&schema, input, &v);
            assert!(errors.is_empty(), "{input}: {errors:?}");
        }
        for t in [&ISSUE_TEXT, &DOCUMENT_TEXT, &PROJECT_TEXT] {
            docs.push(t.fetch);
            docs.push(t.update);
            let input = match t.entity {
                "issue" => "IssueUpdateInput",
                "document" => "DocumentUpdateInput",
                _ => "ProjectUpdateInput",
            };
            for f in t.fields {
                let errors = schema_check::check_input(&schema, input, &json!({ *f: "x" }));
                assert!(errors.is_empty(), "{input}.{f}: {errors:?}");
            }
        }
        docs.extend(LIST_KINDS.iter().map(|k| k.query));
        for d in docs {
            let errors = schema_check::check(&schema, d);
            assert!(errors.is_empty(), "{errors:?} in\n{d}");
        }
        // Every filter key we emit must exist on the input type it lands in.
        let f = Filters {
            team: Some("T".into()),
            state: Some("x".into()),
            assignee: Some("bob".into()),
            label: Some("l".into()),
            project: Some("p".into()),
            cycle: Some(3),
            query: Some("q".into()),
        };
        let v = build_filter("issues", &f).unwrap().unwrap();
        let errors = schema_check::check_input(&schema, "IssueFilter", &v);
        assert!(errors.is_empty(), "{errors:?}");
        for (kind, input, f) in [
            (
                "projects",
                "ProjectFilter",
                Filters {
                    team: Some("T".into()),
                    state: Some("started".into()),
                    query: Some("q".into()),
                    ..Filters::default()
                },
            ),
            (
                "users",
                "UserFilter",
                Filters {
                    query: Some("q".into()),
                    ..Filters::default()
                },
            ),
            (
                "documents",
                "DocumentFilter",
                Filters {
                    project: Some("p".into()),
                    query: Some("q".into()),
                    ..Filters::default()
                },
            ),
            (
                "cycles",
                "CycleFilter",
                Filters {
                    team: Some("T".into()),
                    query: Some("q".into()),
                    ..Filters::default()
                },
            ),
            (
                "labels",
                "IssueLabelFilter",
                Filters {
                    team: Some("T".into()),
                    query: Some("q".into()),
                    ..Filters::default()
                },
            ),
            (
                "states",
                "WorkflowStateFilter",
                Filters {
                    team: Some("T".into()),
                    query: Some("q".into()),
                    ..Filters::default()
                },
            ),
            (
                "teams",
                "TeamFilter",
                Filters {
                    query: Some("q".into()),
                    ..Filters::default()
                },
            ),
        ] {
            let v = build_filter(kind, &f).unwrap().unwrap();
            let errors = schema_check::check_input(&schema, input, &v);
            assert!(errors.is_empty(), "{kind}: {errors:?}");
        }
    }

    /// A small SDL reader: enough to check field names, argument names, and input-object keys.
    mod schema_check {
        use serde_json::Value;
        use std::collections::HashMap;

        /// type name → field name → (argument names, return type name)
        type Types = HashMap<String, HashMap<String, (Vec<String>, String)>>;

        fn parse(schema: &str) -> Types {
            let mut out: Types = HashMap::new();
            let mut current: Option<String> = None;
            let mut in_doc = false;
            let mut pending: Option<(String, Vec<String>)> = None; // multi-line args
            for raw in schema.lines() {
                let line = raw.trim();
                if line.starts_with("\"\"\"") {
                    if !(line.len() > 3 && line.ends_with("\"\"\"")) {
                        in_doc = !in_doc;
                    }
                    continue;
                }
                if in_doc || line.is_empty() || line.starts_with('"') {
                    continue;
                }
                if let Some(rest) = line
                    .strip_prefix("type ")
                    .or_else(|| line.strip_prefix("input "))
                    .or_else(|| line.strip_prefix("interface "))
                {
                    let name = rest.split([' ', '{']).next().unwrap_or("").to_string();
                    current = Some(name.clone());
                    out.entry(name).or_default();
                    continue;
                }
                if line == "}" {
                    current = None;
                    continue;
                }
                let Some(ty) = &current else { continue };
                if let Some((name, args)) = &mut pending {
                    if let Some(rest) = line.strip_prefix("):") {
                        let ret = rest
                            .trim()
                            .trim_matches(|c| c == '[' || c == ']' || c == '!')
                            .to_string();
                        out.get_mut(ty)
                            .unwrap()
                            .insert(name.clone(), (args.clone(), ret));
                        pending = None;
                    } else if let Some((arg, _)) = line.split_once(':') {
                        args.push(arg.trim().to_string());
                    }
                    continue;
                }
                if let Some(name) = line.strip_suffix('(') {
                    pending = Some((name.to_string(), Vec::new()));
                    continue;
                }
                if let Some((name, rest)) = line.split_once(':') {
                    let (name, args) = match name.split_once('(') {
                        Some((n, a)) => (
                            n,
                            a.split(',')
                                .filter_map(|x| x.split(':').next())
                                .map(|x| x.trim().to_string())
                                .collect(),
                        ),
                        None => (name, Vec::new()),
                    };
                    let ret = rest
                        .split('=')
                        .next()
                        .unwrap_or("")
                        .trim()
                        .trim_matches(|c| c == '[' || c == ']' || c == '!')
                        .trim_end_matches(['!', ']'])
                        .to_string();
                    out.get_mut(ty)
                        .unwrap()
                        .insert(name.trim().to_string(), (args, ret));
                }
            }
            out
        }

        fn tokens(doc: &str) -> Vec<String> {
            let mut out = Vec::new();
            let mut cur = String::new();
            for c in doc.chars() {
                if c.is_alphanumeric() || c == '_' || c == '$' {
                    cur.push(c);
                } else {
                    if !cur.is_empty() {
                        out.push(std::mem::take(&mut cur));
                    }
                    if "{}():!,".contains(c) {
                        out.push(c.to_string());
                    }
                }
            }
            if !cur.is_empty() {
                out.push(cur);
            }
            out
        }

        pub fn check(schema: &str, doc: &str) -> Vec<String> {
            let types = parse(schema);
            let toks = tokens(doc);
            let mut errors = Vec::new();
            // Skip `query Name(...)` header up to the first `{`.
            let start = toks.iter().position(|t| t == "{").unwrap();
            // Variable types in the header must exist.
            for w in toks[..start].windows(2) {
                if w[0] == ":"
                    && !matches!(w[1].as_str(), "String" | "Int" | "Boolean" | "Float" | "ID")
                    && !types.contains_key(&w[1])
                {
                    errors.push(format!("unknown variable type {}", w[1]));
                }
            }
            let root = if doc.trim_start().starts_with("mutation") {
                "Mutation"
            } else {
                "Query"
            };
            let mut stack: Vec<String> = vec![root.into()];
            let mut last_field_type: Option<String> = None;
            let mut i = start + 1;
            while i < toks.len() {
                let t = &toks[i];
                match t.as_str() {
                    "{" => {
                        stack.push(last_field_type.clone().unwrap_or_default());
                    }
                    "}" => {
                        stack.pop();
                    }
                    "(" => {
                        // Arguments of the previous field: names before `:`.
                        let parent = stack.last().cloned().unwrap_or_default();
                        let field = toks[i - 1].clone();
                        let args = types
                            .get(&parent)
                            .and_then(|f| f.get(&field))
                            .map(|x| x.0.clone())
                            .unwrap_or_default();
                        let mut depth = 1;
                        i += 1;
                        while depth > 0 {
                            match toks[i].as_str() {
                                "(" => depth += 1,
                                ")" => depth -= 1,
                                ":" if depth == 1 => {
                                    let name = &toks[i - 1];
                                    if !args.contains(name) {
                                        errors.push(format!(
                                            "{parent}.{field} has no argument {name}"
                                        ));
                                    }
                                }
                                _ => {}
                            }
                            i += 1;
                        }
                        continue;
                    }
                    _ => {
                        let parent = stack.last().cloned().unwrap_or_default();
                        match types.get(&parent).and_then(|f| f.get(t)) {
                            Some((_, ret)) => last_field_type = Some(ret.clone()),
                            None => {
                                errors.push(format!("{parent} has no field {t}"));
                                last_field_type = None;
                            }
                        }
                    }
                }
                i += 1;
            }
            errors
        }

        /// Check a filter value's keys against input type `input`, recursively.
        pub fn check_input(schema: &str, input: &str, v: &Value) -> Vec<String> {
            let types = parse(schema);
            let mut errors = Vec::new();
            walk(&types, input, v, &mut errors);
            errors
        }

        fn walk(types: &Types, ty: &str, v: &Value, errors: &mut Vec<String>) {
            match v {
                Value::Array(a) => a.iter().for_each(|x| walk(types, ty, x, errors)),
                Value::Object(o) => {
                    let Some(fields) = types.get(ty) else {
                        errors.push(format!("unknown input type {ty}"));
                        return;
                    };
                    for (k, val) in o {
                        match fields.get(k) {
                            Some((_, inner)) => {
                                if val.is_object() || val.is_array() {
                                    walk(types, inner, val, errors);
                                }
                            }
                            None => errors.push(format!("{ty} has no key {k}")),
                        }
                    }
                }
                _ => {}
            }
        }
    }

    #[test]
    fn as_stored_uppercases_checked_task_items_only() {
        assert_eq!(as_stored("- [x] done"), "- [X] done");
        assert_eq!(
            as_stored("  * [x] nested\n- [ ] open"),
            "  * [X] nested\n- [ ] open"
        );
        assert_eq!(as_stored("[x] not a list"), "[x] not a list");
        assert_eq!(as_stored("- [X] already"), "- [X] already");
    }
}
