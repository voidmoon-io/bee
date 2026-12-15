//! GitHub addressing and rendering for the `gh_*` tools.
//!
//! Pure functions only: [`parse_ref`] turns whatever the model has (a URL, `owner/repo#12`,
//! `owner/repo@main:src/lib.rs`, a GHSA or CVE id) into a [`GhRef`]; the `render_*` functions turn
//! API JSON into the markdown the model reads plus the structured `data` codemode scripts get.
//! Network and credentials stay in [`crate::tools::forge`].

use serde_json::{json, Value};

/// Something `gh_read` can read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GhRef {
    Repo {
        owner: String,
        repo: String,
    },
    /// An issue *or* PR number: GitHub serves both under `/issues/N`; the reader checks which.
    Issue {
        owner: String,
        repo: String,
        number: u64,
    },
    Pull {
        owner: String,
        repo: String,
        number: u64,
    },
    Commit {
        owner: String,
        repo: String,
        sha: String,
    },
    File {
        owner: String,
        repo: String,
        git_ref: Option<String>,
        path: String,
    },
    Release {
        owner: String,
        repo: String,
        tag: String,
    },
    Run {
        owner: String,
        repo: String,
        id: u64,
    },
    Advisory {
        ghsa: String,
    },
    Cve {
        id: String,
    },
}

impl GhRef {
    pub fn repo_slug(&self) -> Option<String> {
        match self {
            GhRef::Repo { owner, repo }
            | GhRef::Issue { owner, repo, .. }
            | GhRef::Pull { owner, repo, .. }
            | GhRef::Commit { owner, repo, .. }
            | GhRef::File { owner, repo, .. }
            | GhRef::Release { owner, repo, .. }
            | GhRef::Run { owner, repo, .. } => Some(format!("{owner}/{repo}")),
            GhRef::Advisory { .. } | GhRef::Cve { .. } => None,
        }
    }
}

const REF_FORMS: &str = "Accepted forms: a github.com URL; `owner/repo`; `owner/repo#12` (issue \
or PR); `owner/repo@<sha|branch|tag>` (commit); `owner/repo@<ref>:path` or `owner/repo:path` \
(file or directory); `GHSA-xxxx-xxxx-xxxx`; `CVE-YYYY-NNNN`.";

/// A GitHub login or repository name: what GitHub itself allows, so nothing else reaches a path.
pub fn valid_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 100
        && s != "."
        && s != ".."
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

/// `owner/repo`, validated.
pub fn parse_repo(s: &str) -> Result<(String, String), String> {
    let s = s.trim().trim_end_matches('/');
    let s = s
        .strip_prefix("https://github.com/")
        .or_else(|| s.strip_prefix("http://github.com/"))
        .or_else(|| s.strip_prefix("github.com/"))
        .unwrap_or(s);
    let mut parts = s.splitn(3, '/');
    let (Some(owner), Some(repo)) = (parts.next(), parts.next()) else {
        return Err(format!("expected `owner/repo`, got {s:?}"));
    };
    let repo = repo.strip_suffix(".git").unwrap_or(repo);
    if !valid_name(owner) || !valid_name(repo) {
        return Err(format!("not a valid `owner/repo`: {s:?}"));
    }
    Ok((owner.to_string(), repo.to_string()))
}

fn valid_git_ref(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 255
        && !s.starts_with('-')
        && !s.contains("..")
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '/' | '+'))
}

fn valid_file_path(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 1024
        && !s.chars().any(char::is_control)
        && s.split('/').all(|seg| seg != ".." && seg != ".")
}

fn ghsa(s: &str) -> Option<String> {
    let up = s.trim().to_ascii_uppercase();
    let rest = up.strip_prefix("GHSA-")?;
    let groups: Vec<&str> = rest.split('-').collect();
    let ok = groups.len() == 3
        && groups
            .iter()
            .all(|g| g.len() == 4 && g.chars().all(|c| c.is_ascii_alphanumeric()));
    // GHSA ids are lowercase in the API.
    ok.then(|| format!("GHSA-{}", rest.to_ascii_lowercase()))
}

fn cve(s: &str) -> Option<String> {
    let up = s.trim().to_ascii_uppercase();
    let rest = up.strip_prefix("CVE-")?;
    let (year, num) = rest.split_once('-')?;
    let ok = year.len() == 4
        && year.chars().all(|c| c.is_ascii_digit())
        && num.len() >= 4
        && num.chars().all(|c| c.is_ascii_digit());
    ok.then_some(up)
}

/// Parse anything the model may hand `gh_read`.
pub fn parse_ref(input: &str) -> Result<GhRef, String> {
    let s = input.trim();
    if let Some(id) = ghsa(s) {
        return Ok(GhRef::Advisory { ghsa: id });
    }
    if let Some(id) = cve(s) {
        return Ok(GhRef::Cve { id });
    }
    if let Some(rest) = s.strip_prefix("https://raw.githubusercontent.com/") {
        // owner/repo/ref/path…
        let mut it = rest.splitn(4, '/');
        let (Some(o), Some(r), Some(git_ref), Some(path)) =
            (it.next(), it.next(), it.next(), it.next())
        else {
            return Err(format!("unrecognized raw URL {s:?}. {REF_FORMS}"));
        };
        return file_ref(o, r, Some(git_ref), path, s);
    }
    let url_tail = s
        .strip_prefix("https://github.com/")
        .or_else(|| s.strip_prefix("http://github.com/"))
        .or_else(|| s.strip_prefix("github.com/"));
    if let Some(tail) = url_tail {
        return parse_url_tail(tail, s);
    }
    parse_short(s)
}

fn file_ref(
    o: &str,
    r: &str,
    git_ref: Option<&str>,
    path: &str,
    raw: &str,
) -> Result<GhRef, String> {
    let (owner, repo) = parse_repo(&format!("{o}/{r}"))?;
    let path = path.trim_matches('/');
    if let Some(g) = git_ref {
        if !valid_git_ref(g) {
            return Err(format!("not a valid git ref in {raw:?}"));
        }
    }
    if !path.is_empty() && !valid_file_path(path) {
        return Err(format!("not a valid file path in {raw:?}"));
    }
    Ok(GhRef::File {
        owner,
        repo,
        git_ref: git_ref.map(str::to_string),
        path: path.to_string(),
    })
}

fn number(s: &str, raw: &str) -> Result<u64, String> {
    s.parse::<u64>()
        .ok()
        .filter(|n| *n > 0)
        .ok_or_else(|| format!("expected a number in {raw:?}"))
}

fn parse_url_tail(tail: &str, raw: &str) -> Result<GhRef, String> {
    // Drop query and fragment (`#issuecomment-…`, `?tab=…`).
    let tail = tail
        .split(['?', '#'])
        .next()
        .unwrap_or("")
        .trim_end_matches('/');
    let segs: Vec<&str> = tail.split('/').collect();
    if segs.len() < 2 {
        return Err(format!("unrecognized GitHub URL {raw:?}. {REF_FORMS}"));
    }
    let (owner, repo) = parse_repo(&format!("{}/{}", segs[0], segs[1]))?;
    let rest = &segs[2..];
    let r = match rest {
        [] => GhRef::Repo { owner, repo },
        ["issues", n, ..] => GhRef::Issue {
            owner,
            repo,
            number: number(n, raw)?,
        },
        ["pull", n, ..] | ["pulls", n, ..] => GhRef::Pull {
            owner,
            repo,
            number: number(n, raw)?,
        },
        ["commit", sha, ..] | ["commits", sha] => {
            if !valid_git_ref(sha) {
                return Err(format!("not a valid commit in {raw:?}"));
            }
            GhRef::Commit {
                owner,
                repo,
                sha: sha.to_string(),
            }
        }
        ["blob" | "tree", git_ref, path @ ..] => {
            return file_ref(&owner, &repo, Some(git_ref), &path.join("/"), raw)
        }
        ["releases", "tag", tag @ ..] if !tag.is_empty() => {
            let tag = tag.join("/");
            if !valid_git_ref(&tag) {
                return Err(format!("not a valid tag in {raw:?}"));
            }
            GhRef::Release { owner, repo, tag }
        }
        ["actions", "runs", id, ..] => GhRef::Run {
            owner,
            repo,
            id: number(id, raw)?,
        },
        ["security", "advisories", id, ..] => match ghsa(id) {
            Some(g) => GhRef::Advisory { ghsa: g },
            None => return Err(format!("not a GHSA id in {raw:?}")),
        },
        _ => {
            return Err(format!(
                "unsupported GitHub URL {raw:?} (issues, pulls, commits, blob/tree, releases, \
                 actions runs, and advisories are supported)"
            ))
        }
    };
    Ok(r)
}

fn parse_short(s: &str) -> Result<GhRef, String> {
    // owner/repo#N
    if let Some((repo_part, n)) = s.split_once('#') {
        let (owner, repo) = parse_repo(repo_part)?;
        return Ok(GhRef::Issue {
            owner,
            repo,
            number: number(n, s)?,
        });
    }
    // owner/repo@ref[:path]
    if let Some((repo_part, rest)) = s.split_once('@') {
        let (owner, repo) = parse_repo(repo_part)?;
        return match rest.split_once(':') {
            Some((git_ref, path)) => file_ref(&owner, &repo, Some(git_ref), path, s),
            None => {
                if !valid_git_ref(rest) {
                    return Err(format!("not a valid git ref in {s:?}"));
                }
                Ok(GhRef::Commit {
                    owner,
                    repo,
                    sha: rest.to_string(),
                })
            }
        };
    }
    // owner/repo:path
    if let Some((repo_part, path)) = s.split_once(':') {
        let (o, r) = parse_repo(repo_part)?;
        return file_ref(&o, &r, None, path, s);
    }
    match parse_repo(s) {
        Ok((owner, repo)) if s.trim_end_matches('/').matches('/').count() == 1 => {
            Ok(GhRef::Repo { owner, repo })
        }
        _ => Err(format!("cannot read {s:?}. {REF_FORMS}")),
    }
}

/// Percent-encode a path, keeping `/` between segments.
pub fn encode_path(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    for b in path.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~' | b'/') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// The `page` of `rel="next"` in a GitHub `Link` header.
pub fn next_page(link: Option<&str>) -> Option<u32> {
    link?.split(',').find_map(|part| {
        let (url, rel) = part.split_once(';')?;
        if !rel.contains("rel=\"next\"") {
            return None;
        }
        let url = url.trim().trim_start_matches('<').trim_end_matches('>');
        let query = url.split_once('?')?.1;
        query.split('&').find_map(|kv| {
            let (k, v) = kv.split_once('=')?;
            (k == "page").then(|| v.parse().ok()).flatten()
        })
    })
}

// ── rendering ───────────────────────────────────────────────────────────────────────────────────

fn s<'a>(v: &'a Value, key: &str) -> &'a str {
    v.get(key).and_then(Value::as_str).unwrap_or("")
}

fn login(v: &Value) -> &str {
    v.get("user")
        .or_else(|| v.get("author"))
        .and_then(|u| u.get("login"))
        .and_then(Value::as_str)
        .unwrap_or("ghost")
}

/// `2024-05-01T12:34:56Z` → `2024-05-01 12:34Z`.
pub fn short_time(t: &str) -> String {
    if t.as_bytes().get(10) == Some(&b'T') {
        if let (Some(day), Some(hm)) = (t.get(..10), t.get(11..16)) {
            return format!("{day} {hm}Z");
        }
    }
    t.to_string()
}

/// Safe 12-byte prefix of a commit SHA without risking UTF-8 boundary panics on untrusted input.
pub fn short_sha(sha: &str) -> &str {
    &sha[..sha.floor_char_boundary(sha.len().min(12))]
}

fn names(v: &Value, key: &str, field: &str) -> Vec<String> {
    v.get(key)
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(|x| x.get(field).and_then(Value::as_str).map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

fn body_text(v: &Value) -> &str {
    let b = s(v, "body");
    if b.trim().is_empty() {
        "_(no description)_"
    } else {
        b
    }
}

/// One comment, as structured data.
pub fn comment_data(c: &Value) -> Value {
    json!({
        "id": c.get("id"),
        "author": login(c),
        "created_at": s(c, "created_at"),
        "updated_at": s(c, "updated_at"),
        "body": s(c, "body"),
        "url": s(c, "html_url"),
        "path": c.get("path"),
        "line": c.get("line").or_else(|| c.get("original_line")),
        "in_reply_to_id": c.get("in_reply_to_id"),
    })
}

fn render_comments(out: &mut String, comments: &[Value]) {
    if comments.is_empty() {
        return;
    }
    out.push_str(&format!("\n## Comments ({})\n", comments.len()));
    for c in comments {
        out.push_str(&format!(
            "\n### @{} · {}\n{}\n",
            login(c),
            short_time(s(c, "created_at")),
            s(c, "body").trim_end()
        ));
    }
}

/// An issue with its comments.
pub fn render_issue(issue: &Value, comments: &[Value], comments_capped: bool) -> (String, Value) {
    let labels = names(issue, "labels", "name");
    let assignees = names(issue, "assignees", "login");
    let mut out = format!(
        "# {} #{}: {}\n\nState: {}{} · Author: @{} · Opened {}",
        issue_repo(issue),
        issue.get("number").and_then(Value::as_u64).unwrap_or(0),
        s(issue, "title"),
        s(issue, "state"),
        match s(issue, "state_reason") {
            "" => String::new(),
            r => format!(" ({r})"),
        },
        login(issue),
        short_time(s(issue, "created_at")),
    );
    if let Some(closed) = issue.get("closed_at").and_then(Value::as_str) {
        out.push_str(&format!(" · Closed {}", short_time(closed)));
    }
    if !labels.is_empty() {
        out.push_str(&format!("\nLabels: {}", labels.join(", ")));
    }
    if !assignees.is_empty() {
        out.push_str(&format!(
            "\nAssignees: {}",
            assignees
                .iter()
                .map(|a| format!("@{a}"))
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    out.push_str(&format!(
        "\nURL: {}\n\n{}\n",
        s(issue, "html_url"),
        body_text(issue).trim_end()
    ));
    render_comments(&mut out, comments);
    if comments_capped {
        out.push_str("\n[only the first comments were fetched; open the URL for the rest]\n");
    }
    let data = json!({
        "kind": "issue",
        "repo": issue_repo(issue),
        "number": issue.get("number"),
        "title": s(issue, "title"),
        "state": s(issue, "state"),
        "state_reason": issue.get("state_reason"),
        "author": login(issue),
        "labels": labels,
        "assignees": assignees,
        "created_at": s(issue, "created_at"),
        "updated_at": s(issue, "updated_at"),
        "closed_at": issue.get("closed_at"),
        "url": s(issue, "html_url"),
        "body": s(issue, "body"),
        "comments": comments.iter().map(comment_data).collect::<Vec<_>>(),
    });
    (out, data)
}

fn issue_repo(issue: &Value) -> String {
    // `repository_url` = https://api.github.com/repos/o/r
    s(issue, "repository_url")
        .rsplitn(3, '/')
        .take(2)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect::<Vec<_>>()
        .join("/")
}

/// Everything `render_pull` uses besides the PR itself.
#[derive(Default)]
pub struct PullParts<'a> {
    pub comments: &'a [Value],
    pub reviews: &'a [Value],
    pub review_comments: &'a [Value],
    pub files: &'a [Value],
    pub check_runs: &'a [Value],
    /// The head commit's CI as one verdict ([`ci_verdict`]), when it was asked for.
    pub ci: Option<&'a Value>,
    pub diff: Option<&'a str>,
}

pub fn render_pull(pr: &Value, p: &PullParts<'_>) -> (String, Value) {
    let base = pr.get("base").map(|b| s(b, "ref")).unwrap_or("");
    let head = pr.get("head").map(|h| s(h, "label")).unwrap_or("");
    let head_sha = pr.get("head").map(|h| s(h, "sha")).unwrap_or("");
    let repo = pr
        .get("base")
        .and_then(|b| b.get("repo"))
        .map(|r| s(r, "full_name"))
        .unwrap_or("");
    let merged = pr.get("merged").and_then(Value::as_bool).unwrap_or(false);
    let state = if merged {
        "merged"
    } else if pr.get("draft").and_then(Value::as_bool).unwrap_or(false) && s(pr, "state") == "open"
    {
        "draft"
    } else {
        s(pr, "state")
    };
    let labels = names(pr, "labels", "name");
    let mut out = format!(
        "# {repo} PR #{}: {}\n\nState: {state} · Author: @{} · {head} → {base} · Opened {}",
        pr.get("number").and_then(Value::as_u64).unwrap_or(0),
        s(pr, "title"),
        login(pr),
        short_time(s(pr, "created_at")),
    );
    if let (Some(a), Some(d), Some(f)) = (
        pr.get("additions").and_then(Value::as_u64),
        pr.get("deletions").and_then(Value::as_u64),
        pr.get("changed_files").and_then(Value::as_u64),
    ) {
        out.push_str(&format!("\nChanges: +{a} −{d} in {f} files"));
    }
    if let Some(m) = pr.get("mergeable_state").and_then(Value::as_str) {
        out.push_str(&format!(" · Mergeable: {m}"));
    }
    if !labels.is_empty() {
        out.push_str(&format!("\nLabels: {}", labels.join(", ")));
    }
    out.push_str(&format!(
        "\nHead: {head_sha}\nURL: {}\n\n{}\n",
        s(pr, "html_url"),
        body_text(pr).trim_end()
    ));

    let checks: Vec<Value> = p
        .check_runs
        .iter()
        .map(|c| {
            json!({
                "name": s(c, "name"),
                "status": s(c, "status"),
                "conclusion": c.get("conclusion"),
                "url": s(c, "html_url"),
            })
        })
        .collect();
    if !checks.is_empty() {
        out.push_str("\n## Checks\n");
        if let Some(ci) = p.ci {
            out.push_str(&format!("{}\n", describe_ci(ci)));
        }
        for c in &checks {
            let verdict = c["conclusion"]
                .as_str()
                .unwrap_or(c["status"].as_str().unwrap_or(""));
            out.push_str(&format!(
                "- {} — {verdict}\n",
                c["name"].as_str().unwrap_or("")
            ));
        }
    }
    if !p.files.is_empty() {
        out.push_str(&format!("\n## Files ({})\n", p.files.len()));
        for f in p.files {
            out.push_str(&format!(
                "- {} {} (+{} −{})\n",
                s(f, "status"),
                s(f, "filename"),
                f.get("additions").and_then(Value::as_u64).unwrap_or(0),
                f.get("deletions").and_then(Value::as_u64).unwrap_or(0),
            ));
        }
    }
    let reviews: Vec<&Value> = p
        .reviews
        .iter()
        .filter(|r| !(s(r, "state") == "COMMENTED" && s(r, "body").trim().is_empty()))
        .collect();
    if !reviews.is_empty() {
        out.push_str("\n## Reviews\n");
        for r in &reviews {
            out.push_str(&format!(
                "\n### @{} · {} · {}\n{}\n",
                login(r),
                s(r, "state"),
                short_time(s(r, "submitted_at")),
                s(r, "body").trim_end()
            ));
        }
    }
    if !p.review_comments.is_empty() {
        out.push_str(&format!(
            "\n## Review threads ({} comments)\n",
            p.review_comments.len()
        ));
        for c in p.review_comments {
            let line = c
                .get("line")
                .or_else(|| c.get("original_line"))
                .and_then(Value::as_u64)
                .map(|l| format!(":{l}"))
                .unwrap_or_default();
            let reply = if c.get("in_reply_to_id").is_some_and(|v| !v.is_null()) {
                "  ↳ "
            } else {
                ""
            };
            out.push_str(&format!(
                "\n{reply}{}{line} — @{} · {}\n{}\n",
                s(c, "path"),
                login(c),
                short_time(s(c, "created_at")),
                s(c, "body").trim_end()
            ));
        }
    }
    render_comments(&mut out, p.comments);
    if let Some(diff) = p.diff {
        out.push_str("\n## Diff\n```diff\n");
        out.push_str(diff.trim_end());
        out.push_str("\n```\n");
    }
    let data = json!({
        "kind": "pull",
        "repo": repo,
        "number": pr.get("number"),
        "title": s(pr, "title"),
        "state": state,
        "draft": pr.get("draft"),
        "merged": merged,
        "author": login(pr),
        "base": base,
        "head": head,
        "head_sha": head_sha,
        "labels": labels,
        "additions": pr.get("additions"),
        "deletions": pr.get("deletions"),
        "mergeable_state": pr.get("mergeable_state"),
        "created_at": s(pr, "created_at"),
        "updated_at": s(pr, "updated_at"),
        "merged_at": pr.get("merged_at"),
        "url": s(pr, "html_url"),
        "body": s(pr, "body"),
        "checks": checks,
        "ci": p.ci,
        "files": p.files.iter().map(|f| json!({
            "path": s(f, "filename"),
            "status": s(f, "status"),
            "additions": f.get("additions"),
            "deletions": f.get("deletions"),
        })).collect::<Vec<_>>(),
        "reviews": p.reviews.iter().map(|r| json!({
            "author": login(r), "state": s(r, "state"), "body": s(r, "body"),
            "submitted_at": s(r, "submitted_at"),
        })).collect::<Vec<_>>(),
        "review_comments": p.review_comments.iter().map(comment_data).collect::<Vec<_>>(),
        "comments": p.comments.iter().map(comment_data).collect::<Vec<_>>(),
        "diff": p.diff,
    });
    (out, data)
}

/// Names of functions a unified-diff hunk header points at (`@@ -1,2 +1,3 @@ fn foo(`).
pub fn touched_functions(patch: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for line in patch.lines() {
        if let Some(rest) = line.strip_prefix("@@") {
            if let Some((_, ctx)) = rest.split_once("@@") {
                let ctx = ctx.trim();
                if !ctx.is_empty() && !out.iter().any(|o| o == ctx) {
                    out.push(ctx.chars().take(160).collect());
                }
            }
        }
    }
    out
}

/// Most diff lines `render_commit` shows for one file, and for the whole commit. `data` keeps every
/// patch in full, so codemode still sees all of it.
const PATCH_FILE_LINES: usize = 120;
const PATCH_TOTAL_LINES: usize = 600;

/// Whether a finished check, suite or run counts as a pass.
fn conclusion_ok(conclusion: &str) -> bool {
    matches!(conclusion, "success" | "neutral" | "skipped")
}

/// One verdict on a commit's CI from GitHub's three accounts of it: check runs, check suites, and the
/// older commit statuses. `state` is `none` (nothing reported), `pending`, `passed` or `failed`.
///
/// The check runs alone are not enough to call CI finished. A job that `needs` another has no run
/// until that one ends, so for a moment every run there is has completed; only its suite says more is
/// coming.
pub fn ci_verdict(sha: &str, runs: &Value, suites: &Value, statuses: &Value) -> Value {
    let list = |v: &Value, key: &str| -> Vec<Value> {
        v.get(key)
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default()
    };
    let number = |v: &Value, key: &str| v.get(key).and_then(Value::as_u64).unwrap_or(0);

    // A cancelled run and the run that replaced it can both be listed: the newer one counts.
    let mut latest: std::collections::BTreeMap<(u64, String), Value> = Default::default();
    for run in list(runs, "check_runs") {
        let app = run.get("app").map_or(0, |a| number(a, "id"));
        let key = (app, s(&run, "name").to_string());
        if latest
            .get(&key)
            .is_none_or(|old| number(old, "id") <= number(&run, "id"))
        {
            latest.insert(key, run);
        }
    }
    let mut passed = 0usize;
    let mut failed: Vec<Value> = Vec::new();
    let mut pending: Vec<String> = Vec::new();
    for run in latest.values() {
        let conclusion = s(run, "conclusion");
        if s(run, "status") != "completed" {
            pending.push(s(run, "name").to_string());
        } else if conclusion_ok(conclusion) {
            passed += 1;
        } else {
            failed.push(json!({"name": s(run, "name"), "conclusion": conclusion,
                               "url": s(run, "html_url")}));
        }
    }
    for status in list(statuses, "statuses") {
        match s(&status, "state") {
            "success" => passed += 1,
            "pending" => pending.push(s(&status, "context").to_string()),
            other => failed.push(json!({"name": s(&status, "context"), "conclusion": other,
                                        "url": s(&status, "target_url")})),
        }
    }
    let seen = passed + failed.len() + pending.len();
    let more_than_listed = number(runs, "total_count") > 100;
    for suite in list(suites, "check_suites") {
        let app = suite.get("app");
        let name = app.map_or("", |a| s(a, "name"));
        // An installed app that never reports leaves its suite queued and empty for good. Actions
        // makes a suite only for a workflow that will run.
        let reports = number(&suite, "latest_check_runs_count") > 0
            || app.is_some_and(|a| s(a, "slug") == "github-actions");
        if s(&suite, "status") != "completed" {
            if reports && pending.is_empty() {
                pending.push(format!("{name} (more jobs to come)"));
            }
        } else if more_than_listed && failed.is_empty() && !conclusion_ok(s(&suite, "conclusion")) {
            failed.push(json!({"name": name, "conclusion": s(&suite, "conclusion"), "url": ""}));
        }
    }
    let state = if !pending.is_empty() {
        "pending"
    } else if !failed.is_empty() {
        "failed"
    } else if passed > 0 {
        "passed"
    } else {
        "none"
    };
    json!({
        "state": state,
        "sha": sha,
        "total": seen.max(number(runs, "total_count") as usize),
        "passed": passed,
        "failed": failed,
        "pending": pending,
    })
}

/// [`ci_verdict`] for one Actions run.
fn run_verdict(run: &Value, jobs: &[Value]) -> Value {
    let conclusion = s(run, "conclusion");
    let state = match s(run, "status") {
        "completed" if conclusion_ok(conclusion) => "passed",
        "completed" => "failed",
        _ => "pending",
    };
    let done = |j: &&Value| s(j, "status") == "completed";
    let named = |j: &Value| json!({"name": s(j, "name"), "conclusion": s(j, "conclusion"), "url": s(j, "html_url")});
    json!({
        "state": state,
        "sha": s(run, "head_sha"),
        "total": jobs.len(),
        "passed": jobs.iter().filter(done).filter(|j| conclusion_ok(s(j, "conclusion"))).count(),
        "failed": jobs.iter().filter(done).filter(|j| !conclusion_ok(s(j, "conclusion"))).map(named).collect::<Vec<_>>(),
        "pending": jobs.iter().filter(|j| !done(j)).map(|j| s(j, "name")).collect::<Vec<_>>(),
    })
}

/// A verdict in a line: `CI failed on 1a2b3c4d5e6f: clippy (failure); 6 passed`.
pub fn describe_ci(ci: &Value) -> String {
    const NAMED: usize = 10;
    let number = |key: &str| ci.get(key).and_then(Value::as_u64).unwrap_or(0);
    let items = |key: &str| -> Vec<String> {
        let all = ci.get(key).and_then(Value::as_array);
        let all = all.map(Vec::as_slice).unwrap_or_default();
        let mut out: Vec<String> = all
            .iter()
            .take(NAMED)
            .map(|v| match v.as_str() {
                Some(name) => name.to_string(),
                None => format!("{} ({})", s(v, "name"), s(v, "conclusion")),
            })
            .collect();
        if all.len() > NAMED {
            out.push(format!("{} more", all.len() - NAMED));
        }
        out
    };
    let sha = short_sha(s(ci, "sha"));
    let (passed, failed) = (number("passed"), items("failed"));
    match s(ci, "state") {
        "passed" => format!("CI passed on {sha}: {passed} passed"),
        "failed" if failed.is_empty() => format!("CI failed on {sha}"),
        "failed" => format!("CI failed on {sha}: {}; {passed} passed", failed.join(", ")),
        "pending" => {
            let failed = if failed.is_empty() {
                String::new()
            } else {
                format!("; already failed: {}", failed.join(", "))
            };
            format!(
                "CI is running on {sha}: {passed} passed, waiting for {}{failed}",
                items("pending").join(", ")
            )
        }
        _ => format!("CI has reported nothing on {sha}"),
    }
}

pub fn render_commit(c: &Value, repo: &str, ci: Option<&Value>) -> (String, Value) {
    let commit = c.get("commit").cloned().unwrap_or(Value::Null);
    let author = commit.get("author").cloned().unwrap_or(Value::Null);
    let message = s(&commit, "message");
    let sha = s(c, "sha");
    let stats = c.get("stats").cloned().unwrap_or(Value::Null);
    let mut out = format!(
        "# {repo} commit {}\n\nAuthor: {} <{}>{} · {}\n",
        short_sha(sha),
        s(&author, "name"),
        s(&author, "email"),
        c.get("author")
            .and_then(|a| a.get("login"))
            .and_then(Value::as_str)
            .map(|l| format!(" (@{l})"))
            .unwrap_or_default(),
        short_time(s(&author, "date")),
    );
    let parents: Vec<String> = c
        .get("parents")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .map(|p| s(p, "sha").chars().take(12).collect())
                .collect()
        })
        .unwrap_or_default();
    if !parents.is_empty() {
        out.push_str(&format!("Parents: {}\n", parents.join(", ")));
    }
    if let (Some(a), Some(d)) = (
        stats.get("additions").and_then(Value::as_u64),
        stats.get("deletions").and_then(Value::as_u64),
    ) {
        out.push_str(&format!("Changes: +{a} −{d}\n"));
    }
    out.push_str(&format!(
        "URL: {}\n\n{}\n",
        s(c, "html_url"),
        message.trim_end()
    ));
    if let Some(ci) = ci {
        out.push_str(&format!("\n{}\n", describe_ci(ci)));
    }
    let files = c
        .get("files")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let mut file_data = Vec::new();
    let mut shown = 0usize;
    let mut held_back = 0usize;
    if !files.is_empty() {
        out.push_str(&format!("\n## Files ({})\n", files.len()));
        for f in &files {
            let patch = s(f, "patch");
            let lines: Vec<&str> = patch.trim_end().lines().collect();
            out.push_str(&format!(
                "\n### {} {} (+{} −{})\n",
                s(f, "status"),
                s(f, "filename"),
                f.get("additions").and_then(Value::as_u64).unwrap_or(0),
                f.get("deletions").and_then(Value::as_u64).unwrap_or(0),
            ));
            let room = PATCH_TOTAL_LINES
                .saturating_sub(shown)
                .min(PATCH_FILE_LINES);
            if patch.is_empty() {
                out.push_str("_(no patch: binary or too large)_\n");
            } else if room == 0 {
                held_back += 1;
            } else {
                let take = lines.len().min(room);
                shown += take;
                out.push_str("```diff\n");
                out.push_str(&lines[..take].join("\n"));
                out.push_str("\n```\n");
                if take < lines.len() {
                    out.push_str(&format!(
                        "_({} more diff lines in this file)_\n",
                        lines.len() - take
                    ));
                }
            }
            file_data.push(json!({
                "path": s(f, "filename"),
                "previous_path": f.get("previous_filename"),
                "status": s(f, "status"),
                "additions": f.get("additions"),
                "deletions": f.get("deletions"),
                "patch": f.get("patch"),
                "touched_functions": touched_functions(patch),
            }));
        }
    }
    if held_back > 0 {
        out.push_str(&format!(
            "\n_(diffs of {held_back} more file(s) not shown: the text view stops at \
             {PATCH_TOTAL_LINES} diff lines; `data.files[].patch` has every patch, and \
             `owner/repo:path@sha` reads a whole file)_\n"
        ));
    }
    let data = json!({
        "kind": "commit",
        "repo": repo,
        "sha": sha,
        "message": message,
        "author": { "name": s(&author, "name"), "email": s(&author, "email"),
                    "login": c.get("author").and_then(|a| a.get("login")) },
        "date": s(&author, "date"),
        "parents": parents,
        "ci": ci,
        "url": s(c, "html_url"),
        "additions": stats.get("additions"),
        "deletions": stats.get("deletions"),
        "files": file_data,
        "touched_functions": files.iter().flat_map(|f| touched_functions(s(f, "patch"))).collect::<Vec<_>>(),
    });
    (out, data)
}

pub fn render_repo(r: &Value, readme: Option<&str>) -> (String, Value) {
    let topics: Vec<String> = r
        .get("topics")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(|t| t.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    let license = r
        .get("license")
        .and_then(|l| l.get("spdx_id"))
        .and_then(Value::as_str)
        .unwrap_or("none");
    let mut out = format!(
        "# {}\n\n{}\n\nDefault branch: {} · Stars: {} · Forks: {} · Open issues+PRs: {} · License: {license}\nLanguage: {} · Visibility: {}{}{}\nCreated {} · Last push {}\nURL: {}\n",
        s(r, "full_name"),
        s(r, "description"),
        s(r, "default_branch"),
        r.get("stargazers_count").and_then(Value::as_u64).unwrap_or(0),
        r.get("forks_count").and_then(Value::as_u64).unwrap_or(0),
        r.get("open_issues_count").and_then(Value::as_u64).unwrap_or(0),
        s(r, "language"),
        s(r, "visibility"),
        if r.get("archived").and_then(Value::as_bool).unwrap_or(false) { " · ARCHIVED" } else { "" },
        r.get("parent")
            .map(|p| format!(" · Fork of {}", s(p, "full_name")))
            .unwrap_or_default(),
        short_time(s(r, "created_at")),
        short_time(s(r, "pushed_at")),
        s(r, "html_url"),
    );
    if !topics.is_empty() {
        out.push_str(&format!("Topics: {}\n", topics.join(", ")));
    }
    if let Some(readme) = readme {
        out.push_str("\n## README\n\n");
        out.push_str(readme.trim_end());
        out.push('\n');
    }
    let data = json!({
        "kind": "repo",
        "full_name": s(r, "full_name"),
        "description": r.get("description"),
        "default_branch": s(r, "default_branch"),
        "stars": r.get("stargazers_count"),
        "forks": r.get("forks_count"),
        "open_issues": r.get("open_issues_count"),
        "license": license,
        "language": r.get("language"),
        "visibility": r.get("visibility"),
        "archived": r.get("archived"),
        "fork_of": r.get("parent").map(|p| s(p, "full_name")),
        "topics": topics,
        "created_at": s(r, "created_at"),
        "pushed_at": s(r, "pushed_at"),
        "url": s(r, "html_url"),
        "readme": readme,
    });
    (out, data)
}

pub fn render_dir(
    repo: &str,
    path: &str,
    git_ref: Option<&str>,
    entries: &[Value],
) -> (String, Value) {
    let mut out = format!(
        "# {repo}:{}{}\n\n",
        if path.is_empty() { "/" } else { path },
        git_ref.map(|r| format!(" @ {r}")).unwrap_or_default()
    );
    let mut list = Vec::new();
    for e in entries {
        let kind = s(e, "type");
        let name = s(e, "name");
        out.push_str(&format!("{name}{}\n", if kind == "dir" { "/" } else { "" }));
        list.push(
            json!({ "name": name, "path": s(e, "path"), "type": kind, "size": e.get("size") }),
        );
    }
    let data =
        json!({ "kind": "directory", "repo": repo, "path": path, "ref": git_ref, "entries": list });
    (out, data)
}

pub fn render_advisory(a: &Value) -> (String, Value) {
    let cvss = a
        .get("cvss")
        .and_then(|c| c.get("score"))
        .and_then(Value::as_f64)
        .or_else(|| {
            a.get("cvss_severities")
                .and_then(|c| c.get("cvss_v3"))
                .and_then(|c| c.get("score"))
                .and_then(Value::as_f64)
        });
    let cwes = names(a, "cwes", "cwe_id");
    let vulns: Vec<Value> = a
        .get("vulnerabilities")
        .and_then(Value::as_array)
        .map(|vs| {
            vs.iter()
                .map(|v| {
                    let pkg = v.get("package").cloned().unwrap_or(Value::Null);
                    json!({
                        "ecosystem": s(&pkg, "ecosystem"),
                        "package": s(&pkg, "name"),
                        "vulnerable": v.get("vulnerable_version_range"),
                        "patched": v.get("first_patched_version")
                            .map(|p| p.get("identifier").cloned().unwrap_or_else(|| p.clone())),
                        "functions": v.get("vulnerable_functions"),
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    let refs: Vec<String> = a
        .get("references")
        .and_then(Value::as_array)
        .map(|r| {
            r.iter()
                .filter_map(|x| {
                    x.as_str()
                        .map(str::to_string)
                        .or_else(|| x.get("url").and_then(Value::as_str).map(str::to_string))
                })
                .collect()
        })
        .unwrap_or_default();
    let mut out =
        format!(
        "# {} — {}\n\nSeverity: {}{} · CVE: {} · Published {}{}\nCWE: {}\nSource: {}\nURL: {}\n",
        s(a, "ghsa_id"),
        s(a, "summary"),
        s(a, "severity"),
        cvss.map(|c| format!(" (CVSS {c})")).unwrap_or_default(),
        a.get("cve_id").and_then(Value::as_str).unwrap_or("none"),
        short_time(s(a, "published_at")),
        a.get("withdrawn_at")
            .and_then(Value::as_str)
            .map(|w| format!(" · WITHDRAWN {}", short_time(w)))
            .unwrap_or_default(),
        if cwes.is_empty() { "none".to_string() } else { cwes.join(", ") },
        s(a, "source_code_location"),
        s(a, "html_url"),
    );
    if !vulns.is_empty() {
        out.push_str("\n## Affected\n");
        for v in &vulns {
            out.push_str(&format!(
                "- {}:{} {} → patched {}\n",
                v["ecosystem"].as_str().unwrap_or(""),
                v["package"].as_str().unwrap_or(""),
                v["vulnerable"].as_str().unwrap_or("?"),
                v["patched"].as_str().unwrap_or("none"),
            ));
        }
    }
    out.push_str(&format!("\n{}\n", s(a, "description").trim_end()));
    if !refs.is_empty() {
        out.push_str("\n## References\n");
        for r in &refs {
            out.push_str(&format!("- {r}\n"));
        }
    }
    let data = json!({
        "kind": "advisory",
        "ghsa_id": s(a, "ghsa_id"),
        "cve_id": a.get("cve_id"),
        "summary": s(a, "summary"),
        "description": s(a, "description"),
        "severity": s(a, "severity"),
        "cvss": cvss,
        "cwes": cwes,
        "published_at": s(a, "published_at"),
        "updated_at": s(a, "updated_at"),
        "withdrawn_at": a.get("withdrawn_at"),
        "source_code_location": a.get("source_code_location"),
        "affected": vulns,
        "references": refs,
        "url": s(a, "html_url"),
    });
    (out, data)
}

/// Whether `r` is a (possibly abbreviated) hex commit sha rather than a tag or branch name.
pub fn looks_like_sha(r: &str) -> bool {
    (7..=40).contains(&r.len()) && r.chars().all(|c| c.is_ascii_hexdigit())
}

/// A tag read as `owner/repo@tag` that has a GitHub release: the release notes, then a short
/// header for the tagged commit instead of its diff.
pub fn render_tag_release(release: &Value, c: &Value, repo: &str) -> (String, Value) {
    let (mut out, mut data) = render_release(release, repo);
    let commit = c.get("commit").cloned().unwrap_or(Value::Null);
    let author = commit.get("author").cloned().unwrap_or(Value::Null);
    let sha = s(c, "sha");
    let files = c.get("files").and_then(Value::as_array).map_or(0, Vec::len);
    let stats = c.get("stats").cloned().unwrap_or(Value::Null);
    out.push_str(&format!(
        "\n## Tagged commit\n\n{} · {} · {}\n{}\nChanges: +{} −{} in {files} file(s). Read `{repo}@{}` for the diff.\n",
        short_sha(sha),
        s(&author, "name"),
        short_time(s(&author, "date")),
        s(&commit, "message").lines().next().unwrap_or(""),
        stats.get("additions").and_then(Value::as_u64).unwrap_or(0),
        stats.get("deletions").and_then(Value::as_u64).unwrap_or(0),
        short_sha(sha),
    ));
    data["commit"] = json!({
        "sha": sha, "message": s(&commit, "message"), "date": s(&author, "date"),
        "url": s(c, "html_url"), "files": files,
        "additions": stats.get("additions"), "deletions": stats.get("deletions"),
    });
    (out, data)
}

pub fn render_release(r: &Value, repo: &str) -> (String, Value) {
    let assets: Vec<Value> = r
        .get("assets")
        .and_then(Value::as_array)
        .map(|a| a.iter().map(|x| json!({"name": s(x, "name"), "size": x.get("size"), "url": s(x, "browser_download_url")})).collect())
        .unwrap_or_default();
    let mut out = format!(
        "# {repo} release {} — {}\n\nPublished {} by @{}{}{}\nURL: {}\n\n{}\n",
        s(r, "tag_name"),
        s(r, "name"),
        short_time(s(r, "published_at")),
        login(r),
        if r.get("prerelease")
            .and_then(Value::as_bool)
            .unwrap_or(false)
        {
            " · prerelease"
        } else {
            ""
        },
        if r.get("draft").and_then(Value::as_bool).unwrap_or(false) {
            " · draft"
        } else {
            ""
        },
        s(r, "html_url"),
        body_text(r).trim_end(),
    );
    if !assets.is_empty() {
        out.push_str("\n## Assets\n");
        for a in &assets {
            out.push_str(&format!(
                "- {} ({} bytes)\n",
                a["name"].as_str().unwrap_or(""),
                a["size"]
            ));
        }
    }
    let data = json!({
        "kind": "release", "repo": repo, "tag": s(r, "tag_name"), "name": s(r, "name"),
        "published_at": s(r, "published_at"), "author": login(r), "body": s(r, "body"),
        "prerelease": r.get("prerelease"), "draft": r.get("draft"), "url": s(r, "html_url"),
        "assets": assets,
    });
    (out, data)
}

pub fn render_run(run: &Value, jobs: &[Value], repo: &str) -> (String, Value) {
    let mut out = format!(
        "# {repo} run {} — {}\n\nWorkflow: {} · Event: {} · Branch: {} · Head: {}\nStatus: {} · Conclusion: {} · Started {}\nURL: {}\n",
        run.get("id").and_then(Value::as_u64).unwrap_or(0),
        s(run, "display_title"),
        s(run, "name"),
        s(run, "event"),
        s(run, "head_branch"),
        s(run, "head_sha").chars().take(12).collect::<String>(),
        s(run, "status"),
        run.get("conclusion").and_then(Value::as_str).unwrap_or("pending"),
        short_time(s(run, "run_started_at")),
        s(run, "html_url"),
    );
    let mut job_data = Vec::new();
    if !jobs.is_empty() {
        out.push_str("\n## Jobs\n");
        for j in jobs {
            let concl = j
                .get("conclusion")
                .and_then(Value::as_str)
                .unwrap_or(s(j, "status"));
            out.push_str(&format!("- {} — {concl}\n", s(j, "name")));
            let failed: Vec<String> = j
                .get("steps")
                .and_then(Value::as_array)
                .map(|st| {
                    st.iter()
                        .filter(|x| s(x, "conclusion") == "failure")
                        .map(|x| s(x, "name").to_string())
                        .collect()
                })
                .unwrap_or_default();
            for f in &failed {
                out.push_str(&format!("  - failed step: {f}\n"));
            }
            job_data.push(json!({"id": j.get("id"), "name": s(j, "name"), "status": s(j, "status"),
                "conclusion": j.get("conclusion"), "failed_steps": failed, "url": s(j, "html_url")}));
        }
    }
    let data = json!({
        "kind": "run", "repo": repo, "id": run.get("id"), "title": s(run, "display_title"),
        "workflow": s(run, "name"), "event": s(run, "event"), "branch": s(run, "head_branch"),
        "head_sha": s(run, "head_sha"), "status": s(run, "status"), "conclusion": run.get("conclusion"),
        "url": s(run, "html_url"), "jobs": job_data, "ci": run_verdict(run, jobs),
    });
    (out, data)
}

/// Cut rendered text to lines `offset..offset+limit` (1-based), or as many as fit in `max_bytes`,
/// with `read_file`'s closing note. Returns the text and the next offset when lines remain.
pub fn window(
    text: &str,
    offset: Option<usize>,
    limit: Option<usize>,
    max_bytes: usize,
) -> (String, Option<usize>) {
    let lines: Vec<&str> = text.lines().collect();
    let total = lines.len();
    let start = offset.unwrap_or(1).max(1);
    if start > total.max(1) {
        return (
            format!("[offset {start} is past the end: {total} lines]"),
            None,
        );
    }
    let mut out = String::new();
    let mut end = start - 1; // index of the last line shown (exclusive end)
    let cap_lines = limit.unwrap_or(usize::MAX);
    for (i, line) in lines.iter().enumerate().skip(start - 1) {
        if i - (start - 1) >= cap_lines {
            break;
        }
        if out.len() + line.len() + 1 > max_bytes && i > start - 1 {
            break;
        }
        out.push_str(line);
        out.push('\n');
        end = i + 1;
    }
    if start == 1 && end >= total {
        return (out, None);
    }
    let next = (end < total).then_some(end + 1);
    out.push_str(&format!(
        "[lines {start}-{end} of {total}{}]",
        next.map(|n| format!("; continue with offset={n}"))
            .unwrap_or_default()
    ));
    (out, next)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn repo(o: &str, r: &str) -> (String, String) {
        (o.into(), r.into())
    }

    #[test]
    fn parses_every_documented_form() {
        let cases: Vec<(&str, GhRef)> = vec![
            (
                "rust-lang/rust",
                GhRef::Repo {
                    owner: "rust-lang".into(),
                    repo: "rust".into(),
                },
            ),
            (
                "https://github.com/rust-lang/rust/",
                GhRef::Repo {
                    owner: "rust-lang".into(),
                    repo: "rust".into(),
                },
            ),
            (
                "o/r#12",
                GhRef::Issue {
                    owner: "o".into(),
                    repo: "r".into(),
                    number: 12,
                },
            ),
            (
                "https://github.com/o/r/issues/12#issuecomment-1",
                GhRef::Issue {
                    owner: "o".into(),
                    repo: "r".into(),
                    number: 12,
                },
            ),
            (
                "https://github.com/o/r/pull/7/files",
                GhRef::Pull {
                    owner: "o".into(),
                    repo: "r".into(),
                    number: 7,
                },
            ),
            (
                "o/r@abc1234",
                GhRef::Commit {
                    owner: "o".into(),
                    repo: "r".into(),
                    sha: "abc1234".into(),
                },
            ),
            (
                "https://github.com/o/r/commit/abc1234",
                GhRef::Commit {
                    owner: "o".into(),
                    repo: "r".into(),
                    sha: "abc1234".into(),
                },
            ),
            (
                "o/r@main:src/lib.rs",
                GhRef::File {
                    owner: "o".into(),
                    repo: "r".into(),
                    git_ref: Some("main".into()),
                    path: "src/lib.rs".into(),
                },
            ),
            (
                "o/r:README.md",
                GhRef::File {
                    owner: "o".into(),
                    repo: "r".into(),
                    git_ref: None,
                    path: "README.md".into(),
                },
            ),
            (
                "https://github.com/o/r/blob/v1.2/a/b.c",
                GhRef::File {
                    owner: "o".into(),
                    repo: "r".into(),
                    git_ref: Some("v1.2".into()),
                    path: "a/b.c".into(),
                },
            ),
            (
                "https://github.com/o/r/tree/main",
                GhRef::File {
                    owner: "o".into(),
                    repo: "r".into(),
                    git_ref: Some("main".into()),
                    path: "".into(),
                },
            ),
            (
                "https://raw.githubusercontent.com/o/r/main/x/y",
                GhRef::File {
                    owner: "o".into(),
                    repo: "r".into(),
                    git_ref: Some("main".into()),
                    path: "x/y".into(),
                },
            ),
            (
                "https://github.com/o/r/releases/tag/v1.0.0",
                GhRef::Release {
                    owner: "o".into(),
                    repo: "r".into(),
                    tag: "v1.0.0".into(),
                },
            ),
            (
                "https://github.com/o/r/actions/runs/99",
                GhRef::Run {
                    owner: "o".into(),
                    repo: "r".into(),
                    id: 99,
                },
            ),
            (
                "ghsa-abcd-1234-wxyz",
                GhRef::Advisory {
                    ghsa: "GHSA-abcd-1234-wxyz".into(),
                },
            ),
            (
                "https://github.com/o/r/security/advisories/GHSA-abcd-1234-wxyz",
                GhRef::Advisory {
                    ghsa: "GHSA-abcd-1234-wxyz".into(),
                },
            ),
            (
                "cve-2021-44228",
                GhRef::Cve {
                    id: "CVE-2021-44228".into(),
                },
            ),
        ];
        for (input, want) in cases {
            assert_eq!(parse_ref(input).unwrap(), want, "{input}");
        }
        assert_eq!(
            parse_repo("https://github.com/o/r.git").unwrap(),
            repo("o", "r")
        );
    }

    #[test]
    fn refuses_what_could_escape_a_path() {
        for bad in [
            "o/r#0",
            "o/r#x",
            "../r",
            "o/r@..:x",
            "o/r:../../etc/passwd",
            "o/r@-rf",
            "o r/x",
            "o/r/extra",
            "https://github.com/o/r/wiki",
            "GHSA-1",
            "CVE-21-1",
        ] {
            assert!(parse_ref(bad).is_err(), "{bad} should be refused");
        }
    }

    #[test]
    fn encodes_paths_but_keeps_separators() {
        assert_eq!(encode_path("a b/c#d?.rs"), "a%20b/c%23d%3F.rs");
    }

    #[test]
    fn finds_the_next_page_in_a_link_header() {
        let link = r#"<https://api.github.com/repos/o/r/issues?page=3&per_page=30>; rel="next", <https://api.github.com/repos/o/r/issues?page=9>; rel="last""#;
        assert_eq!(next_page(Some(link)), Some(3));
        assert_eq!(next_page(Some(r#"<https://x?page=1>; rel="prev""#)), None);
        assert_eq!(next_page(None), None);
    }

    #[test]
    fn window_matches_read_file_notes() {
        let text = (1..=10)
            .map(|i| format!("l{i}"))
            .collect::<Vec<_>>()
            .join("\n");
        let (all, next) = window(&text, None, None, 10_000);
        assert!(next.is_none() && !all.contains("[lines"));
        let (part, next) = window(&text, Some(3), Some(2), 10_000);
        assert_eq!(part, "l3\nl4\n[lines 3-4 of 10; continue with offset=5]");
        assert_eq!(next, Some(5));
        let (tail, next) = window(&text, Some(9), None, 10_000);
        assert!(tail.ends_with("[lines 9-10 of 10]"));
        assert!(next.is_none());
        let (cut, next) = window(&text, None, None, 6);
        assert!(cut.starts_with("l1\nl2\n"));
        assert_eq!(next, Some(3));
    }

    #[test]
    fn commit_render_extracts_touched_functions() {
        let c = json!({
            "sha": "0123456789abcdef", "html_url": "u",
            "commit": {"message": "fix: bounds check (CVE-2024-1)", "author": {"name": "A", "email": "a@x", "date": "2024-01-02T03:04:05Z"}},
            "stats": {"additions": 2, "deletions": 1},
            "files": [{"filename": "src/p.c", "status": "modified", "additions": 2, "deletions": 1,
                       "patch": "@@ -10,3 +10,4 @@ static int parse_hdr(buf *b)\n-x\n+y\n+z"}]
        });
        let (text, data) = render_commit(&c, "o/r", None);
        assert!(text.contains("fix: bounds check"));
        assert_eq!(
            data["files"][0]["touched_functions"][0],
            "static int parse_hdr(buf *b)"
        );
        assert_eq!(data["touched_functions"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn issue_render_includes_comments_and_repo() {
        let issue = json!({
            "number": 5, "title": "Crash", "state": "closed", "state_reason": "completed",
            "user": {"login": "alice"}, "created_at": "2024-01-01T00:00:00Z", "closed_at": "2024-01-02T00:00:00Z",
            "labels": [{"name": "security"}], "assignees": [], "html_url": "https://github.com/o/r/issues/5",
            "repository_url": "https://api.github.com/repos/o/r", "body": "boom"
        });
        let comments = vec![
            json!({"user": {"login": "bob"}, "created_at": "2024-01-01T01:00:00Z", "body": "dup of #4"}),
        ];
        let (text, data) = render_issue(&issue, &comments, false);
        assert!(text.starts_with("# o/r #5: Crash"));
        assert!(text.contains("State: closed (completed)"));
        assert!(text.contains("@bob"));
        assert_eq!(data["labels"][0], "security");
        assert_eq!(data["comments"][0]["author"], "bob");
    }

    #[test]
    fn short_time_and_short_sha_never_panic_on_multibyte_utf8() {
        assert_eq!(short_time("2024-05-01T12:34:56Z"), "2024-05-01 12:34Z");
        // Byte 10 is 'T', byte 16 lands inside the multi-byte 'é' (bytes 15..17).
        assert_eq!(short_time("0123456789T1234é"), "0123456789T1234é");
        // Multi-byte character straddling byte 10.
        assert_eq!(short_time("012345678éT123456"), "012345678éT123456");

        assert_eq!(short_sha("0123456789abcdef"), "0123456789ab");
        // Byte 12 lands inside the multi-byte 'é' (bytes 11..13).
        assert_eq!(short_sha("0123456789aé"), "0123456789a");
        assert_eq!(short_sha("ééééééé"), "éééééé");
    }

    fn run(id: u64, name: &str, status: &str, conclusion: Option<&str>) -> Value {
        json!({"id": id, "name": name, "status": status, "conclusion": conclusion,
               "html_url": "u", "app": {"id": 1}})
    }

    fn verdict(runs: Vec<Value>, suites: Value, statuses: Value) -> Value {
        ci_verdict(
            "0123456789abcdef",
            &json!({"total_count": runs.len(), "check_runs": runs}),
            &json!({ "check_suites": suites }),
            &json!({ "statuses": statuses }),
        )
    }

    #[test]
    fn ci_is_not_finished_while_a_suite_has_more_jobs_to_come() {
        let done = || vec![run(1, "build", "completed", Some("success"))];
        let actions = |status: &str, conclusion: Option<&str>| {
            json!({"status": status, "conclusion": conclusion, "latest_check_runs_count": 1,
                   "app": {"slug": "github-actions", "name": "GitHub Actions"}})
        };
        // Installed and never reporting: seen on this repository.
        let silent = json!({"status": "queued", "conclusion": null, "latest_check_runs_count": 0,
                            "app": {"slug": "factory-droid", "name": "Droid"}});
        let v = verdict(
            done(),
            json!([actions("in_progress", None), silent]),
            json!([]),
        );
        assert_eq!(v["state"], "pending", "{v}");
        assert!(describe_ci(&v).contains("more jobs to come"));
        let v = verdict(
            done(),
            json!([actions("completed", Some("success")), silent]),
            json!([]),
        );
        assert_eq!(v["state"], "passed", "{v}");
        assert_eq!(describe_ci(&v), "CI passed on 0123456789ab: 1 passed");
        assert_eq!(verdict(vec![], json!([silent]), json!([]))["state"], "none");
    }

    #[test]
    fn ci_counts_the_newest_run_of_each_check_and_the_old_statuses() {
        let v = verdict(
            vec![
                run(1, "lint", "completed", Some("cancelled")),
                run(2, "lint", "completed", Some("success")),
                run(3, "docs", "completed", Some("skipped")),
            ],
            json!([]),
            json!([{"context": "deploy", "state": "success"}]),
        );
        assert_eq!((&v["state"], &v["passed"]), (&json!("passed"), &json!(3)));
        let v = verdict(
            vec![run(1, "lint", "completed", Some("failure"))],
            json!([]),
            json!([{"context": "deploy", "state": "pending"}]),
        );
        assert_eq!(v["state"], "pending");
        let said = describe_ci(&v);
        assert!(said.contains("waiting for deploy"), "{said}");
        assert!(said.contains("already failed: lint (failure)"), "{said}");
        let v = verdict(
            vec![run(1, "lint", "completed", Some("timed_out"))],
            json!([]),
            json!([]),
        );
        assert_eq!(v["state"], "failed");
    }
}
