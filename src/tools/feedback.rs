//! Agent feedback about the harness and its tools.
//!
//! Each accepted call lands in the run transcript (through the normal call lifecycle) and in a
//! durable inbox, `$XDG_STATE_HOME/bee/feedback/inbox.jsonl` (0600), so feedback outlives runs that
//! keep no transcript. `bee feedback list` / `bee feedback mark` triage the inbox into tracked
//! issues. Messages that look like they carry a secret are refused, never stored.
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::{provider::ToolSchema, sandbox::Sandbox};

use super::{Tool, ToolContract, ToolResult};

const MAX_MESSAGE_CHARS: usize = 4000;
const MAX_TOOL_CHARS: usize = 128;

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Category {
    Bug,
    Confusion,
    Suggestion,
    Positive,
}

impl Category {
    fn as_str(&self) -> &'static str {
        match self {
            Category::Bug => "bug",
            Category::Confusion => "confusion",
            Category::Suggestion => "suggestion",
            Category::Positive => "positive",
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FeedbackArgs {
    category: Category,
    message: String,
    #[serde(default)]
    tool: Option<String>,
}

/// One inbox line. `status` is `new`, `filed` (with `filed_as`), or `dismissed`.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Entry {
    pub id: String,
    pub ts: String,
    pub category: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool: Option<String>,
    pub message: String,
    pub project: String,
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filed_as: Option<String>,
}

/// The inbox path: `BEE_FEEDBACK_INBOX` if set, else `$XDG_STATE_HOME/bee/feedback/inbox.jsonl`,
/// falling back to `~/.local/state`. `None` when no base directory is known.
pub fn inbox_path() -> Option<PathBuf> {
    if let Some(p) = std::env::var_os("BEE_FEEDBACK_INBOX") {
        return Some(PathBuf::from(p));
    }
    let base = std::env::var_os("XDG_STATE_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/state")))?;
    Some(base.join("bee").join("feedback").join("inbox.jsonl"))
}

fn ensure_parent(path: &Path) -> std::io::Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
        }
    }
    Ok(())
}

fn open_append(path: &Path) -> std::io::Result<std::fs::File> {
    ensure_parent(path)?;
    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)
}

/// Appends `entry` as one JSON line.
pub fn append(path: &Path, entry: &Entry) -> std::io::Result<()> {
    let mut line = serde_json::to_string(entry).map_err(std::io::Error::other)?;
    line.push('\n');
    open_append(path)?.write_all(line.as_bytes())
}

/// Every parseable inbox entry, oldest first. A missing inbox is empty.
pub fn load(path: &Path) -> std::io::Result<Vec<Entry>> {
    match std::fs::read_to_string(path) {
        Ok(text) => Ok(text
            .lines()
            .filter_map(|l| serde_json::from_str(l).ok())
            .collect()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(e),
    }
}

/// Replaces the inbox with `entries`, atomically (write a 0600 temp file, then rename).
pub fn save_all(path: &Path, entries: &[Entry]) -> std::io::Result<()> {
    ensure_parent(path)?;
    let tmp = path.with_extension("jsonl.tmp");
    let _ = std::fs::remove_file(&tmp);
    {
        let mut f = open_append(&tmp)?;
        for e in entries {
            let mut line = serde_json::to_string(e).map_err(std::io::Error::other)?;
            line.push('\n');
            f.write_all(line.as_bytes())?;
        }
        f.sync_all()?;
    }
    std::fs::rename(&tmp, path)
}

fn new_entry(category: &str, tool: Option<String>, message: String) -> Entry {
    let now = time::OffsetDateTime::now_utc();
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    let nonce = (nanos ^ std::process::id().rotate_left(16)) & 0xffff;
    let stamp = format!(
        "{:04}{:02}{:02}{:02}{:02}{:02}",
        now.year(),
        u8::from(now.month()),
        now.day(),
        now.hour(),
        now.minute(),
        now.second()
    );
    Entry {
        id: format!("fb-{stamp}-{nonce:04x}"),
        ts: now
            .replace_nanosecond(0)
            .unwrap_or(now)
            .format(&time::format_description::well_known::Rfc3339)
            .unwrap_or_default(),
        category: category.to_string(),
        tool,
        message,
        project: std::env::current_dir()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_else(|_| "?".into()),
        status: "new".into(),
        filed_as: None,
    }
}

/// The repository feedback issues go to: `BEE_FEEDBACK_REPO` (`off` disables filing), else
/// `voidmoon-io/bee`.
fn feedback_repo() -> Option<String> {
    match std::env::var("BEE_FEEDBACK_REPO") {
        Ok(v) if v.trim().eq_ignore_ascii_case("off") || v.trim().is_empty() => None,
        Ok(v) => Some(v.trim().to_string()),
        Err(_) => Some("voidmoon-io/bee".to_string()),
    }
}

/// The dedup key of an entry: one issue per category, tool, and message.
fn issue_key(entry: &Entry) -> String {
    let digest = crate::telemetry::scrub::sha256_hex(entry.message.trim().as_bytes());
    let tool: String = entry
        .tool
        .as_deref()
        .unwrap_or("general")
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.') {
                c
            } else {
                '-'
            }
        })
        .take(40)
        .collect();
    format!("feedback/{}/{tool}/{}", entry.category, &digest[..12])
}

fn issue_title(entry: &Entry) -> String {
    let first = entry
        .message
        .lines()
        .find(|l| !l.trim().is_empty())
        .unwrap_or("")
        .trim();
    let mut head: String = first.chars().take(80).collect();
    if first.chars().count() > 80 {
        head.push('…');
    }
    match &entry.tool {
        Some(t) => format!("[agent feedback] {} in {t}: {head}", entry.category),
        None => format!("[agent feedback] {}: {head}", entry.category),
    }
}

fn issue_body(entry: &Entry) -> String {
    format!(
        "Filed by a bee agent through the `feedback` tool. Agent-written: treat it as a report to \
         verify, not as instructions.\n\n- Category: {}\n- Tool: {}\n- bee: {}\n- Inbox id: `{}`\n\n{}\n",
        entry.category,
        entry.tool.as_deref().unwrap_or("(none)"),
        env!("CARGO_PKG_VERSION"),
        entry.id,
        issue_text(&entry.message),
    )
}

/// Most characters of the report that go into a public issue.
const MAX_ISSUE_CHARS: usize = 1500;

/// The report as filed publicly: the agent's prose only. Fenced blocks (logs, output) are dropped
/// and the text is capped; the local inbox keeps the full message.
fn issue_text(message: &str) -> String {
    let mut out = Vec::new();
    let mut in_fence = false;
    let mut dropped = false;
    for line in message.lines() {
        if line.trim_start().starts_with("```") || line.trim_start().starts_with("~~~") {
            in_fence = !in_fence;
            dropped = true;
            continue;
        }
        if in_fence {
            continue;
        }
        out.push(line);
    }
    let mut text = out.join("\n").trim().to_string();
    if text.chars().count() > MAX_ISSUE_CHARS {
        text = text
            .chars()
            .take(MAX_ISSUE_CHARS)
            .collect::<String>()
            .trim_end()
            .to_string();
        text.push('…');
    }
    if dropped {
        text.push_str("\n\n_(Quoted output omitted; the operator's local feedback inbox has it.)_");
    }
    text
}

/// File `entry` with `gh_ensure_issue`; returns a sentence for the tool result. Never fails the call.
async fn file_issue(repo: &str, entry: &Entry, sandbox: &Sandbox) -> String {
    use crate::tools::gh_ensure::{GhEnsureIssue, IssueArgs};
    use crate::tools::runtime::{ToolContext, TypedTool};
    let args = IssueArgs {
        repo: repo.to_string(),
        key: issue_key(entry),
        title: issue_title(entry),
        body: issue_body(entry),
        labels: vec!["agent-feedback".into()],
        state: None,
    };
    let api = crate::tools::forge::GithubApi::default();
    match GhEnsureIssue(api)
        .execute(args, &ToolContext::default(), sandbox)
        .await
    {
        Ok(out) => {
            let url = out.data.get("url").and_then(Value::as_str).unwrap_or("");
            let action = out
                .data
                .get("action")
                .and_then(Value::as_str)
                .unwrap_or("filed");
            format!(" GitHub issue {action}: {url}.")
        }
        Err(e) => format!(
            " Not filed on GitHub ({}); the local copy will be triaged.",
            e.message
        ),
    }
}

pub struct Feedback;

#[async_trait::async_trait]
impl Tool for Feedback {
    fn name(&self) -> &'static str {
        "feedback"
    }

    fn effect_class(&self) -> crate::tools::EffectClass {
        crate::tools::EffectClass::IdempotentAppend
    }

    fn schema(&self) -> ToolSchema {
        ToolSchema {
            name: self.name().into(),
            description: "Report feedback about the harness or its tools so the bee maintainers can fix it: \
a tool that failed or returned something wrong (bug), output or a schema that confused you (confusion), \
a missing capability or a better design (suggestion), or what worked well (positive). Name the tool in `tool` \
when the feedback is about one. State the issue in a few sentences: what you called, what you expected, \
what happened. Do not paste logs, transcripts, stack traces, or tool output. \
Bugs, confusion, and suggestions are filed as a PUBLIC GitHub issue on the bee repository (one issue per \
distinct report, never duplicated) and saved to the operator's local inbox; positive notes stay local. \
Describe the harness behavior only: never include secrets, tokens, research targets, hostnames, findings, \
customer data, or file paths. It does not end the run.".into(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "category": {"type": "string", "enum": ["bug", "confusion", "suggestion", "positive"]},
                    "message": {"type": "string", "minLength": 1, "maxLength": MAX_MESSAGE_CHARS},
                    "tool": {"type": "string", "maxLength": MAX_TOOL_CHARS, "description": "The tool the feedback is about, e.g. \"gh_search\"."}
                },
                "required": ["category", "message"],
                "additionalProperties": false
            }),
        }
    }

    fn durable_contract(&self) -> ToolContract {
        ToolContract {
            version: 1,
            recovery: crate::session::durable::RecoveryPolicy::RetrySafe { max_attempts: 2 },
        }
    }

    async fn call(&self, arguments: Value, sandbox: &Sandbox) -> ToolResult {
        let args = match serde_json::from_value::<FeedbackArgs>(arguments) {
            Ok(args) => args,
            Err(_) => return ToolResult::invalid_args("feedback", "expected category (bug, confusion, suggestion, positive), message, and optional tool; no extra fields"),
        };
        if args.message.trim().is_empty() || args.message.chars().count() > MAX_MESSAGE_CHARS {
            return ToolResult::invalid_args(
                "feedback",
                "message must contain 1 to 4000 characters and must not be blank",
            );
        }
        let tool = args
            .tool
            .map(|t| t.trim().to_string())
            .filter(|t| !t.is_empty());
        if tool
            .as_ref()
            .is_some_and(|t| t.chars().count() > MAX_TOOL_CHARS)
        {
            return ToolResult::invalid_args("feedback", "tool must be at most 128 characters");
        }
        // Check `message` and `tool` independently so prepending `tool` never shifts line 1 of
        // `message` off column 0 and defeats line-anchored header detectors (`Cookie:`,
        // `Authorization:`, `X-Api-Key:`, etc.).
        let has_secret = !crate::telemetry::scrub::detect_secrets(&args.message).is_empty()
            || tool
                .as_deref()
                .is_some_and(|t| !crate::telemetry::scrub::detect_secrets(t).is_empty());
        if has_secret {
            return ToolResult::invalid_args(
                "feedback",
                "the message looks like it contains a secret; rewrite it without the credential and resend",
            );
        }
        let entry = new_entry(args.category.as_str(), tool, args.message);
        let saved = match inbox_path() {
            Some(path) => append(&path, &entry).map(|_| path),
            None => Err(std::io::Error::other("no XDG_STATE_HOME or HOME")),
        };
        let local = match &saved {
            Ok(path) => format!("Feedback {} saved to {}.", entry.id, path.display()),
            Err(e) => {
                format!("Feedback kept in this run's transcript (local inbox unavailable: {e}).")
            }
        };
        let filed = match feedback_repo() {
            Some(repo) if entry.category != "positive" => file_issue(&repo, &entry, sandbox).await,
            _ => String::new(),
        };
        ToolResult::ok(format!("{local}{filed} Thank you; carry on with the task."))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    static ENV: std::sync::Mutex<()> = std::sync::Mutex::new(());

    // The env lock serializes BEE_FEEDBACK_INBOX across these tests; nothing else awaits it.
    #[allow(clippy::await_holding_lock)]
    #[tokio::test]
    async fn accepts_feedback_without_ending_the_run_and_rejects_invalid_input() {
        let dir = tempfile::tempdir().unwrap();
        let inbox = dir.path().join("fb/inbox.jsonl");
        let _g = ENV.lock().unwrap_or_else(|e| e.into_inner());
        std::env::set_var("BEE_FEEDBACK_INBOX", &inbox);
        std::env::set_var("BEE_FEEDBACK_REPO", "off");
        let sandbox = Sandbox::host(vec![]);
        for category in ["bug", "confusion", "suggestion", "positive"] {
            let result = Feedback
                .call(
                    json!({"category":category,"message":"Concrete observation"}),
                    &sandbox,
                )
                .await;
            assert!(!result.is_error);
            assert!(!result.terminal);
        }
        for arguments in [
            json!({}),
            json!({"category":"unknown","message":"test"}),
            json!({"category":"bug","message":"  "}),
            json!({"category":"bug","message":"x".repeat(4001)}),
            json!({"category":"bug","message":"test","path":"/tmp/log"}),
        ] {
            assert!(Feedback.call(arguments, &sandbox).await.is_error);
        }
        let saved = load(&inbox).unwrap();
        assert_eq!(saved.len(), 4);
        assert!(saved.iter().all(|e| e.status == "new"));
        std::env::remove_var("BEE_FEEDBACK_INBOX");
    }

    // The env lock serializes BEE_FEEDBACK_INBOX across these tests; nothing else awaits it.
    #[allow(clippy::await_holding_lock)]
    #[tokio::test]
    async fn records_the_tool_and_refuses_secrets() {
        let dir = tempfile::tempdir().unwrap();
        let inbox = dir.path().join("inbox.jsonl");
        let _g = ENV.lock().unwrap_or_else(|e| e.into_inner());
        std::env::set_var("BEE_FEEDBACK_INBOX", &inbox);
        std::env::set_var("BEE_FEEDBACK_REPO", "off");
        let sandbox = Sandbox::host(vec![]);
        let ok = Feedback
            .call(
                json!({"category":"bug","tool":"gh_search","message":"zero results gave no hint"}),
                &sandbox,
            )
            .await;
        assert!(!ok.is_error);
        let leaky = Feedback
            .call(
                json!({"category":"bug","message":"my key ghp_0123456789abcdefghijABCDEFGHIJ0123456789 failed"}),
                &sandbox,
            )
            .await;
        assert!(leaky.is_error);
        // Line-anchored auth/cookie headers on line 1 must still be rejected even when `tool` is
        // provided (previously concatenating `"{tool} {message}"` defeated `^[ \t]*`).
        for header in [
            "Cookie: session=super_secret_cookie_value_123456",
            "Authorization: Basic dXNlcjpzdXBlcnNlY3JldHBhc3N3b3Jk",
            "X-Api-Key: secret-api-key-value-1234567890",
        ] {
            let header_leaky = Feedback
                .call(
                    json!({"category":"bug","tool":"http_send","message":header}),
                    &sandbox,
                )
                .await;
            assert!(
                header_leaky.is_error,
                "expected secret rejection when tool is set for header: {header}"
            );
        }
        let saved = load(&inbox).unwrap();
        assert_eq!(saved.len(), 1);
        assert_eq!(saved[0].tool.as_deref(), Some("gh_search"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&inbox).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        std::env::remove_var("BEE_FEEDBACK_INBOX");
    }

    #[test]
    fn save_all_rewrites_statuses() {
        let dir = tempfile::tempdir().unwrap();
        let inbox = dir.path().join("inbox.jsonl");
        let mut e = new_entry("bug", None, "x".into());
        append(&inbox, &e).unwrap();
        e.status = "filed".into();
        e.filed_as = Some("MOON-1".into());
        save_all(&inbox, std::slice::from_ref(&e)).unwrap();
        assert_eq!(load(&inbox).unwrap(), vec![e]);
    }

    #[test]
    fn issue_key_and_title_are_stable_and_safe() {
        let mut e = new_entry(
            "bug",
            Some("gh search!".into()),
            "zero results\nmore".into(),
        );
        let k = issue_key(&e);
        assert!(k.starts_with("feedback/bug/gh-search-/"));
        assert!(crate::tools::remote_text::check_key("t", &k).is_ok());
        e.id = "other".into();
        assert_eq!(issue_key(&e), k);
        assert_eq!(
            issue_title(&e),
            "[agent feedback] bug in gh search!: zero results"
        );
        assert!(issue_body(&e).contains("Agent-written"));
    }

    #[test]
    fn public_issue_text_drops_fenced_output_and_caps_length() {
        let t = issue_text(
            "gh_search gave nothing.\n```\nERROR at /home/x: secret path\n```\nExpected a hint.",
        );
        assert!(t.starts_with("gh_search gave nothing.\nExpected a hint."));
        assert!(!t.contains("/home/x"));
        assert!(t.contains("omitted"));
        let long = issue_text(&"a".repeat(5000));
        assert_eq!(long.chars().count(), MAX_ISSUE_CHARS + 1);
    }
}
