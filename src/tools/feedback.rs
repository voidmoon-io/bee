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
when the feedback is about one. Be concrete: what you called, what you expected, what happened. \
Feedback is saved to the operator's feedback inbox and triaged into issues; it does not end the run. \
Never include secrets or tokens.".into(),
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

    async fn call(&self, arguments: Value, _: &Sandbox) -> ToolResult {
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
        let probe = format!("{} {}", tool.as_deref().unwrap_or(""), args.message);
        if !crate::telemetry::scrub::detect_secrets(&probe).is_empty() {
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
        match saved {
            Ok(path) => ToolResult::ok(format!(
                "Feedback {} saved to {} for triage. Thank you; carry on with the task.",
                entry.id,
                path.display()
            )),
            Err(e) => ToolResult::ok(format!(
                "Feedback kept in this run's transcript only (inbox unavailable: {e}). Carry on with the task."
            )),
        }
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
}
