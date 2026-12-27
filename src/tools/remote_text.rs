//! Remote text as files (`.scratch/forge-tools/PRD.md` slice 04).
//!
//! GitHub issue/PR bodies and Linear descriptions, documents, and project content are edited with the
//! **same engine** as `edit_file` and `ensure_line` ([`crate::fileops::apply`],
//! [`crate::fileops::ensure_line`]): the same argument names, the same convergence (a repeat reports
//! `changed: false`), the same refusals (`old_string` not found, ambiguous). The forge tools only
//! fetch the text, run the operation here, and store the result.

use serde::Deserialize;
use serde_json::{json, Value};

use crate::fileops::{self, EditError, EditRequest, EnsureLineRequest, LineState};
use crate::tools::runtime::{ToolFailure, ToolFailureKind};

/// The hidden marker a keyed write (`gh_ensure_comment`, `gh_ensure_issue`, `linear_ensure_*`)
/// leaves in the text it owns, so a later run finds the same comment or issue instead of adding one.
pub fn marker(key: &str) -> String {
    format!("<!-- bee:{key} -->")
}

/// `body` with `key`'s marker on its own last line (any old marker for `key` removed first).
pub fn marked(body: &str, key: &str) -> String {
    let m = marker(key);
    let kept: Vec<&str> = body.lines().filter(|l| l.trim() != m).collect();
    let text = kept.join("\n");
    let text = text.trim_end();
    if text.is_empty() {
        m
    } else {
        format!("{text}\n\n{m}")
    }
}

/// Whether `text` carries `key`'s marker.
pub fn has_marker(text: &str, key: &str) -> bool {
    let m = marker(key);
    text.lines().any(|l| l.trim() == m)
}

/// A key is 1–100 characters of `A-Z a-z 0-9 . _ : / -`, so it can never close the HTML comment.
pub fn check_key(tool: &str, key: &str) -> Result<(), ToolFailure> {
    let ok = !key.is_empty()
        && key.len() <= 100
        && key
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | ':' | '/' | '-'));
    if ok {
        Ok(())
    } else {
        Err(ToolFailure::invalid_args(
            tool,
            "key must be 1-100 characters of letters, digits, and . _ : / - (e.g. \"ci-status\" or \"finding/123\")",
        ))
    }
}

/// Text equal up to trailing whitespace on each line and at the end.
pub fn same_text(a: &str, b: &str) -> bool {
    let norm = |s: &str| {
        s.lines()
            .map(str::trim_end)
            .collect::<Vec<_>>()
            .join("\n")
            .trim_end()
            .to_string()
    };
    norm(a) == norm(b)
}

/// `edit_file`'s arguments, minus the path (the `ref` names the document).
#[derive(Debug, Clone, Deserialize)]
pub struct EditArgs {
    pub old_string: String,
    pub new_string: String,
    #[serde(default)]
    pub replace_all: bool,
}

/// `ensure_line`'s arguments, minus the path and `create`.
#[derive(Debug, Clone, Deserialize)]
pub struct EnsureArgs {
    #[serde(default)]
    pub line: Option<String>,
    #[serde(default)]
    pub regexp: Option<String>,
    #[serde(default)]
    pub search_string: Option<String>,
    #[serde(default)]
    pub state: LineState,
    #[serde(default)]
    pub insert_after: Option<String>,
    #[serde(default)]
    pub insert_before: Option<String>,
}

pub enum Op {
    Edit(EditArgs),
    Ensure(EnsureArgs),
}

/// The result of running an [`Op`] on a document's current text.
#[derive(Debug)]
pub struct Outcome {
    /// `Some` when the text must change.
    pub new_text: Option<String>,
    pub summary: String,
}

/// Run `op` on `text`. `label` names the document in messages.
pub fn run(tool: &str, label: &str, text: &str, op: &Op) -> Result<Outcome, ToolFailure> {
    match op {
        Op::Edit(a) => {
            let req = EditRequest {
                path: label.to_string(),
                old_string: a.old_string.clone(),
                new_string: a.new_string.clone(),
                replace_all: a.replace_all,
                edits: None,
                expected_sha256: None,
                structured_output: false,
            };
            match fileops::apply(text, &req) {
                Ok(applied) if applied.replaced == 0 => Ok(Outcome {
                    new_text: None,
                    summary: format!("{label}: unchanged (the edit is already applied)"),
                }),
                Ok(applied) => Ok(Outcome {
                    summary: format!(
                        "{label}: replaced {} occurrence{}",
                        applied.replaced,
                        if applied.replaced == 1 { "" } else { "s" }
                    ),
                    new_text: Some(applied.content),
                }),
                Err(e @ EditError::Ambiguous { .. }) => Err(ToolFailure::ambiguous(
                    format!("{tool}: {label}: {e}"),
                    "Include more surrounding text in old_string, or set replace_all.",
                )),
                Err(e @ EditError::NotFound { .. }) => Err(ToolFailure {
                    kind: ToolFailureKind::PreconditionFailed,
                    message: format!("{tool}: {label}: {e}"),
                    retryable: true,
                    hint: Some("Re-read the current text (it may have changed since you read it) and copy old_string from it exactly.".into()),
                }),
                Err(e) => Err(ToolFailure::invalid_args(tool, format!("{label}: {e}"))),
            }
        }
        Op::Ensure(a) => {
            let req = EnsureLineRequest {
                path: label.to_string(),
                line: a.line.clone(),
                regexp: a.regexp.clone(),
                search_string: a.search_string.clone(),
                state: a.state,
                insert_after: a.insert_after.clone(),
                insert_before: a.insert_before.clone(),
                create: false,
                expected_sha256: None,
                structured_output: false,
            };
            let out = fileops::ensure_line(text, &req)
                .map_err(|e| ToolFailure::invalid_args(tool, format!("{label}: {e}")))?;
            Ok(Outcome {
                new_text: out.content,
                summary: format!("{label}: {}", out.summary),
            })
        }
    }
}

/// A display-only unified diff (never sent to the model), like `edit_file`'s.
pub fn diff(label: &str, old: &str, new: &str) -> Option<String> {
    fileops::compute_unified_diff(label, old, new, 3, 400).map(|(_, _, d)| d)
}

/// Structured data for a write result.
pub fn data(
    kind: &str,
    target: &str,
    field: &str,
    changed: bool,
    text: &str,
    extra: Value,
) -> Value {
    let mut v =
        json!({ "kind": kind, "ref": target, "field": field, "changed": changed, "text": text });
    if let (Value::Object(m), Value::Object(e)) = (&mut v, extra) {
        m.extend(e);
    }
    v
}

/// The shared JSON-schema properties of an edit tool.
pub fn edit_properties() -> Value {
    json!({
        "old_string": { "type": "string", "description": "Exact text to replace (whitespace included)." },
        "new_string": { "type": "string", "description": "Replacement text." },
        "replace_all": { "type": "boolean", "description": "Replace every occurrence instead of requiring exactly one." }
    })
}

/// The shared JSON-schema properties of an ensure-line tool.
pub fn ensure_properties() -> Value {
    json!({
        "line": { "type": "string", "description": "The line that must be present (or, with state=absent and no pattern, removed)." },
        "regexp": { "type": "string", "description": "Regex selecting the line to replace or remove." },
        "search_string": { "type": "string", "description": "Literal text selecting the line to replace or remove." },
        "state": { "type": "string", "enum": ["present", "absent"], "description": "Default present." },
        "insert_after": { "type": "string", "description": "Regex, or EOF (default): insert after the last match." },
        "insert_before": { "type": "string", "description": "Regex, or BOF: insert before the last match." }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn edits_converge_and_refuse_like_edit_file() {
        let op = Op::Edit(EditArgs {
            old_string: "- [ ] ship".into(),
            new_string: "- [x] ship".into(),
            replace_all: false,
        });
        let first = run("t", "o/r#1 body", "todo:\n- [ ] ship\n", &op).unwrap();
        let after = first.new_text.unwrap();
        assert_eq!(after, "todo:\n- [x] ship\n");
        let again = run("t", "o/r#1 body", &after, &op).unwrap();
        assert!(again.new_text.is_none() && again.summary.contains("unchanged"));
        let missing = run("t", "x", "nothing here", &op).unwrap_err();
        assert_eq!(missing.kind, ToolFailureKind::PreconditionFailed);
        let twice = Op::Edit(EditArgs {
            old_string: "a".into(),
            new_string: "b".into(),
            replace_all: false,
        });
        assert_eq!(
            run("t", "x", "a a", &twice).unwrap_err().kind,
            ToolFailureKind::Ambiguous
        );
    }

    #[test]
    fn ensure_line_converges() {
        let op = Op::Ensure(EnsureArgs {
            line: Some("Status: done".into()),
            regexp: Some("^Status:".into()),
            search_string: None,
            state: LineState::Present,
            insert_after: None,
            insert_before: None,
        });
        let out = run("t", "MOON-1 description", "Title\nStatus: todo\n", &op).unwrap();
        assert_eq!(out.new_text.as_deref(), Some("Title\nStatus: done\n"));
        assert!(run("t", "MOON-1 description", "Title\nStatus: done\n", &op)
            .unwrap()
            .new_text
            .is_none());
    }

    #[test]
    fn markers_round_trip_and_replace_themselves() {
        let once = marked("hello\n", "ci");
        assert_eq!(once, "hello\n\n<!-- bee:ci -->");
        assert!(has_marker(&once, "ci"));
        assert!(!has_marker(&once, "c"));
        assert_eq!(marked(&once, "ci"), once);
        assert_eq!(marked("", "k"), "<!-- bee:k -->");
        assert!(check_key("t", "finding/12").is_ok());
        assert!(check_key("t", "a-->b").is_err());
        assert!(check_key("t", "").is_err());
        assert!(same_text("a \nb\n\n", "a\nb"));
    }
}
