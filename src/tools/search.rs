//! The `search` tool: regex search over file contents (ripgrep), run inside the scope.
//!
//! Unlike `bash`/`read_file`, whose "binary" is a system program, this tool's binary is **bee
//! itself**: it execs `bee search-worker …` through [`run_child`], so the ripgrep-library search in
//! [`crate::search`] runs in a process that has joined the scope cgroup and is subject to the LSM.
//! The model never touches the harness's own view of the filesystem — every file the search opens
//! goes through the scope's `file_open` policy, same as any other tool child.

use serde::Deserialize;
use serde_json::json;

use crate::provider::ToolSchema;
use crate::sandbox::Sandbox;
use crate::search::{worker_argv, SearchArgs};
use crate::tools::exec::run_child;
use crate::tools::runtime::EffectClass;
use crate::tools::{Tool, ToolResult};
use crate::transcript::DEFAULT_OUTPUT_CAP;

/// The cap on matching lines a single call returns. Also bounds walk time on a large tree.
pub(crate) const MATCH_LIMIT: usize = 200;

#[derive(Deserialize)]
struct Args {
    pattern: String,
    #[serde(default = "default_path")]
    path: String,
    #[serde(default)]
    glob: String,
    #[serde(default)]
    ignore_case: bool,
}

fn default_path() -> String {
    ".".to_string()
}

/// `{ "pattern": string, "path"?: string, "glob"?: string, "ignore_case"?: bool }` → ripgrep search.
pub struct Search;

#[async_trait::async_trait]
impl Tool for Search {
    fn name(&self) -> &'static str {
        "search"
    }

    fn effect_class(&self) -> EffectClass {
        EffectClass::PureRead
    }

    fn schema(&self) -> ToolSchema {
        ToolSchema {
            name: "search".to_string(),
            description: "Search file contents with a regular expression (ripgrep). Returns matching \
                          lines as `path:line:text`, honoring .gitignore and skipping binary files. \
                          Results are capped; narrow with `glob` or a more specific `pattern` if you \
                          hit the cap."
                .to_string(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "pattern": {
                        "type": "string",
                        "description": "The regular expression to search for."
                    },
                    "path": {
                        "type": "string",
                        "description": "Directory or file to search under. Defaults to the current directory."
                    },
                    "glob": {
                        "type": "string",
                        "description": "Optional glob to restrict which files are searched, e.g. \"**/*.rs\"."
                    },
                    "ignore_case": {
                        "type": "boolean",
                        "description": "Case-insensitive match. Default is smart-case."
                    }
                },
                "required": ["pattern"]
            }),
        }
    }

    async fn call(&self, arguments: serde_json::Value, sandbox: &Sandbox) -> ToolResult {
        let args: Args = match serde_json::from_value(arguments) {
            Ok(a) => a,
            Err(e) => return ToolResult::invalid_args("search", e),
        };

        // The worker is this very executable, exec'd through the sandbox so it joins the scope. If we
        // cannot name our own binary there is no safe fallback (running the library here would search
        // outside the sandbox), so fail the call rather than escape the scope.
        let exe = match crate::tools::exec::bee_executable() {
            Ok(p) => p.to_string_lossy().into_owned(),
            Err(e) => {
                return ToolResult::error(format!("search: cannot locate bee executable: {e}"))
            }
        };

        let pattern = args.pattern.clone();
        let path = args.path.clone();
        let req = SearchArgs {
            path: args.path.into(),
            glob: args.glob,
            ignore_case: args.ignore_case,
            limit: MATCH_LIMIT,
            json: true,
            pattern: args.pattern,
        };
        let mut res = run_child(sandbox, &exe, &worker_argv(&req), None, DEFAULT_OUTPUT_CAP).await;
        if !res.is_error {
            let (rendered, data, truncated) =
                parse_search_output(&res.content, res.truncated, &pattern, &path);
            res.content = rendered;
            res.data = Some(data);
            res.truncated = truncated;
        }
        res
    }
}

/// Parse newline-delimited JSON output from `bee search-worker --json` without ever silently
/// swallowing truncation or unparseable trailing lines.
fn parse_search_output(
    raw: &str,
    was_truncated: bool,
    pattern: &str,
    path: &str,
) -> (String, serde_json::Value, bool) {
    let mut matches = Vec::new();
    let mut rendered = String::new();
    let mut truncation_notice: Option<String> = None;
    let mut dropped_lines = 0usize;

    for line in raw.lines().filter(|l| !l.trim().is_empty()) {
        if let Ok(hit) = serde_json::from_str::<crate::search::SearchMatch>(line) {
            rendered.push_str(&format!("{}:{}:{}\n", hit.path, hit.line, hit.text));
            matches.push(hit);
        } else if line.trim_start().starts_with("[output truncated") {
            truncation_notice = Some(line.trim().to_string());
        } else {
            dropped_lines += 1;
        }
    }

    let count = matches.len();
    let hit_limit = count >= MATCH_LIMIT;
    let output_truncated = was_truncated || truncation_notice.is_some() || dropped_lines > 0;
    let truncated = output_truncated || hit_limit;

    if output_truncated {
        let notice = truncation_notice.unwrap_or_else(|| {
            format!("[output truncated at {DEFAULT_OUTPUT_CAP} bytes]")
        });
        rendered.push_str(&format!(
            "{notice} (showing {count} complete match(es); narrow with `glob` or a more specific `pattern`)\n"
        ));
    } else if hit_limit {
        rendered.push_str(&format!(
            "[results capped at {MATCH_LIMIT} matches; narrow with `glob` or a more specific `pattern`]\n"
        ));
    }

    let data = json!({
        "pattern": pattern,
        "path": path,
        "matches": matches,
        "count": count,
        "truncated": truncated,
    });
    (rendered, data, truncated)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_search_output_preserves_truncation_and_never_looks_empty() {
        let raw = r#"{"path":"a.rs","line":1,"text":"match one"}
{"path":"b.rs","line":2,"text":"cut mid-json
[output truncated at 102400 bytes]"#;
        let (rendered, data, truncated) = parse_search_output(raw, true, "match", ".");
        assert!(truncated, "truncation flag must be preserved");
        assert_eq!(data["count"], 1);
        assert_eq!(data["truncated"], true);
        assert!(rendered.contains("a.rs:1:match one"), "{rendered}");
        assert!(
            rendered.contains("[output truncated at 102400 bytes]"),
            "truncation footer must survive parsing: {rendered}"
        );

        // Even when the very first line was cut before valid JSON finished, output must not look
        // like an empty clean search.
        let single_cut = r#"{"path":"huge.min.js","line":1,"text":"aaaa"#;
        let (rendered_zero, data_zero, truncated_zero) =
            parse_search_output(single_cut, true, "aaaa", ".");
        assert!(truncated_zero);
        assert_eq!(data_zero["count"], 0);
        assert_eq!(data_zero["truncated"], true);
        assert!(
            rendered_zero.contains("truncated"),
            "zero-complete-match truncation must be explicit: {rendered_zero}"
        );
    }

    #[test]
    fn parse_search_output_complete_results_stay_untruncated() {
        let raw = "{\"path\":\"src/lib.rs\",\"line\":42,\"text\":\"pub fn hi()\"}\n";
        let (rendered, data, truncated) = parse_search_output(raw, false, "hi", "src");
        assert!(!truncated);
        assert_eq!(data["count"], 1);
        assert_eq!(data["truncated"], false);
        assert_eq!(rendered, "src/lib.rs:42:pub fn hi()\n");
    }
}
