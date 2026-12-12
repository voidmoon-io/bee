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

/// The default cap on matching lines a single call returns. Also bounds walk time on a large tree.
pub(crate) const MATCH_LIMIT: usize = crate::search::DEFAULT_LIMIT;
/// The maximum match limit a caller may request.
pub(crate) const MAX_MATCH_LIMIT: usize = crate::search::MAX_LIMIT;
/// The maximum number of context lines before and after each match.
pub(crate) const MAX_CONTEXT_LINES: usize = crate::search::MAX_CONTEXT_LINES;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Args {
    pattern: String,
    #[serde(default = "default_path")]
    path: String,
    #[serde(default)]
    glob: String,
    #[serde(default)]
    ignore_case: bool,
    #[serde(default)]
    fixed_strings: bool,
    #[serde(default)]
    files_only: bool,
    #[serde(default)]
    context: Option<usize>,
    #[serde(default)]
    limit: Option<usize>,
}

fn default_path() -> String {
    ".".to_string()
}

/// `{ "pattern": string, "path"?: string, "glob"?: string, "ignore_case"?: bool,
///    "fixed_strings"?: bool, "files_only"?: bool, "context"?: integer, "limit"?: integer }` → ripgrep search.
pub struct Search;

#[async_trait::async_trait]
impl Tool for Search {
    fn name(&self) -> &'static str {
        "search"
    }

    fn effect_class(&self) -> EffectClass {
        EffectClass::PureRead
    }

    fn durable_contract(&self) -> crate::tools::ToolContract {
        crate::tools::ToolContract {
            version: 2,
            recovery: crate::session::durable::RecoveryPolicy::RetrySafe { max_attempts: 2 },
        }
    }

    fn schema(&self) -> ToolSchema {
        ToolSchema {
            name: "search".to_string(),
            description:
                "Search file contents with a regular expression or literal string (ripgrep). \
                          Returns matching lines as `path:line:text` (with `path-line-text` for \
                          context lines, or one path per line when `files_only` is true), honoring \
                          .gitignore and skipping binary files. Results are capped by `limit` \
                          (default 200, max 1000); narrow with `glob` or a more specific `pattern` \
                          if you hit the cap."
                    .to_string(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "pattern": {
                        "type": "string",
                        "description": "The regular expression (or literal string when `fixed_strings` is true) to search for."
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
                    },
                    "fixed_strings": {
                        "type": "boolean",
                        "description": "Interpret `pattern` as a literal string instead of a regular expression."
                    },
                    "files_only": {
                        "type": "boolean",
                        "description": "Return only matching file paths (deduplicated) instead of matching lines."
                    },
                    "context": {
                        "type": "integer",
                        "minimum": 0,
                        "maximum": MAX_CONTEXT_LINES,
                        "description": format!("Number of context lines before and after each match (0..={MAX_CONTEXT_LINES}). Ignored when `files_only` is true.")
                    },
                    "limit": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": MAX_MATCH_LIMIT,
                        "description": format!("Maximum matches (or files when `files_only` is true) to return (default {MATCH_LIMIT}, max {MAX_MATCH_LIMIT}).")
                    }
                },
                "required": ["pattern"],
                "additionalProperties": false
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
        let files_only = args.files_only;
        let limit = args.limit.unwrap_or(MATCH_LIMIT).clamp(1, MAX_MATCH_LIMIT);
        let context = args.context.unwrap_or(0).min(MAX_CONTEXT_LINES);
        let req = SearchArgs {
            path: args.path.into(),
            glob: args.glob,
            ignore_case: args.ignore_case,
            fixed_strings: args.fixed_strings,
            files_only,
            context,
            limit,
            json: true,
            pattern: args.pattern,
        };
        let mut res = run_child(sandbox, &exe, &worker_argv(&req), None, DEFAULT_OUTPUT_CAP).await;
        if !res.is_error {
            let (rendered, data, truncated) = parse_search_output(
                &res.content,
                res.truncated,
                &pattern,
                &path,
                files_only,
                limit,
            );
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
    files_only: bool,
    limit: usize,
) -> (String, serde_json::Value, bool) {
    let mut matches = Vec::new();
    let mut files = Vec::new();
    let mut rendered = String::new();
    let mut truncation_notice: Option<String> = None;
    let mut dropped_lines = 0usize;
    let mut count = 0usize;

    for line in raw.lines().filter(|l| !l.trim().is_empty()) {
        if let Ok(hit) = serde_json::from_str::<crate::search::SearchMatch>(line) {
            if files_only {
                rendered.push_str(&format!("{}\n", hit.path));
                files.push(hit.path.clone());
                matches.push(hit);
                count += 1;
            } else {
                if hit.is_context {
                    rendered.push_str(&format!("{}-{}-{}\n", hit.path, hit.line, hit.text));
                } else {
                    rendered.push_str(&format!("{}:{}:{}\n", hit.path, hit.line, hit.text));
                    count += 1;
                }
                matches.push(hit);
            }
        } else if line.trim_start().starts_with("[output truncated") {
            truncation_notice = Some(line.trim().to_string());
        } else {
            dropped_lines += 1;
        }
    }

    let hit_limit = count >= limit;
    let output_truncated = was_truncated || truncation_notice.is_some() || dropped_lines > 0;
    let truncated = output_truncated || hit_limit;

    let item_noun = if files_only { "file(s)" } else { "match(es)" };
    if output_truncated {
        let notice = truncation_notice
            .unwrap_or_else(|| format!("[output truncated at {DEFAULT_OUTPUT_CAP} bytes]"));
        rendered.push_str(&format!(
            "{notice} (showing {count} complete {item_noun}; narrow with `glob` or a more specific `pattern`)\n"
        ));
    } else if hit_limit {
        let cap_noun = if files_only { "files" } else { "matches" };
        rendered.push_str(&format!(
            "[results capped at {limit} {cap_noun}; narrow with `glob` or a more specific `pattern`]\n"
        ));
    }

    let data = if files_only {
        json!({
            "pattern": pattern,
            "path": path,
            "files": files,
            "matches": matches,
            "count": count,
            "truncated": truncated,
        })
    } else {
        json!({
            "pattern": pattern,
            "path": path,
            "matches": matches,
            "count": count,
            "truncated": truncated,
        })
    };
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
        let (rendered, data, truncated) =
            parse_search_output(raw, true, "match", ".", false, MATCH_LIMIT);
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
            parse_search_output(single_cut, true, "aaaa", ".", false, MATCH_LIMIT);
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
        let (rendered, data, truncated) =
            parse_search_output(raw, false, "hi", "src", false, MATCH_LIMIT);
        assert!(!truncated);
        assert_eq!(data["count"], 1);
        assert_eq!(data["truncated"], false);
        assert_eq!(rendered, "src/lib.rs:42:pub fn hi()\n");
    }

    #[test]
    fn parse_search_output_handles_context_lines_files_only_and_custom_limit() {
        let ctx_raw = "{\"path\":\"a.rs\",\"line\":1,\"text\":\"before\",\"is_context\":true}\n\
                       {\"path\":\"a.rs\",\"line\":2,\"text\":\"hit\"}\n\
                       {\"path\":\"a.rs\",\"line\":3,\"text\":\"after\",\"is_context\":true}\n";
        let (rendered, data, truncated) = parse_search_output(ctx_raw, false, "hit", ".", false, 5);
        assert!(!truncated);
        assert_eq!(data["count"], 1, "context lines do not count as matches");
        assert_eq!(rendered, "a.rs-1-before\na.rs:2:hit\na.rs-3-after\n");

        let files_raw = "{\"path\":\"a.rs\"}\n{\"path\":\"b.rs\"}\n";
        let (rendered_files, data_files, truncated_files) =
            parse_search_output(files_raw, false, "hit", ".", true, 2);
        assert!(truncated_files, "hitting custom limit marks truncated");
        assert_eq!(data_files["count"], 2);
        assert_eq!(data_files["files"], json!(["a.rs", "b.rs"]));
        assert!(rendered_files.contains("a.rs\nb.rs\n"), "{rendered_files}");
        assert!(
            rendered_files.contains("capped at 2 files"),
            "{rendered_files}"
        );
    }

    #[tokio::test]
    async fn search_rejects_unknown_fields_declares_strict_schema_and_retry_safe_contract() {
        assert_eq!(
            Search.schema().parameters["additionalProperties"],
            json!(false)
        );
        let contract = Search.durable_contract();
        assert_eq!(contract.version, 2);
        assert_eq!(
            contract.recovery,
            crate::session::durable::RecoveryPolicy::RetrySafe { max_attempts: 2 }
        );

        let sb = Sandbox::host(vec![]);
        let res = Search
            .call(json!({"pattern": "foo", "file_glob": "*.rs"}), &sb)
            .await;
        assert!(res.is_error);
        assert!(
            res.content.contains("invalid arguments"),
            "expected invalid arguments error, got: {}",
            res.content
        );
    }
}
