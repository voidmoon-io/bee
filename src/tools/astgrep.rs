//! The `ast_grep` and `symbols` tools: structural, syntax-aware code search, file outlines, and
//! symbol definition lookup.
//!
//! Like [`crate::tools::search`], both tools' "binary" is bee itself: they exec `bee astgrep-worker …`
//! through [`run_child`], so the tree-sitter parse in [`crate::astgrep`] runs in a process that has
//! joined the scope cgroup and is subject to the LSM. Every file opened goes through the scope's
//! `file_open` policy, same as any other tool child. Parsing in the harness instead would read
//! *around* the sandbox.
//!
//! The argument surface is deliberately read-only — `ast-grep-core` supports replacement, and
//! neither tool exposes it (spec Assumptions).

use std::path::Path;

use serde::Deserialize;
use serde_json::json;

use crate::astgrep::{
    compiled_in, is_compiled_in, known_lang_for_path, worker_argv, AstGrepArgs,
    DEFAULT_SYMBOL_LIMIT, DEFAULT_SYMBOL_MAX_BYTES, MAX_FILES_WALKED, MAX_SYMBOL_LIMIT,
};
use crate::provider::ToolSchema;
use crate::sandbox::Sandbox;
use crate::tools::exec::{bee_executable, run_child};
use crate::tools::outcome::{audit_refusal, ToolOutcome, UnavailableReason};
use crate::tools::{Tool, ToolContract, ToolResult};
use crate::transcript::DEFAULT_OUTPUT_CAP;

/// The cap on matches a single `ast_grep` call returns. Also bounds walk time on a large tree.
/// Same value, and same reasoning, as `search`'s `MATCH_LIMIT`.
const MATCH_LIMIT: usize = 200;

fn read_only_contract() -> ToolContract {
    ToolContract {
        version: 2,
        recovery: crate::session::durable::RecoveryPolicy::RetrySafe { max_attempts: 2 },
    }
}

#[derive(Deserialize)]
struct Args {
    lang: String,
    pattern: String,
    #[serde(default = "default_path")]
    path: String,
}

fn default_path() -> String {
    ".".to_string()
}

/// `{ "lang": string, "pattern": string, "path"?: string }` → structural search.
pub struct AstGrepTool;

#[async_trait::async_trait]
impl Tool for AstGrepTool {
    fn name(&self) -> &'static str {
        "ast_grep"
    }

    fn effect_class(&self) -> crate::tools::EffectClass {
        crate::tools::EffectClass::PureRead
    }

    fn durable_contract(&self) -> ToolContract {
        read_only_contract()
    }

    fn schema(&self) -> ToolSchema {
        // Advertise the languages this build actually has. A model that can read the list will not
        // waste a turn asking for a grammar that is not here.
        let langs = compiled_in();
        ToolSchema {
            name: "ast_grep".to_string(),
            description: format!(
                "Search code by syntactic structure rather than text, using ast-grep patterns. \
                 Matches come from the parse tree, so occurrences inside comments and string \
                 literals are NOT returned — use this instead of `search` when the text would be \
                 ambiguous. Patterns use `$VAR` as a wildcard: `$X.unwrap()` matches any receiver, \
                 `fn $NAME($$$) {{ $$$ }}` matches any function. Returns `path:line:text`, capped at \
                 {MATCH_LIMIT}. Languages available in this build: {}.",
                if langs.is_empty() {
                    "(none)".to_string()
                } else {
                    langs.join(", ")
                }
            ),
            parameters: json!({
                "type": "object",
                "properties": {
                    "lang": {
                        "type": "string",
                        "description": "Language whose grammar parses the files.",
                        "enum": langs,
                    },
                    "pattern": {
                        "type": "string",
                        "description": "The ast-grep pattern, e.g. \"$X.unwrap()\"."
                    },
                    "path": {
                        "type": "string",
                        "description": "Directory or file to search under. Defaults to the current directory."
                    }
                },
                "required": ["lang", "pattern"]
            }),
        }
    }

    async fn call(&self, arguments: serde_json::Value, sandbox: &Sandbox) -> ToolResult {
        let args: Args = match serde_json::from_value(arguments) {
            Ok(a) => a,
            Err(e) => return ToolResult::invalid_args("ast_grep", e),
        };

        // Refuse an uncompiled language *here*, before spawning anything. Two reasons: it saves a
        // process, and — the load-bearing one — `SupportLang`'s parser lookup panics for a grammar
        // whose feature is off, so the refusal has to happen from bee's own registry (research R12).
        if !is_compiled_in(&args.lang) {
            let reason = UnavailableReason::LanguageUnsupported {
                lang: args.lang.clone(),
                compiled_in: compiled_in(),
            };
            audit_refusal("ast_grep", &reason);
            return ToolOutcome::<()>::unavailable(reason).into_tool_result(|_| String::new());
        }

        // The worker is this very executable, exec'd through the sandbox so it joins the scope. If we
        // cannot name our own binary there is no safe fallback — parsing here would search outside
        // the sandbox — so fail the call rather than escape the scope.
        let exe = match bee_executable() {
            Ok(p) => p.to_string_lossy().into_owned(),
            Err(e) => {
                return ToolResult::error(format!("ast_grep: cannot locate bee executable: {e}"))
            }
        };

        let req = AstGrepArgs::for_search(args.lang, args.path.into(), MATCH_LIMIT, args.pattern);
        run_child(sandbox, &exe, &worker_argv(&req), None, DEFAULT_OUTPUT_CAP).await
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum SymbolsAction {
    FileOutline,
    FindSymbol,
}

#[derive(Deserialize)]
struct SymbolsArgs {
    action: SymbolsAction,
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    lang: Option<String>,
    #[serde(default)]
    limit: Option<usize>,
}

/// Read-only tree-sitter symbol navigation (`file_outline` and `find_symbol`) executed inside the
/// sandbox via `bee astgrep-worker`.
pub struct SymbolsTool;

#[async_trait::async_trait]
impl Tool for SymbolsTool {
    fn name(&self) -> &'static str {
        "symbols"
    }

    fn effect_class(&self) -> crate::tools::EffectClass {
        crate::tools::EffectClass::PureRead
    }

    fn durable_contract(&self) -> ToolContract {
        read_only_contract()
    }

    fn schema(&self) -> ToolSchema {
        let langs = compiled_in();
        ToolSchema {
            name: "symbols".to_string(),
            description: format!(
                "Inspect source symbols using compiled-in tree-sitter grammars inside the scope. \
                 Supports `file_outline` (list functions, types, traits, impls, methods, and \
                 modules in one file with 1-based line ranges) and `find_symbol` (find symbol \
                 definitions matching `name` or `Container::name` under a directory, respecting \
                 .gitignore). Bounded by file walk limit ({MAX_FILES_WALKED}), symbol limit \
                 (default {DEFAULT_SYMBOL_LIMIT}, max {MAX_SYMBOL_LIMIT}), and output bytes. \
                 Languages available in this build: {}.",
                if langs.is_empty() {
                    "(none)".to_string()
                } else {
                    langs.join(", ")
                }
            ),
            parameters: json!({
                "type": "object",
                "properties": {
                    "action": {
                        "type": "string",
                        "enum": ["file_outline", "find_symbol"],
                        "description": "Operation to run: `file_outline` for one file's symbol tree, or `find_symbol` to locate definitions by name."
                    },
                    "path": {
                        "type": "string",
                        "description": "Source file path (required for `file_outline`) or directory/file root to search (defaults to `.` for `find_symbol`)."
                    },
                    "name": {
                        "type": "string",
                        "description": "Symbol name to match for `find_symbol` (exact name or `Container::name`)."
                    },
                    "lang": {
                        "type": "string",
                        "description": "Optional language override. Inferred from file extension if omitted.",
                        "enum": langs,
                    },
                    "limit": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": MAX_SYMBOL_LIMIT,
                        "description": format!("Maximum symbols to return (default {DEFAULT_SYMBOL_LIMIT}, max {MAX_SYMBOL_LIMIT}).")
                    }
                },
                "required": ["action"]
            }),
        }
    }

    async fn call(&self, arguments: serde_json::Value, sandbox: &Sandbox) -> ToolResult {
        let args: SymbolsArgs = match serde_json::from_value(arguments) {
            Ok(a) => a,
            Err(e) => return ToolResult::invalid_args("symbols", e),
        };

        let lang = args
            .lang
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);

        if let Some(ref l) = lang {
            if !is_compiled_in(l) {
                let reason = UnavailableReason::LanguageUnsupported {
                    lang: l.clone(),
                    compiled_in: compiled_in(),
                };
                audit_refusal("symbols", &reason);
                return ToolOutcome::<()>::unavailable(reason).into_tool_result(|_| String::new());
            }
        } else if compiled_in().is_empty() {
            let reason = UnavailableReason::LanguageUnsupported {
                lang: "(auto)".to_string(),
                compiled_in: Vec::new(),
            };
            audit_refusal("symbols", &reason);
            return ToolOutcome::<()>::unavailable(reason).into_tool_result(|_| String::new());
        }

        let limit = args
            .limit
            .unwrap_or(DEFAULT_SYMBOL_LIMIT)
            .clamp(1, MAX_SYMBOL_LIMIT);

        let req = match args.action {
            SymbolsAction::FileOutline => {
                let Some(path) = args
                    .path
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                else {
                    return ToolResult::invalid_args("symbols", "`file_outline` requires `path`");
                };
                if lang.is_none() {
                    if let Some(known) = known_lang_for_path(Path::new(path)) {
                        if !is_compiled_in(known) {
                            let reason = UnavailableReason::LanguageUnsupported {
                                lang: known.to_string(),
                                compiled_in: compiled_in(),
                            };
                            audit_refusal("symbols", &reason);
                            return ToolOutcome::<()>::unavailable(reason)
                                .into_tool_result(|_| String::new());
                        }
                    }
                }
                AstGrepArgs::for_outline(path.into(), lang, limit, DEFAULT_SYMBOL_MAX_BYTES)
            }
            SymbolsAction::FindSymbol => {
                let Some(name) = args
                    .name
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                else {
                    return ToolResult::invalid_args("symbols", "`find_symbol` requires `name`");
                };
                let path = args
                    .path
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or(".");
                AstGrepArgs::for_find(
                    name.to_string(),
                    path.into(),
                    lang,
                    limit,
                    MAX_FILES_WALKED,
                    DEFAULT_SYMBOL_MAX_BYTES,
                )
            }
        };

        let exe = match bee_executable() {
            Ok(p) => p.to_string_lossy().into_owned(),
            Err(e) => {
                return ToolResult::error(format!("symbols: cannot locate bee executable: {e}"))
            }
        };

        run_child(sandbox, &exe, &worker_argv(&req), None, DEFAULT_OUTPUT_CAP).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_schema_advertises_only_compiled_in_languages() {
        let schema = AstGrepTool.schema();
        let enumerated = schema.parameters["properties"]["lang"]["enum"]
            .as_array()
            .expect("lang should enumerate available grammars")
            .iter()
            .map(|v| v.as_str().unwrap().to_string())
            .collect::<Vec<_>>();
        assert_eq!(enumerated, compiled_in());
    }

    #[test]
    fn the_description_tells_the_model_what_this_does_that_search_cannot() {
        let schema = AstGrepTool.schema();
        assert!(schema.description.contains("comments"));
        assert!(schema.description.contains("string literals"));
    }

    #[test]
    fn symbols_tool_is_parallel_safe_and_advertises_actions() {
        assert!(SymbolsTool.is_parallel_safe());
        assert!(AstGrepTool.is_parallel_safe());
        let schema = SymbolsTool.schema();
        assert_eq!(schema.name, "symbols");
        let actions: Vec<&str> = schema.parameters["properties"]["action"]["enum"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert_eq!(actions, vec!["file_outline", "find_symbol"]);
    }

    #[tokio::test]
    async fn symbols_refuses_missing_required_fields_and_uncompiled_lang() {
        let sandbox = Sandbox::host(Vec::new());
        let r = SymbolsTool
            .call(json!({"action": "file_outline"}), &sandbox)
            .await;
        assert!(r.is_error);
        assert!(r.content.contains("path"), "{}", r.content);

        let r = SymbolsTool
            .call(json!({"action": "find_symbol"}), &sandbox)
            .await;
        assert!(r.is_error);
        assert!(r.content.contains("name"), "{}", r.content);

        let r = SymbolsTool
            .call(
                json!({"action": "find_symbol", "name": "foo", "lang": "cobol"}),
                &sandbox,
            )
            .await;
        assert!(r.is_error);
        assert!(r.content.contains("cobol"), "{}", r.content);
    }
}
