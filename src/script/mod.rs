//! Bounded multi-runtime script execution for Bee codemode.
//!
//! TypeScript via PsychoScript (`bee psychoscript-worker`) is the primary runtime, with erasable
//! TypeScript syntax, zero ambient host authority, `tools.<name>(args)` namespace bindings, native
//! `Promise.all` atomic batching, and serializable suspend/resume checkpoints.
//!
//! Monty Python (`bee python-worker`, `crate::python`) remains available as a deprecated legacy
//! fallback for older scripts, visual render scripts, workflows, and triggers.

pub mod psychoscript;

use serde::{Deserialize, Serialize};
use serde_json::Value;

#[cfg(feature = "legacy-python")]
pub(crate) use bee_script::script_data_limits;
#[cfg(any(feature = "legacy-python", test))]
pub(crate) use bee_script::{parse_pipeline_spec, parse_query_all_option};
pub use bee_script::{
    ProposedCall, Request, Response, MAX_BATCH_CALLS, MAX_CHECKPOINT, MAX_OUTPUT_BYTES, MAX_SOURCE,
};
pub(crate) const MAX_FRAME: usize = 24 * 1024 * 1024;

/// Which bounded VM executes a codemode script.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScriptLanguage {
    /// Primary codemode runtime: erasable TypeScript / JavaScript in PsychoScript.
    #[default]
    #[serde(
        alias = "ts",
        alias = "js",
        alias = "javascript",
        alias = "psychoscript"
    )]
    TypeScript,
    /// Deprecated legacy runtime: Monty Python subset.
    #[serde(alias = "py")]
    Python,
}

impl ScriptLanguage {
    /// Parse a language tag from tool arguments (`"ts"`, `"typescript"`, `"js"`, `"javascript"`,
    /// `"psychoscript"`, `"python"`, `"py"`). Defaults to [`ScriptLanguage::TypeScript`].
    pub fn parse(raw: Option<&str>) -> Result<Self, String> {
        match raw.map(str::trim).filter(|s| !s.is_empty()) {
            None | Some("ts" | "typescript" | "js" | "javascript" | "psychoscript") => {
                Ok(Self::TypeScript)
            }
            Some("python" | "py") => Ok(Self::Python),
            Some(other) => Err(format!(
                "unsupported codemode language '{other}'; use 'ts' (default) or 'python' (deprecated)"
            )),
        }
    }

    /// Whether this language is deprecated in favor of TypeScript.
    pub const fn is_deprecated(self) -> bool {
        matches!(self, Self::Python)
    }

    /// Stable runtime identifier stored in durable script checkpoints.
    pub const fn runtime_id(self) -> &'static str {
        match self {
            Self::TypeScript => psychoscript::RUNTIME_ID,
            Self::Python => PYTHON_RUNTIME_ID,
        }
    }

    /// Recover the language from a durable checkpoint's `runtime` field.
    pub fn from_runtime_id(runtime: &str) -> Option<Self> {
        if runtime == psychoscript::RUNTIME_ID || runtime.starts_with("psychoscript-") {
            Some(Self::TypeScript)
        } else if runtime == PYTHON_RUNTIME_ID || runtime.starts_with("monty-") {
            Some(Self::Python)
        } else {
            None
        }
    }

    /// Short display label for TUI/transcript summaries.
    pub const fn label(self) -> &'static str {
        match self {
            Self::TypeScript => "ts",
            Self::Python => "python",
        }
    }
}

/// Runtime identifier of the Monty Python worker. Defined here, not in `crate::python`, because
/// durable fingerprints and checkpoint recovery name it in every build, with or without the
/// `legacy-python` feature.
pub const PYTHON_RUNTIME_ID: &str = "monty-1.7.0/bee-python-3/cbor-17";

/// What a Python script gets from a build without the `legacy-python` feature.
#[cfg(not(feature = "legacy-python"))]
pub const PYTHON_UNAVAILABLE: &str = "Python scripts are deprecated and this build has no Python \
     runtime: rewrite the script in TypeScript (the default), or use a bee built with \
     `--features legacy-python`";
/// Offline syntax/compile check with zero execution.
pub fn compile_check(lang: ScriptLanguage, source: &str) -> Result<(), String> {
    match lang {
        ScriptLanguage::TypeScript => psychoscript::compile_check(source),
        #[cfg(feature = "legacy-python")]
        ScriptLanguage::Python => crate::python::compile_check(source),
        #[cfg(not(feature = "legacy-python"))]
        ScriptLanguage::Python => Err(PYTHON_UNAVAILABLE.into()),
    }
}

/// Execute one step (`Start` or `Resume`) in a disposable, sandboxed worker subprocess.
pub async fn execute(
    lang: ScriptLanguage,
    request: Request,
    sandbox: &crate::Sandbox,
) -> Result<Response, String> {
    match lang {
        ScriptLanguage::TypeScript => Box::pin(psychoscript::execute(request, sandbox)).await,
        #[cfg(feature = "legacy-python")]
        ScriptLanguage::Python => Box::pin(crate::python::execute(request, sandbox)).await,
        #[cfg(not(feature = "legacy-python"))]
        ScriptLanguage::Python => {
            let _ = (request, sandbox);
            Err(PYTHON_UNAVAILABLE.into())
        }
    }
}

/// Wire framing and timeout configuration for a hidden one-shot JSON worker subprocess
/// (`bee <subcommand> --parent <pid>`).
pub(crate) struct JsonWorkerSpec<'a> {
    pub subcommand: &'a str,
    pub label: &'a str,
    pub max_frame: usize,
    pub timeout: std::time::Duration,
    pub request_too_large: &'a str,
}

/// Dispatch one bounded JSON request/response turn to a hidden `bee <subcommand> --parent <pid>`
/// worker subprocess inside `sandbox`.
pub(crate) async fn execute_json_worker<Req, Resp>(
    sandbox: &crate::Sandbox,
    request: &Req,
    spec: &JsonWorkerSpec<'_>,
) -> Result<Resp, String>
where
    Req: Serialize,
    Resp: serde::de::DeserializeOwned,
{
    let input = serde_json::to_vec(request).map_err(|e| e.to_string())?;
    if input.len() > spec.max_frame {
        return Err(spec.request_too_large.into());
    }
    let exe = crate::tools::exec::bee_executable()?;
    let exe_str = exe.to_str().ok_or("worker path is not UTF-8")?;
    let args = [
        spec.subcommand.to_string(),
        "--parent".to_string(),
        std::process::id().to_string(),
    ];
    let result = Box::pin(tokio::time::timeout(
        spec.timeout,
        crate::tools::exec::run_worker(sandbox, exe_str, &args, input, spec.max_frame),
    ))
    .await
    .map_err(|_| format!("{} worker deadline exceeded", spec.label))?;
    if result.is_error || result.truncated {
        return Err(result.content);
    }
    serde_json::from_str(&result.content)
        .map_err(|e| format!("invalid {} worker response: {e}", spec.label))
}

/// Read and deserialize a bounded JSON request from `reader`, failing closed if the payload
/// exceeds `max_frame` bytes.
pub(crate) fn read_bounded_json<Req: serde::de::DeserializeOwned>(
    reader: impl std::io::Read,
    max_frame: usize,
    request_too_large: &str,
) -> Result<Req, String> {
    use std::io::Read as _;
    let mut bytes = Vec::new();
    reader
        .take((max_frame + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    if bytes.len() > max_frame {
        return Err(request_too_large.into());
    }
    serde_json::from_slice(&bytes).map_err(|e| e.to_string())
}

/// Serialize `response` as JSON and write it to `writer` if it fits within `max_frame` bytes.
pub(crate) fn write_bounded_json<Resp: Serialize>(
    mut writer: impl std::io::Write,
    response: &Resp,
    max_frame: usize,
) -> std::process::ExitCode {
    match serde_json::to_vec(response) {
        Ok(bytes) if bytes.len() <= max_frame => {
            if writer.write_all(&bytes).is_ok() {
                std::process::ExitCode::SUCCESS
            } else {
                std::process::ExitCode::FAILURE
            }
        }
        _ => std::process::ExitCode::FAILURE,
    }
}

/// Render a compact TypeScript declaration surface for the `tools` namespace in codemode prompts.
///
/// Includes a one-line JSDoc summary and typed `ToolResult<Data>` return shapes for upgraded core
/// tools while staying far more compact than raw JSON Schema objects.
pub fn render_ts_catalog(tools: &[crate::provider::ToolSchema]) -> String {
    let mut out = String::from(
        "type ToolFailure = { kind: string; message: string; retryable: boolean; hint?: string };\n\
type ToolResult<T = unknown> = { ok: boolean; text: string; content: string; data?: T; is_error: boolean; changed?: boolean; next_cursor?: unknown; exit_code?: number; receipt_id?: string; provenance?: string; failure?: ToolFailure };\n",
    );
    out.push_str("declare const inputs: Record<string, unknown>;\n");
    out.push_str(
        "/** Synchronous zero-suspension structured data lifting, jq projection, and format rendering. */\n\
declare const data: {\n\
  from(format: \"auto\" | \"json\" | \"jsonl\" | \"yaml\" | \"toml\" | \"csv\" | \"tsv\" | \"dotenv\" | \"table\" | \"logfmt\" | \"kv\" | \"headers\" | \"rg\" | \"diff\" | \"http\" | \"url\" | \"jwt\" | \"lines\", input: string, options?: { path_hint?: string; infer_types?: boolean; has_header?: boolean; skip_lines?: number; skip_empty?: boolean }): unknown;\n\
  extract(pattern: string, input: string, options?: { mode?: \"template\" | \"regex\"; unanchored?: boolean; infer_types?: boolean }): Record<string, unknown>[];\n\
  query(filter: string, value: unknown, options?: { all?: boolean }): unknown;\n\
  to(format: \"json\" | \"json_pretty\" | \"jsonl\" | \"yaml\" | \"toml\" | \"csv\" | \"tsv\" | \"dotenv\" | \"kv\" | \"md\" | \"table\" | \"lines\", value: unknown): string;\n\
  describe(value: unknown): string;\n\
  pipeline(input: string, spec: { from?: string; extract?: string; query?: string; to?: string; infer_types?: boolean; has_header?: boolean; skip_lines?: number; skip_empty?: boolean; path_hint?: string; regex?: boolean; unanchored?: boolean }): { value: unknown; rendered?: string | null; shape: string };\n\
};\n",
    );
    out.push_str("declare const tools: {\n");
    for tool in tools {
        let summary = one_line_summary(&tool.description);
        if !summary.is_empty() {
            out.push_str(&format!("  /** {summary} */\n"));
        }
        let params = render_ts_object_type(&tool.parameters);
        let ret = known_return_data_type(&tool.name);
        let key = if is_ts_ident(&tool.name) {
            tool.name.clone()
        } else {
            format!("\"{}\"", tool.name.replace('"', "\\\""))
        };
        out.push_str(&format!(
            "  {key}(args: {params}): Promise<ToolResult<{ret}>>;\n"
        ));
    }
    out.push_str("};");
    out
}

fn one_line_summary(desc: &str) -> String {
    let first = desc
        .lines()
        .next()
        .unwrap_or("")
        .split_once(". ")
        .map(|(head, _)| head)
        .unwrap_or(desc.lines().next().unwrap_or(""))
        .trim();
    let clean = first.replace("*/", "* /");
    if clean.chars().count() > 110 {
        let mut s: String = clean.chars().take(107).collect();
        s.push_str("...");
        s
    } else {
        clean
    }
}

fn known_return_data_type(name: &str) -> &'static str {
    match name {
        // Core file & search tools
        "read_file" => "{ path: string; next_offset?: number | null }",
        "write_file" | "edit_file" | "ensure_line" => "{ path: string; changed: boolean }",
        "list_directory" => "{ path: string; entries: string[] }",
        "glob" => "{ pattern: string; path: string; paths: string[]; count: number }",
        "search" => "{ pattern: string; path: string; matches?: { path: string; line: number; text: string }[]; files?: string[]; count: number; truncated: boolean }",
        // On-demand MCP catalog tools
        "mcp_list_tools" => "{ servers: string[]; tools: { name: string; server: string; description: string; codemode_only: boolean }[] }",
        "mcp_describe_tool" => "{ name: string; server: string; description: string; parameters: Record<string, unknown>; codemode_only: boolean }",
        // Git & forge tools
        "git_push" => "{ repo: string; remote: string; branch: string; action: string; url: string }",
        "git_fetch" => "{ repo: string; remote: string; branches: number; moved: { branch: string; from: string | null; to: string }[] }",
        "gh_edit" | "gh_ensure_line" | "linear_edit" | "linear_ensure_line" => "{ platform: string; target: string; field: string; changed: boolean; url?: string }",
        "gh_ensure_issue" => "{ repo: string; number: number; key: string; action: string; state: string; url: string }",
        "gh_ensure_comment" => "{ repo: string; target: string; key: string; action: string; url: string }",
        "gh_ensure_pr" => "{ repo: string; number: number; head: string; base: string; action: string; state: string; url: string }",
        "gh_list" => "{ repo?: string; kind: string; items: Record<string, unknown>[]; next_cursor?: string | null }",
        "gh_search" => "{ kind: string; query: string; total_count?: number; items: Record<string, unknown>[]; next_cursor?: string | null }",
        "linear_ensure_issue" => "{ team: string; identifier: string; key: string; action: string; state: string; url: string }",
        "linear_ensure_comment" => "{ target: string; key: string; action: string; url: string }",
        "linear_list" => "{ items: Record<string, unknown>[]; next_cursor?: string | null }",
        // SIEM / purple-teaming tools
        "siem_sources" => "{ outcome: string; backends: { backend: string; capabilities: Record<string, unknown>; sources: string[] }[]; limits: Record<string, unknown> }",
        "siem_query" => "{ outcome: string; observation_id: string; backend: string; source: string; returned_rows: number; total_rows: number; rows: { index: number; timestamp: string; fields: Record<string, unknown>; raw_line: string }[] }",
        "siem_get" => "{ observation_id: string; offset?: number; grep?: string; returned: number; total_rows: number; rows: { index: number; timestamp: string; fields: Record<string, unknown>; raw_line: string }[] }",
        "siem_await" => "{ outcome: string; status: string; action_receipt_id: string; source: string; observation_id?: string }",
        "siem_rule_test" => "{ outcome: string; rule_test_id: string; rule_id: string; mitre_techniques: string[]; classification: string }",
        "siem_rule_export" => "{ outcome: string; rule_id: string; source: string; backend: string; format: string; content: string }",
        "siem_coverage" => "{ outcome: string; coverage_id: string; coverage_state: string; mitre_techniques: string[] }",
        "siem_coverage_matrix" => "{ outcome: string; format: string; total_records: number; gaps: string[] }",
        "siem_list" => "{ outcome: string; mode: string; backend: string; rule_count?: number; alert_count?: number; observation_id?: string }",
        "siem_alerts" => "{ outcome: string; backend: string; observation_id?: string; alert_count: number; alerts: Record<string, unknown>[] }",
        // Wire packet/protocol tools (ADR 0005)
        "net_scope" => "{ enforcement: \"kernel\" | \"namespace\"; labs: string[]; builtin_profiles: string[]; active_labs: string[]; crashes: string[]; custom_layers: string[]; pps: number; max_frames_per_run: number; dos_probes: boolean; dos_probe_kinds: Record<string, unknown>[]; host_kernel_strategies: boolean; layers: string[]; strategies: Record<string, unknown>[]; state_models: string[]; conformance_seed_count: number }",
        "net_dissect" => "{ first: string; byte_len: number; signature: string; summary: string; anomalies: Record<string, unknown>[]; packet: Record<string, unknown> }",
        "net_build" => "{ case_id: string; byte_len: number; frame_hex: string; signature: string; summary: string; anomalies: string[] }",
        "net_send" => "{ enforcement: \"kernel\" | \"namespace\"; lab: string; run_id: string; case_id: string; outcome: Record<string, unknown>; dropped: number; total_frames: number; frames_truncated: boolean; frames: Record<string, unknown>[] }",
        "net_fuzz" => "{ dry_run?: boolean; enforcement?: \"kernel\" | \"namespace\"; lab: string; run_id?: string; plan: Record<string, unknown>; policy_max_frames_per_run?: number; frames_sent?: number; cases_run?: number; dropped?: number; skipped?: number; groups?: Record<string, unknown>[] }",
        "net_diff" => "{ enforcement: \"kernel\" | \"namespace\"; run_id: string; case_id: string; classification: \"identical\" | \"difference_reproduced\"; impact_proven: boolean; divergence_signature: string; labs: string[]; entries: Record<string, unknown>[]; differences: Record<string, unknown>[] }",
        "net_run_get" => "{ run_id?: string; case_id?: string; crash_id?: string; format?: \"json\" | \"pcapng\"; lab?: string; labs?: string[]; sections?: number; packets?: number; byte_len?: number; pcapng_hex?: string; offset?: number; total_frames?: number; total_cases?: number; outcome?: Record<string, unknown>; frames?: Record<string, unknown>[]; cases?: Record<string, unknown>[]; case?: Record<string, unknown>; report?: Record<string, unknown>; diff?: Record<string, unknown>; runs?: Record<string, unknown>[] }",
        "net_crash_triage" => "{ lab: string; detected: boolean; deduplicated?: boolean; crash_id?: string; record_kind?: \"crash_report\" | \"lab_failure\"; report?: Record<string, unknown> }",
        "net_layer_load" => "{ accepted: boolean; registered: boolean; dry_run: boolean; layer: string; field_count: number; samples_checked: number; round_trips_passed: number; issues: { check: string; sample?: number; detail: string; hint: string }[]; schema?: Record<string, unknown> | null }",
        "net_state" => "{ builtin_models?: string[]; model?: Record<string, unknown> | string; conformance_seeds?: Record<string, unknown>[]; valid?: boolean; error?: string; name?: string; protocol?: string; crypto?: string; state_count?: number; transition_count?: number; sequence_mutants?: Record<string, unknown>[]; mutant_count?: number; mutants?: Record<string, unknown>[]; current_state?: string; vars?: Record<string, number>; steps?: Record<string, unknown>[]; evidence?: Record<string, unknown>[] }",
        "net_dos_probe" => "{ dry_run?: boolean; enforcement?: \"kernel\" | \"namespace\"; lab: string; probe: string; run_id?: string; case_id: string; plan: Record<string, unknown>; outcome?: Record<string, unknown>; dropped?: number; total_frames?: number }",
        _ => "unknown",
    }
}

fn is_ts_ident(s: &str) -> bool {
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_' || first == '$')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '$')
}

fn render_ts_object_type(schema: &Value) -> String {
    let Some(props) = schema.get("properties").and_then(Value::as_object) else {
        return "Record<string, unknown>".to_string();
    };
    if props.is_empty() {
        return "Record<string, never>".to_string();
    }
    let required: std::collections::BTreeSet<&str> = schema
        .get("required")
        .and_then(Value::as_array)
        .map(|arr| arr.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    let mut sorted_props: Vec<(&String, &Value)> = props.iter().collect();
    sorted_props.sort_by_key(|(a, _)| *a);
    let mut fields = Vec::with_capacity(sorted_props.len());
    for (name, prop) in sorted_props {
        let opt = if required.contains(name.as_str()) {
            ""
        } else {
            "?"
        };
        let ty = render_ts_value_type(prop);
        let key = if is_ts_ident(name) {
            name.clone()
        } else {
            format!("\"{}\"", name.replace('"', "\\\""))
        };
        fields.push(format!("{key}{opt}: {ty}"));
    }
    format!("{{ {} }}", fields.join("; "))
}

fn render_ts_value_type(schema: &Value) -> String {
    if let Some(variants) = schema.get("enum").and_then(Value::as_array) {
        let rendered: Vec<String> = variants
            .iter()
            .filter_map(|v| serde_json::to_string(v).ok())
            .collect();
        if !rendered.is_empty() {
            return rendered.join(" | ");
        }
    }
    for union_key in ["anyOf", "oneOf"] {
        if let Some(branches) = schema.get(union_key).and_then(Value::as_array) {
            let rendered: Vec<String> = branches.iter().map(render_ts_value_type).collect();
            if !rendered.is_empty() {
                return rendered.join(" | ");
            }
        }
    }
    if let Some(types) = schema.get("type").and_then(Value::as_array) {
        let rendered: Vec<&str> = types
            .iter()
            .filter_map(Value::as_str)
            .map(|t| match t {
                "string" => "string",
                "integer" | "number" => "number",
                "boolean" => "boolean",
                "null" => "null",
                "array" => "unknown[]",
                "object" => "Record<string, unknown>",
                _ => "unknown",
            })
            .collect();
        if !rendered.is_empty() {
            return rendered.join(" | ");
        }
    }
    match schema.get("type").and_then(Value::as_str) {
        Some("string") => "string".to_string(),
        Some("integer" | "number") => "number".to_string(),
        Some("boolean") => "boolean".to_string(),
        Some("null") => "null".to_string(),
        Some("array") => {
            let item = schema
                .get("items")
                .map(render_ts_value_type)
                .unwrap_or_else(|| "unknown".to_string());
            format!("{item}[]")
        }
        Some("object") => render_ts_object_type(schema),
        _ => "unknown".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn language_parsing_defaults_to_typescript_and_marks_python_deprecated() {
        assert_eq!(ScriptLanguage::parse(None), Ok(ScriptLanguage::TypeScript));
        assert_eq!(
            ScriptLanguage::parse(Some("ts")),
            Ok(ScriptLanguage::TypeScript)
        );
        assert_eq!(
            ScriptLanguage::parse(Some("typescript")),
            Ok(ScriptLanguage::TypeScript)
        );
        assert_eq!(
            ScriptLanguage::parse(Some("js")),
            Ok(ScriptLanguage::TypeScript)
        );
        assert!(!ScriptLanguage::TypeScript.is_deprecated());
        assert_eq!(
            ScriptLanguage::parse(Some("python")),
            Ok(ScriptLanguage::Python)
        );
        assert!(ScriptLanguage::Python.is_deprecated());
        assert!(ScriptLanguage::parse(Some("ruby")).is_err());
    }

    #[test]
    fn ts_catalog_renders_compact_typed_signatures() {
        let schemas = vec![crate::provider::ToolSchema {
            name: "read_file".into(),
            description: "Read a file".into(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "path": { "type": "string" },
                    "offset": { "type": "integer" }
                },
                "required": ["path"]
            }),
        }];
        let dts = render_ts_catalog(&schemas);
        assert!(dts.contains(
            "read_file(args: { offset?: number; path: string }): Promise<ToolResult<{ path: string; next_offset?: number | null }>>;"
        ));
        assert!(dts.contains("declare const data: {"));
        assert!(dts.contains("extract(pattern: string, input: string"));
    }

    #[test]
    fn ts_catalog_types_extended_tools_and_nullable_type_arrays() {
        let schemas = vec![
            crate::provider::ToolSchema {
                name: "search".into(),
                description: "Search files".into(),
                parameters: json!({
                    "type": "object",
                    "properties": {
                        "pattern": { "type": "string" },
                        "glob": { "type": ["string", "null"] }
                    },
                    "required": ["pattern"]
                }),
            },
            crate::provider::ToolSchema {
                name: "mcp_list_tools".into(),
                description: "List MCP tools".into(),
                parameters: json!({ "type": "object", "properties": {} }),
            },
            crate::provider::ToolSchema {
                name: "git_push".into(),
                description: "Push branch".into(),
                parameters: json!({ "type": "object", "properties": {} }),
            },
            crate::provider::ToolSchema {
                name: "siem_query".into(),
                description: "Query SIEM".into(),
                parameters: json!({ "type": "object", "properties": {} }),
            },
        ];
        let dts = render_ts_catalog(&schemas);
        assert!(
            dts.contains("glob?: string | null"),
            "nullable type array must render as union:\n{dts}"
        );
        assert!(
            dts.contains("truncated: boolean"),
            "search return type must include truncated flag:\n{dts}"
        );
        assert!(
            dts.contains("mcp_list_tools(args: Record<string, never>): Promise<ToolResult<{ servers: string[];"),
            "mcp_list_tools must have typed return:\n{dts}"
        );
        assert!(
            dts.contains("git_push(args: Record<string, never>): Promise<ToolResult<{ repo: string; remote: string;"),
            "git_push must have typed return:\n{dts}"
        );
        assert!(
            dts.contains("siem_query(args: Record<string, never>): Promise<ToolResult<{ outcome: string; observation_id: string;"),
            "siem_query must have typed return:\n{dts}"
        );
    }

    #[test]
    fn ts_catalog_sorts_object_properties_deterministically() {
        let mut props = serde_json::Map::new();
        props.insert("z_last".into(), json!({ "type": "boolean" }));
        props.insert("a_first".into(), json!({ "type": "string" }));
        props.insert("m_mid".into(), json!({ "type": "integer" }));
        let schema = crate::provider::ToolSchema {
            name: "sample".into(),
            description: "Sample tool".into(),
            parameters: json!({
                "type": "object",
                "properties": props,
                "required": ["a_first", "z_last"]
            }),
        };
        let dts = render_ts_catalog(&[schema]);
        assert!(
            dts.contains("sample(args: { a_first: string; m_mid?: number; z_last: boolean }):"),
            "properties must be sorted alphabetically regardless of Map implementation:\n{dts}"
        );
    }

    #[test]
    fn pipeline_spec_and_query_option_validation_is_strict() {
        let ok_map = json!({
            "from": "csv",
            "skip_empty": true,
            "path_hint": "data.csv",
            "extract": "{host} {code:int}",
            "unanchored": true,
            "infer_types": false,
            "regex": false,
            "to": "md"
        });
        let spec = parse_pipeline_spec(ok_map.as_object().unwrap()).expect("valid spec");
        assert!(spec.lift_options.skip_empty);
        assert_eq!(spec.lift_options.path_hint.as_deref(), Some("data.csv"));
        assert!(!spec.lift_options.infer_types);
        assert!(!spec.extract_options.infer_types);
        assert!(spec.extract_options.unanchored);

        assert!(parse_pipeline_spec(json!({ "from": 123 }).as_object().unwrap()).is_err());
        assert!(parse_pipeline_spec(json!({ "skip_lines": -1 }).as_object().unwrap()).is_err());
        assert!(parse_pipeline_spec(json!({ "typo_opt": true }).as_object().unwrap()).is_err());
        assert!(parse_pipeline_spec(
            json!({ "from": "csv", "parse": "json" })
                .as_object()
                .unwrap()
        )
        .is_err());
        assert!(parse_pipeline_spec(
            json!({ "regex": true, "mode": "template" })
                .as_object()
                .unwrap()
        )
        .is_err());

        assert!(!parse_query_all_option(json!({}).as_object().unwrap()).unwrap());
        assert!(parse_query_all_option(json!({ "all": true }).as_object().unwrap()).unwrap());
        assert!(parse_query_all_option(json!({ "all": "yes" }).as_object().unwrap()).is_err());
        assert!(parse_query_all_option(json!({ "extra": true }).as_object().unwrap()).is_err());
    }

    #[test]
    fn bounded_json_helpers_enforce_frame_limits() {
        let payload = br#"{"ok":true}"#;
        let parsed: Value =
            read_bounded_json(&payload[..], payload.len(), "too large").expect("exact limit fits");
        assert_eq!(parsed, json!({ "ok": true }));

        let err = read_bounded_json::<Value>(&payload[..], payload.len() - 1, "too large")
            .expect_err("payload over limit must be refused");
        assert_eq!(err, "too large");

        let mut out = Vec::new();
        assert_eq!(
            write_bounded_json(&mut out, &parsed, payload.len()),
            std::process::ExitCode::SUCCESS
        );
        assert_eq!(out, payload);

        let mut refused = Vec::new();
        assert_eq!(
            write_bounded_json(&mut refused, &parsed, payload.len() - 1),
            std::process::ExitCode::FAILURE
        );
        assert!(refused.is_empty());
    }
}
