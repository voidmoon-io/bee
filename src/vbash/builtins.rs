//! `bee-data` custom builtins (`from`, `extract`, `to`) for `bee bashkit-worker`.
//!
//! Turns POSIX Bash pipelines into a structured data engine:
//! - `from <format> [file]` lifts structured or unstructured input into canonical JSON / JSONL.
//! - `extract [flags] <pattern> [file]` extracts typed records via `{field:type}` templates or regex.
//! - `to <format> [file]` renders canonical JSON (or multi-item `jq` / JSONL streams) into
//!   `md`, `table`, `csv`, `tsv`, `yaml`, `toml`, `dotenv`, `kv`, `lines`, `json`, or `jsonl`.

use std::path::{Path, PathBuf};

use bashkit::{async_trait, Builtin, BuiltinContext, ExecResult};
use bee_data::{
    DataError, DataLimits, ExtractMode, ExtractOptions, LiftFormat, LiftOptions, RenderFormat,
};
use serde_json::Value;

const MAX_BUILTIN_IO_BYTES: usize = 2 * 1024 * 1024;

pub(crate) fn builtin_data_limits() -> DataLimits {
    DataLimits {
        max_input_bytes: MAX_BUILTIN_IO_BYTES,
        max_rows: 15_000,
        max_depth: 64,
        max_nodes: 150_000,
        max_query_bytes: 16 * 1024,
        max_jq_steps: 150_000,
        max_jq_live_contexts: 64,
        max_output_items: 15_000,
        max_output_bytes: MAX_BUILTIN_IO_BYTES,
    }
}

fn resolve_vfs_path(cwd: &Path, raw: &str) -> PathBuf {
    let p = Path::new(raw);
    if p.is_absolute() {
        p.to_path_buf()
    } else {
        cwd.join(p)
    }
}

async fn read_input_source(
    cmd: &str,
    file_arg: Option<&str>,
    ctx: &BuiltinContext<'_>,
) -> Result<(String, Option<String>), String> {
    match file_arg {
        Some(path_str) if path_str != "-" => {
            let resolved = resolve_vfs_path(ctx.cwd, path_str);
            let bytes = ctx
                .fs
                .read_file(&resolved)
                .await
                .map_err(|e| format!("{cmd}: cannot read '{path_str}': {e}\n"))?;
            if bytes.len() > MAX_BUILTIN_IO_BYTES {
                return Err(format!(
                    "{cmd}: '{path_str}' exceeds {} KiB limit\n",
                    MAX_BUILTIN_IO_BYTES / 1024
                ));
            }
            let text = String::from_utf8(bytes)
                .map_err(|_| format!("{cmd}: '{path_str}' is not valid UTF-8 text\n"))?;
            Ok((text, Some(path_str.to_string())))
        }
        _ => {
            let Some(stdin) = ctx.stdin else {
                return Err(format!(
                    "{cmd}: missing input (pipe stdin or pass a file path)\n"
                ));
            };
            if stdin.as_bytes().len() > MAX_BUILTIN_IO_BYTES {
                return Err(format!(
                    "{cmd}: stdin exceeds {} KiB limit\n",
                    MAX_BUILTIN_IO_BYTES / 1024
                ));
            }
            let text = stdin
                .text()
                .map_err(|_| format!("{cmd}: stdin is not valid UTF-8 text\n"))?;
            Ok((text.to_string(), None))
        }
    }
}

fn format_data_err(cmd: &str, err: DataError) -> ExecResult {
    let hint = err.hint();
    ExecResult::err(format!("{cmd}: {err}\nhint: {hint}\n"), 1)
}

fn serialize_json_stdout(cmd: &str, val: &Value, jsonl: bool, compact: bool) -> ExecResult {
    let limits = builtin_data_limits();
    let fmt = if jsonl {
        RenderFormat::Jsonl
    } else if compact {
        RenderFormat::Json
    } else {
        RenderFormat::JsonPretty
    };
    match bee_data::render(fmt, val, &limits) {
        Ok(mut s) => {
            if !s.is_empty() && !s.ends_with('\n') {
                s.push('\n');
            }
            ExecResult::ok(s)
        }
        Err(e) => format_data_err(cmd, e),
    }
}

/// `from [FLAGS] <format> [file]`
pub struct FromBuiltin;

const FROM_HELP: &str = "\
Usage: from [OPTIONS] <FORMAT> [FILE]

Lift structured or unstructured text into canonical JSON (or JSONL with -l).

Formats:
  auto, json, jsonl, yaml, toml, csv, tsv, dotenv,
  table, logfmt, kv, headers, rg, diff, http, url, jwt, lines

Options:
  -c, --compact     Emit compact single-line JSON instead of pretty JSON
  -l, --jsonl       Emit newline-delimited JSON items when output is an array
      --no-infer    Keep CSV/TSV/table/logfmt/kv scalars as strings
      --no-header   Treat the first CSV/TSV/table row as data (`col1`, `col2`, ...)
      --skip <N>    Skip N leading lines before parsing
  -h, --help        Show this help message
";

#[async_trait]
impl Builtin for FromBuiltin {
    async fn execute(&self, ctx: BuiltinContext<'_>) -> bashkit::Result<ExecResult> {
        let mut compact = false;
        let mut jsonl = false;
        let mut opts = LiftOptions::default();
        let mut positional: Vec<&str> = Vec::new();
        let mut i = 0usize;
        let mut end_of_flags = false;

        while i < ctx.args.len() {
            let arg = ctx.args[i].as_str();
            if !end_of_flags && arg == "--" {
                end_of_flags = true;
                i += 1;
                continue;
            }
            if !end_of_flags && arg.starts_with('-') && arg != "-" {
                match arg {
                    "-h" | "--help" => return Ok(ExecResult::ok(FROM_HELP.to_string())),
                    "-c" | "--compact" => compact = true,
                    "-l" | "--jsonl" => jsonl = true,
                    "--no-infer" => opts.infer_types = false,
                    "--no-header" => opts.has_header = false,
                    "--keep-empty" => opts.skip_empty = false,
                    "--skip" => {
                        i += 1;
                        let Some(val) = ctx.args.get(i) else {
                            return Ok(ExecResult::err("from: --skip requires an integer\n", 2));
                        };
                        let Ok(n) = val.parse::<usize>() else {
                            return Ok(ExecResult::err(
                                format!("from: invalid --skip count '{val}'\n"),
                                2,
                            ));
                        };
                        opts.skip_lines = n;
                    }
                    _ if arg.starts_with("--skip=") => {
                        let raw = &arg["--skip=".len()..];
                        let Ok(n) = raw.parse::<usize>() else {
                            return Ok(ExecResult::err(
                                format!("from: invalid --skip count '{raw}'\n"),
                                2,
                            ));
                        };
                        opts.skip_lines = n;
                    }
                    other => {
                        return Ok(ExecResult::err(
                            format!("from: unknown option '{other}' (try `from --help`)\n"),
                            2,
                        ));
                    }
                }
            } else {
                positional.push(arg);
            }
            i += 1;
        }

        if positional.is_empty() || positional.len() > 2 {
            return Ok(ExecResult::err(
                "from: expected `from [OPTIONS] <FORMAT> [FILE]` (try `from --help`)\n",
                2,
            ));
        }

        let fmt = match LiftFormat::parse(positional[0]) {
            Ok(f) => f,
            Err(e) => return Ok(format_data_err("from", e)),
        };
        let (input, path_hint) =
            match read_input_source("from", positional.get(1).copied(), &ctx).await {
                Ok(pair) => pair,
                Err(msg) => return Ok(ExecResult::err(msg, 1)),
            };
        opts.path_hint = path_hint;

        match bee_data::lift(fmt, &input, &opts, &builtin_data_limits()) {
            Ok(val) => Ok(serialize_json_stdout("from", &val, jsonl, compact)),
            Err(e) => Ok(format_data_err("from", e)),
        }
    }
}

/// `extract [FLAGS] <pattern> [file]`
pub struct ExtractBuiltin;

const EXTRACT_HELP: &str = "\
Usage: extract [OPTIONS] <PATTERN> [FILE]

Extract typed JSON records from free-form text lines using `{field}` / `{field:type}`
templates (`int`, `float`, `bool`, `json`, `rest`, `{_}` wildcard) or named regexes.

Options:
  -r, --regex       Interpret PATTERN as a Rust regular expression (`(?P<name>...)`)
  -u, --unanchored  Allow template matches anywhere within a line
      --infer       Auto-infer numeric/boolean scalars for untyped fields
  -c, --compact     Emit compact single-line JSON array
  -l, --jsonl       Emit one JSON record per line (JSONL)
  -h, --help        Show this help message
";

#[async_trait]
impl Builtin for ExtractBuiltin {
    async fn execute(&self, ctx: BuiltinContext<'_>) -> bashkit::Result<ExecResult> {
        let mut compact = false;
        let mut jsonl = false;
        let mut opts = ExtractOptions::default();
        let mut positional: Vec<&str> = Vec::new();
        let mut end_of_flags = false;

        for arg_str in ctx.args {
            let arg = arg_str.as_str();
            if !end_of_flags && arg == "--" {
                end_of_flags = true;
                continue;
            }
            if !end_of_flags && arg.starts_with('-') && arg != "-" {
                match arg {
                    "-h" | "--help" => return Ok(ExecResult::ok(EXTRACT_HELP.to_string())),
                    "-r" | "--regex" => opts.mode = ExtractMode::Regex,
                    "-u" | "--unanchored" => opts.unanchored = true,
                    "--infer" => opts.infer_types = true,
                    "-c" | "--compact" => compact = true,
                    "-l" | "--jsonl" => jsonl = true,
                    other => {
                        return Ok(ExecResult::err(
                            format!("extract: unknown option '{other}' (try `extract --help`)\n"),
                            2,
                        ));
                    }
                }
            } else {
                positional.push(arg);
            }
        }

        if positional.is_empty() || positional.len() > 2 {
            return Ok(ExecResult::err(
                "extract: expected `extract [OPTIONS] <PATTERN> [FILE]` (try `extract --help`)\n",
                2,
            ));
        }

        let (input, _) = match read_input_source("extract", positional.get(1).copied(), &ctx).await
        {
            Ok(pair) => pair,
            Err(msg) => return Ok(ExecResult::err(msg, 1)),
        };

        match bee_data::extract(positional[0], &input, &opts, &builtin_data_limits()) {
            Ok(val) => Ok(serialize_json_stdout("extract", &val, jsonl, compact)),
            Err(e) => Ok(format_data_err("extract", e)),
        }
    }
}

/// `to <format> [file]`
pub struct ToBuiltin;

const TO_HELP: &str = "\
Usage: to <FORMAT> [FILE]

Render canonical JSON (or a newline-delimited jq / JSONL stream) into a target format.

Formats:
  md, table, csv, tsv, yaml, toml, dotenv, kv, lines, json, json_pretty, jsonl
";

#[async_trait]
impl Builtin for ToBuiltin {
    async fn execute(&self, ctx: BuiltinContext<'_>) -> bashkit::Result<ExecResult> {
        let mut positional: Vec<&str> = Vec::new();
        let mut end_of_flags = false;

        for arg_str in ctx.args {
            let arg = arg_str.as_str();
            if !end_of_flags && arg == "--" {
                end_of_flags = true;
                continue;
            }
            if !end_of_flags && arg.starts_with('-') && arg != "-" {
                match arg {
                    "-h" | "--help" => return Ok(ExecResult::ok(TO_HELP.to_string())),
                    other => {
                        return Ok(ExecResult::err(
                            format!("to: unknown option '{other}' (try `to --help`)\n"),
                            2,
                        ));
                    }
                }
            } else {
                positional.push(arg);
            }
        }

        if positional.is_empty() || positional.len() > 2 {
            return Ok(ExecResult::err(
                "to: expected `to <FORMAT> [FILE]` (try `to --help`)\n",
                2,
            ));
        }

        let fmt = match RenderFormat::parse(positional[0]) {
            Ok(f) => f,
            Err(e) => return Ok(format_data_err("to", e)),
        };

        let (input, _) = match read_input_source("to", positional.get(1).copied(), &ctx).await {
            Ok(pair) => pair,
            Err(msg) => return Ok(ExecResult::err(msg, 1)),
        };

        let limits = builtin_data_limits();
        // Accept either a single JSON document or a multi-item JSONL / `jq` output stream so
        // `... | jq '.items[] | select(.ok)' | to md` works without `[ ... ]` wrapping.
        let value: Value = match serde_json::from_str::<Value>(&input) {
            Ok(val) => val,
            Err(single_err) => {
                match bee_data::lift(LiftFormat::Jsonl, &input, &LiftOptions::default(), &limits) {
                    Ok(arr) => arr,
                    Err(_) => {
                        return Ok(format_data_err(
                            "to",
                            DataError::Parse {
                                format: "json",
                                detail: single_err.to_string(),
                            },
                        ));
                    }
                }
            }
        };

        match bee_data::render(fmt, &value, &limits) {
            Ok(mut rendered) => {
                if !rendered.is_empty() && !rendered.ends_with('\n') {
                    rendered.push('\n');
                }
                Ok(ExecResult::ok(rendered))
            }
            Err(e) => Ok(format_data_err("to", e)),
        }
    }
}
