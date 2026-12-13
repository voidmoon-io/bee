//! The `search` tool's worker: a ripgrep-library search that runs inside the scope.
//!
//! The security seam is the same one every file tool relies on (contracts/tool-contracts.md): a
//! tool never reads files in the harness — it does the work in a *sandboxed child* so the eBPF LSM
//! mediates each open. `search` is the one tool whose "binary" is bee itself: [`crate::tools::search`]
//! execs `bee search-worker …` through [`crate::tools::exec::run_child`], so this code runs in a
//! process that has joined the scope cgroup, been hardened, and had its environment stripped. Every
//! path [`ripgrep_api`] opens here therefore passes through the scope's `file_open` policy exactly
//! like a `cat` or `rg` child would. Running the library in the harness instead would search *around*
//! the sandbox — reading whatever the (root) harness can reach — which is why it lives here.
//!
//! The worker's argument surface is deliberately narrow: a pattern, a root path, an optional glob,
//! and a case toggle. None of ripgrep's command-executing options (`--pre`, `--search-zip`) are
//! exposed — the model drives this only through [`SearchArgs`], and there is nothing here that runs
//! another program.

use std::collections::HashSet;
use std::io::{self, Write};
use std::path::PathBuf;

use clap::Args;

/// Default cap on matches (or files in `files_only` mode).
pub const DEFAULT_LIMIT: usize = 200;
/// Hard upper cap on matches (or files in `files_only` mode).
pub const MAX_LIMIT: usize = 1000;
/// The last line of `--json` output when the search stopped at its limit with at least one more
/// result left unreported. Absent when the results are complete, including when there are exactly
/// `limit` of them, so a caller can tell "capped" from "happened to fill the limit".
pub const CAPPED_LINE: &str = r#"{"capped":true}"#;
/// Hard upper cap on context lines before and after each match.
pub const MAX_CONTEXT_LINES: usize = 10;

/// A `search` request, shared between the model-facing tool (which fills it from the tool call and
/// serializes it onto the worker's argv) and the worker subcommand (which parses it back).
#[derive(Args, Debug, Clone)]
pub struct SearchArgs {
    /// The directory (or file) to search under. Resolved and opened inside the scope, so the LSM,
    /// not this process, decides what is readable.
    #[arg(long, default_value = ".")]
    pub path: PathBuf,
    /// Restrict to files matching this glob (e.g. `**/*.rs`). Empty ⇒ no glob filter.
    #[arg(long, default_value = "")]
    pub glob: String,
    /// Case-insensitive match. Without it the search is smart-case (case-sensitive unless the
    /// pattern has an uppercase letter) — ripgrep's friendly default.
    #[arg(long)]
    pub ignore_case: bool,
    /// Treat `pattern` as a literal string rather than a regular expression (`rg -F`).
    #[arg(long)]
    pub fixed_strings: bool,
    /// Emit only matching file paths (`rg -l`), deduplicated.
    #[arg(long)]
    pub files_only: bool,
    /// Number of context lines before and after each match (clamped to `0..=MAX_CONTEXT_LINES`).
    #[arg(long, default_value_t = 0)]
    pub context: usize,
    /// Stop after this many matching lines (or files when `files_only` is set). Bounds both output
    /// size and walk time on a huge tree.
    #[arg(long, default_value_t = DEFAULT_LIMIT)]
    pub limit: usize,
    /// Emit one JSON object per line instead of plain text.
    #[arg(long)]
    pub json: bool,
    /// The regex (or literal string with `--fixed-strings`) to search for. `allow_hyphen_values` so
    /// a pattern like `-> Result` is not parsed as a flag.
    #[arg(allow_hyphen_values = true)]
    pub pattern: String,
}

/// One structured search hit emitted by `bee search-worker --json`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SearchMatch {
    pub path: String,
    #[serde(default)]
    pub line: u64,
    #[serde(default)]
    pub text: String,
    /// True for a before/after context line (only set when `context > 0`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub is_context: bool,
}

/// Turn a [`SearchArgs`] into the argv tail that reconstructs it under `bee search-worker`. The
/// caller prepends the program (the bee executable) and the `search-worker` subcommand name.
pub fn worker_argv(args: &SearchArgs) -> Vec<String> {
    let mut v = vec![
        "search-worker".to_string(),
        "--path".to_string(),
        args.path.to_string_lossy().into_owned(),
        "--limit".to_string(),
        args.limit.clamp(1, MAX_LIMIT).to_string(),
    ];
    if !args.glob.is_empty() {
        v.push("--glob".to_string());
        v.push(args.glob.clone());
    }
    if args.ignore_case {
        v.push("--ignore-case".to_string());
    }
    if args.fixed_strings {
        v.push("--fixed-strings".to_string());
    }
    if args.files_only {
        v.push("--files-only".to_string());
    }
    let context = args.context.min(MAX_CONTEXT_LINES);
    if context > 0 {
        v.push("--context".to_string());
        v.push(context.to_string());
    }
    if args.json {
        v.push("--json".to_string());
    }
    // `--` guards a pattern that begins with `-`, alongside `allow_hyphen_values`.
    v.push("--".to_string());
    v.push(args.pattern.clone());
    v
}

/// Run the search and stream results to `out`, returning the number of matches (or matching files
/// when `files_only` is set). A regex/IO error from ripgrep is surfaced as an `Err` so the worker
/// can exit non-zero (which the tool reports as an error result); a *denied* file open is not an
/// error here — the LSM simply makes it unreadable, so it contributes no matches, exactly like `rg`
/// skipping it.
pub fn run(args: &SearchArgs, out: &mut impl Write) -> io::Result<usize> {
    use bstr::ByteSlice;
    use ripgrep_api::{ContextKind, SearchBuilder};

    let limit = args.limit.clamp(1, MAX_LIMIT);
    let context = if args.files_only {
        0
    } else {
        args.context.min(MAX_CONTEXT_LINES)
    };

    let mut builder = SearchBuilder::new(&args.pattern)
        .path(&args.path)
        // One past the limit: the extra result is never emitted, it only proves there was more.
        .limit(limit + 1);
    if args.ignore_case {
        builder = builder.ignore_case();
    } else {
        builder = builder.smart_case();
    }
    if args.fixed_strings {
        builder = builder.fixed_strings();
    }
    if args.files_only {
        builder = builder.max_count(1);
    } else if context > 0 {
        builder = builder.context(context);
    }
    if !args.glob.is_empty() {
        builder = builder.glob(&args.glob);
    }

    let mut count = 0usize;
    let mut capped = false;
    let mut io_err: Option<io::Error> = None;
    let mut seen_files: HashSet<PathBuf> = HashSet::new();
    let mut emitted_lines: HashSet<(PathBuf, u64)> = HashSet::new();

    let emit_line = |out: &mut dyn Write,
                     path: &str,
                     line: u64,
                     text: &str,
                     is_context: bool,
                     json: bool|
     -> io::Result<()> {
        if json {
            let hit = SearchMatch {
                path: path.to_string(),
                line,
                text: text.to_string(),
                is_context,
            };
            serde_json::to_writer(&mut *out, &hit)
                .map_err(io::Error::other)
                .and_then(|()| writeln!(out))
        } else if is_context {
            writeln!(out, "{path}-{line}-{text}")
        } else {
            writeln!(out, "{path}:{line}:{text}")
        }
    };

    let result = builder.for_each(|m| {
        if args.files_only {
            let path_buf = m.path.to_path_buf();
            if !seen_files.insert(path_buf) {
                return true;
            }
            if count >= limit {
                capped = true;
                return false;
            }
            let path_str = m.path.display().to_string();
            let write_res = if args.json {
                let hit = SearchMatch {
                    path: path_str,
                    line: 0,
                    text: String::new(),
                    is_context: false,
                };
                serde_json::to_writer(&mut *out, &hit)
                    .map_err(io::Error::other)
                    .and_then(|()| writeln!(out))
            } else {
                writeln!(out, "{path_str}")
            };
            if let Err(e) = write_res {
                io_err = Some(e);
                return false;
            }
            count += 1;
            return true;
        }

        if count >= limit {
            capped = true;
            return false;
        }
        let path_str = m.path.display().to_string();
        if context > 0 {
            for ctx in m.context.iter().filter(|c| c.kind == ContextKind::Before) {
                let line = ctx.line.unwrap_or(0);
                if line != 0 && !emitted_lines.insert((m.path.to_path_buf(), line)) {
                    continue;
                }
                let text = ctx.text.to_str_lossy();
                let text = text.trim_end_matches(['\n', '\r']);
                if let Err(e) = emit_line(&mut *out, &path_str, line, text, true, args.json) {
                    io_err = Some(e);
                    return false;
                }
            }
        }

        let line = m.line.unwrap_or(0);
        if context > 0 && line != 0 {
            emitted_lines.insert((m.path.to_path_buf(), line));
        }
        // `text` is arbitrary bytes; render lossily and drop the trailing newline ripgrep keeps so
        // our own `writeln!` owns the line ending.
        let text = m.text.to_str_lossy();
        let text = text.trim_end_matches(['\n', '\r']);
        if let Err(e) = emit_line(&mut *out, &path_str, line, text, false, args.json) {
            io_err = Some(e);
            return false; // stop the walk: the sink is gone (e.g. broken pipe)
        }
        count += 1;

        if context > 0 {
            for ctx in m
                .context
                .iter()
                .filter(|c| matches!(c.kind, ContextKind::After | ContextKind::Other))
            {
                let ctx_line = ctx.line.unwrap_or(0);
                if ctx_line != 0 && !emitted_lines.insert((m.path.to_path_buf(), ctx_line)) {
                    continue;
                }
                let ctx_text = ctx.text.to_str_lossy();
                let ctx_text = ctx_text.trim_end_matches(['\n', '\r']);
                if let Err(e) = emit_line(&mut *out, &path_str, ctx_line, ctx_text, true, args.json)
                {
                    io_err = Some(e);
                    return false;
                }
            }
        }

        true
    });

    if let Some(e) = io_err {
        return Err(e);
    }
    if let Err(e) = result {
        return Err(io::Error::other(format!("search failed: {e}")));
    }
    if capped && args.json {
        writeln!(out, "{CAPPED_LINE}")?;
    }
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn worker_argv_roundtrips_the_flags() {
        let args = SearchArgs {
            path: PathBuf::from("src"),
            glob: "**/*.rs".to_string(),
            ignore_case: true,
            fixed_strings: true,
            files_only: true,
            context: 3,
            limit: 50,
            json: false,
            pattern: "-> Result".to_string(),
        };
        let argv = worker_argv(&args);
        assert_eq!(argv[0], "search-worker");
        // The pattern is last and guarded by `--`, so a leading `-` is data, not a flag.
        assert_eq!(argv[argv.len() - 2], "--");
        assert_eq!(argv[argv.len() - 1], "-> Result");
        assert!(argv.iter().any(|a| a == "--ignore-case"));
        assert!(argv.iter().any(|a| a == "--fixed-strings"));
        assert!(argv.iter().any(|a| a == "--files-only"));
        assert!(argv.windows(2).any(|w| w[0] == "--context" && w[1] == "3"));
        assert!(argv
            .windows(2)
            .any(|w| w[0] == "--glob" && w[1] == "**/*.rs"));
    }

    #[test]
    fn no_glob_or_case_flags_when_defaulted() {
        let args = SearchArgs {
            path: PathBuf::from("."),
            glob: String::new(),
            ignore_case: false,
            fixed_strings: false,
            files_only: false,
            context: 0,
            limit: 200,
            json: false,
            pattern: "needle".to_string(),
        };
        let argv = worker_argv(&args);
        assert!(!argv.iter().any(|a| a == "--glob"));
        assert!(!argv.iter().any(|a| a == "--ignore-case"));
        assert!(!argv.iter().any(|a| a == "--fixed-strings"));
        assert!(!argv.iter().any(|a| a == "--files-only"));
        assert!(!argv.iter().any(|a| a == "--context"));
    }

    #[test]
    fn finds_a_known_pattern_in_this_file() {
        // Search this crate's src for a string that certainly exists here.
        let args = SearchArgs {
            path: PathBuf::from("src"),
            glob: "**/*.rs".to_string(),
            ignore_case: false,
            fixed_strings: false,
            files_only: false,
            context: 0,
            limit: 10,
            json: false,
            pattern: "ripgrep-library search".to_string(),
        };
        let mut buf = Vec::new();
        let n = run(&args, &mut buf).expect("search runs");
        let out = String::from_utf8_lossy(&buf);
        assert!(n >= 1, "expected at least one match, got {n}: {out}");
        assert!(
            out.contains("search.rs"),
            "match should cite this file: {out}"
        );
    }
}
