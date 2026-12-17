//! One-line summaries of tool calls, for display only.
//!
//! A call is shown as `▸ <name> <target>` and its result as `✓ <outcome>`, where the target says
//! what the call is about (`src/repl.rs`, `"terminate!" in src`, `cargo build`) and the outcome what
//! came of it (`41 lines`, `7 hits in 3 files`, `exit 0 · 12 passed`). The raw JSON arguments and
//! the first line of output said neither.
//!
//! This is a table keyed by tool name rather than a method on `Tool`, so tools stay free of display
//! concerns. Summaries are built only from the call's arguments and the result the model already
//! receives — nothing here changes what the model sees. Every string is passed through
//! [`safe_line`]: arguments and output are untrusted, and these lines go straight to the terminal.
//!
//! A tool without an entry, or a call whose arguments do not parse, returns `None`, and the caller
//! falls back to its generic rendering.

use serde_json::Value;

use crate::safe_text::safe_line;
use crate::tools::ToolResult;

/// The longest target shown, in characters.
const MAX_TARGET_CHARS: usize = 80;
/// The most preview lines shown under a failed call.
const MAX_PREVIEW_LINES: usize = 3;

/// What a call is about, for the call line: `None` for a tool with no summary (or arguments that do
/// not parse), in which case the caller shows its generic form.
pub fn target(name: &str, args: &Value) -> Option<String> {
    let s = |key: &str| args.get(key).and_then(Value::as_str);
    let u = |key: &str| args.get(key).and_then(Value::as_u64);
    let t = match name {
        "read_file" => read_file_target(s("path")?, u("offset"), u("limit")),
        "write_file" | "edit_file" | "ensure_line" => s("path")?.to_string(),
        "list_directory" => s("path").unwrap_or(".").to_string(),
        "glob" => {
            let mut t = format!("\"{}\"", s("pattern")?);
            if let Some(path) = s("path").filter(|p| !p.is_empty() && *p != ".") {
                t.push_str(&format!(" in {path}"));
            }
            t
        }
        "search" => {
            let mut t = format!("\"{}\"", s("pattern")?);
            if let Some(path) = s("path").filter(|p| !p.is_empty() && *p != ".") {
                t.push_str(&format!(" in {path}"));
            }
            if let Some(glob) = s("glob").filter(|g| !g.is_empty()) {
                t.push_str(&format!(" ({glob})"));
            }
            t
        }
        "bash" => {
            let command = strip_leading_cd(s("command")?.trim());
            let first = command.lines().next().unwrap_or("");
            if command.lines().nth(1).is_some() {
                format!("{first} …")
            } else {
                first.to_string()
            }
        }
        "vbash" => vbash_target(s("command").or_else(|| s("script"))?),
        "codemode" => codemode_target(s("source")?),
        _ => return None,
    };
    Some(clip(&safe_line(&t), MAX_TARGET_CHARS))
}

/// What came of a completed call, for the result line: `None` when the tool has no summary, and the
/// caller shows the first line of output instead.
pub fn outcome(name: &str, args: &Value, result: &ToolResult) -> Option<String> {
    if matches!(name, "bash" | "vbash") {
        return Some(clip(&safe_line(&bash_outcome(result)), MAX_TARGET_CHARS));
    }
    if result.is_error {
        // A refused or failed call: its own first line says why better than any count would.
        return None;
    }
    let o = match name {
        "read_file" => count(lines(&result.content), "line", result.truncated),
        "write_file" => {
            let written = args.get("content").and_then(Value::as_str).unwrap_or("");
            format!("{} written", count(lines(written), "line", false))
        }
        "edit_file" => edit_outcome(result),
        "ensure_line" => ensure_line_outcome(&result.content),
        "list_directory" => count(lines(&result.content), "entry", result.truncated),
        "glob" => glob_outcome(&result.content, result.truncated),
        "search" => search_outcome(&result.content, result.truncated),
        _ => return None,
    };
    Some(clip(&safe_line(&o), MAX_TARGET_CHARS))
}

/// Lines worth showing under the result line even when the output is otherwise hidden: the tail of
/// a failed command (where compilers and test runners put the error), or the diagnostic lines of a
/// failed worker/tool (`glob`, `edit_file`, `ensure_line`, …). Empty for a call that succeeded.
pub fn preview(name: &str, result: &ToolResult) -> Vec<String> {
    if !result.is_error {
        return Vec::new();
    }
    let meaningful = meaningful_lines(result);
    let picked: Vec<&str> = if matches!(name, "bash" | "vbash") {
        let from = meaningful.len().saturating_sub(MAX_PREVIEW_LINES);
        meaningful[from..].to_vec()
    } else {
        // A failed tool other than `bash` has no outcome summary: its card's result line is
        // already `meaningful[0]` (see `presentation::fallback_outcome`), so the preview starts
        // after it.
        meaningful
            .iter()
            .skip(1)
            .take(MAX_PREVIEW_LINES)
            .copied()
            .collect()
    };
    picked
        .into_iter()
        .map(|l| clip(&safe_line(l), MAX_TARGET_CHARS * 2))
        .collect()
}

/// The lines of a result worth showing an operator, in order: Bee's receipt banner, blank lines,
/// `run_child`'s `[stderr]` marker, the `[exit code: N]` trailer, and bare rules are dropped. The
/// result line of a card without a summary is the first of these, and a failure preview the rest.
pub fn meaningful_lines(result: &ToolResult) -> Vec<&str> {
    crate::tools::runtime::strip_receipt_banner(&result.content, result.receipt_id.as_deref())
        .lines()
        .map(str::trim_end)
        .filter(|l| {
            !l.trim().is_empty()
                && l.trim() != "[stderr]"
                && !l.trim_start().starts_with("[Bee receipt: ")
                && !is_preview_noise(l)
        })
        .collect()
}

/// `cd /some/dir && cargo test` → `cargo test`: the agent prefixes most commands with a `cd` into
/// its working tree, and on a one-line card that prefix crowds out the command itself. Only a single
/// plain `cd <dir>` followed by `&&` or `;` is dropped; anything else is shown as written.
fn strip_leading_cd(command: &str) -> &str {
    let Some(rest) = command.strip_prefix("cd ") else {
        return command;
    };
    let rest = rest.trim_start();
    // The directory runs to the first space or `;`; every slice below borrows from `command`.
    let dir_end = rest
        .find(|c: char| c.is_whitespace() || c == ';')
        .unwrap_or(rest.len());
    let (dir, after) = rest.split_at(dir_end);
    if dir.is_empty() || dir.contains(['&', '|', '`', '$', '(']) {
        return command;
    }
    let after = after.trim_start();
    match after
        .strip_prefix("&&")
        .or_else(|| after.strip_prefix(';'))
        .map(str::trim_start)
    {
        Some(tail) if !tail.is_empty() => tail,
        _ => command,
    }
}

/// Lines that say nothing under a failed call: the `[exit code: N]` trailer (the outcome line
/// already reads `exit N`) and bare rules such as `---` or `====`.
fn is_preview_noise(line: &str) -> bool {
    let t = line.trim();
    (t.starts_with("[exit code: ") && t.ends_with(']'))
        || (t.len() >= 3 && t.chars().all(|c| matches!(c, '-' | '=' | '_' | '*' | '~')))
}

fn read_file_target(path: &str, offset: Option<u64>, limit: Option<u64>) -> String {
    match (offset.filter(|&n| n >= 1), limit.filter(|&n| n >= 1)) {
        (None, None) => path.to_string(),
        (Some(off), Some(lim)) => {
            let end = off.saturating_add(lim).saturating_sub(1);
            format!("{path}:{off}..{end}")
        }
        (None, Some(lim)) => format!("{path}:1..{lim}"),
        (Some(off), None) => format!("{path}:{off}.."),
    }
}

fn edit_outcome(result: &ToolResult) -> String {
    if let Some(diff) = result.diff.as_deref() {
        let (added, removed) = diff_counts(diff);
        if added == 0 && removed == 0 {
            return "unchanged".to_string();
        }
        return format!("+{added} \u{2212}{removed}");
    }
    let first = result.content.lines().next().unwrap_or("").trim();
    if first.is_empty() || first.starts_with("unchanged") {
        "unchanged".to_string()
    } else {
        first.to_string()
    }
}

fn diff_counts(diff: &str) -> (usize, usize) {
    if let Some(last) = diff.lines().last() {
        if let Some(totals) = parse_diff_trailer_totals(last) {
            return totals;
        }
    }
    let mut added = 0usize;
    let mut removed = 0usize;
    for line in diff.lines() {
        if line.starts_with('+') && !line.starts_with("+++") {
            added += 1;
        } else if line.starts_with('-') && !line.starts_with("---") {
            removed += 1;
        }
    }
    (added, removed)
}

pub(crate) fn parse_diff_trailer_totals(line: &str) -> Option<(usize, usize)> {
    let inner = line.strip_prefix("[...")?.strip_suffix(" total]")?;
    let (_, tail) = inner.rsplit_once("; ")?;
    let (plus, minus) = tail.split_once(' ')?;
    let added = plus.strip_prefix('+')?.parse().ok()?;
    let removed = minus.strip_prefix('-')?.parse().ok()?;
    Some((added, removed))
}

fn ensure_line_outcome(content: &str) -> String {
    let first = content.lines().next().unwrap_or("").trim();
    if first.is_empty() {
        "unchanged".to_string()
    } else {
        first.to_string()
    }
}

fn glob_outcome(output: &str, truncated: bool) -> String {
    let mut matched = 0usize;
    let mut capped = truncated;
    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed == "no files matched" {
            continue;
        }
        if (trimmed.starts_with("[showing ") || trimmed.starts_with("[truncated:"))
            && trimmed.ends_with(']')
        {
            capped = true;
            continue;
        }
        matched += 1;
    }
    if matched == 0 {
        "no matches".to_string()
    } else {
        count(matched, "file", capped)
    }
}

/// A `vbash` script's first `#` comment (skipping shebangs), else its first non-empty command line.
fn vbash_target(command: &str) -> String {
    let comment = command.lines().map(str::trim).find_map(|l| {
        if l.starts_with("#!") {
            return None;
        }
        let text = l.strip_prefix('#')?.trim();
        (!text.is_empty()).then(|| text.to_string())
    });
    if let Some(c) = comment {
        return c;
    }
    let trimmed = strip_leading_cd(command.trim());
    let mut non_empty = trimmed
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with("#!"));
    match (non_empty.next(), non_empty.next()) {
        (Some(first), Some(_)) => format!("{first} …"),
        (Some(first), None) => first.to_string(),
        (None, _) => format!("{}-line script", lines(command)),
    }
}

/// The script's first comment or docstring line, else its size.
fn codemode_target(source: &str) -> String {
    let described = source.lines().map(str::trim).find_map(|l| {
        let text = l
            .strip_prefix("//")
            .or_else(|| l.strip_prefix("/**"))
            .or_else(|| l.strip_prefix("/*"))
            .or_else(|| l.strip_prefix('#'))
            .or_else(|| l.strip_prefix("\"\"\""))
            .or_else(|| l.strip_prefix("'''"))?;
        let text = text
            .trim_end_matches("*/")
            .trim_end_matches("\"\"\"")
            .trim_end_matches("'''")
            .trim_start_matches('*')
            .trim();
        (!text.is_empty()).then(|| text.to_string())
    });
    described.unwrap_or_else(|| format!("{}-line script", lines(source)))
}

/// `exit N`, plus a test tally when the output looks like cargo or pytest.
fn bash_outcome(result: &ToolResult) -> String {
    let exit = match result.exit_code {
        Some(code) => format!("exit {code}"),
        None if result.is_error => "failed".to_string(),
        None => "done".to_string(),
    };
    match test_tally(&result.content) {
        Some(tally) => format!("{exit} · {tally}"),
        None => exit,
    }
}

/// `N passed, M failed` summed over every cargo `test result:` line, or read from a pytest summary
/// line. Best effort: `None` when the output has neither.
fn test_tally(output: &str) -> Option<String> {
    let mut passed = 0u64;
    let mut failed = 0u64;
    let mut seen = false;
    for line in output.lines().map(str::trim) {
        let cargo = line.strip_prefix("test result: ");
        let pytest = line.starts_with('=') && line.ends_with('=') && line.contains(" in ");
        if cargo.is_none() && !pytest {
            continue;
        }
        let body = cargo.unwrap_or(line);
        for part in body.split([';', ',', '=']) {
            let mut words = part.split_whitespace();
            let (Some(n), Some(word)) = (words.next(), words.next()) else {
                continue;
            };
            // cargo says "ok. 5 passed", so skip a leading verdict word.
            let (n, word) = match n.parse::<u64>() {
                Ok(n) => (n, word),
                Err(_) => match (word.parse::<u64>(), words.next()) {
                    (Ok(n), Some(w)) => (n, w),
                    _ => continue,
                },
            };
            match word {
                "passed" => passed += n,
                "failed" => failed += n,
                _ => continue,
            }
            seen = true;
        }
    }
    seen.then(|| {
        if failed > 0 {
            format!("{passed} passed, {failed} failed")
        } else {
            format!("{passed} passed")
        }
    })
}

/// `N hits in M files` for `path:line:text` output, and whether the results were cut short.
///
/// The tool ends its output with one notice line when it cut something: `[results capped at …]`
/// for its own result limit, or the harness's truncation marker for the output byte cap. Only that
/// trailing line is read. A matched line can contain either text (search this repository for
/// "results capped at"), so looking anywhere else would report a complete search as capped.
/// `truncated` is the tool result's own flag, for a cut that left no notice this recognises.
fn search_outcome(output: &str, truncated: bool) -> String {
    let notice = output
        .lines()
        .rev()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .unwrap_or("");
    let cut = if notice.starts_with("[results capped at ") {
        " (capped)"
    } else if truncated
        || notice.starts_with(crate::transcript::TRUNCATION_MARKER_PREFIX)
        || notice.starts_with("[output truncated at ")
    {
        " (truncated)"
    } else {
        ""
    };
    let mut hits = 0usize;
    let mut files = std::collections::BTreeSet::new();
    for line in output.lines() {
        let mut parts = line.splitn(3, ':');
        if let (Some(path), Some(n), Some(_)) = (parts.next(), parts.next(), parts.next()) {
            if n.parse::<u64>().is_ok() {
                hits += 1;
                files.insert(path);
            }
        }
    }
    if hits == 0 {
        return if cut.is_empty() {
            "no matches".to_string()
        } else {
            format!("no complete matches{cut}")
        };
    }
    format!(
        "{} in {}{cut}",
        count(hits, "hit", false),
        count(files.len(), "file", false)
    )
}

fn lines(text: &str) -> usize {
    text.lines().count()
}

/// `1 line`, `3 lines`, `40+ lines` when the output was truncated.
fn count(n: usize, noun: &str, truncated: bool) -> String {
    let plus = if truncated { "+" } else { "" };
    let noun = match (n, noun) {
        (1, _) => noun.to_string(),
        (_, "entry") => "entries".to_string(),
        _ => format!("{noun}s"),
    };
    format!("{n}{plus} {noun}")
}

/// At most `max` characters, with `…` marking a cut.
fn clip(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        return s.to_string();
    }
    let mut out: String = s.chars().take(max.saturating_sub(1)).collect();
    out.push('…');
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn ok(content: &str) -> ToolResult {
        ToolResult::ok(content.to_string())
    }

    fn exited(code: i32, content: &str) -> ToolResult {
        ToolResult {
            exit_code: Some(code),
            is_error: code != 0,
            ..ok(content)
        }
    }

    #[test]
    fn read_file_shows_the_path_and_a_line_count() {
        let args = json!({ "path": "src/repl.rs" });
        assert_eq!(target("read_file", &args).as_deref(), Some("src/repl.rs"));
        assert_eq!(
            outcome("read_file", &args, &ok("a\nb\nc\n")).as_deref(),
            Some("3 lines")
        );
        let cut = ToolResult {
            truncated: true,
            ..ok("a\nb\n")
        };
        assert_eq!(
            outcome("read_file", &args, &cut).as_deref(),
            Some("2+ lines")
        );
    }

    #[test]
    fn write_file_counts_what_was_written() {
        let args = json!({ "path": "out.txt", "content": "one\ntwo\n" });
        assert_eq!(target("write_file", &args).as_deref(), Some("out.txt"));
        assert_eq!(
            outcome("write_file", &args, &ok("wrote 8 bytes to out.txt")).as_deref(),
            Some("2 lines written")
        );
    }

    #[test]
    fn list_directory_counts_entries() {
        let args = json!({});
        assert_eq!(target("list_directory", &args).as_deref(), Some("."));
        assert_eq!(
            outcome("list_directory", &args, &ok("a/\nb\n")).as_deref(),
            Some("2 entries")
        );
    }

    #[test]
    fn search_shows_the_pattern_and_counts_hits_and_files() {
        let args = json!({ "pattern": "terminate!", "path": "src", "glob": "*.rs" });
        assert_eq!(
            target("search", &args).as_deref(),
            Some("\"terminate!\" in src (*.rs)")
        );
        let out = "src/a.rs:1:x\nsrc/a.rs:9:y\nsrc/b.rs:3:z\n";
        assert_eq!(
            outcome("search", &args, &ok(out)).as_deref(),
            Some("3 hits in 2 files")
        );
        assert_eq!(
            outcome("search", &args, &ok("")).as_deref(),
            Some("no matches")
        );
        let full: String = (0..crate::tools::search::MATCH_LIMIT)
            .map(|i| format!("f.rs:{i}:x\n"))
            .collect();
        assert!(!outcome("search", &args, &ok(&full))
            .unwrap()
            .ends_with("(capped)"));
        let capped = format!("{full}[results capped at 200 matches; narrow with `glob`]\n");
        assert!(outcome("search", &args, &ok(&capped))
            .unwrap()
            .ends_with("(capped)"));
    }

    /// Finding: the cap was detected by substring anywhere in the output, so a search whose
    /// *matches* contain the notice text was reported as capped, and a search cut by the output
    /// byte cap was not reported at all.
    #[test]
    fn search_reads_a_cut_from_the_trailing_notice_never_from_matched_text() {
        let args = json!({ "pattern": "results capped at" });
        // Matched source lines that quote both notices, in a complete result.
        let quoting =
            "src/tools/search.rs:244:    \"[results capped at {limit} {cap_noun}; narrow]\"\n\
                       src/repl/summary.rs:9:[results capped at 200 matches; narrow with `glob`]\n\
                       src/transcript.rs:17:[truncated: 9 bytes, showing 3]\n";
        assert_eq!(
            outcome("search", &args, &ok(quoting)).as_deref(),
            Some("3 hits in 3 files")
        );
        // The same matches, really capped: the notice is the last line.
        let capped = format!("{quoting}[results capped at 3 matches; narrow with `glob`]\n");
        assert_eq!(
            outcome("search", &args, &ok(&capped)).as_deref(),
            Some("3 hits in 3 files (capped)")
        );
        // Cut by the byte cap: the parser ends with the truncation marker instead.
        let cut = "src/a.rs:1:x\n[truncated: 70000 bytes, showing 65536] (showing 1 complete \
                   match(es); narrow with `glob` or a more specific `pattern`)\n";
        assert_eq!(
            outcome("search", &args, &ok(cut)).as_deref(),
            Some("1 hit in 1 file (truncated)")
        );
        let fallback = "src/a.rs:1:x\n[output truncated at 65536 bytes] (showing 1 complete \
                        match(es); narrow with `glob` or a more specific `pattern`)\n";
        assert_eq!(
            outcome("search", &args, &ok(fallback)).as_deref(),
            Some("1 hit in 1 file (truncated)")
        );
        // The result's own flag, with no notice this recognises.
        let flagged = ToolResult {
            truncated: true,
            ..ok("src/a.rs:1:x\n")
        };
        assert_eq!(
            outcome("search", &args, &flagged).as_deref(),
            Some("1 hit in 1 file (truncated)")
        );
        // Cut before the first complete match.
        let nothing = "[truncated: 70000 bytes, showing 65536] (showing 0 complete match(es))\n";
        assert_eq!(
            outcome("search", &args, &ok(nothing)).as_deref(),
            Some("no complete matches (truncated)")
        );
    }

    #[test]
    fn bash_shows_the_first_command_line_and_the_exit_code() {
        let args = json!({ "command": "cargo build\ncargo test" });
        assert_eq!(target("bash", &args).as_deref(), Some("cargo build …"));
        assert_eq!(
            outcome("bash", &args, &exited(0, "done")).as_deref(),
            Some("exit 0")
        );
    }

    #[test]
    fn bash_tallies_cargo_and_pytest_results() {
        let cargo = "running 3 tests\ntest result: ok. 3 passed; 0 failed; 0 ignored\n\
                     test result: FAILED. 5 passed; 2 failed; 1 ignored\n";
        assert_eq!(
            outcome("bash", &json!({}), &exited(101, cargo)).as_deref(),
            Some("exit 101 · 8 passed, 2 failed")
        );
        let pytest = "....F\n===== 1 failed, 4 passed in 0.12s =====\n";
        assert_eq!(
            outcome("bash", &json!({}), &exited(1, pytest)).as_deref(),
            Some("exit 1 · 4 passed, 1 failed")
        );
    }

    #[test]
    fn a_failed_command_previews_its_last_lines() {
        let out = "Compiling x\nwarning: unused\n[stderr]\nerror[E0425]: not found\n  --> a.rs:3\n";
        assert_eq!(
            preview("bash", &exited(101, out)),
            ["warning: unused", "error[E0425]: not found", "  --> a.rs:3"]
        );
        assert!(preview("bash", &exited(0, out)).is_empty());
    }

    #[test]
    fn another_tools_error_keeps_its_own_first_line() {
        let args = json!({ "path": "/etc/shadow" });
        let denied = ToolResult::error("cat: /etc/shadow: Permission denied\nhint".to_string());
        assert_eq!(outcome("read_file", &args, &denied), None);
        assert_eq!(preview("read_file", &denied), ["hint"]);
    }

    #[test]
    fn codemode_uses_its_first_comment_else_its_size() {
        let ts_line = json!({ "source": "// count the tests\nconst x = 1;\n" });
        assert_eq!(
            target("codemode", &ts_line).as_deref(),
            Some("count the tests")
        );
        let ts_block = json!({ "source": "/* Find callers. */\nreturn 1;\n" });
        assert_eq!(
            target("codemode", &ts_block).as_deref(),
            Some("Find callers.")
        );
        let commented = json!({ "source": "# count the tests\nx = 1\n" });
        assert_eq!(
            target("codemode", &commented).as_deref(),
            Some("count the tests")
        );
        let docstring = json!({ "source": "\"\"\"Find callers.\"\"\"\n" });
        assert_eq!(
            target("codemode", &docstring).as_deref(),
            Some("Find callers.")
        );
        let bare = json!({ "source": "a = 1\nb = 2\n" });
        assert_eq!(target("codemode", &bare).as_deref(), Some("2-line script"));
    }

    #[test]
    fn vbash_uses_first_comment_or_command_and_tallies_exit() {
        let commented = json!({ "command": "#!/usr/bin/env bash\n# inspect targets\nls src" });
        assert_eq!(
            target("vbash", &commented).as_deref(),
            Some("inspect targets")
        );
        let plain = json!({ "command": "cd /workspace && rg Verbosity src/tui\necho done" });
        assert_eq!(
            target("vbash", &plain).as_deref(),
            Some("rg Verbosity src/tui …")
        );
        assert_eq!(
            outcome("vbash", &plain, &exited(0, "ok")).as_deref(),
            Some("exit 0")
        );
        assert_eq!(
            preview(
                "vbash",
                &exited(1, "line1\n[stderr]\nfatal: boom\n[exit code: 1]")
            ),
            vec!["line1".to_string(), "fatal: boom".to_string()]
        );
    }

    #[test]
    fn malformed_args_and_unknown_tools_fall_back() {
        assert_eq!(target("read_file", &json!({ "path": 7 })), None);
        assert_eq!(target("edit_file", &json!({ "old_string": "a" })), None);
        assert_eq!(target("ensure_line", &json!({})), None);
        assert_eq!(target("glob", &json!({ "path": "src" })), None);
        assert_eq!(target("bash", &json!("not an object")), None);
        assert_eq!(target("http_get", &json!({ "url": "x" })), None);
        assert_eq!(outcome("http_get", &json!({}), &ok("x")), None);
    }

    #[test]
    fn a_failed_tool_preview_starts_after_its_result_line_despite_noise_and_receipts() {
        // A rule on line 0 no longer makes the preview skip the real error.
        assert_eq!(
            meaningful_lines(&ToolResult::error("---\nerror: permission denied")),
            vec!["error: permission denied"]
        );
        assert!(preview("glob", &ToolResult::error("---\nerror: permission denied")).is_empty());
        // The receipt banner is neither the result line nor a preview line.
        let mut r = ToolResult::error(
            "[Bee receipt: sha256:ab; records tool output, not verification]\nfirst\nsecond",
        );
        r.receipt_id = Some("sha256:ab".into());
        assert_eq!(meaningful_lines(&r), vec!["first", "second"]);
        assert_eq!(preview("glob", &r), vec!["second".to_string()]);
        // `run_child`'s blank line + `[stderr]` marker before a worker diagnostic.
        let worker = ToolResult::error("\n[stderr]\nglob: bad pattern\nhint: escape [");
        assert_eq!(preview("glob", &worker), vec!["hint: escape [".to_string()]);
    }

    #[test]
    fn failure_preview_skips_exit_trailer_and_rules() {
        let out = "---\nerror[E0425]: cannot find value `x`\n=====\n[exit code: 101]";
        assert_eq!(
            preview("bash", &exited(101, out)),
            vec!["error[E0425]: cannot find value `x`".to_string()]
        );
    }

    #[test]
    fn bash_target_drops_a_leading_cd() {
        let t = |c: &str| target("bash", &json!({ "command": c }));
        assert_eq!(
            t("cd /home/jg/git/bee-fb; sed -n 1,2p a.rs").as_deref(),
            Some("sed -n 1,2p a.rs")
        );
        assert_eq!(t("cd /tmp && cargo test").as_deref(), Some("cargo test"));
        assert_eq!(t("cd /tmp ; ls").as_deref(), Some("ls"));
        // Nothing after the cd, or a cd that is not a plain directory: shown as written.
        assert_eq!(t("cd /tmp").as_deref(), Some("cd /tmp"));
        assert_eq!(
            t("cd $(mktemp -d) && ls").as_deref(),
            Some("cd $(mktemp -d) && ls")
        );
        assert_eq!(t("cargo test").as_deref(), Some("cargo test"));
    }

    #[test]
    fn read_file_formats_offset_and_limit_ranges() {
        assert_eq!(
            target(
                "read_file",
                &json!({ "path": "src/repl.rs", "offset": 10, "limit": 20 })
            )
            .as_deref(),
            Some("src/repl.rs:10..29")
        );
        assert_eq!(
            target("read_file", &json!({ "path": "src/repl.rs", "limit": 15 })).as_deref(),
            Some("src/repl.rs:1..15")
        );
        assert_eq!(
            target("read_file", &json!({ "path": "src/repl.rs", "offset": 40 })).as_deref(),
            Some("src/repl.rs:40..")
        );
    }

    #[test]
    fn glob_shows_pattern_and_counts_matched_files() {
        assert_eq!(
            target("glob", &json!({ "pattern": "*.rs" })).as_deref(),
            Some("\"*.rs\"")
        );
        assert_eq!(
            target("glob", &json!({ "pattern": "*.rs", "path": "." })).as_deref(),
            Some("\"*.rs\"")
        );
        let in_src = json!({ "pattern": "**/*.rs", "path": "src" });
        assert_eq!(
            target("glob", &in_src).as_deref(),
            Some("\"**/*.rs\" in src")
        );
        assert_eq!(
            outcome("glob", &in_src, &ok("no files matched\n")).as_deref(),
            Some("no matches")
        );
        assert_eq!(
            outcome("glob", &in_src, &ok("src/lib.rs\n")).as_deref(),
            Some("1 file")
        );
        assert_eq!(
            outcome("glob", &in_src, &ok("src/a.rs\nsrc/b.rs\nsrc/tools/\n")).as_deref(),
            Some("3 files")
        );
        let capped = "src/a.rs\nsrc/b.rs\n[showing 2 of 9 matches; narrow pattern or path]\n";
        assert_eq!(
            outcome("glob", &in_src, &ok(capped)).as_deref(),
            Some("2+ files")
        );
    }

    #[test]
    fn edit_file_derives_plus_minus_from_diff_or_falls_back() {
        let args = json!({ "path": "src/fileops.rs" });
        assert_eq!(
            target("edit_file", &args).as_deref(),
            Some("src/fileops.rs")
        );
        let with_diff = ToolResult {
            diff: Some(
                "--- a/src/fileops.rs\n+++ b/src/fileops.rs\n@@ -1,3 +1,4 @@\n a\n-b\n+B1\n+B2\n c"
                    .to_string(),
            ),
            ..ok("edited src/fileops.rs: 1 replacement\n")
        };
        assert_eq!(
            outcome("edit_file", &args, &with_diff).as_deref(),
            Some("+2 \u{2212}1")
        );

        let capped_diff = ToolResult {
            diff: Some(
                "--- a/src/fileops.rs\n+++ b/src/fileops.rs\n@@ -1,30 +1,25 @@\n-old 1\n\
                 [... 46 more diff lines; +25 -30 total]"
                    .to_string(),
            ),
            ..ok("edited src/fileops.rs: 1 replacement\n")
        };
        assert_eq!(
            outcome("edit_file", &args, &capped_diff).as_deref(),
            Some("+25 \u{2212}30")
        );

        let unchanged =
            ok("unchanged src/fileops.rs: already applied (old_string is gone, new_string is in place)\n");
        assert_eq!(
            outcome("edit_file", &args, &unchanged).as_deref(),
            Some("unchanged")
        );

        let plain = ok("edited src/fileops.rs: 2 replacements\n");
        assert_eq!(
            outcome("edit_file", &args, &plain).as_deref(),
            Some("edited src/fileops.rs: 2 replacements")
        );
    }

    #[test]
    fn ensure_line_reports_first_line_and_worker_errors_preview_stderr() {
        let args = json!({ "path": "sshd_config" });
        assert_eq!(target("ensure_line", &args).as_deref(), Some("sshd_config"));
        assert_eq!(
            outcome(
                "ensure_line",
                &args,
                &ok("changed sshd_config: replaced line 4\n")
            )
            .as_deref(),
            Some("changed sshd_config: replaced line 4")
        );
        assert_eq!(
            outcome(
                "ensure_line",
                &args,
                &ok("unchanged sshd_config: line 4 already matches\n")
            )
            .as_deref(),
            Some("unchanged sshd_config: line 4 already matches")
        );

        let worker_err = exited(1, "\n[stderr]\nedit_file: old_string matches 2 times\n");
        assert_eq!(outcome("edit_file", &args, &worker_err), None);
        // The diagnostic is the card's result line (not `[stderr]`), so the preview has nothing
        // left to repeat.
        assert_eq!(
            meaningful_lines(&worker_err).first().copied(),
            Some("edit_file: old_string matches 2 times")
        );
        assert!(preview("edit_file", &worker_err).is_empty());

        // Unframed (harness-review 02): the message is the first line, so the card's fallback
        // outcome shows it and the preview does not repeat it.
        let bare_err = exited(1, "edit_file: old_string matches 2 times\n");
        assert_eq!(outcome("edit_file", &args, &bare_err), None);
        assert!(preview("edit_file", &bare_err).is_empty());
    }

    #[test]
    fn summaries_are_sanitized_and_clipped() {
        let args = json!({ "command": format!("echo \u{1b}[2Jpwned {}", "x".repeat(200)) });
        let t = target("bash", &args).unwrap();
        assert!(!t.contains('\u{1b}'), "{t:?}");
        assert!(t.chars().count() <= MAX_TARGET_CHARS && t.ends_with('…'));

        let evil_outcome = outcome(
            "ensure_line",
            &json!({ "path": "f" }),
            &ok(&format!("changed \u{1b}[31mf: {}", "y".repeat(200))),
        )
        .unwrap();
        assert!(!evil_outcome.contains('\u{1b}'), "{evil_outcome:?}");
        assert!(evil_outcome.chars().count() <= MAX_TARGET_CHARS && evil_outcome.ends_with('…'));
    }
}
