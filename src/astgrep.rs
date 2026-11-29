//! The `ast_grep` and `symbols` tools' worker: structural search, file outlines, and symbol
//! lookup that run inside the scope.
//!
//! The security seam is the one every file tool relies on and [`crate::search`] documents: a tool
//! never reads files in the harness — it does the work in a *sandboxed child* so the eBPF LSM
//! mediates each open. Like `search`, this worker's "binary" is bee itself: [`crate::tools::astgrep`]
//! execs `bee astgrep-worker …` through `run_child`, so every file parsed here passes through the
//! scope's `file_open` policy exactly as a `cat` child would.
//!
//! **Why this exists beside `search`.** `search` matches bytes; this matches the parse tree. The
//! fixture at `tests/fixtures/astgrep/decoy.rs` holds the text `v.unwrap()` three times — as a call,
//! in a comment, and in a string literal. A regex returns all three and the reader has to sort them
//! out. Matching structurally returns one (SC-007).
//!
//! **Read-only by construction.** `ast-grep-core` can also rewrite (`Root::replace`). Rewriting is a
//! mutation with its own policy consequences, so this worker exposes no path to it — the argument
//! surface below has no replacement field, and nothing here calls `replace`.

use std::io::{self, Write};
use std::path::{Path, PathBuf};

use ast_grep_core::{Doc, Node};
use clap::{Args, ValueEnum};

/// Default cap on symbols returned by `file_outline` / `find_symbol`.
pub const DEFAULT_SYMBOL_LIMIT: usize = 200;
/// Hard upper cap on symbols returned by a single `symbols` call.
pub const MAX_SYMBOL_LIMIT: usize = 500;
/// Maximum candidate source files walked/parsed in a single `find_symbol` call.
pub const MAX_FILES_WALKED: usize = 2_000;
/// Maximum total directory entries inspected during a `find_symbol` walk.
const MAX_WALK_ENTRIES: usize = 20_000;
/// Largest single source file parsed by `symbols` (2 MiB).
const MAX_SOURCE_FILE_BYTES: u64 = 2 * 1024 * 1024;
/// Default byte cap on `symbols` worker stdout, leaving headroom under `DEFAULT_OUTPUT_CAP` so the
/// worker truncates cleanly on a line boundary.
pub const DEFAULT_SYMBOL_MAX_BYTES: usize = 64 * 1024;
/// Maximum characters kept for a single symbol's one-line signature snippet.
const MAX_SIGNATURE_CHARS: usize = 120;

/// Operation performed by `bee astgrep-worker`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, ValueEnum)]
pub enum WorkerMode {
    /// Structural pattern search (`ast_grep`).
    #[default]
    Search,
    /// Functions/types/impls outline of a single file (`symbols` `file_outline`).
    Outline,
    /// Symbol definition lookup under a directory (`symbols` `find_symbol`).
    Find,
}

/// An `astgrep-worker` request, shared between the model-facing tools (which fill it from the tool
/// call and serialize it onto the worker's argv) and the worker subcommand (which parses it back).
#[derive(Args, Debug, Clone)]
pub struct AstGrepArgs {
    /// Worker operation: `search` (default), `outline`, or `find`.
    #[arg(long, value_enum, default_value_t = WorkerMode::Search)]
    pub mode: WorkerMode,
    /// The language whose grammar parses the target — `rust`, `python`, … Must be compiled into
    /// this build; see [`compiled_in`]. Required for `search`; optional for `outline`/`find`.
    #[arg(long)]
    pub lang: Option<String>,
    /// The directory (or file) to search or outline. Resolved and opened inside the scope, so the
    /// LSM, not this process, decides what is readable.
    #[arg(long, default_value = ".")]
    pub path: PathBuf,
    /// Stop after this many matches or symbols. Bounds both output size and walk time on a large
    /// tree — the same guard, and the same default, as `search`'s `MATCH_LIMIT`.
    #[arg(long, default_value_t = DEFAULT_SYMBOL_LIMIT)]
    pub limit: usize,
    /// Maximum source files parsed during `find` mode.
    #[arg(long, default_value_t = MAX_FILES_WALKED)]
    pub max_files: usize,
    /// Maximum output bytes emitted in `outline` or `find` mode before stopping on a line boundary.
    #[arg(long, default_value_t = DEFAULT_SYMBOL_MAX_BYTES)]
    pub max_bytes: usize,
    /// Symbol name to search for in `find` mode.
    #[arg(long, allow_hyphen_values = true)]
    pub name: Option<String>,
    /// The ast-grep pattern (for `search` mode), e.g. `$X.unwrap()`. `allow_hyphen_values` so a
    /// pattern that opens with an operator is not parsed as a flag.
    #[arg(allow_hyphen_values = true)]
    pub pattern: Option<String>,
}

impl AstGrepArgs {
    /// Build a structural search request (`ast_grep`).
    pub fn for_search(lang: String, path: PathBuf, limit: usize, pattern: String) -> Self {
        Self {
            mode: WorkerMode::Search,
            lang: Some(lang),
            path,
            limit,
            max_files: MAX_FILES_WALKED,
            max_bytes: DEFAULT_SYMBOL_MAX_BYTES,
            name: None,
            pattern: Some(pattern),
        }
    }

    /// Build a single-file symbol outline request (`symbols` `file_outline`).
    pub fn for_outline(
        path: PathBuf,
        lang: Option<String>,
        limit: usize,
        max_bytes: usize,
    ) -> Self {
        Self {
            mode: WorkerMode::Outline,
            lang,
            path,
            limit,
            max_files: 1,
            max_bytes,
            name: None,
            pattern: None,
        }
    }

    /// Build a symbol lookup request (`symbols` `find_symbol`).
    pub fn for_find(
        name: String,
        path: PathBuf,
        lang: Option<String>,
        limit: usize,
        max_files: usize,
        max_bytes: usize,
    ) -> Self {
        Self {
            mode: WorkerMode::Find,
            lang,
            path,
            limit,
            max_files,
            max_bytes,
            name: Some(name),
            pattern: None,
        }
    }
}

/// Turn an [`AstGrepArgs`] into the argv tail that reconstructs it under `bee astgrep-worker`. The
/// caller prepends the program (the bee executable).
pub fn worker_argv(args: &AstGrepArgs) -> Vec<String> {
    let mut argv = vec!["astgrep-worker".to_string()];
    match args.mode {
        WorkerMode::Search => {
            if let Some(lang) = &args.lang {
                argv.push("--lang".to_string());
                argv.push(lang.clone());
            }
            argv.push("--path".to_string());
            argv.push(args.path.to_string_lossy().into_owned());
            argv.push("--limit".to_string());
            argv.push(args.limit.to_string());
            if let Some(pattern) = &args.pattern {
                // `--` so a pattern beginning with `-` is never read as a flag.
                argv.push("--".to_string());
                argv.push(pattern.clone());
            }
        }
        WorkerMode::Outline => {
            argv.push("--mode".to_string());
            argv.push("outline".to_string());
            if let Some(lang) = &args.lang {
                argv.push("--lang".to_string());
                argv.push(lang.clone());
            }
            argv.push("--path".to_string());
            argv.push(args.path.to_string_lossy().into_owned());
            argv.push("--limit".to_string());
            argv.push(args.limit.to_string());
            argv.push("--max-bytes".to_string());
            argv.push(args.max_bytes.to_string());
        }
        WorkerMode::Find => {
            argv.push("--mode".to_string());
            argv.push("find".to_string());
            if let Some(lang) = &args.lang {
                argv.push("--lang".to_string());
                argv.push(lang.clone());
            }
            argv.push("--path".to_string());
            argv.push(args.path.to_string_lossy().into_owned());
            argv.push("--limit".to_string());
            argv.push(args.limit.to_string());
            argv.push("--max-files".to_string());
            argv.push(args.max_files.to_string());
            argv.push("--max-bytes".to_string());
            argv.push(args.max_bytes.to_string());
            if let Some(name) = &args.name {
                argv.push(format!("--name={name}"));
            }
        }
    }
    argv
}

/// One language bee can parse in this build: the name the model uses, the file extensions it claims,
/// and the Cargo feature that brings its grammar in.
struct LangEntry {
    name: &'static str,
    exts: &'static [&'static str],
}

/// All languages bee knows how to map from file extensions, regardless of which grammar features
/// are compiled into this binary. Used so an uncompiled extension reports `LanguageUnsupported`
/// instead of a generic unknown-extension message.
const ALL_KNOWN_LANGS: &[LangEntry] = &[
    LangEntry {
        name: "rust",
        exts: &["rs"],
    },
    LangEntry {
        name: "python",
        exts: &["py", "pyi"],
    },
    LangEntry {
        name: "javascript",
        exts: &["js", "mjs", "cjs", "jsx"],
    },
    LangEntry {
        name: "typescript",
        exts: &["ts"],
    },
    LangEntry {
        name: "go",
        exts: &["go"],
    },
    LangEntry {
        name: "c",
        exts: &["c", "h"],
    },
    LangEntry {
        name: "cpp",
        exts: &["cc", "cpp", "cxx", "hpp", "hh"],
    },
    LangEntry {
        name: "java",
        exts: &["java"],
    },
    LangEntry {
        name: "ruby",
        exts: &["rb"],
    },
];

/// The languages compiled into **this** binary.
///
/// This table is load-bearing rather than cosmetic. `ast_grep_language::SupportLang` keeps every
/// variant regardless of which grammar features are enabled, and its parser lookup is
/// `unimplemented!()` when the feature is off — so constructing one for an uncompiled language
/// **panics**. bee therefore answers "is this language available?" from its own registry and refuses
/// before ever touching `SupportLang` (research R12). A panic here would be a refusal that crashed
/// the worker instead of reporting, which Constitution I and FR-016 both forbid.
const LANGS: &[LangEntry] = &[
    #[cfg(feature = "astgrep-rust")]
    LangEntry {
        name: "rust",
        exts: &["rs"],
    },
    #[cfg(feature = "astgrep-python")]
    LangEntry {
        name: "python",
        exts: &["py", "pyi"],
    },
    #[cfg(feature = "astgrep-javascript")]
    LangEntry {
        name: "javascript",
        exts: &["js", "mjs", "cjs", "jsx"],
    },
    #[cfg(feature = "astgrep-typescript")]
    LangEntry {
        name: "typescript",
        exts: &["ts"],
    },
    #[cfg(feature = "astgrep-go")]
    LangEntry {
        name: "go",
        exts: &["go"],
    },
    #[cfg(feature = "astgrep-c")]
    LangEntry {
        name: "c",
        exts: &["c", "h"],
    },
    #[cfg(feature = "astgrep-cpp")]
    LangEntry {
        name: "cpp",
        exts: &["cc", "cpp", "cxx", "hpp", "hh"],
    },
    #[cfg(feature = "astgrep-java")]
    LangEntry {
        name: "java",
        exts: &["java"],
    },
    #[cfg(feature = "astgrep-ruby")]
    LangEntry {
        name: "ruby",
        exts: &["rb"],
    },
];

/// The language names available in this build, for the `LanguageUnsupported` refusal. Naming what
/// *is* here turns a dead end into a retry the caller can actually make.
pub fn compiled_in() -> Vec<String> {
    LANGS.iter().map(|l| l.name.to_string()).collect()
}

/// Whether `name` is parseable in this build. Callers MUST consult this before parsing.
pub fn is_compiled_in(name: &str) -> bool {
    LANGS.iter().any(|l| l.name == name)
}

/// Infer a language name from a path's file extension using the full known-language table (whether
/// or not its grammar is compiled into this build).
pub fn known_lang_for_path(path: &Path) -> Option<&'static str> {
    let ext = path.extension()?.to_str()?;
    ALL_KNOWN_LANGS
        .iter()
        .find(|l| l.exts.iter().any(|e| e.eq_ignore_ascii_case(ext)))
        .map(|l| l.name)
}

fn entry(name: &str) -> Option<&'static LangEntry> {
    LANGS.iter().find(|l| l.name == name)
}

fn compiled_entry_for_path(path: &Path) -> Option<&'static LangEntry> {
    let ext = path.extension()?.to_str()?;
    LANGS
        .iter()
        .find(|l| l.exts.iter().any(|e| e.eq_ignore_ascii_case(ext)))
}

fn support_lang(entry: &LangEntry) -> Result<ast_grep_language::SupportLang, AstGrepError> {
    entry
        .name
        .parse()
        .map_err(|_| AstGrepError::LanguageUnsupported {
            lang: entry.name.to_string(),
            compiled_in: compiled_in(),
        })
}

/// One structural match: where it is and what it covers.
#[derive(Debug, Clone, PartialEq)]
pub struct Match {
    pub path: String,
    /// 1-indexed, matching every other tool bee has (ast-grep counts from 0).
    pub line: usize,
    pub end_line: usize,
    /// The matched source text, first line only — enough to recognise, bounded for output.
    pub text: String,
}

impl std::fmt::Display for Match {
    /// `path:line:text`, the same shape `search` prints, so the two tools read alike.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}:{}:{}", self.path, self.line, self.text)
    }
}

/// One extracted source symbol definition (function, type, trait, impl, method, module, …).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Symbol {
    pub path: String,
    pub kind: &'static str,
    pub name: String,
    pub container: Option<String>,
    /// Nesting level within the file (`0` = top-level, `1` = inside an `impl`/`trait`/`class`/`mod`).
    pub depth: usize,
    /// 1-indexed inclusive start line.
    pub start_line: usize,
    /// 1-indexed inclusive end line.
    pub end_line: usize,
    /// Trimmed, single-line declaration header, bounded to [`MAX_SIGNATURE_CHARS`].
    pub signature: String,
    /// Additional lookup keys (e.g. target type name for `impl Trait for Type`).
    pub match_keys: Vec<String>,
}

impl Symbol {
    /// Qualified display name (`Container::name` when nested, else `name`).
    pub fn qualified_name(&self) -> String {
        match &self.container {
            Some(c) if !c.is_empty() => format!("{c}::{}", self.name),
            _ => self.name.clone(),
        }
    }

    /// Format as one indented line for `file_outline`.
    pub fn format_outline_line(&self) -> String {
        let indent = "  ".repeat(self.depth);
        if self.signature.is_empty() {
            format!(
                "{indent}L{}-{} {} {}",
                self.start_line, self.end_line, self.kind, self.name
            )
        } else {
            format!(
                "{indent}L{}-{} {} {}: {}",
                self.start_line, self.end_line, self.kind, self.name, self.signature
            )
        }
    }

    /// Format as one `path:start-end: ...` line for `find_symbol`.
    pub fn format_find_line(&self) -> String {
        let qname = self.qualified_name();
        if self.signature.is_empty() {
            format!(
                "{}:{}-{}: {} {}",
                self.path, self.start_line, self.end_line, self.kind, qname
            )
        } else {
            format!(
                "{}:{}-{}: {} {} — {}",
                self.path, self.start_line, self.end_line, self.kind, qname, self.signature
            )
        }
    }

    /// Whether this symbol matches a `find_symbol` query (`name`, `Container::name`,
    /// `Container.name`, or one of `match_keys`).
    pub fn matches_query(&self, query: &str) -> bool {
        if self.name == query || self.match_keys.iter().any(|k| k == query) {
            return true;
        }
        if let Some(container) = &self.container {
            if let Some((qc, qn)) = query.split_once("::").or_else(|| query.split_once('.')) {
                return container == qc && self.name == qn;
            }
        }
        false
    }
}

/// Why a `symbols` query stopped early, if any bound was hit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SymbolTruncation {
    Limit(usize),
    MaxFiles(usize),
    MaxEntries(usize),
    MaxBytes(usize),
}

impl std::fmt::Display for SymbolTruncation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Limit(n) => write!(f, "[truncated: reached symbol limit of {n}]"),
            Self::MaxFiles(n) => {
                write!(f, "[truncated: reached file walk limit of {n} files]")
            }
            Self::MaxEntries(n) => {
                write!(
                    f,
                    "[truncated: reached directory entry limit of {n} entries]"
                )
            }
            Self::MaxBytes(n) => write!(f, "[truncated: reached output byte limit of {n} bytes]"),
        }
    }
}

/// Bounded outcome of `file_outline` or `find_symbol`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SymbolOutcome {
    pub symbols: Vec<Symbol>,
    pub files_walked: usize,
    pub truncated: Option<SymbolTruncation>,
}

/// Why a search or symbol query could not be performed. Distinct from "performed, found nothing" —
/// the worker maps these to a non-zero exit with a diagnostic on stderr, and the tool wrapper maps
/// them to `Unavailable`/`Failed` (contract `tool-outcome.md`).
#[derive(Debug)]
pub enum AstGrepError {
    /// The grammar for this language is not in this build.
    LanguageUnsupported {
        lang: String,
        compiled_in: Vec<String>,
    },
    /// The pattern does not parse against that grammar.
    BadPattern(String),
    /// Invalid worker request (missing argument, unsupported extension, oversized file, …).
    BadRequest(String),
    /// The file or tree could not be opened/walked.
    Io(io::Error),
}

impl std::fmt::Display for AstGrepError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AstGrepError::LanguageUnsupported { lang, compiled_in } => {
                if compiled_in.is_empty() {
                    write!(
                        f,
                        "language `{lang}` is unsupported; no grammars are compiled into this build"
                    )
                } else {
                    write!(
                        f,
                        "language `{lang}` is unsupported; compiled in: {}",
                        compiled_in.join(", ")
                    )
                }
            }
            AstGrepError::BadPattern(detail) => write!(f, "invalid pattern: {detail}"),
            AstGrepError::BadRequest(detail) => write!(f, "invalid request: {detail}"),
            AstGrepError::Io(e) => write!(f, "{e}"),
        }
    }
}

/// Run the structural search. Returns the bounded match list, or an error that is explicitly *not*
/// an empty result.
pub fn search(args: &AstGrepArgs) -> Result<Vec<Match>, AstGrepError> {
    let lang_name = args
        .lang
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| AstGrepError::BadRequest("search mode requires `--lang`".into()))?;
    let pattern = args
        .pattern
        .as_deref()
        .ok_or_else(|| AstGrepError::BadRequest("search mode requires a pattern".into()))?;

    let Some(entry) = entry(lang_name) else {
        // Refuse from our own table — see the note on LANGS. Reaching SupportLang here would panic.
        return Err(AstGrepError::LanguageUnsupported {
            lang: lang_name.to_string(),
            compiled_in: compiled_in(),
        });
    };

    // Safe now: the feature that gates this name also gates the grammar the parser looks up.
    let lang = support_lang(entry)?;

    let mut out = Vec::new();
    let mut pattern_checked = false;

    for file in walk(&args.path, entry.exts)? {
        if out.len() >= args.limit {
            break;
        }
        // A file that cannot be read inside the scope is skipped, not fatal: the LSM denying one
        // path is a normal, audited outcome of scanning a tree, not a failure of the search.
        let Ok(src) = std::fs::read_to_string(&file) else {
            continue;
        };

        let matches = match_file(&lang, &src, pattern)?;
        pattern_checked = true;

        for m in matches {
            if out.len() >= args.limit {
                break;
            }
            out.push(Match {
                path: display_path(&file),
                ..m
            });
        }
    }

    // If the walk found nothing to parse, the pattern was never validated. Validate it now so a
    // typo'd pattern over an empty tree still reports as a bad pattern rather than a clean scan.
    if !pattern_checked {
        match_file(&lang, "", pattern)?;
    }

    Ok(out)
}

/// Outline the symbol definitions (functions, types, traits, impls, methods, modules, …) in one
/// source file with 1-based line ranges.
pub fn file_outline(args: &AstGrepArgs) -> Result<SymbolOutcome, AstGrepError> {
    let entry = resolve_file_lang(&args.path, args.lang.as_deref())?;
    let lang = support_lang(entry)?;

    let meta = std::fs::metadata(&args.path).map_err(AstGrepError::Io)?;
    if !meta.is_file() {
        return Err(AstGrepError::BadRequest(format!(
            "`{}` is not a regular file",
            args.path.display()
        )));
    }
    if meta.len() > MAX_SOURCE_FILE_BYTES {
        return Err(AstGrepError::BadRequest(format!(
            "`{}` exceeds the {} byte outline limit",
            args.path.display(),
            MAX_SOURCE_FILE_BYTES
        )));
    }
    let src = std::fs::read_to_string(&args.path).map_err(AstGrepError::Io)?;
    let path_str = display_path(&args.path);
    let all = parse_file_symbols(&lang, entry.name, &path_str, &src);

    let limit = args.limit.clamp(1, MAX_SYMBOL_LIMIT);
    let max_bytes = args.max_bytes.max(1);
    let mut symbols = Vec::new();
    let mut used_bytes = 0usize;
    let mut truncated = None;

    for sym in all {
        if symbols.len() >= limit {
            truncated = Some(SymbolTruncation::Limit(limit));
            break;
        }
        let line_len = sym.format_outline_line().len() + 1;
        if used_bytes + line_len > max_bytes {
            truncated = Some(SymbolTruncation::MaxBytes(max_bytes));
            break;
        }
        used_bytes += line_len;
        symbols.push(sym);
    }

    Ok(SymbolOutcome {
        symbols,
        files_walked: 1,
        truncated,
    })
}

/// Find symbol definitions matching `args.name` under `args.path`, respecting ignore files like
/// `glob` and bounding walked files, returned symbols, and output bytes.
pub fn find_symbol(args: &AstGrepArgs) -> Result<SymbolOutcome, AstGrepError> {
    let query = args
        .name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            AstGrepError::BadRequest("find_symbol requires a non-empty `name`".into())
        })?;

    let forced_entry = match args.lang.as_deref().filter(|s| !s.is_empty()) {
        Some(lang_name) => {
            let Some(e) = entry(lang_name) else {
                return Err(AstGrepError::LanguageUnsupported {
                    lang: lang_name.to_string(),
                    compiled_in: compiled_in(),
                });
            };
            Some((e, support_lang(e)?))
        }
        None => {
            if LANGS.is_empty() {
                return Err(AstGrepError::LanguageUnsupported {
                    lang: "(auto)".into(),
                    compiled_in: Vec::new(),
                });
            }
            None
        }
    };

    let meta = std::fs::metadata(&args.path).map_err(AstGrepError::Io)?;
    let limit = args.limit.clamp(1, MAX_SYMBOL_LIMIT);
    let max_files = args.max_files.clamp(1, MAX_FILES_WALKED);
    let max_bytes = args.max_bytes.max(1);

    let mut symbols = Vec::new();
    let mut used_bytes = 0usize;
    let mut files_walked = 0usize;
    let mut truncated = None;

    if meta.is_file() {
        let lang_entry = match forced_entry {
            Some((e, l)) => Some((e, l)),
            None => match compiled_entry_for_path(&args.path) {
                Some(e) => Some((e, support_lang(e)?)),
                None => None,
            },
        };
        if let Some((e, l)) = lang_entry {
            if meta.len() <= MAX_SOURCE_FILE_BYTES {
                let src = std::fs::read_to_string(&args.path).map_err(AstGrepError::Io)?;
                files_walked = 1;
                let path_str = display_path(&args.path);
                for sym in parse_file_symbols(&l, e.name, &path_str, &src) {
                    if !sym.matches_query(query) {
                        continue;
                    }
                    if symbols.len() >= limit {
                        truncated = Some(SymbolTruncation::Limit(limit));
                        break;
                    }
                    let line_len = sym.format_find_line().len() + 1;
                    if used_bytes + line_len > max_bytes {
                        truncated = Some(SymbolTruncation::MaxBytes(max_bytes));
                        break;
                    }
                    used_bytes += line_len;
                    symbols.push(sym);
                }
            }
        }
        return Ok(SymbolOutcome {
            symbols,
            files_walked,
            truncated,
        });
    }

    // Fail explicitly when the search root itself cannot be read (e.g. LSM EACCES), matching `glob`.
    std::fs::read_dir(&args.path).map_err(AstGrepError::Io)?;

    let mut builder = ignore::WalkBuilder::new(&args.path);
    builder
        .hidden(true)
        .require_git(false)
        .sort_by_file_name(|a, b| a.cmp(b))
        .filter_entry(|e| e.depth() == 0 || e.file_name() != ".git");

    let mut entries_seen = 0usize;
    'walk: for result in builder.build() {
        let Ok(dent) = result else {
            continue;
        };
        if dent.depth() == 0 {
            continue;
        }
        entries_seen += 1;
        if entries_seen > MAX_WALK_ENTRIES {
            truncated = Some(SymbolTruncation::MaxEntries(MAX_WALK_ENTRIES));
            break;
        }
        if !dent.file_type().is_some_and(|ft| ft.is_file()) {
            continue;
        }
        let file = dent.path();
        let (lang_entry, lang) = match forced_entry {
            Some((e, l)) => {
                let matches_ext = file
                    .extension()
                    .and_then(|x| x.to_str())
                    .is_some_and(|x| e.exts.iter().any(|allowed| allowed.eq_ignore_ascii_case(x)));
                if !matches_ext {
                    continue;
                }
                (e, l)
            }
            None => {
                let Some(e) = compiled_entry_for_path(file) else {
                    continue;
                };
                let Ok(l) = support_lang(e) else {
                    continue;
                };
                (e, l)
            }
        };

        if files_walked >= max_files {
            truncated = Some(SymbolTruncation::MaxFiles(max_files));
            break;
        }

        // Skip unreadable or oversized files inside the tree (LSM denial of one file is normal).
        let Ok(file_meta) = std::fs::metadata(file) else {
            continue;
        };
        if file_meta.len() > MAX_SOURCE_FILE_BYTES {
            continue;
        }
        let Ok(src) = std::fs::read_to_string(file) else {
            continue;
        };

        files_walked += 1;
        let path_str = display_path(file);
        for sym in parse_file_symbols(&lang, lang_entry.name, &path_str, &src) {
            if !sym.matches_query(query) {
                continue;
            }
            if symbols.len() >= limit {
                truncated = Some(SymbolTruncation::Limit(limit));
                break 'walk;
            }
            let line_len = sym.format_find_line().len() + 1;
            if used_bytes + line_len > max_bytes {
                truncated = Some(SymbolTruncation::MaxBytes(max_bytes));
                break 'walk;
            }
            used_bytes += line_len;
            symbols.push(sym);
        }
    }

    Ok(SymbolOutcome {
        symbols,
        files_walked,
        truncated,
    })
}

fn resolve_file_lang(
    path: &Path,
    explicit_lang: Option<&str>,
) -> Result<&'static LangEntry, AstGrepError> {
    if let Some(lang) = explicit_lang.filter(|s| !s.is_empty()) {
        return entry(lang).ok_or_else(|| AstGrepError::LanguageUnsupported {
            lang: lang.to_string(),
            compiled_in: compiled_in(),
        });
    }
    if let Some(e) = compiled_entry_for_path(path) {
        return Ok(e);
    }
    if let Some(known) = known_lang_for_path(path) {
        return Err(AstGrepError::LanguageUnsupported {
            lang: known.to_string(),
            compiled_in: compiled_in(),
        });
    }
    Err(AstGrepError::BadRequest(format!(
        "cannot infer a supported language from `{}`; pass `lang` explicitly (compiled in: {})",
        path.display(),
        if LANGS.is_empty() {
            "(none)".to_string()
        } else {
            compiled_in().join(", ")
        }
    )))
}

fn parse_file_symbols(
    lang: &ast_grep_language::SupportLang,
    lang_name: &str,
    path: &str,
    src: &str,
) -> Vec<Symbol> {
    use ast_grep_language::LanguageExt;

    let root = lang.ast_grep(src);
    let mut out = Vec::new();
    collect_symbols(lang_name, path, root.root(), None, 0, &mut out);
    out
}

fn collect_symbols<D: Doc>(
    lang_name: &str,
    path: &str,
    node: Node<'_, D>,
    container: Option<&str>,
    depth: usize,
    out: &mut Vec<Symbol>,
) {
    for child in node.named_children() {
        visit_symbol_node(lang_name, path, child, container, depth, out);
    }
}

fn visit_symbol_node<D: Doc>(
    lang_name: &str,
    path: &str,
    node: Node<'_, D>,
    container: Option<&str>,
    depth: usize,
    out: &mut Vec<Symbol>,
) {
    match lang_name {
        "rust" => visit_rust_node(path, node, container, depth, out),
        "python" => visit_python_node(path, node, container, depth, out),
        "javascript" | "typescript" => {
            visit_js_ts_node(lang_name, path, node, container, depth, out)
        }
        "go" => visit_go_node(path, node, container, depth, out),
        "c" | "cpp" => visit_c_cpp_node(lang_name, path, node, container, depth, out),
        "java" => visit_java_node(path, node, container, depth, out),
        "ruby" => visit_ruby_node(path, node, container, depth, out),
        _ => {}
    }
}

fn make_symbol<D: Doc>(
    path: &str,
    kind: &'static str,
    name: String,
    container: Option<&str>,
    depth: usize,
    node: &Node<'_, D>,
    match_keys: Vec<String>,
) -> Symbol {
    Symbol {
        path: path.to_string(),
        kind,
        name,
        container: container.map(str::to_string),
        depth,
        start_line: node.start_pos().line() + 1,
        end_line: node.end_pos().line() + 1,
        signature: first_line_signature(&node.text()),
        match_keys,
    }
}

fn first_line_signature(text: &str) -> String {
    let raw = text
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .unwrap_or("");
    let cleaned = raw.trim_end_matches('{').trim_end();
    if cleaned.chars().count() <= MAX_SIGNATURE_CHARS {
        return cleaned.to_string();
    }
    let mut s: String = cleaned.chars().take(MAX_SIGNATURE_CHARS - 1).collect();
    s.push('…');
    s
}

fn field_text<D: Doc>(node: &Node<'_, D>, field: &str) -> Option<String> {
    let f = node.field(field)?;
    let text = f.text().trim().to_string();
    (!text.is_empty()).then_some(text)
}

fn rust_type_base_name<D: Doc>(node: &Node<'_, D>) -> String {
    match node.kind().as_ref() {
        "type_identifier" | "identifier" => node.text().trim().to_string(),
        "generic_type" => node
            .field("type")
            .map(|n| rust_type_base_name(&n))
            .unwrap_or_else(|| node.text().trim().to_string()),
        "scoped_type_identifier" => node
            .field("name")
            .map(|n| rust_type_base_name(&n))
            .unwrap_or_else(|| node.text().trim().to_string()),
        "reference_type" | "pointer_type" => node
            .field("type")
            .map(|n| rust_type_base_name(&n))
            .unwrap_or_else(|| node.text().trim().to_string()),
        _ => first_line_signature(&node.text()),
    }
}

fn visit_rust_node<D: Doc>(
    path: &str,
    node: Node<'_, D>,
    container: Option<&str>,
    depth: usize,
    out: &mut Vec<Symbol>,
) {
    match node.kind().as_ref() {
        "function_item" | "function_signature_item" => {
            if let Some(name) = field_text(&node, "name") {
                out.push(make_symbol(
                    path,
                    "fn",
                    name,
                    container,
                    depth,
                    &node,
                    Vec::new(),
                ));
            }
        }
        "struct_item" => {
            if let Some(name) = field_text(&node, "name") {
                out.push(make_symbol(
                    path,
                    "struct",
                    name,
                    container,
                    depth,
                    &node,
                    Vec::new(),
                ));
            }
        }
        "enum_item" => {
            if let Some(name) = field_text(&node, "name") {
                out.push(make_symbol(
                    path,
                    "enum",
                    name,
                    container,
                    depth,
                    &node,
                    Vec::new(),
                ));
            }
        }
        "union_item" => {
            if let Some(name) = field_text(&node, "name") {
                out.push(make_symbol(
                    path,
                    "union",
                    name,
                    container,
                    depth,
                    &node,
                    Vec::new(),
                ));
            }
        }
        "type_item" => {
            if let Some(name) = field_text(&node, "name") {
                out.push(make_symbol(
                    path,
                    "type",
                    name,
                    container,
                    depth,
                    &node,
                    Vec::new(),
                ));
            }
        }
        "const_item" => {
            if let Some(name) = field_text(&node, "name") {
                out.push(make_symbol(
                    path,
                    "const",
                    name,
                    container,
                    depth,
                    &node,
                    Vec::new(),
                ));
            }
        }
        "static_item" => {
            if let Some(name) = field_text(&node, "name") {
                out.push(make_symbol(
                    path,
                    "static",
                    name,
                    container,
                    depth,
                    &node,
                    Vec::new(),
                ));
            }
        }
        "macro_definition" => {
            if let Some(name) = field_text(&node, "name") {
                out.push(make_symbol(
                    path,
                    "macro",
                    name,
                    container,
                    depth,
                    &node,
                    Vec::new(),
                ));
            }
        }
        "trait_item" => {
            if let Some(name) = field_text(&node, "name") {
                out.push(make_symbol(
                    path,
                    "trait",
                    name.clone(),
                    container,
                    depth,
                    &node,
                    Vec::new(),
                ));
                if let Some(body) = node.field("body") {
                    collect_symbols("rust", path, body, Some(&name), depth + 1, out);
                }
            }
        }
        "impl_item" => {
            let ty_node = node.field("type");
            let ty_base = ty_node
                .as_ref()
                .map(rust_type_base_name)
                .unwrap_or_default();
            let ty_display = ty_node
                .as_ref()
                .map(|n| first_line_signature(&n.text()))
                .unwrap_or_default();
            if !ty_display.is_empty() {
                let (display_name, mut keys) = match node.field("trait") {
                    Some(tr) => {
                        let tr_display = first_line_signature(&tr.text());
                        let tr_base = rust_type_base_name(&tr);
                        (
                            format!("{tr_display} for {ty_display}"),
                            vec![ty_base.clone(), tr_base],
                        )
                    }
                    None => (ty_display.clone(), vec![ty_base.clone()]),
                };
                keys.retain(|k| !k.is_empty() && k != &display_name);
                out.push(make_symbol(
                    path,
                    "impl",
                    display_name,
                    container,
                    depth,
                    &node,
                    keys,
                ));
                let child_container = if ty_base.is_empty() {
                    ty_display
                } else {
                    ty_base
                };
                if let Some(body) = node.field("body") {
                    collect_symbols("rust", path, body, Some(&child_container), depth + 1, out);
                }
            }
        }
        "mod_item" => {
            if let Some(name) = field_text(&node, "name") {
                out.push(make_symbol(
                    path,
                    "mod",
                    name.clone(),
                    container,
                    depth,
                    &node,
                    Vec::new(),
                ));
                if let Some(body) = node.field("body") {
                    collect_symbols("rust", path, body, Some(&name), depth + 1, out);
                }
            }
        }
        "foreign_mod_item" => {
            if let Some(body) = node.field("body") {
                collect_symbols("rust", path, body, container, depth, out);
            }
        }
        _ => {}
    }
}

fn visit_python_node<D: Doc>(
    path: &str,
    node: Node<'_, D>,
    container: Option<&str>,
    depth: usize,
    out: &mut Vec<Symbol>,
) {
    match node.kind().as_ref() {
        "decorated_definition" => {
            if let Some(def) = node.field("definition") {
                visit_python_node(path, def, container, depth, out);
            }
        }
        "function_definition" => {
            if let Some(name) = field_text(&node, "name") {
                let kind = if container.is_some() { "method" } else { "fn" };
                out.push(make_symbol(
                    path,
                    kind,
                    name,
                    container,
                    depth,
                    &node,
                    Vec::new(),
                ));
            }
        }
        "class_definition" => {
            if let Some(name) = field_text(&node, "name") {
                out.push(make_symbol(
                    path,
                    "class",
                    name.clone(),
                    container,
                    depth,
                    &node,
                    Vec::new(),
                ));
                if let Some(body) = node.field("body") {
                    collect_symbols("python", path, body, Some(&name), depth + 1, out);
                }
            }
        }
        _ => {}
    }
}

fn visit_js_ts_node<D: Doc>(
    lang_name: &str,
    path: &str,
    node: Node<'_, D>,
    container: Option<&str>,
    depth: usize,
    out: &mut Vec<Symbol>,
) {
    match node.kind().as_ref() {
        "export_statement" => {
            collect_symbols(lang_name, path, node, container, depth, out);
        }
        "function_declaration" | "generator_function_declaration" => {
            if let Some(name) = field_text(&node, "name") {
                out.push(make_symbol(
                    path,
                    "fn",
                    name,
                    container,
                    depth,
                    &node,
                    Vec::new(),
                ));
            }
        }
        "class_declaration" | "abstract_class_declaration" => {
            if let Some(name) = field_text(&node, "name") {
                out.push(make_symbol(
                    path,
                    "class",
                    name.clone(),
                    container,
                    depth,
                    &node,
                    Vec::new(),
                ));
                if let Some(body) = node.field("body") {
                    collect_symbols(lang_name, path, body, Some(&name), depth + 1, out);
                }
            }
        }
        "method_definition" | "method_signature" => {
            if let Some(name) = field_text(&node, "name") {
                out.push(make_symbol(
                    path,
                    "method",
                    name,
                    container,
                    depth,
                    &node,
                    Vec::new(),
                ));
            }
        }
        "interface_declaration" => {
            if let Some(name) = field_text(&node, "name") {
                out.push(make_symbol(
                    path,
                    "interface",
                    name.clone(),
                    container,
                    depth,
                    &node,
                    Vec::new(),
                ));
                if let Some(body) = node.field("body") {
                    collect_symbols(lang_name, path, body, Some(&name), depth + 1, out);
                }
            }
        }
        "type_alias_declaration" => {
            if let Some(name) = field_text(&node, "name") {
                out.push(make_symbol(
                    path,
                    "type",
                    name,
                    container,
                    depth,
                    &node,
                    Vec::new(),
                ));
            }
        }
        "enum_declaration" => {
            if let Some(name) = field_text(&node, "name") {
                out.push(make_symbol(
                    path,
                    "enum",
                    name,
                    container,
                    depth,
                    &node,
                    Vec::new(),
                ));
            }
        }
        "lexical_declaration" | "variable_declaration" if depth == 0 => {
            for child in node.named_children() {
                if child.kind() == "variable_declarator" {
                    let is_fn = child.field("value").is_some_and(|v| {
                        matches!(
                            v.kind().as_ref(),
                            "arrow_function" | "function_expression" | "function"
                        )
                    });
                    if is_fn {
                        if let Some(name) = field_text(&child, "name") {
                            out.push(make_symbol(
                                path,
                                "fn",
                                name,
                                container,
                                depth,
                                &node,
                                Vec::new(),
                            ));
                        }
                    }
                }
            }
        }
        _ => {}
    }
}

fn visit_go_node<D: Doc>(
    path: &str,
    node: Node<'_, D>,
    container: Option<&str>,
    depth: usize,
    out: &mut Vec<Symbol>,
) {
    match node.kind().as_ref() {
        "function_declaration" => {
            if let Some(name) = field_text(&node, "name") {
                out.push(make_symbol(
                    path,
                    "fn",
                    name,
                    container,
                    depth,
                    &node,
                    Vec::new(),
                ));
            }
        }
        "method_declaration" => {
            if let Some(name) = field_text(&node, "name") {
                let recv = node
                    .field("receiver")
                    .and_then(|r| extract_go_receiver_type(&r));
                out.push(make_symbol(
                    path,
                    "method",
                    name,
                    recv.as_deref().or(container),
                    depth,
                    &node,
                    Vec::new(),
                ));
            }
        }
        "type_declaration" => {
            for child in node.named_children() {
                if child.kind() == "type_spec" {
                    if let Some(name) = field_text(&child, "name") {
                        let kind = match child.field("type").map(|t| t.kind().into_owned()) {
                            Some(ref k) if k == "struct_type" => "struct",
                            Some(ref k) if k == "interface_type" => "interface",
                            _ => "type",
                        };
                        out.push(make_symbol(
                            path,
                            kind,
                            name,
                            container,
                            depth,
                            &child,
                            Vec::new(),
                        ));
                    }
                }
            }
        }
        _ => {}
    }
}

fn extract_go_receiver_type<D: Doc>(receiver: &Node<'_, D>) -> Option<String> {
    for n in receiver.dfs() {
        if n.kind() == "type_identifier" {
            let text = n.text().trim().to_string();
            if !text.is_empty() {
                return Some(text);
            }
        }
    }
    None
}

fn visit_c_cpp_node<D: Doc>(
    lang_name: &str,
    path: &str,
    node: Node<'_, D>,
    container: Option<&str>,
    depth: usize,
    out: &mut Vec<Symbol>,
) {
    match node.kind().as_ref() {
        "function_definition" => {
            if let Some(decl) = node.field("declarator") {
                if let Some(name) = extract_c_declarator_name(&decl) {
                    out.push(make_symbol(
                        path,
                        "fn",
                        name,
                        container,
                        depth,
                        &node,
                        Vec::new(),
                    ));
                }
            }
        }
        "struct_specifier" => {
            if node.field("body").is_some() {
                if let Some(name) = field_text(&node, "name") {
                    out.push(make_symbol(
                        path,
                        "struct",
                        name.clone(),
                        container,
                        depth,
                        &node,
                        Vec::new(),
                    ));
                    if lang_name == "cpp" {
                        if let Some(body) = node.field("body") {
                            collect_symbols(lang_name, path, body, Some(&name), depth + 1, out);
                        }
                    }
                }
            }
        }
        "class_specifier" => {
            if node.field("body").is_some() {
                if let Some(name) = field_text(&node, "name") {
                    out.push(make_symbol(
                        path,
                        "class",
                        name.clone(),
                        container,
                        depth,
                        &node,
                        Vec::new(),
                    ));
                    if let Some(body) = node.field("body") {
                        collect_symbols(lang_name, path, body, Some(&name), depth + 1, out);
                    }
                }
            }
        }
        "enum_specifier" => {
            if node.field("body").is_some() {
                if let Some(name) = field_text(&node, "name") {
                    out.push(make_symbol(
                        path,
                        "enum",
                        name,
                        container,
                        depth,
                        &node,
                        Vec::new(),
                    ));
                }
            }
        }
        "type_definition" => {
            if let Some(decl) = node.field("declarator") {
                if let Some(name) = extract_c_declarator_name(&decl) {
                    out.push(make_symbol(
                        path,
                        "type",
                        name,
                        container,
                        depth,
                        &node,
                        Vec::new(),
                    ));
                }
            }
        }
        "namespace_definition" => {
            if let Some(name) = field_text(&node, "name") {
                out.push(make_symbol(
                    path,
                    "namespace",
                    name.clone(),
                    container,
                    depth,
                    &node,
                    Vec::new(),
                ));
                if let Some(body) = node.field("body") {
                    collect_symbols(lang_name, path, body, Some(&name), depth + 1, out);
                }
            }
        }
        "declaration" => {
            for child in node.named_children() {
                if matches!(
                    child.kind().as_ref(),
                    "struct_specifier" | "class_specifier" | "enum_specifier"
                ) {
                    visit_c_cpp_node(lang_name, path, child, container, depth, out);
                }
            }
        }
        _ => {}
    }
}

fn extract_c_declarator_name<D: Doc>(node: &Node<'_, D>) -> Option<String> {
    match node.kind().as_ref() {
        "identifier" | "field_identifier" | "type_identifier" | "destructor_name" => {
            let t = node.text().trim().to_string();
            (!t.is_empty()).then_some(t)
        }
        "qualified_identifier" => node
            .field("name")
            .and_then(|n| extract_c_declarator_name(&n)),
        "function_declarator"
        | "pointer_declarator"
        | "reference_declarator"
        | "parenthesized_declarator"
        | "array_declarator" => node
            .field("declarator")
            .and_then(|n| extract_c_declarator_name(&n)),
        _ => None,
    }
}

fn visit_java_node<D: Doc>(
    path: &str,
    node: Node<'_, D>,
    container: Option<&str>,
    depth: usize,
    out: &mut Vec<Symbol>,
) {
    match node.kind().as_ref() {
        "class_declaration" => {
            if let Some(name) = field_text(&node, "name") {
                out.push(make_symbol(
                    path,
                    "class",
                    name.clone(),
                    container,
                    depth,
                    &node,
                    Vec::new(),
                ));
                if let Some(body) = node.field("body") {
                    collect_symbols("java", path, body, Some(&name), depth + 1, out);
                }
            }
        }
        "interface_declaration" => {
            if let Some(name) = field_text(&node, "name") {
                out.push(make_symbol(
                    path,
                    "interface",
                    name.clone(),
                    container,
                    depth,
                    &node,
                    Vec::new(),
                ));
                if let Some(body) = node.field("body") {
                    collect_symbols("java", path, body, Some(&name), depth + 1, out);
                }
            }
        }
        "enum_declaration" => {
            if let Some(name) = field_text(&node, "name") {
                out.push(make_symbol(
                    path,
                    "enum",
                    name.clone(),
                    container,
                    depth,
                    &node,
                    Vec::new(),
                ));
                if let Some(body) = node.field("body") {
                    collect_symbols("java", path, body, Some(&name), depth + 1, out);
                }
            }
        }
        "record_declaration" => {
            if let Some(name) = field_text(&node, "name") {
                out.push(make_symbol(
                    path,
                    "record",
                    name.clone(),
                    container,
                    depth,
                    &node,
                    Vec::new(),
                ));
                if let Some(body) = node.field("body") {
                    collect_symbols("java", path, body, Some(&name), depth + 1, out);
                }
            }
        }
        "method_declaration" => {
            if let Some(name) = field_text(&node, "name") {
                out.push(make_symbol(
                    path,
                    "method",
                    name,
                    container,
                    depth,
                    &node,
                    Vec::new(),
                ));
            }
        }
        "constructor_declaration" => {
            if let Some(name) = field_text(&node, "name") {
                out.push(make_symbol(
                    path,
                    "constructor",
                    name,
                    container,
                    depth,
                    &node,
                    Vec::new(),
                ));
            }
        }
        _ => {}
    }
}

fn visit_ruby_node<D: Doc>(
    path: &str,
    node: Node<'_, D>,
    container: Option<&str>,
    depth: usize,
    out: &mut Vec<Symbol>,
) {
    match node.kind().as_ref() {
        "method" | "singleton_method" => {
            if let Some(name) = field_text(&node, "name") {
                let kind = if container.is_some() { "method" } else { "fn" };
                out.push(make_symbol(
                    path,
                    kind,
                    name,
                    container,
                    depth,
                    &node,
                    Vec::new(),
                ));
            }
        }
        "class" => {
            if let Some(name) = field_text(&node, "name") {
                out.push(make_symbol(
                    path,
                    "class",
                    name.clone(),
                    container,
                    depth,
                    &node,
                    Vec::new(),
                ));
                if let Some(body) = node.field("body") {
                    collect_symbols("ruby", path, body, Some(&name), depth + 1, out);
                }
            }
        }
        "module" => {
            if let Some(name) = field_text(&node, "name") {
                out.push(make_symbol(
                    path,
                    "module",
                    name.clone(),
                    container,
                    depth,
                    &node,
                    Vec::new(),
                ));
                if let Some(body) = node.field("body") {
                    collect_symbols("ruby", path, body, Some(&name), depth + 1, out);
                }
            }
        }
        _ => {}
    }
}

/// Parse one source string and collect matches. Split out so the pattern-validity error surfaces
/// identically whether or not the tree had files.
fn match_file(
    lang: &ast_grep_language::SupportLang,
    src: &str,
    pattern: &str,
) -> Result<Vec<Match>, AstGrepError> {
    use ast_grep_language::LanguageExt;

    let root = lang.ast_grep(src);
    let pat = ast_grep_core::matcher::Pattern::try_new(pattern, *lang)
        .map_err(|e| AstGrepError::BadPattern(e.to_string()))?;
    check_pattern_parses_cleanly(&pat, pattern)?;

    let mut out = Vec::new();
    for m in root.root().find_all(&pat) {
        let start = m.start_pos();
        let end = m.end_pos();
        let text = m.text();
        out.push(Match {
            path: String::new(), // filled by the caller, which knows the path
            // ast-grep counts lines from 0; every other bee tool counts from 1.
            line: start.line() + 1,
            end_line: end.line() + 1,
            text: text.lines().next().unwrap_or("").trim().to_string(),
        });
    }
    Ok(out)
}

/// Reject a pattern whose own parse tree contains error or missing nodes.
///
/// `Pattern::try_new` is more permissive than it looks: tree-sitter recovers from broken input, so
/// `fn $(((` builds a pattern happily and then matches nothing. Only genuinely degenerate patterns —
/// empty, whitespace, a standalone `$$$` — are rejected outright.
///
/// That permissiveness is a fail-closed problem, not a convenience. A typo'd pattern would return
/// zero matches and exit 0, which reads exactly like "parsed the tree, found nothing" — the
/// confusion FR-012 exists to prevent, arriving through the one input the model authors freely. So
/// bee checks the pattern's tree itself and refuses when the grammar could not make sense of it.
fn check_pattern_parses_cleanly(
    pat: &ast_grep_core::matcher::Pattern,
    pattern: &str,
) -> Result<(), AstGrepError> {
    if pat.has_error() {
        return Err(AstGrepError::BadPattern(format!(
            "the grammar could not parse `{pattern}`. Patterns must be a syntactically valid \
             fragment of the target language, with `$VAR` standing in for a subexpression and \
             `$$$` for a run of them — for example `$X.unwrap()` or `fn $NAME($$$) {{ $$$ }}`."
        )));
    }
    Ok(())
}

/// Files under `root` whose extension the language claims. Deliberately narrow: feeding a `.txt` to
/// the Rust grammar produces noise, not findings.
fn walk(root: &Path, exts: &[&str]) -> Result<Vec<PathBuf>, AstGrepError> {
    let mut found = Vec::new();
    let claims = |p: &Path| {
        p.extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| exts.contains(&e))
    };

    if root.is_file() {
        if claims(root) {
            found.push(root.to_path_buf());
        }
        return Ok(found);
    }

    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        // A directory the scope denies is skipped, not fatal — same reasoning as the read above.
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(ft) = entry.file_type() else { continue };
            if ft.is_dir() {
                // Don't descend into VCS metadata or build output; both are noise and `target/` in
                // particular can dwarf the source tree.
                let name = entry.file_name();
                let name = name.to_string_lossy();
                if name == ".git" || name == "target" || name == "node_modules" {
                    continue;
                }
                stack.push(path);
            } else if ft.is_file() && claims(&path) {
                found.push(path);
            }
        }
    }
    // Stable output: the walk order of read_dir is not defined, and a tool whose results reshuffle
    // between identical runs is one an operator cannot diff.
    found.sort();
    Ok(found)
}

fn display_path(p: &Path) -> String {
    let cwd = std::env::current_dir().unwrap_or_default();
    p.strip_prefix(&cwd)
        .unwrap_or(p)
        .to_string_lossy()
        .into_owned()
}

/// The `bee astgrep-worker` entry point. Dispatches structural search, `file_outline`, or
/// `find_symbol`, exiting non-zero with a diagnostic on stderr when the query could not run.
pub fn run_worker(args: &AstGrepArgs) -> Result<(), AstGrepError> {
    let stdout = io::stdout();
    let mut w = stdout.lock();
    match args.mode {
        WorkerMode::Search => {
            let matches = search(args)?;
            for m in &matches {
                writeln!(w, "{m}").map_err(AstGrepError::Io)?;
            }
        }
        WorkerMode::Outline => {
            let outcome = file_outline(args)?;
            if outcome.symbols.is_empty() {
                writeln!(w, "no symbols found").map_err(AstGrepError::Io)?;
            } else {
                for sym in &outcome.symbols {
                    writeln!(w, "{}", sym.format_outline_line()).map_err(AstGrepError::Io)?;
                }
            }
            if let Some(trunc) = &outcome.truncated {
                writeln!(w, "{trunc}").map_err(AstGrepError::Io)?;
            }
        }
        WorkerMode::Find => {
            let outcome = find_symbol(args)?;
            if outcome.symbols.is_empty() {
                writeln!(w, "no symbols matched").map_err(AstGrepError::Io)?;
            } else {
                for sym in &outcome.symbols {
                    writeln!(w, "{}", sym.format_find_line()).map_err(AstGrepError::Io)?;
                }
            }
            if let Some(trunc) = &outcome.truncated {
                writeln!(w, "{trunc}").map_err(AstGrepError::Io)?;
            }
        }
    }
    w.flush().map_err(AstGrepError::Io)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn worker_argv_round_trips_the_request() {
        let args = AstGrepArgs::for_search(
            "rust".into(),
            PathBuf::from("/tmp/x"),
            50,
            "$X.unwrap()".into(),
        );
        let argv = worker_argv(&args);
        assert_eq!(argv[0], "astgrep-worker");
        assert!(argv.contains(&"--lang".to_string()));
        assert!(argv.contains(&"rust".to_string()));
        assert!(argv.contains(&"50".to_string()));
        // The pattern must sit after `--` so a leading `-` cannot be read as a flag.
        let dashdash = argv.iter().position(|a| a == "--").unwrap();
        assert_eq!(argv[dashdash + 1], "$X.unwrap()");
    }

    #[test]
    fn a_pattern_opening_with_a_hyphen_survives_argv() {
        let args = AstGrepArgs::for_search("rust".into(), PathBuf::from("."), 200, "-$X".into());
        let argv = worker_argv(&args);
        assert_eq!(argv.last().unwrap(), "-$X");
    }

    #[test]
    fn symbol_worker_argv_round_trips_outline_and_find() {
        let outline =
            AstGrepArgs::for_outline(PathBuf::from("src/lib.rs"), Some("rust".into()), 100, 16384);
        let oargv = worker_argv(&outline);
        assert_eq!(oargv[0], "astgrep-worker");
        assert!(oargv.contains(&"outline".to_string()));
        assert!(oargv.contains(&"src/lib.rs".to_string()));

        let find =
            AstGrepArgs::for_find("Config".into(), PathBuf::from("src"), None, 50, 500, 8192);
        let fargv = worker_argv(&find);
        assert_eq!(fargv[0], "astgrep-worker");
        assert!(fargv.contains(&"find".to_string()));
        assert!(fargv.contains(&"--name=Config".to_string()));
        assert!(fargv.contains(&"500".to_string()));
    }

    #[test]
    fn an_uncompiled_language_is_refused_not_parsed() {
        let args = AstGrepArgs::for_search("cobol".into(), PathBuf::from("."), 10, "$X".into());
        // Must be an error, and must NOT panic — the whole reason LANGS exists.
        match search(&args) {
            Err(AstGrepError::LanguageUnsupported { lang, .. }) => assert_eq!(lang, "cobol"),
            other => panic!("expected a refusal, got {other:?}"),
        }
    }

    #[cfg(feature = "astgrep-rust")]
    #[test]
    fn rust_is_compiled_in_when_its_feature_is() {
        assert!(is_compiled_in("rust"));
        assert!(compiled_in().contains(&"rust".to_string()));
    }

    #[cfg(feature = "astgrep-rust")]
    #[test]
    fn file_outline_extracts_rust_items_with_line_ranges() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sample.rs");
        std::fs::write(
            &path,
            r#"pub struct Config {
    pub name: String,
}

pub enum Mode {
    Fast,
    Safe,
}

pub trait Runner {
    fn run(&self) -> bool;
}

impl Config {
    pub fn new(name: String) -> Self {
        Self { name }
    }
}

impl Runner for Config {
    fn run(&self) -> bool {
        !self.name.is_empty()
    }
}

pub mod helpers {
    pub fn helper() -> usize {
        42
    }
}
"#,
        )
        .unwrap();

        let args =
            AstGrepArgs::for_outline(path, None, DEFAULT_SYMBOL_LIMIT, DEFAULT_SYMBOL_MAX_BYTES);
        let outcome = file_outline(&args).unwrap();
        assert_eq!(outcome.files_walked, 1);
        assert_eq!(outcome.truncated, None);

        let summary: Vec<(&str, &str, Option<&str>, usize, usize)> = outcome
            .symbols
            .iter()
            .map(|s| {
                (
                    s.kind,
                    s.name.as_str(),
                    s.container.as_deref(),
                    s.start_line,
                    s.end_line,
                )
            })
            .collect();

        assert!(
            summary.contains(&("struct", "Config", None, 1, 3)),
            "{summary:?}"
        );
        assert!(
            summary.contains(&("enum", "Mode", None, 5, 8)),
            "{summary:?}"
        );
        assert!(
            summary.contains(&("trait", "Runner", None, 10, 12)),
            "{summary:?}"
        );
        assert!(
            summary.contains(&("fn", "run", Some("Runner"), 11, 11)),
            "{summary:?}"
        );
        assert!(
            summary.contains(&("impl", "Config", None, 14, 18)),
            "{summary:?}"
        );
        assert!(
            summary.contains(&("fn", "new", Some("Config"), 15, 17)),
            "{summary:?}"
        );
        assert!(
            summary.contains(&("impl", "Runner for Config", None, 20, 24)),
            "{summary:?}"
        );
        assert!(
            summary.contains(&("fn", "run", Some("Config"), 21, 23)),
            "{summary:?}"
        );
        assert!(
            summary.contains(&("mod", "helpers", None, 26, 30)),
            "{summary:?}"
        );
        assert!(
            summary.contains(&("fn", "helper", Some("helpers"), 27, 29)),
            "{summary:?}"
        );
    }

    #[cfg(feature = "astgrep-rust")]
    #[test]
    fn find_symbol_respects_gitignore_and_bounds() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join(".gitignore"), "ignored.rs\nbuild/\n").unwrap();
        std::fs::write(dir.path().join("kept.rs"), "pub fn target_fn() {}\n").unwrap();
        std::fs::write(dir.path().join("ignored.rs"), "pub fn target_fn() {}\n").unwrap();
        std::fs::create_dir(dir.path().join("build")).unwrap();
        std::fs::write(dir.path().join("build/gen.rs"), "pub fn target_fn() {}\n").unwrap();

        let args = AstGrepArgs::for_find(
            "target_fn".into(),
            dir.path().to_path_buf(),
            None,
            DEFAULT_SYMBOL_LIMIT,
            MAX_FILES_WALKED,
            DEFAULT_SYMBOL_MAX_BYTES,
        );
        let outcome = find_symbol(&args).unwrap();
        assert_eq!(outcome.symbols.len(), 1, "{:?}", outcome.symbols);
        assert!(outcome.symbols[0].path.ends_with("kept.rs"));
        assert_eq!(outcome.files_walked, 1);

        // Enforce file walk bound.
        std::fs::write(dir.path().join("a.rs"), "pub fn other() {}\n").unwrap();
        std::fs::write(dir.path().join("b.rs"), "pub fn other() {}\n").unwrap();
        let capped = AstGrepArgs::for_find(
            "target_fn".into(),
            dir.path().to_path_buf(),
            None,
            DEFAULT_SYMBOL_LIMIT,
            1,
            DEFAULT_SYMBOL_MAX_BYTES,
        );
        let capped_out = find_symbol(&capped).unwrap();
        assert_eq!(capped_out.files_walked, 1);
        assert_eq!(capped_out.truncated, Some(SymbolTruncation::MaxFiles(1)));

        // Enforce output byte bound.
        let byte_capped = AstGrepArgs::for_find(
            "target_fn".into(),
            dir.path().to_path_buf(),
            None,
            DEFAULT_SYMBOL_LIMIT,
            MAX_FILES_WALKED,
            10,
        );
        let byte_out = find_symbol(&byte_capped).unwrap();
        assert!(byte_out.symbols.is_empty());
        assert_eq!(byte_out.truncated, Some(SymbolTruncation::MaxBytes(10)));
    }
}
