//! The in-scope file worker behind `read_file`, `edit_file`, `ensure_line`, `write_file`,
//! `list_directory` and `glob`.
//!
//! Same seam as [`crate::search`]: the harness never opens a file itself (contracts/tool-contracts.md).
//! The tools in [`crate::tools::files`] exec `bee file-worker` through
//! [`crate::tools::exec::run_child`], so every open happens in a process that has joined the scope
//! cgroup and the LSM mediates it. The request travels on **stdin as JSON** ([`FileRequest`]), not
//! argv: the strings are arbitrary model text, possibly large, and argv is neither size-safe nor the
//! place for file contents.
//!
//! **Read** streams the file a line at a time, so a line range of a huge file costs one pass and
//! bounded memory. It stops on a line boundary at `max_bytes` and ends with a note saying which lines
//! were shown and the `offset` to continue from, instead of a mid-line byte cut. A file with a NUL in
//! its first block is refused as binary.
//!
//! **Write** truncates (or creates) the file and writes the content. **List** prints a directory's
//! entries one per line, sorted, with `/` after subdirectories. **Glob** walks a root directory
//! honoring `.gitignore` (and always skipping `.git/`), matching paths inside the scope.
//!
//! **Edits converge.** A request describes the state the file should be in, so repeating it is a
//! no-op reported as `unchanged`, never a second change — the property Ansible's `lineinfile` has.
//! [`ensure_line`] is that module's model: a line is present (replacing the last line a pattern
//! matches, or inserted) or absent.
//!
//! **Edit** is [`apply`], a pure function, so its rules are unit-tested without a process:
//! `old_string` must be non-empty, differ from `new_string`, and — unless `replace_all` — match
//! **exactly once**. Zero or several matches is refused with a message saying which, so the model can
//! widen its context and retry instead of silently editing the wrong place. When `structured_output`
//! is set on an edit or write request, exit 0 emits [`WorkerOutput`] JSON carrying a bounded unified
//! diff for display alongside the unchanged model-facing `content`.
//!
//! Worker exit codes: 0 done, 1 refused by a rule (the message says which), 2 bad request or I/O
//! (including a kernel denial, which surfaces as `EACCES` from the open).

use std::io::{self, BufRead, Read, Write};

use serde::{Deserialize, Serialize};

#[cfg(feature = "tui")]
pub mod review;

/// One worker request, tagged by `op`. Shared by the tools (which serialize it onto the worker's
/// stdin) and the worker (which parses it back).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum FileRequest {
    #[cfg(feature = "tui")]
    Review {
        request: Box<FileRequest>,
        approval: Option<review::Approval>,
    },
    Read(ReadRequest),
    Edit(EditRequest),
    EditBatch(EditBatchRequest),
    Write(WriteRequest),
    Remove(RemoveRequest),
    List(ListRequest),
    EnsureLine(EnsureLineRequest),
    Glob(GlobRequest),
}

/// Structured exit-0 payload emitted when `structured_output` is set on [`ReadRequest`],
/// [`EditRequest`], [`EditBatchRequest`], or [`WriteRequest`]: `content` is the model-facing text
/// (`diff` is presentation-only, never sent to the model; `attachments` carries multimodal media
/// for `read_file`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkerOutput {
    pub content: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diff: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attachments: Vec<crate::provider::Attachment>,
    /// Typed change indicator emitted by convergent write workers (`write_file`, `edit_file`,
    /// `edit_batch`, `ensure_line`) so callers never scrape model-facing prose.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub changed: Option<bool>,
    /// Typed 1-based continuation offset emitted by `read_file` when more lines remain.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_offset: Option<usize>,
    /// Typed path/entry list emitted by `list_directory` and `glob`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entries: Option<Vec<String>>,
    /// Lowercase hex SHA-256 of the file's full raw bytes observed or written by the worker.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    /// Per-file `(path, sha256)` digests emitted by `edit_batch`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub batch_sha256: Option<Vec<(String, String)>>,
}

/// A `glob` request.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct GlobRequest {
    pub pattern: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<usize>,
    #[serde(default)]
    pub include_hidden: bool,
    /// When true, exit 0 writes [`WorkerOutput`] JSON to stdout instead of plain text.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub structured_output: bool,
}

/// Whether [`EnsureLineRequest::line`] (or what its pattern matches) should be in the file.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LineState {
    #[default]
    Present,
    Absent,
}

/// An `ensure_line` request, after Ansible's `lineinfile`. `regexp` (a regex) or `search_string`
/// (a substring) picks the lines it is about; without either, lines equal to `line` are.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnsureLineRequest {
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub regexp: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub search_string: Option<String>,
    #[serde(default)]
    pub state: LineState,
    /// Regex, or `EOF` (the default). The line goes after the last line it matches; EOF if none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub insert_after: Option<String>,
    /// Regex, or `BOF`. The line goes before the last line it matches; EOF if none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub insert_before: Option<String>,
    /// Create a missing file (`present` only). Without it a missing file is an error.
    #[serde(default)]
    pub create: bool,
    /// Optional expected lowercase SHA-256 hex digest of the file before editing. Refused with
    /// exit 1 (`stale revision`) if the file on disk differs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_sha256: Option<String>,
    /// When true, exit 0 writes [`WorkerOutput`] JSON to stdout instead of plain text.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub structured_output: bool,
}

/// A `write_file` request.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WriteRequest {
    pub path: String,
    #[serde(default)]
    pub content: String,
    /// Optional expected lowercase SHA-256 hex digest of the existing file before overwriting.
    /// Refused with exit 1 (`stale revision`) if the file is missing or its digest differs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_sha256: Option<String>,
    /// When true, exit 0 writes [`WorkerOutput`] JSON to stdout instead of plain text.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub structured_output: bool,
}

/// A `remove_file` request (used by honeytoken retirement so removal stays inside the sandbox).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RemoveRequest {
    pub path: String,
    /// Optional expected lowercase SHA-256 hex digest. When set, the worker hashes the file before
    /// unlinking and refuses with exit 1 (`remove_file: tampered: ...`) on mismatch so callers can
    /// record forensic tamper events without destroying evidence unless forced.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_sha256: Option<String>,
    /// When true, exit 0 writes [`WorkerOutput`] JSON to stdout instead of plain text.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub structured_output: bool,
}

/// A `list_directory` request.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ListRequest {
    pub path: String,
    /// When true, exit 0 writes [`WorkerOutput`] JSON to stdout instead of plain text.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub structured_output: bool,
}

/// A `read_file` request. `offset` is the 1-based first line and `limit` the most lines to show;
/// `max_bytes` is set by the tool (never the model) so the worker cuts on a line boundary before the
/// harness's own byte cap would cut mid-line. When `structured_output` is set, exit 0 writes
/// [`WorkerOutput`] JSON to stdout and supported images/PDFs (detected strictly by magic bytes, up
/// to [`crate::provider::media::MAX_MEDIA_BYTES`]) are returned as attachments.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ReadRequest {
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offset: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_bytes: Option<usize>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub structured_output: bool,
}

/// One replacement entry in a multi-edit [`EditRequest`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EditItem {
    pub old_string: String,
    pub new_string: String,
    #[serde(default)]
    pub replace_all: bool,
}

/// An `edit_file` request.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(try_from = "RawEditRequest")]
pub struct EditRequest {
    pub path: String,
    #[serde(default)]
    pub old_string: String,
    #[serde(default)]
    pub new_string: String,
    #[serde(default)]
    pub replace_all: bool,
    /// Optional ordered list of edits applied atomically in memory before writing once.
    /// Mutually exclusive with top-level `old_string`/`new_string`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub edits: Option<Vec<EditItem>>,
    /// Optional expected lowercase SHA-256 hex digest of the file before editing. Refused with
    /// exit 1 (`stale revision`) if the file on disk differs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_sha256: Option<String>,
    /// When true, exit 0 writes [`WorkerOutput`] JSON to stdout instead of plain text.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub structured_output: bool,
}

/// Maximum distinct files allowed in a single [`EditBatchRequest`].
pub const MAX_BATCH_FILES: usize = 32;

/// A staged multi-file atomic edit batch with reverse compensation on commit failure.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EditBatchRequest {
    pub edits: Vec<EditRequest>,
    /// When true, exit 0 writes [`WorkerOutput`] JSON to stdout instead of plain text.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub structured_output: bool,
}

#[derive(Deserialize)]
struct RawEditRequest {
    path: String,
    #[serde(default)]
    old_string: Option<String>,
    #[serde(default)]
    new_string: Option<String>,
    #[serde(default)]
    replace_all: bool,
    #[serde(default)]
    edits: Option<Vec<EditItem>>,
    #[serde(default)]
    expected_sha256: Option<String>,
    #[serde(default)]
    structured_output: bool,
}

impl TryFrom<RawEditRequest> for EditRequest {
    type Error = &'static str;

    fn try_from(raw: RawEditRequest) -> Result<Self, Self::Error> {
        if raw.edits.is_none() && (raw.old_string.is_none() || raw.new_string.is_none()) {
            return Err("missing required fields `old_string` and `new_string` (or `edits`)");
        }
        Ok(EditRequest {
            path: raw.path,
            old_string: raw.old_string.unwrap_or_default(),
            new_string: raw.new_string.unwrap_or_default(),
            replace_all: raw.replace_all,
            edits: raw.edits,
            expected_sha256: raw.expected_sha256,
            structured_output: raw.structured_output,
        })
    }
}

/// Why an edit was refused. Each variant renders as one actionable sentence for the model.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EditError {
    EmptyOld,
    NoChange,
    EmptyEdits,
    ConflictingArgs,
    /// `crlf`: the file has CRLF line endings but `old_string` spans an LF-only line break — the
    /// usual reason a correct-looking edit misses, so the message says so.
    NotFound {
        crlf: bool,
    },
    Ambiguous {
        count: usize,
    },
    /// One entry in a multi-edit `edits` batch failed; no edits were written.
    BatchStep {
        index: usize,
        error: Box<EditError>,
    },
}

impl std::fmt::Display for EditError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::EmptyOld => f.write_str("old_string is empty; use write_file to create a file"),
            Self::NoChange => f.write_str("old_string and new_string are identical; nothing to do"),
            Self::EmptyEdits => f.write_str("edits must contain at least one edit"),
            Self::ConflictingArgs => f.write_str(
                "edits is mutually exclusive with top-level old_string, new_string, and replace_all",
            ),
            Self::NotFound { crlf } => {
                f.write_str(
                    "old_string not found; it must match the file exactly, including whitespace",
                )?;
                if *crlf {
                    f.write_str(
                        " (this file uses CRLF line endings: write line breaks as \\r\\n)",
                    )?;
                }
                Ok(())
            }
            Self::Ambiguous { count } => write!(
                f,
                "old_string matches {count} times; add surrounding context to make it unique, \
                 or set replace_all"
            ),
            Self::BatchStep { index, error } => write!(f, "edits[{index}]: {error}"),
        }
    }
}

/// What [`apply`] decided. `replaced == 0` means the edit was already applied: nothing to write.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Applied {
    pub content: String,
    pub replaced: usize,
}

/// Apply the edit (or atomic `edits` batch) to `content`, **convergently**: the request describes
/// a desired state, so repeating it is a no-op rather than a second change.
///
/// An occurrence of `old_string` lying inside an occurrence of `new_string` is already converged
/// (`foo` → `foo(bar)` must not become `foo(bar)(bar)` on a repeat), so only the *pending*
/// occurrences count: exactly one is replaced, several are ambiguous unless `replace_all`, and none
/// is "already applied" when `new_string` is present (or empty — the text is already gone) and
/// "not found" otherwise. Uniqueness counts overlapping occurrences: `aa` in `aaa` is two sites, and
/// picking the first would be a silent guess.
pub fn apply(content: &str, req: &EditRequest) -> Result<Applied, EditError> {
    if let Some(edits) = &req.edits {
        if !req.old_string.is_empty() || !req.new_string.is_empty() || req.replace_all {
            return Err(EditError::ConflictingArgs);
        }
        if edits.is_empty() {
            return Err(EditError::EmptyEdits);
        }
        let mut current = content.to_string();
        let mut total_replaced = 0usize;
        for (index, item) in edits.iter().enumerate() {
            let step = apply_one(
                &current,
                item.old_string.as_str(),
                item.new_string.as_str(),
                item.replace_all,
            )
            .map_err(|err| EditError::BatchStep {
                index,
                error: Box::new(err),
            })?;
            current = step.content;
            total_replaced += step.replaced;
        }
        return Ok(Applied {
            content: current,
            replaced: total_replaced,
        });
    }
    apply_one(
        content,
        req.old_string.as_str(),
        req.new_string.as_str(),
        req.replace_all,
    )
}

fn apply_one(content: &str, old: &str, new: &str, replace_all: bool) -> Result<Applied, EditError> {
    if old.is_empty() {
        return Err(EditError::EmptyOld);
    }
    if old == new {
        return Err(EditError::NoChange);
    }
    let landed = occurrences(content, new);
    let pending: Vec<usize> = occurrences(content, old)
        .into_iter()
        .filter(|&at| {
            !landed
                .iter()
                .any(|&n| n <= at && at + old.len() <= n + new.len())
        })
        .collect();
    if pending.is_empty() {
        if new.is_empty() || !landed.is_empty() {
            return Ok(Applied {
                content: content.to_string(),
                replaced: 0,
            });
        }
        let crlf = content.contains("\r\n") && old.contains('\n') && !old.contains("\r\n");
        return Err(EditError::NotFound { crlf });
    }
    if !replace_all && pending.len() > 1 {
        return Err(EditError::Ambiguous {
            count: pending.len(),
        });
    }
    // Left to right, skipping a site that overlaps the one just replaced.
    let mut out = String::with_capacity(content.len());
    let (mut from, mut replaced) = (0, 0);
    for at in pending {
        if at < from {
            continue;
        }
        out.push_str(&content[from..at]);
        out.push_str(new);
        from = at + old.len();
        replaced += 1;
    }
    out.push_str(&content[from..]);
    Ok(Applied {
        content: out,
        replaced,
    })
}

/// Byte offsets of every occurrence of `needle` in `hay`, overlapping ones included. An empty
/// needle has none.
fn occurrences(hay: &str, needle: &str) -> Vec<usize> {
    let mut found = Vec::new();
    if needle.is_empty() {
        return found;
    }
    let mut from = 0;
    while let Some(i) = hay[from..].find(needle) {
        let at = from + i;
        found.push(at);
        from = at + hay[at..].chars().next().map_or(1, char::len_utf8);
    }
    found
}

/// The worker body: read the JSON request from `input`, act on it, report on `out` / `err`.
pub fn run(input: &mut impl Read, out: &mut impl Write, err: &mut impl Write) -> u8 {
    let mut raw = String::new();
    if let Err(e) = input.read_to_string(&mut raw) {
        let _ = writeln!(err, "file-worker: reading request: {e}");
        return 2;
    }
    match serde_json::from_str(&raw) {
        #[cfg(feature = "tui")]
        Ok(FileRequest::Review { request, approval }) => match review::run(&request, approval, out)
        {
            Ok(()) => 0,
            Err(e) => {
                let _ = writeln!(err, "review: {e}");
                1
            }
        },
        Ok(FileRequest::Read(req)) => run_read(&req, out, err),
        Ok(FileRequest::Edit(req)) => run_edit(&req, out, err),
        Ok(FileRequest::EditBatch(req)) => run_edit_batch(&req, out, err),
        Ok(FileRequest::Write(req)) => run_write(&req, out, err),
        Ok(FileRequest::Remove(req)) => run_remove(&req, out, err),
        Ok(FileRequest::List(req)) => run_list(&req, out, err),
        Ok(FileRequest::EnsureLine(req)) => run_ensure_line(&req, out, err),
        Ok(FileRequest::Glob(req)) => run_glob(&req, out, err),
        Err(e) => {
            let _ = writeln!(err, "file-worker: invalid request: {e}");
            2
        }
    }
}

fn run_read(req: &ReadRequest, out: &mut impl Write, err: &mut impl Write) -> u8 {
    let file = match std::fs::File::open(&req.path) {
        Ok(f) => f,
        Err(e) => {
            let _ = writeln!(err, "read_file: {}: {e}", req.path);
            return 2;
        }
    };
    let meta_len = file.metadata().ok().map(|m| m.len());
    if !req.structured_output {
        return match read(io::BufReader::new(file), req, out) {
            Ok(()) => 0,
            Err(ReadError::Refused(why)) => {
                let _ = writeln!(err, "read_file: {}: {why}", req.path);
                1
            }
            Err(ReadError::Io(e)) => {
                let _ = writeln!(err, "read_file: {}: {e}", req.path);
                2
            }
        };
    }
    match read_structured(io::BufReader::new(file), meta_len, req) {
        Ok(payload) => {
            let _ = serde_json::to_writer(&mut *out, &payload);
            let _ = writeln!(out);
            0
        }
        Err(ReadError::Refused(why)) => {
            let _ = writeln!(err, "read_file: {}: {why}", req.path);
            1
        }
        Err(ReadError::Io(e)) => {
            let _ = writeln!(err, "read_file: {}: {e}", req.path);
            2
        }
    }
}

/// Structured read for `read_file`: detects PNG/JPEG/GIF/WebP/PDF strictly by magic bytes (never
/// by extension), enforces [`crate::provider::media::MAX_MEDIA_BYTES`], and returns either a
/// media [`WorkerOutput`] (short description + base64 attachment) or the exact text output from
/// [`read`].
pub fn read_structured(
    mut reader: impl BufRead,
    file_len: Option<u64>,
    req: &ReadRequest,
) -> Result<WorkerOutput, ReadError> {
    if req.offset == Some(0) {
        return Err(ReadError::Refused(
            "offset is 1-based; use 1 for the first line".into(),
        ));
    }
    if req.limit == Some(0) {
        return Err(ReadError::Refused("limit must be at least 1".into()));
    }
    let head = fill(&mut reader)?;
    if let Some(kind) = crate::provider::media::detect_magic(head) {
        let cap = crate::provider::media::MAX_MEDIA_BYTES;
        if let Some(len) = file_len {
            if len > cap as u64 {
                return Err(ReadError::Refused(format!(
                    "media file ({}, {len} bytes) exceeds the {} MiB ({cap}-byte) limit",
                    kind.mime_type(),
                    cap / (1024 * 1024),
                )));
            }
        }
        let mut bytes = Vec::new();
        reader
            .take((cap as u64).saturating_add(1))
            .read_to_end(&mut bytes)?;
        if bytes.len() > cap {
            return Err(ReadError::Refused(format!(
                "media file ({}) exceeds the {} MiB ({cap}-byte) limit",
                kind.mime_type(),
                cap / (1024 * 1024),
            )));
        }
        let content = crate::provider::media::describe_bytes(kind, &req.path, &bytes);
        let attachment = crate::provider::Attachment {
            kind,
            data_base64: crate::provider::media::base64_encode(&bytes),
            byte_len: bytes.len(),
            name: Some(req.path.clone()),
        };
        let sha = sha256_hex(&bytes);
        return Ok(WorkerOutput {
            content,
            diff: None,
            attachments: vec![attachment],
            changed: None,
            next_offset: None,
            entries: None,
            sha256: Some(sha),
            batch_sha256: None,
        });
    }

    let mut hashing = HashingBufReader::new(reader);
    let mut buf = Vec::new();
    let next_offset = read_with_next_offset(&mut hashing, req, &mut buf)?;
    let sha = hashing.finish_hex();
    let content = String::from_utf8_lossy(&buf).into_owned();
    Ok(WorkerOutput {
        content,
        diff: None,
        attachments: Vec::new(),
        changed: None,
        next_offset,
        entries: None,
        sha256: Some(sha),
        batch_sha256: None,
    })
}

/// Lowercase 64-character hex SHA-256 digest of `bytes`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(bytes);
    let mut hex = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(hex, "{b:02x}");
    }
    hex
}

fn check_expected_sha256(
    tool: &str,
    path: &str,
    expected: Option<&str>,
    actual_bytes: &[u8],
) -> Result<String, String> {
    let actual = sha256_hex(actual_bytes);
    if let Some(exp) = expected.map(str::trim).filter(|s| !s.is_empty()) {
        if !actual.eq_ignore_ascii_case(exp) {
            return Err(format!(
                "{tool}: stale revision for {path}: expected sha256 {exp}, file on disk is now \
                 {actual}; re-read the file before editing"
            ));
        }
    }
    Ok(actual)
}

/// Single-pass `BufRead` adapter that feeds every consumed byte into SHA-256 without an extra
/// open or read pass over the file.
struct HashingBufReader<R> {
    inner: R,
    hasher: sha2::Sha256,
}

impl<R: BufRead> HashingBufReader<R> {
    fn new(inner: R) -> Self {
        use sha2::Digest;
        Self {
            inner,
            hasher: sha2::Sha256::new(),
        }
    }

    fn finish_hex(self) -> String {
        use sha2::Digest;
        let digest = self.hasher.finalize();
        let mut hex = String::with_capacity(64);
        for b in digest {
            use std::fmt::Write as _;
            let _ = write!(hex, "{b:02x}");
        }
        hex
    }
}

impl<R: BufRead> Read for HashingBufReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        use sha2::Digest;
        let n = self.inner.read(buf)?;
        self.hasher.update(&buf[..n]);
        Ok(n)
    }
}

impl<R: BufRead> BufRead for HashingBufReader<R> {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        self.inner.fill_buf()
    }

    fn consume(&mut self, amt: usize) {
        use sha2::Digest;
        if amt > 0 {
            if let Ok(buf) = self.inner.fill_buf() {
                let take = amt.min(buf.len());
                self.hasher.update(&buf[..take]);
            }
        }
        self.inner.consume(amt);
    }
}

/// Why a read failed: a rule (bad range, binary file) or the I/O itself.
#[derive(Debug)]
pub enum ReadError {
    Refused(String),
    Io(io::Error),
}

impl From<io::Error> for ReadError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

/// Stream the requested lines of `reader` to `out` (invalid UTF-8 rendered lossily), then a
/// `[lines a-b of N …]` note whenever less than the whole file was shown. Nothing is written when
/// the request is refused.
pub fn read(
    reader: impl BufRead,
    req: &ReadRequest,
    out: &mut impl Write,
) -> Result<(), ReadError> {
    read_with_next_offset(reader, req, out).map(|_| ())
}

fn read_with_next_offset(
    mut reader: impl BufRead,
    req: &ReadRequest,
    out: &mut impl Write,
) -> Result<Option<usize>, ReadError> {
    let first = req.offset.unwrap_or(1);
    let limit = req.limit.unwrap_or(usize::MAX);
    let budget = req.max_bytes.unwrap_or(usize::MAX);
    if first == 0 {
        return Err(ReadError::Refused(
            "offset is 1-based; use 1 for the first line".into(),
        ));
    }
    if limit == 0 {
        return Err(ReadError::Refused("limit must be at least 1".into()));
    }
    if fill(&mut reader)?.contains(&0) {
        return Err(ReadError::Refused(
            "binary file (NUL byte near the start); not shown".into(),
        ));
    }

    let mut line = Vec::new();
    let (mut seen, mut shown, mut used) = (0usize, 0usize, 0usize);
    let mut stopped = false;
    let mut ends_in_newline = true;
    // Set when the first wanted line alone exceeds the budget: its full length in bytes.
    let mut cut: Option<usize> = None;
    loop {
        let wanted = !stopped && seen + 1 >= first;
        let keep = if wanted {
            budget.saturating_sub(used).saturating_add(1)
        } else {
            0
        };
        let Some(len) = next_line(&mut reader, keep, &mut line)? else {
            break;
        };
        seen += 1;
        if !wanted {
            continue;
        }
        if shown == limit {
            stopped = true;
            continue;
        }
        let text = String::from_utf8_lossy(&line);
        if len > line.len() || used + text.len() > budget {
            if shown == 0 {
                let mut end = budget.min(text.len());
                while !text.is_char_boundary(end) {
                    end -= 1;
                }
                out.write_all(text[..end].as_bytes())?;
                used = end;
                shown = 1;
                ends_in_newline = false;
                cut = Some(len);
            }
            stopped = true;
            continue;
        }
        out.write_all(text.as_bytes())?;
        used += text.len();
        shown += 1;
        ends_in_newline = text.ends_with('\n');
    }

    if shown == 0 {
        if first > 1 {
            return Err(ReadError::Refused(format!(
                "offset {first} is past the end of the file ({seen} lines)"
            )));
        }
        return Ok(None);
    }
    let last = first + shown - 1;
    if first == 1 && last == seen && cut.is_none() {
        return Ok(None);
    }
    if !ends_in_newline {
        out.write_all(b"\n")?;
    }
    let next_offset = (last < seen).then_some(last + 1);
    let more = match next_offset {
        Some(next) => format!("; continue with offset={next}"),
        None => String::new(),
    };
    match cut {
        Some(len) => writeln!(
            out,
            "[line {first} of {seen} cut: showing {used} of its {len} bytes{more}]"
        )?,
        None => writeln!(out, "[lines {first}-{last} of {seen}{more}]")?,
    }
    Ok(next_offset)
}

/// The reader's buffered head, retrying an interrupted fill.
fn fill(reader: &mut impl BufRead) -> io::Result<&[u8]> {
    loop {
        match reader.fill_buf() {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            // Fill again to return: returning the first borrow from inside the loop does not compile.
            Ok(_) => return reader.fill_buf(),
            Err(e) => return Err(e),
        }
    }
}

/// Read one line (through its `\n`) from `reader`, keeping at most `keep` bytes of it in `line`.
/// Returns the line's full length, or `None` at end of file. Memory stays bounded by `keep` however
/// long the line is.
fn next_line(
    reader: &mut impl BufRead,
    keep: usize,
    line: &mut Vec<u8>,
) -> io::Result<Option<usize>> {
    line.clear();
    let mut len = 0;
    loop {
        let chunk = fill(reader)?;
        if chunk.is_empty() {
            return Ok((len > 0).then_some(len));
        }
        let (take, done) = match chunk.iter().position(|&b| b == b'\n') {
            Some(i) => (i + 1, true),
            None => (chunk.len(), false),
        };
        let room = keep.saturating_sub(line.len());
        line.extend_from_slice(&chunk[..take.min(room)]);
        len += take;
        reader.consume(take);
        if done {
            return Ok(Some(len));
        }
    }
}

/// What [`ensure_line`] did, as one line for the model, and the new content when it changed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LineOutcome {
    pub content: Option<String>,
    pub summary: String,
}

/// Bring `content` to the state `req` describes. Lines keep their own terminators; an inserted line
/// takes the file's (`\r\n` if it has any, else `\n`).
///
/// - `present` with a pattern: the **last** matching line becomes `line` (unchanged if it already
///   is). With no match, or no pattern: unchanged if a line equal to `line` exists, else inserted.
/// - `absent`: every line the pattern matches — or, without one, every line equal to `line` — is
///   removed; unchanged if there are none.
pub fn ensure_line(content: &str, req: &EnsureLineRequest) -> Result<LineOutcome, String> {
    let rule = Rule::new(req)?;
    let eol = if content.contains("\r\n") {
        "\r\n"
    } else {
        "\n"
    };
    let mut lines: Vec<&str> = content.split_inclusive('\n').collect();
    let text = |l: &str| {
        l.strip_suffix('\n')
            .map_or(l, |l| l.strip_suffix('\r').unwrap_or(l))
            .to_string()
    };
    let unchanged = |summary: String| {
        Ok(LineOutcome {
            content: None,
            summary,
        })
    };
    let changed = |lines: Vec<String>, summary: String| {
        Ok(LineOutcome {
            content: Some(lines.concat()),
            summary,
        })
    };

    if req.state == LineState::Absent {
        let before = lines.len();
        lines.retain(|l| !rule.selects(&text(l)));
        let removed = before - lines.len();
        if removed == 0 {
            return unchanged("no matching line; already absent".into());
        }
        let noun = if removed == 1 { "line" } else { "lines" };
        return changed(
            lines.iter().map(|l| l.to_string()).collect(),
            format!("removed {removed} {noun}"),
        );
    }

    let line = req.line.as_deref().expect("validated: present has a line");
    let last = |pred: &dyn Fn(&str) -> bool| lines.iter().rposition(|l| pred(&text(l)));
    if rule.pattern.is_some() {
        if let Some(i) = last(&|t| rule.matches(t)) {
            if text(lines[i]) == line {
                return unchanged(format!("line {} already matches", i + 1));
            }
            let mut owned: Vec<String> = lines.iter().map(|l| l.to_string()).collect();
            let terminator = &lines[i][text(lines[i]).len()..];
            owned[i] = format!("{line}{terminator}");
            return changed(owned, format!("replaced line {}", i + 1));
        }
    }
    if let Some(i) = last(&|t| t == line) {
        return unchanged(format!("line {} already present", i + 1));
    }
    let at = match &rule.anchor {
        Anchor::Bof => 0,
        Anchor::Eof => lines.len(),
        Anchor::After(re) => last(&|t| re.is_match(t)).map_or(lines.len(), |i| i + 1),
        Anchor::Before(re) => last(&|t| re.is_match(t)).unwrap_or(lines.len()),
    };
    let mut owned: Vec<String> = lines.iter().map(|l| l.to_string()).collect();
    if at == owned.len() {
        if let Some(tail) = owned.last_mut().filter(|t| !t.ends_with('\n')) {
            tail.push_str(eol);
        }
    }
    owned.insert(at, format!("{line}{eol}"));
    changed(owned, format!("inserted at line {}", at + 1))
}

enum Pattern {
    Regex(regex::Regex),
    Substring(String),
}

enum Anchor {
    Bof,
    Eof,
    After(regex::Regex),
    Before(regex::Regex),
}

/// A validated [`EnsureLineRequest`]: which lines it is about, and where an insert goes.
struct Rule {
    pattern: Option<Pattern>,
    exact: Option<String>,
    anchor: Anchor,
}

impl Rule {
    fn new(req: &EnsureLineRequest) -> Result<Self, String> {
        let compile = |what: &str, re: &str| {
            regex::Regex::new(re).map_err(|e| format!("{what} is not a valid regex: {e}"))
        };
        if req.regexp.is_some() && req.search_string.is_some() {
            return Err("give regexp or search_string, not both".into());
        }
        if req.insert_after.is_some() && req.insert_before.is_some() {
            return Err("give insert_after or insert_before, not both".into());
        }
        if let Some(line) = &req.line {
            if line.contains(['\n', '\r']) {
                return Err(
                    "line must be a single line (no line breaks); use edit_file for blocks".into(),
                );
            }
        }
        let pattern = match (&req.regexp, &req.search_string) {
            (Some(re), _) => Some(Pattern::Regex(compile("regexp", re)?)),
            (_, Some(s)) if !s.is_empty() => Some(Pattern::Substring(s.clone())),
            (_, Some(_)) => return Err("search_string is empty".into()),
            _ => None,
        };
        match req.state {
            LineState::Present if req.line.is_none() => {
                return Err("state=present needs line".into())
            }
            LineState::Absent if pattern.is_none() && req.line.is_none() => {
                return Err("state=absent needs regexp, search_string or line".into())
            }
            LineState::Absent if req.insert_after.is_some() || req.insert_before.is_some() => {
                return Err("insert_after/insert_before apply only to state=present".into())
            }
            _ => {}
        }
        let anchor = match (&req.insert_after, &req.insert_before) {
            (Some(a), _) if a == "EOF" => Anchor::Eof,
            (Some(a), _) => Anchor::After(compile("insert_after", a)?),
            (_, Some(b)) if b == "BOF" => Anchor::Bof,
            (_, Some(b)) => Anchor::Before(compile("insert_before", b)?),
            _ => Anchor::Eof,
        };
        Ok(Self {
            pattern,
            exact: req.line.clone(),
            anchor,
        })
    }

    fn matches(&self, text: &str) -> bool {
        match &self.pattern {
            Some(Pattern::Regex(re)) => re.is_match(text),
            Some(Pattern::Substring(s)) => text.contains(s.as_str()),
            None => false,
        }
    }

    /// The lines `state=absent` removes: those the pattern matches, else those equal to `line`.
    fn selects(&self, text: &str) -> bool {
        match &self.pattern {
            Some(_) => self.matches(text),
            None => self.exact.as_deref() == Some(text),
        }
    }
}

fn run_ensure_line(req: &EnsureLineRequest, out: &mut impl Write, err: &mut impl Write) -> u8 {
    let (content, exists) = match std::fs::read(&req.path) {
        Ok(bytes) => match String::from_utf8(bytes) {
            Ok(s) => (s, true),
            Err(_) => {
                let _ = writeln!(
                    err,
                    "ensure_line: {} is not valid UTF-8; refusing",
                    req.path
                );
                return 2;
            }
        },
        Err(e) if e.kind() == io::ErrorKind::NotFound && req.state == LineState::Absent => {
            let msg = format!("unchanged {}: file does not exist\n", req.path);
            emit_worker_output(req.structured_output, msg, None, Some(false), None, out);
            return 0;
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound && req.create => (String::new(), false),
        Err(e) => {
            let _ = writeln!(err, "ensure_line: {}: {e}", req.path);
            return 2;
        }
    };
    let current_sha = match check_expected_sha256(
        "ensure_line",
        &req.path,
        req.expected_sha256.as_deref(),
        content.as_bytes(),
    ) {
        Ok(s) => s,
        Err(why) => {
            let _ = writeln!(err, "{why}");
            return 1;
        }
    };
    let outcome = match ensure_line(&content, req) {
        Ok(o) => o,
        Err(why) => {
            let _ = writeln!(err, "ensure_line: {why}");
            return 1;
        }
    };
    let Some(updated) = outcome.content else {
        let msg = format!("unchanged {}: {}\n", req.path, outcome.summary);
        emit_worker_output_with_sha(
            req.structured_output,
            msg,
            None,
            Some(false),
            None,
            Some(current_sha),
            out,
        );
        return 0;
    };
    let written = if exists {
        write_in_place(&req.path, updated.as_bytes())
    } else {
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&req.path)
            .and_then(|mut f| f.write_all(updated.as_bytes()))
    };
    if let Err(e) = written {
        let _ = writeln!(err, "ensure_line: writing {}: {e}", req.path);
        return 2;
    }
    let created = if exists { "" } else { " (created the file)" };
    let msg = format!("changed {}: {}{created}\n", req.path, outcome.summary);
    emit_worker_output_with_sha(
        req.structured_output,
        msg,
        None,
        Some(true),
        None,
        Some(sha256_hex(updated.as_bytes())),
        out,
    );
    0
}

/// Default and upper match limits for [`glob`].
pub const DEFAULT_GLOB_LIMIT: usize = 500;
pub const MAX_GLOB_LIMIT: usize = 2000;

/// Default context and line caps for worker-produced unified diffs.
pub const DIFF_CONTEXT_LINES: usize = 3;
pub const DIFF_MAX_LINES: usize = 40;
/// Largest existing file (`256 KiB`) read in-worker to compute an overwrite diff on `write_file`.
const MAX_WRITE_DIFF_BYTES: u64 = 256 * 1024;
/// Source-line threshold above which diffing skips anchor/LCS search and emits one prefix/suffix hunk.
const MAX_DIFF_SOURCE_LINES: usize = 4000;
/// Maximum DP grid cells (`len_a * len_b`) for exact LCS within an unanchored gap.
const MAX_DP_CELLS: usize = 250_000;
/// Maximum characters shown on any single rendered diff line, keeping worker stdout well under cap.
const MAX_DIFF_LINE_CHARS: usize = 512;

/// Why a [`glob`] call failed: an invalid pattern (exit 1) or root directory I/O (exit 2).
#[derive(Debug)]
pub enum GlobError {
    BadPattern(String),
    Io { root: String, source: io::Error },
}

/// Sorted [`glob`] results bounded to the effective limit, plus the uncapped match count.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GlobOutcome {
    pub matches: Vec<String>,
    pub total: usize,
}

/// Walk `req.path` (default `.`), honoring `.gitignore` and skipping `.git/`, and return sorted
/// matches up to `req.limit` (default 500, clamped to `1..=2000`).
pub fn glob(req: &GlobRequest) -> Result<GlobOutcome, GlobError> {
    if req.pattern.is_empty() {
        return Err(GlobError::BadPattern("pattern must not be empty".into()));
    }
    let dir_only = req.pattern.ends_with('/');
    let raw_pattern = if dir_only {
        let trimmed = req.pattern.trim_end_matches('/');
        if trimmed.is_empty() {
            return Err(GlobError::BadPattern(
                "pattern `/` matches no relative entries; use `*` or `**/*`".into(),
            ));
        }
        trimmed
    } else {
        req.pattern.as_str()
    };
    let matcher = globset::GlobBuilder::new(raw_pattern)
        .literal_separator(false)
        .build()
        .map_err(|e| GlobError::BadPattern(e.to_string()))?
        .compile_matcher();
    let match_basename = !raw_pattern.contains('/');

    let root = req.path.as_deref().filter(|p| !p.is_empty()).unwrap_or(".");
    if let Err(source) = std::fs::read_dir(root) {
        return Err(GlobError::Io {
            root: root.to_string(),
            source,
        });
    }

    let root_path = std::path::Path::new(root);
    let mut builder = ignore::WalkBuilder::new(root_path);
    builder
        .hidden(!req.include_hidden)
        .require_git(false)
        .filter_entry(|entry| entry.depth() == 0 || entry.file_name() != ".git");

    let mut all_matches = Vec::new();
    for result in builder.build() {
        let Ok(entry) = result else {
            continue;
        };
        if entry.depth() == 0 {
            continue;
        }
        let is_dir = entry.file_type().is_some_and(|ft| ft.is_dir());
        if dir_only && !is_dir {
            continue;
        }
        let rel_path = entry.path().strip_prefix(root_path).unwrap_or(entry.path());
        let rel = normalize_slashes(rel_path);
        if rel.is_empty() {
            continue;
        }
        let basename = entry.file_name().to_string_lossy();
        let matched = matcher.is_match(rel.as_str())
            || (match_basename && matcher.is_match(basename.as_ref()));
        if !matched {
            continue;
        }
        let mut display = format_walk_path(entry.path());
        if is_dir && !display.ends_with('/') {
            display.push('/');
        }
        all_matches.push(display);
    }
    all_matches.sort();
    let total = all_matches.len();
    let limit = req
        .limit
        .unwrap_or(DEFAULT_GLOB_LIMIT)
        .clamp(1, MAX_GLOB_LIMIT);
    all_matches.truncate(limit);
    Ok(GlobOutcome {
        matches: all_matches,
        total,
    })
}

fn normalize_slashes(p: &std::path::Path) -> String {
    let s = p.to_string_lossy();
    let s = if std::path::MAIN_SEPARATOR != '/' {
        std::borrow::Cow::Owned(s.replace(std::path::MAIN_SEPARATOR, "/"))
    } else {
        s
    };
    let mut out = s.as_ref();
    while let Some(rest) = out.strip_prefix("./") {
        out = rest;
    }
    out.trim_matches('/').to_string()
}

fn format_walk_path(p: &std::path::Path) -> String {
    let s = p.to_string_lossy();
    let s = if std::path::MAIN_SEPARATOR != '/' {
        std::borrow::Cow::Owned(s.replace(std::path::MAIN_SEPARATOR, "/"))
    } else {
        s
    };
    let mut out = s.as_ref();
    while let Some(rest) = out.strip_prefix("./") {
        out = rest;
    }
    out.to_string()
}

fn run_glob(req: &GlobRequest, out: &mut impl Write, err: &mut impl Write) -> u8 {
    match glob(req) {
        Ok(outcome) => {
            let mut text = String::new();
            if outcome.total == 0 {
                text.push_str("no files matched\n");
            } else {
                let shown = outcome.matches.len();
                for m in &outcome.matches {
                    text.push_str(m);
                    text.push('\n');
                }
                if outcome.total > shown {
                    text.push_str(&format!(
                        "[showing {shown} of {} matches; narrow pattern or path]\n",
                        outcome.total
                    ));
                }
            }
            emit_worker_output(
                req.structured_output,
                text,
                None,
                None,
                Some(outcome.matches),
                out,
            );
            0
        }
        Err(GlobError::BadPattern(why)) => {
            let _ = writeln!(err, "glob: invalid pattern: {why}");
            1
        }
        Err(GlobError::Io { root, source }) => {
            let _ = writeln!(err, "glob: {root}: {source}");
            2
        }
    }
}

fn emit_worker_output(
    structured: bool,
    content: String,
    diff: Option<String>,
    changed: Option<bool>,
    entries: Option<Vec<String>>,
    out: &mut impl Write,
) {
    emit_worker_output_with_sha(structured, content, diff, changed, entries, None, out);
}

fn emit_worker_output_with_sha(
    structured: bool,
    content: String,
    diff: Option<String>,
    changed: Option<bool>,
    entries: Option<Vec<String>>,
    sha256: Option<String>,
    out: &mut impl Write,
) {
    if structured {
        let payload = WorkerOutput {
            content,
            diff,
            attachments: Vec::new(),
            changed,
            next_offset: None,
            entries,
            sha256,
            batch_sha256: None,
        };
        let _ = serde_json::to_writer(&mut *out, &payload);
        let _ = writeln!(out);
    } else {
        let _ = write!(out, "{content}");
    }
}

fn is_readable_file(meta: &std::fs::Metadata) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.is_file() && (meta.permissions().mode() & 0o444 != 0)
    }
    #[cfg(not(unix))]
    {
        meta.is_file()
    }
}

/// Create `path`'s missing parent directories, outermost first, returning those it made. Each
/// `mkdir` runs in the worker, inside the scope, so the policy decides every directory, not just
/// the file. A parent whose existence cannot be checked (e.g. denied) is left alone: the write that
/// follows reports the real error.
fn create_parents(path: &str) -> Result<Vec<std::path::PathBuf>, (std::path::PathBuf, io::Error)> {
    let mut missing = Vec::new();
    let mut dir = std::path::Path::new(path).parent();
    while let Some(d) = dir.filter(|d| !d.as_os_str().is_empty()) {
        match std::fs::metadata(d) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => missing.push(d.to_path_buf()),
            _ => break,
        }
        dir = d.parent();
    }
    missing.reverse();
    for d in &missing {
        match std::fs::create_dir(d) {
            Ok(()) => {}
            // Another writer made it between the check and here: as good as ours.
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists && d.is_dir() => {}
            Err(e) => return Err((d.clone(), e)),
        }
    }
    Ok(missing)
}

/// `" (created dir/, dir/sub/)"` for the directories a write made, or `""`.
fn created_note(dirs: &[std::path::PathBuf]) -> String {
    if dirs.is_empty() {
        return String::new();
    }
    let list: Vec<String> = dirs.iter().map(|d| format!("{}/", d.display())).collect();
    format!(" (created {})", list.join(", "))
}

/// Truncate (or create) the file and write the content, as `tee` did. Missing parent directories
/// are created first ([`create_parents`]). When `structured_output` is set, reads up to 256 KiB of
/// an existing text file over the same write-enabled descriptor so an overwrite diff can be
/// returned without an extra `file_open` event.
fn run_write(req: &WriteRequest, out: &mut impl Write, err: &mut impl Write) -> u8 {
    if let Some(exp) = req
        .expected_sha256
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let existing = match std::fs::read(&req.path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                let _ = writeln!(
                    err,
                    "write_file: stale revision for {}: expected sha256 {exp}, file does not exist",
                    req.path
                );
                return 1;
            }
            Err(e) => {
                let _ = writeln!(err, "write_file: {}: {e}", req.path);
                return 2;
            }
        };
        if let Err(why) = check_expected_sha256("write_file", &req.path, Some(exp), &existing) {
            let _ = writeln!(err, "{why}");
            return 1;
        }
    }
    let created = match create_parents(&req.path) {
        Ok(created) => created,
        Err((dir, e)) => {
            let _ = writeln!(
                err,
                "write_file: {}: creating directory {}: {e}",
                req.path,
                dir.display()
            );
            return 2;
        }
    };
    let note = created_note(&created);
    if !req.structured_output {
        let written = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&req.path)
            .and_then(|mut f| {
                f.write_all(req.content.as_bytes())?;
                f.flush()
            });
        if let Err(e) = written {
            let _ = writeln!(err, "write_file: {}: {e}", req.path);
            return 2;
        }
        let _ = writeln!(
            out,
            "wrote {} bytes to {}{note}",
            req.content.len(),
            req.path
        );
        return 0;
    }

    let meta = std::fs::metadata(&req.path).ok();
    let existed = meta.is_some();
    let can_read_prior = meta
        .as_ref()
        .is_some_and(|m| m.len() <= MAX_WRITE_DIFF_BYTES && is_readable_file(m));

    let mut prior_text: Option<String> = None;
    let mut wrote_via_rdwr = false;

    if can_read_prior {
        match std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&req.path)
        {
            Ok(mut f) => {
                let mut buf = Vec::new();
                if (&mut f)
                    .take(MAX_WRITE_DIFF_BYTES + 1)
                    .read_to_end(&mut buf)
                    .is_ok()
                    && (buf.len() as u64) <= MAX_WRITE_DIFF_BYTES
                    && !buf.contains(&0)
                {
                    prior_text = String::from_utf8(buf).ok();
                }
                let res = f.set_len(0).and_then(|()| {
                    use std::io::Seek;
                    f.seek(io::SeekFrom::Start(0))?;
                    f.write_all(req.content.as_bytes())?;
                    f.flush()
                });
                if let Err(e) = res {
                    let _ = writeln!(err, "write_file: {}: {e}", req.path);
                    return 2;
                }
                wrote_via_rdwr = true;
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => {
                let _ = writeln!(err, "write_file: {}: {e}", req.path);
                return 2;
            }
        }
    }

    if !wrote_via_rdwr {
        let written = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&req.path)
            .and_then(|mut f| {
                f.write_all(req.content.as_bytes())?;
                f.flush()
            });
        if let Err(e) = written {
            let _ = writeln!(err, "write_file: {}: {e}", req.path);
            return 2;
        }
    }

    let new_eligible =
        (req.content.len() as u64) <= MAX_WRITE_DIFF_BYTES && !req.content.as_bytes().contains(&0);
    let diff = if !new_eligible {
        None
    } else if let Some(old_text) = prior_text.as_deref() {
        compute_unified_diff(
            &req.path,
            old_text,
            &req.content,
            DIFF_CONTEXT_LINES,
            DIFF_MAX_LINES,
        )
        .map(|(_, _, text)| text)
    } else if !existed && !req.content.is_empty() {
        let clean = clean_diff_path(&req.path);
        compute_unified_diff_inner(
            "/dev/null",
            &format!("b/{clean}"),
            "",
            &req.content,
            DIFF_CONTEXT_LINES,
            DIFF_MAX_LINES,
        )
        .map(|(_, _, text)| text)
    } else {
        None
    };

    let changed = prior_text
        .as_deref()
        .map(|old| old != req.content.as_str())
        .unwrap_or(true);
    let content = format!("wrote {} bytes to {}{note}\n", req.content.len(), req.path);
    emit_worker_output_with_sha(
        true,
        content,
        diff,
        Some(changed),
        None,
        Some(sha256_hex(req.content.as_bytes())),
        out,
    );
    0
}

/// Maximum file size hashed during integrity-checked `remove_file` (16 MiB).
const MAX_REMOVE_HASH_BYTES: u64 = 16 * 1024 * 1024;

/// Remove a regular file (never directories or symlinks) inside the sandbox, optionally verifying
/// its SHA-256 digest before unlinking.
fn run_remove(req: &RemoveRequest, out: &mut impl Write, err: &mut impl Write) -> u8 {
    let meta = match std::fs::symlink_metadata(&req.path) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            let msg = format!("missing {}: file already absent\n", req.path);
            emit_worker_output(req.structured_output, msg, None, Some(false), None, out);
            return 0;
        }
        Err(e) => {
            let _ = writeln!(err, "remove_file: {}: {e}", req.path);
            return 2;
        }
    };
    if meta.file_type().is_symlink() {
        let _ = writeln!(err, "remove_file: {}: refusing to remove symlink", req.path);
        return 1;
    }
    if !meta.file_type().is_file() {
        let _ = writeln!(
            err,
            "remove_file: {}: refusing to remove non-regular file",
            req.path
        );
        return 1;
    }
    if let Some(expected) = req.expected_sha256.as_deref().filter(|s| !s.is_empty()) {
        if meta.len() > MAX_REMOVE_HASH_BYTES {
            let _ = writeln!(
                err,
                "remove_file: tampered: file size {} exceeds integrity check cap ({MAX_REMOVE_HASH_BYTES})",
                meta.len()
            );
            return 1;
        }
        let bytes = match std::fs::read(&req.path) {
            Ok(b) => b,
            Err(e) => {
                let _ = writeln!(err, "remove_file: reading {}: {e}", req.path);
                return 2;
            }
        };
        use sha2::{Digest, Sha256};
        let digest = Sha256::digest(&bytes);
        let mut actual = String::with_capacity(64);
        for b in digest {
            use std::fmt::Write as _;
            let _ = write!(actual, "{b:02x}");
        }
        if actual != expected.to_ascii_lowercase() {
            let _ = writeln!(
                err,
                "remove_file: tampered: expected sha256={expected}, found sha256={actual}"
            );
            return 1;
        }
    }
    if let Err(e) = std::fs::remove_file(&req.path) {
        let _ = writeln!(err, "remove_file: {}: {e}", req.path);
        return 2;
    }
    let msg = format!("removed {}\n", req.path);
    emit_worker_output(req.structured_output, msg, None, Some(true), None, out);
    0
}

/// A directory's entries (no `.`/`..`), one per line, byte-sorted, `/` after each subdirectory. A
/// symlink is listed as itself, not as what it points to.
fn run_list(req: &ListRequest, out: &mut impl Write, err: &mut impl Write) -> u8 {
    match list(&req.path) {
        Ok(entries) => {
            let mut text = String::new();
            for entry in &entries {
                text.push_str(entry);
                text.push('\n');
            }
            emit_worker_output(req.structured_output, text, None, None, Some(entries), out);
            0
        }
        Err(e) => {
            let _ = writeln!(err, "list_directory: {}: {e}", req.path);
            2
        }
    }
}

fn list(path: &str) -> io::Result<Vec<String>> {
    let mut entries = Vec::new();
    for entry in std::fs::read_dir(path)? {
        let entry = entry?;
        let mut name = entry.file_name().to_string_lossy().into_owned();
        if entry.file_type()?.is_dir() {
            name.push('/');
        }
        entries.push(name);
    }
    entries.sort();
    Ok(entries)
}

/// Edit one file in place: read it whole (refusing non-UTF-8 rather than rewriting it lossily — an
/// edit must never corrupt bytes it was not asked to touch), [`apply`], write it back.
fn run_edit(req: &EditRequest, out: &mut impl Write, err: &mut impl Write) -> u8 {
    let content = match std::fs::read(&req.path) {
        Ok(bytes) => match String::from_utf8(bytes) {
            Ok(s) => s,
            Err(_) => {
                let _ = writeln!(err, "edit_file: {} is not valid UTF-8; refusing", req.path);
                return 2;
            }
        },
        Err(e) => {
            let _ = writeln!(err, "edit_file: {}: {e}", req.path);
            return 2;
        }
    };
    let current_sha = match check_expected_sha256(
        "edit_file",
        &req.path,
        req.expected_sha256.as_deref(),
        content.as_bytes(),
    ) {
        Ok(s) => s,
        Err(why) => {
            let _ = writeln!(err, "{why}");
            return 1;
        }
    };
    let applied = match apply(&content, req) {
        Ok(v) => v,
        Err(e) => {
            let _ = writeln!(err, "edit_file: {e}");
            return 1;
        }
    };
    if applied.replaced == 0 {
        let msg = format!(
            "unchanged {}: already applied (old_string is gone, new_string is in place)\n",
            req.path
        );
        emit_worker_output_with_sha(
            req.structured_output,
            msg,
            None,
            Some(false),
            None,
            Some(current_sha),
            out,
        );
        return 0;
    }
    if let Err(e) = write_in_place(&req.path, applied.content.as_bytes()) {
        let _ = writeln!(err, "edit_file: writing {}: {e}", req.path);
        return 2;
    }
    let n = applied.replaced;
    let noun = if n == 1 {
        "replacement"
    } else {
        "replacements"
    };
    let diff = if req.structured_output {
        compute_unified_diff(
            &req.path,
            &content,
            &applied.content,
            DIFF_CONTEXT_LINES,
            DIFF_MAX_LINES,
        )
        .map(|(_, _, text)| text)
    } else {
        None
    };
    let msg = format!("edited {}: {n} {noun}\n", req.path);
    emit_worker_output_with_sha(
        req.structured_output,
        msg,
        diff,
        Some(true),
        None,
        Some(sha256_hex(applied.content.as_bytes())),
        out,
    );
    0
}

/// Staged multi-file atomic edit batch inside one `bee file-worker` invocation.
///
/// 1. Validates and stages every file in memory (reading UTF-8, checking `expected_sha256`, and
///    applying pure edits) before a single byte touches disk.
/// 2. Commits modified files via [`write_in_place`] (preserving inodes, permissions, and exact
///    per-file LSM grants without creating sibling temp/backup files).
/// 3. If any file fails to write, compensates already-committed files in **reverse order** from
///    their in-memory original bytes and reports exact rollback status.
fn run_edit_batch(req: &EditBatchRequest, out: &mut impl Write, err: &mut impl Write) -> u8 {
    if req.edits.is_empty() {
        let _ = writeln!(
            err,
            "edit_batch: `edits` must contain at least one file edit"
        );
        return 1;
    }
    if req.edits.len() > MAX_BATCH_FILES {
        let _ = writeln!(
            err,
            "edit_batch: too many files ({}, max {MAX_BATCH_FILES})",
            req.edits.len()
        );
        return 1;
    }
    let mut seen_paths = std::collections::HashSet::new();
    for item in &req.edits {
        if !seen_paths.insert(item.path.as_str()) {
            let _ = writeln!(
                err,
                "edit_batch: duplicate path `{}` in batch; combine multiple edits to one file \
                 into its `edits` array",
                item.path
            );
            return 1;
        }
    }

    struct StagedFile {
        path: String,
        original: String,
        updated: String,
        replaced: usize,
        final_sha: String,
    }

    // Phase 1: stage & validate every file in memory before touching disk.
    let mut staged: Vec<StagedFile> = Vec::with_capacity(req.edits.len());
    for item in &req.edits {
        let original = match std::fs::read(&item.path) {
            Ok(bytes) => match String::from_utf8(bytes) {
                Ok(s) => s,
                Err(_) => {
                    let _ = writeln!(
                        err,
                        "edit_batch: {} is not valid UTF-8; refusing entire batch",
                        item.path
                    );
                    return 2;
                }
            },
            Err(e) => {
                let _ = writeln!(err, "edit_batch: reading {}: {e}", item.path);
                return 2;
            }
        };
        let orig_sha = match check_expected_sha256(
            "edit_batch",
            &item.path,
            item.expected_sha256.as_deref(),
            original.as_bytes(),
        ) {
            Ok(s) => s,
            Err(why) => {
                let _ = writeln!(err, "{why}");
                return 1;
            }
        };
        let applied = match apply(&original, item) {
            Ok(v) => v,
            Err(e) => {
                let _ = writeln!(err, "edit_batch: {}: {e}", item.path);
                return 1;
            }
        };
        let final_sha = if applied.replaced == 0 {
            orig_sha
        } else {
            sha256_hex(applied.content.as_bytes())
        };
        staged.push(StagedFile {
            path: item.path.clone(),
            original,
            updated: applied.content,
            replaced: applied.replaced,
            final_sha,
        });
    }

    // Phase 2: commit modified files in order, rolling back in reverse on any failure.
    let mut committed_indices: Vec<usize> = Vec::new();
    for (idx, file) in staged.iter().enumerate() {
        if file.replaced == 0 {
            continue;
        }
        if let Err(e) = write_in_place(&file.path, file.updated.as_bytes()) {
            let mut rollback_errors: Vec<String> = Vec::new();
            let mut rolled_back = 0usize;
            for &prev_idx in committed_indices.iter().rev() {
                let prev = &staged[prev_idx];
                match write_in_place(&prev.path, prev.original.as_bytes()) {
                    Ok(()) => rolled_back += 1,
                    Err(re) => rollback_errors.push(format!("{}: {re}", prev.path)),
                }
            }
            if rollback_errors.is_empty() {
                let _ = writeln!(
                    err,
                    "edit_batch: writing {} failed ({e}); rolled back {rolled_back} previously \
                     committed file(s)",
                    file.path
                );
            } else {
                let _ = writeln!(
                    err,
                    "edit_batch: writing {} failed ({e}); rolled back {rolled_back} file(s), \
                     rollback errors: {}",
                    file.path,
                    rollback_errors.join("; ")
                );
            }
            return 2;
        }
        committed_indices.push(idx);
    }

    let mut summary_lines = Vec::with_capacity(staged.len());
    let mut diffs = Vec::new();
    let mut batch_sha256 = Vec::with_capacity(staged.len());
    let mut any_changed = false;

    for file in &staged {
        batch_sha256.push((file.path.clone(), file.final_sha.clone()));
        if file.replaced == 0 {
            summary_lines.push(format!("unchanged {}", file.path));
        } else {
            any_changed = true;
            let noun = if file.replaced == 1 {
                "replacement"
            } else {
                "replacements"
            };
            summary_lines.push(format!("edited {}: {} {noun}", file.path, file.replaced));
            if req.structured_output {
                if let Some((_, _, d)) = compute_unified_diff(
                    &file.path,
                    &file.original,
                    &file.updated,
                    DIFF_CONTEXT_LINES,
                    DIFF_MAX_LINES,
                ) {
                    diffs.push(d);
                }
            }
        }
    }

    let content = format!("{}\n", summary_lines.join("\n"));
    let combined_diff = (!diffs.is_empty()).then(|| diffs.join("\n"));
    if req.structured_output {
        let payload = WorkerOutput {
            content,
            diff: combined_diff,
            attachments: Vec::new(),
            changed: Some(any_changed),
            next_offset: None,
            entries: None,
            sha256: None,
            batch_sha256: Some(batch_sha256),
        };
        let _ = serde_json::to_writer(&mut *out, &payload);
        let _ = writeln!(out);
    } else {
        let _ = write!(out, "{content}");
    }
    0
}

/// Truncate-and-write the existing file through its own inode. Deliberately not temp+rename, for
/// two reasons that both come from the worker running under a kernel-enforced scope it cannot see:
///
/// * A grant can cover exactly this file and nothing beside it (a reactive grant is the single
///   denied path, and a path rule matches the path itself or what lies beneath it, never a
///   sibling). Creating `.{name}.tmp` next to the file is then denied and *audited*, and falling
///   back afterwards does not take the denial event back: the harness would escalate for a
///   throwaway name and tag an edit that succeeded as denied. The worker has no way to ask first
///   without making the very attempt that is audited.
/// * Replacing the inode changes what an edit is: it succeeds on a file the caller could not open
///   for writing (mode `0444`, another owner) because only the directory is consulted, takes over
///   ownership, detaches hard links, and fails outright on a bind-mounted single file.
///
/// The cost is that a worker killed mid-write can leave a short file. Opening for write here is
/// also the permission check: a file the caller may not write is refused before a byte changes.
fn write_in_place(path: &str, bytes: &[u8]) -> io::Result<()> {
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .truncate(true)
        .open(path)?;
    f.write_all(bytes)?;
    f.flush()?;
    // Durability is best effort: some filesystems refuse fsync, and the bytes are already written.
    let _ = f.sync_all();
    Ok(())
}

/// Compute a bounded unified diff between `old_text` and `new_text` for `path`, returning
/// `(added_lines, removed_lines, diff_text)` with `@@ -a,b +c,d @@` hunks, or `None` when the two
/// texts are identical.
pub fn compute_unified_diff(
    path: &str,
    old_text: &str,
    new_text: &str,
    context_lines: usize,
    max_lines: usize,
) -> Option<(usize, usize, String)> {
    let clean = clean_diff_path(path);
    compute_unified_diff_inner(
        &format!("a/{clean}"),
        &format!("b/{clean}"),
        old_text,
        new_text,
        context_lines,
        max_lines,
    )
}

fn clean_diff_path(mut path: &str) -> &str {
    while let Some(rest) = path.strip_prefix("./") {
        path = rest;
    }
    let stripped = path.strip_prefix('/').unwrap_or(path);
    if stripped.is_empty() {
        "file"
    } else {
        stripped
    }
}

fn clip_diff_line(line: &str) -> std::borrow::Cow<'_, str> {
    let clean = line.trim_end_matches(['\r', '\n']);
    if clean.chars().count() <= MAX_DIFF_LINE_CHARS {
        std::borrow::Cow::Borrowed(clean)
    } else {
        let mut s: String = clean.chars().take(MAX_DIFF_LINE_CHARS - 1).collect();
        s.push('…');
        std::borrow::Cow::Owned(s)
    }
}

fn compute_unified_diff_inner(
    old_header: &str,
    new_header: &str,
    old_text: &str,
    new_text: &str,
    context_lines: usize,
    max_lines: usize,
) -> Option<(usize, usize, String)> {
    if old_text == new_text {
        return None;
    }
    let mut old_lines: Vec<&str> = old_text.lines().collect();
    let mut new_lines: Vec<&str> = new_text.lines().collect();
    if old_lines == new_lines {
        old_lines = old_text.split_inclusive('\n').collect();
        new_lines = new_text.split_inclusive('\n').collect();
    }
    let ops = diff_lines(&old_lines, &new_lines);
    let mut added_lines = 0usize;
    let mut removed_lines = 0usize;
    let mut change_indices = Vec::new();
    for (idx, op) in ops.iter().enumerate() {
        match op {
            DiffOp::Equal(_) => {}
            DiffOp::Delete(_) => {
                removed_lines += 1;
                change_indices.push(idx);
            }
            DiffOp::Insert(_) => {
                added_lines += 1;
                change_indices.push(idx);
            }
        }
    }
    if change_indices.is_empty() {
        return None;
    }

    let mut hunks: Vec<(usize, usize)> = Vec::new();
    let mut group_first = change_indices[0];
    let mut group_last = change_indices[0];
    for &idx in &change_indices[1..] {
        if idx - group_last - 1 <= context_lines.saturating_mul(2) {
            group_last = idx;
        } else {
            let start = group_first.saturating_sub(context_lines);
            let end = (group_last + 1 + context_lines).min(ops.len());
            hunks.push((start, end));
            group_first = idx;
            group_last = idx;
        }
    }
    let start = group_first.saturating_sub(context_lines);
    let end = (group_last + 1 + context_lines).min(ops.len());
    hunks.push((start, end));

    let mut cursor = 0usize;
    let mut old_pos = 0usize;
    let mut new_pos = 0usize;
    let mut body_lines: Vec<String> = Vec::new();
    for (h_start, h_end) in hunks {
        while cursor < h_start {
            match ops[cursor] {
                DiffOp::Equal(_) => {
                    old_pos += 1;
                    new_pos += 1;
                }
                DiffOp::Delete(_) => old_pos += 1,
                DiffOp::Insert(_) => new_pos += 1,
            }
            cursor += 1;
        }
        let mut old_len = 0usize;
        let mut new_len = 0usize;
        for op in &ops[h_start..h_end] {
            match op {
                DiffOp::Equal(_) => {
                    old_len += 1;
                    new_len += 1;
                }
                DiffOp::Delete(_) => old_len += 1,
                DiffOp::Insert(_) => new_len += 1,
            }
        }
        let old_start = if old_len == 0 { old_pos } else { old_pos + 1 };
        let new_start = if new_len == 0 { new_pos } else { new_pos + 1 };
        body_lines.push(format!(
            "@@ -{old_start},{old_len} +{new_start},{new_len} @@"
        ));
        for op in &ops[h_start..h_end] {
            match op {
                DiffOp::Equal(s) => body_lines.push(format!(" {}", clip_diff_line(s))),
                DiffOp::Delete(s) => body_lines.push(format!("-{}", clip_diff_line(s))),
                DiffOp::Insert(s) => body_lines.push(format!("+{}", clip_diff_line(s))),
            }
        }
        old_pos += old_len;
        new_pos += new_len;
        cursor = h_end;
    }

    let cap = max_lines.max(1);
    let shown = body_lines.len().min(cap);
    let mut out = format!("--- {old_header}\n+++ {new_header}");
    for line in &body_lines[..shown] {
        out.push('\n');
        out.push_str(line);
    }
    if body_lines.len() > shown {
        let omitted = body_lines.len() - shown;
        out.push_str(&format!(
            "\n[... {omitted} more diff lines; +{added_lines} -{removed_lines} total]"
        ));
    }
    Some((added_lines, removed_lines, out))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DiffOp<'a> {
    Equal(&'a str),
    Delete(&'a str),
    Insert(&'a str),
}

fn diff_lines<'a>(old: &[&'a str], new: &[&'a str]) -> Vec<DiffOp<'a>> {
    let prefix = old
        .iter()
        .zip(new.iter())
        .take_while(|(x, y)| x == y)
        .count();
    let rem_old = &old[prefix..];
    let rem_new = &new[prefix..];
    let suffix = rem_old
        .iter()
        .rev()
        .zip(rem_new.iter().rev())
        .take_while(|(x, y)| x == y)
        .count();
    let mid_old = &rem_old[..rem_old.len() - suffix];
    let mid_new = &rem_new[..rem_new.len() - suffix];

    let mut ops = Vec::with_capacity(old.len() + new.len());
    for &line in &old[..prefix] {
        ops.push(DiffOp::Equal(line));
    }
    if mid_old.len() > MAX_DIFF_SOURCE_LINES || mid_new.len() > MAX_DIFF_SOURCE_LINES {
        for &line in mid_old {
            ops.push(DiffOp::Delete(line));
        }
        for &line in mid_new {
            ops.push(DiffOp::Insert(line));
        }
    } else {
        diff_anchored(mid_old, mid_new, &mut ops);
    }
    for &line in &rem_old[rem_old.len() - suffix..] {
        ops.push(DiffOp::Equal(line));
    }
    ops
}

fn diff_anchored<'a>(a: &[&'a str], b: &[&'a str], out: &mut Vec<DiffOp<'a>>) {
    if a.is_empty() {
        for &line in b {
            out.push(DiffOp::Insert(line));
        }
        return;
    }
    if b.is_empty() {
        for &line in a {
            out.push(DiffOp::Delete(line));
        }
        return;
    }
    if a.len().saturating_mul(b.len()) <= MAX_DP_CELLS {
        dp_lcs(a, b, out);
        return;
    }
    let anchors = unique_anchors(a, b);
    if anchors.is_empty() {
        for &line in a {
            out.push(DiffOp::Delete(line));
        }
        for &line in b {
            out.push(DiffOp::Insert(line));
        }
        return;
    }
    let (mut prev_i, mut prev_j) = (0usize, 0usize);
    for (ai, bj) in anchors {
        diff_unanchored(&a[prev_i..ai], &b[prev_j..bj], out);
        out.push(DiffOp::Equal(a[ai]));
        prev_i = ai + 1;
        prev_j = bj + 1;
    }
    diff_unanchored(&a[prev_i..], &b[prev_j..], out);
}

fn diff_unanchored<'a>(a: &[&'a str], b: &[&'a str], out: &mut Vec<DiffOp<'a>>) {
    let prefix = a.iter().zip(b.iter()).take_while(|(x, y)| x == y).count();
    let rem_a = &a[prefix..];
    let rem_b = &b[prefix..];
    let suffix = rem_a
        .iter()
        .rev()
        .zip(rem_b.iter().rev())
        .take_while(|(x, y)| x == y)
        .count();
    let mid_a = &rem_a[..rem_a.len() - suffix];
    let mid_b = &rem_b[..rem_b.len() - suffix];

    for &line in &a[..prefix] {
        out.push(DiffOp::Equal(line));
    }
    if mid_a.is_empty() {
        for &line in mid_b {
            out.push(DiffOp::Insert(line));
        }
    } else if mid_b.is_empty() {
        for &line in mid_a {
            out.push(DiffOp::Delete(line));
        }
    } else if mid_a.len().saturating_mul(mid_b.len()) <= MAX_DP_CELLS {
        dp_lcs(mid_a, mid_b, out);
    } else {
        for &line in mid_a {
            out.push(DiffOp::Delete(line));
        }
        for &line in mid_b {
            out.push(DiffOp::Insert(line));
        }
    }
    for &line in &rem_a[rem_a.len() - suffix..] {
        out.push(DiffOp::Equal(line));
    }
}

fn dp_lcs<'a>(a: &[&'a str], b: &[&'a str], out: &mut Vec<DiffOp<'a>>) {
    let (n, m) = (a.len(), b.len());
    let cols = m + 1;
    let mut dp = vec![0u32; (n + 1) * cols];
    for i in (0..n).rev() {
        for j in (0..m).rev() {
            dp[i * cols + j] = if a[i] == b[j] {
                dp[(i + 1) * cols + j + 1] + 1
            } else {
                dp[(i + 1) * cols + j].max(dp[i * cols + j + 1])
            };
        }
    }
    let (mut i, mut j) = (0usize, 0usize);
    while i < n && j < m {
        if a[i] == b[j] {
            out.push(DiffOp::Equal(a[i]));
            i += 1;
            j += 1;
        } else if dp[(i + 1) * cols + j] >= dp[i * cols + j + 1] {
            out.push(DiffOp::Delete(a[i]));
            i += 1;
        } else {
            out.push(DiffOp::Insert(b[j]));
            j += 1;
        }
    }
    while i < n {
        out.push(DiffOp::Delete(a[i]));
        i += 1;
    }
    while j < m {
        out.push(DiffOp::Insert(b[j]));
        j += 1;
    }
}

fn unique_anchors<'a>(a: &[&'a str], b: &[&'a str]) -> Vec<(usize, usize)> {
    use std::collections::HashMap;

    let mut in_a: HashMap<&'a str, Option<usize>> = HashMap::with_capacity(a.len());
    for (i, &line) in a.iter().enumerate() {
        in_a.entry(line)
            .and_modify(|slot| *slot = None)
            .or_insert(Some(i));
    }
    let mut in_b: HashMap<&'a str, Option<usize>> = HashMap::with_capacity(b.len());
    for (j, &line) in b.iter().enumerate() {
        if in_a.get(line).is_some_and(Option::is_some) {
            in_b.entry(line)
                .and_modify(|slot| *slot = None)
                .or_insert(Some(j));
        }
    }
    let mut pairs: Vec<(usize, usize)> = Vec::new();
    for (i, &line) in a.iter().enumerate() {
        if in_a.get(line).copied().flatten() == Some(i) {
            if let Some(j) = in_b.get(line).copied().flatten() {
                pairs.push((i, j));
            }
        }
    }
    if pairs.is_empty() {
        return Vec::new();
    }
    let mut tails: Vec<usize> = Vec::new();
    let mut prev: Vec<Option<usize>> = vec![None; pairs.len()];
    for (k, &(_, j)) in pairs.iter().enumerate() {
        let pos = tails.partition_point(|&tk| pairs[tk].1 < j);
        if pos > 0 {
            prev[k] = Some(tails[pos - 1]);
        }
        if pos == tails.len() {
            tails.push(k);
        } else {
            tails[pos] = k;
        }
    }
    let mut result = Vec::with_capacity(tails.len());
    let mut cur = tails.last().copied();
    while let Some(k) = cur {
        result.push(pairs[k]);
        cur = prev[k];
    }
    result.reverse();
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req(old: &str, new: &str, all: bool) -> EditRequest {
        EditRequest {
            path: "f".into(),
            old_string: old.into(),
            new_string: new.into(),
            replace_all: all,
            edits: None,
            expected_sha256: None,
            structured_output: false,
        }
    }

    fn read_str(
        content: &[u8],
        offset: Option<usize>,
        limit: Option<usize>,
        max: Option<usize>,
    ) -> Result<String, String> {
        let req = ReadRequest {
            path: "f".into(),
            offset,
            limit,
            max_bytes: max,
            structured_output: false,
        };
        let mut out = Vec::new();
        match read(content, &req, &mut out) {
            Ok(()) => Ok(String::from_utf8(out).unwrap()),
            Err(ReadError::Refused(why)) => {
                assert!(out.is_empty(), "a refusal writes nothing");
                Err(why)
            }
            Err(ReadError::Io(e)) => panic!("{e}"),
        }
    }

    #[test]
    fn a_whole_read_is_the_file_verbatim() {
        assert_eq!(read_str(b"a\nb\n", None, None, None).unwrap(), "a\nb\n");
        assert_eq!(
            read_str(b"a\nno newline", None, None, None).unwrap(),
            "a\nno newline"
        );
        assert_eq!(read_str(b"", None, None, None).unwrap(), "");
        assert_eq!(
            read_str(b"a\r\nb\r\n", None, None, None).unwrap(),
            "a\r\nb\r\n"
        );
    }

    #[test]
    fn a_line_range_says_where_it_sits() {
        let f = b"1\n2\n3\n4\n5\n";
        assert_eq!(
            read_str(f, Some(2), Some(2), None).unwrap(),
            "2\n3\n[lines 2-3 of 5; continue with offset=4]\n"
        );
        assert_eq!(
            read_str(f, Some(4), None, None).unwrap(),
            "4\n5\n[lines 4-5 of 5]\n"
        );
        assert_eq!(
            read_str(f, None, Some(1), None).unwrap(),
            "1\n[lines 1-1 of 5; continue with offset=2]\n"
        );
        assert_eq!(
            read_str(b"1\n2", Some(2), None, None).unwrap(),
            "2\n[lines 2-2 of 2]\n"
        );
    }

    #[test]
    fn the_byte_budget_cuts_on_a_line_boundary() {
        assert_eq!(
            read_str(b"aaa\nbbb\nccc\n", None, None, Some(9)).unwrap(),
            "aaa\nbbb\n[lines 1-2 of 3; continue with offset=3]\n"
        );
        assert_eq!(
            read_str(b"aaa\nbbb\n", None, None, Some(8)).unwrap(),
            "aaa\nbbb\n"
        );
    }

    #[test]
    fn an_overlong_first_line_shows_its_head() {
        assert_eq!(
            read_str(b"abcdefgh\nz\n", None, None, Some(4)).unwrap(),
            "abcd\n[line 1 of 2 cut: showing 4 of its 9 bytes; continue with offset=2]\n"
        );
        // Never split a UTF-8 character.
        assert_eq!(
            read_str("ééé".as_bytes(), None, None, Some(3)).unwrap(),
            "é\n[line 1 of 1 cut: showing 2 of its 6 bytes]\n"
        );
    }

    #[test]
    fn bad_ranges_and_binary_files_are_refused() {
        assert!(read_str(b"a\n", Some(0), None, None)
            .unwrap_err()
            .contains("1-based"));
        assert!(read_str(b"a\n", None, Some(0), None)
            .unwrap_err()
            .contains("at least 1"));
        assert!(read_str(b"a\nb\n", Some(3), None, None)
            .unwrap_err()
            .contains("past the end of the file (2 lines)"));
        assert!(read_str(b"ELF\0\0", None, None, None)
            .unwrap_err()
            .contains("binary"));
    }

    #[test]
    fn invalid_utf8_is_shown_lossily() {
        assert_eq!(
            read_str(b"ok \xff\n", None, None, None).unwrap(),
            "ok \u{fffd}\n"
        );
    }

    fn el(json: serde_json::Value) -> EnsureLineRequest {
        let mut v = json;
        v["path"] = "f".into();
        serde_json::from_value(v).unwrap()
    }

    /// Run `req` on `content`, expect `want` (None = unchanged), then check a repeat is unchanged.
    fn ensure(content: &str, req: serde_json::Value, want: Option<&str>) {
        let req = el(req);
        let first = ensure_line(content, &req).unwrap();
        assert_eq!(first.content.as_deref(), want, "{}", first.summary);
        let after = first.content.unwrap_or_else(|| content.to_string());
        let again = ensure_line(&after, &req).unwrap();
        assert_eq!(again.content, None, "repeat changed it: {}", again.summary);
    }

    #[test]
    fn ensure_line_present() {
        use serde_json::json as j;
        // Appended, with a newline added to an unterminated last line.
        ensure("a\nb\n", j!({"line": "c"}), Some("a\nb\nc\n"));
        ensure("a\nb", j!({"line": "c"}), Some("a\nb\nc\n"));
        ensure("", j!({"line": "c"}), Some("c\n"));
        // Already there.
        ensure("a\nc\n", j!({"line": "c"}), None);
        // The last regexp match is replaced, keeping its terminator.
        ensure(
            "port=1\nx\nport=2\r\n",
            j!({"line": "port=8080", "regexp": "^port="}),
            Some("port=1\nx\nport=8080\r\n"),
        );
        ensure(
            "#Port 22\n",
            j!({"line": "Port 2222", "search_string": "Port "}),
            Some("Port 2222\n"),
        );
        // No match: inserted after the last insert_after match, or before the last insert_before.
        ensure(
            "[a]\nk=1\n[b]\n",
            j!({"line": "z=9", "regexp": "^z=", "insert_after": "^k="}),
            Some("[a]\nk=1\nz=9\n[b]\n"),
        );
        ensure(
            "x\ny\n",
            j!({"line": "w", "insert_before": "^y"}),
            Some("x\nw\ny\n"),
        );
        ensure(
            "x\n",
            j!({"line": "w", "insert_before": "BOF"}),
            Some("w\nx\n"),
        );
        ensure(
            "x\n",
            j!({"line": "w", "insert_after": "^nomatch"}),
            Some("x\nw\n"),
        );
        // A CRLF file gets CRLF lines.
        ensure("a\r\n", j!({"line": "b"}), Some("a\r\nb\r\n"));
    }

    #[test]
    fn ensure_line_absent() {
        use serde_json::json as j;
        ensure(
            "a\nb\na\n",
            j!({"line": "a", "state": "absent"}),
            Some("b\n"),
        );
        ensure(
            "k=1\nk=2\nz\n",
            j!({"regexp": "^k=", "state": "absent"}),
            Some("z\n"),
        );
        ensure("z\n", j!({"search_string": "k=", "state": "absent"}), None);
    }

    #[test]
    fn ensure_line_refuses_contradictions() {
        use serde_json::json as j;
        for (req, why) in [
            (j!({}), "needs line"),
            (j!({"line": "a\nb"}), "single line"),
            (
                j!({"line": "a", "regexp": "x", "search_string": "y"}),
                "not both",
            ),
            (
                j!({"line": "a", "insert_after": "x", "insert_before": "y"}),
                "not both",
            ),
            (j!({"line": "a", "regexp": "("}), "not a valid regex"),
            (j!({"state": "absent"}), "needs regexp"),
            (
                j!({"state": "absent", "line": "a", "insert_after": "x"}),
                "only to state=present",
            ),
        ] {
            let err = ensure_line("", &el(req.clone())).unwrap_err();
            assert!(err.contains(why), "{req}: {err}");
        }
        let unknown = serde_json::from_value::<EnsureLineRequest>(j!({"path": "f", "lines": "a"}));
        assert!(unknown.is_err(), "a misspelled field must not be ignored");
    }

    #[test]
    fn a_unique_match_is_replaced() {
        assert_eq!(
            apply("let a = 1;\nlet b = 2;\n", &req("b = 2", "b = 3", false)),
            ok("let a = 1;\nlet b = 3;\n", 1)
        );
    }

    fn ok(content: &str, replaced: usize) -> Result<Applied, EditError> {
        Ok(Applied {
            content: content.into(),
            replaced,
        })
    }

    /// Applying the result of an edit again, with the same request, changes nothing.
    fn converges(content: &str, r: &EditRequest) {
        let once = apply(content, r).unwrap();
        assert!(once.replaced > 0, "first apply should change {content:?}");
        assert_eq!(
            apply(&once.content, r),
            ok(&once.content, 0),
            "repeat of {r:?}"
        );
    }

    #[test]
    fn a_repeated_edit_is_a_no_op() {
        converges("let b = 2;\n", &req("b = 2", "b = 3", false));
        // new_string contains old_string: the repeat must not wrap it twice.
        converges("call(foo);\n", &req("foo", "foo(bar)", false));
        converges("a a a", &req("a", "ab", true));
        // A deletion: once the text is gone there is nothing left to do.
        converges("keep\ndrop\n", &req("drop\n", "", false));
    }

    #[test]
    fn only_unconverged_sites_count() {
        // One `foo` is already `foo(bar)`; the other is the single pending site.
        assert_eq!(
            apply("foo(bar) foo", &req("foo", "foo(bar)", false)),
            ok("foo(bar) foo(bar)", 1)
        );
        assert_eq!(
            apply("foo foo foo(bar)", &req("foo", "foo(bar)", false)),
            Err(EditError::Ambiguous { count: 2 })
        );
    }

    #[test]
    fn no_match_is_refused() {
        assert_eq!(
            apply("abc", &req("xyz", "q", false)),
            Err(EditError::NotFound { crlf: false })
        );
    }

    #[test]
    fn overlapping_matches_are_ambiguous() {
        assert_eq!(
            apply("aaa", &req("aa", "X", false)),
            Err(EditError::Ambiguous { count: 2 })
        );
        assert_eq!(apply("aaa", &req("aa", "X", true)), ok("Xa", 1));
        assert_eq!(apply("é aé", &req("é", "e", true)), ok("e ae", 2));
    }

    #[test]
    fn an_lf_miss_in_a_crlf_file_says_so() {
        let e = apply("a\r\nb\r\n", &req("a\nb", "X", false)).unwrap_err();
        assert_eq!(e, EditError::NotFound { crlf: true });
        assert!(e.to_string().contains("CRLF"), "{e}");
        assert_eq!(
            apply("a\r\nb\r\n", &req("a\r\nb", "X", false)),
            ok("X\r\n", 1)
        );
    }

    #[test]
    fn several_matches_are_refused_without_replace_all() {
        assert_eq!(
            apply("x x x", &req("x", "y", false)),
            Err(EditError::Ambiguous { count: 3 })
        );
    }

    #[test]
    fn replace_all_replaces_every_match() {
        assert_eq!(apply("x x x", &req("x", "y", true)), ok("y y y", 3));
    }

    #[test]
    fn empty_and_identical_strings_are_refused() {
        assert_eq!(apply("abc", &req("", "q", false)), Err(EditError::EmptyOld));
        assert_eq!(
            apply("abc", &req("a", "a", false)),
            Err(EditError::NoChange)
        );
    }

    #[test]
    fn whitespace_is_significant() {
        assert_eq!(
            apply("    indented", &req("  indented\n", "x", false)),
            Err(EditError::NotFound { crlf: false })
        );
    }

    #[test]
    fn unified_diff_single_and_two_hunk_edits() {
        assert_eq!(
            compute_unified_diff("src/a.rs", "x\ny\n", "x\ny\n", 3, 40),
            None
        );

        let (added, removed, text) = compute_unified_diff(
            "src/a.rs",
            "alpha\nbeta\ngamma\n",
            "alpha\nBETA\ngamma\n",
            3,
            40,
        )
        .unwrap();
        assert_eq!((added, removed), (1, 1));
        assert_eq!(
            text,
            "--- a/src/a.rs\n+++ b/src/a.rs\n@@ -1,3 +1,3 @@\n alpha\n-beta\n+BETA\n gamma"
        );

        let old: String = (1..=20).map(|i| format!("line {i}\n")).collect();
        let new = old
            .replace("line 2\n", "LINE 2\n")
            .replace("line 18\n", "LINE 18\nextra\n");
        let (added, removed, two_hunks) =
            compute_unified_diff("src/two.rs", &old, &new, 3, 40).unwrap();
        assert_eq!((added, removed), (3, 2));
        let headers: Vec<_> = two_hunks.lines().filter(|l| l.starts_with("@@ ")).collect();
        assert_eq!(
            headers,
            ["@@ -1,5 +1,5 @@", "@@ -15,6 +15,7 @@"],
            "{two_hunks}"
        );
    }

    #[test]
    fn unified_diff_caps_lines_and_handles_large_files() {
        let old: String = (1..=30).map(|i| format!("old {i}\n")).collect();
        let new: String = (1..=25).map(|i| format!("new {i}\n")).collect();
        let (added, removed, capped) =
            compute_unified_diff("./big.txt", &old, &new, 3, 10).unwrap();
        assert_eq!((added, removed), (25, 30));
        assert!(
            capped.ends_with("[... 46 more diff lines; +25 -30 total]"),
            "{capped}"
        );

        // Anchored path (> 500x500 cells) keeps distant hunks distinct.
        let anchored_old: String = (1..=1000)
            .map(|i| format!("fn item_{i}() {{}}\n"))
            .collect();
        let anchored_new = anchored_old
            .replace("fn item_5() {}\n", "fn item_5() { 1 }\n")
            .replace("fn item_995() {}\n", "fn item_995() { 2 }\n");
        let (added, removed, anchored) =
            compute_unified_diff("src/lib.rs", &anchored_old, &anchored_new, 2, 40).unwrap();
        assert_eq!((added, removed), (2, 2));
        assert_eq!(
            anchored.lines().filter(|l| l.starts_with("@@ ")).count(),
            2,
            "{anchored}"
        );

        // Huge file (> 4000 lines across changed span) skips full LCS and emits one prefix/suffix hunk.
        let huge_old: String = (1..=4500).map(|i| format!("row {i}\n")).collect();
        let huge_single = huge_old.replace("row 2000\n", "ROW 2000\n");
        let (added, removed, huge) =
            compute_unified_diff("huge.txt", &huge_old, &huge_single, 1, 40).unwrap();
        assert_eq!((added, removed), (1, 1));
        assert!(huge.contains("@@ -1999,3 +1999,3 @@"), "{huge}");

        let huge_span = huge_old
            .replace("row 2\n", "ROW 2\n")
            .replace("row 4499\n", "ROW 4499\n");
        let (added, removed, span_diff) =
            compute_unified_diff("huge.txt", &huge_old, &huge_span, 1, 10).unwrap();
        assert_eq!((added, removed), (4498, 4498));
        assert!(span_diff.ends_with("; +4498 -4498 total]"), "{span_diff}");
    }

    fn run_json(req: serde_json::Value) -> (u8, String, String) {
        let raw = req.to_string();
        let mut input = io::Cursor::new(raw.as_bytes());
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run(&mut input, &mut out, &mut err);
        (
            code,
            String::from_utf8(out).unwrap(),
            String::from_utf8(err).unwrap(),
        )
    }

    #[test]
    fn glob_walks_with_gitignore_hidden_toggle_and_limits() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::write(root.join(".gitignore"), "ignored.rs\nbuild/\n").unwrap();
        std::fs::write(root.join("top.rs"), "").unwrap();
        std::fs::write(root.join("ignored.rs"), "").unwrap();
        std::fs::write(root.join(".secret.rs"), "").unwrap();
        std::fs::create_dir_all(root.join("sub/nested")).unwrap();
        std::fs::write(root.join("sub/mod.rs"), "").unwrap();
        std::fs::write(root.join("sub/nested/leaf.rs"), "").unwrap();
        std::fs::create_dir_all(root.join("build")).unwrap();
        std::fs::write(root.join("build/gen.rs"), "").unwrap();
        std::fs::create_dir_all(root.join(".git/objects")).unwrap();
        std::fs::write(root.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
        std::fs::write(root.join(".git/objects/fake.rs"), "").unwrap();

        // Basename pattern (`*.rs`) matches nested `.rs` files, skips gitignored and hidden ones.
        let (code, out, err) = run_json(serde_json::json!({
            "op": "glob",
            "pattern": "*.rs",
            "path": root,
        }));
        assert_eq!(code, 0, "{err}");
        let lines: Vec<_> = out.lines().collect();
        assert_eq!(lines.len(), 3, "{out}");
        assert!(lines[0].ends_with("/sub/mod.rs"), "{lines:?}");
        assert!(lines[1].ends_with("/sub/nested/leaf.rs"), "{lines:?}");
        assert!(lines[2].ends_with("/top.rs"), "{lines:?}");

        // `include_hidden: true` surfaces `.secret.rs` and `.gitignore` while still skipping `.git/`.
        let (code, out, err) = run_json(serde_json::json!({
            "op": "glob",
            "pattern": "*",
            "path": root,
            "include_hidden": true,
        }));
        assert_eq!(code, 0, "{err}");
        assert!(out.contains(".secret.rs"), "{out}");
        assert!(out.contains(".gitignore"), "{out}");
        assert!(
            !out.contains("/.git/") && !out.contains("fake.rs") && !out.contains("HEAD"),
            ".git/ must always be skipped: {out}"
        );
        assert!(
            out.lines().any(|l| l.ends_with("/sub/")),
            "matched directories carry trailing '/': {out}"
        );

        // `limit` caps output and appends the narrowing note.
        let (code, out, _) = run_json(serde_json::json!({
            "op": "glob",
            "pattern": "*.rs",
            "path": root,
            "limit": 2,
        }));
        assert_eq!(code, 0);
        assert!(
            out.contains("[showing 2 of 3 matches; narrow pattern or path]"),
            "{out}"
        );

        // Zero matches exits 0 with `no files matched`.
        let (code, out, _) = run_json(serde_json::json!({
            "op": "glob",
            "pattern": "*.nomatch",
            "path": root,
        }));
        assert_eq!(code, 0);
        assert_eq!(out, "no files matched\n");

        // Invalid glob syntax exits 1; missing root exits 2.
        let (code, out, err) = run_json(serde_json::json!({
            "op": "glob",
            "pattern": "[unclosed",
            "path": root,
        }));
        assert_eq!(code, 1);
        assert!(out.is_empty());
        assert!(err.contains("invalid pattern"), "{err}");

        let (code, out, err) = run_json(serde_json::json!({
            "op": "glob",
            "pattern": "*.rs",
            "path": root.join("does-not-exist"),
        }));
        assert_eq!(code, 2);
        assert!(out.is_empty());
        assert!(!err.is_empty());
    }

    #[test]
    fn a_write_creates_missing_parent_directories_and_says_so() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("a/b/c.txt");
        let (code, out, err) = run_json(serde_json::json!({
            "op": "write",
            "path": file,
            "content": "hi",
        }));
        assert_eq!(code, 0, "{err}");
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "hi");
        assert_eq!(
            out,
            format!(
                "wrote 2 bytes to {} (created {}/, {}/)\n",
                file.display(),
                dir.path().join("a").display(),
                dir.path().join("a/b").display()
            )
        );

        // Parents already there: no note.
        let (code, out, _) = run_json(serde_json::json!({
            "op": "write",
            "path": file,
            "content": "again",
            "structured_output": true,
        }));
        assert_eq!(code, 0);
        let parsed: WorkerOutput = serde_json::from_str(&out).unwrap();
        assert_eq!(
            parsed.content,
            format!("wrote 5 bytes to {}\n", file.display())
        );

        // A parent that is a file: the mkdir fails and names the directory.
        let blocker = dir.path().join("plain");
        std::fs::write(&blocker, "").unwrap();
        let (code, _, err) = run_json(serde_json::json!({
            "op": "write",
            "path": blocker.join("x/y.txt"),
            "content": "",
        }));
        assert_eq!(code, 2);
        assert!(err.contains("write_file:"), "{err}");
    }

    #[test]
    fn structured_output_preserves_content_and_emits_diffs() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("edit.rs");
        std::fs::write(&file, "one\ntwo\nthree\n").unwrap();

        let (code, out, err) = run_json(serde_json::json!({
            "op": "edit",
            "path": file,
            "old_string": "two",
            "new_string": "TWO",
            "structured_output": true,
        }));
        assert_eq!(code, 0, "{err}");
        let parsed: WorkerOutput = serde_json::from_str(&out).unwrap();
        assert_eq!(
            parsed.content,
            format!("edited {}: 1 replacement\n", file.display())
        );
        let diff = parsed.diff.unwrap();
        assert!(diff.contains("-two\n+TWO"), "{diff}");

        // Convergent repeat emits `diff: None` and the exact unchanged line.
        let (code, out, _) = run_json(serde_json::json!({
            "op": "edit",
            "path": file,
            "old_string": "two",
            "new_string": "TWO",
            "structured_output": true,
        }));
        assert_eq!(code, 0);
        let repeat: WorkerOutput = serde_json::from_str(&out).unwrap();
        assert!(repeat.content.starts_with("unchanged "));
        assert_eq!(repeat.diff, None);

        // `write` on a new file vs overwrite.
        let created = dir.path().join("new.txt");
        let (code, out, err) = run_json(serde_json::json!({
            "op": "write",
            "path": created,
            "content": "hello\nworld\n",
            "structured_output": true,
        }));
        assert_eq!(code, 0, "{err}");
        let wrote_new: WorkerOutput = serde_json::from_str(&out).unwrap();
        assert_eq!(
            wrote_new.content,
            format!("wrote 12 bytes to {}\n", created.display())
        );
        let new_diff = wrote_new.diff.unwrap();
        assert!(new_diff.starts_with("--- /dev/null\n+++ b/"), "{new_diff}");
        assert!(new_diff.contains("+hello\n+world"), "{new_diff}");

        let (code, out, err) = run_json(serde_json::json!({
            "op": "write",
            "path": created,
            "content": "hello\nrust\n",
            "structured_output": true,
        }));
        assert_eq!(code, 0, "{err}");
        let overwrote: WorkerOutput = serde_json::from_str(&out).unwrap();
        assert_eq!(
            overwrote.content,
            format!("wrote 11 bytes to {}\n", created.display())
        );
        let ow_diff = overwrote.diff.unwrap();
        assert!(ow_diff.contains("-world\n+rust"), "{ow_diff}");
    }

    #[test]
    fn structured_read_detects_media_by_magic_bytes_never_extension() {
        use crate::provider::media::{base64_encode, MAX_MEDIA_BYTES};
        use crate::provider::MediaKind;

        let dir = tempfile::tempdir().unwrap();
        let mut png = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
        png.extend_from_slice(&13u32.to_be_bytes());
        png.extend_from_slice(b"IHDR");
        png.extend_from_slice(&640u32.to_be_bytes());
        png.extend_from_slice(&480u32.to_be_bytes());
        png.extend_from_slice(&[8, 2, 0, 0, 0]);

        // Real PNG saved with a `.txt` extension MUST be detected as ImagePng.
        let png_as_txt = dir.path().join("actually_a_png.txt");
        std::fs::write(&png_as_txt, &png).unwrap();
        let (code, out, err) = run_json(serde_json::json!({
            "op": "read",
            "path": png_as_txt,
            "structured_output": true,
        }));
        assert_eq!(code, 0, "{err}");
        let parsed: WorkerOutput = serde_json::from_str(&out).unwrap();
        assert_eq!(parsed.attachments.len(), 1);
        assert_eq!(parsed.attachments[0].kind, MediaKind::ImagePng);
        assert_eq!(parsed.attachments[0].byte_len, png.len());
        assert_eq!(parsed.attachments[0].data_base64, base64_encode(&png));
        assert!(
            parsed.content.contains("image/png") && parsed.content.contains("640x480"),
            "{}",
            parsed.content
        );
        assert!(
            !parsed.content.contains(&parsed.attachments[0].data_base64),
            "content must hold description, never base64"
        );

        // Plain text saved with a `.png` extension MUST be read as text, no attachment.
        let fake_png_text = dir.path().join("fake.png");
        std::fs::write(&fake_png_text, "just plain text\n").unwrap();
        let (code, out, err) = run_json(serde_json::json!({
            "op": "read",
            "path": fake_png_text,
            "structured_output": true,
        }));
        assert_eq!(code, 0, "{err}");
        let parsed: WorkerOutput = serde_json::from_str(&out).unwrap();
        assert_eq!(parsed.content, "just plain text\n");
        assert!(parsed.attachments.is_empty());

        // Unknown binary with a `.png` extension MUST be refused as binary.
        let fake_png_bin = dir.path().join("fake_bin.png");
        std::fs::write(&fake_png_bin, b"\x00\x01\x02\x03not a png").unwrap();
        let (code, out, err) = run_json(serde_json::json!({
            "op": "read",
            "path": fake_png_bin,
            "structured_output": true,
        }));
        assert_eq!(code, 1);
        assert!(out.is_empty());
        assert!(err.contains("binary file"), "{err}");

        // PDF detected by `%PDF-` magic bytes (even with no NUL bytes).
        let pdf = b"%PDF-1.4\n1 0 obj << /Type /Page >> endobj\n2 0 obj << /Type /Page >> endobj\n";
        let pdf_path = dir.path().join("doc.dat");
        std::fs::write(&pdf_path, pdf).unwrap();
        let (code, out, err) = run_json(serde_json::json!({
            "op": "read",
            "path": pdf_path,
            "structured_output": true,
        }));
        assert_eq!(code, 0, "{err}");
        let parsed: WorkerOutput = serde_json::from_str(&out).unwrap();
        assert_eq!(parsed.attachments.len(), 1);
        assert_eq!(parsed.attachments[0].kind, MediaKind::Pdf);
        assert_eq!(parsed.attachments[0].byte_len, pdf.len());
        assert!(
            parsed.content.contains("application/pdf") && parsed.content.contains("2 pages"),
            "{}",
            parsed.content
        );

        // Media exceeding MAX_MEDIA_BYTES (5 MiB) is refused with exit 1 and a clear message.
        let mut oversized = vec![0xFF, 0xD8, 0xFF, 0xE0];
        oversized.resize(MAX_MEDIA_BYTES + 1, 0xAA);
        let big_jpg = dir.path().join("huge.jpg");
        std::fs::write(&big_jpg, &oversized).unwrap();
        let (code, out, err) = run_json(serde_json::json!({
            "op": "read",
            "path": big_jpg,
            "structured_output": true,
        }));
        assert_eq!(code, 1);
        assert!(out.is_empty());
        assert!(err.contains("5 MiB"), "{err}");
    }

    /// An edit goes through the file's own inode: nothing is ever created beside it (a scope that
    /// grants only this file would deny and audit that), and mode and hard links survive.
    #[cfg(unix)]
    #[test]
    fn edit_writes_through_the_same_inode_and_creates_no_sibling() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("script.sh");
        std::fs::write(&file, "#!/bin/sh\necho old\n").unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o755)).unwrap();
        let link = dir.path().join("link.sh");
        std::fs::hard_link(&file, &link).unwrap();
        let inode = std::fs::metadata(&file).unwrap().ino();
        // The directory itself refuses new entries, as a file-scoped grant would: an edit that
        // needs a sibling temp file cannot succeed here (unless running as root).
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o555)).unwrap();

        let (code, out, err) = run_json(serde_json::json!({
            "op": "edit",
            "path": file,
            "old_string": "echo old",
            "new_string": "echo new",
            "structured_output": true,
        }));
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(code, 0, "{err}");
        let parsed: WorkerOutput = serde_json::from_str(&out).unwrap();
        assert_eq!(parsed.changed, Some(true));
        let meta = std::fs::metadata(&file).unwrap();
        assert_eq!(meta.ino(), inode, "the edit must not replace the inode");
        assert_eq!(meta.permissions().mode() & 0o777, 0o755);
        assert_eq!(
            std::fs::read_to_string(&link).unwrap(),
            "#!/bin/sh\necho new\n",
            "a hard link still names the edited file"
        );
        let mut entries: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        entries.sort();
        assert_eq!(entries, vec!["link.sh", "script.sh"], "no temp files");
    }

    /// The same in a directory that *does* allow new entries, where a temp-file-and-rename
    /// implementation succeeds instead of falling back: the inode would change, the hard link
    /// would keep the old content, and the directory's mtime would move when the sibling was
    /// created and renamed. An in-place write changes none of them.
    #[cfg(unix)]
    #[test]
    fn edit_in_a_writable_directory_keeps_the_inode_and_never_touches_the_directory() {
        use std::os::unix::fs::MetadataExt;
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("notes.txt");
        std::fs::write(&file, "one\ntwo\n").unwrap();
        let link = dir.path().join("link.txt");
        std::fs::hard_link(&file, &link).unwrap();
        let inode = std::fs::metadata(&file).unwrap().ino();
        let dir_stamp = |d: &std::path::Path| {
            let m = std::fs::metadata(d).unwrap();
            (m.mtime(), m.mtime_nsec())
        };
        let before = dir_stamp(dir.path());
        // Timestamps come from a coarse clock; step past its granularity so a directory change
        // during the edit cannot land on the same stamp.
        std::thread::sleep(std::time::Duration::from_millis(50));

        for request in [
            serde_json::json!({
                "op": "edit", "path": file, "old_string": "two", "new_string": "three",
            }),
            serde_json::json!({"op": "ensure_line", "path": file, "line": "four"}),
        ] {
            let (code, _, err) = run_json(request);
            assert_eq!(code, 0, "{err}");
        }

        assert_eq!(
            dir_stamp(dir.path()),
            before,
            "no entry was created, renamed or removed beside the file at any point"
        );
        assert_eq!(std::fs::metadata(&file).unwrap().ino(), inode);
        assert_eq!(
            std::fs::read_to_string(&link).unwrap(),
            "one\nthree\nfour\n",
            "a hard link still names the edited file"
        );
        let mut entries: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        entries.sort();
        assert_eq!(entries, vec!["link.txt", "notes.txt"], "no temp files");
    }

    #[test]
    fn multi_edit_batch_is_atomic_emits_one_diff_and_rejects_conflicts() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("multi.txt");
        let original = "alpha = 1\nbeta = 2\ngamma = 3\n";
        std::fs::write(&file, original).unwrap();

        // Failing second edit leaves the file completely untouched (all-or-nothing).
        let (code, _out, err) = run_json(serde_json::json!({
            "op": "edit",
            "path": file,
            "edits": [
                { "old_string": "alpha = 1", "new_string": "alpha = 10" },
                { "old_string": "missing = 99", "new_string": "missing = 100" }
            ],
            "structured_output": true,
        }));
        assert_eq!(code, 1);
        assert!(err.contains("edits[1]"), "{err}");
        assert_eq!(std::fs::read_to_string(&file).unwrap(), original);

        // Mutually exclusive top-level old_string + edits is refused.
        let (code, _out, err) = run_json(serde_json::json!({
            "op": "edit",
            "path": file,
            "old_string": "alpha = 1",
            "new_string": "alpha = 2",
            "edits": [{ "old_string": "beta = 2", "new_string": "beta = 20" }],
            "structured_output": true,
        }));
        assert_eq!(code, 1);
        assert!(err.contains("mutually exclusive"), "{err}");
        assert_eq!(std::fs::read_to_string(&file).unwrap(), original);

        // Succeeding multi-edit applies all edits once and emits one unified diff.
        let (code, out, err) = run_json(serde_json::json!({
            "op": "edit",
            "path": file,
            "edits": [
                { "old_string": "alpha = 1", "new_string": "alpha = 10" },
                { "old_string": "gamma = 3", "new_string": "gamma = 30" }
            ],
            "structured_output": true,
        }));
        assert_eq!(code, 0, "{err}");
        let parsed: WorkerOutput = serde_json::from_str(&out).unwrap();
        assert_eq!(parsed.changed, Some(true));
        let diff = parsed.diff.expect("single unified diff");
        assert!(
            diff.contains("-alpha = 1") && diff.contains("+alpha = 10"),
            "{diff}"
        );
        assert!(
            diff.contains("-gamma = 3") && diff.contains("+gamma = 30"),
            "{diff}"
        );
        assert_eq!(
            std::fs::read_to_string(&file).unwrap(),
            "alpha = 10\nbeta = 2\ngamma = 30\n"
        );

        // Repeating the same multi-edit converges cleanly as unchanged.
        let (code, out, err) = run_json(serde_json::json!({
            "op": "edit",
            "path": file,
            "edits": [
                { "old_string": "alpha = 1", "new_string": "alpha = 10" },
                { "old_string": "gamma = 3", "new_string": "gamma = 30" }
            ],
            "structured_output": true,
        }));
        assert_eq!(code, 0, "{err}");
        let parsed: WorkerOutput = serde_json::from_str(&out).unwrap();
        assert_eq!(parsed.changed, Some(false));
        assert!(parsed.diff.is_none());
    }
}
