//! The `scan` tool (016-native-tools US3): run a granted external scanner, in scope, fail-closed.
//!
//! ## The pipeline, and why the report is a file rather than a stream
//!
//! ```text
//!   ScannerGrant ──▶ preflight (optional)        what is this binary? verified before it is used
//!   (inode-pinned)   │
//!                    ▼
//!                    the scan: one child per step, argv built by the adapter, never by the model
//!                    │ Opengrep needs one step; CodeQL needs create-then-analyse
//!                    │ writes
//!                    ▼
//!                    <scan dir>/report.sarif     inside the scope
//!                    │
//!                    `bee sarif-worker` reads and normalises IN SCOPE, bounded
//!                    ▼
//!                    ToolOutcome<Vec<Finding>>
//! ```
//!
//! Every one of those is a child. The harness never runs a scanner, never reads a report, and never
//! asks a binary what version it is — all three would be the harness reaching around the sandbox it
//! is meant to be imposing (Constitution III).
//!
//! Forced by measurement (research R4): an Opengrep SARIF over one file is 1,912,546 bytes against a
//! 102,400-byte `DEFAULT_OUTPUT_CAP`. Capturing it on stdout truncates it into unparseable JSON,
//! which surfaces as "the scanner found nothing" — the failure FR-012 exists to prevent. Writing a
//! file solves that; normalising it in a *second child* rather than in the harness is what keeps the
//! promise that the harness never opens a file inside the sandbox (Constitution III).
//!
//! ## Success is decided by the report, never the exit status
//!
//! Measured: `opengrep scan --sarif --quiet` exits **0 with a finding present** — it only returns
//! non-zero on findings when `--error` is passed (research R6). An exit status conflates "findings
//! exist" with "run failed" and is wrong in both directions, so the ladder is: finished within
//! budget → report parses → `executionSuccessful` → only then a result.

use std::path::PathBuf;
use std::time::Duration;

use serde::Deserialize;
use serde_json::json;

use crate::findings::{record_batch_async, Ledger, Sighting};
use crate::provider::ToolSchema;
use crate::sandbox::Sandbox;
use crate::sarif::{ScanFinding, MAX_FINDINGS_PER_SCAN};
use crate::scanners::{self, ScanRequest, ScannerGrant};
use crate::tools::exec::{run_child_timed, ChildError};
use crate::tools::outcome::{
    audit_failure, audit_refusal, clean_scan, ToolOutcome, UnavailableReason,
};
use crate::tools::{Tool, ToolResult};

/// Where a scanner's report is written, relative to the working directory.
///
/// Project-local rather than `/tmp`: the file has to be writable by child 1 and readable by child 2
/// while both are inside the scope, and a scanning policy need not admit `/tmp` at all. Under
/// enforcement this path is covered by the same writable root the episode already has.
pub const SCAN_DIR: &str = ".bee/scan";

#[derive(Deserialize)]
struct Args {
    scanner: String,
    target: String,
    #[serde(default)]
    lang: Option<String>,
    /// Lets a caller shorten the budget. It cannot *lengthen* it past the operator's — the grant's
    /// timeout is a ceiling, not a default.
    #[serde(default)]
    timeout_secs: Option<u64>,
}

/// `{ scanner, target, lang?, timeout_secs? }` → normalised findings, merged into the ledger.
pub struct ScanTool {
    grants: Vec<ScannerGrant>,
    ledger: Ledger,
    run_id: String,
    /// The bee executable to exec for child 2. Resolved from `current_exe` in production; injectable
    /// so an integration test can point at the built binary rather than the test harness.
    bee_exe: Option<PathBuf>,
}

impl Default for ScanTool {
    /// **No grants.** A scan tool nobody configured refuses every call with `NotGranted`, so
    /// forgetting to wire the episode's grants fails closed (Constitution I).
    fn default() -> Self {
        ScanTool {
            grants: Vec::new(),
            ledger: Ledger::resolve(None),
            run_id: format!("run-{}", std::process::id()),
            bee_exe: None,
        }
    }
}

impl ScanTool {
    pub fn new(grants: Vec<ScannerGrant>, ledger: Ledger, run_id: impl Into<String>) -> Self {
        ScanTool {
            grants,
            ledger,
            run_id: run_id.into(),
            bee_exe: None,
        }
    }

    /// Point child 2 at a specific bee binary. Tests only.
    pub fn with_bee_exe(mut self, path: PathBuf) -> Self {
        self.bee_exe = Some(path);
        self
    }

    fn grant(&self, name: &str) -> Option<&ScannerGrant> {
        self.grants.iter().find(|g| g.name == name)
    }

    fn exe(&self) -> Result<String, String> {
        match &self.bee_exe {
            Some(p) => Ok(p.to_string_lossy().into_owned()),
            None => crate::tools::exec::bee_executable()
                .map(|p| p.to_string_lossy().into_owned())
                .map_err(|e| format!("cannot locate the bee executable: {e}")),
        }
    }
}

#[async_trait::async_trait]
impl Tool for ScanTool {
    fn name(&self) -> &'static str {
        "scan"
    }

    fn effect_class(&self) -> crate::tools::EffectClass {
        crate::tools::EffectClass::ExternalEffect
    }

    fn schema(&self) -> ToolSchema {
        let granted: Vec<String> = self.grants.iter().map(|g| g.name.clone()).collect();
        ToolSchema {
            name: "scan".to_string(),
            description: format!(
                "Run an external security scanner over a path and record what it finds. The \
                 scanner's rule corpus covers patterns bee does not implement itself, so this is \
                 the tool for broad coverage; `ast_grep` is the one for a specific structural \
                 question. Findings are merged into the project's finding ledger automatically. \
                 Scanners granted to this session: {}. A scanner that is not granted, not \
                 installed, or unable to run reports that explicitly — it never returns an empty \
                 result to mean failure.",
                if granted.is_empty() {
                    "(none — no scanner is granted, so every call will refuse)".to_string()
                } else {
                    granted.join(", ")
                }
            ),
            parameters: json!({
                "type": "object",
                "properties": {
                    "scanner": {
                        "type": "string",
                        "description": "Which scanner to run.",
                        "enum": granted,
                    },
                    "target": {
                        "type": "string",
                        "description": "Directory or file to scan."
                    },
                    "lang": {
                        "type": "string",
                        "description": "Language hint, where the scanner needs one."
                    },
                    "timeout_secs": {
                        "type": "integer",
                        "description": "Shorten the wall-clock budget for this scan. Cannot extend it beyond the configured limit."
                    }
                },
                "required": ["scanner", "target"]
            }),
        }
    }

    async fn call(&self, arguments: serde_json::Value, sandbox: &Sandbox) -> ToolResult {
        let args: Args = match serde_json::from_value(arguments) {
            Ok(a) => a,
            Err(e) => return ToolResult::invalid_args("scan", e),
        };

        // ── 1. Is this scanner granted, and does bee know how to drive it? ──────────────────────
        let Some(grant) = self.grant(&args.scanner) else {
            return unavailable(UnavailableReason::NotGranted {
                name: args.scanner.clone(),
            });
        };
        let Some(adapter) = scanners::adapter_for(&args.scanner) else {
            return unavailable(UnavailableReason::NotGranted {
                name: args.scanner.clone(),
            });
        };

        // ── 2. What is being asked, and within what budget? ─────────────────────────────────────
        let budget = match args.timeout_secs {
            // The operator's budget is a ceiling. A caller may ask for less, never for more.
            Some(secs) => Duration::from_secs(secs).min(grant.timeout),
            None => grant.timeout,
        };
        let req = ScanRequest {
            target: PathBuf::from(&args.target),
            lang: args.lang,
            timeout: budget,
        };
        // The budget is a ceiling on the *scan*, not an allowance each child draws afresh. A CodeQL
        // scan is a version check plus two children; handing each one the full budget would let a
        // scan run to three times the limit its operator set, which is not a limit. So the budget
        // becomes a deadline here, and every child gets what is left of it.
        let deadline = std::time::Instant::now() + budget;
        let remaining = || deadline.saturating_duration_since(std::time::Instant::now());

        // ── 3. Can this scanner answer this request at all? ─────────────────────────────────────
        // Before argv construction and before any spawn, so unavailability costs no process — and,
        // more importantly, so a swapped binary is never executed (FR-009, SC-010).
        if let Err(reason) = adapter.probe(grant, &req) {
            return unavailable(reason);
        }

        let mut ws = match ScanWorkspace::create(
            sandbox.cwd().unwrap_or_else(|| std::path::Path::new(".")),
            adapter.name(),
        ) {
            Ok(w) => w,
            Err(e) => return failed(e),
        };

        let steps = match adapter.steps(grant, &req, ws.scratch_path(), ws.report_path()) {
            Ok(s) => s,
            Err(e) => return failed(e),
        };

        let program = grant.path.to_string_lossy().into_owned();

        // ── 4. Preflight: ask the binary what it is, in scope, before trusting its answers ──────
        if let Some(argv) = adapter.preflight(grant) {
            // Re-verify the inode pin right before every spawn so a binary replaced after `probe`
            // is never executed.
            if let Err(reason) = scanners::probe_binary(grant) {
                return unavailable(reason);
            }
            let probe = match run_child_timed(sandbox, &program, &argv, remaining()).await {
                Ok(r) => r,
                Err(ChildError::TimedOut(_)) => {
                    // The budget, not the slice of it this child got: the operator set the former
                    // and would have to work backwards from the latter.
                    return failed(format!(
                        "{} timed out on a version check within its {}s scan budget",
                        args.scanner,
                        budget.as_secs()
                    ));
                }
                Err(ChildError::OutputTooLarge) => {
                    return failed("subprocess protocol output exceeds byte limit")
                }
                Err(ChildError::Spawn(e)) => return failed(e),
            };
            // A check that did not run has not passed. Handing its empty stdout to the verifier
            // would let a crashing binary look like an unreadable version — the right refusal by
            // luck rather than by construction, so it is stated here instead.
            if !probe.success {
                return failed(format!(
                    "{} could not report its version{}",
                    args.scanner,
                    stderr_tail(&probe.stderr)
                ));
            }
            if let Err(reason) = adapter.verify_preflight(grant, &probe.stdout) {
                return unavailable(reason);
            }
        }

        // ── 5. The scan itself, one child per step, in order ────────────────────────────────────
        // Every step must succeed before the next runs: a database that failed to build cannot be
        // analysed, and analysing it anyway would produce an empty report — a clean scan by
        // accident, which is the one outcome this tool may never manufacture (FR-012).
        for (i, argv) in steps.iter().enumerate() {
            // Re-verify the inode pin before each step so a swap between preflight and step 1, or
            // between multi-step phases (e.g. CodeQL create → analyze), never runs a swapped binary.
            if let Err(reason) = scanners::probe_binary(grant) {
                return unavailable(reason);
            }
            let run = match run_child_timed(sandbox, &program, argv, remaining()).await {
                Ok(r) => r,
                Err(ChildError::TimedOut(_)) => {
                    // No partial answer: whatever it wrote is by definition incomplete, and
                    // presenting an incomplete scan as a scan is the failure this feature is built
                    // against. `ws` Drop removes both scratch and any partial report.
                    return failed(format!(
                        "{} timed out within its {}s scan budget; no partial findings are reported",
                        args.scanner,
                        budget.as_secs()
                    ));
                }
                Err(ChildError::OutputTooLarge) => {
                    return failed("subprocess protocol output exceeds byte limit")
                }
                Err(ChildError::Spawn(e)) => return failed(e),
            };

            // A signal kill (`code == None`) is not an ordinary non-zero exit and is never a clean
            // scan.
            if run.code.is_none() {
                return failed(format!(
                    "{} was killed by a signal{}",
                    args.scanner,
                    stderr_tail(&run.stderr)
                ));
            }
            // Intermediate steps are judged by their exit status because they have no report to be
            // judged by; the final step is judged by the report, below, because an exit status
            // conflates "findings exist" with "run failed" (research R6).
            if i + 1 < steps.len() && !run.success {
                return failed(format!(
                    "{} step {} of {} exited {}{}",
                    args.scanner,
                    i + 1,
                    steps.len(),
                    run.code.unwrap_or(-1),
                    stderr_tail(&run.stderr)
                ));
            }
            if i + 1 == steps.len() && !ws.report_is_regular_file() {
                return failed(format!(
                    "{} exited {} without writing a report{}",
                    args.scanner,
                    run.code.unwrap_or(-1),
                    stderr_tail(&run.stderr)
                ));
            }
        }
        // The database, or whatever else the scan needed on the way, has served its purpose. The
        // report has not yet — child 2 still has to read it.
        ws.remove_scratch();

        // ── 6. Child 2: normalise in scope ──────────────────────────────────────────────────────
        let exe = match self.exe() {
            Ok(e) => e,
            Err(e) => return failed(e),
        };
        let worker_argv = vec![
            "sarif-worker".to_string(),
            "--report".to_string(),
            ws.report_path().to_string_lossy().into_owned(),
            "--source".to_string(),
            args.scanner.clone(),
            "--limit".to_string(),
            MAX_FINDINGS_PER_SCAN.to_string(),
        ];
        let normalised =
            match run_child_timed(sandbox, &exe, &worker_argv, Duration::from_secs(120)).await {
                Ok(r) => r,
                Err(ChildError::TimedOut(d)) => {
                    return failed(format!(
                        "normalising the report timed out after {}s",
                        d.as_secs()
                    ))
                }
                Err(ChildError::OutputTooLarge) => {
                    return failed("subprocess protocol output exceeds byte limit")
                }
                Err(ChildError::Spawn(e)) => return failed(e),
            };
        // The report has served its purpose; leaving it around would accumulate scan artefacts in
        // the project and leave attacker-influenced text on disk for no further benefit.
        ws.remove_report();

        if !normalised.success {
            return failed(format!(
                "could not normalise {}'s report{}",
                args.scanner,
                stderr_tail(&normalised.stderr)
            ));
        }

        let (outcome, findings) = match parse_worker_output(&normalised.stdout) {
            Ok(pair) => pair,
            Err(e) => return failed(e),
        };

        // ── 7. Did the scan actually run? ───────────────────────────────────────────────────────
        if !outcome.execution_successful {
            return failed(format!(
                "{} reported that its run did not complete successfully; its results are not \
                 trustworthy and nothing was recorded",
                args.scanner
            ));
        }

        // ── 8. Merge into the ledger ────────────────────────────────────────────────────────────
        let records = findings
            .iter()
            .map(|f| {
                (
                    f.to_finding(&args.scanner),
                    Sighting {
                        evidence_refs: Vec::new(),
                        run_id: self.run_id.clone(),
                        at: time::OffsetDateTime::now_utc(),
                        line: f.line,
                        end_line: f.end_line,
                        rule_id: f.rule_id.clone(),
                    },
                )
            })
            .collect();
        let results = match record_batch_async(self.ledger.clone(), records).await {
            Ok(results) => results,
            Err(error) => return failed(error),
        };
        let recorded = results.iter().filter(|r| r.is_ok()).count();
        let rejected: Vec<_> = results
            .into_iter()
            .filter_map(Result::err)
            .map(|e| e.to_string())
            .collect();

        let body = render(&args.scanner, &findings, recorded, &rejected);
        // Scanner messages quote the scanned code: child output, framed as untrusted data (019 P1).
        ToolOutcome::completed_truncated(body, outcome.truncated)
            .into_tool_result(|b| b)
            .with_provenance(crate::tools::Provenance::Child)
    }
}

/// Descriptor-relative, symlink-refusing per-call workspace under `.bee/scan`.
///
/// The unsandboxed harness creates and cleans up the per-call scratch directory and report file
/// strictly relative to a held `O_NOFOLLOW | O_DIRECTORY` descriptor for `.bee/scan` (never
/// following symlinks planted in an untrusted repository), using a 128-bit CSPRNG stem so
/// concurrent tool children cannot predict or pre-plant `<stem>.sarif`.
struct ScanWorkspace {
    #[cfg(unix)]
    scan_dir: std::fs::File,
    #[cfg(unix)]
    stem_cstr: std::ffi::CString,
    #[cfg(unix)]
    report_cstr: std::ffi::CString,
    #[cfg(not(unix))]
    base_dir: PathBuf,
    scratch_path: PathBuf,
    report_path: PathBuf,
    scratch_removed: bool,
    report_removed: bool,
}

impl ScanWorkspace {
    fn create(base: &std::path::Path, scanner_name: &str) -> Result<Self, String> {
        let mut nonce = [0u8; 16];
        bee_userspace::hardening::fill_random_bytes(&mut nonce)
            .map_err(|e| format!("cannot generate scan nonce: {e}"))?;
        let mut hex = String::with_capacity(nonce.len() * 2);
        for b in nonce {
            use std::fmt::Write as _;
            let _ = write!(&mut hex, "{b:02x}");
        }
        let safe_scanner: String = scanner_name
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
            .collect();
        let stem = format!("{safe_scanner}-{hex}");
        let report_name = format!("{stem}.sarif");
        let scratch_path = PathBuf::from(SCAN_DIR).join(&stem);
        let report_path = PathBuf::from(SCAN_DIR).join(&report_name);

        #[cfg(unix)]
        {
            use std::ffi::CString;
            use std::os::fd::AsRawFd;
            let scan_dir = open_or_create_scan_dir(base).map_err(|e| {
                format!(
                    "cannot prepare scan directory {} safely: {e}",
                    base.join(SCAN_DIR).display()
                )
            })?;
            let stem_cstr =
                CString::new(stem.as_bytes()).map_err(|e| format!("invalid scan stem: {e}"))?;
            let report_cstr = CString::new(report_name.as_bytes())
                .map_err(|e| format!("invalid scan report name: {e}"))?;
            // SAFETY: `scan_dir` is a live directory descriptor and `stem_cstr` is a single
            // NUL-terminated component; `mkdirat` never follows symlinks and fails on `EEXIST`.
            if unsafe { libc::mkdirat(scan_dir.as_raw_fd(), stem_cstr.as_ptr(), 0o700) } != 0 {
                let err = std::io::Error::last_os_error();
                return Err(format!(
                    "cannot create the scan directory {}: {err}",
                    scratch_path.display()
                ));
            }
            Ok(ScanWorkspace {
                scan_dir,
                stem_cstr,
                report_cstr,
                scratch_path,
                report_path,
                scratch_removed: false,
                report_removed: false,
            })
        }
        #[cfg(not(unix))]
        {
            let full_scratch = base.join(&scratch_path);
            std::fs::create_dir_all(&full_scratch).map_err(|e| {
                format!(
                    "cannot create the scan directory {}: {e}",
                    scratch_path.display()
                )
            })?;
            Ok(ScanWorkspace {
                base_dir: base.to_path_buf(),
                scratch_path,
                report_path,
                scratch_removed: false,
                report_removed: false,
            })
        }
    }

    fn scratch_path(&self) -> &std::path::Path {
        &self.scratch_path
    }

    fn report_path(&self) -> &std::path::Path {
        &self.report_path
    }

    fn report_is_regular_file(&self) -> bool {
        #[cfg(unix)]
        {
            use std::os::fd::AsRawFd;
            let mut st = std::mem::MaybeUninit::<libc::stat>::uninit();
            // SAFETY: `scan_dir` is a live directory descriptor, `report_cstr` is a valid C string,
            // and `st` is writable. `AT_SYMLINK_NOFOLLOW` refuses symlinks.
            if unsafe {
                libc::fstatat(
                    self.scan_dir.as_raw_fd(),
                    self.report_cstr.as_ptr(),
                    st.as_mut_ptr(),
                    libc::AT_SYMLINK_NOFOLLOW,
                )
            } != 0
            {
                return false;
            }
            // SAFETY: `fstatat` returned 0, so `st` is initialized.
            let mode = unsafe { st.assume_init().st_mode };
            (mode & libc::S_IFMT) == libc::S_IFREG
        }
        #[cfg(not(unix))]
        {
            self.base_dir
                .join(&self.report_path)
                .symlink_metadata()
                .is_ok_and(|m| m.is_file())
        }
    }

    fn remove_scratch(&mut self) {
        if self.scratch_removed {
            return;
        }
        self.scratch_removed = true;
        #[cfg(unix)]
        {
            use std::os::fd::AsRawFd;
            remove_dir_all_nofollow(self.scan_dir.as_raw_fd(), &self.stem_cstr, 0);
        }
        #[cfg(not(unix))]
        {
            let _ = std::fs::remove_dir_all(self.base_dir.join(&self.scratch_path));
        }
    }

    fn remove_report(&mut self) {
        if self.report_removed {
            return;
        }
        self.report_removed = true;
        #[cfg(unix)]
        {
            use std::os::fd::AsRawFd;
            // SAFETY: `scan_dir` is a live directory descriptor and `report_cstr` is a valid
            // single filename component; `unlinkat` unlinks the entry without following symlinks.
            unsafe {
                libc::unlinkat(self.scan_dir.as_raw_fd(), self.report_cstr.as_ptr(), 0);
            }
        }
        #[cfg(not(unix))]
        {
            let _ = std::fs::remove_file(self.base_dir.join(&self.report_path));
        }
    }
}

impl Drop for ScanWorkspace {
    fn drop(&mut self) {
        self.remove_scratch();
        self.remove_report();
    }
}

#[cfg(unix)]
fn open_dir_nofollow(dir: &std::fs::File, name: &std::ffi::CStr) -> std::io::Result<std::fs::File> {
    use std::os::fd::{AsRawFd, FromRawFd};
    // SAFETY: `dir` is a live directory descriptor and `name` is a valid C string.
    let fd = unsafe {
        libc::openat(
            dir.as_raw_fd(),
            name.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `openat` returned a newly opened descriptor owned here.
    Ok(unsafe { std::fs::File::from_raw_fd(fd) })
}

#[cfg(unix)]
fn open_or_create_scan_dir(base: &std::path::Path) -> std::io::Result<std::fs::File> {
    use std::ffi::CString;
    use std::os::fd::AsRawFd;
    use std::os::unix::ffi::OsStrExt;
    use std::path::Component;

    let mut dir = std::fs::File::open(base)?;
    for component in std::path::Path::new(SCAN_DIR).components() {
        let name = match component {
            Component::CurDir => continue,
            Component::Normal(n) => CString::new(n.as_bytes())?,
            _ => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "scan directory path cannot traverse parents",
                ));
            }
        };
        match open_dir_nofollow(&dir, &name) {
            Ok(next) => dir = next,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                // SAFETY: `dir` is a live directory descriptor and `name` is a valid C string.
                if unsafe { libc::mkdirat(dir.as_raw_fd(), name.as_ptr(), 0o700) } != 0 {
                    let err = std::io::Error::last_os_error();
                    if err.kind() != std::io::ErrorKind::AlreadyExists {
                        return Err(err);
                    }
                }
                dir = open_dir_nofollow(&dir, &name)?;
            }
            Err(e) => return Err(e),
        }
    }
    Ok(dir)
}

#[cfg(unix)]
fn remove_dir_all_nofollow(parent_fd: std::os::fd::RawFd, name: &std::ffi::CStr, depth: usize) {
    const MAX_DEPTH: usize = 128;
    if depth >= MAX_DEPTH {
        return;
    }
    // SAFETY: `parent_fd` is a live directory descriptor and `name` is a valid C string.
    let fd = unsafe {
        libc::openat(
            parent_fd,
            name.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return;
    }
    // Ensure a read-only directory created by a scanner inside its own scratch dir can still be
    // emptied cleanly.
    // SAFETY: `fd` is a live directory descriptor we just opened with `O_NOFOLLOW`.
    unsafe {
        libc::fchmod(fd, 0o700);
    }
    // SAFETY: `fd` is a newly opened directory descriptor; `fdopendir` takes ownership on success.
    let dirp = unsafe { libc::fdopendir(fd) };
    if dirp.is_null() {
        // SAFETY: `fdopendir` failed, so we still own `fd` and must close it.
        unsafe {
            libc::close(fd);
        }
        return;
    }
    // SAFETY: `dirp` is a valid open DIR stream; `dirfd` returns its underlying descriptor.
    let child_fd = unsafe { libc::dirfd(dirp) };
    loop {
        // SAFETY: `dirp` is exclusively owned by this function.
        let entry = unsafe { libc::readdir(dirp) };
        if entry.is_null() {
            break;
        }
        // SAFETY: `entry` is non-null and valid until the next `readdir` / `closedir` call.
        let entry_ref = unsafe { &*entry };
        // SAFETY: `d_name` is NUL-terminated per POSIX.
        let entry_name = unsafe { std::ffi::CStr::from_ptr(entry_ref.d_name.as_ptr()) };
        if entry_name == c"." || entry_name == c".." {
            continue;
        }
        let mut st = std::mem::MaybeUninit::<libc::stat>::uninit();
        // SAFETY: `child_fd` is live, `entry_name` is valid, and `st` is writable.
        if unsafe {
            libc::fstatat(
                child_fd,
                entry_name.as_ptr(),
                st.as_mut_ptr(),
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } == 0
        {
            // SAFETY: `fstatat` returned 0, so `st` is initialized.
            let mode = unsafe { st.assume_init().st_mode };
            if (mode & libc::S_IFMT) == libc::S_IFDIR {
                remove_dir_all_nofollow(child_fd, entry_name, depth + 1);
            } else {
                // SAFETY: `child_fd` is live and `entry_name` is a non-directory entry (file,
                // symlink, FIFO, etc.); `unlinkat` removes the entry itself without following it.
                unsafe {
                    libc::unlinkat(child_fd, entry_name.as_ptr(), 0);
                }
            }
        }
    }
    // SAFETY: closes `dirp` and its owned `fd`.
    unsafe {
        libc::closedir(dirp);
    }
    // SAFETY: `parent_fd` is still live and `name` is now an empty directory.
    unsafe {
        libc::unlinkat(parent_fd, name.as_ptr(), libc::AT_REMOVEDIR);
    }
}

/// The worker's header line plus its findings.
struct WorkerOutcome {
    execution_successful: bool,
    truncated: bool,
}

/// Parse the JSONL the worker printed: one header object, then one finding per line.
fn parse_worker_output(stdout: &str) -> Result<(WorkerOutcome, Vec<ScanFinding>), String> {
    let mut lines = stdout.lines().filter(|l| !l.trim().is_empty());
    let header = lines
        .next()
        .ok_or_else(|| "the report normaliser produced no output".to_string())?;
    let header: serde_json::Value =
        serde_json::from_str(header).map_err(|e| format!("unreadable normaliser output: {e}"))?;

    let outcome = WorkerOutcome {
        // Absent means false: a header that does not say the run succeeded has not said it did.
        execution_successful: header["execution_successful"].as_bool().unwrap_or(false),
        truncated: header["truncated"].as_bool().unwrap_or(false),
    };

    let mut findings = Vec::new();
    for line in lines {
        match serde_json::from_str::<ScanFinding>(line) {
            Ok(f) => findings.push(f),
            Err(e) => return Err(format!("unreadable finding in normaliser output: {e}")),
        }
    }
    Ok((outcome, findings))
}

fn render(scanner: &str, findings: &[ScanFinding], recorded: usize, rejected: &[String]) -> String {
    if findings.is_empty() {
        let mut s = clean_scan(1, &format!("target with {scanner}"));
        if !rejected.is_empty() {
            s.push_str(&format!("\n{} record(s) rejected", rejected.len()));
        }
        return s;
    }

    let mut out = format!(
        "{scanner}: {} finding(s), {recorded} recorded in the ledger\n",
        findings.len()
    );
    for f in findings {
        let loc = match f.line {
            Some(line) => format!("{}:{line}", f.path),
            None => f.path.clone(),
        };
        out.push_str(&format!("{loc} [{}] {}\n", f.class, f.title));
    }
    for r in rejected {
        out.push_str(&format!("not recorded: {r}\n"));
    }
    out
}

/// The tail of a child's stderr, for a diagnostic. Bounded — a scanner that fails verbosely should
/// not push the reason for its failure out of the model's view.
fn stderr_tail(stderr: &str) -> String {
    let trimmed = stderr.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let tail: String = trimmed
        .chars()
        .rev()
        .take(400)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    format!(": {tail}")
}

fn unavailable(reason: UnavailableReason) -> ToolResult {
    audit_refusal("scan", &reason);
    ToolOutcome::<String>::unavailable(reason).into_tool_result(|b| b)
}

fn failed(reason: impl std::fmt::Display) -> ToolResult {
    let reason = reason.to_string();
    audit_failure("scan", &reason);
    ToolOutcome::<String>::failed(reason).into_tool_result(|b| b)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_header_that_omits_success_is_not_read_as_successful() {
        let (outcome, findings) = parse_worker_output(r#"{"kind":"scan_outcome"}"#).unwrap();
        assert!(!outcome.execution_successful);
        assert!(findings.is_empty());
    }

    #[test]
    fn empty_normaliser_output_is_an_error_not_a_clean_scan() {
        assert!(parse_worker_output("").is_err());
        assert!(parse_worker_output("   \n").is_err());
    }

    #[test]
    fn a_damaged_finding_line_fails_rather_than_being_skipped() {
        // Skipping it would under-report a scan that ran, which reads as "less was found".
        let out = "{\"execution_successful\":true,\"truncated\":false}\n{not json}\n";
        assert!(parse_worker_output(out).is_err());
    }

    #[test]
    fn a_clean_scan_renders_with_the_shared_phrase() {
        let body = render("opengrep", &[], 0, &[]);
        assert!(body.contains(crate::tools::outcome::CLEAN_PREFIX));
    }

    #[test]
    fn the_schema_advertises_only_granted_scanners() {
        let tmp = tempfile::tempdir().unwrap();
        let tool = ScanTool::new(
            vec![ScannerGrant::for_test(
                "opengrep",
                tmp.path().join("opengrep"),
                None,
            )],
            Ledger::at(tmp.path()),
            "run-1",
        );
        let schema = tool.schema();
        let enumerated = schema.parameters["properties"]["scanner"]["enum"]
            .as_array()
            .unwrap();
        assert_eq!(enumerated.len(), 1);
        assert_eq!(enumerated[0], "opengrep");
    }
}
