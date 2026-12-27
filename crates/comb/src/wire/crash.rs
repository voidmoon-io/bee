//! Syzkaller-style kernel/target crash detector, Crash report deduplication, Case minimization,
//! and N-of-M reliability verification (ADR 0005 §5, MOON-413, synthesis #11).
//!
//! Pure and I/O-free over console logs and an async [`CrashOracle`], so every parser rule,
//! deduplication key, corruption check, suppression, and minimizer pass is deterministically
//! unit-testable on host and plugs directly into disposable QEMU labs.
//!
//! Domain terms (`CONTEXT.md`):
//! - **Case outcome**: `ok`, `anomalous_response`, `degraded`, `warn`, `crash`, or `hang`.
//! - **Crash report**: a kernel or target crash that reproduced reliably in a disposable QEMU lab,
//!   deduplicated by signature and minimized to the smallest Case that still triggers it. A crash
//!   in a `netns` lab (which shares the host kernel) is recorded as a `lab_failure`, never as a
//!   kernel `crash_report` until it reproduces in QEMU (ADR 0005 §5).

use std::future::Future;

use comb_wire::{Case, Registry, Step};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Maximum console excerpt bytes retained on a [`DetectedCrash`] or [`CrashReport`].
const MAX_EXCERPT_BYTES: usize = 4096;
/// Maximum lines scanned after a crash banner when collecting its stack trace.
const MAX_TRACE_LINES: usize = 96;
/// Maximum normalized non-boilerplate frames kept for deduplication.
const TOP_FRAMES: usize = 3;

/// What one Case did to its lab target (`CONTEXT.md`: Case outcome).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CaseOutcomeKind {
    Ok,
    AnomalousResponse,
    Degraded,
    Warn,
    Crash,
    Hang,
}

/// Normalized failure class recognized by [`CrashDetector`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CrashClass {
    Kasan,
    Kmsan,
    Kcsan,
    Ubsan,
    Bug,
    Panic,
    Gpf,
    Warning,
    Lockup,
    RcuStall,
    HungTask,
    NullDeref,
    UserCrash,
}

impl CrashClass {
    /// Map a crash class onto its [`CaseOutcomeKind`].
    pub const fn outcome_kind(self) -> CaseOutcomeKind {
        match self {
            Self::Warning => CaseOutcomeKind::Warn,
            Self::Lockup | Self::RcuStall | Self::HungTask => CaseOutcomeKind::Hang,
            Self::Kasan
            | Self::Kmsan
            | Self::Kcsan
            | Self::Ubsan
            | Self::Bug
            | Self::Panic
            | Self::Gpf
            | Self::NullDeref
            | Self::UserCrash => CaseOutcomeKind::Crash,
        }
    }

    /// Whether a complete report of this class is expected to include a stack trace.
    const fn expects_trace(self) -> bool {
        !matches!(self, Self::UserCrash)
    }
}

/// Whether a recorded crash qualifies as a kernel Crash report (disposable QEMU lab) or only as a
/// lab failure (netns lab sharing the host kernel, ADR 0005 §5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CrashRecordKind {
    CrashReport,
    LabFailure,
}

/// One crash or warning parsed from a console / netconsole / pstore log.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DetectedCrash {
    pub class: CrashClass,
    pub outcome: CaseOutcomeKind,
    /// Normalized syzkaller-style title (e.g. `KASAN: slab-out-of-bounds Read in ip_rcv_core`).
    pub title: String,
    /// First non-boilerplate stack frame symbol, normalized across compiler suffixes.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub guilty_frame: Option<String>,
    /// Up to 3 normalized non-boilerplate stack frames used in the dedup signature.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub top_frames: Vec<String>,
    /// True if the report appears truncated, garbled, or missing an expected stack trace.
    pub corrupted: bool,
    /// True if a configured suppression pattern matched [`Self::title`].
    pub suppressed: bool,
    /// Deterministic deduplication signature (`sig:<16-hex>`).
    pub signature: String,
    /// Bounded, control-sanitized excerpt of the untrusted console log around the crash.
    pub excerpt: String,
}

impl DetectedCrash {
    /// Exact-signature or fuzzy deduplication match (synthesis #11):
    /// - Exact [`Self::signature`] match always returns `true`.
    /// - Fuzzy fallback: same [`CrashClass`] and either the same non-empty [`Self::guilty_frame`]
    ///   or at least 2 shared frames in [`Self::top_frames`].
    pub fn is_similar_to(&self, other: &Self) -> bool {
        if self.signature == other.signature {
            return true;
        }
        if self.class != other.class {
            return false;
        }
        if let (Some(a), Some(b)) = (&self.guilty_frame, &other.guilty_frame) {
            if a == b {
                return true;
            }
        }
        let shared = self
            .top_frames
            .iter()
            .filter(|f| other.top_frames.contains(f))
            .count();
        shared >= 2
    }
}

/// Stored, deduplicated Crash report (or netns lab failure) held by a Wire session (`crash:…`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrashReport {
    /// Stable handle (`crash:<12-hex>`).
    pub id: String,
    pub signature: String,
    pub title: String,
    pub class: CrashClass,
    pub outcome: CaseOutcomeKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub guilty_frame: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub top_frames: Vec<String>,
    pub corrupted: bool,
    pub suppressed: bool,
    pub lab: String,
    /// True only when `lab` is a disposable kernel oracle (QEMU); false for `netns` labs.
    pub kernel_oracle: bool,
    pub record_kind: CrashRecordKind,
    pub repro_hits: u32,
    pub repro_trials: u32,
    pub occurrences: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub original_case_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub minimized_case: Option<Case>,
    pub excerpt: String,
}

impl CrashReport {
    /// Construct a new [`CrashReport`] from a [`DetectedCrash`] on `lab`.
    pub fn from_detected(
        crash: &DetectedCrash,
        lab: impl Into<String>,
        kernel_oracle: bool,
        original_case_id: Option<String>,
        minimized_case: Option<Case>,
        repro_hits: u32,
        repro_trials: u32,
    ) -> Self {
        let short = crash
            .signature
            .strip_prefix("sig:")
            .unwrap_or(&crash.signature);
        let id = format!("crash:{}", &short[..short.len().min(12)]);
        Self {
            id,
            signature: crash.signature.clone(),
            title: crash.title.clone(),
            class: crash.class,
            outcome: crash.outcome,
            guilty_frame: crash.guilty_frame.clone(),
            top_frames: crash.top_frames.clone(),
            corrupted: crash.corrupted,
            suppressed: crash.suppressed,
            lab: lab.into(),
            kernel_oracle,
            record_kind: if kernel_oracle {
                CrashRecordKind::CrashReport
            } else {
                CrashRecordKind::LabFailure
            },
            repro_hits,
            repro_trials,
            occurrences: 1,
            original_case_id,
            minimized_case,
            excerpt: crash.excerpt.clone(),
        }
    }
}

/// Syzkaller-style kernel/target crash parser.
pub struct CrashDetector;

impl CrashDetector {
    /// Parse the first non-suppressed crash from `console_log` (or the first crash if all are
    /// suppressed, preserving `suppressed = true` so callers can audit why it was ignored).
    pub fn parse(console_log: &str, suppressions: &[&str]) -> Option<DetectedCrash> {
        let all = Self::parse_all(console_log, suppressions);
        all.iter()
            .find(|c| !c.suppressed)
            .cloned()
            .or_else(|| all.into_iter().next())
    }

    /// Parse every crash or warning banner found in `console_log`, in order of appearance.
    pub fn parse_all(console_log: &str, suppressions: &[&str]) -> Vec<DetectedCrash> {
        let lines: Vec<&str> = console_log.lines().collect();
        let mut out = Vec::new();
        let mut i = 0usize;
        while i < lines.len() {
            let cleaned = strip_ansi_and_dmesg_prefix(lines[i]);
            if let Some((class, raw_title)) = classify_banner(&cleaned) {
                let (crash, next_i) = parse_block(&lines, i, class, &raw_title, suppressions);
                out.push(crash);
                i = next_i.max(i + 1);
            } else {
                i += 1;
            }
        }
        out
    }
}

fn parse_block(
    lines: &[&str],
    start: usize,
    class: CrashClass,
    raw_title: &str,
    suppressions: &[&str],
) -> (DetectedCrash, usize) {
    let limit = (start + MAX_TRACE_LINES).min(lines.len());
    let mut in_trace = false;
    let mut saw_end_marker = false;
    let mut saw_corruption_hint = false;
    let mut certain_frames: Vec<String> = Vec::new();
    let mut uncertain_frames: Vec<String> = Vec::new();
    let mut access_kind: Option<&'static str> = None;
    let mut end_idx = start + 1;

    // Inspect the banner line itself for a trailing function name (e.g. `WARNING: ... at file:12 func+0x1/0x2`).
    if let Some((sym, uncertain)) = extract_inline_symbol(raw_title) {
        if !is_boilerplate_frame(&sym) {
            if uncertain {
                uncertain_frames.push(sym);
            } else {
                certain_frames.push(sym);
            }
        }
    }

    for (idx, raw) in lines.iter().enumerate().take(limit).skip(start + 1) {
        let clean = strip_ansi_and_dmesg_prefix(raw);
        let trimmed = clean.trim();

        // Stop if another independent crash banner starts after we already collected lines.
        if idx > start + 2 && classify_banner(trimmed).is_some() {
            break;
        }
        end_idx = idx + 1;

        if trimmed.contains("Read of size ") {
            access_kind = Some("Read");
        } else if trimmed.contains("Write of size ") {
            access_kind = Some("Write");
        }

        if trimmed.contains("<corrupted>") || trimmed.contains("truncated") || raw.contains('\0') {
            saw_corruption_hint = true;
        }

        if trimmed.starts_with("Call Trace:") || trimmed == "Call trace:" {
            in_trace = true;
            continue;
        }
        if trimmed.starts_with("---[ end trace")
            || trimmed
                .starts_with("==================================================================")
            || trimmed.starts_with("Kernel Offset:")
            || trimmed.starts_with("Rebooting in ")
        {
            saw_end_marker = true;
            break;
        }
        if in_trace {
            if trimmed.is_empty() || trimmed == "<TASK>" || trimmed == "</TASK>" {
                continue;
            }
            if let Some((sym, uncertain)) = parse_stack_frame(trimmed) {
                if !is_boilerplate_frame(&sym) {
                    let target = if uncertain {
                        &mut uncertain_frames
                    } else {
                        &mut certain_frames
                    };
                    if !target.contains(&sym) {
                        target.push(sym);
                    }
                }
            } else if trimmed.starts_with("RIP:")
                || trimmed.starts_with("RSP:")
                || trimmed.starts_with("Code:")
                || trimmed.starts_with("Modules linked in:")
                || trimmed.starts_with("Allocated by ")
                || trimmed.starts_with("Freed by ")
            {
                in_trace = false;
            }
        }
    }

    // Prefer certain frames; fall back to `?`-prefixed uncertain frames if no certain ones remain.
    let mut frames = certain_frames;
    for sym in uncertain_frames {
        if frames.len() >= TOP_FRAMES {
            break;
        }
        if !frames.contains(&sym) {
            frames.push(sym);
        }
    }
    frames.truncate(TOP_FRAMES);
    let guilty_frame = frames.first().cloned();

    let title = normalize_title(class, raw_title, access_kind, guilty_frame.as_deref());
    let suppressed = suppressions
        .iter()
        .any(|s| !s.is_empty() && title.to_ascii_lowercase().contains(&s.to_ascii_lowercase()));

    let corrupted = saw_corruption_hint
        || (class.expects_trace() && frames.is_empty())
        || (in_trace && !saw_end_marker && end_idx == lines.len());

    let signature = compute_signature(&title, &frames);
    let excerpt = build_excerpt(&lines[start..end_idx]);

    (
        DetectedCrash {
            class,
            outcome: class.outcome_kind(),
            title,
            guilty_frame,
            top_frames: frames,
            corrupted,
            suppressed,
            signature,
            excerpt,
        },
        end_idx,
    )
}

fn compute_signature(title: &str, top_frames: &[String]) -> String {
    let mut h = Sha256::new();
    h.update(title.as_bytes());
    h.update(b"\n");
    for f in top_frames {
        h.update(f.as_bytes());
        h.update(b"\n");
    }
    let digest = h.finalize();
    let hex: String = digest.iter().take(8).map(|b| format!("{b:02x}")).collect();
    format!("sig:{hex}")
}

fn build_excerpt(slice: &[&str]) -> String {
    let mut out = String::new();
    for line in slice {
        let clean = strip_ansi(line);
        let safe: String = clean
            .chars()
            .filter(|c| !c.is_control() || *c == '\t')
            .collect();
        if !out.is_empty() {
            if out.len() + 1 + safe.len() > MAX_EXCERPT_BYTES {
                break;
            }
            out.push('\n');
        } else if safe.len() > MAX_EXCERPT_BYTES {
            out.push_str(&safe[..floor_char_boundary(&safe, MAX_EXCERPT_BYTES)]);
            break;
        }
        out.push_str(&safe);
    }
    out
}

fn floor_char_boundary(s: &str, max: usize) -> usize {
    let mut idx = max.min(s.len());
    while idx > 0 && !s.is_char_boundary(idx) {
        idx -= 1;
    }
    idx
}

/// Remove ANSI CSI escape sequences from a single line.
fn strip_ansi(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' && chars.peek() == Some(&'[') {
            chars.next();
            for next in chars.by_ref() {
                if ('@'..='~').contains(&next) {
                    break;
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// Strip ANSI escapes, leading kernel `[ 12.345678]` timestamps, and optional `kernel:` prefix.
fn strip_ansi_and_dmesg_prefix(line: &str) -> String {
    let clean = strip_ansi(line);
    let mut s = clean.trim_start();
    if let Some(rest) = s.strip_prefix('[') {
        if let Some((inside, after)) = rest.split_once(']') {
            let trimmed = inside.trim();
            if !trimmed.is_empty()
                && trimmed
                    .chars()
                    .all(|c| c.is_ascii_digit() || c == '.' || c == ' ' || c == 'T')
            {
                s = after.trim_start();
            }
        }
    }
    if let Some(rest) = s.strip_prefix("kernel:") {
        s = rest.trim_start();
    }
    s.to_string()
}

fn classify_banner(line: &str) -> Option<(CrashClass, String)> {
    let s = line.trim();
    if s.is_empty() {
        return None;
    }
    if let Some(rest) = s.strip_prefix("BUG: KASAN:") {
        return Some((CrashClass::Kasan, format!("KASAN: {}", rest.trim())));
    }
    if let Some(rest) = s.strip_prefix("BUG: KMSAN:") {
        return Some((CrashClass::Kmsan, format!("KMSAN: {}", rest.trim())));
    }
    if let Some(rest) = s.strip_prefix("BUG: KCSAN:") {
        return Some((CrashClass::Kcsan, format!("KCSAN: {}", rest.trim())));
    }
    if let Some(rest) = s.strip_prefix("UBSAN:") {
        return Some((CrashClass::Ubsan, format!("UBSAN: {}", rest.trim())));
    }
    if s.contains("general protection fault") {
        return Some((CrashClass::Gpf, "general protection fault".into()));
    }
    if s.starts_with("BUG: kernel NULL pointer dereference")
        || s.starts_with("BUG: unable to handle kernel NULL pointer dereference")
    {
        return Some((
            CrashClass::NullDeref,
            "BUG: kernel NULL pointer dereference".into(),
        ));
    }
    if let Some(rest) = s.strip_prefix("Kernel panic - not syncing:") {
        return Some((CrashClass::Panic, format!("Kernel panic: {}", rest.trim())));
    }
    if s.starts_with("kernel BUG at ") {
        return Some((CrashClass::Bug, s.to_string()));
    }
    if s.starts_with("BUG: ") {
        return Some((CrashClass::Bug, s.to_string()));
    }
    if s.starts_with("WARNING: CPU:") || s.starts_with("WARNING: at ") {
        return Some((CrashClass::Warning, s.to_string()));
    }
    if s.contains("BUG: soft lockup") || s.contains("Watchdog detected hard LOCKUP") {
        return Some((CrashClass::Lockup, "watchdog: lockup".into()));
    }
    if s.contains("INFO: rcu_") && s.contains("stall") {
        return Some((CrashClass::RcuStall, "INFO: rcu stall".into()));
    }
    if s.starts_with("INFO: task ") && s.contains("blocked for more than") {
        return Some((CrashClass::HungTask, "INFO: hung task".into()));
    }
    if s.contains("AddressSanitizer:") || s.contains("UndefinedBehaviorSanitizer:") {
        return Some((CrashClass::UserCrash, s.to_string()));
    }
    None
}

fn normalize_title(
    class: CrashClass,
    raw_title: &str,
    access_kind: Option<&str>,
    guilty: Option<&str>,
) -> String {
    let base = match class {
        CrashClass::Kasan | CrashClass::Kmsan | CrashClass::Kcsan => {
            // Strip any existing `in <func>+0x...` tail so the normalized guilty frame wins cleanly.
            let prefix = raw_title
                .split_once(" in ")
                .map(|(head, _)| head.trim())
                .unwrap_or_else(|| raw_title.trim());
            match access_kind {
                Some(kind) if !prefix.contains(kind) => format!("{prefix} {kind}"),
                _ => prefix.to_string(),
            }
        }
        CrashClass::Ubsan => {
            // e.g. `UBSAN: shift-out-of-bounds in net/ipv4/tcp.c:123:4` -> `UBSAN: shift-out-of-bounds`
            raw_title
                .split_once(" in ")
                .map(|(head, _)| head.trim().to_string())
                .unwrap_or_else(|| raw_title.trim().to_string())
        }
        CrashClass::Warning => "WARNING".into(),
        CrashClass::Bug => {
            if raw_title.starts_with("kernel BUG at ") {
                "kernel BUG".into()
            } else {
                raw_title
                    .split_once(" in ")
                    .map(|(head, _)| head.trim().to_string())
                    .unwrap_or_else(|| raw_title.trim().to_string())
            }
        }
        CrashClass::Panic => {
            // Strip addresses/numbers that vary across runs.
            let stripped = strip_hex_addrs(raw_title);
            stripped.trim().to_string()
        }
        CrashClass::Gpf
        | CrashClass::NullDeref
        | CrashClass::Lockup
        | CrashClass::RcuStall
        | CrashClass::HungTask => raw_title.trim().to_string(),
        CrashClass::UserCrash => strip_hex_addrs(raw_title).trim().to_string(),
    };
    match guilty {
        Some(frame) if !base.ends_with(frame) => format!("{base} in {frame}"),
        _ => base,
    }
}

fn strip_hex_addrs(s: &str) -> String {
    let mut out = Vec::new();
    for tok in s.split_whitespace() {
        if tok.starts_with("0x") && tok.len() > 2 && tok[2..].chars().all(|c| c.is_ascii_hexdigit())
        {
            out.push("<addr>");
        } else {
            out.push(tok);
        }
    }
    out.join(" ")
}

fn extract_inline_symbol(banner: &str) -> Option<(String, bool)> {
    // Handles `KASAN: ... in ip_rcv_core+0x1a4/0x410` and `WARNING: ... at path:42 func+0x10/0x20`.
    for token in banner.split_whitespace().rev() {
        if let Some(sym) = parse_symbol_token(token) {
            return Some((sym, false));
        }
    }
    None
}

/// Parse one Linux kernel stack trace line into `(normalized_symbol, is_uncertain)`.
fn parse_stack_frame(line: &str) -> Option<(String, bool)> {
    let mut s = line.trim();
    let mut uncertain = false;
    if let Some(rest) = s.strip_prefix("? ") {
        uncertain = true;
        s = rest.trim_start();
    }
    // Strip optional `[<ffffffff81234567>] ` prefix.
    if let Some(rest) = s.strip_prefix("[<") {
        if let Some((_, after)) = rest.split_once(">]") {
            s = after.trim_start();
            if let Some(r) = s.strip_prefix("? ") {
                uncertain = true;
                s = r.trim_start();
            }
        }
    }
    // First whitespace-delimited token should look like `symbol+0x12/0x34`.
    let token = s.split_whitespace().next()?;
    let sym = parse_symbol_token(token)?;
    Some((sym, uncertain))
}

fn parse_symbol_token(token: &str) -> Option<String> {
    let (raw_sym, offset) = token.split_once('+')?;
    if !offset.starts_with("0x") {
        return None;
    }
    let sym = normalize_symbol(raw_sym);
    if sym.is_empty()
        || !sym
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.')
    {
        return None;
    }
    Some(sym)
}

/// Strip compiler-generated clone suffixes (`.constprop.0`, `.isra.0`, `.part.0`, `.cold`) so
/// identical kernel functions deduplicate across builds.
fn normalize_symbol(raw: &str) -> String {
    let mut s = raw.trim();
    for suffix in [".constprop.", ".isra.", ".part.", ".cold"] {
        if let Some((head, _)) = s.split_once(suffix) {
            s = head;
        }
    }
    s.to_string()
}

fn is_boilerplate_frame(sym: &str) -> bool {
    const EXACT: &[&str] = &[
        "show_stack",
        "print_report",
        "print_address_description",
        "report_bug",
        "handle_bug",
        "die",
        "die_addr",
        "oops_end",
        "panic",
        "__warn",
        "do_error_trap",
        "error_entry",
        "do_syscall_64",
        "kthread",
    ];
    const PREFIXES: &[&str] = &[
        "dump_stack",
        "kasan_",
        "__kasan_",
        "__asan_",
        "kmsan_",
        "__msan_",
        "kcsan_",
        "__tsan_",
        "ubsan_",
        "__ubsan_",
        "warn_slowpath",
        "exc_",
        "asm_exc_",
        "entry_SYSCALL_",
        "ret_from_fork",
        "__die",
    ];
    EXACT.contains(&sym) || PREFIXES.iter().any(|p| sym.starts_with(p))
}

// ── Case minimization & reliability verification ─────────────────────────────────────────────────

/// Oracle that runs a single [`Case`] against a disposable lab and returns any detected crash.
pub trait CrashOracle {
    fn run(
        &mut self,
        case: &Case,
    ) -> impl Future<Output = Result<Option<DetectedCrash>, String>> + Send;
}

/// Outcome of minimizing a crashing [`Case`] via step ddmin + operator undo.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MinimizedResult {
    pub case: Case,
    pub steps_removed: usize,
    pub ops_removed: usize,
    pub evaluations: usize,
}

/// Outcome of an N-of-M crash reliability check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ReliabilityResult {
    pub hits: u32,
    pub trials: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_crash: Option<DetectedCrash>,
}

/// Minimize `case` to the smallest valid [`Case`] that still reproduces a crash similar to
/// `target` (synthesis #11: step bisection followed by operator-undo minimization).
pub async fn minimize_case<O: CrashOracle>(
    oracle: &mut O,
    registry: &Registry,
    case: &Case,
    target: &DetectedCrash,
) -> Result<MinimizedResult, String> {
    let mut best = case.clone();
    let initial_steps = best.steps.len();
    let initial_ops = count_ops(&best);
    let mut evaluations = 0usize;

    // Phase 1: Delta-debugging (ddmin) over steps, always keeping at least 1 step.
    if best.steps.len() > 1 {
        let mut granularity = 2usize;
        while best.steps.len() > 1 {
            let n = best.steps.len();
            let chunk = n.div_ceil(granularity);
            let mut reduced = false;
            let mut start = 0usize;
            while start < n {
                let end = (start + chunk).min(n);
                let mut candidate_steps = Vec::with_capacity(n - (end - start));
                candidate_steps.extend_from_slice(&best.steps[..start]);
                candidate_steps.extend_from_slice(&best.steps[end..]);
                if !candidate_steps.is_empty() {
                    let mut candidate = best.clone();
                    candidate.steps = candidate_steps;
                    candidate.id.clear();
                    if candidate.seal(registry).is_ok() {
                        evaluations += 1;
                        if let Some(crash) = oracle.run(&candidate).await? {
                            if crash.is_similar_to(target) {
                                best = candidate;
                                granularity = (granularity - 1).max(2);
                                reduced = true;
                                break;
                            }
                        }
                    }
                }
                start = end;
            }
            if !reduced {
                if granularity >= best.steps.len() {
                    break;
                }
                granularity = (granularity * 2).min(best.steps.len());
            }
        }
    }

    // Phase 2: Undo individual mutation operators from each surviving step (back to front).
    for step_idx in 0..best.steps.len() {
        let mut op_idx = match &best.steps[step_idx] {
            Step::Send(s) => s.ops.len(),
            Step::Guest(_) => 0,
        };
        while op_idx > 0 {
            op_idx -= 1;
            let mut candidate = best.clone();
            if let Step::Send(s) = &mut candidate.steps[step_idx] {
                s.ops.remove(op_idx);
            }
            candidate.id.clear();
            if candidate.seal(registry).is_ok() {
                evaluations += 1;
                if let Some(crash) = oracle.run(&candidate).await? {
                    if crash.is_similar_to(target) {
                        best = candidate;
                    }
                }
            }
        }
    }

    let steps_removed = initial_steps.saturating_sub(best.steps.len());
    let ops_removed = initial_ops.saturating_sub(count_ops(&best));
    Ok(MinimizedResult {
        case: best,
        steps_removed,
        ops_removed,
        evaluations,
    })
}

/// Re-run `case` `trials` times (clamped to `1..=20`) to measure N-of-M crash reliability.
pub async fn verify_reliability<O: CrashOracle>(
    oracle: &mut O,
    case: &Case,
    target: &DetectedCrash,
    trials: u32,
) -> Result<ReliabilityResult, String> {
    let trials = trials.clamp(1, 20);
    let mut hits = 0u32;
    let mut last_crash = None;
    for _ in 0..trials {
        if let Some(crash) = oracle.run(case).await? {
            if crash.is_similar_to(target) {
                hits += 1;
                last_crash = Some(crash);
            }
        }
    }
    Ok(ReliabilityResult {
        hits,
        trials,
        last_crash,
    })
}

fn count_ops(case: &Case) -> usize {
    case.steps
        .iter()
        .map(|s| match s {
            Step::Send(send) => send.ops.len(),
            Step::Guest(_) => 0,
        })
        .sum()
}

#[cfg(test)]
mod tests {
    use super::*;
    use comb_wire::{Op, OpEntry, Seed, Value};

    const KASAN_LOG: &str = r#"
[   14.221004] ==================================================================
[   14.221412] BUG: KASAN: slab-out-of-bounds in ip_rcv_core+0x1a4/0x410
[   14.221801] Read of size 4 at addr ffff888012345678 by task ksoftirqd/0/14
[   14.222100] CPU: 0 PID: 14 Comm: ksoftirqd/0 Not tainted 6.8.0-kasan #1
[   14.222400] Call Trace:
[   14.222600]  <TASK>
[   14.222800]  dump_stack_lvl+0x48/0x70
[   14.223000]  print_report+0xcf/0x660
[   14.223200]  kasan_report+0xda/0x110
[   14.223400]  ip_rcv_core.constprop.0+0x1a4/0x410
[   14.223600]  ip_rcv+0x52/0x1e0
[   14.223800]  __netif_receive_skb_one_core+0x8f/0xa0
[   14.224000]  </TASK>
[   14.224500] ==================================================================
"#;

    #[test]
    fn parses_kasan_skips_boilerplate_and_deduplicates_across_builds() {
        let c1 = CrashDetector::parse(KASAN_LOG, &[]).expect("detect KASAN");
        assert_eq!(c1.class, CrashClass::Kasan);
        assert_eq!(c1.outcome, CaseOutcomeKind::Crash);
        assert_eq!(c1.guilty_frame.as_deref(), Some("ip_rcv_core"));
        assert_eq!(
            c1.top_frames,
            vec!["ip_rcv_core", "ip_rcv", "__netif_receive_skb_one_core"]
        );
        assert_eq!(c1.title, "KASAN: slab-out-of-bounds Read in ip_rcv_core");
        assert!(!c1.corrupted);
        assert!(!c1.suppressed);
        assert!(c1.signature.starts_with("sig:"));

        // Same bug with different address, offset, and `.isra.0` suffix must produce identical signature.
        let variant = KASAN_LOG
            .replace("ffff888012345678", "ffff888099990000")
            .replace(
                "ip_rcv_core.constprop.0+0x1a4/0x410",
                "ip_rcv_core.isra.0+0x1bc/0x420",
            );
        let c2 = CrashDetector::parse(&variant, &[]).expect("detect variant");
        assert_eq!(c1.signature, c2.signature);
        assert!(c1.is_similar_to(&c2));
    }

    #[test]
    fn parses_ubsan_warning_and_rcu_stall_with_correct_outcomes() {
        let log = r#"
[   20.001] WARNING: CPU: 1 PID: 88 at net/netfilter/nf_conntrack_core.c:1204 nf_conntrack_in+0x92/0x340
[   20.002] Call Trace:
[   20.003]  __warn+0x81/0x130
[   20.004]  nf_conntrack_in+0x92/0x340
[   20.005]  ipv4_conntrack_in+0x1c/0x30
[   20.006] ---[ end trace 0000000000000001 ]---
[   45.100] rcu: INFO: rcu_sched self-detected stall on CPU
[   45.101] Call Trace:
[   45.102]  tcp_v4_rcv+0x120/0x900
[   45.103] ---[ end trace 0000000000000002 ]---
"#;
        let all = CrashDetector::parse_all(log, &[]);
        assert_eq!(all.len(), 2);
        assert_eq!(all[0].class, CrashClass::Warning);
        assert_eq!(all[0].outcome, CaseOutcomeKind::Warn);
        assert_eq!(all[0].title, "WARNING in nf_conntrack_in");
        assert_eq!(all[1].class, CrashClass::RcuStall);
        assert_eq!(all[1].outcome, CaseOutcomeKind::Hang);
        assert_eq!(all[1].guilty_frame.as_deref(), Some("tcp_v4_rcv"));
    }

    #[test]
    fn flags_corrupted_truncated_report_and_respects_suppressions() {
        let truncated = "[ 1.0] BUG: KASAN: use-after-free in skb_release_data+0x10/0x20\n\
                         [ 1.1] Call Trace:\n\
                         [ 1.2]  dump_stack_lvl+0x10/0x20\n";
        let c = CrashDetector::parse(truncated, &[]).expect("parse truncated");
        assert!(
            c.corrupted,
            "truncated trace without end marker must be flagged"
        );

        let suppressed = CrashDetector::parse(KASAN_LOG, &["slab-out-of-bounds"]).unwrap();
        assert!(suppressed.suppressed);
    }

    #[test]
    fn netns_crash_becomes_lab_failure_not_kernel_crash_report() {
        let c = CrashDetector::parse(KASAN_LOG, &[]).unwrap();
        let netns = CrashReport::from_detected(&c, "netns-basic", false, None, None, 1, 1);
        assert_eq!(netns.record_kind, CrashRecordKind::LabFailure);
        assert!(!netns.kernel_oracle);

        let qemu = CrashReport::from_detected(&c, "qemu-kasan", true, None, None, 3, 3);
        assert_eq!(qemu.record_kind, CrashRecordKind::CrashReport);
        assert!(qemu.kernel_oracle);
        assert!(qemu.id.starts_with("crash:"));
    }

    struct MockOracle {
        crash: DetectedCrash,
        /// Triggers only when some step contains a `pin` op on `ipv4.ihl`.
        flaky_every: Option<usize>,
        calls: usize,
    }

    impl CrashOracle for MockOracle {
        async fn run(&mut self, case: &Case) -> Result<Option<DetectedCrash>, String> {
            self.calls += 1;
            let has_trigger = case.steps.iter().any(|s| match s {
                Step::Send(send) => send
                    .ops
                    .iter()
                    .any(|e| matches!(&e.op, Op::Pin { path, .. } if path == "ipv4.ihl")),
                Step::Guest(_) => false,
            });
            if !has_trigger {
                return Ok(None);
            }
            if let Some(every) = self.flaky_every {
                if !self.calls.is_multiple_of(every) {
                    return Ok(None);
                }
            }
            Ok(Some(self.crash.clone()))
        }
    }

    #[tokio::test]
    async fn minimizes_steps_and_operators_and_checks_reliability() {
        let reg = Registry::standard();
        let mut frame = vec![2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1, 0x08, 0x00];
        frame.extend_from_slice(&[
            0x45, 0, 0, 28, 0, 1, 0, 0, 64, 1, 0, 0, 10, 9, 0, 1, 10, 9, 0, 2, 8, 0, 0, 0, 0, 1, 0,
            1,
        ]);
        let seed = Seed::new("ethernet", &frame);
        let noise_op = OpEntry {
            op: Op::Set {
                path: "ipv4.ttl".into(),
                value: Value::Uint(32),
            },
            reason: Some("noise".into()),
            from: None,
        };
        let trigger_op = OpEntry {
            op: Op::Pin {
                path: "ipv4.ihl".into(),
                value: Some(2),
                delta: None,
            },
            reason: Some("trigger".into()),
            from: None,
        };
        let mut case = Case::new(vec![seed])
            .send(0, vec![noise_op.clone()], 0)
            .send(0, vec![noise_op.clone(), trigger_op, noise_op.clone()], 0)
            .send(0, vec![noise_op], 0);
        case.seal(&reg).unwrap();

        let target = CrashDetector::parse(KASAN_LOG, &[]).unwrap();
        let mut oracle = MockOracle {
            crash: target.clone(),
            flaky_every: None,
            calls: 0,
        };
        let min = minimize_case(&mut oracle, &reg, &case, &target)
            .await
            .unwrap();
        assert_eq!(min.case.steps.len(), 1);
        assert_eq!(min.steps_removed, 2);
        assert_eq!(min.ops_removed, 4);
        match &min.case.steps[0] {
            Step::Send(s) => {
                assert_eq!(s.ops.len(), 1);
                assert!(matches!(&s.ops[0].op, Op::Pin { path, .. } if path == "ipv4.ihl"));
            }
            Step::Guest(_) => panic!("expected send step"),
        }

        // Reliability: 3/3 on deterministic oracle, 1/3 on flaky (every 3rd) oracle.
        let rel = verify_reliability(&mut oracle, &min.case, &target, 3)
            .await
            .unwrap();
        assert_eq!(rel.hits, 3);
        assert_eq!(rel.trials, 3);

        let mut flaky = MockOracle {
            crash: target.clone(),
            flaky_every: Some(3),
            calls: 0,
        };
        let rel_flaky = verify_reliability(&mut flaky, &min.case, &target, 3)
            .await
            .unwrap();
        assert_eq!(rel_flaky.hits, 1);
        assert_eq!(rel_flaky.trials, 3);
    }
}
