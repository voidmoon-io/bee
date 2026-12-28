//! Background jobs (harness-factory 02): `bash` with `background: true` starts its command and
//! returns a job id at once; `job_wait`, `job_read` and `job_kill` act on the job in later calls.
//! A wait costs one step however long it blocks, and a read returns only what is new, so a long
//! scan or build no longer costs a retry (and a re-read of the whole context) per timeout.
//!
//! A job's child is spawned through the foreground path (`exec::spawn_background_with_cwd`): the same
//! hardened command, the same per-call cgroup under the tool scope, the same environment. Only its
//! owner differs — the job's task instead of the call. A job ends with its session
//! ([`JobTable::kill_all`], run before the scopes are torn down), with the table's last owner, and
//! with bee itself (a parent-death signal).
//!
//! What follows from a job outliving the call that started it:
//! - its kernel audit events are drained into whichever call is open when they are read;
//! - a policy reload (a grant) needs an empty tool scope, so it is refused while a job runs;
//! - in a `[policy.http]` session its proxy credential is the starting call's, revoked when that
//!   call ends, so later traffic through the proxy is refused;
//! - jobs live in this process only: a resumed durable session has none, and reports an old job
//!   id as gone.

use std::collections::VecDeque;
use std::os::unix::process::ExitStatusExt;
use std::process::ExitStatus;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::Deserialize;
use serde_json::json;
use tokio::sync::watch;

use crate::provider::{Provenance, ToolCall, ToolSchema};
use crate::sandbox::Sandbox;
use crate::tools::exec::{self, GroupKiller};
use crate::tools::{Tool, ToolResult, ToolStream};
use crate::transcript::DEFAULT_OUTPUT_CAP;

/// The job tools, registered with `bash`.
pub const JOB_TOOLS: &[&str] = &["job_wait", "job_read", "job_kill"];
/// Jobs that may run at once in one session.
pub const MAX_RUNNING_JOBS: usize = 4;
/// The longest one `job_wait` blocks. The call's own deadline (the episode's wall clock, or the
/// REPL's per-call timeout) still bounds it.
pub const MAX_WAIT_SECS: u64 = 3600;
/// Finished jobs kept for reading; the oldest finished one goes first.
const MAX_KEPT_JOBS: usize = 16;
/// Room a `job_read` page leaves under the output cap for its status lines.
const PAGE_HEADROOM: usize = 1024;
/// How long `job_kill` waits for the killed job to be reaped.
const KILL_WAIT: Duration = Duration::from_secs(2);

static NEXT_JOB: AtomicU64 = AtomicU64::new(1);

/// Sizes a [`JobTable`] works within.
#[derive(Debug, Clone, Copy)]
pub struct JobLimits {
    /// Jobs running at once.
    pub running: usize,
    /// Bytes of output one `job_read` returns at most.
    pub page: usize,
    /// Bytes of each job's stdout kept: the latest this many (and up to a quarter more).
    pub retain_stdout: usize,
    /// Bytes of each job's stderr kept.
    pub retain_stderr: usize,
}

impl Default for JobLimits {
    fn default() -> Self {
        JobLimits {
            running: MAX_RUNNING_JOBS,
            page: DEFAULT_OUTPUT_CAP - PAGE_HEADROOM,
            retain_stdout: 1 << 20,
            retain_stderr: 256 << 10,
        }
    }
}

/// One session's background jobs. Shared by its `bash` and job tools through [`crate::tools::ToolDeps`];
/// a subagent gets a table of its own.
pub struct JobTable {
    limits: JobLimits,
    inner: Mutex<Inner>,
}

#[derive(Default)]
struct Inner {
    jobs: VecDeque<Arc<Job>>,
    closed: bool,
}

impl Default for JobTable {
    fn default() -> Self {
        JobTable::new(JobLimits::default())
    }
}

impl std::fmt::Debug for JobTable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JobTable")
            .field("limits", &self.limits)
            .finish_non_exhaustive()
    }
}

struct Job {
    id: String,
    /// The `bash` call that started it, so its full output is recorded as that call's.
    #[cfg_attr(not(feature = "findings"), allow(dead_code))]
    call: ToolCall,
    started: Instant,
    killer: GroupKiller,
    state: Arc<Mutex<JobState>>,
    done: watch::Receiver<bool>,
    task: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

#[derive(Default)]
struct JobState {
    stdout: Output,
    stderr: Output,
    exit: Option<Result<ExitStatus, String>>,
    ended: Option<Instant>,
    killed: bool,
    /// The receipt holding the job's full output, once it has ended and been recorded.
    #[cfg_attr(not(feature = "findings"), allow(dead_code))]
    receipt: Option<Result<String, String>>,
}

/// One pipe's output: a window of the latest bytes, and how far `job_read` has got.
#[derive(Default)]
struct Output {
    buf: Vec<u8>,
    /// The absolute offset of `buf[0]`; bytes before it were not kept.
    base: u64,
    /// The absolute offset the next `job_read` starts at.
    cursor: u64,
    retain: usize,
}

impl Output {
    fn new(retain: usize) -> Self {
        Output {
            retain,
            ..Output::default()
        }
    }

    fn end(&self) -> u64 {
        self.base + self.buf.len() as u64
    }

    fn push(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
        // Trim in batches, so a steady writer does not move the window on every chunk.
        if self.buf.len() > self.retain + self.retain / 4 {
            let drop = self.buf.len() - self.retain;
            self.buf.drain(..drop);
            self.base += drop as u64;
        }
    }

    /// Bytes not yet returned by `job_read` that are still kept.
    fn pending(&self) -> u64 {
        self.end() - self.cursor.max(self.base)
    }

    /// The next page of at most `budget` bytes, cut on a character boundary, and how many unread
    /// bytes were discarded before they could be read. A trailing partial character is held back
    /// while more output can still complete it.
    fn page(&mut self, budget: usize, ended: bool) -> (String, u64) {
        let lost = self.base.saturating_sub(self.cursor);
        self.cursor = self.cursor.max(self.base);
        let start = (self.cursor - self.base) as usize;
        let end = self.buf.len().min(start + budget);
        let slice = &self.buf[start..end];
        let more_coming = end < self.buf.len() || !ended;
        let take = match std::str::from_utf8(slice) {
            Err(e) if e.error_len().is_none() && more_coming && e.valid_up_to() > 0 => {
                e.valid_up_to()
            }
            // Nothing whole fits: hand back the fragment rather than make no progress.
            Err(e) if e.error_len().is_none() && more_coming && end == self.buf.len() => {
                e.valid_up_to()
            }
            _ => slice.len(),
        };
        self.cursor += take as u64;
        (String::from_utf8_lossy(&slice[..take]).into_owned(), lost)
    }

    /// Everything kept, for the receipt.
    #[cfg_attr(not(feature = "findings"), allow(dead_code))]
    fn kept(&self) -> String {
        String::from_utf8_lossy(&self.buf).into_owned()
    }
}

impl JobState {
    fn output(&mut self, kind: ToolStream) -> &mut Output {
        match kind {
            ToolStream::Stdout => &mut self.stdout,
            ToolStream::Stderr => &mut self.stderr,
        }
    }
}

/// Where a job stands, as the tools report it.
enum Status {
    Running,
    Exited(ExitStatus),
    Failed,
}

impl Job {
    fn status(&self) -> Status {
        match &lock(&self.state).exit {
            None => Status::Running,
            Some(Ok(status)) => Status::Exited(*status),
            Some(Err(_)) => Status::Failed,
        }
    }

    fn running(&self) -> bool {
        !*self.done.borrow()
    }

    /// One line saying where the job stands.
    fn describe(&self) -> String {
        let (elapsed, finished) = {
            let state = lock(&self.state);
            let elapsed = state
                .ended
                .unwrap_or_else(Instant::now)
                .duration_since(self.started)
                .as_secs();
            let finished = match &state.exit {
                None => None,
                Some(Err(e)) => Some(format!("job {} failed after {elapsed}s: {e}", self.id)),
                Some(Ok(status)) => {
                    let how = match (status.code(), status.signal()) {
                        (Some(code), _) => format!("exited with code {code}"),
                        (None, Some(sig)) if state.killed => format!("was killed (signal {sig})"),
                        (None, Some(sig)) => format!("was terminated by signal {sig}"),
                        (None, None) => "ended".to_string(),
                    };
                    Some(format!("job {} {how} after {elapsed}s", self.id))
                }
            };
            (elapsed, finished)
        };
        if let Some(line) = finished {
            return line;
        }
        if let Some(stopped) = self.killer.stopped_state() {
            if stopped.leader_stopped {
                let detail = match stopped.leader_signal {
                    Some(sig) => format!("by {}", stop_signal_name(sig)),
                    None => "state T".to_string(),
                };
                return format!(
                    "job {} is stopped ({detail}, {elapsed}s so far; use job_kill to terminate)",
                    self.id
                );
            }
            let procs = if stopped.stopped_count == 1 {
                "1 process in this job is".to_string()
            } else {
                format!("{} processes in this job are", stopped.stopped_count)
            };
            return format!(
                "job {} is running ({elapsed}s so far; warning: {procs} stopped in state T — \
                 the job may be blocked on a signal or terminal; use job_kill to terminate)",
                self.id
            );
        }
        format!("job {} is running ({elapsed}s so far)", self.id)
    }

    fn kill(&self) -> std::io::Result<()> {
        let mut state = lock(&self.state);
        // The group is not signalled once the job is reaped: its pid may since have been reused.
        if state.exit.is_some() {
            return Ok(());
        }
        state.killed = true;
        self.killer.kill()
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn stop_signal_name(sig: i32) -> String {
    match sig {
        libc::SIGSTOP => "SIGSTOP".to_string(),
        libc::SIGTSTP => "SIGTSTP".to_string(),
        libc::SIGTTIN => "SIGTTIN".to_string(),
        libc::SIGTTOU => "SIGTTOU".to_string(),
        other => format!("signal {other}"),
    }
}

/// Wait until `job` exits or its leader enters a stopped state (`T`/`t`). Event-driven via
/// `done` + `SIGCHLD` with no polling.
async fn wait_until_done_or_stopped(job: &Job, done: &mut watch::Receiver<bool>) {
    let mut sigchld = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::child()).ok();
    loop {
        if *done.borrow() || job.killer.is_leader_stopped() {
            return;
        }
        if let Some(chld) = sigchld.as_mut() {
            let exited = tokio::select! {
                _ = done.wait_for(|ended| *ended) => true,
                _ = chld.recv() => false,
            };
            if exited {
                return;
            }
        } else {
            let _ = done.wait_for(|ended| *ended).await;
            return;
        }
    }
}

impl JobTable {
    pub fn new(limits: JobLimits) -> Self {
        JobTable {
            limits,
            inner: Mutex::default(),
        }
    }

    /// Snapshot each known job's `(id, short_status)` for checkpoint reference catalogs and live
    /// staleness detection without mutating any output cursors.
    pub fn status_snapshots(&self) -> Vec<(String, String)> {
        let inner = lock(&self.inner);
        inner
            .jobs
            .iter()
            .map(|job| {
                let status = match job.status() {
                    Status::Running => "running".to_string(),
                    Status::Exited(es) => match (es.code(), es.signal()) {
                        (Some(code), _) => format!("exited({code})"),
                        (None, Some(sig)) => format!("signal({sig})"),
                        (None, None) => "ended".to_string(),
                    },
                    Status::Failed => "failed".to_string(),
                };
                (job.id.clone(), status)
            })
            .collect()
    }

    /// Wait up to `grace` for `id` to finish; if it finishes in time, return a foreground-style
    /// [`ToolResult`] with its output and exit code, otherwise hand it off to run in the
    /// background with any partial output printed so far (advancing its cursor so a later
    /// `job_read` returns only new output).
    pub async fn wait_or_handoff(&self, id: &str, grace: Duration) -> Result<ToolResult, String> {
        let job = self.get(id)?;
        let mut done = job.done.clone();
        let _ = tokio::time::timeout(grace, wait_until_done_or_stopped(&job, &mut done)).await;

        let ended = !job.running();
        let mut state = lock(&job.state);
        let (out, out_lost) = state.stdout.page(self.limits.page, ended);
        let (err, err_lost) = state
            .stderr
            .page(self.limits.page.saturating_sub(out.len()), ended);
        let remaining = state.stdout.pending() + state.stderr.pending();
        let exit = state.exit.clone();
        drop(state);

        if ended {
            let mut text = String::new();
            text.push_str(&out);
            if !err.is_empty() {
                if !text.is_empty() && !text.ends_with('\n') {
                    text.push('\n');
                }
                text.push_str("[stderr]\n");
                text.push_str(&err);
            }
            let (is_error, exit_code) = match exit {
                Some(Ok(es)) => {
                    if es.success() {
                        (false, es.code())
                    } else {
                        if !text.is_empty() && !text.ends_with('\n') {
                            text.push('\n');
                        }
                        if let Some(code) = es.code() {
                            text.push_str(&format!("[exit code: {code}]"));
                            (true, Some(code))
                        } else if let Some(sig) = es.signal() {
                            text.push_str(&format!("[killed by signal {sig}]"));
                            (true, None)
                        } else {
                            text.push_str("[exited non-zero]");
                            (true, None)
                        }
                    }
                }
                Some(Err(e)) => {
                    if !text.is_empty() && !text.ends_with('\n') {
                        text.push('\n');
                    }
                    text.push_str(&format!("[failed: {e}]"));
                    (true, None)
                }
                None => (false, Some(0)),
            };
            let mut res = if is_error {
                ToolResult::error(text)
            } else {
                ToolResult::ok(text)
            };
            res.exit_code = exit_code;
            res.data = Some(serde_json::json!({
                "handed_off": false,
                "job_id": id,
                "exit_code": exit_code,
            }));
            return Ok(res.with_provenance(Provenance::Child));
        }

        // Still running after `grace`: hand off cleanly to background job tracking.
        let mut text = format!(
            "[still running after {}s; handed off to background job {id}. Use `job_wait` \
             {{\"id\": \"{id}\", \"timeout_secs\": N}}, `job_read`, or `job_kill` — do not \
             re-run the command.]\n",
            grace.as_secs()
        );
        if !out.is_empty() {
            text.push_str(&out);
        }
        if !err.is_empty() {
            if !text.ends_with('\n') {
                text.push('\n');
            }
            text.push_str("[stderr]\n");
            text.push_str(&err);
        }
        if out_lost + err_lost > 0 {
            if !text.ends_with('\n') {
                text.push('\n');
            }
            text.push_str(&format!(
                "[{} bytes were discarded before handoff]\n",
                out_lost + err_lost
            ));
        }
        if remaining > 0 {
            if !text.ends_with('\n') {
                text.push('\n');
            }
            text.push_str(&format!(
                "[{remaining} more bytes are waiting; call job_read]\n"
            ));
        }
        let mut res = ToolResult::ok(text).with_provenance(Provenance::Child);
        res.data = Some(serde_json::json!({
            "handed_off": true,
            "job_id": id,
            "grace_secs": grace.as_secs(),
        }));
        Ok(res)
    }

    /// Start `program` as a background job of `sandbox`, for the `bash` call made with `arguments`.
    /// Returns the job id.
    pub fn start(
        &self,
        arguments: serde_json::Value,
        sandbox: &Sandbox,
        program: &str,
        args: &[String],
    ) -> Result<String, String> {
        self.start_in_cwd(arguments, sandbox, program, args, None)
    }

    /// [`start`](Self::start), optionally starting the background child in `cwd`.
    pub fn start_in_cwd(
        &self,
        arguments: serde_json::Value,
        sandbox: &Sandbox,
        program: &str,
        args: &[String],
        cwd: Option<std::path::PathBuf>,
    ) -> Result<String, String> {
        if sandbox.is_batch_slot() {
            return Err(
                "a background job cannot start inside a batch or codemode script: its \
                        slot ends with the call. Start it as a direct `bash` call."
                    .into(),
            );
        }
        let mut inner = lock(&self.inner);
        if inner.closed {
            return Err("the session is ending; no new background job can start".into());
        }
        let running = inner.jobs.iter().filter(|j| j.running()).count();
        if running >= self.limits.running {
            return Err(format!(
                "{running} background jobs are already running (the limit is {}). Wait for one \
                 with `job_wait`, or stop one with `job_kill`.",
                self.limits.running
            ));
        }
        let child = exec::spawn_background_with_cwd(sandbox, program, args, cwd)
            .map_err(|e| e.to_string())?;
        let id = format!(
            "job-{}-{}",
            std::process::id(),
            NEXT_JOB.fetch_add(1, Ordering::Relaxed)
        );
        let state = Arc::new(Mutex::new(JobState {
            stdout: Output::new(self.limits.retain_stdout),
            stderr: Output::new(self.limits.retain_stderr),
            ..JobState::default()
        }));
        let (done_tx, done) = watch::channel(false);
        let killer = child.killer();
        let task_state = state.clone();
        let task = tokio::spawn(async move {
            let sink_state = task_state.clone();
            let result = child
                .run(move |kind, bytes| lock(&sink_state).output(kind).push(bytes))
                .await;
            {
                let mut s = lock(&task_state);
                s.exit = Some(result.map_err(|e| e.to_string()));
                s.ended = Some(Instant::now());
            }
            let _ = done_tx.send(true);
        });
        let call = ToolCall {
            id: sandbox
                .call_context()
                .map_or_else(|| id.clone(), |c| c.call_id.clone()),
            name: "bash".into(),
            arguments,
            signature: None,
        };
        inner.jobs.push_back(Arc::new(Job {
            id: id.clone(),
            call,
            started: Instant::now(),
            killer,
            state,
            done,
            task: Mutex::new(Some(task)),
        }));
        // Forget the oldest finished jobs beyond the bound; running ones are never forgotten.
        while inner.jobs.len() > MAX_KEPT_JOBS {
            match inner.jobs.iter().position(|j| !j.running()) {
                Some(i) => {
                    inner.jobs.remove(i);
                }
                None => break,
            }
        }
        Ok(id)
    }

    fn get(&self, id: &str) -> Result<Arc<Job>, String> {
        lock(&self.inner)
            .jobs
            .iter()
            .find(|j| j.id == id)
            .cloned()
            .ok_or_else(|| {
                format!(
                    "no job `{id}` in this session: it is gone. Jobs end with the session that \
                     started them, and a resumed session does not resume them; finished jobs \
                     beyond the last {MAX_KEPT_JOBS} are forgotten."
                )
            })
    }

    /// How job `id` ended, or `None` while it runs. `Err`: this session has no such job.
    pub fn ended(&self, id: &str) -> Result<Option<String>, String> {
        let job = self.get(id)?;
        Ok((!job.running()).then(|| job.describe()))
    }

    /// Turns true when job `id` ends, and closes if the job is dropped.
    pub fn done(&self, id: &str) -> Result<watch::Receiver<bool>, String> {
        Ok(self.get(id)?.done.clone())
    }

    /// Kill every job and refuse new ones: the session is ending. Synchronous, so a session's
    /// `Drop` can run it before its scopes are torn down.
    pub fn kill_all(&self) {
        let jobs: Vec<Arc<Job>> = {
            let mut inner = lock(&self.inner);
            inner.closed = true;
            inner.jobs.iter().cloned().collect()
        };
        for job in jobs {
            if let Err(e) = job.kill() {
                eprintln!("bee: background job {} could not be killed: {e}", job.id);
            }
            if let Some(task) = lock(&job.task).take() {
                task.abort();
            }
        }
    }

    /// [`kill_all`](Self::kill_all), then wait (bounded) until each job's tree is reaped and its
    /// cgroup removed.
    pub async fn shutdown(&self) {
        let jobs: Vec<Arc<Job>> = {
            let mut inner = lock(&self.inner);
            inner.closed = true;
            inner.jobs.iter().cloned().collect()
        };
        let mut tasks = Vec::new();
        for job in &jobs {
            if let Err(e) = job.kill() {
                eprintln!("bee: background job {} could not be killed: {e}", job.id);
            }
            if let Some(task) = lock(&job.task).take() {
                tasks.push(task);
            }
        }
        for task in tasks {
            if tokio::time::timeout(KILL_WAIT, task).await.is_err() {
                eprintln!("bee: a background job did not end within {KILL_WAIT:?} of its kill");
            }
        }
    }

    /// The `job_read` page for `id`: output new since the last read, at most one page long. Once
    /// the job has ended its full output is recorded in `evidence`, when the session keeps receipts.
    fn read(&self, id: &str, evidence: &Evidence) -> Result<ToolResult, String> {
        let job = self.get(id)?;
        let ended = !job.running();
        let receipt = if ended { receipt(&job, evidence) } else { None };
        let head = job.describe();
        let mut state = lock(&job.state);
        let (out, out_lost) = state.stdout.page(self.limits.page, ended);
        let (err, err_lost) = state
            .stderr
            .page(self.limits.page.saturating_sub(out.len()), ended);
        let remaining = state.stdout.pending() + state.stderr.pending();
        drop(state);
        let mut text = format!("[{head}]\n");
        if out.is_empty() && err.is_empty() {
            text.push_str("[no new output]\n");
        }
        text.push_str(&out);
        if !err.is_empty() {
            if !out.is_empty() && !out.ends_with('\n') {
                text.push('\n');
            }
            text.push_str("[stderr]\n");
            text.push_str(&err);
        }
        if !text.ends_with('\n') {
            text.push('\n');
        }
        if out_lost + err_lost > 0 {
            text.push_str(&format!(
                "[{} bytes were discarded before they were read: only the latest output is kept]\n",
                out_lost + err_lost
            ));
        }
        if remaining > 0 {
            text.push_str(&format!(
                "[{remaining} more bytes are waiting; call job_read again]\n"
            ));
        }
        if let Some(line) = receipt {
            text.push_str(&line);
        }
        // The page is the job's own stdout and stderr: untrusted child bytes (019 P1).
        Ok(ToolResult::ok(text).with_provenance(Provenance::Child))
    }
}

/// The receipt store a job's full output is recorded in. Without `findings` there is none.
#[cfg(feature = "findings")]
pub type Evidence = Option<crate::evidence::EvidenceStore>;
#[cfg(not(feature = "findings"))]
pub type Evidence = Option<std::convert::Infallible>;

/// The line naming the receipt of an ended job's full output, recording it on first use. `None`
/// when the session keeps no receipts.
#[cfg(feature = "findings")]
fn receipt(job: &Job, evidence: &Evidence) -> Option<String> {
    let store = evidence.as_ref()?;
    let mut state = lock(&job.state);
    if state.receipt.is_none() {
        let mut text = state.stdout.kept();
        let stderr = state.stderr.kept();
        if !stderr.is_empty() {
            text.push_str("\n[stderr]\n");
            text.push_str(&stderr);
        }
        let dropped = state.stdout.base + state.stderr.base;
        if dropped > 0 {
            text = format!(
                "[the first {dropped} bytes of output were not kept; this is the rest]\n{text}"
            );
        }
        let (code, failed) = match &state.exit {
            Some(Ok(status)) => (status.code(), !status.success()),
            _ => (None, true),
        };
        // Recorded as child output, so `receipt_get` frames it as untrusted too.
        let result = crate::transcript::tool_result_from_output(text, code, failed, usize::MAX)
            .with_provenance(Provenance::Child);
        state.receipt = Some(store.record(&job.call, &result).map_err(|e| e.to_string()));
    }
    Some(match state.receipt.as_ref()? {
        Ok(id) => format!("[full output of this job: receipt {id}]\n"),
        Err(e) => format!("[the full output could not be recorded as a receipt: {e}]\n"),
    })
}

#[cfg(not(feature = "findings"))]
fn receipt(_job: &Job, _evidence: &Evidence) -> Option<String> {
    None
}

impl Drop for JobTable {
    /// The last owner of a table kills its jobs: no job outlives every tool that could reach it.
    fn drop(&mut self) {
        self.kill_all();
    }
}

/// The outcome of a wait or a kill, as a tool result: the exit code when the job has ended.
fn status_result(job: &Job, extra: &str) -> ToolResult {
    let pending = {
        let state = lock(&job.state);
        state.stdout.pending() + state.stderr.pending()
    };
    let mut text = job.describe();
    text.push('.');
    if pending > 0 {
        text.push_str(&format!(
            " {pending} bytes of output are unread; job_read returns them."
        ));
    }
    text.push_str(extra);
    let mut result = ToolResult::ok(text);
    match job.status() {
        Status::Running => {}
        Status::Exited(status) => {
            result.exit_code = status.code();
            result.is_error = !status.success() && !lock(&job.state).killed;
        }
        Status::Failed => result.is_error = true,
    }
    result
}

#[derive(Deserialize)]
struct IdArgs {
    id: String,
}

#[derive(Deserialize)]
struct WaitArgs {
    id: String,
    timeout_secs: u64,
}

fn id_schema(name: &str, description: &str, extra: Option<serde_json::Value>) -> ToolSchema {
    let mut properties = json!({
        "id": { "type": "string", "description": "The job id `bash` returned." }
    });
    let mut required = vec!["id"];
    if let Some(timeout) = extra {
        properties["timeout_secs"] = timeout;
        required.push("timeout_secs");
    }
    ToolSchema {
        name: name.to_string(),
        description: description.to_string(),
        parameters: json!({
            "type": "object",
            "properties": properties,
            "required": required,
        }),
    }
}

/// `job_wait(id, timeout_secs)`: block until the job ends or the time runs out — one step however
/// long it waits.
pub struct JobWait(pub Arc<JobTable>);
/// `job_read(id)`: the job's output since the previous `job_read`, at most one output cap long.
pub struct JobRead(pub Arc<JobTable>, pub Evidence);
/// `job_kill(id)`: kill the job's whole process tree.
pub struct JobKill(pub Arc<JobTable>);

#[async_trait::async_trait]
impl Tool for JobWait {
    fn name(&self) -> &'static str {
        "job_wait"
    }

    fn effect_class(&self) -> crate::tools::EffectClass {
        crate::tools::EffectClass::SessionControl
    }

    /// The wait it was asked for, plus slack, so the session's ordinary per-call limit (often 30s)
    /// cannot cut short the "one long wait" the schema promises (#203).
    fn call_timeout(&self, arguments: &serde_json::Value, base: Duration) -> Duration {
        let wait = arguments
            .get("timeout_secs")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0)
            .min(MAX_WAIT_SECS);
        base.max(Duration::from_secs(wait.saturating_add(5)))
    }

    fn schema(&self) -> ToolSchema {
        id_schema(
            "job_wait",
            "Wait for a background job (started by `bash` with `background: true`) to end, for at \
             most `timeout_secs`. Returns as soon as it ends, with its exit code, when its leader \
             becomes stopped, or when the time runs out (reporting whether the job is running or \
             has stopped processes). One call however long it waits: prefer one long wait to many \
             short ones. Does not return output; use job_read.",
            Some(json!({
                "type": "integer",
                "minimum": 0,
                "maximum": MAX_WAIT_SECS,
                "description": "Longest wait, in seconds."
            })),
        )
    }

    async fn call(&self, arguments: serde_json::Value, _sandbox: &Sandbox) -> ToolResult {
        let args: WaitArgs = match serde_json::from_value(arguments) {
            Ok(a) => a,
            Err(e) => return ToolResult::invalid_args("job_wait", e),
        };
        let job = match self.0.get(&args.id) {
            Ok(job) => job,
            Err(e) => return ToolResult::error(e),
        };
        let limit = Duration::from_secs(args.timeout_secs.min(MAX_WAIT_SECS));
        let mut done = job.done.clone();
        let _ = tokio::time::timeout(limit, wait_until_done_or_stopped(&job, &mut done)).await;
        status_result(&job, "")
    }
}

#[async_trait::async_trait]
impl Tool for JobRead {
    fn name(&self) -> &'static str {
        "job_read"
    }

    fn effect_class(&self) -> crate::tools::EffectClass {
        crate::tools::EffectClass::SessionControl
    }

    fn schema(&self) -> ToolSchema {
        id_schema(
            "job_read",
            "Read a background job's output produced since your previous job_read of it, and \
             whether it is still running or stopped. Never repeats output. A page is at most one \
             tool result long; when more is waiting it says how many bytes remain.",
            None,
        )
    }

    async fn call(&self, arguments: serde_json::Value, _sandbox: &Sandbox) -> ToolResult {
        let args: IdArgs = match serde_json::from_value(arguments) {
            Ok(a) => a,
            Err(e) => return ToolResult::invalid_args("job_read", e),
        };
        let table = self.0.clone();
        // Without `findings` there is no store, and the empty `Option` is `Copy`.
        #[allow(clippy::clone_on_copy)]
        let evidence = self.1.clone();
        // Recording the receipt writes to disk.
        match tokio::task::spawn_blocking(move || table.read(&args.id, &evidence)).await {
            Ok(Ok(result)) => result,
            Ok(Err(e)) => ToolResult::error(e),
            Err(e) => ToolResult::error(format!("job_read: {e}")),
        }
    }
}

#[async_trait::async_trait]
impl Tool for JobKill {
    fn name(&self) -> &'static str {
        "job_kill"
    }

    fn effect_class(&self) -> crate::tools::EffectClass {
        crate::tools::EffectClass::SessionControl
    }

    fn schema(&self) -> ToolSchema {
        id_schema(
            "job_kill",
            "Kill a background job and every process it started. Its output so far stays \
             readable with job_read.",
            None,
        )
    }

    async fn call(&self, arguments: serde_json::Value, _sandbox: &Sandbox) -> ToolResult {
        let args: IdArgs = match serde_json::from_value(arguments) {
            Ok(a) => a,
            Err(e) => return ToolResult::invalid_args("job_kill", e),
        };
        let job = match self.0.get(&args.id) {
            Ok(job) => job,
            Err(e) => return ToolResult::error(e),
        };
        if !job.running() {
            return status_result(&job, " It had already ended; nothing was killed.");
        }
        if let Err(e) = job.kill() {
            return ToolResult::error(format!("job_kill {}: {e}", job.id));
        }
        let mut done = job.done.clone();
        if tokio::time::timeout(KILL_WAIT, done.wait_for(|ended| *ended))
            .await
            .is_err()
        {
            return ToolResult::error(format!(
                "job {} was signalled but has not been reaped after {}s",
                job.id,
                KILL_WAIT.as_secs()
            ));
        }
        status_result(&job, "")
    }
}
