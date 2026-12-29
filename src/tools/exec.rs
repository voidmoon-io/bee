//! Bounded subprocess I/O with one owner for the child and its cancellation cleanup.

use crate::sandbox::Sandbox;
use crate::tools::{ToolOutputSink, ToolResult, ToolStream};
use std::io;
use std::marker::PhantomData;
use std::path::PathBuf;
use std::process::{ExitStatus, Stdio};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::process::{Child, ChildStderr, ChildStdin, ChildStdout, Command};

const CLEANUP_TIMEOUT: Duration = Duration::from_secs(1);
/// After the child leader has exited and its process group / session / cgroup have been killed,
/// stop waiting on an idle pipe still held open by an escaped process (for example a double-forked
/// `setsid` daemon in host mode without a cgroup).
const POST_EXIT_PIPE_IDLE: Duration = Duration::from_millis(200);
/// Hard upper bound on post-exit pipe draining so a continuously writing escaped process cannot
/// keep a finished foreground call or `job_kill` open indefinitely.
const POST_EXIT_PIPE_MAX: Duration = Duration::from_millis(500);
/// Minimum interval between forwarded live output updates per pipe (10 Hz cap).
pub const STREAM_MIN_INTERVAL: Duration = Duration::from_millis(100);
/// Maximum bytes buffered for one live output line before discarding until the next newline.
pub const STREAM_LINE_MAX_BYTES: usize = 4096;
// 200 normalized findings at 4 KiB each fit comfortably. Raw reports need more space;
// this is a protocol limit, independent of the small model-facing tool-result cap.
#[cfg(any(feature = "scanners", feature = "gitlog"))]
const SCANNER_OUTPUT_CAP: usize = 8 * 1024 * 1024;

/// Where a child's cleanup failure is reported: the sandbox's cleanup state, which refuses every
/// later spawn once set ([`Sandbox::check_cleanup`]).
type CleanupReport = std::sync::Arc<std::sync::Mutex<Option<String>>>;

fn lock<T>(mutex: &std::sync::Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// The three operations cleanup performs on a child's tree, behind pointers so a test can stand in
/// for the kernel: record a group signal instead of sending it, hold a blocking step open, and
/// replace cgroupfs (which needs root).
#[derive(Clone, Copy)]
struct TreeOps {
    /// SIGKILL the process group with this id.
    kill_group: fn(i32) -> io::Result<()>,
    /// Kill everything in the invocation cgroup.
    kill_cgroup: fn(&std::path::Path) -> io::Result<()>,
    /// Remove the invocation cgroup tree once it is empty.
    remove: fn(&std::path::Path) -> io::Result<()>,
}

const TREE_OPS: TreeOps = TreeOps {
    kill_group: kill_process_group,
    kill_cgroup,
    remove: remove_cgroup_tree,
};

/// A cgroup removal that [`ChildOwner::cleanup_async`] handed to a blocking thread. The thread
/// owns the removal from then on; this is how it and the owner agree on who reports a failure.
#[derive(Default)]
struct DetachedRemoval {
    /// The removal returned.
    done: bool,
    /// The owner stopped waiting, so the thread reports its own failure.
    abandoned: bool,
    /// A failure nobody has reported yet.
    failure: Option<String>,
}

struct ChildOwner<'a> {
    child: Child,
    pgid: i32,
    cgroup: Option<PathBuf>,
    ops: TreeOps,
    report: CleanupReport,
    /// A foreground child borrows the sandbox until it has exited, which keeps the enforcement
    /// engine alive for as long as the child can run. A background job's child is `'static`: the
    /// session kills its jobs before it tears its scopes down ([`crate::tools::job::JobTable`]).
    sandbox: PhantomData<&'a Sandbox>,
    /// The process group was sent SIGKILL. Set in the same synchronous step as the `kill`, never
    /// after an await, so a cancelled future cannot make `Drop` signal the group a second time.
    signaled: bool,
    /// The group leader has been reaped, so `pgid` no longer belongs to this child: once the
    /// group is empty the kernel may hand the id to an unrelated process group. No group signal
    /// is sent from then on. Shared with [`GroupKiller`], which holds the lock across its own
    /// `kill` so it cannot interleave with the reap.
    reaped: std::sync::Arc<std::sync::Mutex<bool>>,
    /// `cgroup.kill` was written. A write cancelled mid-flight is simply repeated: the cgroup path
    /// is this invocation's own, so unlike the group signal it cannot reach anything else.
    cgroup_killed: bool,
    /// Set once the child is reaped, the cgroup confirmed empty and its removal handed to a
    /// blocking thread. `Drop` then waits for that thread and touches the tree no more.
    removal: Option<std::sync::Arc<std::sync::Mutex<DetachedRemoval>>>,
    finished: bool,
}

/// Snapshot of stopped processes inside a running background job's process tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct StoppedSummary {
    /// Whether the job's leader process itself is stopped (`T`/`t`).
    pub(crate) leader_stopped: bool,
    /// Number of stopped processes in the job's process tree (including the leader if stopped).
    pub(crate) stopped_count: usize,
    /// Signal that stopped the leader, if reported by `waitid(WSTOPPED)` (e.g. `SIGSTOP`).
    pub(crate) leader_signal: Option<i32>,
}

/// A parsed subset of Linux `/proc/<pid>/stat` fields used for session/descendant cleanup and
/// stopped-process detection.
#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ProcStat {
    pid: i32,
    state: char,
    ppid: i32,
    pgrp: i32,
    sid: i32,
    starttime: u64,
}

#[cfg(target_os = "linux")]
fn parse_proc_stat(pid: i32, content: &str) -> Option<ProcStat> {
    // Field 2 is `(comm)`, which may contain spaces or parentheses; anchor at the last `)`.
    let (_, rest) = content.rsplit_once(')')?;
    let mut fields = rest.split_ascii_whitespace();
    let state = fields.next()?.chars().next()?;
    let ppid = fields.next()?.parse::<i32>().ok()?;
    let pgrp = fields.next()?.parse::<i32>().ok()?;
    let sid = fields.next()?.parse::<i32>().ok()?;
    // Fields 3..=6 (`state`, `ppid`, `pgrp`, `sid`) were consumed above; skip fields 7..=21
    // (15 items) to reach field 22 (`starttime`).
    let starttime = fields.nth(15)?.parse::<u64>().ok()?;
    Some(ProcStat {
        pid,
        state,
        ppid,
        pgrp,
        sid,
        starttime,
    })
}

#[cfg(target_os = "linux")]
fn read_proc_stat(pid: i32) -> Option<ProcStat> {
    let content = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    parse_proc_stat(pid, &content)
}

#[cfg(target_os = "linux")]
fn read_all_proc_stats() -> Vec<ProcStat> {
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return Vec::new();
    };
    let mut stats = Vec::new();
    for entry in entries.flatten() {
        let Some(name) = entry
            .file_name()
            .to_str()
            .and_then(|s| s.parse::<i32>().ok())
        else {
            continue;
        };
        if name > 0 {
            if let Some(stat) = read_proc_stat(name) {
                stats.push(stat);
            }
        }
    }
    stats
}

/// All processes in the unreaped job rooted at `leader_pid`: the leader itself, every process
/// sharing its session (`sid == leader_pid`), and every monotonic descendant (`starttime >= parent`)
/// even if it called `setpgid` or `setsid`. Never includes `self_pid` or any process in `self_sid`.
#[cfg(target_os = "linux")]
fn job_tree_entries(
    entries: &[ProcStat],
    leader_pid: i32,
    self_pid: i32,
    self_sid: i32,
) -> Vec<ProcStat> {
    if leader_pid <= 0 || leader_pid == self_pid || leader_pid == self_sid {
        return Vec::new();
    }
    let mut visited = std::collections::HashSet::new();
    let mut queue = std::collections::VecDeque::new();
    let mut result = Vec::new();

    for &entry in entries {
        if entry.pid == self_pid || entry.sid == self_sid {
            continue;
        }
        if (entry.pid == leader_pid || entry.sid == leader_pid) && visited.insert(entry.pid) {
            queue.push_back(entry);
            result.push(entry);
        }
    }

    while let Some(parent) = queue.pop_front() {
        for &entry in entries {
            if entry.pid == self_pid || entry.sid == self_sid {
                continue;
            }
            if entry.ppid == parent.pid
                && entry.starttime >= parent.starttime
                && visited.insert(entry.pid)
            {
                queue.push_back(entry);
                result.push(entry);
            }
        }
    }

    result
}

#[cfg(target_os = "linux")]
fn current_sid() -> i32 {
    // SAFETY: `getsid(0)` queries the calling process's own session id with no side effects.
    unsafe { libc::getsid(0) }
}

/// Non-leader live PIDs in the unreaped job's session or descendant tree.
#[cfg(target_os = "linux")]
fn collect_job_tree_pids(leader_pid: i32) -> Vec<i32> {
    let self_pid = std::process::id() as i32;
    let self_sid = current_sid();
    let entries = read_all_proc_stats();
    job_tree_entries(&entries, leader_pid, self_pid, self_sid)
        .into_iter()
        .filter(|entry| entry.pid != leader_pid && !matches!(entry.state, 'Z' | 'X'))
        .map(|entry| entry.pid)
        .collect()
}

/// Collect PIDs listed across `cgroup.procs` in `root` and any nested cgroups (bounded like
/// [`remove_cgroup_tree`]).
#[cfg(target_os = "linux")]
fn cgroup_tree_pids(root: &std::path::Path) -> Vec<i32> {
    let mut dirs = vec![root.to_path_buf()];
    let mut index = 0;
    while index < dirs.len() {
        if let Ok(entries) = std::fs::read_dir(&dirs[index]) {
            for entry in entries.flatten() {
                if entry.file_type().is_ok_and(|t| t.is_dir()) && dirs.len() < 256 {
                    dirs.push(entry.path());
                }
            }
        }
        index += 1;
    }
    let mut pids = Vec::new();
    for dir in dirs {
        if let Ok(procs) = std::fs::read_to_string(dir.join("cgroup.procs")) {
            for line in procs.lines() {
                if let Ok(pid) = line.trim().parse::<i32>() {
                    if pid > 0 {
                        pids.push(pid);
                    }
                }
            }
        }
    }
    pids
}

/// Peek whether our direct child `pid` is currently stopped via `waitid(WSTOPPED | WNOWAIT)`,
/// returning the stop signal number if so.
fn leader_stop_signal(pid: i32) -> Option<i32> {
    // SAFETY: `siginfo_t` is plain data; zeroed is what `waitid` leaves when nothing matched.
    let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
    // SAFETY: `info` is valid and writable; `WNOWAIT` inspects without consuming wait state.
    let rc = unsafe {
        libc::waitid(
            libc::P_PID,
            pid as libc::id_t,
            &mut info,
            libc::WSTOPPED | libc::WNOHANG | libc::WNOWAIT,
        )
    };
    if rc != 0 {
        return None;
    }
    // SAFETY: `waitid` succeeded; `si_pid` is zero when no stop state is pending.
    let si_pid = unsafe { info.si_pid() };
    if si_pid != pid {
        return None;
    }
    if info.si_code == libc::CLD_STOPPED || info.si_code == libc::CLD_TRAPPED {
        // SAFETY: `si_code` is `CLD_STOPPED`/`CLD_TRAPPED`, so `si_status` holds the stop signal.
        Some(unsafe { info.si_status() })
    } else {
        None
    }
}

/// SIGKILL the process group `pgid` leads, plus on Linux every process in its session or
/// monotonic descendant tree (catching grandchildren that called `setpgid` or `setsid`).
/// Only valid while the leader is unreaped so `pgid` cannot be recycled as a pid, pgid, or sid.
fn kill_process_group(pgid: i32) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    let pre_kill_targets = collect_job_tree_pids(pgid);

    // SAFETY: `setsid()` established a dedicated session and process group led by this unreaped
    // child (`pgid == sid == pid`).
    if unsafe { libc::kill(-pgid, libc::SIGKILL) } != 0 {
        let error = io::Error::last_os_error();
        if error.raw_os_error() != Some(libc::ESRCH) {
            return Err(error);
        }
    }

    #[cfg(target_os = "linux")]
    {
        for pid in pre_kill_targets {
            // SAFETY: `pid` was verified to belong to this unreaped job's session or monotonic
            // descendant tree (and neither bee's own pid nor bee's session).
            unsafe {
                let _ = libc::kill(pid, libc::SIGKILL);
            }
        }
        // Catch any process forked into the session between the pre-kill snapshot and `kill(-pgid)`.
        for pid in collect_job_tree_pids(pgid) {
            // SAFETY: same as above.
            unsafe {
                let _ = libc::kill(pid, libc::SIGKILL);
            }
        }
    }

    Ok(())
}

fn kill_cgroup(path: &std::path::Path) -> io::Result<()> {
    std::fs::write(path.join("cgroup.kill"), "1")
}

/// Whether `error` says the cgroup entry is no longer there. `ENOENT` is the usual answer; kernfs
/// answers `ENODEV` for a file of a cgroup that is being removed while it is read.
fn already_gone(error: &io::Error) -> bool {
    error.kind() == io::ErrorKind::NotFound || error.raw_os_error() == Some(libc::ENODEV)
}

/// Whether the invocation cgroup at `path` has no process left. A cgroup that no longer exists
/// has none: the kernel refuses to remove a populated one.
fn cgroup_is_empty(path: &std::path::Path) -> io::Result<bool> {
    match std::fs::read_to_string(path.join("cgroup.events")) {
        Ok(events) => Ok(events.lines().any(|line| line == "populated 0")),
        Err(error) if already_gone(&error) => Ok(true),
        Err(error) => Err(error),
    }
}

/// Whether our direct child `pid` has exited, without reaping it. A child that was already reaped
/// has exited.
fn has_exited(pid: i32) -> io::Result<bool> {
    // SAFETY: `siginfo_t` is plain data; zeroed is the value `waitid` leaves when nothing changed.
    let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
    // SAFETY: `info` is a valid, writable `siginfo_t`. `WNOWAIT` leaves the child waitable.
    let rc = unsafe {
        libc::waitid(
            libc::P_PID,
            pid as libc::id_t,
            &mut info,
            libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
        )
    };
    if rc != 0 {
        let error = io::Error::last_os_error();
        return match error.raw_os_error() {
            Some(libc::ECHILD) => Ok(true),
            _ => Err(error),
        };
    }
    // SAFETY: `waitid` succeeded, so the `si_pid` member is initialised (zero: still running).
    Ok(unsafe { info.si_pid() } != 0)
}

/// Wait until our direct child `pid` has exited, leaving it a zombie. Cancel-safe.
async fn exited_unreaped(pid: i32) -> io::Result<()> {
    // Subscribe before the first check so an exit between the check and the await still wakes us.
    let mut sigchld = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::child())?;
    loop {
        if has_exited(pid)? {
            return Ok(());
        }
        sigchld.recv().await;
    }
}

impl ChildOwner<'_> {
    /// A handle that kills this child's tree from outside the task that owns it.
    fn killer(&self) -> GroupKiller {
        GroupKiller {
            pgid: self.pgid,
            kill_group: self.ops.kill_group,
            reaped: self.reaped.clone(),
            cgroup: self.cgroup.clone(),
        }
    }

    /// SIGKILL the process group, once, and only while the leader is unreaped.
    fn signal_group(&mut self) -> io::Result<()> {
        if self.signaled {
            return Ok(());
        }
        let reaped = lock(&self.reaped);
        if !*reaped {
            (self.ops.kill_group)(self.pgid)?;
        }
        drop(reaped);
        self.signaled = true;
        Ok(())
    }

    /// Reap the leader if it has exited. Every reap goes through here, under the lock
    /// [`GroupKiller`] signals under.
    fn try_reap(&mut self) -> io::Result<Option<ExitStatus>> {
        let mut reaped = lock(&self.reaped);
        let status = self.child.try_wait()?;
        *reaped |= status.is_some();
        Ok(status)
    }

    /// Wait for the leader to exit, kill what is left of its group, then reap it.
    ///
    /// Writers the child left behind can hold the output pipes open, so the group is killed as
    /// soon as the leader exits. That signal has to go out while the leader is still a zombie:
    /// until it is reaped its pid, and with it the group id, cannot be reused.
    async fn wait(&mut self) -> io::Result<ExitStatus> {
        exited_unreaped(self.pgid).await?;
        self.signal_group()?;
        loop {
            if let Some(status) = self.try_reap()? {
                return Ok(status);
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    }

    fn signal(&mut self) -> io::Result<()> {
        self.signal_group()?;
        if !self.cgroup_killed {
            if let Some(path) = &self.cgroup {
                (self.ops.kill_cgroup)(path)?;
            }
            self.cgroup_killed = true;
        }
        Ok(())
    }

    async fn signal_async(&mut self) -> io::Result<()> {
        // Synchronous, and recorded before the await below: see `signaled`.
        self.signal_group()?;
        if !self.cgroup_killed {
            if let Some(path) = self.cgroup.clone() {
                let kill = self.ops.kill_cgroup;
                // Cancellation point. `cgroup_killed` stays false, so `Drop` writes it again.
                tokio::task::spawn_blocking(move || kill(&path))
                    .await
                    .map_err(io::Error::other)??;
            }
            self.cgroup_killed = true;
        }
        Ok(())
    }

    async fn cleanup_async(&mut self) -> io::Result<()> {
        if self.finished {
            return Ok(());
        }
        self.signal_async().await?;
        let deadline = Instant::now() + CLEANUP_TIMEOUT;
        loop {
            let reaped = self.try_reap()?.is_some();
            let empty = match self.cgroup.clone() {
                Some(path) => tokio::task::spawn_blocking(move || cgroup_is_empty(&path))
                    .await
                    .map_err(io::Error::other)??,
                None => true,
            };
            if reaped && empty {
                break;
            }
            if Instant::now() >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "child cleanup could not confirm exit",
                ));
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        if let Some(path) = self.cgroup.clone() {
            // The child is reaped and the cgroup confirmed empty; all that is left is removal, and
            // the blocking thread owns it from here. Record that before the await, which is a
            // cancellation point (a call deadline, a job's `task.abort()`): `Drop` must not read
            // or remove a tree another thread is in the middle of removing.
            let state = std::sync::Arc::new(std::sync::Mutex::new(DetachedRemoval::default()));
            self.removal = Some(state.clone());
            let remove = self.ops.remove;
            let report = self.report.clone();
            let result = tokio::task::spawn_blocking(move || {
                let result = remove(&path);
                let mut state = lock(&state);
                state.done = true;
                if let Err(error) = &result {
                    if state.abandoned {
                        *lock(&report) = Some(error.to_string());
                    } else {
                        state.failure = Some(error.to_string());
                    }
                }
                result
            })
            .await;
            // The removal returned and nobody abandoned it, so this path reports its outcome; on
            // failure `Drop` retries synchronously, as it does for any other cleanup error.
            self.removal = None;
            result.map_err(io::Error::other)??;
        }
        self.finished = true;
        Ok(())
    }

    /// Wait, bounded, for a removal that `cleanup_async` handed off, without touching the tree.
    /// Past the bound the removal is abandoned: its thread then reports its own failure.
    fn settle_detached(
        removal: &std::sync::Mutex<DetachedRemoval>,
        deadline: Instant,
    ) -> io::Result<()> {
        loop {
            let mut state = lock(removal);
            if state.done || Instant::now() >= deadline {
                state.abandoned = true;
                return match state.failure.take() {
                    Some(failure) => Err(io::Error::other(failure)),
                    None => Ok(()),
                };
            }
            drop(state);
            std::thread::sleep(Duration::from_millis(2));
        }
    }

    fn cleanup(&mut self) -> io::Result<()> {
        if self.finished {
            return Ok(());
        }
        let deadline = Instant::now() + CLEANUP_TIMEOUT;
        if let Some(removal) = self.removal.take() {
            Self::settle_detached(&removal, deadline)?;
            self.finished = true;
            return Ok(());
        }
        self.signal()?;
        // Drop cannot await. Bounded synchronous cleanup retains the borrowed sandbox (and its
        // enforcement engine) until the child has exited, including when an outer future cancels.
        loop {
            let reaped = self.try_reap()?.is_some();
            let empty = match &self.cgroup {
                Some(path) => cgroup_is_empty(path)?,
                None => true,
            };
            if reaped && empty {
                break;
            }
            if Instant::now() >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "child cleanup could not confirm exit",
                ));
            }
            std::thread::sleep(Duration::from_millis(2));
        }
        if let Some(path) = &self.cgroup {
            (self.ops.remove)(path)?;
        }
        self.finished = true;
        Ok(())
    }
}

/// Remove the invocation cgroup `root` and the cgroups beneath it, deepest first.
///
/// Idempotent: an entry that is already gone counts as removed. Anything else (a cgroup that is
/// still populated, a permission error) is an error.
pub(crate) fn remove_cgroup_tree(root: &std::path::Path) -> io::Result<()> {
    fn gone<T>(result: io::Result<T>) -> io::Result<Option<T>> {
        match result {
            Ok(value) => Ok(Some(value)),
            Err(error) if already_gone(&error) => Ok(None),
            Err(error) => Err(error),
        }
    }
    let mut paths = vec![root.to_path_buf()];
    let mut index = 0;
    while index < paths.len() {
        let Some(entries) = gone(std::fs::read_dir(&paths[index]))? else {
            index += 1;
            continue;
        };
        for entry in entries {
            let Some(entry) = gone(entry)? else { continue };
            let Some(file_type) = gone(entry.file_type())? else {
                continue;
            };
            if file_type.is_dir() {
                if paths.len() >= 256 {
                    return Err(io::Error::other(
                        "invocation cgroup tree exceeds cleanup bound",
                    ));
                }
                paths.push(entry.path());
            }
        }
        index += 1;
    }
    for path in paths.iter().rev() {
        gone(std::fs::remove_dir(path))?;
    }
    Ok(())
}

impl Drop for ChildOwner<'_> {
    fn drop(&mut self) {
        if self.finished {
            return;
        }
        let res = match tokio::runtime::Handle::try_current() {
            Ok(handle) if handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread => {
                tokio::task::block_in_place(|| self.cleanup())
            }
            _ => self.cleanup(),
        };
        if let Err(error) = res {
            *lock(&self.report) = Some(error.to_string());
        }
    }
}

struct Capture {
    /// The first bytes of the stream, up to the head share of the cap.
    bytes: Vec<u8>,
    /// When the capture keeps a tail: the stream's last bytes past `bytes`, bounded. Empty otherwise.
    tail: std::collections::VecDeque<u8>,
    total: usize,
}

impl Capture {
    /// Bytes the stream produced that neither `bytes` nor `tail` kept.
    fn omitted(&self) -> usize {
        self.total - self.bytes.len() - self.tail.len()
    }

    /// The kept bytes as text: the head, then — when the middle was dropped — a marker and the tail.
    fn text(&self) -> String {
        let mut text = String::from_utf8_lossy(&self.bytes).into_owned();
        let omitted = self.omitted();
        let (a, b) = self.tail.as_slices();
        let mut tail = [a, b].concat();
        if omitted > 0 {
            // Drop UTF-8 continuation bytes the cut left at the front, and the partial line after
            // them when a line break is near, so the tail starts cleanly.
            let skip = tail.iter().take_while(|&&b| b & 0xC0 == 0x80).count();
            tail.drain(..skip);
            if let Some(p) = tail.iter().take(256).position(|&b| b == b'\n') {
                tail.drain(..=p);
            }
            let omitted = self.total - self.bytes.len() - tail.len();
            if !text.is_empty() && !text.ends_with('\n') {
                text.push('\n');
            }
            text.push_str(&format!(
                "[… {omitted} bytes cut from the middle of {} …]\n",
                self.total
            ));
        }
        text.push_str(&String::from_utf8_lossy(&tail));
        text
    }
}

/// Bounded line-tail state for throttled live output forwarding.
struct LineTail {
    buf: Vec<u8>,
    overflow: bool,
    pending: Option<String>,
    last_emit: Option<Instant>,
    min_interval: Duration,
}

impl LineTail {
    fn new(min_interval: Duration) -> Self {
        LineTail {
            buf: Vec::new(),
            overflow: false,
            pending: None,
            last_emit: None,
            min_interval,
        }
    }

    fn finish_line(&mut self) {
        if self.buf.last() == Some(&b'\r') {
            self.buf.pop();
        }
        if !self.buf.is_empty() {
            let text = String::from_utf8_lossy(&self.buf);
            let safe = crate::safe_text::safe_line(&text);
            if !safe.is_empty() {
                self.pending = Some(safe.into_owned());
            }
            self.buf.clear();
        }
        self.overflow = false;
    }

    fn push(&mut self, bytes: &[u8]) {
        for &b in bytes {
            if b == b'\n' {
                self.finish_line();
            } else if !self.overflow {
                if self.buf.len() < STREAM_LINE_MAX_BYTES {
                    self.buf.push(b);
                } else {
                    self.overflow = true;
                }
            }
        }
    }

    fn maybe_emit(&mut self, kind: ToolStream, sink: &ToolOutputSink<'_>) {
        if self.pending.is_some()
            && self
                .last_emit
                .is_none_or(|t| t.elapsed() >= self.min_interval)
        {
            if let Some(line) = self.pending.take() {
                sink(kind, &line);
                self.last_emit = Some(Instant::now());
            }
        }
    }

    fn next_wake(&self) -> Option<Instant> {
        self.pending
            .as_ref()
            .and_then(|_| self.last_emit.map(|t| t + self.min_interval))
    }

    fn flush_eof(&mut self, kind: ToolStream, sink: &ToolOutputSink<'_>) {
        self.finish_line();
        if let Some(line) = self.pending.take() {
            sink(kind, &line);
        }
    }
}

/// Read `pipe` to EOF, keeping at most `cap` bytes. With `tail_cap == 0` those are the first `cap`
/// bytes; otherwise the first `cap - tail_cap` and the last `tail_cap`, so a long run's ending —
/// its error, summary or final status — survives the cut.
async fn drain(
    pipe: impl AsyncRead + Unpin,
    cap: usize,
    tail_cap: usize,
    reject_overflow: bool,
    stream: Option<(ToolStream, &ToolOutputSink<'_>)>,
    exited: Option<tokio::sync::watch::Receiver<bool>>,
) -> io::Result<Capture> {
    drain_with_interval(
        pipe,
        cap,
        tail_cap,
        reject_overflow,
        stream,
        STREAM_MIN_INTERVAL,
        exited,
    )
    .await
}

async fn drain_with_interval(
    mut pipe: impl AsyncRead + Unpin,
    cap: usize,
    tail_cap: usize,
    reject_overflow: bool,
    stream: Option<(ToolStream, &ToolOutputSink<'_>)>,
    min_interval: Duration,
    mut exited: Option<tokio::sync::watch::Receiver<bool>>,
) -> io::Result<Capture> {
    let tail_cap = tail_cap.min(cap);
    let head_cap = cap - tail_cap;
    let mut output = Capture {
        bytes: Vec::new(),
        tail: std::collections::VecDeque::new(),
        total: 0,
    };
    let mut chunk = [0; 8192];
    let mut tail = stream.map(|_| LineTail::new(min_interval));
    // `(idle_deadline, hard_deadline)` once the leader has exited and its tree has been signalled.
    let mut post_exit: Option<(tokio::time::Instant, tokio::time::Instant)> = None;
    loop {
        if post_exit.is_none() && exited.as_ref().is_some_and(|rx| *rx.borrow()) {
            let now = tokio::time::Instant::now();
            post_exit = Some((now + POST_EXIT_PIPE_IDLE, now + POST_EXIT_PIPE_MAX));
        }

        let wake = match (stream, tail.as_ref()) {
            (Some(_), Some(t)) => t.next_wake().map(tokio::time::Instant::from_std),
            _ => None,
        };
        let exit_limit = post_exit.map(|(idle, hard)| idle.min(hard));

        let n = match (wake, exit_limit) {
            (_, Some(limit)) => {
                if let Some(w) = wake.filter(|&w| w < limit) {
                    tokio::select! {
                        biased;
                        res = pipe.read(&mut chunk) => res?,
                        () = tokio::time::sleep_until(w) => {
                            if let (Some((kind, sink)), Some(t)) = (stream, tail.as_mut()) {
                                t.maybe_emit(kind, sink);
                            }
                            continue;
                        }
                    }
                } else {
                    tokio::select! {
                        biased;
                        res = pipe.read(&mut chunk) => res?,
                        () = tokio::time::sleep_until(limit) => {
                            if let (Some((kind, sink)), Some(t)) = (stream, tail.as_mut()) {
                                t.flush_eof(kind, sink);
                            }
                            return Ok(output);
                        }
                    }
                }
            }
            (Some(w), None) => {
                if let Some(rx) = exited.as_mut() {
                    tokio::select! {
                        res = pipe.read(&mut chunk) => res?,
                        () = tokio::time::sleep_until(w) => {
                            if let (Some((kind, sink)), Some(t)) = (stream, tail.as_mut()) {
                                t.maybe_emit(kind, sink);
                            }
                            continue;
                        }
                        changed = rx.changed() => {
                            if changed.is_ok() && *rx.borrow() {
                                let now = tokio::time::Instant::now();
                                post_exit = Some((now + POST_EXIT_PIPE_IDLE, now + POST_EXIT_PIPE_MAX));
                            }
                            continue;
                        }
                    }
                } else {
                    tokio::select! {
                        res = pipe.read(&mut chunk) => res?,
                        () = tokio::time::sleep_until(w) => {
                            if let (Some((kind, sink)), Some(t)) = (stream, tail.as_mut()) {
                                t.maybe_emit(kind, sink);
                            }
                            continue;
                        }
                    }
                }
            }
            (None, None) => {
                if let Some(rx) = exited.as_mut() {
                    tokio::select! {
                        res = pipe.read(&mut chunk) => res?,
                        changed = rx.changed() => {
                            if changed.is_ok() && *rx.borrow() {
                                let now = tokio::time::Instant::now();
                                post_exit = Some((now + POST_EXIT_PIPE_IDLE, now + POST_EXIT_PIPE_MAX));
                            }
                            continue;
                        }
                    }
                } else {
                    pipe.read(&mut chunk).await?
                }
            }
        };
        if n == 0 {
            if let (Some((kind, sink)), Some(t)) = (stream, tail.as_mut()) {
                t.flush_eof(kind, sink);
            }
            return Ok(output);
        }
        if let Some((idle, _)) = &mut post_exit {
            *idle = tokio::time::Instant::now() + POST_EXIT_PIPE_IDLE;
        }
        output.total = output.total.saturating_add(n);
        if reject_overflow && output.total > cap {
            return Err(io::Error::new(
                io::ErrorKind::FileTooLarge,
                "subprocess protocol output exceeds byte limit",
            ));
        }
        let keep = n.min(head_cap.saturating_sub(output.bytes.len()));
        output.bytes.extend_from_slice(&chunk[..keep]);
        if tail_cap > 0 && keep < n {
            output.tail.extend(&chunk[keep..n]);
            let excess = output.tail.len().saturating_sub(tail_cap);
            output.tail.drain(..excess);
        }
        if let (Some((kind, sink)), Some(t)) = (stream, tail.as_mut()) {
            t.push(&chunk[..n]);
            t.maybe_emit(kind, sink);
        }
    }
}

#[cfg(any(feature = "scanners", feature = "gitlog"))]
async fn capture(
    sandbox: &Sandbox,
    program: &str,
    args: &[String],
    input: Option<Vec<u8>>,
    cap: usize,
    protocol: bool,
) -> io::Result<(ExitStatus, Capture, Capture)> {
    capture_with(
        sandbox,
        program,
        args,
        CaptureOptions {
            input,
            cap,
            protocol,
            cwd: None,
            isolate_home: false,
            parent_death: false,
            stream: None,
            keep_tail: false,
            deadline: None,
            env: Vec::new(),
            stderr_tail: false,
        },
    )
    .await
}

struct CaptureOptions<'a, 'b> {
    input: Option<Vec<u8>>,
    cap: usize,
    protocol: bool,
    cwd: Option<PathBuf>,
    /// When `true` and `cwd` is set, also redirect `HOME` and `TMPDIR` to `cwd` (probe scratch dir).
    isolate_home: bool,
    parent_death: bool,
    stream: Option<&'a ToolOutputSink<'b>>,
    /// Keep each stream's ending as well as its start when it overflows (see [`drain`]).
    keep_tail: bool,
    /// Kill the process group at this instant and return what was captured so far, rather than
    /// letting an outer timeout cancel the whole capture (which discards it). See [`Deadline`].
    deadline: Option<Deadline<'a>>,
    /// Extra variables for this child only, set after the sandbox restricts its environment.
    env: Vec<(String, String)>,
    /// Keep the last bytes of stderr instead of failing when it overflows. A protocol child's
    /// reply is on stdout; its diagnostics should never fail the call (MOON-375).
    stderr_tail: bool,
}

/// A capture's own time limit. `fired` is set when the deadline, not the command, ended the run.
struct Deadline<'a> {
    at: Instant,
    fired: &'a std::sync::atomic::AtomicBool,
}

/// What [`spawn_owned`] needs to start a child.
struct SpawnOptions {
    stdin: bool,
    cwd: Option<PathBuf>,
    isolate_home: bool,
    parent_death: bool,
    env: Vec<(String, String)>,
}

/// A started child, its owner and its pipes.
struct Spawned<'a> {
    owner: ChildOwner<'a>,
    stdin: Option<ChildStdin>,
    stdout: ChildStdout,
    stderr: ChildStderr,
}

/// Interactive bidirectional stdio handle to a short-lived worker subprocess (such as
/// `bee bashkit-worker`), backed by [`ChildOwner`] so cgroup teardown and process-group kill run
/// automatically on completion, timeout, or drop. Scoped to a single outer tool call so it never
/// outlives the [`Sandbox`] that spawned it while allowing `&mut Sandbox` policy reloads on inner
/// tool calls.
#[cfg(feature = "vbash")]
struct AbortOnDrop(tokio::task::JoinHandle<()>);

#[cfg(feature = "vbash")]
impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

#[cfg(feature = "vbash")]
pub(crate) struct PipedWorker {
    owner: ChildOwner<'static>,
    pub stdin: ChildStdin,
    pub stdout: tokio::io::BufReader<ChildStdout>,
    _stderr_drain: AbortOnDrop,
}

#[cfg(feature = "vbash")]
impl PipedWorker {
    pub fn spawn(
        sandbox: &Sandbox,
        program: &str,
        args: &[String],
        cwd: Option<PathBuf>,
    ) -> io::Result<Self> {
        let Spawned {
            owner,
            stdin,
            stdout,
            mut stderr,
        } = spawn_child(
            sandbox,
            program,
            args,
            SpawnOptions {
                stdin: true,
                cwd,
                isolate_home: false,
                parent_death: true,
                env: Vec::new(),
            },
        )?;
        // Drain worker stderr in the background so diagnostic writes never block a pipe buffer.
        let stderr_drain = tokio::spawn(async move {
            let mut sink = tokio::io::sink();
            let _ = tokio::io::copy(&mut stderr, &mut sink).await;
        });
        Ok(Self {
            owner,
            stdin: stdin.expect("stdin requested in SpawnOptions"),
            stdout: tokio::io::BufReader::new(stdout),
            _stderr_drain: AbortOnDrop(stderr_drain),
        })
    }

    pub async fn finish(mut self) -> io::Result<()> {
        drop(self.stdin);
        let res = self.owner.cleanup_async().await;
        drop(self._stderr_drain);
        res
    }
}

/// The one spawn path for short-lived tool children, foreground and background alike: the
/// sandbox's hardened invocation command (its own cgroup under the tool scope, when enforced), a
/// dedicated process group, piped output, and an owner that kills and reaps the whole tree.
fn spawn_owned<'a>(
    sandbox: &'a Sandbox,
    program: &str,
    args: &[String],
    options: SpawnOptions,
) -> io::Result<Spawned<'a>> {
    spawn_child(sandbox, program, args, options)
}

/// [`spawn_owned`] with an owner of any lifetime. Only a background job, whose owner the session
/// kills before its scopes go, takes one that outlives the borrow.
fn spawn_child<'a>(
    sandbox: &Sandbox,
    program: &str,
    args: &[String],
    options: SpawnOptions,
) -> io::Result<Spawned<'a>> {
    let mut owner = spawn_process(sandbox, program, args, options, None)?;
    let stdout = owner.child.stdout.take().expect("piped stdout");
    let stderr = owner.child.stderr.take().expect("piped stderr");
    let stdin = owner.child.stdin.take();
    Ok(Spawned {
        owner,
        stdin,
        stdout,
        stderr,
    })
}

#[cfg(all(feature = "ghostty", target_os = "linux"))]
pub(crate) struct PtyChild(ChildOwner<'static>);

#[cfg(all(feature = "ghostty", target_os = "linux"))]
impl PtyChild {
    pub(crate) fn start(
        sandbox: &Sandbox,
        slave: std::fs::File,
        command: Option<&str>,
    ) -> io::Result<Self> {
        if !sandbox.allows_terminal() {
            return Err(io::Error::other(
                "terminal requires Landlock or host without per-call hooks",
            ));
        }
        let streams = [slave.try_clone()?, slave.try_clone()?, slave];
        let options = SpawnOptions {
            stdin: true,
            cwd: sandbox.cwd().map(Into::into),
            isolate_home: false,
            parent_death: true,
            env: vec![
                ("TERM".into(), "xterm-256color".into()),
                ("ENV".into(), String::new()),
            ],
        };
        let args = match command {
            None => vec!["-i".into()],
            Some(cmd) => vec!["-c".into(), cmd.into()],
        };
        spawn_process(sandbox, "/bin/sh", &args, options, Some(streams)).map(Self)
    }
    pub(crate) fn status(&mut self) -> io::Result<Option<ExitStatus>> {
        self.0.try_reap()
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn attach_terminal() -> io::Result<()> {
    // SAFETY: the child's stdin is a live PTY slave. TIOCSCTTY takes an integer.
    if unsafe { libc::ioctl(0, libc::TIOCSCTTY, 0) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn spawn_process<'a>(
    sandbox: &Sandbox,
    program: &str,
    args: &[String],
    options: SpawnOptions,
    pty: Option<[std::fs::File; 3]>,
) -> io::Result<ChildOwner<'a>> {
    let SpawnOptions {
        stdin,
        cwd,
        isolate_home,
        parent_death,
        env,
    } = options;
    let (command, cgroup) = sandbox
        .invocation_command(program, args)
        .map_err(io::Error::other)?;
    let mut command = Command::from(command);
    #[cfg(unix)]
    {
        let setsid_fn = || {
            // SAFETY: `libc::setsid` is async-signal-safe. Because `Command::process_group` is
            // not set, the forked child is not yet a process group leader, so `setsid` atomically
            // creates a new session (detaching any controlling terminal so children cannot touch
            // `/dev/tty` or be stopped by SIGTTIN/SIGTTOU) and a dedicated process group led by
            // this child (`pgid == sid == pid`).
            if unsafe { libc::setsid() } == -1 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        };
        // SAFETY: `setsid_fn` only runs async-signal-safe `libc::setsid` after fork.
        unsafe {
            command.pre_exec(setsid_fn);
        }
    }
    if parent_death {
        #[cfg(target_os = "linux")]
        {
            let parent = std::process::id();
            let pre_exec_fn = move || bee_userspace::hardening::arm_parent_death_signal(parent);
            // SAFETY: `arm_parent_death_signal` only runs async-signal-safe syscalls (`prctl`/`getppid`) after fork.
            unsafe {
                command.pre_exec(pre_exec_fn);
            }
        }
    }
    if let Some(cwd) = cwd {
        command.env("PWD", &cwd);
        if isolate_home {
            command.env("TMPDIR", &cwd).env("HOME", &cwd);
        }
        #[cfg(unix)]
        {
            use std::ffi::CString;
            use std::os::unix::ffi::OsStrExt;
            let c_cwd = CString::new(cwd.as_os_str().as_bytes()).map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "working directory contains NUL",
                )
            })?;
            // Rust's `Command::current_dir` calls `chdir` in the forked child BEFORE `pre_exec`
            // hooks run. Apply `cwd` in a post-confinement `pre_exec` hook instead so mount masks
            // (Landlock deny/read-only carve-outs), cgroup join (eBPF LSM), privilege drop,
            // Landlock, and seccomp are all active before changing directory.
            let chdir_fn = move || {
                // SAFETY: `libc::chdir` is async-signal-safe and `c_cwd` is a valid,
                // pre-allocated NUL-terminated path buffer.
                if unsafe { libc::chdir(c_cwd.as_ptr()) } != 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            };
            // SAFETY: `chdir_fn` only runs an async-signal-safe `libc::chdir` syscall after fork.
            unsafe {
                command.pre_exec(chdir_fn);
            }
        }
        #[cfg(not(unix))]
        {
            command.current_dir(&cwd);
        }
    }
    command.envs(env);
    if let Some([input, output, error]) = pty {
        command.stdin(input).stdout(output).stderr(error);
        #[cfg(target_os = "linux")]
        // SAFETY: the hook only attaches the private PTY using an ioctl after setsid.
        unsafe {
            command.pre_exec(attach_terminal);
        }
    } else {
        command
            .stdin(if stdin { Stdio::piped() } else { Stdio::null() })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
    }
    command.kill_on_drop(true);
    let child = match command.spawn() {
        Ok(child) => child,
        Err(error) => {
            if let Some(path) = cgroup {
                std::fs::remove_dir(path)?;
            }
            return Err(error);
        }
    };
    let pgid = child.id().expect("newly spawned child has a pid") as i32;
    let owner = ChildOwner {
        child,
        pgid,
        cgroup,
        ops: TREE_OPS,
        report: sandbox.cleanup_report(),
        sandbox: PhantomData,
        signaled: false,
        reaped: Default::default(),
        cgroup_killed: false,
        removal: None,
        finished: false,
    };
    Ok(owner)
}

async fn capture_with(
    sandbox: &Sandbox,
    program: &str,
    args: &[String],
    options: CaptureOptions<'_, '_>,
) -> io::Result<(ExitStatus, Capture, Capture)> {
    let CaptureOptions {
        input,
        cap,
        protocol,
        cwd,
        isolate_home,
        parent_death,
        stream,
        keep_tail,
        deadline,
        env,
        stderr_tail,
    } = options;
    let Spawned {
        mut owner,
        stdin,
        stdout,
        stderr,
    } = spawn_owned(
        sandbox,
        program,
        args,
        SpawnOptions {
            stdin: input.is_some(),
            cwd,
            isolate_home,
            parent_death,
            env,
        },
    )?;
    let (exited_tx, exited_rx) = tokio::sync::watch::channel(false);
    let wait = async {
        let status = match &deadline {
            None => owner.wait().await?,
            Some(limit) => {
                tokio::select! {
                    status = owner.wait() => status?,
                    () = tokio::time::sleep_until(limit.at.into()) => {
                        // Kill the whole group: the pipes then reach EOF, so both drains finish
                        // and hand back the head and tail they already hold.
                        limit.fired.store(true, std::sync::atomic::Ordering::Relaxed);
                        owner.signal_async().await?;
                        owner.wait().await?
                    }
                }
            }
        };
        // Killed the group/session before reaping, so background writers that inherited the
        // pipes are gone and the drains reach EOF. This adds the cgroup kill.
        owner.signal_async().await?;
        let _ = exited_tx.send(true);
        Ok::<_, io::Error>(status)
    };
    let write = async {
        if let (Some(data), Some(mut sink)) = (input, stdin) {
            let mut exited = exited_rx.clone();
            tokio::select! {
                res = sink.write_all(&data) => match res {
                    Err(e) if e.kind() == io::ErrorKind::BrokenPipe => (),
                    result => result?,
                },
                _ = exited.wait_for(|&done| done) => (),
            }
        }
        Ok::<_, io::Error>(())
    };
    let err_cap = cap.min(64 * 1024);
    let (status, out, err, ()) = tokio::try_join!(
        wait,
        drain(
            stdout,
            cap,
            if keep_tail { cap / 2 } else { 0 },
            protocol,
            stream.map(|s| (ToolStream::Stdout, s)),
            Some(exited_rx.clone()),
        ),
        drain(
            stderr,
            err_cap,
            if stderr_tail {
                err_cap
            } else if keep_tail {
                err_cap / 2
            } else {
                0
            },
            protocol && !stderr_tail,
            stream.map(|s| (ToolStream::Stderr, s)),
            Some(exited_rx.clone()),
        ),
        write
    )?;
    owner.cleanup_async().await?;
    Ok((status, out, err))
}

/// A child started for a background job (harness-factory 02). Spawned by [`spawn_owned`] exactly
/// as a foreground call's child is, with a parent-death signal so it cannot outlive bee; it differs
/// only in who owns it — the job's task instead of the call.
pub(crate) struct BackgroundChild {
    owner: ChildOwner<'static>,
    stdout: ChildStdout,
    stderr: ChildStderr,
}

impl BackgroundChild {
    /// A handle that kills this child's tree from outside the task running it.
    pub(crate) fn killer(&self) -> GroupKiller {
        self.owner.killer()
    }

    /// Run the child to exit, handing every chunk of output to `sink` as it arrives. Its tree is
    /// killed and reaped, and its cgroup removed, before this returns — or when the future is
    /// dropped, as for a foreground child.
    pub(crate) async fn run(
        self,
        sink: impl Fn(ToolStream, &[u8]) + Send + Sync,
    ) -> io::Result<ExitStatus> {
        let BackgroundChild {
            mut owner,
            stdout,
            stderr,
        } = self;
        let (exited_tx, exited_rx) = tokio::sync::watch::channel(false);
        let wait = async {
            // As in the foreground: kills writers that inherited the pipes, before the reap.
            let status = owner.wait().await?;
            owner.signal_async().await?;
            let _ = exited_tx.send(true);
            Ok::<_, io::Error>(status)
        };
        let (status, (), ()) = tokio::try_join!(
            wait,
            pump(stdout, ToolStream::Stdout, &sink, exited_rx.clone()),
            pump(stderr, ToolStream::Stderr, &sink, exited_rx),
        )?;
        owner.cleanup_async().await?;
        Ok(status)
    }
}

async fn pump(
    mut pipe: impl AsyncRead + Unpin,
    kind: ToolStream,
    sink: &(impl Fn(ToolStream, &[u8]) + Send + Sync),
    mut exited: tokio::sync::watch::Receiver<bool>,
) -> io::Result<()> {
    let mut chunk = [0; 8192];
    let mut post_exit: Option<(tokio::time::Instant, tokio::time::Instant)> = None;
    loop {
        if post_exit.is_none() && *exited.borrow() {
            let now = tokio::time::Instant::now();
            post_exit = Some((now + POST_EXIT_PIPE_IDLE, now + POST_EXIT_PIPE_MAX));
        }
        let n = if let Some((idle, hard)) = post_exit {
            let limit = idle.min(hard);
            tokio::select! {
                biased;
                res = pipe.read(&mut chunk) => res?,
                () = tokio::time::sleep_until(limit) => return Ok(()),
            }
        } else {
            tokio::select! {
                res = pipe.read(&mut chunk) => res?,
                changed = exited.changed() => {
                    if changed.is_ok() && *exited.borrow() {
                        let now = tokio::time::Instant::now();
                        post_exit = Some((now + POST_EXIT_PIPE_IDLE, now + POST_EXIT_PIPE_MAX));
                    }
                    continue;
                }
            }
        };
        if n == 0 {
            return Ok(());
        }
        if let Some((idle, _)) = &mut post_exit {
            *idle = tokio::time::Instant::now() + POST_EXIT_PIPE_IDLE;
        }
        sink(kind, &chunk[..n]);
    }
}

/// Kills a background child's process group and cgroup from outside its task.
#[derive(Debug, Clone)]
pub(crate) struct GroupKiller {
    pgid: i32,
    kill_group: fn(i32) -> io::Result<()>,
    /// The owner's reap flag: once the leader is reaped the group id is no longer the job's.
    reaped: std::sync::Arc<std::sync::Mutex<bool>>,
    cgroup: Option<PathBuf>,
}

impl GroupKiller {
    /// SIGKILL the job's tree. A leader already reaped, or a cgroup already removed, means the
    /// job already ended.
    pub(crate) fn kill(&self) -> io::Result<()> {
        {
            // Held across the signal so the owner cannot reap in between.
            let reaped = lock(&self.reaped);
            if !*reaped {
                (self.kill_group)(self.pgid)?;
            }
        }
        match self.cgroup.as_deref().map(kill_cgroup) {
            Some(Err(e)) if !already_gone(&e) => Err(e),
            _ => Ok(()),
        }
    }

    /// Whether the job's leader process itself is currently stopped (`T`/`t`). Fast path for
    /// `job_wait` wakeups on `SIGCHLD`.
    pub(crate) fn is_leader_stopped(&self) -> bool {
        let reaped = lock(&self.reaped);
        if *reaped {
            return false;
        }
        #[cfg(target_os = "linux")]
        {
            read_proc_stat(self.pgid).is_some_and(|s| matches!(s.state, 'T' | 't'))
        }
        #[cfg(not(target_os = "linux"))]
        {
            leader_stop_signal(self.pgid).is_some()
        }
    }

    /// Inspect whether the unreaped job (its leader or any process in its cgroup/session/tree) is
    /// currently stopped in kernel state `T`/`t`. Returns `None` once reaped or when nothing is
    /// stopped.
    pub(crate) fn stopped_state(&self) -> Option<StoppedSummary> {
        let reaped = lock(&self.reaped);
        if *reaped {
            return None;
        }
        #[cfg(target_os = "linux")]
        {
            let leader = read_proc_stat(self.pgid)?;
            if matches!(leader.state, 'Z' | 'X') {
                return None;
            }
            let leader_stopped = matches!(leader.state, 'T' | 't');
            let leader_signal = if leader_stopped {
                leader_stop_signal(self.pgid)
            } else {
                None
            };
            let mut stopped_count = if let Some(cgroup) = &self.cgroup {
                cgroup_tree_pids(cgroup)
                    .into_iter()
                    .filter_map(read_proc_stat)
                    .filter(|s| matches!(s.state, 'T' | 't'))
                    .count()
            } else {
                let self_pid = std::process::id() as i32;
                let self_sid = current_sid();
                let entries = read_all_proc_stats();
                job_tree_entries(&entries, self.pgid, self_pid, self_sid)
                    .into_iter()
                    .filter(|s| matches!(s.state, 'T' | 't'))
                    .count()
            };
            if leader_stopped {
                stopped_count = stopped_count.max(1);
            }
            if leader_stopped || stopped_count > 0 {
                Some(StoppedSummary {
                    leader_stopped,
                    stopped_count,
                    leader_signal,
                })
            } else {
                None
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            let sig = leader_stop_signal(self.pgid)?;
            Some(StoppedSummary {
                leader_stopped: true,
                stopped_count: 1,
                leader_signal: Some(sig),
            })
        }
    }
}

/// Start `program` as a background child of `sandbox`, optionally starting in `cwd`, through the
/// same spawn path as a foreground call ([`spawn_owned`]).
pub(crate) fn spawn_background_with_cwd(
    sandbox: &Sandbox,
    program: &str,
    args: &[String],
    cwd: Option<PathBuf>,
) -> io::Result<BackgroundChild> {
    let Spawned {
        owner,
        stdin: _,
        stdout,
        stderr,
    } = spawn_child(
        sandbox,
        program,
        args,
        SpawnOptions {
            stdin: false,
            cwd,
            isolate_home: false,
            parent_death: true,
            env: Vec::new(),
        },
    )?;
    Ok(BackgroundChild {
        owner,
        stdout,
        stderr,
    })
}

/// The `bee` binary that in-scope workers (`file-worker`, `psychoscript-worker`) are exec'd from: the
/// executable pinned at startup ([`crate::binary`]). Refused, with the restart message, once that
/// file has been replaced or removed — a different build at the same path is not a safe worker.
pub fn bee_executable() -> Result<PathBuf, String> {
    let pinned = crate::binary::pinned()?;
    pinned.check().map_err(|e| e.to_string())?;
    Ok(pinned.path().to_path_buf())
}

/// `compiled`, a tool scope's policy, with the bee binary exec-allowed so the built-in file and
/// search tools' workers run under any exec allowlist ([`bee_core::compiler::with_harness_exec`]).
/// Every tool scope is compiled through here: at session start, on a grant reload, in a batch.
pub fn tool_scope(compiled: bee_core::CompiledPolicy) -> Result<bee_core::CompiledPolicy, String> {
    let exe = bee_executable()?
        .canonicalize()
        .map_err(|e| format!("cannot resolve the bee binary: {e}"))?;
    Ok(bee_core::compiler::with_harness_exec(compiled, &exe))
}

pub async fn run_child(
    sandbox: &Sandbox,
    program: &str,
    args: &[String],
    stdin_data: Option<Vec<u8>>,
    cap: usize,
) -> ToolResult {
    run_child_streaming(sandbox, program, args, stdin_data, cap, None).await
}

/// [`run_child`] with extra environment variables for this one child. The names are the caller's:
/// never pass a credential or anything read from the model.
pub async fn run_child_with_env(
    sandbox: &Sandbox,
    program: &str,
    args: &[String],
    env: Vec<(String, String)>,
    cap: usize,
) -> ToolResult {
    child_result(
        capture_with(
            sandbox,
            program,
            args,
            CaptureOptions {
                input: None,
                cap,
                protocol: false,
                cwd: None,
                isolate_home: false,
                parent_death: false,
                stream: None,
                keep_tail: false,
                deadline: None,
                env,
                stderr_tail: false,
            },
        )
        .await,
        program,
        cap,
    )
}

/// Git's NUL-delimited output is a protocol. Never merge diagnostics into paths.
#[cfg(feature = "tui")]
pub(crate) async fn git_output(sandbox: &Sandbox, args: &[String]) -> Result<String, String> {
    let options = CaptureOptions {
        input: None,
        cap: 2 * 1024 * 1024,
        protocol: true,
        cwd: sandbox.cwd().map(Into::into),
        isolate_home: false,
        parent_death: true,
        stream: None,
        keep_tail: false,
        deadline: None,
        stderr_tail: true,
        env: vec![
            ("GIT_CONFIG_NOSYSTEM".into(), "1".into()),
            ("GIT_CONFIG_GLOBAL".into(), "/dev/null".into()),
            ("GIT_ATTR_NOSYSTEM".into(), "1".into()),
            ("GIT_TERMINAL_PROMPT".into(), "0".into()),
        ],
    };
    let (status, out, err) = capture_with(sandbox, "git", args, options)
        .await
        .map_err(|e| e.to_string())?;
    if !(status.success() || status.code() == Some(1) && args.iter().any(|s| s == "--no-index")) {
        return Err(err
            .text()
            .lines()
            .last()
            .unwrap_or("Git failed")
            .to_string());
    }
    String::from_utf8(out.bytes).map_err(|_| "Git returned binary or non-UTF-8 data".into())
}

/// [`run_child`], optionally forwarding throttled live stdout/stderr lines to `sink`.
/// The returned [`ToolResult`] is byte-identical to [`run_child`].
pub async fn run_child_streaming(
    sandbox: &Sandbox,
    program: &str,
    args: &[String],
    stdin_data: Option<Vec<u8>>,
    cap: usize,
    sink: Option<&ToolOutputSink<'_>>,
) -> ToolResult {
    child_result(
        capture_with(
            sandbox,
            program,
            args,
            CaptureOptions {
                input: stdin_data,
                cap,
                protocol: false,
                cwd: None,
                isolate_home: false,
                parent_death: false,
                stream: sink,
                keep_tail: false,
                deadline: None,
                env: Vec::new(),
                stderr_tail: false,
            },
        )
        .await,
        program,
        cap,
    )
}

/// A shell command for the `bash` tool: [`run_child_streaming`], except that an overflowing stream
/// keeps its **ending** as well as its start, and the exit status is always stated on the result's
/// last line when the command failed. Build and test output puts the verdict at the end; a
/// head-only cut dropped it — and with it stderr, which came after stdout.
pub async fn run_shell_streaming(
    sandbox: &Sandbox,
    program: &str,
    args: &[String],
    cap: usize,
    sink: Option<&ToolOutputSink<'_>>,
) -> ToolResult {
    run_shell_streaming_with_timeout(sandbox, program, args, cap, sink, None).await
}

/// [`run_shell_streaming`] with the command's own time limit. When `timeout` elapses the process
/// group is killed and the result is what the command printed so far (head and tail), ending
/// `[timed out after Ns; process killed]` — an error the model can act on, where a cancelled call
/// would have returned nothing at all.
pub async fn run_shell_streaming_with_timeout(
    sandbox: &Sandbox,
    program: &str,
    args: &[String],
    cap: usize,
    sink: Option<&ToolOutputSink<'_>>,
    timeout: Option<Duration>,
) -> ToolResult {
    run_shell_streaming_with_timeout_and_cwd(sandbox, program, args, cap, sink, timeout, None).await
}

/// [`run_shell_streaming_with_timeout`], optionally overriding the child's working directory.
pub async fn run_shell_streaming_with_timeout_and_cwd(
    sandbox: &Sandbox,
    program: &str,
    args: &[String],
    cap: usize,
    sink: Option<&ToolOutputSink<'_>>,
    timeout: Option<Duration>,
    cwd: Option<PathBuf>,
) -> ToolResult {
    run_shell_streaming_with_pipeline(sandbox, program, args, cap, sink, timeout, cwd, None).await
}

/// Like [`run_shell_streaming_with_timeout_and_cwd`], optionally running a [`bee_data::PipelineSpec`]
/// over pure `stdout` (before `[stderr]` is appended) when the command exits 0 without stdout
/// truncation. Populates [`ToolResult::data`] and, when `extract`, `query`, or `to` is set,
/// replaces stdout in [`ToolResult::content`] with the projected/rendered output.
#[allow(clippy::too_many_arguments)]
pub async fn run_shell_streaming_with_pipeline(
    sandbox: &Sandbox,
    program: &str,
    args: &[String],
    cap: usize,
    sink: Option<&ToolOutputSink<'_>>,
    timeout: Option<Duration>,
    cwd: Option<PathBuf>,
    pipeline: Option<&bee_data::PipelineSpec>,
) -> ToolResult {
    let fired = std::sync::atomic::AtomicBool::new(false);
    let captured = capture_with(
        sandbox,
        program,
        args,
        CaptureOptions {
            input: None,
            cap,
            protocol: false,
            cwd,
            isolate_home: false,
            parent_death: false,
            stream: sink,
            keep_tail: true,
            deadline: timeout.map(|t| Deadline {
                at: Instant::now() + t,
                fired: &fired,
            }),
            env: Vec::new(),
            stderr_tail: false,
        },
    )
    .await;
    let timed_out = fired.load(std::sync::atomic::Ordering::Relaxed);
    let (status, out, err) = match captured {
        Ok(result) => result,
        Err(e) => return ToolResult::error(format!("{program}: {e}")),
    };

    let mut structured_data = None;
    let mut text = out.text();

    if let Some(spec) = pipeline {
        if !timed_out && status.success() {
            if out.omitted() > 0 {
                return crate::tools::runtime::ToolFailure::execution_failed(
                    format!(
                        "{program}: cannot parse truncated stdout ({} bytes omitted)",
                        out.omitted()
                    ),
                    true,
                )
                .with_hint(
                    "Narrow the command output before applying `parse`, `extract`, or `query`.",
                )
                .into_tool_result()
                .with_provenance(crate::provider::Provenance::Child);
            }
            let limits = bee_data::DataLimits {
                max_input_bytes: cap.max(64 * 1024),
                max_output_bytes: cap.max(64 * 1024),
                ..bee_data::DataLimits::default()
            };
            match bee_data::run_pipeline(&text, spec, &limits) {
                Ok(pipe_out) => {
                    if let Some(rendered) = pipe_out.rendered {
                        text = rendered;
                    } else if spec.query.is_some() || spec.extract.is_some() {
                        text = serde_json::to_string_pretty(&pipe_out.value)
                            .unwrap_or_else(|_| text.clone());
                    }
                    structured_data = Some(pipe_out.value);
                }
                Err(data_err) => {
                    let hint = data_err.hint();
                    return crate::tools::runtime::ToolFailure::execution_failed(
                        format!("{program}: {data_err}"),
                        true,
                    )
                    .with_hint(hint)
                    .into_tool_result()
                    .with_provenance(crate::provider::Provenance::Child);
                }
            }
        }
    }

    if err.total > 0 {
        if !text.is_empty() && !text.ends_with('\n') {
            text.push('\n');
        }
        text.push_str("[stderr]\n");
        text.push_str(&err.text());
    }
    let last = if timed_out {
        // The SIGKILL is ours, so "killed by signal 9" would only mislead.
        timeout.map(|t| format!("[timed out after {}s; process killed]", t.as_secs()))
    } else {
        exit_line(status)
    };
    if let Some(line) = last {
        if !text.is_empty() && !text.ends_with('\n') {
            text.push('\n');
        }
        text.push_str(&line);
    }
    let omitted = out.omitted() + err.omitted();
    // Already bounded by the capture (stdout `cap`, stderr 64 KiB), so no second head-only cut.
    let mut result = crate::transcript::tool_result_from_output(
        text,
        status.code(),
        timed_out || !status.success(),
        usize::MAX,
    );
    result.data = structured_data;
    if omitted > 0 {
        result.truncated = true;
        result.original_len = Some(out.total.saturating_add(err.total));
    }
    result.with_provenance(crate::provider::Provenance::Child)
}

/// `[exit code: N]` or `[killed by signal N]` for a failed command; `None` for success.
fn exit_line(status: ExitStatus) -> Option<String> {
    if status.success() {
        return None;
    }
    if let Some(code) = status.code() {
        return Some(format!("[exit code: {code}]"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        if let Some(sig) = status.signal() {
            return Some(format!("[killed by signal {sig}]"));
        }
    }
    Some("[exited abnormally]".to_string())
}

/// An interpreter worker has no independent effect channel and must not outlive its supervisor.
pub(crate) async fn run_worker(
    sandbox: &Sandbox,
    program: &str,
    args: &[String],
    stdin_data: Vec<u8>,
    cap: usize,
) -> ToolResult {
    child_result(
        capture_with(
            sandbox,
            program,
            args,
            CaptureOptions {
                input: Some(stdin_data),
                cap,
                protocol: false,
                cwd: None,
                isolate_home: false,
                parent_death: true,
                stream: None,
                keep_tail: false,
                deadline: None,
                env: Vec::new(),
                stderr_tail: false,
            },
        )
        .await,
        program,
        cap,
    )
}

fn child_result(
    captured: io::Result<(ExitStatus, Capture, Capture)>,
    program: &str,
    cap: usize,
) -> ToolResult {
    let (status, out, err) = match captured {
        Ok(result) => result,
        Err(e) => return ToolResult::error(format!("{program}: {e}")),
    };
    let mut text = String::from_utf8_lossy(&out.bytes).into_owned();
    // A failed child that printed nothing on stdout (every `file-worker` error) is its stderr,
    // unframed: a leading blank line and `[stderr]` would only make `[stderr]` the first thing the
    // model and the result card see (harness-review 02). Otherwise the marker separates the two.
    let bare = out.total == 0 && !status.success();
    let marker = if err.total == 0 || bare {
        0
    } else {
        text.push_str("\n[stderr]\n");
        10
    };
    if err.total > 0 {
        text.push_str(&String::from_utf8_lossy(&err.bytes));
    }
    let total = out.total.saturating_add(err.total).saturating_add(marker);
    let mut result =
        crate::transcript::tool_result_from_output(text, status.code(), !status.success(), cap);
    if total > cap {
        if !result.truncated {
            let shown = result.content.len();
            result
                .content
                .push_str(&crate::transcript::truncation_marker(total, shown));
        }
        result.truncated = true;
        result.original_len = Some(total);
    }
    result.with_provenance(crate::provider::Provenance::Child)
}

#[cfg(any(feature = "scanners", feature = "gitlog"))]
pub struct ChildRun {
    pub stdout: String,
    pub stderr: String,
    pub code: Option<i32>,
    pub success: bool,
}

#[cfg(any(feature = "scanners", feature = "gitlog", feature = "repro"))]
pub enum ChildError {
    TimedOut(Duration),
    Spawn(String),
    OutputTooLarge,
}

#[cfg(any(feature = "scanners", feature = "gitlog", feature = "repro"))]
impl std::fmt::Display for ChildError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TimedOut(d) => write!(f, "timed out after {}s", d.as_secs()),
            Self::Spawn(e) => f.write_str(e),
            Self::OutputTooLarge => f.write_str("subprocess protocol output exceeds byte limit"),
        }
    }
}

#[cfg(feature = "repro")]
pub struct ProbeOutput {
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub code: Option<i32>,
}

/// A fresh scratch directory is supplied by the caller and retained until this future completes.
#[cfg(feature = "repro")]
pub async fn run_probe(
    sandbox: &Sandbox,
    program: &str,
    args: &[String],
    input: Vec<u8>,
    cwd: PathBuf,
    budget: Duration,
) -> Result<ProbeOutput, ChildError> {
    let options = CaptureOptions {
        input: Some(input),
        cap: 64 * 1024,
        protocol: true,
        cwd: Some(cwd),
        isolate_home: true,
        parent_death: false,
        stream: None,
        keep_tail: false,
        deadline: None,
        env: Vec::new(),
        stderr_tail: false,
    };
    match tokio::time::timeout(budget, capture_with(sandbox, program, args, options)).await {
        Err(_) => Err(ChildError::TimedOut(budget)),
        Ok(Err(e)) if e.kind() == io::ErrorKind::FileTooLarge => Err(ChildError::OutputTooLarge),
        Ok(Err(e)) => Err(ChildError::Spawn(e.to_string())),
        Ok(Ok((status, stdout, stderr))) => Ok(ProbeOutput {
            code: status.code(),
            stdout: stdout.bytes,
            stderr: stderr.bytes,
        }),
    }
}

#[cfg(any(feature = "scanners", feature = "gitlog"))]
pub async fn run_child_timed(
    sandbox: &Sandbox,
    program: &str,
    args: &[String],
    budget: Duration,
) -> Result<ChildRun, ChildError> {
    match tokio::time::timeout(
        budget,
        capture(sandbox, program, args, None, SCANNER_OUTPUT_CAP, true),
    )
    .await
    {
        Err(_) => Err(ChildError::TimedOut(budget)),
        Ok(Err(e)) if e.kind() == io::ErrorKind::FileTooLarge => Err(ChildError::OutputTooLarge),
        Ok(Err(e)) => Err(ChildError::Spawn(e.to_string())),
        Ok(Ok((status, out, err))) => Ok(ChildRun {
            stdout: String::from_utf8_lossy(&out.bytes).into_owned(),
            stderr: String::from_utf8_lossy(&err.bytes).into_owned(),
            code: status.code(),
            success: status.success(),
        }),
    }
}

/// Why a protocol child produced no reply.
pub(crate) enum ProtocolError {
    TimedOut(Duration),
    TooMuchOutput(usize),
    Spawn(String),
}

/// What a protocol child (a Tier 2 subprocess plugin, MOON-375) wrote and how it ended.
pub(crate) struct ProtocolRun {
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub code: Option<i32>,
}

/// Run `program` once through the same owned, credential-stripped spawn path as every tool child,
/// with `input` on stdin, in `cwd`. Output past `cap` is an error rather than a truncation, so a
/// protocol reply is never parsed from half an object. Past `budget` the process group is killed.
pub(crate) async fn run_protocol(
    sandbox: &Sandbox,
    program: &str,
    args: &[String],
    input: Vec<u8>,
    cwd: Option<PathBuf>,
    budget: Duration,
    cap: usize,
) -> Result<ProtocolRun, ProtocolError> {
    let options = CaptureOptions {
        input: Some(input),
        cap,
        protocol: true,
        cwd,
        isolate_home: false,
        parent_death: true,
        stream: None,
        keep_tail: false,
        deadline: None,
        env: Vec::new(),
        stderr_tail: true,
    };
    match tokio::time::timeout(budget, capture_with(sandbox, program, args, options)).await {
        Err(_) => Err(ProtocolError::TimedOut(budget)),
        Ok(Err(e)) if e.kind() == io::ErrorKind::FileTooLarge => {
            Err(ProtocolError::TooMuchOutput(cap))
        }
        Ok(Err(e)) => Err(ProtocolError::Spawn(format!("cannot run `{program}`: {e}"))),
        Ok(Ok((status, stdout, stderr))) => Ok(ProtocolRun {
            stdout: stdout.bytes,
            // The kept head (none) then the kept tail: stderr's last 64 KiB.
            stderr: stderr.bytes.into_iter().chain(stderr.tail).collect(),
            code: status.code(),
        }),
    }
}

#[cfg(test)]
mod harness_tests {
    #[tokio::test]
    async fn run_child_with_env_sets_only_the_named_variables_for_that_child() {
        use super::{run_child, run_child_with_env};
        let sandbox = crate::Sandbox::host(Vec::new());
        let argv = [
            "-c".to_string(),
            "printf %s \"${BEE_TEST_MARK:-unset}\"".to_string(),
        ];
        let with = run_child_with_env(
            &sandbox,
            "sh",
            &argv,
            vec![("BEE_TEST_MARK".into(), "1".into())],
            1024,
        )
        .await;
        assert_eq!(with.content, "1", "{with:?}");
        let without = run_child(&sandbox, "sh", &argv, None, 1024).await;
        assert_eq!(without.content, "unset", "{without:?}");
    }

    #[tokio::test]
    async fn drain_streaming_matches_non_streaming_and_throttles_and_bounds() {
        use super::{drain_with_interval, ToolOutputSink, ToolStream, STREAM_LINE_MAX_BYTES};
        use std::sync::{Arc, Mutex};
        use std::time::Duration;
        use tokio::io::AsyncWriteExt;

        // 1. Burst of 1000 lines over a duplex pipe is throttled and produces byte-identical capture.
        let mut payload = String::new();
        for i in 0..1000 {
            payload.push_str(&format!("line-{i}\n"));
        }
        let payload_bytes = payload.as_bytes().to_vec();

        let (mut w_plain, r_plain) = tokio::io::duplex(64 * 1024);
        let p1 = payload_bytes.clone();
        let writer_plain = tokio::spawn(async move {
            w_plain.write_all(&p1).await.unwrap();
        });
        let plain = drain_with_interval(
            r_plain,
            1024,
            0,
            false,
            None,
            Duration::from_millis(50),
            None,
        )
        .await
        .unwrap();
        writer_plain.await.unwrap();

        let (mut w_stream, r_stream) = tokio::io::duplex(64 * 1024);
        let p2 = payload_bytes.clone();
        let writer_stream = tokio::spawn(async move {
            for chunk in p2.chunks(128) {
                w_stream.write_all(chunk).await.unwrap();
            }
        });
        let seen: Arc<Mutex<Vec<(ToolStream, String)>>> = Arc::new(Mutex::new(Vec::new()));
        let seen_c = seen.clone();
        let sink = move |s: ToolStream, line: &str| {
            seen_c.lock().unwrap().push((s, line.to_string()));
        };
        let streamed = drain_with_interval(
            r_stream,
            1024,
            0,
            false,
            Some((ToolStream::Stdout, &sink as &ToolOutputSink<'_>)),
            Duration::from_millis(50),
            None,
        )
        .await
        .unwrap();
        writer_stream.await.unwrap();

        assert_eq!(streamed.bytes, plain.bytes);
        assert_eq!(streamed.total, plain.total);
        let emitted = seen.lock().unwrap().clone();
        assert!(!emitted.is_empty());
        assert!(
            emitted.len() < 50,
            "1000-line burst should be throttled, got {} emits",
            emitted.len()
        );
        assert_eq!(emitted.last().unwrap().1, "line-999");

        // 2. Oversized single line without newline + control sequence is bounded and sanitized.
        let giant = format!("\x1b[2J{}\n", "a".repeat(STREAM_LINE_MAX_BYTES * 3));
        let (mut w_giant, r_giant) = tokio::io::duplex(64 * 1024);
        let g = giant.into_bytes();
        let writer_giant = tokio::spawn(async move {
            w_giant.write_all(&g).await.unwrap();
        });
        let seen2: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let seen2_c = seen2.clone();
        let sink2 = move |_s: ToolStream, line: &str| {
            seen2_c.lock().unwrap().push(line.to_string());
        };
        let _ = drain_with_interval(
            r_giant,
            64 * 1024,
            0,
            false,
            Some((ToolStream::Stderr, &sink2 as &ToolOutputSink<'_>)),
            Duration::from_millis(50),
            None,
        )
        .await
        .unwrap();
        writer_giant.await.unwrap();

        let emitted2 = seen2.lock().unwrap();
        assert_eq!(emitted2.len(), 1);
        assert!(!emitted2[0].contains('\x1b'));
        assert!(
            emitted2[0].len() <= STREAM_LINE_MAX_BYTES + 16,
            "oversized line must stay bounded, got {} bytes",
            emitted2[0].len()
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cancellation_drop_on_multithread_runtime_reaps_cleanly() {
        let sb = super::Sandbox::host(vec![]);
        // Start a child that sleeps far longer than the cancellation timeout, drop its future
        // mid-flight on a multi-thread runtime, and verify clean reap without panicking or
        // poisoning the sandbox cleanup state.
        let cancelled = tokio::time::timeout(
            super::Duration::from_millis(80),
            super::run_child(&sb, "sh", &["-c".into(), "sleep 30".into()], None, 4096),
        )
        .await;
        assert!(cancelled.is_err(), "outer timeout should cancel run_child");
        assert!(
            sb.check_cleanup().is_ok(),
            "cancellation cleanup should succeed cleanly: {:?}",
            sb.check_cleanup()
        );

        // Normal completion uses `cleanup_async` and leaves the sandbox healthy for subsequent calls.
        let ok = super::run_child(
            &sb,
            "sh",
            &["-c".into(), "echo async-cleanup-ok".into()],
            None,
            4096,
        )
        .await;
        assert!(!ok.is_error, "{}", ok.content);
        assert_eq!(ok.content.trim(), "async-cleanup-ok");
        assert!(sb.check_cleanup().is_ok());
    }

    /// A stand-in for an invocation cgroup: a directory with the two control files cleanup reads
    /// and writes, and one child cgroup. Real cgroupfs needs root.
    fn fake_cgroup(tag: &str) -> std::path::PathBuf {
        let root =
            std::env::temp_dir().join(format!("bee-fake-cgroup-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("child")).unwrap();
        std::fs::write(root.join("cgroup.events"), "populated 0\nfrozen 0\n").unwrap();
        std::fs::write(root.join("cgroup.kill"), "").unwrap();
        root
    }

    /// cgroupfs control files vanish with their directory; plain files do not, so drop them and
    /// then run the real removal.
    fn remove_fake_cgroup(root: &std::path::Path) -> std::io::Result<()> {
        for name in ["cgroup.events", "cgroup.kill"] {
            match std::fs::remove_file(root.join(name)) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e),
                _ => {}
            }
        }
        super::remove_cgroup_tree(root)
    }

    fn owner_in(
        cgroup: std::path::PathBuf,
        remove: fn(&std::path::Path) -> std::io::Result<()>,
        report: super::CleanupReport,
    ) -> super::ChildOwner<'static> {
        let ops = super::TreeOps {
            remove,
            ..super::TREE_OPS
        };
        owner_with(&["sleep", "30"], cgroup, ops, report)
    }

    fn owner_with(
        argv: &[&str],
        cgroup: std::path::PathBuf,
        ops: super::TreeOps,
        report: super::CleanupReport,
    ) -> super::ChildOwner<'static> {
        let mut cmd = super::Command::new(argv[0]);
        cmd.args(&argv[1..])
            .stdin(super::Stdio::null())
            .stdout(super::Stdio::null())
            .stderr(super::Stdio::null());
        #[cfg(unix)]
        {
            let setsid_fn = || {
                // SAFETY: `libc::setsid` is async-signal-safe and mirrors `spawn_child`.
                if unsafe { libc::setsid() } == -1 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            };
            // SAFETY: `setsid_fn` only runs async-signal-safe `libc::setsid` after fork.
            unsafe {
                cmd.pre_exec(setsid_fn);
            }
        }
        let child = cmd.spawn().expect("spawn child");
        let pgid = child.id().expect("pid") as i32;
        super::ChildOwner {
            child,
            pgid,
            cgroup: Some(cgroup),
            ops,
            report,
            sandbox: super::PhantomData,
            signaled: false,
            reaped: Default::default(),
            cgroup_killed: false,
            removal: None,
            finished: false,
        }
    }

    /// Hold a stand-in open until `released`, as a blocking kernel call would be. Bounded, so a
    /// test that fails before releasing it fails instead of hanging the runtime's shutdown.
    fn hold_until(released: impl Fn() -> bool) {
        let give_up = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while !released() && std::time::Instant::now() < give_up {
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
    }

    /// Whether `pid` is still this process's child, running or zombie: the only state in which a
    /// signal to the group it leads is sure to reach that group and no other.
    fn still_our_child(pid: i32) -> bool {
        // SAFETY: `libc::siginfo_t` is a C POD struct where all-zero bytes are valid.
        let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
        // SAFETY: `info` is a valid out-parameter; `WNOWAIT` peeks without reaping `pid`.
        let rc = unsafe {
            libc::waitid(
                libc::P_PID,
                pid as libc::id_t,
                &mut info,
                libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
            )
        };
        rc == 0
    }

    #[test]
    fn removing_a_cgroup_tree_that_is_already_gone_succeeds() {
        let root = std::env::temp_dir().join(format!("bee-cgroup-gone-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        // Never existed.
        super::remove_cgroup_tree(&root).expect("a missing tree counts as removed");
        // A nested tree is removed, and removing it again is still a success.
        std::fs::create_dir_all(root.join("a/b")).unwrap();
        std::fs::create_dir_all(root.join("c")).unwrap();
        super::remove_cgroup_tree(&root).expect("remove nested tree");
        assert!(!root.exists());
        super::remove_cgroup_tree(&root).expect("second removal");
        // A real failure is still reported: a directory that is not empty cannot be removed.
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("file"), "x").unwrap();
        assert!(super::remove_cgroup_tree(&root).is_err());
        std::fs::remove_dir_all(&root).unwrap();
    }

    /// kernfs answers `ENODEV`, not `ENOENT`, for a file of a cgroup that is being removed.
    #[test]
    fn a_cgroup_entry_that_answers_enodev_is_already_gone() {
        let enodev = std::io::Error::from_raw_os_error(libc::ENODEV);
        assert_ne!(enodev.kind(), std::io::ErrorKind::NotFound);
        assert!(super::already_gone(&enodev));
        assert!(super::already_gone(&std::io::Error::from_raw_os_error(
            libc::ENOENT
        )));
        for other in [libc::EBUSY, libc::EACCES, libc::EISDIR] {
            assert!(!super::already_gone(&std::io::Error::from_raw_os_error(
                other
            )));
        }
    }

    /// The cgroup branch of both cleanup paths, without root: async completion removes the tree,
    /// and a drop without any async cleanup removes it synchronously.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cleanup_removes_the_invocation_cgroup_on_both_paths() {
        let report = super::CleanupReport::default();

        let root = fake_cgroup("async");
        let mut owner = owner_in(root.clone(), remove_fake_cgroup, report.clone());
        owner.cleanup_async().await.expect("async cleanup");
        assert!(owner.finished);
        assert!(!root.exists(), "async cleanup removes the cgroup tree");
        drop(owner);

        let root = fake_cgroup("drop");
        let owner = owner_in(root.clone(), remove_fake_cgroup, report.clone());
        drop(owner);
        assert!(!root.exists(), "drop removes the cgroup tree");
        assert_eq!(*report.lock().unwrap(), None);
    }

    /// Drop `owner.cleanup_async()` at its removal await: `entered` turns true once the blocking
    /// removal is running.
    async fn cancel_cleanup_at_removal(
        owner: &mut super::ChildOwner<'static>,
        entered: impl Fn() -> bool,
    ) {
        let cancelled = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            tokio::select! {
                res = owner.cleanup_async() => Some(res),
                () = async {
                    while !entered() {
                        tokio::time::sleep(std::time::Duration::from_millis(1)).await;
                    }
                } => None,
            }
        })
        .await
        .expect("cleanup reached the removal step");
        assert!(cancelled.is_none(), "the future was dropped mid-removal");
    }

    /// Finding: `cleanup_async` dropped while its blocking removal is in flight leaves that
    /// removal running. `Drop` used to run the synchronous cleanup on the same tree, re-reading
    /// `cgroup.events` of a cgroup that was being removed under it; on cgroupfs that read can
    /// fail with something other than `ENOENT`, which poisoned the sandbox. The owner is dropped
    /// here while the removal is still in progress, and while the control file is unreadable.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cancelling_async_cleanup_during_cgroup_removal_does_not_poison_the_sandbox() {
        use std::sync::atomic::{AtomicU8, AtomicUsize, Ordering};
        // 0 = not started, 1 = removal entered and waiting, 2 = released, 3 = removal finished.
        static STAGE: AtomicU8 = AtomicU8::new(0);
        static REMOVALS: AtomicUsize = AtomicUsize::new(0);
        fn held_remove(root: &std::path::Path) -> std::io::Result<()> {
            REMOVALS.fetch_add(1, Ordering::SeqCst);
            // Mid-removal, a read of the control file fails, and not with `ENOENT`: stand in for
            // that with a directory, which `read_to_string` refuses with `EISDIR`.
            let events = root.join("cgroup.events");
            std::fs::remove_file(&events)?;
            std::fs::create_dir(&events)?;
            STAGE.store(1, Ordering::SeqCst);
            hold_until(|| STAGE.load(Ordering::SeqCst) >= 2);
            std::fs::remove_dir(&events)?;
            let result = remove_fake_cgroup(root);
            STAGE.store(3, Ordering::SeqCst);
            result
        }

        let report = super::CleanupReport::default();
        let root = fake_cgroup("cancel");
        let mut owner = owner_in(root.clone(), held_remove, report.clone());
        cancel_cleanup_at_removal(&mut owner, || STAGE.load(Ordering::SeqCst) >= 1).await;
        assert!(owner.removal.is_some(), "the removal was handed off");
        assert!(
            super::cgroup_is_empty(&root).is_err(),
            "a read of the tree fails while it is being removed"
        );

        // Drop while the removal is still held, and let it finish only once `Drop` is waiting.
        let release = std::thread::spawn(|| {
            std::thread::sleep(std::time::Duration::from_millis(100));
            assert_eq!(STAGE.load(Ordering::SeqCst), 1, "removal still in progress");
            STAGE.store(2, Ordering::SeqCst);
        });
        drop(owner);
        release.join().unwrap();

        assert_eq!(
            STAGE.load(Ordering::SeqCst),
            3,
            "drop waited for the removal"
        );
        assert!(!root.exists(), "the detached removal completed");
        assert_eq!(
            REMOVALS.load(Ordering::SeqCst),
            1,
            "drop does not start a second removal of a tree another thread is removing"
        );
        assert_eq!(
            *report.lock().unwrap(),
            None,
            "drop neither reads nor removes the tree, so there is nothing to report"
        );
    }

    /// A removal that was handed off and then fails still reaches the cleanup report: through
    /// `Drop` when it fails while `Drop` waits, and from its own thread when `Drop` gave up
    /// waiting first.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_detached_cgroup_removal_reports_its_own_failure() {
        use std::sync::atomic::{AtomicU8, Ordering};
        static QUICK: AtomicU8 = AtomicU8::new(0);
        static SLOW: AtomicU8 = AtomicU8::new(0);
        fn fail_when_released(stage: &AtomicU8, what: &str) -> std::io::Result<()> {
            stage.store(1, Ordering::SeqCst);
            hold_until(|| stage.load(Ordering::SeqCst) >= 2);
            Err(std::io::Error::other(what.to_string()))
        }
        fn quick(_: &std::path::Path) -> std::io::Result<()> {
            fail_when_released(&QUICK, "quick removal failed")
        }
        fn slow(_: &std::path::Path) -> std::io::Result<()> {
            fail_when_released(&SLOW, "slow removal failed")
        }

        // Fails while `Drop` is waiting for it.
        let report = super::CleanupReport::default();
        let root = fake_cgroup("detached-quick");
        let mut owner = owner_in(root.clone(), quick, report.clone());
        cancel_cleanup_at_removal(&mut owner, || QUICK.load(Ordering::SeqCst) >= 1).await;
        let release = std::thread::spawn(|| {
            std::thread::sleep(std::time::Duration::from_millis(50));
            QUICK.store(2, Ordering::SeqCst);
        });
        drop(owner);
        release.join().unwrap();
        assert_eq!(
            report.lock().unwrap().as_deref(),
            Some("quick removal failed")
        );
        std::fs::remove_dir_all(&root).unwrap();

        // Still running when `Drop` stops waiting: the thread reports for itself afterwards.
        let report = super::CleanupReport::default();
        let root = fake_cgroup("detached-slow");
        let mut owner = owner_in(root.clone(), slow, report.clone());
        cancel_cleanup_at_removal(&mut owner, || SLOW.load(Ordering::SeqCst) >= 1).await;
        drop(owner);
        assert_eq!(*report.lock().unwrap(), None, "nothing has failed yet");
        SLOW.store(2, Ordering::SeqCst);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while report.lock().unwrap().is_none() && std::time::Instant::now() < deadline {
            tokio::time::sleep(std::time::Duration::from_millis(1)).await;
        }
        assert_eq!(
            report.lock().unwrap().as_deref(),
            Some("slow removal failed")
        );
        std::fs::remove_dir_all(&root).unwrap();
    }

    /// Finding: `signal_async` recorded the group signal only after awaiting the blocking
    /// `cgroup.kill` write. Dropped at that await, `Drop` signalled the group again, and on the
    /// paths that call it after the child has exited the leader was already reaped by then: its
    /// pid, and so the group id, was free to belong to an unrelated process group.
    ///
    /// The group signal and the blocking write are stand-ins, so nothing is signalled for real:
    /// the first records whether the leader was still this process's child when it was called.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cancelling_signal_async_mid_kill_sends_no_group_signal_after_the_reap() {
        use std::sync::atomic::{AtomicU8, Ordering};
        use std::sync::Mutex;
        // One entry per group signal: was the leader still unreaped?
        static SIGNALS: Mutex<Vec<bool>> = Mutex::new(Vec::new());
        // 0 = not started, 1 = first cgroup kill entered and waiting, 2 = released.
        static STAGE: AtomicU8 = AtomicU8::new(0);
        fn record_signal(pgid: i32) -> std::io::Result<()> {
            super::lock(&SIGNALS).push(still_our_child(pgid));
            Ok(())
        }
        fn held_cgroup_kill(_: &std::path::Path) -> std::io::Result<()> {
            if STAGE
                .compare_exchange(0, 1, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok()
            {
                hold_until(|| STAGE.load(Ordering::SeqCst) >= 2);
            }
            Ok(())
        }

        let report = super::CleanupReport::default();
        let root = fake_cgroup("signal-cancel");
        let ops = super::TreeOps {
            kill_group: record_signal,
            kill_cgroup: held_cgroup_kill,
            remove: remove_fake_cgroup,
        };
        // The child exits by itself, as on the `capture_with` and `BackgroundChild::run` paths.
        let mut owner = owner_with(&["true"], root.clone(), ops, report.clone());
        let pgid = owner.pgid;

        // What those paths run: wait for the exit, then signal. Drop it at the blocking write.
        let cancelled = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            tokio::select! {
                res = async {
                    owner.wait().await?;
                    owner.signal_async().await
                } => Some(res),
                () = async {
                    while STAGE.load(Ordering::SeqCst) < 1 {
                        tokio::time::sleep(std::time::Duration::from_millis(1)).await;
                    }
                } => None,
            }
        })
        .await
        .expect("the signal reached the blocking write");
        assert!(cancelled.is_none(), "the future was dropped mid-kill");
        assert!(!still_our_child(pgid), "the leader has been reaped");
        assert!(
            !owner.cgroup_killed,
            "the cancelled cgroup kill is still owed"
        );

        drop(owner);
        STAGE.store(2, Ordering::SeqCst);

        assert_eq!(
            *super::lock(&SIGNALS),
            vec![true],
            "exactly one group signal, sent while the leader was still unreaped"
        );
        assert!(!root.exists(), "drop finished the cleanup");
        assert_eq!(*report.lock().unwrap(), None);
    }

    /// The handle a job hands out can be used at any time, including after the job's task has
    /// reaped the child. It must not signal the group then either.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_group_killer_sends_no_group_signal_after_the_reap() {
        use std::sync::Mutex;
        static SIGNALS: Mutex<Vec<bool>> = Mutex::new(Vec::new());
        fn record_signal(pgid: i32) -> std::io::Result<()> {
            super::lock(&SIGNALS).push(still_our_child(pgid));
            Ok(())
        }

        let report = super::CleanupReport::default();
        let root = fake_cgroup("killer");
        let ops = super::TreeOps {
            kill_group: record_signal,
            remove: remove_fake_cgroup,
            ..super::TREE_OPS
        };
        let mut owner = owner_with(&["sleep", "30"], root.clone(), ops, report.clone());
        let killer = owner.killer();

        // Before the reap the handle signals the group. The stand-in sends nothing, so end the
        // child for real, by pid: it is still unreaped, so the pid is its own.
        killer.kill().expect("kill a running job");
        assert_eq!(*super::lock(&SIGNALS), vec![true]);
        owner.child.start_kill().expect("kill the child");
        owner.wait().await.expect("reap");
        // `wait` signals the group itself, before the reap.
        assert_eq!(*super::lock(&SIGNALS), vec![true, true]);

        killer.kill().expect("a job that already ended");
        owner.cleanup_async().await.expect("cleanup");
        killer.kill().expect("a job whose cgroup is gone");
        assert_eq!(
            *super::lock(&SIGNALS),
            vec![true, true],
            "no group signal once the leader is reaped"
        );
        assert_eq!(*report.lock().unwrap(), None);
    }

    /// A child that leaves a writer holding its output pipes: the group is killed when the leader
    /// exits, so the call returns at once instead of waiting for the writer.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_background_writer_left_by_the_child_is_killed_when_the_leader_exits() {
        let sb = super::Sandbox::host(vec![]);
        let started = std::time::Instant::now();
        let res = super::run_child(
            &sb,
            "sh",
            &["-c".into(), "sleep 30 & echo leader-done".into()],
            None,
            4096,
        )
        .await;
        assert!(!res.is_error, "{}", res.content);
        assert_eq!(res.content.trim(), "leader-done");
        assert!(
            started.elapsed() < std::time::Duration::from_secs(10),
            "the call waited for the background writer: {:?}",
            started.elapsed()
        );
        assert!(sb.check_cleanup().is_ok());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn parse_proc_stat_handles_spaces_and_parens_and_matches_self() {
        // Comm containing spaces and nested parentheses must not confuse field offsets.
        let synthetic =
            "4242 (foo) (bar) baz) T 100 200 300 0 -1 4194304 1 2 3 4 5 6 7 8 20 0 1 0 987654 0 0";
        let parsed = super::parse_proc_stat(4242, synthetic).expect("parse synthetic stat");
        assert_eq!(parsed.pid, 4242);
        assert_eq!(parsed.state, 'T');
        assert_eq!(parsed.ppid, 100);
        assert_eq!(parsed.pgrp, 200);
        assert_eq!(parsed.sid, 300);
        assert_eq!(parsed.starttime, 987_654);

        let self_pid = std::process::id() as i32;
        let me = super::read_proc_stat(self_pid).expect("read /proc/self/stat");
        assert_eq!(me.pid, self_pid);
        // SAFETY: `getppid` is a read-only process query.
        let ppid = unsafe { libc::getppid() };
        // SAFETY: `getpgrp` is a read-only process query.
        let pgrp = unsafe { libc::getpgrp() };
        // SAFETY: `getsid(0)` is a read-only process query.
        let sid = unsafe { libc::getsid(0) };
        assert_eq!(me.ppid, ppid);
        assert_eq!(me.pgrp, pgrp);
        assert_eq!(me.sid, sid);
        assert!(me.starttime > 0);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn job_tree_entries_collects_session_and_descendants_safely() {
        use super::{job_tree_entries, ProcStat};
        let self_pid = 10;
        let self_sid = 10;
        let leader = ProcStat {
            pid: 100,
            state: 'S',
            ppid: self_pid,
            pgrp: 100,
            sid: 100,
            starttime: 500,
        };
        // Child that moved into its own process group (`setpgid(0, 0)`) but remains in leader's session.
        let setpgid_child = ProcStat {
            pid: 101,
            state: 'T',
            ppid: 100,
            pgrp: 101,
            sid: 100,
            starttime: 510,
        };
        // Grandchild that called `setsid()` (new session, still linked by ppid + monotonic starttime).
        let setsid_grandchild = ProcStat {
            pid: 102,
            state: 'T',
            ppid: 101,
            pgrp: 102,
            sid: 102,
            starttime: 520,
        };
        // Stale/recycled PID pointing at `ppid == 100` but started *before* leader: must be ignored.
        let older_bogus = ProcStat {
            pid: 103,
            state: 'S',
            ppid: 100,
            pgrp: 103,
            sid: 103,
            starttime: 400,
        };
        // Harness itself and another process in harness's session: must never be included.
        let harness = ProcStat {
            pid: self_pid,
            state: 'R',
            ppid: 1,
            pgrp: self_sid,
            sid: self_sid,
            starttime: 100,
        };
        let harness_sibling = ProcStat {
            pid: 11,
            state: 'S',
            ppid: 100, // even a weird ppid in harness's session is rejected
            pgrp: self_sid,
            sid: self_sid,
            starttime: 600,
        };
        // Unrelated process in another session.
        let unrelated = ProcStat {
            pid: 200,
            state: 'S',
            ppid: 1,
            pgrp: 200,
            sid: 200,
            starttime: 700,
        };

        let entries = [
            harness,
            harness_sibling,
            leader,
            setpgid_child,
            setsid_grandchild,
            older_bogus,
            unrelated,
        ];
        let mut found: Vec<i32> = job_tree_entries(&entries, 100, self_pid, self_sid)
            .into_iter()
            .map(|e| e.pid)
            .collect();
        found.sort_unstable();
        assert_eq!(found, vec![100, 101, 102]);

        // Never inspect or signal when leader_pid matches harness's own session id.
        assert!(job_tree_entries(&entries, self_sid, self_pid, self_sid).is_empty());
    }

    #[cfg(target_os = "linux")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn spawned_tool_child_runs_in_own_session_without_controlling_terminal() {
        let sb = super::Sandbox::host(vec![]);
        // SAFETY: `getsid(0)` is a read-only query of the test runner's own session id.
        let parent_sid = unsafe { libc::getsid(0) };
        let cmd = concat!(
            "stat=$(cat /proc/$$/stat); ",
            "rest=${stat##*) }; ",
            "set -- $rest; ",
            "printf 'pid=%s pgrp=%s sid=%s\\n' \"$$\" \"$3\" \"$4\"; ",
            "if (exec 3</dev/tty) 2>/dev/null; then echo tty=open; else echo tty=detached; fi"
        );
        let res = super::run_child(&sb, "sh", &["-c".into(), cmd.into()], None, 4096).await;
        assert!(!res.is_error, "{}", res.content);
        let mut lines = res.content.lines();
        let ids = lines.next().expect("ids line");
        let tty = lines.next().expect("tty line");
        let mut pid = 0i32;
        let mut pgrp = 0i32;
        let mut sid = 0i32;
        for part in ids.split_whitespace() {
            if let Some(v) = part.strip_prefix("pid=") {
                pid = v.parse().unwrap();
            } else if let Some(v) = part.strip_prefix("pgrp=") {
                pgrp = v.parse().unwrap();
            } else if let Some(v) = part.strip_prefix("sid=") {
                sid = v.parse().unwrap();
            }
        }
        assert!(pid > 0, "{ids}");
        assert_eq!(pgrp, pid, "child must lead its own process group: {ids}");
        assert_eq!(sid, pid, "child must lead its own session: {ids}");
        assert_ne!(
            sid, parent_sid,
            "child must not share the harness's terminal session: {ids}"
        );
        assert_eq!(tty, "tty=detached", "child must have no controlling tty");
    }

    #[cfg(target_os = "linux")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn foreground_child_with_escaped_setsid_writer_completes_via_post_exit_drain() {
        let sb = super::Sandbox::host(vec![]);
        let dir = tempfile::tempdir().unwrap();
        let pid_file = dir.path().join("daemon.pid");
        // Double-fork via `setsid` so the sleeper escapes both pgid and ppid before `sh` exits,
        // while keeping stdout inherited. Post-exit pipe draining must finish cleanly instead of
        // hanging until the call timeout.
        let script = format!(
            "setsid sh -c 'echo $$ > \"{}\"; exec sleep 30' & sleep 0.05; echo leader-finished",
            pid_file.display()
        );
        let started = std::time::Instant::now();
        let res = super::run_child(&sb, "sh", &["-c".into(), script], None, 4096).await;
        let elapsed = started.elapsed();

        // Always clean up the intentionally escaped test sleeper before asserting.
        if let Ok(text) = std::fs::read_to_string(&pid_file) {
            if let Ok(pid) = text.trim().parse::<i32>() {
                // SAFETY: `pid` is the sleeper spawned by this test above.
                unsafe {
                    let _ = libc::kill(pid, libc::SIGKILL);
                }
            }
        }

        assert!(!res.is_error, "{}", res.content);
        assert_eq!(res.content.trim(), "leader-finished");
        assert!(
            elapsed < std::time::Duration::from_secs(5),
            "foreground call hung on escaped setsid writer: {elapsed:?}"
        );
        assert!(sb.check_cleanup().is_ok());
    }
}
