//! QEMU KASAN lab artifact verification, deterministic argv builder, QMP `savevm`/`loadvm`
//! snapshot client, and [`SnapshotBackend`] seam (ADR 0005 §§4–5, synthesis #8/#10/#11).
//!
//! Keeps QEMU process management, kernel hash verification, and snapshot reset cleanly separated
//! from the packet codec and crash detector so:
//! 1. Kernel images are SHA-256 verified before boot (fail-closed on mismatch).
//! 2. QEMU attaches strictly to the lab's isolated tap device (`script=no,downscript=no`) inside
//!    the lab network namespace — never bridged or routed to the host.
//! 3. Stock QEMU QMP `loadvm` implements [`SnapshotBackend`] today while preserving a clean trait
//!    seam for future Nyx-style fast snapshots.

use std::collections::VecDeque;
use std::future::Future;
use std::io;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use comb_wire::{signature, Case, Hex, Outcome, Registry, Step};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;

use super::crash::{
    minimize_case, verify_reliability, CaseOutcomeKind, CrashClass, CrashDetector, CrashOracle,
    DetectedCrash,
};
use super::guest::{GuestClient, GuestError};
use super::profile::{InjectionBackend, LabKind, LabProfile};
use super::run::{CaseRun, Direction, FrameRecord};

/// Default timeout for one QMP command round-trip.
const QMP_TIMEOUT: Duration = Duration::from_secs(15);
/// Maximum QMP JSON line length accepted from QEMU (256 KiB).
const MAX_QMP_LINE: usize = 256 * 1024;
/// Bounded ring size for guest serial console output (256 KiB).
pub const MAX_SERIAL_RING: usize = 256 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum QemuError {
    #[error("profile `{0}` is not a QEMU lab profile")]
    NotQemuProfile(String),
    #[error("missing QEMU lab artifact `{kind}` at {path}")]
    MissingArtifact { kind: &'static str, path: PathBuf },
    #[error("kernel image SHA-256 mismatch for {path}: expected {expected}, got {actual}")]
    KernelHashMismatch {
        path: PathBuf,
        expected: String,
        actual: String,
    },
    #[error("QMP protocol error: {0}")]
    Qmp(String),
    #[error("QMP timed out waiting for `{0}`")]
    Timeout(&'static str),
    #[error("case contains typed guest actions, but no guest agent is connected to this QEMU lab")]
    GuestAgentRequired,
    #[error("guest agent error: {0}")]
    Guest(#[from] GuestError),
    #[error("case render error: {0}")]
    Case(String),
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
}

/// On-disk artifacts required to boot a disposable QEMU lab VM.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QemuArtifacts {
    pub qemu_bin: PathBuf,
    pub kernel_path: PathBuf,
    pub initrd_path: Option<PathBuf>,
    pub rootfs_path: PathBuf,
    /// Optional expected lowercase SHA-256 hex digest of `kernel_path` (overrides profile default).
    pub expected_kernel_sha256: Option<String>,
}

impl QemuArtifacts {
    /// Read operator-configured QEMU lab artifact paths from environment variables.
    ///
    /// Checks profile-specific variables first (`BEE_WIRE_QEMU_<PROFILE>_KERNEL`, etc. where
    /// `<PROFILE>` is uppercase with `-` replaced by `_`, e.g. `QEMU_KASAN`), falling back to
    /// `BEE_WIRE_QEMU_KERNEL`, `BEE_WIRE_QEMU_ROOTFS`, `BEE_WIRE_QEMU_INITRD`,
    /// `BEE_WIRE_QEMU_BIN` (default `/usr/bin/qemu-system-x86_64`), and
    /// `BEE_WIRE_QEMU_KERNEL_SHA256`. Returns `None` unless both `KERNEL` and `ROOTFS` are set.
    pub fn from_env(profile_name: &str) -> Option<Self> {
        let prefix = format!(
            "BEE_WIRE_QEMU_{}_",
            profile_name
                .chars()
                .map(|c| if c.is_ascii_alphanumeric() {
                    c.to_ascii_uppercase()
                } else {
                    '_'
                })
                .collect::<String>()
        );
        let lookup = |suffix: &str| -> Option<String> {
            std::env::var(format!("{prefix}{suffix}"))
                .ok()
                .filter(|v| !v.trim().is_empty())
                .or_else(|| {
                    std::env::var(format!("BEE_WIRE_QEMU_{suffix}"))
                        .ok()
                        .filter(|v| !v.trim().is_empty())
                })
        };
        let kernel_path = PathBuf::from(lookup("KERNEL")?);
        let rootfs_path = PathBuf::from(lookup("ROOTFS")?);
        let initrd_path = lookup("INITRD").map(PathBuf::from);
        let qemu_bin = PathBuf::from(
            lookup("BIN").unwrap_or_else(|| "/usr/bin/qemu-system-x86_64".to_string()),
        );
        let expected_kernel_sha256 = lookup("KERNEL_SHA256");
        Some(Self {
            qemu_bin,
            kernel_path,
            initrd_path,
            rootfs_path,
            expected_kernel_sha256,
        })
    }

    /// Fail-closed validation: verify every required artifact exists as a regular file and check
    /// the kernel image's SHA-256 hash when pinned by `expected_kernel_sha256` or `profile`.
    pub fn verify(&self, profile: &LabProfile) -> Result<String, QemuError> {
        let Some(qp) = &profile.qemu else {
            return Err(QemuError::NotQemuProfile(profile.name.clone()));
        };
        if profile.kind != LabKind::Qemu {
            return Err(QemuError::NotQemuProfile(profile.name.clone()));
        }
        check_file("qemu binary", &self.qemu_bin)?;
        check_file("kernel image", &self.kernel_path)?;
        check_file("rootfs image", &self.rootfs_path)?;
        if let Some(initrd) = &self.initrd_path {
            check_file("initrd image", initrd)?;
        }

        let actual = sha256_file(&self.kernel_path)?;
        let expected = self
            .expected_kernel_sha256
            .as_deref()
            .or(qp.kernel_sha256.as_deref());
        if let Some(want) = expected {
            if !actual.eq_ignore_ascii_case(want.trim()) {
                return Err(QemuError::KernelHashMismatch {
                    path: self.kernel_path.clone(),
                    expected: want.trim().to_ascii_lowercase(),
                    actual,
                });
            }
        }
        Ok(actual)
    }

    /// Build deterministic, isolated QEMU command-line arguments for `profile` inside a lab
    /// network namespace. Never attaches host bridges, user-mode SLIRP, or host networking.
    pub fn build_qemu_args(
        &self,
        profile: &LabProfile,
        overlay_qcow2: &Path,
        qmp_sock: &Path,
        serial_sock: &Path,
        enable_kvm: bool,
    ) -> Result<Vec<String>, QemuError> {
        let Some(qp) = &profile.qemu else {
            return Err(QemuError::NotQemuProfile(profile.name.clone()));
        };
        let mac = format!(
            "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            profile.target.mac[0],
            profile.target.mac[1],
            profile.target.mac[2],
            profile.target.mac[3],
            profile.target.mac[4],
            profile.target.mac[5],
        );
        let mut append = String::from("console=ttyS0 root=/dev/vda rw oops=panic panic=-1 nokaslr");
        if qp.panic_on_warn {
            append.push_str(" panic_on_warn=1");
        }

        let mut args = vec![
            "-machine".into(),
            if enable_kvm {
                "q35,accel=kvm".into()
            } else {
                "q35,accel=tcg".into()
            },
            "-m".into(),
            qp.memory_mib.to_string(),
            "-smp".into(),
            qp.vcpus.to_string(),
            "-kernel".into(),
            self.kernel_path.display().to_string(),
            "-append".into(),
            append,
            "-drive".into(),
            format!("file={},if=virtio,format=qcow2", overlay_qcow2.display()),
            "-netdev".into(),
            format!(
                "tap,id=wire0,ifname={},script=no,downscript=no",
                profile.sender.iface
            ),
            "-device".into(),
            format!("virtio-net-pci,netdev=wire0,mac={mac}"),
            "-qmp".into(),
            format!("unix:{},server=on,wait=off", qmp_sock.display()),
            "-serial".into(),
            format!("unix:{},server=on,wait=off", serial_sock.display()),
            "-display".into(),
            "none".into(),
            "-no-reboot".into(),
        ];
        if let Some(initrd) = &self.initrd_path {
            args.push("-initrd".into());
            args.push(initrd.display().to_string());
        }
        Ok(args)
    }
}

fn check_file(kind: &'static str, path: &Path) -> Result<(), QemuError> {
    match std::fs::metadata(path) {
        Ok(m) if m.is_file() => Ok(()),
        _ => Err(QemuError::MissingArtifact {
            kind,
            path: path.to_path_buf(),
        }),
    }
}

fn sha256_file(path: &Path) -> Result<String, QemuError> {
    let bytes = std::fs::read(path)?;
    let digest = Sha256::digest(&bytes);
    Ok(digest.iter().map(|b| format!("{b:02x}")).collect())
}

// ── Snapshot backend seam & QMP client ─────────────────────────────────────────────────────────

/// Snapshot reset seam (synthesis #10): implemented by stock QEMU QMP `loadvm` today, leaving a
/// clean drop-in seam for Nyx-style fast snapshots later.
pub trait SnapshotBackend {
    fn kind(&self) -> &'static str;
    fn save_root(&mut self) -> impl Future<Output = Result<(), QemuError>> + Send;
    fn reset_to_root(&mut self) -> impl Future<Output = Result<(), QemuError>> + Send;
}

/// Async QEMU Machine Protocol (QMP) client over a Unix domain socket.
pub struct QmpClient {
    reader: BufReader<tokio::net::unix::OwnedReadHalf>,
    writer: tokio::net::unix::OwnedWriteHalf,
    root_snapshot: String,
}

impl QmpClient {
    /// Connect to a QMP Unix socket, read the greeting banner, and negotiate `qmp_capabilities`.
    pub async fn connect(
        sock_path: &Path,
        root_snapshot: impl Into<String>,
    ) -> Result<Self, QemuError> {
        let stream = tokio::time::timeout(QMP_TIMEOUT, UnixStream::connect(sock_path))
            .await
            .map_err(|_| QemuError::Timeout("connect"))??;
        let (r, w) = stream.into_split();
        let mut client = Self {
            reader: BufReader::new(r),
            writer: w,
            root_snapshot: root_snapshot.into(),
        };
        let greeting = client.read_json("greeting").await?;
        if greeting.get("QMP").is_none() {
            return Err(QemuError::Qmp(format!(
                "expected QMP greeting object, got {greeting}"
            )));
        }
        client.execute("qmp_capabilities", None).await?;
        Ok(client)
    }

    /// Execute one QMP command, skipping interleaved asynchronous `{"event": ...}` notices.
    pub async fn execute(&mut self, cmd: &str, args: Option<Value>) -> Result<Value, QemuError> {
        let mut req = json!({ "execute": cmd });
        if let Some(a) = args {
            req["arguments"] = a;
        }
        let mut line = serde_json::to_string(&req).map_err(|e| QemuError::Qmp(e.to_string()))?;
        line.push('\n');
        tokio::time::timeout(QMP_TIMEOUT, self.writer.write_all(line.as_bytes()))
            .await
            .map_err(|_| QemuError::Timeout("write"))??;

        loop {
            let msg = self.read_json("response").await?;
            if msg.get("event").is_some() {
                continue;
            }
            if let Some(err) = msg.get("error") {
                return Err(QemuError::Qmp(format!("QMP `{cmd}` error: {err}")));
            }
            if let Some(ret) = msg.get("return") {
                return Ok(ret.clone());
            }
            return Err(QemuError::Qmp(format!(
                "unexpected QMP reply to `{cmd}`: {msg}"
            )));
        }
    }

    /// Run a Human Monitor Protocol (HMP) command such as `savevm <tag>` or `loadvm <tag>`.
    pub async fn hmp(&mut self, command_line: &str) -> Result<String, QemuError> {
        let ret = self
            .execute(
                "human-monitor-command",
                Some(json!({ "command-line": command_line })),
            )
            .await?;
        let text = ret.as_str().unwrap_or_default().to_string();
        if text.to_ascii_lowercase().contains("error:") {
            return Err(QemuError::Qmp(format!(
                "HMP `{command_line}` failed: {}",
                text.trim()
            )));
        }
        Ok(text)
    }

    /// Query guest VM run state (`running`, `paused`, `internal-error`, `shutdown`, ...).
    pub async fn query_status(&mut self) -> Result<String, QemuError> {
        let ret = self.execute("query-status", None).await?;
        ret.get("status")
            .and_then(Value::as_str)
            .map(str::to_string)
            .ok_or_else(|| QemuError::Qmp(format!("query-status missing `status`: {ret}")))
    }

    /// Ask QEMU to terminate cleanly.
    pub async fn quit(&mut self) -> Result<(), QemuError> {
        let _ = self.execute("quit", None).await?;
        Ok(())
    }

    async fn read_json(&mut self, label: &'static str) -> Result<Value, QemuError> {
        let mut buf = String::new();
        let n = tokio::time::timeout(
            QMP_TIMEOUT,
            (&mut self.reader)
                .take(MAX_QMP_LINE as u64 + 1)
                .read_line(&mut buf),
        )
        .await
        .map_err(|_| QemuError::Timeout(label))??;
        if n == 0 {
            return Err(QemuError::Qmp(format!("QMP closed while awaiting {label}")));
        }
        if buf.len() > MAX_QMP_LINE {
            return Err(QemuError::Qmp(format!(
                "QMP {label} line exceeded {MAX_QMP_LINE} bytes"
            )));
        }
        serde_json::from_str(buf.trim()).map_err(|e| QemuError::Qmp(format!("bad QMP JSON: {e}")))
    }
}

impl SnapshotBackend for QmpClient {
    fn kind(&self) -> &'static str {
        "qmp-loadvm"
    }

    async fn save_root(&mut self) -> Result<(), QemuError> {
        let cmd = format!("savevm {}", self.root_snapshot);
        self.hmp(&cmd).await?;
        Ok(())
    }

    async fn reset_to_root(&mut self) -> Result<(), QemuError> {
        let cmd = format!("loadvm {}", self.root_snapshot);
        self.hmp(&cmd).await?;
        Ok(())
    }
}

// ── Serial console collector, QEMU session runner, and CrashOracle ─────────────────────────────

struct SerialRing {
    total_bytes: u64,
    buf: VecDeque<u8>,
}

/// Continuously drains a QEMU guest serial console stream into a bounded ring buffer so every
/// Case can slice the exact console output emitted during its execution.
pub struct SerialCollector {
    ring: Arc<Mutex<SerialRing>>,
    task: tokio::task::JoinHandle<()>,
}

impl SerialCollector {
    /// Start draining `reader` in the background until EOF or drop.
    pub fn spawn<R>(mut reader: R) -> Self
    where
        R: AsyncRead + Unpin + Send + 'static,
    {
        let ring = Arc::new(Mutex::new(SerialRing {
            total_bytes: 0,
            buf: VecDeque::with_capacity(8192),
        }));
        let shared = ring.clone();
        let task = tokio::spawn(async move {
            let mut chunk = [0u8; 4096];
            loop {
                match reader.read(&mut chunk).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        let mut guard = shared.lock().unwrap_or_else(|e| e.into_inner());
                        for &b in &chunk[..n] {
                            if guard.buf.len() >= MAX_SERIAL_RING {
                                guard.buf.pop_front();
                            }
                            guard.buf.push_back(b);
                        }
                        guard.total_bytes = guard.total_bytes.saturating_add(n as u64);
                    }
                }
            }
        });
        Self { ring, task }
    }

    /// Current monotonic byte offset in the serial stream.
    pub fn mark(&self) -> u64 {
        self.ring
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .total_bytes
    }

    /// Return all bytes received since `mark` (clamped to [`MAX_SERIAL_RING`]).
    pub fn read_since(&self, mark: u64) -> String {
        let guard = self.ring.lock().unwrap_or_else(|e| e.into_inner());
        let delta = guard.total_bytes.saturating_sub(mark) as usize;
        let take = delta.min(guard.buf.len());
        let skip = guard.buf.len().saturating_sub(take);
        let bytes: Vec<u8> = guard.buf.iter().skip(skip).copied().collect();
        String::from_utf8_lossy(&bytes).into_owned()
    }

    /// Wait up to `max_wait` for serial bytes past `mark` to arrive and settle for `quiet`, then
    /// return everything collected since `mark`.
    pub async fn wait_for_settle(&self, mark: u64, quiet: Duration, max_wait: Duration) -> String {
        let deadline = Instant::now() + max_wait;
        let mut last = self.mark();
        let mut last_change = Instant::now();
        while Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(5)).await;
            let now = self.mark();
            if now != last {
                last = now;
                last_change = Instant::now();
            } else if now > mark && last_change.elapsed() >= quiet {
                break;
            }
        }
        self.read_since(mark)
    }
}

impl Drop for SerialCollector {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Result of executing one [`Case`] inside a disposable QEMU lab session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QemuCaseOutcome {
    pub sent_frames: usize,
    pub guest_steps_run: usize,
    pub console_log: String,
    pub detected_crash: Option<DetectedCrash>,
    pub snapshot_restored: bool,
}

impl QemuCaseOutcome {
    /// Convert this QEMU execution into a standard [`CaseRun`] so `net_send`, `net_diff`,
    /// `net_run_get`, and PCAPNG export handle QEMU and `netns` labs uniformly.
    pub fn to_case_run(&self, reg: &Registry, case: &Case) -> CaseRun {
        let mut frames = Vec::new();
        let mut anomalies: Vec<String> = Vec::new();
        if let Ok(rendered) = case.render(reg) {
            let send_steps: Vec<(usize, &comb_wire::Send)> = case
                .steps
                .iter()
                .enumerate()
                .filter_map(|(idx, s)| match s {
                    Step::Send(send) => Some((idx, send)),
                    Step::Guest(_) => None,
                })
                .collect();
            let mut at_us = 0u64;
            for (f, (step, send)) in rendered.into_iter().zip(send_steps) {
                at_us = at_us.saturating_add(f.delay_us);
                let seed = &case.seeds[send.seed];
                let pkt = reg.dissect(&seed.first, &f.bytes, &seed.opts());
                let wire_len = u32::try_from(f.bytes.len()).unwrap_or(u32::MAX);
                let anoms = pkt.anomaly_set();
                anomalies.extend(anoms.iter().cloned());
                frames.push(FrameRecord {
                    direction: Direction::Sent,
                    at_us,
                    wire_len,
                    bytes: Hex(f.bytes),
                    summary: pkt.summary(),
                    signature: signature(&pkt),
                    anomalies: anoms,
                    step: Some(step),
                    answer: None,
                    error: None,
                });
            }
        }
        anomalies.sort();
        anomalies.dedup();

        let id = if case.id.is_empty() {
            case.compute_id()
        } else {
            case.id.clone()
        };
        let response = match &self.detected_crash {
            Some(crash) => format!(
                "{}:{}",
                outcome_kind_label(crash.outcome),
                crash_class_label(crash.class)
            ),
            None => "ok".into(),
        };
        CaseRun {
            frames,
            dropped: 0,
            outcome: Outcome {
                case: id,
                response,
                anomalies,
            },
        }
    }
}

const fn outcome_kind_label(kind: CaseOutcomeKind) -> &'static str {
    match kind {
        CaseOutcomeKind::Ok => "ok",
        CaseOutcomeKind::AnomalousResponse => "anomalous_response",
        CaseOutcomeKind::Degraded => "degraded",
        CaseOutcomeKind::Warn => "warn",
        CaseOutcomeKind::Crash => "crash",
        CaseOutcomeKind::Hang => "hang",
    }
}

const fn crash_class_label(class: CrashClass) -> &'static str {
    match class {
        CrashClass::Kasan => "kasan",
        CrashClass::Kmsan => "kmsan",
        CrashClass::Kcsan => "kcsan",
        CrashClass::Ubsan => "ubsan",
        CrashClass::Bug => "bug",
        CrashClass::Panic => "panic",
        CrashClass::Gpf => "gpf",
        CrashClass::Warning => "warning",
        CrashClass::Lockup => "lockup",
        CrashClass::RcuStall => "rcu_stall",
        CrashClass::HungTask => "hung_task",
        CrashClass::NullDeref => "null_deref",
        CrashClass::UserCrash => "user_crash",
    }
}

/// Async frame-injection transport attached to a live [`QemuLabHandle`] (host tap or in-guest
/// `AF_PACKET` virtio-net-header backend, synthesis #9).
pub trait QemuFrameSender: Send + Sync {
    fn backend(&self) -> InjectionBackend {
        InjectionBackend::HostTap
    }

    fn send_batch<'a>(
        &'a self,
        frames: Vec<comb_wire::Frame>,
    ) -> Pin<Box<dyn Future<Output = Result<(), QemuError>> + Send + 'a>>;
}

/// Configuration for a live [`QemuLabHandle`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QemuLabConfig {
    pub serial_wait: Duration,
    pub suppressions: Vec<String>,
    pub kernel_sha256: Option<String>,
}

impl Default for QemuLabConfig {
    fn default() -> Self {
        Self {
            serial_wait: Duration::from_millis(250),
            suppressions: Vec::new(),
            kernel_sha256: None,
        }
    }
}

/// Result of live QEMU crash reproduction and optional minimization via [`QemuLabHandle`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QemuReproResult {
    pub detected: Option<DetectedCrash>,
    pub minimized_case: Option<Case>,
    pub steps_removed: usize,
    pub ops_removed: usize,
    pub repro_hits: u32,
    pub repro_trials: u32,
    pub console_log: String,
}

/// Ready-to-run QEMU lab handle combining a [`QemuSession<QmpClient>`] with a frame-injection
/// transport (`QemuFrameSender`) so `WireRuntime` can drive `net_send`, `net_diff`, and
/// `net_crash_triage` directly against a disposable guest VM.
pub struct QemuLabHandle {
    session: QemuSession<QmpClient>,
    sender: Arc<dyn QemuFrameSender>,
    config: QemuLabConfig,
}

impl QemuLabHandle {
    pub fn new(
        session: QemuSession<QmpClient>,
        sender: Arc<dyn QemuFrameSender>,
        config: QemuLabConfig,
    ) -> Self {
        Self {
            session,
            sender,
            config,
        }
    }

    pub fn profile(&self) -> &LabProfile {
        self.session.profile()
    }

    pub fn backend(&self) -> InjectionBackend {
        self.sender.backend()
    }

    pub fn kernel_sha256(&self) -> Option<&str> {
        self.config.kernel_sha256.as_deref()
    }

    /// Execute one Case on the attached QEMU lab, restoring the root snapshot first.
    pub async fn run_case(
        &mut self,
        reg: &Registry,
        case: &Case,
        window: Duration,
    ) -> Result<QemuCaseOutcome, QemuError> {
        let sups: Vec<&str> = self
            .config
            .suppressions
            .iter()
            .map(String::as_str)
            .collect();
        let wait = window.max(self.config.serial_wait);
        let sender = self.sender.clone();
        self.session
            .run_case(reg, case, &sups, wait, move |batch| {
                let s = sender.clone();
                async move { s.send_batch(batch).await }
            })
            .await
    }

    /// Reproduce a Case on this QEMU lab, optionally minimize it with [`minimize_case`], and
    /// measure N-of-M reliability with [`verify_reliability`].
    pub async fn reproduce_and_minimize(
        &mut self,
        reg: &Registry,
        case: &Case,
        trials: u32,
        minimize: bool,
        extra_suppressions: &[&str],
    ) -> Result<QemuReproResult, QemuError> {
        let trials = trials.clamp(1, 10);
        let mut sups: Vec<String> = self.config.suppressions.clone();
        for s in extra_suppressions {
            sups.push((*s).to_string());
        }
        let sup_refs: Vec<&str> = sups.iter().map(String::as_str).collect();

        let sender = self.sender.clone();
        let initial = self
            .session
            .run_case(
                reg,
                case,
                &sup_refs,
                self.config.serial_wait,
                move |batch| {
                    let s = sender.clone();
                    async move { s.send_batch(batch).await }
                },
            )
            .await?;

        let Some(detected) = initial.detected_crash else {
            return Ok(QemuReproResult {
                detected: None,
                minimized_case: None,
                steps_removed: 0,
                ops_removed: 0,
                repro_hits: 0,
                repro_trials: trials,
                console_log: initial.console_log,
            });
        };

        let sender_oracle = self.sender.clone();
        let mut oracle = QemuCrashOracle {
            session: &mut self.session,
            registry: reg,
            suppressions: sups,
            serial_wait: self.config.serial_wait,
            send_batch: move |batch: Vec<comb_wire::Frame>| {
                let s = sender_oracle.clone();
                async move { s.send_batch(batch).await }
            },
        };

        let (eval_case, minimized_case, steps_removed, ops_removed) = if minimize {
            let min = minimize_case(&mut oracle, reg, case, &detected)
                .await
                .map_err(QemuError::Qmp)?;
            (
                min.case.clone(),
                Some(min.case),
                min.steps_removed,
                min.ops_removed,
            )
        } else {
            (case.clone(), None, 0, 0)
        };

        let rel = verify_reliability(&mut oracle, &eval_case, &detected, trials)
            .await
            .map_err(QemuError::Qmp)?;

        Ok(QemuReproResult {
            detected: Some(detected),
            minimized_case,
            steps_removed,
            ops_removed,
            repro_hits: rel.hits,
            repro_trials: rel.trials,
            console_log: initial.console_log,
        })
    }

    /// Ask QEMU to quit cleanly over QMP.
    pub async fn shutdown(mut self) {
        let _ = self.session.snapshot.quit().await;
    }
}

/// Orchestrates snapshot reset, typed [`Step::Guest`] actions, wire frame batches, and serial
/// crash detection for a disposable QEMU lab (`ADR 0005 §§5–6`).
pub struct QemuSession<S: SnapshotBackend> {
    profile: LabProfile,
    snapshot: S,
    serial: SerialCollector,
    guest: Option<GuestClient>,
}

impl<S: SnapshotBackend> QemuSession<S> {
    pub fn new(
        profile: LabProfile,
        snapshot: S,
        serial: SerialCollector,
        guest: Option<GuestClient>,
    ) -> Result<Self, QemuError> {
        if profile.kind != LabKind::Qemu {
            return Err(QemuError::NotQemuProfile(profile.name));
        }
        Ok(Self {
            profile,
            snapshot,
            serial,
            guest,
        })
    }

    pub fn profile(&self) -> &LabProfile {
        &self.profile
    }

    pub fn snapshot_backend(&self) -> &S {
        &self.snapshot
    }

    /// Reset to the root snapshot, interleave typed `Step::Guest` actions and `Step::Send` frame
    /// batches in exact Case order, collect guest serial output, and run [`CrashDetector`].
    pub async fn run_case<F, Fut>(
        &mut self,
        reg: &Registry,
        case: &Case,
        suppressions: &[&str],
        serial_wait: Duration,
        mut send_batch: F,
    ) -> Result<QemuCaseOutcome, QemuError>
    where
        F: FnMut(Vec<comb_wire::Frame>) -> Fut,
        Fut: Future<Output = Result<(), QemuError>>,
    {
        if case.has_guest_actions() && self.guest.is_none() {
            return Err(QemuError::GuestAgentRequired);
        }
        let rendered = case
            .render(reg)
            .map_err(|e| QemuError::Case(e.to_string()))?;

        // Always restore the clean root snapshot before executing a Case (synthesis #10).
        self.snapshot.reset_to_root().await?;
        if let Some(guest) = self.guest.as_mut() {
            let _ = guest.reset().await;
        }
        let mark = self.serial.mark();

        let mut pending: Vec<comb_wire::Frame> = Vec::new();
        let mut send_idx = 0usize;
        let mut sent_frames = 0usize;
        let mut guest_steps_run = 0usize;

        for step in &case.steps {
            match step {
                Step::Guest(action) => {
                    if !pending.is_empty() {
                        let batch = std::mem::take(&mut pending);
                        sent_frames += batch.len();
                        send_batch(batch).await?;
                    }
                    let guest = self.guest.as_mut().ok_or(QemuError::GuestAgentRequired)?;
                    guest.execute(action.clone()).await?;
                    guest_steps_run += 1;
                }
                Step::Send(_) => {
                    if let Some(frame) = rendered.get(send_idx).cloned() {
                        pending.push(frame);
                    }
                    send_idx += 1;
                }
            }
        }
        if !pending.is_empty() {
            sent_frames += pending.len();
            send_batch(pending).await?;
        }

        let console_log = self
            .serial
            .wait_for_settle(mark, Duration::from_millis(15), serial_wait)
            .await;
        let detected_crash = CrashDetector::parse(&console_log, suppressions);

        Ok(QemuCaseOutcome {
            sent_frames,
            guest_steps_run,
            console_log,
            detected_crash,
            snapshot_restored: true,
        })
    }
}

/// Adapts a [`QemuSession`] + frame sender into a [`CrashOracle`] so [`super::crash::minimize_case`]
/// and [`super::crash::verify_reliability`] drive real QEMU snapshot resets and serial crash
/// detection directly.
pub struct QemuCrashOracle<'a, S, F>
where
    S: SnapshotBackend + Send,
{
    pub session: &'a mut QemuSession<S>,
    pub registry: &'a Registry,
    pub suppressions: Vec<String>,
    pub serial_wait: Duration,
    pub send_batch: F,
}

impl<'a, S, F, Fut> CrashOracle for QemuCrashOracle<'a, S, F>
where
    S: SnapshotBackend + Send,
    F: FnMut(Vec<comb_wire::Frame>) -> Fut + Send,
    Fut: Future<Output = Result<(), QemuError>> + Send,
{
    async fn run(&mut self, case: &Case) -> Result<Option<DetectedCrash>, String> {
        let sups: Vec<&str> = self.suppressions.iter().map(String::as_str).collect();
        match self
            .session
            .run_case(
                self.registry,
                case,
                &sups,
                self.serial_wait,
                &mut self.send_batch,
            )
            .await
        {
            Ok(outcome) => Ok(outcome.detected_crash),
            // During step-dropping minimization, a candidate may drop a prerequisite `Listen`
            // step before a `SetSockOpt` step. Treat action-level refusals as non-reproducing
            // candidates rather than aborting minimization, while real QMP/I/O errors still fail.
            Err(QemuError::Guest(GuestError::Action(_))) => Ok(None),
            Err(e) => Err(e.to_string()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::UnixListener;

    #[test]
    fn artifacts_verify_enforces_kernel_sha256_and_builds_isolated_tap_argv() {
        let tmp = tempfile::tempdir().unwrap();
        let qemu_bin = tmp.path().join("qemu");
        let kernel = tmp.path().join("vmlinuz");
        let rootfs = tmp.path().join("rootfs.qcow2");
        std::fs::write(&qemu_bin, b"qemu").unwrap();
        std::fs::write(&kernel, b"fake-kasan-kernel").unwrap();
        std::fs::write(&rootfs, b"fake-rootfs").unwrap();

        let profile = LabProfile::qemu_kasan();
        let good_hash = sha256_file(&kernel).unwrap();
        let arts = QemuArtifacts {
            qemu_bin: qemu_bin.clone(),
            kernel_path: kernel.clone(),
            initrd_path: None,
            rootfs_path: rootfs.clone(),
            expected_kernel_sha256: Some(good_hash.clone()),
        };
        assert_eq!(arts.verify(&profile).unwrap(), good_hash);

        // Wrong kernel hash must fail closed.
        let mut bad = arts.clone();
        bad.expected_kernel_sha256 = Some("0".repeat(64));
        assert!(matches!(
            bad.verify(&profile),
            Err(QemuError::KernelHashMismatch { .. })
        ));

        // Netns profile must be rejected by QEMU artifact verification.
        assert!(matches!(
            arts.verify(&LabProfile::netns_basic()),
            Err(QemuError::NotQemuProfile(_))
        ));

        let args = arts
            .build_qemu_args(
                &profile,
                &tmp.path().join("ovl.qcow2"),
                &tmp.path().join("qmp.sock"),
                &tmp.path().join("serial.sock"),
                true,
            )
            .unwrap();
        let joined = args.join(" ");
        assert!(joined.contains("panic_on_warn=1"), "{joined}");
        assert!(
            joined.contains("tap,id=wire0,ifname=tap0,script=no,downscript=no"),
            "{joined}"
        );
        assert!(joined.contains("-no-reboot"), "{joined}");
        assert!(
            !joined.contains("user,"),
            "must never enable SLIRP user net"
        );
    }

    #[tokio::test]
    async fn qmp_client_handles_greeting_events_savevm_loadvm_and_errors() {
        let tmp = tempfile::tempdir().unwrap();
        let sock = tmp.path().join("qmp.sock");
        let listener = UnixListener::bind(&sock).unwrap();

        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let (r, mut w) = stream.into_split();
            let mut lines = BufReader::new(r).lines();
            w.write_all(b"{\"QMP\":{\"version\":{\"qemu\":{\"major\":9}},\"capabilities\":[]}}\n")
                .await
                .unwrap();

            // 1. qmp_capabilities
            let l1 = lines.next_line().await.unwrap().unwrap();
            assert!(l1.contains("qmp_capabilities"));
            w.write_all(b"{\"return\":{}}\n").await.unwrap();

            // 2. savevm root-ready (preceded by an async event to verify skipping)
            let l2 = lines.next_line().await.unwrap().unwrap();
            assert!(l2.contains("savevm root-ready"));
            w.write_all(b"{\"event\":\"STOP\",\"timestamp\":{\"seconds\":1}}\n")
                .await
                .unwrap();
            w.write_all(b"{\"return\":\"\"}\n").await.unwrap();

            // 3. loadvm root-ready
            let l3 = lines.next_line().await.unwrap().unwrap();
            assert!(l3.contains("loadvm root-ready"));
            w.write_all(b"{\"return\":\"\"}\n").await.unwrap();

            // 4. query-status
            let l4 = lines.next_line().await.unwrap().unwrap();
            assert!(l4.contains("query-status"));
            w.write_all(b"{\"return\":{\"running\":true,\"status\":\"running\"}}\n")
                .await
                .unwrap();

            // 5. HMP error is propagated cleanly
            let l5 = lines.next_line().await.unwrap().unwrap();
            assert!(l5.contains("loadvm missing"));
            w.write_all(b"{\"return\":\"Error: Could not find snapshot 'missing'\\n\"}\n")
                .await
                .unwrap();
        });

        let mut client = QmpClient::connect(&sock, "root-ready").await.unwrap();
        assert_eq!(client.kind(), "qmp-loadvm");
        client.save_root().await.unwrap();
        client.reset_to_root().await.unwrap();
        assert_eq!(client.query_status().await.unwrap(), "running");
        let err = client.hmp("loadvm missing").await.unwrap_err();
        assert!(matches!(err, QemuError::Qmp(_)), "{err:?}");

        server.await.unwrap();
    }

    #[tokio::test]
    async fn qemu_session_and_crash_oracle_minimize_double_sided_case_over_qmp_guest_and_serial() {
        use std::net::{Ipv4Addr, Ipv6Addr, TcpListener};
        use std::sync::atomic::{AtomicUsize, Ordering};

        use comb_wire::{GuestAction, GuestProto, GuestSockOpt, Op, OpEntry, Seed, Value};

        use crate::wire::crash::{minimize_case, verify_reliability, CrashRecordKind, CrashReport};
        use crate::wire::guest::{serve_stream, GuestAgent};

        let tmp = tempfile::tempdir().unwrap();
        let qmp_sock = tmp.path().join("qmp.sock");
        let qmp_listener = UnixListener::bind(&qmp_sock).unwrap();
        let loadvm_count = Arc::new(AtomicUsize::new(0));
        let loadvm_counter = loadvm_count.clone();

        // 1. Mock QMP server: acknowledges qmp_capabilities and counts every `loadvm root-ready`.
        let qmp_server = tokio::spawn(async move {
            let (stream, _) = qmp_listener.accept().await.unwrap();
            let (r, mut w) = stream.into_split();
            let mut lines = BufReader::new(r).lines();
            w.write_all(b"{\"QMP\":{\"version\":{\"qemu\":{\"major\":9}},\"capabilities\":[]}}\n")
                .await
                .unwrap();
            while let Ok(Some(line)) = lines.next_line().await {
                if line.contains("qmp_capabilities") {
                    w.write_all(b"{\"return\":{}}\n").await.unwrap();
                } else if line.contains("loadvm root-ready") {
                    loadvm_counter.fetch_add(1, Ordering::SeqCst);
                    w.write_all(b"{\"return\":\"\"}\n").await.unwrap();
                } else {
                    w.write_all(b"{\"return\":{}}\n").await.unwrap();
                }
            }
        });

        // 2. Real typed GuestAgent over UnixStream::pair() executing real Listen + SetSockOpt.
        let (guest_srv, guest_cli) = UnixStream::pair().unwrap();
        let mut agent =
            GuestAgent::new("lo").with_bind_addrs(Ipv4Addr::LOCALHOST, Ipv6Addr::LOCALHOST);
        let guest_task = tokio::spawn(async move {
            let _ = serve_stream(guest_srv, &mut agent).await;
        });
        let guest_client = GuestClient::from_stream(guest_cli);

        // 3. Real serial stream pair: emits a KASAN oops when a frame with IPv4 IHL==2 arrives.
        let (serial_rx, serial_tx) = UnixStream::pair().unwrap();
        let serial = SerialCollector::spawn(serial_rx);
        let serial_tx = Arc::new(tokio::sync::Mutex::new(serial_tx));

        let qmp = QmpClient::connect(&qmp_sock, "root-ready").await.unwrap();
        let mut session =
            QemuSession::new(LabProfile::qemu_kasan(), qmp, serial, Some(guest_client)).unwrap();

        // Build a double-sided Case: noise Send, Listen+SetSockOpt Guest steps, trigger Send
        // (with noise TTL op + trigger IHL=2 pin op), trailing noise Send.
        let free_port = {
            let l = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            l.local_addr().unwrap().port()
        };
        let reg = Registry::standard();
        let mut raw = vec![2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1, 0x08, 0x00];
        raw.extend_from_slice(&[
            0x45, 0, 0, 28, 0, 1, 0, 0, 64, 1, 0, 0, 10, 9, 1, 1, 10, 9, 1, 2, 8, 0, 0, 0, 0, 1, 0,
            1,
        ]);
        let noise_op = OpEntry {
            op: Op::Set {
                path: "ipv4.ttl".into(),
                value: Value::Uint(33),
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
            reason: Some("short ihl trigger".into()),
            from: None,
        };
        let mut case = Case::new(vec![Seed::new("ethernet", &raw)])
            .send(0, vec![noise_op.clone()], 0)
            .guest(GuestAction::Listen {
                proto: GuestProto::Tcp,
                port: free_port,
                ipv6: false,
            })
            .guest(GuestAction::SetSockOpt {
                proto: GuestProto::Tcp,
                port: free_port,
                option: GuestSockOpt::TcpNoDelay,
                value: 1,
            })
            .send(0, vec![noise_op.clone(), trigger_op, noise_op.clone()], 0)
            .send(0, vec![noise_op], 0);
        case.seal(&reg).unwrap();

        // Reset the mock guest agent between snapshot restores so Listen on `free_port` works
        // on every replay just as a real VM snapshot restore resets guest kernel sockets.
        let kasan_oops = b"[   14.221] BUG: KASAN: slab-out-of-bounds in ip_rcv_core+0x1a4/0x410\n\
[   14.222] Read of size 4 at addr ffff888012345678 by task ksoftirqd/0/14\n\
[   14.223] Call Trace:\n\
[   14.224]  dump_stack_lvl+0x48/0x70\n\
[   14.225]  kasan_report+0xda/0x110\n\
[   14.226]  ip_rcv_core+0x1a4/0x410\n\
[   14.227]  ip_rcv+0x52/0x1e0\n\
[   14.228] ==================================================================\n";

        let tx_clone = serial_tx.clone();
        let initial = session
            .run_case(
                &reg,
                &case,
                &[],
                Duration::from_millis(80),
                move |batch: Vec<comb_wire::Frame>| {
                    let tx = tx_clone.clone();
                    async move {
                        if batch
                            .iter()
                            .any(|f| f.bytes.len() > 14 && (f.bytes[14] & 0x0f) == 2)
                        {
                            tx.lock().await.write_all(kasan_oops).await?;
                        }
                        Ok(())
                    }
                },
            )
            .await
            .unwrap();
        assert!(initial.snapshot_restored);
        assert_eq!(initial.guest_steps_run, 2);
        assert_eq!(initial.sent_frames, 3);
        let crash = initial.detected_crash.expect("KASAN detected on serial");
        assert_eq!(crash.guilty_frame.as_deref(), Some("ip_rcv_core"));

        // Clear guest sockets before minimization (simulating snapshot reset on our in-process agent).
        session.guest.as_mut().unwrap().reset().await.unwrap();

        let tx_min = serial_tx.clone();
        let mut oracle = QemuCrashOracle {
            session: &mut session,
            registry: &reg,
            suppressions: Vec::new(),
            serial_wait: Duration::from_millis(50),
            send_batch: move |batch: Vec<comb_wire::Frame>| {
                let tx = tx_min.clone();
                async move {
                    if batch
                        .iter()
                        .any(|f| f.bytes.len() > 14 && (f.bytes[14] & 0x0f) == 2)
                    {
                        tx.lock().await.write_all(kasan_oops).await?;
                    }
                    Ok(())
                }
            },
        };
        let minimized = minimize_case(&mut oracle, &reg, &case, &crash)
            .await
            .unwrap();
        assert_eq!(minimized.case.steps.len(), 1);
        assert!(minimized.steps_removed >= 4);
        assert!(minimized.ops_removed >= 2);

        let rel = verify_reliability(&mut oracle, &minimized.case, &crash, 3)
            .await
            .unwrap();
        assert_eq!(rel.hits, 3);
        assert_eq!(rel.trials, 3);
        assert!(
            loadvm_count.load(Ordering::SeqCst) >= 5,
            "every evaluation must restore root-ready snapshot"
        );

        let report = CrashReport::from_detected(
            &crash,
            "qemu-kasan",
            !LabProfile::qemu_kasan().shares_host_kernel(),
            Some(case.id.clone()),
            Some(minimized.case),
            rel.hits,
            rel.trials,
        );
        assert!(report.kernel_oracle);
        assert_eq!(report.record_kind, CrashRecordKind::CrashReport);
        assert_eq!(report.repro_hits, 3);
        assert_eq!(report.repro_trials, 3);

        drop(session);
        qmp_server.abort();
        guest_task.abort();
    }
}
