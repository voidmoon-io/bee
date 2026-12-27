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

use std::future::Future;
use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;

use super::profile::{LabKind, LabProfile};

/// Default timeout for one QMP command round-trip.
const QMP_TIMEOUT: Duration = Duration::from_secs(15);
/// Maximum QMP JSON line length accepted from QEMU (256 KiB).
const MAX_QMP_LINE: usize = 256 * 1024;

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
}
