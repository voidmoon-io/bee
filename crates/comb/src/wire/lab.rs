//! A lab: its holder process, its wire worker, and the harness's handle on both.
//!
//! The holder owns the lab's namespaces, and they last exactly as long as it does. It exits when
//! the harness closes its stdin, so a lab cannot outlive the process that started it, and ending
//! one removes its interfaces, addresses and sockets with nothing to clean up by name.

use std::io::{self, Read, Write};
use std::net::IpAddr;
use std::os::fd::{AsFd, AsRawFd};
use std::os::unix::fs::MetadataExt;
use std::os::unix::process::CommandExt;
use std::process::{Command, ExitCode, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdin, ChildStdout};

use super::control::{
    FromWire, Sent, ToWire, MAX_CAPTURED, MAX_CAPTURED_BYTES, MAX_FRAME, MAX_SEND, MAX_SEND_BYTES,
    MAX_WAIT_MS, PROTOCOL_VERSION,
};
use super::netlink::{offloads_off, Netlink};
use super::profile::LabProfile;
use super::sys;
use crate::control::{FrameReader, FrameWriter};

/// How long a holder or worker may take to come up, and a worker to answer past the time an
/// exchange itself takes.
const GRACE: Duration = Duration::from_secs(10);

/// What the holder prints once the lab is built.
#[derive(Serialize, Deserialize)]
struct Ready {
    netns_ino: u64,
}

/// `comb lab-holder --profile <name>`. Expects to start in a new user and network namespace.
///
/// Once the lab is built the holder only waits, so it gives up every capability first. When the
/// harness has opened the lab's namespaces it says so with a byte on stdin, and from then on
/// nothing else running as this user can read the holder's descriptors or attach to it: one of
/// them is the target's namespace.
pub fn holder_main(profile: &str) -> ExitCode {
    // First, before anything else opens a descriptor of its own.
    if let Err(e) = sys::close_inherited() {
        eprintln!("lab holder: close inherited descriptors: {e}");
        return ExitCode::from(1);
    }
    let Some(profile) = LabProfile::named(profile) else {
        eprintln!("lab holder: no lab profile named {profile}");
        return ExitCode::from(2);
    };
    // Held until exit: the target's namespace exists only while something refers to it.
    let (ready, _target_ns) = match build(&profile) {
        Ok(built) => built,
        Err(e) => {
            eprintln!("lab holder: {e}");
            return ExitCode::from(1);
        }
    };
    if let Err(e) = sys::keep_only_capability(None) {
        eprintln!("lab holder: drop capabilities: {e}");
        return ExitCode::from(1);
    }
    let line = serde_json::to_string(&ready).unwrap_or_default();
    let mut out = io::stdout().lock();
    if writeln!(out, "{line}").and_then(|()| out.flush()).is_err() {
        return ExitCode::from(1);
    }
    drop(out);
    let mut sink = [0u8; 64];
    let mut stdin = io::stdin().lock();
    let mut hidden = false;
    loop {
        match stdin.read(&mut sink) {
            Ok(0) => return ExitCode::SUCCESS,
            Ok(_) if hidden => {}
            Ok(_) => {
                if let Err(e) = sys::hide_from_peers() {
                    eprintln!("lab holder: {e}");
                    return ExitCode::from(1);
                }
                hidden = true;
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => return ExitCode::from(1),
        }
    }
}

fn sysctl(path: &str, value: &str) -> Result<(), String> {
    std::fs::write(path, value).map_err(|e| format!("write {path}: {e}"))
}

/// Build the profile's topology. The caller starts in the lab's namespace and ends there.
fn build(p: &LabProfile) -> Result<(Ready, std::fs::File), String> {
    let step = |what: &'static str| move |e: io::Error| format!("{what}: {e}");
    let lab_ns = sys::current_netns().map_err(step("open the lab namespace"))?;
    let netns_ino = sys::netns_ino().map_err(step("read the lab namespace"))?;
    sys::new_netns().map_err(step("create the target namespace"))?;
    let target_ns = sys::current_netns().map_err(step("open the target namespace"))?;
    sys::enter_netns(lab_ns.as_fd()).map_err(step("return to the lab namespace"))?;

    let mut nl = Netlink::open().map_err(step("open netlink"))?;
    nl.veth(
        (&p.sender.iface, p.sender.mac),
        (&p.target.iface, p.target.mac),
        target_ns.as_raw_fd(),
    )
    .map_err(step("create the veth pair"))?;
    // The sender's kernel stays silent: no addresses, and no IPv6 to announce itself with.
    let no_v6 = format!("/proc/sys/net/ipv6/conf/{}/disable_ipv6", p.sender.iface);
    if std::path::Path::new(&no_v6).exists() {
        sysctl(&no_v6, "1")?;
    }
    offloads_off(&p.sender.iface).map_err(step("turn off sender offloads"))?;
    let sender = sys::if_index(&p.sender.iface).map_err(step("find the sender interface"))?;
    nl.up(sender)
        .map_err(step("bring the sender interface up"))?;

    sys::enter_netns(target_ns.as_fd()).map_err(step("enter the target namespace"))?;
    let mut nl = Netlink::open().map_err(step("open netlink in the target"))?;
    let lo = sys::if_index("lo").map_err(step("find the target loopback"))?;
    nl.up(lo).map_err(step("bring the target loopback up"))?;
    let target = sys::if_index(&p.target.iface).map_err(step("find the target interface"))?;
    offloads_off(&p.target.iface).map_err(step("turn off target offloads"))?;
    nl.address(target, IpAddr::V4(p.target.ipv4), p.ipv4_prefix)
        .map_err(step("add the target IPv4 address"))?;
    nl.address(target, IpAddr::V6(p.target.ipv6), p.ipv6_prefix)
        .map_err(step("add the target IPv6 address"))?;
    nl.up(target)
        .map_err(step("bring the target interface up"))?;
    nl.neighbor(target, IpAddr::V4(p.sender.ipv4), p.sender.mac)
        .map_err(step("add the sender IPv4 neighbor"))?;
    nl.neighbor(target, IpAddr::V6(p.sender.ipv6), p.sender.mac)
        .map_err(step("add the sender IPv6 neighbor"))?;
    // Every ICMP error is an observation, so none is held back by the rate limiter.
    sysctl("/proc/sys/net/ipv4/icmp_ratelimit", "0")?;
    sysctl("/proc/sys/net/ipv6/icmp/ratelimit", "0")?;
    sys::enter_netns(lab_ns.as_fd()).map_err(step("return to the lab namespace"))?;
    Ok((Ready { netns_ino }, target_ns))
}

#[derive(Debug, thiserror::Error)]
pub enum LabError {
    /// This machine does not let an unprivileged process create the namespaces a lab needs.
    #[error(
        "this host does not allow unprivileged user namespaces ({0}); check the sysctls \
         kernel.unprivileged_userns_clone, user.max_user_namespaces, \
         kernel.apparmor_restrict_unprivileged_userns and \
         kernel.unprivileged_userns_apparmor_policy"
    )]
    Unsupported(io::Error),
    #[error("no lab profile named {0}")]
    UnknownProfile(String),
    #[error("start the lab: {0}")]
    Spawn(io::Error),
    #[error("lab holder: {0}")]
    Holder(String),
    #[error("wire worker: {0}")]
    Worker(String),
    #[error("{0}")]
    Limit(String),
}

/// A frame to send, and how long to wait before sending it.
#[derive(Clone, Copy, Debug)]
pub struct Frame<'a> {
    pub bytes: &'a [u8],
    pub delay_us: u32,
}

/// A frame captured from the lab. `bytes` came from the target and are untrusted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Captured {
    /// Microseconds since the exchange began.
    pub at_us: u64,
    /// The frame's length on the wire, which is more than `bytes` if it was cut short.
    pub wire_len: u32,
    pub bytes: Vec<u8>,
}

/// What one exchange sent and what came back while it ran.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Exchange {
    /// One entry per frame given, in order.
    pub sent: Vec<Sent>,
    pub received: Vec<Captured>,
    /// Frames that arrived but were left out because a limit was reached.
    pub dropped: u32,
}

/// Lines a child wrote to stderr, kept to explain a failure.
#[derive(Clone, Default)]
struct Notes(Arc<Mutex<Vec<String>>>);

impl Notes {
    fn follow(&self, stderr: Option<tokio::process::ChildStderr>) {
        let Some(stderr) = stderr else { return };
        let notes = self.0.clone();
        tokio::spawn(async move {
            let mut lines = BufReader::new(stderr.take(64 * 1024)).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                notes
                    .lock()
                    .expect("notes lock")
                    .push(bee_core::safe_text::safe_line(&line).into_owned());
            }
        });
    }

    /// `what`, followed by whatever the child said.
    async fn explain(&self, what: &str) -> String {
        // The child's last words may still be in the pipe.
        tokio::time::sleep(Duration::from_millis(50)).await;
        let said = self.0.lock().expect("notes lock").join("; ");
        if said.is_empty() {
            what.to_string()
        } else {
            format!("{what}: {said}")
        }
    }
}

/// A running lab and the worker inside it. Dropping it ends both.
pub struct Lab {
    profile: LabProfile,
    netns_ino: u64,
    holder: Child,
    hold: Option<ChildStdin>,
    worker: Child,
    writer: FrameWriter<ChildStdin>,
    reader: FrameReader<ChildStdout>,
    notes: Notes,
    next_req: u64,
    /// False from the moment a request is written until its answer has been read whole, and for
    /// good after anything goes wrong in between: the two ends no longer agree on where a frame
    /// starts.
    in_step: bool,
}

impl Lab {
    /// Start the lab `profile` names and a worker inside it.
    ///
    /// `command` builds the command that runs this program's `lab-holder` or `wire-worker`
    /// subcommand with the arguments it is given. A `pre_exec` hook it adds runs before the child
    /// enters the lab's namespaces, so confinement that would stop that entry (a seccomp filter,
    /// a read-only `/proc`) cannot be added there.
    pub async fn start(
        profile: &str,
        session: &str,
        command: &(dyn Fn(&[&str]) -> io::Result<Command> + Send + Sync),
    ) -> Result<Lab, LabError> {
        let profile =
            LabProfile::named(profile).ok_or_else(|| LabError::UnknownProfile(profile.into()))?;

        let mut cmd =
            command(&["lab-holder", "--profile", &profile.name]).map_err(LabError::Spawn)?;
        // SAFETY: the hook makes only async-signal-safe system calls and does not allocate.
        unsafe {
            cmd.pre_exec(sys::new_lab_namespaces);
        }
        cmd.env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut holder = tokio::process::Command::from(cmd)
            .kill_on_drop(true)
            .spawn()
            .map_err(|e| match e.raw_os_error() {
                Some(libc::EPERM | libc::EACCES | libc::ENOSPC | libc::EINVAL) => {
                    LabError::Unsupported(e)
                }
                _ => LabError::Spawn(e),
            })?;
        let notes = Notes::default();
        notes.follow(holder.stderr.take());
        let mut hold = holder.stdin.take();
        let stdout = holder
            .stdout
            .take()
            .ok_or_else(|| LabError::Holder("no stdout".into()))?;
        let mut line = String::new();
        let mut stdout = BufReader::new(stdout.take(4096));
        let ready: Ready = match tokio::time::timeout(GRACE, stdout.read_line(&mut line)).await {
            Ok(Ok(n)) if n > 0 => serde_json::from_str(&line)
                .map_err(|e| LabError::Holder(format!("unreadable ready line: {e}")))?,
            Ok(_) => {
                return Err(LabError::Holder(
                    notes.explain("exited before the lab was built").await,
                ))
            }
            Err(_) => {
                return Err(LabError::Holder(
                    notes.explain("timed out building the lab").await,
                ))
            }
        };

        // The holder is in the lab's namespaces now, so these name them. Its target namespace is
        // reachable from no path, so nothing started here can join it.
        let pid = holder
            .id()
            .ok_or_else(|| LabError::Holder("exited after building the lab".into()))?;
        let user_ns =
            std::fs::File::open(format!("/proc/{pid}/ns/user")).map_err(LabError::Spawn)?;
        let net_ns = std::fs::File::open(format!("/proc/{pid}/ns/net")).map_err(LabError::Spawn)?;
        if net_ns.metadata().map_err(LabError::Spawn)?.ino() != ready.netns_ino {
            return Err(LabError::Holder(
                "its network namespace is not the one it reported".into(),
            ));
        }

        // The holder may now close itself off: nothing needs to open its namespaces again.
        if let Some(hold) = hold.as_mut() {
            let told = async {
                hold.write_all(b"\n").await?;
                hold.flush().await
            };
            if !matches!(tokio::time::timeout(GRACE, told).await, Ok(Ok(()))) {
                return Err(LabError::Holder(notes.explain("stopped listening").await));
            }
        }

        let mut cmd = command(&["wire-worker", "--session", session]).map_err(LabError::Spawn)?;
        let (user_fd, net_fd) = (user_ns.as_raw_fd(), net_ns.as_raw_fd());
        // SAFETY: the hook makes only async-signal-safe system calls and does not allocate. The
        // two descriptors stay open in the parent until after the spawn returns.
        unsafe {
            cmd.pre_exec(move || sys::join_lab_namespaces(user_fd, net_fd));
        }
        cmd.env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut worker = tokio::process::Command::from(cmd)
            .kill_on_drop(true)
            .spawn()
            .map_err(LabError::Spawn)?;
        drop((user_ns, net_ns));
        let worker_notes = Notes::default();
        worker_notes.follow(worker.stderr.take());
        let stdin = worker
            .stdin
            .take()
            .ok_or_else(|| LabError::Worker("no stdin".into()))?;
        let stdout = worker
            .stdout
            .take()
            .ok_or_else(|| LabError::Worker("no stdout".into()))?;
        let mut lab = Lab {
            netns_ino: ready.netns_ino,
            holder,
            hold,
            worker,
            writer: FrameWriter::new(stdin),
            reader: FrameReader::new(stdout, MAX_FRAME as u64)
                .with_frame_limits(MAX_CAPTURED, MAX_CAPTURED_BYTES as u64),
            notes: worker_notes,
            next_req: 1,
            in_step: true,
            profile,
        };
        let init = ToWire::Init {
            session_id: session.to_string(),
            netns_ino: lab.netns_ino,
            iface: lab.profile.sender.iface.clone(),
        };
        lab.write(&init, &[]).await?;
        match lab.read(GRACE).await? {
            (
                FromWire::Hello {
                    version,
                    interfaces,
                },
                segments,
            ) if segments.is_empty() => {
                if version != PROTOCOL_VERSION {
                    return Err(LabError::Worker(format!(
                        "speaks protocol {version}, not {PROTOCOL_VERSION}"
                    )));
                }
                // The topology is the containment: the worker must see the lab and nothing else.
                let known = ["lo", lab.profile.sender.iface.as_str()];
                if let Some(other) = interfaces.iter().find(|i| !known.contains(&i.as_str())) {
                    return Err(LabError::Worker(format!(
                        "can see {other}, which is not a lab interface"
                    )));
                }
            }
            (FromWire::Error { message, .. }, _) => return Err(LabError::Worker(message)),
            _ => return Err(LabError::Worker("did not answer with hello".into())),
        }
        lab.in_step = true;
        Ok(lab)
    }

    /// The topology this lab was built from.
    pub fn profile(&self) -> &LabProfile {
        &self.profile
    }

    /// The process ids of the holder and the worker, while they run.
    pub fn pids(&self) -> (Option<u32>, Option<u32>) {
        (self.holder.id(), self.worker.id())
    }

    /// Write a request. Until its answer is read the lab is out of step.
    async fn write(&mut self, msg: &ToWire, frames: &[&[u8]]) -> Result<(), LabError> {
        self.in_step = false;
        match tokio::time::timeout(GRACE, self.writer.write(msg, frames)).await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(e)) => Err(LabError::Worker(self.notes.explain(&e.to_string()).await)),
            Err(_) => Err(LabError::Worker("stopped reading requests".into())),
        }
    }

    async fn read(&mut self, wait: Duration) -> Result<(FromWire, Vec<Vec<u8>>), LabError> {
        match tokio::time::timeout(wait, self.reader.read::<FromWire>()).await {
            Ok(Ok(Some(frame))) => Ok(frame),
            Ok(Ok(None)) => Err(LabError::Worker(self.notes.explain("exited").await)),
            Ok(Err(e)) => Err(LabError::Worker(self.notes.explain(&e.to_string()).await)),
            Err(_) => Err(LabError::Worker("timed out".into())),
        }
    }

    /// Send `frames` in order and capture what arrives until `window` after the last one.
    ///
    /// A frame the kernel refuses is reported in its [`Sent`] entry and the rest are still sent.
    /// A request over a limit is refused with [`LabError::Limit`] and changes nothing. After any
    /// other `Err` from the worker's side of the exchange, or if a call is dropped before it
    /// returns, the lab refuses further exchanges.
    pub async fn exchange(
        &mut self,
        frames: &[Frame<'_>],
        window: Duration,
    ) -> Result<Exchange, LabError> {
        if frames.len() > MAX_SEND {
            return Err(LabError::Limit(format!(
                "{} frames; the limit is {MAX_SEND}",
                frames.len()
            )));
        }
        if let Some(long) = frames.iter().find(|f| f.bytes.len() > MAX_FRAME) {
            return Err(LabError::Limit(format!(
                "a frame of {} bytes; the limit is {MAX_FRAME}",
                long.bytes.len()
            )));
        }
        let total: usize = frames.iter().map(|f| f.bytes.len()).sum();
        if total > MAX_SEND_BYTES {
            return Err(LabError::Limit(format!(
                "{total} bytes of frames; the limit is {MAX_SEND_BYTES}"
            )));
        }
        let delay = Duration::from_micros(frames.iter().map(|f| u64::from(f.delay_us)).sum());
        let limit = Duration::from_millis(u64::from(MAX_WAIT_MS));
        if window > limit || delay > limit {
            return Err(LabError::Limit(format!(
                "the delays and the window may each be at most {MAX_WAIT_MS} ms"
            )));
        }
        if !self.in_step {
            return Err(LabError::Worker(
                "an earlier exchange failed or was abandoned, so this lab is no longer usable"
                    .into(),
            ));
        }
        let req_id = self.next_req;
        self.next_req += 1;
        let request = ToWire::Exchange {
            req_id,
            delays_us: frames.iter().map(|f| f.delay_us).collect(),
            // Rounded up, so a window shorter than a millisecond is still a window.
            window_ms: window.as_micros().div_ceil(1000) as u32,
        };
        let bytes: Vec<&[u8]> = frames.iter().map(|f| f.bytes).collect();
        self.write(&request, &bytes).await?;
        match self.read(delay + window + GRACE).await? {
            (
                FromWire::Exchanged {
                    req_id: got,
                    sent,
                    received,
                    dropped,
                },
                segments,
            ) if got == req_id && received.len() == segments.len() => {
                self.in_step = true;
                Ok(Exchange {
                    sent,
                    received: received
                        .into_iter()
                        .zip(segments)
                        .map(|(r, bytes)| Captured {
                            at_us: r.at_us,
                            wire_len: r.wire_len,
                            bytes,
                        })
                        .collect(),
                    dropped,
                })
            }
            // The worker refused the request and is waiting for the next one.
            (
                FromWire::Error {
                    req_id: Some(got),
                    message,
                },
                segments,
            ) if got == req_id && segments.is_empty() => {
                self.in_step = true;
                Err(LabError::Worker(message))
            }
            (FromWire::Error { message, .. }, _) => Err(LabError::Worker(message)),
            _ => Err(LabError::Worker("an answer to another request".into())),
        }
    }

    /// End the worker and then the lab, and wait until both processes are gone.
    pub async fn shutdown(mut self) {
        // A worker that is out of step may be stuck writing an answer nobody will read.
        let asked = self.in_step && self.write(&ToWire::Shutdown, &[]).await.is_ok();
        if !asked
            || tokio::time::timeout(GRACE, self.worker.wait())
                .await
                .is_err()
        {
            let _ = self.worker.kill().await;
        }
        // The holder exits when its stdin closes.
        self.hold = None;
        if tokio::time::timeout(GRACE, self.holder.wait())
            .await
            .is_err()
        {
            let _ = self.holder.kill().await;
        }
    }
}
