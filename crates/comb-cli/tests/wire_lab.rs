//! A Wire lab end to end, through the real `comb` binary: frames built with comb-wire go out of
//! the worker's raw socket, a Linux network stack in the lab's target namespace answers them, and
//! ending the lab leaves nothing behind.
//!
//! The lab needs unprivileged user namespaces. Where the host forbids them the tests skip, unless
//! `WIRE_LAB_REQUIRED` is set, which CI does so that a skip there is a failure.
#![cfg(target_os = "linux")]

use std::process::{Command, Stdio};
use std::time::Duration;

use comb::control::{FrameReader, FrameWriter};
use comb::wire::control::{FromWire, ToWire};
use comb::wire::lab::{Exchange, Frame, Lab, LabError};
use comb::wire::run::{run_case, run_cases, run_strategy, BatchLimits, Direction, RunError};
use comb_wire::{expand, Answer, Case, DissectOptions, Fixup, Registry, Seed, StrategyError};

const WINDOW: Duration = Duration::from_millis(300);

fn comb(args: &[&str]) -> std::io::Result<Command> {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_comb"));
    cmd.args(args);
    Ok(cmd)
}

async fn start() -> Option<Lab> {
    match Lab::start("netns-basic", "s1", &comb).await {
        Ok(lab) => Some(lab),
        Err(LabError::Unsupported(e)) if std::env::var_os("WIRE_LAB_REQUIRED").is_none() => {
            eprintln!("skipping: {e}");
            None
        }
        Err(e) => panic!("{e}"),
    }
}

const SENDER_MAC: [u8; 6] = [2, 0, 0, 0, 0, 1];
const TARGET_MAC: [u8; 6] = [2, 0, 0, 0, 0, 2];

fn ethernet(dst: [u8; 6], ethertype: u16) -> Vec<u8> {
    let mut f = dst.to_vec();
    f.extend_from_slice(&SENDER_MAC);
    f.extend_from_slice(&ethertype.to_be_bytes());
    f
}

/// The frame with every length and checksum worked out by comb-wire.
fn fixed(frame: Vec<u8>) -> Vec<u8> {
    let mut case = Case::new(vec![Seed::new("ethernet", &frame)]).send(0, vec![], 0);
    case.fixup = Fixup::RecomputeAll;
    case.render(&Registry::standard()).unwrap().remove(0).bytes
}

/// Who has 10.9.0.2? Tell 10.9.0.1.
fn arp_request() -> Vec<u8> {
    let mut f = ethernet([0xff; 6], 0x0806);
    f.extend_from_slice(&[0, 1, 8, 0, 6, 4, 0, 1]);
    f.extend_from_slice(&SENDER_MAC);
    f.extend_from_slice(&[10, 9, 0, 1]);
    f.extend_from_slice(&[0; 6]);
    f.extend_from_slice(&[10, 9, 0, 2]);
    f
}

fn ping4(seq: u8) -> Vec<u8> {
    let mut f = ethernet(TARGET_MAC, 0x0800);
    f.extend_from_slice(&[0x45, 0, 0, 0, 0, 1, 0, 0, 64, 1, 0, 0]);
    f.extend_from_slice(&[10, 9, 0, 1, 10, 9, 0, 2]);
    f.extend_from_slice(&[8, 0, 0, 0, 0x42, 0x42, 0, seq]);
    f.extend_from_slice(b"wire lab");
    fixed(f)
}

fn ping6() -> Vec<u8> {
    let mut f = ethernet(TARGET_MAC, 0x86dd);
    f.extend_from_slice(&[0x60, 0, 0, 0, 0, 0, 58, 64]);
    f.extend_from_slice(&[0xfd, 0, 0, 9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    f.extend_from_slice(&[0xfd, 0, 0, 9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
    f.extend_from_slice(&[128, 0, 0, 0, 0x42, 0x42, 0, 1]);
    f.extend_from_slice(b"wire lab");
    fixed(f)
}

async fn send(lab: &mut Lab, frames: &[&[u8]]) -> Exchange {
    let frames: Vec<Frame<'_>> = frames
        .iter()
        .map(|bytes| Frame { bytes, delay_us: 0 })
        .collect();
    lab.exchange(&frames, WINDOW).await.unwrap()
}

/// The frames from the target whose byte at `at` is `value` under this EtherType. The target
/// also speaks unasked (router solicitations, multicast reports), so replies are picked out.
fn replies(got: &Exchange, ethertype: u16, at: usize, value: u8) -> Vec<&[u8]> {
    got.received
        .iter()
        .map(|c| c.bytes.as_slice())
        .filter(|b| {
            b.len() > at
                && b[6..12] == TARGET_MAC
                && b[12..14] == ethertype.to_be_bytes()
                && b[at] == value
        })
        .collect()
}

/// comb-wire finds nothing wrong with the frame: its lengths and checksums are right.
fn assert_clean(frame: &[u8]) {
    let pkt = Registry::standard().dissect("ethernet", frame, &DissectOptions::default());
    assert!(pkt.anomalies().is_empty(), "{:?}", pkt.anomalies());
}

fn gone(pid: u32) -> bool {
    !std::path::Path::new(&format!("/proc/{pid}")).exists()
}

fn host_interfaces() -> String {
    std::fs::read_to_string("/proc/net/dev").unwrap()
}

#[tokio::test]
async fn arp_and_pings_are_answered_by_the_target() {
    let Some(mut lab) = start().await else { return };
    assert!(lab.profile().shares_host_kernel());

    let got = send(&mut lab, &[&arp_request()]).await;
    assert_eq!(got.sent.len(), 1);
    assert_eq!(got.sent[0].error, None);
    let arp = replies(&got, 0x0806, 21, 2);
    assert_eq!(arp.len(), 1, "{:?}", got.received);
    // The reply says who has 10.9.0.2.
    assert_eq!(arp[0][22..28], TARGET_MAC);
    assert_eq!(arp[0][28..32], [10, 9, 0, 2]);

    // Two pings 20 ms apart, and one over IPv6, all answered in order.
    let (a, b, c) = (ping4(1), ping4(2), ping6());
    let frames = [
        Frame {
            bytes: &a,
            delay_us: 0,
        },
        Frame {
            bytes: &b,
            delay_us: 20_000,
        },
        Frame {
            bytes: &c,
            delay_us: 0,
        },
    ];
    let got = lab.exchange(&frames, WINDOW).await.unwrap();
    assert!(got.sent.iter().all(|s| s.error.is_none()), "{:?}", got.sent);
    // Times count from the start of the exchange, and so does the schedule.
    assert!(got.sent[1].at_us >= 20_000, "{:?}", got.sent);
    let echo = replies(&got, 0x0800, 34, 0);
    assert_eq!(echo.len(), 2, "{:?}", got.received);
    assert_eq!(echo[0][40..42], [0, 1]);
    assert_eq!(echo[1][40..42], [0, 2]);
    assert_eq!(echo[0][42..], *b"wire lab");
    let echo6 = replies(&got, 0x86dd, 54, 129);
    assert_eq!(echo6.len(), 1, "{:?}", got.received);
    // Offloads are off, so the replies carry real checksums.
    for frame in echo.iter().chain(&echo6) {
        assert_clean(frame);
    }
    // Nothing the worker sent is reported as received.
    assert!(got.received.iter().all(|c| c.bytes[6..12] != SENDER_MAC));
    lab.shutdown().await;
}

#[tokio::test]
async fn a_refused_frame_is_reported_and_the_rest_are_sent() {
    let Some(mut lab) = start().await else { return };
    // Longer than the link carries.
    let long = vec![0u8; 4000];
    let got = send(&mut lab, &[&long, &arp_request()]).await;
    assert!(got.sent[0].error.is_some());
    assert_eq!(got.sent[1].error, None);
    assert_eq!(replies(&got, 0x0806, 21, 2).len(), 1);

    // Limits are refused before anything is sent, and the lab is still usable after.
    let frame = arp_request();
    let slow = [Frame {
        bytes: &frame,
        delay_us: 0,
    }];
    let err = lab
        .exchange(&slow, Duration::from_secs(11))
        .await
        .unwrap_err();
    assert!(matches!(err, LabError::Limit(_)), "{err}");
    let many = vec![
        Frame {
            bytes: &frame,
            delay_us: 0
        };
        1025
    ];
    let err = lab.exchange(&many, WINDOW).await.unwrap_err();
    assert!(matches!(err, LabError::Limit(_)), "{err}");
    let got = send(&mut lab, &[&frame]).await;
    assert_eq!(replies(&got, 0x0806, 21, 2).len(), 1);
    lab.shutdown().await;
}

#[tokio::test]
async fn ending_a_lab_leaves_nothing_behind() {
    let Some(lab) = start().await else { return };
    // The lab's interfaces never exist in this process's network.
    assert!(!host_interfaces().contains("lab0"));
    assert!(!host_interfaces().contains("tgt0"));
    let (Some(holder), Some(worker)) = lab.pids() else {
        panic!("a running lab has two processes");
    };
    lab.shutdown().await;
    assert!(gone(holder) && gone(worker));

    // Dropping a lab without shutting it down ends it too.
    let Some(lab) = start().await else { return };
    let (Some(holder), Some(worker)) = lab.pids() else {
        panic!("a running lab has two processes");
    };
    drop(lab);
    for _ in 0..100 {
        if gone(holder) && gone(worker) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("the lab's processes outlived it");
}

/// The thread or process with this status file holds exactly the capabilities `caps`, in every
/// set that can grant one, and can gain no more.
fn assert_confined(status: &std::path::Path, caps: &str) {
    let status = std::fs::read_to_string(status).unwrap();
    let field = |name: &str| {
        let line = status.lines().find(|l| l.starts_with(name)).unwrap();
        line.split_whitespace().nth(1).unwrap().to_string()
    };
    for set in ["CapPrm:", "CapEff:", "CapBnd:"] {
        assert_eq!(field(set), caps, "{set}");
    }
    assert_eq!(field("CapInh:"), "0000000000000000");
    assert_eq!(field("CapAmb:"), "0000000000000000");
    assert_eq!(field("NoNewPrivs:"), "1");
}

#[tokio::test]
async fn the_worker_and_the_holder_keep_no_more_than_they_need() {
    let Some(lab) = start().await else { return };
    let (_, Some(worker)) = lab.pids() else {
        panic!("a running lab has a worker");
    };
    // Every thread, since the kernel keeps capabilities per thread. There is exactly one.
    let tasks: Vec<_> = std::fs::read_dir(format!("/proc/{worker}/task"))
        .unwrap()
        .map(|t| t.unwrap().path())
        .collect();
    assert_eq!(tasks.len(), 1, "{tasks:?}");
    // CAP_NET_RAW (bit 13) and nothing else, now or after any exec.
    assert_confined(&tasks[0].join("status"), "0000000000002000");

    // The holder has finished building the lab and keeps nothing at all.
    let (Some(holder), _) = lab.pids() else {
        panic!("a running lab has a holder");
    };
    let tasks = std::fs::read_dir(format!("/proc/{holder}/task")).unwrap();
    assert_eq!(tasks.count(), 1);
    assert_confined(
        &std::path::PathBuf::from(format!("/proc/{holder}/status")),
        "0000000000000000",
    );
    lab.shutdown().await;
}

/// A UDP datagram to a port nothing listens on.
fn udp_to_closed_port() -> Vec<u8> {
    let mut f = ethernet(TARGET_MAC, 0x0800);
    f.extend_from_slice(&[0x45, 0, 0, 0, 0, 2, 0, 0, 64, 17, 0, 0]);
    f.extend_from_slice(&[10, 9, 0, 1, 10, 9, 0, 2]);
    f.extend_from_slice(&[0x9c, 0x40, 0, 9, 0, 0, 0, 0]);
    f.extend_from_slice(b"wire lab");
    fixed(f)
}

#[tokio::test]
async fn a_case_runs_and_each_answer_is_matched_to_its_step() {
    let Some(mut lab) = start().await else { return };
    let reg = Registry::standard();
    let seeds = [ping4(7), udp_to_closed_port(), ping6()];
    let mut case = Case::new(seeds.iter().map(|f| Seed::new("ethernet", f)).collect())
        .send(0, vec![], 0)
        .send(1, vec![], 20_000)
        .send(2, vec![], 0);
    case.seal(&reg).unwrap();
    let run = run_case(&mut lab, &reg, &case, WINDOW).await.unwrap();

    // The echo reply, the port unreachable that quotes the datagram, and the IPv6 echo reply.
    let answer = |step: usize| {
        let got: Vec<_> = run.answers_to(step).collect();
        assert_eq!(got.len(), 1, "step {step}: {:#?}", run.frames);
        (got[0].answer.unwrap(), got[0].signature.clone())
    };
    assert_eq!(answer(0), (Answer::Reply, "icmp:0/0".into()));
    assert_eq!(answer(1), (Answer::Error, "icmp:3/3".into()));
    assert_eq!(answer(2), (Answer::Reply, "icmpv6:129/0".into()));
    assert_eq!(run.outcome.case, case.id);
    assert_eq!(run.outcome.response, "icmp:0/0,icmp:3/3,icmpv6:129/0");
    assert!(run.outcome.anomalies.is_empty(), "{:?}", run.outcome);

    // The log is complete: every frame sent, byte for byte and in order, and every capture.
    let sent: Vec<_> = run
        .frames
        .iter()
        .filter(|f| f.direction == Direction::Sent)
        .collect();
    assert_eq!(sent.len(), 3);
    for (i, f) in sent.iter().enumerate() {
        assert_eq!(f.step, Some(i));
        assert_eq!(f.bytes.0, seeds[i]);
        assert_eq!(f.error, None);
    }
    assert!(run.frames.windows(2).all(|w| w[0].at_us <= w[1].at_us));
    assert_eq!(run.dropped, 0);
    // An answer never comes before the frame it answers.
    for f in run.frames.iter().filter(|f| f.answer.is_some()) {
        assert!(f.at_us >= sent[f.step.unwrap()].at_us);
    }
    // What the target said unasked is in the log too, matched to nothing.
    assert!(run
        .frames
        .iter()
        .filter(|f| f.direction == Direction::Received && f.step.is_none())
        .all(|f| f.answer.is_none()));
    // The log is JSON a tool can return.
    let json = serde_json::to_value(&run).unwrap();
    assert_eq!(json["frames"][0]["direction"], "sent");

    // A ping whose checksum is a lie is dropped by the target: no answer, and the run says what
    // was wrong with the frame.
    let mut bad = ping4(8);
    let last = bad.len() - 1;
    bad[last] ^= 0xff;
    let case = Case::new(vec![Seed::new("ethernet", &bad)]).send(0, vec![], 0);
    let run = run_case(&mut lab, &reg, &case, WINDOW).await.unwrap();
    assert_eq!(run.frames[0].bytes.0, bad);
    assert_eq!(run.answers_to(0).count(), 0);
    assert_eq!(run.outcome.response, "none");
    assert_eq!(run.outcome.anomalies, ["icmp:bad_checksum"]);

    // A frame refused by the kernel is distinguished from target silence.
    let oversized = vec![0u8; 4000];
    let case = Case::new(vec![Seed::new("ethernet", &oversized)]).send(0, vec![], 0);
    let run = run_case(&mut lab, &reg, &case, WINDOW).await.unwrap();
    assert!(run.frames[0].error.is_some());
    assert_eq!(run.outcome.response, "send_error");
    lab.shutdown().await;
}

#[tokio::test]
async fn strategy_and_batch_runs_group_outcomes_and_enforce_guards() {
    let Some(mut lab) = start().await else { return };
    let reg = Registry::standard();
    let seed = Seed::new("ethernet", &ping4(1));

    // Unknown strategies fail before touching the lab.
    let err = run_strategy(
        &mut lab,
        &reg,
        "does_not_exist",
        &seed,
        1,
        BatchLimits::default(),
    )
    .await
    .unwrap_err();
    assert!(
        matches!(err, RunError::Strategy(StrategyError::Unknown(_))),
        "{err}"
    );

    // Kernel-crash strategies are refused on netns labs unless host_kernel_strategies is set.
    let err = run_strategy(
        &mut lab,
        &reg,
        "frag_overlap",
        &seed,
        1,
        BatchLimits::default(),
    )
    .await
    .unwrap_err();
    assert!(
        matches!(err, RunError::HostKernelRefused { ref strategy, .. } if strategy == "frag_overlap"),
        "{err}"
    );

    // Pre-expanded kernel-crash Cases cannot bypass the guard through run_cases either.
    let mut big_ping = ethernet(TARGET_MAC, 0x0800);
    big_ping.extend_from_slice(&[0x45, 0, 0, 0, 0, 1, 0, 0, 64, 1, 0, 0]);
    big_ping.extend_from_slice(&[10, 9, 0, 1, 10, 9, 0, 2]);
    big_ping.extend_from_slice(&[8, 0, 0, 0, 0x42, 0x42, 0, 2]);
    big_ping.extend_from_slice(b"wire lab fragment payload 32byte");
    let frag_seed = Seed::new("ethernet", &fixed(big_ping));
    let expanded = expand(&reg, "frag_overlap", &frag_seed, 1, 100).unwrap();
    assert!(!expanded.cases.is_empty());
    let err = run_cases(&mut lab, &reg, &expanded.cases, BatchLimits::default())
        .await
        .unwrap_err();
    assert!(
        matches!(err, RunError::HostKernelRefused { ref strategy, .. } if strategy == "frag_overlap"),
        "{err}"
    );

    // Multi-step strategies enforce total frames (not only case count) before sending anything.
    let multi_frame_cap = BatchLimits {
        max_frames: expanded.plan.count,
        host_kernel_strategies: true,
        ..BatchLimits::default()
    };
    let err = run_strategy(
        &mut lab,
        &reg,
        "frag_overlap",
        &frag_seed,
        1,
        multi_frame_cap,
    )
    .await
    .unwrap_err();
    assert!(
        matches!(err, RunError::FrameLimit { planned, limit } if planned > limit),
        "{err}"
    );

    // Frame limits are enforced before expansion and before sending anything.
    let tiny = BatchLimits {
        max_frames: 2,
        ..BatchLimits::default()
    };
    let err = run_strategy(&mut lab, &reg, "checksum_lies", &seed, 1, tiny)
        .await
        .unwrap_err();
    assert!(
        matches!(err, RunError::FrameLimit { limit: 2, .. }),
        "{err}"
    );

    // A non-kernel-crash strategy runs against the real stack and folds its outcomes into groups.
    let limits = BatchLimits {
        window: Duration::from_millis(50),
        max_frames: 64,
        pps: 0,
        group_keep: 5,
        host_kernel_strategies: false,
    };
    let run = run_strategy(&mut lab, &reg, "checksum_lies", &seed, 7, limits)
        .await
        .unwrap();
    assert_eq!(run.batch.runs.len(), run.plan.count);
    assert_eq!(run.batch.frames_sent, run.plan.count);
    assert!(!run.batch.groups.is_empty());
    // Every checksum lie on ping4 should be dropped silently by the kernel stack.
    assert!(
        run.batch.runs.iter().all(|r| r.outcome.response == "none"),
        "{:#?}",
        run.batch.groups
    );
    let json = serde_json::to_value(&run).unwrap();
    assert_eq!(json["plan"]["strategy"], "checksum_lies");

    // Mixed batch: one clean ping + two bad-checksum pings produce two groups, with the valid
    // reply flagged as an outlier, and PPS pacing holds the batch to its rate.
    let mut bad1 = ping4(11);
    *bad1.last_mut().unwrap() ^= 0x0f;
    let mut bad2 = ping4(12);
    *bad2.last_mut().unwrap() ^= 0xf0;
    let cases = [
        Case::new(vec![Seed::new("ethernet", &ping4(10))]).send(0, vec![], 0),
        Case::new(vec![Seed::new("ethernet", &bad1)]).send(0, vec![], 0),
        Case::new(vec![Seed::new("ethernet", &bad2)]).send(0, vec![], 0),
    ];
    let paced = BatchLimits {
        window: Duration::from_millis(20),
        max_frames: 10,
        pps: 20, // 50ms per frame -> 3 cases spaced across at least ~100ms
        group_keep: 5,
        host_kernel_strategies: false,
    };
    let started = std::time::Instant::now();
    let batch = run_cases(&mut lab, &reg, &cases, paced).await.unwrap();
    assert!(
        started.elapsed() >= Duration::from_millis(90),
        "expected PPS pacing >= 90ms, elapsed {:?}",
        started.elapsed()
    );
    assert_eq!(batch.frames_sent, 3);
    assert_eq!(batch.groups.len(), 2, "{:#?}", batch.groups);
    assert_eq!(batch.groups[0].response, "none");
    assert_eq!(batch.groups[0].count, 2);
    assert!(!batch.groups[0].outlier);
    assert_eq!(batch.groups[1].response, "icmp:0/0");
    assert_eq!(batch.groups[1].count, 1);
    assert!(batch.groups[1].outlier);
    lab.shutdown().await;
}

#[tokio::test]
async fn an_abandoned_exchange_ends_the_lab() {
    let Some(mut lab) = start().await else { return };
    let (Some(holder), Some(worker)) = lab.pids() else {
        panic!("a running lab has two processes");
    };
    let frame = arp_request();
    let frames = [Frame {
        bytes: &frame,
        delay_us: 0,
    }];
    // Given up on while the worker is still capturing.
    let long = lab.exchange(&frames, Duration::from_secs(5));
    assert!(tokio::time::timeout(Duration::from_millis(50), long)
        .await
        .is_err());
    // The answer to that request is still on its way, so the next one cannot be matched to its
    // own and is refused.
    let err = lab.exchange(&frames, WINDOW).await.unwrap_err();
    assert!(matches!(err, LabError::Worker(_)), "{err}");
    // Ending the lab does not wait for the worker to finish what was abandoned.
    let began = std::time::Instant::now();
    lab.shutdown().await;
    assert!(began.elapsed() < Duration::from_secs(3));
    assert!(gone(holder) && gone(worker));
}

#[tokio::test]
async fn unknown_profiles_are_refused() {
    let err = Lab::start("the-internet", "s1", &comb).await.err().unwrap();
    assert!(matches!(err, LabError::UnknownProfile(_)), "{err}");
}

#[tokio::test]
async fn a_worker_outside_the_lab_refuses_to_start() {
    // Started here, in this process's namespaces, and told the lab is somewhere else.
    let args = [
        "wire-worker",
        "--session",
        "s1",
        "--netns-ino",
        "1",
        "--iface",
        "lo",
    ];
    let mut cmd = tokio::process::Command::from(comb(&args).unwrap());
    let mut worker = cmd
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut writer = FrameWriter::new(worker.stdin.take().unwrap());
    let mut reader = FrameReader::new(worker.stdout.take().unwrap(), 1024);
    // It refuses before it reads anything, so whether this arrives does not matter.
    let init = ToWire::Init {
        session_id: "s1".into(),
    };
    let _ = writer.write(&init, &[]).await;
    let (refusal, _) = reader.read::<FromWire>().await.unwrap().unwrap();
    let FromWire::Error { message, .. } = refusal else {
        panic!("{refusal:?}");
    };
    assert!(message.contains("not the lab's"), "{message}");
    assert!(!worker.wait().await.unwrap().success());
}
