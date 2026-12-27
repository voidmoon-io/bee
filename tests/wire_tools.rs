//! End-to-end tests for Wire `[policy.wire]`, `bee lab-holder`/`bee wire-worker`, and `net_*`
//! agent tools (ADR 0005, MOON-416/417).

use std::path::PathBuf;
use std::sync::Arc;

use bee::provider::{Provenance, ToolCall};
use bee::sandbox::Sandbox;
use bee::tools::{ToolDeps, ToolRegistry, NET_TOOLS};
use bee::wire::WireRuntime;
use bee_core::WirePolicy;
use comb_wire::{Case, Fixup, Registry, Seed};
use serde_json::json;

const SENDER_MAC: [u8; 6] = [2, 0, 0, 0, 0, 1];
const TARGET_MAC: [u8; 6] = [2, 0, 0, 0, 0, 2];

fn ping4_hex(seq: u8) -> String {
    let mut f = TARGET_MAC.to_vec();
    f.extend_from_slice(&SENDER_MAC);
    f.extend_from_slice(&0x0800u16.to_be_bytes());
    f.extend_from_slice(&[0x45, 0, 0, 0, 0, 1, 0, 0, 64, 1, 0, 0]);
    f.extend_from_slice(&[10, 9, 0, 1, 10, 9, 0, 2]);
    f.extend_from_slice(&[8, 0, 0, 0, 0x42, 0x42, 0, seq]);
    f.extend_from_slice(b"bee wire");
    let mut case = Case::new(vec![Seed::new("ethernet", &f)]).send(0, vec![], 0);
    case.fixup = Fixup::RecomputeAll;
    let bytes = case.render(&Registry::standard()).unwrap().remove(0).bytes;
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn registry_with(wire: Option<WireRuntime>) -> ToolRegistry {
    let mut deps = ToolDeps::default();
    if let Some(rt) = wire {
        deps = deps.with_wire(rt);
    }
    let mut reg = ToolRegistry::with_deps(Arc::new(deps));
    for name in NET_TOOLS {
        reg.register(name).unwrap();
    }
    reg
}

fn wire_runtime(policy: WirePolicy) -> WireRuntime {
    WireRuntime::new(
        policy,
        format!("wire-test-{}", std::process::id()),
        PathBuf::from(env!("CARGO_BIN_EXE_bee")),
    )
}

fn call(id: &str, name: &str, arguments: serde_json::Value) -> ToolCall {
    ToolCall {
        id: id.into(),
        name: name.into(),
        arguments,
        signature: None,
    }
}

#[tokio::test]
async fn net_tools_refuse_fail_closed_without_wire_policy() {
    let reg = registry_with(None);
    let sb = Sandbox::host(vec![]);
    for (name, args) in [
        ("net_scope", json!({})),
        ("net_dissect", json!({ "frame_hex": ping4_hex(1) })),
        ("net_build", json!({ "frame_hex": ping4_hex(1) })),
        (
            "net_send",
            json!({ "lab": "netns-basic", "frame_hex": ping4_hex(1) }),
        ),
        (
            "net_fuzz",
            json!({ "lab": "netns-basic", "strategy": "checksum_lies", "frame_hex": ping4_hex(1) }),
        ),
        ("net_run_get", json!({ "run_id": "run:1" })),
    ] {
        let res = reg.execute(&call("c1", name, args), &sb).await;
        assert!(res.is_error, "{name} should refuse without [policy.wire]");
        assert!(
            res.content.contains("did not run:"),
            "{name}: {}",
            res.content
        );
    }
}

#[tokio::test]
async fn codec_tools_scope_dissect_build_and_policy_refusals() {
    let policy = WirePolicy {
        labs: vec!["netns-basic".into()],
        pps: 500,
        max_frames_per_run: 100,
        dos_probes: false,
        host_kernel_strategies: false,
    };
    let rt = wire_runtime(policy);
    let reg = registry_with(Some(rt.clone()));
    let sb = Sandbox::host(vec![]);

    // 1. net_scope
    let scope = reg.execute(&call("1", "net_scope", json!({})), &sb).await;
    assert!(!scope.is_error, "{}", scope.content);
    let data = scope.data.as_ref().unwrap();
    assert_eq!(data["enforcement"], "namespace");
    assert_eq!(data["labs"], json!(["netns-basic"]));
    assert_eq!(data["pps"], 500);
    assert_eq!(data["max_frames_per_run"], 100);

    // 2. net_dissect
    let ping = ping4_hex(1);
    let dissected = reg
        .execute(&call("2", "net_dissect", json!({ "frame_hex": ping })), &sb)
        .await;
    assert!(!dissected.is_error, "{}", dissected.content);
    let d = dissected.data.as_ref().unwrap();
    assert_eq!(d["signature"], "icmp:8/0");
    assert_eq!(d["anomalies"].as_array().unwrap().len(), 0);

    // 3. net_build with a pinned checksum lie + retrieve via net_run_get
    let built = reg
        .execute(
            &call(
                "3",
                "net_build",
                json!({
                    "frame_hex": ping,
                    "ops": [{
                        "op": "pin",
                        "path": "icmp.checksum",
                        "value": 0,
                        "reason": "zero out ICMP checksum"
                    }]
                }),
            ),
            &sb,
        )
        .await;
    assert!(!built.is_error, "{}", built.content);
    let b = built.data.as_ref().unwrap();
    let case_id = b["case_id"].as_str().unwrap().to_string();
    assert!(case_id.starts_with("case:"));
    assert_eq!(b["anomalies"], json!(["icmp:bad_checksum"]));

    let fetched = reg
        .execute(
            &call("4", "net_run_get", json!({ "case_id": case_id })),
            &sb,
        )
        .await;
    assert!(!fetched.is_error, "{}", fetched.content);
    assert_eq!(fetched.data.as_ref().unwrap()["case"]["id"], case_id);

    // 4. Policy scope refusals: disallowed lab, exceeding max_frames / pps, dry_run plan.
    let bad_lab = reg
        .execute(
            &call(
                "5",
                "net_send",
                json!({ "lab": "qemu-kasan", "frame_hex": ping }),
            ),
            &sb,
        )
        .await;
    assert!(bad_lab.is_error);
    assert!(
        bad_lab.content.contains("refused by [policy.wire] (labs)"),
        "{}",
        bad_lab.content
    );

    let over_frames = reg
        .execute(
            &call(
                "6",
                "net_fuzz",
                json!({
                    "lab": "netns-basic",
                    "strategy": "checksum_lies",
                    "frame_hex": ping,
                    "max_frames": 200
                }),
            ),
            &sb,
        )
        .await;
    assert!(over_frames.is_error);
    assert!(
        over_frames.content.contains("max_frames_per_run"),
        "{}",
        over_frames.content
    );

    let over_pps = reg
        .execute(
            &call(
                "7",
                "net_fuzz",
                json!({
                    "lab": "netns-basic",
                    "strategy": "checksum_lies",
                    "frame_hex": ping,
                    "pps": 900
                }),
            ),
            &sb,
        )
        .await;
    assert!(over_pps.is_error);
    assert!(over_pps.content.contains("(pps)"), "{}", over_pps.content);

    let dry = reg
        .execute(
            &call(
                "8",
                "net_fuzz",
                json!({
                    "lab": "netns-basic",
                    "strategy": "checksum_lies",
                    "frame_hex": ping,
                    "dry_run": true
                }),
            ),
            &sb,
        )
        .await;
    assert!(!dry.is_error, "{}", dry.content);
    assert_eq!(dry.data.as_ref().unwrap()["dry_run"], true);
    assert!(
        dry.data.as_ref().unwrap()["plan"]["count"]
            .as_u64()
            .unwrap()
            > 0
    );

    rt.shutdown().await;
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn live_net_send_and_net_fuzz_through_bee_worker() {
    let policy = WirePolicy {
        labs: vec!["netns-basic".into()],
        pps: 1000,
        max_frames_per_run: 64,
        dos_probes: false,
        host_kernel_strategies: false,
    };
    let rt = wire_runtime(policy);
    let reg = registry_with(Some(rt.clone()));
    let sb = Sandbox::host(vec![]);
    let ping = ping4_hex(9);

    // 1. Live net_send through `bee lab-holder` + `bee wire-worker`.
    let sent = reg
        .execute(
            &call(
                "s1",
                "net_send",
                json!({
                    "lab": "netns-basic",
                    "frame_hex": ping,
                    "window_ms": 200
                }),
            ),
            &sb,
        )
        .await;
    if sent.is_error
        && sent.content.contains("user/network namespaces unavailable")
        && std::env::var_os("WIRE_LAB_REQUIRED").is_none()
    {
        eprintln!("skipping live net_send test: {}", sent.content);
        rt.shutdown().await;
        return;
    }
    assert!(!sent.is_error, "{}", sent.content);
    // ADR 0005 Decision 7: target bytes ALWAYS arrive with Remote provenance.
    assert_eq!(
        sent.provenance,
        Provenance::Remote {
            source: "wire:netns-basic".into()
        }
    );
    let sdata = sent.data.as_ref().unwrap();
    assert_eq!(sdata["enforcement"], "namespace");
    assert_eq!(sdata["outcome"]["response"], "icmp:0/0");
    let run_id = sdata["run_id"].as_str().unwrap().to_string();

    // 2. Inspect stored run via net_run_get (must also carry Remote provenance).
    let inspect = reg
        .execute(
            &call(
                "s2",
                "net_run_get",
                json!({ "run_id": run_id, "limit": 10 }),
            ),
            &sb,
        )
        .await;
    assert!(!inspect.is_error, "{}", inspect.content);
    assert_eq!(
        inspect.provenance,
        Provenance::Remote {
            source: "wire:netns-basic".into()
        }
    );
    assert_eq!(
        inspect.data.as_ref().unwrap()["outcome"]["response"],
        "icmp:0/0"
    );

    // 3. Host-kernel guard refuses frag_overlap on netns-basic when host_kernel_strategies = false.
    let refused = reg
        .execute(
            &call(
                "s3",
                "net_fuzz",
                json!({
                    "lab": "netns-basic",
                    "strategy": "frag_overlap",
                    "frame_hex": ping
                }),
            ),
            &sb,
        )
        .await;
    assert!(refused.is_error);
    assert!(
        refused.content.contains("host_kernel_strategies"),
        "{}",
        refused.content
    );

    // 4. Live net_fuzz with checksum_lies groups outcomes and stores every expanded Case handle.
    let fuzz = reg
        .execute(
            &call(
                "s4",
                "net_fuzz",
                json!({
                    "lab": "netns-basic",
                    "strategy": "checksum_lies",
                    "frame_hex": ping,
                    "mutation_seed": 7,
                    "window_ms": 50
                }),
            ),
            &sb,
        )
        .await;
    assert!(!fuzz.is_error, "{}", fuzz.content);
    assert_eq!(
        fuzz.provenance,
        Provenance::Remote {
            source: "wire:netns-basic".into()
        }
    );
    let fdata = fuzz.data.as_ref().unwrap();
    let fuzz_run_id = fdata["run_id"].as_str().unwrap().to_string();
    let sample_case = fdata["groups"][0]["cases"][0].as_str().unwrap().to_string();
    assert!(sample_case.starts_with("case:checksum_lies:"));

    // Drill into that specific case inside the batch run via net_run_get.
    let drill = reg
        .execute(
            &call(
                "s5",
                "net_run_get",
                json!({ "run_id": fuzz_run_id, "case_id": sample_case }),
            ),
            &sb,
        )
        .await;
    assert!(!drill.is_error, "{}", drill.content);
    assert_eq!(drill.data.as_ref().unwrap()["case_id"], sample_case);
    assert_eq!(
        drill.provenance,
        Provenance::Remote {
            source: "wire:netns-basic".into()
        }
    );

    rt.shutdown().await;
}
