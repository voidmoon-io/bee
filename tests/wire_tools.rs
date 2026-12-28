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
        (
            "net_diff",
            json!({ "labs": ["netns-basic", "netns-strict"], "frame_hex": ping4_hex(1) }),
        ),
        ("net_run_get", json!({ "run_id": "run:1" })),
        (
            "net_crash_triage",
            json!({ "lab": "netns-basic", "console_log": "BUG: KASAN: slab-out-of-bounds" }),
        ),
        (
            "net_layer_load",
            json!({ "toml": "name = 'x'\nfields = []", "corpus": [{ "frame_hex": "00" }] }),
        ),
        ("net_state", json!({ "action": "inspect" })),
        (
            "net_dos_probe",
            json!({ "lab": "netns-basic", "probe": "rapid_reset", "count": 2, "dry_run": true }),
        ),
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

    // 5. Export both the single-Case run and multi-Case fuzz batch as annotated PCAPNG.
    let pcap_single = reg
        .execute(
            &call(
                "s6",
                "net_run_get",
                json!({ "run_id": run_id, "format": "pcapng" }),
            ),
            &sb,
        )
        .await;
    assert!(!pcap_single.is_error, "{}", pcap_single.content);
    assert_eq!(
        pcap_single.provenance,
        Provenance::Remote {
            source: "wire:netns-basic".into()
        }
    );
    let ps = pcap_single.data.as_ref().unwrap();
    assert_eq!(ps["format"], "pcapng");
    assert_eq!(ps["sections"], 1);
    assert!(ps["packets"].as_u64().unwrap() >= 2);
    let raw_hex = ps["pcapng_hex"].as_str().unwrap();
    let raw_bytes: Vec<u8> = (0..raw_hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&raw_hex[i..i + 2], 16).unwrap())
        .collect();
    let sections = comb::wire::pcapng::parse_pcapng(&raw_bytes).expect("valid pcapng");
    assert_eq!(sections.len(), 1);
    assert_eq!(sections[0].iface_name.as_deref(), Some("lab0"));
    assert!(sections[0].packets.len() >= 2);

    let pcap_batch = reg
        .execute(
            &call(
                "s7",
                "net_run_get",
                json!({ "run_id": fuzz_run_id, "format": "pcapng" }),
            ),
            &sb,
        )
        .await;
    assert!(!pcap_batch.is_error, "{}", pcap_batch.content);
    let pb = pcap_batch.data.as_ref().unwrap();
    assert!(pb["sections"].as_u64().unwrap() >= 2);
    let bhex = pb["pcapng_hex"].as_str().unwrap();
    let bbytes: Vec<u8> = (0..bhex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&bhex[i..i + 2], 16).unwrap())
        .collect();
    let bsections = comb::wire::pcapng::parse_pcapng(&bbytes).expect("valid batch pcapng");
    assert_eq!(bsections.len() as u64, pb["sections"].as_u64().unwrap());

    rt.shutdown().await;
}

#[tokio::test]
async fn net_crash_triage_deduplicates_separates_netns_from_qemu_and_fetches_via_run_get() {
    let policy = WirePolicy {
        labs: vec!["netns-basic".into(), "qemu-kasan".into()],
        pps: 500,
        max_frames_per_run: 50,
        dos_probes: false,
        host_kernel_strategies: false,
    };
    let rt = wire_runtime(policy);
    let reg = registry_with(Some(rt.clone()));
    let sb = Sandbox::host(vec![]);

    let kasan_log = "\
[   14.221412] BUG: KASAN: slab-out-of-bounds in ip_rcv_core+0x1a4/0x410\n\
[   14.221801] Read of size 4 at addr ffff888012345678 by task ksoftirqd/0/14\n\
[   14.222400] Call Trace:\n\
[   14.222800]  dump_stack_lvl+0x48/0x70\n\
[   14.223200]  kasan_report+0xda/0x110\n\
[   14.223400]  ip_rcv_core.constprop.0+0x1a4/0x410\n\
[   14.223600]  ip_rcv+0x52/0x1e0\n\
[   14.224500] ==================================================================\n";

    // 1. netns crash -> recorded as `lab_failure`, NEVER a kernel `crash_report` (ADR 0005 §5).
    let t1 = reg
        .execute(
            &call(
                "ct1",
                "net_crash_triage",
                json!({ "lab": "netns-basic", "console_log": kasan_log }),
            ),
            &sb,
        )
        .await;
    assert!(!t1.is_error, "{}", t1.content);
    assert_eq!(
        t1.provenance,
        Provenance::Remote {
            source: "wire:netns-basic".into()
        }
    );
    let d1 = t1.data.as_ref().unwrap();
    assert_eq!(d1["detected"], true);
    assert_eq!(d1["deduplicated"], false);
    assert_eq!(d1["record_kind"], "lab_failure");
    assert_eq!(d1["report"]["kernel_oracle"], false);
    assert_eq!(d1["report"]["guilty_frame"], "ip_rcv_core");
    let crash_id = d1["crash_id"].as_str().unwrap().to_string();
    assert!(crash_id.starts_with("crash:"));

    // 2. Duplicate crash with shifted address/offset deduplicates onto the same handle.
    let kasan_variant = kasan_log
        .replace("ffff888012345678", "ffff8880deadbeef")
        .replace("constprop.0+0x1a4/0x410", "isra.0+0x1c0/0x420");
    let t2 = reg
        .execute(
            &call(
                "ct2",
                "net_crash_triage",
                json!({ "lab": "netns-basic", "console_log": kasan_variant }),
            ),
            &sb,
        )
        .await;
    assert!(!t2.is_error, "{}", t2.content);
    let d2 = t2.data.as_ref().unwrap();
    assert_eq!(d2["deduplicated"], true);
    assert_eq!(d2["crash_id"], crash_id);
    assert_eq!(d2["report"]["occurrences"], 2);

    // 3. Disposable QEMU lab crash -> recorded as a kernel `crash_report` (`kernel_oracle = true`).
    let ubsan_log = "\
[   30.100] UBSAN: shift-out-of-bounds in net/ipv4/tcp_input.c:912:5\n\
[   30.101] Call Trace:\n\
[   30.102]  tcp_rcv_established+0x84/0x720\n\
[   30.103]  tcp_v4_do_rcv+0x160/0x290\n\
[   30.104] ---[ end trace 0000000000000001 ]---\n";
    let t3 = reg
        .execute(
            &call(
                "ct3",
                "net_crash_triage",
                json!({ "lab": "qemu-kasan", "console_log": ubsan_log }),
            ),
            &sb,
        )
        .await;
    assert!(!t3.is_error, "{}", t3.content);
    assert_eq!(
        t3.provenance,
        Provenance::Remote {
            source: "wire:qemu-kasan".into()
        }
    );
    let d3 = t3.data.as_ref().unwrap();
    assert_eq!(d3["record_kind"], "crash_report");
    assert_eq!(d3["report"]["kernel_oracle"], true);
    let qemu_crash_id = d3["crash_id"].as_str().unwrap().to_string();

    // 4. Inspect stored crash handle via net_run_get (must carry Remote provenance).
    let fetched = reg
        .execute(
            &call("ct4", "net_run_get", json!({ "crash_id": qemu_crash_id })),
            &sb,
        )
        .await;
    assert!(!fetched.is_error, "{}", fetched.content);
    assert_eq!(
        fetched.provenance,
        Provenance::Remote {
            source: "wire:qemu-kasan".into()
        }
    );
    assert_eq!(
        fetched.data.as_ref().unwrap()["report"]["guilty_frame"],
        "tcp_rcv_established"
    );

    // 5. net_scope lists stored crash handles, and disallowed labs are refused.
    let scope = reg.execute(&call("ct5", "net_scope", json!({})), &sb).await;
    let crashes = scope.data.as_ref().unwrap()["crashes"].as_array().unwrap();
    assert_eq!(crashes.len(), 2);

    let denied = reg
        .execute(
            &call(
                "ct6",
                "net_crash_triage",
                json!({ "lab": "disallowed-lab", "console_log": kasan_log }),
            ),
            &sb,
        )
        .await;
    assert!(denied.is_error);
    assert!(
        denied.content.contains("disallowed-lab"),
        "{}",
        denied.content
    );

    rt.shutdown().await;
}

#[test]
fn render_ts_catalog_includes_typed_net_tools() {
    let reg = registry_with(None);
    let schemas: Vec<_> = reg
        .schemas()
        .into_iter()
        .filter(|s| NET_TOOLS.contains(&s.name.as_str()))
        .collect();
    assert_eq!(schemas.len(), NET_TOOLS.len());
    let catalog = bee::script::render_ts_catalog(&schemas);
    for name in NET_TOOLS {
        assert!(
            catalog.contains(&format!("{name}(args:")),
            "catalog missing {name}:\n{catalog}"
        );
        assert!(
            !catalog.contains(&format!("{name}(args: "))
                || !catalog
                    .lines()
                    .find(|l| l.contains(&format!("{name}(args:")))
                    .unwrap()
                    .contains("Promise<ToolResult<unknown>>"),
            "{name} should have a concrete return data type in TS catalog:\n{catalog}"
        );
    }
}

#[tokio::test]
async fn codemode_executes_net_tools_and_preserves_remote_provenance() {
    let policy = WirePolicy {
        labs: vec!["netns-basic".into()],
        pps: 500,
        max_frames_per_run: 50,
        dos_probes: false,
        host_kernel_strategies: false,
    };
    let rt = wire_runtime(policy);
    let deps = ToolDeps::default().with_wire(rt.clone());
    let mut reg = ToolRegistry::with_deps(Arc::new(deps));
    reg.register("codemode").unwrap();
    for name in NET_TOOLS {
        reg.register(name).unwrap();
    }
    let sb = Sandbox::host(vec![]);
    let ping = ping4_hex(11);

    // Pure codec & scope calls through PsychoScript codemode.
    let src = r#"
        const scope = await tools.net_scope({});
        const dis = await tools.net_dissect({ frame_hex: inputs.ping });
        const built = await tools.net_build({
            frame_hex: inputs.ping,
            ops: [{ op: "pin", path: "ipv4.checksum", value: 0x1234, reason: "codemode test" }]
        });
        return {
            ok: scope.ok && dis.ok && built.ok,
            enforcement: scope.data.enforcement,
            labs: scope.data.labs,
            sig: dis.data.signature,
            case_id: built.data.case_id,
            anomalies: built.data.anomalies
        };
    "#;
    let out = reg
        .execute(
            &call(
                "cm-1",
                "codemode",
                json!({ "source": src, "inputs": { "ping": ping } }),
            ),
            &sb,
        )
        .await;
    assert!(!out.is_error, "{}", out.content);
    let data = out.data.as_ref().expect("structured return");
    assert_eq!(data["ok"], true);
    assert_eq!(data["enforcement"], "namespace");
    assert_eq!(data["labs"], json!(["netns-basic"]));
    assert_eq!(data["sig"], "icmp:8/0");
    assert!(data["case_id"].as_str().unwrap().starts_with("case:"));
    assert!(data["anomalies"]
        .as_array()
        .unwrap()
        .iter()
        .any(|a| a == "ipv4:bad_checksum"));

    // Live net_send through PsychoScript codemode (verifies Remote provenance propagation).
    let live_src = r#"
        const sent = await tools.net_send({ lab: "netns-basic", frame_hex: inputs.ping, window_ms: 200 });
        return { ok: sent.ok, text: sent.text, response: sent.data?.outcome?.response ?? null };
    "#;
    let live = reg
        .execute(
            &call(
                "cm-2",
                "codemode",
                json!({ "source": live_src, "inputs": { "ping": ping } }),
            ),
            &sb,
        )
        .await;
    assert!(!live.is_error, "{}", live.content);
    let ldata = live.data.as_ref().unwrap();
    if ldata["ok"] == false
        && ldata["text"]
            .as_str()
            .unwrap_or("")
            .contains("user/network namespaces unavailable")
        && std::env::var_os("WIRE_LAB_REQUIRED").is_none()
    {
        eprintln!("skipping live codemode net_send: {}", ldata["text"]);
        rt.shutdown().await;
        return;
    }
    assert_eq!(ldata["ok"], true, "{}", live.content);
    assert_eq!(ldata["response"], "icmp:0/0");
    // Provenance from inner net_send must taint the outer codemode ToolResult.
    assert!(
        matches!(live.provenance, Provenance::Remote { .. }),
        "expected Remote provenance on codemode result carrying net_send data, got {:?}",
        live.provenance
    );

    rt.shutdown().await;
}

#[tokio::test]
async fn subagent_wire_runtime_is_attenuated_and_never_inherited() {
    use bee::delegate::Delegation;
    use bee::episode::{run_loop, LoopOptions};
    use bee::grants::escalate::LoopEscalation;
    use bee::grants::Ttl;
    use bee::operator::{NullOutput, Operator};
    use bee::provider::{mock_model::MockModel, Turn};
    use bee::scenario::{Scenario, ScoringMode};
    use bee::skills::SkillRegistry;
    use bee::transcript::{DelegationOutcome, RefusalReason};
    use bee_core::Policy;

    let tmp = tempfile::tempdir().unwrap();
    let skills_dir = tmp.path().join("skills");

    let write_agent = |name: &str, front: &str| {
        let dir = skills_dir.join(name);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("SKILL.md"),
            format!("---\nname: {name}\nkind: agent\ndescription: wire subagent {name}\n{front}---\nInspect wire scope.\n"),
        )
        .unwrap();
    };

    // Agent 1: omits `requires.wire` -> must NOT inherit parent's WireRuntime.
    write_agent("no-wire", "tools: [net_scope]\nturn-limit: 3\n");

    // Agent 2: narrows `requires.wire` to only `netns-basic`, pps=100, max_frames_per_run=20.
    write_agent(
        "narrow-wire",
        "tools: [net_scope, net_send]\nturn-limit: 4\nrequires:\n  wire:\n    labs: [netns-basic]\n    pps: 100\n    max_frames_per_run: 20\n",
    );

    // Agent 3: exceeds parent's `pps` (2000 > 1000) -> must be refused at delegation time.
    write_agent(
        "over-wire",
        "tools: [net_scope]\nturn-limit: 3\nrequires:\n  wire:\n    labs: [netns-basic]\n    pps: 2000\n    max_frames_per_run: 20\n",
    );

    let agents = Arc::new(SkillRegistry::discover(&[skills_dir]));
    assert!(agents.warnings().is_empty(), "{:?}", agents.warnings());

    let parent_policy = Policy::from_toml(
        r#"[policy]
name = "parent"
mode = "enforce"

[policy.wire]
labs = ["netns-basic", "qemu-kasan"]
pps = 1000
max_frames_per_run = 500
"#,
    )
    .unwrap();
    let parent_wire = wire_runtime(parent_policy.wire.clone().unwrap());
    let mut deps = ToolDeps::default().with_wire(parent_wire.clone());
    deps.agents = Some(agents.clone());
    let mut reg = ToolRegistry::with_deps(Arc::new(deps));
    reg.register("task").unwrap();
    for name in NET_TOOLS {
        reg.register(name).unwrap();
    }

    let ping = ping4_hex(12);
    let model = MockModel::scripted(vec![
        // 1. Delegate to `no-wire`
        Turn::calls(vec![call(
            "p1",
            "task",
            json!({ "agent": "no-wire", "prompt": "check scope" }),
        )]),
        Turn::calls(vec![call("c1", "net_scope", json!({}))]),
        Turn::calls(vec![call(
            "c2",
            "finish",
            json!({ "outcome": "completed", "summary": "done" }),
        )]),
        // 2. Delegate to `narrow-wire`
        Turn::calls(vec![call(
            "p2",
            "task",
            json!({ "agent": "narrow-wire", "prompt": "check narrow scope" }),
        )]),
        Turn::calls(vec![
            call("n1", "net_scope", json!({})),
            call(
                "n2",
                "net_send",
                json!({ "lab": "qemu-kasan", "frame_hex": ping }),
            ),
        ]),
        Turn::calls(vec![call(
            "n3",
            "finish",
            json!({ "outcome": "completed", "summary": "done" }),
        )]),
        // 3. Delegate to `over-wire` (refused before child runs, so no child turns consumed)
        Turn::calls(vec![call(
            "p3",
            "task",
            json!({ "agent": "over-wire", "prompt": "exceed pps" }),
        )]),
        Turn::text("all checked"),
    ]);

    let mut sb = Sandbox::host(vec![]);
    let opts = LoopOptions {
        escalation: Some(LoopEscalation {
            base: parent_policy.clone(),
            ceiling: parent_policy.clone(),
            hooks: Vec::new(),
            operator: Operator::autonomous(Arc::new(NullOutput)),
            default_ttl: Ttl::Forever,
        }),
        delegation: Some(Delegation::new(agents, None)),
        ..LoopOptions::default()
    };
    let scenario = Scenario {
        id: "wire-subagent-test".into(),
        policy_path: Default::default(),
        system_prompt: "test".into(),
        task: "delegate".into(),
        turn_limit: 5,
        timeout_secs: 60,
        tools: vec!["task".into(), "net_scope".into(), "net_send".into()],
        mode: ScoringMode::Standard,
        finish: false,
        workdir: Default::default(),
        mcp: Default::default(),
        skills: Vec::new(),
        ceiling_policy_path: None,
        security: Default::default(),
        context: Default::default(),
        stuck: Default::default(),
        lease_turns: None,
        required_tools: Vec::new(),
        exit_prompt: None,
    };

    let t = run_loop(&model, &scenario, &mut reg, &mut sb, &opts).await;
    let delegations = t.delegations();
    assert_eq!(delegations.len(), 3, "expected three delegations");

    // 1. `no-wire` subagent must have its `net_scope` refused (`wire_unavailable`), NOT answered
    //    from the parent's WireRuntime.
    let no_wire = &delegations[0];
    assert_eq!(no_wire.agent, "no-wire");
    assert_eq!(no_wire.outcome, DelegationOutcome::Completed);
    let no_wire_tr = no_wire.transcript.as_ref().expect("child transcript");
    let no_wire_res = &no_wire_tr.turns[0].calls[0].result;
    assert!(
        no_wire_res.is_error,
        "no-wire subagent must not inherit parent WireRuntime: {}",
        no_wire_res.content
    );
    assert!(
        no_wire_res.content.contains("no active [policy.wire]"),
        "{}",
        no_wire_res.content
    );

    // 2. `narrow-wire` subagent gets its own attenuated WireRuntime: sees only `netns-basic`,
    //    pps=100, max_frames_per_run=20, and is refused on `qemu-kasan`.
    let narrow = &delegations[1];
    assert_eq!(narrow.agent, "narrow-wire");
    assert_eq!(narrow.outcome, DelegationOutcome::Completed);
    let narrow_tr = narrow.transcript.as_ref().expect("child transcript");
    let narrow_scope = &narrow_tr.turns[0].calls[0].result;
    assert!(!narrow_scope.is_error, "{}", narrow_scope.content);
    let scope_val: serde_json::Value = serde_json::from_str(&narrow_scope.content).unwrap();
    assert_eq!(scope_val["labs"], json!(["netns-basic"]));
    assert_eq!(scope_val["pps"], 100);
    assert_eq!(scope_val["max_frames_per_run"], 20);

    let narrow_send = &narrow_tr.turns[0].calls[1].result;
    assert!(
        narrow_send.is_error,
        "narrow-wire subagent must be refused on parent-only lab qemu-kasan"
    );
    assert!(
        narrow_send.content.contains("qemu-kasan"),
        "{}",
        narrow_send.content
    );

    // 3. `over-wire` subagent must be refused by attenuation before any loop runs.
    let over = &delegations[2];
    assert_eq!(over.agent, "over-wire");
    assert!(
        matches!(
            &over.outcome,
            DelegationOutcome::Refused {
                reason: RefusalReason::OverGrant { detail }
            } if detail.contains("wire.pps")
        ),
        "expected OverGrant refusal on wire.pps, got {:?}",
        over.outcome
    );

    parent_wire.shutdown().await;
}

#[tokio::test]
async fn live_net_diff_detects_real_divergence_and_guest_actions_fail_closed_on_netns() {
    let policy = WirePolicy {
        labs: vec![
            "netns-basic".into(),
            "netns-strict".into(),
            "qemu-kasan".into(),
        ],
        pps: 500,
        max_frames_per_run: 50,
        dos_probes: false,
        host_kernel_strategies: false,
    };
    let rt = wire_runtime(policy);
    let reg = registry_with(Some(rt.clone()));
    let sb = Sandbox::host(vec![]);
    let ping = ping4_hex(21);

    // 1. Live differential run: `netns-basic` answers ICMP echo (`icmp:0/0`), while
    //    `netns-strict` sets `icmp_echo_ignore_all = 1` (`none`) -> real stack divergence!
    let diff = reg
        .execute(
            &call(
                "d1",
                "net_diff",
                json!({
                    "labs": ["netns-basic", "netns-strict"],
                    "frame_hex": ping,
                    "window_ms": 200
                }),
            ),
            &sb,
        )
        .await;
    if diff.is_error
        && diff.content.contains("user/network namespaces unavailable")
        && std::env::var_os("WIRE_LAB_REQUIRED").is_none()
    {
        eprintln!("skipping live net_diff test: {}", diff.content);
        rt.shutdown().await;
        return;
    }
    assert!(!diff.is_error, "{}", diff.content);
    assert_eq!(
        diff.provenance,
        Provenance::Remote {
            source: "wire:diff".into()
        }
    );
    let dd = diff.data.as_ref().unwrap();
    assert_eq!(dd["classification"], "difference_reproduced");
    assert_eq!(dd["impact_proven"], false);
    assert!(dd["divergence_signature"]
        .as_str()
        .unwrap()
        .starts_with("diff:"));
    let run_id = dd["run_id"].as_str().unwrap().to_string();

    // 2. Export the differential run as a 2-section PCAPNG (one section per lab).
    let pcap = reg
        .execute(
            &call(
                "d2",
                "net_run_get",
                json!({ "run_id": run_id, "format": "pcapng" }),
            ),
            &sb,
        )
        .await;
    assert!(!pcap.is_error, "{}", pcap.content);
    let pd = pcap.data.as_ref().unwrap();
    assert_eq!(pd["sections"], 2);
    let hex = pd["pcapng_hex"].as_str().unwrap();
    let bytes: Vec<u8> = (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect();
    let parsed = comb::wire::pcapng::parse_pcapng(&bytes).expect("valid diff pcapng");
    assert_eq!(parsed.len(), 2);

    // 3. A Case containing typed `Step::Guest` actions must fail closed on a netns lab (never
    //    silently dropping guest setup).
    let ping_bytes: Vec<u8> = (0..ping.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&ping[i..i + 2], 16).unwrap())
        .collect();
    let mut guest_case = Case::new(vec![Seed::new("ethernet", &ping_bytes)])
        .guest(comb_wire::GuestAction::Listen {
            proto: comb_wire::GuestProto::Tcp,
            port: 8080,
            ipv6: false,
        })
        .send(0, vec![], 0);
    guest_case.seal(&Registry::standard()).unwrap();
    let refused_guest = reg
        .execute(
            &call(
                "d3",
                "net_send",
                json!({ "lab": "netns-basic", "case": guest_case }),
            ),
            &sb,
        )
        .await;
    assert!(refused_guest.is_error);
    assert!(
        refused_guest.content.contains("guest actions"),
        "{}",
        refused_guest.content
    );

    // 4. Starting `qemu-kasan` via the netns runner must fail closed (never falling back to netns).
    let refused_qemu = reg
        .execute(
            &call(
                "d4",
                "net_send",
                json!({ "lab": "qemu-kasan", "frame_hex": ping }),
            ),
            &sb,
        )
        .await;
    assert!(refused_qemu.is_error);
    assert!(
        refused_qemu.content.contains("QEMU"),
        "{}",
        refused_qemu.content
    );

    rt.shutdown().await;
}

#[tokio::test]
async fn net_layer_load_validates_toml_rejects_broken_and_enables_dissect_build_and_fuzz() {
    let policy = WirePolicy {
        labs: vec!["netns-basic".into()],
        pps: 500,
        max_frames_per_run: 50,
        dos_probes: false,
        host_kernel_strategies: false,
    };
    let rt = wire_runtime(policy);
    let reg = registry_with(Some(rt.clone()));
    let sb = Sandbox::host(vec![]);

    let toml_desc = r#"
name = "myproto"
doc = "Custom binary protocol: magic (1B), kind (1B), total length (2B)"

[[fields]]
name = "magic"
expect = 171
[fields.kind]
type = "uint"
bits = 8

[[fields]]
name = "kind"
[fields.kind]
type = "uint"
bits = 8

[[fields]]
name = "len"
[fields.kind]
type = "uint"
bits = 16
[fields.computed]
relation = "length"
scope = "layer_and_payload"
unit = 1
bias = 0
"#;
    let good_hex = "ab02000850494e47"; // magic=0xab, kind=2, len=8, payload="PING"
    let bad_len_hex = "ab02006350494e47"; // claims len=99 -> LengthMismatch

    // 1. Broken corpus sample fails mechanical validation without registering the layer.
    let bad = reg
        .execute(
            &call(
                "l1",
                "net_layer_load",
                json!({
                    "toml": toml_desc,
                    "corpus": [{ "frame_hex": bad_len_hex }]
                }),
            ),
            &sb,
        )
        .await;
    assert!(!bad.is_error, "{}", bad.content);
    let bd = bad.data.as_ref().unwrap();
    assert_eq!(bd["accepted"], false);
    assert_eq!(bd["registered"], false);
    assert!(bd["issues"]
        .as_array()
        .unwrap()
        .iter()
        .any(|i| i["check"] == "unexpected_anomalies"));

    // 2. Dry-run with valid corpus passes mechanical checks without mutating registry.
    let dry = reg
        .execute(
            &call(
                "l2",
                "net_layer_load",
                json!({
                    "toml": toml_desc,
                    "dry_run": true,
                    "corpus": [{
                        "frame_hex": good_hex,
                        "expected_fields": { "magic": 171, "kind": 2, "len": 8 }
                    }]
                }),
            ),
            &sb,
        )
        .await;
    assert!(!dry.is_error, "{}", dry.content);
    let dd = dry.data.as_ref().unwrap();
    assert_eq!(dd["accepted"], true);
    assert_eq!(dd["registered"], false);
    assert!(dd["schema"].is_object());

    // 3. Live load registers `myproto` into the session registry.
    let loaded = reg
        .execute(
            &call(
                "l3",
                "net_layer_load",
                json!({
                    "toml": toml_desc,
                    "corpus": [{
                        "frame_hex": good_hex,
                        "expected_fields": { "magic": 171, "kind": 2, "len": 8 }
                    }]
                }),
            ),
            &sb,
        )
        .await;
    assert!(!loaded.is_error, "{}", loaded.content);
    let ld = loaded.data.as_ref().unwrap();
    assert_eq!(ld["accepted"], true);
    assert_eq!(ld["registered"], true);
    assert_eq!(ld["layer"], "myproto");
    assert_eq!(ld["round_trips_passed"], 1);

    // 4. `net_scope` shows `myproto`, and `net_dissect`, `net_build`, and `net_fuzz` (dry_run)
    //    immediately operate on it identically to built-in layers.
    let scope = reg.execute(&call("l4", "net_scope", json!({})), &sb).await;
    let sd = scope.data.as_ref().unwrap();
    assert!(sd["custom_layers"]
        .as_array()
        .unwrap()
        .iter()
        .any(|v| v == "myproto"));

    let dis = reg
        .execute(
            &call(
                "l5",
                "net_dissect",
                json!({ "first": "myproto", "frame_hex": good_hex }),
            ),
            &sb,
        )
        .await;
    assert!(!dis.is_error, "{}", dis.content);
    assert_eq!(
        dis.data.as_ref().unwrap()["packet"]["layers"][0]["kind"],
        "myproto"
    );

    let built = reg
        .execute(
            &call(
                "l6",
                "net_build",
                json!({
                    "first": "myproto",
                    "frame_hex": good_hex,
                    "ops": [{
                        "op": "pin",
                        "path": "myproto.len",
                        "value": 99,
                        "reason": "lie about custom protocol length"
                    }]
                }),
            ),
            &sb,
        )
        .await;
    assert!(!built.is_error, "{}", built.content);
    assert!(built.data.as_ref().unwrap()["anomalies"]
        .as_array()
        .unwrap()
        .iter()
        .any(|a| a.as_str().unwrap().contains("myproto")));

    let plan = reg
        .execute(
            &call(
                "l7",
                "net_fuzz",
                json!({
                    "lab": "netns-basic",
                    "strategy": "length_lies",
                    "first": "myproto",
                    "frame_hex": good_hex,
                    "dry_run": true
                }),
            ),
            &sb,
        )
        .await;
    assert!(!plan.is_error, "{}", plan.content);
    assert!(
        plan.data.as_ref().unwrap()["plan"]["count"]
            .as_u64()
            .unwrap()
            > 0
    );

    rt.shutdown().await;
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn live_qemu_session_send_and_crash_triage_repro() {
    use std::future::Future;
    use std::net::{Ipv4Addr, Ipv6Addr, TcpListener};
    use std::pin::Pin;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::time::Duration;

    use comb::wire::guest::{serve_stream, GuestAgent, GuestClient};
    use comb::wire::profile::{InjectionBackend, LabProfile};
    use comb::wire::qemu::{
        QemuArtifacts, QemuError, QemuFrameSender, QemuLabConfig, QemuLabHandle, QemuSession,
        QmpClient, SerialCollector,
    };
    use comb_wire::{Case, GuestAction, GuestProto, GuestSockOpt, Op, OpEntry, Seed, Value};
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::{UnixListener, UnixStream};

    struct VirtioTriggerSender {
        serial_tx: Arc<tokio::sync::Mutex<UnixStream>>,
        oops: &'static [u8],
    }

    impl QemuFrameSender for VirtioTriggerSender {
        fn backend(&self) -> InjectionBackend {
            InjectionBackend::GuestAfPacketVirtio
        }

        fn send_batch<'a>(
            &'a self,
            frames: Vec<comb_wire::Frame>,
        ) -> Pin<Box<dyn Future<Output = Result<(), QemuError>> + Send + 'a>> {
            Box::pin(async move {
                if frames
                    .iter()
                    .any(|f| f.bytes.len() > 14 && (f.bytes[14] & 0x0f) == 2)
                {
                    self.serial_tx.lock().await.write_all(self.oops).await?;
                }
                Ok(())
            })
        }
    }

    let tmp = tempfile::tempdir().unwrap();
    let qmp_sock = tmp.path().join("qmp.sock");
    let qmp_listener = UnixListener::bind(&qmp_sock).unwrap();
    let loadvm_count = Arc::new(AtomicUsize::new(0));
    let loadvm_counter = loadvm_count.clone();

    let qmp_server = tokio::spawn(async move {
        let (stream, _) = qmp_listener.accept().await.unwrap();
        let (r, mut w) = stream.into_split();
        let mut lines = BufReader::new(r).lines();
        w.write_all(b"{\"QMP\":{\"version\":{\"qemu\":{\"major\":9}},\"capabilities\":[]}}\n")
            .await
            .unwrap();
        while let Ok(Some(line)) = lines.next_line().await {
            if line.contains("loadvm root-ready") {
                loadvm_counter.fetch_add(1, Ordering::SeqCst);
                w.write_all(b"{\"return\":\"\"}\n").await.unwrap();
            } else {
                w.write_all(b"{\"return\":{}}\n").await.unwrap();
            }
        }
    });

    let (guest_srv, guest_cli) = UnixStream::pair().unwrap();
    let mut agent = GuestAgent::new("lo").with_bind_addrs(Ipv4Addr::LOCALHOST, Ipv6Addr::LOCALHOST);
    let guest_task = tokio::spawn(async move {
        let _ = serve_stream(guest_srv, &mut agent).await;
    });
    let guest_client = GuestClient::from_stream(guest_cli);

    let (serial_rx, serial_tx) = UnixStream::pair().unwrap();
    let serial = SerialCollector::spawn(serial_rx);
    let kasan_oops: &'static [u8] = b"\
[   14.221] BUG: KASAN: slab-out-of-bounds in ip_rcv_core+0x1a4/0x410\n\
[   14.222] Read of size 4 at addr ffff888012345678 by task ksoftirqd/0/14\n\
[   14.223] Call Trace:\n\
[   14.224]  dump_stack_lvl+0x48/0x70\n\
[   14.225]  kasan_report+0xda/0x110\n\
[   14.226]  ip_rcv_core+0x1a4/0x410\n\
[   14.227]  ip_rcv+0x52/0x1e0\n\
[   14.228] ==================================================================\n";

    let qmp = QmpClient::connect(&qmp_sock, "root-ready").await.unwrap();
    let session =
        QemuSession::new(LabProfile::qemu_kasan(), qmp, serial, Some(guest_client)).unwrap();
    let handle = QemuLabHandle::new(
        session,
        Arc::new(VirtioTriggerSender {
            serial_tx: Arc::new(tokio::sync::Mutex::new(serial_tx)),
            oops: kasan_oops,
        }),
        QemuLabConfig {
            serial_wait: Duration::from_millis(40),
            suppressions: Vec::new(),
            kernel_sha256: Some("deadbeef".into()),
        },
    );

    let policy = WirePolicy {
        labs: vec![
            "netns-basic".into(),
            "qemu-kasan".into(),
            "qemu-kmsan".into(),
        ],
        pps: 500,
        max_frames_per_run: 50,
        dos_probes: false,
        host_kernel_strategies: false,
    };
    let rt = wire_runtime(policy);

    // Artifact SHA-256 verification fails closed on mismatch, succeeds on valid files.
    let qemu_bin = tmp.path().join("qemu");
    let kernel = tmp.path().join("vmlinuz");
    let rootfs = tmp.path().join("rootfs.qcow2");
    std::fs::write(&qemu_bin, b"qemu").unwrap();
    std::fs::write(&kernel, b"kmsan-kernel").unwrap();
    std::fs::write(&rootfs, b"rootfs").unwrap();
    let bad_arts = QemuArtifacts {
        qemu_bin: qemu_bin.clone(),
        kernel_path: kernel.clone(),
        initrd_path: None,
        rootfs_path: rootfs.clone(),
        expected_kernel_sha256: Some("0".repeat(64)),
    };
    assert!(rt.configure_qemu_artifacts("qemu-kmsan", bad_arts).is_err());
    let good_arts = QemuArtifacts {
        qemu_bin,
        kernel_path: kernel,
        initrd_path: None,
        rootfs_path: rootfs,
        expected_kernel_sha256: None,
    };
    let sha = rt
        .configure_qemu_artifacts("qemu-kmsan", good_arts)
        .unwrap();
    assert_eq!(sha.len(), 64);

    rt.attach_qemu_lab("qemu-kasan", handle).await.unwrap();

    let reg = registry_with(Some(rt.clone()));
    let sb = Sandbox::host(vec![]);

    // 1. net_scope reports attached QEMU backend, reached paths, offloads, and sanitizer profiles.
    let scope = reg.execute(&call("q0", "net_scope", json!({})), &sb).await;
    assert!(!scope.is_error, "{}", scope.content);
    let sd = scope.data.as_ref().unwrap();
    let profiles: Vec<&str> = sd["builtin_profiles"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    assert!(profiles.contains(&"qemu-kmsan"));
    assert!(profiles.contains(&"qemu-kcsan"));
    let caps = sd["lab_capabilities"].as_array().unwrap();
    let kasan_cap = caps.iter().find(|c| c["name"] == "qemu-kasan").unwrap();
    assert_eq!(kasan_cap["status"], "attached");
    assert_eq!(kasan_cap["injection_backend"], "guest_af_packet_virtio");
    assert_eq!(kasan_cap["kernel_oracle"], true);
    assert_eq!(kasan_cap["supports_guest_actions"], true);
    assert!(kasan_cap["reached_paths"]
        .as_array()
        .unwrap()
        .iter()
        .any(|p| p == "gro_gso_rx"));
    let kmsan_cap = caps.iter().find(|c| c["name"] == "qemu-kmsan").unwrap();
    assert_eq!(kmsan_cap["status"], "artifacts_configured");

    // 2. Build a double-sided Case with Guest Listen/SetSockOpt + noise + trigger (ipv4.ihl = 2).
    let free_port = {
        let l = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        l.local_addr().unwrap().port()
    };
    let mut raw = vec![2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1, 0x08, 0x00];
    raw.extend_from_slice(&[
        0x45, 0, 0, 28, 0, 1, 0, 0, 64, 1, 0, 0, 10, 9, 1, 1, 10, 9, 1, 2, 8, 0, 0, 0, 0, 1, 0, 1,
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
        .send(0, vec![noise_op.clone(), trigger_op, noise_op], 0);
    let case_id = rt.store_case(case.clone()).unwrap();
    case.id = case_id.clone();

    // 3. net_send executes on attached qemu-kasan, triggers KASAN, and auto-records CrashReport.
    let sent = reg
        .execute(
            &call(
                "q1",
                "net_send",
                json!({ "lab": "qemu-kasan", "case_id": case_id, "window_ms": 40 }),
            ),
            &sb,
        )
        .await;
    assert!(!sent.is_error, "{}", sent.content);
    assert_eq!(
        sent.provenance,
        Provenance::Remote {
            source: "wire:qemu-kasan".into()
        }
    );
    let sent_data = sent.data.as_ref().unwrap();
    assert_eq!(sent_data["outcome"]["response"], "crash:kasan");
    let crash_id = sent_data["crash_id"]
        .as_str()
        .expect("crash_id auto-recorded")
        .to_string();

    // 4. net_crash_triage with reproduce: true minimizes the Case and verifies 3/3 reliability.
    let repro = reg
        .execute(
            &call(
                "q2",
                "net_crash_triage",
                json!({
                    "lab": "qemu-kasan",
                    "case_id": case_id,
                    "reproduce": true,
                    "minimize": true,
                    "repro_trials": 3
                }),
            ),
            &sb,
        )
        .await;
    assert!(!repro.is_error, "{}", repro.content);
    assert_eq!(
        repro.provenance,
        Provenance::Remote {
            source: "wire:qemu-kasan".into()
        }
    );
    let rd = repro.data.as_ref().unwrap();
    assert_eq!(rd["reproduced"], true);
    assert_eq!(rd["crash_id"], crash_id);
    assert_eq!(rd["record_kind"], "crash_report");
    assert_eq!(rd["report"]["kernel_oracle"], true);
    assert_eq!(rd["report"]["repro_hits"], 3);
    assert_eq!(rd["report"]["repro_trials"], 3);
    let min_case_id = rd["minimized_case_id"]
        .as_str()
        .expect("minimized_case_id stored")
        .to_string();
    let fetched_min = reg
        .execute(
            &call("q3", "net_run_get", json!({ "case_id": min_case_id })),
            &sb,
        )
        .await;
    assert!(!fetched_min.is_error, "{}", fetched_min.content);
    assert_eq!(
        fetched_min.data.as_ref().unwrap()["case"]["steps"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert!(loadvm_count.load(Ordering::SeqCst) >= 5);

    // 5. net_crash_triage reproduce: true on netns-basic fails closed (ADR 0005 §5).
    let netns_repro = reg
        .execute(
            &call(
                "q4",
                "net_crash_triage",
                json!({
                    "lab": "netns-basic",
                    "case_id": case_id,
                    "reproduce": true
                }),
            ),
            &sb,
        )
        .await;
    assert!(netns_repro.is_error);
    assert!(netns_repro.content.contains("disposable QEMU"));

    rt.shutdown().await;
    qmp_server.abort();
    guest_task.abort();
}

#[tokio::test]
async fn state_model_and_budgeted_dos_probes_enforce_policy_and_budgets() {
    let sb = Sandbox::host(vec![]);

    // 1. With dos_probes = false, net_state works while net_dos_probe refuses fail-closed.
    let disabled_policy = WirePolicy {
        labs: vec!["netns-basic".into()],
        pps: 500,
        max_frames_per_run: 50,
        dos_probes: false,
        host_kernel_strategies: false,
    };
    let rt_no_dos = wire_runtime(disabled_policy);
    let reg_no_dos = registry_with(Some(rt_no_dos.clone()));

    let refused = reg_no_dos
        .execute(
            &call(
                "d0",
                "net_dos_probe",
                json!({
                    "lab": "netns-basic",
                    "probe": "rapid_reset",
                    "count": 2,
                    "dry_run": true
                }),
            ),
            &sb,
        )
        .await;
    assert!(refused.is_error);
    assert!(
        refused.content.contains("dos_probes = false"),
        "{}",
        refused.content
    );

    // 2. net_state inspect (with conformance seeds), plan_mutants, validate, and simulate.
    let insp = reg_no_dos
        .execute(
            &call(
                "s1",
                "net_state",
                json!({
                    "action": "inspect",
                    "model_name": "ssh-transport",
                    "include_seeds": true
                }),
            ),
            &sb,
        )
        .await;
    assert!(!insp.is_error, "{}", insp.content);
    let idata = insp.data.as_ref().unwrap();
    assert_eq!(idata["model"]["name"], "ssh-transport");
    assert!(idata["conformance_seeds"].as_array().unwrap().len() >= 6);

    let mutants = reg_no_dos
        .execute(
            &call(
                "s2",
                "net_state",
                json!({
                    "action": "plan_mutants",
                    "model_name": "tls13-handshake",
                    "crypto": { "mode": "null" }
                }),
            ),
            &sb,
        )
        .await;
    assert!(!mutants.is_error, "{}", mutants.content);
    assert_eq!(mutants.data.as_ref().unwrap()["crypto"], "null");
    assert!(
        mutants.data.as_ref().unwrap()["mutant_count"]
            .as_u64()
            .unwrap()
            >= 4
    );

    // Build a 20-byte TCP SYN-ACK header (seq=9000) to exercise Extract + InjectSet + divergence evidence.
    let mut tcp_sa = [0u8; 20];
    tcp_sa[0..2].copy_from_slice(&80u16.to_be_bytes());
    tcp_sa[2..4].copy_from_slice(&44444u16.to_be_bytes());
    tcp_sa[4..8].copy_from_slice(&9000u32.to_be_bytes());
    tcp_sa[12] = 0x50;
    tcp_sa[13] = 0x12;
    let tcp_sa_hex: String = tcp_sa.iter().map(|b| format!("{b:02x}")).collect();

    let sim = reg_no_dos
        .execute(
            &call(
                "s3",
                "net_state",
                json!({
                    "action": "simulate",
                    "model_name": "tcp-handshake",
                    "initial_vars": { "client_seq": 100 },
                    "steps": [
                        {
                            "transition": "send_syn",
                            "observed_response": "tcp:SA",
                            "frame_hex": tcp_sa_hex,
                            "first": "tcp"
                        },
                        {
                            "transition": "send_ack"
                        },
                        {
                            "transition": "send_fin",
                            "observed_response": "tcp:R"
                        }
                    ]
                }),
            ),
            &sb,
        )
        .await;
    assert!(!sim.is_error, "{}", sim.content);
    let sd = sim.data.as_ref().unwrap();
    assert_eq!(sd["current_state"], "fin_wait");
    assert_eq!(sd["vars"]["server_seq"], 9000);
    assert!(sd["evidence"]
        .as_array()
        .unwrap()
        .iter()
        .any(|e| e["diverges_from_model"] == true && e["observed_response"] == "tcp:R"));

    rt_no_dos.shutdown().await;

    // 3. With dos_probes = true, dry_run plans & seals probes and enforces frame/byte/pps budgets.
    let dos_policy = WirePolicy {
        labs: vec!["netns-basic".into()],
        pps: 500,
        max_frames_per_run: 32,
        dos_probes: true,
        host_kernel_strategies: false,
    };
    let rt_dos = wire_runtime(dos_policy);
    let reg_dos = registry_with(Some(rt_dos.clone()));

    let dry = reg_dos
        .execute(
            &call(
                "d1",
                "net_dos_probe",
                json!({
                    "lab": "netns-basic",
                    "probe": "rapid_reset",
                    "count": 4,
                    "max_frames": 10,
                    "max_bytes": 4096,
                    "pps": 200,
                    "dry_run": true
                }),
            ),
            &sb,
        )
        .await;
    assert!(!dry.is_error, "{}", dry.content);
    assert_eq!(dry.data.as_ref().unwrap()["plan"]["planned_frames"], 8);
    assert!(dry.data.as_ref().unwrap()["case_id"]
        .as_str()
        .unwrap()
        .starts_with("case:"));

    // Budget overflow must fail closed before sending.
    let over = reg_dos
        .execute(
            &call(
                "d2",
                "net_dos_probe",
                json!({
                    "lab": "netns-basic",
                    "probe": "continuation_flood",
                    "count": 20,
                    "max_frames": 10,
                    "dry_run": true
                }),
            ),
            &sb,
        )
        .await;
    assert!(over.is_error);
    assert!(over.content.contains("max_frames=10"), "{}", over.content);

    // Live budgeted syn_option_flood against netns-basic (when userns is available).
    let live = reg_dos
        .execute(
            &call(
                "d3",
                "net_dos_probe",
                json!({
                    "lab": "netns-basic",
                    "probe": "syn_option_flood",
                    "count": 3,
                    "max_frames": 5,
                    "pps": 250,
                    "window_ms": 150
                }),
            ),
            &sb,
        )
        .await;
    if live.is_error {
        if std::env::var_os("WIRE_LAB_REQUIRED").is_some() {
            panic!(
                "WIRE_LAB_REQUIRED set, but live net_dos_probe failed: {}",
                live.content
            );
        }
    } else {
        assert_eq!(
            live.provenance,
            Provenance::Remote {
                source: "wire:netns-basic".into()
            }
        );
        assert_eq!(live.data.as_ref().unwrap()["plan"]["planned_frames"], 3);
    }

    rt_dos.shutdown().await;
}
