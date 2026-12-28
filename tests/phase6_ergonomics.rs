//! End-to-end integration tests for Phase 6:
//! - 6A: Foreground-to-background blocking-grace handoff (`bash` `grace_secs`)
//! - 6B: Dependency-aware lesson rechecking (tested under `#[cfg(feature = "repro")]` + unit tests)
//! - 6C: Cost-weighted hypothesis/probe diagnosis (`diagnose` tool with PureRead safety gate)

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use async_trait::async_trait;
use bee::provider::{Provenance, ToolCall, ToolSchema};
use bee::sandbox::Sandbox;
use bee::tools::runtime::EffectClass;
use bee::tools::{Tool, ToolDeps, ToolRegistry, ToolResult};
use serde_json::{json, Value};

fn call(name: &str, arguments: Value) -> ToolCall {
    ToolCall {
        id: format!("tc-{name}"),
        name: name.into(),
        arguments,
        signature: None,
    }
}

#[tokio::test]
async fn bash_grace_secs_returns_inline_for_fast_command_and_hands_off_slow_command() {
    let mut reg = ToolRegistry::with_deps(Arc::new(ToolDeps::default()));
    for name in ["bash", "job_wait", "job_read", "job_kill"] {
        reg.register(name).unwrap();
    }
    let sandbox = Sandbox::host(Vec::new());

    // 1. Fast command finishes within grace_secs -> returns output directly with handed_off = false.
    let fast = reg
        .execute(
            &call(
                "bash",
                json!({ "command": "echo quick-ok", "grace_secs": 5 }),
            ),
            &sandbox,
        )
        .await;
    assert!(!fast.is_error, "{}", fast.content);
    assert!(fast.content.contains("quick-ok"));
    assert_eq!(fast.data.as_ref().unwrap()["handed_off"], false);

    // 2. Slow command exceeds grace_secs=1 -> hands off cleanly to a running background job!
    let slow = reg
        .execute(
            &call(
                "bash",
                json!({
                    "command": "echo phase1; sleep 2; echo phase2",
                    "grace_secs": 1
                }),
            ),
            &sandbox,
        )
        .await;
    assert!(!slow.is_error, "{}", slow.content);
    assert_eq!(slow.data.as_ref().unwrap()["handed_off"], true);
    let job_id = slow.data.as_ref().unwrap()["job_id"]
        .as_str()
        .expect("job_id on handoff")
        .to_string();
    assert!(slow.content.contains("handed off to background job"));

    // 3. Follow up with `job_wait` + `job_read` and verify the command finishes without re-running.
    let waited = reg
        .execute(
            &call("job_wait", json!({ "id": job_id, "timeout_secs": 10 })),
            &sandbox,
        )
        .await;
    assert!(!waited.is_error, "{}", waited.content);
    let read = reg
        .execute(&call("job_read", json!({ "id": job_id })), &sandbox)
        .await;
    assert!(!read.is_error, "{}", read.content);
    assert!(
        slow.content.contains("phase2") || read.content.contains("phase2"),
        "expected phase2 output after wait; handoff={:?}, read={:?}",
        slow.content,
        read.content
    );
}

struct CountingReadProbe {
    name: &'static str,
    response: String,
    calls: Arc<AtomicUsize>,
}

#[async_trait]
impl Tool for CountingReadProbe {
    fn name(&self) -> &'static str {
        self.name
    }

    fn effect_class(&self) -> EffectClass {
        EffectClass::PureRead
    }

    fn schema(&self) -> ToolSchema {
        ToolSchema {
            name: self.name.into(),
            description: self.name.into(),
            parameters: json!({ "type": "object" }),
        }
    }

    async fn call(&self, _arguments: Value, _sandbox: &Sandbox) -> ToolResult {
        self.calls.fetch_add(1, Ordering::SeqCst);
        ToolResult::ok(self.response.clone()).with_provenance(Provenance::Child)
    }
}

#[tokio::test]
async fn diagnose_picks_cheapest_discriminating_probe_resolves_and_blocks_non_readonly_tools() {
    let cheap_calls = Arc::new(AtomicUsize::new(0));
    let expensive_calls = Arc::new(AtomicUsize::new(0));

    let mut reg = ToolRegistry::with_deps(Arc::new(ToolDeps::default()));
    reg.register("diagnose").unwrap();
    reg.register("bash").unwrap();
    reg.insert(Box::new(CountingReadProbe {
        name: "probe_cheap",
        response: "TLS_EXPIRED=true".into(),
        calls: Arc::clone(&cheap_calls),
    }));
    reg.insert(Box::new(CountingReadProbe {
        name: "probe_expensive",
        response: "DNS_OK=true".into(),
        calls: Arc::clone(&expensive_calls),
    }));

    let sandbox = Sandbox::host(Vec::new());

    // 1. Non-PureRead tool (`bash`) is refused before running anything.
    let unsafe_res = reg
        .execute(
            &call(
                "diagnose",
                json!({
                    "hypotheses": [{ "id": "h1", "predicts": [{ "predicate": "ok" }] }],
                    "probes": [{
                        "id": "p_bash",
                        "tool": "bash",
                        "arguments": { "command": "echo nope" },
                        "cost": 1.0,
                        "observes": [{ "kind": "succeeded", "predicate": "ok" }]
                    }]
                }),
            ),
            &sandbox,
        )
        .await;
    assert!(unsafe_res.is_error);
    assert!(unsafe_res.content.contains("not read-only"));

    // 2. Two hypotheses distinguished by both probes; cheap probe (cost=1) beats expensive (cost=10)
    //    and resolves immediately in 1 step without ever running the expensive probe!
    let res = reg
        .execute(
            &call(
                "diagnose",
                json!({
                    "hypotheses": [
                        {
                            "id": "expired_cert",
                            "repair": "Renew TLS certificate",
                            "predicts": [
                                { "predicate": "tls_expired" },
                                { "predicate": "dns_ok" }
                            ]
                        },
                        {
                            "id": "dns_failure",
                            "repair": "Fix DNS resolver",
                            "predicts": [
                                { "predicate": "tls_expired", "negated": true },
                                { "predicate": "dns_ok", "negated": true }
                            ]
                        }
                    ],
                    "probes": [
                        {
                            "id": "check_dns",
                            "tool": "probe_expensive",
                            "cost": 10.0,
                            "observes": [{ "kind": "contains", "predicate": "dns_ok", "needle": "DNS_OK=true" }]
                        },
                        {
                            "id": "check_tls",
                            "tool": "probe_cheap",
                            "cost": 1.0,
                            "observes": [{ "kind": "contains", "predicate": "tls_expired", "needle": "TLS_EXPIRED=true" }]
                        }
                    ]
                }),
            ),
            &sandbox,
        )
        .await;

    assert!(!res.is_error, "{}", res.content);
    assert_eq!(res.provenance, Provenance::Child);

    let data = res.data.expect("structured diagnosis data");
    assert_eq!(data["status"], "resolved");
    assert_eq!(data["surviving"][0]["id"], "expired_cert");
    assert_eq!(data["surviving"][0]["repair"], "Renew TLS certificate");
    assert_eq!(data["eliminated"][0]["id"], "dns_failure");
    assert_eq!(data["probes_run"].as_array().unwrap().len(), 1);
    assert_eq!(data["probes_run"][0]["id"], "check_tls");
    assert_eq!(cheap_calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        expensive_calls.load(Ordering::SeqCst),
        0,
        "expensive probe must not run once cheap probe resolves the diagnosis"
    );
}
