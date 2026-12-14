//! harness-factory 09 — the request-method allowlist in `[policy.http]`.
//!
//! "Don't send state-changing requests" used to be a prompt line. Now it is policy: by default the
//! proxy forwards `GET`, `HEAD` and `OPTIONS` only, refuses any other method the way it refuses an
//! out-of-scope host (a `refused_method` proxy event, a refused exchange in the store, nothing sent
//! upstream), on every path a request leaves by. Widening is a consented grant bounded by the
//! ceiling, like a target.

#![cfg(feature = "intercept")]

#[path = "support/harness.rs"]
mod harness;
#[path = "support/vuln_target.rs"]
mod vuln_target;

use std::sync::atomic::Ordering::SeqCst;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bee::call::{run_call, CallInput, CallOutcome, Escalation, TimeoutPolicy, Trigger};
use bee::grants::{ActivePolicy, GrantOrigin};
use bee::intercept::control::WireCtx;
use bee::operator::{Consent, ConsentRequest, Decision};
use bee::provider::ToolCall;
use bee::proxy_event::{ProxyEvent, ProxyEventKind};
use bee_core::Policy;
use harness::{scope, Session};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const TOOLS: &[&str] = &["http_send", "http_replay", "http_fuzz", "http_intercept"];

fn target(port: u16) -> String {
    format!("targets = [\"127.0.0.1:{port}\"]")
}

fn refused_method<'a>(events: &'a [ProxyEvent], method: &str) -> Option<&'a ProxyEvent> {
    events
        .iter()
        .find(|e| e.kind == ProxyEventKind::RefusedMethod && e.refused_method() == Some(method))
}

fn post(port: u16) -> serde_json::Value {
    json!({ "request": {
        "method": "POST",
        "url": format!("http://127.0.0.1:{port}/echo"),
        "body": "x"
    }})
}

#[tokio::test]
async fn a_post_under_the_default_policy_is_refused_and_audited() {
    let (http, _, fx) = vuln_target::start_with(false);
    let mut s = Session::start(scope(&target(http.port()), &[]), &[], TOOLS).await;

    let (r, _, events) = s.call_with_events("http_send", post(http.port())).await;
    assert!(r.is_error, "{}", r.content);
    assert!(
        r.content.contains("method POST") && r.content.contains("[policy.http] methods"),
        "{}",
        r.content
    );
    // Audited the way an out-of-scope refusal is: a proxy event naming the method and what is
    // allowed, attributed to the call…
    let ev = refused_method(&events, "POST").expect("a refused_method event");
    assert_eq!(ev.layer, "proxy");
    assert_eq!(ev.detail["allowed"], json!(["GET", "HEAD", "OPTIONS"]));
    // …the refusal persisted in the session store, as an out-of-scope one is…
    let mut stored = 0;
    for _ in 0..50 {
        stored = s.icpt.with_store(|st| st.count_refusals()).unwrap();
        if stored > 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(stored, 1, "the refusal is recorded in the store");
    // …and nothing reached the target.
    assert_eq!(fx.counters.requests.load(SeqCst), 0);

    // A safe method still goes through.
    let (r, _) = s
        .call(
            "http_send",
            json!({ "request": { "url": format!("http://127.0.0.1:{}/echo", http.port()) } }),
        )
        .await;
    assert!(!r.is_error, "{}", r.content);
    assert_eq!(fx.counters.requests.load(SeqCst), 1);
}

#[tokio::test]
async fn replay_fuzz_and_raw_bytes_cannot_send_another_method() {
    let (http, _, fx) = vuln_target::start_with(false);
    let port = http.port();
    let mut s = Session::start(scope(&target(port), &[]), &[], TOOLS).await;

    // A raw request is judged by its own request line.
    let raw = format!("DELETE /echo HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
    let (r, _, events) = s
        .call_with_events(
            "http_send",
            json!({ "raw": { "scheme": "http", "host": "127.0.0.1", "port": port, "bytes": raw } }),
        )
        .await;
    assert!(r.is_error, "{}", r.content);
    assert!(refused_method(&events, "DELETE").is_some(), "{events:?}");
    // A lower-case spelling is a different method on the wire, and refused too.
    let raw = format!("get /echo HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
    let (r, _, events) = s
        .call_with_events(
            "http_send",
            json!({ "raw": { "scheme": "http", "host": "127.0.0.1", "port": port, "bytes": raw } }),
        )
        .await;
    assert!(r.is_error, "{}", r.content);
    assert!(refused_method(&events, "get").is_some(), "{events:?}");

    // Replaying an allowed exchange with its method edited.
    let (r, _) = s
        .call(
            "http_send",
            json!({ "request": { "url": format!("http://127.0.0.1:{port}/echo") } }),
        )
        .await;
    let id = Session::json(&r)["id"].as_str().unwrap().to_string();
    let (r, _, events) = s
        .call_with_events(
            "http_replay",
            json!({ "id": id, "noise_probe": false,
                    "edits": [{ "set_method": { "value": "PUT" } }] }),
        )
        .await;
    assert!(r.is_error, "{}", r.content);
    assert!(refused_method(&events, "PUT").is_some(), "{events:?}");

    // Every fuzz variant passes the same check.
    let (r, _) = s
        .call(
            "http_fuzz",
            json!({
                "template": { "raw": { "scheme": "http", "host": "127.0.0.1", "port": port,
                    "bytes": format!("POST /item?id=§1§ HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n") } },
                "payloads": [{ "inline": ["1", "2", "3"] }]
            }),
        )
        .await;
    let v = Session::json(&r);
    assert_eq!(v["counts"]["refused"], 3, "{v}");
    assert_eq!(v["counts"]["sent"], 0, "{v}");

    // Only the one GET reached the target.
    assert_eq!(fx.counters.requests.load(SeqCst), 1);
}

// ── Traffic from other tools (bash children) ────────────────────────────────────────────────────

/// A plain-HTTP request from "another tool", through the proxy with a credential.
async fn forwarded(s: &Session, call: &str, method: &str, port: u16) -> String {
    let token = s
        .icpt
        .issue(WireCtx {
            call_id: call.into(),
            turn: 1,
            origin: "tool".into(),
        })
        .await
        .unwrap();
    let mut c = tokio::net::TcpStream::connect(("127.0.0.1", s.icpt.port()))
        .await
        .unwrap();
    c.write_all(
        format!(
            "{method} http://127.0.0.1:{port}/echo HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\
             Proxy-Authorization: Basic {}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            bee::provider::media::base64_encode(format!("{call}:{token}").as_bytes())
        )
        .as_bytes(),
    )
    .await
    .unwrap();
    let mut buf = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(20), c.read_to_end(&mut buf)).await;
    String::from_utf8_lossy(&buf).into_owned()
}

async fn events_for(s: &Session, call: &str, method: &str) -> bool {
    for _ in 0..50 {
        if refused_method(&s.icpt.take_events(call), method).is_some() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    false
}

#[tokio::test]
async fn forwarded_traffic_and_a_rule_rewrite_are_gated_too() {
    let (http, _, fx) = vuln_target::start_with(false);
    let port = http.port();
    let mut s = Session::start(scope(&target(port), &[]), &[], TOOLS).await;

    let resp = forwarded(&s, "f1", "POST", port).await;
    assert!(resp.starts_with("HTTP/1.1 403"), "{resp}");
    assert!(resp.contains("refused_method"), "{resp}");
    assert!(
        events_for(&s, "f1", "POST").await,
        "refused_method recorded"
    );
    assert_eq!(fx.counters.requests.load(SeqCst), 0);

    // An intercept rule that rewrites an allowed method into another is refused like the model
    // sending it.
    let (r, _) = s
        .call(
            "http_intercept",
            json!({ "action": "add_rule", "rule": { "matcher": {},
                    "action": { "modify": [{ "set_method": { "value": "DELETE" } }] } } }),
        )
        .await;
    assert!(!r.is_error, "{}", r.content);
    let resp = forwarded(&s, "f2", "GET", port).await;
    assert!(resp.starts_with("HTTP/1.1 403"), "{resp}");
    assert!(
        events_for(&s, "f2", "DELETE").await,
        "refused_method recorded"
    );
    assert_eq!(fx.counters.requests.load(SeqCst), 0);
}

// ── Widening: a consented grant, bounded by the ceiling ─────────────────────────────────────────

/// Records the methods every consent request asked for; answers `answer`.
struct Recording {
    seen: Mutex<Vec<Vec<String>>>,
    answer: bool,
}

#[async_trait::async_trait]
impl Consent for Recording {
    async fn decide(&self, r: &ConsentRequest) -> Decision {
        self.seen.lock().unwrap().push(r.http_methods.clone());
        if self.answer {
            Decision::Granted
        } else {
            Decision::Denied
        }
    }
}

struct Fixture {
    s: Session,
    e: bee::grants::escalate::LoopEscalation,
    sink: Arc<Recording>,
    port: u16,
    fx: vuln_target::ShutdownHandle,
}

/// One target in scope under the default methods; the ceiling holds the same target and
/// `ceiling_methods` (a `methods = […]` line, or nothing for the default).
async fn fixture(answer: bool, ceiling_methods: &str) -> Fixture {
    let (http, _, fx) = vuln_target::start_with(false);
    let port = http.port();
    let ceiling = Policy::from_toml(&format!(
        "[policy]\nname = \"ceiling\"\n[policy.http]\n{}\n{ceiling_methods}\n",
        target(port)
    ))
    .unwrap();
    let sink = Arc::new(Recording {
        seen: Mutex::new(Vec::new()),
        answer,
    });
    let operator = bee::operator::Operator::with_consent(
        bee::operator::OperatorKind::Autonomous,
        sink.clone(),
    )
    .with_timeout(Duration::from_millis(300));
    let mut s = Session::start_with(scope(&target(port), &[]), &[], TOOLS, |spec| {
        spec.ceiling = Some(ceiling);
        spec.operator = operator;
    })
    .await;
    let e = s.session.escalation.take().expect("escalation");
    Fixture {
        s,
        e,
        sink,
        port,
        fx,
    }
}

async fn post_escalating(f: &mut Fixture, active: &mut ActivePolicy) -> CallOutcome {
    let tc = ToolCall {
        id: "c1".into(),
        name: "http_send".into(),
        arguments: post(f.port),
        signature: None,
    };
    run_call(
        CallInput {
            call: &tc,
            turn: 1,
            origin: bee::sandbox::CallOrigin::Tool,
            timeout: TimeoutPolicy::PerCall(Duration::from_secs(30)),
        },
        &mut f.s.session.sandbox,
        &mut f.s.session.registry,
        Some(Escalation {
            config: &f.e,
            active,
            lease_turn: 1,
        }),
    )
    .await
}

#[tokio::test]
async fn after_a_consented_grant_a_post_goes_through() {
    let mut f = fixture(true, "methods = [\"GET\", \"HEAD\", \"OPTIONS\", \"POST\"]").await;
    let mut active = ActivePolicy::new(f.e.base.clone(), f.e.ceiling.clone()).unwrap();

    let out = post_escalating(&mut f, &mut active).await;
    assert_eq!(out.escalations.len(), 1, "{:?}", out.escalations);
    assert!(
        matches!(&out.escalations[0].trigger, Trigger::ProxyMethodRefusal { method, .. } if method == "POST"),
        "{:?}",
        out.escalations[0].trigger
    );
    assert!(out.escalations[0].outcome.is_granted(), "{out:?}");
    // The operator was asked for exactly the refused method, and nothing else.
    assert_eq!(*f.sink.seen.lock().unwrap(), vec![vec!["POST".to_string()]]);
    assert!(matches!(
        &active.leases()[0].origin,
        GrantOrigin::ProxyMethodRefusal { method, .. } if method == "POST"
    ));
    // The retry reached the target; the refusal that justified the grant is kept.
    assert!(out.retried && !out.result.is_error, "{:?}", out.result);
    assert!(refused_method(&out.denied_attempt_proxy_events, "POST").is_some());
    assert_eq!(f.fx.counters.requests.load(SeqCst), 1);
    // The grant kept the default methods.
    let methods: Vec<String> = active
        .active()
        .http
        .as_ref()
        .unwrap()
        .methods()
        .into_iter()
        .map(String::from)
        .collect();
    assert_eq!(methods, ["GET", "HEAD", "OPTIONS", "POST"]);
}

#[tokio::test]
async fn a_declined_grant_leaves_the_post_refused() {
    let mut f = fixture(
        false,
        "methods = [\"GET\", \"HEAD\", \"OPTIONS\", \"POST\"]",
    )
    .await;
    let mut active = ActivePolicy::new(f.e.base.clone(), f.e.ceiling.clone()).unwrap();

    let out = post_escalating(&mut f, &mut active).await;
    assert_eq!(out.escalations.len(), 1, "{:?}", out.escalations);
    assert!(!out.escalations[0].outcome.is_granted());
    assert!(out.result.is_error && !out.retried, "{:?}", out.result);
    assert!(active.leases().is_empty());
    assert_eq!(f.fx.counters.requests.load(SeqCst), 0);
}

#[tokio::test]
async fn a_method_beyond_the_ceiling_is_refused_without_asking() {
    // The ceiling lists no methods: it allows the default, so POST is beyond it.
    let mut f = fixture(true, "").await;
    let mut active = ActivePolicy::new(f.e.base.clone(), f.e.ceiling.clone()).unwrap();

    let out = post_escalating(&mut f, &mut active).await;
    assert_eq!(out.escalations.len(), 1, "{:?}", out.escalations);
    assert!(!out.escalations[0].outcome.is_granted());
    assert!(
        f.sink.seen.lock().unwrap().is_empty(),
        "never put to the operator"
    );
    assert!(out.result.is_error, "{:?}", out.result);
    assert_eq!(f.fx.counters.requests.load(SeqCst), 0);
}

#[tokio::test]
async fn pipelining_and_parsing_desyncs_cannot_bypass_method_or_host_scope() {
    let (http, _, fx) = vuln_target::start_with(false);
    let port = http.port();
    let mut s = Session::start(scope(&target(port), &[]), &[], TOOLS).await;

    // 1. Pipelined DELETE after GET must be rejected before connecting upstream.
    let pipelined = format!(
        "GET /echo HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n\
         DELETE /echo HTTP/1.1\r\nHost: admin.internal\r\n\r\n"
    );
    let (r, _) = s
        .call(
            "http_send",
            json!({ "raw": { "scheme": "http", "host": "127.0.0.1", "port": port, "bytes": pipelined } }),
        )
        .await;
    assert!(r.is_error, "pipelined GET+DELETE must fail: {}", r.content);

    // 2. Double space hiding an out-of-scope absolute-form target authority.
    let double_sp =
        format!("GET  http://admin.internal/echo HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
    let (r, _, events) = s
        .call_with_events(
            "http_send",
            json!({ "raw": { "scheme": "http", "host": "127.0.0.1", "port": port, "bytes": double_sp } }),
        )
        .await;
    assert!(
        r.is_error,
        "double-space authority bypass must fail: {}",
        r.content
    );
    assert!(
        events
            .iter()
            .any(|e| e.kind == ProxyEventKind::RefusedOutOfScope),
        "{events:?}"
    );

    // 3. Bare CR hiding an out-of-scope Host header.
    let bare_cr = "GET /echo HTTP/1.1\rHost: admin.internal\r\n\r\n";
    let (r, _, events) = s
        .call_with_events(
            "http_send",
            json!({ "raw": { "scheme": "http", "host": "127.0.0.1", "port": port, "bytes": bare_cr } }),
        )
        .await;
    assert!(r.is_error, "bare-CR Host bypass must fail: {}", r.content);
    assert!(
        events
            .iter()
            .any(|e| e.kind == ProxyEventKind::RefusedOutOfScope),
        "{events:?}"
    );

    // 4. Structured URL CRLF smuggling.
    let (r, _) = s
        .call(
            "http_send",
            json!({
                "request": {
                    "url": format!(
                        "http://127.0.0.1:{port}/echo HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\nDELETE /echo HTTP/1.1"
                    )
                }
            }),
        )
        .await;
    assert!(
        r.is_error,
        "structured URL CRLF smuggling must fail: {}",
        r.content
    );

    // Zero requests reached the upstream target.
    assert_eq!(fx.counters.requests.load(SeqCst), 0);
}
