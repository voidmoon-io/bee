//! 019-http-intercept US7 (T080) — shape other tools' traffic with rules, not clicks.

#![cfg(feature = "intercept")]

#[path = "support/harness.rs"]
mod harness;
#[path = "support/vuln_target.rs"]
mod vuln_target;

use std::net::SocketAddr;
use std::time::Duration;

use bee::intercept::control::WireCtx;
use harness::{scope, Session};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

async fn session(http: SocketAddr) -> Session {
    Session::start(
        scope(&format!("targets = [\"127.0.0.1:{}\"]", http.port()), &[]),
        &[],
        &["http_intercept", "http_get"],
    )
    .await
}

/// A forwarded request from "another tool": plain HTTP through the proxy with a credential.
async fn forwarded(proxy: u16, token: &str, call: &str, port: u16, path: &str) -> String {
    let mut s = tokio::net::TcpStream::connect(("127.0.0.1", proxy))
        .await
        .unwrap();
    s.write_all(
        format!(
            "GET http://127.0.0.1:{port}{path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\
             Proxy-Authorization: Basic {}\r\nConnection: close\r\n\r\n",
            bee::provider::media::base64_encode(format!("{call}:{token}").as_bytes())
        )
        .as_bytes(),
    )
    .await
    .unwrap();
    let mut buf = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(20), s.read_to_end(&mut buf)).await;
    String::from_utf8_lossy(&buf).into_owned()
}

async fn token(s: &Session, call: &str) -> String {
    s.icpt
        .issue(WireCtx {
            call_id: call.into(),
            turn: 1,
            origin: "tool".into(),
        })
        .await
        .unwrap()
}

async fn add(s: &mut Session, rule: serde_json::Value) -> String {
    let (r, _) = s
        .call(
            "http_intercept",
            json!({ "action": "add_rule", "rule": rule }),
        )
        .await;
    assert!(!r.is_error, "{}", r.content);
    Session::json(&r)["rule_id"].as_str().unwrap().to_string()
}

#[tokio::test]
async fn a_modify_rule_rewrites_and_keeps_the_original() {
    let (http, _, _fx) = vuln_target::start_with(false);
    let mut s = session(http).await;
    add(
        &mut s,
        json!({ "matcher": { "path_prefix": "/echo" },
                "action": { "modify": [{ "set_header": { "name": "X-Injected", "value": "yes" } }] } }),
    )
    .await;
    let tok = token(&s, "c1").await;
    let resp = forwarded(s.icpt.port(), &tok, "c1", http.port(), "/echo").await;
    // Header names are case-insensitive; a rebuilt request carries them lowercase.
    assert!(
        resp.to_ascii_lowercase().contains("x-injected: yes"),
        "upstream saw the rewrite: {resp}"
    );
    tokio::time::sleep(Duration::from_millis(200)).await;
    let (orig, now): (Option<Vec<u8>>, Vec<u8>) = s.icpt.with_store(|st| {
        st.conn()
            .query_row(
                "SELECT req_original_head, req_head FROM exchanges WHERE call_id = 'c1'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap()
    });
    let orig = String::from_utf8(orig.expect("original kept")).unwrap();
    assert!(!orig.to_ascii_lowercase().contains("x-injected"));
    assert!(String::from_utf8_lossy(&now)
        .to_ascii_lowercase()
        .contains("x-injected: yes"));
}

#[tokio::test]
async fn a_drop_rule_answers_502_naming_the_rule() {
    let (http, _, fx) = vuln_target::start_with(false);
    let mut s = session(http).await;
    let id = add(
        &mut s,
        json!({ "matcher": { "path_prefix": "/admin" }, "action": "drop" }),
    )
    .await;
    let tok = token(&s, "c2").await;
    let resp = forwarded(s.icpt.port(), &tok, "c2", http.port(), "/admin").await;
    assert!(resp.starts_with("HTTP/1.1 502"), "{resp}");
    assert!(resp.contains(&id), "{resp}");
    assert_eq!(fx.counters.path_hits("/admin"), 0);
    let mut fired = false;
    for _ in 0..50 {
        if s.icpt
            .take_events("c2")
            .iter()
            .any(|e| e.kind == bee::proxy_event::ProxyEventKind::RuleFired)
        {
            fired = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(fired, "rule_fired recorded");
    let (r, _) = s.call("http_intercept", json!({ "action": "list" })).await;
    assert_eq!(Session::json(&r)["rules"][0]["hits"], 1, "{}", r.content);
}

#[tokio::test]
async fn a_hold_released_with_edits_applies_them_and_another_auto_forwards() {
    let (http, _, _fx) = vuln_target::start_with(false);
    let mut s = session(http).await;
    add(
        &mut s,
        json!({ "matcher": { "path_prefix": "/echo" }, "action": { "hold": { "timeout_s": 1 } } }),
    )
    .await;
    let port = s.icpt.port();
    let tok = token(&s, "c3").await;

    // First request: released with an edit.
    let t = tok.clone();
    let first = tokio::spawn(async move { forwarded(port, &t, "c3", http.port(), "/echo").await });
    let mut hold = None;
    for _ in 0..50 {
        let (r, _) = s.call("http_intercept", json!({ "action": "list" })).await;
        if let Some(h) = Session::json(&r)["held"][0]["hold_id"].as_str() {
            hold = Some(h.to_string());
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let hold = hold.expect("the request is held");
    let (r, _) = s
        .call(
            "http_intercept",
            json!({ "action": "release", "hold_id": hold,
                    "decision": { "forward_edited": [{ "set_header": { "name": "X-Edited", "value": "1" } }] } }),
        )
        .await;
    assert!(!r.is_error, "{}", r.content);
    let resp = first.await.unwrap();
    assert!(resp.to_ascii_lowercase().contains("x-edited: 1"), "{resp}");

    // Second request: nobody answers, so it goes through unchanged at the deadline.
    let t = tok.clone();
    let resp = forwarded(port, &t, "c3", http.port(), "/echo").await;
    assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
    assert!(!resp.to_ascii_lowercase().contains("x-edited"));
    let mut auto = false;
    for _ in 0..50 {
        if s.icpt
            .take_events("c3")
            .iter()
            .any(|e| e.kind == bee::proxy_event::ProxyEventKind::AutoForwarded)
        {
            auto = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(auto, "auto_forwarded recorded");
}

#[tokio::test]
async fn a_rule_cannot_rewrite_traffic_out_of_scope() {
    let (http, _, fx) = vuln_target::start_with(false);
    let mut s = session(http).await;
    add(
        &mut s,
        json!({ "matcher": {}, "action": { "modify": [{ "set_header": { "name": "Host", "value": "evil.test" } }] } }),
    )
    .await;
    let tok = token(&s, "c4").await;
    let resp = forwarded(s.icpt.port(), &tok, "c4", http.port(), "/search?q=x").await;
    assert!(resp.starts_with("HTTP/1.1 403"), "{resp}");
    assert_eq!(
        fx.counters
            .requests
            .load(std::sync::atomic::Ordering::SeqCst),
        0
    );
}

#[tokio::test]
async fn rules_are_session_only_and_holds_are_bounded() {
    let (http, _, _fx) = vuln_target::start_with(false);
    let mut s = session(http).await;
    add(&mut s, json!({ "matcher": {}, "action": "drop" })).await;
    let (r, _) = s
        .call("http_intercept", json!({ "action": "add_rule", "rule": { "matcher": {}, "action": { "hold": { "timeout_s": 301 } } } }))
        .await;
    assert!(
        r.is_error && r.content.contains("invalid arguments"),
        "{}",
        r.content
    );

    // A fresh session (a fresh worker) has no rules.
    let mut fresh = session(http).await;
    let (r, _) = fresh
        .call("http_intercept", json!({ "action": "list" }))
        .await;
    assert_eq!(Session::json(&r)["rules"], json!([]));
}

#[tokio::test]
async fn worker_restart_replays_active_rules_and_clears_stale_holds() {
    let (http, _, _fx) = vuln_target::start_with(false);
    let mut s = session(http).await;

    add(
        &mut s,
        json!({
            "matcher": { "path_prefix": "/echo" },
            "action": { "modify": [{ "set_header": { "name": "X-Restart-Survived", "value": "yes" } }] }
        }),
    )
    .await;
    add(
        &mut s,
        json!({
            "matcher": { "path_prefix": "/hold-me" },
            "action": { "hold": { "timeout_s": 60 } }
        }),
    )
    .await;

    let tok = token(&s, "c_restart").await;
    let before = forwarded(s.icpt.port(), &tok, "c_restart", http.port(), "/echo").await;
    assert!(
        before
            .to_ascii_lowercase()
            .contains("x-restart-survived: yes"),
        "rule should fire before restart:\n{before}"
    );

    // Park one request on the hold rule so `held` is non-empty when the worker dies.
    let hold_port = s.icpt.port();
    let hold_tok = tok.clone();
    let hold_target = http.port();
    let _held_req = tokio::spawn(async move {
        let _ = forwarded(hold_port, &hold_tok, "c_restart", hold_target, "/hold-me").await;
    });
    let mut saw_hold = false;
    for _ in 0..100 {
        if !s.icpt.rules_and_holds().1.is_empty() {
            saw_hold = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(saw_hold, "expected request to be held before worker crash");

    let first_pid = s.icpt.worker_pid().await.unwrap();
    s.icpt.kill_worker_for_test().await;
    let mut restarted = false;
    for _ in 0..200 {
        if let Some(pid) = s.icpt.worker_pid().await {
            if pid != first_pid && s.icpt.available().await {
                restarted = true;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(restarted, "proxy worker restarted once");

    // Give `on_death` a moment to finish re-issuing credentials and replaying rules.
    let mut after_replayed = false;
    let mut last_resp = String::new();
    for _ in 0..40 {
        let resp = forwarded(s.icpt.port(), &tok, "c_restart", http.port(), "/echo").await;
        if resp
            .to_ascii_lowercase()
            .contains("x-restart-survived: yes")
        {
            after_replayed = true;
            break;
        }
        last_resp = resp;
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        after_replayed,
        "active modify rule must be replayed after worker restart; last response:\n{last_resp}"
    );
    assert!(
        s.icpt.rules_and_holds().1.is_empty(),
        "stale holds from dead worker must be cleared on restart"
    );
}

// ── restart replay (review of #164) ──────────────────────────────────────────────────────────────

/// Pause the restart replay at every step: the receiver yields each step's name as it is reached,
/// and a permit on the semaphore lets the replay go on.
fn pause_replay(
    s: &Session,
) -> (
    tokio::sync::mpsc::UnboundedReceiver<&'static str>,
    std::sync::Arc<tokio::sync::Semaphore>,
) {
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    let go = std::sync::Arc::new(tokio::sync::Semaphore::new(0));
    let permit = go.clone();
    s.icpt
        .set_replay_hook_for_test(std::sync::Arc::new(move |step| {
            let (tx, permit) = (tx.clone(), permit.clone());
            Box::pin(async move {
                let _ = tx.send(step);
                permit.acquire().await.expect("replay gate").forget();
            })
        }));
    (rx, go)
}

async fn reached(rx: &mut tokio::sync::mpsc::UnboundedReceiver<&'static str>, step: &str) {
    let got = tokio::time::timeout(Duration::from_secs(20), rx.recv())
        .await
        .expect("the replay reaches its next step");
    assert_eq!(got, Some(step));
}

async fn wait_available(s: &Session) {
    for _ in 0..500 {
        if s.icpt.available().await {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("the proxy never became available again");
}

fn fixture_requests(fx: &vuln_target::ShutdownHandle) -> usize {
    fx.counters
        .requests
        .load(std::sync::atomic::Ordering::SeqCst)
}

/// The restarted worker accepts connections from its `hello` on. Whatever reaches it before the
/// replay is done must be refused — never forwarded with the rule table still empty.
#[tokio::test]
async fn a_request_during_restart_replay_is_never_forwarded_past_its_rule() {
    let (http, _, fx) = vuln_target::start_with(false);
    let mut s = session(http).await;
    let rule = add(
        &mut s,
        json!({ "matcher": { "path_prefix": "/search" }, "action": "drop" }),
    )
    .await;
    let tok = token(&s, "c_replay").await;
    let (mut steps, go) = pause_replay(&s);
    let port = s.icpt.port();
    let try_it = || forwarded(port, &tok, "c_replay", http.port(), "/search?q=x");

    s.icpt.kill_worker_for_test().await;

    // The new worker is up, and holds neither the rule nor the credential.
    reached(&mut steps, "launched").await;
    let resp = try_it().await;
    assert!(resp.starts_with("HTTP/1.1 407"), "before the rules: {resp}");
    assert!(!s.icpt.available().await, "not available mid-replay");
    go.add_permits(1);

    // The rule is back; the credential still is not. (Replayed the other way round, this is the
    // window in which the request went straight through.)
    reached(&mut steps, "rules").await;
    let resp = try_it().await;
    assert!(
        resp.starts_with("HTTP/1.1 407"),
        "before the credentials: {resp}"
    );
    go.add_permits(1);

    reached(&mut steps, "credentials").await;
    go.add_permits(1);
    wait_available(&s).await;

    // Restored: the credential works again, and the rule applies to it.
    let resp = try_it().await;
    assert!(resp.starts_with("HTTP/1.1 502"), "{resp}");
    assert!(resp.contains(&rule), "{resp}");
    assert_eq!(fixture_requests(&fx), 0, "nothing ever reached the target");
}

/// A rule the restarted worker will not take back must not become a rule that silently stopped
/// applying: the proxy stops, and the rule is no longer reported as active.
#[tokio::test]
async fn a_rule_that_cannot_be_restored_stops_the_proxy() {
    let (http, _, fx) = vuln_target::start_with(false);
    let mut s = session(http).await;
    let rule = add(
        &mut s,
        json!({ "matcher": { "path_prefix": "/search" }, "action": "drop" }),
    )
    .await;
    let tok = token(&s, "c_lost").await;
    // What the harness holds for the rule is now something the worker refuses to install.
    s.icpt.set_rule_spec_for_test(
        &rule,
        json!({ "id": rule, "matcher": {}, "action": { "hold": { "timeout_s": 9999 } } }),
    );
    let (mut steps, go) = pause_replay(&s);
    let port = s.icpt.port();

    s.icpt.kill_worker_for_test().await;
    reached(&mut steps, "launched").await;
    go.add_permits(8);

    let mut notices = Vec::new();
    for _ in 0..500 {
        notices.extend(s.icpt.take_notices());
        if notices.iter().any(|n| n.contains("could not be restored")) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let said = notices
        .iter()
        .find(|n| n.contains("could not be restored"))
        .unwrap_or_else(|| panic!("the failure is announced: {notices:?}"));
    assert!(said.contains(&rule) && said.contains("stopped"), "{said}");

    assert!(!s.icpt.available().await);
    assert!(
        s.icpt.rules_and_holds().0.is_empty(),
        "a rule nothing enforces is not reported as active"
    );
    // No credential was re-issued and nothing is listening: the request cannot get through.
    let mut refused = false;
    for _ in 0..100 {
        match tokio::net::TcpStream::connect(("127.0.0.1", port)).await {
            Err(_) => {
                refused = true;
                break;
            }
            Ok(mut c) => {
                let req = format!(
                    "GET http://127.0.0.1:{0}/search?q=x HTTP/1.1\r\nHost: 127.0.0.1:{0}\r\n\
                     Proxy-Authorization: Basic {1}\r\nConnection: close\r\n\r\n",
                    http.port(),
                    bee::provider::media::base64_encode(format!("c_lost:{tok}").as_bytes())
                );
                let _ = c.write_all(req.as_bytes()).await;
                let mut buf = Vec::new();
                let _ = tokio::time::timeout(Duration::from_secs(2), c.read_to_end(&mut buf)).await;
                let resp = String::from_utf8_lossy(&buf);
                assert!(!resp.starts_with("HTTP/1.1 200"), "{resp}");
            }
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(refused, "the proxy port is closed");
    assert_eq!(fixture_requests(&fx), 0, "nothing ever reached the target");
}

async fn wait_hold(s: &Session) -> String {
    for _ in 0..200 {
        if let Some(h) = s.icpt.rules_and_holds().1.first() {
            return h.hold_id.clone();
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("no request was held");
}

/// A decision made about a request the dead worker held must not land on a request the new worker
/// holds under the same id.
#[tokio::test]
async fn a_hold_id_is_not_reused_after_a_restart() {
    let (http, _, fx) = vuln_target::start_with(false);
    let mut s = session(http).await;
    add(
        &mut s,
        json!({ "matcher": { "path_prefix": "/echo" }, "action": { "hold": { "timeout_s": 60 } } }),
    )
    .await;
    let tok = token(&s, "c_hold").await;
    let port = s.icpt.port();

    let t = tok.clone();
    let _before =
        tokio::spawn(async move { forwarded(port, &t, "c_hold", http.port(), "/echo").await });
    let stale = wait_hold(&s).await;
    assert_eq!(stale, "H1");

    let first_pid = s.icpt.worker_pid().await.unwrap();
    s.icpt.kill_worker_for_test().await;
    for _ in 0..500 {
        if s.icpt.worker_pid().await.is_some_and(|p| p != first_pid) && s.icpt.available().await {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    wait_available(&s).await;

    // An unrelated request is held by the restarted worker.
    let t = tok.clone();
    let after =
        tokio::spawn(async move { forwarded(port, &t, "c_hold", http.port(), "/echo").await });
    let fresh = wait_hold(&s).await;
    assert_ne!(
        fresh, stale,
        "the new worker must not hand out {stale} again"
    );

    // The decision the model made about the pre-crash request reaches nothing.
    let e = s
        .icpt
        .release_hold(&stale, json!("forward"))
        .await
        .expect_err("a hold of the dead worker cannot be released");
    assert!(e.to_string().contains("no longer held"), "{e}");
    assert_eq!(fixture_requests(&fx), 0, "the new request is still held");
    assert_eq!(s.icpt.rules_and_holds().1.len(), 1);

    s.icpt.release_hold(&fresh, json!("drop")).await.unwrap();
    let resp = after.await.unwrap();
    assert!(resp.starts_with("HTTP/1.1 502"), "{resp}");
    assert_eq!(fixture_requests(&fx), 0);
}

/// A request parked on a hold belongs to a call. When that call's credential is revoked the
/// request is refused — not forwarded at the deadline, and not by a later release.
#[tokio::test]
async fn revoking_a_credential_refuses_its_held_request() {
    let (http, _, fx) = vuln_target::start_with(false);
    let mut s = session(http).await;
    add(
        &mut s,
        json!({ "matcher": { "path_prefix": "/echo" }, "action": { "hold": { "timeout_s": 2 } } }),
    )
    .await;
    let tok = token(&s, "c_gone").await;
    let port = s.icpt.port();
    let held =
        tokio::spawn(async move { forwarded(port, &tok, "c_gone", http.port(), "/echo").await });
    let hold = wait_hold(&s).await;

    s.icpt.revoke("c_gone").await;

    let resp = held.await.unwrap();
    assert!(resp.starts_with("HTTP/1.1 407"), "{resp}");
    for _ in 0..200 {
        if s.icpt.rules_and_holds().1.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(s.icpt.rules_and_holds().1.is_empty(), "no longer listed");
    let e = s
        .icpt
        .release_hold(&hold, json!("forward"))
        .await
        .expect_err("nothing left to release");
    assert!(e.to_string().contains("no longer held"), "{e}");
    // Past the hold's own deadline, it still was not auto-forwarded.
    tokio::time::sleep(Duration::from_millis(2500)).await;
    assert_eq!(fixture_requests(&fx), 0, "the held request never went out");
}

/// A call that ends while the proxy is being restored must stay ended: its token was already
/// re-issued to the new worker, and a revoke the worker never got would leave it live for good.
#[tokio::test]
async fn a_revoke_during_restart_replay_is_not_lost() {
    let (http, _, fx) = vuln_target::start_with(false);
    let s = session(http).await;
    let tok = token(&s, "c_ended").await;
    let (mut steps, go) = pause_replay(&s);

    s.icpt.kill_worker_for_test().await;
    reached(&mut steps, "launched").await;
    go.add_permits(1);
    reached(&mut steps, "rules").await;
    go.add_permits(1);
    // The token is live on the new worker again, and the replay has not finished.
    reached(&mut steps, "credentials").await;
    let icpt = s.icpt.clone();
    let revoke = tokio::spawn(async move { icpt.revoke("c_ended").await });
    // The revoke is queued behind the replay before the replay is let go: otherwise it would run
    // after it, and this would pass with nothing serialising the two.
    for _ in 0..2000 {
        if s.icpt.gate_waiters_for_test() == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(
        s.icpt.gate_waiters_for_test(),
        1,
        "the revoke is waiting on the replay"
    );
    assert!(!revoke.is_finished());
    go.add_permits(1);

    wait_available(&s).await;
    tokio::time::timeout(Duration::from_secs(10), revoke)
        .await
        .expect("the revoke completes once the replay is done")
        .unwrap();
    assert!(s.icpt.token_for("c_ended").is_none());
    let resp = forwarded(s.icpt.port(), &tok, "c_ended", http.port(), "/search?q=x").await;
    assert!(resp.starts_with("HTTP/1.1 407"), "{resp}");
    assert_eq!(fixture_requests(&fx), 0);
}

/// Once the proxy has been stopped for the session, "not running" is the only answer an HTTP tool
/// gives — so that answer has to carry why: which rule could not be restored, and that no rule is
/// active any more. The notice used to be shown only on a tool's success, which never came again.
#[tokio::test]
async fn the_reason_the_proxy_stopped_reaches_the_next_http_tool_call() {
    let (http, _, _fx) = vuln_target::start_with(false);
    let mut s = session(http).await;
    let rule = add(
        &mut s,
        json!({ "matcher": { "path_prefix": "/search" }, "action": "drop" }),
    )
    .await;
    s.icpt.set_rule_spec_for_test(
        &rule,
        json!({ "id": rule, "matcher": {}, "action": { "hold": { "timeout_s": 9999 } } }),
    );
    let first = s.icpt.worker_pid().await.unwrap();
    s.icpt.kill_worker_for_test().await;
    // Stopped for good: the restarted worker is gone too, and so is the rule list.
    for _ in 0..1000 {
        let pid = s.icpt.worker_pid().await;
        if pid != Some(first) && pid.is_none() && s.icpt.rules_and_holds().0.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(!s.icpt.available().await);

    let mut shown = String::new();
    for _ in 0..200 {
        let (r, _) = s.call("http_get", json!({ "id": "e1" })).await;
        shown.push_str(&r.content);
        if shown.contains("could not be restored") {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(shown.contains("not running"), "{shown}");
    assert!(
        shown.contains("could not be restored") && shown.contains(&rule),
        "the tool result says why the proxy stopped: {shown}"
    );
    assert!(
        shown.contains("No intercept rule is active any more"),
        "{shown}"
    );
}

#[tokio::test]
async fn held_request_rechecks_scope_after_narrowing_on_release() {
    let (http, _, fx) = vuln_target::start_with(false);
    let mut s = session(http).await;

    let _rule = add(
        &mut s,
        json!({
            "matcher": { "path_prefix": "/hold-scope" },
            "action": { "hold": { "timeout_s": 30 } }
        }),
    )
    .await;

    let tok = token(&s, "c_scope_narrow").await;
    let proxy_port = s.icpt.port();
    let target_port = http.port();
    let tok_clone = tok.clone();
    let req_task = tokio::spawn(async move {
        forwarded(
            proxy_port,
            &tok_clone,
            "c_scope_narrow",
            target_port,
            "/hold-scope",
        )
        .await
    });

    // Wait until the request is held.
    let mut hold_id = None;
    for _ in 0..100 {
        if let Some(h) = s.icpt.rules_and_holds().1.first() {
            hold_id = Some(h.hold_id.clone());
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let hold_id = hold_id.expect("request should enter hold");

    // Narrow the scope so the target is no longer allowed before releasing the hold.
    let mut narrowed = s.icpt.http_scope();
    narrowed.targets.clear();
    s.icpt.update_scope(narrowed).await.unwrap();

    // Release with Forward: the worker must re-check the narrowed scope and refuse.
    let (r, _) = s
        .call(
            "http_intercept",
            json!({ "action": "release", "hold_id": hold_id, "decision": "forward" }),
        )
        .await;
    assert!(!r.is_error, "{}", r.content);

    let resp = tokio::time::timeout(Duration::from_secs(10), req_task)
        .await
        .expect("held request completes")
        .unwrap();
    assert!(
        resp.starts_with("HTTP/1.1 403"),
        "expected 403 refusal after scope narrowing while held, got:\n{resp}"
    );
    assert_eq!(fixture_requests(&fx), 0, "must not forward after narrowing");
}

#[tokio::test]
async fn modify_rule_updates_stored_exchange_method_and_target() {
    let (http, _, _fx) = vuln_target::start_with(false);
    let mut s = session(http).await;

    let _rule = add(
        &mut s,
        json!({
            "matcher": { "path_prefix": "/before" },
            "action": {
                "modify": [
                    { "set_path": { "value": "/echo" } },
                    { "set_query": { "name": "rewritten", "value": "1" } }
                ]
            }
        }),
    )
    .await;

    let tok = token(&s, "c_rewrite_meta").await;
    let resp = forwarded(
        s.icpt.port(),
        &tok,
        "c_rewrite_meta",
        http.port(),
        "/before",
    )
    .await;
    assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");

    // The stored exchange must be indexed under its rewritten target and path, not `/before`.
    let mut stored = None;
    for _ in 0..50 {
        stored = s.icpt.with_store(|st| {
            st.conn()
                .query_row(
                    "SELECT method, target, path FROM exchanges WHERE call_id = 'c_rewrite_meta'",
                    [],
                    |r| {
                        Ok((
                            r.get::<_, Option<String>>(0)?,
                            r.get::<_, Option<String>>(1)?,
                            r.get::<_, Option<String>>(2)?,
                        ))
                    },
                )
                .ok()
        });
        if stored.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let (method, target, path) = stored.expect("exchange recorded");
    assert_eq!(method.as_deref(), Some("GET"));
    assert_eq!(target.as_deref(), Some("/echo?rewritten=1"));
    assert_eq!(path.as_deref(), Some("/echo"));
}
