//! impact-pivot issue 02 — `http_impact` checks an impact signal against a control exchange and
//! returns no target bytes.

#![cfg(feature = "intercept")]

#[path = "support/harness.rs"]
mod harness;
#[path = "support/vuln_target.rs"]
mod vuln_target;

use harness::{scope, Session};
use serde_json::json;

#[tokio::test]
async fn impact_is_supported_only_when_the_control_lacks_the_signal() {
    let (http, _, _fx) = vuln_target::start_with(false);
    let mut s = Session::start(
        scope(&format!("targets = [\"127.0.0.1:{}\"]", http.port()), &[]),
        &[],
        &["http_send", "http_impact"],
    )
    .await;
    let url = format!("http://127.0.0.1:{}/admin", http.port());
    let (exploit, _) = s
        .call(
            "http_send",
            json!({ "request": { "url": url, "headers": [["X-Forwarded-For", "127.0.0.1"]] } }),
        )
        .await;
    assert!(!exploit.is_error, "{}", exploit.content);
    let exploit_id = Session::json(&exploit)["id"].as_str().unwrap().to_string();
    let (control, _) = s
        .call("http_send", json!({ "request": { "url": url } }))
        .await;
    let control_id = Session::json(&control)["id"].as_str().unwrap().to_string();

    let (r, _) = s
        .call(
            "http_impact",
            json!({ "id": exploit_id, "control": control_id, "contains": "welcome, admin" }),
        )
        .await;
    assert!(!r.is_error, "{}", r.content);
    let v = Session::json(&r);
    assert_eq!(v["impact_supported"], "supported", "{v}");
    assert!(
        !r.content.contains("forbidden"),
        "no target bytes: {}",
        r.content
    );

    // Swapped, the "control" shows the signal: not supported.
    let (r, _) = s
        .call(
            "http_impact",
            json!({ "id": control_id, "control": exploit_id, "contains": "welcome, admin" }),
        )
        .await;
    assert_eq!(Session::json(&r)["impact_supported"], "not-supported");

    // An exchange is not its own control.
    let (r, _) = s
        .call(
            "http_impact",
            json!({ "id": exploit_id, "control": exploit_id, "contains": "welcome" }),
        )
        .await;
    assert!(r.is_error);
}

// --- control and signal checks (harness-factory issue 08) -----------------------------------------

async fn send(s: &mut Session, url: &str, headers: serde_json::Value) -> String {
    let (r, _) = s
        .call(
            "http_send",
            json!({ "request": { "url": url, "headers": headers } }),
        )
        .await;
    assert!(!r.is_error, "{}", r.content);
    Session::json(&r)["id"].as_str().unwrap().to_string()
}

#[tokio::test]
async fn the_control_must_be_a_sibling_and_the_signal_must_not_be_reflected() {
    let (http, _, _fx) = vuln_target::start_with(false);
    let mut s = Session::start(
        scope(&format!("targets = [\"127.0.0.1:{}\"]", http.port()), &[]),
        &[],
        &["http_send", "http_impact"],
    )
    .await;
    let base = format!("http://127.0.0.1:{}", http.port());
    let exploit = send(
        &mut s,
        &format!("{base}/admin"),
        json!([["X-Forwarded-For", "127.0.0.1"]]),
    )
    .await;

    // An unrelated path lacks the signal too, but controls for nothing.
    let unrelated = send(&mut s, &format!("{base}/search?q=x"), json!([])).await;
    let (r, _) = s
        .call(
            "http_impact",
            json!({ "id": exploit, "control": unrelated, "contains": "welcome, admin" }),
        )
        .await;
    assert!(r.is_error, "{}", r.content);
    assert!(
        r.content.contains("not a sibling") && r.content.contains("path"),
        "{}",
        r.content
    );

    // A sibling — same method, host and path — is accepted.
    let sibling = send(&mut s, &format!("{base}/admin"), json!([])).await;
    let (r, _) = s
        .call(
            "http_impact",
            json!({ "id": exploit, "control": sibling, "contains": "welcome, admin" }),
        )
        .await;
    assert!(!r.is_error, "{}", r.content);
    assert_eq!(Session::json(&r)["impact_supported"], "supported");

    // A sibling may differ in its query: that is where many exploits live.
    let a = send(&mut s, &format!("{base}/search?q=alpha"), json!([])).await;
    let b = send(&mut s, &format!("{base}/search?q=beta"), json!([])).await;
    let (r, _) = s
        .call(
            "http_impact",
            json!({ "id": a, "control": b, "contains": "Results for alpha" }),
        )
        .await;
    assert!(!r.is_error, "{}", r.content);
    assert_eq!(Session::json(&r)["impact_supported"], "supported");

    // `/search` reflects `q`: a signal bee sent "appears" only because it was echoed back.
    let reflected = send(
        &mut s,
        &format!("{base}/search?q=tenant-b-secret"),
        json!([]),
    )
    .await;
    let (r, _) = s
        .call(
            "http_impact",
            json!({ "id": reflected, "control": b, "contains": "tenant-b-secret" }),
        )
        .await;
    assert!(r.is_error, "{}", r.content);
    assert!(
        r.content.contains("occurs in the exploit's own request"),
        "{}",
        r.content
    );

    // Percent-encoding the signal in the request does not hide it.
    let encoded = send(
        &mut s,
        &format!("{base}/search?q=tenant%2Db%2Dsecret"),
        json!([]),
    )
    .await;
    let (r, _) = s
        .call(
            "http_impact",
            json!({ "id": encoded, "control": b, "contains": "tenant-b-secret" }),
        )
        .await;
    assert!(r.is_error, "{}", r.content);

    // A signal carried in a request header is refused too.
    let header = send(
        &mut s,
        &format!("{base}/admin"),
        json!([
            ["X-Forwarded-For", "127.0.0.1"],
            ["X-Note", "welcome, admin"]
        ]),
    )
    .await;
    let (r, _) = s
        .call(
            "http_impact",
            json!({ "id": header, "control": sibling, "contains": "welcome, admin" }),
        )
        .await;
    assert!(r.is_error, "{}", r.content);
}

// --- behavior checks (harness-factory issue 11) --------------------------------------------------

#[tokio::test]
async fn a_behavior_check_allows_reflection_and_never_reports_impact() {
    let (http, _, _fx) = vuln_target::start_with(false);
    let mut s = Session::start(
        scope(&format!("targets = [\"127.0.0.1:{}\"]", http.port()), &[]),
        &[],
        &["http_send", "http_impact"],
    )
    .await;
    let base = format!("http://127.0.0.1:{}", http.port());
    let reflected = send(&mut s, &format!("{base}/search?q=probe-7731"), json!([])).await;
    let control = send(&mut s, &format!("{base}/search?q=beta"), json!([])).await;

    // Reflection is the behavior: the check runs and reports it under its own verdict.
    let (r, _) = s
        .call(
            "http_impact",
            json!({ "id": reflected, "control": control, "contains": "probe-7731",
                    "check": "behavior" }),
        )
        .await;
    assert!(!r.is_error, "{}", r.content);
    let v = Session::json(&r);
    assert_eq!(v["check"], "behavior", "{v}");
    assert_eq!(v["behavior_supported"], "supported", "{v}");
    assert!(v.get("impact_supported").is_none(), "{v}");

    // The control must still be a sibling.
    let unrelated = send(&mut s, &format!("{base}/admin"), json!([])).await;
    let (r, _) = s
        .call(
            "http_impact",
            json!({ "id": reflected, "control": unrelated, "contains": "probe-7731",
                    "check": "behavior" }),
        )
        .await;
    assert!(
        r.is_error && r.content.contains("not a sibling"),
        "{}",
        r.content
    );

    let (r, _) = s
        .call(
            "http_impact",
            json!({ "id": reflected, "control": control, "contains": "x", "check": "both" }),
        )
        .await;
    assert!(r.is_error, "{}", r.content);
}
