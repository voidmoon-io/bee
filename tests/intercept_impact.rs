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
