//! Regression tests for the webhook ingress listener as an unauthenticated network caller sees
//! it: what is charged before authentication, replayed deliveries, and stalled connections.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bee::trigger::{
    encode_hex_32, hmac_sha256, IncomingWebhookEvent, WebhookConfig, WebhookLimits, WebhookServer,
};
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, watch};

const HMAC_SECRET: &str = "super-secret-hmac-key";
const BEARER_TOKEN: &str = "bearer-token-xyz";

struct Ingress {
    addr: SocketAddr,
    base: String,
    events: mpsc::Receiver<IncomingWebhookEvent>,
    /// Connections the server has accepted and is serving.
    active_connections: Arc<AtomicUsize>,
    _shutdown: watch::Sender<bool>,
}

impl Ingress {
    /// Wait (bounded) until the server is serving exactly `count` connections.
    async fn wait_for_connections(&self, count: usize) {
        let deadline = Instant::now() + Duration::from_secs(5);
        while self.active_connections.load(Ordering::SeqCst) != count {
            assert!(
                Instant::now() < deadline,
                "server is serving {} connection(s), expected {count}",
                self.active_connections.load(Ordering::SeqCst)
            );
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    }
}

async fn start(config_toml: &str, limits: Option<WebhookLimits>) -> Ingress {
    let resolved = WebhookConfig::from_toml(config_toml)
        .unwrap()
        .resolve_with_env(|name| match name {
            "TEST_HMAC_SECRET" => Some(HMAC_SECRET.into()),
            "TEST_BEARER_TOKEN" => Some(BEARER_TOKEN.into()),
            _ => None,
        })
        .unwrap();
    let (event_tx, events) = mpsc::channel(64);
    let (shutdown, shutdown_rx) = watch::channel(false);
    let mut server = WebhookServer::bind(
        "127.0.0.1:0".parse().unwrap(),
        resolved,
        Arc::new(HashMap::new()),
        event_tx,
    )
    .await
    .unwrap();
    if let Some(limits) = limits {
        server = server.with_limits(limits);
    }
    let addr = server.local_addr();
    let active_connections = server.active_connections();
    tokio::spawn(server.serve(shutdown_rx));
    Ingress {
        addr,
        base: format!("http://{addr}"),
        events,
        active_connections,
        _shutdown: shutdown,
    }
}

fn github_signature(body: &[u8]) -> String {
    format!(
        "sha256={}",
        encode_hex_32(&hmac_sha256(HMAC_SECRET.as_bytes(), body))
    )
}

const GITHUB_SOURCE: &str = r#"
    [[sources]]
    name = "github"
    event_header = "X-GitHub-Event"
    event_prefix = "github"
    rate_limit_max_requests = 3
    rate_limit_window_secs = 60
    delivery_id_header = "X-GitHub-Delivery"

    [sources.auth]
    kind = "hmac_sha256"
    secret_env = "TEST_HMAC_SECRET"
    header = "X-Hub-Signature-256"
    prefix = "sha256="
"#;

async fn post_github(
    client: &reqwest::Client,
    base: &str,
    event: &str,
    delivery_id: &str,
    body: &str,
) -> reqwest::Response {
    client
        .post(format!("{base}/webhooks/github"))
        .header("X-GitHub-Event", event)
        .header("X-GitHub-Delivery", delivery_id)
        .header("X-Hub-Signature-256", github_signature(body.as_bytes()))
        .body(body.to_string())
        .send()
        .await
        .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unauthenticated_requests_do_not_consume_the_authenticated_rate_limit() {
    let ingress = start(
        r#"
        [[sources]]
        name = "ci"
        event = "ci.completed"
        rate_limit_max_requests = 2
        rate_limit_window_secs = 60

        [sources.auth]
        kind = "bearer"
        secret_env = "TEST_BEARER_TOKEN"
        "#,
        None,
    )
    .await;
    let client = reqwest::Client::new();

    // More unauthenticated requests than the source's whole window.
    for attempt in 0..6 {
        let resp = client
            .post(format!("{}/webhooks/ci", ingress.base))
            .header("Authorization", "Bearer wrong-token")
            .body(format!(r#"{{"attempt":{attempt}}}"#))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 401);
    }

    // The genuine sender still has its full window.
    for seq in 0..2 {
        let resp = client
            .post(format!("{}/webhooks/ci", ingress.base))
            .header("Authorization", format!("Bearer {BEARER_TOKEN}"))
            .body(format!(r#"{{"seq":{seq}}}"#))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 202, "authenticated delivery {seq}");
    }
    // And the per-source limit still applies to authenticated traffic.
    let over = client
        .post(format!("{}/webhooks/ci", ingress.base))
        .header("Authorization", format!("Bearer {BEARER_TOKEN}"))
        .body(r#"{"seq":2}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(over.status(), 429);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unknown_source_answers_exactly_like_a_wrong_credential() {
    let ingress = start(GITHUB_SOURCE, None).await;
    let client = reqwest::Client::new();
    let bad_sig = format!("sha256={}", "0".repeat(64));

    let mut answers = Vec::new();
    for source in ["github", "no-such-source"] {
        // With a wrong signature, and with no credential at all.
        for signature in [Some(bad_sig.as_str()), None] {
            let mut req = client
                .post(format!("{}/webhooks/{source}", ingress.base))
                .header("X-GitHub-Event", "release")
                .header("X-GitHub-Delivery", "d-1")
                .body(r#"{"tag":"v1"}"#);
            if let Some(signature) = signature {
                req = req.header("X-Hub-Signature-256", signature);
            }
            let resp = req.send().await.unwrap();
            let status = resp.status();
            let mut headers: Vec<(String, String)> = resp
                .headers()
                .iter()
                .filter(|(name, _)| name.as_str() != "date")
                .map(|(name, value)| (name.to_string(), value.to_str().unwrap().to_string()))
                .collect();
            headers.sort();
            answers.push((status, headers, resp.text().await.unwrap()));
        }
    }
    assert_eq!(answers[0].0, 401);
    for answer in &answers[1..] {
        assert_eq!(answer, &answers[0]);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn repeated_failures_are_limited_per_peer_without_touching_the_source_limit() {
    let ingress = start(
        &format!("auth_failure_limit_max_requests = 3\n{GITHUB_SOURCE}"),
        None,
    )
    .await;
    let client = reqwest::Client::new();

    // The limit is the same for a source that does not exist.
    for source in ["github", "no-such-source", "github"] {
        let resp = client
            .post(format!("{}/webhooks/{source}", ingress.base))
            .body("{}")
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 401);
    }
    for source in ["github", "no-such-source"] {
        let resp = client
            .post(format!("{}/webhooks/{source}", ingress.base))
            .body("{}")
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 429);
        let body: Value = resp.json().await.unwrap();
        assert_eq!(body["error"], "too many failed requests");
    }

    // A sender at another address is unaffected and has the source's full window.
    #[cfg(target_os = "linux")]
    {
        let elsewhere = reqwest::Client::builder()
            .local_address(std::net::IpAddr::from([127, 0, 0, 2]))
            .build()
            .unwrap();
        for seq in 0..3 {
            let body = format!(r#"{{"seq":{seq}}}"#);
            let resp = post_github(
                &elsewhere,
                &ingress.base,
                "release",
                &format!("d-{seq}"),
                &body,
            )
            .await;
            assert_eq!(resp.status(), 202, "delivery {seq} from another peer");
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn replayed_delivery_is_rejected_and_does_not_consume_the_rate_limit() {
    let mut ingress = start(GITHUB_SOURCE, None).await;
    let client = reqwest::Client::new();
    let body = r#"{"tag":"v4.2.0"}"#;

    let first = post_github(&client, &ingress.base, "release", "delivery-1", body).await;
    assert_eq!(first.status(), 202);

    // The captured request, replayed verbatim.
    let replay = post_github(&client, &ingress.base, "release", "delivery-1", body).await;
    assert_eq!(replay.status(), 409);
    let replay_body: Value = replay.json().await.unwrap();
    assert_eq!(replay_body["error"], "duplicate delivery");

    // The delivery ID and the event type are outside the signature, so the attacker changes
    // both: the same signed body is still refused, and is not routed as another event type.
    let rerouted = post_github(&client, &ingress.base, "deployment", "delivery-2", body).await;
    assert_eq!(rerouted.status(), 409);

    // A delivery ID is accepted once, whatever body it arrives with.
    let reused_id = post_github(
        &client,
        &ingress.base,
        "release",
        "delivery-1",
        r#"{"n":1}"#,
    )
    .await;
    assert_eq!(reused_id.status(), 409);

    // A configured delivery ID header is required.
    let missing_id_body = r#"{"n":2}"#;
    let missing_id = client
        .post(format!("{}/webhooks/github", ingress.base))
        .header("X-GitHub-Event", "release")
        .header(
            "X-Hub-Signature-256",
            github_signature(missing_id_body.as_bytes()),
        )
        .body(missing_id_body)
        .send()
        .await
        .unwrap();
    assert_eq!(missing_id.status(), 400);

    // None of the above was charged to the source: two more fresh deliveries fit in its
    // window of three, and the next one is rate limited.
    for seq in 3..5 {
        let fresh = post_github(
            &client,
            &ingress.base,
            "release",
            &format!("delivery-{seq}"),
            &format!(r#"{{"n":{seq}}}"#),
        )
        .await;
        assert_eq!(fresh.status(), 202, "fresh delivery {seq}");
    }
    let limited = post_github(
        &client,
        &ingress.base,
        "release",
        "delivery-9",
        r#"{"n":9}"#,
    )
    .await;
    assert_eq!(limited.status(), 429);
    // A rate-limited delivery was not accepted, so the sender's retry is not a replay.
    let retried = post_github(
        &client,
        &ingress.base,
        "release",
        "delivery-9",
        r#"{"n":9}"#,
    )
    .await;
    assert_eq!(retried.status(), 429);

    // Exactly the three accepted deliveries reached the scheduler queue, each once.
    let mut queued = Vec::new();
    while let Ok(event) = ingress.events.try_recv() {
        queued.push((event.event_name, event.payload.to_string()));
    }
    assert_eq!(
        queued,
        vec![
            (
                "github.release".to_string(),
                r#"{"tag":"v4.2.0"}"#.to_string()
            ),
            ("github.release".to_string(), r#"{"n":3}"#.to_string()),
            ("github.release".to_string(), r#"{"n":4}"#.to_string()),
        ]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn timestamp_signed_source_rejects_stale_and_altered_timestamps() {
    let ingress = start(
        r#"
        [[sources]]
        name = "slack"
        event = "slack.event"

        [sources.auth]
        kind = "hmac_sha256"
        secret_env = "TEST_HMAC_SECRET"
        header = "X-Slack-Signature"
        prefix = "v0="
        timestamp_header = "X-Slack-Request-Timestamp"
        signed_payload = "v0:{timestamp}:{body}"
        timestamp_tolerance_secs = 60
        "#,
        None,
    )
    .await;
    let client = reqwest::Client::new();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let sign = |timestamp: u64, body: &str| {
        let message = format!("v0:{timestamp}:{body}");
        format!(
            "v0={}",
            encode_hex_32(&hmac_sha256(HMAC_SECRET.as_bytes(), message.as_bytes()))
        )
    };
    let post = |signed_at: u64, sent_as: u64, body: &'static str| {
        client
            .post(format!("{}/webhooks/slack", ingress.base))
            .header("X-Slack-Request-Timestamp", sent_as.to_string())
            .header("X-Slack-Signature", sign(signed_at, body))
            .body(body)
            .send()
    };
    let body = r#"{"type":"event"}"#;

    assert_eq!(post(now, now, body).await.unwrap().status(), 202);
    // Replay inside the tolerance: remembered.
    assert_eq!(post(now, now, body).await.unwrap().status(), 409);
    // The same body sent again later by the genuine sender is a new signed message.
    assert_eq!(post(now + 1, now + 1, body).await.unwrap().status(), 202);

    // A capture from before the tolerance is refused even though its signature is valid.
    let stale = post(now - 3600, now - 3600, body).await.unwrap();
    assert_eq!(stale.status(), 401);
    let stale_body: Value = stale.json().await.unwrap();
    assert_eq!(stale_body["error"], "signed timestamp outside tolerance");

    // The timestamp is inside the MAC: an old capture cannot be given a fresh timestamp.
    let altered = post(now - 3600, now, body).await.unwrap();
    assert_eq!(altered.status(), 401);
    // A body-only signature is not accepted for a timestamp-signed source.
    let body_only = client
        .post(format!("{}/webhooks/slack", ingress.base))
        .header("X-Slack-Request-Timestamp", now.to_string())
        .header(
            "X-Slack-Signature",
            format!(
                "v0={}",
                encode_hex_32(&hmac_sha256(HMAC_SECRET.as_bytes(), body.as_bytes()))
            ),
        )
        .body(body)
        .send()
        .await
        .unwrap();
    assert_eq!(body_only.status(), 401);
}

fn fast_limits() -> WebhookLimits {
    WebhookLimits {
        max_connections: 8,
        max_connections_per_peer: 0,
        header_read_timeout: Duration::from_secs(10),
        body_read_timeout: Duration::from_millis(200),
        connection_timeout: Duration::from_secs(10),
    }
}

/// Read until the server closes the connection, failing if it stays open.
async fn read_until_closed(stream: &mut TcpStream) -> String {
    let mut received = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut received))
        .await
        .expect("server must close the connection instead of holding it open")
        .unwrap();
    String::from_utf8_lossy(&received).into_owned()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stalled_request_body_is_cut_off() {
    let ingress = start(GITHUB_SOURCE, Some(fast_limits())).await;
    let mut stream = TcpStream::connect(ingress.addr).await.unwrap();
    // Complete headers promising a body that never arrives.
    stream
        .write_all(
            b"POST /webhooks/github HTTP/1.1\r\nHost: bee\r\nContent-Length: 64\r\n\r\n{\"partial\":",
        )
        .await
        .unwrap();

    let started = Instant::now();
    let response = read_until_closed(&mut stream).await;
    assert!(
        response.starts_with("HTTP/1.1 408"),
        "expected 408, got: {response:?}"
    );
    assert!(started.elapsed() < Duration::from_secs(3));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn connection_is_dropped_at_its_overall_deadline() {
    let limits = WebhookLimits {
        connection_timeout: Duration::from_millis(300),
        ..fast_limits()
    };
    let ingress = start(GITHUB_SOURCE, Some(limits)).await;
    let mut stream = TcpStream::connect(ingress.addr).await.unwrap();
    // Headers that never finish; the header read timeout (10 s here) is not what ends this.
    stream
        .write_all(b"POST /webhooks/github HTTP/1.1\r\nHost: bee\r\n")
        .await
        .unwrap();

    let started = Instant::now();
    read_until_closed(&mut stream).await;
    assert!(started.elapsed() < Duration::from_secs(3));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_connections_are_capped() {
    let limits = WebhookLimits {
        max_connections: 1,
        ..fast_limits()
    };
    let ingress = start(GITHUB_SOURCE, Some(limits)).await;

    // One idle connection takes the only slot (its deadlines are 10 s away).
    let mut holder = TcpStream::connect(ingress.addr).await.unwrap();
    holder
        .write_all(b"POST /webhooks/github HTTP/1.1\r\nHost: bee\r\n")
        .await
        .unwrap();
    ingress.wait_for_connections(1).await;

    // A second connection is made (the kernel completes it in the listen backlog) and sends a
    // whole request, but the server does not take it while the slot is held.
    let mut waiting = TcpStream::connect(ingress.addr).await.unwrap();
    waiting
        .write_all(b"GET /healthz HTTP/1.1\r\nHost: bee\r\n\r\n")
        .await
        .unwrap();
    let mut first_byte = [0u8; 1];
    let early = tokio::time::timeout(Duration::from_millis(100), waiting.read(&mut first_byte));
    assert!(
        early.await.is_err(),
        "second connection was answered while the only slot was held"
    );
    assert_eq!(ingress.active_connections.load(Ordering::SeqCst), 1);

    // Giving the slot back is what lets it through.
    drop(holder);
    let response = read_until_closed(&mut waiting).await;
    assert!(
        response.starts_with("HTTP/1.1 200"),
        "expected 200, got: {response:?}"
    );
    ingress.wait_for_connections(0).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn captured_signed_request_cannot_burn_the_source_rate_limit() {
    let mut ingress = start(GITHUB_SOURCE, None).await;
    let client = reqwest::Client::new();
    let captured = r#"{"tag":"v9"}"#;

    // The event header is outside the MAC: the holder of one signed request sends it with an
    // invalid one, more often than the source's whole window of three.
    for attempt in 0..6 {
        let resp = post_github(&client, &ingress.base, "not valid", "captured-1", captured).await;
        let expected = if attempt == 0 { 400 } else { 409 };
        assert_eq!(resp.status(), expected, "attempt {attempt}");
    }
    // Repairing the header does not get the captured request through either.
    let repaired = post_github(&client, &ingress.base, "release", "captured-2", captured).await;
    assert_eq!(repaired.status(), 409);

    // Genuine deliveries still have the full window.
    for seq in 0..3 {
        let fresh = post_github(
            &client,
            &ingress.base,
            "release",
            &format!("fresh-{seq}"),
            &format!(r#"{{"seq":{seq}}}"#),
        )
        .await;
        assert_eq!(fresh.status(), 202, "genuine delivery {seq}");
    }
    let mut queued = 0;
    while ingress.events.try_recv().is_ok() {
        queued += 1;
    }
    assert_eq!(queued, 3);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn one_peer_cannot_hold_every_connection_slot() {
    let limits = WebhookLimits {
        max_connections: 4,
        max_connections_per_peer: 2,
        ..fast_limits()
    };
    let ingress = start(GITHUB_SOURCE, Some(limits)).await;

    // Two connections that never finish their headers: this peer's share.
    let mut holders = Vec::new();
    for held in 1..=2 {
        let mut holder = TcpStream::connect(ingress.addr).await.unwrap();
        holder
            .write_all(b"POST /webhooks/github HTTP/1.1\r\nHost: bee\r\n")
            .await
            .unwrap();
        ingress.wait_for_connections(held).await;
        holders.push(holder);
    }

    // A third from the same address is closed at once instead of taking a slot. (A reset
    // counts as closed: the server may drop it before reading what was sent.)
    let mut refused = TcpStream::connect(ingress.addr).await.unwrap();
    let _ = refused
        .write_all(b"POST /webhooks/github HTTP/1.1\r\nHost: bee\r\n")
        .await;
    let mut received = Vec::new();
    let closed = tokio::time::timeout(Duration::from_secs(5), refused.read_to_end(&mut received))
        .await
        .expect("connection over the per-peer cap must be closed, not held");
    assert!(received.is_empty(), "no response is sent: {closed:?}");
    assert_eq!(ingress.active_connections.load(Ordering::SeqCst), 2);

    // A sender at another address still gets through while both are held.
    #[cfg(target_os = "linux")]
    {
        let elsewhere = reqwest::Client::builder()
            .local_address(std::net::IpAddr::from([127, 0, 0, 2]))
            .build()
            .unwrap();
        let resp = post_github(&elsewhere, &ingress.base, "release", "d-1", r#"{"n":1}"#).await;
        assert_eq!(resp.status(), 202);
    }

    // The share is given back when a held connection ends.
    holders.pop();
    ingress.wait_for_connections(1).await;
    let health = reqwest::Client::new()
        .get(format!("{}/healthz", ingress.base))
        .send()
        .await
        .unwrap();
    assert_eq!(health.status(), 200);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn connections_that_never_send_a_request_head_count_as_failures() {
    let limits = WebhookLimits {
        header_read_timeout: Duration::from_millis(100),
        ..fast_limits()
    };
    let ingress = start(
        &format!("auth_failure_limit_max_requests = 2\n{GITHUB_SOURCE}"),
        Some(limits),
    )
    .await;

    // Two connections stall in their headers until the header read timeout drops them.
    for _ in 0..2 {
        let mut stalled = TcpStream::connect(ingress.addr).await.unwrap();
        stalled
            .write_all(b"POST /webhooks/github HTTP/1.1\r\nHost: bee\r\n")
            .await
            .unwrap();
        read_until_closed(&mut stalled).await;
    }
    ingress.wait_for_connections(0).await;

    // That used up the peer's failure budget: its next request is refused unread.
    let client = reqwest::Client::new();
    let resp = post_github(&client, &ingress.base, "release", "d-1", r#"{"n":1}"#).await;
    assert_eq!(resp.status(), 429);
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["error"], "too many failed requests");
}
