use std::io::Write;
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use bee_core::policy::HttpLimits;
use comb::store::Store;

fn script(source: &str) -> Output {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path(), "fixture", &HttpLimits::default()).unwrap();
    store.conn().execute("INSERT INTO exchanges
        (id, session_id, seq, origin_kind, origin_path, host, port, started, outcome, status)
        VALUES ('one', 'fixture', 1, 'tool', 'raw', 'example.test', 443, '2026-01-01T00:00:00Z', 'completed', 503)", []).unwrap();
    drop(store);
    let mut child = Command::new(env!("CARGO_BIN_EXE_comb"))
        .args(["script", "--project"])
        .arg(dir.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(source.as_bytes())
        .unwrap();
    child.wait_with_output().unwrap()
}

#[test]
fn reads_history_and_resumes_in_order() {
    let output = script(
        r#"
        const status: number = 503;
        const first = await tools.http_history({status});
        const [a,b] = await Promise.all([
            tools.http_history({status: 200}),
            call_tool("http_history", {host: first.data.rows[0].host})
        ]);
        return [a.data.returned, b.data.rows[0].status];
    "#,
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.stdout, b"[0,503]\n");
}

#[test]
fn rejects_live_calls_invalid_filters_and_excessive_calls() {
    for (source, reason) in [
        ("return await call_tool('http_send', {});", "http_send"),
        ("return await tools.http_history({typo: 1});", "typo"),
        (
            "for(let i=0;i<17;i++) await tools.http_history({});",
            "16 tool calls",
        ),
    ] {
        let output = script(source);
        assert!(!output.status.success());
        let error = String::from_utf8_lossy(&output.stderr);
        assert!(error.contains(reason), "{error}");
    }
}

/// A target that answers every request `200` with its request line as the body, and closes.
fn echo_target() -> (u16, Arc<AtomicUsize>) {
    use std::io::Read;
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let connections = Arc::new(AtomicUsize::new(0));
    let count = connections.clone();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            count.fetch_add(1, Ordering::SeqCst);
            std::thread::spawn(move || {
                let mut buf = [0u8; 4096];
                let mut got = Vec::new();
                while !got.windows(4).any(|w| w == b"\r\n\r\n") {
                    match s.read(&mut buf) {
                        Ok(0) | Err(_) => return,
                        Ok(n) => got.extend_from_slice(&buf[..n]),
                    }
                }
                let line = String::from_utf8_lossy(&got);
                let line = line.lines().next().unwrap_or_default().to_owned();
                let _ = write!(
                    s,
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{line}",
                    line.len()
                );
            });
        }
    });
    (port, connections)
}

fn live(dir: &std::path::Path, port: u16, source: &str) -> Output {
    live_with_targets(dir, &[port], source)
}

fn live_with_targets(dir: &std::path::Path, ports: &[u16], source: &str) -> Output {
    let targets = ports
        .iter()
        .map(|port| format!(r#""127.0.0.1:{port}""#))
        .collect::<Vec<_>>()
        .join(", ");
    let policy = dir.join("policy.toml");
    std::fs::write(
        &policy,
        format!("[policy]\nname = \"script-test\"\n[policy.http]\ntargets = [{targets}]\n"),
    )
    .unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_comb"))
        .args(["script", "--project"])
        .arg(dir)
        .arg("--policy")
        .arg(&policy)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(source.as_bytes())
        .unwrap();
    child.wait_with_output().unwrap()
}

#[test]
fn live_script_sends_replays_with_edits_and_sees_refusals() {
    let (port, _) = echo_target();
    let dir = tempfile::tempdir().unwrap();
    let output = live(
        dir.path(),
        port,
        &format!(
            r#"
        const sent = await tools.http_send({{request: {{url: "http://127.0.0.1:{port}/a?x=1"}}}});
        const id = sent.data.id;
        const replay = await tools.http_replay({{
            id, noise_probe: false, edits: [{{set_path: {{value: "/b"}}}}]
        }});
        const away = await tools.http_send({{request: {{url: "http://127.0.0.1:1/"}}}});
        const scope = await tools.http_scope({{}});
        return {{
            status: sent.data.status,
            replay_ok: replay.ok,
            replay_parent: replay.data.parent === id,
            body_changed: JSON.stringify(replay.data.diff).includes("/b"),
            refused: away.ok === false && away.failure.code === "refused",
            enforcement: scope.data.enforcement ?? sent.data.enforcement,
        }};
    "#
        ),
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let v: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        v,
        serde_json::json!({
            "status": 200, "replay_ok": true, "replay_parent": true,
            "body_changed": true, "refused": true, "enforcement": "advisory"
        })
    );

    // A second live script reads the first one's exchanges: history spans sessions.
    let output = live(
        dir.path(),
        port,
        "const h = await tools.http_history({}); return h.data.total_matched >= 2;",
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.stdout, b"true\n");
}

#[test]
fn live_script_refuses_tools_outside_the_repeater_set() {
    let (port, _) = echo_target();
    let dir = tempfile::tempdir().unwrap();
    let output = live(dir.path(), port, "return await call_tool('http_fuzz', {});");
    assert!(!output.status.success());
    let error = String::from_utf8_lossy(&output.stderr);
    assert!(error.contains("http_fuzz"), "{error}");
}

#[test]
fn replay_uses_current_scope_even_for_a_previous_sessions_exchange() {
    let (original, connections) = echo_target();
    let (allowed, _) = echo_target();
    let dir = tempfile::tempdir().unwrap();
    let record = live_with_targets(
        dir.path(),
        &[original, allowed],
        &format!(
            r#"
        const sent = await tools.http_send({{request: {{url: "http://127.0.0.1:{original}/"}}}});
        return sent.data.status;
    "#
        ),
    );
    assert!(
        record.status.success(),
        "{}",
        String::from_utf8_lossy(&record.stderr)
    );
    assert_eq!(record.stdout, b"200\n");
    assert_eq!(connections.load(Ordering::SeqCst), 1);

    let replay = live(
        dir.path(),
        allowed,
        r#"
        const history = await tools.http_history({status: 200});
        const id = history.data.rows[0].id;
        const results = [];
        for (const noise_probe of [false, true]) {
            const r = await tools.http_replay({id, noise_probe, edits: []});
            results.push(r.ok ? "sent" : r.failure.code);
        }
        return results;
    "#,
    );
    assert!(
        replay.status.success(),
        "{}",
        String::from_utf8_lossy(&replay.stderr)
    );
    assert_eq!(replay.stdout, b"[\"refused\",\"refused\"]\n");
    assert_eq!(connections.load(Ordering::SeqCst), 1);
}

#[test]
fn live_script_limits_apply_after_resuming_and_leave_history_readable() {
    let (port, _) = echo_target();
    let dir = tempfile::tempdir().unwrap();
    for (source, reason) in [
        (
            "await tools.http_scope({}); for (let i = 0; i < 100000000; i++) {}",
            "timed out",
        ),
        (
            "await tools.http_scope({}); return 'x'.repeat(1048577);",
            "exceeds 1 MiB",
        ),
    ] {
        let output = live(dir.path(), port, source);
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
        let error = String::from_utf8_lossy(&output.stderr);
        assert!(error.contains(reason), "{error}");
    }
    let output = live(
        dir.path(),
        port,
        "return (await tools.http_history({})).data.total_matched;",
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.stdout, b"0\n");
}
