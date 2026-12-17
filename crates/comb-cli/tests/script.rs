use std::io::Write;
use std::process::{Command, Output, Stdio};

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
fn echo_target() -> u16 {
    use std::io::Read;
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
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
    port
}

fn live(dir: &std::path::Path, port: u16, source: &str) -> Output {
    let policy = dir.join("policy.toml");
    std::fs::write(
        &policy,
        format!(
            "[policy]\nname = \"script-test\"\n[policy.http]\ntargets = [\"127.0.0.1:{port}\"]\n"
        ),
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
    let port = echo_target();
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
    let port = echo_target();
    let dir = tempfile::tempdir().unwrap();
    let output = live(dir.path(), port, "return await call_tool('http_fuzz', {});");
    assert!(!output.status.success());
    let error = String::from_utf8_lossy(&output.stderr);
    assert!(error.contains("http_fuzz"), "{error}");
}
