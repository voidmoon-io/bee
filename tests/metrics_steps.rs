//! `bee metrics steps` end to end (harness-factory 01): a transcript file in, the step-class
//! report out, token counts taken from the metrics log when the episode's session is there.

use std::process::{Command, Output};

use serde_json::{json, Value};

fn bee(state: &std::path::Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_bee"))
        .env("XDG_STATE_HOME", state)
        .args(args)
        .output()
        .unwrap()
}

fn call(id: &str, name: &str) -> Value {
    json!({"call": {"id": id, "name": name, "arguments": {}},
           "result": {"content": "", "is_error": false}})
}

fn transcript() -> Value {
    let mut scripted = call("k1", "search");
    scripted["parent_call_id"] = json!("s1");
    json!({
        "scenario_id": "steps-cli",
        "model_id": "anthropic/claude-opus-4-8",
        "status": {"status": "completed"},
        "turns": [{"index": 0, "duration_ms": 1, "calls": [
            call("a", "http_send"), call("b", "bash"), scripted, call("s1", "codemode"),
            call("c", "record_finding"), call("d", "mystery_tool"), call("e", "finish"),
        ]}],
        "timing": {"started_at": "2026-12-01T10:00:00Z", "ended_at": "2026-12-01T10:05:00Z",
                   "total_ms": 300000},
        "usage": {"input_tokens": 1, "output_tokens": 1},
    })
}

#[test]
fn steps_json_classifies_and_reads_the_metrics_log() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("t.json");
    std::fs::write(&file, transcript().to_string()).unwrap();
    let log_dir = dir.path().join("bee/metrics");
    std::fs::create_dir_all(&log_dir).unwrap();
    let row = json!({
        "ts": "2026-12-01T10:01:00Z", "session_id": "episode:steps-cli:4242", "kind": "episode",
        "project": "/p", "provider": "anthropic", "model_id": "anthropic/claude-opus-4-8",
        "input_tokens": 100, "output_tokens": 5, "cache_read_tokens": 300,
        "cache_write_tokens": 100, "latency_ms": 1, "stop_reason": "tool_use", "outcome": "ok",
        "pricing_version": "x",
    });
    std::fs::write(log_dir.join("events.jsonl"), format!("{row}\n")).unwrap();

    let out = bee(
        dir.path(),
        &["metrics", "steps", "--json", file.to_str().unwrap()],
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    let e = &v["episodes"][0];
    assert_eq!(
        e["steps"],
        json!({"total": 6, "target": 1, "analysis": 2, "paperwork": 2, "delegation": 0,
               "other": 1})
    );
    assert_eq!(e["other_tools"], json!({"mystery_tool": 1}));
    assert_eq!(e["tokens"]["source"], "metrics");
    assert_eq!(
        e["tokens"]["session_ids"],
        json!(["episode:steps-cli:4242"])
    );
    assert_eq!(e["tokens"]["total_input_tokens"], 500);
    assert_eq!(e["tokens"]["reread_share"], 0.6);

    let text = bee(dir.path(), &["metrics", "steps", file.to_str().unwrap()]);
    assert!(text.status.success());
    let text = String::from_utf8_lossy(&text.stdout);
    assert!(text.contains("re-read 60.0%"), "{text}");
    assert!(text.contains("other tools: mystery_tool×1"), "{text}");
}

#[test]
fn plain_metrics_still_reports_the_log() {
    let dir = tempfile::tempdir().unwrap();
    let out = bee(dir.path(), &["metrics"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("records"));
}

#[test]
fn session_with_two_transcripts_is_a_usage_error() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("t.json");
    std::fs::write(&file, json!([transcript(), transcript()]).to_string()).unwrap();
    let out = bee(
        dir.path(),
        &["metrics", "steps", "--session", "x", file.to_str().unwrap()],
    );
    assert_eq!(out.status.code(), Some(64));
}
