use serde_json::{json, Value};
use std::{
    io::Write,
    path::Path,
    process::{Command, Stdio},
};

const PROGRAM: &str = include_str!("../crates/orchestrator/examples/external.toml");

fn dispatch(root: &Path, flags: &[&str], value: Value, ok: bool) -> Value {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_bee"));
    cmd.current_dir(root)
        .env("HOME", root)
        .env("XDG_CONFIG_HOME", root)
        .args(["workflow", "dispatch", "program.toml", "--state-dir"])
        .arg(root.join("state"))
        .args(flags)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().unwrap();
    let _ = child
        .stdin
        .take()
        .unwrap()
        .write_all(value.to_string().as_bytes());
    let out = child.wait_with_output().unwrap();
    assert_eq!(
        out.status.success(),
        ok,
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    if ok {
        serde_json::from_slice(&out.stdout).unwrap()
    } else {
        Value::Null
    }
}

#[test]
fn push_waits_across_processes_and_poll_page_is_atomic() {
    let root = tempfile::tempdir().unwrap();
    let root = root.path();
    std::fs::write(root.join("program.toml"), PROGRAM).unwrap();
    let push = |v| dispatch(root, &["--host", "--push", "inbox"], v, true);
    let first = json!({"id":"a","topic":"received","payload":{}});
    assert_eq!(push(first.clone())["runs"][0]["status"], "waiting");
    assert_eq!(push(first.clone())["runs"], json!([]));
    std::fs::write(
        root.join("program.toml"),
        PROGRAM.replace("seen", "changed"),
    )
    .unwrap();
    dispatch(root, &["--host"], Value::Null, false);
    std::fs::write(root.join("program.toml"), PROGRAM).unwrap();
    let signal = json!({"id":"b","topic":"approved","payload":{"approved":true,"call_id":"a"}});
    assert_eq!(push(signal)["runs"][0]["value"], json!({"approved":true}));
    let page = json!({"next":"1","events":[{"id":"t","topic":"new","payload":{"id":42}}]});
    let flags = ["--host", "--poll", "tickets"];
    assert_eq!(
        dispatch(root, &flags, page.clone(), true)["runs"][0]["value"],
        42
    );
    dispatch(root, &flags, page, false);
    let forged = json!({"id":"fake","origin":"internal","topic":"received","payload":{}});
    dispatch(root, &["--host", "--push", "inbox"], forged, false);
    dispatch(root, &["--push", "inbox"], first, false);
    let db = bee_orchestrator::journal::Journal::open_read_only(
        &root.join("state/.events/journal.sqlite3"),
    )
    .unwrap();
    assert_eq!(db.cursor("tickets").unwrap().as_deref(), Some("1"));
    assert!(db.pending(0).unwrap().is_empty());
}

#[test]
fn tool_ceiling_and_validation_precede_effects() {
    let root = tempfile::tempdir().unwrap();
    let root = root.path();
    let program = r#"
[[on]]
name="write"
origin="push"
source="trusted"
topic="ok"
[on.workflow]
source='await tools.bash({command:"printf x >> count"}); return 1;'
tools=["bash"]
max_calls=1
max_evaluations=2
"#;
    let trigger = json!({"id":"1","topic":"ok","payload":{}});
    let flags = ["--host", "--push", "trusted", "--tools", "bash"];
    for bad in [
        program.replace("max_calls", "max_call"),
        program.replace("return 1;", "return ();"),
        program.replace("origin=\"push\"", "origin=\"internal\""),
    ] {
        std::fs::write(root.join("program.toml"), bad).unwrap();
        dispatch(root, &flags, trigger.clone(), false);
    }
    std::fs::write(root.join("program.toml"), program).unwrap();
    dispatch(root, &flags[..3], trigger.clone(), false);
    assert!(!root.join("count").exists());
    dispatch(root, &flags, trigger.clone(), true);
    dispatch(root, &flags, trigger, true);
    assert_eq!(std::fs::read(root.join("count")).unwrap(), b"x");
}

#[test]
fn child_wait_survives_restart_and_resumes_each_caller_once() {
    let root = tempfile::tempdir().unwrap();
    let root = root.path();
    let program = include_str!("../crates/orchestrator/examples/composition.toml");
    let file = root.join("program.toml");
    std::fs::write(&file, program).unwrap();
    let flags = ["--host", "--push", "inbox"];
    let start = json!({"id":"a","topic":"requested","payload":{"version":"17"}});
    let push = |v| dispatch(root, &flags, v, true);
    assert_eq!(push(start.clone())["runs"][0]["status"], "waiting");
    let db = bee_orchestrator::journal::Journal::open_read_only(
        &root.join("state/.events/journal.sqlite3"),
    )
    .unwrap();
    assert_eq!(db.timeline(1).unwrap()["child_path"], json!(["review"]));
    std::fs::write(&file, program.replace("v\"", "changed\"")).unwrap();
    dispatch(root, &["--host"], Value::Null, false);
    std::fs::write(&file, program).unwrap();
    let signal =
        |id, call| json!({"id":id,"topic":"approved","payload":{"approved":true,"call_id":call}});
    assert_eq!(push(signal("b", "wrong"))["runs"], json!([]));
    assert_eq!(
        push(signal("c", "a"))["runs"][0]["value"],
        json!({"release":"v17"})
    );
    assert_eq!(push(signal("c", "a"))["runs"], json!([]));
    assert_eq!(push(start)["runs"], json!([]));
    let timeline = db.timeline(1).unwrap();
    assert_eq!(timeline["evaluations"], 6);
    assert_eq!(timeline["tool_calls"], 3);
    assert_eq!(timeline["status"], "completed");
}

#[test]
fn invalid_descendants_block_parent_effects_before_admission() {
    let program = r#"
[[on]]
name="parent"
origin="push"
source="trusted"
topic="start"
[on.workflow]
source='await tools.bash({command:"printf x >> count"}); return 1;'
tools=["bash"]
max_calls=1
max_evaluations=2
[on.workflow.children.unused]
source='return 2;'
tools=[]
max_calls=0
max_evaluations=1
"#;
    for bad in [
        program.replace("return 2;", "return ();"),
        program.replace("tools=[]", "tools=[\"call_workflow\"]"),
        program.replace("tools=[]", "tools=[\"unavailable_tool\"]"),
        program.replace("max_evaluations=1", "max_evaluations=0"),
    ] {
        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("program.toml"), bad).unwrap();
        dispatch(
            root.path(),
            &["--host", "--push", "trusted", "--tools", "bash"],
            json!({"id":"a","topic":"start","payload":{}}),
            false,
        );
        assert!(!root.path().join("count").exists());
    }
}

#[test]
fn parallel_reviews_survive_restarts_and_races_retire_losers() {
    for race in [false, true] {
        let root = tempfile::tempdir().unwrap();
        let root = root.path();
        let program = include_str!("../crates/orchestrator/examples/parallel.toml");
        std::fs::write(
            root.join("program.toml"),
            if race {
                program.replace("join:", "race:")
            } else {
                program.to_owned()
            },
        )
        .unwrap();
        let push = |v| dispatch(root, &["--host", "--push", "inbox"], v, true);
        let vote =
            |id, value| json!({"topic":"vote","id":id,"payload":{"call_id":id,"value":value}});
        assert_eq!(
            push(json!({"topic":"start","id":"a","payload":{}}))["runs"][0]["status"],
            "waiting"
        );
        let db = bee_orchestrator::journal::Journal::open_read_only(
            &root.join("state/.events/journal.sqlite3"),
        )
        .unwrap();
        assert_eq!(
            db.timeline(1).unwrap()["branches"]
                .as_array()
                .unwrap()
                .len(),
            2
        );
        let right = push(vote("right", 2));
        assert_eq!(push(vote("right", 2))["runs"], json!([]));
        if race {
            assert_eq!(right["runs"][0]["value"], json!({"index":1,"value":2}));
            assert_eq!(push(vote("left", 1))["runs"], json!([]));
        } else {
            assert_eq!(right["runs"][0]["status"], "waiting");
            assert_eq!(
                db.timeline(1).unwrap()["branches"][1]["status"],
                "completed"
            );
            assert_eq!(push(vote("left", 1))["runs"][0]["value"], json!([1, 2]));
        }
        assert_eq!(db.timeline(1).unwrap()["status"], "completed");
        assert!(db.pending(0).unwrap().is_empty());
    }
}

#[test]
fn retry_after_restart_preserves_the_write_and_compensates_once() {
    let root = tempfile::tempdir().unwrap();
    let root = root.path();
    let program = include_str!("../crates/orchestrator/examples/recovery.toml");
    std::fs::write(root.join("program.toml"), program).unwrap();
    let input = json!({"id":"a","topic":"reserve","payload":{"reject":true}});
    let flags = ["--host", "--tools", "bash", "--push", "inbox"];
    let first = dispatch(root, &flags, input.clone(), true);
    assert_eq!(first["runs"][0]["status"], "sleeping");
    assert_eq!(std::fs::read(root.join("ledger")).unwrap(), b"R");
    let due = std::time::UNIX_EPOCH
        + std::time::Duration::from_secs(first["runs"][0]["unix"].as_u64().unwrap());
    std::thread::sleep(
        due.duration_since(std::time::SystemTime::now())
            .unwrap_or_default(),
    );
    dispatch(root, &flags[..3], Value::Null, false);
    assert_eq!(dispatch(root, &flags, input, true)["runs"], json!([]));
    assert_eq!(std::fs::read(root.join("ledger")).unwrap(), b"RC");
    let db = bee_orchestrator::journal::Journal::open_read_only(
        &root.join("state/.events/journal.sqlite3"),
    )
    .unwrap();
    let timeline = db.timeline(1).unwrap();
    assert_eq!(timeline["status"], "failed");
    assert_eq!(timeline["recovery"]["retries"], 1);
    assert_eq!(timeline["recovery"]["compensation"], true);
    assert_eq!(timeline["tool_calls"], 2);
}

#[test]
fn versioned_dispatch_pins_or_migrates_parked_reviews_and_fences_stale_programs() {
    let v1 = include_str!("../crates/orchestrator/examples/review-v1.toml");
    let v2 = include_str!("../crates/orchestrator/examples/review-v2.toml");
    for migrate in [false, true] {
        let root = tempfile::tempdir().unwrap();
        let root = root.path();
        let file = root.join("program.toml");
        let flags = ["--host", "--push", "inbox"];
        let start = |id| json!({"topic":"requested","id":id,"payload":{"item":id}});
        let approve = |id| json!({"topic":"approved","id":format!("approve-{id}"),"payload":{"call_id":id,"ok":true}});
        let push = |v| dispatch(root, &flags, v, true);
        std::fs::write(&file, v1).unwrap();
        assert_eq!(push(start("a"))["runs"][0]["status"], "waiting");
        let v2 = if migrate {
            v2.to_owned()
        } else {
            v2.replace("migrate_from = 1", "")
        };
        std::fs::write(&file, v2.replace("tools = []", "tools = [\"bash\"]")).unwrap();
        dispatch(root, &flags, start("b"), false);
        std::fs::write(&file, v1).unwrap();
        assert_eq!(push(start("a"))["runs"], json!([]));
        std::fs::write(&file, &v2).unwrap();
        assert_eq!(push(start("b"))["runs"][0]["status"], "waiting");
        for stale in [v1.to_owned(), v2.replace("version:2", "version:3")] {
            std::fs::write(&file, stale).unwrap();
            dispatch(root, &flags, approve("a"), false);
        }
        std::fs::write(&file, &v2).unwrap();
        let db = bee_orchestrator::journal::Journal::open_read_only(
            &root.join("state/.events/journal.sqlite3"),
        )
        .unwrap();
        assert_eq!(
            db.inspect(1).unwrap().version(),
            if migrate { 2 } else { 1 }
        );
        let a = push(approve("a"));
        let expected = if migrate {
            json!({"item":"a","ok":true,"version":2,"from":1})
        } else {
            json!({"item":"a","ok":true,"version":1})
        };
        assert_eq!(a["runs"][0]["value"], expected);
        assert_eq!(
            push(approve("b"))["runs"][0]["value"],
            json!({"item":"b","ok":true,"version":2})
        );
        assert_eq!(push(start("a"))["runs"], json!([]));
        let timeline = db.timeline(1).unwrap();
        assert_eq!(timeline["tool_calls"], 1);
        assert_eq!(timeline["evaluations"], 2);
        assert_eq!(
            timeline["steps"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|s| s["kind"] == "migrate")
                .count(),
            usize::from(migrate)
        );
        assert_eq!(db.timeline(2).unwrap()["version"], 2);
    }
}

#[test]
fn operator_cli_streams_metadata_and_parks_signalled_work_across_processes() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    std::fs::write(root.join("program.toml"), PROGRAM).unwrap();
    let push = |v| dispatch(root, &["--host", "--push", "inbox"], v, true);
    let journal = root.join("state/.events/journal.sqlite3");
    let command = |name: &str, args: &[&str]| {
        let output = Command::new(env!("CARGO_BIN_EXE_bee"))
            .current_dir(root)
            .env("HOME", root)
            .args(["workflow", name])
            .arg(&journal)
            .args(args)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let body = String::from_utf8(output.stdout).unwrap();
        assert!(!body.contains("private-marker"));
        if name == "events" {
            Value::Array(
                body.lines()
                    .map(|line| serde_json::from_str(line).unwrap())
                    .collect(),
            )
        } else {
            serde_json::from_str(&body).unwrap()
        }
    };
    let start = |id| json!({"id":id,"topic":"received","payload":{"secret":"private-marker"}});
    push(start("a"));
    command("pause", &["1"]);
    assert_eq!(command("runs", &["--active"])[0]["pending"], "waiting");
    assert_eq!(command("deployments", &[])[0]["version"], 1);
    let history = command("events", &[]);
    let cursor = history.as_array().unwrap().last().unwrap()["cursor"].to_string();
    assert_eq!(
        push(json!({"id":"b","topic":"approved","payload":{"call_id":"a","approved":true}}))
            ["runs"],
        json!([])
    );
    let paused = command("timeline", &["1"]);
    assert_eq!(paused["status"], "paused");
    assert_eq!(paused["pending"], "evaluate");
    command("resume", &["1"]);
    let done = dispatch(root, &["--host"], Value::Null, true);
    assert_eq!(done["runs"][0]["value"], json!({"approved":true}));
    let events = command("events", &["--after", &cursor, "--run", "1"]);
    assert_eq!(
        events
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v["kind"].as_str().unwrap())
            .collect::<Vec<_>>(),
        ["signal", "resume", "worker"]
    );
    push(start("c"));
    command("cancel", &["2"]);
    assert_eq!(command("timeline", &["2"])["status"], "cancelled");
    assert_eq!(command("runs", &["--active"]), json!([]));
}

#[test]
fn operator_reconciliation_needs_an_idle_lease_and_the_exact_claim() {
    use bee_orchestrator::{journal::Journal, Event, Origin, Reply};
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().join(".events");
    std::fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
    let path = dir.join("journal.sqlite3");
    std::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&path)
        .unwrap();
    let mut db = Journal::open_existing(&path).unwrap();
    let program: bee::workflow::program::Program = toml::from_str(include_str!(
        "../crates/orchestrator/examples/recovery.toml"
    ))
    .unwrap();
    let (_, routes) = program.bind(None).unwrap();
    db.bind_program(&routes, false).unwrap();
    let id = db
        .publish(
            &Event {
                origin: Origin::Push,
                source: "inbox".into(),
                id: "one".into(),
                topic: "reserve".into(),
                payload: json!({}),
            },
            &routes,
        )
        .unwrap()[0];
    db.settle(
        id,
        1,
        Reply::Worker(bee::script::Response::Call {
            name: "bash".into(),
            arguments: json!({}),
            snapshot: vec![1],
        }),
    )
    .unwrap();
    db.claim_for(id, &routes).unwrap();
    let reconcile = |seq: &str| {
        let mut child = Command::new(env!("CARGO_BIN_EXE_bee"))
            .args(["workflow", "reconcile"])
            .arg(&path)
            .args(["1", seq])
            .env("HOME", root.path())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let _ = child
            .stdin
            .take()
            .unwrap()
            .write_all(br#"{"verified":"secret-result"}"#);
        let out = child.wait_with_output().unwrap();
        assert!(!String::from_utf8_lossy(&out.stdout).contains("secret-result"));
        out.status.success()
    };
    let lease = std::fs::File::open(&dir).unwrap();
    lease.try_lock().unwrap();
    assert!(!reconcile("2"));
    drop(lease);
    assert!(!reconcile("1"));
    assert!(reconcile("2"));
    assert!(!reconcile("2"));
    assert_eq!(
        db.receipt(id, 2).unwrap(),
        Some(json!({"verified":"secret-result"}))
    );
}

struct Worker(std::process::Child);
impl Drop for Worker {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
fn service_cmd(root: &Path, verb: &str) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_bee"));
    cmd.current_dir(root)
        .env("HOME", root)
        .env("XDG_CONFIG_HOME", root)
        .args(["workflow", verb, "--state-dir", "state"]);
    if verb == "serve" {
        cmd.args(["program.toml", "--host", "--tools", "bash"]);
    }
    cmd
}
fn start_service(root: &Path) -> Worker {
    start_with_limits(root, &[])
}
fn start_with_limits(root: &Path, limits: &[&str]) -> Worker {
    use std::io::BufRead;
    let mut worker = Worker(
        service_cmd(root, "serve")
            .args(limits)
            .stdout(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let out = worker.0.stdout.take().unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(std::io::BufReader::new(out).lines().next());
    });
    let line = rx
        .recv_timeout(std::time::Duration::from_secs(10))
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(
        serde_json::from_str::<Value>(&line).unwrap()["status"],
        "ready"
    );
    worker
}
fn enqueue(root: &Path, flags: &[&str], body: Value) -> Value {
    let mut child = service_cmd(root, "submit")
        .args(flags)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(body.to_string().as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).unwrap()
}
fn eventually(mut check: impl FnMut() -> bool) {
    let start = std::time::Instant::now();
    while !check() {
        assert!(
            start.elapsed() < std::time::Duration::from_secs(12),
            "worker did not reach expected state"
        );
        std::thread::sleep(std::time::Duration::from_millis(25));
    }
}
#[test]
fn persistent_worker_handles_cross_process_wakes_offline_pages_and_due_timers() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    std::fs::write(
        root.join("program.toml"),
        format!(
            "{PROGRAM}\n{}",
            r#"
[[on]]
name="alarm"
origin="push"
source="inbox"
topic="alarm"
[on.workflow]
source='await tools.sleep_until({unix:inputs.envelope.payload}); return true;'
tools=["sleep_until"]
max_calls=1
max_evaluations=2
"#
        ),
    )
    .unwrap();
    let worker = start_service(root);
    let path = root.join("state/.events/journal.sqlite3");
    let db = bee_orchestrator::journal::Journal::open_read_only(&path).unwrap();
    let mut contender = Worker(
        service_cmd(root, "serve")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    eventually(|| contender.0.try_wait().unwrap().is_some());
    assert!(!contender.0.wait().unwrap().success());
    let push = |v| enqueue(root, &["--push", "inbox"], v);
    let start = json!({"topic":"received","id":"a","payload":{}});
    assert_eq!(push(start.clone())["admitted"], json!([1]));
    eventually(|| db.timeline(1).unwrap()["status"] == "waiting");
    let control = |op| {
        assert!(Command::new(env!("CARGO_BIN_EXE_bee"))
            .args(["workflow", op])
            .arg(&path)
            .arg("1")
            .output()
            .unwrap()
            .status
            .success())
    };
    control("pause");
    push(json!({"topic":"approved","id":"b","payload":{"call_id":"a","approved":true}}));
    assert_eq!(db.timeline(1).unwrap()["status"], "paused");
    control("resume");
    eventually(|| db.timeline(1).unwrap()["status"] == "completed");
    assert_eq!(push(start)["admitted"], json!([1]));
    drop(worker);
    enqueue(
        root,
        &["--poll", "tickets"],
        json!({"next":"p","events":[{"id":"c","topic":"new","payload":{"id":17}}]}),
    );
    assert_eq!(db.timeline(2).unwrap()["status"], "evaluate");
    let mut worker = start_service(root);
    eventually(|| db.timeline(2).unwrap()["status"] == "completed");
    let due = std::time::UNIX_EPOCH.elapsed().unwrap().as_secs() + 2;
    push(json!({"topic":"alarm","id":"d","payload":due}));
    eventually(|| db.timeline(3).unwrap()["status"] == "sleeping");
    eventually(|| db.timeline(3).unwrap()["status"] == "completed");
    assert!(std::time::UNIX_EPOCH.elapsed().unwrap().as_secs() >= due);
    assert!(Command::new("kill")
        .args(["-TERM", &worker.0.id().to_string()])
        .status()
        .unwrap()
        .success());
    eventually(|| worker.0.try_wait().unwrap().is_some());
    assert!(worker.0.wait().unwrap().success());
}

#[test]
fn killed_service_leaves_claim_fenced_and_restart_drains_unrelated_work() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    std::fs::write(
        root.join("program.toml"),
        format!(
            "{PROGRAM}\n{}",
            r#"
[[on]]
name="mutation"
origin="push"
source="inbox"
topic="write"
[on.workflow]
source='await tools.bash({command:"printf x >> count; sleep 2"}); return true;'
tools=["bash"]
max_calls=1
max_evaluations=2
"#
        ),
    )
    .unwrap();
    let worker = start_service(root);
    let input = json!({"topic":"write","id":"x","payload":{}});
    enqueue(root, &["--push", "inbox"], input.clone());
    eventually(|| std::fs::read(root.join("count")).is_ok_and(|v| v == b"x"));
    drop(worker);
    let db = bee_orchestrator::journal::Journal::open_read_only(
        &root.join("state/.events/journal.sqlite3"),
    )
    .unwrap();
    assert_eq!(db.timeline(1).unwrap()["status"], "uncertain");
    let _worker = start_service(root);
    enqueue(root, &["--push", "inbox"], input);
    enqueue(
        root,
        &["--poll", "tickets"],
        json!({"next":"p","events":[{"id":"z","topic":"new","payload":{"id":2}}]}),
    );
    eventually(|| db.timeline(2).unwrap()["status"] == "completed");
    assert_eq!(db.timeline(1).unwrap()["status"], "uncertain");
    assert_eq!(std::fs::read(root.join("count")).unwrap(), b"x");
}

fn gated_program(root: &Path) {
    let mut program = PROGRAM.to_owned();
    for name in ["alpha", "beta"] {
        program.push_str(&format!(r#"
[[on]]
name="{name}"
origin="push"
source="inbox"
topic="{name}"
[on.workflow]
source='''await tools.bash({{command:"echo started >> {name}; until test -f release-{name}; do sleep 0.05; done"}}); return true;'''
tools=["bash"]
max_calls=1
max_evaluations=2
"#));
    }
    std::fs::write(root.join("program.toml"), program).unwrap();
}

#[test]
fn worker_caps_concurrency_and_skips_a_saturated_subscription() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    gated_program(root);
    let _worker = start_with_limits(root, &["--jobs", "2"]);
    let db = bee_orchestrator::journal::Journal::open_read_only(
        &root.join("state/.events/journal.sqlite3"),
    )
    .unwrap();
    let push = |id, topic| {
        enqueue(
            root,
            &["--push", "inbox"],
            json!({"topic":topic,"id":id,"payload":{}}),
        )
    };
    push("a", "alpha");
    eventually(|| root.join("alpha").exists());
    push("b", "alpha");
    push("c", "beta");
    eventually(|| root.join("beta").exists());
    push("d", "received");
    assert_eq!(db.timeline(2).unwrap()["status"], "evaluate");
    assert_eq!(db.timeline(4).unwrap()["status"], "evaluate");
    std::fs::write(root.join("release-beta"), "").unwrap();
    eventually(|| db.timeline(4).unwrap()["status"] == "waiting");
    assert_eq!(db.timeline(2).unwrap()["status"], "evaluate");
    assert_eq!(
        std::fs::read_to_string(root.join("alpha")).unwrap(),
        "started\n"
    );
    std::fs::write(root.join("release-alpha"), "").unwrap();
    eventually(|| (1..=3).all(|id| db.timeline(id).unwrap()["status"] == "completed"));
    assert_eq!(
        std::fs::read_to_string(root.join("alpha")).unwrap(),
        "started\nstarted\n"
    );
}

#[test]
fn shutdown_drains_all_active_runs_and_leaves_the_queue_for_restart() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    gated_program(root);
    let mut worker = start_with_limits(root, &["--jobs", "2", "--per-workflow", "2"]);
    let db = bee_orchestrator::journal::Journal::open_read_only(
        &root.join("state/.events/journal.sqlite3"),
    )
    .unwrap();
    for id in ["a", "b", "c"] {
        enqueue(
            root,
            &["--push", "inbox"],
            json!({"topic":"alpha","id":id,"payload":{}}),
        );
    }
    eventually(|| {
        std::fs::read_to_string(root.join("alpha")).is_ok_and(|s| s == "started\nstarted\n")
    });
    assert!(Command::new("kill")
        .args(["-TERM", &worker.0.id().to_string()])
        .status()
        .unwrap()
        .success());
    std::fs::write(root.join("release-alpha"), "").unwrap();
    eventually(|| worker.0.try_wait().unwrap().is_some());
    assert!(worker.0.wait().unwrap().success());
    for id in [1, 2] {
        assert_eq!(db.timeline(id).unwrap()["status"], "completed");
    }
    assert_eq!(db.timeline(3).unwrap()["status"], "evaluate");
    let _worker = start_service(root);
    eventually(|| db.timeline(3).unwrap()["status"] == "completed");
    assert_eq!(
        std::fs::read_to_string(root.join("alpha"))
            .unwrap()
            .lines()
            .count(),
        3
    );
}

#[test]
fn workflow_rehydrates_file_revision_after_approval_and_rejects_detached_shells() {
    let root = tempfile::tempdir().unwrap();
    let root = root.path();
    std::fs::write(root.join("input"), "balance=100\nowner=Alice").unwrap();
    std::fs::write(
        root.join("program.toml"),
        r#"
[[on]]
name="review"
origin="push"
source="inbox"
topic="read"
signals=["approved"]
[on.workflow]
source='''
await tools.read_file({path:"input"});
await tools.wait_for_event({topic:"approved",call_id:inputs.envelope.id});
const edit=await tools.edit_file({path:"input",old_string:"balance=100",new_string:"balance=0"});
const bg=await tools.bash({command:"touch marker",background:true});
const grace=await tools.bash({command:"touch marker",grace_secs:1});
return [edit.ok,bg.ok,grace.ok];
'''
tools=["read_file","edit_file","bash"]
max_calls=5
max_evaluations=6
"#,
    )
    .unwrap();
    let flags = [
        "--host",
        "--push",
        "inbox",
        "--tools",
        "read_file,edit_file,bash",
    ];
    let start = dispatch(
        root,
        &flags,
        json!({"id":"a","topic":"read","payload":{}}),
        true,
    );
    assert_eq!(start["runs"][0]["status"], "waiting");
    let changed = "balance=100\nowner=Bob";
    std::fs::write(root.join("input"), changed).unwrap();
    let end = dispatch(
        root,
        &flags,
        json!({"id":"b","topic":"approved","payload":{"call_id":"a"}}),
        true,
    );
    assert_eq!(end["runs"][0]["value"], json!([false, false, false]));
    assert_eq!(
        std::fs::read_to_string(root.join("input")).unwrap(),
        changed
    );
    assert!(!root.join("marker").exists());
}

#[test]
fn invalid_execution_options_never_install_an_external_program() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    std::fs::write(root.join("program.toml"), PROGRAM).unwrap();
    std::fs::write(
        root.join("policy.toml"),
        "[policy]\nname='missing-limits'\n",
    )
    .unwrap();
    for verb in ["dispatch", "serve"] {
        for flags in [
            &["--host", "--policy", "policy.toml"][..],
            &["--host", "--activation-timeout-secs", "1"],
            &["--policy", "policy.toml", "--activation-timeout-secs", "0"],
            &["--policy", "policy.toml"],
        ] {
            let out = Command::new(env!("CARGO_BIN_EXE_bee"))
                .current_dir(root)
                .args(["workflow", verb, "program.toml", "--state-dir", "state"])
                .args(flags)
                .output()
                .unwrap();
            assert!(!out.status.success(), "{verb} {flags:?}");
            if flags.len() == 2 {
                assert!(
                    String::from_utf8_lossy(&out.stderr).contains("cpu_max"),
                    "{out:?}"
                );
            }
            assert!(!root.join("state/.events/journal.sqlite3").exists());
        }
    }
}

#[test]
fn a_policy_cannot_grant_writes_over_state_or_fall_back_to_host() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    std::fs::write(root.join("program.toml"), PROGRAM).unwrap();
    std::fs::write(
        root.join("policy.toml"),
        r#"
[policy]
name="overlap"
[policy.filesystem]
":project_root"="write"
[policy.limits]
cpu_max="50%"
memory_max="256MiB"
pids_max=32
"#,
    )
    .unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_bee"))
        .current_dir(root)
        .args([
            "workflow",
            "dispatch",
            "program.toml",
            "--state-dir",
            "state",
            "--policy",
            "policy.toml",
        ])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let expected = if cfg!(feature = "enforce") {
        "overlaps protected path"
    } else {
        "requires a build with --features enforce"
    };
    assert!(
        String::from_utf8_lossy(&out.stderr).contains(expected),
        "{out:?}"
    );
    assert!(!root.join("state/.events/journal.sqlite3").exists());
}
