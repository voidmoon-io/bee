//! Real process handoffs. The only simulated component is the model.
use serde_json::{json, Value};
use std::fs::File;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::fd::FromRawFd;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

const WAIT: Duration = Duration::from_secs(if cfg!(feature = "enforce") { 60 } else { 15 });

fn fixture(command: &str) -> tempfile::TempDir {
    let root = tempfile::tempdir().unwrap();
    #[cfg(feature = "enforce")]
    let command = {
        // No write to the journal may succeed, even when Bee itself is root in the VM.
        // Probe this on every actual tool call, including the TUI and ACP continuations.
        let journal = root.path().join("journal");
        std::fs::write(
            root.path().join("policy.toml"),
            format!(
                "[policy]\nname='cross-client'\nmode='enforce'\n[policy.filesystem]\n{}='deny'\n",
                json!(journal)
            ),
        )
        .unwrap();
        format!("if printf unsafe > journal/forbidden; then exit 91; fi; {command}")
    };
    let config = json!({"provider":{"provider":"mock","script":[
        {"tool":"bash","args":{"command":command}},{"text":"finishedmarker"}
    ]}});
    std::fs::write(
        root.path().join("provider.toml"),
        toml::to_string(&config).unwrap(),
    )
    .unwrap();
    root
}

fn observer(root: &Path) {
    #[cfg(not(feature = "enforce"))]
    std::fs::write(
        root.join("observer.toml"),
        r#"
[[on]]
name="observe"
origin="internal"
source="fixture:8.1"
topic="human::message"
[on.workflow]
tools=["bash"]
max_calls=1
max_evaluations=2
source='await tools.bash({command:"printf x >> observed"}); return true;'
"#,
    )
    .unwrap();
    #[cfg(feature = "enforce")]
    let _ = root;
}

fn bee(root: &Path, mode: &str) -> Command {
    #[cfg(feature = "enforce")]
    let mut cmd = Command::new(std::env::current_exe().unwrap().with_file_name("bee"));
    #[cfg(not(feature = "enforce"))]
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_bee"));
    cmd.arg(mode);
    if root.join("observer.toml").exists() {
        cmd.args(["--workflows", "observer.toml"]);
    }
    #[cfg(feature = "enforce")]
    cmd.args(["--sandbox", "ebpf", "--policy"])
        .arg(root.join("policy.toml"));
    #[cfg(not(feature = "enforce"))]
    cmd.arg("--host");
    #[cfg(feature = "enforce")]
    let tools = "bash,task";
    #[cfg(not(feature = "enforce"))]
    let tools = "bash,task,read_file,list_directory,glob,search";
    cmd.current_dir(root)
        .env("HOME", root)
        .env("XDG_CONFIG_HOME", root)
        .env("XDG_STATE_HOME", root.join("state"))
        .env("TERM", "xterm-256color")
        .args(["--tools", tools, "--provider"])
        .arg(root.join("provider.toml"))
        .arg("--session-dir")
        .arg(root.join("journal"))
        .args(["--session-id", "fixture:8.1"]);
    cmd
}

fn run(root: &Path, args: &[&str]) -> Value {
    let out = bee(root, "run").args(args).output().unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    #[cfg(feature = "enforce")]
    {
        assert_eq!(report["sandbox_backend"], "ebpf");
        assert!(
            !root.join("journal/forbidden").exists(),
            "tool wrote to journal"
        );
    }
    report
}

struct Process(Child);
impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

struct Acp(Process, mpsc::Receiver<String>);
impl Acp {
    fn open(root: &Path, args: &[&str]) -> Self {
        let mut child = Process(
            bee(root, "acp")
                .args(args)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .unwrap(),
        );
        let stdout = child.0.stdout.take().unwrap();
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                if tx.send(line).is_err() {
                    break;
                }
            }
        });
        let mut acp = Self(child, rx);
        acp.rpc(
            1,
            "initialize",
            json!({"protocolVersion":1,"clientCapabilities":{}}),
            true,
        );
        acp
    }

    fn rpc(&mut self, id: u32, method: &str, params: Value, ok: bool) -> String {
        let msg = json!({"jsonrpc":"2.0","id":id,"method":method,"params":params});
        writeln!(self.0 .0.stdin.as_mut().unwrap(), "{msg}").unwrap();
        let (reply, updates) = self.receive(id);
        assert_eq!(reply.get("result").is_some(), ok, "{reply}: {updates}");
        updates
    }

    fn receive(&self, id: u32) -> (Value, String) {
        let deadline = Instant::now() + WAIT;
        let mut updates = String::new();
        loop {
            let line = self
                .1
                .recv_timeout(deadline.saturating_duration_since(Instant::now()))
                .unwrap_or_else(|e| panic!("{e}: {updates}"));
            let v: Value = serde_json::from_str(&line).unwrap();
            if v["id"] == id {
                return (v, updates);
            }
            if let Some(text) = v["params"]["update"]["content"]["text"].as_str() {
                updates.push_str(text);
            }
        }
    }

    fn load(&mut self, root: &Path, ok: bool) -> String {
        self.rpc(
            3,
            "session/load",
            json!({"sessionId":"fixture:8.1","cwd":root,"mcpServers":[]}),
            ok,
        )
    }
    fn prompt(&mut self, id: u32, text: &str) -> String {
        self.rpc(
            id,
            "session/prompt",
            json!({"sessionId":"fixture:8.1","prompt":[{"type":"text","text":text}]}),
            true,
        )
    }
}

fn tui(root: &Path) {
    let (mut master, mut slave) = (-1, -1);
    let size = libc::winsize {
        ws_row: 60,
        ws_col: 140,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    // SAFETY: openpty initializes both owned descriptors on success, with no name buffer.
    unsafe {
        assert_eq!(
            libc::openpty(
                &mut master,
                &mut slave,
                std::ptr::null_mut(),
                std::ptr::null(),
                &size
            ),
            0
        );
    }
    // SAFETY: each fresh descriptor from openpty is transferred exactly once.
    let mut master = unsafe { File::from_raw_fd(master) };
    // SAFETY: the slave is distinct and has no other owner.
    let slave = unsafe { File::from_raw_fd(slave) };
    let mut child = Process(
        bee(root, "repl")
            .args(["--resume", "request"])
            .stdin(slave.try_clone().unwrap())
            .stdout(slave.try_clone().unwrap())
            .stderr(slave)
            .spawn()
            .unwrap(),
    );
    let mut reader = master.try_clone().unwrap();
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let mut buf = [0; 8192];
        while let Ok(n) = reader.read(&mut buf) {
            if n == 0 || tx.send(buf[..n].to_vec()).is_err() {
                break;
            }
        }
    });
    let deadline = Instant::now() + WAIT;
    let mut screen = String::new();
    while !screen.contains("finishedmarker") || !screen.contains("investigatemarker") {
        let bytes = rx
            .recv_timeout(deadline.saturating_duration_since(Instant::now()))
            .unwrap_or_else(|e| panic!("{e}: {screen}"));
        screen.push_str(&String::from_utf8_lossy(&bytes));
    }
    // Exercise input and execution in the real terminal, then observe this prompt on ACP load.
    master.write_all(b"terminalmarker\r").unwrap();
    screen.clear();
    while !screen.contains("finishedmarker")
        || !screen.contains("terminalmarker")
        || std::fs::read(root.join("count")).unwrap() != b"effecteffect"
    {
        let bytes = rx
            .recv_timeout(deadline.saturating_duration_since(Instant::now()))
            .unwrap_or_else(|e| panic!("{e}: {screen}"));
        screen.push_str(&String::from_utf8_lossy(&bytes));
    }
    master.write_all(b"\tq").unwrap();
    while child.0.try_wait().unwrap().is_none() {
        assert!(Instant::now() < deadline, "TUI did not exit");
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(child.0.wait().unwrap().success());
}

#[test]
#[cfg_attr(
    feature = "enforce",
    ignore = "requires the BPF-LSM guest and sibling Bee binary"
)]
fn cli_to_terminal_to_acp_and_back() {
    let tmp = fixture("printf effect >> count");
    let root = tmp.path();
    observer(root);
    let first = run(
        root,
        &["--task", "investigatemarker", "--request-id", "request"],
    );
    tui(root);
    assert!(!root.join("state/bee/repl_history").exists());
    let mut wrong = Acp::open(root, &["--system", "changed"]);
    wrong.load(root, false);
    drop(wrong);
    let mut acp = Acp::open(root, &["--resume", "request"]);
    acp.rpc(
        2,
        "session/load",
        json!({"sessionId":"different","cwd":root,"mcpServers":[]}),
        false,
    );
    let history = acp.load(root, true);
    assert!(
        history.contains("investigatemarker")
            && history.contains("terminalmarker")
            && history.matches("finishedmarker").count() == 2,
        "{history}"
    );
    #[cfg(not(feature = "enforce"))]
    assert_eq!(std::fs::read(root.join("observed")).unwrap(), b"xx");
    let replay = acp.prompt(4, "/resume");
    acp.rpc(
        6,
        "session/prompt",
        json!({"sessionId":"fixture:8.1","prompt":[{"type":"text","text":"/resume"}]}),
        false,
    );
    assert!(replay.contains("finishedmarker"), "{replay}");
    assert_eq!(std::fs::read(root.join("count")).unwrap(), b"effecteffect");
    let next = acp.prompt(5, "anothermarker");
    let id = next
        .split_once("durable submission admitted: ")
        .unwrap_or_else(|| panic!("{next}"))
        .1
        .split_whitespace()
        .next()
        .unwrap();
    drop(acp);
    let second = run(root, &["--resume", id]);
    assert_eq!(second["turns"].as_array().unwrap().len(), 2);
    let replay = run(root, &["--resume", "request"]);
    assert_eq!(first["turns"], replay["turns"]);
    #[cfg(not(feature = "enforce"))]
    assert_eq!(std::fs::read(root.join("observed")).unwrap(), b"xxx");
    assert!(first["durable_budget"].is_object());
    assert_eq!(first["durable_budget"], replay["durable_budget"]);
    assert_eq!(
        std::fs::read(root.join("count")).unwrap(),
        b"effecteffecteffect"
    );
}

#[test]
#[cfg_attr(
    feature = "enforce",
    ignore = "requires the BPF-LSM guest and sibling Bee binary"
)]
fn acp_never_reissues_a_tool_interrupted_after_its_effect() {
    #[cfg(feature = "enforce")]
    let tmp =
        fixture("setsid sh -c 'echo $$ > detached; printf effect >> count; exec sleep 180' & wait");
    #[cfg(not(feature = "enforce"))]
    let tmp = fixture("printf effect >> count; sleep 3");
    let root = tmp.path();
    let mut child = Process(
        bee(root, "run")
            .args(["--task", "investigatemarker", "--request-id", "request"])
            .stdout(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let deadline = Instant::now() + WAIT;
    while std::fs::read(root.join("count")).unwrap_or_default() != b"effect" {
        assert!(
            child.0.try_wait().unwrap().is_none(),
            "CLI exited before tool effect"
        );
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(10));
    }
    drop(child);
    #[cfg(feature = "enforce")]
    let events = {
        // A detached process survives the CLI's death. Read its cgroup from outside
        // the sandbox, then require ACP to quiesce it before reporting uncertainty.
        let pid = std::fs::read_to_string(root.join("detached"))
            .unwrap()
            .trim()
            .parse::<u32>()
            .unwrap();
        let group = std::fs::read_to_string(format!("/proc/{pid}/cgroup")).unwrap();
        let path = Path::new("/sys/fs/cgroup")
            .join(group.trim().strip_prefix("0::/").unwrap())
            .join("cgroup.events");
        assert!(std::fs::read_to_string(&path)
            .unwrap()
            .contains("populated 1"));
        path
    };
    let mut acp = Acp::open(root, &[]);
    assert!(acp.load(root, true).contains("investigatemarker"));
    let refused = acp.prompt(5, "do not start a second request");
    assert!(refused.contains("resume the unfinished"), "{refused}");
    let response = acp.prompt(4, "/resume");
    assert!(response.contains("unresolved operation"), "{response}");
    #[cfg(feature = "enforce")]
    match std::fs::read_to_string(events) {
        Ok(contents) => assert!(contents.contains("populated 0"), "{contents}"),
        Err(e) => assert_eq!(e.kind(), std::io::ErrorKind::NotFound),
    }
    assert_eq!(std::fs::read(root.join("count")).unwrap(), b"effect");
}

#[test]
#[cfg_attr(
    feature = "enforce",
    ignore = "requires the BPF-LSM guest and sibling Bee binary"
)]
fn acp_load_leaves_an_admitted_request_idle_until_resume() {
    use bee::session::durable::{store::Store, SessionId};
    use bee_orchestrator::session::cycle::{Input, Limits};
    let tmp = fixture("printf effect >> count");
    let root = tmp.path();
    run(root, &["--task", "first", "--request-id", "request"]);
    // Simulate loss of the submitting process between inbox commit and activation.
    {
        let mut store =
            Store::open(&root.join("journal"), SessionId("fixture:8.1".into())).unwrap();
        let input = Input::Submission {
            text: "queuedmarker".into(),
            limits: Limits {
                turns: 5,
                tool_calls: 1,
                timeout_ms: 60000,
                tool_timeout_ms: 10000,
                model_attempts: 2,
            },
            started_ms: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_millis() as u64,
        };
        store
            .admit("queued", &serde_json::to_value(input).unwrap())
            .unwrap();
    }
    let mut acp = Acp::open(root, &[]);
    assert!(acp.load(root, true).contains("first"));
    assert_eq!(std::fs::read(root.join("count")).unwrap(), b"effect");
    let response = acp.prompt(4, "/resume");
    assert!(response.contains("finishedmarker"), "{response}");
    drop(acp);
    let result = run(root, &["--resume", "queued"]);
    assert_eq!(result["turns"].as_array().unwrap().len(), 2);
    assert_eq!(std::fs::read(root.join("count")).unwrap(), b"effecteffect");
}

#[test]
#[cfg_attr(
    feature = "enforce",
    ignore = "requires the BPF-LSM guest and sibling Bee binary"
)]
fn missing_receipt_blocks_history_before_any_update() {
    let tmp = fixture("printf effect >> count");
    let root = tmp.path();
    run(
        root,
        &["--task", "privatemarker", "--request-id", "request"],
    );
    let evidence = root.join("journal/evidence");
    let receipt = std::fs::read_dir(evidence)
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|p| p.extension().is_some_and(|e| e == "json"))
        .unwrap();
    std::fs::remove_file(receipt).unwrap();
    let mut acp = Acp::open(root, &[]);
    assert!(acp.load(root, false).is_empty());
    assert_eq!(std::fs::read(root.join("count")).unwrap(), b"effect");
}

#[test]
#[cfg_attr(
    feature = "enforce",
    ignore = "requires the BPF-LSM guest and sibling Bee binary"
)]
fn acp_cancel_settles_the_durable_turn_before_replying() {
    let tmp = fixture(
        "if test -f count; then printf started > running; sleep 30; else printf effect > count; fi",
    );
    let root = tmp.path();
    observer(root);
    run(root, &["--task", "first", "--request-id", "request"]);
    let mut acp = Acp::open(root, &[]);
    acp.load(root, true);
    let input = acp.0 .0.stdin.as_mut().unwrap();
    let request = json!({"jsonrpc":"2.0","id":4,"method":"session/prompt","params":{"sessionId":"fixture:8.1","prompt":[{"type":"text","text":"cancelmarker"}]}});
    writeln!(input, "{request}").unwrap();
    let deadline = Instant::now() + WAIT;
    while !root.join("running").exists() {
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(10));
    }
    let cancel =
        json!({"jsonrpc":"2.0","method":"session/cancel","params":{"sessionId":"fixture:8.1"}});
    writeln!(input, "{cancel}").unwrap();
    assert_eq!(acp.receive(4).0["result"]["stopReason"], "cancelled");
    drop(acp);
    let mut store = bee::session::durable::store::Store::open(
        &root.join("journal"),
        bee::session::durable::SessionId("fixture:8.1".into()),
    )
    .unwrap();
    let submissions = store.submissions(0, 100).unwrap();
    let cancel = submissions
        .iter()
        .find(|s| s.input["kind"] == "Cancel")
        .unwrap();
    let parent = cancel.input["parent"].as_str().unwrap();
    drop(store);
    // No new cancel is sent on this connection. The saved outcome determines the reply.
    let mut replay = Acp::open(root, &["--resume", parent]);
    replay.load(root, true);
    let request = json!({"jsonrpc":"2.0","id":5,"method":"session/prompt","params":{"sessionId":"fixture:8.1","prompt":[{"type":"text","text":"/resume"}]}});
    writeln!(replay.0 .0.stdin.as_mut().unwrap(), "{request}").unwrap();
    assert_eq!(replay.receive(5).0["result"]["stopReason"], "cancelled");
    #[cfg(not(feature = "enforce"))]
    {
        drop(replay);
        std::fs::remove_file(root.join("count")).unwrap();
        run(root, &["--task", "next", "--request-id", "next"]);
        assert_eq!(std::fs::read(root.join("observed")).unwrap(), b"xx");
    }
}

#[test]
#[cfg_attr(
    feature = "enforce",
    ignore = "requires the BPF-LSM guest and sibling Bee binary"
)]
fn acp_cancel_during_prompt_startup_reaches_the_driver() {
    let tmp = fixture("if test -f count; then sleep 30; else printf effect > count; fi");
    let root = tmp.path();
    run(root, &["--task", "first", "--request-id", "request"]);
    let mut acp = Acp::open(root, &[]);
    acp.load(root, true);
    let request = json!({"jsonrpc":"2.0","id":4,"method":"session/prompt","params":{"sessionId":"fixture:8.1","prompt":[{"type":"text","text":"cancel immediately"}]}});
    let cancel =
        json!({"jsonrpc":"2.0","method":"session/cancel","params":{"sessionId":"fixture:8.1"}});
    writeln!(acp.0 .0.stdin.as_mut().unwrap(), "{request}\n{cancel}").unwrap();
    let (response, updates) = acp.receive(4);
    assert_eq!(
        response["result"]["stopReason"], "cancelled",
        "{response}: {updates}"
    );
}

#[cfg(not(feature = "enforce"))]
#[test]
fn cli_delegation_replays_through_acp_without_another_model_turn() {
    let tmp = fixture("exit 1");
    let root = tmp.path();
    let provider = root.join("provider.toml");
    let config = json!({"provider":{"provider":"mock","script":[
        {"tool":"task","args":{"agent":"explore","prompt":"check the project"}},
        {"tool":"finish","args":{"outcome":"completed","summary":"childmarker"}},
        {"tool":"bash","args":{"command":"printf once >> count"}},
        {"text":"parentmarker"}
    ]}});
    std::fs::write(&provider, toml::to_string(&config).unwrap()).unwrap();
    let first = run(root, &["--task", "delegate", "--request-id", "native"]);
    let child = &first["turns"][0]["calls"][0]["child"];
    assert_eq!(child["agent"], "explore", "{first}");
    assert_eq!(child["turns_used"], 1);
    let mut acp = Acp::open(root, &["--resume", "native"]);
    assert!(acp.load(root, true).contains("parentmarker"));
    let replay = acp.prompt(4, "/resume");
    assert!(replay.contains("parentmarker"), "{replay}");
    drop(acp);
    let last = run(root, &["--resume", "native"]);
    assert_eq!(first["durable_budget"], last["durable_budget"]);
    assert_eq!(first["turns"], last["turns"]);
    assert_eq!(std::fs::read(root.join("count")).unwrap(), b"once");
}

#[cfg(not(feature = "enforce"))]
#[test]
fn controllers_replay_local_replies_across_cli_and_acp() {
    let tmp = fixture("printf bad >> forbidden");
    let root = tmp.path();
    std::fs::write(
        root.join("observer.toml"),
        include_str!("../crates/orchestrator/examples/control.toml"),
    )
    .unwrap();
    let first = run(root, &["--task", "/status", "--request-id", "local"]);
    assert_eq!(first["turns"][0]["assistant_text"], "Workflow ready");
    let mut acp = Acp::open(root, &["--resume", "local"]);
    assert!(acp.load(root, true).contains("Workflow ready"));
    assert!(acp.prompt(4, "/resume").contains("Workflow ready"));
    assert!(acp.prompt(5, "/status").contains("Workflow ready"));
    drop(acp);
    assert!(!root.join("forbidden").exists());
    let journal = bee_orchestrator::journal::Journal::open_read_only(
        &root.join("journal/.session-events/journal.sqlite3"),
    )
    .unwrap();
    assert_eq!(journal.timeline(2).unwrap()["workflow"], "local-status");
    assert!(journal.timeline(3).is_err());
}
