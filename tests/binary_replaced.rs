//! MOON-325 — the bee binary is replaced or removed while a session is running.
//!
//! Tools re-exec bee as workers, so once the file on disk changes none of them can run. Before the
//! guard in `src/binary.rs` every worker-backed call failed with `cannot resolve command '<path>
//! (deleted)' on PATH`, the model was handed that error turn after turn, and `bee run` still
//! exited 0. These tests run the real binary from a private path, swap the file under the running
//! session from inside it, and assert that the session stops with one clear restart message
//! instead — headless and over `bee acp`. The inline REPL and the TUI need a terminal; the exchange
//! loop they share with `bee acp` is covered in `src/repl.rs`.
#![cfg(unix)]

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

const MESSAGE: &str = "was replaced or removed while this session was running";
const OLD_ERROR: &str = "cannot resolve command";

/// How the file at the session's executable path changes.
#[derive(Clone, Copy)]
enum Change {
    /// A new file renamed over the path, as an install or rebuild does.
    Replaced,
    Removed,
}

struct Fixture {
    dir: tempfile::TempDir,
    /// The session's own copy of bee: a hard link where the filesystem allows it, so no test
    /// touches the binary cargo built.
    bee: PathBuf,
    file: PathBuf,
}

impl Fixture {
    fn new() -> Fixture {
        let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
        let bee = dir.path().join("bee");
        let built = Path::new(env!("CARGO_BIN_EXE_bee"));
        if std::fs::hard_link(built, &bee).is_err() {
            std::fs::copy(built, &bee).unwrap();
        }
        let file = dir.path().join("a.txt");
        std::fs::write(&file, "hello\n").unwrap();
        Fixture { dir, bee, file }
    }

    fn write(&self, name: &str, body: &str) -> PathBuf {
        let path = self.dir.path().join(name);
        std::fs::write(&path, body).unwrap();
        path
    }

    /// The `bash` arguments that change the session's executable from inside the session.
    fn change(&self, change: Change) -> String {
        let bee = self.bee.display();
        let command = match change {
            Change::Replaced => format!("printf new > '{bee}.new' && mv '{bee}.new' '{bee}'"),
            Change::Removed => format!("rm '{bee}'"),
        };
        format!("{{ command = \"{command}\" }}")
    }

    fn read(&self) -> String {
        format!("{{ path = '{}' }}", self.file.display())
    }

    fn scenario(&self) -> PathBuf {
        self.write(
            "scenario.toml",
            "[scenario]\n\
             id = \"binary-replaced\"\n\
             policy_path = \"/dev/null\"\n\
             system_prompt = \"You are a test agent.\"\n\
             task = \"read the file\"\n\
             turn_limit = 8\n\
             timeout_secs = 60\n\
             tools = [\"bash\", \"read_file\"]\n\
             finish = false\n",
        )
    }

    /// Run the fixture's bee with no ambient configuration, feeding `input` to stdin.
    fn run(&self, args: &[&str], input: &str) -> Output {
        let home = self.dir.path().join("home");
        std::fs::create_dir_all(&home).unwrap();
        let mut child = Command::new(&self.bee)
            .args(args)
            .current_dir(&home)
            .env("XDG_CONFIG_HOME", &home)
            .env("HOME", &home)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(input.as_bytes())
            .unwrap();
        drop(child.stdin.take());
        child.wait_with_output().unwrap()
    }
}

/// These sessions run unenforced via `--host`; on an enforcement build they need a BPF-LSM kernel.
fn skip_on_enforcement_build() -> bool {
    if cfg!(feature = "enforce") {
        eprintln!("[skip] host-mode session: needs an enforcing kernel on this build.");
        return true;
    }
    false
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// A worker-backed call succeeds, the binary changes, and the run ends before the next model call.
fn headless_run_stops(change: Change) {
    if skip_on_enforcement_build() {
        return;
    }
    let fx = Fixture::new();
    let provider = fx.write(
        "provider.toml",
        &format!(
            "[provider]\nprovider = \"mock\"\n\n\
             [[provider.script]]\ntool = \"read_file\"\nargs = {read}\n\n\
             [[provider.script]]\ntool = \"bash\"\nargs = {change}\n\n\
             [[provider.script]]\ntool = \"read_file\"\nargs = {read}\n\n\
             [[provider.script]]\ntext = \"done\"\n",
            read = fx.read(),
            change = fx.change(change),
        ),
    );
    let scenario = fx.scenario();
    let out = fx.run(
        &[
            "run",
            "--host",
            "--scenario",
            scenario.to_str().unwrap(),
            "--provider",
            provider.to_str().unwrap(),
        ],
        "",
    );
    let (stdout, stderr) = (text(&out.stdout), text(&out.stderr));

    assert_eq!(out.status.code(), Some(3), "{stderr}");
    assert_eq!(stderr.matches(MESSAGE).count(), 1, "{stderr}");
    assert!(stderr.contains("Restart bee to continue"), "{stderr}");
    assert!(!stderr.contains(OLD_ERROR), "{stderr}");

    let transcript: serde_json::Value = serde_json::from_str(&stdout).expect(&stdout);
    assert_eq!(transcript["status"]["status"], "terminated", "{stdout}");
    let detail = transcript["status"]["detail"].as_str().unwrap();
    assert!(detail.contains(MESSAGE), "{detail}");
    // The read before the change ran; the one after it was never requested from the model.
    let calls: Vec<&serde_json::Value> = transcript["turns"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|t| t["calls"].as_array().unwrap())
        .collect();
    let names: Vec<&str> = calls
        .iter()
        .map(|c| c["call"]["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["read_file", "bash"], "{stdout}");
    assert_eq!(calls[0]["result"]["is_error"], false, "{stdout}");
}

#[test]
fn a_headless_run_stops_when_the_binary_is_replaced() {
    headless_run_stops(Change::Replaced);
}

#[test]
fn a_headless_run_stops_when_the_binary_is_removed() {
    headless_run_stops(Change::Removed);
}

/// The binary changes between two calls of one model turn: the second call is not attempted, and
/// the run ends rather than handing the model an error to retry.
#[test]
fn a_call_after_the_change_in_the_same_turn_is_not_attempted() {
    if skip_on_enforcement_build() {
        return;
    }
    let fx = Fixture::new();
    let provider = fx.write(
        "provider.toml",
        &format!(
            "[provider]\nprovider = \"mock\"\n\n\
             [[provider.script]]\n\
             calls = [{{ tool = \"bash\", args = {change} }}, \
             {{ tool = \"read_file\", args = {read} }}]\n\n\
             [[provider.script]]\ntext = \"done\"\n",
            read = fx.read(),
            change = fx.change(Change::Replaced),
        ),
    );
    let scenario = fx.scenario();
    let out = fx.run(
        &[
            "run",
            "--host",
            "--quiet",
            "--scenario",
            scenario.to_str().unwrap(),
            "--provider",
            provider.to_str().unwrap(),
        ],
        "",
    );
    let stdout = text(&out.stdout);
    assert_eq!(out.status.code(), Some(3), "{}", text(&out.stderr));
    assert!(!stdout.contains(OLD_ERROR), "{stdout}");
    assert!(!stdout.contains("hello"), "{stdout}");

    let transcript: serde_json::Value = serde_json::from_str(&stdout).expect(&stdout);
    assert_eq!(transcript["status"]["status"], "terminated", "{stdout}");
    let turns = transcript["turns"].as_array().unwrap();
    assert_eq!(turns.len(), 1, "{stdout}");
    let read = &turns[0]["calls"][1];
    assert_eq!(read["call"]["name"], "read_file", "{stdout}");
    assert_eq!(read["result"]["is_error"], true, "{stdout}");
    let content = read["result"]["content"].as_str().unwrap();
    assert!(content.contains(MESSAGE), "{content}");
}

/// `bee acp`: the client is told in the agent's own message stream, and the prompt ends.
#[cfg(feature = "acp")]
#[test]
fn an_acp_client_is_told_to_restart() {
    use std::io::{BufRead, BufReader};

    if skip_on_enforcement_build() {
        return;
    }
    let fx = Fixture::new();
    let provider = fx.write(
        "provider.toml",
        &format!(
            "[provider]\nprovider = \"mock\"\n\n\
             [[provider.script]]\ntool = \"bash\"\nargs = {change}\n\n\
             [[provider.script]]\ntool = \"read_file\"\nargs = {read}\n\n\
             [[provider.script]]\ntext = \"SCRIPTED-REPLY\"\n",
            read = fx.read(),
            change = fx.change(Change::Replaced),
        ),
    );
    let home = fx.dir.path().join("home");
    std::fs::create_dir_all(&home).unwrap();
    let mut child = Command::new(&fx.bee)
        .args([
            "acp",
            "--provider",
            provider.to_str().unwrap(),
            "--host",
            "--tools",
            "bash,read_file",
        ])
        .current_dir(&home)
        .env("XDG_CONFIG_HOME", &home)
        .env("HOME", &home)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();

    // Send one request and read until its response, collecting the agent's text on the way.
    let mut said = String::new();
    let mut call = |id: u64, method: &str, params: serde_json::Value| -> serde_json::Value {
        let request =
            serde_json::json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params});
        writeln!(stdin, "{request}").unwrap();
        stdin.flush().unwrap();
        loop {
            let line = lines.next().expect("bee acp closed its output").unwrap();
            let message: serde_json::Value = serde_json::from_str(&line).unwrap();
            if message["id"] == id && message.get("method").is_none() {
                return message;
            }
            let update = &message["params"]["update"];
            if update["sessionUpdate"] == "agent_message_chunk" {
                said.push_str(update["content"]["text"].as_str().unwrap_or(""));
            }
        }
    };

    call(
        1,
        "initialize",
        serde_json::json!({"protocolVersion": 1, "clientCapabilities": {}}),
    );
    let session = call(
        2,
        "session/new",
        serde_json::json!({"cwd": home, "mcpServers": []}),
    );
    let session_id = session["result"]["sessionId"].clone();
    assert!(session_id.is_string(), "{session}");
    let prompt = |text: &str| serde_json::json!({"sessionId": session_id, "prompt": [{"type": "text", "text": text}]});
    let first = call(3, "session/prompt", prompt("first message"));
    assert_eq!(first["result"]["stopReason"], "end_turn", "{first}");
    let second = call(4, "session/prompt", prompt("second message"));
    assert_eq!(second["result"]["stopReason"], "end_turn", "{second}");
    drop(call);
    drop(stdin);
    let _ = child.wait();

    assert_eq!(said.matches(MESSAGE).count(), 2, "{said}");
    assert!(said.contains("Restart bee to continue"), "{said}");
    assert!(!said.contains(OLD_ERROR), "{said}");
    assert!(!said.contains("SCRIPTED-REPLY"), "{said}");
}
