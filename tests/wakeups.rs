//! Wakeups that wait for something to happen (`src/wakeup`), through the calls a session makes: the
//! first check inside `wake_create`, and the ones between turns.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use bee::call::{run_call, CallInput, Escalation, TimeoutPolicy};
use bee::grants::escalate::LoopEscalation;
use bee::grants::{ActivePolicy, Ttl};
use bee::hooks::{Flow, LoopHook, StepEvent, StepEventKind};
use bee::operator::{ChannelConsent, NullOutput, Operator};
use bee::provider::ToolCall;
use bee::repl::{ReplConfig, ReplEscalation};
use bee::sandbox::CallOrigin;
use bee::tools::{ToolRegistry, ToolResult};
use bee::wakeup::check::run_checks;
use bee::wakeup::store::{State, WakeupStore};
use bee::wakeup::Wakeups;
use bee::Sandbox;
use serde_json::{json, Value};

struct Session {
    dir: tempfile::TempDir,
    wakeups: Arc<Wakeups>,
    registry: ToolRegistry,
    sandbox: Sandbox,
    config: ReplConfig,
}

fn session(hooks: Vec<Box<dyn LoopHook>>) -> Session {
    let dir = tempfile::tempdir().unwrap();
    let wakeups = Wakeups::new(WakeupStore::new(&dir.path().join("wakeups"), dir.path()));
    wakeups.attach("s1");
    let mut registry = ToolRegistry::new();
    for tool in ["bash", "codemode", "web_fetch"] {
        registry.register(tool).unwrap();
    }
    let tools: Vec<String> = (bee::tools::WAKE_TOOLS.iter())
        .map(|t| t.to_string())
        .collect();
    bee::wakeup::install(&mut registry, &wakeups, &tools);
    let policy = bee_core::Policy::from_toml("[policy]\nname = \"t\"\n").unwrap();
    let (consent, _nobody) = ChannelConsent::new();
    let escalation = LoopEscalation {
        base: policy.clone(),
        ceiling: policy,
        hooks,
        operator: Operator::interactive(consent, Arc::new(NullOutput)),
        default_ttl: Ttl::Forever,
    };
    let mut sandbox = Sandbox::host(Vec::new());
    sandbox.set_cwd(Some(dir.path().to_path_buf()));
    Session {
        dir,
        wakeups,
        registry,
        sandbox,
        config: ReplConfig {
            escalation: Some(ReplEscalation::new(escalation).unwrap()),
            ..ReplConfig::default()
        },
    }
}

impl Session {
    async fn call(&mut self, name: &str, arguments: Value) -> ToolResult {
        let call = ToolCall {
            id: "c1".into(),
            name: name.into(),
            arguments,
            signature: None,
        };
        let esc = self.config.escalation.as_ref().unwrap();
        let mut active: tokio::sync::MutexGuard<'_, ActivePolicy> = esc.active.lock().await;
        run_call(
            CallInput {
                call: &call,
                turn: 1,
                origin: CallOrigin::Tool,
                timeout: TimeoutPolicy::PerCall(Duration::from_secs(30)),
            },
            &mut self.sandbox,
            &mut self.registry,
            Some(Escalation {
                config: &esc.config,
                active: &mut active,
                lease_turn: 1,
            }),
        )
        .await
        .result
    }

    /// Be the idle front-end until a wakeup's turn is due; returns its message.
    async fn wake(&mut self) -> String {
        let wait = async {
            loop {
                self.wakeups.due().await;
                if let Some(fired) = self.wakeups.take_due() {
                    return fired.prompt;
                }
                let (registry, sandbox) = (&mut self.registry, &mut self.sandbox);
                let problems = run_checks(&self.wakeups, registry, sandbox, &self.config).await;
                assert!(problems.is_empty(), "{problems:?}");
            }
        };
        tokio::time::timeout(Duration::from_secs(40), wait)
            .await
            .expect("woken")
    }
}

/// `true` once `flag` exists, remembering how often it looked.
const FLAG: &str = "
    const n = (inputs.state?.n ?? 0) + 1;
    const r = await tools.bash({command: 'test -e flag'});
    return {wake: r.ok, reason: `look ${n}`, payload: 'found it', next_state: {n}};";

#[tokio::test]
async fn a_script_is_tried_at_once_and_keeps_its_state_between_checks() {
    let mut s = session(Vec::new());
    let made = s
        .call(
            "wake_create",
            json!({"when": {"script": FLAG}, "note": "go on", "until": "2s"}),
        )
        .await;
    assert!(!made.is_error, "{}", made.content);
    // Bee's own words are not framed as someone else's, and the script's are.
    let (said, saw) = made.content.split_once("<untrusted-data").unwrap();
    assert!(said.contains("Created w1"), "{}", made.content);
    assert!(saw.contains("look 1"), "{}", made.content);
    assert_eq!(made.provenance, bee::provider::Provenance::Harness);
    let listed = s.call("wake_list", json!({})).await.content;
    let (_, saw) = listed.split_once("<untrusted-data").unwrap();
    assert!(saw.contains("look 1"), "{listed}");
    std::fs::write(s.dir.path().join("flag"), "").unwrap();
    let prompt = s.wake().await;
    assert!(prompt.contains("look 2"), "{prompt}");
    assert!(prompt.contains("found it"), "{prompt}");
    assert!(prompt.ends_with("go on"), "{prompt}");
    assert_eq!(s.wakeups.list()[0].state, State::Done);

    // Now it is true from the start: the agent is told, not woken.
    let now = s
        .call(
            "wake_create",
            json!({"when": {"script": FLAG}, "note": "go on"}),
        )
        .await;
    assert!(!now.is_error);
    assert!(
        now.content.contains("Nothing to wait for"),
        "{}",
        now.content
    );
    assert_eq!(s.wakeups.list().len(), 1);
}

#[tokio::test]
async fn a_check_that_cannot_work_is_an_error_when_the_wakeup_is_made() {
    let mut s = session(Vec::new());
    for (args, why) in [
        (
            json!({"when": {"script": "return nope.x"}, "note": "n"}),
            "nope",
        ),
        (json!({"when": {"script": "return 5"}, "note": "n"}), "wake"),
        (json!({"when": {"job": "job-1-999"}, "note": "n"}), "no job"),
        (json!({"when": {"ci": "o/r#1"}, "note": "n"}), "gh_read"),
        (
            json!({"when": {"ci": "o/r#1", "at": "2099-01-01"}, "note": "n"}),
            "exactly one",
        ),
        (json!({"when": {"script": FLAG}, "note": " "}), "`note`"),
        (
            json!({"when": {"script": FLAG}, "note": "n", "check_every": "1s"}),
            "at least 15s",
        ),
        (
            json!({"when": {"after": "1h"}, "note": "n", "check_every": "1m"}),
            "only to a condition",
        ),
    ] {
        let r = s.call("wake_create", args.clone()).await;
        assert!(r.is_error, "{args}: {}", r.content);
        assert!(r.content.contains(why), "{args}: {}", r.content);
    }
    assert!(s.wakeups.list().is_empty());
}

#[tokio::test]
async fn a_job_wakes_the_agent_when_it_ends_without_being_polled() {
    let mut s = session(Vec::new());
    let started = s
        .call(
            "bash",
            json!({"command": "sleep 1; exit 3", "background": true}),
        )
        .await;
    let id = started
        .content
        .split(|c: char| !(c.is_alphanumeric() || c == '-'))
        .find(|w| w.starts_with("job-"))
        .unwrap_or_else(|| panic!("{}", started.content))
        .to_string();
    let made = s
        .call(
            "wake_create",
            json!({"when": {"job": id}, "note": "read it"}),
        )
        .await;
    assert!(made.content.contains("still running"), "{}", made.content);
    let prompt = s.wake().await;
    assert!(prompt.contains("exited with code 3"), "{prompt}");
}

/// Refuses `bash` once `on`, counting the checks it saw.
struct NoBash {
    on: Arc<AtomicBool>,
    seen: Arc<AtomicUsize>,
}

#[async_trait::async_trait]
impl LoopHook for NoBash {
    fn observes(&self, kind: StepEventKind) -> bool {
        kind == StepEventKind::BeforeToolCall
    }

    async fn on_event(&self, event: &StepEvent<'_>) -> Flow {
        match event {
            StepEvent::BeforeToolCall(call) if call.name == "bash" => {
                self.seen.fetch_add(1, Ordering::SeqCst);
                if self.on.load(Ordering::SeqCst) {
                    return Flow::Deny("not any more".into());
                }
                Flow::Continue
            }
            _ => Flow::Continue,
        }
    }
}

#[tokio::test]
async fn a_check_passes_the_sessions_hooks_every_time() {
    let (on, seen) = (Arc::new(AtomicBool::new(false)), Arc::default());
    let mut s = session(vec![Box::new(NoBash {
        on: on.clone(),
        seen: Arc::clone(&seen),
    })]);
    let script = "const r = await tools.bash({command: 'true'});
                  return {wake: !r.ok, payload: r.text};";
    let made = s
        .call(
            "wake_create",
            json!({"when": {"script": script}, "note": "n", "until": "1s"}),
        )
        .await;
    assert!(!made.is_error, "{}", made.content);
    assert_eq!(seen.load(Ordering::SeqCst), 1);
    on.store(true, Ordering::SeqCst);
    let prompt = s.wake().await;
    assert!(prompt.contains("not any more"), "{prompt}");
    assert_eq!(seen.load(Ordering::SeqCst), 2);
}

#[cfg(feature = "fetch")]
#[tokio::test]
async fn a_url_is_watched_by_its_status_alone() {
    use std::io::{Read, Write};
    let up = Arc::new(AtomicBool::new(false));
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let answer = up.clone();
    std::thread::spawn(move || {
        // Hold accepted sockets open for the life of the test so the client sees an
        // unfinished body rather than EOF.
        let mut held = Vec::new();
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { break };
            let _ = stream.read(&mut [0u8; 4096]);
            let status = match answer.load(Ordering::SeqCst) {
                true => "200 OK",
                false => "503 Service Unavailable",
            };
            // A body that never comes: a check that waited for it would time out.
            let _ = write!(stream, "HTTP/1.1 {status}\r\nContent-Length: 9999\r\n\r\n");
            held.push(stream);
        }
    });
    let mut s = session(Vec::new());
    let policy = bee_core::Policy::from_toml(&format!(
        "[policy]\nname = \"t\"\n[policy.network]\nallow = [\"{addr}\"]\n"
    ))
    .unwrap();
    let deps = (**s.registry.deps()).clone().with_policy(&policy);
    s.registry = ToolRegistry::with_deps(Arc::new(deps));
    for tool in ["web_fetch", "wake_create"] {
        s.registry.register(tool).unwrap();
    }
    let url = format!("http://{addr}/health");
    let down = s
        .call(
            "wake_create",
            json!({"when": {"url_down": url}, "note": "n"}),
        )
        .await;
    assert!(
        down.content.contains("Nothing to wait for"),
        "{}",
        down.content
    );
    assert!(down.content.contains("HTTP 503"), "{}", down.content);
    let made = s
        .call(
            "wake_create",
            json!({"when": {"url_up": url}, "note": "n", "until": "1s"}),
        )
        .await;
    assert!(!made.is_error, "{}", made.content);
    up.store(true, Ordering::SeqCst);
    let prompt = s.wake().await;
    assert!(prompt.contains("HTTP 200"), "{prompt}");
}
