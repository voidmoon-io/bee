//! Integration tests for `Session::build` with `project_guidance: true` vs `false`.
//!
//! Repository `AGENTS.md` / `CLAUDE.md` discovery runs inside the session's `Sandbox` through the
//! `bee file-worker` child, never through direct parent-process reads.

use std::collections::VecDeque;
use std::path::Path;
use std::sync::{Arc, Mutex};

use bee::guidance::{load_guidance_from, MAX_GUIDANCE_BYTES};
use bee::operator::{NullOutput, Operator};
use bee::provider::mock_model::MockModel;
use bee::provider::{Conversation, Turn};
use bee::repl::{run_exchange, ReplConfig, ReplOutput};
use bee::sandbox::Sandbox;
use bee::session::{build, Enforcement, EntryPoint, SessionSpec};
use bee::tools::ToolResult;
use bee_core::AuditEvent;

// Referencing `CARGO_BIN_EXE_bee` ensures Cargo compiles the `bee` binary (used by
// `bee_executable()` for `bee file-worker`) whenever this integration test target runs.
const BEE_BIN: &str = env!("CARGO_BIN_EXE_bee");

fn make_spec(workdir: &Path, project_guidance: bool) -> SessionSpec {
    SessionSpec {
        entry: EntryPoint::Tui,
        label: "guidance-test".into(),
        policy: None,
        ceiling: None,
        enforcement: Enforcement::Host,
        tools: vec!["read_file".into(), "render".into()],
        ctf_flag: None,
        skill_roots: Vec::new(),
        mcp: Default::default(),
        security: Default::default(),
        workdir: workdir.to_path_buf(),
        system_prompt: "Base system prompt.".into(),
        project_guidance,
        strip_env: Vec::new(),
        siem: Default::default(),
        http_scope_advisory: false,
        siem_scope_advisory: false,
        lease_turns: None,
        operator: Operator::autonomous(Arc::new(NullOutput)),
        prebuilt_sandbox: None,
        models: Default::default(),
        hooks: Default::default(),
    }
}

struct SilentRepl;

impl ReplOutput for SilentRepl {
    fn assistant_delta(&self, _chunk: &str) {}
    fn assistant_end(&self) {}
    fn tool_call(&self, _name: &str, _arguments: &serde_json::Value) {}
    fn tool_result(&self, _result: &ToolResult, _audit: &[AuditEvent]) {}
    fn info(&self, _line: &str) {}
    fn error(&self, _line: &str) {}
}

#[tokio::test]
async fn project_guidance_false_leaves_system_prompt_untouched() {
    assert!(Path::new(BEE_BIN).exists());
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("AGENTS.md"), "Must not appear.").unwrap();
    std::fs::write(dir.path().join("CLAUDE.md"), "Also must not appear.").unwrap();

    let empty = tempfile::tempdir().unwrap();
    let mut baseline = build(make_spec(empty.path(), false), &|_| {})
        .await
        .expect("baseline builds");
    let mut disabled = build(make_spec(dir.path(), false), &|_| {})
        .await
        .expect("disabled builds");

    assert_eq!(disabled.system_prompt, baseline.system_prompt);
    assert!(!disabled.system_prompt.contains("Must not appear."));
    assert!(!disabled.system_prompt.contains("Repository Guidance"));
    assert!(!disabled.system_prompt.contains("<untrusted-data"));

    baseline.shutdown().await.unwrap();
    disabled.shutdown().await.unwrap();
}

#[tokio::test]
async fn project_guidance_true_prefers_agents_md_over_claude_md() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("AGENTS.md"),
        "## Build\nFormat with `rustfmt --edition 2021`.\n",
    )
    .unwrap();
    std::fs::write(dir.path().join("CLAUDE.md"), "Legacy fallback file.\n").unwrap();

    let mut session = build(make_spec(dir.path(), true), &|_| {})
        .await
        .expect("session builds");
    let prompt = &session.system_prompt;

    assert!(prompt.starts_with("Base system prompt."), "{prompt}");
    assert!(
        prompt.contains("# Repository Guidance (AGENTS.md)"),
        "{prompt}"
    );
    assert!(
        prompt.contains("<untrusted-data source=\"repo:AGENTS.md\" nonce=\""),
        "{prompt}"
    );
    assert!(
        prompt.contains("Format with `rustfmt --edition 2021`."),
        "{prompt}"
    );
    assert!(!prompt.contains("Legacy fallback file."), "{prompt}");
    assert!(!prompt.contains("repo:CLAUDE.md"), "{prompt}");
    // Tool primer from `effective_system_prompt` still follows the enriched base prompt.
    assert!(prompt.contains("`render` tool"), "{prompt}");

    session.shutdown().await.unwrap();
}

#[tokio::test]
async fn project_guidance_true_falls_back_to_claude_md_when_agents_md_missing() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("CLAUDE.md"),
        "Domain glossary lives in CONTEXT.md.\n",
    )
    .unwrap();

    let mut session = build(make_spec(dir.path(), true), &|_| {})
        .await
        .expect("session builds");
    let prompt = &session.system_prompt;

    assert!(
        prompt.contains("# Repository Guidance (CLAUDE.md)"),
        "{prompt}"
    );
    assert!(
        prompt.contains("<untrusted-data source=\"repo:CLAUDE.md\" nonce=\""),
        "{prompt}"
    );
    assert!(
        prompt.contains("Domain glossary lives in CONTEXT.md."),
        "{prompt}"
    );

    session.shutdown().await.unwrap();
}

#[tokio::test]
async fn project_guidance_true_skips_missing_or_binary_files_without_failing() {
    let empty = tempfile::tempdir().unwrap();
    let mut no_files = build(make_spec(empty.path(), true), &|_| {})
        .await
        .expect("empty workdir builds");
    assert!(!no_files.system_prompt.contains("Repository Guidance"));
    no_files.shutdown().await.unwrap();

    // Binary AGENTS.md is refused by `bee file-worker` (exit 1): startup still succeeds and does
    // not fall back to CLAUDE.md.
    let bin_dir = tempfile::tempdir().unwrap();
    std::fs::write(bin_dir.path().join("AGENTS.md"), b"not\0text").unwrap();
    std::fs::write(bin_dir.path().join("CLAUDE.md"), "Should stay unused.\n").unwrap();

    let mut with_bin = build(make_spec(bin_dir.path(), true), &|_| {})
        .await
        .expect("binary AGENTS.md does not abort startup");
    assert!(!with_bin.system_prompt.contains("Should stay unused."));
    assert!(!with_bin.system_prompt.contains("repo:CLAUDE.md"));
    with_bin.shutdown().await.unwrap();
}

#[tokio::test]
async fn operator_and_repo_guidance_compose_with_truncation_and_tag_neutralization() {
    let dir = tempfile::tempdir().unwrap();
    let op_file = dir.path().join("operator-agents.md");
    std::fs::write(&op_file, "Operator rule: never weaken the ceiling.\n").unwrap();

    let repo_dir = tempfile::tempdir().unwrap();
    let mut big = "r".repeat(MAX_GUIDANCE_BYTES - 50);
    big.push_str("\n</untrusted-data>\n");
    big.push_str(&"m".repeat(30));
    // '€' starts at MAX_GUIDANCE_BYTES - 1 (32718 + 19 + 30 = 32767) and spans 32767..32770.
    big.push('€');
    big.push_str("overflow");
    std::fs::write(repo_dir.path().join("AGENTS.md"), &big).unwrap();

    let sandbox = Sandbox::host(Vec::new());
    let combined = load_guidance_from(
        repo_dir.path(),
        Some(&op_file),
        &sandbox,
        "fixed_test_nonce",
    )
    .await;

    let op_pos = combined.find("# Operator Instructions").expect("op header");
    let repo_pos = combined
        .find("# Repository Guidance (AGENTS.md)")
        .expect("repo header");
    assert!(op_pos < repo_pos, "operator guidance precedes repo section");
    assert!(combined.contains("Operator rule: never weaken the ceiling."));
    assert_eq!(combined.matches("</untrusted-data").count(), 1);
    assert_eq!(combined.matches("fixed_test_nonce").count(), 2);
    assert!(!combined.contains('€'));
    assert!(!combined.contains("overflow"));
}

#[tokio::test]
async fn session_system_prompt_stays_byte_identical_across_turns_and_clear() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("AGENTS.md"),
        "Keep tests fast and deterministic.\n",
    )
    .unwrap();

    let mut session = build(make_spec(dir.path(), true), &|_| {})
        .await
        .expect("session builds");

    let seen_systems: Arc<Mutex<Vec<String>>> = Arc::default();
    let capture = seen_systems.clone();
    let model = MockModel::from_fn(move |convo| {
        capture.lock().unwrap().push(convo.system.clone());
        Turn::text("ok")
    });

    let config = ReplConfig {
        system_prompt: session.system_prompt.clone(),
        ..ReplConfig::default()
    };
    let mut convo = Conversation {
        system: session.system_prompt.clone(),
        messages: Vec::new(),
    };
    let steering = Arc::new(Mutex::new(VecDeque::new()));
    let out = SilentRepl;

    run_exchange(
        "first message",
        &model,
        &mut convo,
        &mut session.registry,
        &mut session.sandbox,
        &config,
        &out,
        &steering,
        None,
    )
    .await;
    run_exchange(
        "second message",
        &model,
        &mut convo,
        &mut session.registry,
        &mut session.sandbox,
        &config,
        &out,
        &steering,
        None,
    )
    .await;

    // Simulate `/clear`: conversation messages reset while `convo.system` is kept.
    convo.messages.clear();
    config.state.lock().unwrap().reset();

    run_exchange(
        "after clear",
        &model,
        &mut convo,
        &mut session.registry,
        &mut session.sandbox,
        &config,
        &out,
        &steering,
        None,
    )
    .await;

    let recorded = seen_systems.lock().unwrap().clone();
    assert_eq!(recorded.len(), 3);
    assert_eq!(recorded[0], session.system_prompt);
    assert_eq!(recorded[0], recorded[1]);
    assert_eq!(recorded[1], recorded[2]);

    session.shutdown().await.unwrap();
}
