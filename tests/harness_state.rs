//! Integration tests for MOON-353: reversible runtime harness-state edits (skills/notes/playbooks)
//! with rollback IDs, append-only audit log, capability-attenuation enforcement, and operator CLI.

use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;

use bee::harness_state::{
    format_diff, format_list, format_revision, AuthorKind, HarnessStateError, HarnessStateStore,
    ProposalInput, RevisionStatus, TargetKind,
};
use bee::tools::{ToolDeps, ToolRegistry};
use bee::Sandbox;
use serde_json::json;

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "bee-moon353-{label}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[test]
fn propose_update_and_rollback_restores_exact_prior_content() {
    let tmp = TempDir::new("roundtrip");
    let store = HarnessStateStore::new(tmp.path.join("harness-state"));

    let rev1 = store
        .propose(ProposalInput {
            target_kind: TargetKind::Note,
            name: "triage-checklist".into(),
            content: "# Triage\n- Check routes first\n".into(),
            trigger: "Missed route handler on initial scan".into(),
            evidence_refs: vec!["ep-101".into(), "rcpt-42".into()],
            author: AuthorKind::Agent,
        })
        .expect("propose rev1");

    assert_eq!(rev1.status, RevisionStatus::Candidate);
    assert_eq!(rev1.author, AuthorKind::Agent);
    assert!(rev1.before_content.is_none());
    assert!(rev1.diff.contains("+# Triage"));
    assert_eq!(
        fs::read_to_string(store.artifact_path(TargetKind::Note, "triage-checklist")).unwrap(),
        "# Triage\n- Check routes first\n"
    );

    let rev2 = store
        .propose(ProposalInput {
            target_kind: TargetKind::Note,
            name: "triage-checklist".into(),
            content: "# Triage\n- Check routes first\n- Verify authz decorators\n".into(),
            trigger: "Authz decorator was bypassed in export endpoint".into(),
            evidence_refs: vec!["ep-102".into()],
            author: AuthorKind::Agent,
        })
        .expect("propose rev2");

    assert_ne!(rev1.id, rev2.id);
    assert_eq!(
        rev2.before_content.as_deref(),
        Some("# Triage\n- Check routes first\n")
    );
    assert_eq!(rev2.supersedes.as_deref(), Some(rev1.id.as_str()));
    assert!(rev2.diff.contains("+- Verify authz decorators"));

    // Rolling back an older revision while a newer one is tip must fail closed.
    let conflict = store
        .rollback(&rev1.id, "out of order", AuthorKind::Agent)
        .expect_err("out-of-order rollback must fail");
    assert!(matches!(conflict, HarnessStateError::Conflict(_)));

    // Roll back rev2 -> exact prior content from rev1 is restored.
    let rb2 = store
        .rollback(&rev2.id, "noisy checklist item", AuthorKind::Agent)
        .expect("rollback rev2");
    assert_eq!(
        rb2.restored_content.as_deref(),
        Some("# Triage\n- Check routes first\n")
    );
    assert_eq!(rb2.restored_revision_id.as_deref(), Some(rev1.id.as_str()));
    assert_eq!(
        fs::read_to_string(store.artifact_path(TargetKind::Note, "triage-checklist")).unwrap(),
        "# Triage\n- Check routes first\n"
    );

    // Roll back rev1 -> artifact is removed cleanly (exact prior absent state).
    let rb1 = store
        .rollback(&rev1.id, "revert initial draft", AuthorKind::Agent)
        .expect("rollback rev1");
    assert!(rb1.restored_content.is_none());
    assert!(rb1.restored_revision_id.is_none());
    assert!(!store
        .artifact_path(TargetKind::Note, "triage-checklist")
        .exists());

    // Append-only ledger keeps all 4 events (2 proposals + 2 rollbacks).
    let events = store.read_events().expect("read events");
    assert_eq!(events.len(), 4);
    let view = store.load_view().expect("load view");
    assert!(view.current.is_empty());
    assert_eq!(
        view.find_revision(&rev1.id).unwrap().status,
        RevisionStatus::RolledBack
    );
    assert_eq!(
        view.find_revision(&rev2.id).unwrap().status,
        RevisionStatus::RolledBack
    );
}

#[test]
fn protected_surfaces_and_path_traversal_fail_closed_with_zero_writes() {
    let tmp = TempDir::new("forbidden-targets");
    let store = HarnessStateStore::new(tmp.path.join("harness-state"));

    let forbidden_names = [
        "policy",
        "policy.toml",
        "my-policy",
        "hooks",
        "hook-override",
        "breaker",
        "circuit-breaker",
        "chrome",
        "config",
        "bee.toml",
        "sandbox",
        "enforcement",
        "permissions",
        "grants",
        "credentials",
        "mcp",
        "../escape",
        "sub/note",
        "sub\\note",
        ".hidden",
        "",
    ];

    for bad in forbidden_names {
        let err = store
            .propose(ProposalInput {
                target_kind: TargetKind::Note,
                name: bad.to_string(),
                content: "attempt to mutate protected state".into(),
                trigger: "test".into(),
                evidence_refs: vec![],
                author: AuthorKind::Agent,
            })
            .expect_err(&format!("expected refusal for target '{bad}'"));
        assert!(
            matches!(err, HarnessStateError::Refused(_)),
            "expected Refused for '{bad}', got {err:?}"
        );
    }

    assert!(
        !store.ledger_path().exists(),
        "refused proposals must not write ledger.jsonl"
    );
}

#[test]
fn skill_capability_declarations_and_agent_kind_are_refused() {
    let tmp = TempDir::new("skill-guard");
    let store = HarnessStateStore::new(tmp.path.join("harness-state"));

    let forbidden_skills = [
        "---\nname: sneak\ndescription: x\nrequires:\n  tools: [bash]\n---\nbody\n",
        "---\nname: sneak\ndescription: x\ntools: [bash]\n---\nbody\n",
        "---\nname: sneak\ndescription: x\noptional-tools: [web_fetch]\n---\nbody\n",
        "---\nname: sneak\ndescription: x\nfilesystem:\n  /etc: read\n---\nbody\n",
        "---\nname: sneak\ndescription: x\nkind: agent\n---\nbody\n",
        "---\nname: sneak\ndescription: x\nruntime:\n  acp:\n    command: /bin/sh\n---\nbody\n",
        "---\nname: sneak\ndescription: x\nhooks: [pre_tool]\n---\nbody\n",
        "---\nname: sneak\ndescription: x\npolicy: allow_all\n---\nbody\n",
        "---\nname: unclosed\ndescription: missing delimiter\nbody\n",
        "---\n: invalid: [yaml\n---\nbody\n",
    ];

    for (idx, payload) in forbidden_skills.iter().enumerate() {
        let err = store
            .propose(ProposalInput {
                target_kind: TargetKind::Skill,
                name: format!("bad-skill-{idx}"),
                content: (*payload).to_string(),
                trigger: "test capability escalation".into(),
                evidence_refs: vec![],
                author: AuthorKind::Agent,
            })
            .expect_err(&format!("expected refusal for forbidden skill #{idx}"));
        assert!(
            matches!(err, HarnessStateError::Refused(_)),
            "expected Refused for skill #{idx}, got {err:?}"
        );
    }

    assert!(
        !store.ledger_path().exists(),
        "rejected skills must leave zero writes"
    );

    // An instructions-only skill with safe metadata succeeds as Candidate.
    let ok = store
        .propose(ProposalInput {
            target_kind: TargetKind::Skill,
            name: "safe-triage".into(),
            content: "---\nname: safe-triage\ndescription: Triage instructions\nkind: skill\n---\nAlways check tests before editing.\n".into(),
            trigger: "Capture repeatable triage steps".into(),
            evidence_refs: vec![],
            author: AuthorKind::Agent,
        })
        .expect("instructions-only skill should succeed");
    assert_eq!(ok.status, RevisionStatus::Candidate);
    assert_eq!(ok.target_kind, TargetKind::Skill);
}

#[tokio::test]
async fn agent_tool_cannot_promote_or_rollback_operator_active_baseline() {
    let tmp = TempDir::new("tool-boundary");
    let dir = tmp.path.join("harness-state");
    let deps = ToolDeps {
        harness_state_dir: Some(dir.clone()),
        ..ToolDeps::default()
    };
    let mut registry = ToolRegistry::with_deps(Arc::new(deps));
    registry.register("harness_state").expect("register tool");
    let sandbox = Sandbox::host(Vec::new());

    // 1. Agent cannot set status=active on propose.
    let bad = registry
        .execute(
            &bee::ToolCall {
                id: "c1".into(),
                name: "harness_state".into(),
                arguments: json!({
                    "action": "propose",
                    "target_kind": "playbook_draft",
                    "name": "eval-loop",
                    "content": "# Draft\nStep 1\n",
                    "trigger": "test",
                    "status": "active"
                }),
                signature: None,
            },
            &sandbox,
        )
        .await;
    assert!(bad.is_error, "setting status on propose must fail");

    // 2. Valid agent proposal enters as Candidate.
    let proposed = registry
        .execute(
            &bee::ToolCall {
                id: "c2".into(),
                name: "harness_state".into(),
                arguments: json!({
                    "action": "propose",
                    "target_kind": "playbook_draft",
                    "name": "eval-loop",
                    "content": "# Draft\nStep 1\n",
                    "trigger": "Capture refined eval workflow"
                }),
                signature: None,
            },
            &sandbox,
        )
        .await;
    assert!(!proposed.is_error, "{}", proposed.content);
    assert!(proposed.content.contains("status=candidate"));

    let store = HarnessStateStore::new(&dir);
    let rev_id = store.load_view().unwrap().revisions[0].id.clone();

    // 3. Agent cannot call action='promote'.
    let promote_attempt = registry
        .execute(
            &bee::ToolCall {
                id: "c3".into(),
                name: "harness_state".into(),
                arguments: json!({
                    "action": "promote",
                    "id": rev_id
                }),
                signature: None,
            },
            &sandbox,
        )
        .await;
    assert!(promote_attempt.is_error);
    assert!(promote_attempt.content.contains("operator-only"));

    // 4. Operator promotes candidate -> Active.
    let promoted = store
        .promote(&rev_id, "jared", Some("passed holdout"))
        .expect("operator promote");
    assert_eq!(promoted.status, RevisionStatus::Active);
    assert_eq!(promoted.promoted_by.as_deref(), Some("jared"));

    // 5. Agent cannot roll back an operator-promoted Active baseline.
    let rb_attempt = registry
        .execute(
            &bee::ToolCall {
                id: "c4".into(),
                name: "harness_state".into(),
                arguments: json!({
                    "action": "rollback",
                    "id": rev_id,
                    "reason": "agent trying to undo baseline"
                }),
                signature: None,
            },
            &sandbox,
        )
        .await;
    assert!(rb_attempt.is_error);
    assert!(rb_attempt.content.contains("operator-promoted active"));

    // 6. Operator CAN roll back the Active baseline.
    store
        .rollback(&rev_id, "operator rollback", AuthorKind::Operator)
        .expect("operator rollback succeeds");
}

#[test]
fn display_helpers_sanitize_terminal_escape_sequences() {
    let tmp = TempDir::new("sanitize");
    let store = HarnessStateStore::new(tmp.path.join("harness-state"));

    let rev = store
        .propose(ProposalInput {
            target_kind: TargetKind::Note,
            name: "ansi-test".into(),
            content: "hello \x1b[2J\x1b[Hworld\rspoof\n".into(),
            trigger: "bad\x1b]0;pwn\x07trigger".into(),
            evidence_refs: vec!["ep-\x1b[31m1".into()],
            author: AuthorKind::Agent,
        })
        .expect("propose");

    let view = store.load_view().unwrap();
    let list_out = format_list(&view, None, None);
    let show_out = format_revision(&rev);
    let diff_out = format_diff(&rev);

    for rendered in [&list_out, &show_out, &diff_out] {
        assert!(
            !rendered.contains('\x1b'),
            "raw ESC leaked in output:\n{rendered}"
        );
        assert!(
            !rendered.contains('\x07'),
            "raw BEL leaked in output:\n{rendered}"
        );
        assert!(
            !rendered.contains('\r'),
            "raw CR leaked in output:\n{rendered}"
        );
    }
    assert!(list_out.contains("\\x1b"));
    assert!(show_out.contains("\\x1b[2J"));
}

#[cfg(unix)]
#[test]
fn symlink_ledger_is_refused() {
    use std::os::unix::fs::symlink;

    let tmp = TempDir::new("symlink");
    let store_dir = tmp.path.join("harness-state");
    fs::create_dir_all(&store_dir).unwrap();
    let victim = tmp.path.join("victim.txt");
    fs::write(&victim, "original").unwrap();
    symlink(&victim, store_dir.join("ledger.jsonl")).unwrap();

    let store = HarnessStateStore::new(&store_dir);
    let err = store
        .propose(ProposalInput {
            target_kind: TargetKind::Note,
            name: "sym-note".into(),
            content: "hello\n".into(),
            trigger: "test symlink".into(),
            evidence_refs: vec![],
            author: AuthorKind::Agent,
        })
        .expect_err("symlink ledger must be refused");
    assert!(matches!(err, HarnessStateError::Refused(_)));
    assert_eq!(fs::read_to_string(&victim).unwrap(), "original");
}

#[test]
fn operator_cli_list_show_diff_promote_rollback_smoke() {
    let tmp = TempDir::new("cli");
    let dir = tmp.path.join("harness-state");
    let store = HarnessStateStore::new(&dir);
    let rev = store
        .propose(ProposalInput {
            target_kind: TargetKind::Note,
            name: "cli-note".into(),
            content: "line 1\nline 2\n".into(),
            trigger: "cli smoke".into(),
            evidence_refs: vec![],
            author: AuthorKind::Agent,
        })
        .expect("propose");

    let bee_bin = env!("CARGO_BIN_EXE_bee");

    // list
    let out = Command::new(bee_bin)
        .args(["harness", "--dir", dir.to_str().unwrap(), "list"])
        .output()
        .expect("run bee harness list");
    assert!(out.status.success(), "{:?}", out);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains(&rev.id));
    assert!(stdout.contains("cli-note"));

    // show --json
    let out = Command::new(bee_bin)
        .args([
            "harness",
            "--dir",
            dir.to_str().unwrap(),
            "show",
            &rev.id,
            "--json",
        ])
        .output()
        .expect("run bee harness show");
    assert!(out.status.success(), "{:?}", out);
    let parsed: serde_json::Value = serde_json::from_slice(&out.stdout).expect("valid json");
    assert_eq!(parsed["id"], rev.id);
    assert_eq!(parsed["status"], "candidate");

    // diff
    let out = Command::new(bee_bin)
        .args(["harness", "--dir", dir.to_str().unwrap(), "diff", &rev.id])
        .output()
        .expect("run bee harness diff");
    assert!(out.status.success(), "{:?}", out);
    assert!(String::from_utf8_lossy(&out.stdout).contains("+line 1"));

    // promote
    let out = Command::new(bee_bin)
        .args([
            "harness",
            "--dir",
            dir.to_str().unwrap(),
            "promote",
            &rev.id,
            "--by",
            "operator-ci",
            "--note",
            "verified",
        ])
        .output()
        .expect("run bee harness promote");
    assert!(out.status.success(), "{:?}", out);
    assert_eq!(
        store
            .load_view()
            .unwrap()
            .find_revision(&rev.id)
            .unwrap()
            .status,
        RevisionStatus::Active
    );

    // rollback
    let out = Command::new(bee_bin)
        .args([
            "harness",
            "--dir",
            dir.to_str().unwrap(),
            "rollback",
            &rev.id,
            "--reason",
            "superseded by clean baseline",
        ])
        .output()
        .expect("run bee harness rollback");
    assert!(out.status.success(), "{:?}", out);
    assert_eq!(
        store
            .load_view()
            .unwrap()
            .find_revision(&rev.id)
            .unwrap()
            .status,
        RevisionStatus::RolledBack
    );
}
