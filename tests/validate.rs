use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

static NEXT: AtomicUsize = AtomicUsize::new(0);

fn policy(name: &str, body: &str) -> PathBuf {
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("bee-validate-{}-{n}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join(format!("{name}.toml"));
    std::fs::write(&path, format!("[policy]\nname = \"{name}\"\n{body}")).unwrap();
    path
}

fn validate(path: &PathBuf) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_bee"))
        .args(["validate", "--policy"])
        .arg(path)
        .output()
        .unwrap()
}

#[test]
fn supported_policy_is_runnable() {
    let path = policy("supported", "[policy.filesystem]\n\"/tmp\" = \"write\"\n");
    let output = validate(&path);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("valid and runnable"));
}

#[test]
fn segment_and_bounded_star_now_validate_as_runnable() {
    let seg = policy("segment", "[policy.filesystem]\n\"**/target\" = \"deny\"\n");
    let output = validate(&seg);
    assert_eq!(
        output.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("valid and runnable"));

    let star = policy("star", "[policy.filesystem]\n\"secret*.env\" = \"deny\"\n");
    let output = validate(&star);
    assert_eq!(
        output.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("valid and runnable"));
}

#[test]
fn unsupported_plan_is_rejected_before_kernel_probe() {
    // 9 filesystem rules exceed DENY_MAX_RULES (8) — compiles in bee-core, fails in EnforcementPlan.
    let body = format!(
        "[policy.filesystem]\n{}",
        (0..9)
            .map(|i| format!("\"/tmp/r{i}\" = \"deny\"\n"))
            .collect::<String>()
    );
    let path = policy("too-many", &body);
    let output = validate(&path);
    assert_eq!(output.status.code(), Some(64));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("enforcement plan error"), "{stderr}");
    assert!(!stderr.contains("kernel"), "{stderr}");
}

#[test]
fn an_inode_pin_and_configured_exfiltration_validate_while_empty_exfil_fails_closed() {
    // 017: a pinned entry matches inode identity in the kernel, so it validates cleanly.
    let pinned = policy("pinned", "[policy.exec]\nallow = [\"!sh\"]\n");
    let output = validate(&pinned);
    assert_eq!(
        output.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );

    // US3: enabled exfiltration with sensitive_paths validates cleanly.
    let exfil_ok = policy(
        "exfil-ok",
        "[policy.exfiltration]\nenabled = true\nsensitive_paths = [\"/etc/shadow\", \"*.pem\"]\n",
    );
    let output = validate(&exfil_ok);
    assert_eq!(
        output.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("valid and runnable"));

    // Enabled exfiltration with empty sensitive_paths fails closed.
    let exfil_empty = policy("exfil-empty", "[policy.exfiltration]\nenabled = true\n");
    let output = validate(&exfil_empty);
    assert_eq!(output.status.code(), Some(64));
    assert!(String::from_utf8_lossy(&output.stderr).contains("exfiltration"));

    // Enabled exfiltration with >8 sensitive_paths exceeds DENY_MAX_RULES and fails closed.
    let many_paths = (0..9)
        .map(|i| format!("\"/tmp/secret-{i}\""))
        .collect::<Vec<_>>()
        .join(", ");
    let exfil_many = policy(
        "exfil-many",
        &format!("[policy.exfiltration]\nenabled = true\nsensitive_paths = [{many_paths}]\n"),
    );
    let output = validate(&exfil_many);
    assert_eq!(output.status.code(), Some(64));
    assert!(String::from_utf8_lossy(&output.stderr).contains("exfiltration"));
}

#[test]
fn attenuated_child_must_also_be_runnable() {
    // A child omitting [policy.exfiltration] inherits the parent's enabled flag & sensitive paths.
    let parent_ok = policy(
        "parent-ok",
        "[policy.exfiltration]\nenabled = true\nsensitive_paths = [\"/tmp/secret\"]\n",
    );
    let child_silent = policy("child-silent", "");
    let output = Command::new(env!("CARGO_BIN_EXE_bee"))
        .args(["validate", "--policy"])
        .arg(&child_silent)
        .arg("--parent")
        .arg(&parent_ok)
        .output()
        .unwrap();
    assert_eq!(
        output.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );

    // A parent with enabled=true and empty sensitive_paths is unrunnable; a silent child inherits
    // that unrunnable exfiltration config and fails closed too.
    let parent_empty = policy("parent-empty", "[policy.exfiltration]\nenabled = true\n");
    let output = Command::new(env!("CARGO_BIN_EXE_bee"))
        .args(["validate", "--policy"])
        .arg(&child_silent)
        .arg("--parent")
        .arg(&parent_empty)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(64));
    assert!(String::from_utf8_lossy(&output.stderr).contains("exfiltration"));

    // Parent (5 paths) + child (4 disjoint paths) = 9 effective paths > DENY_MAX_RULES (8) ⇒ fail closed.
    let parent_5 = policy(
        "parent-5",
        "[policy.exfiltration]\nenabled = true\nsensitive_paths = [\"/tmp/p0\", \"/tmp/p1\", \"/tmp/p2\", \"/tmp/p3\", \"/tmp/p4\"]\n",
    );
    let child_4 = policy(
        "child-4",
        "[policy.exfiltration]\nenabled = true\nsensitive_paths = [\"/tmp/c0\", \"/tmp/c1\", \"/tmp/c2\", \"/tmp/c3\"]\n",
    );
    let output = Command::new(env!("CARGO_BIN_EXE_bee"))
        .args(["validate", "--policy"])
        .arg(&child_4)
        .arg("--parent")
        .arg(&parent_5)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(64));
    assert!(String::from_utf8_lossy(&output.stderr).contains("exfiltration"));
}

#[test]
fn siem_policy_validates_reports_capability_and_enforces_attenuation() {
    let valid = policy(
        "siem-ok",
        r#"
[policy.siem]
backends = ["loki-lab"]
sources = ["tetragon.process", "tetragon.network"]
max_window = "6h"
max_rows = 500
scan_bytes = "2GiB"
"#,
    );
    let output = validate(&valid);
    assert_eq!(
        output.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("valid and runnable"), "{stdout}");
    assert!(
        stdout.contains("siem: backends=[loki-lab] sources=[tetragon.process, tetragon.network]"),
        "{stdout}"
    );

    // Invalid [policy.siem] (empty sources) fails closed.
    let bad = policy(
        "siem-bad",
        "[policy.siem]\nbackends = [\"loki-lab\"]\nsources = []\n",
    );
    let output = validate(&bad);
    assert_eq!(output.status.code(), Some(64));
    assert!(String::from_utf8_lossy(&output.stderr).contains("policy.siem"));

    // Child asking for a source outside parent is rejected by attenuation.
    let child_bad = policy(
        "siem-child-bad",
        "[policy.siem]\nbackends = [\"loki-lab\"]\nsources = [\"k8s.audit\"]\n",
    );
    let output = Command::new(env!("CARGO_BIN_EXE_bee"))
        .args(["validate", "--policy"])
        .arg(&child_bad)
        .arg("--parent")
        .arg(&valid)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(64));
    assert!(String::from_utf8_lossy(&output.stderr).contains("siem.sources:k8s.audit"));

    // Attenuated child subset validates and prints narrowed capability.
    let child_ok = policy(
        "siem-child-ok",
        "[policy.siem]\nbackends = [\"loki-lab\"]\nsources = [\"tetragon.process\"]\nmax_window = \"1h\"\nmax_rows = 100\n",
    );
    let output = Command::new(env!("CARGO_BIN_EXE_bee"))
        .args(["validate", "--policy"])
        .arg(&child_ok)
        .arg("--parent")
        .arg(&valid)
        .output()
        .unwrap();
    assert_eq!(
        output.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("attenuation OK"), "{stdout}");
    assert!(
        stdout.contains(
            "siem: backends=[loki-lab] sources=[tetragon.process] max_window=3600s max_rows=100"
        ),
        "{stdout}"
    );
}
