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
fn an_inode_pin_now_validates_and_enabled_exfiltration_is_still_rejected() {
    // 017 flipped the first half. A pinned entry used to be refused here — "eBPF backend cannot
    // enforce inode-pinned executable" — which made every 016 scanner grant uninstallable, since a
    // grant is *only* ever a pinned entry. The kernel matches identity now, so this is a policy bee
    // can actually run.
    let pinned = policy("pinned", "[policy.exec]\nallow = [\"!sh\"]\n");
    let output = validate(&pinned);
    assert_eq!(
        output.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );

    let exfil = policy("exfil", "[policy.exfiltration]\nenabled = true\n");
    let output = validate(&exfil);
    assert_eq!(output.status.code(), Some(64));
    assert!(String::from_utf8_lossy(&output.stderr).contains("exfiltration"));
}

#[test]
fn attenuated_child_must_also_be_runnable() {
    let parent = policy("parent", "[policy.exfiltration]\nenabled = true\n");
    let child = policy("child", "[policy.exfiltration]\nenabled = true\n");
    let output = Command::new(env!("CARGO_BIN_EXE_bee"))
        .args(["validate", "--policy"])
        .arg(&child)
        .arg("--parent")
        .arg(&parent)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(64));
    assert!(String::from_utf8_lossy(&output.stderr).contains("exfiltration"));
}
