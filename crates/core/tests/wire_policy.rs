//! `[policy.wire]` parsing, validation, and attenuation tests (ADR 0005 §4).

use std::net::IpAddr;
use std::path::{Path, PathBuf};

use bee_core::{CompileError, ExecIdentity, Policy, PolicyError, Resolver, WirePolicy};

struct DummyResolver;

impl Resolver for DummyResolver {
    fn project_root(&self) -> &str {
        "/workspace"
    }

    fn home(&self) -> &str {
        "/home/tester"
    }

    fn resolve_exec(&self, name: &str) -> Result<PathBuf, CompileError> {
        Ok(PathBuf::from(name))
    }

    fn resolve_exec_identity(&self, _path: &Path) -> Result<ExecIdentity, CompileError> {
        Ok(ExecIdentity { dev: 1, ino: 1 })
    }

    fn resolve_host(&self, _host: &str) -> Result<Vec<IpAddr>, CompileError> {
        Ok(vec![])
    }
}

#[test]
fn parses_valid_wire_policy_with_defaults() {
    let toml = r#"
[policy]
name = "wire-lab"

[policy.wire]
labs = ["netns-basic"]
"#;
    let p = Policy::from_toml(toml).expect("valid wire policy");
    let w = p.wire.expect("wire section");
    assert!(w.is_active());
    assert_eq!(w.labs, vec!["netns-basic"]);
    assert_eq!(w.pps, bee_core::policy::DEFAULT_WIRE_PPS);
    assert_eq!(
        w.max_frames_per_run,
        bee_core::policy::DEFAULT_WIRE_MAX_FRAMES_PER_RUN
    );
    assert!(!w.dos_probes);
    assert!(!w.host_kernel_strategies);
}

#[test]
fn rejects_non_lab_targets_and_unknown_wire_fields() {
    // ADR 0005 §4: non-lab targets are a parse/validation error.
    let unknown_targets = r#"
[policy]
name = "bad"
[policy.wire]
targets = ["10.0.0.1:80"]
"#;
    assert!(matches!(
        Policy::from_toml(unknown_targets),
        Err(PolicyError::Toml(_))
    ));

    for bad_lab in [
        "10.0.0.1",
        "10.0.0.1:80",
        "example.com",
        "http://127.0.0.1",
        "/etc/passwd",
        "Netns-Basic",
        "netns basic",
        "",
    ] {
        let toml = format!("[policy]\nname = \"bad\"\n[policy.wire]\nlabs = [\"{bad_lab}\"]\n");
        assert!(
            matches!(Policy::from_toml(&toml), Err(PolicyError::Invalid(_))),
            "expected invalid lab for `{bad_lab}`"
        );
    }

    // Duplicate lab names and zero limits are refused.
    assert!(Policy::from_toml(
        "[policy]\nname = \"dup\"\n[policy.wire]\nlabs = [\"netns-basic\", \"netns-basic\"]\n"
    )
    .is_err());
    assert!(Policy::from_toml(
        "[policy]\nname = \"z\"\n[policy.wire]\nlabs = [\"netns-basic\"]\npps = 0\n"
    )
    .is_err());
    assert!(Policy::from_toml(
        "[policy]\nname = \"z\"\n[policy.wire]\nlabs = [\"netns-basic\"]\nmax_frames_per_run = 0\n"
    )
    .is_err());
}

#[test]
fn wire_policy_attenuates_monotonically() {
    let parent = Policy::from_toml(
        r#"
[policy]
name = "parent"
[policy.wire]
labs = ["netns-basic", "qemu-kasan"]
pps = 1000
max_frames_per_run = 5000
dos_probes = false
host_kernel_strategies = false
"#,
    )
    .unwrap();

    // Omitting [policy.wire] narrows to no wire capability.
    let no_wire = Policy::from_toml("[policy]\nname = \"child\"\n").unwrap();
    let derived = parent.derive(&DummyResolver, no_wire).unwrap();
    assert_eq!(derived.wire, None);

    // Narrowing labs, pps, and max_frames_per_run succeeds.
    let narrowed = Policy::from_toml(
        r#"
[policy]
name = "child"
[policy.wire]
labs = ["netns-basic"]
pps = 500
max_frames_per_run = 1000
"#,
    )
    .unwrap();
    let derived = parent.derive(&DummyResolver, narrowed).unwrap();
    assert_eq!(
        derived.wire,
        Some(WirePolicy {
            labs: vec!["netns-basic".into()],
            pps: 500,
            max_frames_per_run: 1000,
            dos_probes: false,
            host_kernel_strategies: false,
        })
    );

    // Adding an ungranted lab fails.
    let extra_lab = Policy::from_toml(
        r#"
[policy]
name = "child"
[policy.wire]
labs = ["netns-basic", "qemu-kmsan"]
pps = 500
max_frames_per_run = 1000
"#,
    )
    .unwrap();
    let err = parent.derive(&DummyResolver, extra_lab).unwrap_err();
    assert_eq!(err.capability, "wire.labs:qemu-kmsan");

    // Exceeding pps fails.
    let fast = Policy::from_toml(
        r#"
[policy]
name = "child"
[policy.wire]
labs = ["netns-basic"]
pps = 1500
max_frames_per_run = 1000
"#,
    )
    .unwrap();
    assert_eq!(
        parent.derive(&DummyResolver, fast).unwrap_err().capability,
        "wire.pps"
    );

    // Exceeding max_frames_per_run fails.
    let huge = Policy::from_toml(
        r#"
[policy]
name = "child"
[policy.wire]
labs = ["netns-basic"]
pps = 500
max_frames_per_run = 6000
"#,
    )
    .unwrap();
    assert_eq!(
        parent.derive(&DummyResolver, huge).unwrap_err().capability,
        "wire.max_frames_per_run"
    );

    // Turning on dos_probes or host_kernel_strategies when parent has false fails.
    let dos = Policy::from_toml(
        r#"
[policy]
name = "child"
[policy.wire]
labs = ["netns-basic"]
pps = 500
max_frames_per_run = 1000
dos_probes = true
"#,
    )
    .unwrap();
    assert_eq!(
        parent.derive(&DummyResolver, dos).unwrap_err().capability,
        "wire.dos_probes"
    );

    let hk = Policy::from_toml(
        r#"
[policy]
name = "child"
[policy.wire]
labs = ["netns-basic"]
pps = 500
max_frames_per_run = 1000
host_kernel_strategies = true
"#,
    )
    .unwrap();
    assert_eq!(
        parent.derive(&DummyResolver, hk).unwrap_err().capability,
        "wire.host_kernel_strategies"
    );

    // Child requesting [policy.wire] when parent has none fails.
    let plain_parent = Policy::from_toml("[policy]\nname = \"plain\"\n").unwrap();
    let req =
        Policy::from_toml("[policy]\nname = \"child\"\n[policy.wire]\nlabs = [\"netns-basic\"]\n")
            .unwrap();
    assert_eq!(
        plain_parent
            .derive(&DummyResolver, req)
            .unwrap_err()
            .capability,
        "wire"
    );
}
