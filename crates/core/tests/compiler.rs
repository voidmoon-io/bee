//! Compiler integration tests (T021, T022) + FR-008 default-protection coverage (analyze finding G1).

use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;

use bee_common::AccessMode;
use bee_core::{CompileError, ExecIdentity, FsPrimitive, Policy, Resolver};

struct Mock;

impl Resolver for Mock {
    fn project_root(&self) -> &str {
        "/proj"
    }
    fn home(&self) -> &str {
        "/home/u"
    }
    fn resolve_exec(&self, name: &str) -> Result<PathBuf, CompileError> {
        if name == "missing" {
            return Err(CompileError::UnresolvableExec(
                name.into(),
                "not found on PATH".into(),
            ));
        }
        if name.starts_with('/') {
            Ok(PathBuf::from(name))
        } else {
            Ok(PathBuf::from(format!("/usr/bin/{name}")))
        }
    }
    fn resolve_exec_identity(&self, path: &std::path::Path) -> Result<ExecIdentity, CompileError> {
        // A stable fake identity per path: the compiler's job is to *ask*, not to know.
        if path.ends_with("unidentifiable") {
            return Err(CompileError::UnresolvableExec(
                path.display().to_string(),
                "cannot stat".into(),
            ));
        }
        Ok(ExecIdentity {
            ino: path.display().to_string().len() as u64,
            dev: 66_306,
        })
    }
    fn resolve_host(&self, host: &str) -> Result<Vec<IpAddr>, CompileError> {
        if host == "bad" {
            return Err(CompileError::UnresolvableHost(
                host.into(),
                "nxdomain".into(),
            ));
        }
        Ok(vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))])
    }
}

fn has_prefix(set: &[FsPrimitive], path: &[u8], mode: AccessMode) -> bool {
    set.iter().any(
        |p| matches!(p, FsPrimitive::Prefix { path: pp, mode: m, .. } if pp == path && *m == mode),
    )
}

#[test]
fn lowers_globs_and_paths() {
    let toml = r#"
[policy]
name = "t"
[policy.filesystem]
":project_root" = "write"
"*.log" = "write"
"**/target" = "write"
"~/.cargo/registry" = "read"
"#;
    let set = Policy::from_toml(toml).unwrap().compile(&Mock).unwrap();

    assert!(has_prefix(
        &set.fs,
        b"/proj",
        AccessMode::WRITE.union(AccessMode::READ)
    ));
    assert!(has_prefix(
        &set.fs,
        b"/home/u/.cargo/registry",
        AccessMode::READ
    ));
    assert!(set
        .fs
        .iter()
        .any(|p| matches!(p, FsPrimitive::Postfix { suffix, .. } if suffix == b".log")));
    assert!(set
        .fs
        .iter()
        .any(|p| matches!(p, FsPrimitive::Segment { name, .. } if name == b"target")));
}

#[test]
fn injects_protected_defaults_when_not_overridden() {
    // FR-008 / G1: a policy that grants a writable root but never mentions ~/.ssh still denies it.
    let toml = r#"
[policy]
name = "t"
[policy.filesystem]
":project_root" = "write"
"#;
    let set = Policy::from_toml(toml).unwrap().compile(&Mock).unwrap();
    assert!(
        has_prefix(&set.fs, b"/home/u/.ssh", AccessMode::DENY),
        "~/.ssh must be denied by default"
    );
    assert!(
        has_prefix(&set.fs, b"/home/u/.aws", AccessMode::DENY),
        "~/.aws must be denied by default"
    );
    assert!(
        has_prefix(&set.fs, b"/proj/.bee", AccessMode::DENY),
        ".bee must be denied by default"
    );
    assert!(
        has_prefix(&set.fs, b"/proj/.git", AccessMode::READ),
        ".git must be read-only by default"
    );
}

#[test]
fn unsupported_glob_fails_closed() {
    let toml = r#"
[policy]
name = "t"
[policy.filesystem]
"/a/*/b" = "read"
"#;
    let err = Policy::from_toml(toml).unwrap().compile(&Mock).unwrap_err();
    assert!(matches!(err, CompileError::UnsupportedGlob(..)));
}

#[test]
fn resolves_exec_names_and_pins() {
    let toml = r#"
[policy]
name = "t"
[policy.exec]
allow = ["cargo", "!rustc", "/opt/tool"]
"#;
    let set = Policy::from_toml(toml).unwrap().compile(&Mock).unwrap();
    let cargo = set
        .exec
        .iter()
        .find(|e| e.path == b"/usr/bin/cargo")
        .unwrap();
    assert!(!cargo.is_pinned());
    let rustc = set
        .exec
        .iter()
        .find(|e| e.path == b"/usr/bin/rustc")
        .unwrap();
    assert!(rustc.is_pinned(), "leading ! pins the inode");
    assert!(set.exec.iter().any(|e| e.path == b"/opt/tool"));
}

#[test]
fn unresolvable_exec_fails() {
    let toml = "[policy]\nname=\"t\"\n[policy.exec]\nallow=[\"missing\"]\n";
    let err = Policy::from_toml(toml).unwrap().compile(&Mock).unwrap_err();
    assert!(matches!(err, CompileError::UnresolvableExec(..)));
}

#[test]
fn resolves_network_and_rejects_bad() {
    let toml = "[policy]\nname=\"t\"\n[policy.network]\nallow=[\"crates.io:443\"]\n";
    let set = Policy::from_toml(toml).unwrap().compile(&Mock).unwrap();
    assert_eq!(set.net.len(), 1);
    assert_eq!(set.net[0].port, 443);

    let bad_host = "[policy]\nname=\"t\"\n[policy.network]\nallow=[\"bad:443\"]\n";
    assert!(matches!(
        Policy::from_toml(bad_host).unwrap().compile(&Mock),
        Err(CompileError::UnresolvableHost(..))
    ));

    // Malformed rule is caught at parse-time validation (needs a colon).
    let bad_rule = "[policy]\nname=\"t\"\n[policy.network]\nallow=[\"noport\"]\n";
    assert!(Policy::from_toml(bad_rule).is_err());
}

#[test]
fn preserves_exfiltration_intent_for_backend_planning() {
    let enabled = r#"
[policy]
name = "t"
[policy.exfiltration]
enabled = true
sensitive_paths = ["~/.ssh"]
"#;
    let compiled = Policy::from_toml(enabled).unwrap().compile(&Mock).unwrap();
    assert!(compiled.exfiltration_enabled);
    assert!(has_prefix(
        &compiled.sensitive,
        b"/home/u/.ssh",
        AccessMode::READ
    ));

    let disabled = r#"
[policy]
name = "t"
[policy.exfiltration]
enabled = false
sensitive_paths = ["~/.ssh"]
"#;
    let compiled = Policy::from_toml(disabled).unwrap().compile(&Mock).unwrap();
    assert!(!compiled.exfiltration_enabled);
    assert!(has_prefix(
        &compiled.sensitive,
        b"/home/u/.ssh",
        AccessMode::READ
    ));
}

#[test]
fn compilation_does_not_apply_backend_encoded_length_limits() {
    let path = format!("/{}", "x".repeat(300));
    let toml = format!("[policy]\nname = \"t\"\n[policy.filesystem]\n\"{path}\" = \"read\"\n");
    let compiled = Policy::from_toml(&toml).unwrap().compile(&Mock).unwrap();
    assert!(compiled
        .fs
        .iter()
        .any(|rule| matches!(rule, FsPrimitive::Prefix { path: p, .. } if p.len() == path.len())));
}

// ---------------------------------------------------------------------------
// f043: reject relative filesystem Prefix paths and `..` traversal components.
// ---------------------------------------------------------------------------

#[test]
fn rejects_relative_and_traversal_filesystem_paths() {
    for bad in [
        "src/lib.rs",
        "./foo",
        "../secret",
        "",
        "/proj/../etc/passwd",
        ":project_root/../secret",
        "~/../other",
        ":project_root_evil/x",
        "~evil/x",
        "/proj/..",
    ] {
        let toml = format!("[policy]\nname = \"t\"\n[policy.filesystem]\n\"{bad}\" = \"read\"\n");
        let err = Policy::from_toml(&toml)
            .unwrap()
            .compile(&Mock)
            .unwrap_err();
        assert!(
            matches!(err, CompileError::RelativePath(_)),
            "expected RelativePath for '{bad}', got {err:?}"
        );
    }
}

#[test]
fn rejects_relative_and_traversal_sensitive_paths() {
    for bad in ["secrets/key", "./id_rsa", "../.ssh", "/home/u/../root"] {
        let toml = format!(
            "[policy]\nname = \"t\"\n[policy.exfiltration]\nsensitive_paths = [\"{bad}\"]\n"
        );
        let err = Policy::from_toml(&toml)
            .unwrap()
            .compile(&Mock)
            .unwrap_err();
        assert!(
            matches!(err, CompileError::RelativePath(_)),
            "expected RelativePath for sensitive path '{bad}', got {err:?}"
        );
    }
}

#[test]
fn rejects_misconfigured_relative_resolver_roots() {
    struct RelativeRoot;
    impl Resolver for RelativeRoot {
        fn project_root(&self) -> &str {
            "relative/proj"
        }
        fn home(&self) -> &str {
            "/home/u"
        }
        fn resolve_exec(&self, n: &str) -> Result<PathBuf, CompileError> {
            Mock.resolve_exec(n)
        }
        fn resolve_exec_identity(&self, p: &std::path::Path) -> Result<ExecIdentity, CompileError> {
            Mock.resolve_exec_identity(p)
        }
        fn resolve_host(&self, h: &str) -> Result<Vec<IpAddr>, CompileError> {
            Mock.resolve_host(h)
        }
    }

    let policy = Policy::from_toml(
        "[policy]\nname = \"t\"\n[policy.filesystem]\n\":project_root/src\" = \"read\"\n",
    )
    .unwrap();
    let err = policy.compile(&RelativeRoot).unwrap_err();
    assert!(matches!(err, CompileError::RelativePath(_)), "{err:?}");
}

#[test]
fn allows_dotdot_inside_filenames_that_are_not_traversal_segments() {
    let toml = r#"
[policy]
name = "t"
[policy.filesystem]
"/proj/..hidden" = "read"
":project_root/foo..bar" = "write"
"#;
    let compiled = Policy::from_toml(toml).unwrap().compile(&Mock).unwrap();
    assert!(has_prefix(
        &compiled.fs,
        b"/proj/..hidden",
        AccessMode::READ
    ));
    assert!(has_prefix(
        &compiled.fs,
        b"/proj/foo..bar",
        AccessMode::READ.union(AccessMode::WRITE)
    ));
}

#[test]
fn compile_propagates_and_validates_resource_limits() {
    let toml = r#"
[policy]
name = "t"
[policy.limits]
pids_max = 16
memory_max = "256MiB"
cpu_max = "50%"
"#;
    let compiled = Policy::from_toml(toml).unwrap().compile(&Mock).unwrap();
    assert_eq!(compiled.limits.pids_max, Some(16));
    assert_eq!(compiled.limits.memory_max, Some(256 * 1024 * 1024));
    assert_eq!(
        compiled.limits.cpu_max,
        Some(bee_core::CpuMax {
            quota_us: 50_000,
            period_us: 100_000,
        })
    );

    // Even a Rust-constructed Policy with invalid limits fails closed in compile().
    let mut bad = Policy::from_toml("[policy]\nname = \"t\"\n").unwrap();
    bad.limits.pids_max = Some(0);
    assert!(matches!(
        bad.compile(&Mock),
        Err(CompileError::InvalidLimit(ref k, _)) if k == "pids_max"
    ));

    bad.limits.pids_max = None;
    bad.limits.memory_max = Some(0);
    assert!(matches!(
        bad.compile(&Mock),
        Err(CompileError::InvalidLimit(ref k, _)) if k == "memory_max"
    ));

    bad.limits.memory_max = None;
    bad.limits.cpu_max = Some(bee_core::CpuMax {
        quota_us: 500,
        period_us: 100_000,
    });
    assert!(matches!(
        bad.compile(&Mock),
        Err(CompileError::InvalidLimit(ref k, _)) if k == "cpu_max"
    ));
}

// ---- `[policy.http]` in the core: found untested here by the first cargo-mutants run
// (test/mutants.sh). bee's tests/http_policy.rs covers compile_http end to end; these pin
// compile_http_egress and the proxy scope's deny-list folding, which it does not.

const WORKER: &str = "/opt/bee/bin/bee";

fn http_policy(body: &str) -> Policy {
    Policy::from_toml(&format!("[policy]\nname = \"t\"\n[policy.http]\n{body}\n")).unwrap()
}

#[test]
fn compile_http_egress_runs_with_targets_or_egress_and_not_without_both() {
    let worker = std::path::Path::new(WORKER);
    // Egress alone: a harness proxy, though no interception scope.
    let egress_only = http_policy("egress = [\"api.provider.test:443\"]");
    let c = egress_only
        .compile_http_egress(&Mock, worker)
        .unwrap()
        .expect("egress alone compiles a proxy scope");
    assert_eq!(c.http_scope.egress.len(), 1);
    assert!(c.http_scope.targets.is_empty());
    assert!(egress_only.compile_http(&Mock, worker).unwrap().is_none());

    // Targets alone.
    let targets_only = http_policy("targets = [\"app.test:443\"]");
    let c = targets_only
        .compile_http_egress(&Mock, worker)
        .unwrap()
        .expect("targets alone compile a proxy scope");
    assert_eq!(c.http_scope.targets.len(), 1);
    assert!(targets_only.compile_http(&Mock, worker).unwrap().is_some());

    // Neither.
    let neither = http_policy("");
    assert!(neither
        .compile_http_egress(&Mock, worker)
        .unwrap()
        .is_none());
    assert!(neither.compile_http(&Mock, worker).unwrap().is_none());
}

#[test]
fn the_proxy_scope_folds_denies_already_beneath_another() {
    // Mock: project /proj, home /home/u. `/home` swallows `/home/u` (pushed earlier) and the
    // protected `~/.ssh`/`~/.aws` (pushed later); `/proj` swallows `:project_root/.bee`.
    let c = http_policy("targets = [\"app.test:443\"]")
        .compile_http(&Mock, std::path::Path::new(WORKER))
        .unwrap()
        .unwrap();
    let deny = |p: &str| FsPrimitive::Prefix {
        path: p.as_bytes().to_vec(),
        subtree: true,
        mode: AccessMode::DENY,
    };
    let want = vec![
        FsPrimitive::Prefix {
            path: WORKER.as_bytes().to_vec(),
            subtree: false,
            mode: AccessMode::READ,
        },
        deny("/proj"),
        deny("/home"),
        deny("/root"),
    ];
    assert_eq!(c.proxy_scope.fs, want);
}

#[test]
fn normalizes_dot_and_repeated_slashes_in_lower_pattern_and_compile() {
    use bee_core::compiler::{lower_pattern, normalize_prefix_pattern};

    for (raw, want) in [
        ("/", "/"),
        ("///", "/"),
        ("/.", "/"),
        ("/./.", "/"),
        ("/a/./b//c/", "/a/b/c"),
        (":project_root", ":project_root"),
        (":project_root/", ":project_root"),
        (":project_root/.", ":project_root"),
        (":project_root/./.bee", ":project_root/.bee"),
        (":project_root//.bee/", ":project_root/.bee"),
        ("~", "~"),
        ("~/", "~"),
        ("~/.", "~"),
        ("~/./.ssh", "~/.ssh"),
        ("~//.aws/", "~/.aws"),
    ] {
        assert_eq!(
            normalize_prefix_pattern(raw).unwrap(),
            want,
            "normalize_prefix_pattern({raw:?})"
        );
        assert_eq!(
            lower_pattern(raw, AccessMode::READ).unwrap(),
            FsPrimitive::Prefix {
                path: want.as_bytes().to_vec(),
                subtree: true,
                mode: AccessMode::READ,
            }
        );
    }

    assert!(normalize_prefix_pattern("/proj/\0evil").is_err());
    assert!(lower_pattern("*\0.log", AccessMode::READ).is_err());
}

#[test]
fn compile_filesystem_folds_conflicting_aliases_conservatively_while_keeping_author_override() {
    // Two explicit aliases in the same policy resolving to `/proj/secrets` must fail closed to
    // DENY regardless of BTreeMap key order.
    let toml = r#"
[policy]
name = "t"
[policy.filesystem]
":project_root/secrets" = "write"
"/proj/secrets" = "deny"
":project_root/other" = "deny"
":project_root//.other_ignored" = "read"
":project_root//other" = "write"
":project_root/.bee" = "write"
"#;
    let compiled = Policy::from_toml(toml).unwrap().compile(&Mock).unwrap();
    let last_mode_for = |target: &[u8]| {
        compiled
            .fs
            .iter()
            .rev()
            .find_map(|p| match p {
                FsPrimitive::Prefix { path, mode, .. } if path == target => Some(*mode),
                _ => None,
            })
            .expect("rule present")
    };
    assert_eq!(last_mode_for(b"/proj/secrets"), AccessMode::DENY);
    assert_eq!(last_mode_for(b"/proj/other"), AccessMode::DENY);
    // Single explicit author override of PROTECTED_DEFAULTS still wins over the default.
    assert_eq!(
        last_mode_for(b"/proj/.bee"),
        AccessMode::WRITE.union(AccessMode::READ)
    );
}

#[test]
fn trailing_slash_resolver_roots_produce_canonical_paths() {
    struct TrailingSlash;
    impl Resolver for TrailingSlash {
        fn project_root(&self) -> &str {
            "/proj/"
        }
        fn home(&self) -> &str {
            "/home/u/"
        }
        fn resolve_exec(&self, n: &str) -> Result<PathBuf, CompileError> {
            Mock.resolve_exec(n)
        }
        fn resolve_exec_identity(&self, p: &std::path::Path) -> Result<ExecIdentity, CompileError> {
            Mock.resolve_exec_identity(p)
        }
        fn resolve_host(&self, h: &str) -> Result<Vec<IpAddr>, CompileError> {
            Mock.resolve_host(h)
        }
    }

    let policy = Policy::from_toml(
        "[policy]\nname = \"t\"\n[policy.filesystem]\n\":project_root/src\" = \"write\"\n",
    )
    .unwrap();
    let compiled = policy.compile(&TrailingSlash).unwrap();
    assert!(has_prefix(&compiled.fs, b"/proj/.bee", AccessMode::DENY));
    assert!(has_prefix(&compiled.fs, b"/home/u/.ssh", AccessMode::DENY));
    assert!(has_prefix(
        &compiled.fs,
        b"/proj/src",
        AccessMode::WRITE.union(AccessMode::READ)
    ));
}
