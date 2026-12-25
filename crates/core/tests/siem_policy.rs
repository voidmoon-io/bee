//! Unit and boundary tests for `[policy.siem]` parsing, compilation, query enforcement, and
//! attenuation subset proofs (MOON-359).

use std::net::IpAddr;
use std::path::{Path, PathBuf};

use bee_core::policy::{
    parse_duration_secs, HostPort, SiemPolicy, DEFAULT_SIEM_MAX_ROWS, DEFAULT_SIEM_MAX_WINDOW_SECS,
    DEFAULT_SIEM_SCAN_BYTES,
};
use bee_core::siem::{CouldNotRunKind, QueryWindow, TelemetryError, TypedQuery};
use bee_core::{CompileError, CompiledNet, ExecIdentity, Policy, Resolver};

/// Path anchors for attenuation: no test path lies under either, so a token rule and an absolute
/// rule in these tests never name the same region by accident.
const R: bee_core::PathAnchors = bee_core::PathAnchors::fixed("/work/project", "/home/agent");

struct StubResolver;

impl Resolver for StubResolver {
    fn project_root(&self) -> &str {
        "/home/u/proj"
    }
    fn home(&self) -> &str {
        "/home/u"
    }
    fn resolve_exec(&self, name: &str) -> Result<PathBuf, CompileError> {
        Ok(PathBuf::from(format!("/usr/bin/{name}")))
    }
    fn resolve_exec_identity(&self, _: &Path) -> Result<ExecIdentity, CompileError> {
        Ok(ExecIdentity { ino: 1, dev: 1 })
    }
    fn resolve_host(&self, host: &str) -> Result<Vec<IpAddr>, CompileError> {
        match host {
            "loki.lab.internal" => Ok(vec![
                "10.10.0.5".parse().unwrap(),
                "10.10.0.6".parse().unwrap(),
            ]),
            h => h
                .parse::<IpAddr>()
                .map(|a| vec![a])
                .map_err(|_| CompileError::UnresolvableHost(h.into(), "no such host".into())),
        }
    }
}

fn with_siem(body: &str) -> String {
    format!("[policy]\nname = \"t\"\n[policy.siem]\n{body}\n")
}

#[test]
fn moon_359_example_parses_and_compiles() {
    let toml = r#"
[policy]
name = "purple-lab"
mode = "enforce"

[policy.siem]
backends   = ["loki-lab"]
sources    = ["tetragon.process", "tetragon.network"]
max_window = "6h"
max_rows   = 500
scan_bytes = "2GiB"
"#;
    let policy = Policy::from_toml(toml).expect("example policy parses");
    let compiled = policy
        .compile_siem()
        .expect("compiles")
        .expect("siem active");
    assert_eq!(compiled.backends, vec!["loki-lab"]);
    assert_eq!(
        compiled.sources,
        vec!["tetragon.process", "tetragon.network"]
    );
    assert_eq!(compiled.max_window_secs, 6 * 3600);
    assert_eq!(compiled.max_rows, 500);
    assert_eq!(compiled.scan_bytes, 2 * 1024 * 1024 * 1024);

    // Round-trip through JSON/TOML preserves effective limits.
    let round_trip: Policy =
        serde_json::from_str(&serde_json::to_string(&policy).unwrap()).unwrap();
    assert_eq!(round_trip, policy);
}

#[test]
fn omitted_caps_fall_back_to_defaults_and_absent_section_yields_none() {
    let bare = Policy::from_toml("[policy]\nname = \"bare\"\n").unwrap();
    assert!(bare.compile_siem().unwrap().is_none());

    let p = Policy::from_toml(&with_siem(
        "backends = [\"loki-lab\"]\nsources = [\"tetragon.process\"]",
    ))
    .unwrap();
    let compiled = p.compile_siem().unwrap().unwrap();
    assert_eq!(compiled.max_window_secs, DEFAULT_SIEM_MAX_WINDOW_SECS);
    assert_eq!(compiled.max_rows, DEFAULT_SIEM_MAX_ROWS);
    assert_eq!(compiled.scan_bytes, DEFAULT_SIEM_SCAN_BYTES);
}

#[test]
fn duration_parser_handles_units_compounds_and_errors() {
    assert_eq!(parse_duration_secs("45").unwrap(), 45);
    assert_eq!(parse_duration_secs("30s").unwrap(), 30);
    assert_eq!(parse_duration_secs("15m").unwrap(), 900);
    assert_eq!(parse_duration_secs("6h").unwrap(), 21_600);
    assert_eq!(parse_duration_secs("1d").unwrap(), 86_400);
    assert_eq!(parse_duration_secs("1h30m15s").unwrap(), 5_415);

    for bad in [
        "",
        "   ",
        "-5s",
        "10w",
        "abc",
        "5h20",
        "99999999999999999999d",
    ] {
        assert!(
            parse_duration_secs(bad).is_err(),
            "expected error for {bad}"
        );
    }
}

#[test]
fn bad_siem_combinations_refuse_to_parse_or_compile() {
    let cases = [
        // Empty backends
        "backends = []\nsources = [\"tetragon.process\"]",
        // Empty sources
        "backends = [\"loki-lab\"]\nsources = []",
        // Duplicate backend
        "backends = [\"loki-lab\", \"loki-lab\"]\nsources = [\"tetragon.process\"]",
        // Duplicate source
        "backends = [\"loki-lab\"]\nsources = [\"a\", \"a\"]",
        // Whitespace / bad chars in name
        "backends = [\"loki lab\"]\nsources = [\"tetragon.process\"]",
        "backends = [\"loki-lab\"]\nsources = [\"\"]",
        // Zero limits
        "backends = [\"loki-lab\"]\nsources = [\"tetragon.process\"]\nmax_window = \"0s\"",
        "backends = [\"loki-lab\"]\nsources = [\"tetragon.process\"]\nmax_rows = 0",
        "backends = [\"loki-lab\"]\nsources = [\"tetragon.process\"]\nscan_bytes = \"0B\"",
        // Negative limits
        "backends = [\"loki-lab\"]\nsources = [\"tetragon.process\"]\nmax_window = -10",
        "backends = [\"loki-lab\"]\nsources = [\"tetragon.process\"]\nscan_bytes = -1",
        // Unknown key (deny_unknown_fields)
        "backends = [\"loki-lab\"]\nsources = [\"tetragon.process\"]\nextra = true",
    ];
    for body in cases {
        assert!(
            Policy::from_toml(&with_siem(body)).is_err(),
            "expected parse/validation failure for:\n{body}"
        );
    }

    // Programmatic invalid policy also fails closed at compile().
    let mut p = Policy::from_toml("[policy]\nname = \"prog\"\n").unwrap();
    p.siem = Some(SiemPolicy {
        backends: vec![],
        sources: vec!["s".into()],
        max_window: Some(60),
        max_rows: Some(10),
        scan_bytes: Some(1024),
    });
    assert!(matches!(
        p.compile(&StubResolver),
        Err(CompileError::InvalidSiem(_))
    ));
}

#[test]
fn compiled_siem_refuses_out_of_scope_queries_before_backend() {
    let p = Policy::from_toml(&with_siem(
        r#"
backends = ["loki-lab"]
sources = ["tetragon.process"]
max_window = "1h"
max_rows = 100
scan_bytes = "1MiB"
"#,
    ))
    .unwrap();
    let siem = p.compile_siem().unwrap().unwrap();

    let valid = TypedQuery {
        backend: "loki-lab".into(),
        source: "tetragon.process".into(),
        filters: vec![],
        window: QueryWindow::from_rfc3339("2026-12-09T12:00:00Z", "2026-12-09T13:00:00Z").unwrap(),
        limit: 100,
    };
    assert!(siem.check_query(&valid, 0).is_ok());
    assert!(siem.check_query(&valid, 1024 * 1024 - 1).is_ok());

    // Disallowed backend
    let mut bad = valid.clone();
    bad.backend = "other".into();
    assert!(matches!(
        siem.check_query(&bad, 0),
        Err(TelemetryError::CouldNotRun {
            reason: CouldNotRunKind::PolicyRefused { limit, .. }
        }) if limit == "backends"
    ));

    // Disallowed source
    let mut bad = valid.clone();
    bad.source = "tetragon.network".into();
    assert!(matches!(
        siem.check_query(&bad, 0),
        Err(TelemetryError::CouldNotRun {
            reason: CouldNotRunKind::PolicyRefused { limit, .. }
        }) if limit == "sources"
    ));

    // Window exceeds ceiling by 1 second (and by 1 nanosecond)
    let mut bad = valid.clone();
    bad.window =
        QueryWindow::from_rfc3339("2026-12-09T12:00:00Z", "2026-12-09T13:00:00.000000001Z")
            .unwrap();
    assert!(matches!(
        siem.check_query(&bad, 0),
        Err(TelemetryError::CouldNotRun {
            reason: CouldNotRunKind::PolicyRefused { limit, .. }
        }) if limit == "max_window"
    ));

    // Row cap: 0 and > max_rows both refused
    let mut bad = valid.clone();
    bad.limit = 0;
    assert!(matches!(
        siem.check_query(&bad, 0),
        Err(TelemetryError::CouldNotRun {
            reason: CouldNotRunKind::PolicyRefused { limit, .. }
        }) if limit == "max_rows"
    ));
    bad.limit = 101;
    assert!(matches!(
        siem.check_query(&bad, 0),
        Err(TelemetryError::CouldNotRun {
            reason: CouldNotRunKind::PolicyRefused { limit, .. }
        }) if limit == "max_rows"
    ));

    // Scan budget exhausted (>= scan_bytes)
    assert!(matches!(
        siem.check_query(&valid, 1024 * 1024),
        Err(TelemetryError::CouldNotRun {
            reason: CouldNotRunKind::PolicyRefused { limit, .. }
        }) if limit == "scan_bytes"
    ));
}

#[test]
fn siem_worker_scope_confines_egress_to_configured_backends_and_denies_writes() {
    let p = Policy::from_toml(&with_siem(
        "backends = [\"loki-lab\"]\nsources = [\"tetragon.process\"]",
    ))
    .unwrap();
    let worker = Path::new("/opt/bee/bin/bee");
    let endpoints = vec![HostPort::try_from("loki.lab.internal:3100".to_string()).unwrap()];

    let scope = p
        .compile_siem_worker_scope(&StubResolver, worker, &endpoints)
        .unwrap()
        .expect("worker scope compiled");
    assert!(scope.fs_write_default_deny);
    assert_eq!(scope.exec.len(), 1);
    assert_eq!(scope.exec[0].path, b"/opt/bee/bin/bee");
    assert_eq!(
        scope.net,
        vec![
            CompiledNet {
                addr: "10.10.0.5".parse().unwrap(),
                port: 3100
            },
            CompiledNet {
                addr: "10.10.0.6".parse().unwrap(),
                port: 3100
            }
        ]
    );

    // Empty endpoints fails closed when [policy.siem] is active.
    assert!(matches!(
        p.compile_siem_worker_scope(&StubResolver, worker, &[]),
        Err(CompileError::InvalidSiem(_))
    ));
}

#[test]
fn attenuation_enforces_subset_on_backends_sources_and_limits() {
    let parent = Policy::from_toml(&with_siem(
        r#"
backends   = ["loki-lab", "loki-secondary"]
sources    = ["tetragon.process", "tetragon.network"]
max_window = "2h"
max_rows   = 200
scan_bytes = "256MiB"
"#,
    ))
    .unwrap();

    // Exact or strict subset is accepted.
    let valid_child = Policy::from_toml(&with_siem(
        r#"
backends   = ["loki-lab"]
sources    = ["tetragon.process"]
max_window = "1h"
max_rows   = 100
scan_bytes = "128MiB"
"#,
    ))
    .unwrap();
    let derived = parent.derive(&R, valid_child).expect("subset accepted");
    let derived_siem = derived.siem.expect("siem preserved");
    assert_eq!(derived_siem.backends, vec!["loki-lab"]);
    assert_eq!(derived_siem.sources, vec!["tetragon.process"]);
    assert_eq!(derived_siem.max_window, Some(3600));
    assert_eq!(derived_siem.max_rows, Some(100));
    assert_eq!(derived_siem.scan_bytes, Some(128 * 1024 * 1024));

    // Omitting caps on child inherits parent's caps (never widens back to larger defaults).
    let caps_omitted = Policy::from_toml(&with_siem(
        "backends = [\"loki-lab\"]\nsources = [\"tetragon.process\"]",
    ))
    .unwrap();
    let derived = parent
        .derive(&R, caps_omitted)
        .expect("inherits parent caps");
    let ds = derived.siem.unwrap();
    assert_eq!(ds.max_window, Some(2 * 3600));
    assert_eq!(ds.max_rows, Some(200));
    assert_eq!(ds.scan_bytes, Some(256 * 1024 * 1024));

    // Omitting [policy.siem] entirely narrows to no telemetry access.
    let no_siem_child = Policy::from_toml("[policy]\nname = \"no-siem\"\n").unwrap();
    let derived = parent
        .derive(&R, no_siem_child)
        .expect("narrowing to none ok");
    assert!(derived.siem.is_none());

    // Parent without [policy.siem] rejects any child asking for it.
    let parent_none = Policy::from_toml("[policy]\nname = \"none\"\n").unwrap();
    let child_asks = Policy::from_toml(&with_siem(
        "backends = [\"loki-lab\"]\nsources = [\"tetragon.process\"]",
    ))
    .unwrap();
    let err = parent_none.derive(&R, child_asks).unwrap_err();
    assert_eq!(err.capability, "siem");

    // Backend outside parent rejected.
    let bad_backend = Policy::from_toml(&with_siem(
        "backends = [\"unknown\"]\nsources = [\"tetragon.process\"]",
    ))
    .unwrap();
    assert_eq!(
        parent.derive(&R, bad_backend).unwrap_err().capability,
        "siem.backends:unknown"
    );

    // Source outside parent rejected.
    let bad_source = Policy::from_toml(&with_siem(
        "backends = [\"loki-lab\"]\nsources = [\"k8s.audit\"]",
    ))
    .unwrap();
    assert_eq!(
        parent.derive(&R, bad_source).unwrap_err().capability,
        "siem.sources:k8s.audit"
    );

    // Window exceeding parent rejected.
    let bad_window = Policy::from_toml(&with_siem(
        "backends = [\"loki-lab\"]\nsources = [\"tetragon.process\"]\nmax_window = \"3h\"",
    ))
    .unwrap();
    assert_eq!(
        parent.derive(&R, bad_window).unwrap_err().capability,
        "siem.max_window"
    );

    // Rows exceeding parent rejected.
    let bad_rows = Policy::from_toml(&with_siem(
        "backends = [\"loki-lab\"]\nsources = [\"tetragon.process\"]\nmax_rows = 201",
    ))
    .unwrap();
    assert_eq!(
        parent.derive(&R, bad_rows).unwrap_err().capability,
        "siem.max_rows"
    );

    // Scan bytes exceeding parent rejected.
    let bad_scan = Policy::from_toml(&with_siem(
        "backends = [\"loki-lab\"]\nsources = [\"tetragon.process\"]\nscan_bytes = \"512MiB\"",
    ))
    .unwrap();
    assert_eq!(
        parent.derive(&R, bad_scan).unwrap_err().capability,
        "siem.scan_bytes"
    );
}
