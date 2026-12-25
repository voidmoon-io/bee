//! Test-only features (`test-support`, `vm-test`) must never reach a shipping build
//! (024 research R1, 019 T048).
//!
//! * `test-support` gives `Sandbox::Host` a scripted audit source that can fabricate kernel denials
//!   driving capability grants.
//! * `vm-test` compiles the proxy worker's `debug.connect` / `debug.read` control frames used to
//!   probe the proxy scope from inside VM matrix runs.
//!
//! A test-only feature reaches a shipping build in two ways, and both are guarded allowlist-style
//! across **every** workspace member manifest:
//!
//! * **Feature graph** — every feature in `[features]` outside `TEST_ONLY_FEATURES` (including
//!   `default`, `full`, `sec`, `intercept`, `release`, `dist`, and any future feature) must never
//!   transitively enable a test-only feature, locally or via `crate/vm-test`.
//! * **Feature unification** — no workspace member's shipping dependency tables (`[dependencies]`,
//!   `[build-dependencies]`, `[target.*]`, `[workspace.dependencies]`) may enable a test-only
//!   feature on any workspace crate.
//!
//! A runtime `cfg!` assertion is deliberately absent: a test can only observe the features *it* was
//! compiled with, which says nothing about the build that ships.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

/// Features that are strictly test-only and must never be reachable from any shipping feature set
/// or shipping dependency table.
const TEST_ONLY_FEATURES: &[&str] = &["test-support", "vm-test"];

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn manifest(path: &Path) -> toml::Table {
    let text = std::fs::read_to_string(path).unwrap_or_else(|e| panic!("read {path:?}: {e}"));
    text.parse()
        .unwrap_or_else(|e| panic!("parse {path:?}: {e}"))
}

/// Every feature entry `root` enables transitively: both local feature names (followed through
/// `[features]`) and external `crate/feature` directives (recorded verbatim so `comb/vm-test` etc.
/// cannot sneak past a local feature check).
fn closure(features: &toml::Table, root: &str) -> BTreeSet<String> {
    let mut seen = BTreeSet::new();
    let mut stack = vec![root.to_string()];
    while let Some(name) = stack.pop() {
        if !seen.insert(name.clone()) {
            continue;
        }
        let Some(list) = features.get(&name).and_then(|v| v.as_array()) else {
            continue;
        };
        for entry in list.iter().filter_map(|v| v.as_str()) {
            if entry.starts_with("dep:") {
                continue;
            }
            if entry.contains('/') {
                seen.insert(entry.to_string());
            } else {
                stack.push(entry.to_string());
            }
        }
    }
    seen
}

/// Returns `Some(test_only_name)` when `entry` names a test-only feature directly (`"vm-test"`) or
/// through a dependency feature edge (`"comb/vm-test"`, `"comb?/vm-test"`).
fn enabled_test_only_feature(entry: &str) -> Option<&'static str> {
    let feat = entry.rsplit('/').next().unwrap_or(entry);
    TEST_ONLY_FEATURES.iter().copied().find(|&f| f == feat)
}

/// Dependency tables that reach a shipping build: `[dependencies]` and `[build-dependencies]`, also
/// under `[target.*]`, plus `[workspace.dependencies]`. Dev-dependencies only reach test builds.
fn shipping_dep_tables(m: &toml::Table) -> Vec<(String, toml::Table)> {
    let mut out = Vec::new();
    let mut take = |label: String, t: Option<&toml::Value>| {
        if let Some(t) = t.and_then(|v| v.as_table()) {
            out.push((label, t.clone()));
        }
    };
    for key in ["dependencies", "build-dependencies"] {
        take(key.to_string(), m.get(key));
    }
    if let Some(targets) = m.get("target").and_then(|v| v.as_table()) {
        for (cfg, t) in targets {
            for key in ["dependencies", "build-dependencies"] {
                take(format!("target.{cfg}.{key}"), t.get(key));
            }
        }
    }
    if let Some(ws) = m.get("workspace").and_then(|v| v.as_table()) {
        take("workspace.dependencies".into(), ws.get("dependencies"));
    }
    out
}

/// `(table.dep -> feature)` for every shipping dependency on a workspace package in `packages`
/// that lists a test-only feature among its `features = [...]`.
fn shipping_deps_enabling_test_only(m: &toml::Table, packages: &BTreeSet<String>) -> Vec<String> {
    let mut hits = Vec::new();
    for (label, deps) in shipping_dep_tables(m) {
        for (name, spec) in deps {
            let Some(spec) = spec.as_table() else {
                continue; // `bee = "0.1"`: no features
            };
            let package = spec
                .get("package")
                .and_then(|v| v.as_str())
                .unwrap_or(&name);
            if !packages.contains(package) {
                continue;
            }
            if let Some(feats) = spec.get("features").and_then(|v| v.as_array()) {
                for f in feats.iter().filter_map(|x| x.as_str()) {
                    if let Some(bad) = enabled_test_only_feature(f) {
                        hits.push(format!("{label}.{name} ({bad})"));
                    }
                }
            }
        }
    }
    hits
}

/// The root manifest and every workspace member's.
fn workspace_manifests() -> Vec<(PathBuf, toml::Table)> {
    let root_path = root().join("Cargo.toml");
    let root_manifest = manifest(&root_path);
    let members: Vec<String> = root_manifest
        .get("workspace")
        .and_then(|w| w.get("members"))
        .and_then(|m| m.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    let mut out = vec![(root_path, root_manifest)];
    for member in members {
        assert!(
            !member.contains('*'),
            "workspace member glob {member:?}: expand it here so every member is checked"
        );
        let path = root().join(&member).join("Cargo.toml");
        let m = manifest(&path);
        out.push((path, m));
    }
    out
}

fn workspace_package_names(manifests: &[(PathBuf, toml::Table)]) -> BTreeSet<String> {
    manifests
        .iter()
        .filter_map(|(_, m)| {
            m.get("package")
                .and_then(|p| p.get("name"))
                .and_then(|n| n.as_str())
                .map(str::to_string)
        })
        .collect()
}

#[test]
fn no_shipping_feature_set_enables_test_support() {
    let manifests = workspace_manifests();
    assert!(manifests.len() > 1, "expected workspace members to check");

    // Verify every guarded test-only feature still exists somewhere in the workspace so a rename
    // cannot silently disarm this fence.
    let mut seen_test_only = BTreeSet::new();

    for (path, m) in &manifests {
        let Some(features) = m.get("features").and_then(|f| f.as_table()) else {
            continue;
        };
        for feat_name in features.keys() {
            if TEST_ONLY_FEATURES.contains(&feat_name.as_str()) {
                seen_test_only.insert(feat_name.as_str());
                continue;
            }
            let reached = closure(features, feat_name);
            let bad: Vec<&String> = reached
                .iter()
                .filter(|entry| enabled_test_only_feature(entry).is_some())
                .collect();
            assert!(
                bad.is_empty(),
                "{path:?}: shipping feature `{feat_name}` reaches test-only feature(s) {bad:?} \
                 (closure: {reached:?}); test-only features must never ship"
            );
        }
    }

    for &required in TEST_ONLY_FEATURES {
        assert!(
            seen_test_only.contains(required),
            "guard is checking test-only feature `{required}` that no longer exists in any workspace manifest — update or delete it"
        );
    }
}

#[test]
fn no_workspace_member_depends_on_bee_with_test_support() {
    let manifests = workspace_manifests();
    assert!(manifests.len() > 1, "expected workspace members to check");
    let packages = workspace_package_names(&manifests);
    for (path, m) in &manifests {
        let hits = shipping_deps_enabling_test_only(m, &packages);
        assert!(
            hits.is_empty(),
            "{path:?} enables a test-only feature in shipping dependencies ({hits:?}); \
             feature unification would compile it into workspace builds"
        );
    }
}

#[test]
fn closure_follows_feature_edges() {
    let features: toml::Table = toml::from_str(
        r#"
        default = ["a"]
        full = ["intercept", "comb/vm-test"]
        a = ["b", "dep:x", "other/feat"]
        b = ["test-support"]
        intercept = []
        test-support = []
        "#,
    )
    .unwrap();
    assert!(closure(&features, "default").contains("test-support"));
    let full = closure(&features, "full");
    assert!(
        full.iter()
            .any(|e| enabled_test_only_feature(e) == Some("vm-test")),
        "cross-crate `comb/vm-test` edge must be detected: {full:?}"
    );
}

#[test]
fn dependency_scan_finds_every_spelling() {
    let m: toml::Table = toml::from_str(
        r#"
        [dependencies]
        bee = { path = "..", features = ["test-support"] }
        comb = { path = "../comb", features = ["vm-test"] }
        [target.'cfg(unix)'.build-dependencies]
        renamed = { package = "bee", features = ["test-support"] }
        [dev-dependencies]
        bee = { path = "..", features = ["test-support", "vm-test"] }
        [workspace.dependencies]
        bee = { path = ".", features = ["intercept"] }
        "#,
    )
    .unwrap();
    let packages: BTreeSet<String> = ["bee", "comb"].into_iter().map(str::to_string).collect();
    assert_eq!(
        shipping_deps_enabling_test_only(&m, &packages),
        vec![
            "dependencies.bee (test-support)".to_string(),
            "dependencies.comb (vm-test)".to_string(),
            "target.cfg(unix).build-dependencies.renamed (test-support)".to_string(),
        ],
        "shipping tables are caught for both test-support and vm-test; dev-dependencies and other features are not"
    );
}
