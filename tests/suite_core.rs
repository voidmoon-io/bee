//! Consolidated integration test binary `core`.
//!
//! Grouping integration test modules by feature gate avoids linking one multi-hundred-MB
//! executable per `tests/*.rs` file (with `autotests = false` in `Cargo.toml`).

#[path = "support/env_lock.rs"]
mod env_lock;
#[path = "support/fixtures.rs"]
mod fixtures;
#[cfg(all(feature = "intercept", feature = "test-support"))]
#[path = "support/harness.rs"]
mod harness;

#[cfg(feature = "astgrep-rust")]
mod astgrep_tool;
mod background_jobs;
mod batch;
#[cfg(unix)]
mod binary_replaced;
mod cache_hot_compaction;
mod circuit_breaker;
mod codemode_batch_chunks;
mod cold_readers;
mod command_surface;
mod concurrent;
mod context_budget;
mod context_contributors;
mod core_deps_guard;
mod cred_isolation;
mod ctf;
mod decision_tools;
mod declarative_workflows;
mod delegation;
mod descendant_cleanup;
mod durable_sessions;
mod dynamic_grants;
mod episode_loop;
mod exec_policy_warnings;
mod fail_closed;
mod fail_closed_tools;
mod failover_and_parking;
mod fetch_tool;
mod file_tools;
mod forge_codemode;
mod forge_live;
mod git_push_hardening;
#[cfg(feature = "gitlog")]
mod gitlog_tool;
mod guidance;
mod hardening;
mod harness_state;
mod hooks_enforcement;
mod http_policy;
mod interpreter_discipline;
#[cfg(target_os = "linux")]
mod landlock_delegation;
mod lessons_digest;
mod live_smoke;
mod mcp_dep_boundary;
mod metrics_steps;
mod panel_replay;
mod parallel_tools;
mod phase6_ergonomics;
mod plugins;
mod qol_recovery_and_host_subagents;
mod refine_workflow;
mod refusal_routing;
mod repl_command;
mod revision_and_batch_edits;
mod rlm_inference;
mod run_command;
mod search_tool;
mod shipped_skills;
mod skills_episode;
mod status_grid;
#[cfg(feature = "tui")]
mod status_indicator;
mod subprocess_plugins;
mod test_support_absent;
mod theme;
mod tool_create;
mod tool_output_framing;
mod tool_surface;
mod trigger_workflows;
#[cfg(feature = "tui")]
mod tui_fallback;
#[cfg(feature = "tui")]
mod tui_paint_latency;
#[cfg(feature = "tui")]
mod tui_restore;
mod validate;
mod visual_typescript_api;
mod wakeups;
mod webhook_ingress;
mod workspace_snapshots;
mod zword;

/// Guard against orphan integration test files when `autotests = false` is set in `Cargo.toml`.
///
/// Every `tests/*.rs` file must either be a `[[test]]` entrypoint in `Cargo.toml` or be declared
/// as a `mod <stem>;` in one of `tests/suite_*.rs`. Without this check, adding a new `tests/foo.rs`
/// file and forgetting to register it would silently skip the test.
#[test]
fn all_integration_test_files_are_registered() {
    use std::collections::BTreeSet;
    use std::path::Path;

    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let tests_dir = root.join("tests");

    let mut registered = BTreeSet::new();

    // Entrypoints listed directly as `[[test]]` paths in Cargo.toml.
    let manifest = std::fs::read_to_string(root.join("Cargo.toml")).expect("read Cargo.toml");
    for line in manifest.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("path = \"tests/") {
            if let Some(file) = rest.strip_suffix('"') {
                registered.insert(file.to_string());
            }
        }
    }

    // Modules included from `tests/suite_*.rs`.
    for entry in std::fs::read_dir(&tests_dir).expect("read tests/") {
        let path = entry.expect("dir entry").path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if name.starts_with("suite_") && name.ends_with(".rs") {
            let src = std::fs::read_to_string(&path).expect("read suite file");
            for line in src.lines() {
                let trimmed = line.trim();
                if let Some(rest) = trimmed.strip_prefix("mod ") {
                    if let Some(stem) = rest.strip_suffix(';') {
                        registered.insert(format!("{stem}.rs"));
                    }
                }
            }
        }
    }

    let mut orphans = Vec::new();
    for entry in std::fs::read_dir(&tests_dir).expect("read tests/") {
        let path = entry.expect("dir entry").path();
        if !path.is_file() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if name.ends_with(".rs") && !registered.contains(name) {
            orphans.push(name.to_string());
        }
    }

    assert!(
        orphans.is_empty(),
        "unregistered integration test files in tests/ (add `mod <stem>;` to the appropriate tests/suite_*.rs): {orphans:?}"
    );
}
