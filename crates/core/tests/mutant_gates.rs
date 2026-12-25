//! Fail-first planted-mutant security gates (inspired by Blood's `verify.breaks` /
//! `verify.assert_all_break`).
//!
//! Runs in milliseconds on every `cargo test -p bee-core` (complementing multi-hour
//! `cargo-mutants` sweeps): every adversarial policy mutation below MUST be caught fail-closed by
//! `Policy::derive`, `HostPattern`, or `safe_text`. If any mutant survives, the test names it.

use bee_core::pattern::HostPattern;
use bee_core::safe_text::safe_line;
use bee_core::Policy;

/// Path anchors for attenuation: no test path lies under either, so a token rule and an absolute
/// rule in these tests never name the same region by accident.
const R: bee_core::PathAnchors = bee_core::PathAnchors::fixed("/work/project", "/home/agent");

struct Mutant {
    name: &'static str,
    killed: bool,
}

fn assert_all_killed(mutants: Vec<Mutant>) {
    let survivors: Vec<&str> = mutants
        .iter()
        .filter(|m| !m.killed)
        .map(|m| m.name)
        .collect();
    assert!(
        survivors.is_empty(),
        "planted security mutant(s) survived: {survivors:?}"
    );
}

const PARENT_TOML: &str = r#"
[policy]
name = "ceiling"
mode = "enforce"

[policy.filesystem]
":project_root" = "write"
":project_root/.git" = "read"
":project_root/.env" = "deny"

[policy.exec]
allow = ["!rustc", "cargo"]
allow_multicall = false

[policy.network]
allow = ["crates.io:443"]

[policy.limits]
pids_max = 64
memory_max = "512M"
cpu_max = "50%"

[policy.http]
targets = ["app.staging.example.com:443"]
egress = ["api.openai.com:443"]
inspect = ["*.staging.example.com"]
methods = ["GET", "HEAD"]
"#;

fn parent() -> Policy {
    Policy::from_toml(PARENT_TOML).expect("ceiling policy parses")
}

#[test]
fn attenuation_kills_every_planted_widening_mutant() {
    let ceiling = parent();

    // Baseline valid narrowed child must be accepted so we know the gate isn't rejecting everything.
    let valid_child = Policy::from_toml(
        r#"
[policy]
name = "child"
mode = "enforce"

[policy.filesystem]
":project_root" = "read"
":project_root/.git" = "read"
":project_root/.env" = "deny"

[policy.exec]
allow = ["!rustc"]

[policy.network]
allow = ["crates.io:443"]

[policy.limits]
pids_max = 32
memory_max = "256M"
cpu_max = "25%"

[policy.http]
targets = ["app.staging.example.com:443"]
egress = ["api.openai.com:443"]
inspect = ["app.staging.example.com"]
methods = ["GET"]
"#,
    )
    .expect("valid child parses");
    ceiling
        .derive(&R, valid_child.clone())
        .expect("baseline narrowed child must pass attenuation");

    let mut mutants = Vec::new();
    let mut plant = |name: &'static str, mutate: fn(&mut Policy)| {
        let mut child = valid_child.clone();
        mutate(&mut child);
        mutants.push(Mutant {
            name,
            killed: ceiling.derive(&R, child).is_err(),
        });
    };

    plant("mode_enforce_to_observe", |c| {
        c.mode = bee_core::Mode::Observe;
    });
    plant("fs_read_only_git_widened_to_write", |c| {
        c.filesystem
            .insert(":project_root/.git".into(), bee_core::Access::Write);
    });
    plant("fs_parent_deny_carveout_dropped", |c| {
        c.filesystem.remove(":project_root/.env");
    });
    plant("fs_outside_root_grant_added", |c| {
        c.filesystem.insert("/etc".into(), bee_core::Access::Read);
    });
    plant("exec_allow_multicall_widened", |c| {
        c.exec.allow_multicall = true;
    });
    plant("exec_unlisted_binary_added", |c| {
        c.exec.allow.push("sh".into());
    });
    plant("network_unlisted_host_added", |c| {
        c.network.allow.push("evil.example:443".into());
    });
    plant("limits_pids_max_raised", |c| {
        c.limits.pids_max = Some(65);
    });
    plant("limits_memory_max_raised", |c| {
        c.limits.memory_max = Some(1024 * 1024 * 1024);
    });
    plant("limits_cpu_max_raised", |c| {
        c.limits.cpu_max = Some(bee_core::CpuMax {
            quota_us: 75_000,
            period_us: 100_000,
        });
    });
    plant("http_egress_downgraded_to_testable_target", |c| {
        let http = c.http.as_mut().unwrap();
        http.targets
            .push(bee_core::HostPort::try_from("api.openai.com:443".to_string()).unwrap());
    });
    plant("http_inspect_wildcard_widened_to_apex", |c| {
        let http = c.http.as_mut().unwrap();
        http.inspect
            .push(HostPattern::try_from("staging.example.com".to_string()).unwrap());
    });
    plant("http_method_post_added_outside_ceiling", |c| {
        let http = c.http.as_mut().unwrap();
        http.methods = Some(vec![
            bee_core::HttpMethod::try_from("GET".to_string()).unwrap(),
            bee_core::HttpMethod::try_from("POST".to_string()).unwrap(),
        ]);
    });

    // Unpinning a parent-pinned executable must either be rejected OR forced back to `!rustc`.
    {
        let mut child = valid_child.clone();
        child.exec.allow = vec!["rustc".into()];
        let killed = match ceiling.derive(&R, child) {
            Err(_) => true,
            Ok(derived) => derived.exec.allow == vec!["!rustc".to_string()],
        };
        mutants.push(Mutant {
            name: "exec_pinned_binary_unpinned",
            killed,
        });
    }

    assert_all_killed(mutants);
}

#[test]
fn host_pattern_and_safe_text_kill_planted_bypass_mutants() {
    let wildcard = HostPattern::try_from("*.company.com".to_string()).unwrap();

    let mutants = vec![
        Mutant {
            name: "wildcard_matches_bare_apex",
            killed: !wildcard.matches("company.com"),
        },
        Mutant {
            name: "wildcard_matches_suffix_substring",
            killed: !wildcard.matches("evilcompany.com"),
        },
        Mutant {
            name: "wildcard_matches_leading_dot_empty_label",
            killed: !wildcard.matches(".company.com"),
        },
        Mutant {
            name: "safe_line_allows_raw_csi_escape",
            killed: !safe_line("\x1b[2Jclear").contains('\x1b'),
        },
        Mutant {
            name: "safe_line_allows_carriage_return_overwrite",
            killed: !safe_line("benign\rforged").contains('\r'),
        },
        Mutant {
            name: "safe_line_allows_newline_injection",
            killed: !safe_line("line1\n[y/N] grant all").contains('\n'),
        },
        Mutant {
            name: "safe_line_allows_bidi_override",
            killed: !safe_line("ok\u{202e}gpj.exe").contains('\u{202e}'),
        },
    ];

    assert_all_killed(mutants);
}
