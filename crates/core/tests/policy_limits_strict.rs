//! Tests for Wave 3 Slice 3B:
//! - `[policy.limits]` parsing, validation, round-tripping, and attenuation (unit + proptest)
//! - `f033` strict policy deserialization (`#[serde(deny_unknown_fields)]`)

use bee_core::{CpuMax, Policy, PolicyError, ResourceLimits};
use proptest::prelude::*;

fn p(toml: &str) -> Policy {
    Policy::from_toml(toml).expect("valid policy")
}

// ---------------------------------------------------------------------------
// f033: strict deserialization (deny_unknown_fields on every policy table)
// ---------------------------------------------------------------------------

#[test]
fn rejects_unknown_fields_in_every_policy_section() {
    let cases = [
        ("top-level", "[policy]\nname = \"t\"\n[polcy]\nfoo = 1\n"),
        ("policy", "[policy]\nname = \"t\"\nunknown_key = true\n"),
        (
            "policy.defaults",
            "[policy]\nname = \"t\"\n[policy.defaults]\ndeny_all = true\n",
        ),
        (
            "policy.exec",
            "[policy]\nname = \"t\"\n[policy.exec]\nallow = [\"git\"]\ndeny = [\"rm\"]\n",
        ),
        (
            "policy.network",
            "[policy]\nname = \"t\"\n[policy.network]\nallow = [\"crates.io:443\"]\nblock = []\n",
        ),
        (
            "policy.exfiltration",
            "[policy]\nname = \"t\"\n[policy.exfiltration]\nenabled = false\nextra = 1\n",
        ),
        (
            "policy.limits",
            "[policy]\nname = \"t\"\n[policy.limits]\npids_max = 16\ndisk_max = \"1G\"\n",
        ),
    ];

    for (section, toml) in cases {
        let err = Policy::from_toml(toml).unwrap_err();
        assert!(
            matches!(err, PolicyError::Toml(_)),
            "{section}: expected PolicyError::Toml, got {err:?}"
        );
    }
}

// ---------------------------------------------------------------------------
// [policy.limits] parsing, formatting, validation, and round-tripping
// ---------------------------------------------------------------------------

#[test]
fn parses_memory_max_integer_and_human_units() {
    let cases = [
        ("536870912", 536_870_912u64),
        ("\"512M\"", 512 * 1024 * 1024),
        ("\"512MiB\"", 512 * 1024 * 1024),
        ("\"1G\"", 1024 * 1024 * 1024),
        ("\"1GiB\"", 1024 * 1024 * 1024),
        ("\"256K\"", 256 * 1024),
        ("\"256KiB\"", 256 * 1024),
        ("\"4096B\"", 4096),
    ];

    for (raw, expected) in cases {
        let toml = format!("[policy]\nname = \"t\"\n[policy.limits]\nmemory_max = {raw}\n");
        let pol = p(&toml);
        assert_eq!(pol.limits.memory_max, Some(expected), "raw={raw}");
    }
}

#[test]
fn parses_cpu_max_quota_period_and_percentage_and_displays_cgroup_format() {
    let pol1 = p("[policy]\nname = \"t\"\n[policy.limits]\ncpu_max = \"50000 100000\"\n");
    assert_eq!(
        pol1.limits.cpu_max,
        Some(CpuMax {
            quota_us: 50_000,
            period_us: 100_000,
        })
    );
    assert_eq!(pol1.limits.cpu_max.unwrap().to_string(), "50000 100000");

    let pol2 = p("[policy]\nname = \"t\"\n[policy.limits]\ncpu_max = \"50%\"\n");
    assert_eq!(
        pol2.limits.cpu_max,
        Some(CpuMax {
            quota_us: 50_000,
            period_us: 100_000,
        })
    );

    let pol3 = p("[policy]\nname = \"t\"\n[policy.limits]\ncpu_max = \"200%\"\n");
    assert_eq!(
        pol3.limits.cpu_max,
        Some(CpuMax {
            quota_us: 200_000,
            period_us: 100_000,
        })
    );
    assert_eq!(pol3.limits.cpu_max.unwrap().to_string(), "200000 100000");
}

#[test]
fn rejects_invalid_and_zero_limits() {
    let invalid = [
        "[policy]\nname = \"t\"\n[policy.limits]\npids_max = 0\n",
        "[policy]\nname = \"t\"\n[policy.limits]\nmemory_max = 0\n",
        "[policy]\nname = \"t\"\n[policy.limits]\nmemory_max = \"0M\"\n",
        "[policy]\nname = \"t\"\n[policy.limits]\nmemory_max = -1\n",
        "[policy]\nname = \"t\"\n[policy.limits]\nmemory_max = \"512Z\"\n",
        "[policy]\nname = \"t\"\n[policy.limits]\nmemory_max = \"\"\n",
        "[policy]\nname = \"t\"\n[policy.limits]\ncpu_max = \"500 100000\"\n",
        "[policy]\nname = \"t\"\n[policy.limits]\ncpu_max = \"50000 500\"\n",
        "[policy]\nname = \"t\"\n[policy.limits]\ncpu_max = \"0%\"\n",
        "[policy]\nname = \"t\"\n[policy.limits]\ncpu_max = \"max 100000\"\n",
        "[policy]\nname = \"t\"\n[policy.limits]\ncpu_max = \"50000\"\n",
    ];
    for toml in invalid {
        assert!(
            Policy::from_toml(toml).is_err(),
            "expected parse/validation failure for:\n{toml}"
        );
    }
}

#[test]
fn limits_survive_toml_serialization_roundtrip() {
    let pol = p(r#"
[policy]
name = "rt"
[policy.limits]
pids_max = 32
memory_max = "512MiB"
cpu_max = "75%"
"#);
    let serialized = toml::to_string(&pol).unwrap();
    let restored: Policy = toml::from_str(&serialized).unwrap();
    assert_eq!(restored.limits, pol.limits);
}

// ---------------------------------------------------------------------------
// [policy.limits] attenuation
// ---------------------------------------------------------------------------

#[test]
fn child_omitting_limits_inherits_parents() {
    let parent = p(r#"
[policy]
name = "p"
[policy.limits]
pids_max = 64
memory_max = "1GiB"
cpu_max = "100%"
"#);
    let child = p("[policy]\nname = \"c\"\n");
    let derived = parent.derive(child).unwrap();
    assert_eq!(derived.limits, parent.limits);
}

#[test]
fn child_can_add_limits_when_parent_has_none() {
    let parent = p("[policy]\nname = \"p\"\n");
    let child = p(r#"
[policy]
name = "c"
[policy.limits]
pids_max = 16
memory_max = "256M"
cpu_max = "50%"
"#);
    let derived = parent.derive(child.clone()).unwrap();
    assert_eq!(derived.limits, child.limits);
}

#[test]
fn child_exceeding_parent_limits_is_rejected_naming_the_field() {
    let parent = p(r#"
[policy]
name = "p"
[policy.limits]
pids_max = 32
memory_max = "512M"
cpu_max = "50%"
"#);

    let bad_pids = p("[policy]\nname = \"c\"\n[policy.limits]\npids_max = 33\n");
    let err = parent.derive(bad_pids).unwrap_err();
    assert_eq!(err.capability, "limits.pids_max");

    let bad_mem = p("[policy]\nname = \"c\"\n[policy.limits]\nmemory_max = \"513M\"\n");
    let err = parent.derive(bad_mem).unwrap_err();
    assert_eq!(err.capability, "limits.memory_max");

    // 51000 / 100000 > 50000 / 100000
    let bad_cpu = p("[policy]\nname = \"c\"\n[policy.limits]\ncpu_max = \"51000 100000\"\n");
    let err = parent.derive(bad_cpu).unwrap_err();
    assert_eq!(err.capability, "limits.cpu_max");

    // Different period, higher ratio: 30000 / 50000 (60%) > 50000 / 100000 (50%)
    let bad_cpu_ratio = p("[policy]\nname = \"c\"\n[policy.limits]\ncpu_max = \"30000 50000\"\n");
    let err = parent.derive(bad_cpu_ratio).unwrap_err();
    assert_eq!(err.capability, "limits.cpu_max");
}

#[test]
fn cpu_max_exact_ratio_cross_multiplication_accepts_equal_or_lower_and_handles_large_values() {
    let parent = p("[policy]\nname = \"p\"\n[policy.limits]\ncpu_max = \"50000 100000\"\n");

    // Equivalent ratio: 25000 / 50000 == 50%
    let eq_ratio = p("[policy]\nname = \"c\"\n[policy.limits]\ncpu_max = \"25000 50000\"\n");
    assert!(parent.derive(eq_ratio).is_ok());

    // Stricter ratio: 24999 / 50000 < 50%
    let lower_ratio = p("[policy]\nname = \"c\"\n[policy.limits]\ncpu_max = \"24999 50000\"\n");
    assert!(parent.derive(lower_ratio).is_ok());

    // Values that would overflow u64 multiplication must not panic or miscompare (uses u128).
    let mut huge_parent = p("[policy]\nname = \"p\"\n");
    huge_parent.limits.cpu_max = Some(CpuMax {
        quota_us: u64::MAX / 2,
        period_us: u64::MAX,
    });
    let mut huge_child_ok = p("[policy]\nname = \"c\"\n");
    huge_child_ok.limits.cpu_max = Some(CpuMax {
        quota_us: u64::MAX / 4,
        period_us: u64::MAX,
    });
    assert!(huge_parent.derive(huge_child_ok).is_ok());

    let mut huge_child_bad = p("[policy]\nname = \"c\"\n");
    huge_child_bad.limits.cpu_max = Some(CpuMax {
        quota_us: u64::MAX,
        period_us: u64::MAX,
    });
    assert!(huge_parent.derive(huge_child_bad).is_err());
}

fn arb_cpu() -> impl Strategy<Value = Option<CpuMax>> {
    prop::option::of(
        (1_000u64..=1_000_000, 1_000u64..=1_000_000).prop_map(|(q, p)| CpuMax {
            quota_us: q,
            period_us: p,
        }),
    )
}

fn arb_limits() -> impl Strategy<Value = ResourceLimits> {
    (
        prop::option::of(1u64..=10_000),
        prop::option::of(1u64..=1_000_000_000),
        arb_cpu(),
    )
        .prop_map(|(pids_max, memory_max, cpu_max)| ResourceLimits {
            pids_max,
            memory_max,
            cpu_max,
        })
}

proptest! {
    #[test]
    fn derived_limits_never_exceed_parent_and_never_drop_parent_caps(
        parent_limits in arb_limits(),
        child_limits in arb_limits(),
    ) {
        let mut parent = p("[policy]\nname = \"p\"\n");
        parent.limits = parent_limits;
        let mut child = p("[policy]\nname = \"c\"\n");
        child.limits = child_limits;

        let pids_ok = match (parent_limits.pids_max, child_limits.pids_max) {
            (Some(pl), Some(cl)) => cl <= pl,
            _ => true,
        };
        let mem_ok = match (parent_limits.memory_max, child_limits.memory_max) {
            (Some(pl), Some(cl)) => cl <= pl,
            _ => true,
        };
        let cpu_ok = match (parent_limits.cpu_max, child_limits.cpu_max) {
            (Some(pl), Some(cl)) => {
                (cl.quota_us as u128) * (pl.period_us as u128)
                    <= (pl.quota_us as u128) * (cl.period_us as u128)
            }
            _ => true,
        };
        let expected_ok = pids_ok && mem_ok && cpu_ok;

        match parent.derive(child) {
            Ok(derived) => {
                prop_assert!(expected_ok, "accepted wider limits: parent={parent_limits:?}, child={child_limits:?}");
                // Effective limits must always preserve parent caps and stay <= parent.
                if let Some(pl) = parent_limits.pids_max {
                    prop_assert!(derived.limits.pids_max.is_some_and(|dl| dl <= pl));
                }
                if let Some(pl) = parent_limits.memory_max {
                    prop_assert!(derived.limits.memory_max.is_some_and(|dl| dl <= pl));
                }
                if let Some(pl) = parent_limits.cpu_max {
                    let ok = derived.limits.cpu_max.is_some_and(|dl| {
                        (dl.quota_us as u128) * (pl.period_us as u128)
                            <= (pl.quota_us as u128) * (dl.period_us as u128)
                    });
                    prop_assert!(ok);
                }
            }
            Err(_) => {
                prop_assert!(!expected_ok, "rejected valid subset limits: parent={parent_limits:?}, child={child_limits:?}");
            }
        }
    }
}
