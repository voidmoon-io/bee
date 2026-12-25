//! 019-http-intercept T022 — `[policy.http]` attenuation (Constitution II, data-model.md
//! §Attenuation rules).
//!
//! Soundness: no derived child is ever outside its parent on targets, egress, inspect,
//! insecure_upstream or limits. Completeness: a child built as a subset by construction is accepted.
//! Silence inherits: a child that omits `[policy.http]` gets the parent's, never "no limits".

use bee_core::policy::{HostPattern, HostPort, HttpLimits, HttpMethod, HttpPolicy};
use bee_core::Policy;
use proptest::prelude::*;

/// Path anchors for attenuation: no test path lies under either, so a token rule and an absolute
/// rule in these tests never name the same region by accident.
const R: bee_core::PathAnchors = bee_core::PathAnchors::fixed("/work/project", "/home/agent");

fn hp(host: &str, port: u16) -> HostPort {
    HostPort {
        host: host.into(),
        port,
    }
}

fn pat(s: &str) -> HostPattern {
    HostPattern::try_from(s.to_string()).unwrap()
}

fn policy(http: Option<HttpPolicy>) -> Policy {
    let mut p = Policy::from_toml("[policy]\nname = \"p\"\n").unwrap();
    p.http = http;
    p
}

fn parent_http() -> HttpPolicy {
    HttpPolicy {
        targets: vec![
            hp("a.test", 443),
            hp("b.app.test", 443),
            hp("10.0.0.5", 8080),
        ],
        egress: vec![hp("crates.io", 443)],
        inspect: vec![pat("*.app.test"), pat("a.test")],
        insecure_upstream: vec![pat("*.app.test")],
        methods: None,
        limits: HttpLimits {
            rps: 10,
            concurrency: 4,
            max_requests_per_run: 2000,
            max_body_bytes: 1 << 24,
            store_cap_bytes: 1 << 31,
            ..HttpLimits::default()
        },
    }
}

#[test]
fn an_absent_child_section_inherits_the_parents() {
    let parent = policy(Some(parent_http()));
    let derived = parent
        .derive(&R, policy(None))
        .expect("silence is a subset");
    assert_eq!(derived.http, Some(parent_http()));
}

#[test]
fn a_child_section_without_targets_cannot_drop_interception() {
    // Review of #21: a limits-only section used to be kept as-is, inactive, so the child compiled
    // with no proxy loopback rule and the parent's empty network list — open egress.
    let parent = policy(Some(parent_http()));
    let mut h = parent_http();
    h.targets.clear();
    assert!(parent.derive(&R, policy(Some(h))).is_err());
    let limits_only = HttpPolicy {
        limits: HttpLimits {
            rps: 1,
            ..parent_http().limits
        },
        ..HttpPolicy::default()
    };
    assert!(parent.derive(&R, policy(Some(limits_only))).is_err());
}

#[test]
fn a_child_cannot_add_http_under_a_parent_without_it() {
    let parent = policy(None);
    let child = policy(Some(HttpPolicy {
        targets: vec![hp("a.test", 443)],
        ..HttpPolicy::default()
    }));
    assert!(parent.derive(&R, child).is_err());
}

#[test]
fn a_wildcard_child_under_an_exact_parent_is_rejected() {
    let parent = policy(Some(parent_http()));
    let mut h = parent_http();
    h.inspect = vec![pat("*.a.test")];
    assert!(parent.derive(&R, policy(Some(h))).is_err());
}

#[test]
fn a_narrower_wildcard_is_covered() {
    let parent = policy(Some(parent_http()));
    let mut h = parent_http();
    h.inspect = vec![pat("*.x.app.test"), pat("x.app.test")];
    h.insecure_upstream = vec![pat("*.x.app.test")];
    assert!(parent.derive(&R, policy(Some(h))).is_ok());
}

#[test]
fn a_target_may_not_be_downgraded_from_egress_into_target() {
    // Egress hosts are reachable but never testable; a child may not promote one.
    let parent = policy(Some(parent_http()));
    let mut h = parent_http();
    h.targets.push(hp("crates.io", 443));
    assert!(parent.derive(&R, policy(Some(h))).is_err());
}

#[test]
fn a_child_may_move_an_uninspected_target_into_egress() {
    // Reaching without testing is less than testing — for a target the parent's proxy cannot read
    // either: nothing was checked on the way to it that an egress tunnel would skip.
    let parent = policy(Some(parent_http()));
    let mut h = parent_http();
    h.targets.retain(|t| t.host != "10.0.0.5");
    h.egress.push(hp("10.0.0.5", 8080));
    assert!(parent.derive(&R, policy(Some(h))).is_ok());
}

#[test]
fn a_child_may_not_move_an_inspected_target_into_egress() {
    // The parent decrypts `a.test`, so its methods, limits and record apply to every request. An
    // egress tunnel to the same host is opaque: the demotion would shed all three.
    let parent = policy(Some(parent_http()));
    let mut h = parent_http();
    h.targets.retain(|t| t.host != "a.test");
    h.inspect.retain(|p| p.to_string() != "a.test");
    h.egress.push(hp("a.test", 443));
    let e = parent
        .derive(&R, policy(Some(h)))
        .expect_err("an inspected target cannot become an opaque tunnel");
    assert!(e.to_string().contains("http.egress:a.test:443"), "{e}");

    // The same under a wildcard the parent inspects with.
    let mut h = parent_http();
    h.targets.retain(|t| t.host != "b.app.test");
    h.inspect.retain(|p| p.to_string() != "*.app.test");
    h.insecure_upstream.clear();
    h.egress.push(hp("b.app.test", 443));
    assert!(parent.derive(&R, policy(Some(h))).is_err());
}

#[test]
fn a_child_that_keeps_an_inspected_target_keeps_the_inspection() {
    // Naming the target and leaving `inspect` out is not a way past the method list: the parent's
    // pattern comes back, so the child's proxy still reads what the parent's would.
    let parent = policy(Some(parent_http()));
    let child = HttpPolicy {
        targets: vec![hp("a.test", 443), hp("10.0.0.5", 8080)],
        limits: parent_http().limits,
        ..HttpPolicy::default()
    };
    let derived = parent
        .derive(&R, policy(Some(child)))
        .expect("a subset of the targets");
    let http = derived.http.expect("kept");
    // Only what a kept target needs: `*.app.test` would match none of them, and the compiler
    // refuses an inspect pattern outside the targets.
    assert_eq!(http.inspect, vec![pat("a.test")]);

    // A wildcard the parent inspects with is re-added once, for every target it covers.
    let child = HttpPolicy {
        targets: vec![hp("b.app.test", 443)],
        limits: parent_http().limits,
        ..HttpPolicy::default()
    };
    let http = parent
        .derive(&R, policy(Some(child)))
        .expect("a subset of the targets")
        .http
        .expect("kept");
    assert_eq!(http.inspect, vec![pat("*.app.test")]);

    // A child that already inspects the target, by a narrower pattern, is left as written.
    let child = HttpPolicy {
        targets: vec![hp("b.app.test", 443)],
        inspect: vec![pat("b.app.test")],
        limits: parent_http().limits,
        ..HttpPolicy::default()
    };
    let http = parent
        .derive(&R, policy(Some(child)))
        .expect("covered by the parent's wildcard")
        .http
        .expect("kept");
    assert_eq!(http.inspect, vec![pat("b.app.test")]);
}

#[test]
fn higher_limits_are_rejected() {
    let parent = policy(Some(parent_http()));
    for bump in 0..7 {
        let mut h = parent_http();
        match bump {
            0 => h.limits.rps += 1,
            1 => h.limits.concurrency += 1,
            2 => h.limits.max_requests_per_run += 1,
            3 => h.limits.max_body_bytes += 1,
            4 => h.limits.store_cap_bytes += 1,
            5 => h.limits.connect_timeout_s += 1,
            _ => h.limits.response_timeout_s += 1,
        }
        assert!(parent.derive(&R, policy(Some(h))).is_err(), "bump {bump}");
    }
}

/// Review of #170: the upstream timeouts attenuate like every other limit. A child that declares
/// `[policy.http]` without repeating them asks for the defaults, and under a parent that set
/// tighter ones that is asking for more: refused by name, never silently granted.
#[test]
fn the_upstream_timeouts_attenuate_downward() {
    let mut tight = parent_http();
    tight.limits.connect_timeout_s = 5;
    tight.limits.response_timeout_s = 20;
    let parent = policy(Some(tight.clone()));

    // Silence about the whole section inherits the parent's timeouts.
    let derived = parent
        .derive(&R, policy(None))
        .expect("silence is a subset");
    let limits = derived.http.expect("inherited").limits;
    assert_eq!(
        (limits.connect_timeout_s, limits.response_timeout_s),
        (5, 20)
    );

    // A section that leaves the limits out means the defaults (15 s / 60 s): more than the parent.
    let silent_limits = HttpPolicy {
        limits: HttpLimits {
            connect_timeout_s: HttpLimits::default().connect_timeout_s,
            response_timeout_s: HttpLimits::default().response_timeout_s,
            ..tight.limits
        },
        ..tight.clone()
    };
    let e = parent
        .derive(&R, policy(Some(silent_limits)))
        .expect_err("the defaults exceed the parent's timeouts");
    assert!(e.to_string().contains("connect_timeout_s"), "{e}");

    let mut longer_wait = tight.clone();
    longer_wait.limits.response_timeout_s = 21;
    let e = parent
        .derive(&R, policy(Some(longer_wait)))
        .expect_err("a child cannot wait longer than its parent");
    assert!(e.to_string().contains("response_timeout_s"), "{e}");

    // Shorter is a narrowing, and is kept as asked.
    let mut shorter = tight.clone();
    shorter.limits.connect_timeout_s = 2;
    shorter.limits.response_timeout_s = 10;
    let derived = parent
        .derive(&R, policy(Some(shorter)))
        .expect("≤ the parent");
    let limits = derived.http.expect("kept").limits;
    assert_eq!(
        (limits.connect_timeout_s, limits.response_timeout_s),
        (2, 10)
    );
}

#[test]
fn undecidable_containment_is_rejected() {
    // A child pattern the parent can neither be shown to cover nor not to cover is refused. An
    // exact parent name never covers a wildcard, and wildcards over unrelated suffixes are disjoint.
    let parent = policy(Some(parent_http()));
    let mut h = parent_http();
    h.inspect = vec![pat("*.test")];
    assert!(parent.derive(&R, policy(Some(h))).is_err());
}

// ── properties ──────────────────────────────────────────────────────────────────────────────────

const HOSTS: &[&str] = &[
    "a.test",
    "b.test",
    "c.app.test",
    "d.app.test",
    "10.0.0.1",
    "10.0.0.2",
];

fn pool() -> Vec<HostPort> {
    let mut v = Vec::new();
    for h in HOSTS {
        for port in [80u16, 443] {
            v.push(hp(h, port));
        }
    }
    v
}

fn subset_of(v: &[HostPort]) -> impl Strategy<Value = Vec<HostPort>> {
    let v = v.to_vec();
    prop::collection::vec(any::<bool>(), v.len()).prop_map(move |keep| {
        v.iter()
            .zip(keep)
            .filter(|(_, k)| *k)
            .map(|(h, _)| h.clone())
            .collect()
    })
}

fn limits_le(p: HttpLimits) -> impl Strategy<Value = HttpLimits> {
    (
        1..=p.rps,
        1..=p.concurrency,
        1..=p.max_requests_per_run,
        1..=p.max_body_bytes,
        1..=p.store_cap_bytes,
    )
        .prop_map(
            |(rps, concurrency, max_requests_per_run, max_body_bytes, store_cap_bytes)| {
                HttpLimits {
                    rps,
                    concurrency,
                    max_requests_per_run,
                    max_body_bytes,
                    store_cap_bytes,
                    ..HttpLimits::default()
                }
            },
        )
}

fn parent_of(targets: Vec<HostPort>, egress: Vec<HostPort>) -> HttpPolicy {
    HttpPolicy {
        targets,
        egress,
        inspect: vec![],
        insecure_upstream: vec![],
        methods: None,
        limits: HttpLimits::default(),
    }
}

proptest! {
    #[test]
    fn a_subset_by_construction_is_accepted(
        (parent_t, child_t, limits) in subset_of(&pool()).prop_flat_map(|pt| {
            let pt2 = pt.clone();
            (Just(pt), subset_of(&pt2), limits_le(HttpLimits::default()))
        })
    ) {
        // An empty child list under an active parent would switch interception off; refused by design.
        prop_assume!(parent_t.is_empty() || !child_t.is_empty());
        let parent = policy(Some(parent_of(parent_t, vec![])));
        let child = policy(Some(HttpPolicy { targets: child_t, limits, ..HttpPolicy::default() }));
        prop_assert!(parent.derive(&R, child).is_ok());
    }

    #[test]
    fn a_target_outside_the_parent_is_rejected(
        parent_t in subset_of(&pool()),
        extra in 0usize..12,
    ) {
        let all = pool();
        let outside = all[extra].clone();
        prop_assume!(!parent_t.contains(&outside));
        let parent = policy(Some(parent_of(parent_t.clone(), vec![])));
        let mut child_t = parent_t;
        child_t.push(outside);
        let child = policy(Some(HttpPolicy { targets: child_t, ..HttpPolicy::default() }));
        prop_assert!(parent.derive(&R, child).is_err());
    }

    /// Whatever a child asks for, the effective policy `derive` hands back is inside the parent on
    /// every `[policy.http]` dimension — the property the ceiling check in US3 relies on (SC-010).
    #[test]
    fn no_derived_policy_is_outside_its_parent(
        parent_t in subset_of(&pool()),
        parent_e in subset_of(&pool()),
        child_t in subset_of(&pool()),
        child_e in subset_of(&pool()),
        child_limits in limits_le(HttpLimits { rps: 20, concurrency: 8, max_requests_per_run: 4000, max_body_bytes: 1 << 25, store_cap_bytes: 1 << 32, ..HttpLimits::default() }),
        child_absent in any::<bool>(),
    ) {
        let parent_e: Vec<HostPort> = parent_e.into_iter().filter(|e| !parent_t.iter().any(|t| t.host == e.host)).collect();
        let parent_h = parent_of(parent_t, parent_e);
        let parent = policy(Some(parent_h.clone()));
        let child = if child_absent {
            policy(None)
        } else {
            policy(Some(HttpPolicy { targets: child_t, egress: child_e, limits: child_limits, ..HttpPolicy::default() }))
        };
        if let Ok(d) = parent.derive(&R, child) {
            let h = d.http.expect("a derived child under an http parent always has http");
            // Interception, once on, stays on: an inactive child compiles with open egress.
            prop_assert!(!parent_h.is_active() || h.is_active());
            for t in &h.targets {
                prop_assert!(parent_h.targets.contains(t));
            }
            for e in &h.egress {
                prop_assert!(parent_h.egress.contains(e) || parent_h.targets.contains(e));
            }
            let (c, p) = (&h.limits, &parent_h.limits);
            prop_assert!(c.rps <= p.rps && c.concurrency <= p.concurrency);
            prop_assert!(c.max_requests_per_run <= p.max_requests_per_run);
            prop_assert!(c.max_body_bytes <= p.max_body_bytes && c.store_cap_bytes <= p.store_cap_bytes);
        }
    }

    /// What the parent's proxy reads, the child's reads too: whatever a child says about `inspect`
    /// and `egress`, every target it ends up with that the parent decrypts is decrypted, and no
    /// host the parent decrypts is reachable as an opaque tunnel.
    #[test]
    fn no_derived_policy_sheds_the_parents_inspection(
        parent_t in subset_of(&pool()),
        inspected in prop::collection::vec(any::<bool>(), HOSTS.len()),
        wildcard in any::<bool>(),
        child_t in subset_of(&pool()),
        child_e in subset_of(&pool()),
        child_inspects in any::<bool>(),
    ) {
        let mut parent_h = parent_of(parent_t, vec![]);
        for (host, on) in HOSTS.iter().zip(inspected) {
            if on && parent_h.targets.iter().any(|t| t.host == *host) {
                parent_h.inspect.push(pat(host));
            }
        }
        if wildcard && parent_h.targets.iter().any(|t| t.host.ends_with(".app.test")) {
            parent_h.inspect.push(pat("*.app.test"));
        }
        let parent = policy(Some(parent_h.clone()));
        let inspect = if child_inspects { parent_h.inspect.clone() } else { vec![] };
        let child = policy(Some(HttpPolicy { targets: child_t, egress: child_e, inspect, ..HttpPolicy::default() }));
        if let Ok(d) = parent.derive(&R, child) {
            let h = d.http.expect("a derived child under an http parent always has http");
            for t in &h.targets {
                if parent_h.inspect.iter().any(|p| p.matches(&t.host)) {
                    prop_assert!(h.inspect.iter().any(|p| p.matches(&t.host)), "{t} lost its inspection");
                }
            }
            for e in &h.egress {
                prop_assert!(!parent_h.inspect.iter().any(|p| p.matches(&e.host)), "{e} is inspected by the parent");
            }
            // Re-added patterns are the parent's own, so the child is still inside it.
            for p in &h.inspect {
                prop_assert!(parent_h.inspect.contains(p));
            }
        }
    }
}

// ── harness-factory 09: request methods ─────────────────────────────────────────────────────────

fn methods(ms: &[&str]) -> Option<Vec<HttpMethod>> {
    Some(
        ms.iter()
            .map(|m| HttpMethod::try_from(m.to_string()).unwrap())
            .collect(),
    )
}

fn with_methods(ms: Option<Vec<HttpMethod>>) -> HttpPolicy {
    HttpPolicy {
        methods: ms,
        ..parent_http()
    }
}

#[test]
fn methods_default_to_the_safe_ones_and_parse_upper_cased() {
    let p =
        Policy::from_toml("[policy]\nname = \"p\"\n[policy.http]\ntargets = [\"a.test:443\"]\n")
            .unwrap();
    let h = p.http.unwrap();
    assert_eq!(h.methods, None, "absent stays absent");
    assert_eq!(Some(h.methods()), methods(&["GET", "HEAD", "OPTIONS"]));

    let p = Policy::from_toml(
        "[policy]\nname = \"p\"\n[policy.http]\ntargets = [\"a.test:443\"]\nmethods = [\"get\", \"POST\"]\n",
    )
    .unwrap();
    assert_eq!(p.http.unwrap().methods, methods(&["GET", "POST"]));

    for bad in ["\"\"", "\"GE T\"", "\"POST\\r\\n\""] {
        let toml = format!(
            "[policy]\nname = \"p\"\n[policy.http]\ntargets = [\"a.test:443\"]\nmethods = [{bad}]\n"
        );
        assert!(Policy::from_toml(&toml).is_err(), "{bad} must not parse");
    }
}

#[test]
fn a_child_cannot_list_a_method_its_parent_does_not_allow() {
    // The parent lists none, so it allows the default: POST is a widening.
    let parent = policy(Some(parent_http()));
    let err = parent
        .derive(&R, policy(Some(with_methods(methods(&["GET", "POST"])))))
        .unwrap_err();
    assert!(err.to_string().contains("http.methods:POST"), "{err}");

    // A narrower list is a subset.
    let child = parent
        .derive(&R, policy(Some(with_methods(methods(&["GET"])))))
        .unwrap();
    assert_eq!(child.http.unwrap().methods, methods(&["GET"]));

    // Under a parent that allows POST, a child may ask for it.
    let parent = policy(Some(with_methods(methods(&["GET", "HEAD", "POST"]))));
    let child = parent
        .derive(&R, policy(Some(with_methods(methods(&["POST"])))))
        .unwrap();
    assert_eq!(child.http.unwrap().methods, methods(&["POST"]));
}

#[test]
fn a_child_section_without_methods_gets_the_default_never_the_parents_wider_list() {
    // The operator's ceiling allows DELETE; a project policy that names its own `[policy.http]` but
    // no methods gets the default — DELETE stays a grant to be consented to.
    let parent = policy(Some(with_methods(methods(&[
        "GET", "HEAD", "OPTIONS", "DELETE",
    ]))));
    let child = parent.derive(&R, policy(Some(parent_http()))).unwrap();
    let h = child.http.unwrap();
    assert_eq!(h.methods, None);
    assert!(!h.methods().iter().any(|m| m.as_str() == "DELETE"));

    // A parent narrower than the default narrows the child's default too.
    let parent = policy(Some(with_methods(methods(&["GET"]))));
    let child = parent.derive(&R, policy(Some(parent_http()))).unwrap();
    assert_eq!(child.http.unwrap().methods, methods(&["GET"]));
}

#[test]
fn an_absent_child_section_inherits_the_parents_methods() {
    let parent = policy(Some(with_methods(methods(&["GET", "POST"]))));
    let child = parent.derive(&R, policy(None)).unwrap();
    assert_eq!(child.http.unwrap().methods, methods(&["GET", "POST"]));
}
