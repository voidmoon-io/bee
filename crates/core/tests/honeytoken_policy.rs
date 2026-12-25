//! Unit tests for `[policy.honeytoken]` parsing, structural validation, and attenuation.

use bee_core::honeytoken::HoneytokenKind;
use bee_core::Policy;

/// Path anchors for attenuation: no test path lies under either, so a token rule and an absolute
/// rule in these tests never name the same region by accident.
const R: bee_core::PathAnchors = bee_core::PathAnchors::fixed("/work/project", "/home/agent");

fn parent_policy() -> Policy {
    Policy::from_toml(
        r#"
[policy]
name = "parent-purple"
mode = "enforce"

[policy.honeytoken]
allowed_paths = [":project_root/decoys", "/tmp/honey"]
allowed_kinds = ["http_canary", "dns_canary", "env_credential", "aws_credential"]
callback_base_url = "https://canary.example.test/eng"
canary_domain = "canary.example.test"
max_active = 10
allow_http_listener = true
"#,
    )
    .expect("valid parent policy")
}

#[test]
fn parses_and_validates_honeytoken_policy() {
    let p = parent_policy();
    let ht = p.honeytoken.as_ref().expect("honeytoken section");
    assert_eq!(ht.effective_max_active(), 10);
    assert!(ht.kind_allowed(HoneytokenKind::HttpCanary));
    assert!(!ht.kind_allowed(HoneytokenKind::SshKey));
    assert!(ht.path_allowed(":project_root/decoys/.env", None));
    assert!(ht.path_allowed("/work/app/decoys/.env", Some("/work/app")));
    assert!(!ht.path_allowed("/work/app/decoys/../etc/passwd", Some("/work/app")));
    assert!(!ht.path_allowed("/etc/passwd", Some("/work/app")));
    assert!(!ht.path_allowed("/tmp/honey2/file", None));
    assert!(ht.path_allowed("/tmp/honey/file", None));
}

#[test]
fn rejects_empty_or_malformed_honeytoken_policy() {
    assert!(Policy::from_toml(
        r#"
[policy]
name = "empty-ht"
[policy.honeytoken]
"#
    )
    .is_err());

    assert!(Policy::from_toml(
        r#"
[policy]
name = "zero-max"
[policy.honeytoken]
callback_base_url = "https://canary.example.test"
max_active = 0
"#
    )
    .is_err());

    assert!(Policy::from_toml(
        r#"
[policy]
name = "traversal-path"
[policy.honeytoken]
allowed_paths = ["/tmp/honey/../etc"]
"#
    )
    .is_err());

    assert!(Policy::from_toml(
        r#"
[policy]
name = "bad-url"
[policy.honeytoken]
callback_base_url = "ftp://canary.example.test"
"#
    )
    .is_err());

    assert!(Policy::from_toml(
        r#"
[policy]
name = "bad-domain"
[policy.honeytoken]
canary_domain = "*.canary.example.test"
"#
    )
    .is_err());
}

#[test]
fn attenuation_accepts_narrowed_child_and_inherits_parent_caps() {
    let parent = parent_policy();
    let child = Policy::from_toml(
        r#"
[policy]
name = "child-purple"
mode = "enforce"

[policy.honeytoken]
allowed_paths = [":project_root/decoys/sub"]
callback_base_url = "https://canary.example.test/eng/sub"
canary_domain = "sub.canary.example.test"
"#,
    )
    .expect("valid child");
    let effective = parent.derive(&R, child).expect("valid attenuation");
    let ht = effective.honeytoken.expect("effective honeytoken");
    // Omitted max_active and allowed_kinds inherit parent's restrictions.
    assert_eq!(ht.max_active, Some(10));
    assert_eq!(ht.allowed_kinds.len(), 4);
    assert!(!ht.allow_http_listener);
}

#[test]
fn attenuation_omitting_honeytoken_narrows_to_none() {
    let parent = parent_policy();
    let child = Policy::from_toml(
        r#"
[policy]
name = "child-no-ht"
mode = "enforce"
"#,
    )
    .expect("valid child");
    let effective = parent.derive(&R, child).expect("valid attenuation");
    assert!(effective.honeytoken.is_none());
}

#[test]
fn attenuation_rejects_widening_across_every_dimension() {
    let parent = parent_policy();

    // Parent without honeytoken refuses child with honeytoken.
    let bare_parent = Policy::from_toml(
        r#"
[policy]
name = "bare"
mode = "enforce"
"#,
    )
    .unwrap();
    assert!(bare_parent.derive(&R, parent.clone()).is_err());

    // Widening allowed_paths.
    let wide_path = Policy::from_toml(
        r#"
[policy]
name = "wide-path"
mode = "enforce"
[policy.honeytoken]
allowed_paths = ["/etc"]
"#,
    )
    .unwrap();
    assert!(parent.derive(&R, wide_path).is_err());

    // Widening allowed_kinds.
    let wide_kind = Policy::from_toml(
        r#"
[policy]
name = "wide-kind"
mode = "enforce"
[policy.honeytoken]
allowed_paths = [":project_root/decoys"]
allowed_kinds = ["ssh_key"]
"#,
    )
    .unwrap();
    assert!(parent.derive(&R, wide_kind).is_err());

    // Widening callback_base_url.
    let wide_url = Policy::from_toml(
        r#"
[policy]
name = "wide-url"
mode = "enforce"
[policy.honeytoken]
callback_base_url = "https://evil.example.test"
"#,
    )
    .unwrap();
    assert!(parent.derive(&R, wide_url).is_err());

    // Widening canary_domain.
    let wide_domain = Policy::from_toml(
        r#"
[policy]
name = "wide-domain"
mode = "enforce"
[policy.honeytoken]
canary_domain = "evil-canary.example.test"
"#,
    )
    .unwrap();
    assert!(parent.derive(&R, wide_domain).is_err());

    // Widening max_active.
    let wide_max = Policy::from_toml(
        r#"
[policy]
name = "wide-max"
mode = "enforce"
[policy.honeytoken]
callback_base_url = "https://canary.example.test/eng"
max_active = 11
"#,
    )
    .unwrap();
    assert!(parent.derive(&R, wide_max).is_err());

    // Widening allow_http_listener.
    let mut no_listener = parent.clone();
    no_listener.honeytoken.as_mut().unwrap().allow_http_listener = false;
    let wants_listener = Policy::from_toml(
        r#"
[policy]
name = "wants-listener"
mode = "enforce"
[policy.honeytoken]
callback_base_url = "https://canary.example.test/eng"
allow_http_listener = true
"#,
    )
    .unwrap();
    assert!(no_listener.derive(&R, wants_listener).is_err());
}
