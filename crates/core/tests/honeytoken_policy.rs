//! Unit tests for `[policy.honeytoken]` parsing, structural validation, and attenuation.

use bee_core::honeytoken::HoneytokenKind;
use bee_core::Policy;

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
    let effective = parent.derive(child).expect("valid attenuation");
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
    let effective = parent.derive(child).expect("valid attenuation");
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
    assert!(bare_parent.derive(parent.clone()).is_err());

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
    assert!(parent.derive(wide_path).is_err());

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
    assert!(parent.derive(wide_kind).is_err());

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
    assert!(parent.derive(wide_url).is_err());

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
    assert!(parent.derive(wide_domain).is_err());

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
    assert!(parent.derive(wide_max).is_err());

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
    assert!(no_listener.derive(wants_listener).is_err());
}

#[test]
fn callback_base_url_rejects_traversal_and_normalizes_scheme_and_host_case() {
    let parent = Policy::from_toml(
        r#"
[policy]
name = "parent"
mode = "enforce"
[policy.honeytoken]
callback_base_url = "https://canary.example.test/team-a"
"#,
    )
    .unwrap();

    for bad_url in [
        "https://canary.example.test/team-a/../team-b",
        "https://canary.example.test/team-a/./sub",
        "https://canary.example.test/team-a/%2e%2e/team-b",
        "https://canary.example.test/team-a/%2E%2E/team-b",
        "https://canary.example.test/team-a/sub%2f..%2fteam-b",
        "https://canary.example.test/team-a\\..\\team-b",
        "https://canary.example.test/team-a/%5c..%5cteam-b",
    ] {
        // Rejected at TOML parse time (`Policy::from_toml` validates `[policy.honeytoken]`).
        assert!(
            Policy::from_toml(&format!(
                "[policy]\nname = \"bad\"\nmode = \"enforce\"\n\
                 [policy.honeytoken]\ncallback_base_url = {bad_url:?}\n"
            ))
            .is_err(),
            "from_toml must reject traversal URL '{bad_url}'"
        );
        // Also rejected when constructed directly in Rust and passed to `validate()` / `derive()`.
        let mut child = parent.clone();
        child.honeytoken.as_mut().unwrap().callback_base_url = Some(bad_url.to_string());
        assert!(
            child.honeytoken.as_ref().unwrap().validate().is_err(),
            "validate must reject traversal URL '{bad_url}'"
        );
        assert!(
            parent.derive(child).is_err(),
            "derive must reject traversal URL '{bad_url}'"
        );
    }

    // Scheme and host case differences normalize cleanly while preserving path containment.
    let mixed_case = Policy::from_toml(
        r#"
[policy]
name = "mixed-case"
mode = "enforce"
[policy.honeytoken]
callback_base_url = "https://CANARY.Example.TEST/team-a/sub"
"#,
    )
    .unwrap();
    assert!(parent.derive(mixed_case).is_ok());

    // Path remains case-sensitive.
    let wrong_path_case = Policy::from_toml(
        r#"
[policy]
name = "wrong-path-case"
mode = "enforce"
[policy.honeytoken]
callback_base_url = "https://canary.example.test/TEAM-A/sub"
"#,
    )
    .unwrap();
    assert!(parent.derive(wrong_path_case).is_err());
}

#[test]
fn honeytoken_path_allowed_covers_root_slash() {
    let policy = Policy::from_toml(
        r#"
[policy]
name = "root"
mode = "enforce"
[policy.honeytoken]
allowed_paths = ["/"]
"#,
    )
    .unwrap();
    let ht = policy.honeytoken.as_ref().unwrap();
    assert!(ht.path_allowed("/", None));
    assert!(ht.path_allowed("/tmp/decoy", None));
    assert!(!ht.path_allowed("relative/decoy", None));
    assert!(!ht.path_allowed("/tmp/../etc/passwd", None));
}
