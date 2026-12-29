//! Attenuation validator unit tests (T040) — targeted soundness/usability cases.

use bee_core::{Access, Policy};

/// Path anchors for attenuation: no test path lies under either, so a token rule and an absolute
/// rule in these tests never name the same region by accident.
const R: bee_core::PathAnchors = bee_core::PathAnchors::fixed("/work/project", "/home/agent");

fn p(toml: &str) -> Policy {
    Policy::from_toml(toml).expect("valid policy")
}

#[test]
fn subset_child_is_accepted() {
    let parent = p(r#"
[policy]
name = "parent"
[policy.filesystem]
"/proj" = "write"
[policy.exec]
allow = ["cargo", "rustc"]
[policy.network]
allow = ["crates.io:443"]
"#);
    let child = p(r#"
[policy]
name = "child"
[policy.filesystem]
"/proj/src" = "read"
[policy.exec]
allow = ["cargo"]
"#);
    assert!(parent.derive(&R, child).is_ok());
}

#[test]
fn over_grant_filesystem_rejected() {
    // AS-1: child adds write to a path the parent cannot write.
    let parent = p("[policy]\nname=\"p\"\n[policy.filesystem]\n\"/proj\" = \"write\"\n");
    let child = p("[policy]\nname=\"c\"\n[policy.filesystem]\n\"/etc/passwd\" = \"write\"\n");
    let err = parent.derive(&R, child).unwrap_err();
    assert!(err.capability.contains("/etc/passwd"));
}

#[test]
fn read_only_child_cannot_upgrade_to_write() {
    let parent = p("[policy]\nname=\"p\"\n[policy.filesystem]\n\"/proj\" = \"read\"\n");
    let child = p("[policy]\nname=\"c\"\n[policy.filesystem]\n\"/proj/src\" = \"write\"\n");
    assert!(parent.derive(&R, child).is_err());
}

#[test]
fn child_may_narrow_access() {
    let parent = p("[policy]\nname=\"p\"\n[policy.filesystem]\n\"/proj\" = \"write\"\n");
    let child = p("[policy]\nname=\"c\"\n[policy.filesystem]\n\"/proj/src\" = \"read\"\n");
    assert!(parent.derive(&R, child).is_ok());
}

#[test]
fn parent_deny_inside_grant_must_be_replicated() {
    // Parent grants /proj=write but denies /proj/.git. A child re-granting /proj write without
    // replicating the deny would over-grant (could write .git) -> rejected.
    let parent = p(r#"
[policy]
name = "p"
[policy.filesystem]
"/proj" = "write"
"/proj/.git" = "deny"
"#);
    let child_bad = p("[policy]\nname=\"c\"\n[policy.filesystem]\n\"/proj\" = \"write\"\n");
    assert!(parent.derive(&R, child_bad).is_err());

    let child_ok = p(r#"
[policy]
name = "c"
[policy.filesystem]
"/proj" = "write"
"/proj/.git" = "deny"
"#);
    assert!(parent.derive(&R, child_ok).is_ok());
}

#[test]
fn exec_not_in_parent_rejected() {
    let parent = p("[policy]\nname=\"p\"\n[policy.exec]\nallow=[\"cargo\"]\n");
    let child = p("[policy]\nname=\"c\"\n[policy.exec]\nallow=[\"curl\"]\n");
    let err = parent.derive(&R, child).unwrap_err();
    assert!(err.capability.contains("curl"));
}

#[test]
fn network_not_in_parent_rejected() {
    let parent = p("[policy]\nname=\"p\"\n[policy.network]\nallow=[\"crates.io:443\"]\n");
    let child = p("[policy]\nname=\"c\"\n[policy.network]\nallow=[\"evil.com:443\"]\n");
    assert!(parent.derive(&R, child).is_err());
}

#[test]
fn no_network_child_is_subset() {
    // AS-3: a child with no network is trivially within a parent that has network.
    let parent = p("[policy]\nname=\"p\"\n[policy.network]\nallow=[\"crates.io:443\"]\n");
    let child = p("[policy]\nname=\"c\"\n");
    assert!(parent.derive(&R, child).is_ok());
}

#[test]
fn child_may_not_be_looser_mode() {
    let parent = p("[policy]\nname=\"p\"\nmode=\"enforce\"\n");
    let child = p("[policy]\nname=\"c\"\nmode=\"observe\"\n");
    assert!(
        parent.derive(&R, child).is_err(),
        "observe child under enforce parent is looser"
    );

    let parent2 = p("[policy]\nname=\"p\"\nmode=\"observe\"\n");
    let child2 = p("[policy]\nname=\"c\"\nmode=\"enforce\"\n");
    assert!(
        parent2.derive(&R, child2).is_ok(),
        "enforce child under observe parent is stricter"
    );
}

#[test]
fn identical_glob_grant_is_allowed() {
    let parent = p("[policy]\nname=\"p\"\n[policy.filesystem]\n\"*.log\" = \"write\"\n");
    let child = p("[policy]\nname=\"c\"\n[policy.filesystem]\n\"*.log\" = \"read\"\n");
    assert!(parent.derive(&R, child).is_ok());
}

#[test]
fn novel_glob_grant_rejected() {
    let parent = p("[policy]\nname=\"p\"\n[policy.filesystem]\n\"/proj\" = \"write\"\n");
    let child = p("[policy]\nname=\"c\"\n[policy.filesystem]\n\"*.log\" = \"write\"\n");
    assert!(
        parent.derive(&R, child).is_err(),
        "glob not provably contained in a prefix grant"
    );
}

// ---------------------------------------------------------------------------
// Widening by omission (f001, f002, f012, f014, f025). `derive` returns the
// *effective* child: silence inherits the parent's restrictions, never resets them.
// ---------------------------------------------------------------------------

#[test]
fn parent_deny_outside_any_child_grant_is_inherited() {
    // f001: the child never mentions /secrets, so no replication check fires — but dropping the
    // denial would hand it back the default-allowed read the parent took away.
    let parent = p(r#"
[policy]
name = "p"
[policy.filesystem]
"/proj" = "write"
"/secrets" = "deny"
"#);
    let child = p("[policy]\nname=\"c\"\n[policy.filesystem]\n\"/proj/src\" = \"read\"\n");
    let derived = parent
        .derive(&R, child)
        .expect("narrowing child is within the parent");
    assert_eq!(
        derived.filesystem.get("/secrets"),
        Some(&Access::Deny),
        "the parent's denial must survive into the derived policy"
    );
}

#[test]
fn silent_filesystem_child_inherits_the_parent_map() {
    // An empty rule set installs no rules at all, which reads downstream as "no filesystem
    // enforcement" — writes included. Inherit instead.
    let parent = p(r#"
[policy]
name = "p"
[policy.filesystem]
"/proj" = "write"
"/secrets" = "deny"
"#);
    let derived = parent
        .derive(&R, p("[policy]\nname=\"c\"\n"))
        .expect("a child that asks for nothing is trivially a subset");
    assert_eq!(derived.filesystem, parent.filesystem);
}

#[test]
fn empty_child_network_inherits_rather_than_disabling_egress() {
    // f012: an empty list clears FLAG_NET_ENFORCED, which permits *every* destination.
    let parent = p("[policy]\nname=\"p\"\n[policy.network]\nallow=[\"crates.io:443\"]\n");
    let derived = parent.derive(&R, p("[policy]\nname=\"c\"\n")).unwrap();
    assert_eq!(derived.network.allow, vec!["crates.io:443".to_string()]);
}

#[test]
fn empty_child_exec_inherits_rather_than_unrestricting() {
    // f014: no EXEC_ALLOW entry is read by the kernel as unrestricted execution.
    let parent = p("[policy]\nname=\"p\"\n[policy.exec]\nallow=[\"cargo\",\"rustc\"]\n");
    let derived = parent.derive(&R, p("[policy]\nname=\"c\"\n")).unwrap();
    assert_eq!(
        derived.exec.allow,
        vec!["cargo".to_string(), "rustc".to_string()]
    );

    // A child that *does* name executables still narrows to its own selection.
    let narrowed = parent
        .derive(
            &R,
            p("[policy]\nname=\"c\"\n[policy.exec]\nallow=[\"cargo\"]\n"),
        )
        .unwrap();
    assert_eq!(narrowed.exec.allow, vec!["cargo".to_string()]);
}

#[test]
fn child_inherits_the_parent_inode_pin() {
    // f025: dropping the `!` widens — an unpinned rule matches whatever now sits at that path.
    let parent = p("[policy]\nname=\"p\"\n[policy.exec]\nallow=[\"!cargo\"]\n");
    let derived = parent
        .derive(
            &R,
            p("[policy]\nname=\"c\"\n[policy.exec]\nallow=[\"cargo\"]\n"),
        )
        .unwrap();
    assert_eq!(derived.exec.allow, vec!["!cargo".to_string()]);
}

#[test]
fn child_cannot_reach_into_a_protected_region_under_a_broad_grant() {
    // f002: protected defaults are injected at compile time, after attenuation, and a more
    // specific rule out-ranks them at load — so the refusal has to happen here.
    let parent = p("[policy]\nname=\"p\"\n[policy.filesystem]\n\"~\" = \"write\"\n");
    let err = parent
        .derive(
            &R,
            p("[policy]\nname=\"c\"\n[policy.filesystem]\n\"~/.ssh/id_rsa\" = \"read\"\n"),
        )
        .unwrap_err();
    assert!(err.reason.contains("protected region"), "{}", err.reason);

    // The operator may still override it explicitly; the child then inherits that override.
    let permissive = p(r#"
[policy]
name = "p"
[policy.filesystem]
"~" = "write"
"~/.ssh" = "read"
"#);
    assert!(permissive
        .derive(
            &R,
            p("[policy]\nname=\"c\"\n[policy.filesystem]\n\"~/.ssh/id_rsa\" = \"read\"\n")
        )
        .is_ok());
}

#[test]
fn protected_git_is_readable_but_not_writable_by_a_child() {
    let parent = p("[policy]\nname=\"p\"\n[policy.filesystem]\n\":project_root\" = \"write\"\n");
    assert!(
        parent
            .derive(&R, p(
                "[policy]\nname=\"c\"\n[policy.filesystem]\n\":project_root/.git\" = \"read\"\n"
            ))
            .is_ok(),
        "the protected default for .git is read-only, not deny"
    );
    assert!(parent
        .derive(&R, p(
            "[policy]\nname=\"c\"\n[policy.filesystem]\n\":project_root/.git/hooks\" = \"write\"\n"
        ))
        .is_err());
}

#[test]
fn effective_defaults_survive_serialization() {
    let parent = p("[policy]\nname='parent'\n[policy.filesystem]\n'/project'='write'\n");
    let child = parent
        .derive(
            &R,
            p("[policy]\nname='child'\n[policy.filesystem]\n'/project'='read'\n"),
        )
        .unwrap();
    let restored: Policy = toml::from_str(&toml::to_string(&child).unwrap()).unwrap();
    assert!(restored.denies_unmatched_writes());
    assert!(!restored
        .filesystem
        .values()
        .any(|a| *a == bee_core::Access::Write));
}

#[test]
fn inherited_read_only_region_stays_readable() {
    let parent = p("[policy]\nname='parent'\n[policy.filesystem]\n'/project'='read'\n");
    let child = parent
        .derive(
            &R,
            p("[policy]\nname='child'\n[policy.filesystem]\n'/project/sub'='read'\n"),
        )
        .unwrap();
    assert_eq!(
        child.filesystem.get("/project"),
        Some(&bee_core::Access::Read)
    );
}

#[test]
fn child_omitting_exfiltration_inherits_parent_controls() {
    // f032: omitting [policy.exfiltration] must never silently disable a parent's exfiltration
    // detection or drop its sensitive paths.
    let parent = p(r#"
[policy]
name = "parent"
[policy.exfiltration]
enabled = true
sensitive_paths = ["/secrets/api.key", "*.pem"]
"#);
    let derived = parent
        .derive(&R, p("[policy]\nname = \"child\"\n"))
        .unwrap();
    assert!(derived.exfiltration.enabled);
    assert_eq!(
        derived.exfiltration.sensitive_paths,
        vec!["/secrets/api.key".to_string(), "*.pem".to_string()]
    );

    // Even explicitly setting enabled = false in the child cannot disable the parent's detection.
    let explicit_false = parent
        .derive(
            &R,
            p("[policy]\nname = \"child-off\"\n[policy.exfiltration]\nenabled = false\n"),
        )
        .unwrap();
    assert!(explicit_false.exfiltration.enabled);
    assert_eq!(
        explicit_false.exfiltration.sensitive_paths,
        vec!["/secrets/api.key".to_string(), "*.pem".to_string()]
    );
}

#[test]
fn child_adding_exfiltration_paths_unions_without_duplicates() {
    let parent = p(r#"
[policy]
name = "parent"
[policy.exfiltration]
enabled = true
sensitive_paths = ["/secrets/a", "/secrets/b"]
"#);
    let child = p(r#"
[policy]
name = "child"
[policy.exfiltration]
enabled = true
sensitive_paths = ["/secrets/b", "/secrets/c"]
"#);
    let derived = parent.derive(&R, child).unwrap();
    assert!(derived.exfiltration.enabled);
    assert_eq!(
        derived.exfiltration.sensitive_paths,
        vec![
            "/secrets/b".to_string(),
            "/secrets/c".to_string(),
            "/secrets/a".to_string(),
        ]
    );
}

#[test]
fn child_may_enable_exfiltration_under_disabled_parent() {
    let parent = p("[policy]\nname = \"parent\"\n");
    let child = p(r#"
[policy]
name = "child"
[policy.exfiltration]
enabled = true
sensitive_paths = ["/secrets/token"]
"#);
    let derived = parent.derive(&R, child).unwrap();
    assert!(derived.exfiltration.enabled);
    assert_eq!(
        derived.exfiltration.sensitive_paths,
        vec!["/secrets/token".to_string()]
    );
}

// A parent glob restriction inside a child's prefix grant must be replicated by the child — the glob
// arm of `check_prefix_grant` (found untested by the first cargo-mutants run, test/mutants.sh).

const GLOB_PARENT: &str = r#"
[policy]
name = "p"
[policy.filesystem]
"/proj" = "write"
"*.log" = "deny"
"#;

#[test]
fn parent_glob_deny_inside_grant_must_be_replicated() {
    let parent = p(GLOB_PARENT);
    let child = p("[policy]\nname=\"c\"\n[policy.filesystem]\n\"/proj\" = \"write\"\n");
    let err = parent.derive(&R, child).unwrap_err();
    assert_eq!(err.capability, "filesystem:/proj");
}

#[test]
fn replicating_the_parent_glob_deny_is_accepted() {
    let parent = p(GLOB_PARENT);
    let child = p(r#"
[policy]
name = "c"
[policy.filesystem]
"/proj" = "write"
"*.log" = "deny"
"#);
    let derived = parent.derive(&R, child).expect("replicated glob deny");
    assert_eq!(derived.filesystem.get("*.log"), Some(&Access::Deny));
}

#[test]
fn a_different_glob_deny_does_not_replicate_the_parents() {
    let parent = p(GLOB_PARENT);
    let child = p(r#"
[policy]
name = "c"
[policy.filesystem]
"/proj" = "write"
"*.txt" = "deny"
"#);
    let err = parent.derive(&R, child).unwrap_err();
    assert_eq!(err.capability, "filesystem:/proj");
}

#[test]
fn a_parent_read_glob_is_replicated_by_an_equal_or_narrower_child_glob() {
    let parent = p(r#"
[policy]
name = "p"
[policy.filesystem]
"/proj" = "write"
"*.log" = "read"
"#);
    let read = p(r#"
[policy]
name = "c"
[policy.filesystem]
"/proj" = "write"
"*.log" = "read"
"#);
    assert!(parent.derive(&R, read).is_ok());
    let silent = p("[policy]\nname=\"c\"\n[policy.filesystem]\n\"/proj\" = \"write\"\n");
    assert!(parent.derive(&R, silent).is_err());
}

// ---------------------------------------------------------------------------
// Path normalization hardening: `/./`, `//`, and trailing `/` must never
// bypass FR-008 protected defaults, parent denials, or root containment.
// ---------------------------------------------------------------------------

#[test]
fn unnormalized_child_paths_cannot_bypass_protected_defaults() {
    let parent = p(r#"
[policy]
name = "p"
[policy.filesystem]
":project_root" = "write"
"~" = "write"
"#);
    for (path, access) in [
        (":project_root/./.bee", "write"),
        (":project_root//.bee", "write"),
        (":project_root/.bee/.", "write"),
        (":project_root/.bee/", "write"),
        (":project_root/./.bee/findings/ledger.jsonl", "write"),
        (":project_root/./.git", "write"),
        (":project_root//.git/hooks", "write"),
        ("~/./.ssh", "read"),
        ("~//.ssh/id_rsa", "read"),
        ("~/./.aws/credentials", "read"),
        ("~//.aws/", "write"),
    ] {
        let child = p(&format!(
            "[policy]\nname = \"c\"\n[policy.filesystem]\n\"{path}\" = \"{access}\"\n"
        ));
        let err = parent
            .derive(&R, child)
            .expect_err(&format!("must reject protected bypass '{path}' = {access}"));
        assert!(
            err.reason.contains("protected region"),
            "unexpected error for '{path}': {err}"
        );
    }
}

#[test]
fn unnormalized_child_and_parent_paths_preserve_parent_denials() {
    let parent = p(r#"
[policy]
name = "p"
[policy.filesystem]
":project_root" = "write"
":project_root/secrets" = "deny"
":project_root/trailing/" = "deny"
":project_root/./dotted" = "read"
"#);

    for bad in [
        ":project_root/./secrets",
        ":project_root//secrets",
        ":project_root/secrets/.",
        ":project_root/secrets/",
        ":project_root/trailing",
        ":project_root/./trailing/file",
        ":project_root/dotted",
        ":project_root//dotted/sub",
    ] {
        let child = p(&format!(
            "[policy]\nname = \"c\"\n[policy.filesystem]\n\"{bad}\" = \"write\"\n"
        ));
        assert!(
            parent.derive(&R, child).is_err(),
            "must reject write grant '{bad}' violating parent restriction"
        );
    }
}

#[test]
fn conflicting_parent_aliases_fail_closed_and_child_keys_are_canonicalized() {
    // Parent contains two spellings of the same path: Deny must beat Write.
    let parent = p(r#"
[policy]
name = "p"
[policy.filesystem]
":project_root" = "write"
":project_root/./sub" = "deny"
":project_root/sub" = "write"
"#);
    let child_write = p(r#"
[policy]
name = "c"
[policy.filesystem]
":project_root/sub" = "write"
"#);
    assert!(
        parent.derive(&R, child_write).is_err(),
        "conflicting parent aliases must fail closed to Deny"
    );

    // Child narrows a parent read-only path to Deny using an unnormalized spelling:
    // derived policy must canonicalize and keep Deny rather than inheriting Read alongside it.
    let ro_parent = p(r#"
[policy]
name = "p"
[policy.filesystem]
":project_root" = "write"
":project_root/readonly" = "read"
"#);
    let stricter_child = p(r#"
[policy]
name = "c"
[policy.filesystem]
":project_root/./readonly" = "deny"
"#);
    let derived = ro_parent
        .derive(&R, stricter_child)
        .expect("narrowing to deny");
    assert_eq!(
        derived.filesystem.get(":project_root/readonly"),
        Some(&Access::Deny),
        "canonical key must retain the child's stricter Deny"
    );
    assert!(
        !derived.filesystem.contains_key(":project_root/./readonly"),
        "derived policy must not retain unnormalized alias keys"
    );
}

#[test]
fn root_prefix_contains_all_absolute_subpaths_and_enforces_replication() {
    let parent = p(r#"
[policy]
name = "p"
[policy.filesystem]
"/" = "read"
"/etc/shadow" = "deny"
"#);

    // A subpath under `/` is covered by the parent's `/` rule and inherits `/etc/shadow = deny`.
    let sub = p(r#"
[policy]
name = "c"
[policy.filesystem]
"/tmp" = "read"
"#);
    let derived = parent.derive(&R, sub).expect("/tmp is covered by /");
    assert_eq!(derived.filesystem.get("/tmp"), Some(&Access::Read));
    assert_eq!(derived.filesystem.get("/etc/shadow"), Some(&Access::Deny));

    // Re-requesting `/` without replicating the inner `/etc/shadow = deny` must be rejected.
    let missing_deny = p(r#"
[policy]
name = "c"
[policy.filesystem]
"/" = "read"
"#);
    assert!(
        parent.derive(&R, missing_deny).is_err(),
        "child requesting / must replicate parent's /etc/shadow deny"
    );

    // Replicating `/etc/shadow = deny` succeeds.
    let with_deny = p(r#"
[policy]
name = "c"
[policy.filesystem]
"/" = "read"
"/etc/shadow" = "deny"
"#);
    assert!(parent.derive(&R, with_deny).is_ok());
}

// ── token and absolute spellings name the same region ───────────────────────────────────────────
//
// `R` resolves `:project_root` to `/work/project` and `~` to `/home/agent`. The compiler resolves
// both spellings to one tree, where the longer rule wins — so attenuation has to see them as one
// region too, or a child reaches a denied path by writing it out in full.

#[test]
fn an_absolute_spelling_cannot_reach_under_a_home_deny() {
    // The shape of the shipped `dev-open` policy: everything readable, the key directory denied.
    let parent = p(r#"
[policy]
name = "p"
[policy.filesystem]
"/" = "read"
":project_root" = "write"
"~/.ssh" = "deny"
"#);
    let err = parent
        .derive(
            &R,
            p("[policy]\nname=\"c\"\n[policy.filesystem]\n\"/home/agent/.ssh/id_rsa\" = \"read\"\n"),
        )
        .expect_err("the parent denies ~/.ssh, however the child spells it");
    assert!(err.capability.contains("/home/agent/.ssh/id_rsa"), "{err}");
    assert!(err.reason.contains("parent denies"), "{}", err.reason);

    // With no explicit deny the FR-008 default still stands: `/` read is not an override of it.
    let broad = p("[policy]\nname=\"p\"\n[policy.filesystem]\n\"/\" = \"read\"\n");
    for inside in ["/home/agent/.ssh/id_rsa", "/home/agent/.aws/credentials"] {
        let err = broad
            .derive(
                &R,
                p(&format!(
                    "[policy]\nname=\"c\"\n[policy.filesystem]\n\"{inside}\" = \"read\"\n"
                )),
            )
            .expect_err("a protected region is not reachable by its absolute spelling");
        assert!(err.reason.contains("protected region"), "{}", err.reason);
    }
}

#[test]
fn an_absolute_spelling_cannot_write_into_the_projects_git_dir() {
    // A parent that grants the project by its absolute path, as a reactive grant does.
    for parent_rule in ["/work/project", "/work", "/"] {
        let parent = p(&format!(
            "[policy]\nname=\"p\"\n[policy.filesystem]\n\"{parent_rule}\" = \"write\"\n"
        ));
        let err = parent
            .derive(
                &R,
                p("[policy]\nname=\"c\"\n[policy.filesystem]\n\"/work/project/.git/hooks/pre-commit\" = \"write\"\n"),
            )
            .expect_err(".git is read-only to a child, however it is spelled");
        assert!(
            err.reason.contains("protected region"),
            "{parent_rule}: {}",
            err.reason
        );
        // Reading it is what the default allows.
        assert!(parent
            .derive(
                &R,
                p("[policy]\nname=\"c\"\n[policy.filesystem]\n\"/work/project/.git/HEAD\" = \"read\"\n"),
            )
            .is_ok());
    }
}

#[test]
fn an_absolute_spelling_cannot_reach_into_the_projects_bee_dir() {
    let parent = p("[policy]\nname=\"p\"\n[policy.filesystem]\n\"/\" = \"read\"\n");
    let err = parent
        .derive(
            &R,
            p("[policy]\nname=\"c\"\n[policy.filesystem]\n\"/work/project/.bee/config.toml\" = \"read\"\n"),
        )
        .expect_err(".bee is denied to a child, however it is spelled");
    assert!(err.reason.contains("protected region"), "{}", err.reason);

    // An operator override written with the token is one for the absolute spelling as well.
    let overriding = p(r#"
[policy]
name = "p"
[policy.filesystem]
"/" = "read"
":project_root/.bee" = "read"
"#);
    assert!(overriding
        .derive(
            &R,
            p("[policy]\nname=\"c\"\n[policy.filesystem]\n\"/work/project/.bee/config.toml\" = \"read\"\n"),
        )
        .is_ok());
}

#[test]
fn a_token_grant_covers_its_absolute_spelling() {
    // Completeness, the other way round: a kernel denial names an absolute path, and a ceiling
    // written with the token has to cover it.
    let parent = p(r#"
[policy]
name = "p"
[policy.filesystem]
":project_root" = "write"
"~/notes" = "read"
"#);
    let derived = parent
        .derive(
            &R,
            p(r#"
[policy]
name = "c"
[policy.filesystem]
"/work/project/src/main.rs" = "write"
"/home/agent/notes/todo.md" = "read"
"#),
        )
        .expect("both paths lie inside what the parent grants");
    assert_eq!(
        derived.filesystem.get("/work/project/src/main.rs"),
        Some(&Access::Write)
    );
    // And no further: read is all the parent holds under `~/notes`.
    assert!(parent
        .derive(
            &R,
            p("[policy]\nname=\"c\"\n[policy.filesystem]\n\"/home/agent/notes/todo.md\" = \"write\"\n"),
        )
        .is_err());
}

#[test]
fn two_spellings_of_one_path_fold_to_the_strictest() {
    let parent = p(r#"
[policy]
name = "p"
[policy.filesystem]
":project_root" = "write"
"~/secrets" = "deny"
"#);
    // The child names one path twice, once with the token and once in full, with different
    // access: one entry survives, at the stricter of the two.
    let derived = parent
        .derive(
            &R,
            p(r#"
[policy]
name = "c"
[policy.filesystem]
":project_root/out" = "read"
"/work/project/out" = "write"
"/home/agent/secrets" = "deny"
"#),
        )
        .expect("inside the parent");
    let out: Vec<_> = derived
        .filesystem
        .iter()
        .filter(|(k, _)| k.ends_with("/out"))
        .collect();
    assert_eq!(out.len(), 1, "{:?}", derived.filesystem);
    assert_eq!(*out[0].1, Access::Read);
    // The parent's deny and the child's absolute copy of it are one rule, not two.
    let secrets: Vec<_> = derived
        .filesystem
        .iter()
        .filter(|(k, _)| k.ends_with("/secrets"))
        .collect();
    assert_eq!(secrets.len(), 1, "{:?}", derived.filesystem);
    assert_eq!(*secrets[0].1, Access::Deny);
}

#[test]
fn a_parent_restriction_inside_an_absolute_grant_is_seen() {
    // `/home/agent` contains `~/vault`: re-granting it without the deny is refused, and with the
    // deny — in either spelling — accepted.
    let parent = p(r#"
[policy]
name = "p"
[policy.filesystem]
"~" = "read"
"~/vault" = "deny"
"#);
    assert!(parent
        .derive(
            &R,
            p("[policy]\nname=\"c\"\n[policy.filesystem]\n\"/home/agent\" = \"read\"\n"),
        )
        .is_err());
    assert!(parent
        .derive(
            &R,
            p(r#"
[policy]
name = "c"
[policy.filesystem]
"/home/agent" = "read"
"/home/agent/vault" = "deny"
"#),
        )
        .is_ok());
}

#[test]
fn anchors_that_do_not_resolve_to_absolute_paths_refuse_every_derivation() {
    // A restriction that cannot be placed cannot be compared, and is not skipped.
    let relative = bee_core::PathAnchors::fixed(".", "/home/agent");
    let parent = p("[policy]\nname=\"p\"\n[policy.filesystem]\n\"/data\" = \"write\"\n");
    let err = parent
        .derive(
            &relative,
            p("[policy]\nname=\"c\"\n[policy.filesystem]\n\"/data/x\" = \"read\"\n"),
        )
        .expect_err("`:project_root/.git` has no place under a relative root");
    assert!(err.capability.contains(":project_root"), "{err}");
}

#[test]
fn exec_allow_multicall_cannot_be_widened() {
    let parent = p(r#"
[policy]
name = "p"
[policy.exec]
allow = ["cargo"]
allow_multicall = false
"#);
    let child = p(r#"
[policy]
name = "c"
[policy.exec]
allow = ["cargo"]
allow_multicall = true
"#);
    assert!(parent.derive(&R, child).is_err());
}
