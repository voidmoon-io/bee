//! Resolver tests. These drive [`resolve_from_layers`] with layers built in a temp directory
//! rather than [`resolve`], so nothing here depends on the developer's own `~/.config/bee/`.

use super::file::{load, Origin};
use super::*;

struct Fixture {
    dir: tempfile::TempDir,
}

impl Fixture {
    fn new() -> Self {
        Fixture {
            dir: tempfile::tempdir().unwrap(),
        }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    /// Write a file and return its path.
    fn write(&self, name: &str, body: &str) -> PathBuf {
        let path = self.path(name);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(&path, body).unwrap();
        path
    }

    /// A mock provider TOML — no network, no key.
    fn provider(&self, name: &str) -> PathBuf {
        self.write(
            name,
            "[provider]\nprovider = \"mock\"\n\n[[provider.script]]\ntext = \"hi\"\n",
        )
    }

    /// A policy file. `name` is the file name; the policy's own `name` field is that minus its
    /// extension, so a test can refer to the file by name from a config fixture.
    fn policy(&self, name: &str, body: &str) -> PathBuf {
        let label = name.trim_end_matches(".toml");
        self.write(name, &format!("[policy]\nname = \"{label}\"\n{body}"))
    }

    fn layer(&self, name: &str, origin: Origin, body: &str) -> Layer {
        let path = self.write(name, body);
        load(&path, origin).unwrap().unwrap()
    }
}

/// Flags naming a provider, so completeness is satisfied and a test can be about something else.
fn flags_with_provider(path: &Path) -> Flags {
    Flags {
        provider: Some(path.to_path_buf()),
        ..Flags::default()
    }
}

// --- completeness -----------------------------------------------------------------------------

#[test]
fn no_provider_anywhere_reports_where_it_could_come_from() {
    let err = resolve_from_layers(&[], &Flags::default()).unwrap_err();
    let text = err.to_string();
    assert!(text.contains("incomplete configuration"), "{text}");
    assert!(text.contains("a provider"), "{text}");
    assert!(text.contains("--provider"), "{text}");
    assert!(text.contains("~/.config/bee/config.toml"), "{text}");
    // Project configuration may not supply a provider, so it must not be offered as a place to.
    assert!(!text.contains(".bee/config.toml"), "{text}");
}

#[test]
fn a_provider_from_user_configuration_completes_it() {
    let f = Fixture::new();
    f.provider("p.toml");
    let layer = f.layer(
        "config.toml",
        Origin::User,
        "[provider]\npath = \"p.toml\"\n",
    );
    let cfg = resolve_from_layers(&[layer], &Flags::default()).unwrap();
    assert_eq!(cfg.provider_path, f.path("p.toml"));
}

// --- precedence -------------------------------------------------------------------------------

#[test]
fn a_flag_beats_every_file() {
    let f = Fixture::new();
    let flag_provider = f.provider("flag.toml");
    f.provider("user.toml");
    f.provider("project.toml");
    f.provider("explicit.toml");

    let layers = vec![
        f.layer(
            "user-config.toml",
            Origin::User,
            "[provider]\npath = \"user.toml\"\n",
        ),
        f.layer(
            "project-config.toml",
            Origin::Project,
            "[session]\ntools = [\"bash\"]\n",
        ),
        f.layer(
            "explicit-config.toml",
            Origin::Explicit,
            "[provider]\npath = \"explicit.toml\"\n",
        ),
    ];
    let cfg = resolve_from_layers(&layers, &flags_with_provider(&flag_provider)).unwrap();
    assert_eq!(cfg.provider_path, flag_provider);
}

#[test]
fn explicit_beats_project_beats_user() {
    let f = Fixture::new();
    f.provider("p.toml");

    let user = f.layer(
        "user.toml",
        Origin::User,
        "[provider]\npath = \"p.toml\"\n[session]\nbudget = 10\n",
    );
    // An untrusted project layer may narrow (lower) the operator's budget, never raise it.
    let project = f.layer("project.toml", Origin::Project, "[session]\nbudget = 5\n");
    let explicit = f.layer(
        "explicit.toml",
        Origin::Explicit,
        "[session]\nbudget = 20\n",
    );

    let only_user = resolve_from_layers(std::slice::from_ref(&user), &Flags::default()).unwrap();
    assert_eq!(only_user.budget, 10);

    let with_project =
        resolve_from_layers(&[user.clone(), project.clone()], &Flags::default()).unwrap();
    assert_eq!(with_project.budget, 5);

    let all = resolve_from_layers(&[user, project, explicit], &Flags::default()).unwrap();
    assert_eq!(all.budget, 20);

    // ...and the flag outranks all three.
    let f2 = Fixture::new();
    let provider = f2.provider("p.toml");
    let mut flags = flags_with_provider(&provider);
    flags.budget = Some(30);
    let cfg = resolve_from_layers(&[], &flags).unwrap();
    assert_eq!(cfg.budget, 30);
}

#[test]
fn precedence_is_per_field_not_per_file() {
    // The regression this guards: a project file that sets only the tool list must not blank out
    // the theme the user file set.
    let f = Fixture::new();
    f.provider("p.toml");
    let user = f.layer(
        "user.toml",
        Origin::User,
        "[provider]\npath = \"p.toml\"\n[theme]\nname = \"dracula\"\n[session]\nbudget = 9\n",
    );
    let project = f.layer(
        "project.toml",
        Origin::Project,
        "[session]\ntools = [\"bash\"]\n",
    );

    let cfg = resolve_from_layers(&[user, project], &Flags::default()).unwrap();
    assert_eq!(cfg.tools, vec!["bash".to_string()]);
    assert_eq!(cfg.budget, 9, "the user file's budget survived");
    assert_eq!(cfg.theme.name, "dracula", "the user file's theme survived");
}

#[test]
fn defaults_apply_when_nothing_configures_a_field() {
    let f = Fixture::new();
    let provider = f.provider("p.toml");
    let cfg = resolve_from_layers(&[], &flags_with_provider(&provider)).unwrap();
    assert_eq!(cfg.budget, DEFAULT_BUDGET);
    assert_eq!(cfg.turn_limit, DEFAULT_TURN_LIMIT);
    assert_eq!(cfg.timeout_secs, DEFAULT_TIMEOUT_SECS);
    assert_eq!(cfg.tool_timeout_secs, DEFAULT_TOOL_TIMEOUT_SECS);
    assert_eq!(cfg.tools, default_tools_for(None));
    assert!(cfg.tools.contains(&"plan".to_string()));
    assert!(
        !cfg.tools.contains(&"refusal_classifier_init".to_string()),
        "refusal_classifier_init must remain opt-in, not in DEFAULT_TOOLS"
    );
    #[cfg(feature = "source")]
    assert!(cfg.tools.contains(&"hunt_checkpoint".to_string()));
    #[cfg(feature = "findings")]
    assert!(cfg.tools.contains(&"record_finding".to_string()));
    assert!(cfg.policy.is_none());
    assert!(cfg.system.is_none());
}

#[test]
fn the_session_tool_timeout_is_configurable_and_never_zero() {
    let f = Fixture::new();
    let layer = f.layer(
        "config.toml",
        Origin::User,
        "[provider]\npath = \"p.toml\"\n[session]\ntool_timeout_secs = 300\n",
    );
    f.provider("p.toml");
    let cfg = resolve_from_layers(&[layer], &Flags::default()).unwrap();
    assert_eq!(cfg.tool_timeout_secs, 300);

    let zero = f.layer(
        "zero.toml",
        Origin::User,
        "[provider]\npath = \"p.toml\"\n[session]\ntool_timeout_secs = 0\n",
    );
    let cfg = resolve_from_layers(&[zero], &Flags::default()).unwrap();
    assert_eq!(
        cfg.tool_timeout_secs, 1,
        "0 would time out every call before it starts"
    );
}

#[test]
fn paths_in_a_file_resolve_against_that_file() {
    let f = Fixture::new();
    f.provider("nested/p.toml");
    let layer = f.layer(
        "nested/config.toml",
        Origin::User,
        "[provider]\npath = \"p.toml\"\n",
    );
    let cfg = resolve_from_layers(&[layer], &Flags::default()).unwrap();
    assert_eq!(cfg.provider_path, f.path("nested/p.toml"));
}

// --- attenuation ------------------------------------------------------------------------------

#[test]
fn a_within_ceiling_request_is_derived() {
    let f = Fixture::new();
    let provider = f.provider("p.toml");
    let ceiling = f.policy(
        "ceiling.toml",
        "[policy.filesystem]\n\"/tmp\" = \"write\"\n",
    );
    let requested = f.policy(
        "requested.toml",
        "[policy.filesystem]\n\"/tmp\" = \"read\"\n",
    );

    let mut flags = flags_with_provider(&provider);
    flags.ceiling_policy = Some(ceiling);
    flags.policy = Some(requested);

    let cfg = resolve_from_layers(&[], &flags).unwrap();
    assert!(cfg.policy.is_some());
    assert!(cfg.ceiling.is_some());
}

#[test]
fn an_over_grant_is_refused_with_the_validators_own_words() {
    let f = Fixture::new();
    let provider = f.provider("p.toml");
    let ceiling = f.policy("ceiling.toml", "[policy.filesystem]\n\"/tmp\" = \"read\"\n");
    let requested = f.policy(
        "requested.toml",
        "[policy.filesystem]\n\"/tmp\" = \"write\"\n",
    );

    let mut flags = flags_with_provider(&provider);
    flags.ceiling_policy = Some(ceiling);
    flags.policy = Some(requested);

    let err = resolve_from_layers(&[], &flags).unwrap_err();
    let text = err.to_string();
    assert!(text.contains("exceeds the ceiling"), "{text}");
    assert!(text.contains("/tmp"), "{text}");
}

#[test]
fn a_project_policy_request_is_bounded_by_the_user_ceiling() {
    // The end-to-end shape of the trust model: the ceiling can only come from a trusted layer, and
    // the untrusted layer's request is checked against it.
    let f = Fixture::new();
    f.provider("p.toml");
    f.policy("ceiling.toml", "[policy.filesystem]\n\"/tmp\" = \"read\"\n");
    f.policy("wanted.toml", "[policy.filesystem]\n\"/tmp\" = \"write\"\n");

    let user = f.layer(
        "user.toml",
        Origin::User,
        "[provider]\npath = \"p.toml\"\n[policy]\nceiling = \"ceiling.toml\"\n",
    );
    let project = f.layer(
        "project.toml",
        Origin::Project,
        "[policy]\npath = \"wanted.toml\"\n",
    );

    let err = resolve_from_layers(&[user, project], &Flags::default()).unwrap_err();
    assert!(err.to_string().contains("exceeds the ceiling"), "{err}");
}

/// harness-factory 09: `[policy.http] methods` follows `targets` through the layers. A project policy
/// cannot list a method the operator's ceiling does not, and a project section that names no methods
/// gets the default — never the ceiling's wider list, which stays a grant to be consented to.
#[test]
fn a_project_policy_cannot_widen_http_methods_past_the_ceiling() {
    let f = Fixture::new();
    f.provider("p.toml");
    let http = "[policy.http]\ntargets = [\"app.test:443\"]\n";
    f.policy(
        "ceiling.toml",
        &format!("{http}methods = [\"GET\", \"HEAD\", \"OPTIONS\", \"POST\"]\n"),
    );
    f.policy(
        "wants-delete.toml",
        &format!("{http}methods = [\"GET\", \"DELETE\"]\n"),
    );
    f.policy("silent.toml", http);
    let user = || {
        f.layer(
            "user.toml",
            Origin::User,
            "[provider]\npath = \"p.toml\"\n[policy]\nceiling = \"ceiling.toml\"\n",
        )
    };
    let project = |path: &str| {
        f.layer(
            "project.toml",
            Origin::Project,
            &format!("[policy]\npath = \"{path}\"\n"),
        )
    };

    let err = resolve_from_layers(&[user(), project("wants-delete.toml")], &Flags::default())
        .unwrap_err();
    assert!(err.to_string().contains("exceeds the ceiling"), "{err}");
    assert!(err.to_string().contains("http.methods:DELETE"), "{err}");

    let cfg = resolve_from_layers(&[user(), project("silent.toml")], &Flags::default()).unwrap();
    let methods: Vec<String> = cfg
        .policy
        .unwrap()
        .http
        .unwrap()
        .methods()
        .into_iter()
        .map(String::from)
        .collect();
    assert_eq!(
        methods,
        ["GET", "HEAD", "OPTIONS"],
        "POST is grantable, not granted"
    );
}

/// f016: an untrusted project configuration (`.bee/config.toml`) requesting a policy with no
/// trusted operator ceiling must fail closed rather than becoming execution authority.
#[test]
fn a_project_policy_without_a_trusted_ceiling_is_refused() {
    let f = Fixture::new();
    f.provider("p.toml");
    f.policy("wanted.toml", "[policy.filesystem]\n\"/tmp\" = \"write\"\n");

    let user = f.layer("user.toml", Origin::User, "[provider]\npath = \"p.toml\"\n");
    let project = f.layer(
        "project.toml",
        Origin::Project,
        "[policy]\npath = \"wanted.toml\"\n",
    );

    let err = resolve_from_layers(&[user, project], &Flags::default()).unwrap_err();
    assert!(
        matches!(err, ResolveError::UnboundedProjectPolicy { .. }),
        "expected UnboundedProjectPolicy, got {err:?}"
    );
    let text = err.to_string();
    assert!(text.contains("no operator ceiling"), "{text}");
    assert!(text.contains("--ceiling-policy"), "{text}");
}

/// f016: a project policy request bounded by a trusted ceiling (from user config or
/// `--ceiling-policy`) is derived when within ceiling and refused when over ceiling.
#[test]
fn a_project_policy_within_a_trusted_ceiling_is_derived() {
    let f = Fixture::new();
    let provider = f.provider("p.toml");
    let ceiling = f.policy(
        "ceiling.toml",
        "[policy.filesystem]\n\"/tmp\" = \"write\"\n",
    );
    f.policy("wanted.toml", "[policy.filesystem]\n\"/tmp\" = \"read\"\n");

    // 1. Trusted user ceiling
    let user = f.layer(
        "user.toml",
        Origin::User,
        "[provider]\npath = \"p.toml\"\n[policy]\nceiling = \"ceiling.toml\"\n",
    );
    let project = f.layer(
        "project.toml",
        Origin::Project,
        "[policy]\npath = \"wanted.toml\"\n",
    );
    let cfg = resolve_from_layers(&[user, project.clone()], &Flags::default()).unwrap();
    assert!(cfg.policy.is_some());
    assert!(cfg.ceiling.is_some());

    // 2. Trusted explicit `--ceiling-policy` flag
    let mut flags = flags_with_provider(&provider);
    flags.ceiling_policy = Some(ceiling);
    let cfg = resolve_from_layers(&[project], &flags).unwrap();
    assert!(cfg.policy.is_some());
    assert!(cfg.ceiling.is_some());
}

/// f016: policies from trusted origins (`Origin::User` or `Origin::Explicit` / `--policy`)
/// continue to work without a ceiling.
#[test]
fn a_trusted_origin_policy_without_a_ceiling_is_allowed() {
    let f = Fixture::new();
    f.provider("p.toml");
    let pol = f.policy("pol.toml", "[policy.filesystem]\n\"/tmp\" = \"write\"\n");

    // User config policy without ceiling
    let user = f.layer(
        "user.toml",
        Origin::User,
        "[provider]\npath = \"p.toml\"\n[policy]\npath = \"pol.toml\"\n",
    );
    let cfg = resolve_from_layers(std::slice::from_ref(&user), &Flags::default()).unwrap();
    assert!(cfg.policy.is_some());
    assert!(cfg.ceiling.is_none());

    // Explicit `--config` policy without ceiling overrides an untrusted project policy
    let project = f.layer(
        "project.toml",
        Origin::Project,
        "[policy]\npath = \"pol.toml\"\n",
    );
    let explicit = f.layer(
        "explicit.toml",
        Origin::Explicit,
        "[policy]\npath = \"pol.toml\"\n",
    );
    let cfg = resolve_from_layers(
        &[user.clone(), project.clone(), explicit],
        &Flags::default(),
    )
    .unwrap();
    assert!(cfg.policy.is_some());
    assert!(cfg.ceiling.is_none());

    // Explicit `--policy` flag without ceiling overrides an untrusted project policy
    let flags = Flags {
        policy: Some(pol),
        ..Flags::default()
    };
    let cfg = resolve_from_layers(&[user, project], &flags).unwrap();
    assert!(cfg.policy.is_some());
    assert!(cfg.ceiling.is_none());
}

#[test]
fn a_request_with_no_ceiling_stands_as_written() {
    let f = Fixture::new();
    let provider = f.provider("p.toml");
    let requested = f.policy(
        "requested.toml",
        "[policy.filesystem]\n\"/tmp\" = \"write\"\n",
    );
    let mut flags = flags_with_provider(&provider);
    flags.policy = Some(requested);

    let cfg = resolve_from_layers(&[], &flags).unwrap();
    assert!(cfg.policy.is_some());
    assert!(cfg.ceiling.is_none());
}

#[test]
fn a_ceiling_with_no_request_yields_no_policy() {
    let f = Fixture::new();
    let provider = f.provider("p.toml");
    let ceiling = f.policy("ceiling.toml", "[policy.filesystem]\n\"/tmp\" = \"read\"\n");
    let mut flags = flags_with_provider(&provider);
    flags.ceiling_policy = Some(ceiling);

    let cfg = resolve_from_layers(&[], &flags).unwrap();
    assert!(cfg.policy.is_none());
    assert!(cfg.ceiling.is_some());
}

// --- the two failure asymmetries ---------------------------------------------------------------

#[test]
fn an_unknown_theme_warns_but_an_unknown_visual_level_fails() {
    let f = Fixture::new();
    let provider = f.provider("p.toml");

    let mut theme_flags = flags_with_provider(&provider);
    theme_flags.theme = Some("no-such-theme".to_string());
    let cfg = resolve_from_layers(&[], &theme_flags).unwrap();
    assert!(cfg.theme_warning.is_some(), "an unknown theme must warn");

    let mut visual_flags = flags_with_provider(&provider);
    visual_flags.visual_level = Some("enormous".to_string());
    let err = resolve_from_layers(&[], &visual_flags).unwrap_err();
    assert!(err.to_string().contains("enormous"), "{err}");
}

#[test]
fn a_configured_visual_level_is_read_and_motion_stays_sticky() {
    let f = Fixture::new();
    f.provider("p.toml");
    let layer = f.layer(
        "user.toml",
        Origin::User,
        "[provider]\npath = \"p.toml\"\n[visual]\nlevel = \"takeover\"\nanimations = false\n",
    );
    let cfg = resolve_from_layers(&[layer], &Flags::default()).unwrap();
    assert_eq!(cfg.visual.level, bee::config::VisualLevel::Takeover);
    assert!(!cfg.visual.animations);
}

// --- bad inputs -------------------------------------------------------------------------------

#[test]
fn an_unreadable_provider_names_the_file() {
    let f = Fixture::new();
    let missing = f.path("nope.toml");
    let err = resolve_from_layers(&[], &flags_with_provider(&missing)).unwrap_err();
    let text = err.to_string();
    assert!(text.contains("provider"), "{text}");
    assert!(text.contains("nope.toml"), "{text}");
}

#[test]
fn an_unreadable_policy_names_the_file() {
    let f = Fixture::new();
    let provider = f.provider("p.toml");
    let mut flags = flags_with_provider(&provider);
    flags.policy = Some(f.path("nope.toml"));
    let err = resolve_from_layers(&[], &flags).unwrap_err();
    let text = err.to_string();
    assert!(text.contains("policy"), "{text}");
    assert!(text.contains("nope.toml"), "{text}");
}

// --- [context] (025) ----------------------------------------------------------------------------

#[test]
fn context_merges_key_by_key_across_layers() {
    let f = Fixture::new();
    f.provider("p.toml");
    let user = f.layer(
        "user.toml",
        Origin::User,
        "[provider]\npath = \"p.toml\"\n[context]\nwindow_tokens = 100000\nsoft = 0.5\n",
    );
    let project = f.layer(
        "project.toml",
        Origin::Project,
        "[context]\nwindow_tokens = 32000\n",
    );
    let cfg = resolve_from_layers(&[user, project], &Flags::default()).unwrap();
    assert_eq!(cfg.context.window_tokens, Some(32_000), "the project wins");
    assert_eq!(cfg.context.soft, Some(0.5), "the user's other keys survive");
}

#[test]
fn context_defaults_to_unset() {
    let f = Fixture::new();
    let provider = f.provider("p.toml");
    let cfg = resolve_from_layers(&[], &flags_with_provider(&provider)).unwrap();
    assert_eq!(cfg.context, bee::context::ContextConfig::default());
}

#[test]
fn an_unknown_context_key_is_refused() {
    let f = Fixture::new();
    let path = f.write("user.toml", "[context]\nwindow = 1000\n");
    assert!(load(&path, Origin::User).is_err());
}

// --- [stuck] (025 US2) --------------------------------------------------------------------------

#[test]
fn stuck_merges_key_by_key_across_layers() {
    let f = Fixture::new();
    f.provider("p.toml");
    let user = f.layer(
        "user.toml",
        Origin::User,
        "[provider]\npath = \"p.toml\"\n[stuck]\nstop_after = 12\nremind_after = 6\n",
    );
    let project = f.layer(
        "project.toml",
        Origin::Project,
        "[stuck]\nstop_after = 10\n",
    );
    let cfg = resolve_from_layers(&[user, project], &Flags::default()).unwrap();
    assert_eq!(cfg.stuck.stop_after, Some(10), "the project wins");
    assert_eq!(
        cfg.stuck.remind_after,
        Some(6),
        "the user's other keys survive"
    );
}

#[test]
fn stuck_defaults_to_unset() {
    let f = Fixture::new();
    let provider = f.provider("p.toml");
    let cfg = resolve_from_layers(&[], &flags_with_provider(&provider)).unwrap();
    assert_eq!(cfg.stuck, bee::stuck::StuckConfig::default());
}

#[test]
fn an_unknown_stuck_key_is_refused() {
    let f = Fixture::new();
    let path = f.write("user.toml", "[stuck]\nstop_at = 3\n");
    assert!(load(&path, Origin::User).is_err());
}

// --- [delegation] (018 US4) ---------------------------------------------------------------------

#[test]
fn a_project_can_lower_delegation_limits_but_never_raise_them() {
    let f = Fixture::new();
    f.provider("p.toml");
    let user = f.layer(
        "user.toml",
        Origin::User,
        "[provider]\npath = \"p.toml\"\n[delegation]\nmax_depth = 2\nmax_concurrent = 3\n",
    );
    let project = f.layer(
        "project.toml",
        Origin::Project,
        "[delegation]\nmax_depth = 4\nmax_concurrent = 1\n",
    );
    let cfg = resolve_from_layers(&[user, project], &Flags::default()).unwrap();
    assert_eq!(
        cfg.delegation.max_depth,
        Some(2),
        "the project cannot raise it"
    );
    assert_eq!(cfg.delegation.max_concurrent, Some(1), "but can lower it");
}

#[test]
fn a_project_alone_cannot_exceed_the_defaults() {
    let f = Fixture::new();
    f.provider("p.toml");
    let user = f.layer("user.toml", Origin::User, "[provider]\npath = \"p.toml\"\n");
    let project = f.layer(
        "project.toml",
        Origin::Project,
        "[delegation]\nmax_depth = 3\nmax_concurrent = 9\n",
    );
    let cfg = resolve_from_layers(&[user, project], &Flags::default()).unwrap();
    assert_eq!(cfg.delegation.resolve(), (1, 4));
}

#[test]
fn an_unknown_delegation_key_is_refused() {
    let f = Fixture::new();
    let path = f.write("user.toml", "[delegation]\nmax_width = 3\n");
    assert!(load(&path, Origin::User).is_err());
}

// --- [lessons] (harness-factory 04) --------------------------------------------------------------

#[test]
fn lessons_merge_by_key_and_a_project_can_only_turn_the_writer_off() {
    let f = Fixture::new();
    f.provider("p.toml");
    let user = f.layer(
        "user.toml",
        Origin::User,
        "[provider]\npath = \"p.toml\"\n[lessons]\nrecheck_max = 3\n",
    );
    let project = f.layer(
        "project.toml",
        Origin::Project,
        "[lessons]\nwrite = true\nrecheck_secs = 30\nrepository = \"target\"\n",
    );
    let cfg = resolve_from_layers(&[user.clone(), project], &Flags::default()).unwrap();
    assert_eq!(
        cfg.lessons.write, None,
        "a project cannot turn the writer on"
    );
    assert_eq!(cfg.lessons.recheck_max, Some(3));
    assert_eq!(cfg.lessons.recheck_secs, Some(30));
    assert!(cfg.lessons.repository.unwrap().ends_with("target"));

    let on = f.layer("user2.toml", Origin::User, "[lessons]\nwrite = true\n");
    let off = f.layer(
        "project2.toml",
        Origin::Project,
        "[lessons]\nwrite = false\n",
    );
    let cfg = resolve_from_layers(&[user, on, off], &Flags::default()).unwrap();
    assert_eq!(cfg.lessons.write, Some(false), "but can turn it off");
}

#[test]
fn an_unknown_lessons_key_is_refused() {
    let f = Fixture::new();
    let path = f.write("user.toml", "[lessons]\nstate = \"alive\"\n");
    assert!(load(&path, Origin::User).is_err());
}

// --- [credits] (credit-pacing issue 02) ---------------------------------------------------------

#[test]
fn project_configuration_setting_credits_is_refused() {
    let f = Fixture::new();
    let proj = f.write(
        ".bee/config.toml",
        r#"
[[credits.anthropic.grant]]
name = "spoofed"
amount_usd = 500
granted = "2026-11-01"
expires = "2026-12-01"
admin_key_env = "AWS_SECRET_ACCESS_KEY"
"#,
    );
    let err = load(&proj, Origin::Project).unwrap_err();
    let text = err.to_string();
    assert!(text.contains("[credits]"), "{text}");
    assert!(text.contains("project configuration"), "{text}");

    // Even an empty `[credits]` table in `.bee/config.toml` is refused.
    let empty_proj = f.write("empty-project.toml", "[credits]\n");
    let empty_err = load(&empty_proj, Origin::Project).unwrap_err();
    assert!(empty_err.to_string().contains("[credits]"), "{empty_err}");
}

#[test]
fn resolve_credits_works_without_a_provider_and_merges_trusted_layers() {
    let f = Fixture::new();
    let user = f.layer(
        "user.toml",
        Origin::User,
        r#"
[[credits.anthropic.grant]]
name                   = "API credit (Ultra)"
amount_usd             = 200
recurring              = "monthly"
granted                = "2026-10-27"
expires                = "2026-11-30T00:00:00Z"
observed_remaining_usd = 182.06
observed_at            = "2026-11-17"
admin_key_env          = "BEE_ANTHROPIC_ADMIN_KEY"
"#,
    );
    let explicit = f.layer(
        "explicit.toml",
        Origin::Explicit,
        r#"
[[credits.openai.grant]]
name                   = "org credit (Default org)"
amount_usd             = 100
recurring              = "monthly"
renews_day             = 5
observed_remaining_usd = 59.00
observed_at            = "2026-11-17"
admin_key_env          = "BEE_OPENAI_ADMIN_KEY"
"#,
    );

    // Works without any `[provider]` configured!
    let credits = resolve_credits_from_layers(&[user.clone(), explicit.clone()], &Flags::default())
        .expect("resolve_credits_from_layers");
    assert_eq!(credits.providers["anthropic"].grant.len(), 1);
    assert_eq!(credits.providers["openai"].grant.len(), 1);
    assert_eq!(credits.providers["openai"].grant[0].renews_day, Some(5));

    // Also carried on `EffectiveConfig` when resolving a full session config.
    let provider = f.provider("p.toml");
    let cfg = resolve_from_layers(&[user, explicit], &flags_with_provider(&provider)).unwrap();
    assert_eq!(cfg.credits.providers.len(), 2);
}

#[test]
fn credits_rejects_unknown_fields_and_unsafe_admin_key_env() {
    let f = Fixture::new();

    // Unknown field inside `[[credits.<provider>.grant]]` is rejected by `deny_unknown_fields`.
    let unknown_grant_field = f.write(
        "bad1.toml",
        "[[credits.anthropic.grant]]\namount_usd = 100\ngranted = \"2026-11-01\"\nexpires = \"2026-12-01\"\nrollover = true\n",
    );
    assert!(load(&unknown_grant_field, Origin::User).is_err());

    // Empty or unsafe `admin_key_env` names are rejected.
    for bad_env in ["", "   ", "BAD-NAME", "FOO=BAR", "PATH", "LD_PRELOAD"] {
        let body = format!(
            "[[credits.anthropic.grant]]\namount_usd = 100\ngranted = \"2026-11-01\"\nexpires = \"2026-12-01\"\nadmin_key_env = \"{bad_env}\"\n"
        );
        let p = f.write("bad_env.toml", &body);
        assert!(
            load(&p, Origin::User).is_err(),
            "expected `{bad_env}` to be rejected"
        );
    }

    // Half-specified observed balance anchor is rejected.
    let half_anchor = f.write(
        "bad_anchor.toml",
        "[[credits.anthropic.grant]]\namount_usd = 100\ngranted = \"2026-11-01\"\nexpires = \"2026-12-01\"\nobserved_remaining_usd = 50.0\n",
    );
    assert!(load(&half_anchor, Origin::User).is_err());
}

// --- [ask_model] (impact-pivot issue 01) ---------------------------------------------------------

#[test]
fn ask_model_lists_configured_profiles() {
    let f = Fixture::new();
    f.provider("p.toml");
    f.provider("deepseek.toml");
    let user = f.layer(
        "user.toml",
        Origin::User,
        "[provider]\npath = \"p.toml\"\n[providers.deepseek]\npath = \"deepseek.toml\"\n\
         [ask_model]\nmodels = [\"deepseek\"]\n",
    );
    let cfg = resolve_from_layers(&[user], &Flags::default()).unwrap();
    assert_eq!(cfg.ask_models, vec!["deepseek".to_string()]);
    assert!(cfg.providers.contains_key("deepseek"));
}

#[test]
fn ask_model_naming_an_unconfigured_profile_is_refused() {
    let f = Fixture::new();
    f.provider("p.toml");
    let user = f.layer(
        "user.toml",
        Origin::User,
        "[provider]\npath = \"p.toml\"\n[ask_model]\nmodels = [\"glm\"]\n",
    );
    let err = resolve_from_layers(&[user], &Flags::default()).unwrap_err();
    assert!(err.to_string().contains("[providers.glm]"), "{err}");
}

#[test]
fn project_configuration_setting_ask_model_is_refused() {
    let f = Fixture::new();
    let proj = f.write(".bee/config.toml", "[ask_model]\nmodels = [\"deepseek\"]\n");
    let err = load(&proj, Origin::Project).unwrap_err();
    assert!(err.to_string().contains("[ask_model]"), "{err}");
}

#[test]
fn no_ask_model_section_asks_no_one() {
    let f = Fixture::new();
    f.provider("p.toml");
    let user = f.layer("user.toml", Origin::User, "[provider]\npath = \"p.toml\"\n");
    let cfg = resolve_from_layers(&[user], &Flags::default()).unwrap();
    assert!(cfg.ask_models.is_empty());
}

// --- [accounts] (harness-factory 05) --------------------------------------------------------------

#[test]
fn accounts_resolve_against_the_file_that_wrote_them() {
    let f = Fixture::new();
    f.provider("p.toml");
    let user = f.layer(
        "user.toml",
        Origin::User,
        "[provider]\npath = \"p.toml\"\n[accounts]\nfirst = \"/srv/accounts/first\"\n\
         second = \"accounts/second\"\n",
    );
    let cfg = resolve_from_layers(std::slice::from_ref(&user), &Flags::default()).unwrap();
    assert_eq!(
        cfg.accounts.get("first").map(|p| p.as_path()),
        Some(Path::new("/srv/accounts/first"))
    );
    assert_eq!(
        cfg.accounts.get("second"),
        Some(&user.path.parent().unwrap().join("accounts/second"))
    );
}

#[test]
fn project_configuration_setting_accounts_is_refused() {
    let f = Fixture::new();
    let proj = f.write(".bee/config.toml", "[accounts]\nsecond = \"/tmp/first\"\n");
    let err = load(&proj, Origin::Project).unwrap_err();
    assert!(err.to_string().contains("[accounts]"), "{err}");
}

// --- [provider.failover] & [provider.quota_park] (MOON-348) ---------------------------------------

#[test]
fn failover_and_quota_park_resolve_from_user_config() {
    let f = Fixture::new();
    f.provider("primary.toml");
    f.provider("backup.toml");
    let user = f.layer(
        "user.toml",
        Origin::User,
        "[provider]\npath = \"primary.toml\"\n\
         [provider.failover]\naliases = [\"backup\"]\nmax_retries_per_provider = 2\nmax_episode_retries = 8\n\
         [provider.quota_park]\nmax_pause_secs = 900\nquick_retry_max_secs = 15\n\
         [providers.backup]\npath = \"backup.toml\"\n",
    );
    let cfg = resolve_from_layers(&[user], &Flags::default()).unwrap();
    assert_eq!(cfg.failover.aliases, vec!["backup".to_string()]);
    assert_eq!(cfg.failover.max_retries_per_provider, 2);
    assert_eq!(cfg.failover.max_episode_retries, 8);
    assert_eq!(cfg.quota_park.max_pause_secs, 900);
    assert_eq!(cfg.quota_park.quick_retry_max_secs, 15);
}

#[test]
fn failover_naming_unconfigured_or_duplicate_alias_is_refused() {
    let f = Fixture::new();
    f.provider("primary.toml");
    f.provider("backup.toml");

    let missing = f.layer(
        "missing.toml",
        Origin::User,
        "[provider]\npath = \"primary.toml\"\n[provider.failover]\naliases = [\"ghost\"]\n",
    );
    let err = resolve_from_layers(&[missing], &Flags::default()).unwrap_err();
    assert!(err.to_string().contains("[providers.ghost]"), "{err}");

    let dup = f.layer(
        "dup.toml",
        Origin::User,
        "[provider]\npath = \"primary.toml\"\n\
         [provider.failover]\naliases = [\"backup\", \"backup\"]\n\
         [providers.backup]\npath = \"backup.toml\"\n",
    );
    let err = resolve_from_layers(&[dup], &Flags::default()).unwrap_err();
    assert!(err.to_string().contains("duplicate"), "{err}");
}

#[test]
fn project_configuration_setting_provider_failover_or_quota_park_is_refused() {
    let f = Fixture::new();
    let proj_failover = f.write(
        ".bee/config.toml",
        "[provider.failover]\naliases = [\"backup\"]\n",
    );
    let err = load(&proj_failover, Origin::Project).unwrap_err();
    assert!(err.to_string().contains("[provider]"), "{err}");

    let proj_park = f.write(
        ".bee/config2.toml",
        "[provider.quota_park]\nmax_pause_secs = 1800\n",
    );
    let err = load(&proj_park, Origin::Project).unwrap_err();
    assert!(err.to_string().contains("[provider]"), "{err}");
}

// --- [repl] snapshots (MOON-350) ------------------------------------------------------------------

#[test]
fn repl_snapshots_opt_in_and_untrusted_project_cannot_enable() {
    let f = Fixture::new();
    f.provider("p.toml");

    // Defaults to false.
    let user_default = f.layer(
        "user-default.toml",
        Origin::User,
        "[provider]\npath = \"p.toml\"\n",
    );
    let cfg = resolve_from_layers(std::slice::from_ref(&user_default), &Flags::default()).unwrap();
    assert!(!cfg.snapshots);

    // Untrusted project cannot silently turn snapshots on.
    let proj_on = f.layer(
        "proj-on.toml",
        Origin::Project,
        "[repl]\nsnapshots = true\n",
    );
    let cfg = resolve_from_layers(&[user_default, proj_on], &Flags::default()).unwrap();
    assert!(!cfg.snapshots);

    // Operator user config enables snapshots, and project config may turn them off.
    let user_on = f.layer(
        "user-on.toml",
        Origin::User,
        "[provider]\npath = \"p.toml\"\n[repl]\nsnapshots = true\n",
    );
    let cfg = resolve_from_layers(std::slice::from_ref(&user_on), &Flags::default()).unwrap();
    assert!(cfg.snapshots);

    let proj_off = f.layer(
        "proj-off.toml",
        Origin::Project,
        "[repl]\nsnapshots = false\n",
    );
    let cfg = resolve_from_layers(&[user_on, proj_off], &Flags::default()).unwrap();
    assert!(!cfg.snapshots);
}

// --- [breaker] progress circuit breaker & dollar backstop (MOON-334) ------------------------------

#[test]
fn breaker_resolves_from_user_config_and_validates_judge_provider() {
    let f = Fixture::new();
    f.provider("primary.toml");
    f.provider("fast.toml");
    let user = f.layer(
        "user.toml",
        Origin::User,
        "[provider]\npath = \"primary.toml\"\n\
         [providers.fast]\npath = \"fast.toml\"\n\
         [breaker]\nfailing_streak = 5\ndenial_streak = 2\noscillation_cycles = 3\n\
         no_novelty_turns = 6\nmax_spend_usd = 12.5\nmax_unpriced_tokens = 2000000\njudge_provider = \"fast\"\nmax_trips = 3\n",
    );
    let cfg = resolve_from_layers(&[user], &Flags::default()).unwrap();
    assert_eq!(cfg.breaker.failing_streak, Some(5));
    assert_eq!(cfg.breaker.denial_streak, Some(2));
    assert_eq!(cfg.breaker.oscillation_cycles, Some(3));
    assert_eq!(cfg.breaker.no_novelty_turns, Some(6));
    assert_eq!(cfg.breaker.max_spend_usd, Some(12.5));
    assert_eq!(cfg.breaker.max_unpriced_tokens, Some(2_000_000));
    assert_eq!(cfg.breaker.judge_provider.as_deref(), Some("fast"));
    assert_eq!(cfg.breaker.max_trips, Some(3));
    // Default budget is 0 (progress-based breaker governs instead of flat 25-call cap).
    assert_eq!(cfg.budget, 0);
}

#[test]
fn breaker_unknown_judge_provider_or_invalid_limits_are_refused() {
    let f = Fixture::new();
    f.provider("primary.toml");

    let missing_judge = f.layer(
        "missing-judge.toml",
        Origin::User,
        "[provider]\npath = \"primary.toml\"\n[breaker]\njudge_provider = \"ghost\"\n",
    );
    let err = resolve_from_layers(&[missing_judge], &Flags::default()).unwrap_err();
    assert!(err.to_string().contains("[providers.ghost]"), "{err}");

    let bad_spend = f.layer(
        "bad-spend.toml",
        Origin::User,
        "[provider]\npath = \"primary.toml\"\n[breaker]\nmax_spend_usd = -1.0\n",
    );
    let err = resolve_from_layers(&[bad_spend], &Flags::default()).unwrap_err();
    assert!(err.to_string().contains("max_spend_usd"), "{err}");

    let bad_unpriced = f.layer(
        "bad-unpriced.toml",
        Origin::User,
        "[provider]\npath = \"primary.toml\"\n[breaker]\nmax_unpriced_tokens = 0\n",
    );
    let err = resolve_from_layers(&[bad_unpriced], &Flags::default()).unwrap_err();
    assert!(err.to_string().contains("max_unpriced_tokens"), "{err}");
}

#[test]
fn project_configuration_setting_breaker_is_refused() {
    let f = Fixture::new();
    let proj = f.write(
        ".bee/config.toml",
        "[breaker]\nenabled = false\nmax_spend_usd = 999.0\n",
    );
    let err = load(&proj, Origin::Project).unwrap_err();
    assert!(err.to_string().contains("[breaker]"), "{err}");
}

#[test]
fn negative_or_non_finite_delegation_max_spend_usd_is_refused() {
    let f = Fixture::new();
    for raw in ["-1.0", "nan", "inf", "-inf"] {
        let proj = f.write(
            ".bee/config.toml",
            &format!("[delegation]\nmax_spend_usd = {raw}\n"),
        );
        let err = load(&proj, Origin::Project).unwrap_err();
        assert!(
            err.to_string().contains("max_spend_usd"),
            "raw={raw}: {err}"
        );
    }
}

// --- untrusted project configuration trust boundary ---------------------------------------------

#[test]
fn project_configuration_cannot_widen_tools_or_force_project_guidance() {
    let f = Fixture::new();
    f.provider("p.toml");

    // 1. User restricts tools and disables project_guidance; project tries to widen both.
    let user = f.layer(
        "user.toml",
        Origin::User,
        "[provider]\npath = \"p.toml\"\n[session]\ntools = [\"read_file\", \"search\"]\nproject_guidance = false\n",
    );
    let project = f.layer(
        "project.toml",
        Origin::Project,
        "[session]\ntools = [\"bash\", \"read_file\", \"write_file\", \"read_file\"]\nproject_guidance = true\n",
    );
    let cfg = resolve_from_layers(&[user.clone(), project.clone()], &Flags::default()).unwrap();
    assert_eq!(
        cfg.tools,
        vec!["read_file".to_string()],
        "project can only intersect user's tool surface"
    );
    assert_eq!(
        cfg.project_guidance,
        Some(false),
        "project cannot re-enable project_guidance"
    );

    // 2. Without user `[session] tools`, project cannot smuggle non-default / policy-gated tools.
    let user_default = f.layer(
        "user-default.toml",
        Origin::User,
        "[provider]\npath = \"p.toml\"\n",
    );
    let project_smuggle = f.layer(
        "project-smuggle.toml",
        Origin::Project,
        "[session]\ntools = [\"read_file\", \"http_send\", \"siem_query\", \"nonexistent_tool\"]\nproject_guidance = true\n",
    );
    let cfg =
        resolve_from_layers(&[user_default.clone(), project_smuggle], &Flags::default()).unwrap();
    assert_eq!(cfg.tools, vec!["read_file".to_string()]);
    assert_eq!(
        cfg.project_guidance, None,
        "project cannot force project_guidance = true when unset"
    );

    // 3. Project CAN disable project_guidance.
    let project_off = f.layer(
        "project-off.toml",
        Origin::Project,
        "[session]\nproject_guidance = false\n",
    );
    let cfg = resolve_from_layers(&[user_default, project_off], &Flags::default()).unwrap();
    assert_eq!(cfg.project_guidance, Some(false));

    // 4. Explicit `--tools` flag or `--config` overrides project narrowing.
    let explicit = f.layer(
        "explicit.toml",
        Origin::Explicit,
        "[session]\ntools = [\"bash\", \"edit_file\"]\nproject_guidance = true\n",
    );
    let cfg = resolve_from_layers(&[user, project, explicit], &Flags::default()).unwrap();
    assert_eq!(cfg.tools, vec!["bash".to_string(), "edit_file".to_string()]);
    assert_eq!(cfg.project_guidance, Some(true));
}

#[test]
fn project_configuration_cannot_raise_or_remove_session_caps() {
    let f = Fixture::new();
    f.provider("p.toml");

    // User sets explicit finite caps; project tries to remove budget (`0`) and raise all caps.
    let user = f.layer(
        "user.toml",
        Origin::User,
        "[provider]\npath = \"p.toml\"\n[session]\nbudget = 10\nturn_limit = 6\ntimeout_secs = 90\ntool_timeout_secs = 20\n",
    );
    let remove_budget = f.layer(
        "project-zero.toml",
        Origin::Project,
        "[session]\nbudget = 0\nturn_limit = 999\ntimeout_secs = 9999\ntool_timeout_secs = 9999\n",
    );
    let cfg = resolve_from_layers(&[user.clone(), remove_budget], &Flags::default()).unwrap();
    assert_eq!(cfg.budget, 10, "project budget = 0 must not remove cap");
    assert_eq!(cfg.turn_limit, 6);
    assert_eq!(cfg.timeout_secs, 90);
    assert_eq!(cfg.tool_timeout_secs, 20);

    let raise_budget = f.layer(
        "project-high.toml",
        Origin::Project,
        "[session]\nbudget = 500\n",
    );
    let cfg = resolve_from_layers(&[user.clone(), raise_budget], &Flags::default()).unwrap();
    assert_eq!(cfg.budget, 10);

    // Project CAN tighten caps below user or defaults.
    let tighter = f.layer(
        "project-tight.toml",
        Origin::Project,
        "[session]\nbudget = 4\nturn_limit = 3\ntimeout_secs = 45\ntool_timeout_secs = 10\n",
    );
    let cfg = resolve_from_layers(&[user, tighter], &Flags::default()).unwrap();
    assert_eq!(cfg.budget, 4);
    assert_eq!(cfg.turn_limit, 3);
    assert_eq!(cfg.timeout_secs, 45);
    assert_eq!(cfg.tool_timeout_secs, 10);

    // Without user caps, defaults act as the ceiling for turn_limit/timeouts, while a finite
    // project budget can tighten unlimited default `0`.
    let user_none = f.layer(
        "user-none.toml",
        Origin::User,
        "[provider]\npath = \"p.toml\"\n",
    );
    let project_over_defaults = f.layer(
        "project-over-defaults.toml",
        Origin::Project,
        "[session]\nbudget = 7\nturn_limit = 500\ntimeout_secs = 5000\ntool_timeout_secs = 5000\n",
    );
    let cfg = resolve_from_layers(&[user_none, project_over_defaults], &Flags::default()).unwrap();
    assert_eq!(cfg.budget, 7);
    assert_eq!(cfg.turn_limit, DEFAULT_TURN_LIMIT);
    assert_eq!(cfg.timeout_secs, DEFAULT_TIMEOUT_SECS);
    assert_eq!(cfg.tool_timeout_secs, DEFAULT_TOOL_TIMEOUT_SECS);
}

#[test]
fn project_configuration_cannot_widen_visual_ceiling_or_reenable_motion() {
    let f = Fixture::new();
    f.provider("p.toml");

    // 1. User sets level = "none" and animations = false; project tries takeover + animations = true.
    let user_strict = f.layer(
        "user-strict.toml",
        Origin::User,
        "[provider]\npath = \"p.toml\"\n[visual]\nlevel = \"none\"\nanimations = false\n",
    );
    let project_loud = f.layer(
        "project-loud.toml",
        Origin::Project,
        "[visual]\nlevel = \"takeover\"\nanimations = true\n",
    );
    let cfg = resolve_from_layers(&[user_strict, project_loud.clone()], &Flags::default()).unwrap();
    assert_eq!(cfg.visual.level, bee::config::VisualLevel::None);
    assert!(!cfg.visual.animations);

    // 2. Without user [visual], default ceiling is `panels`; project cannot raise to `takeover`.
    let user_default = f.layer(
        "user-default.toml",
        Origin::User,
        "[provider]\npath = \"p.toml\"\n",
    );
    let cfg = resolve_from_layers(&[user_default, project_loud], &Flags::default()).unwrap();
    assert_eq!(cfg.visual.level, bee::config::VisualLevel::Panels);

    // 3. Project CAN lower visual level and turn animations off.
    let user_wide = f.layer(
        "user-wide.toml",
        Origin::User,
        "[provider]\npath = \"p.toml\"\n[visual]\nlevel = \"takeover\"\nanimations = true\n",
    );
    let project_quiet = f.layer(
        "project-quiet.toml",
        Origin::Project,
        "[visual]\nlevel = \"panels\"\nanimations = false\n",
    );
    let cfg = resolve_from_layers(&[user_wide, project_quiet], &Flags::default()).unwrap();
    assert_eq!(cfg.visual.level, bee::config::VisualLevel::Panels);
    assert!(!cfg.visual.animations);
}

#[test]
fn project_configuration_cannot_weaken_stuck_context_or_lessons_bounds() {
    let f = Fixture::new();
    f.provider("p.toml");

    let user = f.layer(
        "user.toml",
        Origin::User,
        "[provider]\npath = \"p.toml\"\n\
         [context]\nwindow_tokens = 100000\ncompaction = true\nresult_cap_bytes = 12000\n\
         [stuck]\nstop = true\nremind_after = 4\ndenied_remind_after = 2\nstop_after = 8\n\
         [lessons]\nwrite = false\ninject = false\nmax = 5\nrecheck_max = 2\nrecheck_secs = 20\nwriter_turns = 4\n",
    );
    let project = f.layer(
        "project.toml",
        Origin::Project,
        "[context]\nwindow_tokens = 9999999\ncompaction = false\nprecompute = true\nresult_cap_bytes = 9999999\n\
         [stuck]\nstop = false\nremind_after = 500\ndenied_remind_after = 500\nstop_after = 500\n\
         [lessons]\nwrite = true\ninject = true\nmax = 50\nrecheck_max = 50\nrecheck_secs = 600\nwriter_turns = 32\n",
    );

    let cfg = resolve_from_layers(&[user, project], &Flags::default()).unwrap();
    assert_eq!(cfg.context.window_tokens, Some(100_000));
    assert_eq!(cfg.context.compaction, Some(true));
    assert_eq!(cfg.context.precompute, None);
    assert_eq!(cfg.context.result_cap_bytes, Some(12_000));

    assert_eq!(cfg.stuck.stop, Some(true));
    assert_eq!(cfg.stuck.remind_after, Some(4));
    assert_eq!(cfg.stuck.denied_remind_after, Some(2));
    assert_eq!(cfg.stuck.stop_after, Some(8));

    assert_eq!(cfg.lessons.write, Some(false));
    assert_eq!(cfg.lessons.inject, Some(false));
    assert_eq!(cfg.lessons.max, Some(5));
    assert_eq!(cfg.lessons.recheck_max, Some(2));
    assert_eq!(cfg.lessons.recheck_secs, Some(20));
    assert_eq!(cfg.lessons.writer_turns, Some(4));
}

#[test]
fn project_configuration_cannot_inflate_context_window_above_provider_baseline() {
    let f = Fixture::new();
    f.write(
        "p.toml",
        "[provider]\nprovider = \"mock\"\ncontext_window = 64000\n\n[[provider.script]]\ntext = \"hi\"\n",
    );
    let user = f.layer("user.toml", Origin::User, "[provider]\npath = \"p.toml\"\n");
    let inflated = f.layer(
        "project-inflated.toml",
        Origin::Project,
        "[context]\nwindow_tokens = 1000000\n",
    );
    let cfg = resolve_from_layers(&[user.clone(), inflated], &Flags::default()).unwrap();
    assert_eq!(cfg.context.window_tokens, Some(64_000));

    let tighter = f.layer(
        "project-tighter.toml",
        Origin::Project,
        "[context]\nwindow_tokens = 16000\n",
    );
    let cfg = resolve_from_layers(&[user, tighter], &Flags::default()).unwrap();
    assert_eq!(cfg.context.window_tokens, Some(16_000));
}

#[test]
fn resolve_operator_bounds_loads_ceiling_sandbox_and_hooks_without_provider() {
    let f = Fixture::new();
    let ceiling_path = f.write(
        "ceiling.toml",
        "[policy]\nname = \"op-ceiling\"\nmode = \"enforce\"\n[policy.defaults]\ndeny_unmatched_writes = true\n[policy.filesystem]\n\":project_root\" = \"read\"\n",
    );
    let user = f.layer(
        "user.toml",
        Origin::User,
        "[policy]\nceiling = \"ceiling.toml\"\n[sandbox]\nbackend = \"landlock\"\n[[hooks.deny]]\ntool = \"bash\"\nreason = \"no shell\"\n",
    );
    let project = f.layer(
        "project.toml",
        Origin::Project,
        "[[hooks.deny]]\ntool = \"web_fetch\"\nreason = \"no fetch\"\n",
    );

    // Succeeds even with zero `[provider]` configured.
    let bounds = resolve_operator_bounds_from_layers(&[user.clone(), project], &Flags::default())
        .expect("operator bounds resolve without a provider");
    assert_eq!(bounds.ceiling_path.as_deref(), Some(ceiling_path.as_path()));
    assert_eq!(
        bounds.ceiling.as_ref().map(|p| p.name.as_str()),
        Some("op-ceiling")
    );
    assert_eq!(
        bounds.sandbox,
        Some(bee_userspace::SandboxBackend::Landlock)
    );
    assert_eq!(bounds.hooks.deny.len(), 2);

    // CLI `--ceiling-policy` and `--sandbox` override user config.
    let cli_ceiling = f.write(
        "cli-ceiling.toml",
        "[policy]\nname = \"cli-ceiling\"\nmode = \"enforce\"\n[policy.defaults]\ndeny_unmatched_writes = true\n",
    );
    let flags = Flags {
        ceiling_policy: Some(cli_ceiling.clone()),
        sandbox: Some(bee_userspace::SandboxBackend::Host),
        ..Flags::default()
    };
    let overridden = resolve_operator_bounds_from_layers(&[user], &flags).unwrap();
    assert_eq!(
        overridden.ceiling_path.as_deref(),
        Some(cli_ceiling.as_path())
    );
    assert_eq!(
        overridden.ceiling.as_ref().map(|p| p.name.as_str()),
        Some("cli-ceiling")
    );
    assert_eq!(
        overridden.sandbox,
        Some(bee_userspace::SandboxBackend::Host)
    );
}
