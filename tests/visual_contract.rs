use bee::render_api::RenderOutcome;
use bee::render_spec::{EffectSpec, PanelOp, RenderSpec};
static VP_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Build an engine wired to a fresh context and run `script`, returning what it produced.
/// Does **not** touch the viewport lock — callers below hold it.
fn run_inner(script: &str) -> Result<RenderOutcome, String> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(bee::render_api::evaluate_with(
            bee::render_api::VisualLanguage::TypeScript,
            script,
            &bee::Sandbox::host(vec![]),
        ))
}

/// Run `script` against an **unconstrained** viewport (the headless default), serialized so a
/// concurrent fit-guard test can't leak its viewport into this one.
fn run(script: &str) -> Result<RenderOutcome, String> {
    let _g = VP_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    bee::viz::viewport::reset();
    run_inner(script)
}

#[test]
fn markdown_commits_its_source_not_a_rendering() {
    // 010: the spec carries source, so the transcript stays renderer-free and a replay
    // re-renders at the width the replaying terminal has.
    // `r##` because the markdown content contains `"#`, which would close an `r#` literal.
    let out = run(r##"render(markdown("# Title\n\nbody **here**"));"##).unwrap();
    let spec = out.inline.expect("committed inline");
    match spec {
        RenderSpec::Markdown { content } => {
            assert!(content.contains("# Title"));
            assert!(content.contains("**here**"), "source, verbatim");
        }
        other => panic!("expected a markdown spec, got {other:?}"),
    }
}

#[test]
fn a_markdown_block_takes_an_effect_and_a_panel_like_any_other_widget() {
    // `effect` mutates the widget rather than chaining, so this is the two-statement form the
    // rest of the surface uses.
    let out =
        run(r##"const w = markdown("# Notes"); w.effect(fade_in(300)); render_to("notes", w);"##)
            .unwrap();
    assert_eq!(out.panel_ops.len(), 1);
    assert!(matches!(
        &out.panel_ops[0],
        PanelOp::Upsert {
            effect: Some(EffectSpec::FadeIn { ms: 300 }),
            ..
        }
    ));
}

#[test]
fn log_tail_builds_lines_with_and_without_levels() {
    let out = run(concat!(
        r#"const l = log_tail("denials");"#,
        r#"l.line("policy loaded");"#,
        r#"l.line("open /etc/shadow blocked", "error");"#,
        r#"l.max_rows(4);"#,
        r#"render_to("audit", l);"#,
    ))
    .unwrap();
    let [PanelOp::Upsert { id, spec, .. }] = &out.panel_ops[..] else {
        panic!("expected one upsert, got {:?}", out.panel_ops);
    };
    assert_eq!(id, "audit");
    match spec {
        RenderSpec::LogTail {
            title,
            lines,
            max_rows,
        } => {
            assert_eq!(title, "denials");
            assert_eq!(max_rows, &Some(4));
            assert_eq!(lines.len(), 2);
            assert_eq!(lines[0].level, None);
            assert_eq!(lines[1].level.as_deref(), Some("error"));
        }
        other => panic!("expected a log tail, got {other:?}"),
    }
}

#[test]
fn render_commits_inline_and_no_panel_ops() {
    let out = run(r#"render(text("hi"));"#).unwrap();
    assert!(out.inline.is_some());
    assert!(out.panel_ops.is_empty());
}

#[test]
fn render_to_emits_an_upsert() {
    let out = run(r#"render_to("metrics", text("hi"));"#).unwrap();
    assert!(
        out.inline.is_none(),
        "a panel render does not also go inline"
    );
    assert!(matches!(
        &out.panel_ops[..],
        [PanelOp::Upsert { id, ttl_ms: None, .. }] if id == "metrics"
    ));
}

#[test]
fn inline_and_panels_coexist_in_one_script() {
    // The old single-commit model let a later render_to clobber an earlier inline render.
    let out = run(r#"render(text("chat")); render_to("a", text("A")); render_to("b", text("B"));"#)
        .unwrap();
    assert!(out.inline.is_some(), "the inline render survives");
    assert_eq!(out.panel_ops.len(), 2, "both panels are addressed");
}

#[test]
fn render_to_ttl_carries_the_expiry_and_rejects_non_positive() {
    let out = run(r#"render_to_ttl("flash", text("x"), 500);"#).unwrap();
    assert!(matches!(
        &out.panel_ops[..],
        [PanelOp::Upsert {
            ttl_ms: Some(500),
            ..
        }]
    ));
    assert!(run(r#"render_to_ttl("flash", text("x"), 0);"#).is_err());
    assert!(run(r#"render_to_ttl("flash", text("x"), -5);"#).is_err());
}

#[test]
fn ttl_is_clamped_to_a_day() {
    let out = run(r#"render_to_ttl("f", text("x"), 999999999);"#).unwrap();
    assert!(matches!(
        &out.panel_ops[..],
        [PanelOp::Upsert { ttl_ms: Some(ms), .. }] if *ms == 24 * 60 * 60 * 1000
    ));
}

#[test]
fn remove_panel_and_clear_panels_emit_ops() {
    let out = run(r#"remove_panel("old");"#).unwrap();
    assert!(matches!(&out.panel_ops[..], [PanelOp::Remove { id }] if id == "old"));

    let out = run(r#"clear_panels();"#).unwrap();
    assert!(matches!(&out.panel_ops[..], [PanelOp::Clear]));
}

#[test]
fn ops_keep_script_order() {
    let out = run(r#"clear_panels(); render_to("a", text("A")); remove_panel("b");"#).unwrap();
    assert!(matches!(out.panel_ops[0], PanelOp::Clear));
    assert!(matches!(out.panel_ops[1], PanelOp::Upsert { .. }));
    assert!(matches!(out.panel_ops[2], PanelOp::Remove { .. }));
}

// --- Fit guard: fail the script when the surface can't display the widget -------------------
//
// These publish process-global viewport state, so they share one mutex and reset afterwards.
use bee::viz::viewport::{self, Viewport};

/// Run `script` with `vp` published, always restoring the unconstrained default.
fn run_with_viewport(vp: Viewport, script: &str) -> Result<RenderOutcome, String> {
    let _g = VP_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    viewport::set(vp);
    let out = run_inner(script);
    viewport::reset();
    out
}

/// A roomy full-screen viewport: 120×40, 70-col chat, 48-col panels, slots to spare.
fn roomy() -> Viewport {
    Viewport {
        cols: 120,
        rows: 40,
        inline_cols: 70,
        panel_cols: 48,
        panel_slots_free: 5,
        live_panels: vec!["existing".into()],
        full_screen: true,
        constrained: true,
    }
}

#[test]
fn headless_never_fails_a_render() {
    // The default (unconstrained) viewport must not reject anything — episodes and batch runs
    // have no screen at all.
    let _g = VP_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    viewport::reset();
    assert!(run_inner(r#"render(grid(2, 12));"#).is_ok());
}

#[test]
fn a_terminal_below_the_hard_floor_fails_every_render() {
    let vp = Viewport {
        cols: 30,
        rows: 8,
        ..roomy()
    };
    let err = run_with_viewport(vp, r#"render(text("hi"));"#).unwrap_err();
    assert!(err.contains("too small"), "got: {err}");
    assert!(err.contains("40×10"), "message names the minimum: {err}");
}

#[test]
fn a_widget_wider_than_the_chat_pane_fails_inline() {
    // A 12-column grid needs ≥96 columns; the chat pane is 70.
    let err = run_with_viewport(roomy(), r#"render(grid(1, 12));"#).unwrap_err();
    assert!(err.contains("at least"), "got: {err}");
    assert!(err.contains("70"), "message names the actual width: {err}");
}

#[test]
fn a_widget_wider_than_a_panel_fails_and_suggests_inline() {
    // 8 columns ≥ 64 > the 48-col panel, but still fits the 70-col chat pane.
    let err = run_with_viewport(roomy(), r#"render_to("m", grid(1, 8));"#).unwrap_err();
    assert!(err.contains("panel is only 48"), "got: {err}");
    assert!(
        err.contains("inline"),
        "should point at the roomier surface: {err}"
    );
}

#[test]
fn a_new_panel_fails_when_the_column_is_full_but_an_update_still_works() {
    let full = Viewport {
        panel_slots_free: 0,
        ..roomy()
    };
    let err = run_with_viewport(full.clone(), r#"render_to("brand-new", text("x"));"#).unwrap_err();
    assert!(err.contains("panel column is full"), "got: {err}");
    assert!(
        err.contains("remove_panel") && err.contains("clear_panels"),
        "message names the escape hatch: {err}"
    );
    assert!(err.contains("existing"), "and lists reusable ids: {err}");

    // Updating a panel that already exists needs no free slot.
    assert!(run_with_viewport(full, r#"render_to("existing", text("x"));"#).is_ok());
}

#[test]
fn ttl_renders_are_fit_checked_too() {
    let full = Viewport {
        panel_slots_free: 0,
        ..roomy()
    };
    assert!(run_with_viewport(full, r#"render_to_ttl("new", text("x"), 500);"#).is_err());
}

#[test]
fn the_inline_repl_only_constrains_width_not_height() {
    // Height is unbounded there (it scrolls), so a short terminal must not fail a render.
    let inline = Viewport {
        cols: 50,
        rows: 0,
        inline_cols: 50,
        full_screen: false,
        constrained: true,
        ..Viewport::unconstrained()
    };
    assert!(run_with_viewport(inline.clone(), r#"render(text("hi"));"#).is_ok());
    // A panel render falls back inline there, so it's checked against the inline width.
    assert!(run_with_viewport(inline, r#"render_to("m", grid(1, 12));"#).is_err());
}

#[test]
fn render_to_accepts_the_full_legal_charset() {
    assert!(run(r#"render_to("ab_9-z", text("x"));"#).is_ok());
}

#[test]
fn panel_ids_are_validated_on_every_entry_point() {
    // Empty, oversized, and out-of-charset ids all fail closed (contracts/rhai-panel-api.md).
    assert!(run(r#"render_to("", text("x"));"#).is_err());
    let long = "a".repeat(33);
    assert!(run(&format!(r#"render_to("{long}", text("x"));"#)).is_err());
    assert!(
        run(r#"render_to("Metrics", text("x"));"#).is_err(),
        "uppercase rejected"
    );
    assert!(
        run(r#"render_to("a b", text("x"));"#).is_err(),
        "space rejected"
    );
    assert!(
        run(r#"render_to("pan/el", text("x"));"#).is_err(),
        "slash rejected"
    );
    assert!(
        run(r#"remove_panel("Nope");"#).is_err(),
        "remove validates too"
    );
    assert!(
        run(r#"render_to_ttl("Nope", text("x"), 10);"#).is_err(),
        "ttl validates too"
    );
}

mod effects {
    use super::run;
    use bee::render_spec::{EffectDirection, EffectSpec};

    use bee::render_spec::PanelOp;

    /// Run `script` on a fully-registered engine and return the effect attached to the first panel.
    fn attached(script: &str) -> Option<EffectSpec> {
        let out = run(script).expect("script ran");
        out.panel_ops.into_iter().find_map(|op| match op {
            PanelOp::Upsert { effect, .. } => effect,
            _ => None,
        })
    }

    #[test]
    fn every_constructor_produces_its_spec() {
        let cases: Vec<(&str, EffectSpec)> = vec![
            ("fade_in(300)", EffectSpec::FadeIn { ms: 300 }),
            ("fade_out(300)", EffectSpec::FadeOut { ms: 300 }),
            ("dissolve_in(300)", EffectSpec::DissolveIn { ms: 300 }),
            ("dissolve_out(300)", EffectSpec::DissolveOut { ms: 300 }),
            (
                r#"slide_in("left", 400)"#,
                EffectSpec::SlideIn {
                    direction: EffectDirection::Left,
                    ms: 400,
                },
            ),
            (
                r#"slide_out("right", 400)"#,
                EffectSpec::SlideOut {
                    direction: EffectDirection::Right,
                    ms: 400,
                },
            ),
            (
                r#"sweep_in("top", 400)"#,
                EffectSpec::SweepIn {
                    direction: EffectDirection::Top,
                    ms: 400,
                },
            ),
            (
                r#"sweep_out("bottom", 400)"#,
                EffectSpec::SweepOut {
                    direction: EffectDirection::Bottom,
                    ms: 400,
                },
            ),
            (
                r#"pulse("sting", 200)"#,
                EffectSpec::Pulse {
                    color: "sting".into(),
                    ms: 200,
                },
            ),
            ("glow(500)", EffectSpec::Glow { ms: 500 }),
            ("evolve_in(600)", EffectSpec::EvolveIn { ms: 600 }),
            ("evolve_out(600)", EffectSpec::EvolveOut { ms: 600 }),
        ];
        for (expr, want) in cases {
            let script = format!(r#"const w = text("x"); w.effect({expr}); render_to("p", w);"#);
            assert_eq!(attached(&script), Some(want), "for {expr}");
        }
    }

    #[test]
    fn a_duration_outside_the_band_is_clamped_not_refused() {
        // FR-023: a model that guesses 5000ms gets a 2000ms animation and keeps working.
        let long = attached(r#"const w = text("x"); w.effect(fade_in(5000)); render_to("p", w);"#);
        assert_eq!(long, Some(EffectSpec::FadeIn { ms: 2000 }));

        let short = attached(r#"const w = text("x"); w.effect(fade_in(10)); render_to("p", w);"#);
        assert_eq!(short, Some(EffectSpec::FadeIn { ms: 100 }));

        // Even nonsense clamps rather than erroring — it is decoration, not a contract.
        let negative = attached(r#"const w = text("x"); w.effect(glow(-5)); render_to("p", w);"#);
        assert_eq!(negative, Some(EffectSpec::Glow { ms: 100 }));
    }

    #[test]
    fn the_clamped_value_is_what_gets_recorded() {
        // The transcript must carry the *effective* duration, so a replay reproduces the animation
        // the operator actually saw rather than re-clamping a value that never played.
        let out =
            run(r#"const w = text("x"); w.effect(fade_in(9999)); render_to("p", w);"#).unwrap();
        let json = serde_json::to_string(&out.panel_ops[0]).unwrap();
        assert!(json.contains("\"ms\":2000"), "{json}");
        assert!(!json.contains("9999"), "{json}");
    }

    #[test]
    fn an_unknown_direction_falls_back_to_left() {
        let got = attached(
            r#"const w = text("x"); w.effect(slide_in("sideways", 400)); render_to("p", w);"#,
        );
        assert_eq!(
            got,
            Some(EffectSpec::SlideIn {
                direction: EffectDirection::Left,
                ms: 400
            })
        );
    }

    #[test]
    fn an_unknown_color_is_carried_through_for_the_theme_to_resolve() {
        // Not validated here: which palette names exist depends on the theme active at render time,
        // so an unknown one becomes the `info` role in the resolver, not a script error.
        let got = attached(
            r#"const w = text("x"); w.effect(pulse("chartreuse", 200)); render_to("p", w);"#,
        );
        assert_eq!(
            got,
            Some(EffectSpec::Pulse {
                color: "chartreuse".into(),
                ms: 200
            })
        );
    }

    #[test]
    fn an_effect_attaches_to_every_widget_type() {
        // FR-022: any widget, not just the ones that happen to be easy to wrap.
        for ctor in [
            r#"bar_chart("t")"#,
            r#"line_chart("t")"#,
            r#"sparkline("t", [1, 2, 3])"#,
            r#"table("t")"#,
            r#"gauge("t", 0.5)"#,
            r#"dots("t")"#,
            r#"text("t")"#,
            "vsplit()",
            "hsplit()",
            r#"separator()"#,
        ] {
            let script = format!(r#"const w = {ctor}; w.effect(fade_in(200)); render_to("p", w);"#);
            assert_eq!(
                attached(&script),
                Some(EffectSpec::FadeIn { ms: 200 }),
                "no effect attached to {ctor}"
            );
        }
    }

    #[test]
    fn the_last_attached_effect_wins() {
        // Matches every other setter on the drawing API.
        let got = attached(
            r#"const w = text("x"); w.effect(fade_in(200)); w.effect(glow(500)); render_to("p", w);"#,
        );
        assert_eq!(got, Some(EffectSpec::Glow { ms: 500 }));
    }

    #[test]
    fn a_widget_with_no_effect_records_none_meaning_default_transition() {
        // `None` is "use the default transition", never "no animation" — suppressing motion is the
        // kill switch's job.
        let out = run(r#"render_to("p", text("x"));"#).unwrap();
        assert!(matches!(
            &out.panel_ops[0],
            PanelOp::Upsert { effect: None, .. }
        ));
        let json = serde_json::to_string(&out.panel_ops[0]).unwrap();
        assert!(!json.contains("effect"), "absent, not null: {json}");
    }

    #[test]
    fn an_effect_on_an_inline_render_rides_along_too() {
        let out = run(r#"const w = text("x"); w.effect(evolve_in(600)); render(w);"#).unwrap();
        assert_eq!(
            out.inline_effect,
            Some(EffectSpec::EvolveIn { ms: 600 }),
            "an inline widget can carry a transition as well as a panel"
        );
    }

    mod takeover_tests {
        use super::run;
        use bee::config::{VisualConfig, VisualLevel};
        use bee::render_spec::EffectSpec;

        #[test]
        fn render_fullscreen_produces_an_overlay_target() {
            // FR-013a: the target is explicit at the call site, so the visual gate can act on it before
            // any panel or overlay state mutates.
            let out = run(r#"render_fullscreen(text("x"));"#).expect("script ran");
            let (_, ttl, _) = out.overlay.expect("an overlay was requested");
            assert_eq!(ttl, None, "no request means the configured lifetime");
            assert!(
                out.inline.is_none(),
                "a takeover is not also an inline render"
            );
        }

        #[test]
        fn render_fullscreen_ttl_carries_the_requested_lifetime() {
            let out = run(r#"render_fullscreen_ttl(text("x"), 10000);"#).expect("script ran");
            let (_, ttl, _) = out.overlay.expect("overlay");
            assert_eq!(ttl, Some(10_000));
        }

        #[test]
        fn a_non_positive_lifetime_is_a_script_error_like_render_to_ttl() {
            assert!(run(r#"render_fullscreen_ttl(text("x"), 0);"#).is_err());
            assert!(run(r#"render_fullscreen_ttl(text("x"), -5);"#).is_err());
        }

        #[test]
        fn an_over_long_lifetime_is_not_an_error_because_the_config_clamps_it() {
            // FR-021: the ceiling is the operator's decision, not the script's mistake. Clamping happens
            // when the overlay is constructed, against the configured maximum.
            let out = run(r#"render_fullscreen_ttl(text("x"), 900000);"#).expect("script ran");
            let (_, ttl, _) = out.overlay.expect("overlay");
            assert_eq!(
                bee::visual_gate::resolve_ttl(ttl, &VisualConfig::default()),
                30_000,
                "clamped to the configured default, silently"
            );
        }

        #[test]
        fn a_takeover_carries_its_attached_effect() {
            let out =
                run(r#"const c = line_chart("t"); c.effect(fade_in(300)); render_fullscreen(c);"#)
                    .expect("script ran");
            let (_, _, effect) = out.overlay.expect("overlay");
            assert_eq!(effect, Some(EffectSpec::FadeIn { ms: 300 }));
        }

        #[test]
        fn the_takeover_panel_id_is_reserved_against_direct_use() {
            // Research R7: the downgrade path owns this id. A script writing to it directly could forge
            // or clobber a downgraded takeover, so both commit verbs refuse it — and the error names the
            // verb the script actually wanted.
            let err = run(r#"render_to("takeover", text("x"));"#).expect_err("must be refused");
            assert!(err.contains("reserved"), "{err}");
            assert!(
                err.contains("render_fullscreen"),
                "points at the right verb: {err}"
            );
            assert!(run(r#"render_to_ttl("takeover", text("x"), 500);"#).is_err());
            assert!(run(r#"remove_panel("takeover");"#).is_err());
            // Neighbouring ids are unaffected — only the exact reserved name is refused.
            assert!(run(r#"render_to("takeover2", text("x"));"#).is_ok());
        }

        #[test]
        fn a_takeover_below_the_level_lands_in_the_reserved_panel_with_a_note() {
            // FR-009 end to end through the gate: the model gets a working visual and is told what
            // happened, rather than a failed tool call.
            let out = run(r#"render_fullscreen(text("x"));"#).expect("script ran");
            let (gated, notes) = bee::tools::render::apply_visual_gate(out, VisualLevel::Panels);
            assert!(gated.overlay.is_none(), "not admitted at this level");
            assert_eq!(gated.panel_ops.len(), 1, "it landed in a panel instead");
            assert_eq!(
                notes,
                vec!["downgraded to panel: visual level does not allow takeover"]
            );
        }

        #[test]
        fn a_takeover_at_level_takeover_passes_through_untouched() {
            let out = run(r#"render_fullscreen_ttl(text("x"), 5000);"#).expect("script ran");
            let (gated, notes) = bee::tools::render::apply_visual_gate(out, VisualLevel::Takeover);
            let (_, ttl, _) = gated.overlay.expect("admitted");
            assert_eq!(ttl, Some(5_000));
            assert!(notes.is_empty());
        }

        #[test]
        fn a_takeover_at_level_none_renders_inline_with_its_effect_intact() {
            // FR-024's neighbour: the *content* still renders. Whether its effect then plays is the
            // resolver's call, and at level none it will not — but the script does not fail either way.
            let out = run(r#"const c = text("x"); c.effect(glow(400)); render_fullscreen(c);"#)
                .expect("ran");
            let (gated, notes) = bee::tools::render::apply_visual_gate(out, VisualLevel::None);
            assert!(gated.overlay.is_none());
            assert!(gated.inline.is_some(), "the content still renders");
            assert_eq!(gated.inline_effect, Some(EffectSpec::Glow { ms: 400 }));
            assert_eq!(notes, vec!["downgraded to inline: visual level is none"]);
        }
    }
}

#[test]
fn rust_rejects_forged_visual_output() {
    for source in [
        "const w = grid(1, 1); w.data.rows = 100; render(w);",
        "const w = sprite(1, 1, palette()); w.data.spec.pixels = []; render(w);",
        "__bee_output.panel_ops = [{op: 'remove', id: 'takeover'}];",
        "const w = gauge('bad', 0.5); w.data.value = 2; render(w);",
    ] {
        assert!(run(source).is_err(), "{source}");
    }
}

#[test]
fn every_shipped_visual_runs() {
    let dir =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("specs/003-visual-render/examples");
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_some_and(|ext| ext == "ts") {
            let script = std::fs::read_to_string(&path).unwrap();
            let out = run(&script).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
            assert!(!out.is_empty(), "{}", path.display());
        }
    }
}
