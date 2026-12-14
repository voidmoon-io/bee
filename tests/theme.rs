//! Configurable themes (005-themes), end-to-end through the process-wide active theme. This test
//! binary installs `catppuccin-mocha` once (the `OnceLock` active theme is per-process, so a single
//! binary pins a single theme) and exercises chart color resolution through the headless buffer
//! pipeline (SC-033).

use bee::render_spec::{Bar, RenderSpec};
use bee::viz;
use bee::viz::export::{buffer_to_ansi, render_spec_to_buffer};

/// Install mocha + color-enabled ambient state while holding the env lock.
fn setup_mocha() -> crate::env_lock::EnvGuard {
    let mut env = crate::env_lock::EnvGuard::blocking_lock();
    env.remove("NO_COLOR");
    viz::init_theme(viz::themes::catppuccin_mocha());
    env
}

#[test]
fn chart_accent_color_resolves_through_theme() {
    // SC-033: a bar chart colored "accent" picks up mocha's blue (#89b4fa = 137;180;250) as truecolor
    // through the headless ratatui buffer pipeline.
    let _env = setup_mocha();
    let spec = RenderSpec::BarChart {
        title: "load".into(),
        bars: vec![
            Bar {
                label: "a".into(),
                value: 10,
            },
            Bar {
                label: "b".into(),
                value: 30,
            },
        ],
        x_label: None,
        y_label: None,
        color: Some("accent".into()),
    };
    let rendered = buffer_to_ansi(&render_spec_to_buffer(&spec, 60));
    assert!(
        rendered.contains("38;2;137;180;250"),
        "expected mocha accent bars: {rendered:?}"
    );
}

#[test]
fn extended_palette_color_resolves() {
    // A chart referencing an extended color name (mocha "peach" = #fab387 = 250;179;135) resolves
    // through theme.extended.
    let _env = setup_mocha();
    let spec = RenderSpec::BarChart {
        title: "x".into(),
        bars: vec![Bar {
            label: "a".into(),
            value: 5,
        }],
        x_label: None,
        y_label: None,
        color: Some("peach".into()),
    };
    let rendered = buffer_to_ansi(&render_spec_to_buffer(&spec, 40));
    assert!(
        rendered.contains("38;2;250;179;135"),
        "expected peach bars: {rendered:?}"
    );
}
