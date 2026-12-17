//! Persisted operator UI & dock layout preferences (`~/.config/bee/ui.toml` and `.bee/ui.toml`).
//!
//! Operator-owned: an agent cannot write this file, and a missing or malformed file never prevents
//! the TUI from starting. User config supplies defaults; project `.bee/ui.toml` (when present) can
//! override per-repo dock order and pinned panels.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// Persisted Cockpit v2 preferences.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UiLayoutPrefs {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub theme: Option<String>,
    #[serde(default)]
    pub dock_zoom: bool,
    pub dock_width: Option<u16>,
    pub output_height: Option<u16>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pinned: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub order: Vec<String>,
}

/// User-level UI preferences path (`$XDG_CONFIG_HOME/bee/ui.toml` or `$HOME/.config/bee/ui.toml`).
pub fn user_ui_path() -> Option<PathBuf> {
    crate::viz::theme::config_path().map(|p| p.with_file_name("ui.toml"))
}

/// Project-level UI preferences path (`.bee/ui.toml`).
pub fn project_ui_path(workdir: &Path) -> PathBuf {
    workdir.join(".bee").join("ui.toml")
}

fn read_file(path: &Path) -> Option<UiLayoutPrefs> {
    let text = std::fs::read_to_string(path).ok()?;
    toml::from_str(&text).ok()
}

/// Load merged preferences (user defaults layered with optional project overrides).
pub fn load(workdir: Option<&Path>) -> UiLayoutPrefs {
    let mut prefs = user_ui_path()
        .as_deref()
        .and_then(read_file)
        .unwrap_or_default();
    if let Some(dir) = workdir {
        if let Some(proj) = read_file(&project_ui_path(dir)) {
            if proj.theme.is_some() {
                prefs.theme = proj.theme;
            }
            prefs.dock_width = proj.dock_width.or(prefs.dock_width);
            prefs.output_height = proj.output_height.or(prefs.output_height);
            if proj.dock_zoom {
                prefs.dock_zoom = true;
            }
            if !proj.pinned.is_empty() {
                prefs.pinned = proj.pinned;
            }
            if !proj.order.is_empty() {
                prefs.order = proj.order;
            }
        }
    }
    prefs
}

/// Save preferences to `path` (creates parent directories if needed).
pub fn save_to(path: &Path, prefs: &UiLayoutPrefs) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let body = toml::to_string_pretty(prefs).map_err(std::io::Error::other)?;
    std::fs::write(path, body)
}

/// Best-effort save to the user's `~/.config/bee/ui.toml`.
pub fn save_user(prefs: &UiLayoutPrefs) {
    if let Some(path) = user_ui_path() {
        let _ = save_to(&path, prefs);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ui_layout_prefs_roundtrip_toml() {
        let dir = std::env::temp_dir().join(format!("bee-ui-prefs-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("ui.toml");
        let prefs = UiLayoutPrefs {
            theme: Some("tokyo-night".into()),
            dock_zoom: true,
            dock_width: Some(32),
            output_height: Some(8),
            pinned: vec!["session".into(), "trace".into()],
            order: vec!["session".into(), "trace".into(), "tests".into()],
        };
        save_to(&path, &prefs).expect("save");
        let loaded = read_file(&path).expect("load");
        assert_eq!(loaded, prefs);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
