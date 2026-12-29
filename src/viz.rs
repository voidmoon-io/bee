//! `bee::viz` — the **honeycomb** visual design language (003-visual-render, FR-026): the
//! project's shared palette, glyph vocabulary, status grid, and the `RenderSpec` → headless ratatui
//! `Buffer` pipeline. `ratatui`/`psychoscript` live only under this crate (NFR-002/SC-019).

pub mod background;
pub mod bee;
pub mod buffer_render;
pub mod cells;
pub mod export;
pub mod glyph;
pub mod grid;
pub mod palette;
pub mod theme;
pub mod themes;
pub mod viewport;

pub use buffer_render::{rasterize_sprite_into, spec_height};
pub use grid::{status_grid, Status};
pub use theme::{active_theme, init_theme, Role, Theme, ThemeColor};
