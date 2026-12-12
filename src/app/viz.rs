//! `bee viz` — headless replay and export for visualizations and recorded session panels.
//!
//! `bee viz replay <transcript.json>` replays recorded `PanelOp`s (including `Patch`) without
//! re-executing any script and renders each surviving panel to ANSI, HTML, or SVG.
//! `bee viz export <script.ts|py>` evaluates a visual script in a disposable worker and exports
//! the resulting widget(s) to ANSI, HTML, or SVG.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Args, Subcommand, ValueEnum};

use bee::render_api::VisualLanguage;
use bee::transcript::EpisodeTranscript;
use bee::viz::export::{buffer_to_ansi, buffer_to_html, buffer_to_svg, render_spec_to_buffer};

#[derive(Args)]
pub struct VizArgs {
    #[command(subcommand)]
    pub cmd: VizCmd,
}

#[derive(Clone, Copy, ValueEnum)]
pub enum ExportFormat {
    Ansi,
    Html,
    Svg,
}

impl ExportFormat {
    fn ext(self) -> &'static str {
        match self {
            Self::Ansi => "ansi",
            Self::Html => "html",
            Self::Svg => "svg",
        }
    }
}

#[derive(Subcommand)]
pub enum VizCmd {
    /// Replay recorded panels from a transcript JSON and export as ANSI, HTML, or SVG.
    Replay {
        /// Path to a recorded session or episode transcript JSON file.
        transcript: PathBuf,
        #[arg(long, value_enum, default_value_t = ExportFormat::Ansi)]
        format: ExportFormat,
        /// Target column width for headless rendering (16..=120).
        #[arg(long, default_value_t = 72)]
        width: u16,
        /// Write one file per panel into this directory instead of printing to stdout.
        #[arg(long)]
        out: Option<PathBuf>,
        /// Built-in color theme name (e.g. `catppuccin-mocha`, `tokyo-night`, `honeycomb`).
        #[arg(long)]
        theme: Option<String>,
    },
    /// Run a TypeScript (default) or Python visual script and export as ANSI, HTML, or SVG.
    Export {
        /// Path to a visual script (`.ts`/`.js` or `.py`).
        script: PathBuf,
        /// Runtime override (`ts` or `python`); defaults from file extension (`.py` -> python, else ts).
        #[arg(long)]
        language: Option<String>,
        #[arg(long, value_enum, default_value_t = ExportFormat::Html)]
        format: ExportFormat,
        /// Target column width for headless rendering (16..=120).
        #[arg(long, default_value_t = 72)]
        width: u16,
        /// Write output to this file instead of stdout.
        #[arg(long)]
        out: Option<PathBuf>,
        /// Built-in color theme name (e.g. `catppuccin-mocha`, `tokyo-night`, `honeycomb`).
        #[arg(long)]
        theme: Option<String>,
    },
}

pub fn main(args: VizArgs) -> ExitCode {
    match args.cmd {
        VizCmd::Replay {
            transcript,
            format,
            width,
            out,
            theme,
        } => {
            init_theme(theme.as_deref());
            cmd_replay(&transcript, format, width, out.as_deref())
        }
        VizCmd::Export {
            script,
            language,
            format,
            width,
            out,
            theme,
        } => {
            init_theme(theme.as_deref());
            cmd_export(&script, language.as_deref(), format, width, out.as_deref())
        }
    }
}

fn init_theme(name: Option<&str>) {
    let (resolved, warn) = bee::viz::theme::load(name);
    if let Some(w) = warn {
        eprintln!("warning: {w}");
    }
    bee::viz::theme::init_theme(resolved);
}

fn format_buffer(buf: &ratatui::buffer::Buffer, title: &str, format: ExportFormat) -> String {
    match format {
        ExportFormat::Ansi => buffer_to_ansi(buf),
        ExportFormat::Html => buffer_to_html(buf, title),
        ExportFormat::Svg => buffer_to_svg(buf, title),
    }
}

fn cmd_replay(path: &Path, format: ExportFormat, width: u16, out_dir: Option<&Path>) -> ExitCode {
    let raw = match std::fs::read_to_string(path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("error: reading {}: {e}", path.display());
            return ExitCode::FAILURE;
        }
    };
    let transcript: EpisodeTranscript = match serde_json::from_str(&raw) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("error: parsing transcript {}: {e}", path.display());
            return ExitCode::FAILURE;
        }
    };
    let panels = transcript.replay_panels();
    if panels.is_empty() {
        eprintln!("no live panels recorded in {}", path.display());
        return ExitCode::SUCCESS;
    }
    if let Some(dir) = out_dir {
        if let Err(e) = std::fs::create_dir_all(dir) {
            eprintln!("error: creating {}: {e}", dir.display());
            return ExitCode::FAILURE;
        }
        for p in panels {
            let buf = render_spec_to_buffer(&p.spec, width);
            let body = format_buffer(&buf, &p.id, format);
            let file = dir.join(format!("{}.{}", p.id, format.ext()));
            if let Err(e) = std::fs::write(&file, body) {
                eprintln!("error: writing {}: {e}", file.display());
                return ExitCode::FAILURE;
            }
            println!("wrote {}", file.display());
        }
    } else {
        for p in panels {
            let buf = render_spec_to_buffer(&p.spec, width);
            if matches!(format, ExportFormat::Ansi) {
                println!("── {} ──", p.id);
            }
            print!("{}", format_buffer(&buf, &p.id, format));
        }
    }
    ExitCode::SUCCESS
}

fn cmd_export(
    path: &Path,
    language: Option<&str>,
    format: ExportFormat,
    width: u16,
    out_file: Option<&Path>,
) -> ExitCode {
    let source = match std::fs::read_to_string(path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("error: reading {}: {e}", path.display());
            return ExitCode::FAILURE;
        }
    };
    let inferred = match language {
        Some(tag) => VisualLanguage::parse(Some(tag)),
        None if path.extension().and_then(|e| e.to_str()) == Some("py") => {
            Ok(VisualLanguage::Python)
        }
        None => Ok(VisualLanguage::TypeScript),
    };
    let lang = match inferred {
        Ok(l) => l,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::FAILURE;
        }
    };

    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(r) => r,
        Err(e) => {
            eprintln!("error: tokio runtime: {e}");
            return ExitCode::FAILURE;
        }
    };
    let sandbox = bee::Sandbox::host(Vec::new());
    let outcome = match rt.block_on(bee::render_api::evaluate_with(lang, &source, &sandbox)) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::FAILURE;
        }
    };

    let mut specs: Vec<(String, bee::render_spec::RenderSpec)> = Vec::new();
    if let Some(inline) = outcome.inline {
        let title = path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("visual")
            .to_string();
        specs.push((title, inline));
    }
    for op in outcome.panel_ops {
        match op {
            bee::render_spec::PanelOp::Upsert { id, spec, .. } => {
                if let Some(existing) = specs.iter_mut().find(|(k, _)| k == &id) {
                    existing.1 = spec;
                } else {
                    specs.push((id, spec));
                }
            }
            bee::render_spec::PanelOp::Patch { id, patch, .. } => {
                if let Some(existing) = specs.iter_mut().find(|(k, _)| k == &id) {
                    let _ = existing.1.apply_patch(patch);
                }
            }
            bee::render_spec::PanelOp::Remove { id } => specs.retain(|(k, _)| k != &id),
            bee::render_spec::PanelOp::Clear => specs.clear(),
        }
    }
    if let Some((spec, _, _)) = outcome.overlay {
        specs.push(("overlay".into(), spec));
    }
    let Some((title, spec)) = specs.into_iter().last() else {
        eprintln!("error: script produced no renderable visualization");
        return ExitCode::FAILURE;
    };

    let buf = render_spec_to_buffer(&spec, width);
    let rendered = format_buffer(&buf, &title, format);
    if let Some(file) = out_file {
        if let Err(e) = std::fs::write(file, rendered) {
            eprintln!("error: writing {}: {e}", file.display());
            return ExitCode::FAILURE;
        }
        println!("wrote {}", file.display());
    } else {
        print!("{rendered}");
    }
    ExitCode::SUCCESS
}
