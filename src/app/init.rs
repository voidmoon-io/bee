//! `bee init` — first-run configuration generator with sane, open-leaning defaults.
//!
//! Creates `~/.config/bee/config.toml`, `provider.toml`, and a ready-to-use developer starter
//! policy (`policy-dev.toml`) without clobbering existing files (unless `--force`).
//!
//! Philosophy:
//! - **Smooth first run:** defaults to `[sandbox] backend = "host"` and omits `[session] tools`
//!   so every compiled-in tool (including TypeScript `codemode`, file tools, search, symbols,
//!   git, findings, and the GitHub and Linear tools once a credential exists) is active
//!   immediately with zero wall-of-denials friction.
//! - **Easy hardening path:** also writes `policy-dev.toml` (read `/`, write `:project_root` &
//!   `/tmp`, deny `~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.config/gcloud`) so opting into kernel
//!   enforcement is one flag (`--sandbox landlock --policy ~/.config/bee/policy-dev.toml`) or
//!   `bee init --sandbox landlock`.
//! - **Zero secrets written to disk:** provider configs reference env var names (`api_key_env`)
//!   only — never API key values.

use std::fmt;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use bee_userspace::SandboxBackend;
use clap::{Args, ValueEnum};

use crate::app::session::{EX_IOERR, EX_SOFTWARE, EX_USAGE};

const CMD: &str = "bee init";

#[derive(ValueEnum, Debug, Clone, Copy, PartialEq, Eq)]
pub enum StarterProvider {
    Anthropic,
    Openai,
    Gemini,
    Openrouter,
    Ollama,
    Mock,
}

impl StarterProvider {
    const fn label(self) -> &'static str {
        match self {
            Self::Anthropic => "anthropic",
            Self::Openai => "openai",
            Self::Gemini => "gemini",
            Self::Openrouter => "openrouter",
            Self::Ollama => "ollama",
            Self::Mock => "mock",
        }
    }

    const fn default_model(self) -> &'static str {
        match self {
            Self::Anthropic => "claude-sonnet-4-5",
            Self::Openai => "gpt-5.4",
            Self::Gemini => "gemini-2.5-pro",
            Self::Openrouter => "anthropic/claude-sonnet-4.5",
            Self::Ollama => "qwen2.5-coder:14b",
            Self::Mock => "mock-1",
        }
    }

    const fn api_key_env(self) -> Option<&'static str> {
        match self {
            Self::Anthropic => Some("ANTHROPIC_API_KEY"),
            Self::Openai => Some("OPENAI_API_KEY"),
            Self::Gemini => Some("GEMINI_API_KEY"),
            Self::Openrouter => Some("OPENROUTER_API_KEY"),
            Self::Ollama | Self::Mock => None,
        }
    }
}

impl fmt::Display for StarterProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

#[derive(Args, Debug, Clone, Default)]
pub struct InitArgs {
    /// Starter LLM provider preset. When omitted, auto-detects from API key env vars
    /// (`ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, `GEMINI_API_KEY`, `OPENROUTER_API_KEY`).
    #[arg(long, value_enum)]
    pub provider: Option<StarterProvider>,
    /// Override the starter model ID in `provider.toml`.
    #[arg(long, value_name = "MODEL")]
    pub model: Option<String>,
    /// Starter sandbox backend (`host`, `landlock`, `seatbelt`, `ebpf`).
    /// Defaults to `host` for a smooth, open first run; pass `landlock` to enable the
    /// open-leaning developer policy (`policy-dev.toml`) immediately.
    #[arg(long, value_name = "BACKEND")]
    pub sandbox: Option<SandboxBackend>,
    /// Target configuration directory (defaults to `~/.config/bee`).
    #[arg(long, value_name = "DIR")]
    pub dir: Option<PathBuf>,
    /// Overwrite existing config files if they already exist.
    #[arg(long)]
    pub force: bool,
    /// Print what would be created without writing any files.
    #[arg(long)]
    pub dry_run: bool,
}

#[derive(Debug, Clone)]
pub struct GeneratedFile {
    pub path: PathBuf,
    pub content: String,
}

#[derive(Debug, Clone)]
pub struct InitPlan {
    pub dir: PathBuf,
    pub provider: StarterProvider,
    pub model: String,
    pub sandbox: SandboxBackend,
    pub files: Vec<GeneratedFile>,
}

/// Entry point for `bee init`.
pub fn main(args: InitArgs) -> ExitCode {
    let target_dir = match resolve_target_dir(args.dir.as_deref()) {
        Ok(dir) => dir,
        Err(msg) => {
            eprintln!("{CMD}: {msg}");
            return ExitCode::from(EX_SOFTWARE);
        }
    };

    let plan = build_plan(&target_dir, &args, |var| {
        std::env::var_os(var).is_some_and(|v| !v.is_empty())
    });

    if args.dry_run {
        println!("bee init --dry-run (target: {})\n", plan.dir.display());
        for f in &plan.files {
            println!("=== {} ===\n{}", f.path.display(), f.content);
        }
        return ExitCode::SUCCESS;
    }

    match apply_plan(&plan, args.force) {
        Ok(written) => {
            println!("Initialized bee config in {}:", plan.dir.display());
            for path in &written {
                println!("  wrote {}", path.display());
            }
            println!(
                "\nPreset: provider={} (model={}), sandbox={}",
                plan.provider, plan.model, plan.sandbox
            );
            if let Some(env_var) = plan.provider.api_key_env() {
                let present = std::env::var_os(env_var).is_some_and(|v| !v.is_empty());
                if present {
                    println!("Credential: `{env_var}` is set in your environment.");
                } else {
                    println!(
                        "Credential: `{env_var}` is not set yet — run `export {env_var}=...` before launching `bee repl`."
                    );
                }
            } else {
                println!(
                    "Credential: keyless ({} requires no API key env var).",
                    plan.provider
                );
            }
            println!("{}", forge_line());
            println!("\nNext steps:");
            println!("  bee doctor        # verify your environment, config, and credentials");
            println!("  bee repl          # start an interactive session");
            if plan.sandbox == SandboxBackend::Host {
                println!(
                    "  bee repl --sandbox landlock --policy {}  # opt into kernel enforcement anytime",
                    plan.dir.join("policy-dev.toml").display()
                );
            }
            ExitCode::SUCCESS
        }
        Err(InitError::AlreadyExists(existing)) => {
            eprintln!(
                "{CMD}: refusing to overwrite existing file(s):\n  {}\nRe-run with `--force` to replace them, or run `bee doctor` to inspect your current setup.",
                existing
                    .iter()
                    .map(|p| p.display().to_string())
                    .collect::<Vec<_>>()
                    .join("\n  ")
            );
            ExitCode::from(EX_USAGE)
        }
        Err(InitError::Io { path, source }) => {
            eprintln!("{CMD}: failed to write {}: {source}", path.display());
            ExitCode::from(EX_IOERR)
        }
    }
}

/// Which forge tool families a default session will offer, and how to turn on the rest.
fn forge_line() -> String {
    let on = |yes: bool, how: &str| {
        if yes {
            "on".to_string()
        } else {
            format!("off ({how})")
        }
    };
    format!(
        "Forge tools: GitHub {}, Linear {}.",
        on(
            bee::forge::creds::github_probably_available(),
            "run `gh auth login` or set GH_TOKEN"
        ),
        on(
            bee::forge::creds::linear_probably_available(),
            "run `bee auth linear`"
        ),
    )
}

#[derive(Debug)]
pub enum InitError {
    AlreadyExists(Vec<PathBuf>),
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
}

fn resolve_target_dir(explicit: Option<&Path>) -> Result<PathBuf, String> {
    if let Some(dir) = explicit {
        return Ok(dir.to_path_buf());
    }
    let cfg_path = bee::viz::theme::config_path()
        .ok_or_else(|| "could not determine ~/.config/bee (set HOME or pass --dir)".to_string())?;
    cfg_path
        .parent()
        .map(Path::to_path_buf)
        .ok_or_else(|| "invalid default config path".to_string())
}

/// Detect the best starter provider from environment variable presence (never reads values).
pub fn detect_provider(mut env_present: impl FnMut(&str) -> bool) -> StarterProvider {
    if env_present("ANTHROPIC_API_KEY") {
        StarterProvider::Anthropic
    } else if env_present("OPENAI_API_KEY") {
        StarterProvider::Openai
    } else if env_present("GEMINI_API_KEY") {
        StarterProvider::Gemini
    } else if env_present("OPENROUTER_API_KEY") {
        StarterProvider::Openrouter
    } else {
        StarterProvider::Anthropic
    }
}

/// Build the deterministic file generation plan for `bee init`.
pub fn build_plan(dir: &Path, args: &InitArgs, env_present: impl FnMut(&str) -> bool) -> InitPlan {
    let provider = args
        .provider
        .unwrap_or_else(|| detect_provider(env_present));
    let model = args
        .model
        .clone()
        .unwrap_or_else(|| provider.default_model().to_string());
    let sandbox = args.sandbox.unwrap_or(SandboxBackend::Host);

    let files = vec![
        GeneratedFile {
            path: dir.join("config.toml"),
            content: render_config_toml(sandbox),
        },
        GeneratedFile {
            path: dir.join("provider.toml"),
            content: render_provider_toml(provider, &model),
        },
        GeneratedFile {
            path: dir.join("policy-dev.toml"),
            content: render_dev_policy_toml(),
        },
    ];

    InitPlan {
        dir: dir.to_path_buf(),
        provider,
        model,
        sandbox,
        files,
    }
}

/// Write every file in `plan` to disk, refusing to overwrite existing files unless `force` is true.
pub fn apply_plan(plan: &InitPlan, force: bool) -> Result<Vec<PathBuf>, InitError> {
    if !force {
        let existing: Vec<PathBuf> = plan
            .files
            .iter()
            .filter(|f| f.path.exists())
            .map(|f| f.path.clone())
            .collect();
        if !existing.is_empty() {
            return Err(InitError::AlreadyExists(existing));
        }
    }

    std::fs::create_dir_all(&plan.dir).map_err(|source| InitError::Io {
        path: plan.dir.clone(),
        source,
    })?;

    let mut written = Vec::with_capacity(plan.files.len());
    for file in &plan.files {
        // The preflight reports all conflicts, but only exclusive creation
        // prevents two initializers that passed it from both writing.
        let result = if force {
            std::fs::write(&file.path, &file.content)
        } else {
            std::fs::File::create_new(&file.path)
                .and_then(|mut out| out.write_all(file.content.as_bytes()))
        };
        result.map_err(|source| {
            if !force && source.kind() == std::io::ErrorKind::AlreadyExists {
                InitError::AlreadyExists(vec![file.path.clone()])
            } else {
                InitError::Io {
                    path: file.path.clone(),
                    source,
                }
            }
        })?;
        written.push(file.path.clone());
    }
    Ok(written)
}

fn render_config_toml(sandbox: SandboxBackend) -> String {
    let policy_block = if sandbox == SandboxBackend::Host {
        "\
# Optional kernel-enforced developer policy. Keep commented out while `[sandbox] backend = \"host\"`
# (Bee refuses to combine an explicit policy with unenforced host mode). To opt into Landlock
# enforcement on Linux, switch `backend = \"landlock\"` and uncomment `[policy]` below, or pass:
#   bee repl --sandbox landlock --policy ~/.config/bee/policy-dev.toml
# [policy]
# path = \"policy-dev.toml\"
"
    } else {
        "\
# Open-leaning developer policy enforced by the selected sandbox backend.
[policy]
path = \"policy-dev.toml\"
"
    };

    format!(
        "\
# Bee user configuration (generated by `bee init`).
# Relative paths resolve against this file's directory.

[provider]
path = \"provider.toml\"

[theme]
name = \"auto\"

# Default sandbox enforcement backend (`host`, `landlock`, `seatbelt`, `ebpf`).
# Override per-session with `--sandbox <backend>` or `--host`.
[sandbox]
backend = \"{sandbox}\"

{policy_block}
# Omitting `[session] tools` enables every compiled-in tool automatically (including TypeScript
# `codemode`, file tools, search, symbols, git, findings, and web_fetch). The GitHub tools
# (gh_*, git_push, git_fetch) join when a credential is found (`gh auth login`, or GH_TOKEN), and
# the Linear tools (linear_*) after `bee auth linear` or with LINEAR_API_KEY set. Uncomment to
# restrict:
# [session]
# tools = [\"bash\", \"read_file\", \"write_file\", \"edit_file\", \"search\", \"glob\", \"codemode\"]
"
    )
}

fn render_provider_toml(provider: StarterProvider, model: &str) -> String {
    let model = toml::Value::String(model.to_owned());
    match provider {
        StarterProvider::Anthropic => format!(
            "\
# Primary LLM provider configuration (generated by `bee init`).
# Keys are always read from the named environment variable, never stored in TOML.
[provider]
provider = \"anthropic\"
model = {model}
api_key_env = \"ANTHROPIC_API_KEY\"
"
        ),
        StarterProvider::Openai => format!(
            "\
# Primary LLM provider configuration (generated by `bee init`).
[provider]
provider = \"openai\"
model = {model}
api_key_env = \"OPENAI_API_KEY\"
"
        ),
        StarterProvider::Gemini => format!(
            "\
# Primary LLM provider configuration (generated by `bee init`).
[provider]
provider = \"gemini\"
model = {model}
api_key_env = \"GEMINI_API_KEY\"
"
        ),
        StarterProvider::Openrouter => format!(
            "\
# Primary LLM provider configuration (generated by `bee init`).
[provider]
provider = \"openai-compat\"
base_url = \"https://openrouter.ai/api/v1\"
model = {model}
api_key_env = \"OPENROUTER_API_KEY\"
"
        ),
        StarterProvider::Ollama => format!(
            "\
# Primary local LLM provider configuration (generated by `bee init`).
[provider]
provider = \"openai-compat\"
base_url = \"http://127.0.0.1:11434/v1\"
model = {model}
"
        ),
        StarterProvider::Mock => format!(
            "\
# Offline mock provider (generated by `bee init --provider mock`).
[provider]
provider = \"mock\"
model = {model}

[[provider.script]]
text = \"Hello from bee mock provider.\"
"
        ),
    }
}

fn render_dev_policy_toml() -> String {
    "\
# Open-leaning starter developer policy (generated by `bee init`).
# Lets coding tools read the system & toolchains and write inside the current project and `/tmp`,
# while keeping common secret directories off-limits. Tighten `[policy.exec]` or `[policy.network]`
# whenever you want stricter confinement.
[policy]
name = \"dev-open\"
description = \"Open-leaning developer policy: write project & /tmp, read system, deny secret dirs\"
mode = \"enforce\"

[policy.filesystem]
\"/\" = \"read\"
\":project_root\" = \"write\"
\"/tmp\" = \"write\"
\"~/.ssh\" = \"deny\"
\"~/.aws\" = \"deny\"
\"~/.gnupg\" = \"deny\"
\"~/.config/gcloud\" = \"deny\"

[policy.exec]
# Leave empty to permit installed developer toolchains while filesystem/secret denies still hold.
# Add explicit binary names (e.g. [\"git\", \"cargo\", \"rustc\"]) to lock down execution.
allow = []
"
    .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::config::file::{load, Origin};
    use crate::app::doctor::{collect_report_from_layers, DoctorArgs};

    #[test]
    fn detect_provider_prefers_present_api_keys_in_order() {
        assert_eq!(detect_provider(|_| false), StarterProvider::Anthropic);
        assert_eq!(
            detect_provider(|k| k == "OPENAI_API_KEY"),
            StarterProvider::Openai
        );
        assert_eq!(
            detect_provider(|k| k == "GEMINI_API_KEY"),
            StarterProvider::Gemini
        );
        assert_eq!(
            detect_provider(|k| k == "OPENROUTER_API_KEY"),
            StarterProvider::Openrouter
        );
    }

    #[test]
    fn model_override_round_trips_in_every_preset() {
        for &provider in StarterProvider::value_variants() {
            for model in [r"local\test", "local\"test", "a'\nb\\c"] {
                let text = render_provider_toml(provider, model);
                let parsed: toml::Value = toml::from_str(&text).expect("valid provider TOML");
                assert_eq!(
                    parsed["provider"]["model"].as_str(),
                    Some(model),
                    "{provider}"
                );
            }
        }
    }

    #[test]
    fn concurrent_initializers_have_one_winner() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let plans = ["a", "b"].map(|model| {
            let args = InitArgs {
                model: Some(model.to_owned()),
                ..InitArgs::default()
            };
            build_plan(tmp.path(), &args, |_| false)
        });
        let start = std::sync::Barrier::new(plans.len());
        let results = std::thread::scope(|scope| {
            let workers = plans.each_ref().map(|plan| {
                let start = &start;
                scope.spawn(move || {
                    start.wait();
                    apply_plan(plan, false)
                })
            });
            workers.map(|worker| worker.join().expect("initializer"))
        });
        let winner = match results {
            [Ok(_), Err(InitError::AlreadyExists(_))] => &plans[0],
            [Err(InitError::AlreadyExists(_)), Ok(_)] => &plans[1],
            other => panic!("expected exactly one creator, got {other:?}"),
        };
        for file in &winner.files {
            assert_eq!(std::fs::read_to_string(&file.path).unwrap(), file.content);
        }
    }

    #[test]
    fn init_default_host_config_passes_bee_doctor_cleanly() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let cfg_dir = tmp.path().join("cfg");
        let args = InitArgs {
            provider: Some(StarterProvider::Mock),
            ..InitArgs::default()
        };
        let plan = build_plan(&cfg_dir, &args, |_| false);
        let written = apply_plan(&plan, false).expect("apply plan");
        assert_eq!(written.len(), 3);

        // Starter policy parses and compiles cleanly even when host mode leaves it opt-in.
        let policy =
            bee_core::Policy::from_path(&cfg_dir.join("policy-dev.toml")).expect("parse policy");
        let resolver = bee_userspace::SystemResolver::current();
        policy.compile(&resolver).expect("compile dev policy");

        // Running `bee doctor` against the freshly generated config reports healthy.
        let layer = load(&cfg_dir.join("config.toml"), Origin::User)
            .expect("load generated config")
            .expect("generated config exists");
        let (report, resolved) =
            collect_report_from_layers(Ok(vec![layer]), &DoctorArgs::default());
        assert!(resolved.is_some());
        assert!(report.summary.healthy, "{:#?}", report.checks);
    }

    #[test]
    fn init_landlock_enables_dev_policy_and_refuses_clobber_without_force() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let cfg_dir = tmp.path().join("cfg");
        let args = InitArgs {
            provider: Some(StarterProvider::Ollama),
            sandbox: Some(SandboxBackend::Landlock),
            ..InitArgs::default()
        };
        let plan = build_plan(&cfg_dir, &args, |_| false);
        apply_plan(&plan, false).expect("first init");

        let cfg_text = std::fs::read_to_string(cfg_dir.join("config.toml")).expect("read config");
        assert!(cfg_text.contains("backend = \"landlock\""));
        assert!(cfg_text.contains("path = \"policy-dev.toml\""));

        // Second run without --force refuses to clobber existing files.
        let err = apply_plan(&plan, false).expect_err("should refuse overwrite");
        assert!(matches!(err, InitError::AlreadyExists(ref files) if files.len() == 3));

        // --force overwrites cleanly.
        apply_plan(&plan, true).expect("force overwrite");
    }
}
