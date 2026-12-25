//! Effective configuration: one resolution, shared by every session command (ADR-0001).
//!
//! Bee resolves four sources, highest precedence first — explicit flags, an explicitly supplied
//! `--config` file, project configuration, user configuration — into one [`EffectiveConfig`], or
//! into a list of what is missing and where it could be supplied. Precedence is applied **per
//! field**, not per file, so a project file that sets only the tool list does not discard the user
//! file's theme.
//!
//! Two properties matter more than the mechanics:
//!
//! * **Project configuration is untrusted.** Fields that name a credential-bearing variable or set
//!   the bound everything else is checked against are operator-only, rejected outright in a project
//!   file rather than quietly dropped ([`file::FileConfig::user_only_sections`]).
//! * **A requested policy is attenuated, not trusted.** It is derived against the ceiling with
//!   `bee_core::Policy::derive` — the same validator behind subagent policies and skill capability
//!   grants — so an over-grant produces that validator's error rather than a second, differently
//!   worded refusal.
//!
//! [`resolve_from_layers`] is the pure core, with the discovered files passed in. That split is the
//! same one `VisualConfig::resolve_with` makes in the harness, and for the same reason: it keeps
//! the precedence tests off process-global state.

pub mod file;

use std::path::{Path, PathBuf};

use bee::config::{HarnessSection, VisualConfig, VisualLevel};
use bee::viz::theme::Theme;
use bee::ProviderConfig;
use bee_core::Policy;

use file::{Layer, LoadError, Origin};

/// Core tools always compiled in and enabled by default when nothing restricts `[session] tools`.
/// See [`default_tools_for`] for the full default list including compiled-in optional tool families
/// and policy-activated tools (`http_*`, `siem_*`).
pub const DEFAULT_TOOLS: &[&str] = &[
    "bash",
    "read_file",
    "write_file",
    "edit_file",
    "ensure_line",
    "list_directory",
    "glob",
    "search",
    "render",
    "status",
    "plan",
    "wake_create",
    "wake_list",
    "wake_cancel",
    "codemode",
    "ask_user",
    "task",
    "feedback",
    // Adds no capability: a created tool composes only tools the session already holds.
    "tool_create",
];

/// Full default tool list for interactive and operator-configured sessions when neither `--tools`
/// nor `[session] tools` restricts the set: every compiled-in tool family plus policy-activated
/// `http_*` / `siem_*` tools when the active policy configures them.
pub fn default_tools_for(policy: Option<&Policy>) -> Vec<String> {
    let mut tools: Vec<String> = DEFAULT_TOOLS.iter().map(|s| (*s).to_string()).collect();
    let mut push = |name: &str| {
        if !tools.iter().any(|t| t == name) {
            tools.push(name.to_string());
        }
    };
    #[cfg(feature = "fetch")]
    push("web_fetch");
    // GitHub read tools: offered when a credential is likely (GH_TOKEN/GITHUB_TOKEN, or `gh` on
    // PATH). Listing them explicitly still works without one; they then refuse with a fix hint.
    if bee::forge::creds::github_probably_available() {
        for name in bee::tools::GITHUB_READ_TOOLS
            .iter()
            .chain(bee::tools::GITHUB_EDIT_TOOLS)
            .chain(bee::tools::GITHUB_ENSURE_TOOLS)
            .chain(&["git_push", "git_fetch"])
        {
            push(name);
        }
    }
    // Linear read tools: offered when LINEAR_API_KEY is set or `bee auth linear` saved a key.
    if bee::forge::creds::linear_probably_available() {
        for name in bee::tools::LINEAR_READ_TOOLS
            .iter()
            .chain(bee::tools::LINEAR_EDIT_TOOLS)
            .chain(bee::tools::LINEAR_ENSURE_TOOLS)
        {
            push(name);
        }
    }
    #[cfg(feature = "decisions")]
    push("decision_evaluate");
    #[cfg(feature = "findings")]
    for name in ["record_finding", "list_findings", "receipt_get"] {
        push(name);
    }
    #[cfg(feature = "astgrep")]
    for name in ["ast_grep", "symbols"] {
        push(name);
    }
    #[cfg(feature = "gitlog")]
    push("git_log");
    #[cfg(feature = "cvss")]
    push("cvss");
    #[cfg(feature = "source")]
    for name in [
        "source_pin",
        "source_read",
        "hunt_checkpoint",
        "hunt_resume",
    ] {
        push(name);
    }
    #[cfg(feature = "repro")]
    for name in [
        "repro_run",
        "lesson_propose",
        "lesson_recheck",
        "lesson_contradict",
    ] {
        push(name);
    }
    #[cfg(feature = "scanners")]
    push("scan");
    #[cfg(feature = "consult")]
    push("consult");
    #[cfg(feature = "intercept")]
    if policy
        .and_then(|p| p.http.as_ref())
        .is_some_and(|h| !h.targets.is_empty())
    {
        for name in bee::tools::HTTP_TOOLS {
            push(name);
        }
    }
    #[cfg(feature = "purple")]
    if policy.and_then(|p| p.siem.as_ref()).is_some() {
        for name in bee::tools::SIEM_TOOLS {
            push(name);
        }
    }
    #[cfg(not(any(feature = "intercept", feature = "purple")))]
    let _ = policy;
    tools
}
/// Default per-message call cap: `0` means no flat call-count limit (governed by `[breaker]`
/// progress circuit breaker and dollar backstop, MOON-334). Passing `--budget N` or setting
/// `[session] budget = N` with `N > 0` still enforces an explicit call cap.
pub const DEFAULT_BUDGET: u32 = 0;
/// Max tool-call rounds for a headless episode.
pub const DEFAULT_TURN_LIMIT: u32 = 8;
/// Wall-clock cap for a headless episode.
pub const DEFAULT_TIMEOUT_SECS: u64 = 120;
/// Ordinary per-tool-call timeout for interactive REPL sessions (seconds).
pub const DEFAULT_TOOL_TIMEOUT_SECS: u64 = 30;

/// What the operator typed. Every field is the highest-precedence source for its axis.
#[derive(Debug, Clone, Default)]
pub struct Flags {
    pub config: Option<PathBuf>,
    pub provider: Option<PathBuf>,
    pub policy: Option<PathBuf>,
    pub ceiling_policy: Option<PathBuf>,
    pub mcp_config: Option<PathBuf>,
    /// Comma-separated, as the flag has always been.
    pub tools: Option<String>,
    pub system: Option<String>,
    pub budget: Option<u32>,
    pub turn_limit: Option<u32>,
    pub timeout_secs: Option<u64>,
    pub theme: Option<String>,
    pub visual_level: Option<String>,
    /// A flag, so it can only turn motion off, never back on.
    pub no_animation: bool,
    /// Explicit sandbox backend (`--sandbox` / `--host`).
    pub sandbox: Option<bee_userspace::SandboxBackend>,
}

/// The validated, complete result of resolving operator intent, user configuration, and project
/// configuration. Never grants authority beyond the user configuration: `policy` is already
/// attenuated against `ceiling`.
#[derive(Debug, Clone)]
pub struct EffectiveConfig {
    pub provider: ProviderConfig,
    #[cfg_attr(not(test), allow(dead_code))]
    pub provider_path: PathBuf,
    /// Named secondary provider profiles from operator configuration (`[providers.<alias>]`).
    pub providers: std::collections::BTreeMap<String, ProviderConfig>,
    /// Operator-only `[provider.failover]` chain and retry bounds (MOON-348).
    pub failover: bee::config::FailoverConfig,
    /// Operator-only `[provider.routing]` refusal-aware reactive + pre-flight routing rules.
    pub routing: bee::config::RefusalRoutingConfig,
    /// Operator-only `[provider.quota_park]` durable parking thresholds (MOON-348).
    #[cfg_attr(not(test), allow(dead_code))]
    pub quota_park: bee::config::QuotaParkConfig,
    /// `[ask_model] models`: aliases of `providers` that `ask_model` may ask. Every one is checked
    /// to name a configured profile.
    pub ask_models: Vec<String>,
    /// The session's policy, already derived against the ceiling.
    pub policy: Option<Policy>,
    pub policy_path: Option<PathBuf>,
    pub ceiling: Option<Policy>,
    pub ceiling_path: Option<PathBuf>,
    pub mcp_config: Option<PathBuf>,
    pub tools: Vec<String>,
    pub system: Option<String>,
    pub project_guidance: Option<bool>,
    pub budget: u32,
    pub turn_limit: u32,
    pub timeout_secs: u64,
    pub tool_timeout_secs: u64,
    pub theme: Theme,
    /// An unknown theme name warns and falls back rather than failing — theming is decoration
    /// (FR-052). Contrast `visual`, where an unknown value is a hard error because the level is a
    /// ceiling and falling back could widen it.
    pub theme_warning: Option<String>,
    pub visual: VisualConfig,
    /// Security tooling configuration (016-native-tools): the ledger location and per-scanner
    /// settings. Paths are already resolved against the file that declared them.
    pub security: file::SecuritySection,
    /// `[context]` from every layer, merged key by key (025). Validated when a session starts, against
    /// the model's window.
    pub context: file::ContextSection,
    /// `[stuck]` from every layer, merged key by key (025 US2). Validated when a session starts.
    pub stuck: file::StuckSection,
    /// `[lessons]` from every layer, merged key by key; a project layer may only turn `write` off.
    pub lessons: file::LessonsSection,
    /// `[delegation]` (018): set by a trusted layer, only ever lowered by a project one.
    pub delegation: file::DelegationSection,
    /// `[acp]` (026), from trusted layers only, merged key by key.
    pub acp: file::AcpSection,
    /// `[accounts]` (harness-factory 05), from trusted layers only, merged name by name; paths are
    /// resolved against the file that wrote them.
    pub accounts: bee::delegate::Accounts,
    /// `[credits]`, from trusted layers only, merged provider by provider.
    pub credits: file::CreditsSection,
    /// `[hooks]`: `[[hooks.deny]]` accumulated across all layers; `[[hooks.commands]]` from
    /// trusted layers only.
    pub hooks: file::HooksSection,
    /// Operator-chosen sandbox backend (`[sandbox] backend` or `--sandbox` / `--host`), if any.
    pub sandbox: Option<bee_userspace::SandboxBackend>,
    /// Opt-in shadow workspace snapshots for `bee repl` (`[repl] snapshots`, default `false`).
    pub snapshots: bool,
    /// Operator-only `[breaker]` progress circuit breaker and dollar backstop (MOON-334).
    pub breaker: bee::breaker::BreakerConfig,
    /// Operator-only `[siem]` telemetry backend configuration (MOON-360 / MOON-361).
    pub siem: bee::siem_config::SiemConfig,
    /// Operator-only `[telemetry]` local scrubbed refusal telemetry settings.
    pub telemetry: bee::config::TelemetryConfig,
}

/// One thing bee needs and does not have, with the places it could come from.
#[derive(Debug, Clone)]
pub struct MissingRequirement {
    pub what: &'static str,
    pub supply: Vec<String>,
}

impl std::fmt::Display for MissingRequirement {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.what)?;
        for place in &self.supply {
            write!(f, "\n      {place}")?;
        }
        Ok(())
    }
}

/// Why resolution failed. Every variant is a refusal *before* a provider is contacted or a tool
/// runs — that ordering is the point of ADR-0001.
#[derive(Debug)]
pub enum ResolveError {
    Load(LoadError),
    Provider { path: PathBuf, detail: String },
    Policy { path: PathBuf, detail: String },
    UnboundedProjectPolicy { path: PathBuf },
    Attenuation(String),
    Visual(String),
    Credits(String),
    Hooks(String),
    Sandbox(String),
    AskModel(String),
    Failover(String),
    Routing(String),
    Breaker(String),
    Siem(String),
    Incomplete(Vec<MissingRequirement>),
}

impl std::fmt::Display for ResolveError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ResolveError::Load(e) => write!(f, "{e}"),
            ResolveError::Provider { path, detail } => {
                write!(f, "provider {}: {detail}", path.display())
            }
            ResolveError::Policy { path, detail } => {
                write!(f, "policy {}: {detail}", path.display())
            }
            ResolveError::UnboundedProjectPolicy { path } => write!(
                f,
                "refusing to run: project configuration (.bee/config.toml) requests a policy \
                 ({}), but no operator ceiling is configured; set `[policy] ceiling` in \
                 ~/.config/bee/config.toml, pass --ceiling-policy, or supply --policy explicitly",
                path.display()
            ),
            ResolveError::Attenuation(detail) => write!(
                f,
                "refusing to run: the requested policy exceeds the ceiling: {detail}"
            ),
            ResolveError::Visual(detail) => write!(f, "{detail}"),
            ResolveError::Credits(detail) => write!(f, "{detail}"),
            ResolveError::Hooks(detail) => write!(f, "invalid [hooks]: {detail}"),
            ResolveError::Sandbox(detail) => write!(f, "invalid [sandbox]: {detail}"),
            ResolveError::AskModel(detail) => write!(f, "invalid [ask_model]: {detail}"),
            ResolveError::Failover(detail) => write!(f, "invalid [provider.failover]: {detail}"),
            ResolveError::Routing(detail) => write!(f, "invalid [provider.routing]: {detail}"),
            ResolveError::Breaker(detail) => write!(f, "invalid [breaker]: {detail}"),
            ResolveError::Siem(detail) => write!(f, "invalid [siem]: {detail}"),
            ResolveError::Incomplete(missing) => {
                write!(f, "incomplete configuration:")?;
                for m in missing {
                    write!(f, "\n  - {m}")?;
                }
                Ok(())
            }
        }
    }
}

impl std::error::Error for ResolveError {}

impl From<LoadError> for ResolveError {
    fn from(e: LoadError) -> Self {
        ResolveError::Load(e)
    }
}

/// A path plus the layer it was written in, so it can be resolved relative to that file.
type Sourced = (PathBuf, Origin);

/// The merged-but-not-yet-validated view of every layer plus the flags.
#[derive(Debug, Default)]
struct Merged {
    provider: Option<Sourced>,
    providers: std::collections::BTreeMap<String, Sourced>,
    failover: Option<bee::config::FailoverConfig>,
    routing: Option<bee::config::RefusalRoutingConfig>,
    quota_park: Option<bee::config::QuotaParkConfig>,
    ask_models: Option<Vec<String>>,
    policy: Option<Sourced>,
    ceiling: Option<Sourced>,
    mcp_config: Option<Sourced>,
    tools: Option<Vec<String>>,
    project_tools: Option<Vec<String>>,
    system: Option<String>,
    project_guidance: Option<bool>,
    budget: Option<u32>,
    turn_limit: Option<u32>,
    timeout_secs: Option<u64>,
    tool_timeout_secs: Option<u64>,
    theme: Option<file::ThemeConfig>,
    visual_level: Option<String>,
    animations: Option<bool>,
    security: Option<file::SecuritySection>,
    context: file::ContextSection,
    window_tokens_untrusted: bool,
    stuck: file::StuckSection,
    lessons: file::LessonsSection,
    delegation: file::DelegationSection,
    acp: file::AcpSection,
    accounts: bee::delegate::Accounts,
    credits: file::CreditsSection,
    hooks: file::HooksSection,
    sandbox: Option<String>,
    snapshots: Option<bool>,
    breaker: bee::breaker::BreakerConfig,
    siem: bee::siem_config::SiemConfig,
    telemetry: Option<bee::config::TelemetryConfig>,
}

impl Merged {
    /// Fold the layers in ascending precedence, then the flags on top. Each `Some` overwrites; each
    /// `None` leaves the lower layer's value standing, which is what makes precedence per-field.
    fn build(layers: &[Layer], flags: &Flags) -> Self {
        let mut m = Merged::default();
        for layer in layers {
            let c = &layer.config;
            if let Some(p) = &c.provider {
                if let Some(path) = &p.path {
                    m.provider = Some((layer.resolve_path(path), layer.origin));
                }
                if let Some(failover) = &p.failover {
                    m.failover = Some(failover.clone());
                }
                if let Some(routing) = &p.routing {
                    let mut r = routing.clone();
                    r.model_dir = r.model_dir.as_ref().map(|dir| layer.resolve_path(dir));
                    m.routing = Some(r);
                }
                if let Some(quota_park) = p.quota_park {
                    m.quota_park = Some(quota_park);
                }
            }
            if let Some(ps) = &c.providers {
                for (alias, sec) in ps {
                    m.providers
                        .insert(alias.clone(), (layer.resolve_path(&sec.path), layer.origin));
                }
            }
            // Operator-only: a project layer carrying `[ask_model]` was refused before this point.
            if let Some(a) = &c.ask_model {
                m.ask_models = Some(a.models.clone());
            }
            if let Some(p) = &c.policy {
                if let Some(path) = &p.path {
                    m.policy = Some((layer.resolve_path(path), layer.origin));
                }
                if let Some(path) = &p.ceiling {
                    m.ceiling = Some((layer.resolve_path(path), layer.origin));
                }
            }
            if let Some(s) = &c.session {
                if layer.origin.is_trusted() {
                    if let Some(v) = &s.tools {
                        m.tools = Some(v.clone());
                        m.project_tools = None;
                    }
                    if let Some(v) = &s.system {
                        m.system = Some(v.clone());
                    }
                    if let Some(v) = s.project_guidance {
                        m.project_guidance = Some(v);
                    }
                    if let Some(v) = s.budget {
                        m.budget = Some(v);
                    }
                    if let Some(v) = s.turn_limit {
                        m.turn_limit = Some(v);
                    }
                    if let Some(v) = s.timeout_secs {
                        m.timeout_secs = Some(v);
                    }
                    if let Some(v) = s.tool_timeout_secs {
                        m.tool_timeout_secs = Some(v);
                    }
                } else {
                    // Untrusted project configuration may only narrow the tool surface, disable
                    // project guidance, and lower session call/turn/timeout caps — never widen
                    // authority or replace the trusted system prompt.
                    if let Some(v) = &s.tools {
                        m.project_tools = Some(match m.project_tools.take() {
                            Some(prev) => narrow_tools(&prev, v),
                            None => v.clone(),
                        });
                    }
                    if let Some(false) = s.project_guidance {
                        m.project_guidance = Some(false);
                    }
                    if let Some(v) = s.budget {
                        // `budget = 0` means unlimited; a project may tighten an unlimited budget
                        // to a finite cap or lower a finite cap, never remove or raise one.
                        m.budget = Some(match m.budget {
                            Some(u) if u > 0 => {
                                if v == 0 {
                                    u
                                } else {
                                    u.min(v)
                                }
                            }
                            _ => v,
                        });
                    }
                    if let Some(v) = s.turn_limit {
                        m.turn_limit = Some(v.min(m.turn_limit.unwrap_or(DEFAULT_TURN_LIMIT)));
                    }
                    if let Some(v) = s.timeout_secs {
                        m.timeout_secs =
                            Some(v.min(m.timeout_secs.unwrap_or(DEFAULT_TIMEOUT_SECS)));
                    }
                    if let Some(v) = s.tool_timeout_secs {
                        m.tool_timeout_secs =
                            Some(v.min(m.tool_timeout_secs.unwrap_or(DEFAULT_TOOL_TIMEOUT_SECS)));
                    }
                }
            }
            if let Some(v) = &c.visual {
                if layer.origin.is_trusted() {
                    if let Some(l) = &v.level {
                        m.visual_level = Some(l.clone());
                    }
                    if let Some(a) = v.animations {
                        m.animations = Some(a);
                    }
                } else {
                    // `[visual] level` is a ceiling and `animations = false` is sticky: an
                    // untrusted project may lower the visual tier or turn motion off, never raise
                    // the tier or turn motion back on.
                    if let Some(l) = &v.level {
                        m.visual_level = Some(narrow_visual_level(m.visual_level.as_deref(), l));
                    }
                    if let Some(false) = v.animations {
                        m.animations = Some(false);
                    }
                }
            }
            if let Some(mcp) = &c.mcp {
                m.mcp_config = Some((layer.resolve_path(&mcp.config), layer.origin));
            }
            if let Some(t) = &c.theme {
                m.theme = Some(t.clone());
            }
            if let Some(s) = &c.security {
                // Resolve every path against the file that wrote it, as the other sections do: a
                // ruleset written in the user config means the same thing regardless of which
                // directory bee was invoked from.
                let mut s = s.clone();
                s.findings_dir = s.findings_dir.as_ref().map(|p| layer.resolve_path(p));
                for scanner in s.scanners.values_mut() {
                    scanner.rules = scanner.rules.as_ref().map(|p| layer.resolve_path(p));
                    scanner.bundle = scanner.bundle.as_ref().map(|p| layer.resolve_path(p));
                }
                m.security = Some(s);
            }
            if let Some(c) = c.context {
                if layer.origin.is_trusted() {
                    m.context = m.context.merge(c);
                    if c.window_tokens.is_some() {
                        m.window_tokens_untrusted = false;
                    }
                } else {
                    let had_trusted_window =
                        m.context.window_tokens.is_some() && !m.window_tokens_untrusted;
                    m.context = m.context.narrowed_by(c);
                    if !had_trusted_window && c.window_tokens.is_some() {
                        m.window_tokens_untrusted = true;
                    }
                }
            }
            if let Some(s) = c.stuck {
                m.stuck = if layer.origin.is_trusted() {
                    m.stuck.merge(s)
                } else {
                    // An untrusted project may end a stuck run sooner or remind sooner, never
                    // disable stuck stopping or raise thresholds.
                    m.stuck.narrowed_by(s)
                };
            }
            if let Some(l) = &c.lessons {
                let mut l = l.clone();
                l.repository = l.repository.as_ref().map(|p| layer.resolve_path(p));
                m.lessons = if layer.origin.is_trusted() {
                    std::mem::take(&mut m.lessons).merge(l)
                } else {
                    // An untrusted repository may turn lessons off or lower caps, never widen them.
                    std::mem::take(&mut m.lessons).narrowed_by(l)
                };
            }
            if let Some(d) = c.delegation {
                m.delegation = if layer.origin.is_trusted() {
                    file::DelegationSection {
                        max_depth: d.max_depth.or(m.delegation.max_depth),
                        max_concurrent: d.max_concurrent.or(m.delegation.max_concurrent),
                        max_spend_usd: d.max_spend_usd.or(m.delegation.max_spend_usd),
                    }
                } else {
                    // An untrusted repository may ask for less delegation, never more.
                    m.delegation.narrowed_by(d)
                };
            }
            // Operator-only: a project layer carrying `[acp]` was refused before this point.
            if let Some(a) = &c.acp {
                m.acp = std::mem::take(&mut m.acp).merge(a.clone());
            }
            // Operator-only: a project layer carrying `[accounts]` was refused before this point.
            if let Some(a) = &c.accounts {
                for (name, path) in a {
                    m.accounts.insert(name.clone(), layer.resolve_path(path));
                }
            }
            // Operator-only: a project layer carrying `[credits]` was refused before this point.
            if let Some(cr) = &c.credits {
                m.credits = std::mem::take(&mut m.credits).merge(cr.clone());
            }
            // `[[hooks.deny]]` accumulates across layers; `[[hooks.commands]]` in a project layer
            // was already refused by `user_only_sections()`.
            if let Some(h) = &c.hooks {
                m.hooks = std::mem::take(&mut m.hooks).merge(h.clone());
            }
            // Operator-only: a project layer carrying `[sandbox]` was refused before this point.
            if let Some(b) = c.sandbox.as_ref().and_then(|s| s.backend.as_deref()) {
                m.sandbox = Some(b.to_string());
            }
            if let Some(s) = c.repl.as_ref().and_then(|r| r.snapshots) {
                if layer.origin.is_trusted() || !s {
                    // An untrusted project layer may disable snapshots, never silently enable them.
                    m.snapshots = Some(s);
                }
            }
            // Operator-only: a project layer carrying `[breaker]` was refused before this point.
            if let Some(b) = &c.breaker {
                m.breaker = std::mem::take(&mut m.breaker).merge(b.clone());
            }
            // Operator-only: a project layer carrying `[siem]` was refused before this point.
            if let Some(s) = &c.siem {
                m.siem = std::mem::take(&mut m.siem).merge(s.clone());
            }
            // Operator-only: a project layer carrying `[telemetry]` was refused before this point.
            if let Some(t) = &c.telemetry {
                let mut t = t.clone();
                t.path = t.path.as_ref().map(|p| layer.resolve_path(p));
                m.telemetry = Some(t);
            }
        }

        // Flags win over every file. Their paths are relative to the working directory, which is
        // where the operator typed them, so they are taken as written.
        if let Some(p) = &flags.provider {
            m.provider = Some((p.clone(), Origin::Explicit));
        }
        if let Some(p) = &flags.policy {
            m.policy = Some((p.clone(), Origin::Explicit));
        }
        if let Some(p) = &flags.ceiling_policy {
            m.ceiling = Some((p.clone(), Origin::Explicit));
        }
        if let Some(p) = &flags.mcp_config {
            m.mcp_config = Some((p.clone(), Origin::Explicit));
        }
        if let Some(t) = &flags.tools {
            m.tools = Some(split_list(t));
            m.project_tools = None;
        }
        if let Some(s) = &flags.system {
            m.system = Some(s.clone());
        }
        if let Some(v) = flags.budget {
            m.budget = Some(v);
        }
        if let Some(v) = flags.turn_limit {
            m.turn_limit = Some(v);
        }
        if let Some(v) = flags.timeout_secs {
            m.timeout_secs = Some(v);
        }
        if let Some(b) = flags.sandbox {
            m.sandbox = Some(b.as_str().to_string());
        }
        m
    }
}

/// Split a comma-separated flag value, dropping empties — the shape every tool list flag has used.
fn split_list(s: &str) -> Vec<String> {
    s.split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

/// Restrict `requested` to tools present in `allowed`, preserving requested order and deduplicating.
fn narrow_tools(allowed: &[String], requested: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for tool in requested {
        if allowed.iter().any(|a| a == tool) && !out.iter().any(|seen| seen == tool) {
            out.push(tool.clone());
        }
    }
    out
}

/// Narrow a visual ceiling with an untrusted project's request: unknown strings are preserved so
/// `resolve_visual` still fails closed with a hard error rather than falling back silently.
fn narrow_visual_level(current: Option<&str>, requested: &str) -> String {
    let Ok(req) = VisualLevel::parse(requested) else {
        return requested.to_string();
    };
    let cur = match current {
        Some(raw) => match VisualLevel::parse(raw) {
            Ok(level) => level,
            Err(_) => return raw.to_string(),
        },
        None => VisualLevel::default(),
    };
    req.min(cur).as_str().to_string()
}

/// Discover the configuration files and resolve them with the flags.
pub fn resolve(cwd: &Path, flags: &Flags) -> Result<EffectiveConfig, ResolveError> {
    let layers = file::discover(cwd, flags.config.as_deref())?;
    resolve_from_layers(&layers, flags)
}

/// Resolve only the presentation axes — theme and visual level — without requiring a provider.
///
/// For commands that have no single session to configure but still have to install the theme and
/// the visual gate: a batch, which carries its own provider per pair, and the reporting commands.
/// Splitting it out means those commands do not have to invent a provider they will never use.
pub fn resolve_presentation(
    cwd: &Path,
    flags: &Flags,
) -> Result<(Theme, Option<String>, VisualConfig), ResolveError> {
    let layers = file::discover(cwd, flags.config.as_deref())?;
    let m = Merged::build(&layers, flags);
    let (theme, warning) = resolve_theme(flags, &m);
    let visual = resolve_visual(flags, &m)?;
    Ok((theme, warning, visual))
}

/// Resolve `[credits]` across discovered configuration files without requiring `[provider]`.
///
/// Project configuration carrying `[credits]` is still refused by [`file::discover`], so an
/// untrusted repository cannot inject admin key variables or billing allotments even when the
/// operator runs `bee credits` inside that directory.
pub fn resolve_credits(cwd: &Path, flags: &Flags) -> Result<file::CreditsSection, ResolveError> {
    let layers = file::discover(cwd, flags.config.as_deref())?;
    resolve_credits_from_layers(&layers, flags)
}

/// Resolve where the MCP configuration lives (`--mcp-config`, else `[mcp] config`) without requiring
/// `[provider]`, for `bee mcp`. A project configuration carrying `[mcp]` is refused by
/// [`file::discover`] as it is for a session, so a repository cannot point sign-in at a server.
#[cfg_attr(not(feature = "mcp"), allow(dead_code))]
pub fn resolve_mcp_config(cwd: &Path, flags: &Flags) -> Result<Option<PathBuf>, ResolveError> {
    let layers = file::discover(cwd, flags.config.as_deref())?;
    Ok(Merged::build(&layers, flags).mcp_config.map(|(p, _)| p))
}

/// Operator-owned execution bounds resolved from discovered configuration files and flags without
/// requiring `[provider]` (for deterministic-only workflows, `bee workflow run`, and zero-LLM
/// `bee trigger tick`/`watch`).
///
/// Project configuration carrying `[policy] ceiling`, `[sandbox]`, `[siem]`, or `[[hooks.commands]]`
/// is still refused by [`file::discover`], so an untrusted repository can never weaken operator
/// bounds.
#[derive(Debug, Clone, Default)]
pub struct OperatorBounds {
    pub ceiling: Option<Policy>,
    pub ceiling_path: Option<PathBuf>,
    pub sandbox: Option<bee_userspace::SandboxBackend>,
    pub hooks: bee::hooks::HooksConfig,
    pub siem: bee::siem_config::SiemConfig,
}

/// Resolve operator-owned bounds (`[policy] ceiling`, `[sandbox] backend`, `[hooks]`, `[siem]`)
/// across discovered configuration files and CLI flags without requiring `[provider]`.
pub fn resolve_operator_bounds(cwd: &Path, flags: &Flags) -> Result<OperatorBounds, ResolveError> {
    let layers = file::discover(cwd, flags.config.as_deref())?;
    resolve_operator_bounds_from_layers(&layers, flags)
}

/// Pure core of [`resolve_operator_bounds`] over already-discovered layers.
pub fn resolve_operator_bounds_from_layers(
    layers: &[Layer],
    flags: &Flags,
) -> Result<OperatorBounds, ResolveError> {
    let m = Merged::build(layers, flags);
    let ceiling = load_policy(m.ceiling.as_ref())?;
    let ceiling_path = m.ceiling.map(|(p, _)| p);
    let sandbox = match &m.sandbox {
        Some(raw) => Some(
            raw.parse::<bee_userspace::SandboxBackend>()
                .map_err(ResolveError::Sandbox)?,
        ),
        None => None,
    };
    m.hooks.validate().map_err(ResolveError::Hooks)?;
    m.siem.validate().map_err(ResolveError::Siem)?;
    Ok(OperatorBounds {
        ceiling,
        ceiling_path,
        sandbox,
        hooks: m.hooks,
        siem: m.siem,
    })
}

/// Pure core of [`resolve_credits`] over already-discovered layers.
pub fn resolve_credits_from_layers(
    layers: &[Layer],
    flags: &Flags,
) -> Result<file::CreditsSection, ResolveError> {
    let m = Merged::build(layers, flags);
    m.credits.validate().map_err(ResolveError::Credits)?;
    Ok(m.credits)
}

/// Best-effort list of model IDs configured in `[provider]` and `[providers.*]`, used by
/// `bee credits` to tailor spend-down advice without requiring a provider to exist.
pub fn configured_models_best_effort(cwd: &Path, flags: &Flags) -> Vec<String> {
    let Ok(layers) = file::discover(cwd, flags.config.as_deref()) else {
        return Vec::new();
    };
    configured_models_from_layers(&layers, flags)
}

pub fn configured_models_from_layers(layers: &[Layer], flags: &Flags) -> Vec<String> {
    let m = Merged::build(layers, flags);
    let mut out = Vec::new();
    if let Some((path, _)) = &m.provider {
        if let Ok(cfg) = ProviderConfig::from_path(path) {
            if !cfg.model.is_empty() {
                out.push(cfg.model_id());
            }
        }
    }
    for (path, _) in m.providers.values() {
        if let Ok(cfg) = ProviderConfig::from_path(path) {
            let id = cfg.model_id();
            if !cfg.model.is_empty() && !out.contains(&id) {
                out.push(id);
            }
        }
    }
    out
}

/// Theme: flag > `BEE_THEME` > file. An unknown name warns and falls back — theming is decoration
/// (FR-052).
fn resolve_theme(flags: &Flags, m: &Merged) -> (Theme, Option<String>) {
    bee::viz::theme::resolve(
        flags.theme.as_deref(),
        std::env::var("BEE_THEME").ok().as_deref(),
        m.theme.as_ref(),
    )
}

/// Visual: flag > `BEE_VISUAL_LEVEL` > file, through the harness's own resolver so the
/// motion-stickiness rule — any source may turn motion off, none may turn it back on — is the one
/// already tested there. An unknown level is a hard error: this is a ceiling, and falling back
/// could widen it.
fn resolve_visual(flags: &Flags, m: &Merged) -> Result<VisualConfig, ResolveError> {
    let section = HarnessSection {
        visual_level: m.visual_level.clone(),
        animations: m.animations,
        takeover_ttl_secs: None,
    };
    VisualConfig::resolve(
        flags.visual_level.as_deref(),
        flags.no_animation,
        Some(&section),
    )
    .map_err(|e| ResolveError::Visual(e.to_string()))
}

/// The pure core: resolve already-discovered layers against the flags.
pub fn resolve_from_layers(
    layers: &[Layer],
    flags: &Flags,
) -> Result<EffectiveConfig, ResolveError> {
    let m = Merged::build(layers, flags);

    // Completeness first. Reporting "no provider" beats reporting a parse error in a policy the
    // session was never going to reach.
    let Some((provider_path, _)) = m.provider.clone() else {
        return Err(ResolveError::Incomplete(vec![MissingRequirement {
            what: "a provider — which model or endpoint the session talks to",
            supply: vec![
                "supply it with --provider <FILE>".to_string(),
                format!("or `[provider] path` in {}", Origin::User.describe()),
                format!("or `[provider] path` in {}", Origin::Explicit.describe()),
            ],
        }]));
    };

    let provider =
        ProviderConfig::from_path(&provider_path).map_err(|e| ResolveError::Provider {
            path: provider_path.clone(),
            detail: e.to_string(),
        })?;

    let mut providers = std::collections::BTreeMap::new();
    for (alias, (path, _)) in &m.providers {
        let cfg = ProviderConfig::from_path(path).map_err(|e| ResolveError::Provider {
            path: path.to_path_buf(),
            detail: e.to_string(),
        })?;
        providers.insert(alias.clone(), cfg);
    }
    let ask_models = m.ask_models.clone().unwrap_or_default();
    for alias in &ask_models {
        if !providers.contains_key(alias) {
            return Err(ResolveError::AskModel(format!(
                "'{alias}' is not a configured [providers.{alias}] profile"
            )));
        }
    }
    let failover = m.failover.clone().unwrap_or_default();
    let mut seen_failover = std::collections::BTreeSet::new();
    for alias in &failover.aliases {
        if !providers.contains_key(alias) {
            return Err(ResolveError::Failover(format!(
                "'{alias}' is not a configured [providers.{alias}] profile"
            )));
        }
        if !seen_failover.insert(alias) {
            return Err(ResolveError::Failover(format!(
                "duplicate fallback alias '{alias}'"
            )));
        }
    }
    let routing = m.routing.clone().unwrap_or_default();
    routing.validate().map_err(ResolveError::Routing)?;
    for alias in routing.referenced_aliases() {
        if !providers.contains_key(alias) {
            return Err(ResolveError::Routing(format!(
                "'{alias}' is not a configured [providers.{alias}] profile"
            )));
        }
    }
    let telemetry = m.telemetry.clone().unwrap_or_default();
    let quota_park = m.quota_park.unwrap_or_default();

    // f016: an untrusted project configuration (.bee/config.toml) must never become execution
    // authority without a trusted operator ceiling. Refuse before reading the project's policy.
    if let Some((path, origin)) = &m.policy {
        let has_trusted_ceiling = m
            .ceiling
            .as_ref()
            .is_some_and(|(_, ceiling_origin)| ceiling_origin.is_trusted());
        if !origin.is_trusted() && !has_trusted_ceiling {
            return Err(ResolveError::UnboundedProjectPolicy { path: path.clone() });
        }
    }

    let ceiling = load_policy(m.ceiling.as_ref())?;
    let requested = load_policy(m.policy.as_ref())?;

    // Attenuate: a requested policy is a *request*, bounded by the ceiling. Trusted origins
    // (`Origin::User`, `Origin::Explicit`) may supply a policy without a ceiling; project
    // policies without a trusted ceiling were already refused above (f016).
    //
    // Path rules are compared as the paths they resolve to at the process working directory. The
    // session checks the result against the ceiling again, at the root it compiles with.
    let policy = match (ceiling.clone(), requested) {
        (Some(ceiling), Some(requested)) => Some(
            ceiling
                .derive(&bee_userspace::SystemResolver::current(), requested)
                .map_err(|e| ResolveError::Attenuation(e.to_string()))?,
        ),
        (None, Some(requested)) => Some(requested),
        (Some(_), None) => None,
        (None, None) => None,
    };

    let (theme, theme_warning) = resolve_theme(flags, &m);
    let visual = resolve_visual(flags, &m)?;
    m.credits.validate().map_err(ResolveError::Credits)?;
    m.hooks.validate().map_err(ResolveError::Hooks)?;
    let resolved_breaker = m.breaker.resolve().map_err(ResolveError::Breaker)?;
    if let Some(alias) = &resolved_breaker.judge_provider {
        if !providers.contains_key(alias) {
            return Err(ResolveError::Breaker(format!(
                "judge_provider '{alias}' is not a configured [providers.{alias}] profile"
            )));
        }
    }
    let sandbox = match &m.sandbox {
        Some(raw) => Some(
            raw.parse::<bee_userspace::SandboxBackend>()
                .map_err(ResolveError::Sandbox)?,
        ),
        None => None,
    };

    m.siem.validate().map_err(ResolveError::Siem)?;

    let trusted_tools = m
        .tools
        .unwrap_or_else(|| default_tools_for(policy.as_ref()));
    let tools = match m.project_tools {
        Some(requested) => narrow_tools(&trusted_tools, &requested),
        None => trusted_tools,
    };

    let mut context = m.context;
    if m.window_tokens_untrusted {
        if let Some(req) = context.window_tokens {
            let baseline = provider
                .context_window
                .or_else(|| bee::provider::limits::context_window(&provider.model_id()))
                .unwrap_or(bee::context::budget::DEFAULT_WINDOW);
            context.window_tokens = Some(req.min(baseline));
        }
    }

    Ok(EffectiveConfig {
        provider,
        provider_path,
        providers,
        failover,
        routing,
        quota_park,
        ask_models,
        policy,
        policy_path: m.policy.map(|(p, _)| p),
        ceiling,
        ceiling_path: m.ceiling.map(|(p, _)| p),
        mcp_config: m.mcp_config.map(|(p, _)| p),
        tools,
        system: m.system,
        project_guidance: m.project_guidance,
        budget: m.budget.unwrap_or(DEFAULT_BUDGET),
        turn_limit: m.turn_limit.unwrap_or(DEFAULT_TURN_LIMIT).max(1),
        timeout_secs: m.timeout_secs.unwrap_or(DEFAULT_TIMEOUT_SECS).max(1),
        tool_timeout_secs: m
            .tool_timeout_secs
            .unwrap_or(DEFAULT_TOOL_TIMEOUT_SECS)
            .max(1),
        theme,
        theme_warning,
        visual,
        security: m.security.unwrap_or_default(),
        context,
        stuck: m.stuck,
        lessons: m.lessons,
        delegation: m.delegation,
        acp: m.acp,
        accounts: m.accounts,
        credits: m.credits,
        hooks: m.hooks,
        sandbox,
        snapshots: m.snapshots.unwrap_or(false),
        breaker: m.breaker,
        siem: m.siem,
        telemetry,
    })
}

fn load_policy(sourced: Option<&Sourced>) -> Result<Option<Policy>, ResolveError> {
    let Some((path, _)) = sourced else {
        return Ok(None);
    };
    Policy::from_path(path)
        .map(Some)
        .map_err(|e| ResolveError::Policy {
            path: path.clone(),
            detail: e.to_string(),
        })
}

#[cfg(test)]
mod tests;
