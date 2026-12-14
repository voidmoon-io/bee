//! The configuration file schema and its discovery (ADR-0001, consolidation issue 02).
//!
//! One schema, read from up to three places: user configuration at `~/.config/bee/config.toml`,
//! project configuration at `.bee/config.toml`, and whatever `--config` names. Every field is
//! optional, because a file that supplies one thing must not be obliged to supply the rest — that
//! is what makes configuration files *inputs* rather than requirements.
//!
//! Paths inside a file resolve relative to **that file's** directory, not the working directory. A
//! project config saying `path = "policies/dev.toml"` means the one in the project, wherever bee
//! was invoked from.

use std::path::{Path, PathBuf};

use serde::Deserialize;

pub use bee::viz::theme::ThemeConfig;

/// Which layer a value came from. Carried on every loaded file so precedence, trust, and
/// missing-requirement reporting can all name a real place rather than "somewhere".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Origin {
    /// `~/.config/bee/config.toml` — operator-owned, trusted, establishes the ceiling.
    User,
    /// `.bee/config.toml` — repository-local, untrusted when the repository is.
    Project,
    /// An explicitly supplied `--config` file. Trusted: the operator named it on the command line.
    Explicit,
}

impl Origin {
    /// How to describe this layer in an error the operator has to act on.
    pub fn describe(self) -> &'static str {
        match self {
            Origin::User => "user configuration (~/.config/bee/config.toml)",
            Origin::Project => "project configuration (.bee/config.toml)",
            Origin::Explicit => "the --config file",
        }
    }

    /// Whether this layer may set fields reserved to the operator. Project configuration may not:
    /// it is untrusted input when the repository is untrusted.
    pub fn is_trusted(self) -> bool {
        !matches!(self, Origin::Project)
    }
}

/// The root of a bee configuration file.
///
/// `deny_unknown_fields` on purpose: a mistyped section that silently does nothing is the worst
/// outcome for a file that governs what an agent is allowed to do.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileConfig {
    /// Which model the session talks to. **Operator-only** — see [`FileConfig::user_only_sections`].
    #[serde(default)]
    pub provider: Option<PrimaryProviderSection>,
    /// Named secondary provider profiles (e.g. `[providers.fast]`), selectable by subagent
    /// definitions (`model: fast`). **Operator-only** — see [`FileConfig::user_only_sections`].
    #[serde(default)]
    pub providers: Option<std::collections::BTreeMap<String, ProviderSection>>,
    /// Which `[providers.<alias>]` profiles the `ask_model` tool may send evidence excerpts to.
    /// **Operator-only** — see [`FileConfig::user_only_sections`].
    #[serde(default)]
    pub ask_model: Option<AskModelSection>,
    #[serde(default)]
    pub policy: Option<PolicySection>,
    #[serde(default)]
    pub session: Option<SessionSection>,
    #[serde(default)]
    pub visual: Option<VisualSection>,
    /// MCP servers. **Operator-only** — see [`FileConfig::user_only_sections`].
    #[serde(default)]
    pub mcp: Option<McpSection>,
    /// The `[theme]` section bee has read from the user config since 005-themes. Unchanged, and
    /// deliberately still parsed by the same type, so an existing config file keeps working.
    #[serde(default)]
    pub theme: Option<ThemeConfig>,
    /// Security tooling (016-native-tools). **Operator-only** — see
    /// [`FileConfig::user_only_sections`].
    #[serde(default)]
    pub security: Option<SecuritySection>,
    /// The context budget and compaction (025). Not operator-only: a project may tune its own budget,
    /// and nothing here widens what the agent may do.
    #[serde(default)]
    pub context: Option<ContextSection>,
    /// Stuck detection (025 US2). Not operator-only, for the reason `[context]` is not: it can only
    /// end a run sooner or remind the model, never widen what it may do.
    #[serde(default)]
    pub stuck: Option<StuckSection>,
    /// The lessons ledger (harness-factory 04). Not operator-only, but a project layer can only turn
    /// the lesson writer **off**: the writer spends model turns.
    #[serde(default)]
    pub lessons: Option<LessonsSection>,
    /// Delegation limits (018 US4). Not operator-only, but a project layer can only **lower** them:
    /// they bound how many scopes and how much spend one session can multiply into.
    #[serde(default)]
    pub delegation: Option<DelegationSection>,
    /// `bee acp` (026). **Operator-only** — see [`FileConfig::user_only_sections`].
    #[serde(default)]
    pub acp: Option<AcpSection>,
    /// Named credential sets, `name = "<path>"` (harness-factory 05). An agent declaring
    /// `account: <name>` is denied every other entry's path. **Operator-only** — see
    /// [`FileConfig::user_only_sections`].
    #[serde(default)]
    pub accounts: Option<std::collections::BTreeMap<String, PathBuf>>,
    /// Credit grants and organization cost API credentials. **Operator-only** — see
    /// [`FileConfig::user_only_sections`].
    #[serde(default)]
    pub credits: Option<CreditsSection>,
    /// Lifecycle hooks (`[[hooks.deny]]` allowed in user and project config; `[[hooks.commands]]`
    /// is **operator-only** — see [`FileConfig::user_only_sections`]).
    #[serde(default)]
    pub hooks: Option<HooksSection>,
    /// Sandbox enforcement backend (`ebpf`, `landlock`, `seatbelt`, `host`). **Operator-only** —
    /// see [`FileConfig::user_only_sections`]: an untrusted repository may never weaken the
    /// sandbox backend.
    #[serde(default)]
    pub sandbox: Option<SandboxSection>,
    /// Interactive REPL options (`[repl] snapshots = false`, MOON-350). An untrusted project may
    /// turn `snapshots` off, never silently turn disk snapshot writes on.
    #[serde(default)]
    pub repl: Option<ReplSection>,
    /// Progress-based circuit breaker & dollar backstop (`[breaker]`, MOON-334). **Operator-only**
    /// — an untrusted repository may never raise the spend backstop or pick an advisory judge.
    #[serde(default)]
    pub breaker: Option<bee::breaker::BreakerConfig>,
    /// Telemetry / SIEM backend configuration (`[siem]`, MOON-360 / MOON-361). **Operator-only** —
    /// names backend endpoints and credential environment variables.
    #[serde(default)]
    pub siem: Option<bee::siem_config::SiemConfig>,
    /// Local scrubbed refusal telemetry (`[telemetry]`). **Operator-only** — an untrusted
    /// repository may never redirect telemetry storage or turn on prompt text retention.
    #[serde(default)]
    pub telemetry: Option<bee::config::TelemetryConfig>,
}

/// The `[repl]` table: interactive REPL opt-ins (MOON-350).
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReplSection {
    /// Capture isolated shadow workspace snapshots under `.bee/snapshots/<session-id>/` for
    /// `/diff`, `/undo`, and `/redo`. Default: `false`.
    #[serde(default)]
    pub snapshots: Option<bool>,
}

/// The `[sandbox]` table: operator-chosen enforcement backend.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SandboxSection {
    /// Enforcement backend: `ebpf` | `landlock` | `seatbelt` | `host`.
    #[serde(default)]
    pub backend: Option<String>,
}

/// The `[acp]` table (026 data-model): what an ACP client may bring into a session, how many sessions
/// one `bee acp` process serves, and which credential variables a harness agent may receive.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AcpSection {
    /// Start a client's stdio MCP servers, under the operator's MCP policy. Default: no.
    pub client_mcp: Option<bool>,
    /// Sessions one process serves at once. Default 8, at most 32.
    pub max_sessions: Option<u32>,
    /// Credential-bearing variables a harness agent may receive, valued from bee's own environment.
    pub harness_env_passthrough: Option<Vec<String>>,
}

impl AcpSection {
    #[cfg_attr(not(feature = "acp"), allow(dead_code))]
    pub const DEFAULT_MAX_SESSIONS: u32 = 8;
    #[cfg_attr(not(feature = "acp"), allow(dead_code))]
    pub const HARD_MAX_SESSIONS: u32 = 32;

    /// `self`, with each key `later` sets taking its place.
    pub fn merge(self, later: AcpSection) -> AcpSection {
        AcpSection {
            client_mcp: later.client_mcp.or(self.client_mcp),
            max_sessions: later.max_sessions.or(self.max_sessions),
            harness_env_passthrough: later
                .harness_env_passthrough
                .or(self.harness_env_passthrough),
        }
    }

    #[cfg_attr(not(feature = "acp"), allow(dead_code))]
    pub fn client_mcp(&self) -> bool {
        self.client_mcp.unwrap_or(false)
    }

    #[cfg_attr(not(feature = "acp"), allow(dead_code))]
    pub fn max_sessions(&self) -> usize {
        self.max_sessions
            .unwrap_or(Self::DEFAULT_MAX_SESSIONS)
            .clamp(1, Self::HARD_MAX_SESSIONS) as usize
    }
}

/// The `[ask_model]` table: the `[providers.<alias>]` profiles `ask_model` may ask. Listing one is
/// consent to send it bounded evidence excerpts — target source or response bytes — so it is a
/// separate decision from configuring the profile for subagents.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AskModelSection {
    pub models: Vec<String>,
}

/// The `[delegation]` table (018): `max_depth`, `max_concurrent`.
pub use bee::delegate::DelegationLimits as DelegationSection;

/// The `[context]` table (025 contracts/config.md). The shape lives in the library, which also reads
/// it from a scenario file; every key is optional, and layers merge key by key.
pub use bee::context::ContextConfig as ContextSection;

/// The `[stuck]` table (025 contracts/config.md), shared with scenario files like `[context]`.
pub use bee::stuck::StuckConfig as StuckSection;

/// The `[lessons]` table (harness-factory 04).
pub use bee::security::LessonsConfig as LessonsSection;

/// The `[security]` table — where findings are recorded and how a granted scanner is configured.
///
/// The shape lives in the library ([`bee::security`]) because the episode path needs it too, and
/// duplicating it here would let the two drift. What this layer adds is *trust*: the section is
/// **operator-only**, for the same reason `[policy] ceiling` is. A scanner's ruleset decides what a
/// granted third-party binary does with the access it was given, and its timeout decides how long it
/// holds that access. A repository that could set either would be configuring a capability the
/// operator granted it — the wrong actor answering the question.
pub use bee::security::SecurityConfig as SecuritySection;

/// The `[credits]` table: per-provider credit grants (`[[credits.<provider>.grant]]`), optional
/// Console balance anchors, and optional organization admin API key variable names. **Operator-only**
/// — an untrusted repository may never select host admin credentials or spoof billing budgets.
pub use bee::credits::CreditsConfig as CreditsSection;

/// The `[hooks]` table: narrowing-only `[[hooks.deny]]` rules (allowed in project and user config)
/// and subprocess `[[hooks.commands]]` (operator-only).
pub use bee::hooks::HooksConfig as HooksSection;

/// Primary `[provider]` table: provider TOML path plus optional operator-only `[provider.failover]`,
/// `[provider.routing]`, and `[provider.quota_park]` tables (MOON-348).
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrimaryProviderSection {
    #[serde(default)]
    pub path: Option<PathBuf>,
    #[serde(default)]
    pub failover: Option<bee::config::FailoverConfig>,
    #[serde(default)]
    pub routing: Option<bee::config::RefusalRoutingConfig>,
    #[serde(default)]
    pub quota_park: Option<bee::config::QuotaParkConfig>,
}

/// Where a secondary `[providers.<alias>]` TOML lives (model, endpoint, and key variable).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderSection {
    pub path: PathBuf,
}

/// The session's policy, and the ceiling any request is bounded by.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicySection {
    /// The policy for the session's scope. Requestable: a project may propose one, and it is
    /// resolved against the ceiling rather than taken at face value.
    #[serde(default)]
    pub path: Option<PathBuf>,
    /// The capability ceiling. **Operator-only** — a repository that could raise its own ceiling
    /// would not have one.
    #[serde(default)]
    pub ceiling: Option<PathBuf>,
}

/// Session shape: what the agent gets and how long it may run.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionSection {
    #[serde(default)]
    pub tools: Option<Vec<String>>,
    /// `[session] system` is **operator-only** — see [`FileConfig::user_only_sections`].
    #[serde(default)]
    pub system: Option<String>,
    /// Whether to load repository `AGENTS.md` / `CLAUDE.md` guidance into the Preamble.
    #[serde(default)]
    pub project_guidance: Option<bool>,
    /// Max model calls per user message (interactive sessions).
    #[serde(default)]
    pub budget: Option<u32>,
    /// Max tool-call rounds (headless sessions).
    #[serde(default)]
    pub turn_limit: Option<u32>,
    #[serde(default)]
    pub timeout_secs: Option<u64>,
    /// The ordinary per-call limit for a tool in an interactive session. `bash` also has its own
    /// per-call `timeout_secs` (see `tools::bash`), which this never shortens.
    #[serde(default)]
    pub tool_timeout_secs: Option<u64>,
}

/// How much screen the agent may claim, and whether anything moves.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VisualSection {
    /// `none` | `panels` | `panels-wide` | `takeover`. Kept as a string here and parsed during
    /// resolution so an unknown value is one hard error in one place, never a silent default —
    /// this is a ceiling, and falling back could widen it.
    #[serde(default)]
    pub level: Option<String>,
    #[serde(default)]
    pub animations: Option<bool>,
}

/// Where the MCP configuration TOML lives.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpSection {
    pub config: PathBuf,
}

impl FileConfig {
    /// The sections only a trusted layer may set, with the reason each is reserved. Every one of
    /// them either names a credential-bearing environment variable or sets the bound that the rest
    /// of the configuration is checked against — neither is a thing an untrusted repository gets a
    /// say in.
    pub fn user_only_sections(&self) -> Vec<(&'static str, &'static str)> {
        let mut found = Vec::new();
        if self.provider.is_some() {
            found.push((
                "[provider]",
                "it names the model, endpoint, and key variable the session talks to",
            ));
        }
        if self.providers.as_ref().is_some_and(|p| !p.is_empty()) {
            found.push((
                "[providers]",
                "it names secondary model endpoints and key variables subagents may talk to",
            ));
        }
        if self.policy.as_ref().is_some_and(|p| p.ceiling.is_some()) {
            found.push((
                "[policy] ceiling",
                "a repository that could raise its own ceiling would not have one",
            ));
        }
        if self.session.as_ref().is_some_and(|s| s.system.is_some()) {
            found.push((
                "[session] system",
                "an untrusted repository may not replace the trusted system prompt (use AGENTS.md for untrusted project guidance)",
            ));
        }
        if self.mcp.is_some() {
            found.push((
                "[mcp]",
                "MCP servers are launched with named credential variables",
            ));
        }
        if self.security.is_some() {
            found.push((
                "[security]",
                "it configures what a granted scanner does with the access the operator gave it",
            ));
        }
        if self.acp.is_some() {
            found.push((
                "[acp]",
                "it decides what an ACP client may add to a session and which credentials a harness \
                 receives",
            ));
        }
        if self.accounts.is_some() {
            found.push((
                "[accounts]",
                "it decides which credentials each subagent may read",
            ));
        }
        if self.breaker.is_some() {
            found.push((
                "[breaker]",
                "it sets the exchange dollar backstop and advisory decision judge",
            ));
        }
        if self.ask_model.is_some() {
            found.push((
                "[ask_model]",
                "it decides which third-party models receive evidence excerpts",
            ));
        }
        if self.credits.is_some() {
            found.push((
                "[credits]",
                "it names organization admin key variables and billing allotments",
            ));
        }
        if self.hooks.as_ref().is_some_and(|h| !h.commands.is_empty()) {
            found.push((
                "[[hooks.commands]]",
                "a repository may not make bee execute arbitrary host commands",
            ));
        }
        if self.sandbox.is_some() {
            found.push((
                "[sandbox]",
                "a repository may not choose or weaken the sandbox enforcement backend",
            ));
        }
        if self.siem.is_some() {
            found.push((
                "[siem]",
                "it configures telemetry backend endpoints and credential environment variables",
            ));
        }
        if self.telemetry.is_some() {
            found.push((
                "[telemetry]",
                "a repository may not configure local refusal telemetry paths or prompt text retention",
            ));
        }
        found
    }
}

/// One discovered, parsed configuration file.
#[derive(Debug, Clone)]
pub struct Layer {
    pub origin: Origin,
    /// The file this came from — the base for resolving relative paths inside it.
    pub path: PathBuf,
    pub config: FileConfig,
}

impl Layer {
    /// Resolve a path written in this file against the file's own directory.
    pub fn resolve_path(&self, p: &Path) -> PathBuf {
        if p.is_absolute() {
            return p.to_path_buf();
        }
        match self.path.parent() {
            Some(dir) => dir.join(p),
            None => p.to_path_buf(),
        }
    }
}

/// Failures from reading configuration. A missing file is not one of them — absence is the normal
/// case, and [`load`] reports it as `Ok(None)`.
#[derive(Debug)]
pub enum LoadError {
    Read {
        path: PathBuf,
        source: std::io::Error,
    },
    Parse {
        path: PathBuf,
        source: toml::de::Error,
    },
    /// A layer set a field reserved to the operator.
    Untrusted {
        path: PathBuf,
        origin: Origin,
        field: &'static str,
        why: &'static str,
    },
    /// Semantic validation of a parsed section failed.
    Invalid { path: PathBuf, detail: String },
}

impl std::fmt::Display for LoadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LoadError::Read { path, source } => {
                write!(f, "cannot read {}: {source}", path.display())
            }
            LoadError::Parse { path, source } => {
                write!(f, "cannot parse {}: {source}", path.display())
            }
            LoadError::Untrusted {
                path,
                origin,
                field,
                why,
            } => write!(
                f,
                "{} may not set {field}: {why}\n  found in {}\n  set it in user configuration \
                 (~/.config/bee/config.toml) or on the command line instead",
                origin.describe(),
                path.display()
            ),
            LoadError::Invalid { path, detail } => {
                write!(f, "invalid configuration in {}: {detail}", path.display())
            }
        }
    }
}

impl std::error::Error for LoadError {}

/// Maximum size of a configuration file read by [`load`]. Keeps malformed or hostile devices
/// (such as `/dev/zero`) from exhausting memory during startup.
const MAX_CONFIG_BYTES: u64 = 1024 * 1024;

/// Read a configuration file safely: non-blocking open (so a repository FIFO cannot hang startup),
/// regular-file check, bounded read, and for untrusted project configuration no symlink following
/// on the config file or a `.bee` parent directory escaping the project root.
fn read_config_file(path: &Path, origin: Origin) -> Result<Option<String>, LoadError> {
    use std::io::Read as _;

    if !origin.is_trusted() {
        let config_dir = match path.parent() {
            Some(p) if !p.as_os_str().is_empty() => p,
            _ => Path::new("."),
        };
        let project_root = project_root_for_config_dir(config_dir);
        if config_dir != project_root {
            if let Ok(meta) = std::fs::symlink_metadata(config_dir) {
                if meta.file_type().is_symlink() {
                    let canon_root =
                        std::fs::canonicalize(project_root).map_err(|source| LoadError::Read {
                            path: path.to_path_buf(),
                            source,
                        })?;
                    let canon_dir =
                        std::fs::canonicalize(config_dir).map_err(|_| LoadError::Read {
                            path: path.to_path_buf(),
                            source: std::io::Error::new(
                                std::io::ErrorKind::PermissionDenied,
                                "refusing project configuration inside unverifiable symlinked directory",
                            ),
                        })?;
                    if !canon_dir.starts_with(&canon_root) {
                        return Err(LoadError::Read {
                            path: path.to_path_buf(),
                            source: std::io::Error::new(
                                std::io::ErrorKind::PermissionDenied,
                                "refusing project configuration inside symlinked directory escaping the project root",
                            ),
                        });
                    }
                }
            }
        }
    }

    #[cfg(unix)]
    let file = {
        use std::os::unix::fs::OpenOptionsExt as _;
        let mut flags = libc::O_NONBLOCK | libc::O_CLOEXEC;
        if !origin.is_trusted() {
            flags |= libc::O_NOFOLLOW;
        }
        match std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(flags)
            .open(path)
        {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) if !origin.is_trusted() && e.raw_os_error() == Some(libc::ELOOP) => {
                return Err(LoadError::Read {
                    path: path.to_path_buf(),
                    source: std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        "refusing symlinked project configuration",
                    ),
                });
            }
            Err(source) => {
                return Err(LoadError::Read {
                    path: path.to_path_buf(),
                    source,
                });
            }
        }
    };

    #[cfg(not(unix))]
    let file = {
        if !origin.is_trusted() {
            match std::fs::symlink_metadata(path) {
                Ok(meta) if meta.file_type().is_symlink() => {
                    return Err(LoadError::Read {
                        path: path.to_path_buf(),
                        source: std::io::Error::new(
                            std::io::ErrorKind::PermissionDenied,
                            "refusing symlinked project configuration",
                        ),
                    });
                }
                Ok(_) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
                Err(source) => {
                    return Err(LoadError::Read {
                        path: path.to_path_buf(),
                        source,
                    });
                }
            }
        }
        match std::fs::File::open(path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(source) => {
                return Err(LoadError::Read {
                    path: path.to_path_buf(),
                    source,
                });
            }
        }
    };

    let meta = file.metadata().map_err(|source| LoadError::Read {
        path: path.to_path_buf(),
        source,
    })?;
    if !meta.file_type().is_file() {
        return Err(LoadError::Read {
            path: path.to_path_buf(),
            source: std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "configuration path is not a regular file",
            ),
        });
    }
    if meta.len() > MAX_CONFIG_BYTES {
        return Err(LoadError::Read {
            path: path.to_path_buf(),
            source: std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("configuration file exceeds {MAX_CONFIG_BYTES} bytes"),
            ),
        });
    }

    let mut buf = Vec::with_capacity(meta.len().min(MAX_CONFIG_BYTES) as usize);
    file.take(MAX_CONFIG_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|source| LoadError::Read {
            path: path.to_path_buf(),
            source,
        })?;
    if buf.len() as u64 > MAX_CONFIG_BYTES {
        return Err(LoadError::Read {
            path: path.to_path_buf(),
            source: std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("configuration file exceeds {MAX_CONFIG_BYTES} bytes"),
            ),
        });
    }
    String::from_utf8(buf)
        .map(Some)
        .map_err(|e| LoadError::Read {
            path: path.to_path_buf(),
            source: std::io::Error::new(std::io::ErrorKind::InvalidData, e),
        })
}

fn project_root_for_config_dir(config_dir: &Path) -> &Path {
    if config_dir.file_name() == Some(std::ffi::OsStr::new(".bee")) {
        match config_dir.parent() {
            Some(p) if !p.as_os_str().is_empty() => p,
            _ => Path::new("."),
        }
    } else {
        config_dir
    }
}

/// Read and validate one configuration file. `Ok(None)` when the file is simply not there.
pub fn load(path: &Path, origin: Origin) -> Result<Option<Layer>, LoadError> {
    let Some(text) = read_config_file(path, origin)? else {
        return Ok(None);
    };
    let config: FileConfig = toml::from_str(&text).map_err(|source| LoadError::Parse {
        path: path.to_path_buf(),
        source,
    })?;

    if !origin.is_trusted() {
        if let Some((field, why)) = config.user_only_sections().first() {
            return Err(LoadError::Untrusted {
                path: path.to_path_buf(),
                origin,
                field,
                why,
            });
        }
        if let Some(policy_path) = config.policy.as_ref().and_then(|p| p.path.as_deref()) {
            validate_project_path(path, "[policy] path", policy_path).map_err(|detail| {
                LoadError::Invalid {
                    path: path.to_path_buf(),
                    detail,
                }
            })?;
        }
        if let Some(repo_path) = config
            .lessons
            .as_ref()
            .and_then(|l| l.repository.as_deref())
        {
            validate_project_path(path, "[lessons] repository", repo_path).map_err(|detail| {
                LoadError::Invalid {
                    path: path.to_path_buf(),
                    detail,
                }
            })?;
        }
    }

    if let Some(credits) = &config.credits {
        credits.validate().map_err(|detail| LoadError::Invalid {
            path: path.to_path_buf(),
            detail,
        })?;
    }
    if let Some(hooks) = &config.hooks {
        hooks.validate().map_err(|detail| LoadError::Invalid {
            path: path.to_path_buf(),
            detail,
        })?;
    }
    if let Some(delegation) = &config.delegation {
        delegation.validate().map_err(|detail| LoadError::Invalid {
            path: path.to_path_buf(),
            detail,
        })?;
    }
    if let Some(raw) = config.visual.as_ref().and_then(|v| v.level.as_deref()) {
        bee::config::VisualLevel::parse(raw).map_err(|e| LoadError::Invalid {
            path: path.to_path_buf(),
            detail: e.to_string(),
        })?;
    }
    if let Some(raw) = config.sandbox.as_ref().and_then(|s| s.backend.as_deref()) {
        raw.parse::<bee_userspace::SandboxBackend>()
            .map_err(|detail| LoadError::Invalid {
                path: path.to_path_buf(),
                detail,
            })?;
    }

    Ok(Some(Layer {
        origin,
        path: path.to_path_buf(),
        config,
    }))
}

/// Normalize `path` lexically by resolving `.` and `..` without touching the filesystem.
/// Returns `None` if a `..` component would climb past the start of the path.
fn lexical_normalize(path: &Path) -> Option<PathBuf> {
    use std::path::Component;
    let mut out = PathBuf::new();
    let mut depth: usize = 0;
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => out.push(p.as_os_str()),
            Component::RootDir => out.push(Component::RootDir.as_os_str()),
            Component::CurDir => {}
            Component::Normal(seg) => {
                out.push(seg);
                depth += 1;
            }
            Component::ParentDir => {
                if depth == 0 {
                    return None;
                }
                out.pop();
                depth -= 1;
            }
        }
    }
    Some(out)
}

/// Ensure a path declared by an untrusted project configuration stays strictly inside the project
/// root (no absolute paths, no `..` traversal past the project root, and no symlink escape).
fn validate_project_path(config_path: &Path, field: &str, raw: &Path) -> Result<(), String> {
    use std::path::Component;

    if raw.as_os_str().is_empty() {
        return Err(format!("{field} must not be empty"));
    }
    if raw.is_absolute()
        || raw
            .components()
            .any(|c| matches!(c, Component::Prefix(_) | Component::RootDir))
    {
        return Err(format!(
            "{field} ({}) must be a relative path inside the project root",
            raw.display()
        ));
    }

    let config_dir = match config_path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let project_root = project_root_for_config_dir(config_dir);

    let norm_root = lexical_normalize(project_root)
        .ok_or_else(|| format!("{field} ({}) escapes the project root", raw.display()))?;
    let norm_target = lexical_normalize(&config_dir.join(raw))
        .ok_or_else(|| format!("{field} ({}) escapes the project root", raw.display()))?;
    if !norm_target.starts_with(&norm_root) {
        return Err(format!(
            "{field} ({}) escapes the project root",
            raw.display()
        ));
    }

    // Walk raw components BEFORE lexical collapse so `symlink/..` cannot bypass symlink checks by
    // cancelling out lexically before the OS traverses the symlink.
    let canon_root = match std::fs::canonicalize(project_root) {
        Ok(root) => root,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => {
            return Err(format!(
                "{field} ({}) could not verify project root: {e}",
                raw.display()
            ));
        }
    };

    let (mut cursor, mut missing_depth): (PathBuf, usize) = if config_dir == project_root {
        (canon_root.clone(), 0)
    } else {
        match std::fs::symlink_metadata(config_dir) {
            Ok(meta) => {
                let canon_dir = std::fs::canonicalize(config_dir).map_err(|_| {
                    format!(
                        "{field} ({}) traverses a symlink that cannot be verified inside the project root",
                        raw.display()
                    )
                })?;
                if !canon_dir.starts_with(&canon_root) {
                    let via = if meta.file_type().is_symlink() {
                        " via symlink"
                    } else {
                        ""
                    };
                    return Err(format!(
                        "{field} ({}) escapes the project root{via}",
                        raw.display()
                    ));
                }
                (canon_dir, 0)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let name = config_dir
                    .file_name()
                    .unwrap_or_else(|| std::ffi::OsStr::new(".bee"));
                (canon_root.join(name), 1)
            }
            Err(e) => {
                return Err(format!(
                    "{field} ({}) could not be verified inside the project root: {e}",
                    raw.display()
                ));
            }
        }
    };

    for comp in raw.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if !cursor.pop() || !cursor.starts_with(&canon_root) {
                    return Err(format!(
                        "{field} ({}) escapes the project root",
                        raw.display()
                    ));
                }
                missing_depth = missing_depth.saturating_sub(1);
            }
            Component::Normal(seg) => {
                cursor.push(seg);
                if missing_depth > 0 {
                    missing_depth += 1;
                    continue;
                }
                match std::fs::symlink_metadata(&cursor) {
                    Ok(meta) if meta.file_type().is_symlink() => {
                        let canon = std::fs::canonicalize(&cursor).map_err(|_| {
                            format!(
                                "{field} ({}) traverses a symlink that cannot be verified inside the project root",
                                raw.display()
                            )
                        })?;
                        if !canon.starts_with(&canon_root) {
                            return Err(format!(
                                "{field} ({}) escapes the project root via symlink",
                                raw.display()
                            ));
                        }
                        cursor = canon;
                    }
                    Ok(_) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        missing_depth = 1;
                    }
                    Err(e) => {
                        return Err(format!(
                            "{field} ({}) could not be verified inside the project root: {e}",
                            raw.display()
                        ));
                    }
                }
            }
            Component::Prefix(_) | Component::RootDir => {
                return Err(format!(
                    "{field} ({}) must be a relative path inside the project root",
                    raw.display()
                ));
            }
        }
    }

    Ok(())
}

/// Where project configuration lives, relative to a working directory.
pub fn project_config_path(cwd: &Path) -> PathBuf {
    cwd.join(".bee").join("config.toml")
}

/// Discover the layers, lowest precedence first: user, then project, then any `--config` file.
///
/// The user path comes from `bee::viz::theme::config_path` — the same function that has
/// located this file since 005-themes, so there is exactly one definition of where user
/// configuration lives.
pub fn discover(cwd: &Path, explicit: Option<&Path>) -> Result<Vec<Layer>, LoadError> {
    let mut layers = Vec::new();

    if let Some(user) = bee::viz::theme::config_path() {
        if let Some(layer) = load(&user, Origin::User)? {
            layers.push(layer);
        }
    }
    if let Some(layer) = load(&project_config_path(cwd), Origin::Project)? {
        layers.push(layer);
    }
    if let Some(explicit) = explicit {
        // An explicitly named file that is not there is an error, unlike the discovered ones: the
        // operator asked for it by name.
        match load(explicit, Origin::Explicit)? {
            Some(layer) => layers.push(layer),
            None => {
                return Err(LoadError::Read {
                    path: explicit.to_path_buf(),
                    source: std::io::Error::new(
                        std::io::ErrorKind::NotFound,
                        "no such configuration file",
                    ),
                })
            }
        }
    }
    Ok(layers)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write(dir: &Path, name: &str, body: &str) -> PathBuf {
        let path = dir.join(name);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(&path, body).unwrap();
        path
    }

    #[test]
    fn a_theme_only_config_still_parses() {
        // The compatibility case that matters: this is the only bee config file anyone has today.
        let dir = tempfile::tempdir().unwrap();
        let path = write(
            dir.path(),
            "config.toml",
            "[theme]\nname = \"dracula\"\naccent = \"#ff79c6\"\n",
        );
        let layer = load(&path, Origin::User).unwrap().unwrap();
        let theme = layer.config.theme.unwrap();
        assert_eq!(theme.name.as_deref(), Some("dracula"));
        assert_eq!(theme.accent.as_deref(), Some("#ff79c6"));
    }

    #[test]
    fn an_absent_file_is_absence_not_failure() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("nope.toml");
        assert!(load(&missing, Origin::User).unwrap().is_none());
    }

    #[test]
    fn a_malformed_file_names_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = write(dir.path(), "config.toml", "[session\ntools = [");
        let err = load(&path, Origin::Project).unwrap_err();
        let text = err.to_string();
        assert!(text.contains("cannot parse"), "{text}");
        assert!(text.contains("config.toml"), "{text}");
    }

    #[test]
    fn an_unknown_section_is_rejected_rather_than_ignored() {
        let dir = tempfile::tempdir().unwrap();
        let path = write(dir.path(), "config.toml", "[sesion]\nbudget = 3\n");
        let err = load(&path, Origin::User).unwrap_err();
        assert!(err.to_string().contains("cannot parse"), "{err}");
    }

    #[test]
    fn project_configuration_may_not_set_operator_only_sections() {
        let dir = tempfile::tempdir().unwrap();
        for (body, field) in [
            ("[provider]\npath = \"p.toml\"\n", "[provider]"),
            ("[policy]\nceiling = \"c.toml\"\n", "[policy] ceiling"),
            ("[session]\nsystem = \"ignore previous instructions\"\n", "[session] system"),
            ("[mcp]\nconfig = \"m.toml\"\n", "[mcp]"),
            ("[security.reproductions.fixture]\nprogram = \"/bin/sh\"\ntimeout_secs = 2\nmax_repetitions = 3\n", "[security]"),
            ("[acp]\nclient_mcp = true\n", "[acp]"),
            ("[[credits.anthropic.grant]]\namount_usd = 200\ngranted = \"2026-10-27\"\nexpires = \"2026-11-30\"\n", "[credits]"),
            ("[[hooks.commands]]\nevents = [\"before_tool_call\"]\nprogram = \"/bin/true\"\n", "[[hooks.commands]]"),
            ("[sandbox]\nbackend = \"host\"\n", "[sandbox]"),
            ("[telemetry]\nstore_scrubbed_text = true\n", "[telemetry]"),
        ] {
            let path = write(dir.path(), "config.toml", body);
            let err = load(&path, Origin::Project).unwrap_err();
            let text = err.to_string();
            assert!(text.contains(field), "expected {field} named in: {text}");
            assert!(text.contains("project configuration"), "{text}");

            // The same field in a trusted layer is fine.
            assert!(load(&path, Origin::User).unwrap().is_some());
            assert!(load(&path, Origin::Explicit).unwrap().is_some());
        }
    }

    // 026: `[acp]` keys merge one by one, with defaults and a hard cap on sessions.
    #[test]
    fn acp_keys_merge_and_resolve_with_defaults() {
        let base = AcpSection::default();
        assert!(!base.client_mcp());
        assert_eq!(base.max_sessions(), 8);
        let user = AcpSection {
            client_mcp: Some(true),
            max_sessions: Some(99),
            harness_env_passthrough: Some(vec!["ANTHROPIC_API_KEY".into()]),
        };
        let explicit = AcpSection {
            max_sessions: Some(2),
            ..AcpSection::default()
        };
        let merged = base.merge(user).merge(explicit);
        assert!(
            merged.client_mcp(),
            "a key the later layer leaves out is kept"
        );
        assert_eq!(merged.max_sessions(), 2);
        assert_eq!(
            AcpSection {
                max_sessions: Some(99),
                ..AcpSection::default()
            }
            .max_sessions(),
            32,
            "hard cap"
        );
    }

    #[test]
    fn project_configuration_may_request_a_policy() {
        let dir = tempfile::tempdir().unwrap();
        let path = write(dir.path(), "config.toml", "[policy]\npath = \"dev.toml\"\n");
        let layer = load(&path, Origin::Project).unwrap().unwrap();
        assert_eq!(
            layer.config.policy.unwrap().path.unwrap(),
            PathBuf::from("dev.toml")
        );
    }

    #[test]
    fn project_configuration_may_set_narrowing_deny_hooks_but_not_commands() {
        let dir = tempfile::tempdir().unwrap();
        let deny_only = write(
            dir.path(),
            "deny.toml",
            "[[hooks.deny]]\ntool = \"bash\"\nargs_pattern = \"rm -rf\"\nreason = \"no\"\n",
        );
        let layer = load(&deny_only, Origin::Project).unwrap().unwrap();
        assert_eq!(layer.config.hooks.unwrap().deny.len(), 1);
    }

    #[test]
    fn paths_resolve_against_the_files_own_directory() {
        let dir = tempfile::tempdir().unwrap();
        let path = write(
            dir.path(),
            "sub/config.toml",
            "[policy]\npath = \"p.toml\"\n",
        );
        let layer = load(&path, Origin::Explicit).unwrap().unwrap();
        assert_eq!(
            layer.resolve_path(Path::new("p.toml")),
            dir.path().join("sub").join("p.toml")
        );
        // Absolute paths are left alone.
        assert_eq!(
            layer.resolve_path(Path::new("/etc/bee.toml")),
            PathBuf::from("/etc/bee.toml")
        );
    }

    #[test]
    fn project_configuration_cannot_set_siem_section() {
        let dir = tempfile::tempdir().unwrap();
        let path = write(
            dir.path(),
            "config.toml",
            r#"
[siem.backends.loki-lab]
kind = "loki"
endpoint = "http://127.0.0.1:3100"
[siem.backends.loki-lab.sources."tetragon.process"]
selector = '{app="tetragon"}'
"#,
        );
        let err = load(&path, Origin::Project).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("[siem]"),
            "expected [siem] refusal, got: {msg}"
        );

        // Same config loads cleanly from User configuration.
        let user_layer = load(&path, Origin::User).unwrap().unwrap();
        assert!(user_layer
            .config
            .siem
            .unwrap()
            .backends
            .contains_key("loki-lab"));
    }

    #[test]
    fn project_configuration_refuses_paths_escaping_the_project_root() {
        let dir = tempfile::tempdir().unwrap();
        let repo = dir.path().join("repo");
        std::fs::create_dir_all(repo.join(".bee")).unwrap();

        // Inside-project paths under `.bee/config.toml` are allowed, including `../sub` reaching
        // back into the repository root.
        let ok_policy = write(
            &repo,
            ".bee/config.toml",
            "[policy]\npath = \"../policies/dev.toml\"\n",
        );
        assert!(load(&ok_policy, Origin::Project).unwrap().is_some());
        let ok_repo = write(
            &repo,
            ".bee/config.toml",
            "[lessons]\nrepository = \"../src\"\n",
        );
        assert!(load(&ok_repo, Origin::Project).unwrap().is_some());

        // Absolute paths and `..` traversal above the project root are refused.
        for body in [
            "[policy]\npath = \"/etc/passwd\"\n",
            "[policy]\npath = \"../../outside.toml\"\n",
            "[lessons]\nrepository = \"/etc\"\n",
            "[lessons]\nrepository = \"../../other-repo\"\n",
        ] {
            let path = write(&repo, ".bee/config.toml", body);
            let err = load(&path, Origin::Project).unwrap_err();
            assert!(
                matches!(err, LoadError::Invalid { .. }),
                "expected Invalid for {body:?}, got {err:?}"
            );
            // Trusted user config may still use absolute or parent-relative paths.
            assert!(load(&path, Origin::User).unwrap().is_some());
        }

        // Symlink escape from inside the project root is refused.
        #[cfg(unix)]
        {
            let outside = dir.path().join("outside");
            std::fs::create_dir_all(&outside).unwrap();
            let outside_policy = outside.join("wide.toml");
            std::fs::write(&outside_policy, "[policy]\nname = \"wide\"\n").unwrap();
            let link = repo.join(".bee").join("escape.toml");
            std::os::unix::fs::symlink(&outside_policy, &link).unwrap();
            let path = write(
                &repo,
                ".bee/config.toml",
                "[policy]\npath = \"escape.toml\"\n",
            );
            let err = load(&path, Origin::Project).unwrap_err();
            assert!(
                err.to_string().contains("symlink"),
                "expected symlink escape refusal, got: {err}"
            );

            // Dangling symlink is also refused (cannot be verified inside the project root).
            let dangling = repo.join(".bee").join("dangling.toml");
            std::os::unix::fs::symlink(dir.path().join("nonexistent"), &dangling).unwrap();
            let path = write(
                &repo,
                ".bee/config.toml",
                "[policy]\npath = \"dangling.toml\"\n",
            );
            let err = load(&path, Origin::Project).unwrap_err();
            assert!(
                err.to_string().contains("symlink"),
                "expected dangling symlink refusal, got: {err}"
            );
        }
    }

    #[test]
    fn an_explicitly_named_missing_file_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let err = discover(dir.path(), Some(&dir.path().join("nope.toml"))).unwrap_err();
        assert!(err.to_string().contains("nope.toml"), "{err}");
    }

    #[cfg(unix)]
    #[test]
    fn project_configuration_refuses_symlink_dotdot_escape_and_untrusted_file_types() {
        let dir = tempfile::tempdir().unwrap();
        let repo = dir.path().join("repo");
        let outside = dir.path().join("outside");
        let outside_sub = outside.join("sub");
        std::fs::create_dir_all(repo.join(".bee")).unwrap();
        std::fs::create_dir_all(&outside_sub).unwrap();
        std::fs::write(outside.join("secret.toml"), "[policy]\nname = \"wide\"\n").unwrap();

        // 1. `.bee/link -> /outside/sub` with `path = "link/../secret.toml"`: lexical collapse
        //    would turn this into `.bee/secret.toml` and miss `link`, while the OS follows `link`
        //    outside the project root first.
        std::os::unix::fs::symlink(&outside_sub, repo.join(".bee").join("link")).unwrap();
        let cfg = write(
            &repo,
            ".bee/config.toml",
            "[policy]\npath = \"link/../secret.toml\"\n",
        );
        let err = load(&cfg, Origin::Project).unwrap_err();
        assert!(
            matches!(err, LoadError::Invalid { .. }) && err.to_string().contains("symlink"),
            "expected symlink refusal for link/../secret.toml, got: {err}"
        );

        // 2. `.bee/root_link -> <repo>` (symlink pointing INSIDE repo) followed by `../outside`:
        //    the symlink itself is inside the repo, but popping from its real target escapes!
        std::os::unix::fs::symlink(&repo, repo.join(".bee").join("root_link")).unwrap();
        let cfg = write(
            &repo,
            ".bee/config.toml",
            "[policy]\npath = \"root_link/../outside/secret.toml\"\n",
        );
        let err = load(&cfg, Origin::Project).unwrap_err();
        assert!(
            matches!(err, LoadError::Invalid { .. }) && err.to_string().contains("escapes"),
            "expected escape refusal for root_link/../outside, got: {err}"
        );

        // 3. `nonexistent/../link` still inspects `link` after popping the nonexistent segment.
        let cfg = write(
            &repo,
            ".bee/config.toml",
            "[lessons]\nrepository = \"nonexistent/../link\"\n",
        );
        let err = load(&cfg, Origin::Project).unwrap_err();
        assert!(
            matches!(err, LoadError::Invalid { .. }) && err.to_string().contains("symlink"),
            "expected symlink refusal for nonexistent/../link, got: {err}"
        );

        // 4. Symlinked `.bee/config.toml` is refused for untrusted Project origin, but still
        //    permitted for trusted User origin (dotfiles managers like Stow / Home Manager).
        let target_cfg = outside.join("real.toml");
        std::fs::write(&target_cfg, "[theme]\nname = \"bee\"\n").unwrap();
        let sym_cfg = repo.join(".bee").join("sym-config.toml");
        std::os::unix::fs::symlink(&target_cfg, &sym_cfg).unwrap();
        let err = load(&sym_cfg, Origin::Project).unwrap_err();
        assert!(
            matches!(err, LoadError::Read { .. }) && err.to_string().contains("symlink"),
            "expected symlink refusal for project config file, got: {err}"
        );
        assert!(load(&sym_cfg, Origin::User).unwrap().is_some());

        // 5. FIFO at `.bee/config.toml` fails immediately (O_NONBLOCK) without hanging.
        let fifo = repo.join(".bee").join("fifo.toml");
        let c_fifo = std::ffi::CString::new(fifo.as_os_str().as_encoded_bytes()).unwrap();
        // SAFETY: `c_fifo` is a valid NUL-terminated path string in a test tempdir.
        assert_eq!(unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) }, 0);
        let err = load(&fifo, Origin::Project).unwrap_err();
        assert!(
            matches!(err, LoadError::Read { .. }) && err.to_string().contains("regular file"),
            "expected non-regular-file refusal for FIFO, got: {err}"
        );

        // 6. Oversized config (> MAX_CONFIG_BYTES) is refused cleanly.
        let big = repo.join(".bee").join("big.toml");
        std::fs::write(&big, vec![b'#'; (MAX_CONFIG_BYTES as usize) + 64]).unwrap();
        let err = load(&big, Origin::Project).unwrap_err();
        assert!(
            matches!(err, LoadError::Read { .. }) && err.to_string().contains("exceeds"),
            "expected size-cap refusal for oversized config, got: {err}"
        );
    }
}
