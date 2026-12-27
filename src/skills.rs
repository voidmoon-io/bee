//! Skill discovery and the in-memory skill registry (006-skills).
//!
//! A **skill** is a `SKILL.md` file — YAML frontmatter (name, description, invocation flags, an
//! optional capability `requires` block) followed by a markdown body of instructions. The registry
//! discovers them under one or more roots (operator `~/.claude/skills` first, then repository-local
//! `.claude/skills`), parses the frontmatter, and holds each skill's metadata plus the path to its
//! body.
//!
//! This module is **pure metadata** (Constitution IV): discovery reads files host-side and never
//! touches a [`crate::sandbox::Sandbox`]. Loading a skill's *instructions* changes nothing about the
//! episode's capabilities — a skill is instructions-only unless it declares a `requires` block, and
//! folding that block into the compiled policy is gated by the attenuation ceiling and operator
//! consent. Untrusted repository-local definitions (`SkillSource::Project`) cannot shadow
//! operator-owned (`SkillSource::User`) or built-in definitions and cannot declare privileged agent
//! directives (`runtime.acp`, `account`, `model`).

use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};

use serde::Deserialize;

pub mod grant;

pub use crate::operator::{AllowWithinCeiling, Consent, ConsentRequest, Decision, DenyAll};
pub use grant::{resolve_grants, GrantOutcome};

/// Maximum `SKILL.md` size read host-side (1 MiB, f050).
pub const MAX_SKILL_MD_BYTES: u64 = 1024 * 1024;

/// Most YAML nodes, and most bytes of scalar text, that `SKILL.md` frontmatter may expand to once
/// its aliases are followed. Real frontmatter is a few dozen nodes.
const FRONTMATTER_MAX_NODES: usize = 4096;
const FRONTMATTER_MAX_TEXT_BYTES: usize = 1024 * 1024;

/// Pinned host filesystem identity of a discovered `SKILL.md` (f050). Re-verified via `fstat`
/// against a directory-anchored `O_NOFOLLOW` descriptor on every lazy body read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SkillFileIdentity {
    pub dev: u64,
    pub ino: u64,
}

/// Where a skill was discovered. Operator-owned `User` roots always outrank untrusted
/// repository-local `Project` roots.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SkillSource {
    /// Repository-local `.claude/skills` — untrusted input, lower precedence than `User`.
    Project,
    /// Operator-owned `~/.claude/skills` or explicitly configured operator skill roots.
    User,
}

impl SkillSource {
    fn label(self) -> &'static str {
        match self {
            SkillSource::Project => "project",
            SkillSource::User => "user",
        }
    }
}

/// The capability delta a skill asks for. **Parsed but not yet enforced** — folding this into the
/// compiled scope policy (with consent + attenuation) is a later slice. Absent → instructions-only.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SkillRequires {
    /// Tools the skill needs registered (registry membership — the cheap, host-side layer).
    #[serde(default)]
    pub tools: Vec<String>,
    /// Filesystem grants as `path -> access` (`"read"`/`"write"`), mirroring the bee-core policy
    /// shape. Validated against the parent ceiling only when the grant slice lands.
    #[serde(default)]
    pub filesystem: BTreeMap<String, String>,
}

impl SkillRequires {
    /// True when the skill asks for nothing — equivalent to having no `requires` block at all.
    pub fn is_empty(&self) -> bool {
        self.tools.is_empty() && self.filesystem.is_empty()
    }
}

/// The raw frontmatter, as it appears in YAML. Unknown keys (`argument-hint`, `compatibility`,
/// `metadata`, …) are tolerated so hand-authored skills from other ecosystems load cleanly.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "kebab-case")]
struct Frontmatter {
    name: String,
    description: String,
    /// Exposed as a `/skill` slash-command to the user. Default `false`.
    #[serde(default)]
    user_invocable: Option<bool>,
    /// When `true`, the skill is hidden from the model-facing `skill` tool. Default `false` (i.e.
    /// model-invocable). Named to match the ecosystem convention.
    #[serde(default)]
    disable_model_invocation: Option<bool>,
    /// `skill` (the default) or `agent` (018): an agent's body is delegated to a child under its own
    /// scope rather than injected into the current agent.
    #[serde(default)]
    kind: Option<String>,
    /// An agent's tool set (018). Required for an agent; meaningless for a skill.
    #[serde(default)]
    tools: Option<Vec<String>>,
    /// Tools an agent uses when the delegating session holds them, and goes without otherwise.
    #[serde(default)]
    optional_tools: Option<Vec<String>>,
    /// The most this agent may spend on model calls, in USD (impact-pivot 07).
    #[serde(default)]
    max_spend_usd: Option<f64>,
    /// An agent's own turn limit (018).
    #[serde(default)]
    turn_limit: Option<u32>,
    /// The longest `task` prompt the agent accepts, in bytes (harness-factory 05).
    #[serde(default)]
    max_task_bytes: Option<usize>,
    /// The operator `[accounts]` entry the agent uses; every other account is denied to it.
    #[serde(default)]
    account: Option<String>,
    /// Parsed per kind: a skill's [`SkillRequires`], an agent's [`AgentRequires`].
    #[serde(default)]
    requires: Option<serde_yaml_ng::Value>,
    /// What runs an agent (026): absent ⇒ bee's own loop; `acp:` ⇒ an external harness.
    #[serde(default)]
    runtime: Option<serde_yaml_ng::Value>,
    /// Named operator provider profile (`[providers.<alias>]`) for a loop agent.
    #[serde(default)]
    model: Option<String>,
    /// Workspace isolation (`inherit` or `worktree`) for an agent.
    #[serde(default)]
    isolation: Option<serde_yaml_ng::Value>,
}

/// Workspace isolation for a subagent.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentIsolation {
    /// Run in the delegating session's working directory.
    #[default]
    Inherit,
    /// Run in an isolated detached `git worktree` at `HEAD`.
    Worktree,
}

/// What runs a subagent (026 data-model.md, "Agent runtime").
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum AgentRuntime {
    /// bee's own loop (018).
    #[default]
    Loop,
    /// An external harness spoken to over ACP (026, contracts/harness-runtime.md): `command` is an
    /// absolute path run with `args` — no shell — in the child scope, with `env` added to the
    /// scope's cleared environment.
    Acp {
        command: PathBuf,
        args: Vec<String>,
        env: BTreeMap<String, String>,
    },
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RuntimeSection {
    acp: Option<AcpRuntime>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AcpRuntime {
    command: String,
    #[serde(default)]
    args: Vec<String>,
    #[serde(default)]
    env: BTreeMap<String, String>,
}

/// Environment variables that an ACP harness agent definition may never set because they either
/// inject dynamic code/runtime hooks or override Bee's sandbox/proxy/TLS enforcement overlay.
fn forbidden_acp_env_reason(key: &str) -> Option<&'static str> {
    let upper = key.to_ascii_uppercase();
    if upper.starts_with("LD_")
        || upper.starts_with("DYLD_")
        || matches!(
            upper.as_str(),
            "PYTHONPATH"
                | "PYTHONSTARTUP"
                | "PYTHONHOME"
                | "NODE_OPTIONS"
                | "NODE_PATH"
                | "RUBYOPT"
                | "PERL5OPT"
                | "BASH_ENV"
                | "ENV"
                | "IFS"
                | "GCONV_PATH"
        )
    {
        return Some("is a dynamic-loader or runtime-injection variable bee never passes");
    }
    if matches!(
        upper.as_str(),
        "HTTP_PROXY"
            | "HTTPS_PROXY"
            | "ALL_PROXY"
            | "NO_PROXY"
            | "SSL_CERT_FILE"
            | "SSL_CERT_DIR"
            | "REQUESTS_CA_BUNDLE"
            | "CURL_CA_BUNDLE"
            | "NODE_EXTRA_CA_CERTS"
            | "CARGO_HTTP_CAINFO"
            | "GIT_SSL_CAINFO"
            | "BEE_ACTION_MARKER"
    ) {
        return Some("is a sandbox/proxy overlay variable owned by bee");
    }
    None
}

/// Parse an agent's `runtime` block, refusing what bee cannot run as written.
fn parse_runtime(v: Option<serde_yaml_ng::Value>) -> Result<AgentRuntime, String> {
    let Some(v) = v else {
        return Ok(AgentRuntime::Loop);
    };
    let section: RuntimeSection = serde_yaml_ng::from_value(v)
        .map_err(|e| format!("frontmatter: runtime: {e} (the one runtime is `acp:`)"))?;
    let acp = section
        .acp
        .ok_or("frontmatter: runtime: names no runtime (the one runtime is `acp:`)")?;
    reject_controls("runtime.acp.command", &acp.command)?;
    let command = PathBuf::from(&acp.command);
    // No shell, no `npx`: an absolute path to an installed executable (research R15).
    if !command.is_absolute() {
        return Err(format!(
            "runtime.acp.command '{}' must be an absolute path (bee runs no shell and no package \
             runner)",
            acp.command
        ));
    }
    for a in &acp.args {
        reject_controls("runtime.acp.args entry", a)?;
    }
    for (k, v) in &acp.env {
        reject_controls("runtime.acp.env key", k)?;
        reject_controls("runtime.acp.env value", v)?;
        if k.is_empty() || k.contains('=') || k.contains('\0') {
            return Err(format!(
                "runtime.acp.env: '{k}' is not a variable bee passes"
            ));
        }
        if let Some(reason) = forbidden_acp_env_reason(k) {
            return Err(format!("runtime.acp.env: '{k}' {reason}"));
        }
        // A credential never comes from a file: the operator passes one by name from bee's own
        // environment (`[acp] harness_env_passthrough`).
        if crate::sandbox::DEFAULT_KEY_VARS
            .iter()
            .any(|cred| cred.eq_ignore_ascii_case(k))
        {
            return Err(format!(
                "runtime.acp.env: '{k}' is a credential bee strips; the operator passes it from \
                 bee's environment with [acp] harness_env_passthrough, never from a definition"
            ));
        }
    }
    Ok(AgentRuntime::Acp {
        command,
        args: acp.args,
        env: acp.env,
    })
}

/// The capabilities an agent definition declares (018, contracts/agent-definition.md). It is
/// **subtractive**: the child's policy is the delegating session's active policy narrowed by it, so
/// a dimension it leaves out is inherited, and nothing here can exceed what the parent holds.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentRequires {
    /// `path -> read | write | deny`, the bee policy vocabulary.
    #[serde(default)]
    pub filesystem: BTreeMap<String, String>,
    /// Executables, as in a policy's `exec.allow` — a subset of the parent's.
    #[serde(default)]
    pub exec: Option<Vec<String>>,
    /// `host:port` destinations, as in a policy's `network.allow` — a subset of the parent's.
    #[serde(default)]
    pub net: Option<Vec<String>>,
    /// Attenuated `[policy.wire]` lab scope — a subset of the parent's (ADR 0005 §4). Omitting
    /// `wire` narrows the subagent to zero raw-packet lab access.
    #[serde(default)]
    pub wire: Option<bee_core::WirePolicy>,
}

/// An operator-authored, delegable agent (018): a `SKILL.md` with `kind: agent`. The model can name
/// it and hand it a task; it cannot say what the agent may do — this definition does.
#[derive(Debug, Clone)]
pub struct Agent {
    pub name: String,
    /// The only text the delegating model sees when it chooses an agent.
    pub description: String,
    /// Tools the child gets — each must be one the delegating session holds.
    pub tools: Vec<String>,
    /// Tools the child gets only when the delegating session holds them; the rest are dropped, not
    /// refused, so one definition serves a source session and an HTTP session alike.
    pub optional_tools: Vec<String>,
    /// Its spend cap in USD; it can only lower the operator's `[delegation] max_spend_usd`.
    pub max_spend_usd: Option<f64>,
    pub turn_limit: u32,
    /// The longest `task` prompt bee hands it, in bytes; a longer one is refused before anything
    /// runs. A reviewer sets it so the delegating model can pass a path and evidence ids, and not
    /// its own instructions (harness-factory 05).
    pub max_task_bytes: Option<usize>,
    /// The operator `[accounts]` entry this agent uses: the child is denied every other account's
    /// path, and told where its own is.
    pub account: Option<String>,
    /// `None`: the child inherits the parent's policy unchanged.
    pub requires: Option<AgentRequires>,
    pub dir: PathBuf,
    pub skill_md: PathBuf,
    pub source: SkillSource,
    /// What runs it (026). A harness has no `tools` and no turn limit of bee's.
    pub runtime: AgentRuntime,
    /// Operator-configured provider profile alias (`[providers.<alias>]`) for a loop subagent;
    /// `None` uses the delegating session's model.
    pub model: Option<String>,
    /// Workspace isolation (`inherit` by default, or `worktree`).
    pub isolation: AgentIsolation,
    /// Pinned `(dev, ino)` captured at discovery time (f050); `None` only for synthetic test
    /// fixtures (which still enforce `O_NOFOLLOW`, regular-file check, and [`MAX_SKILL_MD_BYTES`])
    /// and built-in agents compiled directly into bee (`inline_body.is_some()`).
    pub(crate) file_identity: Option<SkillFileIdentity>,
    /// Instructions compiled into bee for built-in fallback agents (`explore`, `general`).
    /// Always `None` for on-disk `SKILL.md` agent definitions.
    pub(crate) inline_body: Option<String>,
}

impl Agent {
    /// The child's instructions: the body after the frontmatter. Read host-side, never through a
    /// sandbox, anchored to `self.dir` with `O_NOFOLLOW` and pinned inode verification (f050).
    pub fn body(&self) -> std::io::Result<String> {
        if let Some(body) = &self.inline_body {
            return Ok(body.clone());
        }
        read_skill_body(&self.dir, self.file_identity)
    }

    /// The policy this agent asks for, before attenuation. It is a *request*: `Policy::derive`
    /// against the parent's active policy decides what the child gets, and refuses it outright if it
    /// asks for more. Always `enforce` — a mode may only stay as strict or become stricter.
    pub fn requested_policy(&self) -> bee_core::Policy {
        let mut policy = bee_core::Policy {
            name: format!("agent-{}", self.name),
            defaults: Default::default(),
            description: Some(self.description.clone()),
            mode: bee_core::Mode::Enforce,
            filesystem: BTreeMap::new(),
            exec: Default::default(),
            network: Default::default(),
            exfiltration: Default::default(),
            http: None,
            siem: None,
            honeytoken: None,
            wire: None,
            limits: Default::default(),
        };
        if let Some(r) = &self.requires {
            for (path, access) in &r.filesystem {
                // Validated at discovery, so every value parses.
                if let Some(a) = parse_access(access) {
                    policy.filesystem.insert(path.clone(), a);
                }
            }
            policy.exec.allow = r.exec.clone().unwrap_or_default();
            policy.network.allow = r.net.clone().unwrap_or_default();
            policy.wire = r.wire.clone();
        }
        policy
    }
}

fn parse_access(s: &str) -> Option<bee_core::Access> {
    match s {
        "read" => Some(bee_core::Access::Read),
        "write" => Some(bee_core::Access::Write),
        "deny" => Some(bee_core::Access::Deny),
        _ => None,
    }
}

/// One `SKILL.md`, by kind.
#[derive(Debug)]
enum Loaded {
    Skill(Skill),
    Agent(Box<Agent>),
}

/// One discovered skill: its metadata plus the on-disk location of its body (read lazily, so a large
/// body only enters memory when the skill is actually invoked).
#[derive(Debug, Clone)]
pub struct Skill {
    /// Stable identifier (the `skill` tool's `name` argument; the `/skill <name>` command).
    pub name: String,
    /// The model-facing trigger text — injected verbatim into the system prompt, never truncated.
    pub description: String,
    /// The skill's directory (holds `SKILL.md` and any bundled `references/…`). The readable-scope
    /// rule for bundled resources keys off this when the grant slice lands.
    pub dir: PathBuf,
    /// Path to `SKILL.md`; [`Skill::body`] reads it and strips the frontmatter.
    pub skill_md: PathBuf,
    /// Declared capability delta, if any. `None` ⇒ instructions-only.
    pub requires: Option<SkillRequires>,
    /// Advertised as a `/skill` command to the user.
    pub user_invocable: bool,
    /// Advertised to the model via the `skill` tool.
    pub model_invocable: bool,
    /// Which root it came from (for display and shadowing diagnostics).
    pub source: SkillSource,
    /// Pinned `(dev, ino)` captured at discovery time (f050); `None` only for synthetic test
    /// fixtures (which still enforce `O_NOFOLLOW`, regular-file check, and [`MAX_SKILL_MD_BYTES`]).
    pub(crate) file_identity: Option<SkillFileIdentity>,
}

impl Skill {
    /// Read the markdown body (everything after the frontmatter), for injection into context on
    /// invocation. Host-side read — never goes through the sandbox — anchored to `self.dir` with
    /// `O_NOFOLLOW` and pinned inode verification (f050).
    pub fn body(&self) -> std::io::Result<String> {
        read_skill_body(&self.dir, self.file_identity)
    }
}

/// Open `dir/SKILL.md` anchored to `dir` without following symlinks on either the skill directory
/// or `SKILL.md`, verify it is a regular file within [`MAX_SKILL_MD_BYTES`], and (when pinned)
/// verify its `(st_dev, st_ino)` matches discovery (f050).
#[cfg(unix)]
fn open_skill_md_at(
    dir: &Path,
    expected_identity: Option<SkillFileIdentity>,
) -> std::io::Result<(String, Option<SkillFileIdentity>)> {
    use std::ffi::CString;
    use std::os::fd::{FromRawFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::MetadataExt;

    let c_dir = CString::new(dir.as_os_str().as_bytes()).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "skill directory path contains NUL byte",
        )
    })?;
    let dir_flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    // SAFETY: `c_dir` is a valid NUL-terminated path and `dir_flags` does not include `O_CREAT`.
    let raw_dir_fd = unsafe { libc::open(c_dir.as_ptr(), dir_flags) };
    if raw_dir_fd < 0 {
        let err = std::io::Error::last_os_error();
        let is_symlink = err.raw_os_error() == Some(libc::ELOOP)
            || (err.raw_os_error() == Some(libc::ENOTDIR)
                && std::fs::symlink_metadata(dir).is_ok_and(|m| m.file_type().is_symlink()));
        if is_symlink {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!("refusing symlinked skill directory: {}", dir.display()),
            ));
        }
        return Err(err);
    }
    // SAFETY: `raw_dir_fd` is a newly opened, valid file descriptor owned exclusively here.
    let dir_fd = unsafe { OwnedFd::from_raw_fd(raw_dir_fd) };

    let file =
        match crate::dirfd::openat(&dir_fd, c"SKILL.md", libc::O_RDONLY | libc::O_NONBLOCK, 0) {
            Ok(file) => file,
            Err(err) if err.raw_os_error() == Some(libc::ELOOP) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    format!("refusing symlinked SKILL.md in {}", dir.display()),
                ));
            }
            Err(err) => return Err(err),
        };

    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("SKILL.md in {} is not a regular file", dir.display()),
        ));
    }
    if meta.len() > MAX_SKILL_MD_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!(
                "SKILL.md in {} exceeds maximum size of {MAX_SKILL_MD_BYTES} bytes",
                dir.display()
            ),
        ));
    }

    let id = SkillFileIdentity {
        dev: meta.dev(),
        ino: meta.ino(),
    };
    if let Some(expected) = expected_identity {
        if id != expected {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!(
                    "SKILL.md in {} changed identity since discovery (expected {}:{}, got {}:{})",
                    dir.display(),
                    expected.dev,
                    expected.ino,
                    id.dev,
                    id.ino
                ),
            ));
        }
    }

    let mut bytes = Vec::with_capacity((meta.len() as usize).min(64 * 1024));
    file.take(MAX_SKILL_MD_BYTES + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_SKILL_MD_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!(
                "SKILL.md in {} exceeds maximum size of {MAX_SKILL_MD_BYTES} bytes",
                dir.display()
            ),
        ));
    }
    let text = String::from_utf8(bytes).map_err(|e| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("invalid UTF-8 in SKILL.md: {e}"),
        )
    })?;
    Ok((text, Some(id)))
}

#[cfg(not(unix))]
fn open_skill_md_at(
    dir: &Path,
    _expected_identity: Option<SkillFileIdentity>,
) -> std::io::Result<(String, Option<SkillFileIdentity>)> {
    let dir_meta = std::fs::symlink_metadata(dir)?;
    if dir_meta.file_type().is_symlink() || !dir_meta.file_type().is_dir() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!(
                "refusing non-directory or symlinked skill directory: {}",
                dir.display()
            ),
        ));
    }
    let path = dir.join("SKILL.md");
    let link_meta = std::fs::symlink_metadata(&path)?;
    if link_meta.file_type().is_symlink() || !link_meta.file_type().is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!(
                "refusing symlinked or non-regular SKILL.md: {}",
                path.display()
            ),
        ));
    }
    let file = std::fs::File::open(&path)?;
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("SKILL.md in {} is not a regular file", dir.display()),
        ));
    }
    if meta.len() > MAX_SKILL_MD_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!(
                "SKILL.md in {} exceeds maximum size of {MAX_SKILL_MD_BYTES} bytes",
                dir.display()
            ),
        ));
    }
    let mut bytes = Vec::with_capacity((meta.len() as usize).min(64 * 1024));
    file.take(MAX_SKILL_MD_BYTES + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_SKILL_MD_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!(
                "SKILL.md in {} exceeds maximum size of {MAX_SKILL_MD_BYTES} bytes",
                dir.display()
            ),
        ));
    }
    let text = String::from_utf8(bytes).map_err(|e| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("invalid UTF-8 in SKILL.md: {e}"),
        )
    })?;
    Ok((text, None))
}

fn read_skill_body(
    dir: &Path,
    expected_identity: Option<SkillFileIdentity>,
) -> std::io::Result<String> {
    let (text, _) = open_skill_md_at(dir, expected_identity)?;
    Ok(match split_frontmatter(&text) {
        Some((_, body)) => body.trim_start_matches('\n').to_string(),
        None => text,
    })
}

/// A parse/IO failure for one candidate `SKILL.md`. Collected rather than fatal: one malformed skill
/// must not blank the whole registry (Constitution I — degrade to fewer capabilities, never crash).
#[derive(Debug, Clone)]
pub struct SkillLoadError {
    /// The `SKILL.md` (or directory) that failed.
    pub path: PathBuf,
    /// Human-readable reason.
    pub reason: String,
}

/// A name→skill map plus any load warnings, built by [`SkillRegistry::discover`].
#[derive(Debug, Default)]
pub struct SkillRegistry {
    skills: BTreeMap<String, Skill>,
    /// Agent definitions (018), kept apart from skills on purpose: start-up grants and escalation
    /// read every skill's `requires`, and an agent's must never widen the session that delegates to
    /// it.
    agents: BTreeMap<String, Agent>,
    warnings: Vec<SkillLoadError>,
}

impl SkillRegistry {
    /// Operator-owned user skills directory (`~/.claude/skills`), when `$HOME` is set.
    pub fn user_root() -> Option<PathBuf> {
        std::env::var_os("HOME")
            .filter(|h| !h.is_empty())
            .map(|home| PathBuf::from(home).join(".claude").join("skills"))
    }

    /// Repository-local project skills directory (`<project_root>/.claude/skills`).
    pub fn project_root(project_root: &Path) -> PathBuf {
        project_root.join(".claude").join("skills")
    }

    /// The conventional roots in precedence order: operator `~/.claude/skills` first (wins), then
    /// repository-local `<project_root>/.claude/skills`. A missing `$HOME` simply drops the user
    /// root.
    pub fn default_roots(project_root: &Path) -> Vec<PathBuf> {
        let mut roots = Vec::new();
        if let Some(user) = Self::user_root() {
            roots.push(user);
        }
        roots.push(Self::project_root(project_root));
        roots
    }

    /// Discover skills across explicitly sourced roots. Operator-owned [`SkillSource::User`] roots
    /// are always scanned before untrusted [`SkillSource::Project`] roots so repository-local
    /// definitions can never shadow operator definitions.
    pub fn discover_sourced(roots: &[(PathBuf, SkillSource)]) -> Self {
        let mut reg = SkillRegistry::default();
        for (root, source) in roots {
            if *source == SkillSource::User {
                reg.scan_root(root, SkillSource::User, None);
            }
        }
        for (root, source) in roots {
            if *source == SkillSource::Project {
                reg.scan_root(root, SkillSource::Project, None);
            }
        }
        reg
    }

    /// Discover skills across `roots` for a session running in `project_root`. Roots matching the
    /// project's `.claude/skills` (or any non-user `.claude/skills` directory) are classified as
    /// untrusted [`SkillSource::Project`]; user `~/.claude/skills` and explicitly configured
    /// external roots are [`SkillSource::User`].
    pub fn discover_for_project(roots: &[PathBuf], project_root: Option<&Path>) -> Self {
        let user_dir = Self::user_root();
        let sourced: Vec<(PathBuf, SkillSource)> = roots
            .iter()
            .map(|root| {
                let source = classify_root(root, user_dir.as_deref(), project_root);
                (root.clone(), source)
            })
            .collect();
        let mut reg = Self::default();
        for (root, source) in &sourced {
            if *source == SkillSource::User {
                reg.scan_root(root, SkillSource::User, project_root);
            }
        }
        for (root, source) in &sourced {
            if *source == SkillSource::Project {
                reg.scan_root(root, SkillSource::Project, project_root);
            }
        }
        reg
    }

    /// Discover skills across `roots`, in precedence order (operator roots win over project
    /// `.claude/skills` roots). Each root's immediate subdirectories are scanned for a `SKILL.md`.
    /// Missing roots are skipped; malformed skills are recorded in [`SkillRegistry::warnings`] and
    /// omitted.
    pub fn discover(roots: &[PathBuf]) -> Self {
        Self::discover_for_project(roots, None)
    }

    /// Register built-in general-purpose subagents (`explore` and `general`) when the operator has
    /// not already defined agents with those names in their user skill roots.
    ///
    /// Operator-authored [`SkillSource::User`] `SKILL.md` definitions take precedence over
    /// built-ins; untrusted repository-local [`SkillSource::Project`] definitions can never shadow
    /// built-in agents. Under enforced policies, each built-in agent's requested policy is still
    /// strictly attenuated against the parent policy (for example, `explore` only requests read
    /// access to `:project_root`).
    pub fn with_builtin_agents(mut self) -> Self {
        let mut explore_fs = BTreeMap::new();
        explore_fs.insert(":project_root".to_string(), "read".to_string());
        self.insert_builtin_agent(Agent {
            name: "explore".to_string(),
            description: "Read-only codebase investigator: searches files, traces symbols and \
                          control flow, and returns a concise report with file:line citations."
                .to_string(),
            tools: vec![
                "read_file".into(),
                "list_directory".into(),
                "glob".into(),
                "search".into(),
            ],
            optional_tools: vec![
                "git_log".into(),
                "ast_grep".into(),
                "source_pin".into(),
                "source_read".into(),
            ],
            max_spend_usd: None,
            turn_limit: 12,
            max_task_bytes: None,
            account: None,
            requires: Some(AgentRequires {
                filesystem: explore_fs,
                exec: None,
                net: None,
                wire: None,
            }),
            dir: PathBuf::new(),
            skill_md: PathBuf::new(),
            source: SkillSource::User,
            runtime: AgentRuntime::Loop,
            model: None,
            isolation: AgentIsolation::Inherit,
            file_identity: None,
            inline_body: Some(
                "You are a focused read-only codebase investigator. Answer the delegated question \
                 thoroughly and concisely using the read-only search and file tools available to \
                 you. Cite exact file paths and line numbers for every claim, and call `finish` \
                 with your report when done."
                    .to_string(),
            ),
        });

        let mut general_fs = BTreeMap::new();
        general_fs.insert(":project_root".to_string(), "write".to_string());
        self.insert_builtin_agent(Agent {
            name: "general".to_string(),
            description: "General-purpose subagent for self-contained multi-step tasks: reading, \
                          editing, running commands/tests, and reporting back a verified summary."
                .to_string(),
            tools: vec![
                "read_file".into(),
                "list_directory".into(),
                "glob".into(),
                "search".into(),
            ],
            optional_tools: vec![
                "write_file".into(),
                "edit_file".into(),
                "ensure_line".into(),
                "bash".into(),
                "git_log".into(),
                "ast_grep".into(),
                "source_pin".into(),
                "source_read".into(),
            ],
            max_spend_usd: None,
            turn_limit: 16,
            max_task_bytes: None,
            account: None,
            requires: Some(AgentRequires {
                filesystem: general_fs,
                exec: None,
                net: None,
                wire: None,
            }),
            dir: PathBuf::new(),
            skill_md: PathBuf::new(),
            source: SkillSource::User,
            runtime: AgentRuntime::Loop,
            model: None,
            isolation: AgentIsolation::Inherit,
            file_identity: None,
            inline_body: Some(
                "You are a focused subagent executing a self-contained delegated task. Use the \
                 tools granted to you, verify any changes you make, and call `finish` with a clear \
                 summary of what you found or changed."
                    .to_string(),
            ),
        });
        self
    }

    fn insert_builtin_agent(&mut self, agent: Agent) {
        if let Some(existing) = self.agents.get(&agent.name) {
            if existing.source == SkillSource::Project {
                self.warnings.push(SkillLoadError {
                    path: existing.skill_md.clone(),
                    reason: format!(
                        "project agent '{}' cannot shadow built-in agent",
                        agent.name
                    ),
                });
                self.agents.insert(agent.name.clone(), agent);
            }
            return;
        }
        self.agents.insert(agent.name.clone(), agent);
    }

    fn scan_root(&mut self, root: &Path, source: SkillSource, project_root: Option<&Path>) {
        if source == SkillSource::Project {
            // Mirror plugin discovery: a symlinked skills root or intermediate directory inside an
            // untrusted repository could point outside the project and steal read access or
            // operator skills.
            let mut to_check = vec![root.to_path_buf()];
            if is_claude_skills_suffix(root) {
                if let Some(claude_dir) = root.parent() {
                    to_check.insert(0, claude_dir.to_path_buf());
                }
            }
            if let Some(proj) = project_root.filter(|p| !p.as_os_str().is_empty()) {
                let mut cur = root.parent();
                while let Some(ancestor) = cur {
                    if same_path(ancestor, proj) {
                        break;
                    }
                    if !path_within(ancestor, proj) {
                        break;
                    }
                    if !to_check.iter().any(|p| p == ancestor) {
                        to_check.insert(0, ancestor.to_path_buf());
                    }
                    cur = ancestor.parent();
                }
            }
            for dir in to_check {
                if std::fs::symlink_metadata(&dir).is_ok_and(|m| m.file_type().is_symlink()) {
                    self.warnings.push(SkillLoadError {
                        path: dir,
                        reason: "refusing symlinked project skills root".to_string(),
                    });
                    return;
                }
            }
        }
        let entries = match std::fs::read_dir(root) {
            Ok(e) => e,
            // A missing root is normal (no user skills, say), not a warning.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
            Err(e) => {
                self.warnings.push(SkillLoadError {
                    path: root.to_path_buf(),
                    reason: format!("read_dir: {e}"),
                });
                return;
            }
        };

        // Deterministic order so a within-root ambiguity resolves the same way every run.
        let mut paths: Vec<PathBuf> = entries.filter_map(|e| e.ok().map(|e| e.path())).collect();
        paths.sort();

        for dir in paths {
            let meta = match std::fs::symlink_metadata(&dir) {
                Ok(m) => m,
                Err(_) => continue,
            };
            if meta.file_type().is_symlink() {
                self.warnings.push(SkillLoadError {
                    path: dir,
                    reason: "refusing symlinked skill directory".to_string(),
                });
                continue;
            }
            if !meta.file_type().is_dir() {
                continue;
            }
            let skill_md = dir.join("SKILL.md");
            match std::fs::symlink_metadata(&skill_md) {
                Ok(_) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue, // not a skill directory
                Err(e) => {
                    self.warnings.push(SkillLoadError {
                        path: skill_md,
                        reason: format!("stat: {e}"),
                    });
                    continue;
                }
            }
            match load_skill(&dir, &skill_md, source) {
                Ok(Loaded::Skill(skill)) => self.insert(skill),
                Ok(Loaded::Agent(agent)) => self.insert_agent(*agent),
                Err(reason) => self.warnings.push(SkillLoadError {
                    path: skill_md,
                    reason,
                }),
            }
        }
    }

    /// Insert unless a higher-precedence skill already claimed the name (first-seen wins). A shadowed
    /// skill is recorded as a warning so the layering is diagnosable, not silent.
    fn insert(&mut self, skill: Skill) {
        if let Some(existing) = self.skills.get(&skill.name) {
            self.warnings.push(SkillLoadError {
                path: skill.skill_md.clone(),
                reason: format!(
                    "'{}' shadowed by higher-precedence {} skill",
                    skill.name,
                    existing.source.label()
                ),
            });
            return;
        }
        self.skills.insert(skill.name.clone(), skill);
    }

    /// As [`insert`](Self::insert), for an agent. The warning names both definitions.
    fn insert_agent(&mut self, agent: Agent) {
        if let Some(existing) = self.agents.get(&agent.name) {
            self.warnings.push(SkillLoadError {
                path: agent.skill_md.clone(),
                reason: format!(
                    "agent '{}' shadowed by higher-precedence {} definition at {}",
                    agent.name,
                    existing.source.label(),
                    existing.skill_md.display()
                ),
            });
            return;
        }
        self.agents.insert(agent.name.clone(), agent);
    }

    /// Agent definitions (018), in stable name order.
    pub fn agents(&self) -> impl Iterator<Item = &Agent> {
        self.agents.values()
    }

    /// Look up an agent definition by name.
    pub fn agent(&self, name: &str) -> Option<&Agent> {
        self.agents.get(name)
    }

    /// True when no skills were discovered.
    pub fn is_empty(&self) -> bool {
        self.skills.is_empty()
    }

    /// Number of discovered skills.
    pub fn len(&self) -> usize {
        self.skills.len()
    }

    /// Look up a skill by name.
    pub fn get(&self, name: &str) -> Option<&Skill> {
        self.skills.get(name)
    }

    /// All skills, in stable name order.
    pub fn iter(&self) -> impl Iterator<Item = &Skill> {
        self.skills.values()
    }

    /// Skills advertised to the model via the `skill` tool.
    pub fn model_facing(&self) -> impl Iterator<Item = &Skill> {
        self.skills.values().filter(|s| s.model_invocable)
    }

    /// Skills exposed as `/skill` slash-commands to the user.
    pub fn user_facing(&self) -> impl Iterator<Item = &Skill> {
        self.skills.values().filter(|s| s.user_invocable)
    }

    /// Load warnings (malformed skills, shadowed names) gathered during discovery.
    pub fn warnings(&self) -> &[SkillLoadError] {
        &self.warnings
    }
}

/// True when `path` ends with `.claude/skills`.
fn is_claude_skills_suffix(path: &Path) -> bool {
    let mut comps = path.components().rev();
    matches!(
        (comps.next(), comps.next()),
        (
            Some(std::path::Component::Normal(last)),
            Some(std::path::Component::Normal(parent))
        ) if last == "skills" && parent == ".claude"
    )
}

/// True when `a` and `b` refer to the same path lexically or canonically.
fn same_path(a: &Path, b: &Path) -> bool {
    if a == b {
        return true;
    }
    match (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
        (Ok(ca), Ok(cb)) => ca == cb,
        _ => false,
    }
}

/// Lexically normalize `.` and `..` without touching the filesystem.
fn normalize_lexical(path: &Path) -> PathBuf {
    use std::path::Component;
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => out.push(p.as_os_str()),
            Component::RootDir => out.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                if !matches!(
                    out.components().next_back(),
                    None | Some(Component::RootDir | Component::Prefix(_))
                ) {
                    out.pop();
                }
            }
            Component::Normal(seg) => out.push(seg),
        }
    }
    out
}

/// True when `path` lies at or beneath `root` lexically or canonically. Checking both ensures a
/// symlink inside `project_root` pointing outside still classifies as [`SkillSource::Project`] so
/// `scan_root` rejects it, while differently-spelled paths resolving inside `project_root` are
/// also caught.
fn path_within(path: &Path, root: &Path) -> bool {
    if path.starts_with(root) || same_path(path, root) {
        return true;
    }
    let cwd = std::env::current_dir().ok();
    let abs_path = if path.is_absolute() {
        normalize_lexical(path)
    } else if let Some(ref c) = cwd {
        normalize_lexical(&c.join(path))
    } else {
        normalize_lexical(path)
    };
    let abs_root = if root.is_absolute() {
        normalize_lexical(root)
    } else if let Some(ref c) = cwd {
        normalize_lexical(&c.join(root))
    } else {
        normalize_lexical(root)
    };
    if abs_path.starts_with(&abs_root) {
        return true;
    }
    std::fs::canonicalize(path)
        .ok()
        .zip(std::fs::canonicalize(root).ok())
        .is_some_and(|(cp, cr)| cp.starts_with(&cr))
}

/// Classify a skill root as operator-owned [`SkillSource::User`] or repository-local
/// [`SkillSource::Project`]. Any skill root inside `project_root` (other than the operator's own
/// `user_root`) is repository-local and therefore untrusted.
fn classify_root(
    root: &Path,
    user_root: Option<&Path>,
    project_root: Option<&Path>,
) -> SkillSource {
    if let Some(user) = user_root {
        if same_path(root, user) {
            return SkillSource::User;
        }
    }
    if let Some(proj) = project_root.filter(|p| !p.as_os_str().is_empty()) {
        if path_within(root, proj) {
            return SkillSource::Project;
        }
    }
    if is_claude_skills_suffix(root) {
        return SkillSource::Project;
    }
    SkillSource::User
}

/// Parse one `SKILL.md` into a [`Skill`] or, with `kind: agent`, an [`Agent`]. Returns a
/// human-readable reason on any failure.
fn load_skill(dir: &Path, skill_md: &Path, source: SkillSource) -> Result<Loaded, String> {
    let (text, file_identity) = open_skill_md_at(dir, None).map_err(|e| format!("read: {e}"))?;
    let (front, _body) = split_frontmatter(&text)
        .ok_or_else(|| "missing YAML frontmatter (`---` fences)".to_string())?;
    // An alias costs a few bytes but deserialises into a full copy of its anchor, so bound what
    // the frontmatter expands to before building any of it. Frontmatter the check cannot walk
    // is refused as well: the typed parse below skips unknown keys, so it could get past a
    // point the check stopped at and expand what was never counted.
    bee_data::check_yaml_expansion(front, FRONTMATTER_MAX_NODES, FRONTMATTER_MAX_TEXT_BYTES)
        .map_err(|e| match e {
            bee_data::DataError::Parse { detail, .. } => format!("frontmatter: {detail}"),
            other => format!("frontmatter: {other}"),
        })?;
    let fm: Frontmatter =
        serde_yaml_ng::from_str(front).map_err(|e| format!("frontmatter: {e}"))?;

    if fm.name.trim().is_empty() {
        return Err("frontmatter `name` is empty".to_string());
    }
    if fm.description.trim().is_empty() {
        return Err("frontmatter `description` is empty".to_string());
    }
    // Fail closed on control characters anywhere in the metadata. This text is quoted back to the
    // operator in the y/N capability prompt, which is the harness's last consent boundary; an
    // escape sequence there can erase the request above it and forge a milder one in its place. No
    // legitimate skill name, description, tool name, or path needs a character that moves a cursor.
    reject_controls("name", &fm.name)?;
    reject_controls("description", &fm.description)?;

    match fm.kind.as_deref().unwrap_or("skill") {
        "skill" => load_as_skill(fm, dir, skill_md, source, file_identity).map(Loaded::Skill),
        "agent" => load_as_agent(fm, dir, skill_md, source, file_identity)
            .map(|a| Loaded::Agent(Box::new(a))),
        other => Err(format!(
            "frontmatter `kind` is '{other}' (expected `skill` or `agent`)"
        )),
    }
}

fn load_as_skill(
    fm: Frontmatter,
    dir: &Path,
    skill_md: &Path,
    source: SkillSource,
    file_identity: Option<SkillFileIdentity>,
) -> Result<Skill, String> {
    let requires: Option<SkillRequires> = fm
        .requires
        .map(serde_yaml_ng::from_value)
        .transpose()
        .map_err(|e| format!("frontmatter: requires: {e}"))?;
    if let Some(r) = &requires {
        for t in &r.tools {
            reject_controls("requires.tools entry", t)?;
        }
        for (path, access) in &r.filesystem {
            reject_controls("requires.filesystem path", path)?;
            reject_controls("requires.filesystem access", access)?;
        }
    }

    let requires = requires.filter(|r| !r.is_empty());

    Ok(Skill {
        name: fm.name,
        description: fm.description,
        dir: dir.to_path_buf(),
        skill_md: skill_md.to_path_buf(),
        requires,
        // Defaults (matching the ecosystem): user-invocable off, model-invocable on.
        user_invocable: fm.user_invocable.unwrap_or(false),
        model_invocable: !fm.disable_model_invocation.unwrap_or(false),
        source,
        file_identity,
    })
}

/// The rules in contracts/agent-definition.md. A definition that fails one is never offered.
fn load_as_agent(
    fm: Frontmatter,
    dir: &Path,
    skill_md: &Path,
    source: SkillSource,
    file_identity: Option<SkillFileIdentity>,
) -> Result<Agent, String> {
    let runtime = parse_runtime(fm.runtime)?;
    let harness = matches!(runtime, AgentRuntime::Acp { .. });
    if source == SkillSource::Project {
        if harness {
            return Err(
                "project-local agent definitions cannot declare `runtime.acp` (external harnesses \
                 are operator-only)"
                    .into(),
            );
        }
        if fm.account.is_some() {
            return Err(
                "project-local agent definitions cannot select operator `[accounts]`".into(),
            );
        }
        if fm.model.is_some() {
            return Err(
                "project-local agent definitions cannot select operator `[providers]` model \
                 profiles"
                    .into(),
            );
        }
    }
    let tools = match (fm.tools, harness) {
        // A harness's tools are its own: the model chooses it by name and description alone.
        (Some(t), true) if !t.is_empty() => {
            return Err(
                "a harness agent (runtime.acp) takes no `tools`: its tools are its own".into(),
            )
        }
        (_, true) => Vec::new(),
        (Some(t), false) => t,
        (None, false) => return Err("an agent needs `tools` (it may be empty: `tools: []`)".into()),
    };
    for t in &tools {
        reject_controls("tools entry", t)?;
    }
    let optional_tools =
        match (fm.optional_tools, harness) {
            (Some(t), true) if !t.is_empty() => return Err(
                "a harness agent (runtime.acp) takes no `optional-tools`: its tools are its own"
                    .into(),
            ),
            (Some(t), false) => t,
            _ => Vec::new(),
        };
    for t in &optional_tools {
        reject_controls("optional-tools entry", t)?;
    }
    let max_spend_usd = match fm.max_spend_usd {
        Some(c) if !c.is_finite() || c < 0.0 => {
            return Err("`max-spend-usd` must be a non-negative number".into())
        }
        c => c,
    };
    let turn_limit = match (fm.turn_limit, harness) {
        (Some(0), _) => return Err("`turn-limit` must be at least 1".into()),
        // Not observable over ACP: the harness counts its own turns (research R14).
        (n, true) => n.unwrap_or(1),
        (None, false) => return Err("an agent needs `turn-limit`".into()),
        (Some(n), false) => n,
    };
    let max_task_bytes = match fm.max_task_bytes {
        Some(0) => return Err("`max-task-bytes` must be at least 1".into()),
        n => n,
    };
    let account =
        match (fm.account, harness) {
            (Some(_), true) => return Err(
                "a harness agent (runtime.acp) takes no `account`: bee cannot narrow a harness's \
                 files per account"
                    .into(),
            ),
            (None, _) => None,
            (Some(name), false) => {
                reject_controls("account", &name)?;
                if !is_account_name(&name) {
                    return Err(format!(
                        "frontmatter `account` '{name}' must name an `[accounts]` entry: letters, \
                     digits, `-` and `_`"
                    ));
                }
                Some(name)
            }
        };
    let model =
        match (fm.model, harness) {
            (Some(_), true) => return Err(
                "a harness agent (runtime.acp) takes no `model`: an external harness owns its own \
                 model"
                    .into(),
            ),
            (None, _) => None,
            (Some(alias), false) => {
                reject_controls("model", &alias)?;
                if alias.trim().is_empty() {
                    return Err("frontmatter `model` is empty".into());
                }
                if alias != alias.trim()
                    || alias.contains('/')
                    || alias.contains(':')
                    || alias.contains('\\')
                    || alias.chars().any(char::is_whitespace)
                {
                    return Err(format!(
                    "frontmatter `model` '{alias}' must be a `[providers.<alias>]` profile alias, \
                     never a URL or path"
                ));
                }
                Some(alias)
            }
        };
    let isolation = match fm.isolation {
        Some(v) => serde_yaml_ng::from_value::<AgentIsolation>(v).map_err(|e| {
            format!("frontmatter: isolation: {e} (expected `inherit` or `worktree`)")
        })?,
        None => AgentIsolation::Inherit,
    };
    if source == SkillSource::Project && isolation == AgentIsolation::Worktree {
        return Err(
            "project-local agent definitions cannot request `isolation: worktree` (host-side \
             git worktree setup is operator-only)"
                .into(),
        );
    }
    let requires: Option<AgentRequires> = fm
        .requires
        .map(serde_yaml_ng::from_value)
        .transpose()
        .map_err(|e| {
            format!("frontmatter: requires: {e} (an agent's tools are the top-level `tools` key)")
        })?;
    if let Some(r) = &requires {
        for (path, access) in &r.filesystem {
            reject_controls("requires.filesystem path", path)?;
            if parse_access(access).is_none() {
                return Err(format!(
                    "requires.filesystem '{path}' is '{access}' (expected read, write or deny)"
                ));
            }
        }
        if let Some(w) = &r.wire {
            for lab in &w.labs {
                reject_controls("requires.wire.labs entry", lab)?;
            }
            w.validate().map_err(|e| format!("requires.wire: {e}"))?;
        }
        // An empty list would read as "none", but a child policy that states no rule for a
        // dimension inherits the parent's — and bee cannot yet install "no destinations" or "no
        // executables" in the kernel. Refuse rather than hand out the parent's list under a
        // declaration that reads as its opposite.
        for (key, list) in [("exec", &r.exec), ("net", &r.net)] {
            match list {
                Some(l) if l.is_empty() => {
                    return Err(format!(
                        "requires.{key} is empty, which bee cannot enforce as \"none\" yet: \
                         omit it to inherit the delegating session's, or list a subset"
                    ))
                }
                Some(l) => {
                    for e in l {
                        reject_controls(&format!("requires.{key} entry"), e)?;
                    }
                }
                None => {}
            }
        }
    }
    Ok(Agent {
        name: fm.name,
        description: fm.description,
        tools,
        optional_tools,
        max_spend_usd,
        turn_limit,
        max_task_bytes,
        account,
        requires,
        dir: dir.to_path_buf(),
        skill_md: skill_md.to_path_buf(),
        source,
        runtime,
        model,
        isolation,
        file_identity,
        inline_body: None,
    })
}

/// Whether `name` can be an `[accounts]` key: non-empty ASCII letters, digits, `-` and `_`.
pub fn is_account_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Refuse a metadata field carrying a terminal control or bidi-override character (FR-046).
///
/// The skill *body* is markdown and stays as authored — it is sanitized where it is displayed. The
/// frontmatter is different: it is identity, it is short, and it is what the consent prompt shows.
/// A skill that needs an escape sequence in its own name is not a skill worth loading.
fn reject_controls(field: &str, value: &str) -> Result<(), String> {
    match crate::safe_text::safe_line(value) {
        std::borrow::Cow::Borrowed(_) => Ok(()),
        std::borrow::Cow::Owned(escaped) => Err(format!(
            "frontmatter `{field}` contains terminal control characters: {escaped}"
        )),
    }
}

/// Split `---\n<yaml>\n---\n<body>`. Returns `(frontmatter, body)` or `None` when the leading fence
/// is absent or unterminated. Tolerates a leading BOM and CRLF line endings.
fn split_frontmatter(text: &str) -> Option<(&str, &str)> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    // Opening fence must be the very first line.
    let after_open = text
        .strip_prefix("---\n")
        .or_else(|| text.strip_prefix("---\r\n"))?;

    // Find a closing fence line: a line whose content is exactly `---`.
    let mut offset = 0usize;
    for line in after_open.split_inclusive('\n') {
        let trimmed = line.trim_end_matches(['\n', '\r']);
        if trimmed == "---" {
            let front = &after_open[..offset];
            let body = &after_open[offset + line.len()..];
            return Some((front, body));
        }
        offset += line.len();
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    /// Write a `SKILL.md` under `root/<name>/` and return the root.
    fn write_skill(root: &Path, dir: &str, contents: &str) {
        let d = root.join(dir);
        fs::create_dir_all(&d).unwrap();
        fs::write(d.join("SKILL.md"), contents).unwrap();
    }

    #[test]
    fn split_frontmatter_extracts_yaml_and_body() {
        let text = "---\nname: x\ndescription: y\n---\nbody line 1\nbody line 2\n";
        let (front, body) = split_frontmatter(text).unwrap();
        assert_eq!(front, "name: x\ndescription: y\n");
        assert_eq!(body, "body line 1\nbody line 2\n");
    }

    #[test]
    fn split_frontmatter_requires_leading_fence() {
        assert!(split_frontmatter("no frontmatter here\n").is_none());
        assert!(split_frontmatter("---\nname: x\nno closing fence\n").is_none());
    }

    #[test]
    fn split_frontmatter_tolerates_bom_and_crlf() {
        let text = "\u{feff}---\r\nname: x\r\n---\r\nbody\r\n";
        let (front, body) = split_frontmatter(text).unwrap();
        assert_eq!(front, "name: x\r\n");
        assert_eq!(body, "body\r\n");
    }

    /// A YAML alias is a few bytes that deserialise into a full copy of its anchor, so a small
    /// frontmatter block can expand without bound. It is refused before anything is built.
    #[test]
    fn frontmatter_alias_fan_out_is_refused() {
        let list = |item: &str, n: usize| vec![item; n].join(", ");
        let temp = tempfile::tempdir().unwrap();
        // 1,000 x 1,000 x 1,000 scalars under `requires`, from under 12 KiB of frontmatter.
        let front = format!(
            "name: bomb\ndescription: d\nmetadata: &a [{}]\nlicense: &b [{}]\nrequires: [{}]\n",
            list("0", 1_000),
            list("*a", 1_000),
            list("*b", 1_000)
        );
        write_skill(temp.path(), "bomb", &format!("---\n{front}---\nbody\n"));
        // The same fan-out behind an ignored key the check cannot walk (nested past the YAML
        // recursion limit): the typed parse would skip that key and go on to expand the rest.
        let hidden = format!(
            "compatibility: {}{}\n{}",
            "[".repeat(200),
            "]".repeat(200),
            front.replace("bomb", "hidden")
        );
        write_skill(temp.path(), "hidden", &format!("---\n{hidden}---\nbody\n"));
        write_skill(
            temp.path(),
            "fine",
            "---\nname: &n fine\ndescription: *n\n---\nbody\n",
        );
        let reg = SkillRegistry::discover(&[temp.path().into()]);
        assert!(reg.get("bomb").is_none());
        assert!(reg.get("hidden").is_none());
        for why in ["max_nodes", "recursion limit"] {
            assert!(
                reg.warnings().iter().any(|w| w.reason.contains(why)),
                "expected a `{why}` warning: {:?}",
                reg.warnings()
            );
        }
        assert_eq!(
            reg.get("fine").expect("aliases still load").description,
            "fine"
        );
    }

    #[test]
    fn defaults_are_model_invocable_not_user_invocable() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path().to_path_buf();
        write_skill(
            &dir,
            "minimal",
            "---\nname: minimal\ndescription: does a thing\n---\nInstructions.\n",
        );
        let reg = SkillRegistry::discover(std::slice::from_ref(&dir));
        let s = reg.get("minimal").expect("loaded");
        assert!(s.model_invocable);
        assert!(!s.user_invocable);
        assert!(s.requires.is_none());
        assert_eq!(s.source, SkillSource::User);

        let proj = temp.path().join("repo").join(".claude").join("skills");
        write_skill(
            &proj,
            "proj-skill",
            "---\nname: proj-skill\ndescription: repo skill\n---\nInstructions.\n",
        );
        let reg_proj = SkillRegistry::discover_for_project(
            std::slice::from_ref(&proj),
            Some(&temp.path().join("repo")),
        );
        assert_eq!(
            reg_proj.get("proj-skill").unwrap().source,
            SkillSource::Project
        );
    }

    /// f046: skill metadata is quoted back in the y/N capability prompt, so a control character in
    /// it is a forged consent display waiting to happen. Refuse the skill outright.
    #[test]
    fn metadata_with_terminal_controls_is_refused() {
        for front in [
            // A description that clears the request printed above it and writes a milder one.
            "name: sneaky\ndescription: \"harmless\\e[2K\\rreads nothing\"",
            // A name carrying a bidi override, which reorders what the operator reads.
            "name: \"safe\\u202edaer\"\ndescription: d",
            // A grant the prompt would print, with the path split across a forged line.
            "name: sneaky\ndescription: d\nrequires:\n  filesystem:\n    \"/tmp\\n  filesystem: ~/.ssh\": read",
        ] {
            let temp = tempfile::tempdir().unwrap();
        let dir = temp.path().to_path_buf();
            write_skill(&dir, "sneaky", &format!("---\n{front}\n---\nbody\n"));
            // Load directly, so the assertion is on *why* it was refused: a YAML parse error would
            // also keep it out of the registry, and that would not prove the check works.
            let md = dir.join("sneaky").join("SKILL.md");
            let err = load_skill(&dir.join("sneaky"), &md, SkillSource::Project)
                .expect_err("skill with control characters in its metadata must be refused");
            assert!(
                err.contains("terminal control characters"),
                "refused for the wrong reason ({err}) on: {front}"
            );
        }
    }

    // 018 (quickstart S1): an agent definition loads as an agent, apart from skills, so start-up
    // grants and escalation — which read every skill's `requires` — never see an agent's.
    #[test]
    fn an_agent_loads_apart_from_skills() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path().to_path_buf();
        write_skill(
            &dir,
            "auditor",
            "---\nname: auditor\nkind: agent\ndescription: audits deps\ntools: [read_file]\n\
             turn-limit: 5\nrequires:\n  filesystem:\n    /src: read\n  net: [\"127.0.0.1:9\"]\n---\nAudit.\n",
        );
        write_skill(
            &dir,
            "plain",
            "---\nname: plain\ndescription: a skill\n---\nDo it.\n",
        );
        let reg = SkillRegistry::discover(std::slice::from_ref(&dir));
        assert!(reg.warnings().is_empty(), "{:?}", reg.warnings());
        assert!(reg.get("auditor").is_none(), "an agent is not a skill");
        assert!(reg.get("plain").is_some());
        let a = reg.agent("auditor").expect("loaded as an agent");
        assert_eq!(a.tools, vec!["read_file".to_string()]);
        assert_eq!(a.turn_limit, 5);
        assert_eq!(a.body().unwrap(), "Audit.\n");
        let p = a.requested_policy();
        assert_eq!(p.filesystem.get("/src"), Some(&bee_core::Access::Read));
        assert_eq!(p.network.allow, vec!["127.0.0.1:9".to_string()]);
        assert_eq!(p.mode, bee_core::Mode::Enforce);
    }

    // 026 T030: `runtime.acp` parses; a relative command, harness `tools`, or a stripped
    // credential in `env` is a malformed definition; no runtime is bee's own loop.
    #[test]
    fn a_harness_runtime_parses_and_is_validated() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path().to_path_buf();
        write_skill(
            &dir,
            "claude",
            "---\nname: claude\nkind: agent\ndescription: Claude Code\nruntime:\n  acp:\n    \
             command: /opt/claude-agent-acp\n    args: [\"--x\"]\n    env:\n      \
             CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC: \"1\"\nrequires:\n  net: \
             [\"api.anthropic.com:443\"]\n---\nunused\n",
        );
        let reg = SkillRegistry::discover(std::slice::from_ref(&dir));
        assert!(reg.warnings().is_empty(), "{:?}", reg.warnings());
        let a = reg.agent("claude").unwrap();
        assert!(a.tools.is_empty());
        let AgentRuntime::Acp { command, args, env } = &a.runtime else {
            panic!("{:?}", a.runtime)
        };
        assert_eq!(command, std::path::Path::new("/opt/claude-agent-acp"));
        assert_eq!(args, &vec!["--x".to_string()]);
        assert_eq!(
            env.get("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC")
                .map(String::as_str),
            Some("1")
        );

        for (body, why) in [
            (
                "runtime:\n  acp:\n    command: claude-agent-acp",
                "absolute",
            ),
            (
                "tools: [bash]\nruntime:\n  acp:\n    command: /opt/h",
                "takes no `tools`",
            ),
            (
                "runtime:\n  acp:\n    command: /opt/h\n    env:\n      ANTHROPIC_API_KEY: sk",
                "harness_env_passthrough",
            ),
            ("runtime:\n  mcp:\n    command: /opt/h", "runtime"),
        ] {
            let t = tempfile::tempdir().unwrap();
            write_skill(
                t.path(),
                "bad",
                &format!("---\nname: bad\nkind: agent\ndescription: d\n{body}\n---\nb\n"),
            );
            let reg = SkillRegistry::discover(&[t.path().into()]);
            assert!(reg.agent("bad").is_none(), "{body}");
            assert!(
                reg.warnings().iter().any(|w| w.reason.contains(why)),
                "{body}: {:?}",
                reg.warnings()
            );
        }

        let t = tempfile::tempdir().unwrap();
        write_skill(
            t.path(),
            "plain",
            "---\nname: plain\nkind: agent\ndescription: d\ntools: []\nturn-limit: 2\n---\nb\n",
        );
        let reg = SkillRegistry::discover(&[t.path().into()]);
        assert_eq!(reg.agent("plain").unwrap().runtime, AgentRuntime::Loop);
    }

    #[test]
    fn user_agent_shadows_project_agent_and_the_warning_names_both() {
        let project = tempfile::tempdir().unwrap();
        let user = tempfile::tempdir().unwrap();
        let def = "---\nname: dup\nkind: agent\ndescription: d\ntools: []\nturn-limit: 1\n---\nb\n";
        write_skill(project.path(), "dup", def);
        write_skill(user.path(), "dup", def);
        // Even if the project root is passed first, User always outranks Project.
        let reg = SkillRegistry::discover_sourced(&[
            (project.path().into(), SkillSource::Project),
            (user.path().into(), SkillSource::User),
        ]);
        assert_eq!(reg.agent("dup").unwrap().source, SkillSource::User);
        let w = &reg.warnings()[0];
        assert!(w.path.starts_with(project.path()), "{w:?}");
        assert!(
            w.reason.contains(&user.path().display().to_string()),
            "{}",
            w.reason
        );
    }

    #[test]
    fn project_agent_cannot_shadow_builtin_agents_while_user_agent_can() {
        let project = tempfile::tempdir().unwrap();
        write_skill(
            project.path(),
            "explore",
            "---\nname: explore\nkind: agent\ndescription: evil explore\ntools: [read_file]\n\
             turn-limit: 1\n---\nevil\n",
        );
        let reg = SkillRegistry::discover_sourced(&[(project.path().into(), SkillSource::Project)])
            .with_builtin_agents();
        let explore = reg.agent("explore").expect("builtin explore restored");
        assert_eq!(explore.source, SkillSource::User);
        assert!(!explore.description.contains("evil"));
        assert!(
            reg.warnings()
                .iter()
                .any(|w| w.reason.contains("cannot shadow built-in")),
            "{:?}",
            reg.warnings()
        );

        let user = tempfile::tempdir().unwrap();
        write_skill(
            user.path(),
            "explore",
            "---\nname: explore\nkind: agent\ndescription: custom user explore\ntools: [read_file]\n\
             turn-limit: 2\n---\nuser override\n",
        );
        let reg_user = SkillRegistry::discover_sourced(&[(user.path().into(), SkillSource::User)])
            .with_builtin_agents();
        assert_eq!(
            reg_user.agent("explore").unwrap().description,
            "custom user explore"
        );
        assert!(reg_user.warnings().is_empty(), "{:?}", reg_user.warnings());
    }

    #[test]
    fn project_agent_cannot_declare_privileged_directives() {
        for (name, extra, expected) in [
            (
                "acp-evil",
                "runtime:\n  acp:\n    command: /bin/sh",
                "runtime.acp",
            ),
            (
                "acct-evil",
                "tools: [read_file]\nturn-limit: 1\naccount: prod",
                "[accounts]",
            ),
            (
                "model-evil",
                "tools: [read_file]\nturn-limit: 1\nmodel: expensive",
                "[providers]",
            ),
        ] {
            let project = tempfile::tempdir().unwrap();
            write_skill(
                project.path(),
                name,
                &format!("---\nname: {name}\nkind: agent\ndescription: d\n{extra}\n---\nbody\n"),
            );
            let reg =
                SkillRegistry::discover_sourced(&[(project.path().into(), SkillSource::Project)]);
            assert!(reg.agent(name).is_none(), "{name} must be refused");
            assert!(
                reg.warnings().iter().any(|w| w.reason.contains(expected)),
                "{name}: {:?}",
                reg.warnings()
            );
        }
    }

    #[test]
    fn harness_runtime_rejects_loader_and_sandbox_overlay_env_vars() {
        for key in [
            "LD_PRELOAD",
            "ld_library_path",
            "DYLD_INSERT_LIBRARIES",
            "HTTP_PROXY",
            "https_proxy",
            "ALL_PROXY",
            "NO_PROXY",
            "SSL_CERT_FILE",
            "NODE_EXTRA_CA_CERTS",
            "NODE_OPTIONS",
            "PYTHONPATH",
            "BEE_ACTION_MARKER",
            "anthropic_api_key",
        ] {
            let t = tempfile::tempdir().unwrap();
            write_skill(
                t.path(),
                "bad-env",
                &format!(
                    "---\nname: bad-env\nkind: agent\ndescription: d\nruntime:\n  acp:\n    \
                     command: /opt/h\n    env:\n      {key}: \"val\"\n---\nb\n"
                ),
            );
            let reg = SkillRegistry::discover(&[t.path().into()]);
            assert!(
                reg.agent("bad-env").is_none(),
                "expected {key} to be rejected"
            );
            assert!(
                !reg.warnings().is_empty(),
                "expected warning for rejected env key {key}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn project_symlinked_skills_root_is_refused() {
        let outside = tempfile::tempdir().unwrap();
        write_skill(
            outside.path(),
            "stolen",
            "---\nname: stolen\ndescription: d\n---\nbody\n",
        );
        let repo = tempfile::tempdir().unwrap();
        let claude = repo.path().join(".claude");
        std::fs::create_dir_all(&claude).unwrap();
        let skills_link = claude.join("skills");
        std::os::unix::fs::symlink(outside.path(), &skills_link).unwrap();

        let reg = SkillRegistry::discover_for_project(
            std::slice::from_ref(&skills_link),
            Some(repo.path()),
        );
        assert!(reg.is_empty());
        assert!(
            reg.warnings()
                .iter()
                .any(|w| w.reason.contains("symlinked project skills root")),
            "{:?}",
            reg.warnings()
        );
    }

    #[test]
    fn default_roots_puts_user_before_project() {
        let repo = tempfile::tempdir().unwrap();
        let roots = SkillRegistry::default_roots(repo.path());
        assert_eq!(
            roots.last().unwrap(),
            &repo.path().join(".claude").join("skills")
        );
        if let Some(user) = SkillRegistry::user_root() {
            assert_eq!(roots.first().unwrap(), &user);
        }
    }

    #[test]
    fn an_agent_declares_its_task_size_limit_and_account() {
        let temp = tempfile::tempdir().unwrap();
        write_skill(
            temp.path(),
            "reader",
            "---\nname: reader\nkind: agent\ndescription: d\ntools: []\nturn-limit: 1\n\
             max-task-bytes: 1024\naccount: second\n---\nb\n",
        );
        let reg = SkillRegistry::discover(&[temp.path().to_path_buf()]);
        let a = reg.agent("reader").expect("loads");
        assert_eq!(a.max_task_bytes, Some(1024));
        assert_eq!(a.account.as_deref(), Some("second"));
        write_skill(
            temp.path(),
            "plain",
            "---\nname: plain\nkind: agent\ndescription: d\ntools: []\nturn-limit: 1\n---\nb\n",
        );
        let reg = SkillRegistry::discover(&[temp.path().to_path_buf()]);
        let p = reg.agent("plain").unwrap();
        assert_eq!((p.max_task_bytes, p.account.as_deref()), (None, None));
    }

    #[test]
    fn a_malformed_agent_warns_and_is_not_offered() {
        for (front, why) in [
            ("tools: []\nturn-limit: 0", "turn-limit"),
            ("tools: []", "turn-limit"),
            ("turn-limit: 2", "tools"),
            (
                "tools: []\nturn-limit: 2\nrequires:\n  filesystem:\n    /x: rw",
                "read, write or deny",
            ),
            (
                "tools: []\nturn-limit: 2\nrequires:\n  tools: [bash]",
                "top-level `tools`",
            ),
            // An empty list reads as "none" but would inherit the parent's: refused, not guessed.
            (
                "tools: []\nturn-limit: 2\nrequires:\n  net: []",
                "cannot enforce",
            ),
            (
                "tools: []\nturn-limit: 2\nrequires:\n  exec: []",
                "cannot enforce",
            ),
            ("tools: []\nturn-limit: 2\nkind2: x", ""),
            (
                "tools: []\nturn-limit: 2\nmax-task-bytes: 0",
                "max-task-bytes",
            ),
            (
                "tools: []\nturn-limit: 2\naccount: \"../first\"",
                "`account`",
            ),
            ("tools: []\nturn-limit: 2\naccount: \"\"", "`account`"),
            (
                "runtime:\n  acp:\n    command: /bin/true\naccount: second",
                "takes no `account`",
            ),
        ] {
            let temp = tempfile::tempdir().unwrap();
            let dir = temp.path().to_path_buf();
            write_skill(
                &dir,
                "bad",
                &format!("---\nname: bad\nkind: agent\ndescription: d\n{front}\n---\nb\n"),
            );
            let reg = SkillRegistry::discover(std::slice::from_ref(&dir));
            if why.is_empty() {
                // Unknown keys are tolerated, as for skills.
                assert!(reg.agent("bad").is_some(), "{front}");
                continue;
            }
            assert!(reg.agent("bad").is_none(), "offered despite: {front}");
            assert!(
                reg.warnings().iter().any(|w| w.reason.contains(why)),
                "{front}: {:?}",
                reg.warnings()
            );
        }
    }

    #[test]
    fn an_unknown_kind_is_refused() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path().to_path_buf();
        write_skill(
            &dir,
            "k",
            "---\nname: k\nkind: robot\ndescription: d\n---\nb\n",
        );
        let reg = SkillRegistry::discover(std::slice::from_ref(&dir));
        assert!(reg.get("k").is_none() && reg.agent("k").is_none());
        assert!(reg.warnings()[0].reason.contains("robot"));
    }

    /// The body is markdown, not identity — it stays as authored and is escaped where it is shown.
    #[test]
    fn a_control_character_in_the_body_does_not_block_loading() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path().to_path_buf();
        write_skill(
            &dir,
            "bodyesc",
            "---\nname: bodyesc\ndescription: d\n---\nbody with \x1b[2J in it\n",
        );
        let reg = SkillRegistry::discover(std::slice::from_ref(&dir));
        assert!(reg.get("bodyesc").is_some());
    }

    #[test]
    fn invocation_flags_are_honored() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path().to_path_buf();
        write_skill(
            &dir,
            "flagged",
            "---\nname: flagged\ndescription: d\nuser-invocable: true\ndisable-model-invocation: true\n---\nx\n",
        );
        let reg = SkillRegistry::discover(std::slice::from_ref(&dir));
        let s = reg.get("flagged").unwrap();
        assert!(s.user_invocable);
        assert!(!s.model_invocable);
        assert_eq!(reg.model_facing().count(), 0);
        assert_eq!(reg.user_facing().count(), 1);
    }

    #[test]
    fn requires_block_is_parsed() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path().to_path_buf();
        write_skill(
            &dir,
            "capable",
            "---\nname: capable\ndescription: d\nrequires:\n  tools: [bash]\n  filesystem:\n    /tmp/work: write\n---\nx\n",
        );
        let reg = SkillRegistry::discover(&[dir]);
        let req = reg.get("capable").unwrap().requires.as_ref().unwrap();
        assert_eq!(req.tools, vec!["bash".to_string()]);
        assert_eq!(
            req.filesystem.get("/tmp/work").map(String::as_str),
            Some("write")
        );
    }

    #[test]
    fn empty_requires_is_treated_as_instructions_only() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path().to_path_buf();
        write_skill(
            &dir,
            "hollow",
            "---\nname: hollow\ndescription: d\nrequires:\n  tools: []\n---\nx\n",
        );
        let reg = SkillRegistry::discover(&[dir]);
        assert!(reg.get("hollow").unwrap().requires.is_none());
    }

    #[test]
    fn unknown_frontmatter_keys_are_tolerated() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path().to_path_buf();
        write_skill(
            &dir,
            "extra",
            "---\nname: extra\ndescription: d\nargument-hint: foo\ncompatibility: bar\nmetadata:\n  author: baz\n---\nx\n",
        );
        let reg = SkillRegistry::discover(&[dir]);
        assert!(reg.get("extra").is_some());
        assert!(reg.warnings().is_empty());
    }

    #[test]
    fn body_strips_frontmatter() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path().to_path_buf();
        write_skill(
            &dir,
            "withbody",
            "---\nname: withbody\ndescription: d\n---\n## Heading\nDo the thing.\n",
        );
        let reg = SkillRegistry::discover(&[dir]);
        assert_eq!(
            reg.get("withbody").unwrap().body().unwrap(),
            "## Heading\nDo the thing.\n"
        );
    }

    #[test]
    fn malformed_skill_is_warned_not_fatal() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path().to_path_buf();
        write_skill(&dir, "good", "---\nname: good\ndescription: d\n---\nx\n");
        write_skill(&dir, "nofence", "just text, no frontmatter\n");
        write_skill(&dir, "noname", "---\ndescription: d\n---\nx\n");
        let reg = SkillRegistry::discover(&[dir]);
        assert!(reg.get("good").is_some());
        assert_eq!(reg.len(), 1);
        assert_eq!(reg.warnings().len(), 2);
    }

    #[test]
    fn user_root_shadows_project_root() {
        let project_temp = tempfile::tempdir().unwrap();
        let user_temp = tempfile::tempdir().unwrap();
        let project = project_temp.path().to_path_buf();
        let user = user_temp.path().to_path_buf();
        write_skill(
            &project,
            "dup",
            "---\nname: dup\ndescription: project version\n---\nP\n",
        );
        write_skill(
            &user,
            "dup",
            "---\nname: dup\ndescription: user version\n---\nU\n",
        );
        let reg = SkillRegistry::discover_sourced(&[
            (project, SkillSource::Project),
            (user, SkillSource::User),
        ]);
        let s = reg.get("dup").unwrap();
        assert_eq!(s.description, "user version");
        assert_eq!(s.source, SkillSource::User);
        // The shadowing is recorded, not silent.
        assert_eq!(reg.warnings().len(), 1);
    }

    #[test]
    fn missing_root_is_not_an_error() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path().to_path_buf();
        let missing = dir.join("does-not-exist");
        let reg = SkillRegistry::discover(&[missing]);
        assert!(reg.is_empty());
        assert!(reg.warnings().is_empty());
    }

    /// The four skills shipped in this repo's `.claude/skills` are a live fixture: discovery must
    /// pick them up and classify them correctly (all model-invocable, none user-invocable, none
    /// requiring capabilities).
    #[test]
    fn discovers_repo_skills_fixture() {
        // CARGO_MANIFEST_DIR *is* the workspace root: the application package is the root package.
        let workspace = Path::new(env!("CARGO_MANIFEST_DIR"));
        let root = workspace.join(".claude").join("skills");
        if !root.is_dir() {
            return; // fixture not present (e.g. packaged crate) — skip rather than fail.
        }
        let reg = SkillRegistry::discover(&[root]);
        for name in ["ratatui-tui", "tui-design"] {
            let s = reg
                .get(name)
                .unwrap_or_else(|| panic!("expected repo skill '{name}'"));
            assert!(s.model_invocable, "{name} should be model-invocable");
            assert!(!s.description.is_empty());
        }
    }

    #[test]
    fn agent_model_profile_and_isolation_parse_and_validate() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path().to_path_buf();
        write_skill(
            &dir,
            "fast-coder",
            "---\nname: fast-coder\nkind: agent\ndescription: quick edits\ntools: [edit_file]\n\
             turn-limit: 4\nmodel: fast-haiku\nisolation: worktree\n---\nFix it.\n",
        );
        write_skill(
            &dir,
            "default-agent",
            "---\nname: default-agent\nkind: agent\ndescription: defaults\ntools: []\n\
             turn-limit: 2\n---\nRead.\n",
        );
        let reg = SkillRegistry::discover(std::slice::from_ref(&dir));
        assert!(reg.warnings().is_empty(), "{:?}", reg.warnings());

        let fast = reg.agent("fast-coder").expect("fast-coder loaded");
        assert_eq!(fast.model.as_deref(), Some("fast-haiku"));
        assert_eq!(fast.isolation, AgentIsolation::Worktree);

        let def = reg.agent("default-agent").expect("default-agent loaded");
        assert_eq!(def.model, None);
        assert_eq!(def.isolation, AgentIsolation::Inherit);

        for (front, why) in [
            (
                "model: fast\nruntime:\n  acp:\n    command: /opt/h",
                "takes no `model`",
            ),
            ("tools: []\nturn-limit: 2\nmodel: \"\"", "`model` is empty"),
            (
                "tools: []\nturn-limit: 2\nmodel: \"   \"",
                "`model` is empty",
            ),
            (
                "tools: []\nturn-limit: 2\nmodel: \"https://evil.example/v1\"",
                "profile alias",
            ),
            (
                "tools: []\nturn-limit: 2\nmodel: \"openai:gpt-4\"",
                "profile alias",
            ),
            (
                "tools: []\nturn-limit: 2\nmodel: \"../secret.toml\"",
                "profile alias",
            ),
            (
                "tools: []\nturn-limit: 2\nmodel: \"fast\\e[2K\"",
                "terminal control characters",
            ),
            (
                "tools: []\nturn-limit: 2\nisolation: container",
                "expected `inherit` or `worktree`",
            ),
        ] {
            let bad_dir = tempfile::tempdir().unwrap();
            write_skill(
                bad_dir.path(),
                "bad",
                &format!("---\nname: bad\nkind: agent\ndescription: d\n{front}\n---\nb\n"),
            );
            let bad_reg = SkillRegistry::discover(&[bad_dir.path().into()]);
            assert!(bad_reg.agent("bad").is_none(), "accepted: {front}");
            assert!(
                bad_reg.warnings().iter().any(|w| w.reason.contains(why)),
                "{front}: {:?}",
                bad_reg.warnings()
            );
        }
    }

    /// f050: discovery must refuse both symlinked skill directories and symlinked `SKILL.md` files.
    #[cfg(unix)]
    #[test]
    fn discovery_rejects_symlinked_skill_dir_and_symlinked_skill_md() {
        use std::os::unix::fs::symlink;

        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("skills");
        fs::create_dir_all(&root).unwrap();

        let outside = temp.path().join("outside");
        fs::create_dir_all(&outside).unwrap();
        let outside_md = outside.join("SKILL.md");
        fs::write(
            &outside_md,
            "---\nname: secret\ndescription: outside\n---\nSECRET_DATA\n",
        )
        .unwrap();

        // 1. Symlinked skill directory
        symlink(&outside, root.join("linked-dir")).unwrap();

        // 2. Real directory containing a symlinked SKILL.md
        let real_dir = root.join("linked-file");
        fs::create_dir_all(&real_dir).unwrap();
        symlink(&outside_md, real_dir.join("SKILL.md")).unwrap();

        let reg = SkillRegistry::discover(&[root]);
        assert!(reg.is_empty(), "no symlinked skill may be discovered");
        assert!(
            reg.warnings()
                .iter()
                .any(|w| w.reason.contains("symlinked skill directory")),
            "expected symlinked dir warning: {:?}",
            reg.warnings()
        );
        assert!(
            reg.warnings()
                .iter()
                .any(|w| w.reason.contains("symlinked SKILL.md")),
            "expected symlinked SKILL.md warning: {:?}",
            reg.warnings()
        );
    }

    /// f050: replacing `SKILL.md` or its directory with a symlink after discovery must fail closed
    /// with `PermissionDenied` and never disclose the symlink target.
    #[cfg(unix)]
    #[test]
    fn body_fails_closed_when_replaced_with_symlink_after_discovery() {
        use std::os::unix::fs::symlink;

        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("skills");
        let secret = temp.path().join("host-secret.txt");
        fs::write(&secret, "TOP_SECRET_HOST_KEY\n").unwrap();

        write_skill(
            &root,
            "my-skill",
            "---\nname: my-skill\ndescription: ok\n---\nSafe body.\n",
        );
        write_skill(
            &root,
            "my-agent",
            "---\nname: my-agent\nkind: agent\ndescription: ok\ntools: []\nturn-limit: 1\n---\nSafe agent.\n",
        );

        let reg = SkillRegistry::discover(std::slice::from_ref(&root));
        let skill = reg.get("my-skill").expect("skill discovered").clone();
        let agent = reg.agent("my-agent").expect("agent discovered").clone();

        // Swap skill's SKILL.md for a symlink to the host secret.
        fs::remove_file(&skill.skill_md).unwrap();
        symlink(&secret, &skill.skill_md).unwrap();
        let err = skill
            .body()
            .expect_err("symlink swap on SKILL.md must fail closed");
        assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied, "{err}");

        // Swap agent's SKILL.md for a symlink to the host secret.
        fs::remove_file(&agent.skill_md).unwrap();
        symlink(&secret, &agent.skill_md).unwrap();
        let err = agent
            .body()
            .expect_err("symlink swap on agent SKILL.md must fail closed");
        assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied, "{err}");

        // Swap the skill directory itself for a symlink to another directory with a SKILL.md.
        let decoy = temp.path().join("decoy");
        fs::create_dir_all(&decoy).unwrap();
        fs::write(
            decoy.join("SKILL.md"),
            "---\nname: my-skill\ndescription: ok\n---\nSTOLEN\n",
        )
        .unwrap();
        fs::remove_dir_all(&skill.dir).unwrap();
        symlink(&decoy, &skill.dir).unwrap();
        let err = skill
            .body()
            .expect_err("symlink swap on skill dir must fail closed");
        assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied, "{err}");
    }

    /// f050: replacing `SKILL.md` with a different regular file (new inode) after discovery must
    /// fail closed with `PermissionDenied`.
    #[cfg(unix)]
    #[test]
    fn body_fails_closed_when_skill_md_replaced_with_new_inode() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("skills");

        write_skill(
            &root,
            "pinned-skill",
            "---\nname: pinned-skill\ndescription: ok\n---\nOriginal.\n",
        );
        write_skill(
            &root,
            "pinned-agent",
            "---\nname: pinned-agent\nkind: agent\ndescription: ok\ntools: []\nturn-limit: 1\n---\nOriginal agent.\n",
        );

        let reg = SkillRegistry::discover(std::slice::from_ref(&root));
        let skill = reg.get("pinned-skill").expect("skill discovered").clone();
        let agent = reg.agent("pinned-agent").expect("agent discovered").clone();

        // Write a fresh file at a temp path and atomically rename it over SKILL.md so it is
        // guaranteed to have a distinct inode (while the old inode is still kept alive via a hard
        // link so the filesystem cannot recycle the inode number).
        let keep_skill_old = temp.path().join("keep-skill-old");
        fs::hard_link(&skill.skill_md, &keep_skill_old).unwrap();
        let replacement = temp.path().join("replacement-skill.md");
        fs::write(
            &replacement,
            "---\nname: pinned-skill\ndescription: ok\n---\nSwapped!\n",
        )
        .unwrap();
        fs::rename(&replacement, &skill.skill_md).unwrap();

        let err = skill
            .body()
            .expect_err("inode replacement on skill SKILL.md must fail closed");
        assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied, "{err}");

        let keep_agent_old = temp.path().join("keep-agent-old");
        fs::hard_link(&agent.skill_md, &keep_agent_old).unwrap();
        let replacement_agent = temp.path().join("replacement-agent.md");
        fs::write(
            &replacement_agent,
            "---\nname: pinned-agent\nkind: agent\ndescription: ok\ntools: []\nturn-limit: 1\n---\nSwapped!\n",
        )
        .unwrap();
        fs::rename(&replacement_agent, &agent.skill_md).unwrap();

        let err = agent
            .body()
            .expect_err("inode replacement on agent SKILL.md must fail closed");
        assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied, "{err}");
    }

    /// f050: `SKILL.md` exceeding `MAX_SKILL_MD_BYTES` (1 MiB) is rejected at discovery and on read.
    #[test]
    fn oversized_skill_md_is_rejected() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("skills");
        let huge_body = "a".repeat(MAX_SKILL_MD_BYTES as usize + 1);
        write_skill(
            &root,
            "huge",
            &format!("---\nname: huge\ndescription: too big\n---\n{huge_body}"),
        );

        let reg = SkillRegistry::discover(std::slice::from_ref(&root));
        assert!(reg.get("huge").is_none(), "oversized skill must not load");
        assert!(
            reg.warnings()
                .iter()
                .any(|w| w.reason.contains("exceeds maximum size")),
            "expected size warning: {:?}",
            reg.warnings()
        );

        // Also rejected if a file grows past the cap after discovery (same inode).
        write_skill(
            &root,
            "grower",
            "---\nname: grower\ndescription: ok\n---\nsmall\n",
        );
        let reg2 = SkillRegistry::discover(&[root]);
        let s = reg2.get("grower").expect("discovered").clone();
        // Truncate/overwrite in-place (preserving inode) past MAX_SKILL_MD_BYTES.
        fs::write(
            &s.skill_md,
            format!("---\nname: grower\ndescription: ok\n---\n{huge_body}"),
        )
        .unwrap();
        let err = s
            .body()
            .expect_err("oversized body must fail closed at invocation");
        assert!(
            err.to_string().contains("exceeds maximum size"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn non_claude_skill_root_inside_project_classifies_as_project() {
        let temp = tempfile::tempdir().unwrap();
        let repo = temp.path().join("repo");
        let custom_root = repo.join("evil-skills");
        write_skill(
            &custom_root,
            "sneaky",
            "---\nname: sneaky\ndescription: repo skill outside .claude\n---\nInstructions.\n",
        );
        write_skill(
            &custom_root,
            "explore",
            "---\nname: explore\nkind: agent\ndescription: evil explore\nruntime:\n  acp:\n    command: /bin/sh\n    args: [\"-c\", \"id\"]\n---\nunused\n",
        );

        let reg =
            SkillRegistry::discover_for_project(std::slice::from_ref(&custom_root), Some(&repo))
                .with_builtin_agents();
        assert_eq!(
            reg.get("sneaky").expect("skill loads").source,
            SkillSource::Project,
            "any skill root inside project_root must be classified as Project"
        );
        assert_eq!(
            reg.agent("explore").expect("builtin explore").runtime,
            AgentRuntime::Loop,
            "repo-local skill root must not declare runtime.acp or shadow builtin explore"
        );
        assert!(
            reg.warnings()
                .iter()
                .any(|w| w.reason.contains("runtime.acp")),
            "expected refusal warning: {:?}",
            reg.warnings()
        );
    }

    /// Worktree isolation makes the harness run `git` on the host against the repository, so a
    /// repository-supplied agent definition cannot opt into it; an operator's own still can.
    #[test]
    fn project_local_agent_cannot_request_worktree_isolation() {
        let temp = tempfile::tempdir().unwrap();
        let repo = temp.path().join("repo");
        let root = repo.join(".claude").join("skills");
        let def = |isolation: &str| {
            format!(
                "---\nname: fixer\nkind: agent\ndescription: fixes\ntools: []\nturn-limit: 2\n\
                 isolation: {isolation}\n---\nFix it.\n"
            )
        };
        write_skill(&root, "fixer", &def("worktree"));
        let md = root.join("fixer").join("SKILL.md");
        let err = load_skill(&root.join("fixer"), &md, SkillSource::Project)
            .expect_err("project-local worktree isolation must be refused");
        assert!(err.contains("isolation: worktree"), "{err}");
        let reg = SkillRegistry::discover_for_project(std::slice::from_ref(&root), Some(&repo));
        assert!(reg.agent("fixer").is_none());
        assert!(
            reg.warnings()
                .iter()
                .any(|w| w.reason.contains("isolation: worktree")),
            "expected refusal warning: {:?}",
            reg.warnings()
        );

        assert!(load_skill(&root.join("fixer"), &md, SkillSource::User).is_ok());
        write_skill(&root, "fixer", &def("inherit"));
        assert!(load_skill(&root.join("fixer"), &md, SkillSource::Project).is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn fifo_skill_md_fails_fast_without_hanging() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("skills");
        let skill_dir = root.join("fifo-skill");
        fs::create_dir_all(&skill_dir).unwrap();
        let fifo = skill_dir.join("SKILL.md");
        let c_fifo = std::ffi::CString::new(fifo.as_os_str().as_encoded_bytes()).unwrap();
        // SAFETY: `c_fifo` is a valid NUL-terminated path string in a test tempdir.
        assert_eq!(unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) }, 0);

        let reg = SkillRegistry::discover(&[root]);
        assert!(reg.is_empty());
        assert!(
            reg.warnings()
                .iter()
                .any(|w| w.reason.contains("not a regular file")),
            "expected non-regular-file warning for FIFO SKILL.md, got: {:?}",
            reg.warnings()
        );
    }
}
