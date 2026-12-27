//! What an entry point knows before a session starts (024 data-model `SessionSpec`).
//!
//! Every entry point — the headless episode, the REPL and TUI, the batch runners, the test harness —
//! fills one of these in and hands it to [`super::build`]. Nothing about *how* a session is assembled
//! lives in an entry point any more; what differs between them is only what they put here.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

use bee_core::Policy;

use crate::operator::Operator;
use crate::provider::Model;

/// The operator's secondary models (`[providers.<alias>]`), built before the session starts.
#[derive(Clone, Default)]
pub struct Models {
    /// Every configured profile, by alias. A subagent selects one with `model: <alias>`.
    pub profiles: BTreeMap<String, Arc<dyn Model>>,
    /// The aliases `ask_model` may send evidence excerpts to (`[ask_model] models`). Each must name a
    /// profile; an alias without one is dropped, never asked.
    pub ask: Vec<String>,
}

impl std::fmt::Debug for Models {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Models")
            .field("profiles", &self.profiles.keys().collect::<Vec<_>>())
            .field("ask", &self.ask)
            .finish()
    }
}

impl Models {
    /// The profiles `ask_model` may ask, in the operator's order.
    pub fn askable(&self) -> Vec<(String, Arc<dyn Model>)> {
        self.ask
            .iter()
            .filter_map(|a| self.profiles.get(a).map(|m| (a.clone(), m.clone())))
            .collect()
    }
}

/// Which entry point a session serves. It selects refusals and labels, never behaviour (FR-007).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryPoint {
    /// `bee run`: one headless episode.
    Headless,
    /// `bee repl`: the full-screen TUI.
    Tui,
    /// `bee run --batch`. `concurrent` batches share one engine and cannot run every part (FR-008).
    Batch { concurrent: bool },
    /// One session of `bee acp` (026): a client thread, several to a process, sharing its engine.
    /// Its `label` is the ACP session id, which names its scope.
    Acp,
}

/// What the session's tools run under, decided once, before the builder runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Enforcement {
    /// A kernel-enforced scope (BPF-LSM).
    Kernel,
    /// Unprivileged Linux Landlock + seccomp enforcement (no BPF-LSM or root required).
    Landlock,
    /// Experimental macOS Seatbelt (`/usr/bin/sandbox-exec`) enforcement.
    Seatbelt,
    /// Hardened, credential-stripped host processes, with no kernel scope.
    Host,
}

impl Enforcement {
    /// The [`bee_userspace::SandboxBackend`] corresponding to this enforcement mode.
    pub const fn backend(self) -> bee_userspace::SandboxBackend {
        match self {
            Self::Kernel => bee_userspace::SandboxBackend::Ebpf,
            Self::Landlock => bee_userspace::SandboxBackend::Landlock,
            Self::Seatbelt => bee_userspace::SandboxBackend::Seatbelt,
            Self::Host => bee_userspace::SandboxBackend::Host,
        }
    }

    pub const fn as_str(self) -> &'static str {
        self.backend().as_str()
    }
}

/// Everything [`super::build`] needs.
pub struct SessionSpec {
    pub entry: EntryPoint,
    /// A short name for the session — a scenario id, `repl` — used in scope and session ids.
    pub label: String,
    /// The policy the scope is compiled from, before skill grants widen it. `None`: no policy, so no
    /// grants and no escalation base beyond an empty policy.
    pub policy: Option<Policy>,
    /// The ceiling grants are bounded by. `None`: the policy is its own ceiling, which also turns off
    /// widening on a kernel denial or proxy refusal.
    pub ceiling: Option<Policy>,
    pub enforcement: Enforcement,
    /// The tools asked for, by name.
    pub tools: Vec<String>,
    /// The planted CTF flag, which `submit_flag` checks against.
    pub ctf_flag: Option<String>,
    /// Where skills are discovered, in precedence order.
    pub skill_roots: Vec<PathBuf>,
    /// MCP servers to connect.
    pub mcp: crate::mcp::McpPolicy,
    /// Where findings are recorded and how a granted scanner runs.
    pub security: crate::security::SecurityConfig,
    /// Operator-configured telemetry backends (`[siem]` in User configuration, MOON-360 / MOON-361).
    pub siem: crate::siem_config::SiemConfig,
    /// The project root: where the interception store lives.
    pub workdir: PathBuf,
    /// The base system prompt. The builder adds the notes for the tools the session holds.
    pub system_prompt: String,
    /// Whether to discover operator/repository `AGENTS.md` (`CLAUDE.md` fallback) into the Preamble.
    pub project_guidance: bool,
    /// Environment variables tool children must not inherit.
    pub strip_env: Vec<String>,
    /// `--http-scope-advisory`: accept interception the kernel does not back.
    pub http_scope_advisory: bool,
    /// `--siem-scope-advisory`: accept SIEM worker confinement the kernel does not back.
    pub siem_scope_advisory: bool,
    /// The lifetime of grants made mid-session, in model turns. `None`: the rest of the session.
    pub lease_turns: Option<u32>,
    /// Who decides a grant request, and where every decision is recorded (FR-001). The only thing
    /// an autonomous and an interactive session differ by.
    pub operator: Operator,
    /// A sandbox the entry point built itself — the concurrent runner's scopes share one engine and one
    /// audit ring, which the builder cannot create per session. `None`: the builder builds it.
    pub prebuilt_sandbox: Option<crate::sandbox::Sandbox>,
    /// The operator's secondary models: subagent `model:` profiles and `ask_model`'s allowlist.
    pub models: Models,
    /// Configured lifecycle hooks (`[[hooks.deny]]` and operator-only `[[hooks.commands]]`).
    /// Built and installed once inside [`super::build`] so every entry point enforces them alike.
    pub hooks: crate::hooks::HooksConfig,
}

/// What the builder otherwise takes from the running system. Every entry point uses the defaults;
/// only a host test replaces them, through `build_with` (`test-support`, 024 T048).
#[derive(Default)]
#[cfg_attr(not(any(feature = "intercept", feature = "wire")), allow(dead_code))]
pub(crate) struct SystemParts {
    /// The binary run as `bee proxy-worker`. `None`: this process's own — which a test binary is not.
    pub(crate) worker_exe: Option<PathBuf>,
    /// Host names `[policy.http]` and the proxy worker resolve before asking the system.
    pub(crate) hosts: Vec<(String, std::net::IpAddr)>,
    /// The engine the session's scopes are created on. `None`: the session starts its own. A process
    /// serving several sessions (`bee acp`) shares one, so it attaches one eBPF object (026 R3).
    #[cfg(feature = "enforce")]
    pub(crate) supervisor: Option<crate::supervisor::Supervisor>,
}

impl SystemParts {
    /// True when nothing replaces what a test would: the worker binary and host names. A shared
    /// supervisor is not a test seam and does not count.
    pub(crate) fn is_default(&self) -> bool {
        self.worker_exe.is_none() && self.hosts.is_empty()
    }
}

/// Why a session could not be built. Every refusal happens before a scope exists or a child runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuildError(pub String);

impl std::fmt::Display for BuildError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for BuildError {}

/// Refuse a combination this entry point cannot provide, naming it (FR-008, contracts/session-builder.md).
/// A configured part is never silently left out.
pub fn refuse_unsupported(spec: &SessionSpec) -> Result<(), BuildError> {
    if let EntryPoint::Batch { concurrent: true } = spec.entry {
        let unsupported = "not supported in concurrent batches (see 018-subagent-scopes)";
        if spec.mcp.enabled && !spec.mcp.servers.is_empty() {
            return Err(BuildError(format!("MCP servers are {unsupported}")));
        }
        if spec
            .policy
            .as_ref()
            .and_then(|p| p.http.as_ref())
            .is_some_and(|h| h.is_active())
        {
            return Err(BuildError(format!(
                "[policy.http] interception is {unsupported}"
            )));
        }
        // Skill directories widen the policy, and a concurrent batch compiles each scope before the
        // session is built.
        if !spec.skill_roots.is_empty() {
            return Err(BuildError(format!("skills are {unsupported}")));
        }
    }
    if spec.mcp.enabled && !cfg!(feature = "mcp") {
        return Err(BuildError(
            "MCP servers are configured, but bee was built without --features mcp".into(),
        ));
    }
    if spec
        .policy
        .as_ref()
        .and_then(|p| p.wire.as_ref())
        .is_some_and(|w| w.is_active())
        && !cfg!(feature = "wire")
    {
        return Err(BuildError(
            "[policy.wire] is configured, but bee was built without --features wire".into(),
        ));
    }
    if spec.enforcement == Enforcement::Kernel && !cfg!(feature = "enforce") {
        return Err(BuildError(
            "kernel enforcement was asked for, but this bee was built without --features enforce"
                .into(),
        ));
    }
    if spec.enforcement == Enforcement::Landlock {
        if !cfg!(target_os = "linux") {
            return Err(BuildError(
                "Landlock enforcement is only supported on Linux".into(),
            ));
        }
        if spec.policy.is_none() {
            return Err(BuildError(
                "Landlock enforcement requires a policy (--policy <FILE> or [policy] path)".into(),
            ));
        }
    }
    if spec.enforcement == Enforcement::Seatbelt {
        if !cfg!(target_os = "macos") {
            return Err(BuildError(
                "Seatbelt enforcement is only supported on macOS (fail-closed; never downgrades)"
                    .into(),
            ));
        }
        if spec.policy.is_none() {
            return Err(BuildError(
                "Seatbelt enforcement requires a policy (--policy <FILE> or [policy] path)".into(),
            ));
        }
    }
    Ok(())
}
