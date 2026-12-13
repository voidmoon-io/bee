//! Declarative trigger specification (`triggers/*.toml`, MOON-344).
//!
//! Policy-as-data (Constitution IV): every trigger defines its schedule or event source, a
//! bounded read-only Monty probe script with its own policy, cooldown/rate limits, and a wake
//! target (scenario or action policy + task) executed ONLY when the deterministic probe fires.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::scenario::Scenario;
use crate::tools::DEFAULT_TOOLS;

/// Maximum inner tool calls a single probe tick may make (matches codemode ceiling).
pub const MAX_PROBE_CALLS: u32 = 32;
/// Maximum Monty interpreter invocations per probe tick (matches codemode ceiling).
pub const MAX_PROBE_RUNS: u32 = 64;
/// Maximum wall-clock timeout (seconds) for one probe tick.
pub const MAX_PROBE_TIMEOUT_SECS: u64 = 300;
/// Maximum byte length for `next_state` or `payload` returned by a probe verdict.
pub const MAX_VERDICT_JSON_BYTES: usize = 64 * 1024;

/// Built-in tools permitted inside a deterministic `[probe]` script.
///
/// Strictly read-only / inspection tools — mutating file tools, shell execution, delegation, and
/// episode-terminal tools are refused in `[probe]`. Registered MCP tools from `probe.mcp_config`
/// (plus `mcp_list_tools` and `mcp_describe_tool`) are admitted separately via `ToolRegistry`.
pub const PROBE_ALLOWED_TOOLS: &[&str] = &[
    "read_file",
    "list_directory",
    "glob",
    "search",
    "web_fetch",
    "ast_grep",
    "symbols",
    "git_log",
    "receipt_get",
];

fn default_probe_tools() -> Vec<String> {
    vec![
        "read_file".into(),
        "list_directory".into(),
        "glob".into(),
        "search".into(),
    ]
}

fn default_probe_max_calls() -> u32 {
    16
}

fn default_probe_max_runs() -> u32 {
    32
}

fn default_probe_timeout_secs() -> u64 {
    30
}

fn default_max_wakes_per_window() -> u32 {
    10
}

fn default_rate_window_secs() -> u64 {
    3600
}

fn default_failure_alert_after() -> u32 {
    3
}

fn default_wake_turn_limit() -> u32 {
    20
}

fn default_wake_timeout_secs() -> u64 {
    300
}

/// Top-level declarative trigger file (`triggers/*.toml`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TriggerSpec {
    pub trigger: TriggerMeta,
    pub probe: ProbeSpec,
    pub wake: WakeSpec,
    /// Directory the trigger TOML was loaded from (for resolving relative paths). Not serialized.
    #[serde(skip)]
    pub base_dir: Option<PathBuf>,
}

/// Identity, schedule/event routing, and cooldown/alerting controls.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TriggerMeta {
    /// Stable identifier (`^[a-z0-9_-]+$`), also used as the `<untrusted-data source="trigger:<name>">` label
    /// and default state directory name.
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
    /// 5-field UTC cron expression (or `@hourly`/`@daily`/`@weekly`/`@monthly`).
    /// Mutually exclusive with `event`.
    #[serde(default)]
    pub schedule: Option<String>,
    /// Named event source (e.g. `github.release`, `ci.failed`).
    /// Mutually exclusive with `schedule`.
    #[serde(default)]
    pub event: Option<String>,
    /// Minimum seconds between wakes carrying the same `dedup_key` (0 disables cooldown).
    #[serde(default)]
    pub cooldown_secs: u64,
    /// Maximum agent wakes admitted inside `rate_window_secs`.
    #[serde(default = "default_max_wakes_per_window")]
    pub max_wakes_per_window: u32,
    /// Sliding rate-limit window in seconds (default 3600 = 1 hour).
    #[serde(default = "default_rate_window_secs")]
    pub rate_window_secs: u64,
    /// Consecutive probe failures before raising `failure_alert = true` (default 3).
    #[serde(default = "default_failure_alert_after")]
    pub failure_alert_after: u32,
}

/// Zero-LLM deterministic Monty `codemode` probe configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProbeSpec {
    /// Policy TOML governing the probe sandbox (must be read-only and within operator ceiling).
    pub policy: PathBuf,
    /// Inline probe script (TypeScript by default; set `language = "python"` for legacy Monty).
    /// Mutually exclusive with `script_path`.
    #[serde(default)]
    pub script: Option<String>,
    /// Path to a probe script file (resolved relative to trigger TOML; `.py` infers Python unless
    /// `language` is set). Mutually exclusive with `script`.
    #[serde(default)]
    pub script_path: Option<PathBuf>,
    /// Script runtime (`"ts"` / `"typescript"` default, or deprecated `"python"` / `"py"`).
    /// When omitted, `.py` `script_path` files infer Python and everything else uses TypeScript.
    #[serde(default)]
    pub language: Option<String>,
    /// Built-in read-only tools enabled for the probe (must be a subset of [`PROBE_ALLOWED_TOOLS`]).
    #[serde(default = "default_probe_tools")]
    pub tools: Vec<String>,
    /// Optional MCP configuration TOML exposing MCP servers to this probe (MOON-345).
    #[serde(default)]
    pub mcp_config: Option<PathBuf>,
    /// Optional working directory for the probe sandbox (defaults to current working directory).
    #[serde(default)]
    pub workdir: Option<PathBuf>,
    /// Maximum tool calls inside one probe tick (1..=32).
    #[serde(default = "default_probe_max_calls")]
    pub max_calls: u32,
    /// Maximum Monty worker invocations inside one probe tick (1..=64).
    #[serde(default = "default_probe_max_runs")]
    pub max_runs: u32,
    /// Wall-clock timeout in seconds for one probe tick (1..=300).
    #[serde(default = "default_probe_timeout_secs")]
    pub timeout_secs: u64,
}

/// Target agent or workflow configuration woken ONLY when the deterministic probe returns `wake = true`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WakeSpec {
    /// Declarative multi-stage workflow TOML (or directory containing `workflow.toml`) to run on
    /// wake (MOON-381). Mutually exclusive with `scenario` and inline `policy` + `task`.
    #[serde(default)]
    pub workflow: Option<PathBuf>,
    /// Scenario TOML to run on wake. Mutually exclusive with `workflow` and inline `policy` + `task`.
    #[serde(default)]
    pub scenario: Option<PathBuf>,
    /// Action policy TOML for an inline wake task (required when `scenario` is omitted).
    #[serde(default)]
    pub policy: Option<PathBuf>,
    /// Operator-authored base task prompt (required when `scenario` is omitted). Untrusted probe
    /// output is always appended in a nonced `<untrusted-data>` envelope, never interpolated raw.
    #[serde(default)]
    pub task: Option<String>,
    /// Optional system prompt for an inline wake task.
    #[serde(default)]
    pub system_prompt: Option<String>,
    /// Optional tool list for an inline wake task (defaults to [`DEFAULT_TOOLS`]).
    #[serde(default)]
    pub tools: Option<Vec<String>>,
    /// Optional MCP config TOML for an inline wake task.
    #[serde(default)]
    pub mcp_config: Option<PathBuf>,
    /// Turn limit for an inline wake task.
    #[serde(default = "default_wake_turn_limit")]
    pub turn_limit: u32,
    /// Wall-clock timeout (seconds) for an inline wake task.
    #[serde(default = "default_wake_timeout_secs")]
    pub timeout_secs: u64,
}

impl TriggerSpec {
    /// Parse a trigger spec from TOML text with optional `base_dir` for relative path resolution.
    pub fn from_toml(toml_text: &str, base_dir: Option<PathBuf>) -> Result<Self, String> {
        let mut spec: TriggerSpec =
            toml::from_str(toml_text).map_err(|e| format!("trigger parse error: {e}"))?;
        spec.base_dir = base_dir;
        Ok(spec)
    }

    /// Load a trigger spec from a `.toml` file on disk.
    pub fn from_path(path: &Path) -> Result<Self, String> {
        let content = std::fs::read_to_string(path)
            .map_err(|e| format!("cannot read trigger '{}': {e}", path.display()))?;
        let base_dir = path.parent().map(Path::to_path_buf);
        Self::from_toml(&content, base_dir)
    }

    /// Directory anchoring this trigger spec (resolved against the caller's cwd when relative).
    pub fn trigger_root(&self) -> PathBuf {
        let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
        match &self.base_dir {
            Some(base) if base.is_absolute() => base.clone(),
            Some(base) => cwd.join(base),
            None => cwd,
        }
    }

    /// Resolve a path relative to this trigger file's directory (absolute paths pass through).
    pub fn resolve_path(&self, path: &Path) -> PathBuf {
        if path.is_absolute() {
            path.to_path_buf()
        } else if let Some(base) = &self.base_dir {
            base.join(path)
        } else {
            path.to_path_buf()
        }
    }

    /// Resolve which bounded script runtime executes this probe (`TypeScript` by default;
    /// explicit `language = "python"` or a `.py` `script_path` selects the deprecated Monty fallback).
    pub fn probe_language(&self) -> Result<crate::script::ScriptLanguage, String> {
        if let Some(raw) = &self.probe.language {
            return crate::script::ScriptLanguage::parse(Some(raw));
        }
        if self
            .probe
            .script_path
            .as_deref()
            .and_then(|p| p.extension())
            .and_then(|e| e.to_str())
            .is_some_and(|ext| ext.eq_ignore_ascii_case("py"))
        {
            return Ok(crate::script::ScriptLanguage::Python);
        }
        Ok(crate::script::ScriptLanguage::TypeScript)
    }

    /// Load the probe's script source (inline or from `script_path`).
    pub fn load_probe_source(&self) -> Result<String, String> {
        self.load_probe_source_confined(false)
    }

    /// Load the probe's script source, confining `script_path` inside [`Self::trigger_root`]
    /// when `confined` is true (i.e. when a ceiling policy bounds the trigger).
    pub fn load_probe_source_confined(&self, confined: bool) -> Result<String, String> {
        match (&self.probe.script, &self.probe.script_path) {
            (Some(_), Some(_)) => {
                Err("probe must set either `script` or `script_path`, not both".into())
            }
            (None, None) => Err("probe requires either `script` or `script_path`".into()),
            (Some(inline), None) => Ok(inline.clone()),
            (None, Some(rel)) => {
                let path = if confined {
                    let root = self.trigger_root();
                    crate::workflow::validate::resolve_contained_path(
                        &root,
                        self.base_dir.as_deref().unwrap_or(&root),
                        rel,
                        "probe.script_path",
                    )?
                } else {
                    self.resolve_path(rel)
                };
                std::fs::read_to_string(&path)
                    .map_err(|e| format!("cannot read probe script '{}': {e}", path.display()))
            }
        }
    }

    /// Resolved path to the probe policy TOML.
    pub fn probe_policy_path(&self) -> PathBuf {
        self.resolve_path(&self.probe.policy)
    }

    /// Resolved path to the probe's optional MCP config TOML.
    pub fn probe_mcp_config_path(&self) -> Option<PathBuf> {
        self.probe
            .mcp_config
            .as_deref()
            .map(|p| self.resolve_path(p))
    }

    /// Resolved path to the optional `wake.workflow` target (MOON-381).
    pub fn wake_workflow_path(&self) -> Option<PathBuf> {
        self.wake.workflow.as_deref().map(|p| self.resolve_path(p))
    }

    /// Resolved path to the wake action policy TOML (directly from `wake.policy` or from
    /// `wake.scenario`'s `policy_path`).
    pub fn action_policy_path(&self) -> Result<PathBuf, String> {
        if self.wake.workflow.is_some() {
            return Err(
                "wake.workflow uses per-stage workflow policies, not a single action policy".into(),
            );
        }
        if let Some(scenario_rel) = &self.wake.scenario {
            let scenario_path = self.resolve_path(scenario_rel);
            let scenario = Scenario::from_path(&scenario_path)
                .map_err(|e| format!("wake scenario '{}' error: {e}", scenario_path.display()))?;
            return Ok(scenario.policy_path);
        }
        self.wake
            .policy
            .as_deref()
            .map(|p| self.resolve_path(p))
            .ok_or_else(|| "wake requires `workflow`, `scenario`, or `policy` + `task`".into())
    }

    /// Build the target [`Scenario`] for waking the agent, injecting `framed_wake_envelope`
    /// (already wrapped in a nonced `<untrusted-data>` tag) into the task prompt.
    pub fn build_wake_scenario(
        &self,
        framed_wake_envelope: &str,
        ceiling_policy_path: Option<PathBuf>,
    ) -> Result<Scenario, String> {
        if self.wake.workflow.is_some() {
            return Err("cannot build single wake scenario when `wake.workflow` is set".into());
        }
        let confined = ceiling_policy_path.is_some();
        let root = self.trigger_root();
        let base = self.base_dir.as_deref().unwrap_or(&root);
        if let Some(scenario_rel) = &self.wake.scenario {
            let scenario_path = if confined {
                crate::workflow::validate::resolve_contained_path(
                    &root,
                    base,
                    scenario_rel,
                    "wake.scenario",
                )?
            } else {
                self.resolve_path(scenario_rel)
            };
            let mut scenario = Scenario::from_path(&scenario_path)
                .map_err(|e| format!("wake scenario '{}' error: {e}", scenario_path.display()))?;
            if confined {
                if scenario.mcp.enabled || !scenario.mcp.servers.is_empty() {
                    return Err(format!(
                        "wake.scenario '{}' configures [mcp], which is not permitted under a \
                         ceiling policy: MCP servers run in the harness with host network and \
                         credential access",
                        scenario_path.display()
                    ));
                }
                for skill_root in &scenario.skills {
                    crate::workflow::validate::resolve_contained_skill_root(
                        &root,
                        &root,
                        skill_root,
                        "wake.scenario skills",
                    )?;
                }
                crate::workflow::validate::resolve_contained_path(
                    &root,
                    &root,
                    &scenario.policy_path,
                    "wake.scenario policy",
                )?;
            }
            scenario.task = format!("{}\n\n{}", scenario.task, framed_wake_envelope);
            if ceiling_policy_path.is_some() {
                scenario.ceiling_policy_path = ceiling_policy_path;
            }
            return Ok(scenario);
        }
        let policy_rel = self
            .wake
            .policy
            .as_deref()
            .ok_or_else(|| "wake requires `policy` when `scenario` is not set".to_string())?;
        let policy_path = if confined {
            crate::workflow::validate::resolve_contained_path(
                &root,
                base,
                policy_rel,
                "wake.policy",
            )?
        } else {
            self.resolve_path(policy_rel)
        };
        let base_task = self
            .wake
            .task
            .as_deref()
            .filter(|t| !t.trim().is_empty())
            .ok_or_else(|| {
                "wake requires non-empty `task` when `scenario` is not set".to_string()
            })?;
        let mcp = match &self.wake.mcp_config {
            Some(_) if confined => {
                return Err(
                    "wake.mcp_config is not permitted under a ceiling policy: MCP servers run \
                     in the harness with host network and credential access"
                        .into(),
                );
            }
            Some(p) => crate::mcp::McpPolicy::from_path(&self.resolve_path(p))
                .map_err(|e| format!("wake mcp_config error: {e}"))?,
            None => crate::mcp::McpPolicy::default(),
        };
        let tools = self
            .wake
            .tools
            .clone()
            .unwrap_or_else(|| DEFAULT_TOOLS.iter().map(|s| (*s).to_string()).collect());
        Ok(Scenario {
            id: format!("trigger:{}", self.trigger.name),
            policy_path,
            system_prompt: self.wake.system_prompt.clone().unwrap_or_else(|| {
                "You are a sandboxed agent woken by a deterministic trigger. Inspect the \
                 untrusted trigger payload carefully, verify facts with your tools, carry out \
                 the operator's task, and finish cleanly."
                    .into()
            }),
            task: format!("{base_task}\n\n{framed_wake_envelope}"),
            turn_limit: self.wake.turn_limit,
            timeout_secs: self.wake.timeout_secs,
            tools,
            mode: Default::default(),
            workdir: Default::default(),
            mcp,
            skills: vec![],
            ceiling_policy_path,
            security: Default::default(),
            context: Default::default(),
            stuck: Default::default(),
            lease_turns: None,
            required_tools: Vec::new(),
            exit_prompt: None,
            finish: true,
        })
    }
}
