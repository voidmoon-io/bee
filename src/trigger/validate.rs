//! Static offline validation for declarative trigger specs (MOON-344).
//!
//! Validates cron/event syntax, read-only probe tool bounds, PsychoScript script compilation, MCP config,
//! and static policy compilation + ceiling attenuation (`probe_policy ⊆ ceiling` and
//! `action_policy ⊆ ceiling`) without executing the probe or touching kernel state.
//!
//! # What "read-only probe" means
//!
//! A probe runs unattended on every tick, so it must not change anything. Three things hold that:
//!
//! - **Built-in tools** are limited to [`PROBE_ALLOWED_TOOLS`], all of them reads.
//! - **Filesystem**: the effective probe policy (after ceiling attenuation) must deny every
//!   write. See [`check_probe_policy_read_only`].
//! - **MCP tools** are whatever the server implements, so each server in `probe.mcp_config` must
//!   name the tools the probe may call in `allowed_tools`. See [`load_probe_mcp_policy`].
//! - **HTTP**: a `[policy.http]` section may list only the safe request methods (`GET`, `HEAD`,
//!   `OPTIONS`); a method that changes state on the far side is refused.
//!
//! The policy and MCP checks run again on every tick, not only at validation: the files can
//! change under a long-running `bee trigger watch`.
//!
//! `[policy.exec]` and `[policy.network]` are not required to be closed. A probe legitimately
//! starts helper processes (`git_log`, `search`, stdio MCP servers) and reaches the network
//! (`web_fetch`, remote MCP servers), and this policy model has no way to write "none" short of a
//! placeholder entry. With writes denied, an unrestricted list cannot change local state; what it
//! leaves open is which binaries run and which hosts are reached. Validation reports an empty
//! list as a warning, and an operator ceiling still bounds both.
//!
//! None of the policy checks apply under `--host`: no sandbox is installed there, so the policy
//! is never loaded and the probe is confined by the tool and MCP allowlists alone.

use std::path::{Path, PathBuf};

use bee_core::policy::DEFAULT_HTTP_METHODS;
use bee_core::{Access, Mode, Policy};
use bee_userspace::SystemResolver;
use serde::Serialize;

use crate::workflow::validate::{resolve_contained_path, resolve_contained_skill_root};

use super::cron::CronSchedule;
use super::spec::{
    TriggerSpec, MAX_PROBE_CALLS, MAX_PROBE_RUNS, MAX_PROBE_TIMEOUT_SECS, PROBE_ALLOWED_TOOLS,
};

/// Where a trigger's probe runs, and what `:project_root` means in its policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeDirs {
    /// Working directory the probe's tools start in.
    pub workdir: PathBuf,
    /// Directory `:project_root` resolves to in the probe's policy.
    pub policy_root: PathBuf,
}

/// Resolve a trigger probe's tool working directory and policy `:project_root`.
///
/// Under a ceiling policy (`has_ceiling = true`), the trigger spec is bounded to its own root
/// directory (`spec.trigger_root()`): `probe.workdir` must resolve (symlinks and `..` included)
/// inside that root, and `:project_root` stays pinned to the trigger root so the trigger cannot
/// shift `:project_root` to `/` or another host directory.
pub fn resolve_probe_dirs(spec: &TriggerSpec, has_ceiling: bool) -> Result<ProbeDirs, String> {
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    if !has_ceiling {
        let workdir = spec
            .probe
            .workdir
            .as_deref()
            .map(|p| spec.resolve_path(p))
            .unwrap_or(cwd);
        return Ok(ProbeDirs {
            policy_root: workdir.clone(),
            workdir,
        });
    }
    let trigger_root = spec.trigger_root();
    let root = trigger_root.canonicalize().map_err(|e| {
        format!(
            "cannot resolve trigger root '{}': {e}",
            trigger_root.display()
        )
    })?;
    let base = spec.base_dir.as_deref().unwrap_or(&root);
    let workdir = match spec.probe.workdir.as_deref() {
        Some(p) => resolve_contained_path(&root, base, p, "probe.workdir")?,
        None => cwd,
    };
    Ok(ProbeDirs {
        workdir,
        policy_root: root,
    })
}

/// Options controlling static validation.
#[derive(Debug, Clone, Default)]
pub struct ValidateOptions {
    /// If true, skip compiling `probe.policy` and `action_policy` against the local host
    /// resolver (useful for host-mode tests that use placeholder policy paths like `/dev/null`).
    pub skip_policy_compile: bool,
}

/// Summary returned when a trigger spec passes all static validation checks.
#[derive(Debug, Clone, Serialize)]
pub struct ValidationReport {
    pub name: String,
    pub mode: String,
    pub probe_policy_name: Option<String>,
    pub action_policy_name: Option<String>,
    pub attenuated_against_ceiling: bool,
    /// Offline validation report for `wake.workflow`, when configured (MOON-381).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workflow: Option<crate::workflow::WorkflowValidationReport>,
    /// Things that are allowed but that the operator should know about (an unrestricted probe
    /// exec or network list, a probe policy that `--host` leaves unenforced).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

/// Validate a trigger TOML file at `path`, optionally proving both `probe.policy` and the wake
/// action policy (or every stage policy in `wake.workflow`) are subsets of `ceiling_path`.
pub fn validate_trigger_file(
    path: &Path,
    ceiling_path: Option<&Path>,
    opts: &ValidateOptions,
) -> Result<ValidationReport, Vec<String>> {
    let spec = TriggerSpec::from_path(path).map_err(|e| vec![e])?;
    let ceiling = match ceiling_path {
        Some(p) => Some(
            Policy::from_path(p)
                .map_err(|e| vec![format!("ceiling policy '{}' error: {e}", p.display())])?,
        ),
        None => None,
    };
    validate_trigger_inner(&spec, ceiling.as_ref(), ceiling_path, opts)
}

/// Validate an already-parsed [`TriggerSpec`] against an optional operator `ceiling` policy.
pub fn validate_trigger(
    spec: &TriggerSpec,
    ceiling: Option<&Policy>,
    opts: &ValidateOptions,
) -> Result<ValidationReport, Vec<String>> {
    validate_trigger_inner(spec, ceiling, None, opts)
}

fn validate_trigger_inner(
    spec: &TriggerSpec,
    ceiling: Option<&Policy>,
    ceiling_path: Option<&Path>,
    opts: &ValidateOptions,
) -> Result<ValidationReport, Vec<String>> {
    let mut errors = Vec::new();
    let mut warnings = Vec::new();

    // 1. Trigger identity.
    if spec.trigger.name.is_empty()
        || !spec
            .trigger
            .name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-')
    {
        errors.push(format!(
            "trigger.name '{}' must be non-empty and match [a-z0-9_-]",
            spec.trigger.name
        ));
    }

    // 2. Schedule OR event (exactly one).
    let mode = match (&spec.trigger.schedule, &spec.trigger.event) {
        (Some(_), Some(_)) => {
            errors.push("trigger must set either `schedule` or `event`, not both".into());
            "invalid".into()
        }
        (None, None) => {
            errors.push("trigger requires either `schedule` (cron) or `event`".into());
            "invalid".into()
        }
        (Some(cron_expr), None) => {
            if let Err(e) = CronSchedule::parse(cron_expr) {
                errors.push(e);
            }
            format!("cron:{cron_expr}")
        }
        (None, Some(event_name)) => {
            if event_name.trim().is_empty()
                || !event_name
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | ':' | '/'))
            {
                errors.push(format!(
                    "trigger.event '{event_name}' must be non-empty and match [a-zA-Z0-9._:/-]"
                ));
            }
            format!("event:{event_name}")
        }
    };

    // 3. Cooldown, rate-limit, failure alert, and probe resource bounds.
    if spec.trigger.max_wakes_per_window == 0 {
        errors.push("trigger.max_wakes_per_window must be >= 1".into());
    }
    if spec.trigger.rate_window_secs == 0 {
        errors.push("trigger.rate_window_secs must be >= 1".into());
    }
    if spec.trigger.failure_alert_after == 0 {
        errors.push("trigger.failure_alert_after must be >= 1".into());
    }
    if spec.probe.max_calls == 0 || spec.probe.max_calls > MAX_PROBE_CALLS {
        errors.push(format!(
            "probe.max_calls ({}) must be in 1..={MAX_PROBE_CALLS}",
            spec.probe.max_calls
        ));
    }
    if spec.probe.max_runs == 0 || spec.probe.max_runs > MAX_PROBE_RUNS {
        errors.push(format!(
            "probe.max_runs ({}) must be in 1..={MAX_PROBE_RUNS}",
            spec.probe.max_runs
        ));
    }
    if spec.probe.timeout_secs == 0 || spec.probe.timeout_secs > MAX_PROBE_TIMEOUT_SECS {
        errors.push(format!(
            "probe.timeout_secs ({}) must be in 1..={MAX_PROBE_TIMEOUT_SECS}",
            spec.probe.timeout_secs
        ));
    }

    // 4. Probe tool allowlist: strictly read-only built-in tools.
    for tool in &spec.probe.tools {
        if !PROBE_ALLOWED_TOOLS.contains(&tool.as_str()) {
            errors.push(format!(
                "probe tool '{tool}' is not permitted in deterministic probes (allowed built-in read-only tools: {})",
                PROBE_ALLOWED_TOOLS.join(", ")
            ));
        }
    }

    let confined = ceiling.is_some();
    let trigger_root = spec.trigger_root();
    let trigger_base = spec.base_dir.as_deref().unwrap_or(&trigger_root);

    // 5. Probe script language & syntax compilation (zero execution).
    match (
        spec.probe_language(),
        spec.load_probe_source_confined(confined),
    ) {
        (Ok(lang), Ok(source)) => {
            if let Err(e) = crate::script::compile_check(lang, &source) {
                errors.push(format!("probe script compile error: {e}"));
            }
        }
        (Err(e), Ok(_)) => errors.push(format!("probe.language error: {e}")),
        (Ok(_), Err(e)) => errors.push(e),
        (Err(e1), Err(e2)) => {
            errors.push(format!("probe.language error: {e1}"));
            errors.push(e2);
        }
    }

    // 5b. Probe working directory & `:project_root` containment under a ceiling policy.
    let probe_dirs = match resolve_probe_dirs(spec, confined) {
        Ok(dirs) => Some(dirs),
        Err(e) => {
            errors.push(e);
            None
        }
    };

    // 6. Optional probe MCP config validation. Under a ceiling policy, untrusted triggers must
    //    not declare MCP servers (remote MCP connects from the unsandboxed host harness with
    //    arbitrary `token_env` / OAuth credentials outside `[policy.network]`).
    if let Some(mcp_path) = spec.probe_mcp_config_path() {
        if confined {
            errors.push(
                "probe.mcp_config is not permitted under a ceiling policy: \
                 MCP servers run in the harness with host network and credential access"
                    .into(),
            );
        } else {
            match crate::mcp::McpPolicy::from_path(&mcp_path) {
                Ok(mcp) => errors.extend(probe_mcp_allowlist_errors(&mcp_path, &mcp)),
                Err(e) => errors.push(format!(
                    "probe.mcp_config '{}' error: {e}",
                    mcp_path.display()
                )),
            }
        }
    }

    // 7. Wake target structure validation (MOON-381: `workflow` is mutually exclusive with
    //    `scenario` and inline `policy` + `task`).
    let mut workflow_report: Option<crate::workflow::WorkflowValidationReport> = None;
    if let Some(wf_rel) = spec.wake.workflow.as_deref() {
        let has_conflicting = spec.wake.scenario.is_some()
            || spec.wake.policy.is_some()
            || spec.wake.task.is_some()
            || spec.wake.system_prompt.is_some()
            || spec.wake.tools.is_some()
            || spec.wake.mcp_config.is_some();
        if has_conflicting {
            errors.push(
                "wake cannot combine `workflow` with `scenario` or inline wake fields (`policy`, `task`, `system_prompt`, `tools`, `mcp_config`)"
                    .into(),
            );
        } else {
            let wf_path = if confined {
                match resolve_contained_path(&trigger_root, trigger_base, wf_rel, "wake.workflow") {
                    Ok(p) => Some(p),
                    Err(e) => {
                        errors.push(e);
                        None
                    }
                }
            } else {
                Some(spec.resolve_path(wf_rel))
            };
            if let Some(wf_path) = wf_path {
                let wf_opts = crate::workflow::ValidateOptions {
                    skip_policy_compile: opts.skip_policy_compile,
                };
                let wf_res = if ceiling_path.is_some() || ceiling.is_none() {
                    crate::workflow::validate_workflow_file(&wf_path, ceiling_path, &wf_opts)
                        .map(|(wf_spec, _, r)| (wf_spec, r))
                } else {
                    match bee_core::workflow::WorkflowSpec::from_path(&wf_path) {
                        Ok((wf_spec, wf_dir)) => {
                            crate::workflow::validate_workflow(&wf_spec, &wf_dir, ceiling, &wf_opts)
                                .map(|r| (wf_spec, r))
                        }
                        Err(e) => Err(vec![e.to_string()]),
                    }
                };
                match wf_res {
                    Ok((wf_spec, r)) => {
                        // A trigger wake passes no workflow inputs, so an input the workflow insists
                        // on can never be supplied and every wake would fail.
                        for (name, input) in &wf_spec.inputs {
                            if input.required && input.default.is_none() {
                                errors.push(format!(
                                    "wake.workflow '{}' requires input '{name}', which has no default; a trigger wake cannot supply workflow inputs",
                                    wf_path.display()
                                ));
                            }
                        }
                        workflow_report = Some(r);
                    }
                    Err(wf_errs) => {
                        for e in wf_errs {
                            errors
                                .push(format!("wake.workflow '{}' error: {e}", wf_path.display()));
                        }
                    }
                }
            }
        }
    } else {
        match (&spec.wake.scenario, &spec.wake.policy, &spec.wake.task) {
            (Some(_), Some(_), _) | (Some(_), _, Some(_)) => {
                errors.push("wake cannot combine `scenario` with inline `policy` or `task`".into());
            }
            (None, None, _) => {
                errors.push(
                    "wake requires `workflow`, `scenario`, or both `policy` and `task`".into(),
                );
            }
            (None, Some(_), None) => {
                errors.push("wake requires `task` when `scenario` is not set".into());
            }
            (None, Some(_), Some(task)) if task.trim().is_empty() => {
                errors.push("wake.task must not be empty".into());
            }
            _ => {}
        }
        if let Some(wake_tools) = &spec.wake.tools {
            for tool in wake_tools {
                if !crate::tools::is_known_tool(tool) {
                    errors.push(format!("wake.tools contains unknown tool '{tool}'"));
                }
            }
        }
        if let Some(mcp_rel) = &spec.wake.mcp_config {
            if confined {
                errors.push(
                    "wake.mcp_config is not permitted under a ceiling policy: \
                     MCP servers run in the harness with host network and credential access"
                        .into(),
                );
            } else {
                let mcp_path = spec.resolve_path(mcp_rel);
                if let Err(e) = crate::mcp::McpPolicy::from_path(&mcp_path) {
                    errors.push(format!(
                        "wake.mcp_config '{}' error: {e}",
                        mcp_path.display()
                    ));
                }
            }
        }
        if confined {
            if let Some(scenario_rel) = &spec.wake.scenario {
                match resolve_contained_path(
                    &trigger_root,
                    trigger_base,
                    scenario_rel,
                    "wake.scenario",
                ) {
                    Ok(scenario_path) => match crate::scenario::Scenario::from_path(&scenario_path)
                    {
                        Ok(scenario) => {
                            if scenario.mcp.enabled || !scenario.mcp.servers.is_empty() {
                                errors.push(format!(
                                    "wake.scenario '{}' configures [mcp], which is not permitted \
                                     under a ceiling policy: MCP servers run in the harness with \
                                     host network and credential access",
                                    scenario_path.display()
                                ));
                            }
                            for skill_root in &scenario.skills {
                                if let Err(e) = resolve_contained_skill_root(
                                    &trigger_root,
                                    &trigger_root,
                                    skill_root,
                                    "wake.scenario skills",
                                ) {
                                    errors.push(e);
                                }
                            }
                            if !opts.skip_policy_compile {
                                if let Err(e) = resolve_contained_path(
                                    &trigger_root,
                                    &trigger_root,
                                    &scenario.policy_path,
                                    "wake.scenario policy",
                                ) {
                                    errors.push(e);
                                }
                            }
                        }
                        Err(e) => errors.push(format!(
                            "wake.scenario '{}' error: {e}",
                            scenario_path.display()
                        )),
                    },
                    Err(e) => errors.push(e),
                }
            }
        }
    }

    // 8. Policy loading, read-only probe invariant, ceiling attenuation (`probe_policy ⊆ ceiling`
    //    and `action_policy ⊆ ceiling`, or every workflow stage's `stage_policy ⊆ ceiling`), and
    //    static policy compilation (zero kernel state touched).
    let mut probe_policy_name = None;
    let mut action_policy_name = None;
    if !opts.skip_policy_compile {
        let resolver = match &probe_dirs {
            Some(dirs) => SystemResolver::with_root(&dirs.policy_root)
                .unwrap_or_else(|_| SystemResolver::current()),
            None => SystemResolver::current(),
        };
        let probe_path = if confined {
            match resolve_contained_path(
                &trigger_root,
                trigger_base,
                &spec.probe.policy,
                "probe.policy",
            ) {
                Ok(p) => Some(p),
                Err(e) => {
                    errors.push(e);
                    None
                }
            }
        } else {
            Some(spec.probe_policy_path())
        };
        if let Some(probe_path) = probe_path {
            match load_and_check_policy("probe.policy", &probe_path, ceiling, &resolver, true) {
                Ok((name, warns)) => {
                    probe_policy_name = Some(name);
                    warnings.extend(warns);
                }
                Err(errs) => errors.extend(errs),
            }
        }
        if spec.wake.workflow.is_none() {
            let action_path = if confined && spec.wake.scenario.is_none() {
                match spec.wake.policy.as_deref() {
                    Some(rel) => {
                        resolve_contained_path(&trigger_root, trigger_base, rel, "wake.policy")
                    }
                    None => spec.action_policy_path(),
                }
            } else {
                spec.action_policy_path()
            };
            match action_path {
                Ok(action_path) => {
                    match load_and_check_policy(
                        "wake.policy",
                        &action_path,
                        ceiling,
                        &resolver,
                        false,
                    ) {
                        Ok((name, _)) => action_policy_name = Some(name),
                        Err(errs) => errors.extend(errs),
                    }
                }
                Err(e) => errors.push(e),
            }
        }
    } else {
        warnings.push(
            "host mode: probe.policy is not loaded or enforced; the probe is confined only by its tool and MCP allowlists"
                .into(),
        );
    }

    if errors.is_empty() {
        Ok(ValidationReport {
            name: spec.trigger.name.clone(),
            mode,
            probe_policy_name,
            action_policy_name,
            attenuated_against_ceiling: ceiling.is_some(),
            workflow: workflow_report,
            warnings,
        })
    } else {
        Err(errors)
    }
}

/// Names of the servers in a probe's MCP config that would expose every tool they implement.
fn probe_mcp_servers_without_allowlist(mcp: &crate::mcp::McpPolicy) -> Vec<&str> {
    if !mcp.enabled {
        return Vec::new();
    }
    mcp.servers
        .iter()
        .filter(|s| {
            s.allowed_tools
                .as_ref()
                .is_none_or(|tools| tools.is_empty())
        })
        .map(|s| s.name.as_str())
        .collect()
}

fn probe_mcp_allowlist_errors(mcp_path: &Path, mcp: &crate::mcp::McpPolicy) -> Vec<String> {
    probe_mcp_servers_without_allowlist(mcp)
        .into_iter()
        .map(|server| {
            format!(
                "probe.mcp_config '{}': server '{server}' must set `allowed_tools`; a probe may call every tool its MCP servers expose, so name the read-only ones it needs",
                mcp_path.display()
            )
        })
        .collect()
}

/// Load the MCP policy a probe session runs with, as a tick must: `probe.mcp_config` when set
/// (the default, MCP-less policy otherwise), refused unless every server names its
/// `allowed_tools`. Validation makes the same check, but a tick cannot rely on it: the file may
/// have changed since a long-running `bee trigger watch` validated it.
pub fn load_probe_mcp_policy(spec: &TriggerSpec) -> Result<crate::mcp::McpPolicy, String> {
    load_probe_mcp_policy_confined(spec, false)
}

/// [`load_probe_mcp_policy`] with ceiling confinement: refuses any `probe.mcp_config` when
/// `has_ceiling` is true, so a long-running `watch` cannot pick up an untrusted MCP config.
pub fn load_probe_mcp_policy_confined(
    spec: &TriggerSpec,
    has_ceiling: bool,
) -> Result<crate::mcp::McpPolicy, String> {
    let Some(path) = spec.probe_mcp_config_path() else {
        return Ok(crate::mcp::McpPolicy::default());
    };
    if has_ceiling {
        return Err("probe.mcp_config is not permitted under a ceiling policy: \
             MCP servers run in the harness with host network and credential access"
            .into());
    }
    let mcp = crate::mcp::McpPolicy::from_path(&path)
        .map_err(|e| format!("probe mcp_config error: {e}"))?;
    let errors = probe_mcp_allowlist_errors(&path, &mcp);
    if errors.is_empty() {
        Ok(mcp)
    } else {
        Err(errors.join("; "))
    }
}

/// Check that `policy`, as it will be installed, denies every filesystem write and every
/// state-changing HTTP method.
///
/// Having no `write` rule is not enough in this policy model. A scope denies writes to paths no
/// rule matches only when it has a write rule or sets `defaults.deny_unmatched_writes`, so a
/// policy with read rules alone, or with no rules, leaves the filesystem writable. And
/// `mode = "observe"` audits a denied operation instead of blocking it. An accepted probe policy
/// therefore has `mode = "enforce"`, sets `defaults.deny_unmatched_writes`, and grants no write.
///
/// `[policy.http]` forwards only the safe methods unless `methods` widens it. A probe policy
/// that lists any other method (`POST`, `PUT`, `PATCH`, `DELETE`, ...) lets the probe change
/// state on the hosts it may reach, so it is refused too.
///
/// Pass the effective policy: attenuation can add rules the file does not show (a policy with no
/// filesystem rules inherits its ceiling's, write rules included).
pub fn check_probe_policy_read_only(policy: &Policy) -> Result<(), Vec<String>> {
    let mut errs = Vec::new();
    if policy.mode != Mode::Enforce {
        errs.push(
            "must set mode = \"enforce\": observe mode audits writes instead of blocking them"
                .to_string(),
        );
    }
    let write_paths: Vec<&str> = policy
        .filesystem
        .iter()
        .filter_map(|(p, access)| (*access == Access::Write).then_some(p.as_str()))
        .collect();
    if !write_paths.is_empty() {
        errs.push(format!(
            "must be read-only, but grants filesystem write access to: {}",
            write_paths.join(", ")
        ));
    } else if !policy.defaults.deny_unmatched_writes {
        errs.push(
            "must set `deny_unmatched_writes = true` under [policy.defaults]: without it, writes to any path no rule matches are allowed"
                .to_string(),
        );
    }
    if let Some(http) = &policy.http {
        let unsafe_methods: Vec<String> = http
            .methods()
            .iter()
            .filter(|m| !DEFAULT_HTTP_METHODS.contains(&m.as_str()))
            .map(|m| m.to_string())
            .collect();
        if !unsafe_methods.is_empty() {
            errs.push(format!(
                "must be read-only, but [policy.http] allows state-changing request methods: {} (a probe may use only {})",
                unsafe_methods.join(", "),
                DEFAULT_HTTP_METHODS.join(", ")
            ));
        }
    }
    if errs.is_empty() {
        Ok(())
    } else {
        Err(errs)
    }
}

/// What a read-only probe policy still leaves open, for the operator to see.
fn probe_policy_warnings(label: &str, path: &Path, policy: &Policy) -> Vec<String> {
    let mut warnings = Vec::new();
    if policy.exec.allow.is_empty() {
        warnings.push(format!(
            "{label} '{}' has no [policy.exec] allowlist: processes started by probe tools or probe MCP servers may run any binary",
            path.display()
        ));
    }
    let intercepted = policy.http.as_ref().is_some_and(|h| h.is_active());
    if policy.network.allow.is_empty() && !intercepted {
        warnings.push(format!(
            "{label} '{}' has no [policy.network] allowlist: the probe may connect to any destination",
            path.display()
        ));
    }
    warnings
}

fn load_and_check_policy(
    label: &str,
    path: &Path,
    ceiling: Option<&Policy>,
    resolver: &SystemResolver,
    require_read_only: bool,
) -> Result<(String, Vec<String>), Vec<String>> {
    let policy = Policy::from_path(path)
        .map_err(|e| vec![format!("{label} '{}' error: {e}", path.display())])?;
    let mut errs = Vec::new();
    let mut warnings = Vec::new();
    // The file itself must be read-only, whatever a ceiling would add or take away.
    let mut read_only_errs = if require_read_only {
        check_probe_policy_read_only(&policy)
            .err()
            .unwrap_or_default()
    } else {
        Vec::new()
    };
    let effective = match ceiling {
        Some(parent) => match parent.derive(resolver, policy) {
            Ok(eff) => Some(eff),
            Err(e) => {
                errs.push(format!(
                    "{label} '{}' exceeds operator ceiling: {e}",
                    path.display()
                ));
                None
            }
        },
        None => Some(policy),
    };
    let mut name = None;
    if let Some(eff) = effective {
        name = Some(eff.name.clone());
        if require_read_only {
            // And so must what gets installed: a ceiling's rules are inherited by omission.
            if let Err(more) = check_probe_policy_read_only(&eff) {
                for e in more {
                    if !read_only_errs.contains(&e) {
                        read_only_errs.push(format!("{e} (after ceiling attenuation)"));
                    }
                }
            }
            warnings = probe_policy_warnings(label, path, &eff);
        }
        if let Err(e) = eff.compile(resolver) {
            errs.push(format!("{label} '{}' compile error: {e}", path.display()));
        }
    }
    errs.extend(
        read_only_errs
            .into_iter()
            .map(|e| format!("{label} '{}' {e}", path.display())),
    );
    if errs.is_empty() {
        Ok((name.unwrap_or_default(), warnings))
    } else {
        Err(errs)
    }
}
