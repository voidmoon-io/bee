//! Offline static validation for declarative multi-stage workflows (MOON-351).
//!
//! Verifies DAG soundness, typed schemas, Monty script compilation, compiled feature/tool
//! availability, and **static policy attenuation (`stage_policy ⊆ parent`) for every stage**
//! before any kernel scope or LLM call exists.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use bee_core::workflow::{effective_agent_tools, StageKind, StageSpec, WorkflowSpec};
use bee_core::Policy;
use bee_userspace::{EnforcementPlan, SystemResolver};
use serde::Serialize;

/// Controls offline workflow validation behavior.
#[derive(Debug, Clone, Default)]
pub struct ValidateOptions {
    /// If true, skip compiling policies against the local host resolver (for host-mode runs/tests).
    pub skip_policy_compile: bool,
}

/// Summary produced when a workflow passes all static offline checks.
#[derive(Debug, Clone, Serialize)]
pub struct WorkflowValidationReport {
    pub name: String,
    pub entry: String,
    pub stage_count: usize,
    pub deterministic_stages: Vec<String>,
    pub agent_stages: Vec<String>,
    pub attenuated_against_parent: bool,
    pub stage_policies: BTreeMap<String, String>,
}

/// Load a workflow file (or directory containing `workflow.toml`) and validate it offline against
/// an optional parent ceiling policy (`--parent` / `--policy`).
pub fn validate_workflow_file(
    path: &Path,
    parent_policy: Option<&Path>,
    opts: &ValidateOptions,
) -> Result<(WorkflowSpec, PathBuf, WorkflowValidationReport), Vec<String>> {
    let (spec, dir) = WorkflowSpec::from_path(path).map_err(|e| vec![e.to_string()])?;
    let parent = match parent_policy {
        Some(p) => Some(
            Policy::from_path(p)
                .map_err(|e| vec![format!("parent policy '{}' error: {e}", p.display())])?,
        ),
        None => None,
    };
    let report = validate_workflow(&spec, &dir, parent.as_ref(), opts)?;
    Ok((spec, dir, report))
}

/// Validate an already-parsed [`WorkflowSpec`] against `workflow_dir` and an optional `parent`
/// capability ceiling. Never creates a scope or contacts any model provider.
pub fn validate_workflow(
    spec: &WorkflowSpec,
    workflow_dir: &Path,
    parent: Option<&Policy>,
    opts: &ValidateOptions,
) -> Result<WorkflowValidationReport, Vec<String>> {
    let mut errors = Vec::new();

    if let Err(e) = spec.validate_structure() {
        errors.push(e.to_string());
        return Err(errors);
    }

    let resolver = SystemResolver::current();
    let mut deterministic_stages = Vec::new();
    let mut agent_stages = Vec::new();
    let mut stage_policies = BTreeMap::new();

    // Load workflow-level MCP configuration if declared (MOON-380).
    let workflow_mcp = match &spec.mcp_config {
        Some(rel) => {
            let mcp_path = resolve_rel(workflow_dir, rel);
            match crate::mcp::McpPolicy::from_path(&mcp_path) {
                Ok(policy) => Some((mcp_path, policy)),
                Err(e) => {
                    errors.push(format!(
                        "workflow mcp_config '{}' error: {e}",
                        mcp_path.display()
                    ));
                    None
                }
            }
        }
        None => None,
    };

    for (id, stage) in &spec.stages {
        match stage.kind {
            StageKind::Deterministic => deterministic_stages.push(id.clone()),
            StageKind::Agent => agent_stages.push(id.clone()),
        }

        // 0. Load stage-level MCP config if declared (overrides workflow-level, MOON-380).
        let stage_mcp_owned = match &stage.mcp_config {
            Some(rel) => {
                let mcp_path = resolve_rel(workflow_dir, rel);
                match crate::mcp::McpPolicy::from_path(&mcp_path) {
                    Ok(policy) => Some((mcp_path, policy)),
                    Err(e) => {
                        errors.push(format!(
                            "stage '{id}' mcp_config '{}' error: {e}",
                            mcp_path.display()
                        ));
                        None
                    }
                }
            }
            None => None,
        };
        let effective_mcp = stage_mcp_owned.as_ref().or(workflow_mcp.as_ref());

        // 1. Verify all referenced tools are known, compiled into this binary, and (for MCP tools)
        //    backed by an enabled `mcp_config` declaring the target server (MOON-380).
        for tool in &stage.tools {
            if let Err(e) = check_tool_available(id, tool) {
                errors.push(e);
            }
            if let Err(e) = check_mcp_tool_declared(id, tool, effective_mcp) {
                errors.push(e);
            }
        }
        if let Some(tool) = &stage.tool {
            if let Err(e) = check_tool_available(id, tool) {
                errors.push(e);
            }
            if let Err(e) = check_mcp_tool_declared(id, tool, effective_mcp) {
                errors.push(e);
            }
        }
        // 1b. Verify `required_tools` (MOON-378): known/compiled, not forbidden, present on the
        //     stage's effective tool surface, and backed by `mcp_config` if MCP.
        if !stage.required_tools.is_empty() {
            let surface = effective_agent_tools(spec, stage);
            for tool in &stage.required_tools {
                if bee_core::workflow::FORBIDDEN_WORKFLOW_TOOLS.contains(&tool.as_str()) {
                    errors.push(format!(
                        "stage '{id}' required_tools includes forbidden adjudication tool '{tool}'"
                    ));
                }
                if let Err(e) = check_tool_available(id, tool) {
                    errors.push(e);
                }
                if let Err(e) = check_mcp_tool_declared(id, tool, effective_mcp) {
                    errors.push(e);
                }
                if !surface.iter().any(|t| t == tool) {
                    errors.push(format!(
                        "stage '{id}' required_tools entry '{tool}' is not in the stage's effective tools surface ({})",
                        surface.join(", ")
                    ));
                }
            }
        }

        // 2. Compile-check deterministic scripts offline (zero execution).
        if stage.kind == StageKind::Deterministic {
            match (
                resolve_stage_language(stage),
                load_stage_script(stage, workflow_dir),
            ) {
                (Ok(lang), Ok(Some(source))) => {
                    if let Err(e) = crate::script::compile_check(lang, &source) {
                        errors.push(format!(
                            "stage '{id}' {} script compile error: {e}",
                            lang.label()
                        ));
                    }
                }
                (Ok(_), Ok(None)) => {}
                (Err(e), _) => errors.push(format!("stage '{id}' language error: {e}")),
                (Ok(_), Err(e)) => errors.push(format!("stage '{id}' script error: {e}")),
            }
        }

        // 3. Check optional operator agent definition file exists and is readable.
        if let Some(agent_rel) = &stage.agent {
            let agent_path = resolve_rel(workflow_dir, agent_rel);
            if !agent_path.is_file() {
                errors.push(format!(
                    "stage '{id}' agent definition '{}' does not exist",
                    agent_path.display()
                ));
            } else if let Err(e) = std::fs::read_to_string(&agent_path) {
                errors.push(format!(
                    "stage '{id}' agent definition '{}' unreadable: {e}",
                    agent_path.display()
                ));
            }
        }

        // 4. Static policy attenuation (`stage_policy ⊆ parent`) and compilation BEFORE any scope.
        let mut effective_stage_policy: Option<Policy> = None;
        if let Some(policy_rel) = &stage.policy {
            let policy_path = resolve_rel(workflow_dir, policy_rel);
            match Policy::from_path(&policy_path) {
                Ok(stage_pol) => {
                    let effective = match parent {
                        Some(ceiling) => match ceiling.derive(stage_pol) {
                            Ok(derived) => derived,
                            Err(e) => {
                                errors.push(format!(
                                    "stage '{id}' policy '{}' violates parent ceiling: {e}",
                                    policy_path.display()
                                ));
                                continue;
                            }
                        },
                        None => stage_pol,
                    };
                    if !opts.skip_policy_compile {
                        match effective.compile(&resolver) {
                            Ok(compiled) => {
                                if let Err(e) =
                                    EnforcementPlan::prepare(&compiled, effective.mode.into())
                                {
                                    errors
                                        .push(format!("stage '{id}' enforcement plan error: {e}"));
                                }
                            }
                            Err(e) => errors.push(format!(
                                "stage '{id}' policy '{}' compile error: {e}",
                                policy_path.display()
                            )),
                        }
                    }
                    stage_policies.insert(id.clone(), effective.name.clone());
                    effective_stage_policy = Some(effective);
                }
                Err(e) => errors.push(format!(
                    "stage '{id}' policy '{}' error: {e}",
                    policy_path.display()
                )),
            }
        } else if let Some(ceiling) = parent {
            // Stage inherits the parent ceiling directly (trivially `parent ⊆ parent`).
            stage_policies.insert(id.clone(), ceiling.name.clone());
            effective_stage_policy = Some(ceiling.clone());
        }

        // 5. Fail closed when SIEM tools are requested under an enforced policy that lacks
        //    `[policy.siem]` (MOON-380).
        if let Some(pol) = &effective_stage_policy {
            if pol.siem.is_none() {
                let siem_requested = stage
                    .tools
                    .iter()
                    .chain(stage.tool.iter())
                    .chain(stage.required_tools.iter())
                    .find(|t| crate::tools::SIEM_TOOLS.contains(&t.as_str()));
                if let Some(tool) = siem_requested {
                    errors.push(format!(
                        "stage '{id}' requests SIEM tool '{tool}', but its effective policy '{}' does not declare [policy.siem]",
                        pol.name
                    ));
                }
            }
        }
    }

    if !errors.is_empty() {
        return Err(errors);
    }

    Ok(WorkflowValidationReport {
        name: spec.name.clone(),
        entry: spec.entry.clone(),
        stage_count: spec.stages.len(),
        deterministic_stages,
        agent_stages,
        attenuated_against_parent: parent.is_some(),
        stage_policies,
    })
}

/// Resolve a path relative to `base_dir` unless it is already absolute.
pub fn resolve_rel(base_dir: &Path, path: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        base_dir.join(path)
    }
}

/// Resolve which bounded script runtime executes a deterministic stage (`TypeScript` by default;
/// explicit `language = "python"` or a `.py` `script_file` selects the deprecated Monty fallback).
pub fn resolve_stage_language(stage: &StageSpec) -> Result<crate::script::ScriptLanguage, String> {
    if let Some(raw) = &stage.language {
        return crate::script::ScriptLanguage::parse(Some(raw));
    }
    if stage
        .script_file
        .as_deref()
        .and_then(|p| p.extension())
        .and_then(|e| e.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("py"))
    {
        return Ok(crate::script::ScriptLanguage::Python);
    }
    Ok(crate::script::ScriptLanguage::TypeScript)
}

/// Load a deterministic stage's script source from `script` or `script_file`.
pub fn load_stage_script(stage: &StageSpec, workflow_dir: &Path) -> Result<Option<String>, String> {
    if let Some(inline) = &stage.script {
        return Ok(Some(inline.clone()));
    }
    if let Some(file) = &stage.script_file {
        let path = resolve_rel(workflow_dir, file);
        let src = std::fs::read_to_string(&path)
            .map_err(|e| format!("cannot read script_file '{}': {e}", path.display()))?;
        return Ok(Some(src));
    }
    Ok(None)
}

/// Verify a stage tool is recognized and compiled into the current binary feature set.
fn check_tool_available(stage: &str, tool: &str) -> Result<(), String> {
    // Allow registered MCP names (`mcp__<server>__<tool>`).
    if tool.starts_with("mcp__") {
        if !cfg!(feature = "mcp") {
            return Err(format!(
                "stage '{stage}' requests MCP tool '{tool}', but this binary was built without `--features mcp`"
            ));
        }
        return Ok(());
    }
    // Feature-gated built-in tools report exact feature requirements.
    match tool {
        "ast_grep" if !cfg!(feature = "astgrep") => {
            return Err(format!(
                "stage '{stage}' requests 'ast_grep', but this binary was built without `--features astgrep`"
            ));
        }
        "cvss" if !cfg!(feature = "cvss") => {
            return Err(format!(
                "stage '{stage}' requests 'cvss', but this binary was built without `--features cvss`"
            ));
        }
        "web_fetch" if !cfg!(feature = "fetch") => {
            return Err(format!(
                "stage '{stage}' requests 'web_fetch', but this binary was built without `--features fetch`"
            ));
        }
        "scan" if !cfg!(feature = "scanners") => {
            return Err(format!(
                "stage '{stage}' requests 'scan', but this binary was built without `--features scanners`"
            ));
        }
        "repro_run" if !cfg!(feature = "repro") => {
            return Err(format!(
                "stage '{stage}' requests 'repro_run', but this binary was built without `--features repro`"
            ));
        }
        "git_log" if !cfg!(feature = "gitlog") => {
            return Err(format!(
                "stage '{stage}' requests 'git_log', but this binary was built without `--features gitlog`"
            ));
        }
        "record_finding" | "list_findings" if !cfg!(feature = "findings") => {
            return Err(format!(
                "stage '{stage}' requests '{tool}', but this binary was built without `--features findings`"
            ));
        }
        t if crate::tools::SIEM_TOOLS.contains(&t) && !cfg!(feature = "purple") => {
            return Err(format!(
                "stage '{stage}' requests '{tool}', but this binary was built without `--features purple`"
            ));
        }
        _ => {}
    }
    if !crate::tools::is_known_tool(tool) {
        return Err(format!("stage '{stage}' references unknown tool '{tool}'"));
    }
    Ok(())
}

/// Fail closed if a stage references an `mcp__<server>__<tool>` name without an enabled
/// `mcp_config` declaring that server (and allowing that tool when filtered) (MOON-380).
fn check_mcp_tool_declared(
    stage: &str,
    tool: &str,
    effective_mcp: Option<&(PathBuf, crate::mcp::McpPolicy)>,
) -> Result<(), String> {
    let Some(rest) = tool.strip_prefix("mcp__") else {
        return Ok(());
    };
    let Some((server, bare)) = rest.split_once("__") else {
        return Err(format!(
            "stage '{stage}' references malformed MCP tool '{tool}' (expected 'mcp__<server>__<tool>')"
        ));
    };
    if server.is_empty() || bare.is_empty() {
        return Err(format!(
            "stage '{stage}' references malformed MCP tool '{tool}' (expected 'mcp__<server>__<tool>')"
        ));
    }
    let Some((mcp_path, mcp_policy)) = effective_mcp else {
        return Err(format!(
            "stage '{stage}' references MCP tool '{tool}' without a configured `mcp_config`"
        ));
    };
    if !mcp_policy.enabled {
        return Err(format!(
            "stage '{stage}' references MCP tool '{tool}', but mcp_config '{}' has enabled = false",
            mcp_path.display()
        ));
    }
    let Some(srv) = mcp_policy.servers.iter().find(|s| s.name == server) else {
        return Err(format!(
            "stage '{stage}' references MCP tool '{tool}', but server '{server}' is not declared in mcp_config '{}'",
            mcp_path.display()
        ));
    };
    if bare != "list_resources" && bare != "read_resource" && !srv.tool_allowed(bare) {
        return Err(format!(
            "stage '{stage}' references MCP tool '{tool}', which is excluded by server '{server}' tool filter in mcp_config '{}'",
            mcp_path.display()
        ));
    }
    Ok(())
}
