//! Offline static validation for declarative multi-stage workflows (MOON-351).
//!
//! Verifies DAG soundness, typed schemas, Monty script compilation, compiled feature/tool
//! availability, and **static policy attenuation (`stage_policy ⊆ parent`) for every stage**
//! before any kernel scope or LLM call exists.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use bee_core::compiler::{AccessMode, CompiledPolicy, FsPrimitive};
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
    validate_workflow_rooted(spec, workflow_dir, parent, None, opts)
}

/// [`validate_workflow`] for a run whose operator named a working directory (`--workdir`). That
/// directory, or with a `parent` ceiling alone the workflow directory, is the operator's root: no
/// workflow or stage `workdir` may resolve outside it (see [`resolve_stage_dirs`]).
pub fn validate_workflow_rooted(
    spec: &WorkflowSpec,
    workflow_dir: &Path,
    parent: Option<&Policy>,
    operator_workdir: Option<&Path>,
    opts: &ValidateOptions,
) -> Result<WorkflowValidationReport, Vec<String>> {
    let mut errors = Vec::new();

    if let Err(e) = spec.validate_structure() {
        errors.push(e.to_string());
        return Err(errors);
    }

    let mut deterministic_stages = Vec::new();
    let mut agent_stages = Vec::new();
    let mut stage_policies = BTreeMap::new();

    let confined = parent.is_some();
    let has_any_stage_policy = spec.stages.values().any(|s| s.policy.is_some());

    // Load workflow-level MCP configuration if declared (MOON-380).
    // Under a parent/ceiling policy, the workflow file is untrusted input and must not configure
    // MCP servers (remote MCP connects from the unsandboxed host harness with `token_env` / OAuth
    // credentials outside `[policy.network]`, matching `.bee/config.toml`'s user-only `[mcp]` rule).
    let workflow_mcp = match &spec.mcp_config {
        Some(_) if confined => {
            errors.push(
                "workflow mcp_config is not permitted under a parent/ceiling policy: \
                 MCP servers run in the harness with host network and credential access"
                    .into(),
            );
            None
        }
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
            Some(_) if confined => {
                errors.push(format!(
                    "stage '{id}' mcp_config is not permitted under a parent/ceiling policy: \
                     MCP servers run in the harness with host network and credential access"
                ));
                None
            }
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
                if let Err(e) = check_mcp_tool_declared(id, tool, effective_mcp)
                    .and_then(|()| check_required_mcp_tool_callable(id, tool, effective_mcp))
                {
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
                load_stage_script_confined(stage, workflow_dir, confined),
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
        //    Under a parent/ceiling policy, confine the path inside `workflow_dir` so an untrusted
        //    workflow cannot read arbitrary host files into `system_prompt`.
        if let Some(agent_rel) = &stage.agent {
            let agent_path = if confined {
                match resolve_contained_path(
                    workflow_dir,
                    workflow_dir,
                    agent_rel,
                    "agent definition",
                ) {
                    Ok(p) => Some(p),
                    Err(e) => {
                        errors.push(format!("stage '{id}' {e}"));
                        None
                    }
                }
            } else {
                Some(resolve_rel(workflow_dir, agent_rel))
            };
            if let Some(agent_path) = agent_path {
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
        }

        // 3b. Where the stage runs and what `:project_root` means in its policy. A `workdir` that
        //     leaves the operator's root is refused here, before any stage has run.
        let dirs = match resolve_stage_dirs(
            spec,
            stage,
            workflow_dir,
            operator_workdir,
            parent.is_some(),
        ) {
            Ok(dirs) => Some(dirs),
            Err(e) => {
                errors.push(format!("stage '{id}' {e}"));
                None
            }
        };
        // The resolver the stage's session will compile its policy with: rooted at the stage's
        // policy root, never at the caller's cwd.
        let resolver = match &dirs {
            Some(dirs)
                if !opts.skip_policy_compile && (stage.policy.is_some() || parent.is_some()) =>
            {
                match SystemResolver::with_root(&dirs.policy_root) {
                    Ok(r) => Some(r),
                    Err(e) => {
                        errors.push(format!(
                            "stage '{id}' policy root '{}' cannot be resolved: {e}",
                            dirs.policy_root.display()
                        ));
                        None
                    }
                }
            }
            _ => None,
        };

        // 3c. Under a parent/ceiling policy, confine `skill_roots` to the operator's root (and
        //     forbid protected `.git`/`.bee` or ceiling-denied paths), because discovered skill
        //     directories are granted `Access::Read` when the stage session is built.
        if confined {
            let skill_bound = dirs
                .as_ref()
                .map(|d| d.policy_root.as_path())
                .unwrap_or(workflow_dir);
            let compiled_parent = parent.and_then(|p| {
                resolver
                    .as_ref()
                    .and_then(|r| p.compile(r).ok())
                    .or_else(|| {
                        SystemResolver::with_root(skill_bound)
                            .ok()
                            .and_then(|r| p.compile(&r).ok())
                    })
            });
            for raw_root in stage.skill_roots.iter().chain(spec.skill_roots.iter()) {
                match resolve_contained_skill_root(
                    skill_bound,
                    workflow_dir,
                    raw_root,
                    "skill_roots",
                ) {
                    Ok(resolved) => {
                        if let Some(compiled) = &compiled_parent {
                            if path_denied_by_compiled_policy(compiled, &resolved) {
                                errors.push(format!(
                                    "stage '{id}' skill_roots '{}' resolves to '{}', which is denied by the parent/ceiling policy",
                                    raw_root.display(),
                                    resolved.display()
                                ));
                            }
                        }
                    }
                    Err(e) => errors.push(format!("stage '{id}' {e}")),
                }
            }
        }

        // 4. Static policy attenuation (`stage_policy ⊆ parent`) and compilation BEFORE any scope.
        let mut effective_stage_policy: Option<Policy> = None;
        if let Some(policy_rel) = &stage.policy {
            let policy_path = if confined {
                match resolve_contained_path(workflow_dir, workflow_dir, policy_rel, "policy") {
                    Ok(p) => p,
                    Err(e) => {
                        errors.push(format!("stage '{id}' {e}"));
                        continue;
                    }
                }
            } else {
                resolve_rel(workflow_dir, policy_rel)
            };
            match Policy::from_path(&policy_path) {
                Ok(stage_pol) => {
                    // Compared as the paths the stage's session compiles: rooted at its policy root.
                    let unrooted;
                    let attenuation: &SystemResolver = match (&resolver, &dirs) {
                        (Some(r), _) => r,
                        (None, dirs) => {
                            unrooted = dirs
                                .as_ref()
                                .and_then(|d| SystemResolver::with_root(&d.policy_root).ok())
                                .unwrap_or_else(SystemResolver::current);
                            &unrooted
                        }
                    };
                    let effective = match parent {
                        Some(ceiling) => match ceiling.derive(attenuation, stage_pol) {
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
                    if let Some(resolver) = &resolver {
                        match effective.compile(resolver) {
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
            if let Some(resolver) = &resolver {
                match ceiling.compile(resolver) {
                    Ok(compiled) => {
                        if let Err(e) = EnforcementPlan::prepare(&compiled, ceiling.mode.into()) {
                            errors.push(format!("stage '{id}' enforcement plan error: {e}"));
                        }
                    }
                    Err(e) => errors.push(format!(
                        "stage '{id}' inherited parent policy '{}' compile error: {e}",
                        ceiling.name
                    )),
                }
            }
            stage_policies.insert(id.clone(), ceiling.name.clone());
            effective_stage_policy = Some(ceiling.clone());
        } else if !opts.skip_policy_compile && has_any_stage_policy {
            errors.push(format!(
                "stage '{id}' omits `policy` while other stages declare one (and no parent/ceiling \
                 policy is set); declare `policy` on every stage, pass --policy/--ceiling-policy, \
                 or pass --host"
            ));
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
            if pol.honeytoken.is_none() {
                let honey_requested = stage
                    .tools
                    .iter()
                    .chain(stage.tool.iter())
                    .chain(stage.required_tools.iter())
                    .find(|t| crate::tools::HONEY_TOOLS.contains(&t.as_str()));
                if let Some(tool) = honey_requested {
                    errors.push(format!(
                        "stage '{id}' requests honeytoken tool '{tool}', but its effective policy '{}' does not declare [policy.honeytoken]",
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

/// Where one stage runs, and what `:project_root` means in its policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StageDirs {
    /// The directory the stage's tools start in.
    pub workdir: PathBuf,
    /// The directory `:project_root` stands for in the stage's policy.
    pub policy_root: PathBuf,
}

/// Resolve a stage's tool cwd and policy root.
///
/// The tool cwd is the stage's `workdir`, else the operator's `--workdir`, else
/// `[workflow].workdir`, else the caller's cwd.
///
/// An operator who passed `--workdir` or a ceiling policy has set a root: `--workdir` when given,
/// else the workflow directory. The workflow file is then not trusted to move it. A workflow or
/// stage `workdir` the run uses (`--workdir` replaces `[workflow].workdir`, which is then
/// ignored) must resolve, symlinks and `..` included, to a directory inside that root, and
/// under a ceiling `:project_root` is the operator's root itself, so the ceiling's rules and the
/// protected `.git`/`.bee` defaults expand where the operator put them. With `--workdir` alone,
/// `:project_root` is the stage's (contained) working directory.
///
/// With neither, the workflow file is the trusted input: `:project_root` follows a `workdir` it
/// sets, and is otherwise the workflow directory, never the caller's cwd.
pub fn resolve_stage_dirs(
    spec: &WorkflowSpec,
    stage: &StageSpec,
    workflow_dir: &Path,
    operator_workdir: Option<&Path>,
    has_ceiling: bool,
) -> Result<StageDirs, String> {
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let operator_workdir = operator_workdir.map(|w| resolve_rel(&cwd, w));
    let base_set = operator_workdir.is_some() || spec.workdir.is_some();
    let base = match (&operator_workdir, &spec.workdir) {
        (Some(w), _) => w.clone(),
        (None, Some(w)) => resolve_rel(workflow_dir, w),
        (None, None) => cwd.clone(),
    };
    let workdir = match &stage.workdir {
        Some(sw) if sw.is_absolute() => sw.clone(),
        Some(sw) if base_set => base.join(sw),
        Some(sw) => resolve_rel(workflow_dir, sw),
        None => base,
    };
    // `--workdir` replaces `[workflow].workdir`, so only one the run really uses counts.
    let workflow_chose =
        stage.workdir.is_some() || (operator_workdir.is_none() && spec.workdir.is_some());

    let operator_root = match (&operator_workdir, has_ceiling) {
        (Some(w), _) => Some(w.clone()),
        (None, true) => Some(resolve_rel(&cwd, workflow_dir)),
        (None, false) => None,
    };
    let Some(operator_root) = operator_root else {
        let policy_root = if workflow_chose {
            workdir.clone()
        } else {
            workflow_dir.to_path_buf()
        };
        return Ok(StageDirs {
            workdir,
            policy_root,
        });
    };

    let root = operator_root.canonicalize().map_err(|e| {
        format!(
            "cannot resolve the operator's root '{}': {e}",
            operator_root.display()
        )
    })?;
    let workdir = if workflow_chose {
        let resolved = workdir.canonicalize().map_err(|e| {
            format!(
                "workdir '{}' cannot be resolved inside the operator's root '{}': {e}",
                workdir.display(),
                root.display()
            )
        })?;
        if !resolved.starts_with(&root) {
            return Err(format!(
                "workdir '{}' resolves to '{}', outside the operator's root '{}' (--workdir, or \
                 the workflow directory under a ceiling policy)",
                workdir.display(),
                resolved.display(),
                root.display()
            ));
        }
        resolved
    } else {
        workdir
    };
    let policy_root = if has_ceiling { root } else { workdir.clone() };
    Ok(StageDirs {
        workdir,
        policy_root,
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

/// Resolve `path` relative to `base_dir` and prove (after canonicalization, resolving symlinks and
/// `..`) that it stays within `root`. Used whenever a workflow or trigger is bounded by an operator
/// ceiling policy so an untrusted spec cannot read host files or reference configs outside its root.
pub fn resolve_contained_path(
    root: &Path,
    base_dir: &Path,
    path: &Path,
    label: &str,
) -> Result<PathBuf, String> {
    let root_canon = root.canonicalize().map_err(|e| {
        format!(
            "cannot resolve containment root '{}' for {label}: {e}",
            root.display()
        )
    })?;
    let raw = resolve_rel(base_dir, path);
    let resolved = raw.canonicalize().map_err(|e| {
        format!(
            "{label} '{}' cannot be resolved inside '{}': {e}",
            raw.display(),
            root_canon.display()
        )
    })?;
    if !resolved.starts_with(&root_canon) {
        return Err(format!(
            "{label} '{}' resolves to '{}', outside containment root '{}'",
            path.display(),
            resolved.display(),
            root_canon.display()
        ));
    }
    Ok(resolved)
}

/// Resolve a `skill_roots` entry confined inside `root` and forbid targeting protected `.git` or
/// `.bee` directories (which must never be widened to `Access::Read` by an untrusted spec).
pub fn resolve_contained_skill_root(
    root: &Path,
    base_dir: &Path,
    path: &Path,
    label: &str,
) -> Result<PathBuf, String> {
    let root_canon = root.canonicalize().map_err(|e| {
        format!(
            "cannot resolve containment root '{}' for {label}: {e}",
            root.display()
        )
    })?;
    let resolved = resolve_contained_path(&root_canon, base_dir, path, label)?;
    if let Ok(rel) = resolved.strip_prefix(&root_canon) {
        for comp in rel.components() {
            if let std::path::Component::Normal(seg) = comp {
                if seg == ".git" || seg == ".bee" {
                    return Err(format!(
                        "{label} '{}' resolves into protected directory '{}' inside '{}'",
                        path.display(),
                        seg.to_string_lossy(),
                        root_canon.display()
                    ));
                }
            }
        }
    }
    Ok(resolved)
}

/// Whether `target` (a canonical absolute path) is denied by `compiled`'s filesystem rules.
pub(crate) fn path_denied_by_compiled_policy(compiled: &CompiledPolicy, target: &Path) -> bool {
    let target_str = target.to_string_lossy();
    let target_bytes = target_str.as_bytes();
    let mut best_prefix: Option<(usize, AccessMode)> = None;

    for prim in &compiled.fs {
        match prim {
            FsPrimitive::Prefix {
                path,
                subtree,
                mode,
            } => {
                let matches = target_bytes == path.as_slice()
                    || (*subtree
                        && target_bytes.starts_with(path)
                        && target_bytes.get(path.len()) == Some(&b'/'));
                if matches {
                    let replace = match best_prefix {
                        None => true,
                        Some((best_len, best_mode)) => {
                            path.len() > best_len
                                || (path.len() == best_len && *mode == AccessMode::DENY && best_mode != AccessMode::DENY)
                        }
                    };
                    if replace {
                        best_prefix = Some((path.len(), *mode));
                    }
                }
            }
            FsPrimitive::Segment { name, mode } if *mode == AccessMode::DENY => {
                if target.components().any(|c| {
                    matches!(c, std::path::Component::Normal(s) if s.to_string_lossy().as_bytes() == name.as_slice())
                }) {
                    return true;
                }
            }
            FsPrimitive::Postfix { suffix, mode } if *mode == AccessMode::DENY => {
                if target_bytes.ends_with(suffix) {
                    return true;
                }
            }
            FsPrimitive::BoundedStar { .. }
            | FsPrimitive::Segment { .. }
            | FsPrimitive::Postfix { .. } => {}
        }
    }

    matches!(best_prefix, Some((_, AccessMode::DENY)))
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

/// Load a deterministic stage's script source, confining `script_file` inside `workflow_dir`
/// when `confined` is true (i.e. when a parent/ceiling policy bounds the workflow).
pub fn load_stage_script_confined(
    stage: &StageSpec,
    workflow_dir: &Path,
    confined: bool,
) -> Result<Option<String>, String> {
    if let Some(inline) = &stage.script {
        return Ok(Some(inline.clone()));
    }
    if let Some(file) = &stage.script_file {
        let path = if confined {
            resolve_contained_path(workflow_dir, workflow_dir, file, "script_file")?
        } else {
            resolve_rel(workflow_dir, file)
        };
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
        t if (crate::tools::SIEM_TOOLS.contains(&t) || crate::tools::HONEY_TOOLS.contains(&t))
            && !cfg!(feature = "purple") =>
        {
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
    // The filter applies to every tool of the server, the synthetic `list_resources` and
    // `read_resource` included: one it excludes is never registered.
    if !srv.tool_allowed(bare) {
        return Err(format!(
            "stage '{stage}' references MCP tool '{tool}', which is excluded by server '{server}' tool filter in mcp_config '{}'",
            mcp_path.display()
        ));
    }
    Ok(())
}

/// A `required_tools` entry must be a tool the exit gate can see succeed. A `codemode = true`
/// server's tools are callable only inside a codemode script, where the call is recorded under
/// `codemode`, so `mcp__<server>__<tool>` would stay unmet whatever the stage did.
fn check_required_mcp_tool_callable(
    stage: &str,
    tool: &str,
    effective_mcp: Option<&(PathBuf, crate::mcp::McpPolicy)>,
) -> Result<(), String> {
    let Some((server, _)) = tool
        .strip_prefix("mcp__")
        .and_then(|rest| rest.split_once("__"))
    else {
        return Ok(());
    };
    let Some((mcp_path, mcp_policy)) = effective_mcp else {
        return Ok(());
    };
    if mcp_policy
        .servers
        .iter()
        .any(|s| s.name == server && s.codemode)
    {
        return Err(format!(
            "stage '{stage}' required_tools entry '{tool}' can never be satisfied: server '{server}' in mcp_config '{}' has codemode = true, so its tools are callable only inside a codemode script and are recorded as 'codemode'",
            mcp_path.display()
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mcp(server: &str) -> (PathBuf, crate::mcp::McpPolicy) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mcp.toml");
        std::fs::write(
            &path,
            format!(
                "[mcp]\nenabled = true\n\n[[mcp.servers]]\nname = \"kb\"\n\
                 transport = \"stdio\"\ncommand = \"/bin/true\"\n{server}\n"
            ),
        )
        .unwrap();
        let policy = crate::mcp::McpPolicy::from_path(&path).unwrap();
        (path, policy)
    }

    #[test]
    fn the_server_filter_covers_the_synthetic_resource_tools() {
        let filtered = mcp("allowed_tools = [\"search\"]");
        for tool in ["mcp__kb__list_resources", "mcp__kb__read_resource"] {
            let err = check_mcp_tool_declared("s", tool, Some(&filtered)).unwrap_err();
            assert!(err.contains("excluded by server 'kb' tool filter"), "{err}");
        }
        check_mcp_tool_declared("s", "mcp__kb__search", Some(&filtered)).unwrap();
        let open = mcp("");
        check_mcp_tool_declared("s", "mcp__kb__list_resources", Some(&open)).unwrap();
    }

    #[test]
    fn a_required_tool_of_a_codemode_only_server_is_refused() {
        let codemode = mcp("codemode = true");
        let err =
            check_required_mcp_tool_callable("s", "mcp__kb__search", Some(&codemode)).unwrap_err();
        assert!(
            err.contains("can never be satisfied") && err.contains("codemode = true"),
            "{err}"
        );
        // Offering such a tool to a stage is fine; only requiring it is not.
        check_mcp_tool_declared("s", "mcp__kb__search", Some(&codemode)).unwrap();
        let direct = mcp("");
        check_required_mcp_tool_callable("s", "mcp__kb__search", Some(&direct)).unwrap();
        check_required_mcp_tool_callable("s", "read_file", Some(&codemode)).unwrap();
    }
}
