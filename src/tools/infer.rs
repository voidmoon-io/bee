//! Model-facing `infer` and `infer_map` tools for host-budgeted RLM sub-inference (Phase 3).
//!
//! Both tools have [`EffectClass::PureRead`], making them automatically callable from inside
//! `codemode` (`await tools.infer(...)`, `await Promise.all(...)`) so PsychoScript acts as a
//! zero-ambient RLM root environment over large receipts, files, and logs with full
//! [`Provenance::Remote`] taint propagation.

use std::sync::Arc;

use async_trait::async_trait;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::inference::{
    render_views_block, run_frame, run_map, validate_contract_schema, FrameRequest, FrameStatus,
    InferenceBudget, MapItem, ViewResolver, ViewSpec, DEFAULT_MAP_CONCURRENCY, DEFAULT_MAX_CALLS,
    DEFAULT_MAX_DEPTH, DEFAULT_MAX_TOKENS, FRAME_CALL_TIMEOUT, MAX_MAP_CONCURRENCY,
};
use crate::provider::{Model, Provenance, ToolSchema};
use crate::sandbox::Sandbox;
use crate::spend::SpendCap;
use crate::tools::runtime::EffectClass;
use crate::tools::{Tool, ToolResult};

/// Tool names for RLM sub-inference.
pub const INFER_TOOLS: &[&str] = &["infer", "infer_map"];

const MAX_TASK_BYTES: usize = 16 * 1024;
const MAX_MAP_TASKS: usize = 32;

/// Shared configuration backing both `infer` and `infer_map`.
#[derive(Clone)]
pub struct InferDeps {
    pub models: Vec<(String, Arc<dyn Model>)>,
    pub budget: Option<Arc<InferenceBudget>>,
    pub spend: Option<SpendCap>,
    pub views: ViewResolver,
}

impl InferDeps {
    fn resolve_model(&self, requested: Option<&str>) -> Result<(String, Arc<dyn Model>), String> {
        match requested {
            Some(alias) => self
                .models
                .iter()
                .find(|(a, _)| a == alias)
                .map(|(a, m)| (a.clone(), Arc::clone(m)))
                .ok_or_else(|| {
                    let allowed: Vec<&str> = self.models.iter().map(|(a, _)| a.as_str()).collect();
                    format!(
                        "model `{alias}` is not in the operator allowlist (allowed: {})",
                        allowed.join(", ")
                    )
                }),
            None => self
                .models
                .first()
                .map(|(a, m)| (a.clone(), Arc::clone(m)))
                .ok_or_else(|| "no inference models configured".into()),
        }
    }

    fn effective_budget(&self, max_calls: Option<u32>, max_tokens: Option<u64>) -> InferenceBudget {
        if let Some(shared) = &self.budget {
            // Inherit the host/session shared budget subtree so fan-out can never outspend it.
            return (**shared).clone();
        }
        let calls = max_calls
            .unwrap_or(DEFAULT_MAX_CALLS)
            .clamp(1, DEFAULT_MAX_CALLS);
        let tokens = max_tokens
            .unwrap_or(DEFAULT_MAX_TOKENS)
            .clamp(256, DEFAULT_MAX_TOKENS);
        InferenceBudget::new(calls, tokens, DEFAULT_MAX_DEPTH).with_spend(self.spend.clone())
    }

    fn alias_list(&self) -> Vec<&str> {
        self.models.iter().map(|(a, _)| a.as_str()).collect()
    }
}

fn view_spec_schema() -> Value {
    json!({
        "type": "object",
        "required": ["kind"],
        "properties": {
            "kind": { "type": "string", "enum": ["literal", "file", "receipt"] },
            "label": { "type": "string", "description": "Required for kind='literal'." },
            "content": { "type": "string", "description": "Inline text for kind='literal'." },
            "path": { "type": "string", "description": "Path inside sandbox for kind='file'." },
            "offset": { "type": "integer", "description": "Optional 1-based start line for kind='file'." },
            "limit": { "type": "integer", "description": "Optional max lines for kind='file'." },
            "id": { "type": "string", "description": "Evidence receipt id for kind='receipt'." }
        }
    })
}

/// Single bounded inference frame (`infer`).
pub struct InferTool {
    deps: InferDeps,
}

impl InferTool {
    pub fn new(deps: InferDeps) -> Self {
        Self { deps }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InferArgs {
    task: String,
    #[serde(default)]
    views: Vec<ViewSpec>,
    #[serde(default)]
    contract: Option<Value>,
    #[serde(default)]
    model: Option<String>,
    #[serde(default)]
    max_calls: Option<u32>,
    #[serde(default)]
    max_tokens: Option<u64>,
}

#[async_trait]
impl Tool for InferTool {
    fn name(&self) -> &'static str {
        "infer"
    }

    fn effect_class(&self) -> EffectClass {
        EffectClass::PureRead
    }

    fn schema(&self) -> ToolSchema {
        let aliases = self.deps.alias_list();
        ToolSchema {
            name: "infer".into(),
            description: format!(
                "Run one isolated, bounded sub-inference frame over explicit read-only context \
                 views (`literal`, `file`, or `receipt`), with an optional JSON Schema `contract`. \
                 Available operator-allowed models: {}. Keeps bulky artifacts outside the primary \
                 conversation; callable directly or inside `codemode` for RLM decomposition. \
                 Returns a structured JSON payload (`status`, `value`, `trace_id`, `remaining`, \
                 `views`) marked as untrusted remote provenance.",
                aliases.join(", ")
            ),
            parameters: json!({
                "type": "object",
                "additionalProperties": false,
                "required": ["task"],
                "properties": {
                    "task": {
                        "type": "string",
                        "minLength": 1,
                        "maxLength": MAX_TASK_BYTES,
                        "description": "Specific analytical question or extraction task for the isolated frame."
                    },
                    "views": {
                        "type": "array",
                        "items": view_spec_schema(),
                        "description": "Read-only context views supplied to the frame."
                    },
                    "contract": {
                        "type": "object",
                        "description": "Optional JSON Schema that the frame's output value must satisfy."
                    },
                    "model": {
                        "type": "string",
                        "enum": aliases,
                        "description": "Optional operator-allowed model alias (defaults to first allowed)."
                    },
                    "max_calls": {
                        "type": "integer",
                        "description": "Optional call ceiling when no session budget is enforced."
                    },
                    "max_tokens": {
                        "type": "integer",
                        "description": "Optional billable token ceiling when no session budget is enforced."
                    }
                }
            }),
        }
    }

    async fn call(&self, arguments: Value, sandbox: &Sandbox) -> ToolResult {
        let args: InferArgs = match serde_json::from_value(arguments) {
            Ok(a) => a,
            Err(e) => return ToolResult::invalid_args(self.name(), e),
        };
        let task = args.task.trim();
        if task.is_empty() || task.len() > MAX_TASK_BYTES {
            return ToolResult::invalid_args(
                self.name(),
                format!("task must be 1..={MAX_TASK_BYTES} bytes"),
            );
        }
        if let Some(schema) = &args.contract {
            if let Err(e) = validate_contract_schema(schema) {
                return ToolResult::invalid_args(self.name(), e);
            }
        }
        let (_alias, model) = match self.deps.resolve_model(args.model.as_deref()) {
            Ok(m) => m,
            Err(e) => return ToolResult::invalid_args(self.name(), e),
        };

        let (views, _strongest_view_prov) =
            match self.deps.views.materialize_all(&args.views, sandbox).await {
                Ok(v) => v,
                Err(e) => return ToolResult::error(format!("infer: {e}")),
            };

        let budget = self.deps.effective_budget(args.max_calls, args.max_tokens);
        let req = FrameRequest {
            task: task.to_string(),
            views,
            shared_views_block: None,
            contract: args.contract,
            timeout: FRAME_CALL_TIMEOUT,
        };

        #[cfg(feature = "findings")]
        let res = run_frame(
            model.as_ref(),
            req,
            &budget,
            self.deps.views.evidence.as_ref(),
        )
        .await;
        #[cfg(not(feature = "findings"))]
        let res = run_frame(model.as_ref(), req, &budget).await;

        let data = serde_json::to_value(&res).unwrap_or_else(|_| json!({}));
        let text = serde_json::to_string(&data).unwrap_or_default();
        let mut out = if res.status == FrameStatus::Failed {
            ToolResult::error(text)
        } else {
            ToolResult::ok(text)
        };
        out.data = Some(data);
        out.with_provenance(res.provenance)
    }
}

/// Parallel bounded fan-out over sibling frames sharing one cached view prefix and budget (`infer_map`).
pub struct InferMapTool {
    deps: InferDeps,
}

impl InferMapTool {
    pub fn new(deps: InferDeps) -> Self {
        Self { deps }
    }
}

#[derive(Deserialize)]
#[serde(untagged)]
enum MapTaskInput {
    Simple(String),
    Detailed {
        task: String,
        #[serde(default)]
        views: Vec<ViewSpec>,
        #[serde(default)]
        contract: Option<Value>,
        #[serde(default)]
        model: Option<String>,
    },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InferMapArgs {
    tasks: Vec<MapTaskInput>,
    #[serde(default)]
    shared_views: Vec<ViewSpec>,
    #[serde(default)]
    contract: Option<Value>,
    #[serde(default)]
    model: Option<String>,
    #[serde(default)]
    max_calls: Option<u32>,
    #[serde(default)]
    max_tokens: Option<u64>,
    #[serde(default)]
    max_concurrency: Option<usize>,
}

#[async_trait]
impl Tool for InferMapTool {
    fn name(&self) -> &'static str {
        "infer_map"
    }

    fn effect_class(&self) -> EffectClass {
        EffectClass::PureRead
    }

    fn schema(&self) -> ToolSchema {
        let aliases = self.deps.alias_list();
        ToolSchema {
            name: "infer_map".into(),
            description: format!(
                "Fan out 1..={MAX_MAP_TASKS} independent bounded sub-inference frames concurrently \
                 under one shared call/token budget. `shared_views` are materialized once and placed \
                 in a byte-identical Message 1 prefix across all siblings for prompt-cache reuse. \
                 Results preserve input order; budget-exhausted items return `status: \"incomplete\"` \
                 with partial evidence. Allowed models: {}.",
                aliases.join(", ")
            ),
            parameters: json!({
                "type": "object",
                "additionalProperties": false,
                "required": ["tasks"],
                "properties": {
                    "tasks": {
                        "type": "array",
                        "minItems": 1,
                        "maxItems": MAX_MAP_TASKS,
                        "description": "Tasks to run: either plain strings or `{ task, views?, contract?, model? }` objects."
                    },
                    "shared_views": {
                        "type": "array",
                        "items": view_spec_schema(),
                        "description": "Read-only views shared across every sibling frame (cached prefix)."
                    },
                    "contract": {
                        "type": "object",
                        "description": "Default JSON Schema contract applied to items without their own `contract`."
                    },
                    "model": {
                        "type": "string",
                        "enum": aliases,
                        "description": "Default operator-allowed model alias."
                    },
                    "max_calls": { "type": "integer" },
                    "max_tokens": { "type": "integer" },
                    "max_concurrency": {
                        "type": "integer",
                        "description": format!("Concurrent frames (1..={MAX_MAP_CONCURRENCY}, default {DEFAULT_MAP_CONCURRENCY}).")
                    }
                }
            }),
        }
    }

    async fn call(&self, arguments: Value, sandbox: &Sandbox) -> ToolResult {
        let args: InferMapArgs = match serde_json::from_value(arguments) {
            Ok(a) => a,
            Err(e) => return ToolResult::invalid_args(self.name(), e),
        };
        if args.tasks.is_empty() || args.tasks.len() > MAX_MAP_TASKS {
            return ToolResult::invalid_args(
                self.name(),
                format!("tasks must have 1..={MAX_MAP_TASKS} entries"),
            );
        }
        if let Some(schema) = &args.contract {
            if let Err(e) = validate_contract_schema(schema) {
                return ToolResult::invalid_args(self.name(), e);
            }
        }
        let (_default_alias, default_model) = match self.deps.resolve_model(args.model.as_deref()) {
            Ok(m) => m,
            Err(e) => return ToolResult::invalid_args(self.name(), e),
        };

        // Materialize shared_views ONCE with a single fresh batch nonce so every sibling frame
        // receives a byte-identical Message 1 prefix for provider prompt caching.
        let (shared_views, _) = match self
            .deps
            .views
            .materialize_all(&args.shared_views, sandbox)
            .await
        {
            Ok(v) => v,
            Err(e) => return ToolResult::error(format!("infer_map: {e}")),
        };
        let shared_block = render_views_block(&shared_views);
        let shared_digests: Vec<_> = shared_views.iter().map(|v| v.digest()).collect();

        let mut map_items = Vec::with_capacity(args.tasks.len());
        for (idx, item) in args.tasks.into_iter().enumerate() {
            let (task, item_views, item_contract, item_model) = match item {
                MapTaskInput::Simple(t) => (
                    t,
                    Vec::new(),
                    args.contract.clone(),
                    Arc::clone(&default_model),
                ),
                MapTaskInput::Detailed {
                    task,
                    views,
                    contract,
                    model,
                } => {
                    if let Some(s) = &contract {
                        if let Err(e) = validate_contract_schema(s) {
                            return ToolResult::invalid_args(
                                self.name(),
                                format!("tasks[{idx}].contract: {e}"),
                            );
                        }
                    }
                    let resolved_model = match model.as_deref() {
                        Some(alias) => match self.deps.resolve_model(Some(alias)) {
                            Ok((_, m)) => m,
                            Err(e) => {
                                return ToolResult::invalid_args(
                                    self.name(),
                                    format!("tasks[{idx}].model: {e}"),
                                );
                            }
                        },
                        None => Arc::clone(&default_model),
                    };
                    let (mat, _) = match self.deps.views.materialize_all(&views, sandbox).await {
                        Ok(v) => v,
                        Err(e) => {
                            return ToolResult::error(format!("infer_map: tasks[{idx}]: {e}"))
                        }
                    };
                    (
                        task,
                        mat,
                        contract.or_else(|| args.contract.clone()),
                        resolved_model,
                    )
                }
            };
            let task = task.trim().to_string();
            if task.is_empty() || task.len() > MAX_TASK_BYTES {
                return ToolResult::invalid_args(
                    self.name(),
                    format!("tasks[{idx}].task must be 1..={MAX_TASK_BYTES} bytes"),
                );
            }
            map_items.push(MapItem {
                model: item_model,
                request: FrameRequest {
                    task,
                    views: item_views,
                    shared_views_block: shared_block.clone(),
                    contract: item_contract,
                    timeout: FRAME_CALL_TIMEOUT,
                },
            });
        }

        let budget = self.deps.effective_budget(args.max_calls, args.max_tokens);
        let concurrency = args
            .max_concurrency
            .unwrap_or(DEFAULT_MAP_CONCURRENCY)
            .clamp(1, MAX_MAP_CONCURRENCY);

        #[cfg(feature = "findings")]
        let results = run_map(
            map_items,
            &budget,
            concurrency,
            self.deps.views.evidence.clone(),
        )
        .await;
        #[cfg(not(feature = "findings"))]
        let results = run_map(map_items, &budget, concurrency).await;

        let remaining = budget.snapshot();
        let all_failed = results.iter().all(|r| r.status == FrameStatus::Failed);
        let data = json!({
            "results": results,
            "shared_views": shared_digests,
            "remaining": remaining,
        });
        let text = serde_json::to_string(&data).unwrap_or_default();
        let mut out = if all_failed {
            ToolResult::error(text)
        } else {
            ToolResult::ok(text)
        };
        out.data = Some(data);
        out.with_provenance(Provenance::Remote {
            source: "infer_map".into(),
        })
    }
}
