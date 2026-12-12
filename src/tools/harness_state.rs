//! The `harness_state` tool — reversible candidate edits to non-authoritative harness artifacts
//! (notes, instructions-only skills, and playbook drafts) with rollback IDs and an append-only
//! audit log (MOON-353).
//!
//! ## Security boundary
//! - Proposals ALWAYS enter as [`RevisionStatus::Candidate`] under [`AuthorKind::Agent`].
//! - Promotion (`Candidate` -> `Active`) is deliberately NOT exposed here; only an operator can
//!   promote via `bee harness promote <id>`.
//! - Protected surfaces (`policy`, `hooks`, `breaker`, `chrome`, `config`, etc.) and any skill
//!   declaring capabilities (`requires`, `tools`, `filesystem`, `kind: agent`, etc.) are rejected
//!   fail-closed with zero writes.

use std::path::PathBuf;
use std::str::FromStr;

use bee_core::safe_text::{safe_block, safe_line};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::harness_state::{
    format_diff, format_list, format_revision, AuthorKind, HarnessStateStore, ProposalInput,
    RevisionStatus, TargetKind,
};
use crate::provider::ToolSchema;
use crate::sandbox::Sandbox;
use crate::tools::{Tool, ToolResult};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Args {
    action: String,
    #[serde(default)]
    target_kind: Option<String>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    content: Option<String>,
    #[serde(default)]
    trigger: Option<String>,
    #[serde(default)]
    evidence_refs: Vec<String>,
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    reason: Option<String>,
    #[serde(default)]
    status: Option<String>,
}

/// Model-facing tool backed by [`HarnessStateStore`].
pub struct HarnessStateTool {
    store: HarnessStateStore,
}

impl HarnessStateTool {
    pub fn new(dir: Option<PathBuf>) -> Self {
        let store = match dir {
            Some(d) => HarnessStateStore::new(d),
            None => HarnessStateStore::resolve(None),
        };
        Self { store }
    }
}

#[async_trait::async_trait]
impl Tool for HarnessStateTool {
    fn name(&self) -> &'static str {
        "harness_state"
    }

    fn effect_class(&self) -> crate::tools::EffectClass {
        crate::tools::EffectClass::SessionControl
    }

    fn schema(&self) -> ToolSchema {
        ToolSchema {
            name: "harness_state".to_string(),
            description: "Propose, inspect, diff, or roll back reversible runtime harness-state \
                edits (notes, instructions-only skills, playbook drafts). Every edit enters as a \
                `candidate` revision with a unique rollback ID in `.bee/harness-state/ledger.jsonl`. \
                Runtime edits CANNOT touch policy, hooks, circuit breakers, chrome, or config, and \
                authored skills CANNOT declare `requires`, `tools`, `filesystem`, or `kind: agent`. \
                Promotion to `active` is operator-only (`bee harness promote`)."
                .to_string(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "action": {
                        "type": "string",
                        "enum": ["propose", "list", "show", "diff", "rollback"]
                    },
                    "target_kind": {
                        "type": "string",
                        "enum": ["note", "skill", "playbook_draft"],
                        "description": "Target artifact category (required for `propose`, optional filter for `list`)."
                    },
                    "name": {
                        "type": "string",
                        "description": "Safe ASCII artifact name, e.g. 'triage-checklist' (required for `propose`)."
                    },
                    "content": {
                        "type": "string",
                        "description": "Full replacement markdown/text content (required for `propose`)."
                    },
                    "trigger": {
                        "type": "string",
                        "description": "Why this harness-state edit is being proposed (required for `propose`)."
                    },
                    "evidence_refs": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Optional receipt, episode, or eval IDs supporting this proposal."
                    },
                    "id": {
                        "type": "string",
                        "description": "Revision ID (required for `show`, `diff`, `rollback`)."
                    },
                    "reason": {
                        "type": "string",
                        "description": "Why the revision is being rolled back (required for `rollback`)."
                    },
                    "status": {
                        "type": "string",
                        "enum": ["candidate", "active", "rolled_back"],
                        "description": "Optional status filter for `list` only."
                    }
                },
                "required": ["action"],
                "additionalProperties": false
            }),
        }
    }

    async fn call(&self, arguments: Value, _sandbox: &Sandbox) -> ToolResult {
        let args: Args = match serde_json::from_value(arguments) {
            Ok(a) => a,
            Err(e) => return ToolResult::invalid_args("harness_state", e),
        };

        match args.action.as_str() {
            "propose" => {
                if args.status.is_some() {
                    return ToolResult::error(
                        "harness_state: agent proposals always enter as `candidate`; setting `status` is forbidden",
                    );
                }
                let (Some(kind_raw), Some(name), Some(content), Some(trigger)) = (
                    args.target_kind.as_deref(),
                    args.name,
                    args.content,
                    args.trigger,
                ) else {
                    return ToolResult::invalid_args(
                        "harness_state",
                        "action 'propose' requires target_kind, name, content, and trigger",
                    );
                };
                let target_kind = match TargetKind::from_str(kind_raw) {
                    Ok(k) => k,
                    Err(e) => return ToolResult::error(format!("harness_state: {e}")),
                };
                let input = ProposalInput {
                    target_kind,
                    name,
                    content,
                    trigger,
                    evidence_refs: args.evidence_refs,
                    author: AuthorKind::Agent,
                };
                match self.store.propose(input) {
                    Ok(rec) => {
                        let mut msg = format!(
                            "[bee harness data] Proposed candidate revision {} for {}:{} (status={})\n",
                            safe_line(&rec.id),
                            rec.target_kind,
                            safe_line(&rec.name),
                            rec.status,
                        );
                        msg.push_str(&format!(
                            "rollback_id: {}\n\n--- diff ---\n{}",
                            safe_line(&rec.id),
                            safe_block(&rec.diff)
                        ));
                        ToolResult::ok(msg)
                    }
                    Err(e) => ToolResult::error(format!("harness_state: {e}")),
                }
            }
            "list" => {
                let kind_filter = match args.target_kind.as_deref() {
                    Some(k) => match TargetKind::from_str(k) {
                        Ok(parsed) => Some(parsed),
                        Err(e) => return ToolResult::error(format!("harness_state: {e}")),
                    },
                    None => None,
                };
                let status_filter = match args.status.as_deref() {
                    Some(s) => match RevisionStatus::from_str(s) {
                        Ok(parsed) => Some(parsed),
                        Err(e) => return ToolResult::error(format!("harness_state: {e}")),
                    },
                    None => None,
                };
                match self.store.load_view() {
                    Ok(view) => ToolResult::ok(format_list(&view, kind_filter, status_filter)),
                    Err(e) => ToolResult::error(format!("harness_state: {e}")),
                }
            }
            "show" => {
                let Some(id) = args.id.as_deref() else {
                    return ToolResult::invalid_args("harness_state", "action 'show' requires id");
                };
                match self.store.load_view() {
                    Ok(view) => match view.find_revision(id) {
                        Some(rec) => ToolResult::ok(format_revision(rec)),
                        None => ToolResult::error(format!(
                            "harness_state: revision '{}' not found",
                            safe_line(id)
                        )),
                    },
                    Err(e) => ToolResult::error(format!("harness_state: {e}")),
                }
            }
            "diff" => {
                let Some(id) = args.id.as_deref() else {
                    return ToolResult::invalid_args("harness_state", "action 'diff' requires id");
                };
                match self.store.load_view() {
                    Ok(view) => match view.find_revision(id) {
                        Some(rec) => ToolResult::ok(format_diff(rec)),
                        None => ToolResult::error(format!(
                            "harness_state: revision '{}' not found",
                            safe_line(id)
                        )),
                    },
                    Err(e) => ToolResult::error(format!("harness_state: {e}")),
                }
            }
            "rollback" => {
                let (Some(id), Some(reason)) = (args.id.as_deref(), args.reason.as_deref()) else {
                    return ToolResult::invalid_args(
                        "harness_state",
                        "action 'rollback' requires id and reason",
                    );
                };
                match self.store.rollback(id, reason, AuthorKind::Agent) {
                    Ok(out) => {
                        let restored = match &out.restored_revision_id {
                            Some(prev) => format!("restored prior revision {}", safe_line(prev)),
                            None => "removed artifact (restored absent state)".to_string(),
                        };
                        let msg = format!(
                            "[bee harness data] Rolled back {} ({}:{}) via {} — {}\n\n--- diff ---\n{}",
                            safe_line(&out.target_revision_id),
                            out.target_kind,
                            safe_line(&out.name),
                            safe_line(&out.rollback_event_id),
                            restored,
                            safe_block(&out.diff),
                        );
                        ToolResult::ok(msg)
                    }
                    Err(e) => ToolResult::error(format!("harness_state: {e}")),
                }
            }
            "promote" => ToolResult::error(
                "harness_state: promotion is operator-only; run `bee harness promote <id>` from a terminal",
            ),
            other => ToolResult::invalid_args(
                "harness_state",
                format!("unknown action '{}'", safe_line(other)),
            ),
        }
    }
}
