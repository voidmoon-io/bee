//! `lesson_propose`, `lesson_recheck` and `lesson_contradict` (harness-factory 03): the model's
//! window onto [`crate::lessons`].
//!
//! None of them takes a lesson's state. `lesson_propose` offers text and a check; code admits it or
//! refuses it. `lesson_recheck` re-runs a check; the result decides. `lesson_contradict` cites a
//! receipt, which only marks the lesson suspect, then rechecks it the same way.

use std::collections::BTreeMap;
use std::path::PathBuf;

use serde::Deserialize;
use serde_json::json;

use crate::evidence::EvidenceStore;
use crate::lessons::{self, Ledger, Lesson, Outcome, Proposal, Rechecker};
use crate::provider::ToolSchema;
use crate::sandbox::Sandbox;
use crate::security::ReproductionProfile;
use crate::tools::{Tool, ToolResult};

/// One of the three lesson tools, with what each needs.
pub struct LessonTool {
    name: &'static str,
    ledger: Option<Ledger>,
    evidence: Option<EvidenceStore>,
    profiles: BTreeMap<String, ReproductionProfile>,
    worker: Option<PathBuf>,
}

impl LessonTool {
    pub fn new(
        name: &'static str,
        ledger: Option<Ledger>,
        evidence: Option<EvidenceStore>,
        profiles: BTreeMap<String, ReproductionProfile>,
        worker: Option<PathBuf>,
    ) -> Self {
        LessonTool {
            name,
            ledger,
            evidence,
            profiles,
            worker,
        }
    }

    fn rechecker(&self) -> Result<Rechecker, String> {
        Ok(Rechecker {
            evidence: self
                .evidence
                .clone()
                .ok_or("the evidence store is not configured")?,
            profiles: self.profiles.clone(),
            worker: self
                .worker
                .clone()
                .map(Ok)
                .unwrap_or_else(std::env::current_exe)
                .map_err(|e| e.to_string())?,
        })
    }

    /// Recheck `lesson` on its repository's current commit and record what it showed.
    async fn recheck(
        &self,
        ledger: &Ledger,
        lesson: &Lesson,
        sandbox: &Sandbox,
    ) -> Result<Outcome, String> {
        let rechecker = self.rechecker()?;
        let outcome = match rechecker
            .current_pin(sandbox, &lesson.scope.repository)
            .await
        {
            Ok(pin) => rechecker.run(lesson, &pin, sandbox).await,
            Err(reason) => Outcome::Inconclusive { reason },
        };
        let (ledger, id, recorded) = (ledger.clone(), lesson.id.clone(), outcome.clone());
        blocking(move || lessons::record(&ledger, &id, &recorded).map_err(|e| e.to_string()))
            .await?;
        Ok(outcome)
    }
}

async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> Result<T, String> + Send + 'static,
) -> Result<T, String> {
    tokio::task::spawn_blocking(work)
        .await
        .map_err(|e| e.to_string())?
}

fn describe(outcome: &Outcome) -> String {
    match outcome {
        Outcome::Proven { commit, receipt_id } => format!(
            "proven again on {} (receipt {receipt_id}); the lesson is alive",
            lessons::short(commit)
        ),
        Outcome::Killed { reason, receipt_id } => format!(
            "the lesson is dead: {reason}{}",
            receipt_id
                .as_deref()
                .map(|r| format!(" (receipt {r})"))
                .unwrap_or_default()
        ),
        Outcome::Inconclusive { reason } => {
            format!("inconclusive, the lesson's state is unchanged: {reason}")
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct IdArgs {
    id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ContradictArgs {
    id: String,
    receipt_id: String,
}

#[async_trait::async_trait]
impl Tool for LessonTool {
    fn name(&self) -> &'static str {
        self.name
    }

    fn effect_class(&self) -> crate::tools::EffectClass {
        if self.name == "lesson_propose" {
            crate::tools::EffectClass::IdempotentAppend
        } else {
            crate::tools::EffectClass::SessionControl
        }
    }

    fn schema(&self) -> ToolSchema {
        let (description, parameters) = match self.name {
            "lesson_propose" => (
                format!(
                    "Propose a lesson about this target for later episodes: one line of at most {} \
                     characters, and `check`, the repro_run receipt that proves it. Code decides \
                     admission: the report must have run on a materialized source snapshot, every \
                     control must have stayed quiet, and every positive must have fired the signal. \
                     A `tried` lesson (an approach that failed) instead cites a complete report that \
                     did not reproduce. Kinds: fact (how the target works), recipe (a setup that \
                     works), tried, primitive (a proven capability). A refused proposal writes \
                     nothing.",
                    lessons::MAX_TEXT_CHARS
                ),
                json!({"type":"object","additionalProperties":false,"properties":{
                    "kind":{"type":"string","enum":["fact","recipe","tried","primitive"]},
                    "text":{"type":"string","minLength":1,"maxLength":lessons::MAX_TEXT_CHARS},
                    "check":{"type":"string","description":"repro_run receipt id"}
                },"required":["kind","text","check"]}),
            ),
            "lesson_recheck" => (
                "Re-run a lesson's check on its repository's current commit, in a fresh process on \
                 materialized source. The same decision keeps it alive; a different one kills it."
                    .to_string(),
                json!({"type":"object","additionalProperties":false,"properties":{
                    "id":{"type":"string"}
                },"required":["id"]}),
            ),
            _ => (
                "Report a receipt that contradicts a lesson. This marks the lesson suspect, never \
                 dead; its check is then re-run, and only that result can kill it."
                    .to_string(),
                json!({"type":"object","additionalProperties":false,"properties":{
                    "id":{"type":"string"},
                    "receipt_id":{"type":"string","description":"a receipt of this session"}
                },"required":["id","receipt_id"]}),
            ),
        };
        ToolSchema {
            name: self.name.into(),
            description,
            parameters,
        }
    }

    async fn call(&self, arguments: serde_json::Value, sandbox: &Sandbox) -> ToolResult {
        let Some(ledger) = self.ledger.clone() else {
            return ToolResult::error(format!(
                "{}: the lessons ledger is not configured",
                self.name
            ));
        };
        let Some(store) = self.evidence.clone() else {
            return ToolResult::error(format!(
                "{}: the evidence store is not configured",
                self.name
            ));
        };
        match self.name {
            "lesson_propose" => {
                let proposal: Proposal = match serde_json::from_value(arguments) {
                    Ok(p) => p,
                    Err(e) => return ToolResult::invalid_args(self.name, e),
                };
                match blocking(move || {
                    lessons::propose(&ledger, &store, proposal).map_err(|e| e.to_string())
                })
                .await
                {
                    Ok(lesson) => ToolResult::ok(format!(
                        "lesson {} is in the ledger ({}, {}, last proven {} on {})",
                        lesson.id,
                        lesson.kind.as_str(),
                        lesson.state.label(),
                        lessons::date(lesson.last_proven_at),
                        lessons::short(&lesson.last_proven_commit)
                    )),
                    Err(e) => ToolResult::error(format!("lesson_propose: {e}")),
                }
            }
            "lesson_recheck" => {
                let args: IdArgs = match serde_json::from_value(arguments) {
                    Ok(a) => a,
                    Err(e) => return ToolResult::invalid_args(self.name, e),
                };
                let lesson = {
                    let ledger = ledger.clone();
                    match blocking(move || ledger.fold().map_err(|e| e.to_string())).await {
                        Ok(view) => view.get(&args.id).cloned(),
                        Err(e) => return ToolResult::error(format!("lesson_recheck: {e}")),
                    }
                };
                let Some(lesson) = lesson else {
                    return ToolResult::error(format!("lesson_recheck: no lesson `{}`", args.id));
                };
                if let lessons::State::Dead { reason, .. } = &lesson.state {
                    return ToolResult::error(format!(
                        "lesson_recheck: lesson `{}` is already dead: {reason}",
                        lesson.id
                    ));
                }
                match self.recheck(&ledger, &lesson, sandbox).await {
                    Ok(outcome) => {
                        ToolResult::ok(format!("lesson {}: {}", lesson.id, describe(&outcome)))
                    }
                    Err(e) => ToolResult::error(format!("lesson_recheck: {e}")),
                }
            }
            _ => {
                let args: ContradictArgs = match serde_json::from_value(arguments) {
                    Ok(a) => a,
                    Err(e) => return ToolResult::invalid_args(self.name, e),
                };
                let lesson = {
                    let ledger = ledger.clone();
                    match blocking(move || {
                        lessons::contradict(&ledger, &store, &args.id, &args.receipt_id)
                            .map_err(|e| e.to_string())
                    })
                    .await
                    {
                        Ok(lesson) => lesson,
                        Err(e) => return ToolResult::error(format!("lesson_contradict: {e}")),
                    }
                };
                match self.recheck(&ledger, &lesson, sandbox).await {
                    Ok(outcome) => ToolResult::ok(format!(
                        "lesson {} marked suspect; recheck: {}",
                        lesson.id,
                        describe(&outcome)
                    )),
                    Err(e) => ToolResult::error(format!(
                        "lesson_contradict: lesson {} marked suspect, but its recheck failed: {e}",
                        lesson.id
                    )),
                }
            }
        }
    }
}
