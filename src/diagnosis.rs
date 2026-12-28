//! Cost-weighted hypothesis/probe diagnosis engine (Phase 6C).
//!
//! Inspired by Autolith's `diagnosis.run` and aligned with `bee`'s read-only capability discipline:
//! given a small set of competing hypotheses (each predicting structured fact patterns or
//! negations) and cost-annotated read-only probes, the harness greedily picks the next probe
//! maximizing **hypotheses distinguished per unit cost** and runs probes without intervening LLM
//! round trips until at most one hypothesis survives or no remaining probe can narrow the set.
//!
//! Safety invariant: every probe tool is verified to be [`EffectClass::PureRead`] on the active
//! [`crate::tools::ToolRegistry`] before execution; mutating or shell-arbitrary tools are refused.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::provider::{Provenance, ToolCall, ToolSchema};
use crate::sandbox::Sandbox;
use crate::tools::codemode::merge_provenance;
use crate::tools::runtime::{EffectClass, ToolFailure};
use crate::tools::{Tool, ToolRegistry, ToolResult};

/// Placeholder tool registered under `"diagnose"`. Execution is routed through
/// [`ToolRegistry::execute`] so probes run against the session's live read-only tools
/// without reference cycles.
pub struct DiagnoseTool;

#[async_trait::async_trait]
impl Tool for DiagnoseTool {
    fn name(&self) -> &'static str {
        "diagnose"
    }

    fn effect_class(&self) -> EffectClass {
        EffectClass::PureRead
    }

    fn schema(&self) -> ToolSchema {
        ToolSchema {
            name: "diagnose".into(),
            description: format!(
                "Run a cost-weighted hypothesis/probe diagnosis loop without intervening LLM \
                 round trips. Supply 1..={MAX_HYPOTHESES} competing hypotheses (each predicting \
                 ground facts or negations) and 1..={MAX_PROBES} read-only (`PureRead`) probes \
                 with positive costs and deterministic `observes` rules (`succeeded`, `contains`, \
                 `json_pointer_eq`). The harness greedily runs the probe maximizing hypotheses \
                 distinguished per unit cost until <= 1 hypothesis survives or probes stop \
                 distinguishing them."
            ),
            parameters: json!({
                "type": "object",
                "additionalProperties": false,
                "required": ["hypotheses", "probes"],
                "properties": {
                    "hypotheses": {
                        "type": "array",
                        "minItems": 1,
                        "maxItems": MAX_HYPOTHESES,
                        "items": {
                            "type": "object",
                            "required": ["id", "predicts"],
                            "properties": {
                                "id": { "type": "string" },
                                "description": { "type": "string" },
                                "repair": { "type": "string" },
                                "predicts": {
                                    "type": "array",
                                    "minItems": 1,
                                    "items": {
                                        "type": "object",
                                        "required": ["predicate"],
                                        "properties": {
                                            "predicate": { "type": "string" },
                                            "args": { "type": "array", "items": { "type": "string" } },
                                            "negated": { "type": "boolean" }
                                        }
                                    }
                                }
                            }
                        }
                    },
                    "probes": {
                        "type": "array",
                        "maxItems": MAX_PROBES,
                        "items": {
                            "type": "object",
                            "required": ["id", "tool", "observes"],
                            "properties": {
                                "id": { "type": "string" },
                                "tool": { "type": "string" },
                                "arguments": { "type": "object" },
                                "cost": { "type": "number" },
                                "observes": { "type": "array" }
                            }
                        }
                    },
                    "known_facts": { "type": "array" },
                    "max_steps": { "type": "integer", "minimum": 1, "maximum": MAX_STEPS }
                }
            }),
        }
    }

    async fn call(&self, _arguments: Value, _sandbox: &Sandbox) -> ToolResult {
        ToolFailure::unavailable("diagnose must be invoked through ToolRegistry", None)
            .into_tool_result()
    }
}

/// Execute a `"diagnose"` tool call against `registry` and `sandbox`.
pub(crate) async fn execute_tool(
    registry: &ToolRegistry,
    arguments: Value,
    sandbox: &Sandbox,
) -> ToolResult {
    let spec: DiagnosisSpec = match serde_json::from_value(arguments) {
        Ok(s) => s,
        Err(e) => return ToolResult::invalid_args("diagnose", e),
    };
    match run_diagnosis(&spec, registry, sandbox).await {
        Ok((res, provenance)) => {
            let data = serde_json::to_value(&res).unwrap_or_else(|_| json!({}));
            let text = serde_json::to_string(&data).unwrap_or_default();
            let mut out = ToolResult::ok(text).with_provenance(provenance);
            out.data = Some(data);
            out
        }
        Err(why) => ToolResult::error(format!("diagnose: {why}")),
    }
}

/// Hard bounds keeping one `diagnose` invocation small, fast, and predictable.
pub const MAX_HYPOTHESES: usize = 8;
pub const MAX_PROBES: usize = 12;
pub const DEFAULT_MAX_STEPS: usize = 4;
pub const MAX_STEPS: usize = 8;

/// One structured fact prediction (or its explicit negation) attached to a hypothesis.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FactPattern {
    pub predicate: String,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub negated: bool,
}

impl FactPattern {
    /// Canonical ground atom key `(predicate, args)` ignoring polarity.
    pub fn atom_key(&self) -> (String, Vec<String>) {
        (self.predicate.clone(), self.args.clone())
    }

    /// Expected truth value of this atom under the pattern.
    pub fn expected_truth(&self) -> bool {
        !self.negated
    }
}

/// One competing explanation weighed by the diagnosis engine.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Hypothesis {
    pub id: String,
    #[serde(default)]
    pub description: Option<String>,
    pub predicts: Vec<FactPattern>,
    #[serde(default)]
    pub repair: Option<String>,
}

/// How one probe's [`ToolResult`] is translated into a ground boolean fact.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum FactRule {
    /// True iff `!result.is_error`.
    Succeeded {
        predicate: String,
        #[serde(default)]
        args: Vec<String>,
    },
    /// True iff `!result.is_error` and `result.content` contains `needle`.
    Contains {
        predicate: String,
        #[serde(default)]
        args: Vec<String>,
        needle: String,
    },
    /// True iff `result.data` (or parsed JSON content) at RFC-6901 `pointer` equals `equals`.
    JsonPointerEq {
        predicate: String,
        #[serde(default)]
        args: Vec<String>,
        pointer: String,
        equals: Value,
    },
}

impl FactRule {
    pub fn atom_key(&self) -> (String, Vec<String>) {
        match self {
            Self::Succeeded { predicate, args }
            | Self::Contains {
                predicate, args, ..
            }
            | Self::JsonPointerEq {
                predicate, args, ..
            } => (predicate.clone(), args.clone()),
        }
    }

    /// Evaluate this rule against `result`, producing `(atom_key, observed_truth)`.
    pub fn observe(&self, result: &ToolResult) -> ((String, Vec<String>), bool) {
        let truth = match self {
            Self::Succeeded { .. } => !result.is_error,
            Self::Contains { needle, .. } => !result.is_error && result.content.contains(needle),
            Self::JsonPointerEq {
                pointer, equals, ..
            } => {
                let val = result
                    .data
                    .as_ref()
                    .cloned()
                    .or_else(|| serde_json::from_str::<Value>(&result.content).ok());
                !result.is_error
                    && val
                        .as_ref()
                        .and_then(|v| v.pointer(pointer))
                        .is_some_and(|found| found == equals)
            }
        };
        (self.atom_key(), truth)
    }
}

/// One read-only probe the diagnosis engine may run.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProbeSpec {
    pub id: String,
    pub tool: String,
    #[serde(default = "default_empty_obj")]
    pub arguments: Value,
    #[serde(default = "default_cost")]
    pub cost: f64,
    pub observes: Vec<FactRule>,
}

fn default_empty_obj() -> Value {
    json!({})
}

fn default_cost() -> f64 {
    1.0
}

/// Input specification for one `diagnose` run.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiagnosisSpec {
    pub hypotheses: Vec<Hypothesis>,
    pub probes: Vec<ProbeSpec>,
    /// Facts already known before running any probes: `[ { predicate, args?, negated? } ]`.
    #[serde(default)]
    pub known_facts: Vec<FactPattern>,
    #[serde(default)]
    pub max_steps: Option<usize>,
}

/// Terminal diagnosis state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiagnosisStatus {
    /// Exactly one hypothesis survived.
    Resolved,
    /// Two or more hypotheses survived after exhausting probes/budget.
    Ambiguous,
    /// Every hypothesis was contradicted by observed facts.
    Refuted,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HypothesisSummary {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repair: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EliminatedHypothesis {
    pub id: String,
    pub contradicted_by: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ObservedFact {
    pub predicate: String,
    pub args: Vec<String>,
    pub truth: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecutedProbe {
    pub id: String,
    pub tool: String,
    pub cost: f64,
    pub score_per_cost: f64,
    pub is_error: bool,
    pub observed: Vec<ObservedFact>,
}

/// Structured result of one diagnosis run.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiagnosisResult {
    pub status: DiagnosisStatus,
    pub surviving: Vec<HypothesisSummary>,
    pub eliminated: Vec<EliminatedHypothesis>,
    pub probes_run: Vec<ExecutedProbe>,
    pub total_cost: f64,
}

/// Validate a [`DiagnosisSpec`] before executing any probes.
pub fn validate_spec(spec: &DiagnosisSpec) -> Result<(), String> {
    if spec.hypotheses.is_empty() || spec.hypotheses.len() > MAX_HYPOTHESES {
        return Err(format!(
            "hypotheses must contain 1..={MAX_HYPOTHESES} entries"
        ));
    }
    if spec.probes.len() > MAX_PROBES {
        return Err(format!("probes must contain at most {MAX_PROBES} entries"));
    }
    let mut hyp_ids = BTreeSet::new();
    for h in &spec.hypotheses {
        if h.id.trim().is_empty() {
            return Err("every hypothesis requires a non-empty `id`".into());
        }
        if !hyp_ids.insert(h.id.as_str()) {
            return Err(format!("duplicate hypothesis id `{}`", h.id));
        }
        if h.predicts.is_empty() {
            return Err(format!(
                "hypothesis `{}` must predict at least one fact pattern",
                h.id
            ));
        }
    }
    let mut probe_ids = BTreeSet::new();
    for p in &spec.probes {
        if p.id.trim().is_empty() {
            return Err("every probe requires a non-empty `id`".into());
        }
        if !probe_ids.insert(p.id.as_str()) {
            return Err(format!("duplicate probe id `{}`", p.id));
        }
        if !(p.cost.is_finite() && p.cost > 0.0) {
            return Err(format!("probe `{}` cost must be finite and > 0", p.id));
        }
        if p.observes.is_empty() {
            return Err(format!(
                "probe `{}` must declare at least one observation rule",
                p.id
            ));
        }
    }
    Ok(())
}

/// Compute how many surviving hypothesis pairs `probe` can distinguish per unit cost given
/// already-known facts.
///
/// For each unobserved atom the probe can establish, counts how many surviving hypotheses predict
/// `true` (`pos`) vs `false` (`neg`). A probe that splits surviving hypotheses (`pos * neg`
/// distinguishing pairs, plus credit for atoms that can refute at least one hypothesis when
/// contradicted) scores higher; dividing by `probe.cost` favors cheap high-information probes.
pub fn score_probe(
    probe: &ProbeSpec,
    surviving: &[&Hypothesis],
    known: &BTreeMap<(String, Vec<String>), bool>,
) -> f64 {
    if surviving.is_empty() {
        return 0.0;
    }
    let mut seen_atoms = BTreeSet::new();
    let mut total_gain = 0.0;
    for rule in &probe.observes {
        let atom = rule.atom_key();
        if known.contains_key(&atom) || !seen_atoms.insert(atom.clone()) {
            continue;
        }
        let mut pos = 0usize;
        let mut neg = 0usize;
        for h in surviving {
            for pat in &h.predicts {
                if pat.atom_key() == atom {
                    if pat.expected_truth() {
                        pos += 1;
                    } else {
                        neg += 1;
                    }
                    break;
                }
            }
        }
        let pairs = (pos * neg) as f64;
        // Even if only one side mentions the atom, observing its negation can still refute those
        // hypotheses (weighted lightly compared to a direct split between surviving hypotheses).
        let refutation_potential = if pairs > 0.0 {
            pairs
        } else if pos + neg > 0 && surviving.len() == 1 {
            1.0
        } else if pos + neg > 0 && (pos + neg) < surviving.len() {
            0.5 * (pos + neg) as f64
        } else {
            0.0
        };
        total_gain += refutation_potential;
    }
    total_gain / probe.cost
}

/// Select the index of the highest-scoring unrun probe in `probes`, returning `(idx, score)`.
pub fn select_next_probe(
    probes: &[ProbeSpec],
    used: &BTreeSet<usize>,
    surviving: &[&Hypothesis],
    known: &BTreeMap<(String, Vec<String>), bool>,
) -> Option<(usize, f64)> {
    let mut best: Option<(usize, f64)> = None;
    for (idx, probe) in probes.iter().enumerate() {
        if used.contains(&idx) {
            continue;
        }
        let score = score_probe(probe, surviving, known);
        if score <= 0.0 {
            continue;
        }
        if best.is_none_or(|(_, best_score)| score > best_score) {
            best = Some((idx, score));
        }
    }
    best
}

fn check_contradiction(
    h: &Hypothesis,
    known: &BTreeMap<(String, Vec<String>), bool>,
) -> Option<String> {
    for pat in &h.predicts {
        if let Some(&actual) = known.get(&pat.atom_key()) {
            if actual != pat.expected_truth() {
                let args = if pat.args.is_empty() {
                    String::new()
                } else {
                    format!("({})", pat.args.join(", "))
                };
                return Some(format!(
                    "{}{args} was {actual}, expected {}",
                    pat.predicate,
                    pat.expected_truth()
                ));
            }
        }
    }
    None
}

/// Execute one cost-weighted diagnosis run over read-only tools registered in `registry`.
pub async fn run_diagnosis(
    spec: &DiagnosisSpec,
    registry: &ToolRegistry,
    sandbox: &Sandbox,
) -> Result<(DiagnosisResult, Provenance), String> {
    validate_spec(spec)?;

    // Safety gate: verify every probe targets an existing `EffectClass::PureRead` tool on the
    // active Tool surface (and never recurses into `diagnose` itself).
    for probe in &spec.probes {
        if probe.tool == "diagnose" {
            return Err("diagnose probes cannot recursively invoke `diagnose`".into());
        }
        let Some(effect) = registry.effect_class_of(&probe.tool) else {
            return Err(format!(
                "probe `{}` names unknown or unavailable tool `{}`",
                probe.id, probe.tool
            ));
        };
        if effect != EffectClass::PureRead {
            return Err(format!(
                "probe `{}` tool `{}` is not read-only (only PureRead tools may run inside \
                 diagnose)",
                probe.id, probe.tool
            ));
        }
    }

    let max_steps = spec
        .max_steps
        .unwrap_or(DEFAULT_MAX_STEPS)
        .clamp(1, MAX_STEPS);

    let mut known: BTreeMap<(String, Vec<String>), bool> = BTreeMap::new();
    for kf in &spec.known_facts {
        known.insert(kf.atom_key(), kf.expected_truth());
    }

    let mut eliminated: Vec<EliminatedHypothesis> = Vec::new();
    let mut alive_indices: Vec<usize> = (0..spec.hypotheses.len()).collect();

    let prune = |alive: &mut Vec<usize>,
                 elim: &mut Vec<EliminatedHypothesis>,
                 facts: &BTreeMap<(String, Vec<String>), bool>| {
        alive.retain(|&i| {
            let h = &spec.hypotheses[i];
            if let Some(reason) = check_contradiction(h, facts) {
                elim.push(EliminatedHypothesis {
                    id: h.id.clone(),
                    contradicted_by: reason,
                });
                false
            } else {
                true
            }
        });
    };

    prune(&mut alive_indices, &mut eliminated, &known);

    let mut used_probes: BTreeSet<usize> = BTreeSet::new();
    let mut probes_run: Vec<ExecutedProbe> = Vec::new();
    let mut total_cost = 0.0;
    let mut taint = Provenance::Harness;

    for step in 0..max_steps {
        if alive_indices.len() <= 1 {
            break;
        }
        let surviving_refs: Vec<&Hypothesis> =
            alive_indices.iter().map(|&i| &spec.hypotheses[i]).collect();
        let Some((probe_idx, score)) =
            select_next_probe(&spec.probes, &used_probes, &surviving_refs, &known)
        else {
            break;
        };
        used_probes.insert(probe_idx);
        let probe = &spec.probes[probe_idx];

        let tc = ToolCall {
            id: format!("diag-{step}-{}", probe.id),
            name: probe.tool.clone(),
            arguments: probe.arguments.clone(),
            signature: None,
        };
        let res = registry.execute(&tc, sandbox).await;
        merge_provenance(&mut taint, &res.provenance);
        total_cost += probe.cost;

        let mut observed = Vec::with_capacity(probe.observes.len());
        for rule in &probe.observes {
            let (atom, truth) = rule.observe(&res);
            known.insert(atom.clone(), truth);
            observed.push(ObservedFact {
                predicate: atom.0,
                args: atom.1,
                truth,
            });
        }
        probes_run.push(ExecutedProbe {
            id: probe.id.clone(),
            tool: probe.tool.clone(),
            cost: probe.cost,
            score_per_cost: score,
            is_error: res.is_error,
            observed,
        });

        prune(&mut alive_indices, &mut eliminated, &known);
    }

    let status = match alive_indices.len() {
        0 => DiagnosisStatus::Refuted,
        1 => DiagnosisStatus::Resolved,
        _ => DiagnosisStatus::Ambiguous,
    };
    let surviving: Vec<HypothesisSummary> = alive_indices
        .into_iter()
        .map(|i| {
            let h = &spec.hypotheses[i];
            HypothesisSummary {
                id: h.id.clone(),
                description: h.description.clone(),
                repair: h.repair.clone(),
            }
        })
        .collect();

    Ok((
        DiagnosisResult {
            status,
            surviving,
            eliminated,
            probes_run,
            total_cost,
        },
        taint,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefers_higher_information_gain_per_unit_cost() {
        let h_a = Hypothesis {
            id: "a".into(),
            description: None,
            predicts: vec![
                FactPattern {
                    predicate: "x".into(),
                    args: vec![],
                    negated: false,
                },
                FactPattern {
                    predicate: "y".into(),
                    args: vec![],
                    negated: false,
                },
            ],
            repair: None,
        };
        let h_b = Hypothesis {
            id: "b".into(),
            description: None,
            predicts: vec![
                FactPattern {
                    predicate: "x".into(),
                    args: vec![],
                    negated: true,
                },
                FactPattern {
                    predicate: "y".into(),
                    args: vec![],
                    negated: true,
                },
            ],
            repair: None,
        };
        let expensive = ProbeSpec {
            id: "expensive".into(),
            tool: "read_file".into(),
            arguments: json!({}),
            cost: 10.0,
            observes: vec![FactRule::Succeeded {
                predicate: "x".into(),
                args: vec![],
            }],
        };
        let cheap = ProbeSpec {
            id: "cheap".into(),
            tool: "read_file".into(),
            arguments: json!({}),
            cost: 1.0,
            observes: vec![FactRule::Succeeded {
                predicate: "y".into(),
                args: vec![],
            }],
        };
        let surviving = vec![&h_a, &h_b];
        let known = BTreeMap::new();
        let (idx, score) =
            select_next_probe(&[expensive, cheap], &BTreeSet::new(), &surviving, &known).unwrap();
        assert_eq!(idx, 1, "cheaper equally-informative probe must win");
        assert!((score - 1.0).abs() < 1e-9);
    }
}
