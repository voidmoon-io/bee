//! Differential multi-lab comparison for Wire Cases (synthesis #15, MOON-417).
//!
//! Runs the same [`comb_wire::Case`] against two or more labs and folds the per-lab outcomes into
//! a normalized divergence signature. Keeps `"difference_reproduced"` explicitly distinct from
//! `"impact_proven"` (`impact_proven = false`): a protocol difference between two stacks is a lead
//! to investigate, never a proven vulnerability on its own.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::run::{CaseRun, Direction};

/// Whether all labs agreed or diverged on the same Case.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiffClassification {
    /// Every target lab produced the same normalized response signature and answer count.
    Identical,
    /// At least two target labs produced different observable responses to the exact same Case.
    /// Does NOT imply security impact (`impact_proven` remains `false`).
    DifferenceReproduced,
}

/// Summary of one lab's behavior in a differential comparison.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LabDiffEntry {
    pub lab: String,
    pub response: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub anomalies: Vec<String>,
    pub frame_count: usize,
    pub answer_count: usize,
    pub dropped: u32,
}

/// One concrete dimension where target labs disagreed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Divergence {
    pub dimension: String,
    pub by_lab: BTreeMap<String, String>,
}

/// Normalized result of sending one Case to N lab targets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DiffResult {
    pub case_id: String,
    pub classification: DiffClassification,
    /// Always `false` from automated differential execution: proving security impact requires
    /// follow-up confirmation (synthesis #15).
    pub impact_proven: bool,
    /// Deterministic signature grouping Cases that trigger the same multi-lab divergence
    /// (`diff:<16-hex>`).
    pub divergence_signature: String,
    pub labs: Vec<String>,
    pub entries: Vec<LabDiffEntry>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub differences: Vec<Divergence>,
}

/// Compare per-lab [`CaseRun`]s for the same Case and produce a deterministic [`DiffResult`].
pub fn compare_runs(case_id: &str, lab_runs: &[(String, CaseRun)]) -> DiffResult {
    let mut entries = Vec::with_capacity(lab_runs.len());
    let mut labs = Vec::with_capacity(lab_runs.len());
    let mut responses: BTreeMap<String, String> = BTreeMap::new();
    let mut answer_counts: BTreeMap<String, String> = BTreeMap::new();

    for (lab, run) in lab_runs {
        let answer_count = run
            .frames
            .iter()
            .filter(|f| f.direction == Direction::Received && f.step.is_some())
            .count();
        labs.push(lab.clone());
        responses.insert(lab.clone(), run.outcome.response.clone());
        answer_counts.insert(lab.clone(), answer_count.to_string());
        entries.push(LabDiffEntry {
            lab: lab.clone(),
            response: run.outcome.response.clone(),
            anomalies: run.outcome.anomalies.clone(),
            frame_count: run.frames.len(),
            answer_count,
            dropped: run.dropped,
        });
    }

    let mut differences = Vec::new();
    let distinct_responses: BTreeSet<&String> = responses.values().collect();
    if distinct_responses.len() > 1 {
        differences.push(Divergence {
            dimension: "response_signature".into(),
            by_lab: responses.clone(),
        });
    }
    let distinct_counts: BTreeSet<&String> = answer_counts.values().collect();
    if distinct_counts.len() > 1 {
        differences.push(Divergence {
            dimension: "answer_count".into(),
            by_lab: answer_counts.clone(),
        });
    }

    let classification = if differences.is_empty() {
        DiffClassification::Identical
    } else {
        DiffClassification::DifferenceReproduced
    };

    let divergence_signature = compute_divergence_signature(&responses, &answer_counts);

    DiffResult {
        case_id: case_id.to_string(),
        classification,
        impact_proven: false,
        divergence_signature,
        labs,
        entries,
        differences,
    }
}

fn compute_divergence_signature(
    responses: &BTreeMap<String, String>,
    answer_counts: &BTreeMap<String, String>,
) -> String {
    let mut h = Sha256::new();
    for (lab, resp) in responses {
        h.update(lab.as_bytes());
        h.update(b"=");
        h.update(resp.as_bytes());
        h.update(b"|");
        if let Some(cnt) = answer_counts.get(lab) {
            h.update(cnt.as_bytes());
        }
        h.update(b"\n");
    }
    let digest = h.finalize();
    let hex: String = digest.iter().take(8).map(|b| format!("{b:02x}")).collect();
    format!("diff:{hex}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::run::FrameRecord;
    use comb_wire::{Answer, Hex, Outcome};

    fn fake_run(case_id: &str, response: &str, answers: usize) -> CaseRun {
        let mut frames = Vec::new();
        for i in 0..answers {
            frames.push(FrameRecord {
                direction: Direction::Received,
                at_us: (i as u64 + 1) * 100,
                wire_len: 42,
                bytes: Hex(vec![0u8; 42]),
                summary: vec!["ethernet".into()],
                signature: response.into(),
                anomalies: Vec::new(),
                step: Some(0),
                answer: Some(Answer::Reply),
                error: None,
            });
        }
        CaseRun {
            frames,
            dropped: 0,
            outcome: Outcome {
                case: case_id.into(),
                response: response.into(),
                anomalies: Vec::new(),
            },
        }
    }

    #[test]
    fn identical_and_divergent_runs_classify_and_never_claim_impact_proven() {
        let same = compare_runs(
            "case:manual:1",
            &[
                (
                    "netns-basic".into(),
                    fake_run("case:manual:1", "icmp:0/0", 1),
                ),
                ("netns-b".into(), fake_run("case:manual:1", "icmp:0/0", 1)),
            ],
        );
        assert_eq!(same.classification, DiffClassification::Identical);
        assert!(!same.impact_proven);
        assert!(same.differences.is_empty());

        let diff = compare_runs(
            "case:manual:2",
            &[
                (
                    "netns-basic".into(),
                    fake_run("case:manual:2", "icmp:0/0", 1),
                ),
                ("netns-strict".into(), fake_run("case:manual:2", "none", 0)),
            ],
        );
        assert_eq!(
            diff.classification,
            DiffClassification::DifferenceReproduced
        );
        assert!(!diff.impact_proven);
        assert_eq!(diff.differences.len(), 2);
        assert!(diff.divergence_signature.starts_with("diff:"));

        // Same divergence on a different case produces the exact same divergence_signature for grouping.
        let diff2 = compare_runs(
            "case:manual:3",
            &[
                (
                    "netns-basic".into(),
                    fake_run("case:manual:3", "icmp:0/0", 1),
                ),
                ("netns-strict".into(), fake_run("case:manual:3", "none", 0)),
            ],
        );
        assert_eq!(diff.divergence_signature, diff2.divergence_signature);
    }
}
