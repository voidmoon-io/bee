//! Grouping outcomes so a model reads groups and outliers, not thousands of lines (MOON-408).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// What happened when one case ran.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Outcome {
    pub case: String,
    /// A normalized response signature, such as `icmp:3/4` or `rst`, or `none`.
    pub response: String,
    /// What the sent frame was, as [`crate::Packet::anomaly_set`] gives it.
    #[serde(default)]
    pub anomalies: Vec<String>,
}

/// Cases that drew the same response from frames with the same anomalies.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Group {
    pub response: String,
    pub anomalies: Vec<String>,
    pub count: usize,
    /// The first few cases in the group, in input order.
    pub cases: Vec<String>,
    /// The only case of its kind, when there is more than one group.
    pub outlier: bool,
}

/// Group `outcomes` by (response, anomaly set), largest group first, keeping up to `keep` case
/// ids in each.
pub fn group_outcomes(outcomes: &[Outcome], keep: usize) -> Vec<Group> {
    let mut groups: BTreeMap<(String, Vec<String>), Group> = BTreeMap::new();
    for o in outcomes {
        let mut anomalies = o.anomalies.clone();
        anomalies.sort();
        anomalies.dedup();
        let g = groups
            .entry((o.response.clone(), anomalies.clone()))
            .or_insert_with(|| Group {
                response: o.response.clone(),
                anomalies,
                count: 0,
                cases: Vec::new(),
                outlier: false,
            });
        g.count += 1;
        if g.cases.len() < keep {
            g.cases.push(o.case.clone());
        }
    }
    let many = groups.len() > 1;
    let mut out: Vec<Group> = groups
        .into_values()
        .map(|mut g| {
            g.outlier = many && g.count == 1;
            g
        })
        .collect();
    out.sort_by_key(|g| std::cmp::Reverse(g.count));
    out
}
