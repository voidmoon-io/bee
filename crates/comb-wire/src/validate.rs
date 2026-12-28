//! Mechanical validation for agent-authored declarative protocol layers (MOON-419, synthesis #1 & #21).
//!
//! Before a custom [`LayerDesc`] is accepted into a live [`Registry`], it passes four mechanical
//! gates in a disposable clone of the registry (transactional — nothing mutates on failure):
//! 1. **Static descriptor & schema check:** [`LayerDesc::validate`], no shadowing of built-in or
//!    already-registered layers, and no zero-byte self-dispatch cycles.
//! 2. **Corpus matching:** every sample frame must actually dissect into the new layer (not fall
//!    through to `raw`).
//! 3. **Byte-exact round-trip & constraints:** `build(dissect(sample)) == sample`, zero unexpected
//!    anomalies when requested, and every declared `expected_fields` uint assertion must match.
//! 4. **Case sealing check:** sealing and verifying a [`Case`] over the first corpus sample must
//!    succeed so downstream mutation/fuzzing strategies can operate on the layer cleanly.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::case::{Case, Seed};
use crate::desc::{FieldKind, LayerDesc, LenSpec};
use crate::dissect::DissectOptions;
use crate::registry::Registry;
use crate::value::Value;

/// Maximum corpus samples accepted in a single validation call.
pub const MAX_CORPUS_SAMPLES: usize = 64;
/// Maximum custom layers a single session registry should register past the built-in set.
pub const MAX_CUSTOM_LAYERS: usize = 32;

/// One captured or synthetic sample frame used to mechanically verify a custom [`LayerDesc`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LayerSample {
    /// Raw frame bytes.
    pub bytes: Vec<u8>,
    /// Outermost layer to start dissection at (`None` starts directly at the custom layer's name).
    pub first: Option<String>,
    /// If `true`, any [`crate::Anomaly`] recorded on the custom layer fails validation.
    pub expect_no_anomalies: bool,
    /// Optional `field_name -> expected uint value` constraints verified on the parsed custom layer.
    pub expected_fields: BTreeMap<String, u64>,
}

impl LayerSample {
    /// Convenience constructor checking byte-exact round-trip and zero anomalies on `bytes`.
    pub fn new(bytes: Vec<u8>) -> Self {
        Self {
            bytes,
            first: None,
            expect_no_anomalies: true,
            expected_fields: BTreeMap::new(),
        }
    }
}

/// One concrete validation failure with an actionable fix hint (synthesis #14 & #21).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidationIssue {
    pub check: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sample: Option<usize>,
    pub detail: String,
    pub hint: String,
}

/// Mechanical validation result for a candidate [`LayerDesc`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LayerValidationReport {
    pub accepted: bool,
    pub layer: String,
    pub field_count: usize,
    pub samples_checked: usize,
    pub round_trips_passed: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub issues: Vec<ValidationIssue>,
}

/// Mechanically validate `desc` against `base` and `corpus` without mutating `base`.
pub fn validate_layer(
    base: &Registry,
    desc: &LayerDesc,
    corpus: &[LayerSample],
) -> LayerValidationReport {
    let mut issues = Vec::new();
    let layer_name = desc.name.clone();
    let field_count = desc.fields.len();

    // 1. Static descriptor & schema checks.
    if let Err(err) = desc.validate() {
        issues.push(ValidationIssue {
            check: "static_schema".into(),
            sample: None,
            detail: err.to_string(),
            hint: "Fix the descriptor field names, bit alignment, LenSpec references, or computed relation targets.".into(),
        });
    }
    if base.get(&layer_name).is_some() {
        issues.push(ValidationIssue {
            check: "duplicate_layer".into(),
            sample: None,
            detail: format!("layer `{layer_name}` is already registered"),
            hint: "Choose a distinct layer name that does not shadow a built-in or previously loaded layer.".into(),
        });
    }
    if has_zero_byte_self_dispatch(desc) {
        issues.push(ValidationIssue {
            check: "self_dispatch_cycle".into(),
            sample: None,
            detail: format!(
                "layer `{layer_name}` has 0 minimum fixed header bytes and can dispatch to itself"
            ),
            hint: "Ensure a self-dispatching layer consumes at least 1 fixed byte before dispatching to itself.".into(),
        });
    }
    if corpus.is_empty() {
        issues.push(ValidationIssue {
            check: "corpus_empty".into(),
            sample: None,
            detail: "at least one sample frame is required for mechanical validation".into(),
            hint: "Provide 1..=64 captured or synthetic frames in `corpus` so round-trip and constraints can be verified.".into(),
        });
    } else if corpus.len() > MAX_CORPUS_SAMPLES {
        issues.push(ValidationIssue {
            check: "corpus_too_large".into(),
            sample: None,
            detail: format!(
                "corpus has {} samples; maximum is {MAX_CORPUS_SAMPLES}",
                corpus.len()
            ),
            hint: "Reduce the validation corpus to at most 64 representative frames.".into(),
        });
    }

    if !issues.is_empty() {
        return LayerValidationReport {
            accepted: false,
            layer: layer_name,
            field_count,
            samples_checked: 0,
            round_trips_passed: 0,
            issues,
        };
    }

    // 2. Register into a disposable candidate registry and run corpus checks.
    let mut candidate = base.clone();
    if let Err(err) = candidate.register(desc.clone()) {
        issues.push(ValidationIssue {
            check: "static_schema".into(),
            sample: None,
            detail: err.to_string(),
            hint: "Fix the descriptor error reported by Registry::register.".into(),
        });
        return LayerValidationReport {
            accepted: false,
            layer: layer_name,
            field_count,
            samples_checked: 0,
            round_trips_passed: 0,
            issues,
        };
    }
    // Exercise JSON Schema generation to guarantee schema invariants hold for every field.
    let _ = desc.json_schema();

    let mut round_trips_passed = 0usize;
    for (idx, sample) in corpus.iter().enumerate() {
        let first = sample.first.as_deref().unwrap_or(&layer_name);
        let pkt = candidate.dissect(first, &sample.bytes, &DissectOptions::default());

        let matched: Vec<_> = pkt.layers.iter().filter(|l| l.kind == layer_name).collect();
        if matched.is_empty() {
            issues.push(ValidationIssue {
                check: "layer_not_matched".into(),
                sample: Some(idx),
                detail: format!(
                    "dissecting sample {idx} from `{first}` produced layers {:?} without `{layer_name}`",
                    pkt.layers.iter().map(|l| l.kind.as_str()).collect::<Vec<_>>()
                ),
                hint: "Verify `first` layer, header length, and dispatch values so the sample actually enters the new layer.".into(),
            });
            continue;
        }

        // Byte-exact round-trip check.
        match candidate.build(&pkt) {
            Ok(rebuilt) if rebuilt == sample.bytes => {
                round_trips_passed += 1;
            }
            Ok(rebuilt) => {
                issues.push(ValidationIssue {
                    check: "round_trip_mismatch".into(),
                    sample: Some(idx),
                    detail: format!(
                        "rebuilt {} bytes did not match original {} bytes on sample {idx}",
                        rebuilt.len(),
                        sample.bytes.len()
                    ),
                    hint: "Check field widths, LenSpec formulas, and trailer/rest byte handling."
                        .into(),
                });
            }
            Err(err) => {
                issues.push(ValidationIssue {
                    check: "round_trip_mismatch".into(),
                    sample: Some(idx),
                    detail: format!("build failed on sample {idx}: {err}"),
                    hint: "Check computed field relations and field lengths in the descriptor."
                        .into(),
                });
            }
        }

        // Anomaly check on the new layer.
        if sample.expect_no_anomalies {
            let layer_anoms: Vec<String> = matched
                .iter()
                .flat_map(|l| l.anomalies.iter().map(|a| format!("{a:?}")))
                .collect();
            if !layer_anoms.is_empty() {
                issues.push(ValidationIssue {
                    check: "unexpected_anomalies".into(),
                    sample: Some(idx),
                    detail: format!(
                        "sample {idx} produced anomalies on `{layer_name}`: {}",
                        layer_anoms.join(", ")
                    ),
                    hint: "Adjust field widths, `expect` values, or computed `LenSpec`/checksum definitions (or set `expect_no_anomalies: false` for malformed-frame samples).".into(),
                });
            }
        }

        // Field constraint checks on the first matched instance of the new layer.
        let target_layer = matched[0];
        for (field_name, expected) in &sample.expected_fields {
            match target_layer.fields.iter().find(|f| f.name == *field_name) {
                Some(field) => match &field.value {
                    Value::Uint(actual) if actual == expected => {}
                    Value::Uint(actual) => {
                        issues.push(ValidationIssue {
                            check: "field_constraint".into(),
                            sample: Some(idx),
                            detail: format!(
                                "sample {idx}: `{layer_name}.{field_name}` parsed as {actual}, expected {expected}"
                            ),
                            hint: "Verify bit offset, bit width, and field ordering before this field.".into(),
                        });
                    }
                    other => {
                        issues.push(ValidationIssue {
                            check: "field_constraint".into(),
                            sample: Some(idx),
                            detail: format!(
                                "sample {idx}: `{layer_name}.{field_name}` is not a uint field (got {other:?})"
                            ),
                            hint: "Only uint fields can be constrained by numeric `expected_fields`.".into(),
                        });
                    }
                },
                None => {
                    issues.push(ValidationIssue {
                        check: "field_constraint".into(),
                        sample: Some(idx),
                        detail: format!(
                            "sample {idx}: field `{field_name}` not found in layer `{layer_name}`"
                        ),
                        hint: "Check spelling against the descriptor's `fields` list.".into(),
                    });
                }
            }
        }
    }

    // 3. Case seal & replay verification over the first corpus sample.
    if issues.is_empty() {
        let first_sample = &corpus[0];
        let first = first_sample.first.as_deref().unwrap_or(&layer_name);
        let mut case = Case::new(vec![Seed::new(first, &first_sample.bytes)]).send(0, vec![], 0);
        if let Err(err) = case.seal(&candidate).and_then(|_| case.verify(&candidate)) {
            issues.push(ValidationIssue {
                check: "case_seal".into(),
                sample: Some(0),
                detail: format!("Case seal/verify failed: {err}"),
                hint: "Check computed fields and fixup behavior for this layer.".into(),
            });
        }
    }

    LayerValidationReport {
        accepted: issues.is_empty(),
        layer: layer_name,
        field_count,
        samples_checked: corpus.len(),
        round_trips_passed,
        issues,
    }
}

impl Registry {
    /// Mechanically validate `desc` against `corpus` and register it into `self` ONLY if every
    /// check passes (transactional: on failure `self` is unchanged).
    pub fn register_validated(
        &mut self,
        desc: LayerDesc,
        corpus: &[LayerSample],
    ) -> LayerValidationReport {
        let report = validate_layer(self, &desc, corpus);
        if report.accepted {
            // `validate_layer` already verified registration succeeds on a clone of `self`.
            let _ = self.register(desc);
        }
        report
    }
}

fn has_zero_byte_self_dispatch(desc: &LayerDesc) -> bool {
    let Some(next) = &desc.next else {
        return false;
    };
    let dispatches_to_self = next.default.as_deref() == Some(desc.name.as_str())
        || next.table.iter().any(|e| e.layer == desc.name);
    if !dispatches_to_self {
        return false;
    }
    let min_bits: usize = desc
        .fields
        .iter()
        .map(|f| match &f.kind {
            FieldKind::Uint { bits } => *bits as usize,
            FieldKind::Bytes {
                len: LenSpec::Fixed(n),
            }
            | FieldKind::Options {
                len: LenSpec::Fixed(n),
                ..
            } => n.saturating_mul(8),
            _ => 0,
        })
        .sum();
    min_bits == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::desc::{Dispatch, DispatchEntry, FieldDesc, Relation, Scope};

    fn sample_proto_desc() -> LayerDesc {
        LayerDesc {
            name: "myproto".into(),
            doc: "Tiny binary protocol: magic (1B), kind (1B), len (2B), payload".into(),
            fields: vec![
                FieldDesc {
                    name: "magic".into(),
                    kind: FieldKind::Uint { bits: 8 },
                    computed: None,
                    expect: Some(0xAB),
                    doc: "Protocol magic".into(),
                },
                FieldDesc {
                    name: "kind".into(),
                    kind: FieldKind::Uint { bits: 8 },
                    computed: None,
                    expect: None,
                    doc: "Message kind".into(),
                },
                FieldDesc {
                    name: "len".into(),
                    kind: FieldKind::Uint { bits: 16 },
                    computed: Some(Relation::Length {
                        scope: Scope::LayerAndPayload,
                        unit: 1,
                        bias: 0,
                    }),
                    expect: None,
                    doc: "Total message bytes".into(),
                },
            ],
            next: None,
        }
    }

    #[test]
    fn accepts_valid_custom_layer_and_supports_dissect_and_mutate() {
        let mut reg = Registry::standard();
        let desc = sample_proto_desc();
        // Valid 8-byte myproto frame: magic=0xAB, kind=2, len=8, payload="PING"
        let bytes = vec![0xAB, 0x02, 0x00, 0x08, b'P', b'I', b'N', b'G'];
        let mut sample = LayerSample::new(bytes.clone());
        sample.expected_fields.insert("magic".into(), 0xAB);
        sample.expected_fields.insert("kind".into(), 2);
        sample.expected_fields.insert("len".into(), 8);

        let report = reg.register_validated(desc, &[sample]);
        assert!(report.accepted, "{:?}", report.issues);
        assert_eq!(report.round_trips_passed, 1);
        assert!(reg.get("myproto").is_some());

        // Built-in strategies (length_lies) now work on the custom layer automatically!
        let plan = crate::plan(&reg, "length_lies", &Seed::new("myproto", &bytes)).unwrap();
        assert!(plan.count > 0);
    }

    #[test]
    fn rejects_anomalous_or_wrong_constraint_layer_transactionally() {
        let mut reg = Registry::standard();
        let desc = sample_proto_desc();
        // Lying length (claims 99 bytes for an 8-byte frame) triggers LengthMismatch anomaly.
        let bad_len = vec![0xAB, 0x02, 0x00, 0x63, b'P', b'I', b'N', b'G'];
        let report = reg.register_validated(desc.clone(), &[LayerSample::new(bad_len)]);
        assert!(!report.accepted);
        assert!(report
            .issues
            .iter()
            .any(|i| i.check == "unexpected_anomalies"));
        assert!(
            reg.get("myproto").is_none(),
            "failed validation must never mutate registry"
        );

        // Wrong expected_fields constraint also rejects cleanly.
        let good = vec![0xAB, 0x02, 0x00, 0x08, b'P', b'I', b'N', b'G'];
        let mut sample = LayerSample::new(good);
        sample.expected_fields.insert("kind".into(), 99);
        let report2 = reg.register_validated(desc, &[sample]);
        assert!(!report2.accepted);
        assert!(report2.issues.iter().any(|i| i.check == "field_constraint"));
    }

    #[test]
    fn rejects_duplicate_builtin_and_zero_byte_self_dispatch_cycle() {
        let base = Registry::standard();
        let mut dup = sample_proto_desc();
        dup.name = "ipv4".into();
        let r1 = validate_layer(&base, &dup, &[LayerSample::new(vec![0xAB, 1, 0, 4])]);
        assert!(!r1.accepted);
        assert!(r1.issues.iter().any(|i| i.check == "duplicate_layer"));

        let cycle = LayerDesc {
            name: "loop0".into(),
            doc: "zero-byte cycle".into(),
            fields: vec![FieldDesc {
                name: "rest".into(),
                kind: FieldKind::Bytes { len: LenSpec::Rest },
                computed: None,
                expect: None,
                doc: String::new(),
            }],
            next: Some(Dispatch {
                field: String::new(),
                table: vec![DispatchEntry {
                    value: 0,
                    layer: "loop0".into(),
                }],
                default: Some("loop0".into()),
                require_zero: Vec::new(),
                partial: crate::desc::Partial::Complete,
            }),
        };
        let r2 = validate_layer(&base, &cycle, &[LayerSample::new(vec![1, 2, 3, 4])]);
        assert!(!r2.accepted);
        assert!(r2.issues.iter().any(|i| i.check == "self_dispatch_cycle"));
    }
}
