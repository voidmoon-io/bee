//! Model-facing Wire tools (`net_*`, ADR 0005, MOON-416/417).
//!
//! Every tool requires an active `[policy.wire]` runtime; without one each refuses fail-closed
//! with `wire_unavailable`. Every response carrying target-derived bytes (captured frames, decoded
//! replies, anomalies from target packets) carries `Provenance::Remote { source: "wire:<lab>" }`
//! so it reaches the model inside a nonced `<untrusted-data>` envelope (ADR 0005 Decision 7).

use std::collections::BTreeMap;
use std::time::Duration;

use comb_wire::{
    conformance_seeds, Case, CryptoProfile, DissectOptions, DosProbeKind, Fixup, Hex, LayerDesc,
    LayerSample, OpEntry, Seed, SliceBy, StateModel, StateRunner, BUILTIN_STATE_MODELS, DOS_PROBES,
    STRATEGIES,
};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::provider::ToolSchema;
use crate::sandbox::Sandbox;
use crate::tools::runtime::EffectClass;
use crate::tools::{Provenance, Tool, ToolOutcome, ToolResult, UnavailableReason};
use crate::wire::{StoredRun, WireError, WireRuntime};

/// Maximum frames returned inline by `net_send` before pointing the caller at `net_run_get`.
const INLINE_FRAME_LIMIT: usize = 64;
/// Default capture window after the last sent frame in milliseconds.
const DEFAULT_WINDOW_MS: u64 = 200;
/// Default page size for `net_run_get`.
const DEFAULT_PAGE_LIMIT: usize = 32;
/// Maximum page size for `net_run_get`.
const MAX_PAGE_LIMIT: usize = 128;

/// Maximum console log size accepted by `net_crash_triage` (256 KiB).
const MAX_CONSOLE_LOG_BYTES: usize = 256 * 1024;

/// Construct a `net_*` tool by name around the session's [`WireRuntime`] (or `None`, in which case
/// every call refuses with `wire_unavailable`).
pub(crate) fn tool(name: &str, wire: Option<WireRuntime>) -> Option<Box<dyn Tool>> {
    match name {
        "net_scope" => Some(Box::new(NetScope { wire })),
        "net_dissect" => Some(Box::new(NetDissect { wire })),
        "net_build" => Some(Box::new(NetBuild { wire })),
        "net_send" => Some(Box::new(NetSend { wire })),
        "net_fuzz" => Some(Box::new(NetFuzz { wire })),
        "net_diff" => Some(Box::new(NetDiff { wire })),
        "net_run_get" => Some(Box::new(NetRunGet { wire })),
        "net_crash_triage" => Some(Box::new(NetCrashTriage { wire })),
        "net_layer_load" => Some(Box::new(NetLayerLoad { wire })),
        "net_state" => Some(Box::new(NetState { wire })),
        "net_dos_probe" => Some(Box::new(NetDosProbe { wire })),
        _ => None,
    }
}

#[allow(clippy::result_large_err)] // the refusal is the tool's own result
fn require_wire(wire: &Option<WireRuntime>) -> Result<&WireRuntime, ToolResult> {
    wire.as_ref().ok_or_else(|| {
        ToolOutcome::<()>::unavailable(UnavailableReason::WireUnavailable {
            detail: "this session has no active [policy.wire] lab scope".into(),
        })
        .into_tool_result(|_| String::new())
    })
}

fn wire_err(tool: &str, err: WireError) -> ToolResult {
    match err {
        WireError::Invalid(d) => ToolResult::invalid_args(tool, d),
        WireError::OutOfScope { limit, detail } => {
            ToolOutcome::<()>::unavailable(UnavailableReason::WireOutOfScope { limit, detail })
                .into_tool_result(|_| String::new())
        }
        WireError::Unavailable(detail) => {
            ToolOutcome::<()>::unavailable(UnavailableReason::WireUnavailable { detail })
                .into_tool_result(|_| String::new())
        }
        WireError::Failed(detail) => {
            ToolOutcome::<()>::failed(detail).into_tool_result(|_| String::new())
        }
    }
}

fn decode_hex(s: &str) -> Result<Vec<u8>, String> {
    let clean: String = s.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    let clean = clean
        .strip_prefix("0x")
        .or_else(|| clean.strip_prefix("0X"))
        .unwrap_or(&clean);
    if !clean.len().is_multiple_of(2) {
        return Err("hex string must have an even number of digits".into());
    }
    (0..clean.len())
        .step_by(2)
        .map(|i| {
            u8::from_str_radix(&clean[i..i + 2], 16)
                .map_err(|_| format!("invalid hex byte `{}` at offset {i}", &clean[i..i + 2]))
        })
        .collect()
}

fn json_ok(value: Value, provenance: Option<Provenance>) -> ToolResult {
    let text = serde_json::to_string_pretty(&value).unwrap_or_else(|_| value.to_string());
    let mut r = ToolResult::ok(text).with_data(value);
    if let Some(p) = provenance {
        r = r.with_provenance(p);
    }
    r
}

// ── net_scope ──────────────────────────────────────────────────────────────────────────────────

struct NetScope {
    wire: Option<WireRuntime>,
}

#[async_trait::async_trait]
impl Tool for NetScope {
    fn name(&self) -> &'static str {
        "net_scope"
    }

    fn effect_class(&self) -> EffectClass {
        EffectClass::PureRead
    }

    fn schema(&self) -> ToolSchema {
        ToolSchema {
            name: "net_scope".into(),
            description: "Inspect the active [policy.wire] lab scope, limits, running labs, \
                          built-in protocol layers, and fuzzing strategies."
                .into(),
            parameters: json!({
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }),
        }
    }

    async fn call(&self, arguments: Value, _sandbox: &Sandbox) -> ToolResult {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Args {}
        if let Err(e) = serde_json::from_value::<Args>(arguments) {
            return ToolResult::invalid_args("net_scope", e);
        }
        let wire = match require_wire(&self.wire) {
            Ok(w) => w,
            Err(r) => return r,
        };
        let p = wire.policy();
        let active_labs = wire.active_labs().await;
        let lab_capabilities = wire.lab_capabilities().await;
        let reg = wire.registry();
        let layers: Vec<String> = reg.layers().map(|l| l.name.clone()).collect();
        drop(reg);
        #[cfg(target_os = "linux")]
        let builtin_profiles = comb::wire::profile::LabProfile::builtin_names();
        #[cfg(not(target_os = "linux"))]
        let builtin_profiles: &[&str] = &[
            "netns-basic",
            "netns-strict",
            "qemu-kasan",
            "qemu-kmsan",
            "qemu-kcsan",
        ];
        let out = json!({
            "enforcement": wire.enforcement_label(),
            "labs": p.labs,
            "builtin_profiles": builtin_profiles,
            "lab_capabilities": lab_capabilities,
            "active_labs": active_labs,
            "crashes": wire.crash_ids(),
            "custom_layers": wire.custom_layers(),
            "pps": p.pps,
            "max_frames_per_run": p.max_frames_per_run,
            "dos_probes": p.dos_probes,
            "dos_probe_kinds": DOS_PROBES,
            "host_kernel_strategies": p.host_kernel_strategies,
            "layers": layers,
            "strategies": STRATEGIES,
            "state_models": BUILTIN_STATE_MODELS,
            "conformance_seed_count": conformance_seeds().len(),
        });
        json_ok(out, None)
    }
}

// ── net_dissect ────────────────────────────────────────────────────────────────────────────────

struct NetDissect {
    wire: Option<WireRuntime>,
}

#[async_trait::async_trait]
impl Tool for NetDissect {
    fn name(&self) -> &'static str {
        "net_dissect"
    }

    fn effect_class(&self) -> EffectClass {
        EffectClass::PureRead
    }

    fn schema(&self) -> ToolSchema {
        ToolSchema {
            name: "net_dissect".into(),
            description: "Dissect a hex-encoded packet or frame into an addressable field tree \
                          with typed anomalies, layer summaries, and a normalized signature."
                .into(),
            parameters: json!({
                "type": "object",
                "required": ["frame_hex"],
                "properties": {
                    "frame_hex": {
                        "type": "string",
                        "description": "Hex-encoded bytes (whitespace and optional 0x prefix allowed)."
                    },
                    "first": {
                        "type": "string",
                        "description": "Outermost layer name (default: 'ethernet'; e.g. 'ipv4', 'ipv6', 'arp', 'tcp', 'udp')."
                    },
                    "slice_by": {
                        "type": "string",
                        "enum": ["captured", "declared"],
                        "description": "Whether lying length fields slice by captured bytes (default) or declared length."
                    }
                },
                "additionalProperties": false
            }),
        }
    }

    async fn call(&self, arguments: Value, _sandbox: &Sandbox) -> ToolResult {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Args {
            frame_hex: String,
            #[serde(default)]
            first: Option<String>,
            #[serde(default)]
            slice_by: SliceBy,
        }
        let args: Args = match serde_json::from_value(arguments) {
            Ok(a) => a,
            Err(e) => return ToolResult::invalid_args("net_dissect", e),
        };
        let wire = match require_wire(&self.wire) {
            Ok(w) => w,
            Err(r) => return r,
        };
        let bytes = match decode_hex(&args.frame_hex) {
            Ok(b) => b,
            Err(e) => return ToolResult::invalid_args("net_dissect", e),
        };
        let first = args.first.as_deref().unwrap_or("ethernet");
        let opts = DissectOptions {
            slice_by: args.slice_by,
            ..DissectOptions::default()
        };
        let pkt = {
            let reg = wire.registry();
            reg.dissect(first, &bytes, &opts)
        };
        let out = json!({
            "first": first,
            "byte_len": bytes.len(),
            "signature": comb_wire::signature(&pkt),
            "summary": pkt.summary(),
            "anomalies": pkt.anomalies(),
            "packet": pkt,
        });
        json_ok(out, None)
    }
}

// ── net_build ──────────────────────────────────────────────────────────────────────────────────

struct NetBuild {
    wire: Option<WireRuntime>,
}

#[async_trait::async_trait]
impl Tool for NetBuild {
    fn name(&self) -> &'static str {
        "net_build"
    }

    fn effect_class(&self) -> EffectClass {
        EffectClass::PureRead
    }

    fn schema(&self) -> ToolSchema {
        ToolSchema {
            name: "net_build".into(),
            description: "Build and seal a replayable Wire Case from a seed frame and typed \
                          field-path mutation operators (set, pin, auto, stale, flip_bits, \
                          boundary, extend, truncate, repeat, reorder, set_option, drop_layer, \
                          splice, slice). Stores the Case under a stable `case:…` handle."
                .into(),
            parameters: json!({
                "type": "object",
                "required": ["frame_hex"],
                "properties": {
                    "frame_hex": {
                        "type": "string",
                        "description": "Seed frame bytes in hex."
                    },
                    "first": {
                        "type": "string",
                        "description": "Outermost layer of the seed (default: 'ethernet')."
                    },
                    "slice_by": {
                        "type": "string",
                        "enum": ["captured", "declared"]
                    },
                    "ops": {
                        "type": "array",
                        "description": "Ordered mutation operator entries applied to the seed (each entry carries an `op` and optional `reason`/`from`).",
                        "items": { "type": "object" }
                    },
                    "delay_us": {
                        "type": "integer",
                        "minimum": 0,
                        "description": "Delay in microseconds before sending (default: 0)."
                    },
                    "fixup": {
                        "type": "string",
                        "enum": ["recompute_unless_pinned", "recompute_all", "none"],
                        "description": "Computed-field fixup policy (default: recompute_unless_pinned)."
                    },
                    "name": {
                        "type": "string",
                        "description": "Optional seed label recorded in Case lineage."
                    }
                },
                "additionalProperties": false
            }),
        }
    }

    async fn call(&self, arguments: Value, _sandbox: &Sandbox) -> ToolResult {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Args {
            frame_hex: String,
            #[serde(default)]
            first: Option<String>,
            #[serde(default)]
            slice_by: SliceBy,
            #[serde(default)]
            ops: Vec<OpEntry>,
            #[serde(default)]
            delay_us: u64,
            #[serde(default)]
            fixup: Fixup,
            #[serde(default)]
            name: Option<String>,
        }
        let args: Args = match serde_json::from_value(arguments) {
            Ok(a) => a,
            Err(e) => return ToolResult::invalid_args("net_build", e),
        };
        let wire = match require_wire(&self.wire) {
            Ok(w) => w,
            Err(r) => return r,
        };
        let bytes = match decode_hex(&args.frame_hex) {
            Ok(b) => b,
            Err(e) => return ToolResult::invalid_args("net_build", e),
        };
        let first = args.first.as_deref().unwrap_or("ethernet");
        let mut seed = Seed::new(first, &bytes);
        seed.slice_by = args.slice_by;
        seed.name = args.name;
        let opts = seed.opts();
        let mut case = Case::new(vec![seed]).send(0, args.ops, args.delay_us);
        case.fixup = args.fixup;
        let (rendered, pkt) = {
            let reg = wire.registry();
            let rendered = match case.seal(&reg) {
                Ok(f) => f,
                Err(e) => return wire_err("net_build", e.into()),
            };
            let pkt = reg.dissect(first, &rendered[0].bytes, &opts);
            (rendered, pkt)
        };
        let case_id = match wire.store_case(case.clone()) {
            Ok(id) => id,
            Err(e) => return wire_err("net_build", e),
        };
        let frame_bytes = &rendered[0].bytes;
        let out = json!({
            "case_id": case_id,
            "byte_len": frame_bytes.len(),
            "frame_hex": Hex(frame_bytes.clone()),
            "signature": comb_wire::signature(&pkt),
            "summary": pkt.summary(),
            "anomalies": pkt.anomaly_set(),
        });
        json_ok(out, None)
    }
}

// ── net_send ───────────────────────────────────────────────────────────────────────────────────

struct NetSend {
    wire: Option<WireRuntime>,
}

#[async_trait::async_trait]
impl Tool for NetSend {
    fn name(&self) -> &'static str {
        "net_send"
    }

    fn effect_class(&self) -> EffectClass {
        EffectClass::ExternalEffect
    }

    fn schema(&self) -> ToolSchema {
        ToolSchema {
            name: "net_send".into(),
            description: "Send a Wire Case (by stored `case_id`, inline `case` JSON, or one-shot \
                          `frame_hex` + optional `ops`) to a policy-allowed lab and return \
                          matched replies, errors, and outcome under an untrusted-data envelope."
                .into(),
            parameters: json!({
                "type": "object",
                "required": ["lab"],
                "properties": {
                    "lab": {
                        "type": "string",
                        "description": "Named lab profile permitted by [policy.wire].labs (e.g. 'netns-basic')."
                    },
                    "case_id": {
                        "type": "string",
                        "description": "Handle returned by `net_build` or `net_fuzz` (`case:…`)."
                    },
                    "case": {
                        "type": "object",
                        "description": "Inline `wire.case.v1` JSON object."
                    },
                    "frame_hex": {
                        "type": "string",
                        "description": "One-shot hex frame to send (alternative to `case_id` / `case`)."
                    },
                    "first": {
                        "type": "string",
                        "description": "Outermost layer for `frame_hex` (default: 'ethernet')."
                    },
                    "ops": {
                        "type": "array",
                        "items": { "type": "object" },
                        "description": "Optional mutation operators when sending `frame_hex`."
                    },
                    "fixup": {
                        "type": "string",
                        "enum": ["recompute_unless_pinned", "recompute_all", "none"]
                    },
                    "window_ms": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 10000,
                        "description": "Capture window in milliseconds after the last sent frame (default: 200)."
                    }
                },
                "additionalProperties": false
            }),
        }
    }

    async fn call(&self, arguments: Value, _sandbox: &Sandbox) -> ToolResult {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Args {
            lab: String,
            #[serde(default)]
            case_id: Option<String>,
            #[serde(default)]
            case: Option<Case>,
            #[serde(default)]
            frame_hex: Option<String>,
            #[serde(default)]
            first: Option<String>,
            #[serde(default)]
            ops: Vec<OpEntry>,
            #[serde(default)]
            fixup: Fixup,
            #[serde(default)]
            window_ms: Option<u64>,
        }
        let args: Args = match serde_json::from_value(arguments) {
            Ok(a) => a,
            Err(e) => return ToolResult::invalid_args("net_send", e),
        };
        let wire = match require_wire(&self.wire) {
            Ok(w) => w,
            Err(r) => return r,
        };
        let sources = usize::from(args.case_id.is_some())
            + usize::from(args.case.is_some())
            + usize::from(args.frame_hex.is_some());
        if sources != 1 {
            return ToolResult::invalid_args(
                "net_send",
                "supply exactly one of `case_id`, `case`, or `frame_hex`",
            );
        }
        let mut case = if let Some(id) = args.case_id {
            match wire.get_case(&id) {
                Some(c) => c,
                None => {
                    return ToolResult::invalid_args(
                        "net_send",
                        format!("unknown case handle `{id}`"),
                    )
                }
            }
        } else if let Some(c) = args.case {
            c
        } else {
            let hex = args.frame_hex.as_deref().unwrap_or("");
            let bytes = match decode_hex(hex) {
                Ok(b) => b,
                Err(e) => return ToolResult::invalid_args("net_send", e),
            };
            let first = args.first.as_deref().unwrap_or("ethernet");
            let mut c = Case::new(vec![Seed::new(first, &bytes)]).send(0, args.ops, 0);
            c.fixup = args.fixup;
            c
        };
        if case.id.is_empty() {
            let reg = wire.registry();
            if let Err(e) = case.seal(&reg) {
                return wire_err("net_send", e.into());
            }
        }
        let _ = wire.store_case(case.clone());
        let window = Duration::from_millis(args.window_ms.unwrap_or(DEFAULT_WINDOW_MS));

        #[cfg(target_os = "linux")]
        {
            match wire.send_case(&args.lab, &case, window).await {
                Ok((run_id, run)) => {
                    let crash_id = wire.crash_for_case(&args.lab, &run.outcome.case);
                    let total_frames = run.frames.len();
                    let truncated = total_frames > INLINE_FRAME_LIMIT;
                    let frames: Vec<_> = run.frames.into_iter().take(INLINE_FRAME_LIMIT).collect();
                    let mut out = json!({
                        "enforcement": wire.enforcement_label(),
                        "lab": args.lab,
                        "run_id": run_id,
                        "case_id": run.outcome.case,
                        "outcome": run.outcome,
                        "dropped": run.dropped,
                        "total_frames": total_frames,
                        "frames_truncated": truncated,
                        "frames": frames,
                    });
                    if let Some(cid) = crash_id {
                        out["crash_id"] = json!(cid);
                    }
                    json_ok(
                        out,
                        Some(Provenance::Remote {
                            source: format!("wire:{}", args.lab),
                        }),
                    )
                }
                Err(e) => wire_err("net_send", e),
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            match wire.send_case(&args.lab, &case, window).await {
                Ok(_) => unreachable!(),
                Err(e) => wire_err("net_send", e),
            }
        }
    }
}

// ── net_fuzz ───────────────────────────────────────────────────────────────────────────────────

struct NetFuzz {
    wire: Option<WireRuntime>,
}

#[async_trait::async_trait]
impl Tool for NetFuzz {
    fn name(&self) -> &'static str {
        "net_fuzz"
    }

    fn effect_class(&self) -> EffectClass {
        EffectClass::ExternalEffect
    }

    fn schema(&self) -> ToolSchema {
        ToolSchema {
            name: "net_fuzz".into(),
            description: "Plan (`dry_run: true`) or run a named Wire fuzzing strategy over a seed \
                          frame against a policy-allowed lab, enforcing `[policy.wire]` frame, \
                          PPS, and host-kernel caps and returning grouped outcomes with outliers."
                .into(),
            parameters: json!({
                "type": "object",
                "required": ["lab", "strategy"],
                "properties": {
                    "lab": {
                        "type": "string",
                        "description": "Named lab profile permitted by [policy.wire].labs."
                    },
                    "strategy": {
                        "type": "string",
                        "description": "Built-in strategy name (see `net_scope`; e.g. 'length_lies', 'checksum_lies', 'checksum_valid_but_wrong_field', 'option_storm', 'tlv_len_lies', 'chain_depth', 'ext_chain', 'frag_overlap')."
                    },
                    "frame_hex": {
                        "type": "string",
                        "description": "Seed frame bytes in hex (or supply `case_id` to reuse a stored Case's first seed)."
                    },
                    "case_id": {
                        "type": "string",
                        "description": "Reuse the first seed of a stored `case:…` handle."
                    },
                    "first": {
                        "type": "string",
                        "description": "Outermost layer of `frame_hex` (default: 'ethernet')."
                    },
                    "mutation_seed": {
                        "type": "integer",
                        "minimum": 0,
                        "description": "Deterministic PRNG seed for reproducible expansion (default: 1)."
                    },
                    "window_ms": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 10000,
                        "description": "Per-Case capture window in milliseconds (default: 100)."
                    },
                    "max_frames": {
                        "type": "integer",
                        "minimum": 1,
                        "description": "Optional tighter frame cap (must be <= [policy.wire].max_frames_per_run)."
                    },
                    "pps": {
                        "type": "integer",
                        "minimum": 1,
                        "description": "Optional tighter frames-per-second cap (must be <= [policy.wire].pps)."
                    },
                    "group_keep": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 32,
                        "description": "Sample Case IDs kept per outcome group (default: 5)."
                    },
                    "dry_run": {
                        "type": "boolean",
                        "description": "If true, only compute and return the expansion plan without sending frames."
                    }
                },
                "additionalProperties": false
            }),
        }
    }

    async fn call(&self, arguments: Value, _sandbox: &Sandbox) -> ToolResult {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Args {
            lab: String,
            strategy: String,
            #[serde(default)]
            frame_hex: Option<String>,
            #[serde(default)]
            case_id: Option<String>,
            #[serde(default)]
            first: Option<String>,
            #[serde(default = "default_mutation_seed")]
            mutation_seed: u64,
            #[serde(default)]
            window_ms: Option<u64>,
            #[serde(default)]
            max_frames: Option<usize>,
            #[serde(default)]
            pps: Option<u32>,
            #[serde(default = "default_group_keep")]
            group_keep: usize,
            #[serde(default)]
            dry_run: bool,
        }
        fn default_mutation_seed() -> u64 {
            1
        }
        fn default_group_keep() -> usize {
            5
        }
        let args: Args = match serde_json::from_value(arguments) {
            Ok(a) => a,
            Err(e) => return ToolResult::invalid_args("net_fuzz", e),
        };
        let wire = match require_wire(&self.wire) {
            Ok(w) => w,
            Err(r) => return r,
        };
        let seed = match (&args.frame_hex, &args.case_id) {
            (Some(hex), None) => {
                let bytes = match decode_hex(hex) {
                    Ok(b) => b,
                    Err(e) => return ToolResult::invalid_args("net_fuzz", e),
                };
                Seed::new(args.first.as_deref().unwrap_or("ethernet"), &bytes)
            }
            (None, Some(id)) => match wire.get_case(id) {
                Some(c) => match c.seeds.into_iter().next() {
                    Some(s) => s,
                    None => {
                        return ToolResult::invalid_args(
                            "net_fuzz",
                            format!("case `{id}` has no seeds"),
                        )
                    }
                },
                None => {
                    return ToolResult::invalid_args("net_fuzz", format!("unknown case `{id}`"))
                }
            },
            _ => {
                return ToolResult::invalid_args(
                    "net_fuzz",
                    "supply exactly one of `frame_hex` or `case_id`",
                );
            }
        };

        if args.dry_run {
            if let Err(e) = wire.check_lab_allowed(&args.lab) {
                return wire_err("net_fuzz", e);
            }
            let plan = match wire.plan_strategy(&args.strategy, &seed) {
                Ok(p) => p,
                Err(e) => return wire_err("net_fuzz", e),
            };
            let out = json!({
                "dry_run": true,
                "lab": args.lab,
                "plan": plan,
                "policy_max_frames_per_run": wire.policy().max_frames_per_run,
            });
            return json_ok(out, None);
        }

        let window = Duration::from_millis(args.window_ms.unwrap_or(100));
        #[cfg(target_os = "linux")]
        {
            match wire
                .run_strategy(
                    &args.lab,
                    &args.strategy,
                    &seed,
                    args.mutation_seed,
                    window,
                    args.max_frames,
                    args.pps,
                    args.group_keep,
                )
                .await
            {
                Ok((run_id, run)) => {
                    let out = json!({
                        "enforcement": wire.enforcement_label(),
                        "lab": args.lab,
                        "run_id": run_id,
                        "plan": run.plan,
                        "frames_sent": run.batch.frames_sent,
                        "cases_run": run.batch.runs.len(),
                        "dropped": run.batch.dropped,
                        "skipped": run.skipped,
                        "groups": run.batch.groups,
                    });
                    json_ok(
                        out,
                        Some(Provenance::Remote {
                            source: format!("wire:{}", args.lab),
                        }),
                    )
                }
                Err(e) => wire_err("net_fuzz", e),
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            match wire
                .run_strategy(
                    &args.lab,
                    &args.strategy,
                    &seed,
                    args.mutation_seed,
                    window,
                    args.max_frames,
                    args.pps,
                    args.group_keep,
                )
                .await
            {
                Ok(_) => unreachable!(),
                Err(e) => wire_err("net_fuzz", e),
            }
        }
    }
}

// ── net_run_get ────────────────────────────────────────────────────────────────────────────────

struct NetRunGet {
    wire: Option<WireRuntime>,
}

#[async_trait::async_trait]
impl Tool for NetRunGet {
    fn name(&self) -> &'static str {
        "net_run_get"
    }

    fn effect_class(&self) -> EffectClass {
        EffectClass::PureRead
    }

    fn schema(&self) -> ToolSchema {
        ToolSchema {
            name: "net_run_get".into(),
            description: "Inspect a stored Wire `run:…`, `case:…`, or `crash:…` handle with \
                          pagination, drill into a specific `case_id` inside a strategy batch, \
                          or export a run as annotated PCAPNG (`format: 'pcapng'`)."
                .into(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "run_id": {
                        "type": "string",
                        "description": "Handle returned by `net_send` or `net_fuzz` (`run:…`)."
                    },
                    "case_id": {
                        "type": "string",
                        "description": "Inspect a stored `case:…` directly, or filter a `run_id` strategy batch to that Case's full frame log."
                    },
                    "crash_id": {
                        "type": "string",
                        "description": "Inspect a stored `crash:…` report handle returned by `net_crash_triage`."
                    },
                    "format": {
                        "type": "string",
                        "enum": ["json", "pcapng"],
                        "description": "Output format for `run_id` lookups (default: 'json'; 'pcapng' returns hex-encoded PCAPNG evidence with Case/lineage comments)."
                    },
                    "offset": {
                        "type": "integer",
                        "minimum": 0,
                        "description": "Pagination offset (default: 0)."
                    },
                    "limit": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 128,
                        "description": "Maximum items to return (default: 32, max: 128)."
                    }
                },
                "additionalProperties": false
            }),
        }
    }

    async fn call(&self, arguments: Value, _sandbox: &Sandbox) -> ToolResult {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Args {
            #[serde(default)]
            run_id: Option<String>,
            #[serde(default)]
            case_id: Option<String>,
            #[serde(default)]
            crash_id: Option<String>,
            #[serde(default)]
            format: Option<String>,
            #[serde(default)]
            offset: usize,
            #[serde(default = "default_limit")]
            limit: usize,
        }
        fn default_limit() -> usize {
            DEFAULT_PAGE_LIMIT
        }
        let args: Args = match serde_json::from_value(arguments) {
            Ok(a) => a,
            Err(e) => return ToolResult::invalid_args("net_run_get", e),
        };
        let wire = match require_wire(&self.wire) {
            Ok(w) => w,
            Err(r) => return r,
        };
        let format = args.format.as_deref().unwrap_or("json");
        if !matches!(format, "json" | "pcapng") {
            return ToolResult::invalid_args("net_run_get", "format must be `json` or `pcapng`");
        }
        if let Some(crash_id) = args.crash_id {
            if args.run_id.is_some() || args.case_id.is_some() {
                return ToolResult::invalid_args(
                    "net_run_get",
                    "cannot combine `crash_id` with `run_id` or `case_id`",
                );
            }
            #[cfg(target_os = "linux")]
            {
                let Some(report) = wire.get_crash(&crash_id) else {
                    return ToolResult::invalid_args(
                        "net_run_get",
                        format!("unknown crash handle `{crash_id}`"),
                    );
                };
                let prov = Some(Provenance::Remote {
                    source: format!("wire:{}", report.lab),
                });
                return json_ok(json!({ "crash_id": crash_id, "report": report }), prov);
            }
            #[cfg(not(target_os = "linux"))]
            {
                return ToolResult::invalid_args(
                    "net_run_get",
                    format!("unknown crash handle `{crash_id}`"),
                );
            }
        }
        let limit = args.limit.clamp(1, MAX_PAGE_LIMIT);

        match (args.run_id, args.case_id) {
            (None, Some(case_id)) => {
                if format == "pcapng" {
                    return ToolResult::invalid_args(
                        "net_run_get",
                        "`format: 'pcapng'` requires `run_id`",
                    );
                }
                match wire.get_case(&case_id) {
                    Some(case) => json_ok(json!({ "case": case }), None),
                    None => ToolResult::invalid_args(
                        "net_run_get",
                        format!("unknown case handle `{case_id}`"),
                    ),
                }
            }
            (Some(run_id), filter_case) => {
                if format == "pcapng" {
                    #[cfg(target_os = "linux")]
                    {
                        match wire.export_run_pcapng(&run_id, filter_case.as_deref()) {
                            Ok((lab, sections, packets, bytes)) => {
                                let out = json!({
                                    "run_id": run_id,
                                    "lab": lab,
                                    "format": "pcapng",
                                    "sections": sections,
                                    "packets": packets,
                                    "byte_len": bytes.len(),
                                    "pcapng_hex": Hex(bytes),
                                });
                                return json_ok(
                                    out,
                                    Some(Provenance::Remote {
                                        source: format!("wire:{lab}"),
                                    }),
                                );
                            }
                            Err(e) => return wire_err("net_run_get", e),
                        }
                    }
                    #[cfg(not(target_os = "linux"))]
                    {
                        let _ = (run_id, filter_case);
                        return ToolResult::invalid_args(
                            "net_run_get",
                            "no Wire runs available on non-Linux hosts",
                        );
                    }
                }
                let Some(stored) = wire.get_run(&run_id) else {
                    return ToolResult::invalid_args(
                        "net_run_get",
                        format!("unknown run handle `{run_id}`"),
                    );
                };
                #[cfg(target_os = "linux")]
                {
                    let provenance = Some(Provenance::Remote {
                        source: format!("wire:{}", stored.lab()),
                    });
                    match stored {
                        StoredRun::Case { lab, case_id, run } => {
                            let total = run.frames.len();
                            let page: Vec<_> = run
                                .frames
                                .into_iter()
                                .skip(args.offset)
                                .take(limit)
                                .collect();
                            let out = json!({
                                "run_id": run_id,
                                "lab": lab,
                                "case_id": case_id,
                                "outcome": run.outcome,
                                "dropped": run.dropped,
                                "offset": args.offset,
                                "total_frames": total,
                                "frames": page,
                            });
                            json_ok(out, provenance)
                        }
                        StoredRun::Strategy { lab, strategy, run } => {
                            if let Some(target_case) = filter_case {
                                let Some(found) = run
                                    .batch
                                    .runs
                                    .into_iter()
                                    .find(|r| r.outcome.case == target_case)
                                else {
                                    return ToolResult::invalid_args(
                                        "net_run_get",
                                        format!("case `{target_case}` not found in `{run_id}`"),
                                    );
                                };
                                let total = found.frames.len();
                                let page: Vec<_> = found
                                    .frames
                                    .into_iter()
                                    .skip(args.offset)
                                    .take(limit)
                                    .collect();
                                let out = json!({
                                    "run_id": run_id,
                                    "lab": lab,
                                    "strategy": strategy,
                                    "case_id": found.outcome.case,
                                    "outcome": found.outcome,
                                    "dropped": found.dropped,
                                    "offset": args.offset,
                                    "total_frames": total,
                                    "frames": page,
                                });
                                return json_ok(out, provenance);
                            }
                            let total = run.batch.runs.len();
                            let outcomes: Vec<_> = run
                                .batch
                                .runs
                                .into_iter()
                                .skip(args.offset)
                                .take(limit)
                                .map(|r| {
                                    json!({
                                        "case_id": r.outcome.case,
                                        "response": r.outcome.response,
                                        "anomalies": r.outcome.anomalies,
                                        "frame_count": r.frames.len(),
                                        "dropped": r.dropped,
                                    })
                                })
                                .collect();
                            let out = json!({
                                "run_id": run_id,
                                "lab": lab,
                                "strategy": strategy,
                                "plan": run.plan,
                                "groups": run.batch.groups,
                                "offset": args.offset,
                                "total_cases": total,
                                "cases": outcomes,
                            });
                            json_ok(out, provenance)
                        }
                        StoredRun::Diff {
                            labs,
                            case_id,
                            diff,
                            runs,
                        } => {
                            let lab_runs: Vec<_> = runs
                                .into_iter()
                                .map(|(lab_name, r)| {
                                    json!({
                                        "lab": lab_name,
                                        "outcome": r.outcome,
                                        "dropped": r.dropped,
                                        "frame_count": r.frames.len(),
                                    })
                                })
                                .collect();
                            let out = json!({
                                "run_id": run_id,
                                "labs": labs,
                                "case_id": case_id,
                                "diff": diff,
                                "runs": lab_runs,
                            });
                            json_ok(out, provenance)
                        }
                    }
                }
                #[cfg(not(target_os = "linux"))]
                {
                    let _ = (stored, filter_case, limit);
                    unreachable!("no runs are stored on non-Linux")
                }
            }
            (None, None) => {
                ToolResult::invalid_args("net_run_get", "supply `run_id`, `case_id`, or `crash_id`")
            }
        }
    }
}

// ── net_crash_triage ───────────────────────────────────────────────────────────────────────────

struct NetCrashTriage {
    wire: Option<WireRuntime>,
}

#[async_trait::async_trait]
impl Tool for NetCrashTriage {
    fn name(&self) -> &'static str {
        "net_crash_triage"
    }

    fn effect_class(&self) -> EffectClass {
        EffectClass::PureRead
    }

    fn schema(&self) -> ToolSchema {
        ToolSchema {
            name: "net_crash_triage".into(),
            description:
                "Parse a guest/kernel console log (KASAN, KMSAN, KCSAN, UBSAN, BUG, \
                          GPF, WARNING, lockup, RCU stall, hung task, panic) or reproduce and \
                          minimize a stored `case:…` against an attached disposable QEMU lab \
                          (`reproduce: true`), deduplicate against stored `crash:…` handles, and \
                          record a Crash report (QEMU lab) or lab_failure (netns lab, ADR 0005 §5)."
                    .into(),
            parameters: json!({
                "type": "object",
                "required": ["lab"],
                "properties": {
                    "lab": {
                        "type": "string",
                        "description": "Lab profile that produced the console log or target QEMU lab for reproduction (must be in [policy.wire].labs)."
                    },
                    "console_log": {
                        "type": "string",
                        "description": "Raw serial/netconsole/pstore console output (max 256 KiB). Required unless `reproduce: true`."
                    },
                    "case_id": {
                        "type": "string",
                        "description": "Stored `case:…` handle that triggered this log (required when `reproduce: true`)."
                    },
                    "reproduce": {
                        "type": "boolean",
                        "description": "If true, replay `case_id` against the attached disposable QEMU lab via QMP snapshot resets, measure N-of-M reliability, and optionally minimize."
                    },
                    "minimize": {
                        "type": "boolean",
                        "description": "When `reproduce: true`, shrink the reproducing Case to minimal steps and ops (default: true)."
                    },
                    "repro_trials": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 10,
                        "description": "When `reproduce: true`, number of N-of-M reliability trials (default: 3)."
                    },
                    "suppressions": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Optional case-insensitive title substrings to mark as suppressed."
                    }
                },
                "additionalProperties": false
            }),
        }
    }

    async fn call(&self, arguments: Value, _sandbox: &Sandbox) -> ToolResult {
        fn default_true() -> bool {
            true
        }
        fn default_trials() -> u32 {
            3
        }
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Args {
            lab: String,
            #[serde(default)]
            console_log: Option<String>,
            #[serde(default)]
            case_id: Option<String>,
            #[serde(default)]
            reproduce: bool,
            #[serde(default = "default_true")]
            minimize: bool,
            #[serde(default = "default_trials")]
            repro_trials: u32,
            #[serde(default)]
            suppressions: Vec<String>,
        }
        let args: Args = match serde_json::from_value(arguments) {
            Ok(a) => a,
            Err(e) => return ToolResult::invalid_args("net_crash_triage", e),
        };
        let wire = match require_wire(&self.wire) {
            Ok(w) => w,
            Err(r) => return r,
        };
        if args.reproduce {
            let Some(case_id) = args.case_id.as_deref() else {
                return ToolResult::invalid_args(
                    "net_crash_triage",
                    "`reproduce: true` requires `case_id`",
                );
            };
            #[cfg(target_os = "linux")]
            {
                let sup_refs: Vec<&str> = args.suppressions.iter().map(String::as_str).collect();
                match wire
                    .reproduce_crash_in_qemu(
                        &args.lab,
                        case_id,
                        args.repro_trials,
                        args.minimize,
                        &sup_refs,
                    )
                    .await
                {
                    Ok(Some((report, minimized_case_id, deduplicated))) => {
                        let out = json!({
                            "lab": args.lab,
                            "reproduced": true,
                            "detected": true,
                            "deduplicated": deduplicated,
                            "crash_id": report.id,
                            "minimized_case_id": minimized_case_id,
                            "record_kind": report.record_kind,
                            "report": report,
                        });
                        return json_ok(
                            out,
                            Some(Provenance::Remote {
                                source: format!("wire:{}", args.lab),
                            }),
                        );
                    }
                    Ok(None) => {
                        let out = json!({
                            "lab": args.lab,
                            "reproduced": false,
                            "detected": false,
                        });
                        return json_ok(
                            out,
                            Some(Provenance::Remote {
                                source: format!("wire:{}", args.lab),
                            }),
                        );
                    }
                    Err(e) => return wire_err("net_crash_triage", e),
                }
            }
            #[cfg(not(target_os = "linux"))]
            {
                if let Err(e) = wire.check_lab_allowed(&args.lab) {
                    return wire_err("net_crash_triage", e);
                }
                return wire_err(
                    "net_crash_triage",
                    WireError::Unavailable("Wire QEMU reproduction requires Linux".into()),
                );
            }
        }
        let Some(console_log) = args.console_log.as_deref() else {
            return ToolResult::invalid_args(
                "net_crash_triage",
                "supply `console_log` or set `reproduce: true` with `case_id`",
            );
        };
        if console_log.len() > MAX_CONSOLE_LOG_BYTES {
            return ToolResult::invalid_args(
                "net_crash_triage",
                format!("console_log exceeds {MAX_CONSOLE_LOG_BYTES} bytes"),
            );
        }
        #[cfg(target_os = "linux")]
        {
            let sup_refs: Vec<&str> = args.suppressions.iter().map(String::as_str).collect();
            match wire.triage_console_log(
                &args.lab,
                console_log,
                args.case_id.as_deref(),
                &sup_refs,
            ) {
                Ok(Some((report, deduplicated))) => {
                    let out = json!({
                        "lab": args.lab,
                        "detected": true,
                        "deduplicated": deduplicated,
                        "crash_id": report.id,
                        "record_kind": report.record_kind,
                        "report": report,
                    });
                    json_ok(
                        out,
                        Some(Provenance::Remote {
                            source: format!("wire:{}", args.lab),
                        }),
                    )
                }
                Ok(None) => {
                    let out = json!({
                        "lab": args.lab,
                        "detected": false,
                    });
                    json_ok(
                        out,
                        Some(Provenance::Remote {
                            source: format!("wire:{}", args.lab),
                        }),
                    )
                }
                Err(e) => wire_err("net_crash_triage", e),
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            if let Err(e) = wire.check_lab_allowed(&args.lab) {
                return wire_err("net_crash_triage", e);
            }
            wire_err(
                "net_crash_triage",
                WireError::Unavailable("Wire crash triage requires Linux".into()),
            )
        }
    }
}

// ── net_diff ───────────────────────────────────────────────────────────────────────────────────

struct NetDiff {
    wire: Option<WireRuntime>,
}

#[async_trait::async_trait]
impl Tool for NetDiff {
    fn name(&self) -> &'static str {
        "net_diff"
    }

    fn effect_class(&self) -> EffectClass {
        EffectClass::ExternalEffect
    }

    fn schema(&self) -> ToolSchema {
        ToolSchema {
            name: "net_diff".into(),
            description: "Send one Wire Case (by `case_id`, inline `case`, or one-shot \
                          `frame_hex` + optional `ops`) to 2–8 policy-allowed labs and return a \
                          normalized divergence signature keeping `difference_reproduced` \
                          distinct from `impact_proven`."
                .into(),
            parameters: json!({
                "type": "object",
                "required": ["labs"],
                "properties": {
                    "labs": {
                        "type": "array",
                        "minItems": 2,
                        "maxItems": 8,
                        "items": { "type": "string" },
                        "description": "Two or more distinct lab profiles permitted by [policy.wire].labs (e.g. ['netns-basic', 'netns-strict'])."
                    },
                    "case_id": {
                        "type": "string",
                        "description": "Stored `case:…` handle returned by `net_build` or `net_fuzz`."
                    },
                    "case": {
                        "type": "object",
                        "description": "Inline `wire.case.v1` JSON object."
                    },
                    "frame_hex": {
                        "type": "string",
                        "description": "One-shot hex frame to send."
                    },
                    "first": {
                        "type": "string",
                        "description": "Outermost layer for `frame_hex` (default: 'ethernet')."
                    },
                    "ops": {
                        "type": "array",
                        "items": { "type": "object" },
                        "description": "Optional mutation operators when sending `frame_hex`."
                    },
                    "fixup": {
                        "type": "string",
                        "enum": ["recompute_unless_pinned", "recompute_all", "none"]
                    },
                    "window_ms": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 10000,
                        "description": "Capture window per lab in milliseconds (default: 200)."
                    }
                },
                "additionalProperties": false
            }),
        }
    }

    async fn call(&self, arguments: Value, _sandbox: &Sandbox) -> ToolResult {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Args {
            labs: Vec<String>,
            #[serde(default)]
            case_id: Option<String>,
            #[serde(default)]
            case: Option<Case>,
            #[serde(default)]
            frame_hex: Option<String>,
            #[serde(default)]
            first: Option<String>,
            #[serde(default)]
            ops: Vec<OpEntry>,
            #[serde(default)]
            fixup: Fixup,
            #[serde(default)]
            window_ms: Option<u64>,
        }
        let args: Args = match serde_json::from_value(arguments) {
            Ok(a) => a,
            Err(e) => return ToolResult::invalid_args("net_diff", e),
        };
        let wire = match require_wire(&self.wire) {
            Ok(w) => w,
            Err(r) => return r,
        };
        let sources = usize::from(args.case_id.is_some())
            + usize::from(args.case.is_some())
            + usize::from(args.frame_hex.is_some());
        if sources != 1 {
            return ToolResult::invalid_args(
                "net_diff",
                "supply exactly one of `case_id`, `case`, or `frame_hex`",
            );
        }
        let mut case = if let Some(id) = args.case_id {
            match wire.get_case(&id) {
                Some(c) => c,
                None => {
                    return ToolResult::invalid_args(
                        "net_diff",
                        format!("unknown case handle `{id}`"),
                    )
                }
            }
        } else if let Some(c) = args.case {
            c
        } else {
            let hex = args.frame_hex.as_deref().unwrap_or("");
            let bytes = match decode_hex(hex) {
                Ok(b) => b,
                Err(e) => return ToolResult::invalid_args("net_diff", e),
            };
            let first = args.first.as_deref().unwrap_or("ethernet");
            let mut c = Case::new(vec![Seed::new(first, &bytes)]).send(0, args.ops, 0);
            c.fixup = args.fixup;
            c
        };
        if case.id.is_empty() {
            let reg = wire.registry();
            if let Err(e) = case.seal(&reg) {
                return wire_err("net_diff", e.into());
            }
        }
        let _ = wire.store_case(case.clone());
        let window = Duration::from_millis(args.window_ms.unwrap_or(DEFAULT_WINDOW_MS));

        #[cfg(target_os = "linux")]
        {
            match wire.diff_case(&args.labs, &case, window).await {
                Ok((run_id, diff)) => {
                    let out = json!({
                        "enforcement": wire.enforcement_label(),
                        "run_id": run_id,
                        "case_id": diff.case_id,
                        "classification": diff.classification,
                        "impact_proven": diff.impact_proven,
                        "divergence_signature": diff.divergence_signature,
                        "labs": diff.labs,
                        "entries": diff.entries,
                        "differences": diff.differences,
                    });
                    json_ok(
                        out,
                        Some(Provenance::Remote {
                            source: "wire:diff".into(),
                        }),
                    )
                }
                Err(e) => wire_err("net_diff", e),
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            for lab in &args.labs {
                if let Err(e) = wire.check_lab_allowed(lab) {
                    return wire_err("net_diff", e);
                }
            }
            let _ = window;
            wire_err(
                "net_diff",
                WireError::Unavailable("Wire differential labs require Linux".into()),
            )
        }
    }
}

// ── net_layer_load ─────────────────────────────────────────────────────────────────────────────

struct NetLayerLoad {
    wire: Option<WireRuntime>,
}

#[async_trait::async_trait]
impl Tool for NetLayerLoad {
    fn name(&self) -> &'static str {
        "net_layer_load"
    }

    fn effect_class(&self) -> EffectClass {
        EffectClass::PureRead
    }

    fn schema(&self) -> ToolSchema {
        ToolSchema {
            name: "net_layer_load".into(),
            description: "Mechanically validate (static schema, zero-byte cycle check, byte-exact \
                          corpus round-trip, anomaly & field constraints, Case seal) and register \
                          a declarative custom protocol layer from TOML or JSON into this \
                          session's Wire registry."
                .into(),
            parameters: json!({
                "type": "object",
                "required": ["corpus"],
                "properties": {
                    "toml": {
                        "type": "string",
                        "description": "TOML-encoded `LayerDesc` (mutually exclusive with `descriptor`)."
                    },
                    "descriptor": {
                        "type": "object",
                        "description": "JSON `LayerDesc` object (mutually exclusive with `toml`)."
                    },
                    "corpus": {
                        "type": "array",
                        "minItems": 1,
                        "maxItems": 64,
                        "description": "Captured or synthetic sample frames used to mechanically verify the layer before acceptance.",
                        "items": {
                            "type": "object",
                            "required": ["frame_hex"],
                            "properties": {
                                "frame_hex": { "type": "string" },
                                "first": { "type": "string" },
                                "expect_no_anomalies": { "type": "boolean" },
                                "expected_fields": {
                                    "type": "object",
                                    "additionalProperties": { "type": "integer", "minimum": 0 }
                                }
                            },
                            "additionalProperties": false
                        }
                    },
                    "dry_run": {
                        "type": "boolean",
                        "description": "If true, run all mechanical checks without registering the layer."
                    }
                },
                "additionalProperties": false
            }),
        }
    }

    async fn call(&self, arguments: Value, _sandbox: &Sandbox) -> ToolResult {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct CorpusItem {
            frame_hex: String,
            #[serde(default)]
            first: Option<String>,
            #[serde(default = "default_true")]
            expect_no_anomalies: bool,
            #[serde(default)]
            expected_fields: BTreeMap<String, u64>,
        }
        fn default_true() -> bool {
            true
        }
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Args {
            #[serde(default)]
            toml: Option<String>,
            #[serde(default)]
            descriptor: Option<LayerDesc>,
            corpus: Vec<CorpusItem>,
            #[serde(default)]
            dry_run: bool,
        }
        let args: Args = match serde_json::from_value(arguments) {
            Ok(a) => a,
            Err(e) => return ToolResult::invalid_args("net_layer_load", e),
        };
        let wire = match require_wire(&self.wire) {
            Ok(w) => w,
            Err(r) => return r,
        };
        let desc = match (args.toml, args.descriptor) {
            (Some(src), None) => match toml::from_str::<LayerDesc>(&src) {
                Ok(d) => d,
                Err(e) => {
                    return ToolResult::invalid_args(
                        "net_layer_load",
                        format!("invalid TOML LayerDesc: {e}"),
                    )
                }
            },
            (None, Some(d)) => d,
            _ => {
                return ToolResult::invalid_args(
                    "net_layer_load",
                    "supply exactly one of `toml` or `descriptor`",
                );
            }
        };
        let mut samples = Vec::with_capacity(args.corpus.len());
        for (i, item) in args.corpus.into_iter().enumerate() {
            let bytes = match decode_hex(&item.frame_hex) {
                Ok(b) => b,
                Err(e) => {
                    return ToolResult::invalid_args(
                        "net_layer_load",
                        format!("corpus[{i}].frame_hex: {e}"),
                    )
                }
            };
            samples.push(LayerSample {
                bytes,
                first: item.first,
                expect_no_anomalies: item.expect_no_anomalies,
                expected_fields: item.expected_fields,
            });
        }
        match wire.load_custom_layer(desc, &samples, args.dry_run) {
            Ok((report, schema)) => {
                let registered = report.accepted && !args.dry_run;
                let out = json!({
                    "accepted": report.accepted,
                    "registered": registered,
                    "dry_run": args.dry_run,
                    "layer": report.layer,
                    "field_count": report.field_count,
                    "samples_checked": report.samples_checked,
                    "round_trips_passed": report.round_trips_passed,
                    "issues": report.issues,
                    "schema": schema,
                });
                json_ok(out, None)
            }
            Err(e) => wire_err("net_layer_load", e),
        }
    }
}

// ── net_state ──────────────────────────────────────────────────────────────────────────────────

struct NetState {
    wire: Option<WireRuntime>,
}

#[async_trait::async_trait]
impl Tool for NetState {
    fn name(&self) -> &'static str {
        "net_state"
    }

    fn effect_class(&self) -> EffectClass {
        EffectClass::PureRead
    }

    fn schema(&self) -> ToolSchema {
        ToolSchema {
            name: "net_state".into(),
            description: "Inspect or validate an explicit layered protocol StateModel \
                          (tcp-handshake, ssh-transport, tls13-handshake, or custom JSON), \
                          generate deterministic sequence-bug mutant plans (skipped states, \
                          replays, Terrapin-class prefix truncation), simulate transitions with \
                          plaintext variable bindings and LearnLib-style inferred evidence, or \
                          list conformance seed corpora (h2spec, h3spec, autobahn)."
                .into(),
            parameters: json!({
                "type": "object",
                "required": ["action"],
                "properties": {
                    "action": {
                        "type": "string",
                        "enum": ["inspect", "validate", "plan_mutants", "simulate"]
                    },
                    "model_name": {
                        "type": "string",
                        "description": "Built-in state model name ('tcp-handshake', 'ssh-transport', 'tls13-handshake')."
                    },
                    "model": {
                        "type": "object",
                        "description": "Explicit custom StateModel JSON object."
                    },
                    "crypto": {
                        "type": "object",
                        "description": "Optional CryptoProfile override ({mode: 'real'|'null'} or {mode: 'deterministic', seed: u64})."
                    },
                    "include_seeds": {
                        "type": "boolean",
                        "description": "For `inspect`, include built-in conformance seeds (h2spec, h3spec, autobahn, rfc-tcp-ip)."
                    },
                    "initial_vars": {
                        "type": "object",
                        "additionalProperties": { "type": "integer", "minimum": 0 },
                        "description": "For `simulate`, initial unsigned session variables (e.g. { client_seq: 1000 })."
                    },
                    "steps": {
                        "type": "array",
                        "description": "For `simulate`, ordered transitions to execute with optional observed response signatures or hex packets.",
                        "items": {
                            "type": "object",
                            "required": ["transition"],
                            "properties": {
                                "transition": { "type": "string" },
                                "observed_response": { "type": "string" },
                                "frame_hex": { "type": "string" },
                                "first": { "type": "string" }
                            },
                            "additionalProperties": false
                        }
                    }
                },
                "additionalProperties": false
            }),
        }
    }

    async fn call(&self, arguments: Value, _sandbox: &Sandbox) -> ToolResult {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct SimStep {
            transition: String,
            #[serde(default)]
            observed_response: Option<String>,
            #[serde(default)]
            frame_hex: Option<String>,
            #[serde(default)]
            first: Option<String>,
        }
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Args {
            action: String,
            #[serde(default)]
            model_name: Option<String>,
            #[serde(default)]
            model: Option<StateModel>,
            #[serde(default)]
            crypto: Option<CryptoProfile>,
            #[serde(default)]
            include_seeds: bool,
            #[serde(default)]
            initial_vars: BTreeMap<String, u64>,
            #[serde(default)]
            steps: Vec<SimStep>,
        }
        let args: Args = match serde_json::from_value(arguments) {
            Ok(a) => a,
            Err(e) => return ToolResult::invalid_args("net_state", e),
        };
        let wire = match require_wire(&self.wire) {
            Ok(w) => w,
            Err(r) => return r,
        };

        let resolve_model = |name: Option<&str>,
                             custom: Option<StateModel>,
                             crypto: Option<CryptoProfile>|
         -> Result<StateModel, String> {
            let mut m = match (name, custom) {
                (Some(n), None) => StateModel::builtin(n).ok_or_else(|| {
                    format!(
                        "unknown built-in state model `{n}` (available: {BUILTIN_STATE_MODELS:?})"
                    )
                })?,
                (None, Some(m)) => m,
                _ => {
                    return Err("supply exactly one of `model_name` or `model`".into());
                }
            };
            if let Some(c) = crypto {
                m.crypto = c;
            }
            Ok(m)
        };

        match args.action.as_str() {
            "inspect" => {
                let mut out = json!({
                    "builtin_models": BUILTIN_STATE_MODELS,
                });
                if let Some(name) = args.model_name.as_deref() {
                    let m = match resolve_model(Some(name), None, args.crypto) {
                        Ok(m) => m,
                        Err(e) => return ToolResult::invalid_args("net_state", e),
                    };
                    out["model"] = json!(m);
                }
                if args.include_seeds {
                    out["conformance_seeds"] = json!(conformance_seeds());
                }
                json_ok(out, None)
            }
            "validate" => {
                let m = match resolve_model(args.model_name.as_deref(), args.model, args.crypto) {
                    Ok(m) => m,
                    Err(e) => return ToolResult::invalid_args("net_state", e),
                };
                match m.validate() {
                    Ok(()) => {
                        let mutants = m.generate_sequence_mutants();
                        json_ok(
                            json!({
                                "valid": true,
                                "name": m.name,
                                "protocol": m.protocol,
                                "crypto": m.crypto.label(),
                                "state_count": m.states.len(),
                                "transition_count": m.transitions.len(),
                                "sequence_mutants": mutants,
                            }),
                            None,
                        )
                    }
                    Err(e) => json_ok(
                        json!({
                            "valid": false,
                            "error": e.to_string(),
                        }),
                        None,
                    ),
                }
            }
            "plan_mutants" => {
                let m = match resolve_model(args.model_name.as_deref(), args.model, args.crypto) {
                    Ok(m) => m,
                    Err(e) => return ToolResult::invalid_args("net_state", e),
                };
                if let Err(e) = m.validate() {
                    return ToolResult::invalid_args("net_state", e);
                }
                let mutants = m.generate_sequence_mutants();
                json_ok(
                    json!({
                        "model": m.name,
                        "protocol": m.protocol,
                        "crypto": m.crypto.label(),
                        "mutant_count": mutants.len(),
                        "mutants": mutants,
                    }),
                    None,
                )
            }
            "simulate" => {
                let m = match resolve_model(args.model_name.as_deref(), args.model, args.crypto) {
                    Ok(m) => m,
                    Err(e) => return ToolResult::invalid_args("net_state", e),
                };
                let mut runner = match StateRunner::new(m) {
                    Ok(r) => r,
                    Err(e) => return ToolResult::invalid_args("net_state", e),
                };
                for (k, v) in args.initial_vars {
                    if let Err(e) = runner.set_var(k, v) {
                        return ToolResult::invalid_args("net_state", e);
                    }
                }
                let reg = wire.registry();
                let mut trace = Vec::with_capacity(args.steps.len());
                for (idx, step) in args.steps.iter().enumerate() {
                    let bound_ops = match runner.compile_bound_ops(&step.transition) {
                        Ok(ops) => ops,
                        Err(e) => {
                            return ToolResult::invalid_args(
                                "net_state",
                                format!("step[{idx}] compile_bound_ops: {e}"),
                            )
                        }
                    };
                    let pkt = if let Some(hex) = step.frame_hex.as_deref() {
                        let bytes = match decode_hex(hex) {
                            Ok(b) => b,
                            Err(e) => {
                                return ToolResult::invalid_args(
                                    "net_state",
                                    format!("step[{idx}].frame_hex: {e}"),
                                )
                            }
                        };
                        let first = step.first.as_deref().unwrap_or("ethernet");
                        Some(reg.dissect(first, &bytes, &DissectOptions::default()))
                    } else {
                        None
                    };
                    let verdict = match runner.step(
                        &step.transition,
                        step.observed_response.as_deref(),
                        pkt.as_ref(),
                    ) {
                        Ok(v) => v,
                        Err(e) => {
                            return ToolResult::invalid_args(
                                "net_state",
                                format!("step[{idx}]: {e}"),
                            )
                        }
                    };
                    trace.push(json!({
                        "bound_ops": bound_ops,
                        "verdict": verdict,
                    }));
                }
                drop(reg);
                json_ok(
                    json!({
                        "model": runner.model().name,
                        "crypto": runner.model().crypto.label(),
                        "current_state": runner.current_state(),
                        "vars": runner.vars(),
                        "steps": trace,
                        "evidence": runner.evidence(),
                    }),
                    None,
                )
            }
            other => ToolResult::invalid_args("net_state", format!("unknown action `{other}`")),
        }
    }
}

// ── net_dos_probe ──────────────────────────────────────────────────────────────────────────────

struct NetDosProbe {
    wire: Option<WireRuntime>,
}

#[async_trait::async_trait]
impl Tool for NetDosProbe {
    fn name(&self) -> &'static str {
        "net_dos_probe"
    }

    fn effect_class(&self) -> EffectClass {
        EffectClass::ExternalEffect
    }

    fn schema(&self) -> ToolSchema {
        ToolSchema {
            name: "net_dos_probe".into(),
            description: "Plan or execute a strictly budgeted DoS-class probe \
                          (rapid_reset, continuation_flood, hpack_bomb, syn_option_flood). \
                          Refused fail-closed unless `[policy.wire] dos_probes = true` and \
                          planned frames/bytes fit within the explicit budget."
                .into(),
            parameters: json!({
                "type": "object",
                "required": ["lab", "probe", "count"],
                "properties": {
                    "lab": {
                        "type": "string",
                        "description": "Target lab profile permitted by [policy.wire].labs."
                    },
                    "probe": {
                        "type": "string",
                        "enum": ["rapid_reset", "continuation_flood", "hpack_bomb", "syn_option_flood"]
                    },
                    "count": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 256,
                        "description": "Number of probe units (e.g. stream pairs or SYN packets) within budget."
                    },
                    "frame_hex": {
                        "type": "string",
                        "description": "Optional base seed frame in hex (used by syn_option_flood)."
                    },
                    "first": {
                        "type": "string",
                        "description": "Outermost layer for `frame_hex` (default: 'ethernet')."
                    },
                    "max_frames": {
                        "type": "integer",
                        "minimum": 1,
                        "description": "Frame budget cap (must be <= [policy.wire].max_frames_per_run)."
                    },
                    "max_bytes": {
                        "type": "integer",
                        "minimum": 1,
                        "description": "Total byte budget cap (default: 32768, max: 524288)."
                    },
                    "pps": {
                        "type": "integer",
                        "minimum": 1,
                        "description": "Packet pacing cap in frames/sec (must be <= [policy.wire].pps)."
                    },
                    "window_ms": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 10000,
                        "description": "Capture window in milliseconds after the last sent frame (default: 200)."
                    },
                    "dry_run": {
                        "type": "boolean",
                        "description": "If true, validate budget and seal/store the Case without sending frames."
                    }
                },
                "additionalProperties": false
            }),
        }
    }

    async fn call(&self, arguments: Value, _sandbox: &Sandbox) -> ToolResult {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Args {
            lab: String,
            probe: String,
            count: usize,
            #[serde(default)]
            frame_hex: Option<String>,
            #[serde(default)]
            first: Option<String>,
            #[serde(default)]
            max_frames: Option<usize>,
            #[serde(default)]
            max_bytes: Option<usize>,
            #[serde(default)]
            pps: Option<u32>,
            #[serde(default)]
            window_ms: Option<u64>,
            #[serde(default)]
            dry_run: bool,
        }
        let args: Args = match serde_json::from_value(arguments) {
            Ok(a) => a,
            Err(e) => return ToolResult::invalid_args("net_dos_probe", e),
        };
        let wire = match require_wire(&self.wire) {
            Ok(w) => w,
            Err(r) => return r,
        };
        if let Err(e) = wire.check_lab_allowed(&args.lab) {
            return wire_err("net_dos_probe", e);
        }
        let Some(kind) = DosProbeKind::parse(&args.probe) else {
            return ToolResult::invalid_args(
                "net_dos_probe",
                format!("unknown DoS probe `{}`", args.probe),
            );
        };
        let seed = if let Some(hex) = args.frame_hex.as_deref() {
            let bytes = match decode_hex(hex) {
                Ok(b) => b,
                Err(e) => return ToolResult::invalid_args("net_dos_probe", e),
            };
            let first = args.first.as_deref().unwrap_or("ethernet");
            Some(Seed::new(first, &bytes))
        } else {
            None
        };
        let (plan, case_id, case) = match wire.prepare_dos_probe(
            kind,
            args.count,
            seed.as_ref(),
            args.max_frames,
            args.max_bytes,
            args.pps,
        ) {
            Ok(res) => res,
            Err(e) => return wire_err("net_dos_probe", e),
        };
        if args.dry_run {
            return json_ok(
                json!({
                    "dry_run": true,
                    "lab": args.lab,
                    "probe": args.probe,
                    "case_id": case_id,
                    "plan": plan,
                }),
                None,
            );
        }
        let window = Duration::from_millis(args.window_ms.unwrap_or(DEFAULT_WINDOW_MS));
        #[cfg(target_os = "linux")]
        {
            match wire.send_case(&args.lab, &case, window).await {
                Ok((run_id, run)) => json_ok(
                    json!({
                        "enforcement": wire.enforcement_label(),
                        "lab": args.lab,
                        "probe": args.probe,
                        "run_id": run_id,
                        "case_id": case_id,
                        "plan": plan,
                        "outcome": run.outcome,
                        "dropped": run.dropped,
                        "total_frames": run.frames.len(),
                    }),
                    Some(Provenance::Remote {
                        source: format!("wire:{}", args.lab),
                    }),
                ),
                Err(e) => wire_err("net_dos_probe", e),
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (case, window);
            wire_err(
                "net_dos_probe",
                WireError::Unavailable("Wire DoS probes require Linux".into()),
            )
        }
    }
}
