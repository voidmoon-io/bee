//! Wire's I/O-free protocol codec (ADR 0005, MOON-402).
//!
//! Every protocol layer is described **once**, as data: a [`LayerDesc`] listing its fields, their
//! widths, how variable-length fields are sized, which fields are *computed* from others (lengths,
//! checksums) and how the next layer is chosen. The same descriptor drives [`Registry::dissect`],
//! [`Registry::build`] and [`LayerDesc::json_schema`], so parsing and building cannot drift apart
//! into a parser differential of our own (research synthesis decision 1).
//!
//! The rules this crate keeps:
//!
//! - **Never reject, never panic.** Malformed input parses as far as it can and carries typed
//!   [`Anomaly`] records. A layer whose fixed fields do not fit falls back to a `raw` layer that says
//!   what it was meant to be.
//! - **Byte-exact.** For any input, `build(dissect(bytes)) == bytes`. A computed field whose value
//!   disagrees with what it should be is dissected as [`FieldState::Pinned`], with the correct value
//!   alongside, so rebuilding reproduces the lie.
//! - **Lies are first-class.** A computed field is [`FieldState::Auto`] by default and filled in at
//!   build time. Pin it and the given value is written instead.
//! - **Two views on a lying length.** With [`SliceBy::Captured`] (the default) a layer's payload is
//!   everything captured after its header and the disagreeing length is pinned. With
//!   [`SliceBy::Declared`] the payload ends where the length field says, and the excess becomes the
//!   layer's `trailer`, as a stack that trusts the field would see it.
//! - **Bounded.** Layer depth, field counts and names are limited, and descriptors are validated when
//!   they are registered, before any byte is parsed.
//!
//! Algorithms for computed fields are a closed set of named built-ins ([`ChecksumAlgo`]). Layer
//! definitions never carry code.
//!
//! ## Mutation (MOON-408)
//!
//! Fuzzing is done with typed, path-addressed operators ([`Op`]), not opaque bit flips. The
//! operators are `set`, `pin`, `auto`, `stale`, `flip_bits`, `boundary`, `extend`, `truncate`,
//! `repeat`, `reorder`, `set_option`, `drop_layer`, `splice` and `slice`.
//!
//! - **Case:** a [`Case`] is seed frames plus steps, each step sending one frame built by a list
//!   of operators. It also records the fixup policy ([`Fixup`]) and lineage. It is JSON, and
//!   replays byte for byte on its own.
//! - **Strategies:** named recipes such as `length_lies`, `option_storm`, `ext_chain` and
//!   `frag_overlap` ([`STRATEGIES`]). Each expands a seed into Cases that use the same operators
//!   and carry a `reason` for each. The same mutation seed gives the same Cases, and [`plan`] gives
//!   the count before anything is expanded.
//! - **Answers:** [`answers`] says whether a captured frame is a reply to a sent one or an ICMP
//!   error quoting it, and [`signature`] names a frame for grouping (`icmp:3/3`, `tcp:SA`).
//! - **Grouping:** [`group_outcomes`] folds results into groups by (response, anomaly set), so a
//!   model reads groups and outliers.

#![forbid(unsafe_code)]

mod bits;
mod build;
mod case;
mod desc;
mod dissect;
mod dos;
mod flow;
mod group;
pub mod layers;
mod mutate;
mod registry;
mod schema;
mod state;
mod strategy;
mod tree;
mod validate;
mod value;

pub use build::BuildError;
pub use case::{
    Case, CaseError, ConntrackHelperKind, Fixup, Frame, GuestAction, GuestProto, GuestSockOpt,
    Lineage, OffloadFeature, Seed, Send, Step, CASE_SCHEMA, MAX_OPS, MAX_STEPS,
};
pub use desc::{
    ChecksumAlgo, DescError, Dispatch, DispatchEntry, FieldDesc, FieldKind, LayerDesc, LenSpec,
    OptionFormat, Partial, Relation, Scope, MAX_FIELDS_PER_LAYER, MAX_FIXED_LEN, MAX_NAME_LEN,
};
pub use dissect::{DissectOptions, SliceBy, DEFAULT_MAX_LAYERS};
pub use dos::{
    build_dos_probe_case, conformance_seeds, plan_dos_probe, ConformanceSeed, DosProbeBudget,
    DosProbeError, DosProbeInfo, DosProbeKind, DosProbePlan, DOS_PROBES, MAX_DOS_PROBE_BYTES,
    MAX_DOS_PROBE_FRAMES,
};
pub use flow::{answers, signature, Answer};
pub use group::{group_outcomes, Group, Outcome};
pub use mutate::{
    apply, layer_from_bytes, Edge, Op, OpEntry, OpError, MAX_FRAME_LEN, MAX_REPEAT, MAX_TREE_LAYERS,
};
pub use registry::{Registry, RAW_LAYER};
pub use state::{
    BindingDir, CryptoProfile, Guard, InferredEvidence, SequenceMutantKind, SequencePlan,
    StateAction, StateModel, StateModelError, StateRunner, StateSpec, StepVerdict, Transition,
    VarBinding, BUILTIN_STATE_MODELS, MAX_EVIDENCE, MAX_STATES, MAX_TRANSITIONS, MAX_VARS,
};
pub use strategy::{
    expand, plan, strategy_info, Expansion, Plan, StrategyError, StrategyInfo, STRATEGIES,
};
pub use tree::{Anomaly, Field, FieldState, Layer, Packet, PathError};
pub use validate::{
    validate_layer, LayerSample, LayerValidationReport, ValidationIssue, MAX_CORPUS_SAMPLES,
    MAX_CUSTOM_LAYERS,
};
pub use value::{Hex, OptionItem, OptionList, Value};
