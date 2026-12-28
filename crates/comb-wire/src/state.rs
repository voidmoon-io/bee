//! Explicit stateful and stream protocol models, plaintext-first variable bindings, crypto
//! profiles, and LearnLib-style inferred-state evidence (ADR 0005, synthesis §§18–20).
//!
//! Pure and I/O-free (`#![forbid(unsafe_code)]`):
//! - An explicit [`StateModel`] is always the source of truth.
//! - [`CryptoProfile`] selects `real`, `deterministic`, or `null` protection so the model edits
//!   plaintext fields and Wire re-protects at send time.
//! - [`InferredEvidence`] records observed target transitions and divergences as evidence only;
//!   it suggests edits but never mutates or replaces the authoritative [`StateModel`].

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::mutate::{Op, OpEntry};
use crate::tree::Packet;
use crate::value::Value;

/// Maximum states permitted in one [`StateModel`].
pub const MAX_STATES: usize = 64;
/// Maximum transitions permitted in one [`StateModel`].
pub const MAX_TRANSITIONS: usize = 256;
/// Maximum session variables tracked by a [`StateRunner`].
pub const MAX_VARS: usize = 64;
/// Maximum inferred evidence entries retained per runner.
pub const MAX_EVIDENCE: usize = 256;

/// Cryptographic protection profile for stateful/encrypted protocols (synthesis §19).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
pub enum CryptoProfile {
    /// Live peer cryptographic keys and nonces.
    #[default]
    Real,
    /// Fixed-seed deterministic nonces/keys for byte-exact replay.
    Deterministic { seed: u64 },
    /// Plaintext / null-cipher mode for fast parser and state fuzzing against fuzzer builds.
    Null,
}

impl CryptoProfile {
    /// Short label for summaries and audit metadata.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Real => "real",
            Self::Deterministic { .. } => "deterministic",
            Self::Null => "null",
        }
    }

    /// Derive a deterministic 64-bit nonce/IV material for `step_index` under `Deterministic` or
    /// `Null` profiles (`None` for `Real`, which uses live peer randomness).
    pub fn derive_nonce(self, step_index: u64) -> Option<u64> {
        match self {
            Self::Real => None,
            Self::Null => Some(0),
            Self::Deterministic { seed } => {
                // SplitMix64 mixing so every step index derives a repeatable nonce.
                let mut z = seed
                    .wrapping_add(step_index.wrapping_mul(0x9e37_79b9_7f4a_7c15))
                    .wrapping_add(0x9e37_79b9_7f4a_7c15);
                z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
                z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
                Some(z ^ (z >> 31))
            }
        }
    }
}

/// One declared state in a [`StateModel`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StateSpec {
    pub name: String,
    #[serde(default)]
    pub terminal: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub doc: String,
}

/// Typed guard predicate over session variables (zero scripting / eval).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum Guard {
    Equals { var: String, value: u64 },
    NotEquals { var: String, value: u64 },
    LessThan { var: String, value: u64 },
    GreaterThan { var: String, value: u64 },
    Present { var: String },
    Absent { var: String },
}

impl Guard {
    pub fn holds(&self, vars: &BTreeMap<String, u64>) -> bool {
        match self {
            Self::Equals { var, value } => vars.get(var) == Some(value),
            Self::NotEquals { var, value } => vars.get(var) != Some(value),
            Self::LessThan { var, value } => vars.get(var).is_some_and(|v| v < value),
            Self::GreaterThan { var, value } => vars.get(var).is_some_and(|v| v > value),
            Self::Present { var } => vars.contains_key(var),
            Self::Absent { var } => !vars.contains_key(var),
        }
    }
}

/// Direction of a variable binding between a packet field path and a session variable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BindingDir {
    /// Extract an unsigned field value from an observed packet into `var`.
    Extract,
    /// Inject `var + offset` into the outgoing plaintext packet field via `Op::Set`.
    InjectSet,
    /// Inject `var + offset` into a computed outgoing field via `Op::Pin`.
    InjectPin,
}

/// Maps a session variable to/from a `comb-wire` packet field path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VarBinding {
    pub dir: BindingDir,
    pub var: String,
    pub path: String,
    #[serde(default)]
    pub offset: i64,
}

/// Deterministic state-variable mutation executed when a transition fires.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum StateAction {
    SetVar {
        var: String,
        value: u64,
    },
    Increment {
        var: String,
        by: u64,
    },
    ClearVar {
        var: String,
    },
    /// Require that `var` increased by `expected_delta` (catches prefix truncation / Terrapin
    /// sequence-number desync across key exchange).
    CheckSeqDelta {
        var: String,
        expected_delta: u64,
    },
}

/// One declared transition in a [`StateModel`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Transition {
    pub name: String,
    pub from: String,
    pub to: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expect_response: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub guards: Vec<Guard>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bindings: Vec<VarBinding>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub actions: Vec<StateAction>,
}

/// Explicit layered protocol state machine (source of truth, synthesis §20).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StateModel {
    pub name: String,
    pub protocol: String,
    pub initial: String,
    #[serde(default)]
    pub crypto: CryptoProfile,
    pub states: Vec<StateSpec>,
    pub transitions: Vec<Transition>,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum StateModelError {
    #[error("state model validation failed: {0}")]
    Invalid(String),
    #[error("unknown transition `{0}`")]
    UnknownTransition(String),
    #[error("transition `{transition}` requires state `{expected}`, currently in `{actual}`")]
    WrongState {
        transition: String,
        expected: String,
        actual: String,
    },
    #[error("transition `{transition}` guard failed: {guard:?}")]
    GuardFailed { transition: String, guard: Guard },
    #[error("session variable `{0}` is not set for field binding `{1}`")]
    MissingVar(String, String),
    #[error("session variable cap ({MAX_VARS}) exceeded")]
    TooManyVars,
}

/// Built-in reference state model names.
pub const BUILTIN_STATE_MODELS: &[&str] = &["tcp-handshake", "ssh-transport", "tls13-handshake"];

impl StateModel {
    /// Look up a built-in reference state model by name.
    pub fn builtin(name: &str) -> Option<Self> {
        match name {
            "tcp-handshake" => Some(Self::tcp_handshake()),
            "ssh-transport" => Some(Self::ssh_transport()),
            "tls13-handshake" => Some(Self::tls13_handshake(CryptoProfile::Deterministic {
                seed: 1,
            })),
            _ => None,
        }
    }

    /// RFC 793 / 9293 TCP 3-way handshake and teardown binding `tcp.seq` / `tcp.ack`.
    pub fn tcp_handshake() -> Self {
        Self {
            name: "tcp-handshake".into(),
            protocol: "tcp".into(),
            initial: "closed".into(),
            crypto: CryptoProfile::Null,
            states: vec![
                StateSpec {
                    name: "closed".into(),
                    terminal: false,
                    doc: "Initial closed state".into(),
                },
                StateSpec {
                    name: "syn_sent".into(),
                    terminal: false,
                    doc: "SYN sent, awaiting SYN-ACK".into(),
                },
                StateSpec {
                    name: "established".into(),
                    terminal: false,
                    doc: "Handshake complete; data frames accepted".into(),
                },
                StateSpec {
                    name: "fin_wait".into(),
                    terminal: false,
                    doc: "Active close initiated".into(),
                },
                StateSpec {
                    name: "done".into(),
                    terminal: true,
                    doc: "Connection closed".into(),
                },
            ],
            transitions: vec![
                Transition {
                    name: "send_syn".into(),
                    from: "closed".into(),
                    to: "syn_sent".into(),
                    expect_response: Some("tcp:SA".into()),
                    guards: vec![],
                    bindings: vec![
                        VarBinding {
                            dir: BindingDir::InjectSet,
                            var: "client_seq".into(),
                            path: "tcp.seq".into(),
                            offset: 0,
                        },
                        VarBinding {
                            dir: BindingDir::Extract,
                            var: "server_seq".into(),
                            path: "tcp.seq".into(),
                            offset: 0,
                        },
                    ],
                    actions: vec![StateAction::Increment {
                        var: "client_seq".into(),
                        by: 1,
                    }],
                },
                Transition {
                    name: "send_ack".into(),
                    from: "syn_sent".into(),
                    to: "established".into(),
                    expect_response: None,
                    guards: vec![Guard::Present {
                        var: "server_seq".into(),
                    }],
                    bindings: vec![
                        VarBinding {
                            dir: BindingDir::InjectSet,
                            var: "client_seq".into(),
                            path: "tcp.seq".into(),
                            offset: 0,
                        },
                        VarBinding {
                            dir: BindingDir::InjectSet,
                            var: "server_seq".into(),
                            path: "tcp.ack_seq".into(),
                            offset: 1,
                        },
                    ],
                    actions: vec![StateAction::SetVar {
                        var: "established".into(),
                        value: 1,
                    }],
                },
                Transition {
                    name: "send_fin".into(),
                    from: "established".into(),
                    to: "fin_wait".into(),
                    expect_response: Some("tcp:FA".into()),
                    guards: vec![Guard::Equals {
                        var: "established".into(),
                        value: 1,
                    }],
                    bindings: vec![VarBinding {
                        dir: BindingDir::InjectSet,
                        var: "client_seq".into(),
                        path: "tcp.seq".into(),
                        offset: 0,
                    }],
                    actions: vec![StateAction::Increment {
                        var: "client_seq".into(),
                        by: 1,
                    }],
                },
                Transition {
                    name: "finish".into(),
                    from: "fin_wait".into(),
                    to: "done".into(),
                    expect_response: None,
                    guards: vec![],
                    bindings: vec![],
                    actions: vec![StateAction::ClearVar {
                        var: "established".into(),
                    }],
                },
            ],
        }
    }

    /// RFC 4253 SSH transport state machine modeling strict-kex / Terrapin sequence checks.
    pub fn ssh_transport() -> Self {
        Self {
            name: "ssh-transport".into(),
            protocol: "ssh".into(),
            initial: "banner".into(),
            crypto: CryptoProfile::Deterministic { seed: 0x5353_4832 },
            states: vec![
                StateSpec {
                    name: "banner".into(),
                    terminal: false,
                    doc: "Protocol version exchange".into(),
                },
                StateSpec {
                    name: "kex_init".into(),
                    terminal: false,
                    doc: "Algorithm negotiation before NEWKEYS".into(),
                },
                StateSpec {
                    name: "new_keys".into(),
                    terminal: false,
                    doc: "NEWKEYS active; sequence numbers reset under strict-kex".into(),
                },
                StateSpec {
                    name: "service_auth".into(),
                    terminal: true,
                    doc: "Encrypted userauth / service phase".into(),
                },
            ],
            transitions: vec![
                Transition {
                    name: "exchange_banner".into(),
                    from: "banner".into(),
                    to: "kex_init".into(),
                    expect_response: Some("ssh:banner".into()),
                    guards: vec![],
                    bindings: vec![],
                    actions: vec![StateAction::SetVar {
                        var: "rx_seq".into(),
                        value: 0,
                    }],
                },
                Transition {
                    name: "kex_dh".into(),
                    from: "kex_init".into(),
                    to: "new_keys".into(),
                    expect_response: Some("ssh:newkeys".into()),
                    guards: vec![Guard::Present {
                        var: "rx_seq".into(),
                    }],
                    bindings: vec![],
                    actions: vec![
                        StateAction::Increment {
                            var: "rx_seq".into(),
                            by: 1,
                        },
                        StateAction::SetVar {
                            var: "kex_done".into(),
                            value: 1,
                        },
                    ],
                },
                Transition {
                    name: "enter_service".into(),
                    from: "new_keys".into(),
                    to: "service_auth".into(),
                    expect_response: Some("ssh:service_accept".into()),
                    guards: vec![Guard::Equals {
                        var: "kex_done".into(),
                        value: 1,
                    }],
                    bindings: vec![],
                    actions: vec![StateAction::CheckSeqDelta {
                        var: "rx_seq".into(),
                        expected_delta: 1,
                    }],
                },
            ],
        }
    }

    /// RFC 8446 TLS 1.3 handshake state model supporting `Real` / `Deterministic` / `Null`
    /// crypto profiles (synthesis §§18–20).
    pub fn tls13_handshake(crypto: CryptoProfile) -> Self {
        Self {
            name: "tls13-handshake".into(),
            protocol: "tls13".into(),
            initial: "start".into(),
            crypto,
            states: vec![
                StateSpec {
                    name: "start".into(),
                    terminal: false,
                    doc: "Initial state before ClientHello".into(),
                },
                StateSpec {
                    name: "client_hello_sent".into(),
                    terminal: false,
                    doc: "ClientHello sent; awaiting ServerHello".into(),
                },
                StateSpec {
                    name: "handshake_keys".into(),
                    terminal: false,
                    doc: "Handshake keys active; EncryptedExtensions/Certificate/Verify".into(),
                },
                StateSpec {
                    name: "connected".into(),
                    terminal: true,
                    doc: "Application traffic keys active".into(),
                },
            ],
            transitions: vec![
                Transition {
                    name: "client_hello".into(),
                    from: "start".into(),
                    to: "client_hello_sent".into(),
                    expect_response: Some("tls:server_hello".into()),
                    guards: vec![],
                    bindings: vec![],
                    actions: vec![StateAction::SetVar {
                        var: "hs_transcript".into(),
                        value: 1,
                    }],
                },
                Transition {
                    name: "server_handshake".into(),
                    from: "client_hello_sent".into(),
                    to: "handshake_keys".into(),
                    expect_response: Some("tls:finished".into()),
                    guards: vec![Guard::Equals {
                        var: "hs_transcript".into(),
                        value: 1,
                    }],
                    bindings: vec![],
                    actions: vec![StateAction::Increment {
                        var: "hs_transcript".into(),
                        by: 1,
                    }],
                },
                Transition {
                    name: "client_finished".into(),
                    from: "handshake_keys".into(),
                    to: "connected".into(),
                    expect_response: None,
                    guards: vec![Guard::Equals {
                        var: "hs_transcript".into(),
                        value: 2,
                    }],
                    bindings: vec![],
                    actions: vec![StateAction::SetVar {
                        var: "app_keys".into(),
                        value: 1,
                    }],
                },
            ],
        }
    }

    /// Structurally validate the state model before execution (fail closed on bad refs or caps).
    pub fn validate(&self) -> Result<(), StateModelError> {
        if self.name.trim().is_empty() {
            return Err(StateModelError::Invalid(
                "model name cannot be empty".into(),
            ));
        }
        if self.protocol.trim().is_empty() {
            return Err(StateModelError::Invalid(
                "protocol name cannot be empty".into(),
            ));
        }
        if self.states.is_empty() || self.states.len() > MAX_STATES {
            return Err(StateModelError::Invalid(format!(
                "state count {} out of range 1..={MAX_STATES}",
                self.states.len()
            )));
        }
        if self.transitions.len() > MAX_TRANSITIONS {
            return Err(StateModelError::Invalid(format!(
                "transition count {} exceeds maximum {MAX_TRANSITIONS}",
                self.transitions.len()
            )));
        }
        let mut state_names = BTreeSet::new();
        for s in &self.states {
            if s.name.trim().is_empty() {
                return Err(StateModelError::Invalid(
                    "state name cannot be empty".into(),
                ));
            }
            if !state_names.insert(s.name.as_str()) {
                return Err(StateModelError::Invalid(format!(
                    "duplicate state `{}`",
                    s.name
                )));
            }
        }
        if !state_names.contains(self.initial.as_str()) {
            return Err(StateModelError::Invalid(format!(
                "initial state `{}` is not declared",
                self.initial
            )));
        }
        let mut trans_names = BTreeSet::new();
        for t in &self.transitions {
            if t.name.trim().is_empty() {
                return Err(StateModelError::Invalid(
                    "transition name cannot be empty".into(),
                ));
            }
            if !trans_names.insert(t.name.as_str()) {
                return Err(StateModelError::Invalid(format!(
                    "duplicate transition `{}`",
                    t.name
                )));
            }
            if !state_names.contains(t.from.as_str()) {
                return Err(StateModelError::Invalid(format!(
                    "transition `{}` references unknown `from` state `{}`",
                    t.name, t.from
                )));
            }
            if !state_names.contains(t.to.as_str()) {
                return Err(StateModelError::Invalid(format!(
                    "transition `{}` references unknown `to` state `{}`",
                    t.name, t.to
                )));
            }
        }
        Ok(())
    }

    /// Synthesize deterministic sequence-bug test plans from this explicit state model:
    /// out-of-order/skipped-state steps, duplicate replays, prefix truncation (Terrapin class),
    /// and premature guarded transitions (synthesis §20).
    pub fn generate_sequence_mutants(&self) -> Vec<SequencePlan> {
        let mut out = Vec::new();
        // Build the primary happy-path walk from `initial` (cycle-safe).
        let mut happy: Vec<&Transition> = Vec::new();
        let mut cur = self.initial.as_str();
        let mut visited = BTreeSet::new();
        while visited.insert(cur) {
            if let Some(t) = self.transitions.iter().find(|t| t.from == cur) {
                happy.push(t);
                cur = t.to.as_str();
            } else {
                break;
            }
        }
        let happy_names: Vec<String> = happy.iter().map(|t| t.name.clone()).collect();

        // 1. Out-of-order / skipped-state: drop each intermediate transition from the happy path.
        for skip_idx in 0..happy_names.len() {
            if happy_names.len() < 2 {
                break;
            }
            let mut steps = happy_names.clone();
            let dropped = steps.remove(skip_idx);
            out.push(SequencePlan {
                kind: SequenceMutantKind::SkippedTransition,
                name: format!("skip_{dropped}"),
                reason: format!(
                    "omit `{dropped}` to test whether target accepts out-of-order state entry"
                ),
                transitions: steps,
            });
        }

        // 2. Duplicate replay: repeat each transition back-to-back.
        for (idx, t_name) in happy_names.iter().enumerate() {
            let mut steps = happy_names.clone();
            steps.insert(idx + 1, t_name.clone());
            out.push(SequencePlan {
                kind: SequenceMutantKind::DuplicateReplay,
                name: format!("replay_{t_name}"),
                reason: format!("replay `{t_name}` twice to test state-machine idempotency/desync"),
                transitions: steps,
            });
        }

        // 3. Prefix truncation / Terrapin-class: jump directly to transitions that have guards or
        //    sequence-delta checks without running their prerequisite setup.
        for t in &self.transitions {
            if t.from != self.initial
                && (!t.guards.is_empty()
                    || t.actions
                        .iter()
                        .any(|a| matches!(a, StateAction::CheckSeqDelta { .. })))
            {
                out.push(SequencePlan {
                    kind: SequenceMutantKind::PrefixTruncation,
                    name: format!("truncate_to_{}", t.name),
                    reason: format!(
                        "enter `{}` directly from `{}` (skipping guarded setup / sequence check)",
                        t.name, self.initial
                    ),
                    transitions: vec![t.name.clone()],
                });
            }
        }

        out
    }
}

/// Classification of a generated sequence-bug mutant plan.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SequenceMutantKind {
    SkippedTransition,
    DuplicateReplay,
    PrefixTruncation,
}

/// One deterministic sequence-bug test plan derived from a [`StateModel`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SequencePlan {
    pub kind: SequenceMutantKind,
    pub name: String,
    pub reason: String,
    pub transitions: Vec<String>,
}

/// LearnLib-style observed-state evidence attached beside — never replacing — the explicit
/// [`StateModel`] (synthesis §20).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InferredEvidence {
    pub from_state: String,
    pub transition: String,
    pub observed_response: String,
    pub observed_count: u32,
    pub diverges_from_model: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suggested_edit: Option<String>,
}

/// Outcome of advancing a [`StateRunner`] by one transition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StepVerdict {
    pub transition: String,
    pub previous_state: String,
    pub current_state: String,
    pub response_matched_model: bool,
    pub sequence_violation: bool,
    pub nonce: Option<u64>,
}

/// Deterministic runtime over an explicit [`StateModel`].
#[derive(Debug, Clone)]
pub struct StateRunner {
    model: StateModel,
    current_state: String,
    vars: BTreeMap<String, u64>,
    prev_vars: BTreeMap<String, u64>,
    step_count: u64,
    evidence: Vec<InferredEvidence>,
}

impl StateRunner {
    /// Validate `model` and construct a runner starting at `model.initial`.
    pub fn new(model: StateModel) -> Result<Self, StateModelError> {
        model.validate()?;
        let initial = model.initial.clone();
        Ok(Self {
            model,
            current_state: initial,
            vars: BTreeMap::new(),
            prev_vars: BTreeMap::new(),
            step_count: 0,
            evidence: Vec::new(),
        })
    }

    pub fn model(&self) -> &StateModel {
        &self.model
    }

    pub fn current_state(&self) -> &str {
        &self.current_state
    }

    pub fn vars(&self) -> &BTreeMap<String, u64> {
        &self.vars
    }

    pub fn evidence(&self) -> &[InferredEvidence] {
        &self.evidence
    }

    pub fn set_var(&mut self, name: impl Into<String>, value: u64) -> Result<(), StateModelError> {
        let key = name.into();
        if !self.vars.contains_key(&key) && self.vars.len() >= MAX_VARS {
            return Err(StateModelError::TooManyVars);
        }
        self.vars.insert(key, value);
        Ok(())
    }

    /// Compile all outgoing `InjectSet`/`InjectPin` variable bindings on `transition_name` into
    /// typed `comb-wire` [`OpEntry`]s for plaintext-first message construction (synthesis §§18, 20).
    pub fn compile_bound_ops(
        &self,
        transition_name: &str,
    ) -> Result<Vec<OpEntry>, StateModelError> {
        let Some(t) = self
            .model
            .transitions
            .iter()
            .find(|t| t.name == transition_name)
        else {
            return Err(StateModelError::UnknownTransition(
                transition_name.to_string(),
            ));
        };
        let mut ops = Vec::new();
        for b in &t.bindings {
            if matches!(b.dir, BindingDir::Extract) {
                continue;
            }
            let Some(&base) = self.vars.get(&b.var) else {
                return Err(StateModelError::MissingVar(b.var.clone(), b.path.clone()));
            };
            let adjusted = base.saturating_add_signed(b.offset);
            let op = match b.dir {
                BindingDir::InjectSet => Op::Set {
                    path: b.path.clone(),
                    value: Value::Uint(adjusted),
                },
                BindingDir::InjectPin => Op::Pin {
                    path: b.path.clone(),
                    value: Some(adjusted),
                    delta: None,
                },
                BindingDir::Extract => unreachable!(),
            };
            ops.push(OpEntry {
                op,
                reason: Some(format!(
                    "state model `{}` binding `{}` -> `{}`",
                    self.model.name, b.var, b.path
                )),
                from: Some(format!("state:{}", self.model.name)),
            });
        }
        Ok(ops)
    }

    /// Advance the state machine along `transition_name`, optionally extracting variables from an
    /// observed reply `Packet` and recording LearnLib-style [`InferredEvidence`] whenever
    /// `observed_response` is provided.
    pub fn step(
        &mut self,
        transition_name: &str,
        observed_response: Option<&str>,
        observed_packet: Option<&Packet>,
    ) -> Result<StepVerdict, StateModelError> {
        let Some(t) = self
            .model
            .transitions
            .iter()
            .find(|t| t.name == transition_name)
            .cloned()
        else {
            return Err(StateModelError::UnknownTransition(
                transition_name.to_string(),
            ));
        };
        if t.from != self.current_state {
            return Err(StateModelError::WrongState {
                transition: t.name,
                expected: t.from,
                actual: self.current_state.clone(),
            });
        }
        for g in &t.guards {
            if !g.holds(&self.vars) {
                return Err(StateModelError::GuardFailed {
                    transition: t.name,
                    guard: g.clone(),
                });
            }
        }

        // Extract response fields into session variables when an observed packet is provided.
        if let Some(pkt) = observed_packet {
            for b in &t.bindings {
                if b.dir == BindingDir::Extract {
                    if let Ok(field) = pkt.field(&b.path) {
                        if let Value::Uint(u) = field.value {
                            self.set_var(b.var.clone(), u.saturating_add_signed(b.offset))?;
                        }
                    }
                }
            }
        }

        let mut sequence_violation = false;
        let snapshot_before = self.vars.clone();
        for action in &t.actions {
            match action {
                StateAction::SetVar { var, value } => {
                    self.set_var(var.clone(), *value)?;
                }
                StateAction::Increment { var, by } => {
                    let cur = self.vars.get(var).copied().unwrap_or(0);
                    self.set_var(var.clone(), cur.wrapping_add(*by))?;
                }
                StateAction::ClearVar { var } => {
                    self.vars.remove(var);
                }
                StateAction::CheckSeqDelta {
                    var,
                    expected_delta,
                } => {
                    let prev = self.prev_vars.get(var).copied().unwrap_or(0);
                    let now = self.vars.get(var).copied().unwrap_or(0);
                    if now.wrapping_sub(prev) != *expected_delta {
                        sequence_violation = true;
                    }
                }
            }
        }
        self.prev_vars = snapshot_before;

        let previous_state = self.current_state.clone();
        self.current_state = t.to.clone();
        let nonce = self.model.crypto.derive_nonce(self.step_count);
        self.step_count = self.step_count.saturating_add(1);

        let response_matched_model = match (&t.expect_response, observed_response) {
            (Some(want), Some(got)) => want == got,
            (Some(_), None) => false,
            (None, _) => true,
        };

        if let Some(resp) = observed_response {
            self.record_evidence(
                &previous_state,
                &t.name,
                resp,
                !response_matched_model,
                t.expect_response.as_deref(),
            );
        }

        Ok(StepVerdict {
            transition: t.name,
            previous_state,
            current_state: self.current_state.clone(),
            response_matched_model,
            sequence_violation,
            nonce,
        })
    }

    fn record_evidence(
        &mut self,
        from_state: &str,
        transition: &str,
        observed_response: &str,
        diverges: bool,
        expected: Option<&str>,
    ) {
        if let Some(existing) = self.evidence.iter_mut().find(|e| {
            e.from_state == from_state
                && e.transition == transition
                && e.observed_response == observed_response
        }) {
            existing.observed_count = existing.observed_count.saturating_add(1);
            return;
        }
        if self.evidence.len() >= MAX_EVIDENCE {
            return;
        }
        let suggested_edit = if diverges {
            Some(format!(
                "transition `{transition}` from `{from_state}` expected `{}` but observed `{observed_response}`; review model or flag target divergence",
                expected.unwrap_or("none")
            ))
        } else {
            None
        };
        self.evidence.push(InferredEvidence {
            from_state: from_state.to_string(),
            transition: transition.to_string(),
            observed_response: observed_response.to_string(),
            observed_count: 1,
            diverges_from_model: diverges,
            suggested_edit,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{DissectOptions, Registry};

    #[test]
    fn builtin_state_models_validate_and_generate_sequence_mutants() {
        for name in BUILTIN_STATE_MODELS {
            let model = StateModel::builtin(name).expect(name);
            model.validate().expect(name);
            let mutants = model.generate_sequence_mutants();
            assert!(
                !mutants.is_empty(),
                "{name} should produce sequence mutants"
            );
            assert!(
                mutants
                    .iter()
                    .any(|m| m.kind == SequenceMutantKind::SkippedTransition),
                "{name}"
            );
            assert!(
                mutants
                    .iter()
                    .any(|m| m.kind == SequenceMutantKind::DuplicateReplay),
                "{name}"
            );
            assert!(
                mutants
                    .iter()
                    .any(|m| m.kind == SequenceMutantKind::PrefixTruncation),
                "{name}"
            );
        }
    }

    #[test]
    fn tcp_handshake_runner_binds_seq_ack_and_attaches_divergence_evidence() {
        let model = StateModel::tcp_handshake();
        let mut runner = StateRunner::new(model).unwrap();
        runner.set_var("client_seq", 1000).unwrap();

        let ops = runner.compile_bound_ops("send_syn").unwrap();
        assert_eq!(ops.len(), 1);
        assert_eq!(
            ops[0].op,
            Op::Set {
                path: "tcp.seq".into(),
                value: Value::Uint(1000),
            }
        );

        // Dissect a minimal TCP SYN-ACK header with seq = 5000 so Extract picks it up.
        let mut tcp_sa = [0u8; 20];
        tcp_sa[0..2].copy_from_slice(&80u16.to_be_bytes());
        tcp_sa[2..4].copy_from_slice(&12345u16.to_be_bytes());
        tcp_sa[4..8].copy_from_slice(&5000u32.to_be_bytes());
        tcp_sa[12] = 0x50;
        tcp_sa[13] = 0x12; // SYN+ACK
        let pkt = Registry::standard().dissect("tcp", &tcp_sa, &DissectOptions::default());

        let v1 = runner.step("send_syn", Some("tcp:SA"), Some(&pkt)).unwrap();
        assert_eq!(v1.current_state, "syn_sent");
        assert!(v1.response_matched_model);
        assert_eq!(runner.vars().get("client_seq"), Some(&1001));
        assert_eq!(runner.vars().get("server_seq"), Some(&5000));

        // Bound ops for send_ack must inject tcp.seq=1001 and tcp.ack_seq=5001.
        let ack_ops = runner.compile_bound_ops("send_ack").unwrap();
        assert_eq!(ack_ops.len(), 2);
        assert_eq!(
            ack_ops[1].op,
            Op::Set {
                path: "tcp.ack_seq".into(),
                value: Value::Uint(5001),
            }
        );

        let v2 = runner.step("send_ack", None, None).unwrap();
        assert_eq!(v2.current_state, "established");

        // Divergent response on send_fin attaches InferredEvidence without mutating the model.
        let v3 = runner.step("send_fin", Some("tcp:R"), None).unwrap();
        assert!(!v3.response_matched_model);
        let div = runner
            .evidence()
            .iter()
            .find(|e| e.diverges_from_model)
            .expect("divergence evidence attached");
        assert_eq!(div.observed_response, "tcp:R");
        assert!(div.suggested_edit.is_some());
    }

    #[test]
    fn crypto_profiles_derive_expected_nonces_and_ssh_catches_seq_violation() {
        assert_eq!(CryptoProfile::Real.derive_nonce(0), None);
        assert_eq!(CryptoProfile::Null.derive_nonce(42), Some(0));
        let det = CryptoProfile::Deterministic { seed: 77 };
        assert_eq!(det.derive_nonce(0), det.derive_nonce(0));
        assert_ne!(det.derive_nonce(0), det.derive_nonce(1));

        // SSH strict-kex sequence check detects injected extra message before NEWKEYS.
        let mut ssh = StateRunner::new(StateModel::ssh_transport()).unwrap();
        ssh.step("exchange_banner", Some("ssh:banner"), None)
            .unwrap();
        ssh.step("kex_dh", Some("ssh:newkeys"), None).unwrap();
        // Simulate an attacker-injected extra packet shifting rx_seq by +1 before service_auth.
        ssh.set_var("rx_seq", 2).unwrap();
        let v = ssh
            .step("enter_service", Some("ssh:service_accept"), None)
            .unwrap();
        assert!(v.sequence_violation, "expected sequence desync violation");
    }

    #[test]
    fn invalid_state_models_fail_closed() {
        let mut bad = StateModel::tcp_handshake();
        bad.initial = "nonexistent".into();
        assert!(matches!(bad.validate(), Err(StateModelError::Invalid(_))));

        let mut bad_ref = StateModel::tcp_handshake();
        bad_ref.transitions[0].to = "missing".into();
        assert!(matches!(
            bad_ref.validate(),
            Err(StateModelError::Invalid(_))
        ));
    }
}
