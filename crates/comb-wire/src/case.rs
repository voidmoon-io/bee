//! The Case: Wire's unit of fuzzing work (MOON-408).
//!
//! A Case holds:
//! - seed frames;
//! - steps that each send one frame, built from a seed by an ordered list of operators;
//! - the fixup policy;
//! - lineage;
//! - optionally the frames it produced.
//!
//! It serializes as JSON. Replaying it needs nothing else, and gives the same bytes every time.
//!
//! ```json
//! {
//!   "schema": "wire.case.v1",
//!   "id": "case:length_lies:2f1c…",
//!   "seeds": [{"first": "ethernet", "frame": "ffff…"}],
//!   "steps": [{"send": {"ops": [{"op": "pin", "path": "ipv4.total_len", "delta": 1,
//!                               "reason": "claim one byte more than was sent"}]}}],
//!   "lineage": {"strategy": "length_lies", "mutation_seed": 7, "variant": 3}
//! }
//! ```
//!
//! Steps are a tagged list, so later step kinds fit beside `send`. Planned ones are `guest`,
//! socket and firewall actions run by the lab's guest agent, and `expect`.

use serde::{Deserialize, Serialize};

use crate::dissect::{DissectOptions, SliceBy};
use crate::mutate::{self, OpEntry, OpError};
use crate::registry::Registry;
use crate::tree::{FieldState, Packet};
use crate::value::Hex;

/// The schema tag every Case carries.
pub const CASE_SCHEMA: &str = "wire.case.v1";
/// Most steps in one Case.
pub const MAX_STEPS: usize = 1024;
/// Most operators in one step.
pub const MAX_OPS: usize = 256;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Case {
    pub schema: String,
    /// `case:<strategy or manual>:<hash>`, derived from everything else by [`Case::seal`].
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub id: String,
    pub seeds: Vec<Seed>,
    pub steps: Vec<Step>,
    #[serde(default)]
    pub fixup: Fixup,
    #[serde(default)]
    pub lineage: Lineage,
    /// The frames the steps produce, recorded by [`Case::seal`] and checked by [`Case::verify`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub frames: Vec<Hex>,
}

/// A frame to start from, and how to dissect it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Seed {
    /// The outermost layer (`ethernet`, or `ipv4` for a bare IP packet).
    pub first: String,
    pub frame: Hex,
    #[serde(default, skip_serializing_if = "is_captured")]
    pub slice_by: SliceBy,
    /// Where the frame came from (`pcap:tcp#0`, a corpus name).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

fn is_captured(s: &SliceBy) -> bool {
    *s == SliceBy::Captured
}

impl Seed {
    pub fn new(first: &str, frame: &[u8]) -> Self {
        Self {
            first: first.to_string(),
            frame: Hex(frame.to_vec()),
            slice_by: SliceBy::Captured,
            name: None,
        }
    }

    pub fn opts(&self) -> DissectOptions {
        DissectOptions {
            slice_by: self.slice_by,
            ..DissectOptions::default()
        }
    }

    pub fn dissect(&self, reg: &Registry) -> Packet {
        reg.dissect(&self.first, &self.frame.0, &self.opts())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Step {
    /// Build one frame from a seed and send it.
    Send(Send),
    /// A typed, fixed-vocabulary guest-side setup action executed by a lab guest agent
    /// (ADR 0005 Decision 6: double-sided fuzzing, never a shell command).
    Guest(GuestAction),
}

/// Transport protocol for typed guest socket / conntrack actions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GuestProto {
    Tcp,
    Udp,
}

/// Fixed allowlist of `setsockopt` knobs a guest agent may configure on a lab socket.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GuestSockOpt {
    ReuseAddr,
    IpTtl,
    TcpNoDelay,
    TcpFastOpen,
    RcvBuf,
    SndBuf,
    IpFreebind,
    Ipv6V6Only,
}

/// Fixed allowlist of netfilter conntrack helpers a guest agent may bind to a port.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConntrackHelperKind {
    Ftp,
    Tftp,
    Sip,
    Pptp,
    H323,
    NetbiosNs,
}

/// Fixed allowlist of NIC offload toggles on the lab target interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OffloadFeature {
    Gro,
    Gso,
    Tso,
    TxChecksum,
    RxChecksum,
}

/// Fixed typed vocabulary of guest-side setup actions (ADR 0005 Decision 6). Never a shell.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum GuestAction {
    /// Open and bind/listen on a socket on the target lab interface.
    Listen {
        proto: GuestProto,
        port: u16,
        #[serde(default)]
        ipv6: bool,
    },
    /// Configure a typed socket option on an open lab socket.
    SetSockOpt {
        proto: GuestProto,
        port: u16,
        option: GuestSockOpt,
        value: i32,
    },
    /// Attach a named netfilter conntrack helper rule on a fixed port.
    ConntrackHelper {
        helper: ConntrackHelperKind,
        proto: GuestProto,
        port: u16,
    },
    /// Toggle a target interface offload feature (GRO/GSO/TSO/checksums).
    ToggleOffload {
        feature: OffloadFeature,
        enabled: bool,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Send {
    /// Which of the case's seeds to start from.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub seed: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ops: Vec<OpEntry>,
    /// Microseconds to wait after the previous step.
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub delay_us: u64,
}

fn is_zero(n: &usize) -> bool {
    *n == 0
}

fn is_zero_u64(n: &u64) -> bool {
    *n == 0
}

/// Which computed fields are filled in when a frame is built.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Fixup {
    /// Every `auto` field is recomputed; pinned and stale ones are written as they are.
    #[default]
    RecomputeUnlessPinned,
    /// Every computed field is recomputed, pins included: the repaired version of a case.
    /// Stale fields are written as they are: stale marks a value this frame can't compute, such
    /// as a length inside an ICMP error's cut-short quotation.
    RecomputeAll,
    /// Nothing is recomputed. Computed fields keep whatever value they hold.
    None,
}

impl Fixup {
    /// `pkt` with field states set for this policy.
    pub(crate) fn prepare(self, pkt: &Packet) -> Packet {
        let mut pkt = pkt.clone();
        for f in pkt.layers.iter_mut().flat_map(|l| &mut l.fields) {
            f.state = match (self, f.state) {
                (_, FieldState::Plain) => FieldState::Plain,
                (Fixup::RecomputeUnlessPinned, s) => s,
                (Fixup::RecomputeAll, FieldState::PreserveStale) => FieldState::PreserveStale,
                (Fixup::RecomputeAll, _) => FieldState::Auto,
                (Fixup::None, _) => FieldState::PreserveStale,
            };
        }
        pkt
    }
}

/// Where a Case came from.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Lineage {
    /// The case this one was derived from.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent: Option<String>,
    /// The strategy that wrote it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub strategy: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mutation_seed: Option<u64>,
    /// Which of the strategy's planned cases this is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub variant: Option<usize>,
}

/// One frame of a rendered Case.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    pub bytes: Vec<u8>,
    pub delay_us: u64,
}

/// Why a Case could not be rendered.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CaseError {
    #[error("schema is `{0}`; expected `{CASE_SCHEMA}`")]
    Schema(String),
    #[error("{0}")]
    Limit(String),
    #[error("step {step}: seed {seed} does not exist")]
    NoSeed { step: usize, seed: usize },
    #[error("step {step}, op {op} (`{name}` {path}): {error}")]
    Op {
        step: usize,
        op: usize,
        name: &'static str,
        path: String,
        error: OpError,
    },
    #[error("replay differs from the recorded frames at frame {0}")]
    Mismatch(usize),
    #[error("step {step}: invalid guest action: {detail}")]
    GuestAction { step: usize, detail: String },
}

impl Case {
    /// An empty case over `seeds`.
    pub fn new(seeds: Vec<Seed>) -> Self {
        Self {
            schema: CASE_SCHEMA.to_string(),
            id: String::new(),
            seeds,
            steps: Vec::new(),
            fixup: Fixup::default(),
            lineage: Lineage::default(),
            frames: Vec::new(),
        }
    }

    /// Add a step that sends seed `seed` after these operators.
    pub fn send(mut self, seed: usize, ops: Vec<OpEntry>, delay_us: u64) -> Self {
        self.steps.push(Step::Send(Send {
            seed,
            ops,
            delay_us,
        }));
        self
    }

    /// Add a typed guest-side setup step (ADR 0005 Decision 6).
    pub fn guest(mut self, action: GuestAction) -> Self {
        self.steps.push(Step::Guest(action));
        self
    }

    /// True if any step in this Case requires a lab guest agent.
    pub fn has_guest_actions(&self) -> bool {
        self.steps.iter().any(|s| matches!(s, Step::Guest(_)))
    }

    fn validate(&self) -> Result<(), CaseError> {
        if self.schema != CASE_SCHEMA {
            return Err(CaseError::Schema(self.schema.clone()));
        }
        if self.steps.len() > MAX_STEPS {
            return Err(CaseError::Limit(format!(
                "{} steps; at most {MAX_STEPS}",
                self.steps.len()
            )));
        }
        for (si, step) in self.steps.iter().enumerate() {
            if let Step::Guest(
                GuestAction::Listen { port: 0, .. }
                | GuestAction::SetSockOpt { port: 0, .. }
                | GuestAction::ConntrackHelper { port: 0, .. },
            ) = step
            {
                return Err(CaseError::GuestAction {
                    step: si,
                    detail: "port must be greater than zero".into(),
                });
            }
        }
        Ok(())
    }

    fn packet_for(&self, reg: &Registry, si: usize, send: &Send) -> Result<Packet, CaseError> {
        let seed = self.seeds.get(send.seed).ok_or(CaseError::NoSeed {
            step: si,
            seed: send.seed,
        })?;
        if send.ops.len() > MAX_OPS {
            return Err(CaseError::Limit(format!(
                "step {si} has {} ops; at most {MAX_OPS}",
                send.ops.len()
            )));
        }
        if seed.frame.0.len() > mutate::MAX_FRAME_LEN {
            return Err(CaseError::Limit(format!(
                "seed {} is {} bytes; at most {}",
                send.seed,
                seed.frame.0.len(),
                mutate::MAX_FRAME_LEN
            )));
        }
        let opts = seed.opts();
        let mut pkt = seed.dissect(reg);
        for (oi, entry) in send.ops.iter().enumerate() {
            mutate::apply(reg, &mut pkt, &entry.op, self.fixup, &opts).map_err(|error| {
                CaseError::Op {
                    step: si,
                    op: oi,
                    name: entry.op.name(),
                    path: entry.op.path().to_string(),
                    error,
                }
            })?;
        }
        Ok(pkt)
    }

    /// The packet each `send` step builds, before fixup.
    pub fn packets(&self, reg: &Registry) -> Result<Vec<Packet>, CaseError> {
        self.validate()?;
        let mut out = Vec::new();
        for (si, step) in self.steps.iter().enumerate() {
            if let Step::Send(send) = step {
                out.push(self.packet_for(reg, si, send)?);
            }
        }
        Ok(out)
    }

    /// Build every frame the case sends, in order (skipping [`Step::Guest`] setup steps).
    pub fn render(&self, reg: &Registry) -> Result<Vec<Frame>, CaseError> {
        self.validate()?;
        let mut out = Vec::with_capacity(self.steps.len());
        for (si, step) in self.steps.iter().enumerate() {
            let Step::Send(send) = step else {
                continue;
            };
            let pkt = self.packet_for(reg, si, send)?;
            let bytes =
                mutate::build(reg, &pkt, self.fixup, "frame").map_err(|error| CaseError::Op {
                    step: si,
                    op: send.ops.len(),
                    name: "build",
                    path: String::new(),
                    error,
                })?;
            out.push(Frame {
                bytes,
                delay_us: send.delay_us,
            });
        }
        Ok(out)
    }

    /// Render the case, record its frames, and set its id. Returns the frames.
    pub fn seal(&mut self, reg: &Registry) -> Result<Vec<Frame>, CaseError> {
        let frames = self.render(reg)?;
        self.frames = frames.iter().map(|f| Hex(f.bytes.clone())).collect();
        self.id = self.compute_id();
        Ok(frames)
    }

    /// Render the case and check it matches the recorded frames.
    pub fn verify(&self, reg: &Registry) -> Result<(), CaseError> {
        let frames = self.render(reg)?;
        if let Some(i) = (0..frames.len().max(self.frames.len()))
            .find(|&i| frames.get(i).map(|f| &f.bytes) != self.frames.get(i).map(|h| &h.0))
        {
            return Err(CaseError::Mismatch(i));
        }
        Ok(())
    }

    /// `case:<strategy or manual>:<16 hex digits>`, a hash of the case without its id and frames.
    pub fn compute_id(&self) -> String {
        let mut bare = self.clone();
        bare.id.clear();
        bare.frames.clear();
        let value = serde_json::to_value(&bare).expect("a case always serializes");
        let mut json = String::new();
        canonical(&value, &mut json);
        let label = self.lineage.strategy.as_deref().unwrap_or("manual");
        format!("case:{label}:{:016x}", fnv1a(json.as_bytes()))
    }
}

/// `v` as JSON with every object's keys sorted. serde_json's own key order depends on a cargo
/// feature (`preserve_order`) that any crate in the build can turn on, so an id can't hash that.
fn canonical(v: &serde_json::Value, out: &mut String) {
    use serde_json::Value as J;
    match v {
        J::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                canonical(item, out);
            }
            out.push(']');
        }
        J::Object(map) => {
            let mut entries: Vec<_> = map.iter().collect();
            entries.sort_by(|a, b| a.0.cmp(b.0));
            out.push('{');
            for (i, (k, item)) in entries.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&J::String(k.clone()).to_string());
                out.push(':');
                canonical(item, out);
            }
            out.push('}');
        }
        scalar => out.push_str(&scalar.to_string()),
    }
}

/// 64-bit FNV-1a: stable across platforms and releases, which `DefaultHasher` is not.
fn fnv1a(bytes: &[u8]) -> u64 {
    let mut h = 0xcbf2_9ce4_8422_2325u64;
    for b in bytes {
        h ^= u64::from(*b);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn typed_guest_steps_seal_verify_and_reject_zero_port() {
        let reg = Registry::standard();
        let raw = [0u8; 20];
        let mut case = Case::new(vec![Seed::new("raw", &raw)])
            .guest(GuestAction::Listen {
                proto: GuestProto::Tcp,
                port: 8080,
                ipv6: false,
            })
            .guest(GuestAction::ToggleOffload {
                feature: OffloadFeature::Gro,
                enabled: false,
            })
            .send(0, vec![], 0);
        assert!(case.has_guest_actions());
        let frames = case.seal(&reg).expect("seal with guest actions");
        assert_eq!(frames.len(), 1);
        case.verify(&reg).expect("verify sealed case");
        let json = serde_json::to_string(&case).unwrap();
        let parsed: Case = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, case);

        let bad = Case::new(vec![Seed::new("raw", &raw)]).guest(GuestAction::ConntrackHelper {
            helper: ConntrackHelperKind::Ftp,
            proto: GuestProto::Tcp,
            port: 0,
        });
        assert!(matches!(
            bad.render(&reg),
            Err(CaseError::GuestAction { .. })
        ));
    }
}
