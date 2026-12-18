//! Structure-aware mutation operators (MOON-408).
//!
//! Each operator is a typed edit addressed by path, so a model can read, write and replay it. A
//! field path is `layer.field` or `layer[n].field`, as in [`Packet::field`]. A layer path is `layer`
//! or `layer[n]`. Operators edit a dissected [`Packet`]. The few that work on wire bytes
//! (`truncate` on a layer, `slice`) build the packet first, with the case's fixup policy, and
//! dissect the result again.

use serde::{Deserialize, Serialize};

use crate::bits::{mask, read_bits};
use crate::case::Fixup;
use crate::desc::{FieldKind, Relation};
use crate::dissect::DissectOptions;
use crate::registry::{Registry, RAW_LAYER};
use crate::tree::{Field, FieldState, Layer, Packet, PathError};
use crate::value::{Hex, OptionItem, Value};

/// Most layers an edited packet may hold.
pub const MAX_TREE_LAYERS: usize = 256;
/// Most copies a `repeat` may make.
pub const MAX_REPEAT: usize = 4096;
/// Longest frame an operator may produce.
pub const MAX_FRAME_LEN: usize = 256 * 1024;

/// One mutation operator. In JSON: `{"op": "pin", "path": "ipv4.total_len", "delta": 16}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum Op {
    /// Write a value. On a computed field this pins it.
    Set { path: String, value: Value },
    /// Pin a computed uint field: to `value`, or to `delta` away from what fixup would compute.
    Pin {
        path: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        value: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        delta: Option<i64>,
    },
    /// Return a computed field to being filled in at build time.
    Auto { path: String },
    /// Keep a computed field's current value even if what it covers changes, without calling it a
    /// lie (`preserve_stale`).
    Stale { path: String },
    /// XOR a uint field with `mask`, or byte `at` of a bytes field with `mask` (at most `0xff`).
    FlipBits {
        path: String,
        mask: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        at: Option<usize>,
    },
    /// Set a uint field to an edge value for its width.
    Boundary { path: String, edge: Edge },
    /// Append bytes: to a bytes field, or with a layer path, to that layer's trailer (bytes after
    /// its declared end).
    Extend { path: String, bytes: Hex },
    /// Keep the first `keep` bytes: of a bytes field, or with a layer path, of that layer on the
    /// wire. The frame is cut there and dissected again, so lengths that covered the lost bytes
    /// become lies.
    Truncate { path: String, keep: usize },
    /// Make `times` copies in all: of the layer at a layer path (relinking next-layer fields), or
    /// of option `index` of an options field.
    Repeat {
        path: String,
        times: usize,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        index: Option<usize>,
    },
    /// Rebuild an options field from its items in this order. Indices may repeat or be left out.
    Reorder { path: String, order: Vec<usize> },
    /// Edit option `index` of an options field. `len` pins its length byte.
    SetOption {
        path: String,
        index: usize,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        kind: Option<u8>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        len: Option<u8>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        data: Option<Hex>,
    },
    /// Remove a layer, relinking the one before it to the one after.
    DropLayer { path: String },
    /// Insert a whole layer (from another case, or written by hand) after the layer at `after`,
    /// relinking both neighbours.
    Splice { after: String, layer: Layer },
    /// Replace everything after the layer at `path` with `len` bytes of its built payload,
    /// starting at `start`: one fragment's worth.
    Slice {
        path: String,
        start: usize,
        len: usize,
    },
}

/// Edge values for a uint field of width `w`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Edge {
    Zero,
    One,
    /// All ones.
    Max,
    MaxMinusOne,
    /// Only the top bit: the sign bit if read as signed.
    Msb,
    MsbMinusOne,
    MsbPlusOne,
}

impl Edge {
    pub const ALL: [Edge; 7] = [
        Edge::Zero,
        Edge::One,
        Edge::Max,
        Edge::MaxMinusOne,
        Edge::Msb,
        Edge::MsbMinusOne,
        Edge::MsbPlusOne,
    ];

    /// This edge for a field of `bits` bits.
    pub fn value(self, bits: u32) -> u64 {
        let max = mask(bits);
        let msb = 1u64 << (bits.clamp(1, 64) - 1);
        match self {
            Edge::Zero => 0,
            Edge::One => 1 & max,
            Edge::Max => max,
            Edge::MaxMinusOne => max.saturating_sub(1),
            Edge::Msb => msb,
            Edge::MsbMinusOne => msb - 1,
            Edge::MsbPlusOne => (msb + 1) & max,
        }
    }
}

impl Op {
    /// The operator's name, as in its JSON `op` key.
    pub fn name(&self) -> &'static str {
        match self {
            Op::Set { .. } => "set",
            Op::Pin { .. } => "pin",
            Op::Auto { .. } => "auto",
            Op::Stale { .. } => "stale",
            Op::FlipBits { .. } => "flip_bits",
            Op::Boundary { .. } => "boundary",
            Op::Extend { .. } => "extend",
            Op::Truncate { .. } => "truncate",
            Op::Repeat { .. } => "repeat",
            Op::Reorder { .. } => "reorder",
            Op::SetOption { .. } => "set_option",
            Op::DropLayer { .. } => "drop_layer",
            Op::Splice { .. } => "splice",
            Op::Slice { .. } => "slice",
        }
    }

    /// The path the operator edits.
    pub fn path(&self) -> &str {
        match self {
            Op::Set { path, .. }
            | Op::Pin { path, .. }
            | Op::Auto { path }
            | Op::Stale { path }
            | Op::FlipBits { path, .. }
            | Op::Boundary { path, .. }
            | Op::Extend { path, .. }
            | Op::Truncate { path, .. }
            | Op::Repeat { path, .. }
            | Op::Reorder { path, .. }
            | Op::SetOption { path, .. }
            | Op::DropLayer { path }
            | Op::Slice { path, .. } => path,
            Op::Splice { after, .. } => after,
        }
    }
}

/// An operator with why it was applied and where it came from.
///
/// In JSON the operator's own keys sit beside `reason` and `from`:
/// `{"op": "repeat", "path": "ipv6_dst", "times": 8, "reason": "...", "from": "chain_depth"}`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpEntry {
    pub op: Op,
    /// Why, in words a person or model can check.
    pub reason: Option<String>,
    /// The strategy or parent case it came from.
    pub from: Option<String>,
}

impl OpEntry {
    pub fn new(op: Op) -> Self {
        Self {
            op,
            reason: None,
            from: None,
        }
    }

    pub fn because(mut self, reason: impl Into<String>) -> Self {
        self.reason = Some(reason.into());
        self
    }

    pub fn from(mut self, from: impl Into<String>) -> Self {
        self.from = Some(from.into());
        self
    }
}

impl Serialize for OpEntry {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::Error;
        let serde_json::Value::Object(mut map) =
            serde_json::to_value(&self.op).map_err(S::Error::custom)?
        else {
            return Err(S::Error::custom("an operator serializes as an object"));
        };
        if let Some(r) = &self.reason {
            map.insert("reason".into(), r.clone().into());
        }
        if let Some(f) = &self.from {
            map.insert("from".into(), f.clone().into());
        }
        map.serialize(s)
    }
}

impl<'de> Deserialize<'de> for OpEntry {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        use serde::de::Error;
        let mut map = serde_json::Map::<String, serde_json::Value>::deserialize(d)?;
        let text = |v: Option<serde_json::Value>, key: &str| -> Result<Option<String>, D::Error> {
            match v {
                None | Some(serde_json::Value::Null) => Ok(None),
                Some(serde_json::Value::String(s)) => Ok(Some(s)),
                Some(_) => Err(D::Error::custom(format!("`{key}` must be a string"))),
            }
        };
        let reason = text(map.remove("reason"), "reason")?;
        let from = text(map.remove("from"), "from")?;
        let op = Op::deserialize(serde_json::Value::Object(map)).map_err(D::Error::custom)?;
        Ok(Self { op, reason, from })
    }
}

/// Why an operator could not be applied. Every message names what to fix.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum OpError {
    #[error(transparent)]
    Path(#[from] PathError),
    #[error("`{path}`: {msg}")]
    Invalid { path: String, msg: String },
    #[error("building the frame for `{path}` failed: {msg}")]
    Build { path: String, msg: String },
}

fn invalid(path: &str, msg: impl Into<String>) -> OpError {
    OpError::Invalid {
        path: path.to_string(),
        msg: msg.into(),
    }
}

/// Apply one operator to `pkt`. `fixup` and `opts` are used by the operators that build and
/// dissect again.
pub fn apply(
    reg: &Registry,
    pkt: &mut Packet,
    op: &Op,
    fixup: Fixup,
    opts: &DissectOptions,
) -> Result<(), OpError> {
    apply_op(reg, pkt, op, fixup, opts)?;
    // Each operator bounds what it adds; this bounds what they add up to, so no sequence of
    // them grows a packet past what a frame may be.
    let size = wire_size(pkt);
    if size > MAX_FRAME_LEN {
        return Err(invalid(
            op.path(),
            format!("the packet would be {size} bytes; the limit is {MAX_FRAME_LEN}"),
        ));
    }
    Ok(())
}

fn apply_op(
    reg: &Registry,
    pkt: &mut Packet,
    op: &Op,
    fixup: Fixup,
    opts: &DissectOptions,
) -> Result<(), OpError> {
    match op {
        Op::Set { path, value } => {
            fits(
                path,
                match value {
                    Value::Bytes(b) => b.len(),
                    Value::Options(o) => o.wire_len(),
                    Value::Uint(_) => 0,
                },
            )?;
            reg.set(pkt, path, value.clone())?
        }
        Op::Pin { path, value, delta } => {
            let (li, fi) = pkt.resolve(path)?;
            if computed(reg, &pkt.layers[li], fi).is_none() {
                return Err(PathError::NotComputed(path.clone()).into());
            }
            let v = match (value, delta) {
                (Some(v), None) => *v,
                (None, Some(d)) => {
                    let correct =
                        correct_value(reg, pkt, fixup, li, fi).map_err(|m| invalid(path, m))?;
                    let bits = pkt.layers[li].fields[fi].bit_len;
                    (correct as i128 + *d as i128).rem_euclid(1i128 << bits) as u64
                }
                _ => return Err(invalid(path, "give exactly one of `value` and `delta`")),
            };
            reg.set(pkt, path, Value::Uint(v))?;
        }
        Op::Auto { path } => pkt.auto(path)?,
        Op::Stale { path } => {
            let (li, fi) = pkt.resolve(path)?;
            let f = &mut pkt.layers[li].fields[fi];
            if f.state == FieldState::Plain {
                return Err(PathError::NotComputed(path.clone()).into());
            }
            f.state = FieldState::PreserveStale;
            f.expected = None;
        }
        Op::FlipBits { path, mask: m, at } => {
            let f = pkt.field(path)?;
            let value = match (&f.value, at) {
                (Value::Uint(v), None) => {
                    if *m > mask(f.bit_len) {
                        return Err(invalid(
                            path,
                            format!("mask {m:#x} is wider than {} bits", f.bit_len),
                        ));
                    }
                    Value::Uint(v ^ m)
                }
                (Value::Bytes(b), Some(at)) => {
                    let mut b = b.clone();
                    let byte = b.get_mut(*at).ok_or_else(|| {
                        invalid(
                            path,
                            format!("byte {at} is past the field's {} bytes", f.bit_len / 8),
                        )
                    })?;
                    *byte ^= u8::try_from(*m)
                        .map_err(|_| invalid(path, "a bytes field takes a mask of at most 0xff"))?;
                    Value::Bytes(b)
                }
                (Value::Uint(_), Some(_)) => {
                    return Err(invalid(path, "`at` is only for bytes fields"))
                }
                (Value::Bytes(_), None) => {
                    return Err(invalid(path, "a bytes field needs `at`, the byte to flip"))
                }
                (Value::Options(_), _) => {
                    return Err(invalid(path, "use set_option to edit an options field"))
                }
            };
            reg.set(pkt, path, value)?;
        }
        Op::Boundary { path, edge } => {
            let f = pkt.field(path)?;
            if !matches!(f.value, Value::Uint(_)) {
                return Err(invalid(path, "boundary is for uint fields"));
            }
            let v = edge.value(f.bit_len);
            reg.set(pkt, path, Value::Uint(v))?;
        }
        Op::Extend { path, bytes } => {
            if path.contains('.') {
                let f = pkt.field(path)?;
                let Value::Bytes(b) = &f.value else {
                    return Err(invalid(path, "extend takes a bytes field or a layer"));
                };
                fits(path, b.len().saturating_add(bytes.0.len()))?;
                let mut b = b.clone();
                b.extend_from_slice(&bytes.0);
                reg.set(pkt, path, Value::Bytes(b))?;
            } else {
                let li = pkt.layer_index(path)?;
                let had = pkt.layers[li].trailer.as_ref().map_or(0, |t| t.0.len());
                fits(path, had.saturating_add(bytes.0.len()))?;
                pkt.layers[li]
                    .trailer
                    .get_or_insert_with(Hex::default)
                    .0
                    .extend_from_slice(&bytes.0);
            }
        }
        Op::Truncate { path, keep } => {
            if path.contains('.') {
                let f = pkt.field(path)?;
                let Value::Bytes(b) = &f.value else {
                    return Err(invalid(path, "truncate takes a bytes field or a layer"));
                };
                if *keep >= b.len() {
                    return Err(invalid(
                        path,
                        format!("has {} bytes; nothing to cut", b.len()),
                    ));
                }
                let b = b[..*keep].to_vec();
                reg.set(pkt, path, Value::Bytes(b))?;
            } else {
                let li = pkt.layer_index(path)?;
                let frame = build(reg, pkt, fixup, path)?;
                let start = header_bytes(&pkt.layers[..li]);
                let remaining = frame
                    .len()
                    .checked_sub(start)
                    .ok_or_else(|| invalid(path, "the layer starts past the built frame"))?;
                if *keep >= remaining {
                    return Err(invalid(
                        path,
                        format!(
                            "the frame has {remaining} bytes from this layer on; nothing to cut"
                        ),
                    ));
                }
                let end = start + *keep;
                let first = pkt.layers[0].kind.clone();
                // The tree may be deeper than a seed is dissected to; cutting it keeps the depth.
                let opts = DissectOptions {
                    max_layers: opts.max_layers.max(MAX_TREE_LAYERS),
                    ..*opts
                };
                *pkt = reg.dissect(&first, &frame[..end], &opts);
            }
        }
        Op::Repeat { path, times, index } => {
            if *times == 0 || *times > MAX_REPEAT {
                return Err(invalid(path, format!("times must be 1..={MAX_REPEAT}")));
            }
            match index {
                None => {
                    let li = pkt.layer_index(path)?;
                    pkt.layers
                        .len()
                        .checked_add(*times - 1)
                        .filter(|&n| n <= MAX_TREE_LAYERS)
                        .ok_or_else(|| {
                            invalid(
                                path,
                                format!("a packet may hold at most {MAX_TREE_LAYERS} layers"),
                            )
                        })?;
                    let per = header_bytes(&pkt.layers[li..=li])
                        .saturating_add(pkt.layers[li].trailer.as_ref().map_or(0, |t| t.0.len()));
                    fits(path, per.saturating_mul(*times))?;
                    if *times > 1 {
                        let mut copy = pkt.layers[li].clone();
                        copy.anomalies.clear();
                        // The copies go inside the first one. Its trailer stays where it was,
                        // after everything; a copy of it would land in the middle of a payload.
                        copy.trailer = None;
                        for _ in 1..*times {
                            pkt.layers.insert(li + 1, copy.clone());
                        }
                        for i in li..li + *times {
                            relink(reg, pkt, i);
                        }
                    }
                }
                Some(i) => {
                    let mut list = options(pkt, path)?;
                    let item = list
                        .items
                        .get(*i)
                        .cloned()
                        .ok_or_else(|| invalid(path, format!("has no option {i}")))?;
                    fits(
                        path,
                        list.wire_len()
                            .saturating_add(item.wire_len().saturating_mul(times - 1)),
                    )?;
                    for _ in 1..*times {
                        list.items.insert(i + 1, item.clone());
                    }
                    reg.set(pkt, path, Value::Options(list))?;
                }
            }
        }
        Op::Reorder { path, order } => {
            let mut list = options(pkt, path)?;
            if order.len() > MAX_REPEAT {
                return Err(invalid(
                    path,
                    format!("order may list at most {MAX_REPEAT} items"),
                ));
            }
            let item = |i: usize| {
                list.items
                    .get(i)
                    .ok_or_else(|| invalid(path, format!("has no option {i}")))
            };
            // Measured before anything is copied: a short list of indices can name one large
            // option many times.
            let mut total = list.pad.0.len();
            for &i in order {
                total = total.saturating_add(item(i)?.wire_len());
            }
            fits(path, total)?;
            let items = order
                .iter()
                .map(|&i| item(i).cloned())
                .collect::<Result<Vec<OptionItem>, _>>()?;
            list.items = items;
            reg.set(pkt, path, Value::Options(list))?;
        }
        Op::SetOption {
            path,
            index,
            kind,
            len,
            data,
        } => {
            let mut list = options(pkt, path)?;
            let item = list
                .items
                .get_mut(*index)
                .ok_or_else(|| invalid(path, format!("has no option {index}")))?;
            if let Some(k) = kind {
                item.kind = *k;
            }
            if let Some(d) = data {
                fits(path, d.0.len())?;
                item.data = Some(d.clone());
            }
            if let Some(l) = len {
                item.len = Some(*l);
            }
            fits(path, list.wire_len())?;
            reg.set(pkt, path, Value::Options(list))?;
        }
        Op::DropLayer { path } => {
            let li = pkt.layer_index(path)?;
            if pkt.layers.len() == 1 {
                return Err(invalid(path, "is the only layer"));
            }
            let dropped = pkt.layers.remove(li);
            if li > 0 && !relink(reg, pkt, li - 1) {
                // The layer before can't name what now follows it (or nothing does). What the
                // dropped layer said came next is still true, so it takes that over.
                inherit(reg, pkt, li - 1, &dropped);
            }
        }
        Op::Splice { after, layer } => {
            let li = pkt.layer_index(after)?;
            let Some(desc) = reg.get(&layer.kind) else {
                return Err(invalid(
                    after,
                    format!("`{}` is not a registered layer", layer.kind),
                ));
            };
            if desc.fields.len() != layer.fields.len()
                || desc
                    .fields
                    .iter()
                    .zip(&layer.fields)
                    .any(|(d, f)| d.name != f.name)
            {
                return Err(invalid(
                    after,
                    format!(
                        "the spliced `{}` layer's fields don't match its descriptor",
                        layer.kind
                    ),
                ));
            }
            if pkt.layers.len() >= MAX_TREE_LAYERS {
                return Err(invalid(
                    after,
                    format!("a packet may hold at most {MAX_TREE_LAYERS} layers"),
                ));
            }
            let mut layer = layer.clone();
            normalize(desc, &mut layer).map_err(|m| invalid(after, m))?;
            measure(desc, &mut layer);
            fits(
                after,
                header_bytes(std::slice::from_ref(&layer))
                    .saturating_add(layer.trailer.as_ref().map_or(0, |t| t.0.len())),
            )?;
            let before = pkt.layers[li].clone();
            pkt.layers.insert(li + 1, layer);
            relink(reg, pkt, li);
            if !relink(reg, pkt, li + 1) {
                // The new layer can't name what follows it (or nothing does). The layer before
                // said what came next, and that is still true, so the new layer says the same.
                inherit(reg, pkt, li + 1, &before);
            }
        }
        Op::Slice { path, start, len } => {
            let li = pkt.layer_index(path)?;
            let frame = build(reg, pkt, fixup, path)?;
            let from = header_bytes(&pkt.layers[..=li]);
            let trailers: usize = pkt.layers[..=li].iter().fold(0usize, |n, l| {
                n.saturating_add(l.trailer.as_ref().map_or(0, |t| t.0.len()))
            });
            let to = frame
                .len()
                .checked_sub(trailers)
                .ok_or_else(|| invalid(path, "the frame is shorter than its trailers"))?;
            let payload = frame
                .get(from..to)
                .ok_or_else(|| invalid(path, "the layer's payload is outside the built frame"))?;
            let end = start
                .checked_add(*len)
                .filter(|&e| e <= payload.len())
                .ok_or_else(|| invalid(path, format!("the payload has {} bytes", payload.len())))?;
            let data = payload[*start..end].to_vec();
            pkt.layers.truncate(li + 1);
            pkt.layers.push(raw_layer(data));
        }
    }
    Ok(())
}

/// Build `pkt` as the case's fixup policy says.
pub(crate) fn build(
    reg: &Registry,
    pkt: &Packet,
    fixup: Fixup,
    path: &str,
) -> Result<Vec<u8>, OpError> {
    // Checked before building: the build copies the payload once per layer.
    let size = wire_size(pkt);
    if size > MAX_FRAME_LEN {
        return Err(OpError::Build {
            path: path.to_string(),
            msg: format!("the frame would be {size} bytes; the limit is {MAX_FRAME_LEN}"),
        });
    }
    let frame = reg.build(&fixup.prepare(pkt)).map_err(|e| OpError::Build {
        path: path.to_string(),
        msg: e.to_string(),
    })?;
    if frame.len() > MAX_FRAME_LEN {
        return Err(OpError::Build {
            path: path.to_string(),
            msg: format!(
                "the frame would be {} bytes; the limit is {MAX_FRAME_LEN}",
                frame.len()
            ),
        });
    }
    Ok(frame)
}

/// Bytes `pkt` takes on the wire, going by its values rather than their recorded sizes.
pub(crate) fn wire_size(pkt: &Packet) -> usize {
    let mut bits = 0usize;
    let mut bytes = 0usize;
    for layer in &pkt.layers {
        for f in &layer.fields {
            match &f.value {
                Value::Uint(_) => bits = bits.saturating_add(f.bit_len as usize),
                Value::Bytes(b) => bytes = bytes.saturating_add(b.len()),
                Value::Options(o) => bytes = bytes.saturating_add(o.wire_len()),
            }
        }
        bytes = bytes.saturating_add(layer.trailer.as_ref().map_or(0, |t| t.0.len()));
    }
    bytes.saturating_add(bits / 8)
}

/// Bytes the headers of `layers` take on the wire.
fn header_bytes(layers: &[Layer]) -> usize {
    layers
        .iter()
        .flat_map(|l| &l.fields)
        .fold(0usize, |n, f| n.saturating_add(f.bit_len as usize))
        / 8
}

fn computed<'a>(reg: &'a Registry, layer: &Layer, fi: usize) -> Option<&'a Relation> {
    reg.get(&layer.kind)?.fields.get(fi)?.computed.as_ref()
}

fn options(pkt: &Packet, path: &str) -> Result<crate::value::OptionList, OpError> {
    match &pkt.field(path)?.value {
        Value::Options(o) => Ok(o.clone()),
        _ => Err(invalid(path, "is not an options field")),
    }
}

/// What fixup would write into computed field `fi` of layer `li`, with every other field
/// treated as `fixup` says: under `Fixup::None` no other field is recomputed, so one that can't
/// be doesn't get in the way.
pub(crate) fn correct_value(
    reg: &Registry,
    pkt: &Packet,
    fixup: Fixup,
    li: usize,
    fi: usize,
) -> Result<u64, String> {
    let mut probe = fixup.prepare(pkt);
    let f = &mut probe.layers[li].fields[fi];
    f.state = FieldState::Auto;
    let bits = f.bit_len;
    let frame = reg.build(&probe).map_err(|e| e.to_string())?;
    let at = header_bytes(&probe.layers[..li])
        .saturating_mul(8)
        .saturating_add(
            probe.layers[li].fields[..fi]
                .iter()
                .fold(0usize, |n, f| n.saturating_add(f.bit_len as usize)),
        );
    read_bits(&frame, at, bits).ok_or_else(|| "the field is past the built frame".to_string())
}

/// After layers move, point layer `i`'s next-layer field at the layer that now follows it.
/// Leaves it alone when the following layer isn't in its dispatch table (`raw`, or a layer it
/// can't name). Returns whether the field now names the following layer.
fn relink(reg: &Registry, pkt: &mut Packet, i: usize) -> bool {
    let Some(next_kind) = pkt.layers.get(i + 1).map(|l| l.kind.clone()) else {
        return false;
    };
    let Some(dispatch) = reg.get(&pkt.layers[i].kind).and_then(|d| d.next.as_ref()) else {
        return false;
    };
    if dispatch.field.is_empty() {
        return false;
    }
    let Some(f) = pkt.layers[i]
        .fields
        .iter_mut()
        .find(|f| f.name == dispatch.field)
    else {
        return false;
    };
    let current = f.value.as_uint();
    let already = dispatch
        .table
        .iter()
        .any(|e| Some(e.value) == current && e.layer == next_kind);
    if already {
        return true;
    }
    match dispatch.table.iter().find(|e| e.layer == next_kind) {
        Some(e) => {
            f.value = Value::Uint(e.value);
            true
        }
        None => false,
    }
}

/// Copy `from`'s next-layer value into layer `i`'s next-layer field, when both count in the
/// same numbers (their dispatch tables share an entry, as IPv6 and its extension headers do)
/// and the value fits.
fn inherit(reg: &Registry, pkt: &mut Packet, i: usize, from: &Layer) {
    let next = |kind: &str| reg.get(kind).and_then(|d| d.next.as_ref());
    let (Some(to_d), Some(from_d)) = (next(&pkt.layers[i].kind), next(&from.kind)) else {
        return;
    };
    let shared = to_d.table.iter().any(|a| {
        from_d
            .table
            .iter()
            .any(|b| a.value == b.value && a.layer == b.layer)
    });
    let value = from
        .fields
        .iter()
        .find(|f| f.name == from_d.field)
        .and_then(|f| f.value.as_uint());
    let (true, Some(value)) = (shared, value) else {
        return;
    };
    if let Some(f) = pkt.layers[i]
        .fields
        .iter_mut()
        .find(|f| f.name == to_d.field && value <= mask(f.bit_len))
    {
        f.value = Value::Uint(value);
    }
}

/// Refuse an edit that would leave a field or trailer larger than a frame may be.
fn fits(path: &str, bytes: usize) -> Result<(), OpError> {
    if bytes > MAX_FRAME_LEN {
        return Err(invalid(
            path,
            format!("would be {bytes} bytes; the limit is {MAX_FRAME_LEN}"),
        ));
    }
    Ok(())
}

/// A `raw` layer holding `data`.
pub(crate) fn raw_layer(data: Vec<u8>) -> Layer {
    Layer {
        kind: RAW_LAYER.to_string(),
        fields: vec![Field {
            name: "data".into(),
            bit_len: (data.len() * 8) as u32,
            value: Value::Bytes(data),
            state: FieldState::Plain,
            bit_offset: None,
            expected: None,
        }],
        trailer: None,
        anomalies: Vec::new(),
    }
}

/// A fresh `kind` layer dissected from `bytes` (its header and nothing after), with every
/// computed field auto. For building layers to splice in.
pub fn layer_from_bytes(reg: &Registry, kind: &str, bytes: &[u8]) -> Option<Layer> {
    let opts = DissectOptions {
        max_layers: 2,
        ..DissectOptions::default()
    };
    let mut layer = reg.dissect(kind, bytes, &opts).layers.into_iter().next()?;
    if layer.kind != kind {
        return None;
    }
    let desc = reg.get(kind)?;
    for (fd, f) in desc.fields.iter().zip(&mut layer.fields) {
        if fd.computed.is_some() {
            f.state = FieldState::Auto;
            f.expected = None;
        }
        f.bit_offset = None;
    }
    layer.anomalies.clear();
    layer.trailer = None;
    Some(layer)
}

/// Make a hand-written layer's fields agree with its descriptor: each value is the kind the
/// field takes and fits it, a computed field that isn't `auto` or `stale` is pinned (it holds a
/// given value, as after `set`), and any other field is plain.
fn normalize(desc: &crate::desc::LayerDesc, layer: &mut Layer) -> Result<(), String> {
    for (fd, f) in desc.fields.iter().zip(&mut layer.fields) {
        match (&fd.kind, &f.value) {
            (FieldKind::Uint { bits }, Value::Uint(v)) => {
                if *v > mask(*bits) {
                    return Err(format!(
                        "the spliced `{}.{}` holds {v}, more than {bits} bits can",
                        layer.kind, fd.name
                    ));
                }
            }
            (FieldKind::Bytes { .. }, Value::Bytes(_))
            | (FieldKind::Options { .. }, Value::Options(_)) => {}
            _ => {
                return Err(format!(
                    "the spliced `{}.{}` holds the wrong kind of value",
                    layer.kind, fd.name
                ))
            }
        }
        f.state = match (fd.computed.is_some(), f.state) {
            (false, _) => FieldState::Plain,
            (true, FieldState::Plain) => FieldState::Pinned,
            (true, s) => s,
        };
        if f.state != FieldState::Pinned {
            f.expected = None;
        }
        f.bit_offset = None;
    }
    layer.anomalies.clear();
    Ok(())
}

/// Set each field's `bit_len` from its descriptor and value, so a hand-written layer measures
/// the same as a dissected one.
fn measure(desc: &crate::desc::LayerDesc, layer: &mut Layer) {
    for (fd, f) in desc.fields.iter().zip(&mut layer.fields) {
        f.bit_len = match (&fd.kind, &f.value) {
            (FieldKind::Uint { bits }, _) => *bits,
            (_, Value::Bytes(b)) => (b.len() * 8) as u32,
            (_, Value::Options(o)) => (o.wire_len() * 8) as u32,
            (_, Value::Uint(_)) => f.bit_len,
        };
    }
}
