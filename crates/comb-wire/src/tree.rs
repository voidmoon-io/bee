//! The dissected field tree and path-addressed edits.

use serde::{Deserialize, Serialize};

use crate::bits::mask;
use crate::value::{encode_hex, Hex, Value};

/// A dissected frame: its layers, outermost first.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Packet {
    pub layers: Vec<Layer>,
}

/// One layer of a [`Packet`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Layer {
    /// The descriptor this layer was dissected with (or is built with).
    pub kind: String,
    pub fields: Vec<Field>,
    /// Bytes after this layer's declared end that are still inside its parent's payload. Only
    /// produced with [`crate::SliceBy::Declared`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trailer: Option<Hex>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub anomalies: Vec<Anomaly>,
}

/// One field of a [`Layer`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Field {
    pub name: String,
    pub value: Value,
    pub state: FieldState,
    /// Width in bits.
    pub bit_len: u32,
    /// Absolute bit offset in the frame, as of the dissect that produced this tree. Edits do not
    /// move it; re-dissect the built bytes for fresh offsets.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bit_offset: Option<u64>,
    /// For a computed field whose value is a lie: what it should have been.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected: Option<Value>,
}

/// How a field's bytes are produced at build time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FieldState {
    /// An ordinary field: its value is written as-is.
    Plain,
    /// A computed field filled in at build time from the bytes it covers.
    Auto,
    /// A computed field deliberately set to `value`, right or wrong.
    Pinned,
    /// A computed field that keeps its dissected value even if what it covers changes, without
    /// claiming the value is a deliberate lie.
    PreserveStale,
}

/// Something about the input that a strict parser would have rejected. Anomalies are data, never
/// errors.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Anomaly {
    /// A length field disagrees with the bytes it describes. `declared` and `actual` are in bytes.
    LengthMismatch {
        field: String,
        declared: i64,
        actual: i64,
    },
    /// A checksum field disagrees with the bytes it covers.
    BadChecksum {
        field: String,
        found: u64,
        expected: u64,
    },
    /// Too few bytes for this layer's fixed fields; the bytes were kept as `raw`.
    Truncated {
        layer: String,
        needed: usize,
        available: usize,
    },
    /// A field the protocol fixes to one value (an IP version) holds another.
    UnexpectedValue {
        field: String,
        found: u64,
        expected: u64,
    },
    /// Layer nesting hit the limit; the remaining bytes were kept as `raw`.
    DepthLimit { max: usize },
    /// Option `index` of an options field needs more bytes than the field has left. It was kept
    /// with what there was.
    OptionTruncated {
        field: String,
        index: usize,
        needed: usize,
        available: usize,
    },
}

/// A field path that does not resolve, or an edit that does not fit.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PathError {
    #[error("`{0}` is not a field path; expected `layer.field` or `layer[n].field`")]
    Syntax(String),
    #[error("`{0}` is not a layer path; expected `layer` or `layer[n]`")]
    LayerSyntax(String),
    #[error("no layer `{layer}` (occurrence {index}) in this packet")]
    NoLayer { layer: String, index: usize },
    #[error("layer `{layer}` has no field `{field}`")]
    NoField { layer: String, field: String },
    #[error("`{path}` is a {expected} field")]
    WrongType {
        path: String,
        expected: &'static str,
    },
    #[error("`{path}` is {bits} bits wide; {value} does not fit")]
    TooWide { path: String, bits: u32, value: u64 },
    #[error("`{0}` is not a computed field, so it cannot be auto")]
    NotComputed(String),
    #[error("`{path}` is exactly {len} bytes; {found} does not fit")]
    WrongLength {
        path: String,
        len: usize,
        found: usize,
    },
}

impl Packet {
    /// The field at `path` (`ipv4.ttl`, or `ipv4[1].ttl` for the second `ipv4` layer).
    pub fn field(&self, path: &str) -> Result<&Field, PathError> {
        let (li, fi) = self.resolve(path)?;
        Ok(&self.layers[li].fields[fi])
    }

    /// Set a field's value. On a computed field this pins it.
    ///
    /// This checks only what the tree itself knows (type, uint width). [`Registry::set`] also
    /// checks the layer's descriptor, such as fixed byte lengths, so an edit can't leave a tree
    /// that fails to build.
    ///
    /// [`Registry::set`]: crate::Registry::set
    pub fn set(&mut self, path: &str, value: Value) -> Result<(), PathError> {
        let (li, fi) = self.resolve(path)?;
        let f = &mut self.layers[li].fields[fi];
        match (&f.value, &value) {
            (Value::Uint(_), Value::Uint(v)) => {
                if *v > mask(f.bit_len) {
                    return Err(PathError::TooWide {
                        path: path.to_string(),
                        bits: f.bit_len,
                        value: *v,
                    });
                }
            }
            (Value::Bytes(_), Value::Bytes(b)) => f.bit_len = (b.len() * 8) as u32,
            (Value::Options(_), Value::Options(o)) => f.bit_len = (o.wire_len() * 8) as u32,
            (old, _) => {
                return Err(PathError::WrongType {
                    path: path.to_string(),
                    expected: old.type_name(),
                })
            }
        }
        f.value = value;
        if f.state != FieldState::Plain {
            f.state = FieldState::Pinned;
        }
        f.expected = None;
        Ok(())
    }

    /// Return a computed field to being filled in at build time.
    pub fn auto(&mut self, path: &str) -> Result<(), PathError> {
        let (li, fi) = self.resolve(path)?;
        let f = &mut self.layers[li].fields[fi];
        if f.state == FieldState::Plain {
            return Err(PathError::NotComputed(path.to_string()));
        }
        f.state = FieldState::Auto;
        f.expected = None;
        Ok(())
    }

    /// Every anomaly in the packet, with the path of the layer it belongs to.
    pub fn anomalies(&self) -> Vec<(String, &Anomaly)> {
        let names = self.layer_paths();
        self.layers
            .iter()
            .zip(names)
            .flat_map(|(l, n)| l.anomalies.iter().map(move |a| (n.clone(), a)))
            .collect()
    }

    /// One line per layer, for bounded output: the layer path, up to eight fields, and anomaly
    /// kinds.
    pub fn summary(&self) -> Vec<String> {
        const MAX_FIELDS: usize = 8;
        const MAX_HEX: usize = 16;
        const MAX_LIST: usize = 8;
        self.layers
            .iter()
            .zip(self.layer_paths())
            .map(|(l, name)| {
                let mut s = name;
                for f in l.fields.iter().take(MAX_FIELDS) {
                    s.push(' ');
                    s.push_str(&f.name);
                    s.push('=');
                    match &f.value {
                        Value::Uint(v) => s.push_str(&v.to_string()),
                        Value::Bytes(b) if b.len() <= MAX_HEX => {
                            s.push_str("0x");
                            s.push_str(&encode_hex(b));
                        }
                        Value::Bytes(b) => s.push_str(&format!("<{} bytes>", b.len())),
                        Value::Options(o) => {
                            let kinds: Vec<String> = o
                                .items
                                .iter()
                                .take(MAX_LIST)
                                .map(|i| i.kind.to_string())
                                .collect();
                            s.push_str(&format!("[{}", kinds.join(",")));
                            if o.items.len() > MAX_LIST {
                                s.push_str(&format!(",…+{}", o.items.len() - MAX_LIST));
                            }
                            s.push(']');
                        }
                    }
                    if f.state == FieldState::Pinned {
                        s.push_str("(pinned)");
                    }
                }
                if l.fields.len() > MAX_FIELDS {
                    s.push_str(&format!(" …+{} fields", l.fields.len() - MAX_FIELDS));
                }
                if let Some(t) = &l.trailer {
                    s.push_str(&format!(" trailer=<{} bytes>", t.0.len()));
                }
                if !l.anomalies.is_empty() {
                    let kinds: Vec<&str> = l
                        .anomalies
                        .iter()
                        .take(MAX_LIST)
                        .map(anomaly_kind)
                        .collect();
                    s.push_str(&format!(" !{}", kinds.join(",")));
                    if l.anomalies.len() > MAX_LIST {
                        s.push_str(&format!(",…+{}", l.anomalies.len() - MAX_LIST));
                    }
                }
                s
            })
            .collect()
    }

    /// The path of layer `i`: its kind, with `[n]` when the kind occurs more than once.
    pub fn layer_path(&self, i: usize) -> String {
        let kind = &self.layers[i].kind;
        if self.layers.iter().filter(|l| &l.kind == kind).count() == 1 {
            kind.clone()
        } else {
            let nth = self.layers[..i].iter().filter(|l| &l.kind == kind).count();
            format!("{kind}[{nth}]")
        }
    }

    /// Path prefix of each layer: its kind, with `[n]` when the kind occurs more than once.
    fn layer_paths(&self) -> Vec<String> {
        let mut out = Vec::with_capacity(self.layers.len());
        for (i, l) in self.layers.iter().enumerate() {
            let total = self.layers.iter().filter(|m| m.kind == l.kind).count();
            if total == 1 {
                out.push(l.kind.clone());
            } else {
                let nth = self.layers[..i].iter().filter(|m| m.kind == l.kind).count();
                out.push(format!("{}[{nth}]", l.kind));
            }
        }
        out
    }

    /// The index of the layer at `path` (`ipv6_dst` or `ipv6_dst[1]`).
    pub fn layer_index(&self, path: &str) -> Result<usize, PathError> {
        let (layer, index) = match path.split_once('[') {
            None => (path, 0usize),
            Some((name, rest)) => {
                let idx = rest
                    .strip_suffix(']')
                    .and_then(|n| n.parse().ok())
                    .ok_or_else(|| PathError::LayerSyntax(path.to_string()))?;
                (name, idx)
            }
        };
        if layer.is_empty() || layer.contains('.') || layer.contains('[') || layer.contains(']') {
            return Err(PathError::LayerSyntax(path.to_string()));
        }
        self.layers
            .iter()
            .enumerate()
            .filter(|(_, l)| l.kind == layer)
            .nth(index)
            .map(|(i, _)| i)
            .ok_or_else(|| PathError::NoLayer {
                layer: layer.to_string(),
                index,
            })
    }

    /// Each anomaly as `layer:kind` (`ipv4:length_mismatch`), sorted and without repeats: a
    /// compact signature for grouping outcomes.
    pub fn anomaly_set(&self) -> Vec<String> {
        let mut out: Vec<String> = self
            .anomalies()
            .into_iter()
            .map(|(layer, a)| format!("{layer}:{}", a.kind()))
            .collect();
        out.sort();
        out.dedup();
        out
    }

    pub(crate) fn resolve(&self, path: &str) -> Result<(usize, usize), PathError> {
        let (layer_part, field) = path
            .split_once('.')
            .ok_or_else(|| PathError::Syntax(path.to_string()))?;
        if field.is_empty() || field.contains('.') {
            return Err(PathError::Syntax(path.to_string()));
        }
        let (layer, index) = match layer_part.split_once('[') {
            None => (layer_part, 0usize),
            Some((name, rest)) => {
                let idx = rest
                    .strip_suffix(']')
                    .and_then(|n| n.parse().ok())
                    .ok_or_else(|| PathError::Syntax(path.to_string()))?;
                (name, idx)
            }
        };
        if layer.is_empty() || layer.contains('[') || layer.contains(']') {
            return Err(PathError::Syntax(path.to_string()));
        }
        let li = self
            .layers
            .iter()
            .enumerate()
            .filter(|(_, l)| l.kind == layer)
            .nth(index)
            .map(|(i, _)| i)
            .ok_or_else(|| PathError::NoLayer {
                layer: layer.to_string(),
                index,
            })?;
        let fi = self.layers[li]
            .fields
            .iter()
            .position(|f| f.name == field)
            .ok_or_else(|| PathError::NoField {
                layer: layer.to_string(),
                field: field.to_string(),
            })?;
        Ok((li, fi))
    }
}

impl Anomaly {
    /// The anomaly's kind, as in its JSON `kind` key.
    pub fn kind(&self) -> &'static str {
        anomaly_kind(self)
    }
}

fn anomaly_kind(a: &Anomaly) -> &'static str {
    match a {
        Anomaly::LengthMismatch { .. } => "length_mismatch",
        Anomaly::BadChecksum { .. } => "bad_checksum",
        Anomaly::Truncated { .. } => "truncated",
        Anomaly::UnexpectedValue { .. } => "unexpected_value",
        Anomaly::DepthLimit { .. } => "depth_limit",
        Anomaly::OptionTruncated { .. } => "option_truncated",
    }
}
