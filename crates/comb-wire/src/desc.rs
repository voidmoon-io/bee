//! Layer descriptors: one declarative definition per protocol layer.
//!
//! Built-in layers and (later, MOON-419) agent-written TOML layers both become a [`LayerDesc`], and
//! everything else — dissect, build, relation checks, JSON Schema — is driven from it.

use serde::{Deserialize, Serialize};

/// Most fields one layer may declare.
pub const MAX_FIELDS_PER_LAYER: usize = 256;
/// Longest layer or field name.
pub const MAX_NAME_LEN: usize = 32;
/// Longest fixed-length bytes field. Real headers are far smaller; the bound keeps offset
/// arithmetic and schema sizes well away from overflow.
pub const MAX_FIXED_LEN: usize = 65_535;

/// One protocol layer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LayerDesc {
    /// The layer's name, used as the first segment of field paths (`ipv4.ttl`).
    pub name: String,
    /// One line describing the layer, for models and humans.
    #[serde(default)]
    pub doc: String,
    /// Fields in wire order.
    pub fields: Vec<FieldDesc>,
    /// How the next layer is chosen. Without it, whatever follows is `raw`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next: Option<Dispatch>,
}

/// One field.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FieldDesc {
    pub name: String,
    pub kind: FieldKind,
    /// Set when the field's correct value follows from other bytes (a length, a checksum). Such a
    /// field is filled in at build time unless pinned.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub computed: Option<Relation>,
    /// The one value the protocol allows here (an IP version). Any other value dissects as it is,
    /// with an `UnexpectedValue` anomaly. Only for `uint` fields.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expect: Option<u64>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub doc: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum FieldKind {
    /// An unsigned big-endian integer of 1..=64 bits, at any bit offset.
    Uint { bits: u32 },
    /// A byte string. It must start on a byte boundary.
    Bytes { len: LenSpec },
    /// A kind-length-value options list (IPv4, TCP, IPv6 hop-by-hop). It must start on a byte
    /// boundary; `len` sizes the whole list.
    Options { len: LenSpec, format: OptionFormat },
}

/// How an options list is laid out. Kind and length are one byte each.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OptionFormat {
    /// Kinds that are a single byte with no length or data: IPv4/TCP `EOL` (0) and `NOP` (1),
    /// IPv6 `Pad1` (0).
    #[serde(default)]
    pub single_byte: Vec<u8>,
    /// A kind that ends the list. The bytes after it are padding.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub end: Option<u8>,
    /// Whether the length byte counts the kind and length bytes too (IPv4, TCP, NDP) or only the
    /// data (IPv6 extension headers).
    pub len_includes_header: bool,
    /// Bytes per unit of the length byte: 1 for IPv4, TCP and IPv6 options; 8 for NDP options.
    #[serde(default = "one_u8")]
    pub len_unit: u8,
}

fn one_u8() -> u8 {
    1
}

impl OptionFormat {
    fn header(&self) -> usize {
        if self.len_includes_header {
            2
        } else {
            0
        }
    }

    /// The length byte an option with `data_len` bytes of data should carry, if one can say it.
    pub(crate) fn len_for(&self, data_len: usize) -> Option<u8> {
        let total = data_len + self.header();
        let unit = usize::from(self.len_unit.max(1));
        if total % unit != 0 {
            return None;
        }
        u8::try_from(total / unit).ok()
    }

    /// How many data bytes a length byte of `len` declares. `None` when it is too short to cover
    /// the kind and length bytes themselves.
    pub(crate) fn data_len(&self, len: u8) -> Option<usize> {
        (usize::from(len) * usize::from(self.len_unit.max(1))).checked_sub(self.header())
    }
}

/// How many bytes a [`FieldKind::Bytes`] field takes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum LenSpec {
    /// Always this many bytes.
    Fixed(usize),
    /// `value(field) * unit - minus` bytes, where `field` is an earlier uint field of the same
    /// layer. `minus` may be negative. IPv4 options are `from_field { field: "ihl", unit: 4,
    /// minus: 20 }`; IPv6 hop-by-hop options are `{ field: "hdr_ext_len", unit: 8, minus: -6 }`.
    /// When the declared length is more than was captured, the field takes what was captured and
    /// the layer records a `length_mismatch`; when it is negative, the field is empty.
    FromField {
        field: String,
        unit: u32,
        minus: i64,
    },
    /// Everything left in the layer's extent. Only the last field may use it.
    Rest,
}

/// How a computed field's correct value is derived.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "relation", rename_all = "snake_case", deny_unknown_fields)]
pub enum Relation {
    /// `(byte length of scope + bias) / unit`. IPv4 `ihl` is `{scope: layer, unit: 4}`; IPv4
    /// `total_len` is `{scope: layer_and_payload, unit: 1}`.
    Length {
        scope: Scope,
        #[serde(default = "one")]
        unit: u32,
        #[serde(default)]
        bias: i64,
    },
    /// A checksum over `scope`, computed with this field zeroed.
    Checksum { algo: ChecksumAlgo, scope: Scope },
}

fn one() -> u32 {
    1
}

/// Which bytes a relation covers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Scope {
    /// This layer's header (all of its fields).
    Layer,
    /// Everything after this layer's header, up to its declared end (not its trailer).
    Payload,
    /// Header and payload.
    LayerAndPayload,
}

/// The closed set of checksum algorithms. Layer definitions name one; they never carry code.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChecksumAlgo {
    /// RFC 1071 16-bit ones'-complement sum.
    Internet,
    /// RFC 1071 over the IP pseudo-header, then the scope (TCP, UDP). The pseudo-header is built
    /// from the `src` and `dst` of the nearest enclosing `ipv4` or `ipv6` layer, the protocol
    /// number `proto`, and the scope's length. Without such a layer the correct value is unknown.
    InternetPseudo {
        proto: u8,
        /// The UDP rule: a computed 0 is sent as `0xffff`, and over IPv4 a 0 means "no checksum".
        #[serde(default)]
        zero_means_unset: bool,
    },
}

/// Next-layer selection by the value of one of this layer's uint fields.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Dispatch {
    /// The uint field whose value selects the next layer. Empty only with an empty `table`: the
    /// next layer is then always `default` (an ICMP error's quoted packet).
    #[serde(default)]
    pub field: String,
    pub table: Vec<DispatchEntry>,
    /// The layer used when no entry matches. `None` means `raw`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default: Option<String>,
    /// Uint fields that must all be zero to dispatch at all; otherwise the payload is `raw`. IPv4
    /// lists `frag_offset`, because a later fragment carries no next-layer header.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub require_zero: Vec<String>,
    /// Whether the payload handed to the next layer can be only part of what that layer
    /// describes. Then inner lengths and checksums that cover a payload can't be judged: dissect
    /// keeps them as sent (`preserve_stale`) and build asks for a pin.
    #[serde(default, skip_serializing_if = "Partial::is_complete")]
    pub partial: Partial,
}

/// How complete a layer's payload is. See [`Dispatch::partial`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Partial {
    /// The payload is everything the inner layers describe.
    #[default]
    Complete,
    /// Always a possibly truncated quotation: the invoking packet in an ICMP error.
    Quoted,
    /// Partial when any of these uint fields is nonzero: a fragment's more-fragments flag.
    WhenNonzero(Vec<String>),
}

impl Partial {
    pub fn is_complete(&self) -> bool {
        *self == Partial::Complete
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DispatchEntry {
    pub value: u64,
    pub layer: String,
}

/// Why a descriptor was refused. Every message names the layer and, where there is one, the field.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DescError {
    #[error("layer `{layer}`: {msg}")]
    Layer { layer: String, msg: String },
    #[error("layer `{layer}`, field `{field}`: {msg}")]
    Field {
        layer: String,
        field: String,
        msg: String,
    },
}

impl LayerDesc {
    /// The field named `name`.
    pub fn field(&self, name: &str) -> Option<&FieldDesc> {
        self.fields.iter().find(|f| f.name == name)
    }

    /// Check the descriptor is well-formed. Registration calls this, so dissect and build can rely
    /// on it.
    pub fn validate(&self) -> Result<(), DescError> {
        let layer_err = |msg: String| DescError::Layer {
            layer: self.name.clone(),
            msg,
        };
        let field_err = |field: &str, msg: String| DescError::Field {
            layer: self.name.clone(),
            field: field.to_string(),
            msg,
        };

        if !valid_name(&self.name) {
            return Err(layer_err(format!(
                "name must be 1..={MAX_NAME_LEN} chars of a-z, 0-9 and _, starting with a letter"
            )));
        }
        if self.fields.is_empty() {
            return Err(layer_err("must declare at least one field".into()));
        }
        if self.fields.len() > MAX_FIELDS_PER_LAYER {
            return Err(layer_err(format!(
                "declares {} fields; at most {MAX_FIELDS_PER_LAYER}",
                self.fields.len()
            )));
        }

        let mut bit: u64 = 0;
        let mut seen: Vec<&str> = Vec::new();
        let mut variable_after_rest = false;
        for (i, f) in self.fields.iter().enumerate() {
            if !valid_name(&f.name) {
                return Err(field_err(
                    &f.name,
                    format!("name must be 1..={MAX_NAME_LEN} chars of a-z, 0-9 and _"),
                ));
            }
            if seen.contains(&f.name.as_str()) {
                return Err(field_err(&f.name, "declared twice".into()));
            }
            if let Some(want) = f.expect {
                match f.kind {
                    FieldKind::Uint { bits } if bits >= 64 || want >> bits == 0 => {}
                    FieldKind::Uint { bits } => {
                        return Err(field_err(
                            &f.name,
                            format!("expects {want}, wider than {bits} bits"),
                        ));
                    }
                    _ => {
                        return Err(field_err(
                            &f.name,
                            "only uint fields can expect a value".into(),
                        ))
                    }
                }
            }
            if variable_after_rest {
                return Err(field_err(&f.name, "follows a `rest` field".into()));
            }
            match &f.kind {
                FieldKind::Uint { bits } => {
                    if !(1..=64).contains(bits) {
                        return Err(field_err(
                            &f.name,
                            format!("uint width {bits} is not 1..=64"),
                        ));
                    }
                    bit += u64::from(*bits);
                }
                FieldKind::Bytes { len } | FieldKind::Options { len, .. } => {
                    if bit % 8 != 0 {
                        return Err(field_err(
                            &f.name,
                            format!("bytes field starts at bit {bit}, not on a byte boundary"),
                        ));
                    }
                    if let FieldKind::Options { format, .. } = &f.kind {
                        if format.len_unit == 0 {
                            return Err(field_err(&f.name, "len_unit must be > 0".into()));
                        }
                        if let Some(end) = format.end {
                            if !format.single_byte.contains(&end) {
                                return Err(field_err(
                                    &f.name,
                                    format!("end kind {end} must also be single_byte"),
                                ));
                            }
                        }
                    }
                    match len {
                        LenSpec::Fixed(n) if *n > MAX_FIXED_LEN => {
                            return Err(field_err(
                                &f.name,
                                format!("fixed length {n} is over {MAX_FIXED_LEN} bytes"),
                            ))
                        }
                        LenSpec::Fixed(_) => {}
                        LenSpec::Rest => {
                            if i + 1 != self.fields.len() {
                                variable_after_rest = true;
                            }
                        }
                        LenSpec::FromField { field, unit, .. } => {
                            if *unit == 0 {
                                return Err(field_err(&f.name, "length unit must be > 0".into()));
                            }
                            match self.fields[..i].iter().find(|g| &g.name == field) {
                                Some(g) if matches!(g.kind, FieldKind::Uint { .. }) => {}
                                Some(_) => {
                                    return Err(field_err(
                                        &f.name,
                                        format!("length field `{field}` is not a uint"),
                                    ))
                                }
                                None => {
                                    return Err(field_err(
                                        &f.name,
                                        format!("length field `{field}` is not an earlier field"),
                                    ))
                                }
                            }
                        }
                    }
                }
            }
            if let Some(rel) = &f.computed {
                let FieldKind::Uint { bits } = f.kind else {
                    return Err(field_err(
                        &f.name,
                        "only uint fields can be computed".into(),
                    ));
                };
                match rel {
                    Relation::Length { unit, .. } if *unit == 0 => {
                        return Err(field_err(&f.name, "length unit must be > 0".into()))
                    }
                    Relation::Checksum { .. } if bits != 16 => {
                        return Err(field_err(
                            &f.name,
                            format!("an internet checksum is 16 bits, not {bits}"),
                        ))
                    }
                    _ => {}
                }
            }
            seen.push(&f.name);
        }
        if variable_after_rest {
            return Err(layer_err("only the last field may be `rest`".into()));
        }
        if bit % 8 != 0 {
            return Err(layer_err(format!(
                "fields total {bit} bits, which does not end on a byte boundary"
            )));
        }

        // Two checksums in one layer would each cover the other's placeholder, and dissect and
        // build could disagree on the order. Until a layer needs that, one per layer.
        let checksums = self
            .fields
            .iter()
            .filter(|f| matches!(f.computed, Some(Relation::Checksum { .. })))
            .count();
        if checksums > 1 {
            return Err(layer_err(format!(
                "declares {checksums} checksum fields; at most one per layer"
            )));
        }

        if let Some(d) = &self.next {
            let partial_fields: &[String] = match &d.partial {
                Partial::WhenNonzero(fields) => fields,
                _ => &[],
            };
            if d.field.is_empty() && !d.table.is_empty() {
                return Err(layer_err(
                    "a dispatch table needs a field to match on".into(),
                ));
            }
            for name in std::iter::once(&d.field)
                .filter(|f| !f.is_empty())
                .chain(&d.require_zero)
                .chain(partial_fields)
            {
                match self.field(name) {
                    Some(f) if matches!(f.kind, FieldKind::Uint { .. }) => {}
                    _ => {
                        return Err(layer_err(format!(
                            "dispatch field `{name}` is not a uint field of this layer"
                        )))
                    }
                }
            }
            for e in &d.table {
                if !valid_name(&e.layer) {
                    return Err(layer_err(format!(
                        "dispatch names invalid layer `{}`",
                        e.layer
                    )));
                }
            }
            if let Some(def) = &d.default {
                if !valid_name(def) {
                    return Err(layer_err(format!("dispatch default `{def}` is invalid")));
                }
            }
        }
        Ok(())
    }
}

fn valid_name(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= MAX_NAME_LEN
        && b[0].is_ascii_lowercase()
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_')
}
