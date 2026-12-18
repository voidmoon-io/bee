//! Field values and their JSON form.

use serde::{de, Deserialize, Deserializer, Serialize, Serializer};

/// A field's value: an unsigned integer (up to 64 bits), a byte string, or an options list.
///
/// In JSON it is `{"uint": 64}`, `{"hex": "0a0b"}` or `{"options": {...}}`, so a model never has to
/// guess which one a field holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    Uint(u64),
    Bytes(Vec<u8>),
    Options(OptionList),
}

impl Value {
    pub fn as_uint(&self) -> Option<u64> {
        match self {
            Value::Uint(v) => Some(*v),
            _ => None,
        }
    }

    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            Value::Bytes(b) => Some(b),
            _ => None,
        }
    }

    pub fn as_options(&self) -> Option<&OptionList> {
        match self {
            Value::Options(o) => Some(o),
            _ => None,
        }
    }

    /// The name of this value's type, as in its JSON key.
    pub(crate) fn type_name(&self) -> &'static str {
        match self {
            Value::Uint(_) => "uint",
            Value::Bytes(_) => "hex",
            Value::Options(_) => "options",
        }
    }
}

/// A kind-length-value options list: IPv4 and TCP options, IPv6 hop-by-hop and destination
/// options.
///
/// Every byte of the field is in `items` or `pad`, so a list rebuilds byte-for-byte whatever its
/// lengths claim.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OptionList {
    pub items: Vec<OptionItem>,
    /// Bytes after an end-of-list option (normally zero padding).
    #[serde(default, skip_serializing_if = "Hex::is_empty")]
    pub pad: Hex,
}

/// One option. Its wire form depends on which parts are present:
///
/// - only `kind`: the one-byte form (`NOP`, `EOL`, IPv6 `Pad1`);
/// - `kind` and `data`: kind, length, data, with the length filled in at build time;
/// - `kind`, `len` and `data`: the same, with `len` pinned to a deliberate value;
/// - `kind` and `len` without `data`: just those two bytes (a length too short to hold itself).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OptionItem {
    pub kind: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub len: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<Hex>,
}

impl OptionItem {
    /// Bytes this option takes on the wire.
    pub fn wire_len(&self) -> usize {
        match (&self.len, &self.data) {
            (None, None) => 1,
            (Some(_), None) => 2,
            (_, Some(d)) => 2 + d.0.len(),
        }
    }
}

impl OptionList {
    /// Bytes this list takes on the wire.
    pub fn wire_len(&self) -> usize {
        self.items.iter().map(OptionItem::wire_len).sum::<usize>() + self.pad.0.len()
    }
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
enum ValueRepr {
    Uint(u64),
    Hex(Hex),
    Options(OptionList),
}

impl Serialize for Value {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            Value::Uint(v) => ValueRepr::Uint(*v),
            Value::Bytes(b) => ValueRepr::Hex(Hex(b.clone())),
            Value::Options(o) => ValueRepr::Options(o.clone()),
        }
        .serialize(s)
    }
}

impl<'de> Deserialize<'de> for Value {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        Ok(match ValueRepr::deserialize(d)? {
            ValueRepr::Uint(v) => Value::Uint(v),
            ValueRepr::Hex(h) => Value::Bytes(h.0),
            ValueRepr::Options(o) => Value::Options(o),
        })
    }
}

/// Bytes that serialize as a lower-case hex string.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Hex(pub Vec<u8>);

impl Hex {
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl Serialize for Hex {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&encode_hex(&self.0))
    }
}

impl<'de> Deserialize<'de> for Hex {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        decode_hex(&s)
            .map(Hex)
            .ok_or_else(|| de::Error::custom("expected an even-length hex string (0-9, a-f, A-F)"))
    }
}

pub(crate) fn encode_hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(DIGITS[(b >> 4) as usize] as char);
        out.push(DIGITS[(b & 0x0f) as usize] as char);
    }
    out
}

pub(crate) fn decode_hex(s: &str) -> Option<Vec<u8>> {
    fn nibble(c: u8) -> Option<u8> {
        match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            b'A'..=b'F' => Some(c - b'A' + 10),
            _ => None,
        }
    }
    let s = s.as_bytes();
    if s.len() % 2 != 0 {
        return None;
    }
    s.chunks_exact(2)
        .map(|p| Some((nibble(p[0])? << 4) | nibble(p[1])?))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn value_json_shapes() {
        assert_eq!(
            serde_json::to_string(&Value::Uint(7)).unwrap(),
            r#"{"uint":7}"#
        );
        assert_eq!(
            serde_json::to_string(&Value::Bytes(vec![0x0a, 0xff])).unwrap(),
            r#"{"hex":"0aff"}"#
        );
        let v: Value = serde_json::from_str(r#"{"hex":"0AfF"}"#).unwrap();
        assert_eq!(v, Value::Bytes(vec![0x0a, 0xff]));
        assert!(serde_json::from_str::<Value>(r#"{"hex":"abc"}"#).is_err());
        assert!(serde_json::from_str::<Value>(r#"{"hex":"zz"}"#).is_err());
    }
}
