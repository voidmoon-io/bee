//! The set of layer descriptors a dissect or build may use.

use std::collections::BTreeMap;

use crate::desc::{DescError, FieldDesc, FieldKind, LayerDesc, LenSpec};
use crate::tree::{Packet, PathError};
use crate::value::Value;

/// The always-present fallback layer: one `data` field holding every remaining byte.
pub const RAW_LAYER: &str = "raw";

/// Registered layer descriptors, keyed by name. Always contains [`RAW_LAYER`].
#[derive(Debug, Clone)]
pub struct Registry {
    layers: BTreeMap<String, LayerDesc>,
}

impl Default for Registry {
    fn default() -> Self {
        Self::new()
    }
}

impl Registry {
    /// A registry holding only `raw`.
    pub fn new() -> Self {
        let mut layers = BTreeMap::new();
        layers.insert(RAW_LAYER.to_string(), raw_desc());
        Self { layers }
    }

    /// Validate and add a layer. Names are unique and `raw` is reserved. A dispatch may name a
    /// layer that is not registered (yet): dissect then falls back to `raw`.
    pub fn register(&mut self, desc: LayerDesc) -> Result<(), DescError> {
        desc.validate()?;
        if self.layers.contains_key(&desc.name) {
            return Err(DescError::Layer {
                layer: desc.name,
                msg: "is already registered".into(),
            });
        }
        self.layers.insert(desc.name.clone(), desc);
        Ok(())
    }

    pub fn get(&self, name: &str) -> Option<&LayerDesc> {
        self.layers.get(name)
    }

    pub(crate) fn raw(&self) -> &LayerDesc {
        &self.layers[RAW_LAYER]
    }

    /// Every registered layer, by name.
    pub fn layers(&self) -> impl Iterator<Item = &LayerDesc> {
        self.layers.values()
    }
}

fn raw_desc() -> LayerDesc {
    LayerDesc {
        name: RAW_LAYER.to_string(),
        doc: "Bytes no registered layer claimed, kept exactly as captured.".into(),
        fields: vec![FieldDesc {
            name: "data".into(),
            kind: FieldKind::Bytes { len: LenSpec::Rest },
            computed: None,
            expect: None,
            doc: String::new(),
        }],
        next: None,
    }
}

impl Registry {
    /// [`Packet::set`], also checked against the layer's descriptor: a fixed-length bytes field
    /// keeps its length. Prefer this for edits that come from a model.
    pub fn set(&self, pkt: &mut Packet, path: &str, value: Value) -> Result<(), PathError> {
        let (li, fi) = pkt.resolve(path)?;
        let fixed = self
            .get(&pkt.layers[li].kind)
            .and_then(|d| d.fields.get(fi))
            .and_then(|fd| match &fd.kind {
                FieldKind::Bytes {
                    len: LenSpec::Fixed(n),
                }
                | FieldKind::Options {
                    len: LenSpec::Fixed(n),
                    ..
                } => Some(*n),
                _ => None,
            });
        let found = match &value {
            Value::Bytes(b) => Some(b.len()),
            Value::Options(o) => Some(o.wire_len()),
            Value::Uint(_) => None,
        };
        if let (Some(len), Some(found)) = (fixed, found) {
            if found != len {
                return Err(PathError::WrongLength {
                    path: path.to_string(),
                    len,
                    found,
                });
            }
        }
        pkt.set(path, value)
    }
}
