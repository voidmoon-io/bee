//! The set of layer descriptors a dissect or build may use.

use std::collections::BTreeMap;

use crate::desc::{DescError, FieldDesc, FieldKind, LayerDesc, LenSpec};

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
            doc: String::new(),
        }],
        next: None,
    }
}
