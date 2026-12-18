//! JSON Schema for a layer's fields, generated from its descriptor, so a model gets typed
//! parameters for exactly the fields that exist.

use serde_json::{json, Map, Value as Json};

use crate::bits::mask;
use crate::desc::{ChecksumAlgo, FieldKind, LayerDesc, LenSpec, OptionFormat, Relation, Scope};

impl LayerDesc {
    /// A JSON Schema (draft 2020-12) for an object of this layer's field values, each in its
    /// [`crate::Value`] form. Every property is optional: an edit names only the fields it sets.
    pub fn json_schema(&self) -> Json {
        let mut props = Map::new();
        for f in &self.fields {
            let mut desc = f.doc.clone();
            if let Some(rel) = &f.computed {
                if !desc.is_empty() {
                    desc.push(' ');
                }
                desc.push_str(&format!(
                    "Computed ({}): omit it to fill it in automatically; set it to pin a \
                     deliberate value.",
                    describe(rel)
                ));
            }
            if let Some(want) = f.expect {
                if !desc.is_empty() {
                    desc.push(' ');
                }
                desc.push_str(&format!(
                    "Expected value: {want}; any other value dissects with an \
                     `UnexpectedValue` anomaly."
                ));
            }
            let schema = match &f.kind {
                FieldKind::Uint { bits } => json!({
                    "type": "object",
                    "properties": {
                        "uint": { "type": "integer", "minimum": 0, "maximum": mask(*bits) }
                    },
                    "required": ["uint"],
                    "additionalProperties": false,
                }),
                FieldKind::Bytes { len } => {
                    let mut hex = json!({ "type": "string", "pattern": "^([0-9a-fA-F]{2})*$" });
                    if let LenSpec::Fixed(n) = len {
                        hex["minLength"] = json!(n * 2);
                        hex["maxLength"] = json!(n * 2);
                    }
                    json!({
                        "type": "object",
                        "properties": { "hex": hex },
                        "required": ["hex"],
                        "additionalProperties": false,
                    })
                }
                FieldKind::Options { format, .. } => options_schema(format),
            };
            let mut schema = schema;
            if !desc.is_empty() {
                schema["description"] = json!(desc);
            }
            props.insert(f.name.clone(), schema);
        }
        json!({
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "title": self.name,
            "description": self.doc,
            "type": "object",
            "properties": props,
            "additionalProperties": false,
        })
    }
}

fn describe(rel: &Relation) -> String {
    let scope = |s: &Scope| match s {
        Scope::Layer => "this header",
        Scope::Payload => "the payload",
        Scope::LayerAndPayload => "the header and payload",
    };
    match rel {
        Relation::Length {
            scope: s,
            unit,
            bias,
        } => {
            let mut d = format!("length of {}", scope(s));
            if *unit != 1 {
                d.push_str(&format!(" in {unit}-byte units"));
            }
            if *bias != 0 {
                d.push_str(&format!(", biased by {bias}"));
            }
            d
        }
        Relation::Checksum { algo, scope: s } => match algo {
            ChecksumAlgo::Internet => format!("internet checksum of {}", scope(s)),
            ChecksumAlgo::InternetPseudo { .. } => format!(
                "internet checksum of the enclosing IP layer's pseudo-header and {}",
                scope(s)
            ),
        },
    }
}

fn options_schema(format: &OptionFormat) -> Json {
    let hex = json!({ "type": "string", "pattern": "^([0-9a-fA-F]{2})*$" });
    let byte = json!({ "type": "integer", "minimum": 0, "maximum": 255 });
    let len_counts = if format.len_includes_header {
        "kind, length and data bytes"
    } else {
        "data bytes only"
    };
    let mut desc = format!(
        "Options in wire order. An item with only `kind` is the one-byte form. Give `data` for a \
         kind-length-data option; its length ({len_counts}) is filled in unless you set `len` to \
         pin a deliberate value."
    );
    if !format.single_byte.is_empty() {
        desc.push_str(&format!(" One-byte kinds: {:?}.", format.single_byte));
    }
    if let Some(end) = format.end {
        desc.push_str(&format!(
            " Kind {end} ends the list; `pad` holds the bytes after it."
        ));
    }
    json!({
        "type": "object",
        "properties": {
            "options": {
                "type": "object",
                "description": desc,
                "properties": {
                    "items": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "properties": { "kind": byte, "len": byte, "data": hex },
                            "required": ["kind"],
                            "additionalProperties": false,
                        }
                    },
                    "pad": hex,
                },
                "required": ["items"],
                "additionalProperties": false,
            }
        },
        "required": ["options"],
        "additionalProperties": false,
    })
}
