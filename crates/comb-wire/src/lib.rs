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

#![forbid(unsafe_code)]

mod bits;
mod build;
mod desc;
mod dissect;
pub mod layers;
mod registry;
mod schema;
mod tree;
mod value;

pub use build::BuildError;
pub use desc::{
    ChecksumAlgo, DescError, Dispatch, DispatchEntry, FieldDesc, FieldKind, LayerDesc, LenSpec,
    OptionFormat, Partial, Relation, Scope, MAX_FIELDS_PER_LAYER, MAX_FIXED_LEN, MAX_NAME_LEN,
};
pub use dissect::{DissectOptions, SliceBy, DEFAULT_MAX_LAYERS};
pub use registry::{Registry, RAW_LAYER};
pub use tree::{Anomaly, Field, FieldState, Layer, Packet, PathError};
pub use value::{Hex, OptionItem, OptionList, Value};
