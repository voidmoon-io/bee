//! HTTP(S) interception (019-http-intercept).
//!
//! Two halves share this module because they share the control-channel types (ADR-0002's
//! reasoning: one consumer, one package):
//!
//! - the **harness** side — [`sidecar`] spawns and talks to the worker, [`creds`] attributes
//!   traffic to tool calls, [`store`] is the exchange index, and [`query`], [`mod@slice`], [`diff`],
//!   [`fuzz`], [`passive`] and [`har`] answer from it; [`ops`] are the typed operations the `http_*`
//!   tools adapt;
//! - the **worker** side — [`worker`] runs as `bee proxy-worker` inside its own kernel scope, the
//!   *proxy scope*, whose network rules are exactly the resolved target and egress hosts.
//!
//! The kernel enforces IP:port for both scopes. Host names, CONNECT host = SNI, the egress-vs-target
//! role and pacing are user-space checks in the worker, and are labelled as such wherever they are
//! shown (Constitution III, FR-011).

pub use comb::control;
pub mod creds;
pub use comb::diff;
pub use comb::fuzz;
pub use comb::har;
pub use comb::ops;
pub mod pane;
pub use comb::passive;
pub use comb::query;
pub mod session;
pub use comb::sidecar;
pub use comb::slice;
pub use comb::store;
pub use comb::worker;
