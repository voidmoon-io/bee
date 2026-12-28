//! Wire's lab and worker: where crafted frames are sent and read back (ADR 0005).
//!
//! - A [`lab::Lab`] is a private network that exists only while its holder process does. The
//!   holder (`comb lab-holder`) runs in a new user and network namespace and builds the topology
//!   of a named [`profile::LabProfile`] there.
//! - The wire worker (`comb wire-worker`) is the only process that opens a raw socket. It joins
//!   the lab's namespace before it starts, so the interfaces of the host do not exist for it, and
//!   it serves [`control`] requests on stdio.
//!
//! - [`run::run_case`], [`run::run_cases`], and [`run::run_strategy`] send `comb-wire` Cases and
//!   strategies through a lab under frame-count, pacing, and host-kernel limits, returning the log
//!   of every frame sent and captured with answers matched and batch outcomes folded into groups.
//!
//! The lab and the worker neither build nor read packets: to them a frame is bytes. Only the
//! runner dissects, and it does so with `comb-wire`.
//!
//! The lab kind in this module shares the host's kernel. A frame that crashes the target's
//! network stack crashes the host, so [`profile::LabProfile::shares_host_kernel`] is there for
//! callers to refuse kernel-crash strategies on it.

pub mod control;
pub mod crash;
pub mod diff;
pub mod guest;
pub mod lab;
mod netlink;
mod packet;
pub mod pcapng;
pub mod profile;
pub mod qemu;
pub mod run;
mod sys;
pub mod worker;
