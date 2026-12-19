//! Lab profiles: named, fixed definitions of a lab's topology. A caller picks one by name and
//! cannot define its own.

use std::net::{Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};

/// What a lab's target is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LabKind {
    /// A second network namespace on this machine. Its network stack is the host kernel's.
    Netns,
}

/// One end of the lab's link.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Endpoint {
    pub iface: String,
    pub mac: [u8; 6],
    pub ipv4: Ipv4Addr,
    pub ipv6: Ipv6Addr,
}

/// A lab's topology: a sender and a target joined by one link.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LabProfile {
    pub name: String,
    pub kind: LabKind,
    /// The worker's end. The interface has no addresses and no IPv6, so the sending side's
    /// kernel answers nothing. The addresses are the ones the target expects frames to come from:
    /// it holds permanent neighbor entries for them and replies without asking who has them.
    pub sender: Endpoint,
    /// The end under test, with its addresses configured.
    pub target: Endpoint,
    pub ipv4_prefix: u8,
    pub ipv6_prefix: u8,
}

impl LabProfile {
    /// The profile with this name, if there is one.
    pub fn named(name: &str) -> Option<Self> {
        match name {
            "netns-basic" => Some(Self::netns_basic()),
            _ => None,
        }
    }

    /// One veth pair between the worker and a target namespace.
    pub fn netns_basic() -> Self {
        LabProfile {
            name: "netns-basic".into(),
            kind: LabKind::Netns,
            sender: Endpoint {
                iface: "lab0".into(),
                mac: [0x02, 0, 0, 0, 0, 0x01],
                ipv4: Ipv4Addr::new(10, 9, 0, 1),
                ipv6: Ipv6Addr::new(0xfd00, 9, 0, 0, 0, 0, 0, 1),
            },
            target: Endpoint {
                iface: "tgt0".into(),
                mac: [0x02, 0, 0, 0, 0, 0x02],
                ipv4: Ipv4Addr::new(10, 9, 0, 2),
                ipv6: Ipv6Addr::new(0xfd00, 9, 0, 0, 0, 0, 0, 2),
            },
            ipv4_prefix: 24,
            ipv6_prefix: 64,
        }
    }

    /// Whether a kernel crash in the target is a crash of this machine.
    pub fn shares_host_kernel(&self) -> bool {
        match self.kind {
            LabKind::Netns => true,
        }
    }
}
