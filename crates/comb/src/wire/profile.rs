//! Lab profiles: named, fixed definitions of a lab's topology. A caller picks one by name and
//! cannot define its own (ADR 0005 Decision 4).

use std::net::{Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};

/// What a lab's target is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LabKind {
    /// A second network namespace on this machine. Its network stack is the host kernel's.
    Netns,
    /// A disposable QEMU guest VM behind a tap device inside the lab's network namespace.
    /// Kernel crashes here become Crash reports (ADR 0005 §5).
    Qemu,
}

/// One end of the lab's link.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Endpoint {
    pub iface: String,
    pub mac: [u8; 6],
    pub ipv4: Ipv4Addr,
    pub ipv6: Ipv6Addr,
}

/// QEMU-specific lab profile parameters (ADR 0005 §§4–5, synthesis #8/#10).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct QemuProfile {
    /// Guest RAM in MiB.
    pub memory_mib: u32,
    /// Guest vCPU count.
    pub vcpus: u16,
    /// Sanitizer build flavour (`kasan`, `kmsan`, `kcsan`).
    pub sanitizer: String,
    /// Boot with `panic_on_warn=1` so kernel warnings stop immediately and become reports.
    pub panic_on_warn: bool,
    /// Root QMP `savevm`/`loadvm` snapshot tag restored between Cases.
    pub root_snapshot: String,
    /// Optional pinned SHA-256 hex digest of the guest kernel image.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kernel_sha256: Option<String>,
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
    /// Additional `/proc/sys/...` sysctls applied inside the target netns by `lab-holder` before
    /// the worker starts (ADR 0005 Decision 2 #4).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub target_sysctls: Vec<(String, String)>,
    /// QEMU VM parameters when `kind == LabKind::Qemu`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub qemu: Option<QemuProfile>,
}

impl LabProfile {
    /// Every built-in lab profile name.
    pub const fn builtin_names() -> &'static [&'static str] {
        &["netns-basic", "netns-strict", "qemu-kasan"]
    }

    /// The profile with this name, if there is one.
    pub fn named(name: &str) -> Option<Self> {
        match name {
            "netns-basic" => Some(Self::netns_basic()),
            "netns-strict" => Some(Self::netns_strict()),
            "qemu-kasan" => Some(Self::qemu_kasan()),
            _ => None,
        }
    }

    /// One veth pair between the worker and a default Linux target namespace.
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
            target_sysctls: Vec::new(),
            qemu: None,
        }
    }

    /// Hardened Linux netns target (strict `rp_filter`, `icmp_echo_ignore_all = 1`,
    /// `tcp_rfc1337 = 1`, `accept_redirects = 0`) for differential comparisons against
    /// `netns-basic` without requiring a second kernel image.
    pub fn netns_strict() -> Self {
        let mut p = Self::netns_basic();
        p.name = "netns-strict".into();
        p.target_sysctls = vec![
            ("/proc/sys/net/ipv4/icmp_echo_ignore_all".into(), "1".into()),
            ("/proc/sys/net/ipv4/conf/all/rp_filter".into(), "1".into()),
            ("/proc/sys/net/ipv4/tcp_rfc1337".into(), "1".into()),
            (
                "/proc/sys/net/ipv4/conf/tgt0/accept_redirects".into(),
                "0".into(),
            ),
        ];
        p
    }

    /// Disposable QEMU KASAN+UBSAN+KCOV guest VM behind a tap inside the lab's isolated network
    /// namespace (ADR 0005 §§4–5, synthesis #8/#10). Kernel crashes here qualify as Crash reports.
    pub fn qemu_kasan() -> Self {
        LabProfile {
            name: "qemu-kasan".into(),
            kind: LabKind::Qemu,
            sender: Endpoint {
                iface: "tap0".into(),
                mac: [0x02, 0, 0, 0, 0, 0x11],
                ipv4: Ipv4Addr::new(10, 9, 1, 1),
                ipv6: Ipv6Addr::new(0xfd00, 9, 1, 0, 0, 0, 0, 1),
            },
            target: Endpoint {
                iface: "eth0".into(),
                mac: [0x02, 0, 0, 0, 0, 0x12],
                ipv4: Ipv4Addr::new(10, 9, 1, 2),
                ipv6: Ipv6Addr::new(0xfd00, 9, 1, 0, 0, 0, 0, 2),
            },
            ipv4_prefix: 24,
            ipv6_prefix: 64,
            target_sysctls: Vec::new(),
            qemu: Some(QemuProfile {
                memory_mib: 1024,
                vcpus: 2,
                sanitizer: "kasan+ubsan+kcov".into(),
                panic_on_warn: true,
                root_snapshot: "root-ready".into(),
                kernel_sha256: None,
            }),
        }
    }

    /// Whether a kernel crash in the target is a crash of this machine.
    pub fn shares_host_kernel(&self) -> bool {
        match self.kind {
            LabKind::Netns => true,
            LabKind::Qemu => false,
        }
    }
}
