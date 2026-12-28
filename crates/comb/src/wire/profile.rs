//! Lab profiles: named, fixed definitions of a lab's topology. A caller picks one by name and
//! cannot define its own (ADR 0005 Decision 4).

use std::net::{Ipv4Addr, Ipv6Addr};

use comb_wire::OffloadFeature;
use serde::{Deserialize, Serialize};

/// Packet injection backend used to deliver frames to a lab target (synthesis #9).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InjectionBackend {
    /// Host-side veth pair into a target network namespace (`netns-*` labs).
    HostVeth,
    /// Host-side tap device attached to a QEMU VM's `virtio-net-pci` NIC.
    HostTap,
    /// In-guest `AF_PACKET` with `virtio_net_hdr` (reaches GRO/GSO receive paths).
    GuestAfPacketVirtio,
}

impl InjectionBackend {
    /// Kernel network receive paths reachable through this injection backend (synthesis #9).
    pub const fn reached_paths(self) -> &'static [&'static str] {
        match self {
            Self::HostVeth | Self::HostTap => &[
                "l2_l4_rx",
                "ipv4_ipv6_reasm",
                "icmp_tcp_udp",
                "netfilter_rx",
            ],
            Self::GuestAfPacketVirtio => &[
                "l2_l4_rx",
                "ipv4_ipv6_reasm",
                "icmp_tcp_udp",
                "netfilter_rx",
                "virtio_net_hdr",
                "gro_gso_rx",
            ],
        }
    }
}

/// Model-visible summary of a lab profile's capabilities, injection backend, and offload matrix.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LabCapabilities {
    pub name: String,
    pub kind: LabKind,
    pub injection_backend: InjectionBackend,
    pub reached_paths: Vec<String>,
    pub offloads_supported: Vec<OffloadFeature>,
    pub supports_guest_actions: bool,
    pub kernel_oracle: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sanitizer: Option<String>,
}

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
        &[
            "netns-basic",
            "netns-strict",
            "qemu-kasan",
            "qemu-kmsan",
            "qemu-kcsan",
        ]
    }

    /// The profile with this name, if there is one.
    pub fn named(name: &str) -> Option<Self> {
        match name {
            "netns-basic" => Some(Self::netns_basic()),
            "netns-strict" => Some(Self::netns_strict()),
            "qemu-kasan" => Some(Self::qemu_kasan()),
            "qemu-kmsan" => Some(Self::qemu_kmsan()),
            "qemu-kcsan" => Some(Self::qemu_kcsan()),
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

    /// Disposable QEMU KMSAN+KCOV guest VM behind an isolated tap device (`tap1`, `10.9.2.0/24`)
    /// for catching uninitialized reads triggered by length lies (synthesis #8).
    pub fn qemu_kmsan() -> Self {
        LabProfile {
            name: "qemu-kmsan".into(),
            kind: LabKind::Qemu,
            sender: Endpoint {
                iface: "tap1".into(),
                mac: [0x02, 0, 0, 0, 0, 0x21],
                ipv4: Ipv4Addr::new(10, 9, 2, 1),
                ipv6: Ipv6Addr::new(0xfd00, 9, 2, 0, 0, 0, 0, 1),
            },
            target: Endpoint {
                iface: "eth0".into(),
                mac: [0x02, 0, 0, 0, 0, 0x22],
                ipv4: Ipv4Addr::new(10, 9, 2, 2),
                ipv6: Ipv6Addr::new(0xfd00, 9, 2, 0, 0, 0, 0, 2),
            },
            ipv4_prefix: 24,
            ipv6_prefix: 64,
            target_sysctls: Vec::new(),
            qemu: Some(QemuProfile {
                memory_mib: 2048,
                vcpus: 2,
                sanitizer: "kmsan+kcov".into(),
                panic_on_warn: true,
                root_snapshot: "root-ready".into(),
                kernel_sha256: None,
            }),
        }
    }

    /// Disposable QEMU KCSAN+KCOV guest VM behind an isolated tap device (`tap2`, `10.9.3.0/24`)
    /// for catching concurrency races across interleaved frames and guest actions (synthesis #8).
    pub fn qemu_kcsan() -> Self {
        LabProfile {
            name: "qemu-kcsan".into(),
            kind: LabKind::Qemu,
            sender: Endpoint {
                iface: "tap2".into(),
                mac: [0x02, 0, 0, 0, 0, 0x31],
                ipv4: Ipv4Addr::new(10, 9, 3, 1),
                ipv6: Ipv6Addr::new(0xfd00, 9, 3, 0, 0, 0, 0, 1),
            },
            target: Endpoint {
                iface: "eth0".into(),
                mac: [0x02, 0, 0, 0, 0, 0x32],
                ipv4: Ipv4Addr::new(10, 9, 3, 2),
                ipv6: Ipv6Addr::new(0xfd00, 9, 3, 0, 0, 0, 0, 2),
            },
            ipv4_prefix: 24,
            ipv6_prefix: 64,
            target_sysctls: Vec::new(),
            qemu: Some(QemuProfile {
                memory_mib: 1536,
                vcpus: 4,
                sanitizer: "kcsan+kcov".into(),
                panic_on_warn: true,
                root_snapshot: "root-ready".into(),
                kernel_sha256: None,
            }),
        }
    }

    /// Default packet injection backend for this profile.
    pub const fn default_backend(&self) -> InjectionBackend {
        match self.kind {
            LabKind::Netns => InjectionBackend::HostVeth,
            LabKind::Qemu => InjectionBackend::HostTap,
        }
    }

    /// Capabilities, reached kernel paths, and offload matrix for this profile.
    pub fn capabilities(&self) -> LabCapabilities {
        self.capabilities_with_backend(self.default_backend())
    }

    /// Capabilities for this profile under an explicit injection backend (e.g. when a QEMU lab
    /// attaches an in-guest `AF_PACKET` virtio-net-header injector).
    pub fn capabilities_with_backend(&self, backend: InjectionBackend) -> LabCapabilities {
        LabCapabilities {
            name: self.name.clone(),
            kind: self.kind,
            injection_backend: backend,
            reached_paths: backend
                .reached_paths()
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
            offloads_supported: vec![
                OffloadFeature::RxChecksum,
                OffloadFeature::TxChecksum,
                OffloadFeature::Tso,
                OffloadFeature::Gso,
                OffloadFeature::Gro,
            ],
            supports_guest_actions: self.kind == LabKind::Qemu,
            kernel_oracle: !self.shares_host_kernel(),
            sanitizer: self.qemu.as_ref().map(|q| q.sanitizer.clone()),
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn builtin_qemu_profiles_have_distinct_subnets_macs_taps_and_capabilities() {
        let mut taps = BTreeSet::new();
        let mut v4s = BTreeSet::new();
        let mut macs = BTreeSet::new();

        for name in ["qemu-kasan", "qemu-kmsan", "qemu-kcsan"] {
            let p = LabProfile::named(name).expect(name);
            assert_eq!(p.kind, LabKind::Qemu);
            assert!(!p.shares_host_kernel());
            assert!(taps.insert(p.sender.iface.clone()));
            assert!(v4s.insert(p.target.ipv4));
            assert!(macs.insert(p.target.mac));

            let caps = p.capabilities();
            assert_eq!(caps.injection_backend, InjectionBackend::HostTap);
            assert!(caps.kernel_oracle);
            assert!(caps.supports_guest_actions);
            assert!(caps.sanitizer.is_some());
            assert_eq!(caps.offloads_supported.len(), 5);

            let virtio_caps = p.capabilities_with_backend(InjectionBackend::GuestAfPacketVirtio);
            assert!(virtio_caps.reached_paths.iter().any(|r| r == "gro_gso_rx"));
            assert!(virtio_caps
                .reached_paths
                .iter()
                .any(|r| r == "virtio_net_hdr"));
        }

        let netns = LabProfile::netns_basic().capabilities();
        assert_eq!(netns.injection_backend, InjectionBackend::HostVeth);
        assert!(!netns.kernel_oracle);
        assert!(!netns.supports_guest_actions);
        assert!(netns.sanitizer.is_none());
    }
}
