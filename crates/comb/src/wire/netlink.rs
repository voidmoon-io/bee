//! A small rtnetlink client: only the requests a lab's topology needs, each one acknowledged
//! before the next is sent. Also the ethtool calls that turn offloads off.
//!
//! A netlink socket belongs to the network namespace it was opened in, so [`Netlink::open`] is
//! called again after every move between namespaces.

use std::io;
use std::net::IpAddr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

use super::sys::check;

const HEADER: usize = 16;
/// `VETH_INFO_PEER` from `linux/veth.h`.
const VETH_INFO_PEER: u16 = 1;

/// One request under construction: a netlink header, a fixed body, then attributes.
struct Msg {
    buf: Vec<u8>,
}

impl Msg {
    fn new(kind: u16, flags: libc::c_int) -> Self {
        let flags = (flags | libc::NLM_F_REQUEST | libc::NLM_F_ACK) as u16;
        let mut buf = vec![0u8; HEADER];
        buf[4..6].copy_from_slice(&kind.to_ne_bytes());
        buf[6..8].copy_from_slice(&flags.to_ne_bytes());
        Msg { buf }
    }

    fn pad(&mut self) {
        while !self.buf.len().is_multiple_of(4) {
            self.buf.push(0);
        }
    }

    /// The fixed structure that follows a header, or a nested header.
    fn body(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
        self.pad();
    }

    fn attr(&mut self, kind: u16, data: &[u8]) {
        let len = (4 + data.len()) as u16;
        self.buf.extend_from_slice(&len.to_ne_bytes());
        self.buf.extend_from_slice(&kind.to_ne_bytes());
        self.buf.extend_from_slice(data);
        self.pad();
    }

    fn name(&mut self, kind: u16, name: &str) {
        let mut data = name.as_bytes().to_vec();
        data.push(0);
        self.attr(kind, &data);
    }

    /// Open a nested attribute. [`Msg::end`] with the returned offset closes it.
    fn nest(&mut self, kind: u16) -> usize {
        let at = self.buf.len();
        self.attr(kind, &[]);
        at
    }

    fn end(&mut self, at: usize) {
        let len = (self.buf.len() - at) as u16;
        self.buf[at..at + 2].copy_from_slice(&len.to_ne_bytes());
    }

    fn finish(mut self, seq: u32) -> Vec<u8> {
        let len = self.buf.len() as u32;
        self.buf[..4].copy_from_slice(&len.to_ne_bytes());
        self.buf[8..12].copy_from_slice(&seq.to_ne_bytes());
        self.buf
    }
}

/// `struct ifinfomsg`.
fn ifinfo(index: u32, flags: u32, change: u32) -> [u8; 16] {
    let mut b = [0u8; 16];
    b[4..8].copy_from_slice(&index.to_ne_bytes());
    b[8..12].copy_from_slice(&flags.to_ne_bytes());
    b[12..16].copy_from_slice(&change.to_ne_bytes());
    b
}

fn family(addr: &IpAddr) -> u8 {
    match addr {
        IpAddr::V4(_) => libc::AF_INET as u8,
        IpAddr::V6(_) => libc::AF_INET6 as u8,
    }
}

fn octets(addr: &IpAddr) -> Vec<u8> {
    match addr {
        IpAddr::V4(a) => a.octets().to_vec(),
        IpAddr::V6(a) => a.octets().to_vec(),
    }
}

pub(super) struct Netlink {
    fd: OwnedFd,
    seq: u32,
}

impl Netlink {
    /// A route socket in the network namespace the calling thread is in now.
    pub(super) fn open() -> io::Result<Self> {
        // SAFETY: `socket` takes three integers.
        let fd = unsafe {
            libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC,
                libc::NETLINK_ROUTE,
            )
        };
        check(fd)?;
        // SAFETY: `fd` was just returned by `socket` and nothing else owns it.
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        Ok(Netlink { fd, seq: 0 })
    }

    /// Send one request and wait for the kernel's verdict on it.
    fn request(&mut self, msg: Msg) -> io::Result<()> {
        self.seq += 1;
        let bytes = msg.finish(self.seq);
        // SAFETY: `bytes` is valid for `bytes.len()` bytes for the length of the call.
        let n = unsafe { libc::send(self.fd.as_raw_fd(), bytes.as_ptr().cast(), bytes.len(), 0) };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut buf = [0u8; 8192];
        loop {
            // SAFETY: `buf` is valid for writes of `buf.len()` bytes for the length of the call.
            let n =
                unsafe { libc::recv(self.fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) };
            if n < 0 {
                return Err(io::Error::last_os_error());
            }
            let mut rest = &buf[..n as usize];
            while rest.len() >= HEADER {
                let field = |at: usize| {
                    u32::from_ne_bytes([rest[at], rest[at + 1], rest[at + 2], rest[at + 3]])
                };
                let len = field(0) as usize;
                let kind = u16::from_ne_bytes([rest[4], rest[5]]);
                if len < HEADER || len > rest.len() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "malformed netlink reply",
                    ));
                }
                if field(8) == self.seq && libc::c_int::from(kind) == libc::NLMSG_ERROR {
                    if len < HEADER + 4 {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "short netlink acknowledgement",
                        ));
                    }
                    // Zero acknowledges the request. Anything else is a negated errno.
                    return match field(HEADER) as i32 {
                        0 => Ok(()),
                        code => Err(io::Error::from_raw_os_error(-code)),
                    };
                }
                rest = rest.get((len + 3) & !3..).unwrap_or(&[]);
            }
        }
    }

    /// Create a veth pair: `(name, mac)` here, and its peer in the namespace `peer_ns` refers to.
    pub(super) fn veth(
        &mut self,
        here: (&str, [u8; 6]),
        peer: (&str, [u8; 6]),
        peer_ns: RawFd,
    ) -> io::Result<()> {
        let mut m = Msg::new(libc::RTM_NEWLINK, libc::NLM_F_CREATE | libc::NLM_F_EXCL);
        m.body(&ifinfo(0, 0, 0));
        m.name(libc::IFLA_IFNAME, here.0);
        m.attr(libc::IFLA_ADDRESS, &here.1);
        let info = m.nest(libc::IFLA_LINKINFO);
        m.name(libc::IFLA_INFO_KIND, "veth");
        let data = m.nest(libc::IFLA_INFO_DATA);
        let other = m.nest(VETH_INFO_PEER);
        m.body(&ifinfo(0, 0, 0));
        m.name(libc::IFLA_IFNAME, peer.0);
        m.attr(libc::IFLA_ADDRESS, &peer.1);
        m.attr(libc::IFLA_NET_NS_FD, &(peer_ns as u32).to_ne_bytes());
        m.end(other);
        m.end(data);
        m.end(info);
        self.request(m)
    }

    /// Bring an interface up.
    pub(super) fn up(&mut self, index: u32) -> io::Result<()> {
        let mut m = Msg::new(libc::RTM_NEWLINK, 0);
        m.body(&ifinfo(index, libc::IFF_UP as u32, libc::IFF_UP as u32));
        self.request(m)
    }

    /// Add an address to an interface. IPv6 addresses skip duplicate address detection, so they
    /// are usable at once and the interface sends no probe for them.
    pub(super) fn address(&mut self, index: u32, addr: IpAddr, prefix: u8) -> io::Result<()> {
        let mut m = Msg::new(libc::RTM_NEWADDR, libc::NLM_F_CREATE | libc::NLM_F_EXCL);
        // `struct ifaddrmsg`: family, prefix length, flags, scope, interface.
        let mut body = [0u8; 8];
        body[0] = family(&addr);
        body[1] = prefix;
        body[4..8].copy_from_slice(&index.to_ne_bytes());
        m.body(&body);
        m.attr(libc::IFA_LOCAL, &octets(&addr));
        m.attr(libc::IFA_ADDRESS, &octets(&addr));
        if addr.is_ipv6() {
            m.attr(libc::IFA_FLAGS, &libc::IFA_F_NODAD.to_ne_bytes());
        }
        self.request(m)
    }

    /// Add a neighbor entry that never expires, so the interface's owner sends to `addr` without
    /// asking who has it.
    pub(super) fn neighbor(&mut self, index: u32, addr: IpAddr, mac: [u8; 6]) -> io::Result<()> {
        let mut m = Msg::new(libc::RTM_NEWNEIGH, libc::NLM_F_CREATE | libc::NLM_F_REPLACE);
        // `struct ndmsg`: family, two pads, interface, state, flags, type.
        let mut body = [0u8; 12];
        body[0] = family(&addr);
        body[4..8].copy_from_slice(&index.to_ne_bytes());
        body[8..10].copy_from_slice(&libc::NUD_PERMANENT.to_ne_bytes());
        m.body(&body);
        m.attr(libc::NDA_DST, &octets(&addr));
        m.attr(libc::NDA_LLADDR, &mac);
        self.request(m)
    }
}

/// `struct ethtool_value`.
#[repr(C)]
struct EthtoolValue {
    cmd: u32,
    data: u32,
}

/// Turn off checksum, segmentation and receive offloads on an interface, so that what a capture
/// shows is what would be on a real wire: whole checksums and one frame per packet. An offload
/// the interface does not have is skipped.
pub(super) fn offloads_off(iface: &str) -> io::Result<()> {
    // The set commands of `linux/ethtool.h`: rx and tx checksums, scatter-gather, TSO, GSO, GRO.
    const SET: [u32; 6] = [0x15, 0x17, 0x19, 0x1f, 0x24, 0x2c];
    for cmd in SET {
        set_ethtool_flag(iface, cmd, false)?;
    }
    Ok(())
}

/// Toggle one named NIC offload feature via `SIOCETHTOOL` (ADR 0005 Decision 6).
pub(super) fn set_offload(
    iface: &str,
    feature: comb_wire::OffloadFeature,
    enabled: bool,
) -> io::Result<()> {
    use comb_wire::OffloadFeature;
    let cmd = match feature {
        OffloadFeature::RxChecksum => 0x15,
        OffloadFeature::TxChecksum => 0x17,
        OffloadFeature::Tso => 0x1f,
        OffloadFeature::Gso => 0x24,
        OffloadFeature::Gro => 0x2c,
    };
    set_ethtool_flag(iface, cmd, enabled)
}

fn set_ethtool_flag(iface: &str, cmd: u32, enabled: bool) -> io::Result<()> {
    if iface.len() >= libc::IFNAMSIZ {
        return Err(io::Error::from(io::ErrorKind::InvalidInput));
    }
    // SAFETY: `socket` takes three integers.
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    check(fd)?;
    // SAFETY: `fd` was just returned by `socket` and nothing else owns it.
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    let mut value = EthtoolValue {
        cmd,
        data: u32::from(enabled),
    };
    // SAFETY: `ifreq` is a C structure of integers, byte arrays and a pointer, for which all
    // zeroes is a valid value.
    let mut req: libc::ifreq = unsafe { std::mem::zeroed() };
    for (dst, src) in req.ifr_name.iter_mut().zip(iface.bytes()) {
        *dst = src as libc::c_char;
    }
    req.ifr_ifru.ifru_data = (&mut value as *mut EthtoolValue).cast();
    // SAFETY: `req` names an interface and points at `value`, an `ethtool_value` the kernel
    // reads. Both outlive the call.
    let rc = unsafe { libc::ioctl(fd.as_raw_fd(), libc::SIOCETHTOOL as _, &mut req) };
    if rc < 0 {
        let err = io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::EOPNOTSUPP) {
            return Err(err);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn attributes_are_padded_and_nests_cover_their_contents() {
        let mut m = Msg::new(libc::RTM_NEWLINK, 0);
        m.body(&ifinfo(0, 0, 0));
        let nest = m.nest(7);
        m.name(3, "lab0");
        m.attr(1, &[1, 2, 3, 4, 5, 6]);
        m.end(nest);
        let bytes = m.finish(9);
        assert_eq!(bytes.len() % 4, 0);
        assert_eq!(
            u32::from_ne_bytes(bytes[..4].try_into().unwrap()) as usize,
            bytes.len()
        );
        assert_eq!(u32::from_ne_bytes(bytes[8..12].try_into().unwrap()), 9);
        let nest = &bytes[HEADER + 16..];
        // The nest: its own header, a 9-byte name padded to 12, and a 10-byte address padded to 12.
        assert_eq!(u16::from_ne_bytes([nest[0], nest[1]]), 4 + 12 + 12);
        assert_eq!(u16::from_ne_bytes([nest[4], nest[5]]), 4 + 5);
        assert_eq!(&nest[8..13], b"lab0\0");
    }
}
