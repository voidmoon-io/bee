//! The raw socket: whole Ethernet frames out of and in from one interface.
//!
//! A sent frame goes out byte for byte. A received frame is what the kernel hands a packet
//! socket, which differs from the wire in one way: the kernel has already removed an outer VLAN
//! tag and kept it as metadata, and this module does not put it back.

use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::time::Duration;

use super::sys::check;

/// A frame read from the interface.
pub(super) struct Captured {
    /// How many bytes were written to the buffer.
    pub(super) len: usize,
    /// The frame's length on the wire, which is more than `len` if the buffer was too small.
    pub(super) wire_len: usize,
    /// Whether this is a frame the interface sent: one of ours, seen on its way out.
    pub(super) outgoing: bool,
}

pub(super) struct PacketSocket {
    fd: OwnedFd,
}

impl PacketSocket {
    /// A packet socket bound to one interface of the namespace this process is in.
    pub(super) fn open(ifindex: u32) -> io::Result<Self> {
        // Protocol 0: the socket receives nothing until it is bound, so no frame from another
        // interface is ever queued on it.
        // SAFETY: `socket` takes three integers.
        let fd = unsafe { libc::socket(libc::AF_PACKET, libc::SOCK_RAW | libc::SOCK_CLOEXEC, 0) };
        check(fd)?;
        // SAFETY: `fd` was just returned by `socket` and nothing else owns it.
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        let addr = libc::sockaddr_ll {
            sll_family: libc::AF_PACKET as libc::c_ushort,
            sll_protocol: (libc::ETH_P_ALL as u16).to_be(),
            sll_ifindex: ifindex as libc::c_int,
            sll_hatype: 0,
            sll_pkttype: 0,
            sll_halen: 0,
            sll_addr: [0; 8],
        };
        // SAFETY: `addr` is a `sockaddr_ll` and the length passed is its size.
        check(unsafe {
            libc::bind(
                fd.as_raw_fd(),
                (&addr as *const libc::sockaddr_ll).cast(),
                std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t,
            )
        })?;
        Ok(PacketSocket { fd })
    }

    /// Put one frame on the interface, exactly as given.
    pub(super) fn send(&self, frame: &[u8]) -> io::Result<()> {
        // SAFETY: `frame` is valid for `frame.len()` bytes for the length of the call.
        let n = unsafe { libc::send(self.fd.as_raw_fd(), frame.as_ptr().cast(), frame.len(), 0) };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// The next frame on the interface, or `None` if there is none within `timeout`.
    pub(super) fn recv(&self, buf: &mut [u8], timeout: Duration) -> io::Result<Option<Captured>> {
        let mut poll = libc::pollfd {
            fd: self.fd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // Round up, so a wait shorter than a millisecond is still a wait.
        let ms = timeout.as_micros().div_ceil(1000).min(i32::MAX as u128) as libc::c_int;
        // SAFETY: `poll` is one `pollfd` and the count passed is 1.
        let ready = unsafe { libc::poll(&mut poll, 1, ms) };
        if ready < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                return Ok(None);
            }
            return Err(err);
        }
        if ready == 0 {
            return Ok(None);
        }
        let mut from = libc::sockaddr_ll {
            sll_family: 0,
            sll_protocol: 0,
            sll_ifindex: 0,
            sll_hatype: 0,
            sll_pkttype: 0,
            sll_halen: 0,
            sll_addr: [0; 8],
        };
        let mut from_len = std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t;
        // `MSG_TRUNC` makes the return value the frame's real length even when it didn't fit.
        // SAFETY: `buf` is valid for writes of `buf.len()` bytes, and `from` is a `sockaddr_ll`
        // of the length passed in `from_len`.
        let n = unsafe {
            libc::recvfrom(
                self.fd.as_raw_fd(),
                buf.as_mut_ptr().cast(),
                buf.len(),
                libc::MSG_TRUNC | libc::MSG_DONTWAIT,
                (&mut from as *mut libc::sockaddr_ll).cast(),
                &mut from_len,
            )
        };
        if n < 0 {
            let err = io::Error::last_os_error();
            return match err.kind() {
                io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted => Ok(None),
                _ => Err(err),
            };
        }
        let wire_len = n as usize;
        Ok(Some(Captured {
            len: wire_len.min(buf.len()),
            wire_len,
            outgoing: from.sll_pkttype == libc::PACKET_OUTGOING,
        }))
    }
}
