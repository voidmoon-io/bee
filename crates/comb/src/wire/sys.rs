//! The system calls behind a lab: namespaces, capabilities and descriptor hygiene.
//!
//! The functions marked "between fork and exec" make only async-signal-safe calls and do not
//! allocate, so they can run in a `pre_exec` hook of a threaded parent.

use std::ffi::CStr;
use std::io;
use std::os::fd::{AsRawFd, BorrowedFd, RawFd};

/// `prctl` and `syscall` are variadic, and read each argument as a long.
const NONE: libc::c_ulong = 0;
const ONE: libc::c_ulong = 1;

pub(super) fn check(rc: libc::c_int) -> io::Result<()> {
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// `0 <id> 1\n`: map one outside id to root inside. Written into `buf` so nothing is allocated.
fn id_map(id: u32, buf: &mut [u8; 16]) -> &[u8] {
    let mut digits = [0u8; 10];
    let mut n = 0;
    let mut rest = id;
    loop {
        digits[n] = b'0' + (rest % 10) as u8;
        n += 1;
        rest /= 10;
        if rest == 0 {
            break;
        }
    }
    let mut len = 0;
    let mut push = |b: u8| {
        buf[len] = b;
        len += 1;
    };
    push(b'0');
    push(b' ');
    for d in digits[..n].iter().rev() {
        push(*d);
    }
    push(b' ');
    push(b'1');
    push(b'\n');
    &buf[..len]
}

/// Write all of `data` to an existing file. Between fork and exec.
fn write_file(path: &CStr, data: &[u8]) -> io::Result<()> {
    // SAFETY: `path` is a NUL-terminated string that outlives the call.
    let fd = unsafe { libc::open(path.as_ptr(), libc::O_WRONLY | libc::O_CLOEXEC) };
    check(fd)?;
    // SAFETY: `data` is valid for `data.len()` bytes and `fd` was just opened.
    let n = unsafe { libc::write(fd, data.as_ptr().cast(), data.len()) };
    let result = if n < 0 {
        Err(io::Error::last_os_error())
    } else if n as usize != data.len() {
        Err(io::Error::from_raw_os_error(libc::EIO))
    } else {
        Ok(())
    };
    // SAFETY: `fd` is open and owned here, and is not used again.
    unsafe { libc::close(fd) };
    result
}

/// Move the calling process into a new user namespace, as its root, and a new network namespace
/// owned by it. Between fork and exec.
pub(super) fn new_lab_namespaces() -> io::Result<()> {
    // The effective ids: they are what the kernel checks a one-line id map against.
    // SAFETY: `geteuid` has no preconditions and cannot fail.
    let uid = unsafe { libc::geteuid() };
    // SAFETY: `getegid` has no preconditions and cannot fail.
    let gid = unsafe { libc::getegid() };
    // SAFETY: `PR_GET_DUMPABLE` takes no pointers.
    let dumpable = unsafe { libc::prctl(libc::PR_GET_DUMPABLE, NONE, NONE, NONE, NONE) };
    // SAFETY: `unshare` takes flags only. The child is single-threaded here, as a new user
    // namespace requires.
    check(unsafe { libc::unshare(libc::CLONE_NEWUSER | libc::CLONE_NEWNET) })?;
    // A process that is not dumpable cannot open its own id maps.
    // SAFETY: `PR_SET_DUMPABLE` takes no pointers.
    check(unsafe { libc::prctl(libc::PR_SET_DUMPABLE, ONE, NONE, NONE, NONE) })?;
    let mut buf = [0u8; 16];
    write_file(c"/proc/self/setgroups", b"deny")?;
    write_file(c"/proc/self/uid_map", id_map(uid, &mut buf))?;
    write_file(c"/proc/self/gid_map", id_map(gid, &mut buf))?;
    if dumpable == 0 {
        // SAFETY: `PR_SET_DUMPABLE` takes no pointers.
        check(unsafe { libc::prctl(libc::PR_SET_DUMPABLE, NONE, NONE, NONE, NONE) })?;
    }
    Ok(())
}

/// Join a lab's user namespace and then its network namespace. Between fork and exec.
pub(super) fn join_lab_namespaces(user: RawFd, net: RawFd) -> io::Result<()> {
    // SAFETY: `user` is an open namespace descriptor held by the parent across the fork.
    check(unsafe { libc::setns(user, libc::CLONE_NEWUSER) })?;
    // SAFETY: `net` is an open namespace descriptor held by the parent across the fork.
    check(unsafe { libc::setns(net, libc::CLONE_NEWNET) })
}

/// Move the calling thread into a new network namespace.
pub(super) fn new_netns() -> io::Result<()> {
    // SAFETY: `unshare` takes flags only.
    check(unsafe { libc::unshare(libc::CLONE_NEWNET) })
}

/// Move the calling thread into the network namespace `fd` refers to.
pub(super) fn enter_netns(fd: BorrowedFd<'_>) -> io::Result<()> {
    // SAFETY: `fd` is an open descriptor for the length of the call.
    check(unsafe { libc::setns(fd.as_raw_fd(), libc::CLONE_NEWNET) })
}

/// A descriptor for the network namespace this process is in.
pub(super) fn current_netns() -> io::Result<std::fs::File> {
    std::fs::File::open("/proc/self/ns/net")
}

/// The inode that identifies the network namespace this process is in.
pub(super) fn netns_ino() -> io::Result<u64> {
    use std::os::unix::fs::MetadataExt;
    Ok(std::fs::metadata("/proc/self/ns/net")?.ino())
}

/// The interfaces in this process's network namespace.
pub(super) fn interfaces() -> io::Result<Vec<String>> {
    // `/proc/net` follows the reader's namespace. `/sys/class/net` follows the mount's.
    let text = std::fs::read_to_string("/proc/net/dev")?;
    Ok(text
        .lines()
        .skip(2)
        .filter_map(|line| line.split_once(':'))
        .map(|(name, _)| name.trim().to_string())
        .collect())
}

/// The index of an interface in this process's network namespace.
pub(super) fn if_index(name: &str) -> io::Result<u32> {
    let c =
        std::ffi::CString::new(name).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    // SAFETY: `c` is a NUL-terminated string that outlives the call.
    match unsafe { libc::if_nametoindex(c.as_ptr()) } {
        0 => Err(io::Error::last_os_error()),
        index => Ok(index),
    }
}

/// Close every descriptor except stdin, stdout and stderr.
pub(super) fn close_inherited() -> io::Result<()> {
    // SAFETY: `close_range` takes three integers. Nothing in this process owns a descriptor above
    // 2 yet: the caller runs this before it opens anything.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_close_range,
            3 as libc::c_ulong,
            libc::c_ulong::from(u32::MAX),
            NONE,
        )
    };
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// `CAP_NET_RAW`, the one capability a wire worker keeps.
pub(super) const CAP_NET_RAW: u32 = 13;

#[repr(C)]
struct CapHeader {
    version: u32,
    pid: libc::c_int,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct CapData {
    effective: u32,
    permitted: u32,
    inheritable: u32,
}

/// How many threads this process has.
pub(super) fn threads() -> io::Result<usize> {
    Ok(std::fs::read_dir("/proc/self/task")?.count())
}

/// Stop a process that has no rights over this one's user namespace from reading its memory and
/// descriptors, or attaching to it, even when both run as the same user. In a lab that is the
/// confined worker looking at the holder. It does not stop the user's processes outside the lab:
/// they own the lab's user namespace, and the kernel lets an owner in regardless.
pub(super) fn hide_from_peers() -> io::Result<()> {
    // SAFETY: `PR_SET_DUMPABLE` takes no pointers.
    check(unsafe { libc::prctl(libc::PR_SET_DUMPABLE, NONE, NONE, NONE, NONE) })
}

/// Give up every capability except `keep` (a capability below 32, or none), for good: the
/// bounding set is emptied of the others and no later exec can add any.
///
/// The kernel keeps capabilities per thread, so this refuses to run in a process that has more
/// than one: the other threads would keep everything.
pub(super) fn keep_only_capability(keep: Option<u32>) -> io::Result<()> {
    const LINUX_CAPABILITY_VERSION_3: u32 = 0x2008_0522;
    if keep.is_some_and(|cap| cap >= 32) {
        return Err(io::Error::from(io::ErrorKind::InvalidInput));
    }
    let threads = threads()?;
    if threads != 1 {
        return Err(io::Error::other(format!(
            "{threads} threads are running, and only this one would lose its capabilities"
        )));
    }
    // SAFETY: `PR_SET_NO_NEW_PRIVS` takes no pointers.
    check(unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, ONE, NONE, NONE, NONE) })?;
    for cap in 0..64u32 {
        if Some(cap) == keep {
            continue;
        }
        let number = libc::c_ulong::from(cap);
        // SAFETY: `PR_CAPBSET_DROP` takes a capability number and no pointers.
        if unsafe { libc::prctl(libc::PR_CAPBSET_DROP, number, NONE, NONE, NONE) } < 0 {
            let err = io::Error::last_os_error();
            // The first number past the kernel's last capability.
            if err.raw_os_error() == Some(libc::EINVAL) {
                break;
            }
            return Err(err);
        }
    }
    let header = CapHeader {
        version: LINUX_CAPABILITY_VERSION_3,
        pid: 0,
    };
    let kept = keep.map_or(0, |cap| 1 << cap);
    let mut data = [CapData {
        effective: 0,
        permitted: 0,
        inheritable: 0,
    }; 2];
    data[0].effective = kept;
    data[0].permitted = kept;
    // SAFETY: `header` and `data` are the structures `capset` reads for version 3: one header
    // and two data records, both alive for the call.
    let rc = unsafe { libc::syscall(libc::SYS_capset, &header, data.as_ptr()) };
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn id_maps_are_one_id_to_root() {
        let mut buf = [0u8; 16];
        assert_eq!(id_map(0, &mut buf), b"0 0 1\n");
        assert_eq!(id_map(1000, &mut buf), b"0 1000 1\n");
        assert_eq!(id_map(u32::MAX, &mut buf), b"0 4294967295 1\n");
    }
}
