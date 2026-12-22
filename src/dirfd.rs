//! Shared descriptor-relative filesystem (`*at`) and advisory `flock` wrappers.
//!
//! Every entry-point in this module anchors operations to an open directory or file descriptor
//! ([`AsFd`]) and enforces `O_NOFOLLOW | O_CLOEXEC` on every [`openat`] call so callers cannot
//! accidentally omit symlink protection or leak descriptors across `exec`. Advisory lock helpers
//! retry transparently on `EINTR`.

use std::ffi::CStr;
use std::fs::File;
use std::io;
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, AsRawFd, FromRawFd};

/// Open `name` relative to `dir`, unconditionally enforcing `O_NOFOLLOW | O_CLOEXEC`.
pub(crate) fn openat(
    dir: impl AsFd,
    name: &CStr,
    flags: libc::c_int,
    mode: libc::c_uint,
) -> io::Result<File> {
    let dir_fd = dir.as_fd().as_raw_fd();
    // SAFETY: `dir_fd` is borrowed from a live descriptor, `name` is NUL-terminated, and `mode` is
    // passed through for any `O_CREAT` call.
    let fd = unsafe {
        libc::openat(
            dir_fd,
            name.as_ptr(),
            flags | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            mode,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `openat` returned a fresh descriptor owned exclusively here.
    Ok(unsafe { File::from_raw_fd(fd) })
}

/// Open a child directory `name` relative to `dir` with `O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`.
pub(crate) fn open_dir(dir: impl AsFd, name: &CStr) -> io::Result<File> {
    openat(dir, name, libc::O_RDONLY | libc::O_DIRECTORY, 0)
}

/// Create a child directory `name` relative to `dir` with `mode`. Never follows symlinks.
pub(crate) fn mkdirat(dir: impl AsFd, name: &CStr, mode: libc::mode_t) -> io::Result<()> {
    let dir_fd = dir.as_fd().as_raw_fd();
    // SAFETY: `dir_fd` is borrowed from a live directory descriptor and `name` is NUL-terminated.
    let rc = unsafe { libc::mkdirat(dir_fd, name.as_ptr(), mode) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Open child directory `name` relative to `dir`, creating it with `mode` if missing and
/// tolerating concurrent `AlreadyExists` races. Always opens with `O_DIRECTORY | O_NOFOLLOW`.
pub(crate) fn ensure_dir(dir: impl AsFd, name: &CStr, mode: libc::mode_t) -> io::Result<File> {
    let dir = dir.as_fd();
    match open_dir(dir, name) {
        Ok(child) => Ok(child),
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            match mkdirat(dir, name, mode) {
                Ok(()) => {}
                Err(mk_err) if mk_err.kind() == io::ErrorKind::AlreadyExists => {}
                Err(mk_err) => return Err(mk_err),
            }
            open_dir(dir, name)
        }
        Err(err) => Err(err),
    }
}

/// Inspect `name` relative to `dir` with `AT_SYMLINK_NOFOLLOW`.
pub(crate) fn fstatat_nofollow(dir: impl AsFd, name: &CStr) -> io::Result<libc::stat> {
    let dir_fd = dir.as_fd().as_raw_fd();
    let mut st = MaybeUninit::<libc::stat>::uninit();
    // SAFETY: `dir_fd` is borrowed from a live descriptor, `name` is NUL-terminated, and `st` is
    // valid writable storage for `libc::stat`.
    let rc = unsafe {
        libc::fstatat(
            dir_fd,
            name.as_ptr(),
            st.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fstatat` returned 0, so `st` is initialized.
    Ok(unsafe { st.assume_init() })
}

/// Whether a [`struct@libc::stat`] describes a symbolic link.
pub(crate) fn is_symlink_stat(st: &libc::stat) -> bool {
    (st.st_mode & libc::S_IFMT) == libc::S_IFLNK
}

/// Whether an [`openat`] / [`open_dir`] error indicates that `name` is a symbolic link.
///
/// Linux returns `ENOTDIR` (rather than `ELOOP`) when `O_DIRECTORY | O_NOFOLLOW` encounters a
/// symlink, so `ENOTDIR` is disambiguated via [`fstatat_nofollow`].
pub(crate) fn is_symlink_open_err(dir: impl AsFd, name: &CStr, err: &io::Error) -> bool {
    if err.raw_os_error() == Some(libc::ELOOP) {
        return true;
    }
    if err.raw_os_error() == Some(libc::ENOTDIR) {
        return fstatat_nofollow(dir, name).is_ok_and(|st| is_symlink_stat(&st));
    }
    false
}

/// Rename `old_name` in `old_dir` to `new_name` in `new_dir`. Never follows symlinks on either
/// final component.
pub(crate) fn renameat(
    old_dir: impl AsFd,
    old_name: &CStr,
    new_dir: impl AsFd,
    new_name: &CStr,
) -> io::Result<()> {
    let old_fd = old_dir.as_fd().as_raw_fd();
    let new_fd = new_dir.as_fd().as_raw_fd();
    // SAFETY: both directory descriptors are live and both names are NUL-terminated.
    let rc = unsafe { libc::renameat(old_fd, old_name.as_ptr(), new_fd, new_name.as_ptr()) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Unlink `name` relative to `dir` (pass `libc::AT_REMOVEDIR` for an empty directory, `0`
/// otherwise). Never follows symlinks.
pub(crate) fn unlinkat(dir: impl AsFd, name: &CStr, flags: libc::c_int) -> io::Result<()> {
    let dir_fd = dir.as_fd().as_raw_fd();
    // SAFETY: `dir_fd` is borrowed from a live directory descriptor and `name` is NUL-terminated.
    let rc = unsafe { libc::unlinkat(dir_fd, name.as_ptr(), flags) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn flock_retry(file: impl AsFd, operation: libc::c_int) -> io::Result<()> {
    let fd = file.as_fd().as_raw_fd();
    loop {
        // SAFETY: `fd` is borrowed from a live open descriptor for the duration of the syscall.
        if unsafe { libc::flock(fd, operation) } == 0 {
            return Ok(());
        }
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::Interrupted {
            continue;
        }
        return Err(err);
    }
}

/// Acquire a blocking exclusive advisory lock (`LOCK_EX`), retrying on `EINTR`.
pub(crate) fn flock_exclusive(file: impl AsFd) -> io::Result<()> {
    flock_retry(file, libc::LOCK_EX)
}

/// Acquire a blocking shared advisory lock (`LOCK_SH`), retrying on `EINTR`.
pub(crate) fn flock_shared(file: impl AsFd) -> io::Result<()> {
    flock_retry(file, libc::LOCK_SH)
}

/// Try to acquire an exclusive advisory lock without blocking (`LOCK_EX | LOCK_NB`), retrying on
/// `EINTR`. Returns `Ok(true)` if acquired, `Ok(false)` if another holder already holds a
/// conflicting lock (`EWOULDBLOCK`).
pub(crate) fn try_flock_exclusive(file: impl AsFd) -> io::Result<bool> {
    match flock_retry(file, libc::LOCK_EX | libc::LOCK_NB) {
        Ok(()) => Ok(true),
        Err(err) if err.kind() == io::ErrorKind::WouldBlock => Ok(false),
        Err(err) => Err(err),
    }
}

/// Best-effort release of an advisory lock (`LOCK_UN`), retrying on `EINTR`. Intended for `Drop`
/// guards before closing the descriptor.
pub(crate) fn flock_unlock(file: impl AsFd) {
    let _ = flock_retry(file, libc::LOCK_UN);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::os::unix::fs::symlink;

    #[test]
    fn openat_refuses_symlinks_and_sets_cloexec() {
        let tmp = tempfile::tempdir().expect("tempdir");
        std::fs::write(tmp.path().join("real.txt"), b"hello").expect("write real");
        symlink("real.txt", tmp.path().join("link.txt")).expect("symlink");

        let dir = File::open(tmp.path()).expect("open dir");
        let mut f = openat(&dir, c"real.txt", libc::O_RDONLY | libc::O_NONBLOCK, 0)
            .expect("open regular file");
        // Verify O_CLOEXEC was applied unconditionally.
        // SAFETY: `f` is a live file descriptor; `F_GETFD` takes no additional arguments.
        let fd_flags = unsafe { libc::fcntl(f.as_raw_fd(), libc::F_GETFD) };
        assert!(fd_flags >= 0, "fcntl(F_GETFD) failed");
        assert_ne!(fd_flags & libc::FD_CLOEXEC, 0, "FD_CLOEXEC must be set");

        let mut buf = String::new();
        f.read_to_string(&mut buf).expect("read");
        assert_eq!(buf, "hello");

        let err = openat(&dir, c"link.txt", libc::O_RDONLY | libc::O_NONBLOCK, 0)
            .expect_err("symlink must be refused");
        assert!(is_symlink_open_err(&dir, c"link.txt", &err));
    }

    #[test]
    fn ensure_dir_creates_reopens_and_refuses_symlink() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let root = File::open(tmp.path()).expect("open root");

        let sub1 = ensure_dir(&root, c"child", 0o700).expect("create child");
        let sub2 = ensure_dir(&root, c"child", 0o700).expect("reopen child");
        assert!(sub1.metadata().expect("meta1").is_dir());
        assert!(sub2.metadata().expect("meta2").is_dir());

        symlink("child", tmp.path().join("child_link")).expect("symlink dir");
        let err =
            ensure_dir(&root, c"child_link", 0o700).expect_err("symlink directory must be refused");
        assert!(
            is_symlink_open_err(&root, c"child_link", &err),
            "expected symlink open error, got {err:?}"
        );
    }

    #[test]
    fn fstatat_nofollow_distinguishes_regular_and_symlink() {
        let tmp = tempfile::tempdir().expect("tempdir");
        std::fs::write(tmp.path().join("target"), b"data").expect("write");
        symlink("target", tmp.path().join("sym")).expect("symlink");
        let dir = File::open(tmp.path()).expect("open dir");

        let reg_st = fstatat_nofollow(&dir, c"target").expect("stat regular");
        assert!(!is_symlink_stat(&reg_st));
        assert_eq!(reg_st.st_mode & libc::S_IFMT, libc::S_IFREG);

        let sym_st = fstatat_nofollow(&dir, c"sym").expect("stat symlink");
        assert!(is_symlink_stat(&sym_st));
    }

    #[test]
    fn renameat_and_unlinkat_operate_relative_to_dirfd() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let dir = File::open(tmp.path()).expect("open dir");

        let mut f = openat(
            &dir,
            c"tmp.part",
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
            0o600,
        )
        .expect("create temp");
        f.write_all(b"payload").expect("write");
        drop(f);

        renameat(&dir, c"tmp.part", &dir, c"final.txt").expect("renameat");
        assert!(!tmp.path().join("tmp.part").exists());
        assert_eq!(
            std::fs::read(tmp.path().join("final.txt")).expect("read"),
            b"payload"
        );

        unlinkat(&dir, c"final.txt", 0).expect("unlinkat file");
        assert!(!tmp.path().join("final.txt").exists());

        mkdirat(&dir, c"empty_sub", 0o700).expect("mkdirat");
        unlinkat(&dir, c"empty_sub", libc::AT_REMOVEDIR).expect("unlinkat dir");
        assert!(!tmp.path().join("empty_sub").exists());
    }

    #[test]
    fn flock_exclusive_shared_try_and_unlock() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let lock_path = tmp.path().join("lock");
        let fd1 = std::fs::OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&lock_path)
            .expect("open fd1");
        let fd2 = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&lock_path)
            .expect("open fd2");

        assert!(try_flock_exclusive(&fd1).expect("try_lock fd1"));
        assert!(!try_flock_exclusive(&fd2).expect("contended try_lock fd2"));

        flock_unlock(&fd1);
        flock_shared(&fd2).expect("shared lock fd2");
        assert!(!try_flock_exclusive(&fd1).expect("exclusive blocked by shared"));

        flock_unlock(&fd2);
        flock_exclusive(&fd1).expect("exclusive lock fd1");
        flock_unlock(&fd1);
    }
}
