//! Shared descriptor-relative filesystem (`*at`) and advisory `flock` wrappers.
//!
//! Every entry-point in this module anchors operations to an open directory or file descriptor
//! ([`AsFd`]) and enforces `O_NOFOLLOW | O_CLOEXEC` on every [`openat`] call so callers cannot
//! accidentally omit symlink protection or leak descriptors across `exec`. Advisory lock helpers
//! retry transparently on `EINTR`.

use std::ffi::{CStr, CString};
use std::fs::File;
use std::io::{self, Read, Write};
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, AsRawFd, FromRawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path};
use std::sync::atomic::{AtomicU64, Ordering};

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

/// Walk `path` component-by-component from `/` (if absolute) or `.` (if relative), creating
/// missing directories with `mode` and refusing `..` traversal or any symlink component.
///
/// Returns an open directory descriptor pinned to the final directory inode.
pub(crate) fn ensure_dir_path(path: &Path, mode: libc::mode_t) -> io::Result<File> {
    if path.as_os_str().is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "directory path cannot be empty",
        ));
    }
    let mut dir = File::open(if path.is_absolute() {
        Path::new("/")
    } else {
        Path::new(".")
    })?;
    for component in path.components() {
        let name = match component {
            Component::RootDir | Component::CurDir => continue,
            Component::Normal(name) => CString::new(name.as_bytes()).map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "directory component contains NUL byte",
                )
            })?,
            Component::ParentDir | Component::Prefix(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "directory path cannot contain parent traversal",
                ));
            }
        };
        match ensure_dir(&dir, &name, mode) {
            Ok(child) => dir = child,
            Err(err) if is_symlink_open_err(&dir, &name, &err) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "refusing symlink directory component '{}'",
                        name.to_string_lossy()
                    ),
                ));
            }
            Err(err) => return Err(err),
        }
    }
    Ok(dir)
}

fn validate_single_name(name: &CStr) -> io::Result<()> {
    let bytes = name.to_bytes();
    if bytes.is_empty() || bytes == b"." || bytes == b".." || bytes.contains(&b'/') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "entry name must be a single path component",
        ));
    }
    Ok(())
}

/// Atomically write `bytes` to `name` inside `dir` with permissions `mode`.
///
/// Refuses to overwrite an existing symlink, non-regular file (FIFO, socket, device, directory),
/// or hardlinked file (`nlink != 1`). Writes to a unique `O_CREAT | O_EXCL | O_NOFOLLOW |
/// O_CLOEXEC | O_NONBLOCK` temporary file in `dir`, fsyncs it, atomically renames it into place
/// via [`renameat`], and fsyncs `dir`.
pub(crate) fn write_file_atomic(
    dir: &File,
    name: &CStr,
    bytes: &[u8],
    mode: libc::c_uint,
) -> io::Result<()> {
    static NEXT_TEMP: AtomicU64 = AtomicU64::new(0);
    validate_single_name(name)?;

    match fstatat_nofollow(dir, name) {
        Ok(st) => {
            if is_symlink_stat(&st) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("refusing to overwrite symlink '{}'", name.to_string_lossy()),
                ));
            }
            if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "refusing to overwrite non-regular file '{}'",
                        name.to_string_lossy()
                    ),
                ));
            }
            if st.st_nlink != 1 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "refusing to overwrite hardlinked file '{}'",
                        name.to_string_lossy()
                    ),
                ));
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(err),
    }

    let pid = std::process::id();
    let stem = name.to_string_lossy();
    let mut temp = None;
    for _ in 0..32 {
        let seq = NEXT_TEMP.fetch_add(1, Ordering::Relaxed);
        let tmp_name = CString::new(format!(".{stem}.{pid}.{seq}.tmp")).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "temporary filename contains NUL byte",
            )
        })?;
        match openat(
            dir,
            &tmp_name,
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NONBLOCK,
            mode,
        ) {
            Ok(file) => {
                temp = Some((tmp_name, file));
                break;
            }
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(err),
        }
    }
    let Some((tmp_name, mut tmp_file)) = temp else {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "atomic write temporary filenames exhausted",
        ));
    };

    let result = (|| {
        tmp_file.write_all(bytes)?;
        tmp_file.sync_all()?;
        drop(tmp_file);
        renameat(dir, &tmp_name, dir, name)?;
        dir.sync_all()
    })();
    if result.is_err() {
        let _ = unlinkat(dir, &tmp_name, 0);
    }
    result
}

/// Read a regular, single-link file `name` inside `dir`, capped at `max_bytes`.
///
/// Opens with `O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK`, rejecting symlinks, FIFOs,
/// directories, devices, hardlinked files (`nlink != 1`), and files larger than `max_bytes`.
pub(crate) fn read_regular_bounded(dir: &File, name: &CStr, max_bytes: u64) -> io::Result<Vec<u8>> {
    validate_single_name(name)?;
    let file = match openat(dir, name, libc::O_RDONLY | libc::O_NONBLOCK, 0) {
        Ok(file) => file,
        Err(err) if is_symlink_open_err(dir, name, &err) => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("refusing to read symlink '{}'", name.to_string_lossy()),
            ));
        }
        Err(err) => return Err(err),
    };
    let meta = file.metadata()?;
    if !meta.is_file() || meta.nlink() != 1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "refusing to read non-regular or hardlinked file '{}'",
                name.to_string_lossy()
            ),
        ));
    }
    if meta.len() > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "file '{}' exceeds {max_bytes}-byte limit",
                name.to_string_lossy()
            ),
        ));
    }
    let mut bytes = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "file '{}' exceeds {max_bytes}-byte limit",
                name.to_string_lossy()
            ),
        ));
    }
    Ok(bytes)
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

    #[test]
    fn ensure_dir_path_refuses_symlinks_and_parent_traversal() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let outside = tmp.path().join("outside");
        std::fs::create_dir(&outside).expect("mkdir outside");
        let sym = tmp.path().join("sym");
        symlink(&outside, &sym).expect("symlink");

        let err = ensure_dir_path(&sym.join("nested"), 0o700)
            .expect_err("symlinked ancestor must be refused");
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(!outside.join("nested").exists());

        let err = ensure_dir_path(&tmp.path().join("a/../b"), 0o700)
            .expect_err("parent traversal must be refused");
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);

        let created = tmp.path().join("nested").join("leaf");
        let fd = ensure_dir_path(&created, 0o700).expect("ensure nested dir");
        assert!(fd.metadata().expect("meta").is_dir());
    }

    #[test]
    fn write_file_atomic_and_read_regular_bounded_refuse_symlinks_hardlinks_fifos_and_oversize() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempfile::tempdir().expect("tempdir");
        let dir = ensure_dir_path(tmp.path(), 0o700).expect("dir");

        // Regular atomic write + bounded read round-trip.
        write_file_atomic(&dir, c"ok.txt", b"hello", 0o600).expect("write ok");
        assert_eq!(
            std::fs::metadata(tmp.path().join("ok.txt"))
                .expect("meta")
                .permissions()
                .mode()
                & 0o077,
            0
        );
        assert_eq!(read_regular_bounded(&dir, c"ok.txt", 16).unwrap(), b"hello");

        // Oversized read rejected with InvalidData.
        let err = read_regular_bounded(&dir, c"ok.txt", 4).expect_err("oversize must fail");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);

        // Symlink refused on both read and write without touching target.
        let secret = tmp.path().join("secret.txt");
        std::fs::write(&secret, b"KEEP").expect("write secret");
        symlink(&secret, tmp.path().join("sym.txt")).expect("symlink");
        assert_eq!(
            write_file_atomic(&dir, c"sym.txt", b"overwrite", 0o600)
                .expect_err("symlink write")
                .kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            read_regular_bounded(&dir, c"sym.txt", 64)
                .expect_err("symlink read")
                .kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(std::fs::read(&secret).unwrap(), b"KEEP");

        // Hardlink refused on both read and write.
        std::fs::hard_link(&secret, tmp.path().join("hl.txt")).expect("hardlink");
        assert_eq!(
            write_file_atomic(&dir, c"hl.txt", b"overwrite", 0o600)
                .expect_err("hardlink write")
                .kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            read_regular_bounded(&dir, c"hl.txt", 64)
                .expect_err("hardlink read")
                .kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(std::fs::read(&secret).unwrap(), b"KEEP");

        // FIFO refused immediately without blocking on both read and write.
        let fifo_path = tmp.path().join("pipe.fifo");
        let fifo_cstr = CString::new(fifo_path.as_os_str().as_bytes()).expect("cstr");
        // SAFETY: `fifo_cstr` is a valid NUL-terminated path for `mkfifo`.
        assert_eq!(unsafe { libc::mkfifo(fifo_cstr.as_ptr(), 0o600) }, 0);
        assert_eq!(
            write_file_atomic(&dir, c"pipe.fifo", b"x", 0o600)
                .expect_err("fifo write")
                .kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            read_regular_bounded(&dir, c"pipe.fifo", 64)
                .expect_err("fifo read")
                .kind(),
            io::ErrorKind::InvalidInput
        );
    }
}
