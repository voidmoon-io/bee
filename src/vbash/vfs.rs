//! Scoped read-only `/workspace` filesystem backend for `bee bashkit-worker`.
//!
//! Runs *inside* the scope-joined `bee bashkit-worker` child process so every host `open`,
//! `read_dir`, and `stat` is mediated by the kernel LSM (`file_open` policy) when enforcing,
//! while adding user-space defense in depth:
//! - Lexical path normalization rejecting `..` escapes above the workspace root.
//! - Canonical symlink containment rejecting repository symlinks whose targets resolve outside
//!   the workspace root.
//! - Pre-allocation file-size and directory-entry bounds preventing OOM from huge files or trees.
//! - Actionable read-only errors on every mutating call pointing the model to `/scratch`, `/tmp`,
//!   or `edit_file` / `write_file` / `ensure_line`.

use std::io::{Error as IoError, ErrorKind, Read};
use std::path::{Component, Path, PathBuf};
use std::time::SystemTime as StdSystemTime;

use bashkit::{async_trait, DirEntry, FileSystem, FileSystemExt, FileType, Metadata};

/// Maximum single host file readable through `/workspace` inside virtual Bash (`16 MiB`).
pub const MAX_WORKSPACE_FILE_BYTES: u64 = 16 * 1024 * 1024;
/// Maximum directory entries returned for a single directory under `/workspace`.
pub const MAX_WORKSPACE_DIR_ENTRIES: usize = 10_000;

pub const READONLY_WORKSPACE_HINT: &str = "/workspace is read-only in virtual bash; write \
    intermediate files to /scratch or /tmp, or use edit_file, write_file, or ensure_line to \
    modify workspace files";

pub struct ReadOnlyWorkspaceFs {
    canonical_root: PathBuf,
}

impl ReadOnlyWorkspaceFs {
    pub fn new(root: PathBuf) -> std::io::Result<Self> {
        let canonical_root = std::fs::canonicalize(&root)?;
        Ok(Self { canonical_root })
    }

    fn readonly_err() -> bashkit::Error {
        IoError::new(ErrorKind::PermissionDenied, READONLY_WORKSPACE_HINT).into()
    }

    /// Normalize a mount-relative VFS path under `self.canonical_root`, rejecting `..` escapes and
    /// NUL bytes without touching the disk yet.
    fn resolve_lexical(&self, vfs_path: &Path) -> bashkit::Result<PathBuf> {
        let raw_lossy = vfs_path.to_string_lossy();
        if raw_lossy.contains('\0') {
            return Err(IoError::new(ErrorKind::InvalidInput, "path contains NUL byte").into());
        }
        let mut parts: Vec<std::ffi::OsString> = Vec::new();
        for comp in vfs_path.components() {
            match comp {
                Component::RootDir | Component::CurDir => {}
                Component::Prefix(_) => {
                    return Err(IoError::new(
                        ErrorKind::PermissionDenied,
                        "path prefix outside /workspace is not permitted",
                    )
                    .into());
                }
                Component::ParentDir => {
                    if parts.pop().is_none() {
                        return Err(IoError::new(
                            ErrorKind::PermissionDenied,
                            "path escapes /workspace mount",
                        )
                        .into());
                    }
                }
                Component::Normal(seg) => parts.push(seg.to_os_string()),
            }
        }
        let mut candidate = self.canonical_root.clone();
        for seg in parts {
            candidate.push(seg);
        }
        Ok(candidate)
    }

    /// Verify that the parent directory of `lexical` resolves inside `self.canonical_root`
    /// without traversing an escaping intermediate symlink.
    fn ensure_parent_contained(&self, lexical: &Path) -> bashkit::Result<()> {
        if lexical == self.canonical_root {
            return Ok(());
        }
        if let Some(parent) = lexical.parent() {
            if parent != self.canonical_root && !parent.as_os_str().is_empty() {
                let canon_parent = std::fs::canonicalize(parent)?;
                if !canon_parent.starts_with(&self.canonical_root) {
                    return Err(IoError::new(
                        ErrorKind::PermissionDenied,
                        "path parent escapes /workspace root",
                    )
                    .into());
                }
            }
        }
        Ok(())
    }

    /// Resolve `vfs_path` and verify that following any symlinks keeps the target inside
    /// `self.canonical_root`.
    fn resolve_contained(&self, vfs_path: &Path) -> bashkit::Result<PathBuf> {
        let lexical = self.resolve_lexical(vfs_path)?;
        self.ensure_parent_contained(&lexical)?;
        // Probe `symlink_metadata` first so missing paths return `NotFound` cleanly and kernel
        // `EACCES` denials surface verbatim.
        let _ = std::fs::symlink_metadata(&lexical)?;
        let resolved = std::fs::canonicalize(&lexical)?;
        if !resolved.starts_with(&self.canonical_root) {
            return Err(IoError::new(
                ErrorKind::PermissionDenied,
                "symlink target escapes /workspace root",
            )
            .into());
        }
        Ok(resolved)
    }
}

fn to_bashkit_metadata(meta: &std::fs::Metadata) -> Metadata {
    let ft = meta.file_type();
    let file_type = if ft.is_dir() {
        FileType::Directory
    } else if ft.is_symlink() {
        FileType::Symlink
    } else {
        FileType::File
    };
    let mode = if file_type.is_dir() { 0o555 } else { 0o444 };
    let modified = meta
        .modified()
        .ok()
        .and_then(convert_time)
        .unwrap_or_else(bashkit::time::SystemTime::now);
    let created = meta
        .created()
        .ok()
        .and_then(convert_time)
        .unwrap_or(modified);
    Metadata {
        file_type,
        size: if file_type.is_dir() { 0 } else { meta.len() },
        mode,
        uid: 1000,
        gid: 1000,
        modified,
        created,
    }
}

fn convert_time(t: StdSystemTime) -> Option<bashkit::time::SystemTime> {
    let dur = t.duration_since(StdSystemTime::UNIX_EPOCH).ok()?;
    bashkit::time::SystemTime::UNIX_EPOCH.checked_add(dur)
}

#[async_trait]
impl FileSystemExt for ReadOnlyWorkspaceFs {
    fn backend_kind(&self) -> &'static str {
        "bee-readonly-workspace"
    }
}

#[async_trait]
impl FileSystem for ReadOnlyWorkspaceFs {
    async fn read_file(&self, path: &Path) -> bashkit::Result<Vec<u8>> {
        let resolved = self.resolve_contained(path)?;
        // Check file type before opening so a FIFO (named pipe) or socket inside `/workspace`
        // cannot block `open(2)`.
        let pre_meta = std::fs::symlink_metadata(&resolved)?;
        if pre_meta.is_dir() {
            return Err(IoError::other("is a directory").into());
        }
        if !pre_meta.is_file() {
            return Err(IoError::new(
                ErrorKind::PermissionDenied,
                "cannot read non-regular file under /workspace",
            )
            .into());
        }
        let file = {
            let mut opts = std::fs::OpenOptions::new();
            opts.read(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW);
            }
            opts.open(&resolved)?
        };
        let meta = file.metadata()?;
        if meta.is_dir() {
            return Err(IoError::other("is a directory").into());
        }
        if !meta.is_file() {
            return Err(IoError::new(
                ErrorKind::PermissionDenied,
                "cannot read non-regular file under /workspace",
            )
            .into());
        }
        if meta.len() > MAX_WORKSPACE_FILE_BYTES {
            return Err(IoError::other(format!(
                "file exceeds {} MiB virtual bash read cap",
                MAX_WORKSPACE_FILE_BYTES / (1024 * 1024)
            ))
            .into());
        }
        let cap = usize::try_from(meta.len().min(MAX_WORKSPACE_FILE_BYTES)).unwrap_or(0);
        let mut buf = Vec::with_capacity(cap);
        file.take(MAX_WORKSPACE_FILE_BYTES + 1)
            .read_to_end(&mut buf)?;
        if buf.len() as u64 > MAX_WORKSPACE_FILE_BYTES {
            return Err(IoError::other(format!(
                "file exceeds {} MiB virtual bash read cap",
                MAX_WORKSPACE_FILE_BYTES / (1024 * 1024)
            ))
            .into());
        }
        Ok(buf)
    }

    async fn write_file(&self, _path: &Path, _content: &[u8]) -> bashkit::Result<()> {
        Err(Self::readonly_err())
    }

    async fn append_file(&self, _path: &Path, _content: &[u8]) -> bashkit::Result<()> {
        Err(Self::readonly_err())
    }

    async fn mkdir(&self, _path: &Path, _recursive: bool) -> bashkit::Result<()> {
        Err(Self::readonly_err())
    }

    async fn remove(&self, _path: &Path, _recursive: bool) -> bashkit::Result<()> {
        Err(Self::readonly_err())
    }

    async fn stat(&self, path: &Path) -> bashkit::Result<Metadata> {
        let resolved = self.resolve_contained(path)?;
        let meta = std::fs::metadata(&resolved)?;
        Ok(to_bashkit_metadata(&meta))
    }

    async fn lstat(&self, path: &Path) -> bashkit::Result<Metadata> {
        let lexical = self.resolve_lexical(path)?;
        self.ensure_parent_contained(&lexical)?;
        let meta = std::fs::symlink_metadata(&lexical)?;
        Ok(to_bashkit_metadata(&meta))
    }

    async fn read_dir(&self, path: &Path) -> bashkit::Result<Vec<DirEntry>> {
        self.read_dir_limited(path, MAX_WORKSPACE_DIR_ENTRIES).await
    }

    async fn read_dir_limited(
        &self,
        path: &Path,
        max_entries: usize,
    ) -> bashkit::Result<Vec<DirEntry>> {
        let resolved = self.resolve_contained(path)?;
        let meta = std::fs::metadata(&resolved)?;
        if !meta.is_dir() {
            return Err(IoError::other("not a directory").into());
        }
        let bound = max_entries.min(MAX_WORKSPACE_DIR_ENTRIES);
        let mut entries = Vec::new();
        for entry_res in std::fs::read_dir(&resolved)? {
            let entry = entry_res?;
            if entries.len() >= bound {
                return Err(IoError::new(
                    ErrorKind::StorageFull,
                    format!("directory listing exceeds {bound} entry cap"),
                )
                .into());
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            let entry_path = entry.path();
            let sym_meta = match std::fs::symlink_metadata(&entry_path) {
                Ok(m) => m,
                Err(_) => continue,
            };
            let metadata = if sym_meta.file_type().is_symlink() {
                // Only expose symlinks whose target resolves inside `canonical_root`; otherwise
                // keep `lstat` symlink metadata so `ls` lists the link without escaping on read.
                match std::fs::canonicalize(&entry_path) {
                    Ok(target) if target.starts_with(&self.canonical_root) => {
                        std::fs::metadata(&target)
                            .map(|m| to_bashkit_metadata(&m))
                            .unwrap_or_else(|_| to_bashkit_metadata(&sym_meta))
                    }
                    _ => to_bashkit_metadata(&sym_meta),
                }
            } else {
                to_bashkit_metadata(&sym_meta)
            };
            entries.push(DirEntry { name, metadata });
        }
        entries.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(entries)
    }

    async fn exists(&self, path: &Path) -> bashkit::Result<bool> {
        let lexical = match self.resolve_lexical(path) {
            Ok(p) => p,
            Err(_) => return Ok(false),
        };
        if self.ensure_parent_contained(&lexical).is_err() {
            return Ok(false);
        }
        match std::fs::symlink_metadata(&lexical) {
            Ok(_) => {
                Ok(std::fs::canonicalize(&lexical)
                    .is_ok_and(|t| t.starts_with(&self.canonical_root)))
            }
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e.into()),
        }
    }

    async fn rename(&self, _from: &Path, _to: &Path) -> bashkit::Result<()> {
        Err(Self::readonly_err())
    }

    async fn copy(&self, _from: &Path, _to: &Path) -> bashkit::Result<()> {
        Err(Self::readonly_err())
    }

    async fn symlink(&self, _target: &Path, _link: &Path) -> bashkit::Result<()> {
        Err(Self::readonly_err())
    }

    async fn read_link(&self, path: &Path) -> bashkit::Result<PathBuf> {
        let lexical = self.resolve_lexical(path)?;
        self.ensure_parent_contained(&lexical)?;
        let target = std::fs::read_link(&lexical)?;
        let resolved = std::fs::canonicalize(&lexical)?;
        if !resolved.starts_with(&self.canonical_root) {
            return Err(IoError::new(
                ErrorKind::PermissionDenied,
                "symlink target escapes /workspace root",
            )
            .into());
        }
        Ok(target)
    }

    async fn chmod(&self, _path: &Path, _mode: u32) -> bashkit::Result<()> {
        Err(Self::readonly_err())
    }
}
