//! Isolated, content-addressed shadow workspace snapshot store for `bee repl` (MOON-350).
//!
//! Captures pre/post-turn workspace file trees under `<workspace>/.bee/snapshots/<session-id>/`
//! without ever touching `.git/` (index, HEAD, branches, refs, or stashes) and without requiring an
//! external `git` binary.
//!
//! ## Safety invariants
//! - **Never touches `.git/`**: skipped on walk and refused on restore at any directory depth.
//! - **Never touches protected `.bee/` runtime stores** (`findings`, `snapshots`, `http`, `siem`,
//!   `honeytokens`, `harness-state`, `scan`): finding ledgers and human verdicts are strictly
//!   protected from snapshot overwrite or deletion.
//! - **Workspace containment & symlink refusal**: every workspace and snapshot-store read, write,
//!   and unlink is anchored to the workspace root directory descriptor with `O_NOFOLLOW` (on Unix)
//!   and refuses symlinks at any path component. Temporary files use unpredictable OS-CSPRNG names
//!   with `O_CREAT | O_EXCL | O_NOFOLLOW`, and permissions are applied via `fchmod` before atomic
//!   `renameat`.
//! - **Content-addressed integrity**: every tree and blob read from `.bee/snapshots/` is strictly
//!   validated as a 64-character lowercase SHA-256 hex digest, bounded in size, and cryptographically
//!   verified against its digest before use.
//! - **Bounded storage**: honors `.gitignore` (via `ignore::WalkBuilder`) and caps individual
//!   captured blobs at [`DEFAULT_MAX_FILE_BYTES`] (2 MiB). Skipped large files are recorded so
//!   restore never deletes or corrupts them.
//!
//! ## 3-phase revert protocol
//! 1. **Stage (`/undo [turn]`)**: snapshot current workspace as `original`, restore touched files
//!    to the target turn's `pre_tree`, return the unified diff. Conversation is kept intact while
//!    staged so `/redo` can cancel cleanly.
//! 2. **Clear (`/redo`)**: restore `original` and clear the staged undo.
//! 3. **Commit (next user prompt)**: finalize the rewind, dropping undone turns from the snapshot
//!    log and returning the conversation truncation point for the REPL to apply.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
#[cfg(unix)]
use std::sync::Arc;

use ignore::WalkBuilder;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::session::history::validate_session_id;

/// Maximum single-file size captured into the shadow blob store (2 MiB).
pub const DEFAULT_MAX_FILE_BYTES: u64 = 2 * 1024 * 1024;

/// Maximum size of a serialized `session.json` manifest (16 MiB).
const MAX_MANIFEST_BYTES: u64 = 16 * 1024 * 1024;

/// Maximum size of a serialized `trees/<id>.json` snapshot (16 MiB).
const MAX_TREE_BYTES: u64 = 16 * 1024 * 1024;

/// Maximum number of lines per file for full LCS diff; larger files fall back to a summary hunk.
const MAX_DIFF_LINES: usize = 2_000;

/// Harness-owned `.bee/` subdirectories that snapshots must never capture, overwrite, or delete.
const PROTECTED_BEE_DIRS: &[&str] = &[
    "findings",
    "snapshots",
    "http",
    "siem",
    "honeytokens",
    "harness-state",
    "scan",
];

#[derive(Debug, Error)]
pub enum SnapshotError {
    #[error("invalid snapshot session id: {0}")]
    InvalidSessionId(String),
    #[error("workspace root does not exist or is not a directory: {0}")]
    InvalidWorkspace(String),
    #[error("refused unsafe snapshot path '{path}': {reason}")]
    UnsafePath { path: String, reason: &'static str },
    #[error("refused symlink escape during restore at '{0}'")]
    SymlinkEscape(String),
    #[error("no turns recorded in snapshot store")]
    NoTurns,
    #[error("turn {0} not found in snapshot store")]
    TurnNotFound(usize),
    #[error("no staged undo to redo")]
    NothingToRedo,
    #[error("missing snapshot object '{0}'")]
    MissingObject(String),
    #[error("corrupt snapshot object '{0}': {1}")]
    CorruptObject(String, String),
    #[error("snapshot I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("snapshot serialization error: {0}")]
    Json(#[from] serde_json::Error),
}

/// Content-addressed metadata for one regular file inside a [`TreeSnapshot`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TreeEntry {
    pub sha256: String,
    pub size: u64,
    pub mode: u32,
}

/// Immutable snapshot of regular workspace files at one instant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TreeSnapshot {
    pub id: String,
    pub files: BTreeMap<String, TreeEntry>,
    #[serde(default)]
    pub skipped_large: BTreeSet<String>,
}

/// Classification of a file change between `pre_tree` and `post_tree`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChangeKind {
    Added,
    Modified,
    Deleted,
}

/// One file changed during an interactive turn.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileChange {
    pub path: String,
    pub kind: ChangeKind,
}

/// Recorded pre/post workspace tree pair for one REPL exchange turn (1-based).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TurnSnapshot {
    pub turn: usize,
    pub conversation_len_before: usize,
    pub pre_tree: String,
    pub post_tree: String,
    pub changed_files: Vec<FileChange>,
}

/// Active staged undo awaiting either `/redo` (cancel) or the next user prompt (commit).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StagedUndo {
    /// 1-based turn index being undone (we reverted to `pre_tree` of this turn).
    pub target_turn: usize,
    /// `conversation.messages.len()` to truncate to when committed.
    pub conversation_len: usize,
    /// Snapshot of workspace right before the first `/undo` was staged (restored on `/redo`).
    pub original_tree: String,
    /// Target `pre_tree` currently materialized on disk.
    pub pre_tree: String,
    /// Relative paths touched by the staged restore.
    pub touched_files: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct SessionManifest {
    version: u32,
    session_id: String,
    turns: Vec<TurnSnapshot>,
    staged_undo: Option<StagedUndo>,
}

const MANIFEST_VERSION: u32 = 1;

/// Shadow workspace snapshot store living under `<workspace>/.bee/snapshots/<session-id>/`.
#[derive(Debug, Clone)]
pub struct SnapshotStore {
    workspace_root: PathBuf,
    canonical_root: PathBuf,
    #[cfg(unix)]
    root_dir: Arc<fs::File>,
    #[cfg(not(unix))]
    store_dir: PathBuf,
    session_id: String,
    max_file_bytes: u64,
    turns: Vec<TurnSnapshot>,
    staged_undo: Option<StagedUndo>,
}

impl SnapshotStore {
    /// Open or initialize a shadow snapshot store for `session_id` under
    /// `<workspace_root>/.bee/snapshots/<session_id>/`.
    pub fn open(workspace_root: PathBuf, session_id: String) -> Result<Self, SnapshotError> {
        Self::open_with_limit(workspace_root, session_id, DEFAULT_MAX_FILE_BYTES)
    }

    /// Open a shadow snapshot store with a custom per-file capture cap (in bytes).
    pub fn open_with_limit(
        workspace_root: PathBuf,
        session_id: String,
        max_file_bytes: u64,
    ) -> Result<Self, SnapshotError> {
        validate_session_id(&session_id)
            .map_err(|e| SnapshotError::InvalidSessionId(e.to_string()))?;
        if !workspace_root.is_dir() {
            return Err(SnapshotError::InvalidWorkspace(
                workspace_root.display().to_string(),
            ));
        }
        let canonical_root = fs::canonicalize(&workspace_root)?;
        #[cfg(unix)]
        let root_dir = Arc::new(unix_fs::open_root_dir(&canonical_root)?);
        #[cfg(not(unix))]
        let store_dir = canonical_root
            .join(".bee")
            .join("snapshots")
            .join(&session_id);

        #[cfg(unix)]
        let (turns, staged_undo) = {
            let store_fd = unix_fs::open_store_subdir(&root_dir, &session_id, &[], true)?
                .ok_or_else(|| {
                    SnapshotError::Io(io::Error::new(
                        io::ErrorKind::NotFound,
                        "snapshot store directory missing after creation",
                    ))
                })?;
            let _ = unix_fs::ensure_dir_component(
                &store_fd,
                "objects",
                0o700,
                ".bee/snapshots/objects",
            )?;
            let _ =
                unix_fs::ensure_dir_component(&store_fd, "trees", 0o700, ".bee/snapshots/trees")?;

            match unix_fs::read_regular_at(
                &store_fd,
                "session.json",
                MAX_MANIFEST_BYTES,
                ".bee/snapshots/session.json",
            )? {
                ReadAt::Missing => (Vec::new(), None),
                ReadAt::TooLarge => {
                    return Err(SnapshotError::CorruptObject(
                        "session.json".to_string(),
                        "manifest exceeds size limit".to_string(),
                    ));
                }
                ReadAt::File { bytes, .. } => {
                    let manifest: SessionManifest = serde_json::from_slice(&bytes)?;
                    validate_manifest(&manifest, &session_id)?;
                    (manifest.turns, manifest.staged_undo)
                }
            }
        };

        #[cfg(not(unix))]
        let (turns, staged_undo) = {
            verify_no_symlink_escape(&canonical_root, ".bee")?;
            verify_no_symlink_escape(&canonical_root, ".bee/snapshots")?;
            verify_no_symlink_escape(&canonical_root, &format!(".bee/snapshots/{session_id}"))?;
            fs::create_dir_all(store_dir.join("objects"))?;
            fs::create_dir_all(store_dir.join("trees"))?;
            let manifest_rel = format!(".bee/snapshots/{session_id}/session.json");
            verify_no_symlink_escape(&canonical_root, &manifest_rel)?;
            let manifest_path = store_dir.join("session.json");
            match read_regular_path(&manifest_path, MAX_MANIFEST_BYTES, &manifest_rel)? {
                ReadAt::Missing => (Vec::new(), None),
                ReadAt::TooLarge => {
                    return Err(SnapshotError::CorruptObject(
                        "session.json".to_string(),
                        "manifest exceeds size limit".to_string(),
                    ));
                }
                ReadAt::File { bytes, .. } => {
                    let manifest: SessionManifest = serde_json::from_slice(&bytes)?;
                    validate_manifest(&manifest, &session_id)?;
                    (manifest.turns, manifest.staged_undo)
                }
            }
        };

        let store = Self {
            workspace_root,
            canonical_root,
            #[cfg(unix)]
            root_dir,
            #[cfg(not(unix))]
            store_dir,
            session_id,
            max_file_bytes,
            turns,
            staged_undo,
        };
        store.save_manifest()?;
        Ok(store)
    }

    /// Create a lightweight read/write capture handle sharing the same workspace and object store,
    /// suitable for running [`Self::capture_tree`] on a blocking worker thread concurrently with
    /// an LLM stream.
    pub fn capture_handle(&self) -> CaptureHandle {
        CaptureHandle {
            canonical_root: self.canonical_root.clone(),
            #[cfg(unix)]
            root_dir: Arc::clone(&self.root_dir),
            #[cfg(not(unix))]
            store_dir: self.store_dir.clone(),
            session_id: self.session_id.clone(),
            max_file_bytes: self.max_file_bytes,
        }
    }

    pub fn session_id(&self) -> &str {
        &self.session_id
    }

    pub fn workspace_root(&self) -> &Path {
        &self.workspace_root
    }

    pub fn turns(&self) -> &[TurnSnapshot] {
        &self.turns
    }

    pub fn staged_undo(&self) -> Option<&StagedUndo> {
        self.staged_undo.as_ref()
    }

    pub fn next_turn_number(&self) -> usize {
        self.turns.last().map_or(1, |t| t.turn + 1)
    }

    /// Capture the current workspace tree into the shadow object store.
    pub fn capture_tree(&self) -> Result<TreeSnapshot, SnapshotError> {
        self.capture_handle().capture_tree()
    }

    /// Record a completed turn's `(pre_tree, post_tree, changed_files)` in the session manifest.
    pub fn record_turn(
        &mut self,
        conversation_len_before: usize,
        pre_tree: &TreeSnapshot,
        post_tree: &TreeSnapshot,
    ) -> Result<TurnSnapshot, SnapshotError> {
        let turn = self.next_turn_number();
        let changed_files = diff_trees(pre_tree, post_tree);
        let record = TurnSnapshot {
            turn,
            conversation_len_before,
            pre_tree: pre_tree.id.clone(),
            post_tree: post_tree.id.clone(),
            changed_files,
        };
        self.turns.push(record.clone());
        self.save_manifest()?;
        Ok(record)
    }

    /// Render a unified diff for `turn` (1-based, or the latest turn if `None`).
    pub fn diff_turn(&self, turn: Option<usize>) -> Result<String, SnapshotError> {
        let record = match turn {
            Some(n) => self
                .turns
                .iter()
                .find(|t| t.turn == n)
                .ok_or(SnapshotError::TurnNotFound(n))?,
            None => self.turns.last().ok_or(SnapshotError::NoTurns)?,
        };
        let pre = self.load_tree(&record.pre_tree)?;
        let post = self.load_tree(&record.post_tree)?;
        self.render_tree_diff(&pre, &post, &record.changed_files)
    }

    /// Immutable inputs for the changes explorer. Read only verified snapshot objects.
    /// A session ends at the staged tree until redo restores the original workspace.
    #[cfg(feature = "tui")]
    pub(crate) fn review_trees(
        &self,
        turn: Option<usize>,
    ) -> Result<(TreeSnapshot, TreeSnapshot), SnapshotError> {
        let (from, to) = if let Some(n) = turn {
            let record = self
                .turns
                .iter()
                .find(|r| r.turn == n)
                .ok_or(SnapshotError::TurnNotFound(n))?;
            (&record.pre_tree, &record.post_tree)
        } else {
            let first = self.turns.first().ok_or(SnapshotError::NoTurns)?;
            let last = self.turns.last().ok_or(SnapshotError::NoTurns)?;
            (
                &first.pre_tree,
                self.staged_undo
                    .as_ref()
                    .map_or(&last.post_tree, |u| &u.pre_tree),
            )
        };
        Ok((self.load_tree(from)?, self.load_tree(to)?))
    }

    #[cfg(feature = "tui")]
    pub(crate) fn review_file(
        &self,
        path: &str,
        from: &TreeSnapshot,
        to: &TreeSnapshot,
    ) -> Result<String, SnapshotError> {
        let load = |tree: &TreeSnapshot| {
            tree.files
                .get(path)
                .map(|e| self.load_blob(&e.sha256))
                .transpose()
        };
        let old = load(from)?;
        let new = load(to)?;
        // Keep path text out of the patch grammar. The UI displays the path separately.
        Ok(render_file_diff("file", old.as_deref(), new.as_deref()))
    }

    /// Phase 1 (**stage**): `/undo [turn]`.
    ///
    /// Captures the current workspace as `original` (unless an undo is already staged, preserving
    /// the original workspace for `/redo`), restores touched files to `target_turn`'s `pre_tree`,
    /// and returns `(StagedUndo, diff_text)`.
    pub fn stage_undo(
        &mut self,
        target_turn: Option<usize>,
    ) -> Result<(StagedUndo, String), SnapshotError> {
        let target = match target_turn {
            Some(n) => self
                .turns
                .iter()
                .find(|t| t.turn == n)
                .cloned()
                .ok_or(SnapshotError::TurnNotFound(n))?,
            None => {
                // If an undo is already staged for turn K, stepping `/undo` again targets turn K-1.
                if let Some(staged) = &self.staged_undo {
                    self.turns
                        .iter()
                        .rev()
                        .find(|t| t.turn < staged.target_turn)
                        .cloned()
                        .ok_or(SnapshotError::NoTurns)?
                } else {
                    self.turns.last().cloned().ok_or(SnapshotError::NoTurns)?
                }
            }
        };

        let current_tree = self.capture_tree()?;
        let original_tree_id = match &self.staged_undo {
            Some(existing) => existing.original_tree.clone(),
            None => current_tree.id.clone(),
        };
        let pre_tree = self.load_tree(&target.pre_tree)?;

        // Union of all files touched by target_turn..=latest plus any live divergence between
        // current_tree and pre_tree.
        let mut touched: BTreeSet<String> = BTreeSet::new();
        for t in self.turns.iter().filter(|t| t.turn >= target.turn) {
            for change in &t.changed_files {
                touched.insert(change.path.clone());
            }
        }
        for change in diff_trees(&pre_tree, &current_tree) {
            touched.insert(change.path);
        }

        let touched_vec: Vec<String> = touched.into_iter().collect();
        self.restore_files(&pre_tree, &current_tree, &touched_vec)?;

        let changes = diff_trees(&current_tree, &pre_tree);
        let diff_text = self.render_tree_diff(&current_tree, &pre_tree, &changes)?;

        let staged = StagedUndo {
            target_turn: target.turn,
            conversation_len: target.conversation_len_before,
            original_tree: original_tree_id,
            pre_tree: target.pre_tree,
            touched_files: touched_vec,
        };
        self.staged_undo = Some(staged.clone());
        self.save_manifest()?;
        Ok((staged, diff_text))
    }

    /// Phase 2 (**clear**): `/redo`.
    ///
    /// Restores the workspace back to `staged_undo.original_tree` and clears the staged undo.
    pub fn redo(&mut self) -> Result<String, SnapshotError> {
        let staged = self
            .staged_undo
            .clone()
            .ok_or(SnapshotError::NothingToRedo)?;
        let current_tree = self.capture_tree()?;
        let original_tree = self.load_tree(&staged.original_tree)?;

        let mut touched: BTreeSet<String> = staged.touched_files.iter().cloned().collect();
        for change in diff_trees(&current_tree, &original_tree) {
            touched.insert(change.path);
        }
        let touched_vec: Vec<String> = touched.into_iter().collect();
        self.restore_files(&original_tree, &current_tree, &touched_vec)?;

        let changes = diff_trees(&current_tree, &original_tree);
        let diff_text = self.render_tree_diff(&current_tree, &original_tree, &changes)?;
        self.staged_undo = None;
        self.save_manifest()?;
        Ok(diff_text)
    }

    /// Phase 3 (**commit**): called when the operator sends the next user prompt.
    ///
    /// Truncates the recorded turns at `staged_undo.target_turn`, clears `staged_undo`, persists
    /// the manifest, and returns the committed [`StagedUndo`] so the caller can truncate
    /// conversation history and invalidate transient REPL/codemode state.
    pub fn commit_staged_undo(&mut self) -> Result<Option<StagedUndo>, SnapshotError> {
        let Some(staged) = self.staged_undo.take() else {
            return Ok(None);
        };
        self.turns.retain(|t| t.turn < staged.target_turn);
        self.save_manifest()?;
        Ok(Some(staged))
    }

    /// Drop recorded turns and any staged undo (used by `/clear`).
    pub fn clear(&mut self) -> Result<(), SnapshotError> {
        self.turns.clear();
        self.staged_undo = None;
        self.save_manifest()
    }

    fn load_tree(&self, id: &str) -> Result<TreeSnapshot, SnapshotError> {
        if !is_valid_sha256_hex(id) {
            return Err(SnapshotError::MissingObject(id.to_string()));
        }
        let file_name = format!("{id}.json");
        let display = format!(".bee/snapshots/{}/trees/{file_name}", self.session_id);

        #[cfg(unix)]
        let read = {
            let Some(trees_dir) =
                unix_fs::open_store_subdir(&self.root_dir, &self.session_id, &["trees"], false)?
            else {
                return Err(SnapshotError::MissingObject(id.to_string()));
            };
            unix_fs::read_regular_at(&trees_dir, &file_name, MAX_TREE_BYTES, &display)?
        };

        #[cfg(not(unix))]
        let read = {
            verify_no_symlink_escape(&self.canonical_root, &display)?;
            let path = self.store_dir.join("trees").join(&file_name);
            read_regular_path(&path, MAX_TREE_BYTES, &display)?
        };

        let bytes = match read {
            ReadAt::Missing => return Err(SnapshotError::MissingObject(id.to_string())),
            ReadAt::TooLarge => {
                return Err(SnapshotError::CorruptObject(
                    id.to_string(),
                    "tree exceeds size limit".to_string(),
                ));
            }
            ReadAt::File { bytes, .. } => bytes,
        };
        let tree: TreeSnapshot = serde_json::from_slice(&bytes)?;
        validate_tree_snapshot(&tree, id)?;
        Ok(tree)
    }

    fn load_blob(&self, sha256: &str) -> Result<Vec<u8>, SnapshotError> {
        if !is_valid_sha256_hex(sha256) {
            return Err(SnapshotError::MissingObject(sha256.to_string()));
        }
        let bucket = &sha256[..2];
        let display = format!(
            ".bee/snapshots/{}/objects/{bucket}/{sha256}",
            self.session_id
        );

        #[cfg(unix)]
        let read = {
            let Some(bucket_dir) = unix_fs::open_store_subdir(
                &self.root_dir,
                &self.session_id,
                &["objects", bucket],
                false,
            )?
            else {
                return Err(SnapshotError::MissingObject(sha256.to_string()));
            };
            unix_fs::read_regular_at(&bucket_dir, sha256, self.max_file_bytes, &display)?
        };

        #[cfg(not(unix))]
        let read = {
            verify_no_symlink_escape(&self.canonical_root, &display)?;
            let path = self.store_dir.join("objects").join(bucket).join(sha256);
            read_regular_path(&path, self.max_file_bytes, &display)?
        };

        let bytes = match read {
            ReadAt::Missing => return Err(SnapshotError::MissingObject(sha256.to_string())),
            ReadAt::TooLarge => {
                return Err(SnapshotError::CorruptObject(
                    sha256.to_string(),
                    "blob exceeds size limit".to_string(),
                ));
            }
            ReadAt::File { bytes, .. } => bytes,
        };
        let actual = sha256_hex(&bytes);
        if actual != sha256 {
            return Err(SnapshotError::CorruptObject(
                sha256.to_string(),
                format!("blob digest mismatch (got {actual})"),
            ));
        }
        Ok(bytes)
    }

    /// Stream-verify a stored blob's existence, non-symlink regular-file type, size bound, and
    /// SHA-256 digest without buffering the entire file in memory.
    fn verify_blob(&self, sha256: &str) -> Result<(), SnapshotError> {
        if !is_valid_sha256_hex(sha256) {
            return Err(SnapshotError::MissingObject(sha256.to_string()));
        }
        let bucket = &sha256[..2];
        let display = format!(
            ".bee/snapshots/{}/objects/{bucket}/{sha256}",
            self.session_id
        );

        #[cfg(unix)]
        let file = {
            let Some(bucket_dir) = unix_fs::open_store_subdir(
                &self.root_dir,
                &self.session_id,
                &["objects", bucket],
                false,
            )?
            else {
                return Err(SnapshotError::MissingObject(sha256.to_string()));
            };
            let Some(file) = unix_fs::open_regular_read_at(&bucket_dir, sha256, &display)? else {
                return Err(SnapshotError::MissingObject(sha256.to_string()));
            };
            file
        };

        #[cfg(not(unix))]
        let file = {
            verify_no_symlink_escape(&self.canonical_root, &display)?;
            let path = self.store_dir.join("objects").join(bucket).join(sha256);
            match open_regular_read_path(&path, &display)? {
                Some(file) => file,
                None => return Err(SnapshotError::MissingObject(sha256.to_string())),
            }
        };

        let mut reader = file.take(self.max_file_bytes.saturating_add(1));
        let mut hasher = Sha256::new();
        let mut total: u64 = 0;
        let mut buf = [0u8; 8192];
        loop {
            let n = reader.read(&mut buf)?;
            if n == 0 {
                break;
            }
            total = total.saturating_add(n as u64);
            if total > self.max_file_bytes {
                return Err(SnapshotError::CorruptObject(
                    sha256.to_string(),
                    "blob exceeds size limit".to_string(),
                ));
            }
            hasher.update(&buf[..n]);
        }
        let actual = format!("{:x}", hasher.finalize());
        if actual != sha256 {
            return Err(SnapshotError::CorruptObject(
                sha256.to_string(),
                format!("blob digest mismatch (got {actual})"),
            ));
        }
        Ok(())
    }

    fn save_manifest(&self) -> Result<(), SnapshotError> {
        let manifest = SessionManifest {
            version: MANIFEST_VERSION,
            session_id: self.session_id.clone(),
            turns: self.turns.clone(),
            staged_undo: self.staged_undo.clone(),
        };
        let bytes = serde_json::to_vec_pretty(&manifest)?;
        let display = format!(".bee/snapshots/{}/session.json", self.session_id);

        #[cfg(unix)]
        {
            let store_fd = unix_fs::open_store_subdir(&self.root_dir, &self.session_id, &[], true)?
                .ok_or_else(|| {
                    SnapshotError::Io(io::Error::new(
                        io::ErrorKind::NotFound,
                        "snapshot store directory missing",
                    ))
                })?;
            unix_fs::atomic_write_at(
                &store_fd,
                "session.json",
                &bytes,
                Some(0o600),
                true,
                &display,
            )
        }

        #[cfg(not(unix))]
        {
            verify_no_symlink_escape(&self.canonical_root, &display)?;
            atomic_write_path(&self.store_dir.join("session.json"), &bytes, &display)
        }
    }

    fn restore_files(
        &self,
        target: &TreeSnapshot,
        current: &TreeSnapshot,
        touched: &[String],
    ) -> Result<(), SnapshotError> {
        // Validate EVERY path and EVERY needed blob up front before mutating a single file so a
        // refused symlink escape, protected path, or corrupt blob never leaves a half-applied
        // restore.
        for rel in touched {
            validate_safe_rel_path(rel)?;
            #[cfg(unix)]
            unix_fs::verify_no_symlink_escape_at(&self.root_dir, rel)?;
            #[cfg(not(unix))]
            verify_no_symlink_escape(&self.canonical_root, rel)?;
        }
        for rel in touched {
            if target.skipped_large.contains(rel) || current.skipped_large.contains(rel) {
                continue;
            }
            if let Some(entry) = target.files.get(rel) {
                self.verify_blob(&entry.sha256)?;
            }
        }

        for rel in touched {
            if target.skipped_large.contains(rel) || current.skipped_large.contains(rel) {
                continue;
            }
            match target.files.get(rel) {
                Some(entry) => {
                    let bytes = self.load_blob(&entry.sha256)?;
                    #[cfg(unix)]
                    {
                        let comps = split_validated_rel_path(rel)?;
                        let (leaf, parents) =
                            comps
                                .split_last()
                                .ok_or_else(|| SnapshotError::UnsafePath {
                                    path: rel.clone(),
                                    reason: "no path components",
                                })?;
                        let parent_fd =
                            unix_fs::open_workspace_dir_chain(&self.root_dir, parents, true, rel)?;
                        unix_fs::atomic_write_at(
                            &parent_fd,
                            leaf,
                            &bytes,
                            Some(entry.mode & 0o777),
                            true,
                            rel,
                        )?;
                    }
                    #[cfg(not(unix))]
                    {
                        verify_no_symlink_escape(&self.canonical_root, rel)?;
                        let full = self.canonical_root.join(rel);
                        if let Some(parent) = full.parent() {
                            fs::create_dir_all(parent)?;
                        }
                        atomic_write_path(&full, &bytes, rel)?;
                    }
                }
                None => {
                    // File did not exist in target tree: remove it if present as a regular file.
                    #[cfg(unix)]
                    {
                        unix_fs::remove_regular_at(&self.root_dir, rel)?;
                    }
                    #[cfg(not(unix))]
                    {
                        let full = self.canonical_root.join(rel);
                        if let Ok(meta) = fs::symlink_metadata(&full) {
                            if meta.file_type().is_symlink() {
                                return Err(SnapshotError::SymlinkEscape(rel.clone()));
                            }
                            if meta.is_file() {
                                fs::remove_file(&full)?;
                                prune_empty_parents(&self.canonical_root, full.parent());
                            }
                        }
                    }
                }
            }
        }
        Ok(())
    }

    fn render_tree_diff(
        &self,
        from: &TreeSnapshot,
        to: &TreeSnapshot,
        changes: &[FileChange],
    ) -> Result<String, SnapshotError> {
        if changes.is_empty() {
            return Ok(String::new());
        }
        let mut out = String::new();
        for change in changes {
            let old_bytes = match from.files.get(&change.path) {
                Some(entry) => Some(self.load_blob(&entry.sha256)?),
                None => None,
            };
            let new_bytes = match to.files.get(&change.path) {
                Some(entry) => Some(self.load_blob(&entry.sha256)?),
                None => None,
            };
            let chunk = render_file_diff(&change.path, old_bytes.as_deref(), new_bytes.as_deref());
            out.push_str(&chunk);
        }
        Ok(out)
    }
}

/// Sendable handle for capturing a [`TreeSnapshot`] off the async runtime thread (e.g. inside
/// `tokio::task::spawn_blocking` concurrently with an LLM stream so TTFT is unaffected).
#[derive(Debug, Clone)]
pub struct CaptureHandle {
    canonical_root: PathBuf,
    #[cfg(unix)]
    root_dir: Arc<fs::File>,
    #[cfg(not(unix))]
    store_dir: PathBuf,
    session_id: String,
    max_file_bytes: u64,
}

impl CaptureHandle {
    pub fn capture_tree(&self) -> Result<TreeSnapshot, SnapshotError> {
        let mut files = BTreeMap::new();
        let mut skipped_large = BTreeSet::new();

        let bee_dir = self.canonical_root.join(".bee");
        let mut builder = WalkBuilder::new(&self.canonical_root);
        builder
            .follow_links(false)
            .hidden(false)
            .git_ignore(true)
            .git_global(true)
            .git_exclude(true)
            .ignore(true)
            .parents(true)
            .filter_entry(move |entry| {
                let name = entry.file_name().to_string_lossy();
                if name.eq_ignore_ascii_case(".git") {
                    return false;
                }
                if entry.path().parent() == Some(bee_dir.as_path())
                    && PROTECTED_BEE_DIRS.contains(&name.as_ref())
                {
                    return false;
                }
                true
            });

        for result in builder.build() {
            let Ok(entry) = result else {
                continue;
            };
            let path = entry.path();
            if path == self.canonical_root {
                continue;
            }
            if entry
                .file_type()
                .is_some_and(|ft| ft.is_symlink() || !ft.is_file())
            {
                continue;
            }
            let Ok(rel_path) = path.strip_prefix(&self.canonical_root) else {
                continue;
            };
            let rel = normalize_rel_path(rel_path);
            if validate_safe_rel_path(&rel).is_err() {
                continue;
            }

            #[cfg(unix)]
            let read =
                match unix_fs::read_workspace_file_at(&self.root_dir, &rel, self.max_file_bytes) {
                    Ok(read) => read,
                    Err(_) => continue,
                };

            #[cfg(not(unix))]
            let read = {
                if verify_no_symlink_escape(&self.canonical_root, &rel).is_err() {
                    continue;
                }
                match read_regular_path(path, self.max_file_bytes, &rel) {
                    Ok(read) => read,
                    Err(_) => continue,
                }
            };

            match read {
                ReadAt::Missing => continue,
                ReadAt::TooLarge => {
                    skipped_large.insert(rel);
                    continue;
                }
                ReadAt::File { bytes, mode } => {
                    let size = bytes.len() as u64;
                    let hash = sha256_hex(&bytes);
                    self.write_blob(&hash, &bytes)?;
                    files.insert(
                        rel,
                        TreeEntry {
                            sha256: hash,
                            size,
                            mode,
                        },
                    );
                }
            }
        }

        let tree_payload = serde_json::to_vec(&(&files, &skipped_large))?;
        let id = sha256_hex(&tree_payload);
        let snapshot = TreeSnapshot {
            id: id.clone(),
            files,
            skipped_large,
        };
        let serialized = serde_json::to_vec(&snapshot)?;
        self.write_tree(&id, &serialized)?;
        Ok(snapshot)
    }

    fn write_tree(&self, id: &str, serialized: &[u8]) -> Result<(), SnapshotError> {
        if !is_valid_sha256_hex(id) {
            return Err(SnapshotError::CorruptObject(
                id.to_string(),
                "invalid tree digest".to_string(),
            ));
        }
        let file_name = format!("{id}.json");
        let display = format!(".bee/snapshots/{}/trees/{file_name}", self.session_id);

        #[cfg(unix)]
        {
            let trees_dir =
                unix_fs::open_store_subdir(&self.root_dir, &self.session_id, &["trees"], true)?
                    .ok_or_else(|| {
                        SnapshotError::Io(io::Error::new(
                            io::ErrorKind::NotFound,
                            "snapshot trees directory missing",
                        ))
                    })?;
            match unix_fs::read_regular_at(&trees_dir, &file_name, MAX_TREE_BYTES, &display)? {
                ReadAt::File { bytes, .. } if bytes == serialized => Ok(()),
                ReadAt::Missing | ReadAt::TooLarge | ReadAt::File { .. } => {
                    unix_fs::atomic_write_at(
                        &trees_dir,
                        &file_name,
                        serialized,
                        Some(0o600),
                        true,
                        &display,
                    )
                }
            }
        }

        #[cfg(not(unix))]
        {
            verify_no_symlink_escape(&self.canonical_root, &display)?;
            let dir = self.store_dir.join("trees");
            fs::create_dir_all(&dir)?;
            let path = dir.join(&file_name);
            match read_regular_path(&path, MAX_TREE_BYTES, &display)? {
                ReadAt::File { bytes, .. } if bytes == serialized => Ok(()),
                ReadAt::Missing | ReadAt::TooLarge | ReadAt::File { .. } => {
                    atomic_write_path(&path, serialized, &display)
                }
            }
        }
    }

    fn write_blob(&self, sha256: &str, bytes: &[u8]) -> Result<(), SnapshotError> {
        if !is_valid_sha256_hex(sha256) {
            return Err(SnapshotError::CorruptObject(
                sha256.to_string(),
                "invalid blob digest".to_string(),
            ));
        }
        let bucket = &sha256[..2];
        let display = format!(
            ".bee/snapshots/{}/objects/{bucket}/{sha256}",
            self.session_id
        );

        #[cfg(unix)]
        {
            let bucket_dir = unix_fs::open_store_subdir(
                &self.root_dir,
                &self.session_id,
                &["objects", bucket],
                true,
            )?
            .ok_or_else(|| {
                SnapshotError::Io(io::Error::new(
                    io::ErrorKind::NotFound,
                    "snapshot object bucket missing",
                ))
            })?;
            match unix_fs::read_regular_at(&bucket_dir, sha256, self.max_file_bytes, &display)? {
                ReadAt::File {
                    bytes: existing, ..
                } if existing == bytes => Ok(()),
                ReadAt::Missing | ReadAt::TooLarge | ReadAt::File { .. } => {
                    unix_fs::atomic_write_at(
                        &bucket_dir,
                        sha256,
                        bytes,
                        Some(0o600),
                        true,
                        &display,
                    )
                }
            }
        }

        #[cfg(not(unix))]
        {
            verify_no_symlink_escape(&self.canonical_root, &display)?;
            let dir = self.store_dir.join("objects").join(bucket);
            fs::create_dir_all(&dir)?;
            let path = dir.join(sha256);
            match read_regular_path(&path, self.max_file_bytes, &display)? {
                ReadAt::File {
                    bytes: existing, ..
                } if existing == bytes => Ok(()),
                ReadAt::Missing | ReadAt::TooLarge | ReadAt::File { .. } => {
                    atomic_write_path(&path, bytes, &display)
                }
            }
        }
    }
}

/// Compute sorted list of changed paths between two [`TreeSnapshot`]s.
pub fn diff_trees(from: &TreeSnapshot, to: &TreeSnapshot) -> Vec<FileChange> {
    let mut changes = Vec::new();
    let mut all_paths: BTreeSet<&str> = BTreeSet::new();
    for k in from.files.keys() {
        all_paths.insert(k.as_str());
    }
    for k in to.files.keys() {
        all_paths.insert(k.as_str());
    }
    for path in all_paths {
        match (from.files.get(path), to.files.get(path)) {
            (None, Some(_)) => changes.push(FileChange {
                path: path.to_string(),
                kind: ChangeKind::Added,
            }),
            (Some(_), None) => changes.push(FileChange {
                path: path.to_string(),
                kind: ChangeKind::Deleted,
            }),
            (Some(a), Some(b)) if a.sha256 != b.sha256 || a.mode != b.mode => {
                changes.push(FileChange {
                    path: path.to_string(),
                    kind: ChangeKind::Modified,
                })
            }
            _ => {}
        }
    }
    changes
}

/// Check that a relative path stays inside the workspace and never touches `.git` (at any depth)
/// or protected `.bee/` runtime stores.
pub fn validate_safe_rel_path(rel: &str) -> Result<(), SnapshotError> {
    let _ = split_validated_rel_path(rel)?;
    Ok(())
}

fn split_validated_rel_path(rel: &str) -> Result<Vec<String>, SnapshotError> {
    if rel.is_empty() {
        return Err(SnapshotError::UnsafePath {
            path: rel.to_string(),
            reason: "empty path",
        });
    }
    if rel.contains('\0') {
        return Err(SnapshotError::UnsafePath {
            path: rel.to_string(),
            reason: "path contains NUL byte",
        });
    }
    let path = Path::new(rel);
    let mut comps = Vec::new();
    for comp in path.components() {
        match comp {
            Component::Normal(s) => comps.push(s.to_string_lossy().into_owned()),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(SnapshotError::UnsafePath {
                    path: rel.to_string(),
                    reason: "must be a relative path inside the workspace without '..'",
                });
            }
        }
    }
    if comps.is_empty() {
        return Err(SnapshotError::UnsafePath {
            path: rel.to_string(),
            reason: "no path components",
        });
    }
    if comps.iter().any(|c| c.eq_ignore_ascii_case(".git")) {
        return Err(SnapshotError::UnsafePath {
            path: rel.to_string(),
            reason: ".git is strictly untouched by snapshots",
        });
    }
    if comps[0] == ".bee"
        && comps
            .get(1)
            .is_some_and(|c| PROTECTED_BEE_DIRS.contains(&c.as_str()))
    {
        return Err(SnapshotError::UnsafePath {
            path: rel.to_string(),
            reason: "protected .bee/ stores are excluded from snapshot restore",
        });
    }
    Ok(comps)
}

fn is_valid_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn validate_manifest(
    manifest: &SessionManifest,
    expected_session_id: &str,
) -> Result<(), SnapshotError> {
    if manifest.version != MANIFEST_VERSION {
        return Err(SnapshotError::CorruptObject(
            "session.json".to_string(),
            format!("unsupported manifest version {}", manifest.version),
        ));
    }
    if manifest.session_id != expected_session_id {
        return Err(SnapshotError::CorruptObject(
            "session.json".to_string(),
            "manifest session_id mismatch".to_string(),
        ));
    }
    for turn in &manifest.turns {
        if !is_valid_sha256_hex(&turn.pre_tree) || !is_valid_sha256_hex(&turn.post_tree) {
            return Err(SnapshotError::CorruptObject(
                "session.json".to_string(),
                format!("turn {} contains invalid tree digest", turn.turn),
            ));
        }
        for change in &turn.changed_files {
            validate_safe_rel_path(&change.path)?;
        }
    }
    if let Some(staged) = &manifest.staged_undo {
        if !is_valid_sha256_hex(&staged.original_tree) || !is_valid_sha256_hex(&staged.pre_tree) {
            return Err(SnapshotError::CorruptObject(
                "session.json".to_string(),
                "staged undo contains invalid tree digest".to_string(),
            ));
        }
        for rel in &staged.touched_files {
            validate_safe_rel_path(rel)?;
        }
    }
    Ok(())
}

fn validate_tree_snapshot(tree: &TreeSnapshot, expected_id: &str) -> Result<(), SnapshotError> {
    if tree.id != expected_id {
        return Err(SnapshotError::CorruptObject(
            expected_id.to_string(),
            "tree id mismatch".to_string(),
        ));
    }
    let payload = serde_json::to_vec(&(&tree.files, &tree.skipped_large))?;
    let actual_id = sha256_hex(&payload);
    if actual_id != expected_id {
        return Err(SnapshotError::CorruptObject(
            expected_id.to_string(),
            format!("tree digest mismatch (got {actual_id})"),
        ));
    }
    for (rel, entry) in &tree.files {
        validate_safe_rel_path(rel)?;
        if !is_valid_sha256_hex(&entry.sha256) {
            return Err(SnapshotError::CorruptObject(
                expected_id.to_string(),
                format!("invalid blob digest for '{rel}'"),
            ));
        }
    }
    for rel in &tree.skipped_large {
        validate_safe_rel_path(rel)?;
    }
    Ok(())
}

enum ReadAt {
    Missing,
    TooLarge,
    File { bytes: Vec<u8>, mode: u32 },
}

fn unique_temp_filename() -> Result<String, SnapshotError> {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let mut nonce = [0u8; 12];
    bee_userspace::hardening::fill_random_bytes(&mut nonce)?;
    let mut hex = String::with_capacity(nonce.len() * 2);
    for b in nonce {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    Ok(format!(".bee-snap-{}-{seq}-{hex}.tmp", std::process::id()))
}

#[cfg(unix)]
mod unix_fs {
    use super::*;
    use std::ffi::{CStr, CString};
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

    pub(super) fn open_root_dir(canonical_root: &Path) -> Result<fs::File, SnapshotError> {
        fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC)
            .open(canonical_root)
            .map_err(SnapshotError::Io)
    }

    fn component_cstr(name: &str, display: &str) -> Result<CString, SnapshotError> {
        if name.is_empty() || name == "." || name == ".." || name.contains('/') {
            return Err(SnapshotError::UnsafePath {
                path: display.to_string(),
                reason: "invalid path component",
            });
        }
        CString::new(name).map_err(|_| SnapshotError::UnsafePath {
            path: display.to_string(),
            reason: "path contains NUL byte",
        })
    }

    fn openat_raw(
        dir: &fs::File,
        name: &CStr,
        flags: libc::c_int,
        mode: libc::c_uint,
    ) -> io::Result<fs::File> {
        // SAFETY: `dir` owns a live directory descriptor, `name` is a valid NUL-terminated C
        // string, and `mode` is supplied for any `O_CREAT` call.
        let fd = unsafe {
            libc::openat(
                dir.as_raw_fd(),
                name.as_ptr(),
                flags | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                mode,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `openat` returned a fresh file descriptor owned exclusively here.
        Ok(unsafe { fs::File::from_raw_fd(fd) })
    }

    fn fstatat_nofollow(dir: &fs::File, name: &CStr) -> io::Result<libc::stat> {
        let mut st = std::mem::MaybeUninit::<libc::stat>::uninit();
        // SAFETY: `dir` is a live directory descriptor, `name` is NUL-terminated, and `st` is
        // valid writable storage for `libc::stat`.
        let rc = unsafe {
            libc::fstatat(
                dir.as_raw_fd(),
                name.as_ptr(),
                st.as_mut_ptr(),
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `fstatat` succeeded and initialized `st`.
        Ok(unsafe { st.assume_init() })
    }

    fn is_symlink_stat(st: &libc::stat) -> bool {
        (st.st_mode & libc::S_IFMT) == libc::S_IFLNK
    }

    fn is_reg_stat(st: &libc::stat) -> bool {
        (st.st_mode & libc::S_IFMT) == libc::S_IFREG
    }

    fn is_symlink_open_err(dir: &fs::File, name: &CStr, err: &io::Error) -> bool {
        if err.raw_os_error() == Some(libc::ELOOP) {
            return true;
        }
        // Linux returns ENOTDIR (not ELOOP) when O_DIRECTORY | O_NOFOLLOW encounters a symlink.
        if err.raw_os_error() == Some(libc::ENOTDIR) {
            return fstatat_nofollow(dir, name).is_ok_and(|st| is_symlink_stat(&st));
        }
        false
    }

    pub(super) fn open_dir_component(
        parent: &fs::File,
        name: &str,
        display: &str,
    ) -> Result<Option<fs::File>, SnapshotError> {
        let c_name = component_cstr(name, display)?;
        match openat_raw(parent, &c_name, libc::O_RDONLY | libc::O_DIRECTORY, 0) {
            Ok(dir) => Ok(Some(dir)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) if is_symlink_open_err(parent, &c_name, &e) => {
                Err(SnapshotError::SymlinkEscape(display.to_string()))
            }
            Err(e) => Err(SnapshotError::Io(e)),
        }
    }

    pub(super) fn ensure_dir_component(
        parent: &fs::File,
        name: &str,
        mode: libc::mode_t,
        display: &str,
    ) -> Result<fs::File, SnapshotError> {
        let c_name = component_cstr(name, display)?;
        match openat_raw(parent, &c_name, libc::O_RDONLY | libc::O_DIRECTORY, 0) {
            Ok(dir) => Ok(dir),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                // SAFETY: `parent` is a live directory descriptor and `c_name` is NUL-terminated.
                let rc = unsafe { libc::mkdirat(parent.as_raw_fd(), c_name.as_ptr(), mode) };
                if rc != 0 {
                    let err = io::Error::last_os_error();
                    if err.kind() != io::ErrorKind::AlreadyExists {
                        return Err(SnapshotError::Io(err));
                    }
                }
                match openat_raw(parent, &c_name, libc::O_RDONLY | libc::O_DIRECTORY, 0) {
                    Ok(dir) => Ok(dir),
                    Err(err) if is_symlink_open_err(parent, &c_name, &err) => {
                        Err(SnapshotError::SymlinkEscape(display.to_string()))
                    }
                    Err(err) => Err(SnapshotError::Io(err)),
                }
            }
            Err(e) if is_symlink_open_err(parent, &c_name, &e) => {
                Err(SnapshotError::SymlinkEscape(display.to_string()))
            }
            Err(e) => Err(SnapshotError::Io(e)),
        }
    }

    pub(super) fn open_store_subdir(
        root_dir: &fs::File,
        session_id: &str,
        sub: &[&str],
        create: bool,
    ) -> Result<Option<fs::File>, SnapshotError> {
        let mut cur = if create {
            ensure_dir_component(root_dir, ".bee", 0o755, ".bee")?
        } else {
            let Some(dir) = open_dir_component(root_dir, ".bee", ".bee")? else {
                return Ok(None);
            };
            dir
        };

        let mut display = String::from(".bee");
        let fixed = ["snapshots", session_id];
        for seg in fixed.iter().copied().chain(sub.iter().copied()) {
            display.push('/');
            display.push_str(seg);
            if create {
                cur = ensure_dir_component(&cur, seg, 0o700, &display)?;
            } else {
                let Some(next) = open_dir_component(&cur, seg, &display)? else {
                    return Ok(None);
                };
                cur = next;
            }
        }
        Ok(Some(cur))
    }

    pub(super) fn open_workspace_dir_chain(
        root_dir: &fs::File,
        parents: &[String],
        create: bool,
        display: &str,
    ) -> Result<fs::File, SnapshotError> {
        let mut cur = root_dir.try_clone()?;
        for seg in parents {
            cur = if create {
                ensure_dir_component(&cur, seg, 0o755, display)?
            } else {
                open_dir_component(&cur, seg, display)?.ok_or_else(|| {
                    SnapshotError::Io(io::Error::new(
                        io::ErrorKind::NotFound,
                        format!("missing parent directory for '{display}'"),
                    ))
                })?
            };
        }
        Ok(cur)
    }

    pub(super) fn open_regular_read_at(
        dir: &fs::File,
        name: &str,
        display: &str,
    ) -> Result<Option<fs::File>, SnapshotError> {
        let c_name = component_cstr(name, display)?;
        let file = match openat_raw(dir, &c_name, libc::O_RDONLY | libc::O_NONBLOCK, 0) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) if is_symlink_open_err(dir, &c_name, &e) => {
                return Err(SnapshotError::SymlinkEscape(display.to_string()));
            }
            Err(e) => return Err(SnapshotError::Io(e)),
        };
        let meta = file.metadata()?;
        if !meta.is_file() {
            return Err(SnapshotError::UnsafePath {
                path: display.to_string(),
                reason: "expected a regular file",
            });
        }
        Ok(Some(file))
    }

    pub(super) fn read_regular_at(
        dir: &fs::File,
        name: &str,
        max_bytes: u64,
        display: &str,
    ) -> Result<ReadAt, SnapshotError> {
        let Some(file) = open_regular_read_at(dir, name, display)? else {
            return Ok(ReadAt::Missing);
        };
        let meta = file.metadata()?;
        let mode = file_mode(&meta);
        if meta.len() > max_bytes {
            return Ok(ReadAt::TooLarge);
        }
        let mut bytes = Vec::new();
        file.take(max_bytes.saturating_add(1))
            .read_to_end(&mut bytes)?;
        if bytes.len() as u64 > max_bytes {
            return Ok(ReadAt::TooLarge);
        }
        Ok(ReadAt::File { bytes, mode })
    }

    pub(super) fn read_workspace_file_at(
        root_dir: &fs::File,
        rel: &str,
        max_bytes: u64,
    ) -> Result<ReadAt, SnapshotError> {
        let comps = split_validated_rel_path(rel)?;
        let (leaf, parents) = comps
            .split_last()
            .ok_or_else(|| SnapshotError::UnsafePath {
                path: rel.to_string(),
                reason: "no path components",
            })?;
        let mut cur = root_dir.try_clone()?;
        for seg in parents {
            let Some(next) = open_dir_component(&cur, seg, rel)? else {
                return Ok(ReadAt::Missing);
            };
            cur = next;
        }
        read_regular_at(&cur, leaf, max_bytes, rel)
    }

    pub(super) fn verify_no_symlink_escape_at(
        root_dir: &fs::File,
        rel: &str,
    ) -> Result<(), SnapshotError> {
        let comps = split_validated_rel_path(rel)?;
        let (leaf, parents) = comps
            .split_last()
            .ok_or_else(|| SnapshotError::UnsafePath {
                path: rel.to_string(),
                reason: "no path components",
            })?;
        let mut cur = root_dir.try_clone()?;
        for seg in parents {
            let Some(next) = open_dir_component(&cur, seg, rel)? else {
                // Remaining parent directories do not exist yet and will be created under this
                // verified ancestor directory descriptor.
                return Ok(());
            };
            cur = next;
        }
        let c_leaf = component_cstr(leaf, rel)?;
        match fstatat_nofollow(&cur, &c_leaf) {
            Ok(st) if is_symlink_stat(&st) => Err(SnapshotError::SymlinkEscape(rel.to_string())),
            Ok(_) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(SnapshotError::Io(e)),
        }
    }

    pub(super) fn atomic_write_at(
        parent: &fs::File,
        name: &str,
        bytes: &[u8],
        mode: Option<u32>,
        refuse_existing_symlink: bool,
        display: &str,
    ) -> Result<(), SnapshotError> {
        let c_name = component_cstr(name, display)?;
        if refuse_existing_symlink {
            match fstatat_nofollow(parent, &c_name) {
                Ok(st) if is_symlink_stat(&st) => {
                    return Err(SnapshotError::SymlinkEscape(display.to_string()));
                }
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(SnapshotError::Io(e)),
            }
        }

        let mut tmp_pair: Option<(CString, fs::File)> = None;
        for _ in 0..8 {
            let tmp_str = unique_temp_filename()?;
            let c_tmp = component_cstr(&tmp_str, display)?;
            match openat_raw(
                parent,
                &c_tmp,
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
                0o600,
            ) {
                Ok(f) => {
                    tmp_pair = Some((c_tmp, f));
                    break;
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(SnapshotError::Io(e)),
            }
        }
        let (c_tmp, mut tmp_file) = tmp_pair.ok_or_else(|| {
            SnapshotError::Io(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "failed to allocate unique snapshot temporary file",
            ))
        })?;

        let result: Result<(), SnapshotError> = (|| {
            tmp_file.write_all(bytes)?;
            if let Some(m) = mode {
                tmp_file.set_permissions(fs::Permissions::from_mode(m & 0o777))?;
            }
            tmp_file.sync_all()?;
            drop(tmp_file);

            if refuse_existing_symlink {
                match fstatat_nofollow(parent, &c_name) {
                    Ok(st) if is_symlink_stat(&st) => {
                        return Err(SnapshotError::SymlinkEscape(display.to_string()));
                    }
                    Ok(_) => {}
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                    Err(e) => return Err(SnapshotError::Io(e)),
                }
            }

            // SAFETY: `parent` is a live directory descriptor and both names are valid
            // NUL-terminated relative filenames within `parent`.
            let rc = unsafe {
                libc::renameat(
                    parent.as_raw_fd(),
                    c_tmp.as_ptr(),
                    parent.as_raw_fd(),
                    c_name.as_ptr(),
                )
            };
            if rc != 0 {
                return Err(SnapshotError::Io(io::Error::last_os_error()));
            }
            Ok(())
        })();

        if result.is_err() {
            // SAFETY: best-effort cleanup of the unique temporary file created above inside
            // `parent`.
            unsafe {
                libc::unlinkat(parent.as_raw_fd(), c_tmp.as_ptr(), 0);
            }
        }
        result
    }

    pub(super) fn remove_regular_at(root_dir: &fs::File, rel: &str) -> Result<(), SnapshotError> {
        let comps = split_validated_rel_path(rel)?;
        let (leaf, parents) = comps
            .split_last()
            .ok_or_else(|| SnapshotError::UnsafePath {
                path: rel.to_string(),
                reason: "no path components",
            })?;

        let mut chain: Vec<(fs::File, CString)> = Vec::with_capacity(parents.len());
        let mut cur = root_dir.try_clone()?;
        for seg in parents {
            let Some(next) = open_dir_component(&cur, seg, rel)? else {
                return Ok(());
            };
            let c_seg = component_cstr(seg, rel)?;
            chain.push((cur, c_seg));
            cur = next;
        }

        let c_leaf = component_cstr(leaf, rel)?;
        match fstatat_nofollow(&cur, &c_leaf) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(SnapshotError::Io(e)),
            Ok(st) if is_symlink_stat(&st) => {
                return Err(SnapshotError::SymlinkEscape(rel.to_string()));
            }
            Ok(st) if !is_reg_stat(&st) => return Ok(()),
            Ok(_) => {}
        }

        // SAFETY: `cur` is a verified parent directory descriptor and `c_leaf` is a validated
        // regular file name within `cur`.
        let rc = unsafe { libc::unlinkat(cur.as_raw_fd(), c_leaf.as_ptr(), 0) };
        if rc != 0 {
            let err = io::Error::last_os_error();
            if err.kind() != io::ErrorKind::NotFound {
                return Err(SnapshotError::Io(err));
            }
        }
        drop(cur);

        // Prune now-empty ancestor directories strictly via their parent directory descriptors.
        while let Some((grandparent, c_dir)) = chain.pop() {
            // SAFETY: `grandparent` is a verified ancestor directory descriptor and `c_dir` is the
            // child directory name just emptied.
            let rc = unsafe {
                libc::unlinkat(grandparent.as_raw_fd(), c_dir.as_ptr(), libc::AT_REMOVEDIR)
            };
            if rc != 0 {
                break;
            }
        }
        Ok(())
    }
}

/// Walk each component of `rel` under `canonical_root` and refuse if any existing component is a
/// symlink or resolves outside `canonical_root`.
#[cfg(not(unix))]
fn verify_no_symlink_escape(canonical_root: &Path, rel: &str) -> Result<(), SnapshotError> {
    let mut cur = canonical_root.to_path_buf();
    for comp in Path::new(rel).components() {
        let Component::Normal(seg) = comp else {
            return Err(SnapshotError::SymlinkEscape(rel.to_string()));
        };
        cur.push(seg);
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(SnapshotError::SymlinkEscape(rel.to_string()));
                }
                let resolved = fs::canonicalize(&cur)?;
                if !resolved.starts_with(canonical_root) {
                    return Err(SnapshotError::SymlinkEscape(rel.to_string()));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                break;
            }
            Err(e) => return Err(SnapshotError::Io(e)),
        }
    }
    Ok(())
}

#[cfg(not(unix))]
fn open_regular_read_path(path: &Path, display: &str) -> Result<Option<fs::File>, SnapshotError> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(SnapshotError::Io(e)),
    };
    if meta.file_type().is_symlink() {
        return Err(SnapshotError::SymlinkEscape(display.to_string()));
    }
    if !meta.is_file() {
        return Err(SnapshotError::UnsafePath {
            path: display.to_string(),
            reason: "expected a regular file",
        });
    }
    Ok(Some(fs::File::open(path)?))
}

#[cfg(not(unix))]
fn read_regular_path(path: &Path, max_bytes: u64, display: &str) -> Result<ReadAt, SnapshotError> {
    let Some(file) = open_regular_read_path(path, display)? else {
        return Ok(ReadAt::Missing);
    };
    let meta = file.metadata()?;
    let mode = file_mode(&meta);
    if meta.len() > max_bytes {
        return Ok(ReadAt::TooLarge);
    }
    let mut bytes = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > max_bytes {
        return Ok(ReadAt::TooLarge);
    }
    Ok(ReadAt::File { bytes, mode })
}

#[cfg(not(unix))]
fn prune_empty_parents(root: &Path, mut dir: Option<&Path>) {
    while let Some(p) = dir {
        if p == root || !p.starts_with(root) {
            break;
        }
        if fs::remove_dir(p).is_err() {
            break;
        }
        dir = p.parent();
    }
}

fn normalize_rel_path(rel: &Path) -> String {
    rel.components()
        .filter_map(|c| match c {
            Component::Normal(s) => Some(s.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("/")
}

fn file_mode(meta: &fs::Metadata) -> u32 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o777
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        0o644
    }
}

#[cfg(not(unix))]
fn atomic_write_path(path: &Path, bytes: &[u8], display: &str) -> Result<(), SnapshotError> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(SnapshotError::SymlinkEscape(display.to_string()));
        }
    }
    let mut created: Option<(PathBuf, fs::File)> = None;
    for _ in 0..8 {
        let tmp = parent.join(unique_temp_filename()?);
        match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
        {
            Ok(f) => {
                created = Some((tmp, f));
                break;
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(SnapshotError::Io(e)),
        }
    }
    let (tmp, mut f) = created.ok_or_else(|| {
        SnapshotError::Io(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "failed to allocate unique snapshot temporary file",
        ))
    })?;
    let result: Result<(), SnapshotError> = (|| {
        f.write_all(bytes)?;
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp, path)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

/// Render a unified diff for one file. Detects binary content (`\0` byte).
pub fn render_file_diff(path: &str, old: Option<&[u8]>, new: Option<&[u8]>) -> String {
    let old_label = if old.is_some() {
        format!("a/{path}")
    } else {
        "/dev/null".to_string()
    };
    let new_label = if new.is_some() {
        format!("b/{path}")
    } else {
        "/dev/null".to_string()
    };

    let is_binary = old.is_some_and(|b| b.contains(&0)) || new.is_some_and(|b| b.contains(&0));
    if is_binary {
        return format!("--- {old_label}\n+++ {new_label}\nBinary files differ\n");
    }

    let old_str = old.map(|b| String::from_utf8_lossy(b)).unwrap_or_default();
    let new_str = new.map(|b| String::from_utf8_lossy(b)).unwrap_or_default();
    let old_lines: Vec<&str> = old_str.lines().collect();
    let new_lines: Vec<&str> = new_str.lines().collect();

    if old_lines == new_lines {
        return String::new();
    }

    let mut out = format!("--- {old_label}\n+++ {new_label}\n");
    if old_lines.len() > MAX_DIFF_LINES || new_lines.len() > MAX_DIFF_LINES {
        out.push_str(&format!(
            "@@ -1,{} +1,{} @@ (large file diff summarized)\n",
            old_lines.len(),
            new_lines.len()
        ));
        return out;
    }

    let ops = lcs_diff(&old_lines, &new_lines);
    let context = 3usize;
    let changed_indices: Vec<usize> = ops
        .iter()
        .enumerate()
        .filter_map(|(i, op)| (!matches!(op, DiffOp::Equal(_))).then_some(i))
        .collect();
    if changed_indices.is_empty() {
        return String::new();
    }

    // Group changed indices into hunks with `context` surrounding lines.
    let mut hunks: Vec<(usize, usize)> = Vec::new();
    for idx in changed_indices {
        let start = idx.saturating_sub(context);
        let end = (idx + context + 1).min(ops.len());
        if let Some(last) = hunks.last_mut() {
            if start <= last.1 {
                last.1 = last.1.max(end);
                continue;
            }
        }
        hunks.push((start, end));
    }

    for (start, end) in hunks {
        let mut old_start = 1usize;
        let mut new_start = 1usize;
        for op in &ops[..start] {
            match op {
                DiffOp::Equal(_) => {
                    old_start += 1;
                    new_start += 1;
                }
                DiffOp::Delete(_) => old_start += 1,
                DiffOp::Insert(_) => new_start += 1,
            }
        }
        let mut old_count = 0usize;
        let mut new_count = 0usize;
        for op in &ops[start..end] {
            match op {
                DiffOp::Equal(_) => {
                    old_count += 1;
                    new_count += 1;
                }
                DiffOp::Delete(_) => old_count += 1,
                DiffOp::Insert(_) => new_count += 1,
            }
        }
        out.push_str(&format!(
            "@@ -{old_start},{old_count} +{new_start},{new_count} @@\n"
        ));
        for op in &ops[start..end] {
            match op {
                DiffOp::Equal(line) => {
                    out.push(' ');
                    out.push_str(line);
                    out.push('\n');
                }
                DiffOp::Delete(line) => {
                    out.push('-');
                    out.push_str(line);
                    out.push('\n');
                }
                DiffOp::Insert(line) => {
                    out.push('+');
                    out.push_str(line);
                    out.push('\n');
                }
            }
        }
    }
    out
}

#[derive(Debug, Clone, Copy)]
enum DiffOp<'a> {
    Equal(&'a str),
    Delete(&'a str),
    Insert(&'a str),
}

fn lcs_diff<'a>(a: &[&'a str], b: &[&'a str]) -> Vec<DiffOp<'a>> {
    // Trim common prefix and suffix first to keep DP small on realistic edits.
    let mut prefix = 0usize;
    while prefix < a.len() && prefix < b.len() && a[prefix] == b[prefix] {
        prefix += 1;
    }
    let mut suffix = 0usize;
    while suffix < (a.len() - prefix)
        && suffix < (b.len() - prefix)
        && a[a.len() - 1 - suffix] == b[b.len() - 1 - suffix]
    {
        suffix += 1;
    }

    let a_mid = &a[prefix..a.len() - suffix];
    let b_mid = &b[prefix..b.len() - suffix];
    let m = a_mid.len();
    let n = b_mid.len();

    let mut dp = vec![0u32; (m + 1) * (n + 1)];
    for i in (0..m).rev() {
        for j in (0..n).rev() {
            dp[i * (n + 1) + j] = if a_mid[i] == b_mid[j] {
                dp[(i + 1) * (n + 1) + (j + 1)] + 1
            } else {
                dp[(i + 1) * (n + 1) + j].max(dp[i * (n + 1) + (j + 1)])
            };
        }
    }

    let mut ops = Vec::with_capacity(a.len() + b.len());
    for line in &a[..prefix] {
        ops.push(DiffOp::Equal(line));
    }
    let (mut i, mut j) = (0usize, 0usize);
    while i < m && j < n {
        if a_mid[i] == b_mid[j] {
            ops.push(DiffOp::Equal(a_mid[i]));
            i += 1;
            j += 1;
        } else if dp[(i + 1) * (n + 1) + j] >= dp[i * (n + 1) + (j + 1)] {
            ops.push(DiffOp::Delete(a_mid[i]));
            i += 1;
        } else {
            ops.push(DiffOp::Insert(b_mid[j]));
            j += 1;
        }
    }
    while i < m {
        ops.push(DiffOp::Delete(a_mid[i]));
        i += 1;
    }
    while j < n {
        ops.push(DiffOp::Insert(b_mid[j]));
        j += 1;
    }
    for line in &a[a.len() - suffix..] {
        ops.push(DiffOp::Equal(line));
    }
    ops
}

/// Lowercase 64-character SHA-256 hex digest.
pub fn sha256_hex(data: &[u8]) -> String {
    format!("{:x}", Sha256::digest(data))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_matches_nist_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn safe_rel_path_blocks_git_findings_and_traversal() {
        assert!(validate_safe_rel_path("src/lib.rs").is_ok());
        assert!(validate_safe_rel_path(".bee/config.toml").is_ok());
        assert!(validate_safe_rel_path(".git/HEAD").is_err());
        assert!(validate_safe_rel_path(".git/index").is_err());
        assert!(validate_safe_rel_path("vendor/subrepo/.git/HEAD").is_err());
        assert!(validate_safe_rel_path("vendor/subrepo/.GIT/config").is_err());
        assert!(validate_safe_rel_path(".bee/findings/ledger.jsonl").is_err());
        assert!(validate_safe_rel_path(".bee/snapshots/s1/session.json").is_err());
        assert!(validate_safe_rel_path(".bee/http/E1.json").is_err());
        assert!(validate_safe_rel_path(".bee/siem/obs.sqlite").is_err());
        assert!(validate_safe_rel_path(".bee/honeytokens/honeytokens.sqlite").is_err());
        assert!(validate_safe_rel_path(".bee/harness-state/rev.json").is_err());
        assert!(validate_safe_rel_path(".bee/scan/tmp").is_err());
        assert!(validate_safe_rel_path("../outside.txt").is_err());
        assert!(validate_safe_rel_path("/etc/passwd").is_err());
        assert!(validate_safe_rel_path("foo\0bar").is_err());
    }

    #[test]
    fn sha256_hex_validation_requires_64_lowercase_hex_chars() {
        let valid = sha256_hex(b"hello");
        assert!(is_valid_sha256_hex(&valid));
        assert!(!is_valid_sha256_hex(&valid.to_uppercase()));
        assert!(!is_valid_sha256_hex(&valid[..63]));
        assert!(!is_valid_sha256_hex(&format!("{valid}0")));
        assert!(!is_valid_sha256_hex("../escape"));
        assert!(!is_valid_sha256_hex("deadbeef"));
    }

    #[test]
    fn unique_temp_filename_is_distinct_and_bounded() {
        let a = unique_temp_filename().unwrap();
        let b = unique_temp_filename().unwrap();
        assert_ne!(a, b);
        assert!(a.starts_with(".bee-snap-"));
        assert!(a.ends_with(".tmp"));
        assert!(a.len() < 80);
    }
}
