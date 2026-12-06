//! Isolated, content-addressed shadow workspace snapshot store for `bee repl` (MOON-350).
//!
//! Captures pre/post-turn workspace file trees under `<workspace>/.bee/snapshots/<session-id>/`
//! without ever touching `.git/` (index, HEAD, branches, refs, or stashes) and without requiring an
//! external `git` binary.
//!
//! ## Safety invariants
//! - **Never touches `.git/`**: skipped on walk and refused on restore.
//! - **Never touches `.bee/findings/` or `.bee/snapshots/`**: finding ledgers and human verdicts
//!   are strictly protected from snapshot overwrite or deletion.
//! - **Workspace containment & symlink refusal**: capture never follows symlinks; restore checks
//!   every path component for symlinks and canonical workspace containment, refusing any escape.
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
use std::io::Write;
use std::path::{Component, Path, PathBuf};

use ignore::WalkBuilder;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::session::history::validate_session_id;

/// Maximum single-file size captured into the shadow blob store (2 MiB).
pub const DEFAULT_MAX_FILE_BYTES: u64 = 2 * 1024 * 1024;

/// Maximum number of lines per file for full LCS diff; larger files fall back to a summary hunk.
const MAX_DIFF_LINES: usize = 2_000;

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
        let store_dir = canonical_root
            .join(".bee")
            .join("snapshots")
            .join(&session_id);
        fs::create_dir_all(store_dir.join("objects"))?;
        fs::create_dir_all(store_dir.join("trees"))?;

        let manifest_path = store_dir.join("session.json");
        let (turns, staged_undo) = if manifest_path.exists() {
            let bytes = fs::read(&manifest_path)?;
            let manifest: SessionManifest = serde_json::from_slice(&bytes)?;
            (manifest.turns, manifest.staged_undo)
        } else {
            (Vec::new(), None)
        };

        let store = Self {
            workspace_root,
            canonical_root,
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
            store_dir: self.store_dir.clone(),
            max_file_bytes: self.max_file_bytes,
        }
    }

    pub fn session_id(&self) -> &str {
        &self.session_id
    }

    pub fn workspace_root(&self) -> &Path {
        &self.workspace_root
    }

    pub fn store_dir(&self) -> &Path {
        &self.store_dir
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
        let path = self.store_dir.join("trees").join(format!("{id}.json"));
        if !path.exists() {
            return Err(SnapshotError::MissingObject(id.to_string()));
        }
        let bytes = fs::read(&path)?;
        Ok(serde_json::from_slice(&bytes)?)
    }

    fn load_blob(&self, sha256: &str) -> Result<Vec<u8>, SnapshotError> {
        if sha256.len() < 4 || !sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(SnapshotError::MissingObject(sha256.to_string()));
        }
        let path = self
            .store_dir
            .join("objects")
            .join(&sha256[..2])
            .join(sha256);
        if !path.exists() {
            return Err(SnapshotError::MissingObject(sha256.to_string()));
        }
        Ok(fs::read(&path)?)
    }

    fn save_manifest(&self) -> Result<(), SnapshotError> {
        let manifest = SessionManifest {
            version: MANIFEST_VERSION,
            session_id: self.session_id.clone(),
            turns: self.turns.clone(),
            staged_undo: self.staged_undo.clone(),
        };
        let bytes = serde_json::to_vec_pretty(&manifest)?;
        atomic_write(&self.store_dir.join("session.json"), &bytes)
    }

    fn restore_files(
        &self,
        target: &TreeSnapshot,
        current: &TreeSnapshot,
        touched: &[String],
    ) -> Result<(), SnapshotError> {
        // Validate EVERY path up front before mutating a single file so a refused symlink escape
        // or protected path never leaves a half-applied restore.
        for rel in touched {
            validate_safe_rel_path(rel)?;
            verify_no_symlink_escape(&self.canonical_root, rel)?;
        }

        for rel in touched {
            if target.skipped_large.contains(rel) || current.skipped_large.contains(rel) {
                continue;
            }
            let full = self.canonical_root.join(rel);
            match target.files.get(rel) {
                Some(entry) => {
                    // Re-check immediately before writing.
                    verify_no_symlink_escape(&self.canonical_root, rel)?;
                    let bytes = self.load_blob(&entry.sha256)?;
                    if let Some(parent) = full.parent() {
                        fs::create_dir_all(parent)?;
                    }
                    atomic_write(&full, &bytes)?;
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt;
                        let perms = fs::Permissions::from_mode(entry.mode & 0o777);
                        let _ = fs::set_permissions(&full, perms);
                    }
                }
                None => {
                    // File did not exist in target tree: remove it if present as a regular file.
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
    store_dir: PathBuf,
    max_file_bytes: u64,
}

impl CaptureHandle {
    pub fn capture_tree(&self) -> Result<TreeSnapshot, SnapshotError> {
        let mut files = BTreeMap::new();
        let mut skipped_large = BTreeSet::new();

        let mut builder = WalkBuilder::new(&self.canonical_root);
        builder
            .follow_links(false)
            .hidden(false)
            .git_ignore(true)
            .git_global(true)
            .git_exclude(true)
            .ignore(true)
            .parents(true)
            .filter_entry(|entry| {
                let name = entry.file_name().to_string_lossy();
                if name == ".git" {
                    return false;
                }
                if let Some(parent) = entry.path().parent() {
                    if parent.file_name().is_some_and(|p| p == ".bee")
                        && (name == "snapshots" || name == "findings")
                    {
                        return false;
                    }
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
            let Ok(meta) = fs::symlink_metadata(path) else {
                continue;
            };
            if meta.file_type().is_symlink() || !meta.is_file() {
                continue;
            }
            let Ok(rel_path) = path.strip_prefix(&self.canonical_root) else {
                continue;
            };
            let rel = normalize_rel_path(rel_path);
            if validate_safe_rel_path(&rel).is_err() {
                continue;
            }
            let size = meta.len();
            if size > self.max_file_bytes {
                skipped_large.insert(rel);
                continue;
            }
            let Ok(bytes) = fs::read(path) else {
                continue;
            };
            let hash = sha256_hex(&bytes);
            self.write_blob(&hash, &bytes)?;
            let mode = file_mode(&meta);
            files.insert(
                rel,
                TreeEntry {
                    sha256: hash,
                    size,
                    mode,
                },
            );
        }

        let tree_payload = serde_json::to_vec(&(&files, &skipped_large))?;
        let id = sha256_hex(&tree_payload);
        let snapshot = TreeSnapshot {
            id: id.clone(),
            files,
            skipped_large,
        };
        let tree_path = self.store_dir.join("trees").join(format!("{id}.json"));
        if !tree_path.exists() {
            let serialized = serde_json::to_vec(&snapshot)?;
            atomic_write(&tree_path, &serialized)?;
        }
        Ok(snapshot)
    }

    fn write_blob(&self, sha256: &str, bytes: &[u8]) -> Result<(), SnapshotError> {
        let dir = self.store_dir.join("objects").join(&sha256[..2]);
        let path = dir.join(sha256);
        if path.exists() {
            return Ok(());
        }
        fs::create_dir_all(&dir)?;
        atomic_write(&path, bytes)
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

/// Check that a relative path stays inside the workspace and never touches `.git`,
/// `.bee/findings`, or `.bee/snapshots`.
pub fn validate_safe_rel_path(rel: &str) -> Result<(), SnapshotError> {
    if rel.is_empty() {
        return Err(SnapshotError::UnsafePath {
            path: rel.to_string(),
            reason: "empty path",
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
    if comps[0] == ".git" {
        return Err(SnapshotError::UnsafePath {
            path: rel.to_string(),
            reason: ".git is strictly untouched by snapshots",
        });
    }
    if comps[0] == ".bee"
        && comps
            .get(1)
            .is_some_and(|c| c == "findings" || c == "snapshots")
    {
        return Err(SnapshotError::UnsafePath {
            path: rel.to_string(),
            reason: ".bee/findings and .bee/snapshots are protected from snapshot restore",
        });
    }
    Ok(())
}

/// Walk each component of `rel` under `canonical_root` and refuse if any existing component is a
/// symlink or resolves outside `canonical_root`.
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
                // Remaining parent directories do not exist yet and will be created inside the
                // verified ancestor directory under `canonical_root`.
                break;
            }
            Err(e) => return Err(SnapshotError::Io(e)),
        }
    }
    Ok(())
}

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

fn atomic_write(path: &Path, bytes: &[u8]) -> Result<(), SnapshotError> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let file_name = path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "tmp".to_string());
    let tmp = parent.join(format!(".{file_name}.bee-snap-{}", std::process::id()));
    let mut f = fs::File::create(&tmp)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    drop(f);
    fs::rename(&tmp, path)?;
    Ok(())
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

/// Pure-Rust FIPS 180-4 SHA-256 returning a 64-char lowercase hex digest (zero extra crates).
pub fn sha256_hex(data: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = Vec::with_capacity((data.len() + 9 + 63) & !63);
    msg.extend_from_slice(data);
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for (i, word) in chunk.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes(*word);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut hex = String::with_capacity(64);
    for word in h {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{word:08x}");
    }
    hex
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
        assert!(validate_safe_rel_path(".git/HEAD").is_err());
        assert!(validate_safe_rel_path(".git/index").is_err());
        assert!(validate_safe_rel_path(".bee/findings/ledger.jsonl").is_err());
        assert!(validate_safe_rel_path(".bee/snapshots/s1/session.json").is_err());
        assert!(validate_safe_rel_path("../outside.txt").is_err());
        assert!(validate_safe_rel_path("/etc/passwd").is_err());
    }
}
