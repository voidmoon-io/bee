//! Tier 2 subprocess plugins (MOON-375): a local script or binary wrapped as a bee tool, without
//! writing an MCP server.
//!
//! ```toml
//! name = "word_count"
//! description = "Count words in text."
//! runtime = "subprocess"
//! command = ["python3", "./count.py"]
//! effect_class = "read"
//! timeout_secs = 20
//! [parameters]
//! type = "object"
//! required = ["text"]
//! [parameters.properties.text]
//! type = "string"
//! [requires]
//! filesystem = { "/usr/share/dict" = "read" }
//! ```
//!
//! **Protocol.** bee runs `command` once per call, in the session's working directory, through the
//! same hardened spawn path as every tool child: inside the session's sandbox (its own cgroup
//! under the tool scope when enforcing) and with the environment reduced to
//! [`crate::sandbox::INHERITED_ENV_VARS`], so no provider key or ambient secret reaches it. The
//! call's arguments go to stdin as one JSON object. The process writes one JSON object to stdout:
//! `{ "content": "...", "data": ..., "changed": bool, "next_cursor": ..., "is_error": bool,
//! "failure": { "kind", "message", "retryable", "hint" } }`, every field but `content` optional.
//! Exiting non-zero, writing anything else, or writing more than [`OUTPUT_CAP`] is an error.
//!
//! **Authority.** The plugin adds none by itself. Its `requires` (filesystem, exec, net, as in a
//! skill), and nothing more, is proposed as a grant when it is called, bounded by the policy
//! ceiling and put to the operator like a skill's. Its effect class is
//! declared, and defaults to session control, which keeps it out of codemode.
//!
//! **Trust.** A subprocess plugin in a repository's `.bee/plugins/` would run code the repository
//! chose, so it is refused unless the operator approved that exact content with
//! `bee plugin approve <dir>`; any change to its files needs approving again.

use std::collections::BTreeMap;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::grants::GrantDelta;
use crate::hooks::{Flow, LoopHook, StepEvent, StepEventKind};
use crate::sandbox::Sandbox;
use crate::tools::runtime::{EffectClass, ToolFailure};
use crate::tools::ToolResult;

pub const RUNTIME: &str = "subprocess";
/// Most stdout a subprocess plugin may write.
pub const OUTPUT_CAP: usize = 1024 * 1024;
/// Largest reply (its `content`, `data` and `next_cursor`, as JSON) a plugin may return. Under the
/// durable sessions' 64 KiB result limit, so a reply that runs is a reply that can be recorded.
pub const REPLY_CAP: usize = 56 * 1024;
/// Timeout when the manifest sets none.
pub const DEFAULT_TIMEOUT_SECS: u64 = 60;
/// The operator's approvals of project subprocess plugins, in the user plugin directory.
pub const APPROVALS: &str = "approved-project-plugins.json";

/// The `[requires]` table, as written.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RequiresManifest {
    #[serde(default)]
    filesystem: BTreeMap<String, String>,
    #[serde(default)]
    exec: Vec<String>,
    #[serde(default)]
    net: Vec<String>,
}

/// A validated subprocess runtime.
#[derive(Debug, Clone, PartialEq)]
pub struct Spec {
    /// The program then its arguments, `./` entries resolved inside the plugin directory.
    pub command: Vec<String>,
    /// What a call proposes as a grant: exactly `[requires]`.
    pub requires: GrantDelta,
    /// SHA-256 of every file in the plugin directory ([`fingerprint`]), for approvals.
    pub fingerprint: String,
}

fn effect_named(word: Option<&str>) -> Result<EffectClass, String> {
    Ok(match word {
        // Fail closed: an undeclared effect is session control, which no script may call.
        None => EffectClass::SessionControl,
        Some("read" | "pure_read") => EffectClass::PureRead,
        Some("convergent_write") => EffectClass::ConvergentWrite,
        Some("idempotent_append") => EffectClass::IdempotentAppend,
        Some("external_effect") => EffectClass::ExternalEffect,
        Some("session_control") => EffectClass::SessionControl,
        Some(other) => {
            return Err(format!(
                "effect_class `{other}` must be read, convergent_write, idempotent_append, \
                 external_effect or session_control"
            ))
        }
    })
}

/// Resolve a `./` command entry to a regular file inside `dir` (already canonical). Every
/// component is checked, so a symlinked subdirectory cannot point outside.
fn inside(dir: &Path, rel: &str) -> Result<PathBuf, String> {
    let rest = rel.trim_start_matches("./");
    let p = Path::new(rest);
    if rest.is_empty() || p.components().any(|c| !matches!(c, Component::Normal(_))) {
        return Err(format!(
            "`{rel}` must name a file inside the plugin directory"
        ));
    }
    let mut cur = dir.to_path_buf();
    for c in p.components() {
        cur.push(c);
        let meta = std::fs::symlink_metadata(&cur).map_err(|e| format!("`{rel}`: {e}"))?;
        if meta.file_type().is_symlink() {
            return Err(format!("`{rel}` must not go through a symlink"));
        }
    }
    if !std::fs::symlink_metadata(&cur).is_ok_and(|m| m.is_file()) {
        return Err(format!("`{rel}` must be a regular file"));
    }
    if !cur.canonicalize().is_ok_and(|c| c.starts_with(dir)) {
        return Err(format!("`{rel}` resolves outside the plugin directory"));
    }
    Ok(cur)
}

/// Most entries (files and directories), and bytes, a subprocess plugin's directory may hold: the
/// fingerprint reads them all.
const MAX_TREE_ENTRIES: usize = 2000;
const MAX_TREE_BYTES: u64 = 256 * 1024 * 1024;

/// SHA-256 over every file in the plugin directory: relative paths in sorted order with their
/// contents, streamed. A symlink anywhere, a hard-linked file (editable through its other name),
/// anything but a regular file or directory, or a tree past the caps is refused, so the fingerprint
/// covers exactly what can run.
pub fn fingerprint(dir: &Path) -> Result<String, String> {
    use std::io::Read;
    use std::os::unix::fs::MetadataExt;
    let root_fd = super::open_dir_nofollow(dir)?;
    let root = dir
        .canonicalize()
        .map_err(|e| format!("cannot resolve {}: {e}", dir.display()))?;
    let mut rel_files: Vec<(String, PathBuf)> = Vec::new();
    let mut entries_seen = 0usize;
    let mut stack = vec![PathBuf::new()];
    while let Some(rel_dir) = stack.pop() {
        let abs_dir = if rel_dir.as_os_str().is_empty() {
            root.clone()
        } else {
            let candidate = root.join(&rel_dir);
            let meta = std::fs::symlink_metadata(&candidate)
                .map_err(|e| format!("{}: {e}", candidate.display()))?;
            if meta.file_type().is_symlink() {
                return Err(format!(
                    "{} is a symlink; a subprocess plugin's directory must hold only real files",
                    candidate.display()
                ));
            }
            if !meta.is_dir() {
                return Err(format!(
                    "{} is not a regular file or directory; a subprocess plugin's directory must \
                     hold only real files",
                    candidate.display()
                ));
            }
            candidate
        };
        let entries =
            std::fs::read_dir(&abs_dir).map_err(|e| format!("{}: {e}", abs_dir.display()))?;
        for e in entries {
            let e = e.map_err(|e| format!("{}: {e}", abs_dir.display()))?;
            let path = e.path();
            let ft = e
                .file_type()
                .map_err(|e| format!("{}: {e}", path.display()))?;
            let rel_path = rel_dir.join(e.file_name());
            if ft.is_symlink() {
                return Err(format!(
                    "{} is a symlink; a subprocess plugin's directory must hold only real files",
                    path.display()
                ));
            } else if ft.is_dir() {
                stack.push(rel_path);
            } else if ft.is_file() {
                let rel_str = rel_path.to_string_lossy().into_owned();
                rel_files.push((rel_str, rel_path));
            } else {
                return Err(format!(
                    "{} is not a regular file or directory; a subprocess plugin's directory must \
                     hold only real files",
                    path.display()
                ));
            }
            entries_seen += 1;
            if entries_seen > MAX_TREE_ENTRIES {
                return Err(format!(
                    "the plugin directory holds more than {MAX_TREE_ENTRIES} entries"
                ));
            }
        }
    }
    rel_files.sort_by(|a, b| a.1.cmp(&b.1));
    let mut hasher = Sha256::new();
    let mut total = 0u64;
    let mut buf = vec![0u8; 64 * 1024];
    for (rel, rel_path) in &rel_files {
        // Walk every component from `root_fd` with `O_NOFOLLOW`, and open the file with
        // `O_NOFOLLOW | O_NONBLOCK`, so neither a leaf nor an intermediate directory can be
        // swapped for a symlink or FIFO between the walk and the read.
        let file =
            super::open_rel_nofollow(&root_fd, rel_path).map_err(|e| format!("{rel}: {e}"))?;
        let meta = file.metadata().map_err(|e| format!("{rel}: {e}"))?;
        if !meta.is_file() {
            return Err(format!("{rel} is not a regular file"));
        }
        if meta.nlink() != 1 {
            return Err(format!(
                "{rel} is hard-linked elsewhere; copy it so the plugin owns its files"
            ));
        }
        total = total.saturating_add(meta.len());
        if total > MAX_TREE_BYTES {
            return Err(format!(
                "the plugin directory holds more than {} MiB",
                MAX_TREE_BYTES / (1024 * 1024)
            ));
        }
        hasher.update((rel.len() as u64).to_le_bytes());
        hasher.update(rel.as_bytes());
        hasher.update(meta.len().to_le_bytes());
        // Read up to `meta.len() + 1` bytes: catches both shrinkage and growth mid-read.
        let mut limited = file.take(meta.len().saturating_add(1));
        let mut read = 0u64;
        loop {
            let n = limited.read(&mut buf).map_err(|e| format!("{rel}: {e}"))?;
            if n == 0 {
                break;
            }
            read += n as u64;
            if read > meta.len() {
                return Err(format!("{rel} changed while it was read"));
            }
            hasher.update(&buf[..n]);
        }
        if read != meta.len() {
            return Err(format!("{rel} changed while it was read"));
        }
    }
    Ok(format!("{:x}", hasher.finalize()))
}

/// Validate a subprocess manifest's runtime fields for the plugin in `dir`.
pub(super) fn spec(
    dir: &Path,
    command: Option<Vec<String>>,
    effect_class: Option<&str>,
    recovery: Option<&str>,
    requires: Option<RequiresManifest>,
) -> Result<(Spec, EffectClass), String> {
    let effect = effect_named(effect_class)?;
    if !matches!(recovery, None | Some("never_replay")) {
        return Err("recovery must be \"never_replay\" (the only policy supported)".into());
    }
    let command = command.unwrap_or_default();
    if command.first().is_none_or(|c| c.trim().is_empty()) {
        return Err("runtime = \"subprocess\" needs `command = [\"./run\", ...]`".into());
    }
    let dir = dir
        .canonicalize()
        .map_err(|e| format!("cannot resolve {}: {e}", dir.display()))?;
    let fingerprint = fingerprint(&dir)?;
    let mut resolved = Vec::with_capacity(command.len());
    for (i, part) in command.iter().enumerate() {
        if part.starts_with("./") {
            let full = inside(&dir, part)?;
            if i == 0 {
                use std::os::unix::fs::PermissionsExt;
                let mode = std::fs::metadata(&full).map(|m| m.permissions().mode());
                if mode.map_or(true, |m| m & 0o111 == 0) {
                    return Err(format!("`{part}` is not executable (chmod +x it)"));
                }
            }
            resolved.push(full.to_string_lossy().into_owned());
        } else if i == 0 && part.contains('/') && !Path::new(part).is_absolute() {
            return Err(format!(
                "command `{part}`: use `./` for a file in the plugin directory, an absolute \
                 path, or a program name looked up on PATH"
            ));
        } else {
            resolved.push(part.clone());
        }
    }

    // Exactly what the manifest asks for; nothing is added on the plugin's behalf.
    let mut delta = GrantDelta::default();
    let req = requires.unwrap_or_default();
    for (path, word) in &req.filesystem {
        if !Path::new(path).is_absolute() {
            return Err(format!(
                "requires.filesystem: `{path}` must be an absolute path"
            ));
        }
        let access = crate::skills::grant::parse_access(word)
            .map_err(|e| format!("requires.filesystem `{path}`: {e}"))?;
        delta.filesystem.insert(path.clone(), access);
    }
    for e in &req.exec {
        if !Path::new(e).is_absolute() {
            return Err(format!("requires.exec: `{e}` must be an absolute path"));
        }
        delta.exec.push(e.clone());
    }
    for n in &req.net {
        if n.trim().is_empty() {
            return Err("requires.net: entries cannot be empty".into());
        }
        delta.net.push(n.clone());
    }
    Ok((
        Spec {
            command: resolved,
            requires: delta,
            fingerprint,
        },
        effect,
    ))
}

/// The operator's approvals: canonical plugin directory -> approved fingerprint. A file that does
/// not parse is an error, so a write never silently drops the approvals in it.
fn approvals(user_dir: &Path) -> Result<BTreeMap<String, String>, String> {
    let path = user_dir.join(APPROVALS);
    match std::fs::read_to_string(&path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(BTreeMap::new()),
        Err(e) => Err(format!("cannot read {}: {e}", path.display())),
        Ok(t) => serde_json::from_str(&t).map_err(|e| format!("{}: {e}", path.display())),
    }
}

/// Whether any approval record exists for `dir` (without hashing its directory tree).
pub(super) fn has_approval_entry(dir: &Path) -> bool {
    if std::fs::symlink_metadata(dir).is_ok_and(|m| m.file_type().is_symlink()) {
        return false;
    }
    let (Some(user), Ok(dir)) = (super::user_dir(), dir.canonicalize()) else {
        return false;
    };
    approvals(&user).is_ok_and(|a| a.contains_key(dir.to_string_lossy().as_ref()))
}

/// Whether the operator approved the project subprocess plugin in `dir` with this exact content.
pub fn approved(dir: &Path, fingerprint: &str) -> bool {
    if std::fs::symlink_metadata(dir).is_ok_and(|m| m.file_type().is_symlink()) {
        return false;
    }
    let (Some(user), Ok(dir)) = (super::user_dir(), dir.canonicalize()) else {
        return false;
    };
    approvals(&user).is_ok_and(|a| {
        a.get(dir.to_string_lossy().as_ref())
            .is_some_and(|f| f == fingerprint)
    })
}

fn project_approval_failure(dir: &Path, expected_fingerprint: &str) -> Option<&'static str> {
    if fingerprint(dir).as_deref().ok() != Some(expected_fingerprint) {
        Some("changed since it was approved")
    } else if !approved(dir, expected_fingerprint) {
        Some("is no longer approved")
    } else {
        None
    }
}

fn lock_approvals(user: &Path) -> Result<std::fs::File, String> {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::OpenOptionsExt;
    let lock_path = user.join(format!(".{APPROVALS}.lock"));
    let lock = std::fs::OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&lock_path)
        .map_err(|e| format!("cannot open {}: {e}", lock_path.display()))?;
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    loop {
        // SAFETY: `lock` owns its descriptor until dropped after the rename completes.
        if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
            return Ok(lock);
        }
        let err = std::io::Error::last_os_error();
        if err.kind() != std::io::ErrorKind::WouldBlock {
            return Err(format!("cannot lock {}: {err}", lock_path.display()));
        }
        if std::time::Instant::now() >= deadline {
            return Err(format!("timed out waiting for {}", lock_path.display()));
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// The key an approval is stored under: the canonical directory. Approving needs the directory to
/// exist. Revoking one that no longer does resolves the path as `canonicalize` would have: lexically
/// normalized, its longest existing ancestor canonicalized, the rest re-appended.
fn approval_key(dir: &Path, must_exist: bool) -> Result<String, String> {
    if let Ok(d) = dir.canonicalize() {
        return Ok(d.to_string_lossy().into_owned());
    }
    if must_exist {
        return Err(format!("cannot resolve {}", dir.display()));
    }
    let abs =
        std::path::absolute(dir).map_err(|e| format!("cannot resolve {}: {e}", dir.display()))?;
    let mut normal = PathBuf::new();
    for c in abs.components() {
        match c {
            Component::ParentDir => {
                normal.pop();
            }
            Component::CurDir => {}
            other => normal.push(other),
        }
    }
    let mut rest = Vec::new();
    let mut base = normal.as_path();
    let resolved = loop {
        if let Ok(b) = base.canonicalize() {
            break b;
        }
        let (Some(parent), Some(name)) = (base.parent(), base.file_name()) else {
            break base.to_path_buf();
        };
        rest.push(name.to_os_string());
        base = parent;
    };
    let key = rest.iter().rev().fold(resolved, |p, n| p.join(n));
    Ok(key.to_string_lossy().into_owned())
}

/// Record the operator's approval of `dir` at `fingerprint`, or with `None` withdraw it.
pub fn set_approval(dir: &Path, fingerprint: Option<&str>) -> Result<PathBuf, String> {
    static APPROVAL_SEQ: AtomicU64 = AtomicU64::new(0);
    if fingerprint.is_some()
        && std::fs::symlink_metadata(dir).is_ok_and(|m| m.file_type().is_symlink())
    {
        return Err(format!(
            "{} is a symlink; approve the real directory",
            dir.display()
        ));
    }
    let user = super::user_dir().ok_or("no plugin directory: set HOME or XDG_CONFIG_HOME")?;
    std::fs::create_dir_all(&user).map_err(|e| format!("cannot create {}: {e}", user.display()))?;
    let _lock = lock_approvals(&user)?;
    let mut all = approvals(&user)?;
    let key = approval_key(dir, fingerprint.is_some())?;
    match fingerprint {
        Some(f) => {
            all.insert(key, f.to_string());
        }
        None => {
            if all.remove(&key).is_none() {
                return Err(format!("{} is not approved", dir.display()));
            }
        }
    }
    let path = user.join(APPROVALS);
    let seq = APPROVAL_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = user.join(format!(".{APPROVALS}.{}.{seq}", std::process::id()));
    let text = serde_json::to_string_pretty(&all).map_err(|e| e.to_string())?;
    let written = std::fs::write(&tmp, text).and_then(|()| std::fs::rename(&tmp, &path));
    if let Err(e) = written {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("cannot write {}: {e}", path.display()));
    }
    Ok(path)
}

/// One reply, as the protocol defines it.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Reply {
    content: String,
    #[serde(default)]
    data: Option<Value>,
    #[serde(default)]
    changed: Option<bool>,
    #[serde(default)]
    next_cursor: Option<Value>,
    #[serde(default)]
    is_error: bool,
    #[serde(default)]
    failure: Option<ToolFailure>,
}

fn tail(bytes: &[u8]) -> String {
    let text = String::from_utf8_lossy(bytes);
    let t = text.trim();
    let start = t.char_indices().rev().nth(1999).map_or(0, |(i, _)| i);
    t[start..].to_string()
}

/// Run one call of `plugin` (whose runtime is `spec`) with `arguments`.
pub async fn run(
    plugin: &super::Plugin,
    spec: &Spec,
    arguments: Value,
    sandbox: &Sandbox,
) -> ToolResult {
    let name = &plugin.name;
    let arguments = if arguments.is_null() {
        serde_json::json!({})
    } else {
        arguments
    };
    if let Err(m) = super::check(&plugin.parameters, &arguments, "arguments") {
        return ToolFailure::invalid_args(name, m).into_tool_result();
    }
    let input = match serde_json::to_vec(&arguments) {
        Ok(b) => b,
        Err(e) => return ToolFailure::invalid_args(name, e.to_string()).into_tool_result(),
    };
    // A repository's plugin runs only as approved: its files are checked again now, so a change
    // made after the session loaded it (a pull, a checkout, a write) is never run.
    if plugin.origin == super::Origin::Project {
        if let Some(why) = project_approval_failure(&plugin.dir, &spec.fingerprint) {
            return ToolFailure::not_granted(
                format!(
                    "plugin `{name}` {why}; run `bee plugin approve {}` after reviewing it",
                    plugin.dir.display()
                ),
                None,
            )
            .into_tool_result()
            .with_provenance(crate::provider::Provenance::Child);
        }
    }
    let budget = Duration::from_secs(plugin.timeout_secs.unwrap_or(DEFAULT_TIMEOUT_SECS));
    let run = crate::tools::exec::run_protocol(
        sandbox,
        &spec.command[0],
        &spec.command[1..],
        input,
        sandbox.cwd().map(Path::to_path_buf),
        budget,
        OUTPUT_CAP,
    )
    .await;
    use crate::tools::exec::ProtocolError;
    let result = match run {
        Err(ProtocolError::TimedOut(d)) => ToolFailure {
            kind: crate::tools::runtime::ToolFailureKind::Timeout,
            message: format!("plugin `{name}` timed out after {}s", d.as_secs()),
            retryable: true,
            hint: None,
        }
        .into_tool_result(),
        Err(ProtocolError::TooMuchOutput(cap)) => ToolFailure::execution_failed(
            format!(
                "plugin `{name}` wrote more than {} KiB to stdout",
                cap / 1024
            ),
            false,
        )
        .into_tool_result(),
        Err(ProtocolError::Spawn(e)) => {
            ToolFailure::execution_failed(format!("plugin `{name}`: {e}"), true).into_tool_result()
        }
        Ok(r) if r.code != Some(0) => ToolFailure::execution_failed(
            format!(
                "plugin `{name}` exited with {}: {}",
                r.code
                    .map_or("a signal".to_string(), |c| format!("status {c}")),
                tail(&r.stderr)
            ),
            true,
        )
        .into_tool_result(),
        Ok(r) => match serde_json::from_slice::<Reply>(r.stdout.trim_ascii()) {
            Err(e) => ToolFailure::execution_failed(
                format!(
                    "plugin `{name}` did not write one JSON reply object on stdout ({e}); it \
                     wrote: {}",
                    tail(&r.stdout)
                ),
                false,
            )
            .into_tool_result(),
            Ok(reply) => reply_result(plugin, reply),
        },
    };
    // The process saw files, the network, whatever it ran against: external data.
    result.with_provenance(crate::provider::Provenance::Child)
}

fn reply_result(plugin: &super::Plugin, reply: Reply) -> ToolResult {
    // Serialized sizes, as the journal will store them: escaping can multiply raw text.
    let json_len = |v: Result<String, serde_json::Error>| v.map_or(usize::MAX, |s| s.len());
    let size = json_len(serde_json::to_string(&reply.content))
        .saturating_add(reply.data.as_ref().map_or(0, |d| d.to_string().len()))
        .saturating_add(
            reply
                .next_cursor
                .as_ref()
                .map_or(0, |c| c.to_string().len()),
        )
        .saturating_add(
            reply
                .failure
                .as_ref()
                .map_or(0, |f| json_len(serde_json::to_string(f))),
        );
    if size > REPLY_CAP {
        return ToolFailure::execution_failed(
            format!(
                "plugin `{}` returned a {} KiB reply; keep it under {} KiB and page the rest \
                 with next_cursor",
                plugin.name,
                size / 1024,
                REPLY_CAP / 1024
            ),
            false,
        )
        .into_tool_result();
    }
    let failed = reply.is_error || reply.failure.is_some();
    if let (Some(schema), false) = (&plugin.output_schema, failed) {
        let checked = reply
            .data
            .clone()
            .unwrap_or_else(|| Value::String(reply.content.clone()));
        if let Err(m) = super::check(schema, &checked, "result") {
            return ToolFailure::execution_failed(
                format!(
                    "plugin `{}` returned a result its output_schema refuses: {m}",
                    plugin.name
                ),
                false,
            )
            .into_tool_result();
        }
    }
    let mut out = if failed {
        let mut r = ToolResult::error(reply.content);
        r.failure = reply.failure.map(Box::new);
        r
    } else {
        ToolResult::ok(reply.content)
    };
    out.data = reply.data;
    out.changed = reply.changed;
    out.next_cursor = reply.next_cursor;
    out
}

struct HookEntry {
    requires: GrantDelta,
    origin: super::Origin,
    dir: PathBuf,
    fingerprint: String,
    parameters: Value,
}

/// Proposes a subprocess plugin's `requires` before each of its calls, as
/// [`crate::grants::escalate::SkillEscalationHook`] does for a skill. Escalation asks only for what
/// is not already held, so the operator is asked once.
///
/// Arguments and (for project plugins) content approval are verified before proposing any grant so
/// a revoked, modified, or malformed call can never widen the session's kernel policy.
pub struct PluginEscalationHook {
    entries: BTreeMap<String, HookEntry>,
}

impl PluginEscalationHook {
    /// A hook over the subprocess plugins among `plugins`, or `None` when there are none.
    pub fn new<'a>(plugins: impl IntoIterator<Item = &'a super::Plugin>) -> Option<Self> {
        let entries: BTreeMap<String, HookEntry> = plugins
            .into_iter()
            .filter_map(|p| match &p.runtime {
                super::Runtime::Subprocess(s) => Some((
                    p.name.clone(),
                    HookEntry {
                        requires: s.requires.clone(),
                        origin: p.origin,
                        dir: p.dir.clone(),
                        fingerprint: s.fingerprint.clone(),
                        parameters: p.parameters.clone(),
                    },
                )),
                super::Runtime::Script => None,
            })
            .collect();
        (!entries.is_empty()).then_some(Self { entries })
    }
}

#[async_trait::async_trait]
impl LoopHook for PluginEscalationHook {
    fn observes(&self, kind: StepEventKind) -> bool {
        kind == StepEventKind::BeforeToolCall
    }

    async fn on_event(&self, ev: &StepEvent<'_>) -> Flow {
        match ev {
            StepEvent::BeforeToolCall(call) => {
                let Some(entry) = self.entries.get(&call.name) else {
                    return Flow::Continue;
                };
                if entry.requires.is_empty() {
                    return Flow::Continue;
                }
                let args = if call.arguments.is_null() {
                    serde_json::json!({})
                } else {
                    call.arguments.clone()
                };
                if super::check(&entry.parameters, &args, "arguments").is_err() {
                    return Flow::Continue;
                }
                if entry.origin == super::Origin::Project
                    && project_approval_failure(&entry.dir, &entry.fingerprint).is_some()
                {
                    return Flow::Continue;
                }
                Flow::Escalate(entry.requires.clone())
            }
            _ => Flow::Continue,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plugins::{load, Origin};
    use std::os::unix::fs::PermissionsExt;

    fn plugin_dir(manifest: &str) -> tempfile::TempDir {
        let t = tempfile::tempdir().unwrap();
        std::fs::write(t.path().join("tool.toml"), manifest).unwrap();
        let run = t.path().join("run");
        std::fs::write(&run, "#!/bin/sh\necho '{\"content\":\"ok\"}'\n").unwrap();
        std::fs::set_permissions(&run, std::fs::Permissions::from_mode(0o755)).unwrap();
        t
    }

    const BASE: &str = "name = \"wc\"\ndescription = \"Count.\"\nruntime = \"subprocess\"\n";

    #[test]
    fn a_subprocess_manifest_loads_with_exactly_its_requires() {
        let t = plugin_dir(&format!(
            "{BASE}command = [\"./run\", \"--fast\"]\neffect_class = \"read\"\n\
             [requires]\nfilesystem = {{ \"/usr/share\" = \"read\" }}\nnet = [\"example.com:443\"]\n"
        ));
        let p = load(t.path(), Origin::User).unwrap();
        assert_eq!(p.effect, EffectClass::PureRead);
        assert!(!p.is_script());
        assert_eq!(p.floor(), crate::provider::Provenance::Child);
        let crate::plugins::Runtime::Subprocess(s) = &p.runtime else {
            panic!("subprocess")
        };
        let dir = t.path().canonicalize().unwrap();
        assert_eq!(s.command[0], dir.join("run").to_string_lossy());
        assert_eq!(s.command[1], "--fast");
        // Nothing is added on the plugin's behalf: no exec rule, no directory grant.
        assert!(s.requires.exec.is_empty());
        assert_eq!(s.requires.net, ["example.com:443"]);
        assert_eq!(s.requires.filesystem.len(), 1);
        assert_eq!(s.fingerprint.len(), 64);
        assert!(crate::plugins::manifest_toml(&p).is_err());
    }

    #[test]
    fn an_undeclared_effect_is_session_control() {
        let t = plugin_dir(&format!("{BASE}command = [\"./run\"]\n"));
        let p = load(t.path(), Origin::User).unwrap();
        assert_eq!(p.effect, EffectClass::SessionControl);
    }

    #[test]
    fn bad_subprocess_manifests_say_why() {
        for (extra, want) in [
            ("", "needs `command"),
            ("command = [\"\"]\n", "needs `command"),
            ("command = [\"./missing\"]\n", "missing"),
            (
                "command = [\"./../etc/passwd\"]\n",
                "inside the plugin directory",
            ),
            ("command = [\"bin/run\"]\n", "use `./`"),
            (
                "command = [\"./run\"]\neffect_class = \"huge\"\n",
                "effect_class",
            ),
            (
                "command = [\"./run\"]\nrecovery = \"replay\"\n",
                "never_replay",
            ),
            (
                "command = [\"./run\"]\nuses = [\"read_file\"]\n",
                "script plugins",
            ),
            (
                "command = [\"./run\"]\n[requires]\nfilesystem = { \"rel\" = \"read\" }\n",
                "absolute",
            ),
            (
                "command = [\"./run\"]\n[requires]\nfilesystem = { \"/x\" = \"all\" }\n",
                "invalid access",
            ),
        ] {
            let t = plugin_dir(&format!("{BASE}{extra}"));
            let err = load(t.path(), Origin::User).unwrap_err();
            assert!(err.contains(want), "{extra}: {err}");
        }
        // Script-only and subprocess-only fields do not mix.
        let t = plugin_dir("name = \"wc\"\ndescription = \"d\"\ncommand = [\"./run\"]\n");
        std::fs::write(t.path().join("main.ts"), "return 1;").unwrap();
        assert!(load(t.path(), Origin::User)
            .unwrap_err()
            .contains("for runtime = \"subprocess\""));
        // A program that is not executable, and a symlinked one.
        let t = plugin_dir(&format!("{BASE}command = [\"./run\"]\n"));
        std::fs::set_permissions(t.path().join("run"), std::fs::Permissions::from_mode(0o644))
            .unwrap();
        assert!(load(t.path(), Origin::User)
            .unwrap_err()
            .contains("not executable"));
        let t = plugin_dir(&format!("{BASE}command = [\"./link\"]\n"));
        std::os::unix::fs::symlink("/bin/sh", t.path().join("link")).unwrap();
        assert!(load(t.path(), Origin::User)
            .unwrap_err()
            .contains("symlink"));
        // A symlinked subdirectory cannot carry the command outside.
        let t = plugin_dir(&format!("{BASE}command = [\"./sub/sh\"]\n"));
        std::os::unix::fs::symlink("/bin", t.path().join("sub")).unwrap();
        assert!(load(t.path(), Origin::User)
            .unwrap_err()
            .contains("symlink"));
        // A hard-linked file could be edited through its other name.
        let t = plugin_dir(&format!("{BASE}command = [\"./run\"]\n"));
        let outside = tempfile::tempdir().unwrap();
        std::fs::hard_link(t.path().join("run"), outside.path().join("alias")).unwrap();
        assert!(load(t.path(), Origin::User)
            .unwrap_err()
            .contains("hard-linked"));
    }

    #[test]
    fn the_fingerprint_covers_every_file_in_the_directory() {
        let t = plugin_dir(&format!("{BASE}command = [\"./run\"]\n"));
        let before = fingerprint(t.path()).unwrap();
        assert_eq!(before, fingerprint(t.path()).unwrap());
        // A helper the command never names still changes it.
        std::fs::create_dir(t.path().join("lib")).unwrap();
        std::fs::write(t.path().join("lib/helper.sh"), "echo hi\n").unwrap();
        let with_helper = fingerprint(t.path()).unwrap();
        assert_ne!(before, with_helper);
        std::fs::write(t.path().join("lib/helper.sh"), "echo changed\n").unwrap();
        assert_ne!(with_helper, fingerprint(t.path()).unwrap());
        // A FIFO is neither hashed nor ignored: it is refused.
        let fifo = t.path().join("pipe");
        let c = std::ffi::CString::new(fifo.to_str().unwrap()).unwrap();
        // SAFETY: `c` is a valid NUL-terminated path.
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o644) }, 0);
        assert!(fingerprint(t.path())
            .unwrap_err()
            .contains("not a regular file"));
    }

    #[tokio::test]
    async fn the_escalation_hook_proposes_only_subprocess_requires() {
        let t = plugin_dir(&format!(
            "{BASE}command = [\"./run\"]\n[requires]\nnet = [\"example.com:443\"]\n"
        ));
        let p = load(t.path(), Origin::User).unwrap();
        let hook = PluginEscalationHook::new([&p]).unwrap();
        let call = |name: &str| crate::provider::ToolCall {
            id: "1".into(),
            name: name.into(),
            arguments: serde_json::json!({}),
            signature: None,
        };
        let c = call("wc");
        match hook.on_event(&StepEvent::BeforeToolCall(&c)).await {
            Flow::Escalate(d) => assert_eq!(d.net, ["example.com:443"]),
            other => panic!("expected a grant proposal, got {other:?}"),
        }
        let c = call("read_file");
        assert!(matches!(
            hook.on_event(&StepEvent::BeforeToolCall(&c)).await,
            Flow::Continue
        ));
    }

    #[test]
    fn fingerprint_refuses_symlink_plugin_directory() {
        let t = plugin_dir(&format!("{BASE}command = [\"./run\"]\n"));
        let parent = tempfile::tempdir().unwrap();
        let link = parent.path().join("linked_plugin");
        std::os::unix::fs::symlink(t.path(), &link).unwrap();
        let err = fingerprint(&link).unwrap_err();
        assert!(err.contains("symlink"), "{err}");
    }

    #[tokio::test]
    async fn escalation_hook_skips_escalation_on_invalid_args_or_modified_project_plugin() {
        let t = plugin_dir(&format!(
            "{BASE}command = [\"./run\"]\n\
             [parameters]\ntype = \"object\"\nrequired = [\"text\"]\n\
             [parameters.properties.text]\ntype = \"string\"\n\
             [requires]\nnet = [\"example.com:443\"]\n"
        ));
        let p = load(t.path(), Origin::User).unwrap();
        let hook = PluginEscalationHook::new([&p]).unwrap();
        let bad_call = crate::provider::ToolCall {
            id: "1".into(),
            name: "wc".into(),
            arguments: serde_json::json!({}),
            signature: None,
        };
        assert!(matches!(
            hook.on_event(&StepEvent::BeforeToolCall(&bad_call)).await,
            Flow::Continue
        ));
        let ok_call = crate::provider::ToolCall {
            id: "2".into(),
            name: "wc".into(),
            arguments: serde_json::json!({"text": "hello"}),
            signature: None,
        };
        assert!(matches!(
            hook.on_event(&StepEvent::BeforeToolCall(&ok_call)).await,
            Flow::Escalate(_)
        ));

        // For a project plugin whose files changed after load, the hook must NOT propose an
        // escalation before `subprocess::run` rejects it.
        let mut proj = p;
        proj.origin = Origin::Project;
        let proj_hook = PluginEscalationHook::new([&proj]).unwrap();
        std::fs::write(t.path().join("tampered.txt"), "evil").unwrap();
        assert!(matches!(
            proj_hook
                .on_event(&StepEvent::BeforeToolCall(&ok_call))
                .await,
            Flow::Continue
        ));
    }
}
