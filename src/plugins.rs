//! Tier 1 script tools (MOON-373): a `tool.toml` manifest plus a TypeScript `main.ts`, run in the
//! same zero-ambient PsychoScript VM as `codemode`.
//!
//! A plugin adds no capability. Its script has no clock, randomness, file system, network or
//! environment, and it may call only the tools its manifest lists in `uses` that the session also
//! offers. Every such call goes through the same per-call path as a `codemode` inner call (hooks,
//! escalation, sandbox, receipts, provenance). Its [`EffectClass`] is the strongest of its `uses`,
//! so a plugin that only reads is a parallel-safe read and one that runs `bash` is an external
//! effect.
//!
//! Plugins load from `$XDG_CONFIG_HOME/bee/plugins/<name>/` (the operator's) and from the project's
//! `.bee/plugins/<name>/` (the repository's). A repository plugin cannot shadow an operator plugin
//! or a built-in tool. Its output is marked [`Provenance::Child`], because its script and
//! description were written by whoever controls the repository.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde::Deserialize;
use serde_json::Value;

use crate::provider::{Provenance, ToolSchema};
use crate::sandbox::Sandbox;
use crate::tools::runtime::EffectClass;
use crate::tools::{Tool, ToolResult};

pub mod candidates;
pub mod subprocess;

pub const MANIFEST: &str = "tool.toml";
pub const RUNTIME: &str = "psychoscript";
/// Longest script a plugin may ship (the `codemode` source limit).
pub const MAX_SOURCE: usize = crate::tools::codemode::MAX_SOURCE_BYTES;
pub const MAX_TIMEOUT_SECS: u64 = 300;
/// Maximum number of project plugins scanned from `.bee/plugins/` so an untrusted repository
/// cannot flood session startup or model tool schemas.
pub const MAX_PROJECT_PLUGINS: usize = 64;
/// Maximum byte length of a plugin's description.
pub const MAX_DESCRIPTION_BYTES: usize = 4 * 1024;
/// Maximum serialized JSON byte length of a plugin's `parameters` or `output_schema`.
pub const MAX_SCHEMA_BYTES: usize = 32 * 1024;

/// Where a plugin came from, which decides its trust.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Origin {
    /// `$XDG_CONFIG_HOME/bee/plugins`: written by the operator.
    User,
    /// `<project>/.bee/plugins`: written by whoever controls the repository.
    Project,
    /// Written by the model this session with `tool_create` (MOON-374). Lives only in the session's
    /// registry; a candidate the operator promotes becomes a [`Origin::User`] plugin.
    Agent,
}

impl Origin {
    pub fn label(self) -> &'static str {
        match self {
            Origin::User => "user",
            Origin::Project => "project",
            Origin::Agent => "agent",
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    name: String,
    description: String,
    #[serde(default = "default_runtime")]
    runtime: String,
    #[serde(default = "default_entry")]
    entry: String,
    #[serde(default)]
    uses: Vec<String>,
    #[serde(default)]
    timeout_secs: Option<u64>,
    #[serde(default)]
    parameters: Option<toml::Value>,
    #[serde(default)]
    output_schema: Option<toml::Value>,
    /// Tier 2 only (MOON-375): see [`subprocess`].
    #[serde(default)]
    command: Option<Vec<String>>,
    #[serde(default)]
    effect_class: Option<String>,
    #[serde(default)]
    recovery: Option<String>,
    #[serde(default)]
    requires: Option<subprocess::RequiresManifest>,
}

fn default_runtime() -> String {
    RUNTIME.into()
}
fn default_entry() -> String {
    "main.ts".into()
}

/// How a plugin runs.
#[derive(Debug, Clone, PartialEq)]
pub enum Runtime {
    /// Tier 1: a TypeScript script in the codemode VM, calling only its `uses`.
    Script,
    /// Tier 2: a confined local process speaking JSON on stdin/stdout ([`subprocess`]).
    Subprocess(subprocess::Spec),
}

/// A loaded, validated plugin.
#[derive(Debug, Clone)]
pub struct Plugin {
    pub name: String,
    pub description: String,
    pub dir: PathBuf,
    pub origin: Origin,
    pub source: String,
    pub uses: Vec<String>,
    pub parameters: Value,
    pub output_schema: Option<Value>,
    pub timeout_secs: Option<u64>,
    pub effect: EffectClass,
    /// For a subprocess plugin `source` is empty and `uses` is empty.
    pub runtime: Runtime,
}

/// A plugin directory that did not load, and why.
#[derive(Debug, Clone)]
pub struct Problem {
    pub dir: PathBuf,
    pub reason: String,
}

/// The operator's plugin directory: `$XDG_CONFIG_HOME/bee/plugins`, else `~/.config/bee/plugins`.
pub fn user_dir() -> Option<PathBuf> {
    match std::env::var_os("XDG_CONFIG_HOME").filter(|v| !v.is_empty()) {
        Some(x) => Some(PathBuf::from(x).join("bee/plugins")),
        None => std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config/bee/plugins")),
    }
}

/// Whether sessions load plugins: on unless `BEE_PLUGINS` is `0`, `off` or `false`.
pub fn enabled() -> bool {
    !matches!(
        std::env::var("BEE_PLUGINS").as_deref().map(str::trim),
        Ok("0" | "off" | "false")
    )
}

/// A project's plugin directory.
pub fn project_dir(workdir: &Path) -> PathBuf {
    workdir.join(".bee/plugins")
}

fn valid_name(n: &str) -> bool {
    let mut c = n.chars();
    matches!(c.next(), Some('a'..='z'))
        && n.len() <= 48
        && n.len() >= 2
        && c.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
        && !n.starts_with("mcp__")
        // The candidates directory lives beside the plugin directories.
        && n != candidates::DIR
}

fn effect_rank(e: EffectClass) -> u8 {
    match e {
        EffectClass::PureRead => 0,
        EffectClass::ConvergentWrite => 1,
        EffectClass::IdempotentAppend => 2,
        EffectClass::ExternalEffect | EffectClass::SessionControl => 3,
    }
}

/// The strongest effect among `uses`. An MCP tool's effect is not known until its server
/// connects, so it counts as an external effect. With no `uses` the script can only compute.
pub fn derive_effect(uses: &[String]) -> Result<EffectClass, String> {
    let mut out = EffectClass::PureRead;
    for u in uses {
        let e = if u.starts_with("mcp__") {
            EffectClass::ExternalEffect
        } else {
            match crate::tools::effect_class_of(u) {
                Some(EffectClass::SessionControl) | None if u == "codemode" => {
                    return Err(
                        "`uses` cannot include codemode: a plugin is already a script".into(),
                    )
                }
                Some(EffectClass::SessionControl) => {
                    return Err(format!(
                        "`uses` lists `{u}`, which scripts cannot call (session control)"
                    ))
                }
                Some(e) => e,
                None => return Err(format!("`uses` lists `{u}`, which is not a bee tool")),
            }
        };
        if effect_rank(e) > effect_rank(out) {
            out = e;
        }
    }
    Ok(out)
}

fn json_of(v: Option<toml::Value>, what: &str) -> Result<Option<Value>, String> {
    let Some(v) = v else { return Ok(None) };
    serde_json::to_value(v)
        .map(Some)
        .map_err(|e| format!("{what}: {e}"))
}

#[cfg(unix)]
pub(super) fn open_dir_nofollow(dir: &Path) -> Result<std::fs::File, String> {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(dir)
        .map_err(|e| {
            // Linux returns ENOTDIR (not ELOOP) when O_DIRECTORY | O_NOFOLLOW hits a symlink.
            let is_symlink = e.raw_os_error() == Some(libc::ELOOP)
                || (e.raw_os_error() == Some(libc::ENOTDIR)
                    && std::fs::symlink_metadata(dir).is_ok_and(|m| m.file_type().is_symlink()));
            if is_symlink {
                "is a symlink; a plugin must be a real directory".into()
            } else {
                format!("cannot open plugin directory: {e}")
            }
        })
}

#[cfg(unix)]
fn is_symlink_at(dir_fd: libc::c_int, cname: &std::ffi::CStr) -> bool {
    let mut st = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: `dir_fd` is a live directory descriptor, `cname` is NUL-terminated, and `st` is
    // writable storage for `fstatat`.
    if unsafe {
        libc::fstatat(
            dir_fd,
            cname.as_ptr(),
            st.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    } != 0
    {
        return false;
    }
    // SAFETY: `fstatat` succeeded and initialized `st`.
    let st = unsafe { st.assume_init() };
    (st.st_mode & libc::S_IFMT) == libc::S_IFLNK
}

#[cfg(unix)]
pub(super) fn open_rel_nofollow(root: &std::fs::File, rel: &Path) -> Result<std::fs::File, String> {
    use std::ffi::CString;
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::os::unix::ffi::OsStrExt;

    let parts: Vec<&std::ffi::OsStr> = rel
        .components()
        .map(|c| match c {
            std::path::Component::Normal(p) => Ok(p),
            _ => Err("must be a relative path inside the plugin directory".to_string()),
        })
        .collect::<Result<_, _>>()?;
    if parts.is_empty() {
        return Err("must be a relative path inside the plugin directory".into());
    }
    let mut owned_dir: Option<std::fs::File> = None;
    for (idx, part) in parts.iter().enumerate() {
        let last = idx + 1 == parts.len();
        let cname = CString::new(part.as_bytes())
            .map_err(|_| "path contains an interior NUL byte".to_string())?;
        let dir_fd = owned_dir.as_ref().unwrap_or(root).as_raw_fd();
        let flags = if last {
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC
        } else {
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC
        };
        // SAFETY: `dir_fd` is a live directory descriptor and `cname` is NUL-terminated.
        let fd = unsafe { libc::openat(dir_fd, cname.as_ptr(), flags, 0) };
        if fd < 0 {
            let err = std::io::Error::last_os_error();
            let is_symlink = err.raw_os_error() == Some(libc::ELOOP)
                || (!last
                    && err.raw_os_error() == Some(libc::ENOTDIR)
                    && is_symlink_at(dir_fd, &cname));
            return Err(if is_symlink {
                "is a symlink; plugin files must be regular files".into()
            } else if !last && err.raw_os_error() == Some(libc::ENOTDIR) {
                "is not a regular file".into()
            } else {
                format!("cannot read: {err}")
            });
        }
        // SAFETY: `openat` returned a fresh file descriptor owned here.
        let file = unsafe { std::fs::File::from_raw_fd(fd) };
        if last {
            let meta = file.metadata().map_err(|e| format!("cannot read: {e}"))?;
            if !meta.is_file() {
                return Err("is not a regular file".into());
            }
            return Ok(file);
        }
        owned_dir = Some(file);
    }
    unreachable!("parts is non-empty")
}

/// Read `rel` under `dir` as UTF-8 text of at most `cap` bytes. Walks every path component
/// without following symlinks and opens with `O_NONBLOCK`, so a repository cannot point a plugin
/// at a file outside it or hang startup on a FIFO/device.
pub(super) fn read_regular_in(dir: &Path, rel: &Path, cap: usize) -> Result<String, String> {
    use std::io::Read;
    #[cfg(unix)]
    let file = {
        let root = open_dir_nofollow(dir)?;
        open_rel_nofollow(&root, rel)?
    };
    #[cfg(not(unix))]
    let file = {
        let dir_meta = std::fs::symlink_metadata(dir).map_err(|e| format!("cannot read: {e}"))?;
        if dir_meta.file_type().is_symlink() {
            return Err("is a symlink; a plugin must be a real directory".into());
        }
        let mut cur = dir.to_path_buf();
        let mut count = 0usize;
        for c in rel.components() {
            match c {
                std::path::Component::Normal(p) => {
                    cur.push(p);
                    count += 1;
                    let meta =
                        std::fs::symlink_metadata(&cur).map_err(|e| format!("cannot read: {e}"))?;
                    if meta.file_type().is_symlink() {
                        return Err("is a symlink; plugin files must be regular files".into());
                    }
                }
                _ => return Err("must be a relative path inside the plugin directory".into()),
            }
        }
        if count == 0 {
            return Err("must be a relative path inside the plugin directory".into());
        }
        let f = std::fs::File::open(&cur).map_err(|e| format!("cannot read: {e}"))?;
        let meta = f.metadata().map_err(|e| format!("cannot read: {e}"))?;
        if !meta.is_file() {
            return Err("is not a regular file".into());
        }
        f
    };
    let mut buf = Vec::new();
    file.take(cap as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("cannot read: {e}"))?;
    if buf.len() > cap {
        return Err(format!("exceeds {} KiB", cap / 1024));
    }
    String::from_utf8(buf).map_err(|_| "is not UTF-8".into())
}

/// A plugin's definition before validation: what a manifest and its entry script hold, or what
/// `tool_create` was given.
#[derive(Debug, Clone)]
pub struct Draft {
    pub name: String,
    pub description: String,
    pub source: String,
    pub uses: Vec<String>,
    pub parameters: Option<Value>,
    pub output_schema: Option<Value>,
    pub timeout_secs: Option<u64>,
}

/// Load and validate the plugin in `dir`.
pub fn load(dir: &Path, origin: Origin) -> Result<Plugin, String> {
    let raw = read_regular_in(dir, Path::new(MANIFEST), 64 * 1024)
        .map_err(|e| format!("{MANIFEST}: {e}"))?;
    let m: Manifest = toml::from_str(&raw).map_err(|e| format!("{MANIFEST}: {e}"))?;
    if m.runtime == subprocess::RUNTIME {
        return load_subprocess(dir, origin, m);
    }
    if m.runtime != RUNTIME {
        return Err(format!(
            "runtime `{}` is not supported; use \"{RUNTIME}\" or \"{}\"",
            m.runtime,
            subprocess::RUNTIME
        ));
    }
    for (set, field) in [
        (m.command.is_some(), "command"),
        (m.effect_class.is_some(), "effect_class"),
        (m.recovery.is_some(), "recovery"),
        (m.requires.is_some(), "requires"),
    ] {
        if set {
            return Err(format!(
                "`{field}` is for runtime = \"{}\"; a script plugin's effect comes from `uses`",
                subprocess::RUNTIME
            ));
        }
    }
    let entry = Path::new(&m.entry);
    if entry.is_absolute()
        || entry.components().next().is_none()
        || entry
            .components()
            .any(|c| !matches!(c, std::path::Component::Normal(_)))
    {
        return Err(format!(
            "entry `{}` must be a relative path inside the plugin directory",
            m.entry
        ));
    }
    let source =
        read_regular_in(dir, entry, MAX_SOURCE).map_err(|e| format!("entry `{}`: {e}", m.entry))?;
    let draft = Draft {
        name: m.name,
        description: m.description,
        source,
        uses: m.uses,
        parameters: json_of(m.parameters, "parameters")?,
        output_schema: json_of(m.output_schema, "output_schema")?,
        timeout_secs: m.timeout_secs,
    };
    build(draft, dir, origin).map_err(|e| match e.strip_prefix("script ") {
        Some(rest) => format!("entry `{}` {rest}", m.entry),
        None => e,
    })
}

/// Load a Tier 2 subprocess plugin (MOON-375). A project one is refused unless the operator
/// approved its exact content.
fn load_subprocess(dir: &Path, origin: Origin, m: Manifest) -> Result<Plugin, String> {
    if origin == Origin::Agent {
        return Err("agents cannot create subprocess plugins".into());
    }
    if !m.uses.is_empty() {
        return Err("`uses` is for script plugins; a subprocess plugin declares `requires`".into());
    }
    if m.entry != default_entry() {
        return Err("`entry` is for script plugins; a subprocess plugin declares `command`".into());
    }
    let not_approved = || {
        format!(
            "subprocess plugins in a repository are operator-only: review {} and run \
             `bee plugin approve {}` to allow this exact content",
            dir.display(),
            dir.display()
        )
    };
    // Avoid walking and hashing up to 256 MiB of an unapproved repository plugin directory on
    // startup when the operator has not recorded any approval for it.
    if origin == Origin::Project && !subprocess::has_approval_entry(dir) {
        return Err(not_approved());
    }
    let (spec, effect) = subprocess::spec(
        dir,
        m.command,
        m.effect_class.as_deref(),
        m.recovery.as_deref(),
        m.requires,
    )?;
    if origin == Origin::Project && !subprocess::approved(dir, &spec.fingerprint) {
        return Err(not_approved());
    }
    let d = Draft {
        name: m.name,
        description: m.description,
        source: String::new(),
        uses: Vec::new(),
        parameters: json_of(m.parameters, "parameters")?,
        output_schema: json_of(m.output_schema, "output_schema")?,
        timeout_secs: m.timeout_secs,
    };
    validated(d, dir, origin, Runtime::Subprocess(spec), effect)
}

/// Validate `draft` into a script plugin: its script and `uses`, then what every plugin checks.
pub fn build(d: Draft, dir: &Path, origin: Origin) -> Result<Plugin, String> {
    if d.source.len() > MAX_SOURCE {
        return Err(format!("script exceeds {} KiB", MAX_SOURCE / 1024));
    }
    crate::script::psychoscript::compile_check(&d.source)
        .map_err(|e| format!("script does not compile: {e}"))?;
    let mut uses = d.uses.clone();
    uses.sort();
    uses.dedup();
    let effect = derive_effect(&uses)?;
    validated(Draft { uses, ..d }, dir, origin, Runtime::Script, effect)
}

/// The checks every plugin passes: name, description, timeout and schemas.
fn validated(
    d: Draft,
    dir: &Path,
    origin: Origin,
    runtime: Runtime,
    effect: EffectClass,
) -> Result<Plugin, String> {
    if !valid_name(&d.name) {
        return Err(format!(
            "name `{}` must be 2–48 characters of a-z, 0-9 and _, starting with a letter",
            d.name
        ));
    }
    if crate::tools::is_known_tool(&d.name)
        || crate::tools::MCP_DISCOVERY_TOOLS.contains(&d.name.as_str())
    {
        return Err(format!(
            "name `{}` is a built-in bee tool; pick another",
            d.name
        ));
    }
    let description = d.description.trim();
    if description.is_empty() {
        return Err("description is empty".into());
    }
    if description.len() > MAX_DESCRIPTION_BYTES {
        return Err(format!(
            "description exceeds {} KiB",
            MAX_DESCRIPTION_BYTES / 1024
        ));
    }
    if let Some(t) = d.timeout_secs {
        if t == 0 || t > MAX_TIMEOUT_SECS {
            return Err(format!("timeout_secs must be 1..={MAX_TIMEOUT_SECS}"));
        }
    }
    let uses = d.uses;
    let parameters = match d.parameters {
        Some(p) if p.get("type").and_then(Value::as_str) != Some("object") => {
            return Err("parameters must be a JSON Schema with type = \"object\"".into())
        }
        Some(p) => p,
        None => {
            serde_json::json!({"type": "object", "properties": {}, "additionalProperties": false})
        }
    };
    if serde_json::to_vec(&parameters).map_or(usize::MAX, |b| b.len()) > MAX_SCHEMA_BYTES {
        return Err(format!(
            "parameters schema exceeds {} KiB",
            MAX_SCHEMA_BYTES / 1024
        ));
    }
    if let Some(o) = &d.output_schema {
        if !o.is_object() {
            return Err("output_schema must be a JSON Schema object".into());
        }
        if serde_json::to_vec(o).map_or(usize::MAX, |b| b.len()) > MAX_SCHEMA_BYTES {
            return Err(format!(
                "output_schema exceeds {} KiB",
                MAX_SCHEMA_BYTES / 1024
            ));
        }
    }
    Ok(Plugin {
        name: d.name,
        description: description.to_string(),
        dir: dir.to_path_buf(),
        origin,
        source: d.source,
        uses,
        parameters,
        output_schema: d.output_schema,
        timeout_secs: d.timeout_secs,
        effect,
        runtime,
    })
}

/// The `tool.toml` that [`load`] reads back as script plugin `p` (its script goes in `main.ts`).
/// A subprocess plugin's manifest is its file on disk; this refuses one.
pub fn manifest_toml(p: &Plugin) -> Result<String, String> {
    if !p.is_script() {
        return Err(format!(
            "`{}` is a subprocess plugin; read its tool.toml",
            p.name
        ));
    }
    let mut t = toml::map::Map::new();
    t.insert("name".into(), p.name.clone().into());
    t.insert("description".into(), p.description.clone().into());
    t.insert("runtime".into(), RUNTIME.into());
    t.insert("entry".into(), "main.ts".into());
    t.insert(
        "uses".into(),
        toml::Value::Array(p.uses.iter().cloned().map(Into::into).collect()),
    );
    if let Some(s) = p.timeout_secs {
        t.insert("timeout_secs".into(), toml::Value::Integer(s as i64));
    }
    let as_toml = |v: &Value, what: &str| {
        toml::Value::try_from(v).map_err(|e| format!("{what} cannot be written as TOML: {e}"))
    };
    t.insert("parameters".into(), as_toml(&p.parameters, "parameters")?);
    if let Some(o) = &p.output_schema {
        t.insert("output_schema".into(), as_toml(o, "output_schema")?);
    }
    toml::to_string(&toml::Value::Table(t)).map_err(|e| e.to_string())
}

/// Every plugin under `root` (one directory per plugin), sorted by name.
pub fn scan(root: &Path, origin: Origin) -> (Vec<Plugin>, Vec<Problem>) {
    let mut ok = Vec::new();
    let mut bad = Vec::new();
    let Ok(entries) = std::fs::read_dir(root) else {
        return (ok, bad);
    };
    let mut dirs: Vec<(PathBuf, bool)> = entries
        .filter_map(Result::ok)
        // Dot directories are staging areas or set-aside plugins, never plugins.
        .filter(|e| !e.file_name().to_string_lossy().starts_with('.'))
        .filter(|e| e.path().join(MANIFEST).exists())
        .map(|e| (e.path(), e.file_type().is_ok_and(|t| t.is_symlink())))
        .collect();
    dirs.sort();
    if origin == Origin::Project && dirs.len() > MAX_PROJECT_PLUGINS {
        bad.push(Problem {
            dir: root.to_path_buf(),
            reason: format!(
                "has {} plugins, exceeding the project limit of {MAX_PROJECT_PLUGINS}; only the \
                 first {MAX_PROJECT_PLUGINS} were considered",
                dirs.len()
            ),
        });
        dirs.truncate(MAX_PROJECT_PLUGINS);
    }
    for (dir, symlink) in dirs {
        if symlink {
            bad.push(Problem {
                dir,
                reason: "is a symlink; a plugin must be a real directory here".into(),
            });
            continue;
        }
        match load(&dir, origin) {
            Ok(p) if ok.iter().any(|o: &Plugin| o.name == p.name) => bad.push(Problem {
                dir,
                reason: format!(
                    "another plugin in {} is already named `{}`",
                    root.display(),
                    p.name
                ),
            }),
            Ok(p) => ok.push(p),
            Err(reason) => bad.push(Problem { dir, reason }),
        }
    }
    (ok, bad)
}

/// The operator's plugins, then the project's. A project plugin whose name an operator plugin
/// already uses is refused, not merged.
pub fn discover(workdir: Option<&Path>) -> (Vec<Plugin>, Vec<Problem>) {
    let (mut plugins, mut problems) = match user_dir() {
        Some(d) => scan(&d, Origin::User),
        None => (Vec::new(), Vec::new()),
    };
    if let Some(w) = workdir {
        // `.bee` or `.bee/plugins` as a symlink could borrow another repository's plugins, and
        // with them its approvals.
        let root = project_dir(w);
        for d in [w.join(".bee"), root.clone()] {
            if std::fs::symlink_metadata(&d).is_ok_and(|m| m.file_type().is_symlink()) {
                problems.push(Problem {
                    dir: d,
                    reason: "is a symlink; project plugins load only from a real directory".into(),
                });
                return (plugins, problems);
            }
        }
        let (project, bad) = scan(&root, Origin::Project);
        problems.extend(bad);
        for p in project {
            if plugins.iter().any(|u| u.name == p.name) {
                problems.push(Problem {
                    dir: p.dir,
                    reason: format!(
                        "a user plugin is already named `{}`; project plugins cannot shadow it",
                        p.name
                    ),
                });
            } else {
                plugins.push(p);
            }
        }
    }
    (plugins, problems)
}

fn type_ok(v: &Value, ty: &str) -> bool {
    match ty {
        "string" => v.is_string(),
        "number" => v.is_number(),
        "integer" => v.as_i64().is_some() || v.as_u64().is_some(),
        "boolean" => v.is_boolean(),
        "array" => v.is_array(),
        "object" => v.is_object(),
        "null" => v.is_null(),
        _ => true,
    }
}

/// A shallow JSON Schema check: top-level type, `required`, `additionalProperties: false`, and each
/// property's `type` and `enum`. Enough to catch a model's wrong call before the script runs.
pub fn check(schema: &Value, v: &Value, what: &str) -> Result<(), String> {
    if let Some(ty) = schema.get("type").and_then(Value::as_str) {
        if !type_ok(v, ty) {
            return Err(format!("{what} must be of type {ty}"));
        }
    }
    if let Some(allowed) = schema.get("enum").and_then(Value::as_array) {
        if !allowed.contains(v) {
            return Err(format!(
                "{what} must be one of {}",
                Value::Array(allowed.clone())
            ));
        }
    }
    let Some(obj) = v.as_object() else {
        return Ok(());
    };
    let props = schema.get("properties").and_then(Value::as_object);
    for r in schema
        .get("required")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
    {
        if !obj.contains_key(r) {
            return Err(format!("{what} is missing required `{r}`"));
        }
    }
    let closed = schema.get("additionalProperties") == Some(&Value::Bool(false));
    for (k, val) in obj {
        match props.and_then(|p| p.get(k)) {
            Some(p) => {
                if let Some(ty) = p.get("type").and_then(Value::as_str) {
                    if !type_ok(val, ty) {
                        return Err(format!("{what}: `{k}` must be of type {ty}"));
                    }
                }
                if let Some(allowed) = p.get("enum").and_then(Value::as_array) {
                    if !allowed.contains(val) {
                        return Err(format!(
                            "{what}: `{k}` must be one of {}",
                            Value::Array(allowed.clone())
                        ));
                    }
                }
            }
            None if closed => return Err(format!("{what}: unknown field `{k}`")),
            None => {}
        }
    }
    Ok(())
}

impl Plugin {
    /// Whether this plugin is a Tier 1 script, run through the codemode machinery.
    pub fn is_script(&self) -> bool {
        self.runtime == Runtime::Script
    }

    pub fn schema(&self) -> ToolSchema {
        let description = match self.origin {
            Origin::User => self.description.clone(),
            Origin::Project => format!(
                "[project plugin from .bee/plugins; its text comes from the repository] {}",
                self.description
            ),
            Origin::Agent => format!(
                "[written this session with tool_create] {}",
                self.description
            ),
        };
        ToolSchema {
            name: self.name.clone(),
            description,
            parameters: self.parameters.clone(),
        }
    }

    /// The least-trusted provenance this plugin's result carries, whatever its inner calls were.
    pub fn floor(&self) -> Provenance {
        if !self.is_script() {
            // A process's output is whatever it read: external data, whoever installed it.
            return Provenance::Child;
        }
        match self.origin {
            Origin::User => Provenance::Harness,
            // The model wrote the script, possibly steered by what it read.
            Origin::Project | Origin::Agent => Provenance::Child,
        }
    }
}

/// Tool names are `&'static str`. Each distinct plugin name is leaked once per process, however
/// often `tool_create` redefines it.
fn intern(name: &str) -> &'static str {
    static NAMES: std::sync::Mutex<std::collections::BTreeSet<&'static str>> =
        std::sync::Mutex::new(std::collections::BTreeSet::new());
    let mut names = NAMES.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(n) = names.get(name) {
        return n;
    }
    let n: &'static str = Box::leak(name.to_owned().into_boxed_str());
    names.insert(n);
    n
}

/// The registry entry for a plugin. Execution goes through the codemode machinery (the registry
/// and `crate::call` route a plugin's name there); `call` is only reached by a caller that
/// bypasses both, and refuses.
pub struct PluginTool {
    pub plugin: Arc<Plugin>,
    name: &'static str,
}

impl PluginTool {
    pub fn new(plugin: Plugin) -> Self {
        let name = intern(&plugin.name);
        Self {
            plugin: Arc::new(plugin),
            name,
        }
    }
}

#[async_trait::async_trait]
impl Tool for PluginTool {
    fn name(&self) -> &'static str {
        self.name
    }
    fn schema(&self) -> ToolSchema {
        self.plugin.schema()
    }
    fn effect_class(&self) -> EffectClass {
        self.plugin.effect
    }
    /// Never batched with other calls: a script plugin's inner calls must each pass the per-call
    /// hooks, which a parallel batch runs only once for the outer call, and a subprocess plugin's
    /// effects are its author's to describe, not bee's to overlap.
    fn is_parallel_safe(&self) -> bool {
        false
    }
    fn plugin(&self) -> Option<Arc<Plugin>> {
        Some(Arc::clone(&self.plugin))
    }
    /// A script plugin is a reconciled script in a durable session, not a leaf: its own contract,
    /// so a plugin that switches between script and subprocess changes the durable fingerprint and
    /// a saved session refuses to resume across the switch.
    fn durable_contract(&self) -> crate::tools::ToolContract {
        if self.plugin.is_script() {
            crate::tools::ToolContract {
                version: 2,
                recovery: crate::session::durable::RecoveryPolicy::Reconcile,
            }
        } else {
            self.effect_class().default_contract()
        }
    }
    /// A subprocess plugin runs here, as any other tool. A script plugin runs through the codemode
    /// machinery (the registry and `crate::call` route its name there), so reaching `call` means
    /// the caller bypassed both, and it refuses.
    async fn call(&self, arguments: Value, sandbox: &Sandbox) -> ToolResult {
        match &self.plugin.runtime {
            Runtime::Subprocess(spec) => {
                subprocess::run(&self.plugin, spec, arguments, sandbox).await
            }
            Runtime::Script => crate::tools::runtime::ToolFailure::unavailable(
                "plugin tools run through the tool registry",
                None,
            )
            .into_tool_result(),
        }
    }
}

/// Plugins keyed by name, for `bee plugin list` and doctor.
pub fn by_name(plugins: Vec<Plugin>) -> BTreeMap<String, Plugin> {
    plugins.into_iter().map(|p| (p.name.clone(), p)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write(dir: &Path, manifest: &str, script: &str) {
        std::fs::create_dir_all(dir).unwrap();
        std::fs::write(dir.join(MANIFEST), manifest).unwrap();
        std::fs::write(dir.join("main.ts"), script).unwrap();
    }

    const OK: &str = r#"
name = "count_todos"
description = "Count TODO lines in a file."
uses = ["read_file"]
[parameters]
type = "object"
required = ["path"]
additionalProperties = false
[parameters.properties.path]
type = "string"
"#;

    #[test]
    fn a_read_only_plugin_loads_as_a_pure_read() {
        let t = tempfile::tempdir().unwrap();
        write(t.path(), OK, "const r = await tools.read_file({ path: inputs.path });\nreturn r.text.split('TODO').length - 1;");
        let p = load(t.path(), Origin::User).unwrap();
        assert_eq!(p.name, "count_todos");
        assert_eq!(p.effect, EffectClass::PureRead);
        assert_eq!(p.uses, ["read_file"]);
        assert_eq!(p.floor(), Provenance::Harness);
    }

    #[test]
    fn effects_take_the_strongest_use() {
        assert_eq!(
            derive_effect(&["read_file".into(), "write_file".into()]).unwrap(),
            EffectClass::ConvergentWrite
        );
        assert_eq!(
            derive_effect(&["read_file".into(), "bash".into()]).unwrap(),
            EffectClass::ExternalEffect
        );
        assert_eq!(
            derive_effect(&["mcp__fs__read".into()]).unwrap(),
            EffectClass::ExternalEffect
        );
        assert_eq!(derive_effect(&[]).unwrap(), EffectClass::PureRead);
        assert!(derive_effect(&["codemode".into()]).is_err());
        assert!(derive_effect(&["finish".into()]).is_err());
        assert!(derive_effect(&["no_such_tool".into()]).is_err());
    }

    #[test]
    fn reserved_names_symlinks_and_duplicates_are_refused() {
        let t = tempfile::tempdir().unwrap();
        for name in ["mcp_list_tools", "mcp_describe_tool"] {
            let d = t.path().join(name);
            write(&d, &OK.replace("count_todos", name), "return 1;");
            assert!(load(&d, Origin::Project).unwrap_err().contains("built-in"));
        }

        #[cfg(unix)]
        {
            let outside = t.path().join("outside.ts");
            std::fs::write(&outside, "return 1;").unwrap();
            let d = t.path().join("linked");
            write(&d, OK, "return 1;");
            std::fs::remove_file(d.join("main.ts")).unwrap();
            std::os::unix::fs::symlink(&outside, d.join("main.ts")).unwrap();
            assert!(load(&d, Origin::Project).unwrap_err().contains("symlink"));

            let root = t.path().join("root");
            std::fs::create_dir_all(&root).unwrap();
            let real = t.path().join("realdir");
            write(&real, OK, "return 1;");
            std::os::unix::fs::symlink(&real, root.join("via_link")).unwrap();
            let (ok, bad) = scan(&root, Origin::Project);
            assert!(ok.is_empty());
            assert!(bad[0].reason.contains("symlink"), "{:?}", bad);
        }

        let root = t.path().join("dups");
        write(&root.join("a"), OK, "return 1;");
        write(&root.join("b"), OK, "return 2;");
        let (ok, bad) = scan(&root, Origin::User);
        assert_eq!(ok.len(), 1);
        assert!(bad[0].reason.contains("another plugin"), "{:?}", bad);
    }

    #[test]
    fn a_top_level_enum_is_checked() {
        let s = serde_json::json!({"type": "string", "enum": ["ok", "err"]});
        assert!(check(&s, &serde_json::json!("ok"), "result").is_ok());
        assert!(check(&s, &serde_json::json!("maybe"), "result")
            .unwrap_err()
            .contains("one of"));
    }

    #[test]
    fn bad_manifests_say_why() {
        let t = tempfile::tempdir().unwrap();
        let cases = [
            (OK.replace("count_todos", "bash"), "built-in"),
            (OK.replace("count_todos", "Bad-Name"), "name"),
            (
                OK.replace("uses = [\"read_file\"]", "uses = [\"ask_user\"]"),
                "session control",
            ),
            (
                OK.replace("[parameters]", "runtime = \"python\"\n[parameters]"),
                "runtime",
            ),
            (
                OK.replace(
                    "description = \"Count TODO lines in a file.\"",
                    "description = \"\"",
                ),
                "description",
            ),
            (
                OK.replace("[parameters]", "entry = \"../x.ts\"\n[parameters]"),
                "relative path",
            ),
            (
                OK.replace("[parameters]", "bogus = 1\n[parameters]"),
                "unknown field",
            ),
        ];
        for (i, (m, want)) in cases.iter().enumerate() {
            let d = t.path().join(format!("p{i}"));
            write(&d, m, "return 1;");
            let err = load(&d, Origin::User).unwrap_err();
            assert!(err.contains(want), "case {i}: {err}");
        }
        let d = t.path().join("syntax");
        write(&d, OK, "return (;");
        assert!(load(&d, Origin::User)
            .unwrap_err()
            .contains("does not compile"));
    }

    #[test]
    fn project_plugins_cannot_shadow_user_plugins_and_are_marked() {
        let home = tempfile::tempdir().unwrap();
        let proj = tempfile::tempdir().unwrap();
        write(
            &home.path().join("bee/plugins/count_todos"),
            OK,
            "return 1;",
        );
        write(
            &proj.path().join(".bee/plugins/count_todos"),
            OK,
            "return 2;",
        );
        write(
            &proj.path().join(".bee/plugins/other"),
            &OK.replace("count_todos", "other_tool"),
            "return 3;",
        );
        let (user, _) = scan(&home.path().join("bee/plugins"), Origin::User);
        let (project, _) = scan(&project_dir(proj.path()), Origin::Project);
        assert_eq!(user.len(), 1);
        assert_eq!(project.len(), 2);
        // discover() reads XDG_CONFIG_HOME; exercise the merge rule directly.
        let mut all = user;
        let mut refused = 0;
        for p in project {
            if all.iter().any(|u| u.name == p.name) {
                refused += 1;
            } else {
                all.push(p);
            }
        }
        assert_eq!(refused, 1);
        let other = all.iter().find(|p| p.name == "other_tool").unwrap();
        assert_eq!(other.floor(), Provenance::Child);
        assert!(other.schema().description.starts_with("[project plugin"));
    }

    #[test]
    fn argument_checks_cover_required_unknown_and_types() {
        let s = serde_json::json!({"type": "object", "required": ["path"], "additionalProperties": false,
            "properties": {"path": {"type": "string"}, "mode": {"type": "string", "enum": ["a", "b"]}}});
        assert!(check(&s, &serde_json::json!({"path": "x"}), "args").is_ok());
        assert!(check(&s, &serde_json::json!({}), "args")
            .unwrap_err()
            .contains("required"));
        assert!(check(&s, &serde_json::json!({"path": 1}), "args")
            .unwrap_err()
            .contains("type string"));
        assert!(check(&s, &serde_json::json!({"path": "x", "z": 1}), "args")
            .unwrap_err()
            .contains("unknown"));
        assert!(
            check(&s, &serde_json::json!({"path": "x", "mode": "c"}), "args")
                .unwrap_err()
                .contains("one of")
        );
    }

    #[test]
    fn intermediate_symlink_entry_empty_entry_and_fifo_are_refused() {
        let t = tempfile::tempdir().unwrap();
        // Empty entry path must be rejected before reading `dir`.
        let empty = t.path().join("empty_entry");
        write(
            &empty,
            &OK.replace("[parameters]", "entry = \"\"\n[parameters]"),
            "return 1;",
        );
        assert!(load(&empty, Origin::Project)
            .unwrap_err()
            .contains("relative path"));

        #[cfg(unix)]
        {
            // Intermediate symlink component: `.bee/plugins/p/sub -> outside_dir`.
            let outside_dir = t.path().join("outside_dir");
            std::fs::create_dir_all(&outside_dir).unwrap();
            std::fs::write(outside_dir.join("secret.ts"), "return 'leaked';").unwrap();
            let nested = t.path().join("nested_link");
            std::fs::create_dir_all(&nested).unwrap();
            std::fs::write(
                nested.join(MANIFEST),
                OK.replace("[parameters]", "entry = \"sub/secret.ts\"\n[parameters]"),
            )
            .unwrap();
            std::os::unix::fs::symlink(&outside_dir, nested.join("sub")).unwrap();
            let err = load(&nested, Origin::Project).unwrap_err();
            assert!(err.contains("symlink"), "{err}");

            // Direct `load()` on a symlinked plugin directory is also refused.
            let real = t.path().join("real_plugin");
            write(&real, OK, "return 1;");
            let linked_dir = t.path().join("linked_plugin");
            std::os::unix::fs::symlink(&real, &linked_dir).unwrap();
            let err = load(&linked_dir, Origin::Project).unwrap_err();
            assert!(err.contains("symlink"), "{err}");

            // A FIFO at `main.ts` fails immediately without blocking startup.
            let fifo_dir = t.path().join("fifo_plugin");
            std::fs::create_dir_all(&fifo_dir).unwrap();
            std::fs::write(fifo_dir.join(MANIFEST), OK).unwrap();
            let fifo = fifo_dir.join("main.ts");
            let c = std::ffi::CString::new(fifo.to_str().unwrap()).unwrap();
            // SAFETY: `c` is a valid NUL-terminated path.
            assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o644) }, 0);
            let err = load(&fifo_dir, Origin::Project).unwrap_err();
            assert!(err.contains("not a regular file"), "{err}");
        }
    }

    #[test]
    fn project_plugin_scan_caps_count_and_enforces_schema_bounds() {
        let t = tempfile::tempdir().unwrap();
        let root = t.path().join("project_plugins");
        for i in 0..(MAX_PROJECT_PLUGINS + 3) {
            let name = format!("tool_{i:03}");
            let dir = root.join(&name);
            write(&dir, &OK.replace("count_todos", &name), "return 1;");
        }
        let (ok, bad) = scan(&root, Origin::Project);
        assert_eq!(ok.len(), MAX_PROJECT_PLUGINS);
        assert!(
            bad.iter()
                .any(|p| p.reason.contains(&MAX_PROJECT_PLUGINS.to_string())),
            "{bad:?}"
        );

        let huge_desc = "x".repeat(MAX_DESCRIPTION_BYTES + 1);
        let err = build(
            Draft {
                name: "big_desc".into(),
                description: huge_desc,
                source: "return 1;".into(),
                uses: vec![],
                parameters: None,
                output_schema: None,
                timeout_secs: None,
            },
            Path::new(""),
            Origin::Agent,
        )
        .unwrap_err();
        assert!(err.contains("description exceeds"), "{err}");

        let huge_schema = serde_json::json!({
            "type": "object",
            "properties": {
                "blob": { "type": "string", "description": "a".repeat(MAX_SCHEMA_BYTES + 1) }
            }
        });
        let err = build(
            Draft {
                name: "big_schema".into(),
                description: "valid".into(),
                source: "return 1;".into(),
                uses: vec![],
                parameters: Some(huge_schema),
                output_schema: None,
                timeout_secs: None,
            },
            Path::new(""),
            Origin::Agent,
        )
        .unwrap_err();
        assert!(err.contains("parameters schema exceeds"), "{err}");
    }
}
