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
//! **Authority.** The plugin adds none by itself. `requires` (filesystem, exec, net, as in a
//! skill) plus the plugin's own directory and command is proposed as a grant when it is called,
//! bounded by the policy ceiling and put to the operator like a skill's. Its effect class is
//! declared, and defaults to session control, which keeps it out of codemode.
//!
//! **Trust.** A subprocess plugin in a repository's `.bee/plugins/` would run code the repository
//! chose, so it is refused unless the operator approved that exact content with
//! `bee plugin approve <dir>`; any change to its files needs approving again.

use std::collections::BTreeMap;
use std::path::{Component, Path, PathBuf};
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
/// Largest reply (stdout) a subprocess plugin may write.
pub const OUTPUT_CAP: usize = 1024 * 1024;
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
    /// What a call proposes as a grant: `[requires]` plus the plugin's directory and program.
    pub requires: GrantDelta,
    /// SHA-256 of the manifest and every plugin file the command names, for approvals.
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

fn inside(dir: &Path, rel: &str) -> Result<PathBuf, String> {
    let rest = rel.trim_start_matches("./");
    let p = Path::new(rest);
    if rest.is_empty() || p.components().any(|c| !matches!(c, Component::Normal(_))) {
        return Err(format!(
            "`{rel}` must name a file inside the plugin directory"
        ));
    }
    let full = dir.join(p);
    let meta = std::fs::symlink_metadata(&full).map_err(|e| format!("`{rel}`: {e}"))?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!("`{rel}` must be a regular file, not a symlink"));
    }
    Ok(full)
}

/// Validate a subprocess manifest's runtime fields for the plugin in `dir`. `manifest` is the raw
/// `tool.toml`, which the fingerprint covers.
pub(super) fn spec(
    dir: &Path,
    manifest: &str,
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
    if command.is_empty() {
        return Err("runtime = \"subprocess\" needs `command = [\"./run\", ...]`".into());
    }
    let dir = dir
        .canonicalize()
        .map_err(|e| format!("cannot resolve {}: {e}", dir.display()))?;
    let mut hasher = Sha256::new();
    hasher.update(manifest.as_bytes());
    let mut resolved = Vec::with_capacity(command.len());
    for (i, part) in command.iter().enumerate() {
        if part.starts_with("./") {
            let full = inside(&dir, part)?;
            let bytes = std::fs::read(&full).map_err(|e| format!("`{part}`: {e}"))?;
            hasher.update((part.len() as u64).to_le_bytes());
            hasher.update(part.as_bytes());
            hasher.update(Sha256::digest(&bytes));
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
    // The plugin must be able to read its own files and run its own program.
    delta
        .filesystem
        .entry(dir.to_string_lossy().into_owned())
        .or_insert(bee_core::Access::Read);
    if Path::new(&resolved[0]).is_absolute() && !delta.exec.contains(&resolved[0]) {
        delta.exec.push(resolved[0].clone());
    }
    Ok((
        Spec {
            command: resolved,
            requires: delta,
            fingerprint: format!("{:x}", hasher.finalize()),
        },
        effect,
    ))
}

/// The operator's approvals: canonical plugin directory -> approved fingerprint.
fn approvals(user_dir: &Path) -> BTreeMap<String, String> {
    std::fs::read_to_string(user_dir.join(APPROVALS))
        .ok()
        .and_then(|t| serde_json::from_str(&t).ok())
        .unwrap_or_default()
}

/// Whether the operator approved the project subprocess plugin in `dir` with this exact content.
pub fn approved(dir: &Path, fingerprint: &str) -> bool {
    let (Some(user), Ok(dir)) = (super::user_dir(), dir.canonicalize()) else {
        return false;
    };
    approvals(&user)
        .get(dir.to_string_lossy().as_ref())
        .is_some_and(|f| f == fingerprint)
}

/// Record (or, with `revoke`, drop) the operator's approval of `dir` at `fingerprint`.
pub fn set_approval(dir: &Path, fingerprint: &str, revoke: bool) -> Result<PathBuf, String> {
    let user = super::user_dir().ok_or("no plugin directory: set HOME or XDG_CONFIG_HOME")?;
    let dir = dir
        .canonicalize()
        .map_err(|e| format!("cannot resolve {}: {e}", dir.display()))?;
    let mut all = approvals(&user);
    let key = dir.to_string_lossy().into_owned();
    if revoke {
        all.remove(&key);
    } else {
        all.insert(key, fingerprint.to_string());
    }
    std::fs::create_dir_all(&user).map_err(|e| format!("cannot create {}: {e}", user.display()))?;
    let path = user.join(APPROVALS);
    let tmp = user.join(format!(".{APPROVALS}.{}", std::process::id()));
    let text = serde_json::to_string_pretty(&all).map_err(|e| e.to_string())?;
    std::fs::write(&tmp, text)
        .and_then(|()| std::fs::rename(&tmp, &path))
        .map_err(|e| format!("cannot write {}: {e}", path.display()))?;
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
    let result = match run {
        Err(e) => {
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
    if let (Some(schema), false) = (&plugin.output_schema, reply.is_error) {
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
    let mut out = if reply.is_error || reply.failure.is_some() {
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

/// Proposes a subprocess plugin's `requires` before each of its calls, as
/// [`crate::grants::escalate::SkillEscalationHook`] does for a skill. Escalation asks only for what
/// is not already held, so the operator is asked once.
pub struct PluginEscalationHook {
    requires: BTreeMap<String, GrantDelta>,
}

impl PluginEscalationHook {
    /// A hook over the subprocess plugins among `plugins`, or `None` when there are none.
    pub fn new<'a>(plugins: impl IntoIterator<Item = &'a super::Plugin>) -> Option<Self> {
        let requires: BTreeMap<String, GrantDelta> = plugins
            .into_iter()
            .filter_map(|p| match &p.runtime {
                super::Runtime::Subprocess(s) => Some((p.name.clone(), s.requires.clone())),
                super::Runtime::Script => None,
            })
            .collect();
        (!requires.is_empty()).then_some(Self { requires })
    }
}

#[async_trait::async_trait]
impl LoopHook for PluginEscalationHook {
    fn observes(&self, kind: StepEventKind) -> bool {
        kind == StepEventKind::BeforeToolCall
    }

    async fn on_event(&self, ev: &StepEvent<'_>) -> Flow {
        match ev {
            StepEvent::BeforeToolCall(call) => match self.requires.get(&call.name) {
                Some(d) if !d.is_empty() => Flow::Escalate(d.clone()),
                _ => Flow::Continue,
            },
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
    fn a_subprocess_manifest_loads_with_its_requires_and_own_directory() {
        let t = plugin_dir(&format!(
            "{BASE}command = [\"./run\", \"--fast\"]\neffect_class = \"read\"\n\
             [requires]\nfilesystem = {{ \"/usr/share\" = \"read\" }}\nnet = [\"example.com:443\"]\n"
        ));
        let p = load(t.path(), Origin::User).unwrap();
        assert_eq!(p.effect, EffectClass::PureRead);
        assert!(!p.is_script());
        let crate::plugins::Runtime::Subprocess(s) = &p.runtime else {
            panic!("subprocess")
        };
        let dir = t.path().canonicalize().unwrap();
        assert_eq!(s.command[0], dir.join("run").to_string_lossy());
        assert_eq!(s.command[1], "--fast");
        assert_eq!(s.requires.exec, [s.command[0].clone()]);
        assert_eq!(s.requires.net, ["example.com:443"]);
        assert!(s.requires.filesystem.contains_key("/usr/share"));
        assert!(s.requires.filesystem.contains_key(dir.to_str().unwrap()));
        assert_eq!(s.fingerprint.len(), 64);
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
    }

    #[test]
    fn the_fingerprint_follows_the_files_the_command_names() {
        let t = plugin_dir(&format!("{BASE}command = [\"./run\"]\n"));
        let fp = |d: &Path| match load(d, Origin::User).unwrap().runtime {
            crate::plugins::Runtime::Subprocess(s) => s.fingerprint,
            crate::plugins::Runtime::Script => unreachable!(),
        };
        let before = fp(t.path());
        assert_eq!(before, fp(t.path()));
        std::fs::write(t.path().join("run"), "#!/bin/sh\necho changed\n").unwrap();
        assert_ne!(before, fp(t.path()));
    }

    #[tokio::test]
    async fn the_escalation_hook_proposes_only_subprocess_requires() {
        let t = plugin_dir(&format!("{BASE}command = [\"./run\"]\n"));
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
            Flow::Escalate(d) => assert!(!d.filesystem.is_empty()),
            other => panic!("expected a grant proposal, got {other:?}"),
        }
        let c = call("read_file");
        assert!(matches!(
            hook.on_event(&StepEvent::BeforeToolCall(&c)).await,
            Flow::Continue
        ));
    }
}
