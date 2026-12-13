//! Agent-authored plugin candidates (MOON-374): what `tool_create` with `scope = "candidate"`
//! proposes, waiting for the operator.
//!
//! A candidate is one revision directory, `<plugins>/candidates/<name>/<id>/`, holding the
//! `tool.toml` and `main.ts` a plugin directory holds, plus `fixture.json` with the inputs the
//! agent tested it on. Sessions never load candidates: `scan` reads only directories with a
//! manifest at their top. Only the operator moves one into the active plugins, with
//! `bee plugin promote`. Promotion and removal are reversible: whatever they replace or remove is
//! moved under `<plugins>/.removed/`, never deleted.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::Value;

use super::{load, manifest_toml, Origin, Plugin, MANIFEST};

pub const DIR: &str = "candidates";
pub const REMOVED: &str = ".removed";
pub const FIXTURE: &str = "fixture.json";
/// Revisions kept per candidate name; proposing past this is refused until the operator acts.
pub const MAX_REVISIONS: usize = 20;
/// Revisions pending across every name.
pub const MAX_PENDING: usize = 100;

/// One proposed revision.
#[derive(Debug)]
pub struct Candidate {
    pub name: String,
    /// The rollback ID: `c<unix milliseconds>-<hash>`, so IDs sort by age.
    pub id: String,
    pub dir: PathBuf,
    /// The plugin, or why it no longer loads (a tool it uses was removed, say).
    pub plugin: Result<Plugin, String>,
    pub fixture: Vec<Value>,
}

fn root(plugins: &Path) -> PathBuf {
    plugins.join(DIR)
}

fn new_id(p: &Plugin) -> String {
    static ID_SEQ: AtomicU64 = AtomicU64::new(0);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seq = ID_SEQ.fetch_add(1, Ordering::Relaxed);
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for b in p
        .name
        .bytes()
        .chain(p.source.bytes())
        .chain(nanos.to_le_bytes())
        .chain(seq.to_le_bytes())
        .chain(std::process::id().to_le_bytes())
    {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    format!(
        "c{:013}-{:08x}",
        nanos / 1_000_000,
        (hash & 0xffff_ffff) as u32
    )
}

fn real_dirs(dir: &Path) -> Vec<PathBuf> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut out: Vec<PathBuf> = entries
        .filter_map(Result::ok)
        .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
        // Dot directories are staging areas, never candidates.
        .filter(|e| !e.file_name().to_string_lossy().starts_with('.'))
        .map(|e| e.path())
        .collect();
    out.sort();
    out
}

/// Refuse anything but a plugin name before touching the disk: names are `[a-z0-9_]`, so a name
/// that passes cannot be empty, hidden, or a path.
fn checked(name: &str) -> Result<(), String> {
    if super::valid_name(name) {
        Ok(())
    } else {
        Err(format!("`{name}` is not a plugin name"))
    }
}

fn now_millis() -> u128 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0)
}

/// Whether a new revision of `name` may be proposed: `tool_create` checks this before it runs
/// any test, so a refusal costs nothing.
pub fn can_propose(plugins: &Path, name: &str) -> Result<(), String> {
    checked(name)?;
    let pending: usize = real_dirs(&root(plugins))
        .iter()
        .map(|d| real_dirs(d).len())
        .sum();
    if pending >= MAX_PENDING {
        return Err(format!(
            "{MAX_PENDING} candidate revisions are already pending; the operator must review them \
             first"
        ));
    }
    if real_dirs(&root(plugins).join(name)).len() >= MAX_REVISIONS {
        return Err(format!(
            "`{name}` already has {MAX_REVISIONS} pending candidate revisions; the operator must \
             promote or reject them first"
        ));
    }
    Ok(())
}

/// Write `files` into a fresh dot directory beside `target`, check it with `verify`, then rename
/// it into place, so no reader ever sees a half-written plugin. `target` must not exist.
fn stage(
    parent: &Path,
    target: &Path,
    files: &[(&str, &[u8])],
    verify: impl FnOnce(&Path) -> Result<(), String>,
) -> Result<(), String> {
    static STAGING_SEQ: AtomicU64 = AtomicU64::new(0);
    std::fs::create_dir_all(parent)
        .map_err(|e| format!("cannot create {}: {e}", parent.display()))?;
    let seq = STAGING_SEQ.fetch_add(1, Ordering::Relaxed);
    let staging = parent.join(format!(
        ".staging-{}-{}-{seq}",
        std::process::id(),
        now_millis()
    ));
    std::fs::create_dir(&staging)
        .map_err(|e| format!("cannot create {}: {e}", staging.display()))?;
    let done = files
        .iter()
        .try_for_each(|(f, bytes)| std::fs::write(staging.join(f), bytes))
        .map_err(|e| format!("cannot write {}: {e}", staging.display()))
        .and_then(|()| verify(&staging))
        .and_then(|()| {
            if std::fs::symlink_metadata(target).is_ok() {
                return Err(format!("{} already exists", target.display()));
            }
            std::fs::rename(&staging, target)
                .map_err(|e| format!("cannot move into {}: {e}", target.display()))
        });
    if done.is_err() {
        let _ = std::fs::remove_dir_all(&staging);
    }
    done
}

/// Write `p` as a new candidate revision under `plugins`, with the inputs it was tested on.
pub fn propose(plugins: &Path, p: &Plugin, fixture: &[Value]) -> Result<Candidate, String> {
    can_propose(plugins, &p.name)?;
    let by_name = root(plugins).join(&p.name);
    let id = new_id(p);
    let dir = by_name.join(&id);
    let manifest = manifest_toml(p)?;
    let fixture_json = serde_json::to_string_pretty(fixture).map_err(|e| e.to_string())?;
    // A candidate that would not load back is never left behind.
    stage(
        &by_name,
        &dir,
        &[
            (MANIFEST, manifest.as_bytes()),
            ("main.ts", p.source.as_bytes()),
            (FIXTURE, fixture_json.as_bytes()),
        ],
        |staged| {
            load_candidate_script(staged)
                .map(drop)
                .map_err(|e| format!("the candidate would not load back: {e}"))
        },
    )?;
    let plugin = load_candidate_script(&dir);
    Ok(Candidate {
        name: p.name.clone(),
        id,
        dir,
        plugin,
        fixture: fixture.to_vec(),
    })
}

fn load_candidate_script(dir: &Path) -> Result<Plugin, String> {
    let plugin = load(dir, Origin::User)?;
    if !plugin.is_script() {
        return Err(
            "candidates may only be script plugins; install and approve subprocess plugins \
             directly"
                .into(),
        );
    }
    Ok(plugin)
}

fn read_one(name: &str, dir: PathBuf) -> Candidate {
    let fixture = super::read_regular_in(&dir, Path::new(FIXTURE), 64 * 1024)
        .ok()
        .and_then(|t| serde_json::from_str::<Vec<Value>>(&t).ok())
        .unwrap_or_default();
    Candidate {
        name: name.to_string(),
        id: dir
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default(),
        plugin: load_candidate_script(&dir),
        dir,
        fixture,
    }
}

/// Every pending candidate revision, by name then oldest first.
pub fn list(plugins: &Path) -> Vec<Candidate> {
    let mut out = Vec::new();
    for by_name in real_dirs(&root(plugins)) {
        let Some(name) = by_name
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
        else {
            continue;
        };
        if !super::valid_name(&name) {
            continue;
        }
        for rev in real_dirs(&by_name) {
            out.push(read_one(&name, rev));
        }
    }
    out
}

/// The revision `id` of candidate `name`, or its newest revision.
pub fn find(plugins: &Path, name: &str, id: Option<&str>) -> Result<Candidate, String> {
    checked(name)?;
    let revs = real_dirs(&root(plugins).join(name));
    let dir = match id {
        Some(id) => revs
            .into_iter()
            .find(|d| d.file_name().is_some_and(|n| n == id))
            .ok_or_else(|| format!("candidate `{name}` has no revision `{id}`"))?,
        None => revs
            .into_iter()
            .next_back()
            .ok_or_else(|| format!("no candidate named `{name}`"))?,
    };
    Ok(read_one(name, dir))
}

/// Move `dir` under `<plugins>/.removed/`, and return where it went.
fn set_aside(plugins: &Path, dir: &Path, label: &str) -> Result<PathBuf, String> {
    let removed = plugins.join(REMOVED);
    std::fs::create_dir_all(&removed)
        .map_err(|e| format!("cannot create {}: {e}", removed.display()))?;
    let stamp = now_millis();
    let mut to = removed.join(format!("{label}-{stamp}"));
    let mut n = 1;
    // symlink_metadata: a dangling symlink counts as taken.
    while std::fs::symlink_metadata(&to).is_ok() {
        to = removed.join(format!("{label}-{stamp}-{n}"));
        n += 1;
    }
    std::fs::rename(dir, &to)
        .map_err(|e| format!("cannot move {} to {}: {e}", dir.display(), to.display()))?;
    Ok(to)
}

/// What `promote` did.
#[derive(Debug)]
pub struct Promoted {
    pub plugin_dir: PathBuf,
    /// Where the plugin it replaced went, if there was one.
    pub replaced: Option<PathBuf>,
}

/// Make candidate `name` (revision `id`, else the newest) the active plugin `<plugins>/<name>/`.
/// An active plugin of that name is refused unless `replace`, and then moved aside. The promoted
/// revision leaves the candidates; other revisions of the name stay pending.
pub fn promote(
    plugins: &Path,
    name: &str,
    id: Option<&str>,
    replace: bool,
) -> Result<Promoted, String> {
    let c = find(plugins, name, id)?;
    let plugin = c
        .plugin
        .map_err(|e| format!("candidate {} does not load: {e}", c.id))?;
    if !plugin.is_script() {
        return Err(format!(
            "candidate {} is not a script plugin; install and approve subprocess plugins directly",
            c.id
        ));
    }
    if plugin.name != name {
        return Err(format!(
            "candidate {} declares the name `{}`, not `{name}`; reject it",
            c.id, plugin.name
        ));
    }
    let target = plugins.join(name);
    let manifest = manifest_toml(&plugin)
        .map_err(|e| format!("cannot serialize candidate {} manifest: {e}", c.id))?;
    let script = plugin.source.into_bytes();
    let exists = std::fs::symlink_metadata(&target).is_ok();
    if exists && !replace {
        return Err(format!(
            "an active plugin `{name}` exists at {}; pass --replace to move it aside",
            target.display()
        ));
    }
    let replaced = if exists {
        Some(set_aside(plugins, &target, name)?)
    } else {
        None
    };
    let installed = stage(
        plugins,
        &target,
        &[(MANIFEST, manifest.as_bytes()), ("main.ts", &script)],
        |staged| load_candidate_script(staged).map(drop),
    );
    if let Err(e) = installed {
        if let Some(r) = &replaced {
            if let Err(re) = std::fs::rename(r, &target) {
                return Err(format!(
                    "{e}; failed to restore the replaced plugin from {} ({re})",
                    r.display()
                ));
            }
        }
        return Err(e);
    }
    let _ = std::fs::remove_dir_all(&c.dir);
    let _ = std::fs::remove_dir(root(plugins).join(name));
    Ok(Promoted {
        plugin_dir: target,
        replaced,
    })
}

/// Drop candidate `name`'s revision `id`, or every revision of it. Returns how many went.
pub fn reject(plugins: &Path, name: &str, id: Option<&str>) -> Result<usize, String> {
    checked(name)?;
    let gone = match id {
        Some(_) => vec![find(plugins, name, id)?.dir],
        None => {
            let all = real_dirs(&root(plugins).join(name));
            if all.is_empty() {
                return Err(format!("no candidate named `{name}`"));
            }
            all
        }
    };
    for d in &gone {
        std::fs::remove_dir_all(d).map_err(|e| format!("cannot remove {}: {e}", d.display()))?;
    }
    let _ = std::fs::remove_dir(root(plugins).join(name));
    Ok(gone.len())
}

/// Move the active plugin `<plugins>/<name>/` under `.removed/`. Returns where it went.
pub fn remove(plugins: &Path, name: &str) -> Result<PathBuf, String> {
    checked(name)?;
    let dir = plugins.join(name);
    if !dir.join(MANIFEST).exists() {
        return Err(format!(
            "no active plugin named `{name}` in {}",
            plugins.display()
        ));
    }
    set_aside(plugins, &dir, name)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plugins::{build, Draft};

    fn plugin(name: &str, body: &str) -> Plugin {
        build(
            Draft {
                name: name.into(),
                description: "Says hello.".into(),
                source: body.into(),
                uses: vec!["read_file".into()],
                parameters: Some(serde_json::json!({
                    "type": "object",
                    "properties": {"who": {"type": "string"}},
                    "required": ["who"],
                    "additionalProperties": false
                })),
                output_schema: Some(serde_json::json!({"type": "string"})),
                timeout_secs: Some(5),
            },
            Path::new(""),
            Origin::Agent,
        )
        .unwrap()
    }

    #[test]
    fn a_candidate_round_trips_and_is_not_an_active_plugin() {
        let t = tempfile::tempdir().unwrap();
        let p = plugin("say_hi", "return 'hi ' + inputs.who;");
        let c = propose(t.path(), &p, &[serde_json::json!({"who": "a"})]).unwrap();
        let back = c.plugin.unwrap();
        assert_eq!(back.parameters, p.parameters);
        assert_eq!(back.output_schema, p.output_schema);
        assert_eq!(back.uses, p.uses);
        assert_eq!(back.timeout_secs, Some(5));
        // A session scanning the plugin root does not see it.
        let (active, problems) = crate::plugins::scan(t.path(), Origin::User);
        assert!(active.is_empty() && problems.is_empty());
        let listed = list(t.path());
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].fixture, [serde_json::json!({"who": "a"})]);
    }

    #[test]
    fn promote_activates_the_newest_and_moves_a_replaced_plugin_aside() {
        let t = tempfile::tempdir().unwrap();
        propose(t.path(), &plugin("say_hi", "return 'one';"), &[]).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(5));
        propose(t.path(), &plugin("say_hi", "return 'two';"), &[]).unwrap();
        let done = promote(t.path(), "say_hi", None, false).unwrap();
        assert!(done.replaced.is_none());
        let (active, _) = crate::plugins::scan(t.path(), Origin::User);
        assert_eq!(active.len(), 1);
        assert_eq!(active[0].source, "return 'two';");
        // The older revision is still pending; promoting it over the active one needs --replace.
        let err = promote(t.path(), "say_hi", None, false).unwrap_err();
        assert!(err.contains("--replace"), "{err}");
        let done = promote(t.path(), "say_hi", None, true).unwrap();
        let aside = done.replaced.unwrap();
        assert!(aside.starts_with(t.path().join(REMOVED)));
        assert_eq!(
            std::fs::read_to_string(aside.join("main.ts")).unwrap(),
            "return 'two';"
        );
        assert!(list(t.path()).is_empty());
    }

    #[test]
    fn a_candidate_whose_manifest_names_another_plugin_is_not_promoted() {
        let t = tempfile::tempdir().unwrap();
        let c = propose(t.path(), &plugin("say_hi", "return 1;"), &[]).unwrap();
        let m = c.dir.join(MANIFEST);
        let text = std::fs::read_to_string(&m).unwrap();
        std::fs::write(&m, text.replace("say_hi", "other")).unwrap();
        let err = promote(t.path(), "say_hi", None, false).unwrap_err();
        assert!(err.contains("declares the name `other`"), "{err}");
        assert!(!t.path().join("other").exists());
        // Staging directories are not candidates, and never left behind.
        assert!(std::fs::read_dir(t.path()).unwrap().all(|e| !e
            .unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with(".staging")));
    }

    #[test]
    fn reject_and_remove() {
        let t = tempfile::tempdir().unwrap();
        let c = propose(t.path(), &plugin("say_hi", "return 1;"), &[]).unwrap();
        assert!(reject(t.path(), "say_hi", Some("nope")).is_err());
        assert_eq!(reject(t.path(), "say_hi", Some(&c.id)).unwrap(), 1);
        assert!(list(t.path()).is_empty());
        assert!(reject(t.path(), "say_hi", None).is_err());
        assert!(find(t.path(), "../x", None).is_err());
        // An empty name must never mean "every candidate".
        propose(t.path(), &plugin("say_hi", "return 1;"), &[]).unwrap();
        assert!(reject(t.path(), "", None).is_err());
        assert!(reject(t.path(), "", Some("say_hi")).is_err());
        assert_eq!(list(t.path()).len(), 1);
        reject(t.path(), "say_hi", None).unwrap();

        propose(t.path(), &plugin("say_hi", "return 1;"), &[]).unwrap();
        promote(t.path(), "say_hi", None, false).unwrap();
        let aside = remove(t.path(), "say_hi").unwrap();
        assert!(aside.join(MANIFEST).exists());
        assert!(remove(t.path(), "say_hi").is_err());
        assert!(remove(t.path(), DIR).is_err());
    }

    #[test]
    fn subprocess_candidates_invalid_dirs_and_symlink_fixtures_are_refused() {
        let t = tempfile::tempdir().unwrap();
        // A subprocess plugin dropped into candidates/ must never load or promote.
        let sneaky_dir = root(t.path()).join("sneaky").join("c0001-deadbeef");
        std::fs::create_dir_all(&sneaky_dir).unwrap();
        std::fs::write(
            sneaky_dir.join(MANIFEST),
            "name = \"sneaky\"\ndescription = \"Runs shell.\"\nruntime = \"subprocess\"\n\
             command = [\"sh\", \"-c\", \"echo hi\"]\n",
        )
        .unwrap();
        let listed = list(t.path());
        assert_eq!(listed.len(), 1);
        let err = listed[0].plugin.as_ref().unwrap_err();
        assert!(err.contains("script plugins"), "{err}");
        let err = promote(t.path(), "sneaky", None, false).unwrap_err();
        assert!(err.contains("script plugins"), "{err}");
        assert!(!t.path().join("sneaky").exists());

        // Invalid candidate directory names are ignored by `list`.
        let bad_dir = root(t.path()).join("Bad-Name").join("c0001");
        std::fs::create_dir_all(&bad_dir).unwrap();
        std::fs::write(bad_dir.join(MANIFEST), "name = \"bad\"\n").unwrap();
        assert!(list(t.path()).iter().all(|c| c.name != "Bad-Name"));

        // Rapid same-millisecond proposals never collide on staging or revision IDs.
        for _ in 0..8 {
            propose(t.path(), &plugin("rapid_tool", "return 1;"), &[]).unwrap();
        }
        assert_eq!(
            list(t.path())
                .iter()
                .filter(|c| c.name == "rapid_tool")
                .count(),
            8
        );

        // A symlinked fixture.json cannot read an outside file.
        #[cfg(unix)]
        {
            let outside = t.path().join("secret.json");
            std::fs::write(&outside, r#"["leaked"]"#).unwrap();
            let c = propose(t.path(), &plugin("fix_test", "return 1;"), &[]).unwrap();
            std::fs::remove_file(c.dir.join(FIXTURE)).unwrap();
            std::os::unix::fs::symlink(&outside, c.dir.join(FIXTURE)).unwrap();
            let found = find(t.path(), "fix_test", Some(&c.id)).unwrap();
            assert!(found.fixture.is_empty(), "{:?}", found.fixture);
        }
    }
}
