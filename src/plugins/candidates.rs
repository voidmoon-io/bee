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

use serde_json::Value;

use super::{load, manifest_toml, Origin, Plugin, MANIFEST};

pub const DIR: &str = "candidates";
pub const REMOVED: &str = ".removed";
pub const FIXTURE: &str = "fixture.json";
/// Revisions kept per candidate name; proposing past this is refused until the operator acts.
pub const MAX_REVISIONS: usize = 20;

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

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn new_id(p: &Plugin) -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for b in p
        .name
        .bytes()
        .chain(p.source.bytes())
        .chain(nanos.to_le_bytes())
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
        .map(|e| e.path())
        .collect();
    out.sort();
    out
}

/// Write `p` as a new candidate revision under `plugins`, with the inputs it was tested on.
pub fn propose(plugins: &Path, p: &Plugin, fixture: &[Value]) -> Result<Candidate, String> {
    let by_name = root(plugins).join(&p.name);
    if real_dirs(&by_name).len() >= MAX_REVISIONS {
        return Err(format!(
            "`{}` already has {MAX_REVISIONS} pending candidate revisions; the operator must \
             promote or reject them first",
            p.name
        ));
    }
    let id = new_id(p);
    let dir = by_name.join(&id);
    let manifest = manifest_toml(p)?;
    let fixture_json = serde_json::to_string_pretty(fixture).map_err(|e| e.to_string())?;
    let write = || -> std::io::Result<()> {
        std::fs::create_dir_all(&dir)?;
        std::fs::write(dir.join(MANIFEST), &manifest)?;
        std::fs::write(dir.join("main.ts"), &p.source)?;
        std::fs::write(dir.join(FIXTURE), &fixture_json)?;
        Ok(())
    };
    if let Err(e) = write() {
        let _ = std::fs::remove_dir_all(&dir);
        return Err(format!("cannot write candidate {}: {e}", dir.display()));
    }
    // Read back what was written, so a candidate that would not load is never left behind.
    match load(&dir, Origin::User) {
        Ok(plugin) => Ok(Candidate {
            name: p.name.clone(),
            id,
            dir,
            plugin: Ok(plugin),
            fixture: fixture.to_vec(),
        }),
        Err(e) => {
            let _ = std::fs::remove_dir_all(&dir);
            Err(format!("the candidate would not load back: {e}"))
        }
    }
}

fn read_one(name: &str, dir: PathBuf) -> Candidate {
    let fixture = std::fs::read_to_string(dir.join(FIXTURE))
        .ok()
        .and_then(|t| serde_json::from_str::<Vec<Value>>(&t).ok())
        .unwrap_or_default();
    Candidate {
        name: name.to_string(),
        id: dir
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default(),
        plugin: load(&dir, Origin::User),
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
        for rev in real_dirs(&by_name) {
            out.push(read_one(&name, rev));
        }
    }
    out
}

/// The revision `id` of candidate `name`, or its newest revision.
pub fn find(plugins: &Path, name: &str, id: Option<&str>) -> Result<Candidate, String> {
    if name.contains(['/', '\\']) || name.starts_with('.') {
        return Err(format!("no candidate named `{name}`"));
    }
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
    let mut to = removed.join(format!("{label}-{}", now_secs()));
    let mut n = 1;
    while to.exists() {
        to = removed.join(format!("{label}-{}-{n}", now_secs()));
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
    let target = plugins.join(&plugin.name);
    let replaced = if std::fs::symlink_metadata(&target).is_ok() {
        if !replace {
            return Err(format!(
                "an active plugin `{}` exists at {}; pass --replace to move it aside",
                plugin.name,
                target.display()
            ));
        }
        Some(set_aside(plugins, &target, &plugin.name)?)
    } else {
        None
    };
    let copy = || -> std::io::Result<()> {
        std::fs::create_dir_all(&target)?;
        std::fs::copy(c.dir.join(MANIFEST), target.join(MANIFEST))?;
        std::fs::copy(c.dir.join("main.ts"), target.join("main.ts"))?;
        Ok(())
    };
    if let Err(e) = copy() {
        let _ = std::fs::remove_dir_all(&target);
        if let Some(r) = &replaced {
            let _ = std::fs::rename(r, &target);
        }
        return Err(format!("cannot write {}: {e}", target.display()));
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
    let gone = match id {
        Some(_) => vec![find(plugins, name, id)?.dir],
        None => {
            let all = real_dirs(&root(plugins).join(name));
            if all.is_empty() || name.contains(['/', '\\']) || name.starts_with('.') {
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
    if name.is_empty() || name.contains(['/', '\\']) || name.starts_with('.') || name == DIR {
        return Err(format!("no active plugin named `{name}`"));
    }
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
    fn reject_and_remove() {
        let t = tempfile::tempdir().unwrap();
        let c = propose(t.path(), &plugin("say_hi", "return 1;"), &[]).unwrap();
        assert!(reject(t.path(), "say_hi", Some("nope")).is_err());
        assert_eq!(reject(t.path(), "say_hi", Some(&c.id)).unwrap(), 1);
        assert!(list(t.path()).is_empty());
        assert!(reject(t.path(), "say_hi", None).is_err());
        assert!(find(t.path(), "../x", None).is_err());

        propose(t.path(), &plugin("say_hi", "return 1;"), &[]).unwrap();
        promote(t.path(), "say_hi", None, false).unwrap();
        let aside = remove(t.path(), "say_hi").unwrap();
        assert!(aside.join(MANIFEST).exists());
        assert!(remove(t.path(), "say_hi").is_err());
        assert!(remove(t.path(), DIR).is_err());
    }
}
