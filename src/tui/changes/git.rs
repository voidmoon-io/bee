//! Explicit, operator-triggered Git view. Run Git through a sandbox slot, pass
//! paths as literal argv, and fetch the selected preview on demand.
use super::{safe_line, File, Listing, Review};
use crate::{
    sandbox::{CallContext, CallOrigin, Sandbox},
    tools::exec::git_output,
};
use std::{collections::BTreeMap, time::Duration};
use tokio::sync::oneshot;

enum Response {
    Tree(Listing),
    Preview(usize, File),
}
#[derive(Default)]
pub(super) struct Git {
    pending: Option<oneshot::Receiver<Result<Response, String>>>,
    task: Option<tokio::task::AbortHandle>,
    pub(super) loaded: Option<usize>,
    pub(super) listing: bool,
}
impl Drop for Git {
    fn drop(&mut self) {
        if let Some(t) = self.task.take() {
            t.abort();
        }
    }
}
async fn git(s: &Sandbox, args: &[&str]) -> Result<String, String> {
    let argv = [
        "--no-pager",
        "--no-optional-locks",
        "--literal-pathspecs",
        "-c",
        "core.fsmonitor=false",
        "-c",
        "diff.renames=false",
        "-c",
        "color.ui=false",
    ]
    .into_iter()
    .chain(args.iter().copied())
    .map(str::to_owned)
    .collect::<Vec<_>>();
    git_output(s, &argv)
        .await
        .map_err(|e| safe_line(&e).chars().take(180).collect())
}

async fn tree(s: &Sandbox) -> Result<Listing, String> {
    let prefix = git(s, &["rev-parse", "--show-prefix"]).await?;
    let prefix = prefix.strip_suffix('\n').unwrap_or(&prefix);
    let status = git(
        s,
        &[
            "status",
            "--porcelain=v1",
            "-z",
            "--no-renames",
            "--untracked-files=all",
            "--",
            ".",
        ],
    )
    .await?;
    let mut files = BTreeMap::new();
    for row in status.split_terminator('\0') {
        let Some(path) = row.get(3..).and_then(|p| p.strip_prefix(prefix)) else {
            continue;
        };
        let Some(code) = row.get(..2) else { continue };
        if !code.is_ascii() || path.contains(['\n', '\r']) || safe_line(path) != path {
            continue;
        }
        files.insert(
            path.to_owned(),
            File {
                path: path.into(),
                status: format!("{code} "),
                unknown_counts: code == "??",
                ..Default::default()
            },
        );
    }
    let changed = files.len();
    for stage in [true, false] {
        let mut args = vec![
            "diff",
            "--no-ext-diff",
            "--no-textconv",
            "--no-renames",
            "--numstat",
            "-z",
        ];
        if stage {
            args.push("--cached");
        }
        args.extend(["--", "."]);
        for row in git(s, &args).await?.split_terminator('\0') {
            let mut fields = row.splitn(3, '\t');
            let (Some(a), Some(d), Some(path)) = (fields.next(), fields.next(), fields.next())
            else {
                continue;
            };
            if let Some(f) = path.strip_prefix(prefix).and_then(|p| files.get_mut(p)) {
                if let (Ok(a), Ok(d)) = (a.parse::<usize>(), d.parse::<usize>()) {
                    f.added += a;
                    f.removed += d;
                } else {
                    f.unknown_counts = true
                }
            }
        }
    }
    for path in git(s, &["ls-files", "--cached", "-z", "--", "."])
        .await?
        .split_terminator('\0')
    {
        if safe_line(path) == path {
            files.entry(path.to_owned()).or_insert_with(|| File {
                path: path.into(),
                ..Default::default()
            });
        }
    }
    Ok(Listing {
        title: format!("Git · {changed} changed"),
        files: files.into_values().collect(),
        note: "Index / worktree · g refresh".into(),
    })
}

async fn preview(s: &Sandbox, path: String, status: String) -> Result<File, String> {
    let mut file = File {
        path,
        status,
        ..Default::default()
    };
    if file.status.is_empty() {
        let content = git(s, &["show", "--no-textconv", &format!(":./{}", file.path)]).await?;
        if content.contains('\0') {
            file.append("Binary file".into(), "");
        } else {
            let body = content
                .lines()
                .take(10000)
                .map(|line| format!(" {line}\n"))
                .collect::<String>();
            file.append("Index · unchanged".into(), &body);
            file.partial = content.lines().count() > 10000;
        }
        return Ok(file);
    }
    let untracked = file.status.starts_with("??");
    for (i, label) in ["Staged", "Working tree"].into_iter().enumerate() {
        if file.status.as_bytes()[i] == b' ' || untracked && i == 0 {
            continue;
        }
        let mut args = vec![
            "diff",
            "--no-color",
            "--no-ext-diff",
            "--no-textconv",
            "--no-renames",
        ];
        if untracked {
            args.extend(["--no-index", "--", "/dev/null"]);
        } else {
            if i == 0 {
                args.push("--cached");
            }
            args.push("--");
        }
        args.push(&file.path);
        let patch = git(s, &args).await?;
        if let Some(at) = patch.find("\n@@ ") {
            file.append(label.into(), &patch[at + 1..]);
        } else {
            file.append(label.into(), "Binary, metadata or empty file");
        }
    }
    Ok(file)
}

impl Review {
    pub(in crate::tui) fn workspace(&mut self, sandbox: &Sandbox, enabled: bool) {
        if std::mem::take(&mut self.git_requested) {
            if !enabled || !sandbox.workspace_commands_allowed() {
                self.notice = "Git requires bash and a session without per-call hooks".into();
                return;
            }
            if !self.comments.is_empty() {
                self.notice = "Send or remove notes before switching views".into();
                return;
            }
            self.pending = None;
            self.session = false;
            let mut git = Git::default();
            git.listing = true;
            self.git = Some(git);
            self.install(Listing {
                title: "Loading Git…".into(),
                ..Default::default()
            });
        }
        let Some(g) = &mut self.git else { return };
        if let Some(rx) = &mut g.pending {
            let result = match rx.try_recv() {
                Ok(result) => result,
                Err(oneshot::error::TryRecvError::Empty) => return,
                Err(_) => Err("Git stopped".into()),
            };
            g.pending = None;
            match result {
                Ok(Response::Tree(listing)) => {
                    g.listing = false;
                    self.install(listing);
                    if let Some(i) = self.listing.files.iter().position(|f| !f.status.is_empty()) {
                        self.select(i);
                    }
                    return;
                }
                Ok(Response::Preview(i, file)) => {
                    if self.selected == i {
                        self.rows = super::diff::parse(&file);
                        let f = &mut self.listing.files[i];
                        f.added = file.added;
                        f.removed = file.removed;
                        f.unknown_counts = file.unknown_counts;
                        f.partial = file.partial;
                        f.patches = file.patches;
                    }
                    g.loaded = Some(i);
                }
                Err(e) => {
                    self.notice = format!("Git · {e}");
                    if self.listing.files.is_empty() {
                        self.listing.title = "Git unavailable".into();
                        self.git = None;
                    } else {
                        g.loaded = Some(self.selected);
                    }
                    return;
                }
            }
        }
        let request = if let Some(f) = self.listing.files.get(self.selected) {
            if g.loaded == Some(self.selected) || !f.patches.is_empty() {
                return;
            }
            Some((self.selected, f.path.clone(), f.status.clone()))
        } else if g.listing {
            None
        } else {
            return;
        };
        let slot = match sandbox.parallel_slot(CallContext {
            call_id: "operator-git".into(),
            turn: 0,
            origin: CallOrigin::Tool,
        }) {
            Ok(slot) => slot,
            Err(e) => {
                self.notice = format!("Git unavailable · {e}");
                self.git = None;
                return;
            }
        };
        let (tx, rx) = oneshot::channel();
        g.pending = Some(rx);
        g.task = Some(
            tokio::spawn(async move {
                let work = async {
                    match request {
                        Some((i, path, status)) => preview(&slot.sandbox, path, status)
                            .await
                            .map(|f| Response::Preview(i, f)),
                        None => tree(&slot.sandbox).await.map(Response::Tree),
                    }
                };
                let _ = tx.send(
                    tokio::time::timeout(Duration::from_secs(8), work)
                        .await
                        .unwrap_or_else(|_| Err("Git timed out".into())),
                );
            })
            .abort_handle(),
        );
    }
    pub(super) fn git_loading(&self) -> bool {
        self.git.as_ref().is_some_and(|g| {
            g.pending.is_some()
                || self
                    .listing
                    .files
                    .get(self.selected)
                    .is_some_and(|f| g.loaded != Some(self.selected) && f.patches.is_empty())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn index_worktree_and_untracked_paths_have_separate_previews() {
        let dir = tempfile::tempdir().unwrap();
        let mut sandbox = Sandbox::host(vec![]);
        sandbox.set_cwd(Some(dir.path().into()));
        git(&sandbox, &["init", "-q"]).await.unwrap();
        let path = dir.path().join("a [1].rs");
        std::fs::write(&path, "staged\n").unwrap();
        git(&sandbox, &["add", "--", "a [1].rs"]).await.unwrap();
        std::fs::write(&path, "working\n").unwrap();
        std::fs::write(dir.path().join("-new"), "untracked\n").unwrap();
        let listing = tree(&sandbox).await.unwrap();
        assert_eq!(listing.files.len(), 2);
        for f in listing.files {
            let file = preview(&sandbox, f.path, f.status).await.unwrap();
            if file.path == "-new" {
                assert!(file.status.starts_with("??"));
                assert!(file.patches[0].1.contains("+untracked"));
            } else {
                assert!(file.status.starts_with("AM"));
                assert_eq!(file.patches.len(), 2);
                assert!(file.patches[0].1.contains("+staged"));
                assert!(file.patches[1].1.contains("+working"));
            }
        }
    }
}
