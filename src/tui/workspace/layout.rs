//! The saved tree describes geometry only. Pane numbers never identify processes on disk.
use ratatui::layout::Rect;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    io,
    path::Path,
};

pub const LIMIT: u8 = 8;
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum Tree {
    Pane(u8),
    Split {
        vertical: bool,
        percent: u8,
        left: Box<Tree>,
        right: Box<Tree>,
    },
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Layout {
    pub tree: Tree,
    pub focus: u8,
    pub maximized: bool,
}
impl Default for Layout {
    fn default() -> Self {
        Self {
            tree: Tree::Pane(1),
            focus: 1,
            maximized: false,
        }
    }
}
#[derive(Default)]
pub struct Areas {
    pub panes: BTreeMap<u8, Rect>,
    pub dividers: Vec<Divider>,
    pub compact: bool,
}
#[derive(Clone)]
pub struct Divider {
    pub area: Rect,
    pub parent: Rect,
    pub vertical: bool,
    pub path: Vec<bool>,
}

impl Tree {
    fn visit(&self, ids: &mut Vec<u8>) {
        match self {
            Self::Pane(id) => ids.push(*id),
            Self::Split { left, right, .. } => {
                left.visit(ids);
                right.visit(ids);
            }
        }
    }
    fn valid(&self) -> bool {
        match self {
            Self::Pane(id) => (1..=LIMIT).contains(id),
            Self::Split {
                percent,
                left,
                right,
                ..
            } => (10..=90).contains(percent) && left.valid() && right.valid(),
        }
    }
    fn at(&mut self, id: u8) -> Option<&mut Tree> {
        match self {
            Self::Pane(n) if *n == id => Some(self),
            Self::Pane(_) => None,
            Self::Split { left, right, .. } => left.at(id).or_else(|| right.at(id)),
        }
    }
    fn remove(&mut self, id: u8) {
        if let Self::Split { left, right, .. } = self {
            if **left == Self::Pane(id) {
                *self = (**right).clone();
            } else if **right == Self::Pane(id) {
                *self = (**left).clone();
            } else {
                left.remove(id);
                right.remove(id);
            }
        }
    }
    fn minimum(&self) -> (u16, u16) {
        match self {
            Self::Pane(_) => (40, 10),
            Self::Split {
                vertical,
                left,
                right,
                ..
            } => {
                let (x, y) = left.minimum();
                let (w, h) = right.minimum();
                if *vertical {
                    (x + w + 1, y.max(h))
                } else {
                    (x.max(w), y + h + 1)
                }
            }
        }
    }
    fn place(&self, area: Rect, path: &mut Vec<bool>, out: &mut Areas) {
        match self {
            Self::Pane(id) => {
                out.panes.insert(*id, area);
            }
            Self::Split {
                vertical,
                percent,
                left,
                right,
            } => {
                let axis = |(w, h)| if *vertical { w } else { h };
                let space = axis((area.width, area.height)) - 1;
                let n = ((u32::from(space) * u32::from(*percent) / 100) as u16)
                    .clamp(axis(left.minimum()), space - axis(right.minimum()));
                let slice = |offset, len| {
                    if *vertical {
                        Rect::new(area.x + offset, area.y, len, area.height)
                    } else {
                        Rect::new(area.x, area.y + offset, area.width, len)
                    }
                };
                out.dividers.push(Divider {
                    area: slice(n, 1),
                    parent: area,
                    vertical: *vertical,
                    path: path.clone(),
                });
                path.push(false);
                left.place(slice(0, n), path, out);
                path.pop();
                path.push(true);
                right.place(slice(n + 1, space - n), path, out);
                path.pop();
            }
        }
    }
}
impl Layout {
    pub fn ids(&self) -> Vec<u8> {
        let mut v = vec![];
        self.tree.visit(&mut v);
        v
    }
    pub fn valid(&self) -> bool {
        let ids = self.ids();
        self.tree.valid()
            && ids.contains(&self.focus)
            && ids.len() == ids.iter().collect::<BTreeSet<_>>().len()
    }
    pub fn split(&mut self, vertical: bool) -> Option<u8> {
        let ids = self.ids();
        let id = (1..=LIMIT).find(|i| !ids.contains(i))?;
        *self.tree.at(self.focus)? = Tree::Split {
            vertical,
            percent: 50,
            left: Box::new(Tree::Pane(self.focus)),
            right: Box::new(Tree::Pane(id)),
        };
        self.focus = id;
        self.maximized = false;
        Some(id)
    }
    pub fn close(&mut self) {
        let ids = self.ids();
        if ids.len() > 1 {
            let index = ids
                .iter()
                .position(|i| *i == self.focus)
                .expect("focused pane belongs to layout");
            self.tree.remove(self.focus);
            self.focus = self.ids()[index.saturating_sub(1)];
            self.maximized = false;
        }
    }
    pub fn resize(&mut self, divider: &Divider, x: u16, y: u16) {
        let mut node = &mut self.tree;
        for right_side in &divider.path {
            let Tree::Split { left, right, .. } = node else {
                return;
            };
            node = if *right_side { right } else { left };
        }
        if let Tree::Split {
            percent, vertical, ..
        } = node
        {
            let p = divider.parent;
            let (offset, total) = if *vertical {
                (x.saturating_sub(p.x), p.width)
            } else {
                (y.saturating_sub(p.y), p.height)
            };
            *percent = ((u32::from(offset) * 100) / u32::from(total.saturating_sub(1).max(1)))
                .clamp(10, 90) as u8;
        }
    }
    pub fn areas(&self, area: Rect) -> Areas {
        let mut out = Areas::default();
        let (w, h) = self.tree.minimum();
        out.compact = area.width < w || area.height < h;
        if self.maximized || out.compact {
            out.panes.insert(self.focus, area);
        } else {
            self.tree.place(area, &mut vec![], &mut out);
        }
        out
    }
    pub fn cycle(&mut self) {
        let ids = self.ids();
        let index = ids
            .iter()
            .position(|id| *id == self.focus)
            .expect("focused pane belongs to layout");
        self.focus = ids[(index + 1) % ids.len()];
    }
    pub fn move_focus(&mut self, area: Rect, dx: i32, dy: i32) {
        let mut all = self.clone();
        all.maximized = false;
        let areas = all.areas(area);
        if areas.compact {
            self.cycle();
            return;
        }
        // Look across the requested edge. A tall neighbor can have a center
        // above us while still sitting entirely to the left.
        let from = areas.panes[&self.focus];
        let axis = |r: Rect| {
            if dx != 0 {
                (r.x, r.right(), r.y, r.bottom())
            } else {
                (r.y, r.bottom(), r.x, r.right())
            }
        };
        let (start, end, lo, hi) = axis(from);
        if let Some((_, _, id)) = areas
            .panes
            .iter()
            .filter_map(|(&id, &rect)| {
                let (a, b, c, d) = axis(rect);
                let gap = if dx + dy > 0 {
                    a.checked_sub(end)?
                } else {
                    start.checked_sub(b)?
                };
                (lo < d && c < hi).then_some((gap, c, id))
            })
            .min()
        {
            self.focus = id;
        }
    }
    pub fn adjust(&mut self, grow: bool) {
        fn adjust_node(tree: &mut Tree, focus: u8, grow: bool) -> bool {
            let Tree::Split {
                percent,
                left,
                right,
                ..
            } = tree
            else {
                return false;
            };
            let first = **left == Tree::Pane(focus);
            if first || **right == Tree::Pane(focus) {
                *percent = percent
                    .saturating_add_signed(if first == grow { 5 } else { -5 })
                    .clamp(10, 90);
                return true;
            }
            adjust_node(left, focus, grow) || adjust_node(right, focus, grow)
        }
        adjust_node(&mut self.tree, self.focus, grow);
    }
}
pub type Presets = BTreeMap<String, Layout>;
pub fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 32
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, ' ' | '-' | '_'))
}
pub fn load(path: &Path) -> io::Result<Presets> {
    let bytes = match std::fs::read(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Presets::new()),
        other => other?,
    };
    let presets: Presets = serde_json::from_slice(&bytes)?;
    if presets.iter().any(|(n, l)| !valid_name(n) || !l.valid()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid workspace layout",
        ));
    }
    Ok(presets)
}
pub fn save(path: &Path, presets: &Presets) -> io::Result<()> {
    write_json(path, presets)
}
pub(super) fn write_json(path: &Path, value: &impl Serialize) -> io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension(format!("{}.tmp", std::process::id()));
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)?;
    let result = (|| {
        file.write_all(&serde_json::to_vec_pretty(value)?)?;
        file.sync_all()?;
        std::fs::rename(&tmp, path)
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(tmp);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn nested_splits_partition_space_and_resize_independently() {
        let mut layout = Layout::default();
        layout.split(true);
        layout.split(false);
        let area = Rect::new(0, 0, 161, 41);
        let before = layout.areas(area);
        assert_eq!(before.panes[&1], Rect::new(0, 0, 80, 41));
        assert_eq!(before.panes[&2], Rect::new(81, 0, 80, 20));
        assert_eq!(before.panes[&3], Rect::new(81, 21, 80, 20));
        layout.adjust(true);
        assert!(layout.areas(area).panes[&3].height > 20);
        layout.adjust(false);
        assert_eq!(layout.areas(area).panes, before.panes);
        layout.resize(&before.dividers[1], 100, 30);
        let after = layout.areas(area);
        assert_eq!(after.panes[&1], before.panes[&1]);
        assert_eq!(after.panes[&2].height, 30);
        assert_eq!(after.panes[&3].height, 10);
        for x in 0..area.width {
            for y in 0..area.height {
                let p = ratatui::layout::Position::new(x, y);
                let count = after
                    .panes
                    .values()
                    .chain(after.dividers.iter().map(|d| &d.area))
                    .filter(|r| r.contains(p))
                    .count();
                assert_eq!(count, 1);
            }
        }
    }
    #[test]
    fn navigation_and_compact_mode_preserve_tree() {
        let mut layout = Layout::default();
        layout.split(true);
        layout.split(false);
        let original = layout.tree.clone();
        let area = Rect::new(0, 0, 150, 40);
        layout.move_focus(area, 0, -1);
        assert_eq!(layout.focus, 2);
        layout.move_focus(area, -1, 0);
        assert_eq!(layout.focus, 1);
        layout.maximized = true;
        layout.move_focus(area, 1, 0);
        assert_eq!(layout.areas(area).panes.len(), 1);
        assert_eq!(layout.focus, 2);
        layout.maximized = false;
        let compact = layout.areas(Rect::new(0, 0, 64, 20));
        assert!(compact.compact);
        assert_eq!(compact.panes.len(), 1);
        layout.cycle();
        assert_eq!(layout.focus, 3);
        assert_eq!(layout.tree, original);
        assert_eq!(layout.areas(area).panes.len(), 3);
        layout.close();
        assert_eq!(layout.ids(), [1, 2]);
        assert_eq!(layout.split(true), Some(3));
    }
    #[test]
    fn presets_round_trip_without_accepting_malformed_trees() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("workspaces.json");
        let mut layout = Layout::default();
        for n in 2..=LIMIT {
            assert_eq!(layout.split(n % 2 == 0), Some(n));
        }
        assert!(layout.split(true).is_none());
        let presets = Presets::from([("pair review".into(), layout)]);
        save(&path, &presets).unwrap();
        assert_eq!(load(&path).unwrap(), presets);
        for invalid in [
            r#"{"x":{"tree":{"Pane":1},"focus":2,"maximized":false}}"#,
            r#"{"x":{"tree":{"Split":{"vertical":true,"percent":50,"left":{"Pane":1},"right":{"Pane":1}}},"focus":1,"maximized":false}}"#,
            r#"{"../name":{"tree":{"Pane":1},"focus":1,"maximized":false}}"#,
        ] {
            std::fs::write(&path, invalid).unwrap();
            assert!(load(&path).is_err());
        }
    }
}
