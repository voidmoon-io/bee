//! Parse one file at a time. The two file headers are positional: a deletion
//! whose source starts with "--" is still a deletion.
use crate::safe_text::safe_line;
use std::ops::Range;
use unicode_segmentation::UnicodeSegmentation;

#[derive(Default)]
pub(super) struct File {
    pub path: String,
    pub status: String,
    pub patches: Vec<(String, String)>,
    pub added: usize,
    pub removed: usize,
    pub partial: bool,
    pub unknown_counts: bool,
}

impl File {
    pub fn append(&mut self, label: String, patch: &str) {
        let mut added = 0;
        let mut removed = 0;
        for line in body(patch) {
            if let Some((a, r)) = crate::repl::summary::parse_diff_trailer_totals(line) {
                (added, removed) = (a, r);
                self.partial = true;
            } else if line.starts_with('+') {
                added += 1;
            } else if line.starts_with('-') {
                removed += 1;
            } else if !line.starts_with([' ', '@']) || line.contains("large file diff summarized") {
                self.partial = true;
                self.unknown_counts = true;
            }
        }
        self.added = self.added.saturating_add(added);
        self.removed = self.removed.saturating_add(removed);
        self.patches.push((label, patch.to_owned()));
    }
}

fn body(patch: &str) -> impl Iterator<Item = &str> {
    patch
        .lines()
        .skip(if patch.starts_with("--- ") { 2 } else { 0 })
}

pub(super) struct Code {
    pub number: usize,
    pub text: String,
    pub emphasis: Range<usize>,
}

impl Code {
    fn new(number: usize, text: &str) -> Self {
        Self {
            number,
            text: safe_line(&text.replace('\t', "    ")).into_owned(),
            emphasis: 0..0,
        }
    }
}

pub(super) enum Row {
    Header(String),
    Hunk(String),
    Context(Code, usize),
    Change(Option<Code>, Option<Code>),
}

fn number(token: &str, sign: char) -> Option<usize> {
    token.strip_prefix(sign)?.split(',').next()?.parse().ok()
}

fn emphasize(old: &mut Code, new: &mut Code) {
    let a = old.text.graphemes(true);
    let b = new.text.graphemes(true);
    let prefix: usize = a
        .clone()
        .zip(b.clone())
        .take_while(|(l, r)| l == r)
        .map(|(s, _)| s.len())
        .sum();
    let suffix: usize = old.text[prefix..]
        .graphemes(true)
        .rev()
        .zip(new.text[prefix..].graphemes(true).rev())
        .take_while(|(l, r)| l == r)
        .map(|(s, _)| s.len())
        .sum();
    old.emphasis = prefix..old.text.len() - suffix;
    new.emphasis = prefix..new.text.len() - suffix;
}

fn flush(rows: &mut Vec<Row>, minus: &mut Vec<Code>, plus: &mut Vec<Code>) {
    let mut a = minus.drain(..);
    let mut b = plus.drain(..);
    while a.len() + b.len() > 0 {
        let (mut left, mut right) = (a.next(), b.next());
        if let (Some(l), Some(r)) = (&mut left, &mut right) {
            emphasize(l, r);
        }
        rows.push(Row::Change(left, right));
    }
}

pub(super) fn parse(file: &File) -> Vec<Row> {
    let mut rows = Vec::new();
    for (label, patch) in &file.patches {
        if !label.is_empty() {
            rows.push(Row::Header(label.clone()));
        }
        let (mut old, mut new) = (1usize, 1usize);
        let (mut minus, mut plus) = (Vec::new(), Vec::new());
        for line in body(patch) {
            if let Some(text) = line.strip_prefix('-') {
                if !plus.is_empty() {
                    flush(&mut rows, &mut minus, &mut plus);
                }
                minus.push(Code::new(old, text));
                old = old.saturating_add(1);
            } else if let Some(text) = line.strip_prefix('+') {
                plus.push(Code::new(new, text));
                new = new.saturating_add(1);
            } else {
                flush(&mut rows, &mut minus, &mut plus);
                if let Some(text) = line.strip_prefix(' ') {
                    rows.push(Row::Context(Code::new(old, text), new));
                    old = old.saturating_add(1);
                    new = new.saturating_add(1);
                } else if let Some(header) = line.strip_prefix("@@ ") {
                    let mut fields = header.split_whitespace();
                    old = fields.next().and_then(|s| number(s, '-')).unwrap_or(1);
                    new = fields.next().and_then(|s| number(s, '+')).unwrap_or(1);
                    rows.push(Row::Hunk(safe_line(line).into_owned()));
                } else {
                    rows.push(Row::Header(safe_line(line).into_owned()));
                }
            }
        }
        flush(&mut rows, &mut minus, &mut plus);
    }
    rows
}
