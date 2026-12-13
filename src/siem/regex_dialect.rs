//! Translate the rule model's regular expressions into backend regex dialects.
//!
//! A `regex` / `not_regex` filter means what replay means by it: the Rust `regex` crate searching
//! the field value **unanchored**. Backends differ:
//! - Loki label matchers (`field=~"..."`) use Go RE2 and are fully anchored. Loki line filters
//!   (`|~`) use RE2 unanchored.
//! - Elasticsearch / OpenSearch `regexp` uses Lucene syntax: always anchored, with no `^`, `$`,
//!   inline flags, or `\n`-style escapes.
//!
//! Each translation here parses the Rust pattern and re-emits it so that the backend selects the
//! same values replay does. A construct that cannot be expressed exactly in the target dialect is
//! an error at export time, never a silently different pattern.
//!
//! Case-insensitive matching means Unicode *simple* case folding, as in the Rust engine. RE2 has
//! the same folding behind `(?i:...)`. Elasticsearch's `case_insensitive` query parameter folds
//! ASCII only (through at least 8.x), so it is never used: every case-insensitive literal is
//! written out as a character class of its case variants, which is exact on every version.
//!
//! Known residual differences (both outside what the pattern itself controls): Unicode tables are
//! those of the backend's runtime, and RE2 caps counted repetition at 1000.

use std::collections::BTreeMap;
use std::sync::{Mutex, OnceLock, PoisonError};

use super::{char_has_case, compile_bounded_regex, TelemetryError};

/// Characters Rust's `\s` matches (Unicode `White_Space`), as inclusive ranges.
const WHITE_SPACE: &[(char, char)] = &[
    ('\t', '\r'),
    (' ', ' '),
    ('\u{85}', '\u{85}'),
    ('\u{a0}', '\u{a0}'),
    ('\u{1680}', '\u{1680}'),
    ('\u{2000}', '\u{200a}'),
    ('\u{2028}', '\u{2029}'),
    ('\u{202f}', '\u{202f}'),
    ('\u{205f}', '\u{205f}'),
    ('\u{3000}', '\u{3000}'),
];

/// Non-ASCII characters that fold to ASCII letters under Rust's `(?i)`.
const KELVIN_SIGN: char = '\u{212a}';
const LONG_S: char = '\u{17f}';

const MAX_PATTERN_DEPTH: usize = 64;

#[derive(Debug, Clone, Copy, Default)]
struct Flags {
    case_insensitive: bool,
    multi_line: bool,
    dot_all: bool,
}

#[derive(Debug, Clone, PartialEq)]
enum ClassItem {
    Range(char, char),
    /// `\d` (`negated == false`) or `\D` inside a class: Unicode decimal digits.
    Digit {
        negated: bool,
    },
}

#[derive(Debug, Clone, PartialEq)]
enum Node {
    Lit {
        ch: char,
        ci: bool,
    },
    /// `.`: any character, except `\n` unless `dot_all`.
    Dot {
        dot_all: bool,
    },
    Class {
        negated: bool,
        items: Vec<ClassItem>,
        ci: bool,
    },
    Start {
        multi_line: bool,
    },
    End {
        multi_line: bool,
    },
    Group(Alt),
    Repeat {
        node: Box<Node>,
        min: u32,
        max: Option<u32>,
    },
}

/// Alternation of sequences.
#[derive(Debug, Clone, PartialEq)]
struct Alt(Vec<Vec<Node>>);

fn unsupported(pattern: &str, what: impl std::fmt::Display) -> TelemetryError {
    TelemetryError::failed(format!(
        "regex pattern '{pattern}' cannot be exported exactly: {what}"
    ))
}

struct Parser<'a> {
    pattern: &'a str,
    chars: Vec<char>,
    pos: usize,
}

impl Parser<'_> {
    fn err(&self, what: impl std::fmt::Display) -> TelemetryError {
        unsupported(self.pattern, what)
    }

    fn peek(&self) -> Option<char> {
        self.chars.get(self.pos).copied()
    }

    fn peek_at(&self, offset: usize) -> Option<char> {
        self.chars.get(self.pos + offset).copied()
    }

    fn eat(&mut self, ch: char) -> bool {
        if self.peek() == Some(ch) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn parse_alt(&mut self, flags: &mut Flags, depth: usize) -> Result<Alt, TelemetryError> {
        if depth > MAX_PATTERN_DEPTH {
            return Err(self.err("groups are nested too deeply"));
        }
        let mut branches = vec![self.parse_seq(flags, depth)?];
        while self.eat('|') {
            branches.push(self.parse_seq(flags, depth)?);
        }
        Ok(Alt(branches))
    }

    fn parse_seq(&mut self, flags: &mut Flags, depth: usize) -> Result<Vec<Node>, TelemetryError> {
        let mut seq = Vec::new();
        while let Some(ch) = self.peek() {
            if ch == '|' || ch == ')' {
                break;
            }
            let Some(mut node) = self.parse_atom(flags, depth)? else {
                continue;
            };
            while let Some((min, max)) = self.parse_quantifier()? {
                if matches!(node, Node::Start { .. } | Node::End { .. }) {
                    return Err(self.err("a repetition applied to an anchor"));
                }
                // Laziness does not change which strings match.
                self.eat('?');
                node = Node::Repeat {
                    node: Box::new(node),
                    min,
                    max,
                };
            }
            seq.push(node);
        }
        Ok(seq)
    }

    fn parse_quantifier(&mut self) -> Result<Option<(u32, Option<u32>)>, TelemetryError> {
        let quant = match self.peek() {
            Some('*') => (0, None),
            Some('+') => (1, None),
            Some('?') => (0, Some(1)),
            Some('{') => {
                self.pos += 1;
                let min = self.parse_decimal()?;
                let max = if self.eat(',') {
                    if self.peek() == Some('}') {
                        None
                    } else {
                        Some(self.parse_decimal()?)
                    }
                } else {
                    Some(min)
                };
                if !self.eat('}') {
                    return Err(self.err("malformed `{n,m}` repetition"));
                }
                return Ok(Some((min, max)));
            }
            _ => return Ok(None),
        };
        self.pos += 1;
        Ok(Some(quant))
    }

    fn parse_decimal(&mut self) -> Result<u32, TelemetryError> {
        let start = self.pos;
        while self.peek().is_some_and(|c| c.is_ascii_digit()) {
            self.pos += 1;
        }
        let digits: String = self.chars[start..self.pos].iter().collect();
        digits
            .parse()
            .map_err(|_| self.err("malformed `{n,m}` repetition"))
    }

    /// Parse one atom. `None` means a bare flag group such as `(?i)`, which only changes `flags`.
    fn parse_atom(
        &mut self,
        flags: &mut Flags,
        depth: usize,
    ) -> Result<Option<Node>, TelemetryError> {
        let Some(ch) = self.peek() else {
            return Err(self.err("unexpected end of pattern"));
        };
        self.pos += 1;
        Ok(Some(match ch {
            '(' => return self.parse_group(flags, depth),
            '[' => self.parse_class(*flags)?,
            '.' => Node::Dot {
                dot_all: flags.dot_all,
            },
            '^' => Node::Start {
                multi_line: flags.multi_line,
            },
            '$' => Node::End {
                multi_line: flags.multi_line,
            },
            '\\' => self.parse_escape(*flags)?,
            '*' | '+' | '?' | '{' => return Err(self.err(format!("dangling '{ch}'"))),
            other => Node::Lit {
                ch: other,
                ci: flags.case_insensitive,
            },
        }))
    }

    fn parse_group(
        &mut self,
        flags: &mut Flags,
        depth: usize,
    ) -> Result<Option<Node>, TelemetryError> {
        let mut inner_flags = *flags;
        if self.eat('?') {
            if self.eat(':') {
                // Non-capturing group.
            } else if self.peek() == Some('P') && self.peek_at(1) == Some('<')
                || self.peek() == Some('<') && !matches!(self.peek_at(1), Some('=' | '!'))
            {
                // Named capture: the name does not affect matching.
                while let Some(c) = self.peek() {
                    self.pos += 1;
                    if c == '>' {
                        break;
                    }
                }
            } else {
                let mut negate = false;
                loop {
                    let Some(c) = self.peek() else {
                        return Err(self.err("unterminated flag group"));
                    };
                    self.pos += 1;
                    match c {
                        '-' => negate = true,
                        'i' => inner_flags.case_insensitive = !negate,
                        'm' => inner_flags.multi_line = !negate,
                        's' => inner_flags.dot_all = !negate,
                        // Swap-greed does not change which strings match.
                        'U' => {}
                        // Unicode mode is the default; turning it off changes class semantics.
                        'u' if !negate => {}
                        'x' if negate => {}
                        'R' if negate => {}
                        ')' => {
                            *flags = inner_flags;
                            return Ok(None);
                        }
                        ':' => break,
                        other => {
                            return Err(self.err(format!(
                                "inline flag '{}{other}' is not supported",
                                if negate { "-" } else { "" }
                            )));
                        }
                    }
                }
            }
        }
        let alt = self.parse_alt(&mut inner_flags, depth + 1)?;
        if !self.eat(')') {
            return Err(self.err("unclosed group"));
        }
        Ok(Some(Node::Group(alt)))
    }

    /// Parse the hex digits of `\xNN`, `\uNNNN`, `\UNNNNNNNN` or the braced form `\x{...}`.
    fn parse_hex_escape(&mut self, fixed_len: usize) -> Result<char, TelemetryError> {
        let digits: String = if self.eat('{') {
            let start = self.pos;
            while self.peek().is_some_and(|c| c != '}') {
                self.pos += 1;
            }
            let digits = self.chars[start..self.pos].iter().collect();
            if !self.eat('}') {
                return Err(self.err("unterminated hex escape"));
            }
            digits
        } else {
            let end = (self.pos + fixed_len).min(self.chars.len());
            let digits = self.chars[self.pos..end].iter().collect();
            self.pos = end;
            digits
        };
        u32::from_str_radix(&digits, 16)
            .ok()
            .and_then(char::from_u32)
            .ok_or_else(|| self.err("invalid hex escape"))
    }

    /// Parse an escape that denotes one literal character. `None` if `ch` is not such an escape.
    fn parse_literal_escape(&mut self, ch: char) -> Result<Option<char>, TelemetryError> {
        Ok(Some(match ch {
            'n' => '\n',
            't' => '\t',
            'r' => '\r',
            'f' => '\u{c}',
            'v' => '\u{b}',
            'a' => '\u{7}',
            'x' => self.parse_hex_escape(2)?,
            'u' => self.parse_hex_escape(4)?,
            'U' => self.parse_hex_escape(8)?,
            // `\<` and `\>` are word-boundary assertions, not literals.
            '<' | '>' => return Ok(None),
            c if c.is_ascii() && !c.is_ascii_alphanumeric() => c,
            _ => return Ok(None),
        }))
    }

    fn parse_escape(&mut self, flags: Flags) -> Result<Node, TelemetryError> {
        let Some(ch) = self.peek() else {
            return Err(self.err("trailing backslash"));
        };
        self.pos += 1;
        let white_space = || {
            WHITE_SPACE
                .iter()
                .map(|&(a, b)| ClassItem::Range(a, b))
                .collect()
        };
        Ok(match ch {
            'd' | 'D' => Node::Class {
                negated: false,
                items: vec![ClassItem::Digit { negated: ch == 'D' }],
                ci: false,
            },
            's' | 'S' => Node::Class {
                negated: ch == 'S',
                items: white_space(),
                ci: false,
            },
            'A' => Node::Start { multi_line: false },
            'z' => Node::End { multi_line: false },
            'w' | 'W' => {
                return Err(self.err(format!(
                    "'\\{ch}' is Unicode-aware in replay; write an explicit class such as [0-9A-Za-z_]"
                )));
            }
            'b' | 'B' | '<' | '>' => {
                return Err(self.err(format!("word-boundary assertion '\\{ch}'")));
            }
            'p' | 'P' => return Err(self.err("Unicode property class '\\p'")),
            other => match self.parse_literal_escape(other)? {
                Some(lit) => Node::Lit {
                    ch: lit,
                    ci: flags.case_insensitive,
                },
                None => return Err(self.err(format!("escape '\\{other}'"))),
            },
        })
    }

    fn parse_class(&mut self, flags: Flags) -> Result<Node, TelemetryError> {
        let negated = self.eat('^');
        let mut items = Vec::new();
        let mut first = true;
        loop {
            let Some(ch) = self.peek() else {
                return Err(self.err("unclosed character class"));
            };
            self.pos += 1;
            if ch == ']' && !first {
                break;
            }
            first = false;
            let lo = match ch {
                '[' => return Err(self.err("nested or POSIX character class")),
                '&' | '~' | '-' if self.peek() == Some(ch) => {
                    return Err(self.err(format!("character class set operator '{ch}{ch}'")));
                }
                '\\' => {
                    let Some(esc) = self.peek() else {
                        return Err(self.err("trailing backslash"));
                    };
                    self.pos += 1;
                    match esc {
                        'd' | 'D' => {
                            items.push(ClassItem::Digit {
                                negated: esc == 'D',
                            });
                            continue;
                        }
                        's' => {
                            items.extend(WHITE_SPACE.iter().map(|&(a, b)| ClassItem::Range(a, b)));
                            continue;
                        }
                        other => match self.parse_literal_escape(other)? {
                            Some(lit) => lit,
                            None => {
                                return Err(self
                                    .err(format!("escape '\\{other}' inside a character class")));
                            }
                        },
                    }
                }
                other => other,
            };
            // `a-z` range, unless the `-` is the last character of the class.
            if self.peek() == Some('-') && self.peek_at(1).is_some_and(|c| c != ']') {
                self.pos += 1;
                let Some(end) = self.peek() else {
                    return Err(self.err("unclosed character class"));
                };
                self.pos += 1;
                let hi = match end {
                    '[' => return Err(self.err("nested or POSIX character class")),
                    '-' => return Err(self.err("character class set operator '--'")),
                    '\\' => {
                        let Some(esc) = self.peek() else {
                            return Err(self.err("trailing backslash"));
                        };
                        self.pos += 1;
                        match self.parse_literal_escape(esc)? {
                            Some(lit) => lit,
                            None => {
                                return Err(self.err(format!("escape '\\{esc}' as a range end")));
                            }
                        }
                    }
                    other => other,
                };
                if hi < lo {
                    return Err(self.err("character class range is out of order"));
                }
                items.push(ClassItem::Range(lo, hi));
            } else {
                items.push(ClassItem::Range(lo, lo));
            }
        }
        Ok(Node::Class {
            negated,
            items,
            ci: flags.case_insensitive,
        })
    }
}

fn parse_pattern(pattern: &str) -> Result<Alt, TelemetryError> {
    // Replay compiles the same pattern, so anything it rejects is rejected here first.
    let _ = compile_bounded_regex(pattern)?;
    let mut parser = Parser {
        pattern,
        chars: pattern.chars().collect(),
        pos: 0,
    };
    let mut flags = Flags::default();
    let alt = parser.parse_alt(&mut flags, 0)?;
    if parser.pos != parser.chars.len() {
        return Err(parser.err("unbalanced ')'"));
    }
    Ok(alt)
}

/// Whether `ch` may have case variants. Titlecase letters (U+01C5) count, and so does every
/// non-ASCII character: wrapping a caseless one in `(?i:...)` changes nothing.
fn has_case(ch: char) -> bool {
    char_has_case(ch) || !ch.is_ascii()
}

/// Every character the Rust engine's `(?i)` treats as equal to `ch` (its simple case folding
/// orbit), `ch` included, in code point order.
///
/// The orbit is read off the replay engine itself, so the exported class holds exactly the
/// characters replay accepts. One orbit costs a pass over all code points; results are cached.
fn case_fold_orbits(chars: &[char]) -> Result<BTreeMap<char, Vec<char>>, TelemetryError> {
    static CACHE: OnceLock<Mutex<BTreeMap<char, Vec<char>>>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(BTreeMap::new()));
    let mut out = BTreeMap::new();
    let mut missing: Vec<char> = Vec::new();
    {
        let cached = cache.lock().unwrap_or_else(PoisonError::into_inner);
        for &ch in chars {
            match cached.get(&ch) {
                Some(orbit) => {
                    out.insert(ch, orbit.clone());
                }
                None if !missing.contains(&ch) => missing.push(ch),
                None => {}
            }
        }
    }
    if missing.is_empty() {
        return Ok(out);
    }
    let class: String = missing
        .iter()
        .map(|c| format!("\\x{{{:x}}}", *c as u32))
        .collect();
    let union = compile_bounded_regex(&format!("(?i)^[{class}]$"))?;
    let mut singles = Vec::with_capacity(missing.len());
    for &ch in &missing {
        singles.push((
            ch,
            compile_bounded_regex(&format!("(?i)^\\x{{{:x}}}$", ch as u32))?,
            Vec::new(),
        ));
    }
    let mut buf = [0u8; 4];
    for candidate in (0..=char::MAX as u32).filter_map(char::from_u32) {
        let text: &str = candidate.encode_utf8(&mut buf);
        if !union.is_match(text) {
            continue;
        }
        for (_, re, orbit) in &mut singles {
            if re.is_match(text) {
                orbit.push(candidate);
            }
        }
    }
    let mut cached = cache.lock().unwrap_or_else(PoisonError::into_inner);
    for (ch, _, orbit) in singles {
        cached.insert(ch, orbit.clone());
        out.insert(ch, orbit);
    }
    Ok(out)
}

/// The case folding orbit of one character.
fn case_fold_orbit(ch: char) -> Result<Vec<char>, TelemetryError> {
    Ok(case_fold_orbits(&[ch])?
        .remove(&ch)
        .unwrap_or_else(|| vec![ch]))
}

/// Collect the case-insensitive literals of `alt`, so their orbits are computed in one pass.
fn collect_ci_literals(alt: &Alt, out: &mut Vec<char>) {
    fn node(n: &Node, out: &mut Vec<char>) {
        match n {
            Node::Lit { ch, ci: true } if !out.contains(ch) => out.push(*ch),
            Node::Group(alt) => collect_ci_literals(alt, out),
            Node::Repeat { node: inner, .. } => node(inner, out),
            _ => {}
        }
    }
    for seq in &alt.0 {
        for n in seq {
            node(n, out);
        }
    }
}

fn quantifier(min: u32, max: Option<u32>) -> String {
    match (min, max) {
        (0, None) => "*".to_string(),
        (1, None) => "+".to_string(),
        (0, Some(1)) => "?".to_string(),
        (n, Some(m)) if n == m => format!("{{{n}}}"),
        (n, None) => format!("{{{n},}}"),
        (n, Some(m)) => format!("{{{n},{m}}}"),
    }
}

// --- RE2 (Loki) -------------------------------------------------------------------------------

fn re2_char(ch: char, in_class: bool) -> String {
    let meta = if in_class {
        matches!(ch, '\\' | ']' | '[' | '^' | '-')
    } else {
        matches!(
            ch,
            '\\' | '.' | '+' | '*' | '?' | '(' | ')' | '|' | '[' | ']' | '{' | '}' | '^' | '$'
        )
    };
    if meta {
        format!("\\{ch}")
    } else if ch.is_ascii_graphic() || ch == ' ' {
        ch.to_string()
    } else {
        format!("\\x{{{:x}}}", ch as u32)
    }
}

fn re2_alt(alt: &Alt) -> String {
    alt.0
        .iter()
        .map(|seq| re2_seq(seq))
        .collect::<Vec<_>>()
        .join("|")
}

fn re2_seq(seq: &[Node]) -> String {
    let mut out = String::new();
    // Consecutive case-insensitive literals share one `(?i:...)` group.
    let mut ci_run = String::new();
    let flush = |out: &mut String, run: &mut String| {
        if !run.is_empty() {
            out.push_str(&format!("(?i:{run})"));
            run.clear();
        }
    };
    for node in seq {
        match node {
            Node::Lit { ch, ci: true } if has_case(*ch) => ci_run.push_str(&re2_char(*ch, false)),
            other => {
                flush(&mut out, &mut ci_run);
                out.push_str(&re2_node(other));
            }
        }
    }
    flush(&mut out, &mut ci_run);
    out
}

fn re2_node(node: &Node) -> String {
    match node {
        Node::Lit { ch, ci } => {
            if *ci && has_case(*ch) {
                format!("(?i:{})", re2_char(*ch, false))
            } else {
                re2_char(*ch, false)
            }
        }
        Node::Dot { dot_all: true } => "(?s:.)".to_string(),
        Node::Dot { dot_all: false } => "[^\\n]".to_string(),
        Node::Class { negated, items, ci } => {
            let mut body = String::new();
            for item in items {
                match item {
                    ClassItem::Range(lo, hi) if lo == hi => body.push_str(&re2_char(*lo, true)),
                    ClassItem::Range(lo, hi) => {
                        body.push_str(&re2_char(*lo, true));
                        body.push('-');
                        body.push_str(&re2_char(*hi, true));
                    }
                    ClassItem::Digit { negated: false } => body.push_str("\\p{Nd}"),
                    ClassItem::Digit { negated: true } => body.push_str("\\P{Nd}"),
                }
            }
            let class = format!("[{}{body}]", if *negated { "^" } else { "" });
            if *ci {
                format!("(?i:{class})")
            } else {
                class
            }
        }
        Node::Start { multi_line: false } => "^".to_string(),
        Node::Start { multi_line: true } => "(?m:^)".to_string(),
        Node::End { multi_line: false } => "$".to_string(),
        Node::End { multi_line: true } => "(?m:$)".to_string(),
        Node::Group(alt) => format!("(?:{})", re2_alt(alt)),
        Node::Repeat { node, min, max } => {
            let inner = match **node {
                Node::Repeat { .. } => format!("(?:{})", re2_node(node)),
                _ => re2_node(node),
            };
            format!("{inner}{}", quantifier(*min, *max))
        }
    }
}

/// Translate a Rust regex into Go RE2 syntax for an **unanchored** search (Loki `|~` line
/// filters), matching the same strings replay does.
pub(crate) fn rust_regex_to_re2_search(pattern: &str) -> Result<String, TelemetryError> {
    Ok(re2_alt(&parse_pattern(pattern)?))
}

/// Translate a Rust regex into Go RE2 syntax for a **fully anchored** matcher (Loki label
/// filters `field=~"..."`), padded so it still matches anywhere in the value like replay does.
pub(crate) fn rust_regex_to_re2_full_match(pattern: &str) -> Result<String, TelemetryError> {
    Ok(format!(
        "(?s:.*)(?:{})(?s:.*)",
        re2_alt(&parse_pattern(pattern)?)
    ))
}

// --- Lucene (Elasticsearch / OpenSearch `regexp`) ----------------------------------------------

/// Lucene pattern matching any string. Written without relying on whether `.` matches `\n`.
const LUCENE_ANY: &str = "(.|\n)*";

fn lucene_char(ch: char, in_class: bool) -> String {
    // Backslash escapes any character in Lucene. Reserved outside a class:
    // `. ? + * | { } [ ] ( ) " \` plus the optional operators `# @ & < > ~`.
    let escape = if in_class {
        ch.is_ascii() && !ch.is_ascii_alphanumeric()
    } else {
        matches!(
            ch,
            '.' | '?'
                | '+'
                | '*'
                | '|'
                | '{'
                | '}'
                | '['
                | ']'
                | '('
                | ')'
                | '"'
                | '\\'
                | '#'
                | '@'
                | '&'
                | '<'
                | '>'
                | '~'
        )
    };
    if escape {
        format!("\\{ch}")
    } else {
        ch.to_string()
    }
}

/// Add to `ranges` the other-case counterparts of the characters it holds, as Rust's `(?i)` does.
fn lucene_fold_ranges(pattern: &str, ranges: &mut Vec<(char, char)>) -> Result<(), TelemetryError> {
    let mut extra = Vec::new();
    for &(lo, hi) in ranges.iter() {
        let clip = |a: char, b: char| {
            let (l, h) = (lo.max(a), hi.min(b));
            (l <= h).then_some((l, h))
        };
        if let Some((l, h)) = clip('a', 'z') {
            extra.push((l.to_ascii_uppercase(), h.to_ascii_uppercase()));
        }
        if let Some((l, h)) = clip('A', 'Z') {
            extra.push((l.to_ascii_lowercase(), h.to_ascii_lowercase()));
        }
        let holds = |c: char| lo <= c && c <= hi;
        if holds('k') || holds('K') {
            extra.push((KELVIN_SIGN, KELVIN_SIGN));
        }
        if holds('s') || holds('S') {
            extra.push((LONG_S, LONG_S));
        }
        if holds(KELVIN_SIGN) {
            extra.extend([('k', 'k'), ('K', 'K')]);
        }
        if holds(LONG_S) {
            extra.extend([('s', 's'), ('S', 'S')]);
        }
        // Non-ASCII letters would need full Unicode case folding tables.
        if hi > '\u{7f}' {
            let from = lo.max('\u{80}');
            let covers_all_non_ascii = from == '\u{80}' && hi == char::MAX;
            let span = hi as u32 - from as u32;
            let has_cased = span > 0x3000
                || (from..=hi).any(|c| char_has_case(c) && c != KELVIN_SIGN && c != LONG_S);
            if !covers_all_non_ascii && has_cased {
                return Err(unsupported(
                    pattern,
                    "case-insensitive matching of non-ASCII letters in a character class",
                ));
            }
        }
    }
    ranges.extend(extra);
    Ok(())
}

fn lucene_alt(pattern: &str, alt: &Alt) -> Result<String, TelemetryError> {
    let mut parts = Vec::with_capacity(alt.0.len());
    for seq in &alt.0 {
        // `()` is Lucene's empty string.
        parts.push(if seq.is_empty() {
            "()".to_string()
        } else {
            lucene_seq(pattern, seq)?
        });
    }
    Ok(parts.join("|"))
}

fn lucene_seq(pattern: &str, seq: &[Node]) -> Result<String, TelemetryError> {
    let mut out = String::new();
    for node in seq {
        out.push_str(&lucene_node(pattern, node)?);
    }
    Ok(out)
}

fn lucene_node(pattern: &str, node: &Node) -> Result<String, TelemetryError> {
    Ok(match node {
        Node::Lit { ch, ci } => {
            // Lucene has no inline flags, so a case-insensitive literal is the class of its
            // case variants (`[mM]`, `[üÜ]`, `[kK\\u{212a}]`).
            let orbit = if *ci {
                case_fold_orbit(*ch)?
            } else {
                vec![*ch]
            };
            if orbit.len() > 1 {
                // The literal itself first, then its other case variants.
                let body: String = std::iter::once(*ch)
                    .chain(orbit.iter().copied().filter(|c| c != ch))
                    .map(|c| lucene_char(c, true))
                    .collect();
                format!("[{body}]")
            } else {
                lucene_char(*ch, false)
            }
        }
        Node::Dot { dot_all: true } => "(.|\n)".to_string(),
        Node::Dot { dot_all: false } => "[^\n]".to_string(),
        Node::Class { negated, items, ci } => {
            let mut ranges = Vec::with_capacity(items.len());
            for item in items {
                match item {
                    ClassItem::Range(lo, hi) => ranges.push((*lo, *hi)),
                    ClassItem::Digit { .. } => {
                        return Err(unsupported(
                            pattern,
                            "'\\d' is Unicode-aware in replay and has no Lucene equivalent; write [0-9]",
                        ));
                    }
                }
            }
            if *ci {
                lucene_fold_ranges(pattern, &mut ranges)?;
            }
            let mut body = String::new();
            for (lo, hi) in ranges {
                body.push_str(&lucene_char(lo, true));
                if hi != lo {
                    body.push('-');
                    body.push_str(&lucene_char(hi, true));
                }
            }
            format!("[{}{body}]", if *negated { "^" } else { "" })
        }
        Node::Start { .. } | Node::End { .. } => {
            return Err(unsupported(
                pattern,
                "Lucene has no anchors; `^` and `$` are only supported at the start and end of the pattern or of a top-level alternative",
            ));
        }
        Node::Group(alt) => format!("({})", lucene_alt(pattern, alt)?),
        Node::Repeat { node, min, max } => {
            let inner = match **node {
                Node::Repeat { .. } => format!("({})", lucene_node(pattern, node)?),
                _ => lucene_node(pattern, node)?,
            };
            format!("{inner}{}", quantifier(*min, *max))
        }
    })
}

/// Translate a Rust regex into Lucene `regexp` syntax matching the same strings replay does.
///
/// Lucene always matches the whole value, so each top-level alternative is padded with "any
/// string" on every side that is not anchored by `^` / `$` in the Rust pattern.
pub(crate) fn rust_regex_to_lucene(pattern: &str) -> Result<String, TelemetryError> {
    let alt = flatten_alternatives(parse_pattern(pattern)?);
    let mut literals = Vec::new();
    collect_ci_literals(&alt, &mut literals);
    // One pass over the code points for every case-insensitive literal of the pattern.
    let _ = case_fold_orbits(&literals)?;
    let mut parts = Vec::with_capacity(alt.0.len());
    for seq in &alt.0 {
        let mut body: &[Node] = seq;
        let mut anchored_start = false;
        let mut anchored_end = false;
        if let [Node::Start { multi_line }, rest @ ..] = body {
            if *multi_line {
                return Err(unsupported(
                    pattern,
                    "multi-line `^` has no Lucene equivalent",
                ));
            }
            anchored_start = true;
            body = rest;
        }
        if let [rest @ .., Node::End { multi_line }] = body {
            if *multi_line {
                return Err(unsupported(
                    pattern,
                    "multi-line `$` has no Lucene equivalent",
                ));
            }
            anchored_end = true;
            body = rest;
        }
        let mut part = String::new();
        if !anchored_start {
            part.push_str(LUCENE_ANY);
        }
        if body.is_empty() && anchored_start && anchored_end {
            part.push_str("()");
        } else {
            part.push_str(&lucene_seq(pattern, body)?);
        }
        if !anchored_end {
            part.push_str(LUCENE_ANY);
        }
        parts.push(part);
    }
    Ok(parts.join("|"))
}

/// Lift a group that is a whole alternative into its own alternatives, at every level:
/// `(?:(?:^a)|(?:b$))` is `^a|b$`. The anchors of each branch are then visible to the caller.
fn flatten_alternatives(alt: Alt) -> Alt {
    let mut out = Vec::with_capacity(alt.0.len());
    for seq in alt.0 {
        match <[Node; 1]>::try_from(seq) {
            Ok([Node::Group(inner)]) => out.extend(flatten_alternatives(inner).0),
            Ok([node]) => out.push(vec![node]),
            Err(seq) => out.push(seq),
        }
    }
    Alt(out)
}

/// Lucene `regexp` matching the values that contain `needle` under simple case folding: the
/// Elastic form of a `contains_ignore_case` filter.
pub(crate) fn lucene_contains_ignore_case(needle: &str) -> Result<String, TelemetryError> {
    let seq: Vec<Node> = needle
        .chars()
        .map(|ch| Node::Lit { ch, ci: true })
        .collect();
    let literals: Vec<char> = needle.chars().collect();
    let _ = case_fold_orbits(&literals)?;
    Ok(format!(
        "{LUCENE_ANY}{}{LUCENE_ANY}",
        lucene_seq(needle, &seq)?
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Anchored-match semantics of a Loki label matcher, checked with the Rust engine (the
    /// emitted RE2 subset is also valid Rust regex syntax).
    fn loki_label_matches(pattern: &str, value: &str) -> bool {
        let translated = rust_regex_to_re2_full_match(pattern).expect("translate");
        regex::Regex::new(&format!("^(?:{translated})$"))
            .expect("translated pattern compiles")
            .is_match(value)
    }

    fn replay_matches(pattern: &str, value: &str) -> bool {
        compile_bounded_regex(pattern)
            .expect("compile")
            .is_match(value)
    }

    /// Whole-string semantics of a Lucene `regexp`, emulated for the constructs the translator
    /// emits: every one of them means the same in Rust syntax once `"`, `#`, `@`, `&`, `<`, `>`,
    /// `~` escapes are kept and the pattern is anchored.
    fn lucene_matches(pattern: &str, value: &str) -> bool {
        // `\<` and `\>` are escaped literals in Lucene but assertions in Rust.
        let translated = rust_regex_to_lucene(pattern)
            .expect("translate")
            .replace("\\<", "<")
            .replace("\\>", ">");
        regex::Regex::new(&format!("^(?:{translated})$"))
            .expect("translated pattern compiles")
            .is_match(value)
    }

    #[test]
    fn translations_select_the_same_values_as_replay() {
        let cases: &[(&str, &[&str])] = &[
            // Sigma `|endswith` and multi-value `|contains` shapes.
            (
                r"(?i)\\svchost\.exe$",
                &[
                    r"C:\Windows\SVCHOST.EXE",
                    r"C:\svchost.exe.bak",
                    "svchost.exe",
                    "",
                ],
            ),
            (
                r"(?is)(?:^.*whoami.*$|net1\.exe$|^cmd)",
                &[
                    "x WHOAMI y",
                    "c:\\NET1.EXE",
                    "CMD /c",
                    "a cmd",
                    "multi\nwhoami\nline",
                    "no",
                ],
            ),
            (r"(?:(?i)a|(?i)b)", &["A", "xBx", "c", ""]),
            (r"^foo", &["foobar", "afoo", "FOO"]),
            (r"bar$", &["foobar", "bar\n", "barx"]),
            (r"^$", &["", "x"]),
            (r"a.c", &["abc", "a\nc", "xxabcxx"]),
            (r"(?s)a.c", &["a\nc", "ac"]),
            (r"[a-c]+\d?x", &["abcx", "ABCx", "x", "b1x"]),
            (r"(?i)[a-c]k", &["AK", "b\u{212a}", "dk"]),
            (
                r"\s+-enc",
                &["powershell   -enc", "powershell\u{a0}-enc", "-enc"],
            ),
            (r"a{2,3}b", &["aab", "ab", "xaaaab"]),
            (
                r#"say "hi" #1 <tag> ~x & @y"#,
                &[r#"say "hi" #1 <tag> ~x & @y"#, "say hi"],
            ),
            (r"(a|)b", &["b", "ab", "a"]),
            (r"x\.y|^z$", &["x.y", "xzy", "z", "zz"]),
        ];
        for (pattern, values) in cases {
            for value in *values {
                let want = replay_matches(pattern, value);
                assert_eq!(
                    loki_label_matches(pattern, value),
                    want,
                    "loki label: pattern {pattern:?} value {value:?}"
                );
                let search = rust_regex_to_re2_search(pattern).expect("translate");
                assert_eq!(
                    regex::Regex::new(&search)
                        .expect("compiles")
                        .is_match(value),
                    want,
                    "loki line: pattern {pattern:?} value {value:?}"
                );
                // `\d` has no exact Lucene form; those patterns are refused (checked below).
                if !pattern.contains(r"\d") {
                    assert_eq!(
                        lucene_matches(pattern, value),
                        want,
                        "lucene: pattern {pattern:?} value {value:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn lucene_output_has_no_anchors_or_inline_flags() {
        let out = rust_regex_to_lucene(r"(?i)foo$").unwrap();
        assert_eq!(out, "(.|\n)*[fF][oO][oO]");
        assert!(!out.contains('^') && !out.contains('$') && !out.contains("(?"));
        let out = rust_regex_to_lucene(r"(?:(?i)a|(?i)b)").unwrap();
        assert_eq!(out, "(.|\n)*[aA](.|\n)*|(.|\n)*[bB](.|\n)*");
    }

    #[test]
    fn loki_label_pattern_is_padded_for_full_anchoring() {
        assert_eq!(
            rust_regex_to_re2_full_match(r"(?i)foo$").unwrap(),
            "(?s:.*)(?:(?i:foo)$)(?s:.*)"
        );
    }

    #[test]
    fn inexpressible_constructs_are_errors_not_approximations() {
        for pattern in [
            r"\bcmd\b",
            r"\w+",
            r"\p{L}",
            r"[a-z&&[^b]]",
            r"[[:alpha:]]",
            r"(?x)a b",
        ] {
            assert!(rust_regex_to_re2_search(pattern).is_err(), "re2 {pattern}");
            assert!(rust_regex_to_lucene(pattern).is_err(), "lucene {pattern}");
        }
        for pattern in [r"\d+", r"(?m)^a", r"a(?:^|/)sh", r"(?i)[à-é]"] {
            assert!(rust_regex_to_lucene(pattern).is_err(), "lucene {pattern}");
        }
        // Invalid for replay is invalid everywhere.
        assert!(rust_regex_to_re2_search("(unclosed").is_err());
    }

    /// A group that is a whole alternative is transparent: its anchors are the alternative's.
    #[test]
    fn lucene_reads_anchors_inside_per_branch_groups() {
        for (pattern, want) in [
            (
                r"(?i)(?:(?:^foo)|(?:bar$))",
                "[fF][oO][oO](.|\n)*|(.|\n)*[bB][aA][rR]",
            ),
            (r"(?:^a$)|(?:(?:^b)|(?:c$))", "a|b(.|\n)*|(.|\n)*c"),
            (r"((^a$))", "a"),
            // A group that is only part of an alternative keeps its meaning.
            (r"x(?:a|b)$", "(.|\n)*x(a|b)"),
        ] {
            assert_eq!(rust_regex_to_lucene(pattern).unwrap(), want, "{pattern}");
        }
        for value in ["FOO", "foobar", "xBAR", "xfoo", "barx", ""] {
            assert_eq!(
                lucene_matches(r"(?i)(?:(?:^foo)|(?:bar$))", value),
                replay_matches(r"(?i)(?:(?:^foo)|(?:bar$))", value),
                "{value:?}"
            );
        }
        // An anchor in the middle of a branch is still refused.
        assert!(rust_regex_to_lucene(r"(?:a(?:^b))|c").is_err());
    }

    /// Case-insensitive literals become the class of their case variants, taken from the replay
    /// engine's own folding: non-ASCII letters, titlecase letters, and the Kelvin / long-s folds.
    #[test]
    fn case_insensitive_literals_fold_like_replay() {
        for (pattern, lucene, re2) in [
            (
                "(?i)^M\u{fc}ller$",
                "[Mm][\u{fc}\u{dc}][lL][lL][eE][rR]",
                "^(?i:M\\x{fc}ller)$",
            ),
            (
                "(?i)\u{1c5}",
                "(.|\n)*[\u{1c5}\u{1c4}\u{1c6}](.|\n)*",
                "(?i:\\x{1c5})",
            ),
            ("(?i)ks", "(.|\n)*[kK\u{212a}][sS\u{17f}](.|\n)*", "(?i:ks)"),
            (
                "(?i)\u{3c3}",
                "(.|\n)*[\u{3c3}\u{3a3}\u{3c2}](.|\n)*",
                "(?i:\\x{3c3})",
            ),
            // No case, no class.
            (
                "(?i)\u{4e2d}1",
                "(.|\n)*\u{4e2d}1(.|\n)*",
                "(?i:\\x{4e2d})1",
            ),
        ] {
            assert_eq!(rust_regex_to_lucene(pattern).unwrap(), lucene, "{pattern}");
            assert_eq!(rust_regex_to_re2_search(pattern).unwrap(), re2, "{pattern}");
        }
        for value in ["M\u{dc}LLER", "m\u{fc}ller", "Muller", "M\u{fc}llers"] {
            assert_eq!(
                lucene_matches("(?i)^M\u{fc}ller$", value),
                replay_matches("(?i)^M\u{fc}ller$", value),
                "{value:?}"
            );
        }
        assert_eq!(
            lucene_contains_ignore_case("a.B").unwrap(),
            "(.|\n)*[aA]\\.[Bb](.|\n)*"
        );
        // Every orbit in one pass: the cache answers the second request.
        let started = std::time::Instant::now();
        for _ in 0..50 {
            rust_regex_to_lucene("(?i)^M\u{fc}ller$").unwrap();
        }
        assert!(started.elapsed() < std::time::Duration::from_secs(5));
    }
}
