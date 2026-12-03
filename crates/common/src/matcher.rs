//! Verifier-safe path matching primitives.
//!
//! These are the exact operations the eBPF hooks perform on a `bpf_d_path`-resolved path. They are
//! deliberately branch-simple and bounded (no recursion, no backtracking) so the same code compiles
//! under the BPF verifier and is unit-testable on the host (analyze finding I1). All operate on raw
//! byte slices — paths are compared as bytes, never as `str`.

/// Subtree (prefix) match: `path` is `dir` itself or lies beneath it.
///
/// `/a/b` matches dir `/a` and `/a/b` but NOT `/ab`. Trailing slashes on `dir` are ignored.
/// `dir == "/"` matches every absolute path. An empty `dir` matches nothing.
pub fn subtree_match(path: &[u8], dir: &[u8]) -> bool {
    if dir.is_empty() {
        return false;
    }
    let dir = trim_trailing_slashes(dir);
    if dir.is_empty() {
        // dir was "/" (root) — matches any absolute path.
        return path.first() == Some(&b'/');
    }
    if path.len() < dir.len() {
        return false;
    }
    if &path[..dir.len()] != dir {
        return false;
    }
    // Boundary: exact match, or the next char is a path separator.
    path.len() == dir.len() || path[dir.len()] == b'/'
}

/// Postfix (suffix) match, e.g. `.log` compiled from `*.log`.
#[inline]
pub fn postfix_match(path: &[u8], suffix: &[u8]) -> bool {
    if suffix.is_empty() || path.len() < suffix.len() {
        return false;
    }
    &path[path.len() - suffix.len()..] == suffix
}

/// Segment match, e.g. `target` compiled from `**/target`: true iff any `/`-delimited component
/// of `path` equals `name`.
pub fn segment_match(path: &[u8], name: &[u8]) -> bool {
    if name.is_empty() || path.len() < name.len() {
        return false;
    }
    let mut i = 0;
    while i < path.len() {
        while i < path.len() && path[i] == b'/' {
            i += 1;
        }
        let start = i;
        while i < path.len() && path[i] != b'/' {
            i += 1;
        }
        if i - start == name.len() && &path[start..i] == name {
            return true;
        }
    }
    false
}

/// Single-segment `*` glob matched against the basename (slice after the last `/`) of `path`,
/// where each `*` matches zero or more non-`/` bytes. Uses a linear two-pointer scan (no recursion
/// or exponential backtracking), mirrored identically by `match_bounded_star` in `bee-ebpf`.
pub fn bounded_star_match(path: &[u8], pattern: &[u8]) -> bool {
    if pattern.is_empty() {
        return false;
    }
    let mut base_start = 0;
    let mut k = 0;
    while k < path.len() {
        if path[k] == b'/' {
            base_start = k + 1;
        }
        k += 1;
    }
    let base = &path[base_start..];
    if base.is_empty() {
        return false;
    }
    let mut bi = 0usize;
    let mut pi = 0usize;
    let mut star_pi: Option<usize> = None;
    let mut star_bi = 0usize;
    while bi < base.len() {
        if pi < pattern.len() && pattern[pi] == b'*' {
            star_pi = Some(pi);
            pi += 1;
            star_bi = bi;
        } else if pi < pattern.len() && pattern[pi] == base[bi] {
            pi += 1;
            bi += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_bi += 1;
            bi = star_bi;
        } else {
            return false;
        }
    }
    while pi < pattern.len() && pattern[pi] == b'*' {
        pi += 1;
    }
    pi == pattern.len()
}

#[inline]
fn trim_trailing_slashes(mut p: &[u8]) -> &[u8] {
    while !p.is_empty() && p[p.len() - 1] == b'/' {
        p = &p[..p.len() - 1];
    }
    p
}

/// Does a rule of `kind` with pattern `bytes` match the resolved `path`?
#[inline]
fn rule_matches(path: &[u8], kind: u8, bytes: &[u8]) -> bool {
    match kind {
        crate::layout::FS_KIND_SUBTREE => subtree_match(path, bytes),
        crate::layout::FS_KIND_POSTFIX => postfix_match(path, bytes),
        crate::layout::FS_KIND_SEGMENT => segment_match(path, bytes),
        crate::layout::FS_KIND_BOUNDED_STAR => bounded_star_match(path, bytes),
        _ => false,
    }
}

/// Specificity of a matching rule; higher is more specific.
///
/// Ordering tiers:
/// - Basename globs (`POSTFIX` `*.ext`, `BOUNDED_STAR` `foo*bar`): `0x2_0000 + len` — most targeted
///   to a file name, so e.g. `secret*.log` outranks `*.log`, and both outrank `**/target` and
///   directory subtrees.
/// - Segment globs (`SEGMENT` `**/name`): `0x1_0000 + len` — outranks directory subtrees so
///   `**/target = "deny"` governs `/proj/target/...` even inside a broader `/proj = "write"`.
/// - Subtree rules (`SUBTREE`): `len` — longer path prefix wins.
#[inline]
fn specificity(kind: u8, len: usize) -> u32 {
    match kind {
        crate::layout::FS_KIND_POSTFIX | crate::layout::FS_KIND_BOUNDED_STAR => {
            0x2_0000 + len as u32
        }
        crate::layout::FS_KIND_SEGMENT => 0x1_0000 + len as u32,
        _ => len as u32,
    }
}

/// Sort key for a file rule: **sort descending** to order a scope's rule list most-specific-first,
/// with `deny` winning ties at equal specificity. `file_open` then decides by the first matching
/// rule, which lets the kernel scan-and-early-return (bounded verifier state) instead of tracking a
/// running "best" across every rule (which overruns the verifier's instruction budget).
#[inline]
pub fn rule_sort_key(kind: u8, mode: u8, len: usize) -> u32 {
    let deny = if crate::AccessMode(mode).is_deny() {
        1
    } else {
        0
    };
    specificity(kind, len) * 2 + deny
}

/// The `file_open` access decision for one scope, as a reference implementation unit-tested on the
/// host and mirrored (in verifier-safe, buffer-indexed form) by `fs_should_block` in `bee-ebpf`.
///
/// Returns `true` if the open must be blocked. `is_write` is the `FMODE_WRITE` bit of the opened
/// file; `write_default_deny` is the scope's [`crate::FLAG_FS_WRITE_DEFAULT_DENY`] flag.
///
/// **The rule list MUST be pre-sorted most-specific-first (deny breaking ties) by
/// [`rule_sort_key`]**, so the first matching rule is the governing one. Precedence (see
/// `contracts/policy.schema.md` and research R13):
/// - **Most-specific match wins**; a `deny` at equal-or-greater specificity beats a grant.
/// - The first matching rule decides: `deny` ⇒ block; a grant ⇒ block iff it does not grant the
///   requested access (read for a read-open, write for a write-open). Grants always include read, so
///   a read is only ever blocked by a `deny` (allow-by-default reads keep toolchains working); a
///   `read`-only rule nested in a writable subtree blocks writes to it.
/// - **No matching rule**: reads are allowed; writes are denied iff the scope manages its write
///   surface (`write_default_deny`).
pub fn fs_open_blocked(
    path: &[u8],
    list: &crate::layout::DenyList,
    is_write: bool,
    write_default_deny: bool,
) -> bool {
    let count = (list.count as usize).min(crate::layout::DENY_MAX_RULES);

    for rule in &list.rules[..count] {
        if !rule_matches(path, rule.kind, &rule.bytes[..rule.len as usize]) {
            continue;
        }
        let mode = crate::AccessMode(rule.mode);
        if mode.is_deny() {
            return true;
        }
        let requested = if is_write {
            crate::AccessMode::WRITE
        } else {
            crate::AccessMode::READ
        };
        return !mode.contains(requested);
    }

    // No rule matched: allow reads; deny writes only where the scope manages its write surface.
    if !is_write {
        return false;
    }
    write_default_deny
}

/// Does `rule` admit the executable identified by `(ino, dev)` (017 FR-002)?
///
/// Only a pinned rule can answer yes here, and it answers on identity alone. The unpinned rules in
/// the same list are decided by path, elsewhere — the two are deliberately disjoint, so a pin can
/// never be *widened* by the path it happens to carry, and a path rule can never be *narrowed* by an
/// identity it never claimed.
pub fn exec_pin_matches(rule: &crate::layout::DenyRule, ino: u64, dev: u32) -> bool {
    rule.is_pinned() && rule.ino == ino && rule.dev == dev
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pinned(path: &[u8], ino: u64, dev: u32) -> DenyRule {
        let mut r = DenyRule::EMPTY;
        r.len = path.len() as u16;
        r.bytes[..path.len()].copy_from_slice(path);
        r.ino = ino;
        r.dev = dev;
        r
    }

    #[test]
    fn a_pin_is_decided_by_identity_and_not_by_the_path_it_carries() {
        let rule = pinned(b"/usr/bin/opengrep", 4242, 66_306);
        assert!(exec_pin_matches(&rule, 4242, 66_306));
        // The same path, a different file: this is the swap the pin exists to refuse.
        assert!(!exec_pin_matches(&rule, 9999, 66_306));
        // The same inode number on another device is another file entirely.
        assert!(!exec_pin_matches(&rule, 4242, 2049));
    }

    #[test]
    fn an_unpinned_rule_never_matches_on_identity() {
        // Not "matches everything" and not "matches nothing by accident": an unpinned rule is simply
        // not in the identity conversation, and `ino == 0` is what says so.
        let mut rule = pinned(b"/usr/bin/opengrep", 0, 0);
        rule.ino = 0;
        assert!(!rule.is_pinned());
        assert!(!exec_pin_matches(&rule, 0, 0));
        assert!(!exec_pin_matches(&rule, 4242, 66_306));
    }

    #[test]
    fn subtree_boundaries() {
        assert!(subtree_match(b"/a/b", b"/a"));
        assert!(subtree_match(b"/a", b"/a"));
        assert!(subtree_match(b"/a/b/c", b"/a/b"));
        assert!(subtree_match(b"/a/b", b"/a/")); // trailing slash ignored
        assert!(subtree_match(b"/a", b"/a/")); // exact match with trailing slash on rule
        assert!(subtree_match(b"/a/b", b"/a//")); // multiple trailing slashes ignored
        assert!(!subtree_match(b"/ab", b"/a")); // not a path-boundary match
        assert!(!subtree_match(b"/ab", b"/a/")); // trailing slash still respects boundary
        assert!(!subtree_match(b"/a", b"/a/b")); // parent is not under child
        assert!(!subtree_match(b"/a", b"")); // empty rule matches nothing
    }

    #[test]
    fn subtree_root() {
        assert!(subtree_match(b"/anything/here", b"/"));
        assert!(subtree_match(b"/x", b"/"));
        assert!(subtree_match(b"/", b"/"));
        assert!(subtree_match(b"/x", b"//"));
        assert!(!subtree_match(b"relative/path", b"/"));
        assert!(!subtree_match(b"", b"/"));
    }

    #[test]
    fn postfix() {
        assert!(postfix_match(b"/var/log/app.log", b".log"));
        assert!(!postfix_match(b"/var/log/app.txt", b".log"));
        assert!(!postfix_match(b".lo", b".log"));
    }

    #[test]
    fn segment() {
        assert!(segment_match(b"/proj/target", b"target"));
        assert!(segment_match(b"/proj/target/debug/x", b"target"));
        assert!(segment_match(b"/target", b"target"));
        assert!(segment_match(b"/target/a/b", b"target"));
        assert!(segment_match(b"target", b"target"));
        assert!(!segment_match(b"/proj/targets", b"target"));
        assert!(!segment_match(b"/proj/my_target", b"target"));
        assert!(!segment_match(b"/proj/my_target/debug/x", b"target"));
        assert!(!segment_match(b"/proj/target_dir/x", b"target"));
        assert!(!segment_match(b"/", b"target"));
        assert!(!segment_match(b"/proj/target", b""));
        assert!(!segment_match(b"/proj/a/b", b"a/b"));
    }

    #[test]
    fn bounded_star() {
        assert!(bounded_star_match(b"/tmp/foo_bar", b"foo*bar"));
        assert!(bounded_star_match(b"/tmp/foobar", b"foo*bar"));
        assert!(bounded_star_match(b"/tmp/foo_bar_bar", b"foo*bar"));
        assert!(bounded_star_match(b"/a/b/foo123", b"foo*"));
        assert!(bounded_star_match(b"/a/b/x_secret_y.txt", b"*secret*"));
        assert!(bounded_star_match(b"/a/b/ababac", b"*abac"));
        assert!(bounded_star_match(b"/a/b/foo.mid.bar.end", b"foo*mid*end"));
        assert!(bounded_star_match(b"foobar", b"foo*bar"));
        assert!(!bounded_star_match(b"/tmp/foo/bar", b"foo*bar")); // basename only
        assert!(!bounded_star_match(b"/tmp/foo_baz", b"foo*bar"));
        assert!(!bounded_star_match(b"/tmp/a", b"a*a"));
        assert!(!bounded_star_match(b"/", b"*"));
        assert!(!bounded_star_match(b"/tmp/foo", b""));
    }

    // ---- edges the first cargo-mutants run (test/mutants.sh) showed were untested ----------------

    #[test]
    fn postfix_matches_a_path_that_is_exactly_the_suffix() {
        assert!(postfix_match(b".log", b".log"));
    }

    #[test]
    fn segment_with_an_empty_name_matches_nothing_even_after_a_trailing_slash() {
        // The empty segment after a trailing `/` must not match an empty name.
        assert!(!segment_match(b"/", b""));
        assert!(!segment_match(b"/proj/", b""));
    }

    #[test]
    fn segment_scan_survives_a_trailing_slash() {
        assert!(!segment_match(b"/a/b/", b"x"));
        assert!(segment_match(b"/a/target/", b"target"));
    }

    #[test]
    fn segment_of_the_same_length_but_different_bytes_does_not_match() {
        assert!(!segment_match(b"/proj/tarket", b"target"));
        assert!(!segment_match(b"/proj/tarket/x", b"target"));
    }

    #[test]
    fn bounded_star_trailing_stars_match_an_empty_rest() {
        // The basename ends before the pattern's trailing `*`s: they match zero bytes.
        assert!(bounded_star_match(b"/a/foo", b"foo*"));
        assert!(bounded_star_match(b"/a/foo", b"foo**"));
        assert!(!bounded_star_match(b"/a/foo", b"foo*x"));
    }

    #[test]
    fn rule_sort_key_ranks_longer_patterns_first_within_each_tier() {
        for kind in [
            FS_KIND_POSTFIX,
            FS_KIND_BOUNDED_STAR,
            FS_KIND_SEGMENT,
            FS_KIND_SUBTREE,
        ] {
            assert!(
                rule_sort_key(kind, RD.0, 11) > rule_sort_key(kind, RD.0, 4),
                "kind {kind}"
            );
        }
        // Tiers: basename globs > segment globs > subtrees, whatever the lengths.
        assert!(rule_sort_key(PST, RD.0, 1) > rule_sort_key(SEG, RD.0, 200));
        assert!(rule_sort_key(SEG, RD.0, 1) > rule_sort_key(SUB, RD.0, 200));
    }

    #[test]
    fn rule_sort_key_deny_breaks_only_exact_ties() {
        // Deny wins at equal specificity…
        assert!(rule_sort_key(SUB, DN.0, 4) > rule_sort_key(SUB, WR.0, 4));
        // …but a grant one byte more specific still outranks it.
        assert!(rule_sort_key(SUB, WR.0, 5) > rule_sort_key(SUB, DN.0, 4));
        assert!(rule_sort_key(PST, WR.0, 6) > rule_sort_key(PST, DN.0, 5));
    }

    #[test]
    fn longer_basename_glob_governs_a_shorter_one() {
        // `secret*.log` (deny) is more specific than `*.log` (write) whichever order they arrive in.
        let l = list(&[(PST, WR, b".log"), (STR, DN, b"secret*.log")]);
        assert!(fs_open_blocked(b"/x/secret1.log", &l, true, true));
        assert!(!fs_open_blocked(b"/x/app.log", &l, true, true));
    }

    #[test]
    fn longer_segment_glob_governs_a_shorter_one() {
        let l = list(&[(SEG, WR, b"a"), (SEG, DN, b"target")]);
        assert!(fs_open_blocked(b"/target/a/f", &l, false, true));
        let l = list(&[(SEG, DN, b"a"), (SEG, WR, b"target")]);
        assert!(!fs_open_blocked(b"/target/a/f", &l, true, true));
    }

    // ---- fs_open_blocked (file_open access decision) --------------------------------------------
    use crate::layout::{
        DenyList, DenyRule, FS_KIND_BOUNDED_STAR, FS_KIND_POSTFIX, FS_KIND_SEGMENT, FS_KIND_SUBTREE,
    };
    use crate::AccessMode;

    /// Build a `DenyList` from `(kind, mode, pattern)` triples, sorted most-specific-first exactly as
    /// user space loads them (the precondition `fs_open_blocked` relies on).
    fn list(rules: &[(u8, AccessMode, &[u8])]) -> DenyList {
        let mut sorted = rules.to_vec();
        sorted.sort_by(|a, b| {
            let ka = rule_sort_key(a.0, a.1 .0, a.2.len().min(crate::layout::DENY_PREFIX_MAX));
            let kb = rule_sort_key(b.0, b.1 .0, b.2.len().min(crate::layout::DENY_PREFIX_MAX));
            kb.cmp(&ka) // descending
        });
        let mut l = DenyList::EMPTY;
        for (i, (kind, mode, bytes)) in sorted.iter().enumerate() {
            let n = bytes.len().min(crate::layout::DENY_PREFIX_MAX);
            l.rules[i] = DenyRule::EMPTY;
            l.rules[i].kind = *kind;
            l.rules[i].mode = mode.0;
            l.rules[i].len = n as u16;
            l.rules[i].bytes[..n].copy_from_slice(&bytes[..n]);
        }
        l.count = sorted.len() as u32;
        l
    }

    const RD: AccessMode = AccessMode::READ;
    const WR: AccessMode = AccessMode(AccessMode::WRITE.0 | AccessMode::READ.0); // write implies read
    const DN: AccessMode = AccessMode::DENY;
    const SUB: u8 = FS_KIND_SUBTREE;
    const PST: u8 = FS_KIND_POSTFIX;
    const SEG: u8 = FS_KIND_SEGMENT;
    const STR: u8 = FS_KIND_BOUNDED_STAR;

    #[test]
    fn deny_blocks_read_and_write() {
        let l = list(&[(SUB, DN, b"/home/u/.ssh")]);
        assert!(fs_open_blocked(b"/home/u/.ssh/id_rsa", &l, false, false)); // read blocked
        assert!(fs_open_blocked(b"/home/u/.ssh/id_rsa", &l, true, false)); // write blocked
        assert!(!fs_open_blocked(b"/home/u/other", &l, false, false)); // unrelated read ok
    }

    #[test]
    fn read_only_subtree_blocks_writes_allows_reads() {
        // US2 AS-2: a `read`-marked source tree is readable but not writable.
        let l = list(&[(SUB, RD, b"/proj/src")]);
        assert!(!fs_open_blocked(b"/proj/src/lib.rs", &l, false, true)); // read ok
        assert!(fs_open_blocked(b"/proj/src/lib.rs", &l, true, true)); // write blocked
    }

    #[test]
    fn write_grant_allows_write() {
        let l = list(&[(SUB, WR, b"/proj/scratch")]);
        assert!(!fs_open_blocked(b"/proj/scratch/out", &l, true, true));
        assert!(!fs_open_blocked(b"/proj/scratch/out", &l, false, true));
    }

    #[test]
    fn read_nested_in_write_is_most_specific() {
        // `.git` (read) is more specific than the writable project root: writes to `.git` blocked,
        // reads allowed, writes elsewhere in the project allowed.
        let l = list(&[(SUB, WR, b"/proj"), (SUB, RD, b"/proj/.git")]);
        assert!(fs_open_blocked(b"/proj/.git/config", &l, true, true)); // write .git blocked
        assert!(!fs_open_blocked(b"/proj/.git/config", &l, false, true)); // read .git ok
        assert!(!fs_open_blocked(b"/proj/README", &l, true, true)); // write elsewhere ok
                                                                    // Rule order must not matter: same list reversed decides identically.
        let l2 = list(&[(SUB, RD, b"/proj/.git"), (SUB, WR, b"/proj")]);
        assert!(fs_open_blocked(b"/proj/.git/config", &l2, true, true));
        assert!(!fs_open_blocked(b"/proj/README", &l2, true, true));
    }

    #[test]
    fn write_default_deny_gates_unmatched_writes() {
        let l = list(&[(SUB, WR, b"/proj/scratch"), (SUB, RD, b"/proj/src")]);
        // Armed: an unlisted path is read-allowed but write-denied.
        assert!(!fs_open_blocked(b"/tmp/x", &l, false, true));
        assert!(fs_open_blocked(b"/tmp/x", &l, true, true));
        // Unarmed (no write intent): the same unlisted write is allowed.
        assert!(!fs_open_blocked(b"/tmp/x", &l, true, false));
    }

    #[test]
    fn deny_beats_grant_at_equal_specificity() {
        // Explicit read + protected deny on the same path: deny wins (fail-closed).
        let l = list(&[(SUB, RD, b"/home/u/.ssh"), (SUB, DN, b"/home/u/.ssh")]);
        assert!(fs_open_blocked(b"/home/u/.ssh/id_rsa", &l, false, false));
    }

    #[test]
    fn postfix_deny_is_blanket() {
        let l = list(&[(PST, DN, b".secret"), (SUB, WR, b"/proj")]);
        assert!(fs_open_blocked(b"/proj/creds.secret", &l, false, true)); // read blocked everywhere
        assert!(!fs_open_blocked(b"/proj/creds.txt", &l, false, true)); // non-matching read ok
    }

    #[test]
    fn postfix_grant_outranks_subtree() {
        // `*.log` write governs log files even under a read-only project tree.
        let l = list(&[(SUB, RD, b"/proj"), (PST, WR, b".log")]);
        assert!(!fs_open_blocked(b"/proj/app.log", &l, true, true)); // write log ok
        assert!(fs_open_blocked(b"/proj/main.rs", &l, true, true)); // write non-log blocked (read-only)
    }

    #[test]
    fn segment_outranks_subtree_and_respects_boundaries() {
        let l = list(&[(SUB, WR, b"/proj"), (SEG, DN, b"target")]);
        assert!(fs_open_blocked(b"/proj/target/debug/bin", &l, false, true));
        assert!(fs_open_blocked(b"/proj/target", &l, true, true));
        assert!(!fs_open_blocked(b"/proj/targets/a", &l, true, true));
        assert!(!fs_open_blocked(b"/proj/my_target/a", &l, true, true));
    }

    #[test]
    fn bounded_star_outranks_subtree_and_segment() {
        let l = list(&[
            (SUB, WR, b"/proj"),
            (SEG, WR, b"target"),
            (STR, DN, b"secret*.env"),
        ]);
        assert!(fs_open_blocked(
            b"/proj/target/secret_prod.env",
            &l,
            false,
            true
        ));
        assert!(fs_open_blocked(b"/proj/secret.env", &l, true, true));
        assert!(!fs_open_blocked(b"/proj/target/public.env", &l, true, true));
    }

    #[test]
    fn root_subtree_rule_is_outranked_by_specific_subtree() {
        let l = list(&[(SUB, RD, b"/"), (SUB, WR, b"/tmp/work")]);
        assert!(!fs_open_blocked(b"/tmp/work/out", &l, true, true));
        assert!(fs_open_blocked(b"/etc/hosts", &l, true, true));
        assert!(!fs_open_blocked(b"/etc/hosts", &l, false, true));
    }
}
