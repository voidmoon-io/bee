//! T037 — capability and dependency fences for pure crates (Constitution V, FR-021; SC-005).
//!
//! Inspired by Blood's allowlist-by-default package capabilities (`caps: []` + explicit `Grant`),
//! every pure, runtime-free workspace crate (`bee-common`, `bee-core`, `comb-wire`, `bee-data`)
//! declares:
//!
//! 1. **Exact allowed dependencies** (both shipping `[dependencies]`/`[build-dependencies]` and
//!    `[dev-dependencies]`), rather than relying on a denylist that misses new crates.
//! 2. **Safety & runtime attributes** (`#![no_std]` on `bee-common`, `#![forbid(unsafe_code)]` on
//!    `bee-core`/`comb-wire`/`bee-data`, `aya` remaining `optional = true` on `bee-common`).
//! 3. **Ambient-authority source fences** over non-test `src/**/*.rs` files: no ambient filesystem,
//!    socket, subprocess, environment, thread-spawn, or wall-clock calls unless explicitly listed
//!    in `ambient_grants` (and every listed grant must remain live so stale grants tighten away).
//!
//! Plus manifest checks keeping TUI-only crates (`tachyonfx`, `tui-markdown`) out of the headless
//! application build.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

/// Capability and dependency contract for one pure workspace crate.
struct PureCrateSpec {
    /// Workspace-relative crate directory (e.g. `"crates/core"`).
    dir: &'static str,
    /// Exact allowed shipping dependencies (`[dependencies]`, `[build-dependencies]`, and
    /// target-specific equivalents), matched by real crate name (`package = "..."` resolved).
    allowed_deps: &'static [&'static str],
    /// Exact allowed `[dev-dependencies]` (and target-specific equivalents).
    allowed_dev_deps: &'static [&'static str],
    /// Whether `src/lib.rs` must carry `#![forbid(unsafe_code)]`.
    forbid_unsafe: bool,
    /// Whether `src/lib.rs` must carry `#![no_std]`.
    require_no_std: bool,
    /// Narrow ambient-authority source grants: `(path_rel_to_src, allowed_call_prefix)`.
    /// Every grant must be actively used so removing an ambient call automatically tightens the
    /// fence.
    ambient_grants: &'static [(&'static str, &'static str)],
}

const PURE_CRATES: &[PureCrateSpec] = &[
    PureCrateSpec {
        dir: "crates/common",
        allowed_deps: &["aya"],
        allowed_dev_deps: &[],
        forbid_unsafe: false, // uses `#![forbid(unsafe_op_in_unsafe_fn)]` for `unsafe impl aya::Pod`
        require_no_std: true,
        ambient_grants: &[],
    },
    PureCrateSpec {
        dir: "crates/core",
        allowed_deps: &[
            "bee-common",
            "regex",
            "serde",
            "serde_json",
            "thiserror",
            "time",
            "toml",
        ],
        allowed_dev_deps: &["criterion", "proptest"],
        forbid_unsafe: true,
        require_no_std: false,
        // Convenience `from_path` loaders; all policy compilation and validation takes injected
        // data or `&dyn Resolver`.
        ambient_grants: &[
            ("policy.rs", "std::fs::read_to_string"),
            ("workflow.rs", "std::fs::read_to_string"),
        ],
    },
    PureCrateSpec {
        dir: "crates/comb-wire",
        allowed_deps: &["serde", "serde_json", "thiserror"],
        allowed_dev_deps: &["etherparse", "proptest"],
        forbid_unsafe: true,
        require_no_std: false,
        ambient_grants: &[],
    },
    PureCrateSpec {
        dir: "crates/data",
        allowed_deps: &[
            "base64",
            "csv",
            "httparse",
            "jaq-core",
            "jaq-json",
            "jaq-std",
            "regex",
            "serde",
            "serde_json",
            "serde_yaml_ng",
            "thiserror",
            "toml",
            "url",
        ],
        allowed_dev_deps: &["proptest"],
        forbid_unsafe: true,
        require_no_std: false,
        ambient_grants: &[],
    },
];

/// Ambient-authority tokens banned in non-test source files of `PURE_CRATES` unless covered by a
/// crate's `ambient_grants`.
///
/// Note: pure value types such as `std::net::IpAddr`, `Ipv4Addr`, `Ipv6Addr`, and `std::time::Duration`
/// are intentionally NOT banned — only host-reaching I/O, environment, process, thread, and
/// wall-clock APIs.
const AMBIENT_AUTHORITY_TOKENS: &[&str] = &[
    "std::fs",
    "fs::File",
    "File::open",
    "File::create",
    "OpenOptions",
    "std::net::Tcp",
    "std::net::Udp",
    "TcpStream",
    "TcpListener",
    "UdpSocket",
    "std::os::unix::net",
    "UnixStream",
    "UnixListener",
    "std::process",
    "Command::new",
    "std::env",
    "Instant::now",
    "SystemTime::now",
    "OffsetDateTime::now",
    "thread::spawn",
];

fn workspace_root() -> PathBuf {
    // The application package *is* the workspace root (consolidation issue 08), so the manifest
    // directory is the root rather than one below it.
    Path::new(env!("CARGO_MANIFEST_DIR")).to_path_buf()
}

/// Real crate names declared in a Cargo dependency table (resolving `package = "..."` renames).
fn dep_names_in_table(table: &toml::Table) -> Vec<String> {
    let mut names = Vec::new();
    for (key, val) in table {
        let real = val
            .as_table()
            .and_then(|t| t.get("package"))
            .and_then(|v| v.as_str())
            .unwrap_or(key.as_str());
        names.push(real.to_string());
    }
    names
}

#[derive(Debug, Default)]
struct ParsedDeps {
    shipping: BTreeSet<String>,
    dev: BTreeSet<String>,
}

/// Parse every shipping (`[dependencies]`, `[build-dependencies]`, and target-specific) and
/// dev (`[dev-dependencies]` and target-specific) dependency crate name from a Cargo manifest.
fn parse_manifest_deps(manifest_src: &str) -> ParsedDeps {
    let manifest: toml::Table = manifest_src
        .parse()
        .expect("parse Cargo.toml for dependency guard");
    let mut out = ParsedDeps::default();

    for key in ["dependencies", "build-dependencies"] {
        if let Some(t) = manifest.get(key).and_then(|v| v.as_table()) {
            out.shipping.extend(dep_names_in_table(t));
        }
    }
    if let Some(t) = manifest.get("dev-dependencies").and_then(|v| v.as_table()) {
        out.dev.extend(dep_names_in_table(t));
    }
    if let Some(targets) = manifest.get("target").and_then(|v| v.as_table()) {
        for (_cfg, target) in targets {
            let Some(target) = target.as_table() else {
                continue;
            };
            for key in ["dependencies", "build-dependencies"] {
                if let Some(t) = target.get(key).and_then(|v| v.as_table()) {
                    out.shipping.extend(dep_names_in_table(t));
                }
            }
            if let Some(t) = target.get("dev-dependencies").and_then(|v| v.as_table()) {
                out.dev.extend(dep_names_in_table(t));
            }
        }
    }

    out
}

fn check_manifest_allowlist(spec: &PureCrateSpec, manifest_src: &str) -> Result<(), String> {
    let parsed = parse_manifest_deps(manifest_src);
    let allowed_shipping: BTreeSet<&str> = spec.allowed_deps.iter().copied().collect();
    let allowed_dev: BTreeSet<&str> = spec.allowed_dev_deps.iter().copied().collect();

    let extra_shipping: Vec<&str> = parsed
        .shipping
        .iter()
        .map(String::as_str)
        .filter(|d| !allowed_shipping.contains(d))
        .collect();
    let extra_dev: Vec<&str> = parsed
        .dev
        .iter()
        .map(String::as_str)
        .filter(|d| !allowed_dev.contains(d))
        .collect();

    if !extra_shipping.is_empty() || !extra_dev.is_empty() {
        return Err(format!(
            "{} declared unlisted dependencies (Constitution V allowlist): \
             shipping={extra_shipping:?}, dev={extra_dev:?}.\n\
             Move runtime/host code to the application package, or explicitly justify and update \
             PURE_CRATES in tests/core_deps_guard.rs.",
            spec.dir
        ));
    }

    let stale_shipping: Vec<&str> = allowed_shipping
        .iter()
        .copied()
        .filter(|d| !parsed.shipping.contains(*d))
        .collect();
    let stale_dev: Vec<&str> = allowed_dev
        .iter()
        .copied()
        .filter(|d| !parsed.dev.contains(*d))
        .collect();
    if !stale_shipping.is_empty() || !stale_dev.is_empty() {
        return Err(format!(
            "{} has stale entries in PURE_CRATES allowlist (remove unused grants): \
             shipping={stale_shipping:?}, dev={stale_dev:?}",
            spec.dir
        ));
    }

    Ok(())
}

/// Strip comments, string/char literals, and `#[cfg(test)]`-annotated items/blocks from Rust
/// source, preserving 1-based line numbers for remaining production code.
fn strip_non_code_and_cfg_test(src: &str) -> Vec<(usize, String)> {
    // Pass 1: replace comments and string/char literals with spaces (preserving newlines).
    let bytes = src.as_bytes();
    let n = bytes.len();
    let mut code = Vec::with_capacity(n);
    let mut i = 0;

    while i < n {
        // Line comment `//...`
        if i + 1 < n && bytes[i] == b'/' && bytes[i + 1] == b'/' {
            while i < n && bytes[i] != b'\n' {
                code.push(b' ');
                i += 1;
            }
            continue;
        }
        // Nested block comment `/* ... */`
        if i + 1 < n && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            let mut depth = 1usize;
            code.push(b' ');
            code.push(b' ');
            i += 2;
            while i < n && depth > 0 {
                if i + 1 < n && bytes[i] == b'/' && bytes[i + 1] == b'*' {
                    depth += 1;
                    code.push(b' ');
                    code.push(b' ');
                    i += 2;
                } else if i + 1 < n && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    depth -= 1;
                    code.push(b' ');
                    code.push(b' ');
                    i += 2;
                } else {
                    code.push(if bytes[i] == b'\n' { b'\n' } else { b' ' });
                    i += 1;
                }
            }
            continue;
        }
        // Raw string literal: `r"..."`, `r#"..."#`, `br#"..."#`, `cr#"..."#`
        let raw_prefix_len = if bytes[i] == b'r' && (i == 0 || !is_ident_char(bytes[i - 1])) {
            Some(1)
        } else if i + 1 < n
            && (bytes[i] == b'b' || bytes[i] == b'c')
            && bytes[i + 1] == b'r'
            && (i == 0 || !is_ident_char(bytes[i - 1]))
        {
            Some(2)
        } else {
            None
        };
        if let Some(plen) = raw_prefix_len {
            let mut j = i + plen;
            let mut hashes = 0usize;
            while j < n && bytes[j] == b'#' {
                hashes += 1;
                j += 1;
            }
            if j < n && bytes[j] == b'"' {
                code.resize(code.len() + (j + 1 - i), b' ');
                i = j + 1;
                while i < n {
                    if bytes[i] == b'"' {
                        let mut k = 0;
                        while k < hashes && i + 1 + k < n && bytes[i + 1 + k] == b'#' {
                            k += 1;
                        }
                        if k == hashes {
                            code.resize(code.len() + 1 + hashes, b' ');
                            i += 1 + hashes;
                            break;
                        }
                    }
                    code.push(if bytes[i] == b'\n' { b'\n' } else { b' ' });
                    i += 1;
                }
                continue;
            }
        }
        // Normal / byte / C string literal `"..."`
        if bytes[i] == b'"' {
            code.push(b' ');
            i += 1;
            while i < n {
                if bytes[i] == b'\\' && i + 1 < n {
                    code.push(b' ');
                    code.push(if bytes[i + 1] == b'\n' { b'\n' } else { b' ' });
                    i += 2;
                    continue;
                }
                let ch = bytes[i];
                code.push(if ch == b'\n' { b'\n' } else { b' ' });
                i += 1;
                if ch == b'"' {
                    break;
                }
            }
            continue;
        }
        // Char literal `'a'`, `'\n'`, `'\x7f'`, `'\u{1234}'` — distinct from lifetimes `'a` / `'static`.
        if bytes[i] == b'\'' {
            if let Some(end) = char_literal_end(bytes, i) {
                code.resize(code.len() + (end - i), b' ');
                i = end;
                continue;
            }
        }

        code.push(bytes[i]);
        i += 1;
    }

    // Pass 2: drop items/blocks guarded by `#[cfg(test)]` (or `#[cfg(all(test, ...))]`).
    let stripped = String::from_utf8(code).expect("ASCII/UTF-8 preserved");
    let sb = stripped.as_bytes();
    let sn = sb.len();
    let mut out = Vec::with_capacity(sn);
    let mut idx = 0;
    let mut brace_depth = 0usize;
    let mut pending_cfg_test = false;
    let mut test_block_depth: Option<usize> = None;

    while idx < sn {
        if let Some(target_depth) = test_block_depth {
            let b = sb[idx];
            if b == b'{' {
                brace_depth += 1;
            } else if b == b'}' {
                brace_depth = brace_depth.saturating_sub(1);
                if brace_depth == target_depth {
                    test_block_depth = None;
                }
            }
            out.push(if b == b'\n' { b'\n' } else { b' ' });
            idx += 1;
            continue;
        }

        if sb[idx] == b'#' && idx + 1 < sn && sb[idx + 1] == b'[' {
            if let Some((attr_end, is_cfg_test)) = parse_attr(sb, idx) {
                if is_cfg_test {
                    pending_cfg_test = true;
                }
                for &b in &sb[idx..attr_end] {
                    out.push(if b == b'\n' {
                        b'\n'
                    } else if pending_cfg_test {
                        b' '
                    } else {
                        b
                    });
                }
                idx = attr_end;
                continue;
            }
        }

        let b = sb[idx];
        if pending_cfg_test {
            if b == b'{' {
                test_block_depth = Some(brace_depth);
                brace_depth += 1;
                pending_cfg_test = false;
            } else if b == b';' {
                pending_cfg_test = false;
            }
            out.push(if b == b'\n' { b'\n' } else { b' ' });
            idx += 1;
            continue;
        }

        if b == b'{' {
            brace_depth += 1;
        } else if b == b'}' {
            brace_depth = brace_depth.saturating_sub(1);
        }
        out.push(b);
        idx += 1;
    }

    let prod = String::from_utf8(out).expect("UTF-8 preserved");
    prod.lines()
        .enumerate()
        .map(|(idx, line)| (idx + 1, line.to_string()))
        .collect()
}

fn is_ident_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn char_literal_end(bytes: &[u8], start: usize) -> Option<usize> {
    let n = bytes.len();
    if start + 2 >= n || bytes[start] != b'\'' {
        return None;
    }
    if bytes[start + 1] == b'\\' {
        // Escaped char literal: scan until closing `'` on the same line (bounded to max `\u{XXXXXX}`).
        let limit = (start + 13).min(n);
        let mut j = start + 3;
        while j < limit {
            if bytes[j] == b'\n' {
                return None;
            }
            if bytes[j] == b'\'' {
                return Some(j + 1);
            }
            j += 1;
        }
        None
    } else {
        // Single UTF-8 scalar followed immediately by `'`.
        let tail = std::str::from_utf8(&bytes[start + 1..]).ok()?;
        let ch = tail.chars().next()?;
        if ch == '\'' || ch == '\n' {
            return None;
        }
        let close = start + 1 + ch.len_utf8();
        if close < n && bytes[close] == b'\'' {
            Some(close + 1)
        } else {
            None
        }
    }
}

/// Parse an outer attribute `#[...]` starting at `start`, returning `(end_exclusive, is_cfg_test)`.
fn parse_attr(bytes: &[u8], start: usize) -> Option<(usize, bool)> {
    let n = bytes.len();
    if start + 1 >= n || bytes[start] != b'#' || bytes[start + 1] != b'[' {
        return None;
    }
    let mut depth = 0usize;
    let mut j = start + 1;
    while j < n {
        if bytes[j] == b'[' {
            depth += 1;
        } else if bytes[j] == b']' {
            depth -= 1;
            if depth == 0 {
                let inner = std::str::from_utf8(&bytes[start + 2..j]).ok()?;
                let compact: String = inner.chars().filter(|c| !c.is_whitespace()).collect();
                let is_cfg_test = compact == "cfg(test)" || compact.starts_with("cfg(all(test,");
                return Some((j + 1, is_cfg_test));
            }
        }
        j += 1;
    }
    None
}

/// Find every forbidden ambient-authority hit in `src`, returning `(violations, matched_grants)`.
fn scan_source_ambient_authority(
    rel_path: &str,
    src: &str,
    grants: &[(&str, &str)],
) -> (Vec<String>, BTreeSet<(String, String)>) {
    let mut violations = Vec::new();
    let mut used_grants = BTreeSet::new();

    let lines = strip_non_code_and_cfg_test(src);
    // A grouped import has no literal std::fs or std::env substring. Scan the
    // complete declaration so line breaks and aliases don't hide those modules.
    static GROUP: std::sync::LazyLock<regex::Regex> =
        std::sync::LazyLock::new(|| regex::Regex::new(r"\bstd\s*::\s*\{([^;]*)\}\s*;").unwrap());
    static MODULE: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new(r"(?:^|,)\s*(?:r#)?(env|fs|process)\b").unwrap()
    });
    let code = lines
        .iter()
        .map(|(_, line)| line.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    for group in GROUP.captures_iter(&code) {
        let body = group.get(1).unwrap();
        for item in MODULE.captures_iter(body.as_str()) {
            let module = item.get(1).unwrap();
            let line = code[..body.start() + module.start()].lines().count().max(1);
            violations.push(format!(
                "{rel_path}:{line}: forbidden grouped import std::{}",
                module.as_str()
            ));
        }
    }
    for (line_no, line) in lines {
        let lb = line.as_bytes();
        for &token in AMBIENT_AUTHORITY_TOKENS {
            let mut search_from = 0;
            while let Some(rel) = line[search_from..].find(token) {
                let start = search_from + rel;
                let end = start + token.len();
                let left_ok = start == 0 || !is_ident_char(lb[start - 1]);
                let right_ok = end == lb.len() || !is_ident_char(lb[end]);
                if left_ok && right_ok {
                    let tail = &line[start..];
                    let granted = grants.iter().find(|&&(file, prefix)| {
                        file == rel_path
                            && tail.starts_with(prefix)
                            && tail
                                .as_bytes()
                                .get(prefix.len())
                                .is_none_or(|&b| !is_ident_char(b))
                    });
                    if let Some(&(file, prefix)) = granted {
                        used_grants.insert((file.to_string(), prefix.to_string()));
                    } else {
                        violations.push(format!(
                            "{rel_path}:{line_no}: forbidden ambient authority `{token}` in `{}`",
                            line.trim()
                        ));
                    }
                }
                search_from = end;
            }
        }
    }

    (violations, used_grants)
}

fn collect_rs_files(dir: &Path, base: &Path, out: &mut Vec<(String, PathBuf)>) {
    let mut entries: Vec<_> = std::fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("read_dir {}: {e}", dir.display()))
        .map(|e| e.expect("dir entry").path())
        .collect();
    entries.sort();

    for path in entries {
        if path.is_dir() {
            collect_rs_files(&path, base, out);
        } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            let rel = path
                .strip_prefix(base)
                .expect("relative path")
                .to_string_lossy()
                .replace('\\', "/");
            out.push((rel, path));
        }
    }
}

fn assert_pure_crate_contract(spec: &PureCrateSpec) {
    let crate_dir = workspace_root().join(spec.dir);
    let manifest_path = crate_dir.join("Cargo.toml");
    let manifest_src = std::fs::read_to_string(&manifest_path)
        .unwrap_or_else(|e| panic!("cannot read {}: {e}", manifest_path.display()));

    if let Err(msg) = check_manifest_allowlist(spec, &manifest_src) {
        panic!("{msg}");
    }

    let lib_rs_path = crate_dir.join("src").join("lib.rs");
    let lib_rs = std::fs::read_to_string(&lib_rs_path)
        .unwrap_or_else(|e| panic!("cannot read {}: {e}", lib_rs_path.display()));
    let prod_lib_lines: Vec<String> = strip_non_code_and_cfg_test(&lib_rs)
        .into_iter()
        .map(|(_, line)| line)
        .collect();
    let prod_lib = prod_lib_lines.join("\n");

    if spec.forbid_unsafe {
        assert!(
            prod_lib.contains("#![forbid(unsafe_code)]"),
            "{} must keep `#![forbid(unsafe_code)]` in src/lib.rs",
            spec.dir
        );
    }
    if spec.require_no_std {
        assert!(
            prod_lib.contains("#![no_std]"),
            "{} must keep `#![no_std]` in src/lib.rs",
            spec.dir
        );
    }

    let src_dir = crate_dir.join("src");
    let mut rs_files = Vec::new();
    collect_rs_files(&src_dir, &src_dir, &mut rs_files);
    assert!(
        !rs_files.is_empty(),
        "expected Rust source files under {}",
        src_dir.display()
    );

    let mut violations = Vec::new();
    let mut used_grants = BTreeSet::new();
    for (rel, path) in rs_files {
        let src = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()));
        let (file_violations, file_grants) =
            scan_source_ambient_authority(&rel, &src, spec.ambient_grants);
        violations.extend(file_violations);
        used_grants.extend(file_grants);
    }

    assert!(
        violations.is_empty(),
        "{} violated its zero-ambient-authority fence:\n  {}",
        spec.dir,
        violations.join("\n  ")
    );

    let unused_grants: Vec<_> = spec
        .ambient_grants
        .iter()
        .filter(|&&(f, p)| !used_grants.contains(&(f.to_string(), p.to_string())))
        .collect();
    assert!(
        unused_grants.is_empty(),
        "{} has stale ambient_grants in tests/core_deps_guard.rs (remove to tighten fence): {unused_grants:?}",
        spec.dir
    );
}

fn spec_for(dir: &str) -> &'static PureCrateSpec {
    PURE_CRATES
        .iter()
        .find(|s| s.dir == dir)
        .unwrap_or_else(|| panic!("missing PureCrateSpec for {dir}"))
}

#[test]
fn bee_core_has_no_terminal_or_runtime_dependency() {
    assert_pure_crate_contract(spec_for("crates/core"));
}

#[test]
fn bee_common_has_no_terminal_or_runtime_dependency() {
    assert_pure_crate_contract(spec_for("crates/common"));

    // `aya` is allowed in `bee-common` ONLY as an optional dependency behind the `aya` feature.
    let manifest: toml::Table =
        std::fs::read_to_string(workspace_root().join("crates/common/Cargo.toml"))
            .expect("read crates/common/Cargo.toml")
            .parse()
            .expect("parse crates/common/Cargo.toml");
    let aya_optional = manifest
        .get("dependencies")
        .and_then(|d| d.get("aya"))
        .and_then(|a| a.get("optional"))
        .and_then(|o| o.as_bool())
        .unwrap_or(false);
    assert!(
        aya_optional,
        "crates/common `aya` dependency must stay `optional = true` so no_std / BPF builds stay aya-free"
    );
}

#[test]
fn comb_wire_is_pure_and_io_free() {
    assert_pure_crate_contract(spec_for("crates/comb-wire"));
}

#[test]
fn bee_data_is_pure_and_io_free() {
    assert_pure_crate_contract(spec_for("crates/data"));
}

/// `tachyonfx` must also stay out of the **headless** application build (009 SC-009,
/// Constitution V): a batch run or a CI episode has no terminal, and pulling an effects engine into
/// it would make the animation layer a cost everyone pays rather than one the TUI opts into.
///
/// Asserted against the manifest rather than the resolved tree, so the rule holds without building:
/// the dependency must be `optional` and reachable only through the `tui` feature.
fn assert_reachable_only_through_the_tui_feature(dep: &str) {
    let path = workspace_root().join("Cargo.toml");
    let manifest_src = std::fs::read_to_string(&path).expect("read the application manifest");
    let manifest: toml::Table = manifest_src.parse().expect("parse root Cargo.toml");

    let is_optional = manifest
        .get("dependencies")
        .and_then(|d| d.get(dep))
        .and_then(|v| v.get("optional"))
        .and_then(|o| o.as_bool())
        .unwrap_or(false);
    assert!(
        is_optional,
        "{dep} must be optional so the headless build never pulls it in"
    );

    let features = manifest
        .get("features")
        .and_then(|f| f.as_table())
        .expect("the application manifest must have a [features] table");
    let target = format!("dep:{dep}");
    let mut enabling: Vec<&str> = features
        .iter()
        .filter_map(|(name, val)| {
            let arr = val.as_array()?;
            arr.iter()
                .any(|item| item.as_str() == Some(target.as_str()))
                .then_some(name.as_str())
        })
        .collect();
    enabling.sort();
    assert_eq!(
        enabling,
        vec!["tui"],
        "only the `tui` feature may enable {dep}"
    );
}

#[test]
fn tachyonfx_is_reachable_only_through_the_tui_feature() {
    assert_reachable_only_through_the_tui_feature("tachyonfx");
}

/// Markdown rendering is a chat-pane concern (010): a batch run or a CI episode has no chat pane,
/// so a headless build must not carry a markdown parser — the same rule tachyonfx lives under.
#[test]
fn tui_markdown_is_reachable_only_through_the_tui_feature() {
    assert_reachable_only_through_the_tui_feature("tui-markdown");
}

#[test]
fn the_guard_actually_detects_a_leak() {
    // A guard that cannot fail is worthless — prove the allowlist catches ANY unlisted crate
    // (including renamed `package = "..."`, dev-deps, and target-specific deps), even a crate
    // that was never listed in an old denylist.
    let spec = PureCrateSpec {
        dir: "crates/fake",
        allowed_deps: &["serde"],
        allowed_dev_deps: &[],
        forbid_unsafe: true,
        require_no_std: false,
        ambient_grants: &[],
    };

    let leaky_manifest = r#"
[package]
name = "fake"

[dependencies]
serde = "1"
brand-new-http-client = "0.1"

[dev-dependencies]
tokio = { version = "1", features = ["macros"] }

[target.'cfg(unix)'.dependencies]
term = { package = "crossterm", version = "0.28" }
"#;
    let err = check_manifest_allowlist(&spec, leaky_manifest)
        .expect_err("unlisted dependencies must fail the allowlist");
    for expected in ["brand-new-http-client", "tokio", "crossterm"] {
        assert!(
            err.contains(expected),
            "allowlist error missed `{expected}`: {err}"
        );
    }

    // And a manifest containing only the allowed dependency passes cleanly.
    check_manifest_allowlist(&spec, "[dependencies]\nserde = \"1\"\n")
        .expect("exact allowlist should pass");
}

#[test]
fn ambient_authority_source_fence_catches_leaks_and_ignores_tests_and_comments() {
    let grants = &[("policy.rs", "std::fs::read_to_string")];

    let clean = r##"
/// Doc comment mentioning `std::env::current_exe()` and `std::fs::write` must be ignored.
/* Block comment /* nested */ std::process::Command::new("sh") */
pub fn load(p: &std::path::Path) -> std::io::Result<String> {
    let _msg = "std::net::TcpStream::connect(\"127.0.0.1:80\")";
    let _raw = r#"std::env::var("SECRET")"#;
    let _ch = '"';
    std::fs::read_to_string(p)
}

#[cfg(test)]
mod tests {
    #[test]
    fn host_io_is_fine_in_unit_tests() {
        let _now = std::time::Instant::now();
        let _ = std::env::var("HOME");
    }
}
"##;
    let (violations, used) = scan_source_ambient_authority("policy.rs", clean, grants);
    assert!(
        violations.is_empty(),
        "clean file with grant + comments + #[cfg(test)] should pass: {violations:?}"
    );
    assert!(used.contains(&(
        "policy.rs".to_string(),
        "std::fs::read_to_string".to_string()
    )));

    // Same file attempting an UNGRANTED `std::fs::write`, `std::env::var`, or `Instant::now` in
    // production code must fail closed.
    let leaky = r#"
pub fn oops(p: &std::path::Path) {
    let _ = std::fs::write(p, b"nope");
    let _ = std::env::var("HOME");
    let _ = std::time::Instant::now();
    let _ = std::process::Command::new("id");
}
"#;
    let (violations, _) = scan_source_ambient_authority("policy.rs", leaky, grants);
    assert_eq!(
        violations.len(),
        5,
        "expected std::fs, std::env, Instant::now, std::process, Command::new hits; got {violations:?}"
    );

    // A file WITHOUT a grant cannot call `std::fs::read_to_string` either.
    let (other_violations, _) = scan_source_ambient_authority("compiler.rs", clean, grants);
    assert_eq!(
        other_violations.len(),
        1,
        "ungranted file must not inherit policy.rs's grant: {other_violations:?}"
    );
}

#[test]
fn grouped_imports_and_nonexclusive_test_cfg_are_checked() {
    let src = r#"
        use std::{
            env as environment,
            fs::{read, write},
            process,
        };
        #[cfg(any(unix, test))]
        fn enabled_in_production() { std::env::vars(); }
        #[cfg(test)]
        mod tests { use std::{fs, process}; }
    "#;
    let (violations, _) = scan_source_ambient_authority("example.rs", src, &[]);
    assert_eq!(violations.len(), 4, "{violations:?}");
}
