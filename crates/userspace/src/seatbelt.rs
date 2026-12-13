//! Experimental macOS Seatbelt (SBPL) sandbox plan and profile emitter.
//!
//! The pure [`SeatbeltPlan`] + deterministic SBPL profile generator compiles on **all** operating
//! systems so its fail-closed rules and escaping logic are unit-tested on Linux CI. Process
//! execution via `/usr/bin/sandbox-exec` is gated behind `#[cfg(target_os = "macos")]`.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use bee_common::AccessMode;
use bee_core::{CompiledPolicy, FsPrimitive, Mode};
use thiserror::Error;

/// Minimal read-only macOS runtime subtrees needed to start standard binaries.
const MACOS_RUNTIME_RO_SUBPATHS: &[&str] = &[
    "/usr/lib",
    "/usr/bin",
    "/bin",
    "/sbin",
    "/usr/sbin",
    "/System/Library",
    "/Library/Frameworks",
    "/private/var/db/dyld",
];

/// Minimal runtime device nodes (read/write for `/dev/null`, read-only for zero/random).
const MACOS_RUNTIME_RO_LITERALS: &[&str] = &["/dev/zero", "/dev/urandom", "/dev/random"];

/// Standard executable directories allowed when no explicit exec allowlist is declared.
const MACOS_DEFAULT_EXEC_SUBPATHS: &[&str] = &["/usr/bin", "/bin", "/sbin", "/usr/sbin"];

/// Why a [`CompiledPolicy`] cannot be compiled into a Seatbelt SBPL profile.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum SeatbeltPlanError {
    #[error("Seatbelt backend cannot enforce observe mode (no dry-run/audit-only mode)")]
    ObserveModeUnsupported,
    #[error("Seatbelt backend cannot enforce enabled exfiltration detection")]
    UnsupportedExfiltration,
    #[error(
        "Seatbelt backend cannot enforce [policy.http] proxy loopback scope \
         (pass --http-scope-advisory or use --sandbox ebpf on Linux)"
    )]
    ProxyLoopbackUnsupported,
    #[error(
        "Seatbelt backend cannot enforce [policy.limits] cgroup v2 resource limits \
         (use --sandbox ebpf on Linux)"
    )]
    UnsupportedLimits,
    #[error(
        "Seatbelt backend cannot enforce inode-pinned executable '{target}' \
         (Seatbelt matches paths, not inodes)"
    )]
    InodePinUnsupported { target: String },
    #[error(
        "Seatbelt backend cannot enforce filesystem {kind} rule '{target}' \
         (only prefix rules are supported)"
    )]
    UnsupportedRule { kind: &'static str, target: String },
    #[error("Seatbelt backend rejected path '{target}': {reason}")]
    InvalidPath {
        target: String,
        reason: &'static str,
    },
}

/// A validated, immutable macOS Seatbelt plan with its deterministic SBPL profile text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeatbeltPlan {
    profile: String,
}

impl SeatbeltPlan {
    /// Validate `compiled` and emit a deterministic `(version 1) (deny default) ...` SBPL profile.
    pub fn prepare(compiled: &CompiledPolicy) -> Result<Self, SeatbeltPlanError> {
        Self::prepare_with_harness(compiled, None)
    }

    /// Same as [`Self::prepare`], optionally permitting execution of `harness_exe` when no
    /// explicit exec allowlist is declared (so `bee` internal workers can start).
    pub fn prepare_with_harness(
        compiled: &CompiledPolicy,
        harness_exe: Option<&Path>,
    ) -> Result<Self, SeatbeltPlanError> {
        if compiled.mode == Mode::Observe {
            return Err(SeatbeltPlanError::ObserveModeUnsupported);
        }
        if compiled.exfiltration_enabled {
            return Err(SeatbeltPlanError::UnsupportedExfiltration);
        }
        if compiled.proxy_loopback_required {
            return Err(SeatbeltPlanError::ProxyLoopbackUnsupported);
        }
        if !compiled.limits.is_empty() {
            return Err(SeatbeltPlanError::UnsupportedLimits);
        }

        // Validate and collect exec rules (refuse inode pins fail-closed).
        let mut exec_paths: Vec<String> = Vec::with_capacity(compiled.exec.len());
        for rule in &compiled.exec {
            if rule.pin_inode {
                return Err(SeatbeltPlanError::InodePinUnsupported {
                    target: String::from_utf8_lossy(&rule.path).into_owned(),
                });
            }
            let s = validate_sbpl_path(&rule.path)?;
            exec_paths.push(s);
        }
        exec_paths.sort();
        exec_paths.dedup();

        // Lower filesystem rules: only Prefix is supported; deduplicate exact same path
        // last-rule-wins.
        let mut fs_rules: Vec<(String, bool, AccessMode)> = Vec::with_capacity(compiled.fs.len());
        for prim in &compiled.fs {
            match prim {
                FsPrimitive::Prefix {
                    path,
                    subtree,
                    mode,
                } => {
                    let raw_s = validate_sbpl_path(path)?;
                    let s = bee_core::compiler::normalize_prefix_pattern(&raw_s).map_err(|_| {
                        SeatbeltPlanError::InvalidPath {
                            target: raw_s.clone(),
                            reason: "filesystem path must be absolute and free of '..' components",
                        }
                    })?;
                    if !s.starts_with('/') {
                        return Err(SeatbeltPlanError::InvalidPath {
                            target: raw_s,
                            reason: "filesystem path must be absolute",
                        });
                    }
                    if let Some(pos) = fs_rules.iter().position(|(p, _, _)| *p == s) {
                        fs_rules.remove(pos);
                    }
                    fs_rules.push((s, *subtree, *mode));
                }
                FsPrimitive::Postfix { suffix, .. } => {
                    return Err(SeatbeltPlanError::UnsupportedRule {
                        kind: "postfix",
                        target: String::from_utf8_lossy(suffix).into_owned(),
                    });
                }
                FsPrimitive::Segment { name, .. } => {
                    return Err(SeatbeltPlanError::UnsupportedRule {
                        kind: "segment",
                        target: String::from_utf8_lossy(name).into_owned(),
                    });
                }
                FsPrimitive::BoundedStar { pattern, .. } => {
                    return Err(SeatbeltPlanError::UnsupportedRule {
                        kind: "bounded-star",
                        target: String::from_utf8_lossy(pattern).into_owned(),
                    });
                }
            }
        }

        // In SBPL, later matching rules override earlier ones (last-match-wins).
        // Sort shallowest-to-deepest so nested carve-outs (e.g. `.git = read`, `.bee = deny`)
        // always appear after their parent rule and override it; on equal path, DENY comes last.
        fs_rules.sort_by(|a, b| {
            path_components_count(&a.0)
                .cmp(&path_components_count(&b.0))
                .then_with(|| a.0.cmp(&b.0))
                .then_with(|| a.2.is_deny().cmp(&b.2.is_deny()))
        });

        let deny_paths: Vec<&str> = fs_rules
            .iter()
            .filter(|(_, _, m)| m.is_deny())
            .map(|(p, _, _)| p.as_str())
            .collect();

        let mut out = String::new();
        let _ = writeln!(out, "(version 1)");
        let _ = writeln!(out, "(deny default)");
        let _ = writeln!(out, "(allow process-fork)");
        let _ = writeln!(out, "(allow signal (target self))");
        let _ = writeln!(out, "(allow sysctl-read)");
        let _ = writeln!(out, "(allow mach-lookup)");

        // Minimal read-only runtime paths (omitted if covered by a policy DENY rule).
        for rp in MACOS_RUNTIME_RO_SUBPATHS {
            if !deny_paths.iter().any(|d| str_path_covers(d, rp)) {
                let _ = writeln!(out, "(allow file-read* (subpath \"{}\"))", escape_sbpl(rp));
            }
        }
        for rp in MACOS_RUNTIME_RO_LITERALS {
            if !deny_paths.iter().any(|d| str_path_covers(d, rp)) {
                let _ = writeln!(out, "(allow file-read* (literal \"{}\"))", escape_sbpl(rp));
            }
        }
        if !deny_paths.iter().any(|d| str_path_covers(d, "/dev/null")) {
            let _ = writeln!(
                out,
                "(allow file-read* file-write* (literal \"/dev/null\"))"
            );
        }

        // Policy filesystem rules (shallowest first, last-match-wins).
        for (path, subtree, mode) in &fs_rules {
            let escaped = escape_sbpl(path);
            let filter = if *subtree {
                format!("(subpath \"{escaped}\")")
            } else {
                format!("(literal \"{escaped}\")")
            };
            if mode.is_deny() {
                let _ = writeln!(out, "(deny file-read* file-write* {filter})");
            } else if mode.contains(AccessMode::WRITE) {
                let _ = writeln!(out, "(allow file-read* file-write* {filter})");
            } else {
                let _ = writeln!(out, "(deny file-write* {filter})");
                let _ = writeln!(out, "(allow file-read* {filter})");
            }
        }

        // Exec rules.
        if !exec_paths.is_empty() {
            let _ = writeln!(out, "(deny process-exec)");
            for p in &exec_paths {
                let escaped = escape_sbpl(p);
                let _ = writeln!(out, "(allow file-read* (literal \"{escaped}\"))");
                let _ = writeln!(out, "(allow process-exec (literal \"{escaped}\"))");
            }
        } else {
            for dir in MACOS_DEFAULT_EXEC_SUBPATHS {
                if !deny_paths.iter().any(|d| str_path_covers(d, dir)) {
                    let _ = writeln!(
                        out,
                        "(allow process-exec (subpath \"{}\"))",
                        escape_sbpl(dir)
                    );
                }
            }
            if let Some(exe) = harness_exe {
                let exe_s = validate_sbpl_path(exe.as_os_str().as_encoded_bytes())?;
                let escaped = escape_sbpl(&exe_s);
                let _ = writeln!(out, "(allow file-read* (literal \"{escaped}\"))");
                let _ = writeln!(out, "(allow process-exec (literal \"{escaped}\"))");
            }
        }

        // Network rules.
        if compiled.net.is_empty() {
            let _ = writeln!(out, "(allow network*)");
        } else {
            let _ = writeln!(out, "(deny network-outbound)");
            let mut endpoints: Vec<String> = compiled
                .net
                .iter()
                .map(|n| match n.addr {
                    std::net::IpAddr::V4(v4) => format!("{v4}:{}", n.port),
                    std::net::IpAddr::V6(v6) => format!("[{v6}]:{}", n.port),
                })
                .collect();
            endpoints.sort();
            endpoints.dedup();
            for ep in endpoints {
                let _ = writeln!(
                    out,
                    "(allow network-outbound (remote tcp \"{}\"))",
                    escape_sbpl(&ep)
                );
            }
        }

        Ok(Self { profile: out })
    }

    /// The generated SBPL profile string.
    pub fn profile(&self) -> &str {
        &self.profile
    }

    /// Build a hardened macOS `Command` running `program` under `/usr/bin/sandbox-exec`.
    #[cfg(target_os = "macos")]
    pub fn command(
        &self,
        program: &str,
        args: &[String],
    ) -> Result<std::process::Command, crate::spawn::SpawnError> {
        let resolved = crate::spawn::resolve_in_path(program)
            .ok_or_else(|| crate::spawn::SpawnError::NotFound(program.into()))?;
        if crate::spawn::is_privileged_target(&resolved)? {
            return Err(crate::spawn::SpawnError::PrivilegedTarget(
                resolved.display().to_string(),
            ));
        }
        let mut wrapped = Vec::with_capacity(args.len() + 4);
        wrapped.push("-p".to_string());
        wrapped.push(self.profile.clone());
        wrapped.push("--".to_string());
        wrapped.push(resolved.to_string_lossy().into_owned());
        wrapped.extend(args.iter().cloned());
        crate::spawn::hardened_command::<fn() -> std::io::Result<()>>(
            "/usr/bin/sandbox-exec",
            &wrapped,
            None,
        )
    }
}

/// Whether macOS Seatbelt (`/usr/bin/sandbox-exec`) is available on this host.
pub fn probe_available() -> bool {
    #[cfg(target_os = "macos")]
    {
        Path::new("/usr/bin/sandbox-exec").exists()
    }
    #[cfg(not(target_os = "macos"))]
    {
        false
    }
}

/// Validate a raw path byte slice for inclusion in an SBPL string literal.
fn validate_sbpl_path(raw: &[u8]) -> Result<String, SeatbeltPlanError> {
    let s = std::str::from_utf8(raw).map_err(|_| SeatbeltPlanError::InvalidPath {
        target: String::from_utf8_lossy(raw).into_owned(),
        reason: "path is not valid UTF-8",
    })?;
    if s.bytes().any(|b| b == 0 || b == b'\n' || b == b'\r') {
        return Err(SeatbeltPlanError::InvalidPath {
            target: s.escape_default().to_string(),
            reason: "path contains NUL or newline control characters",
        });
    }
    Ok(s.to_string())
}

/// Escape `\` and `"` for an SBPL double-quoted string literal so paths cannot inject syntax.
pub fn escape_sbpl(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            c => out.push(c),
        }
    }
    out
}

fn path_components_count(s: &str) -> usize {
    PathBuf::from(s).components().count()
}

fn str_path_covers(ancestor: &str, candidate: &str) -> bool {
    Path::new(candidate).starts_with(Path::new(ancestor))
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use bee_core::{CompiledExec, CompiledNet, ExecIdentity};

    use super::*;

    fn prefix(path: &[u8], mode: AccessMode) -> FsPrimitive {
        FsPrimitive::Prefix {
            path: path.to_vec(),
            subtree: true,
            mode,
        }
    }

    #[test]
    fn emits_deterministic_sbpl_with_nested_carveouts_exec_and_net() {
        let compiled = CompiledPolicy {
            fs: vec![
                prefix(b"/project/.git", AccessMode::READ),
                prefix(b"/project/.bee", AccessMode::DENY),
                prefix(b"/project", AccessMode::READ.union(AccessMode::WRITE)),
            ],
            exec: vec![
                CompiledExec {
                    path: b"/usr/bin/git".to_vec(),
                    pin_inode: false,
                    identity: None,
                },
                CompiledExec {
                    path: b"/bin/cat".to_vec(),
                    pin_inode: false,
                    identity: None,
                },
            ],
            net: vec![
                CompiledNet {
                    addr: IpAddr::V6(Ipv6Addr::LOCALHOST),
                    port: 8443,
                },
                CompiledNet {
                    addr: IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
                    port: 443,
                },
            ],
            ..CompiledPolicy::default()
        };

        let plan = SeatbeltPlan::prepare(&compiled).unwrap();
        let sbpl = plan.profile();
        assert!(sbpl.starts_with("(version 1)\n(deny default)\n"));
        // Parent rule must precede nested carve-outs (last-match-wins in SBPL).
        let pos_root = sbpl
            .find("(allow file-read* file-write* (subpath \"/project\"))")
            .expect("project allow");
        let pos_git = sbpl
            .find("(deny file-write* (subpath \"/project/.git\"))")
            .expect("git ro override");
        let pos_bee = sbpl
            .find("(deny file-read* file-write* (subpath \"/project/.bee\"))")
            .expect("bee deny override");
        assert!(pos_root < pos_git);
        assert!(pos_root < pos_bee);

        // Exec allowlist sorted deterministically.
        assert!(sbpl.contains("(deny process-exec)\n"));
        assert!(sbpl.contains("(allow process-exec (literal \"/bin/cat\"))\n"));
        assert!(sbpl.contains("(allow process-exec (literal \"/usr/bin/git\"))\n"));

        // Network allowlist emits IPv4 + IPv6 tcp endpoints.
        assert!(sbpl.contains("(deny network-outbound)\n"));
        assert!(sbpl.contains("(allow network-outbound (remote tcp \"1.1.1.1:443\"))\n"));
        assert!(sbpl.contains("(allow network-outbound (remote tcp \"[::1]:8443\"))\n"));
    }

    #[test]
    fn escapes_quotes_and_backslashes_and_rejects_newlines() {
        let compiled = CompiledPolicy {
            fs: vec![prefix(b"/tmp/dir\"with\\quotes", AccessMode::READ)],
            ..CompiledPolicy::default()
        };
        let plan = SeatbeltPlan::prepare(&compiled).unwrap();
        assert!(plan
            .profile()
            .contains("(allow file-read* (subpath \"/tmp/dir\\\"with\\\\quotes\"))"));

        let newline = CompiledPolicy {
            fs: vec![prefix(b"/tmp/bad\n(allow default)", AccessMode::READ)],
            ..CompiledPolicy::default()
        };
        assert!(matches!(
            SeatbeltPlan::prepare(&newline),
            Err(SeatbeltPlanError::InvalidPath { .. })
        ));
    }

    #[test]
    fn fails_closed_on_unsupported_features() {
        assert_eq!(
            SeatbeltPlan::prepare(&CompiledPolicy {
                mode: Mode::Observe,
                ..CompiledPolicy::default()
            })
            .unwrap_err(),
            SeatbeltPlanError::ObserveModeUnsupported
        );

        assert_eq!(
            SeatbeltPlan::prepare(&CompiledPolicy {
                exfiltration_enabled: true,
                ..CompiledPolicy::default()
            })
            .unwrap_err(),
            SeatbeltPlanError::UnsupportedExfiltration
        );

        assert_eq!(
            SeatbeltPlan::prepare(&CompiledPolicy {
                proxy_loopback_required: true,
                ..CompiledPolicy::default()
            })
            .unwrap_err(),
            SeatbeltPlanError::ProxyLoopbackUnsupported
        );

        assert_eq!(
            SeatbeltPlan::prepare(&CompiledPolicy {
                limits: bee_core::ResourceLimits {
                    pids_max: Some(16),
                    ..Default::default()
                },
                ..CompiledPolicy::default()
            })
            .unwrap_err(),
            SeatbeltPlanError::UnsupportedLimits
        );

        assert!(matches!(
            SeatbeltPlan::prepare(&CompiledPolicy {
                exec: vec![CompiledExec {
                    path: b"/bin/cat".to_vec(),
                    pin_inode: true,
                    identity: Some(ExecIdentity { ino: 1, dev: 2 }),
                }],
                ..CompiledPolicy::default()
            }),
            Err(SeatbeltPlanError::InodePinUnsupported { .. })
        ));

        for prim in [
            FsPrimitive::Postfix {
                suffix: b".pem".to_vec(),
                mode: AccessMode::DENY,
            },
            FsPrimitive::Segment {
                name: b"target".to_vec(),
                mode: AccessMode::READ,
            },
            FsPrimitive::BoundedStar {
                pattern: b"foo*bar".to_vec(),
                mode: AccessMode::READ,
            },
        ] {
            assert!(matches!(
                SeatbeltPlan::prepare(&CompiledPolicy {
                    fs: vec![prim],
                    ..CompiledPolicy::default()
                }),
                Err(SeatbeltPlanError::UnsupportedRule { .. })
            ));
        }
    }

    #[test]
    fn normalizes_dot_and_double_slash_paths_and_rejects_traversal() {
        // Direct CompiledPolicy with unnormalized aliases: later rule normalizes to the exact
        // same `/project/.bee` path instead of emitting a separate `/project//.bee` allow rule
        // after `/project/.bee` deny.
        let compiled = CompiledPolicy {
            fs: vec![
                prefix(b"/project", AccessMode::READ.union(AccessMode::WRITE)),
                prefix(b"/project//.bee", AccessMode::READ.union(AccessMode::WRITE)),
                prefix(b"/project/./.bee", AccessMode::DENY),
            ],
            ..CompiledPolicy::default()
        };
        let plan = SeatbeltPlan::prepare(&compiled).unwrap();
        assert!(plan
            .profile()
            .contains("(deny file-read* file-write* (subpath \"/project/.bee\"))"));
        assert!(!plan.profile().contains("//.bee"));
        assert!(!plan.profile().contains("/./.bee"));
        assert!(!plan
            .profile()
            .contains("(allow file-read* file-write* (subpath \"/project/.bee\"))"));

        for bad in [
            b"/project/../etc".as_slice(),
            b"relative/path",
            b":project_root/.bee",
        ] {
            assert!(
                matches!(
                    SeatbeltPlan::prepare(&CompiledPolicy {
                        fs: vec![prefix(bad, AccessMode::READ)],
                        ..CompiledPolicy::default()
                    }),
                    Err(SeatbeltPlanError::InvalidPath { .. })
                ),
                "expected InvalidPath for {:?}",
                String::from_utf8_lossy(bad)
            );
        }
    }
}
