//! `bee tools` — operator-side bootstrapper for SHA-256-pinned Blood CLI utilities
//! (`bgrep`, `bfd`, `bdu`, `bjq`, `bawk`).
//!
//! Lives strictly in `src/app/` (never reachable from the agent tool surface): installing binaries
//! on disk confers **zero** execution authority until an operator policy explicitly lists them in
//! `[policy.exec].allow` (ideally inode-pinned via `!`, as emitted by `bee tools policy`).

use std::collections::BTreeSet;
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::time::Duration;

use clap::{Args, Subcommand, ValueEnum};
use serde::Serialize;
use sha2::{Digest, Sha256};

const RELEASE_ROOT: &str = "https://anoma.ly/release";
/// Hard cap on any downloaded release archive (actual Blood CLI archives are ~1–3 MiB).
const MAX_ARCHIVE_BYTES: usize = 32 * 1024 * 1024;
const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(120);

#[derive(Args)]
pub struct ToolsArgs {
    #[command(subcommand)]
    pub cmd: ToolsCmd,
}

#[derive(Subcommand)]
pub enum ToolsCmd {
    /// Download, SHA-256-verify, smoke-check, and atomically install pinned Blood CLI tools.
    Bootstrap {
        /// Subset of tools to install (defaults to all 5: bgrep, bfd, bdu, bjq, bawk).
        #[arg(value_enum)]
        tools: Vec<BloodTool>,
        /// Install directory for binaries (defaults to `$XDG_DATA_HOME/bee/tools/bin`).
        #[arg(long, value_name = "DIR")]
        dir: Option<PathBuf>,
        /// Also create drop-in symlinks (`rg`, `fd`, `du`, `jq`, `awk`) in `<dir>/../shims/`.
        #[arg(long)]
        shims: bool,
        /// Read release archives from a local mirror directory instead of HTTPS.
        #[arg(long, value_name = "DIR")]
        local_releases: Option<PathBuf>,
        /// Reinstall even when the installed executable matches its SHA-256 pin.
        #[arg(long)]
        force: bool,
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Report host target compatibility and installation status of each pinned Blood tool.
    Status {
        /// Install directory to inspect (defaults to `$XDG_DATA_HOME/bee/tools/bin`).
        #[arg(long, value_name = "DIR")]
        dir: Option<PathBuf>,
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Print ready-to-paste inode-pinned (`!`) `[policy.exec]` rules for installed Blood tools.
    Policy {
        /// Install directory to inspect (defaults to `$XDG_DATA_HOME/bee/tools/bin`).
        #[arg(long, value_name = "DIR")]
        dir: Option<PathBuf>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, ValueEnum, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum BloodTool {
    Bgrep,
    Bfd,
    Bdu,
    Bjq,
    Bawk,
}

impl BloodTool {
    const ALL: &[Self] = &[Self::Bgrep, Self::Bfd, Self::Bdu, Self::Bjq, Self::Bawk];

    fn name(self) -> &'static str {
        match self {
            Self::Bgrep => "bgrep",
            Self::Bfd => "bfd",
            Self::Bdu => "bdu",
            Self::Bjq => "bjq",
            Self::Bawk => "bawk",
        }
    }

    fn shim_name(self) -> &'static str {
        match self {
            Self::Bgrep => "rg",
            Self::Bfd => "fd",
            Self::Bdu => "du",
            Self::Bjq => "jq",
            Self::Bawk => "awk",
        }
    }

    fn pinned_version(self) -> &'static str {
        match self {
            Self::Bgrep => "0.1.9",
            Self::Bfd => "0.1.5",
            Self::Bdu => "0.1.3",
            Self::Bjq => "0.1.2",
            Self::Bawk => "0.1.3",
        }
    }
}

#[allow(dead_code)] // Only the compiled host OS/arch variants are constructed in non-test builds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
enum HostTarget {
    #[serde(rename = "macos-arm64")]
    MacosArm64,
    #[serde(rename = "linux-x86_64")]
    LinuxX86_64,
    #[serde(rename = "linux-x86_64-baseline")]
    LinuxX86_64Baseline,
    #[serde(rename = "linux-arm64")]
    LinuxArm64,
}

impl HostTarget {
    fn as_str(self) -> &'static str {
        match self {
            Self::MacosArm64 => "macos-arm64",
            Self::LinuxX86_64 => "linux-x86_64",
            Self::LinuxX86_64Baseline => "linux-x86_64-baseline",
            Self::LinuxArm64 => "linux-arm64",
        }
    }
}

// From https://anoma.ly/release/<tool>/cli/stable.json. Verify each archive against
// its manifest before hashing the uncompressed executable. Never resolve "stable" at runtime.
struct Pins {
    archive: &'static str,
    binary: &'static str,
}

fn pins(tool: BloodTool, target: HostTarget) -> Pins {
    use BloodTool as T;
    use HostTarget as H;
    match (tool, target) {
        (T::Bgrep, H::MacosArm64) => Pins {
            archive: "dee688d0274f37107aac96eafc5f37cba7df2dbac00aa06e11bc685c518c37d1",
            binary: "11bbd2d52fdcce5cb403863e19066b91c7a4d86a541445f480acff8adf495f70",
        },
        (T::Bgrep, H::LinuxX86_64) => Pins {
            archive: "329abdc0d96467cb97d56cbfdc4f8c64dff051c97ae284deccbf1e81ac6d37fb",
            binary: "6136bd55dc6ff473388241ff0c4adbd2a6dc852f89e6a38fc9e0ce95c330359c",
        },
        (T::Bgrep, H::LinuxX86_64Baseline) => Pins {
            archive: "5978cab207bc2549862cc77b6cad35e3d65152338894b054bedbbc08f52f4802",
            binary: "e933c4ceab99f2e05419371a8123b8a57929ceeaa81f5a887ee624f2db83df76",
        },
        (T::Bgrep, H::LinuxArm64) => Pins {
            archive: "ed2705dd278fcbf027e82de9860c0a25935fba0586cabb504ddf240d2f95bea4",
            binary: "bf8407b845b464f997911f1c9a87ed6ad87201845bd8cc875b307ac2f75abeb9",
        },
        (T::Bfd, H::MacosArm64) => Pins {
            archive: "f9a70153ac93bd2ad71ae68bff830117fbd78c62e0a64cb697902459f2bd5ac7",
            binary: "f0688f84da91784d77843aaf85689dc68e785dda17a8701619b4307af9aa3467",
        },
        (T::Bfd, H::LinuxX86_64) => Pins {
            archive: "24678737810d733349fb859d10bc9365d0c903a0b89f4a674df3fc1b7a86306d",
            binary: "ccb60ab2ea5c08152271e248ef01ee695f53947dcbbdb705983e55c0066b1b86",
        },
        (T::Bfd, H::LinuxX86_64Baseline) => Pins {
            archive: "f53ac8f69e20baee2298f77331cf1f13ba5caaffb278b3732c4d122155bfc7bb",
            binary: "b1de3eb1aa254d40530fd555f13858b72803610e4d5af0f371bb42c13e59c24e",
        },
        (T::Bfd, H::LinuxArm64) => Pins {
            archive: "99146f3c0df48f9dab98eb3eb916d80a097b4d121a2afd2196fccd64c022040d",
            binary: "dfc80363f1c31939cf01cd0c78650d6653fd7bb0fadfdbce270067d118bdd194",
        },
        (T::Bdu, H::MacosArm64) => Pins {
            archive: "6682382cf00cdbe4f873b40e0b258a0c89f85728498218e5222bca872b7f0594",
            binary: "08f72eee7383deb88f2240be41a0142619b45f83bacded235d64622285ac01ef",
        },
        (T::Bdu, H::LinuxX86_64) => Pins {
            archive: "f71f66a55a413dc58d6f110ac93d5b9003d0582fa21769a921f28d7a392589b9",
            binary: "71b8485d043bf88e3e6021a263e3854d5df991b76e74d026bbddbd993f51a2c9",
        },
        (T::Bdu, H::LinuxX86_64Baseline) => Pins {
            archive: "e1b8500c011cbfaca25ff459d195ca801cfaa009d7b6b797e8b0c8443389e38b",
            binary: "7f5626e6d9f6e057fa0d988d2172cdb92869b48182c5b9f6aa64c4a61228867e",
        },
        (T::Bdu, H::LinuxArm64) => Pins {
            archive: "d0be544d5ee52f9c232b022215774ec83c603094146a78037a3f793f17754642",
            binary: "463bd30ea42f378438afca6ba0d03ae0aeae482e0837b42a1d1901a5d777eb98",
        },
        (T::Bjq, H::MacosArm64) => Pins {
            archive: "ea9528183c53e4bb60ba76dd9eb252dc458e75fdb2a05eee6ed27a3794bd94e1",
            binary: "d19854d9743f5b096a4e5bfa902c7f55202e839e8cece942ecb639bfb2a54a20",
        },
        (T::Bjq, H::LinuxX86_64) => Pins {
            archive: "8757312032b4f1be78102a0773683cab7369937d70bacd451622c1c1d7fa939e",
            binary: "5ffff90491ce96e8aaef9d7fb53c1aa35faae28c56c1b9dbdc2c4ea9ea8125b4",
        },
        (T::Bjq, H::LinuxX86_64Baseline) => Pins {
            archive: "20d6d71c8ceeabf250dbb4a508ef7efd6f6315ac42099fea71f4c82c1f0e35e8",
            binary: "aca1005b49447ba317ee5c80d81b389428e5844caf88bbcd304d0346a30d27fc",
        },
        (T::Bjq, H::LinuxArm64) => Pins {
            archive: "27865a29cc932edbf5f8b4791d7190de9bc5b0781dbd7b99c6d795a58f451ca5",
            binary: "f8f292faa0312f9b410f755b522b5f65d896279684ec060cbc2b884f8d5bf7ec",
        },
        (T::Bawk, H::MacosArm64) => Pins {
            archive: "d47811d41c48125616fde528cb0f9cc1172ab47b4be0c96d68512afa0ab580ec",
            binary: "58e3b46bbddcdcdddbed6a15989ac79dbf390590c0a9e58be9ff517bab0e6866",
        },
        (T::Bawk, H::LinuxX86_64) => Pins {
            archive: "49ce3d651b142fc0a16c5d56e4fbb58f33e96eda275df0b1e77d1195aadc63b9",
            binary: "5e17e09b11d67029a5f41dbf3327ea3028f5aa372ffe0c680d02f11bf0411ea4",
        },
        (T::Bawk, H::LinuxX86_64Baseline) => Pins {
            archive: "86f0f145f60b89e52e1d0966df0d0439e5c5c9cbc2c9e2ad56c6351d865d8b3e",
            binary: "582817230ce86f8e9680793c6c319e889cfa45c718154d311dd7542514de151d",
        },
        (T::Bawk, H::LinuxArm64) => Pins {
            archive: "b20df5db23c656d6409e9eab7cb9ab3db809fa422fefafe131801a725b668d73",
            binary: "fc6bda492585e2028a873fb50c23484842b2f276e2f11f226f2e1ab7d8be3932",
        },
    }
}

fn archive_filename(tool: BloodTool, target: HostTarget) -> String {
    format!(
        "{}-{}-{}.tar.gz",
        tool.name(),
        tool.pinned_version(),
        target.as_str().replace("x86_64", "x64")
    )
}

fn archive_url(tool: BloodTool, target: HostTarget) -> String {
    format!(
        "{}/{}/files/{}/{}",
        RELEASE_ROOT,
        tool.name(),
        pins(tool, target).archive,
        archive_filename(tool, target)
    )
}

fn default_bin_dir() -> Result<PathBuf, String> {
    let root = std::env::var_os("XDG_DATA_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .or_else(|| {
            std::env::var_os("HOME")
                .map(PathBuf::from)
                .filter(|p| p.is_absolute())
                .map(|p| p.join(".local/share"))
        })
        .ok_or("no absolute data directory; pass --dir <DIR> explicitly")?;
    Ok(root.join("bee/tools/bin"))
}

fn shims_dir_for(bin_dir: &Path) -> PathBuf {
    bin_dir
        .parent()
        .map(|p| p.join("shims"))
        .unwrap_or_else(|| bin_dir.join("shims"))
}

fn cpuinfo_has_x86_64_v3(cpuinfo: &str) -> bool {
    for line in cpuinfo.lines() {
        let Some((key, rest)) = line.split_once(':') else {
            continue;
        };
        if key.trim() != "flags" {
            continue;
        }
        let flags: BTreeSet<&str> = rest.split_whitespace().collect();
        return flags.contains("avx2")
            && flags.contains("bmi1")
            && flags.contains("bmi2")
            && flags.contains("fma")
            && flags.contains("movbe")
            && flags.contains("popcnt")
            && flags.contains("sse4_2")
            && (flags.contains("abm") || flags.contains("lzcnt"));
    }
    false
}

#[cfg(target_os = "linux")]
fn is_musl_only_host() -> bool {
    let has_musl = fs::read_dir("/lib")
        .into_iter()
        .flatten()
        .chain(fs::read_dir("/usr/lib").into_iter().flatten())
        .flatten()
        .any(|e| {
            e.file_name()
                .to_str()
                .is_some_and(|n| n.starts_with("ld-musl-") && n.ends_with(".so.1"))
        });
    if !has_musl {
        return false;
    }
    let has_glibc = fs::read_dir("/lib64")
        .into_iter()
        .flatten()
        .chain(fs::read_dir("/lib/x86_64-linux-gnu").into_iter().flatten())
        .chain(fs::read_dir("/lib/aarch64-linux-gnu").into_iter().flatten())
        .flatten()
        .any(|e| {
            e.file_name()
                .to_str()
                .is_some_and(|n| n.starts_with("ld-linux-"))
        });
    !has_glibc
}

fn detect_host_target() -> Result<HostTarget, String> {
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    {
        Ok(HostTarget::MacosArm64)
    }
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        if is_musl_only_host() {
            return Err(
                "musl Linux (e.g. Alpine) is not supported by prebuilt Blood CLI tools (glibc 2.34+ required)"
                    .into(),
            );
        }
        if std::env::var("BLOOD_NO_AVX2").as_deref() == Ok("1") {
            return Ok(HostTarget::LinuxX86_64Baseline);
        }
        let cpuinfo = fs::read_to_string("/proc/cpuinfo").unwrap_or_default();
        if cpuinfo_has_x86_64_v3(&cpuinfo) {
            Ok(HostTarget::LinuxX86_64)
        } else {
            Ok(HostTarget::LinuxX86_64Baseline)
        }
    }
    #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
    {
        if is_musl_only_host() {
            return Err(
                "musl Linux (e.g. Alpine) is not supported by prebuilt Blood CLI tools (glibc 2.34+ required)"
                    .into(),
            );
        }
        Ok(HostTarget::LinuxArm64)
    }
    #[cfg(not(any(
        all(target_os = "macos", target_arch = "aarch64"),
        all(target_os = "linux", target_arch = "x86_64"),
        all(target_os = "linux", target_arch = "aarch64"),
    )))]
    {
        Err(format!(
            "unsupported platform {}/{} (supported: macOS arm64, Linux x86_64, Linux arm64)",
            std::env::consts::OS,
            std::env::consts::ARCH
        ))
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut hex = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(hex, "{b:02x}");
    }
    hex
}

/// Fail-closed validation of `tar -tzf` and `tar -tvzf` listings before any bytes are extracted.
fn validate_tar_listings(name_listing: &str, verbose_listing: &str) -> Result<(), String> {
    for raw in name_listing.lines() {
        let member = raw.replace('\\', "/");
        if member.is_empty() {
            continue;
        }
        if member.starts_with('/') {
            return Err(format!("archive contains unsafe absolute path: {member}"));
        }
        if member.as_bytes().get(1) == Some(&b':') && member.as_bytes()[0].is_ascii_alphabetic() {
            return Err(format!(
                "archive contains unsafe drive-qualified path: {member}"
            ));
        }
        if member.split('/').any(|seg| seg == "..") {
            return Err(format!(
                "archive contains unsafe parent traversal path: {member}"
            ));
        }
    }

    for line in verbose_listing.lines() {
        if line.is_empty() {
            continue;
        }
        let first = line.as_bytes()[0];
        if first != b'-' && first != b'd' {
            return Err(format!(
                "archive contains unsafe non-regular entry (only files and directories permitted): {line}"
            ));
        }
    }
    Ok(())
}

fn inspect_and_extract_tar_gz(archive: &Path, dest: &Path) -> Result<(), String> {
    let names = Command::new("tar")
        .env_remove("TAR_OPTIONS")
        .arg("-tzf")
        .arg(archive)
        .output()
        .map_err(|e| format!("failed to invoke `tar -tzf`: {e}"))?;
    if !names.status.success() {
        return Err(format!(
            "tar failed listing {}: {}",
            archive.display(),
            String::from_utf8_lossy(&names.stderr).trim()
        ));
    }
    let verbose = Command::new("tar")
        .env_remove("TAR_OPTIONS")
        .arg("-tvzf")
        .arg(archive)
        .output()
        .map_err(|e| format!("failed to invoke `tar -tvzf`: {e}"))?;
    if !verbose.status.success() {
        return Err(format!(
            "tar failed inspecting {}: {}",
            archive.display(),
            String::from_utf8_lossy(&verbose.stderr).trim()
        ));
    }

    validate_tar_listings(
        &String::from_utf8_lossy(&names.stdout),
        &String::from_utf8_lossy(&verbose.stdout),
    )?;

    let extract = Command::new("tar")
        .env_remove("TAR_OPTIONS")
        .arg("-xzf")
        .arg(archive)
        .arg("-C")
        .arg(dest)
        .output()
        .map_err(|e| format!("failed to invoke `tar -xzf`: {e}"))?;
    if !extract.status.success() {
        return Err(format!(
            "tar failed extracting {}: {}",
            archive.display(),
            String::from_utf8_lossy(&extract.stderr).trim()
        ));
    }
    Ok(())
}

fn find_regular_binary(root: &Path, name: &str) -> Option<PathBuf> {
    let direct = root.join(name);
    if direct.symlink_metadata().is_ok_and(|m| m.is_file()) {
        return Some(direct);
    }
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(meta) = path.symlink_metadata() else {
                continue;
            };
            if meta.is_dir() {
                stack.push(path);
            } else if meta.is_file() && path.file_name().and_then(|n| n.to_str()) == Some(name) {
                return Some(path);
            }
        }
    }
    None
}

// An installed file is untrusted, even when it reports the expected version.
fn verified_binary(path: &Path, expected: &str) -> bool {
    let Ok(meta) = path.symlink_metadata() else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o7122 != 0o100 {
            return false;
        }
    }
    let Ok(file) = fs::File::open(path) else {
        return false;
    };
    let mut digest = Sha256::new();
    let limit = MAX_ARCHIVE_BYTES as u64;
    matches!(std::io::copy(&mut file.take(limit + 1), &mut digest), Ok(n) if n <= limit)
        && format!("{:x}", digest.finalize()) == expected
}

fn smoke_version(bin: &Path) -> Result<String, String> {
    let out = Command::new(bin)
        .arg("--version")
        .output()
        .map_err(|e| format!("failed to execute {}: {e}", bin.display()))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(format!(
            "{} failed --version check (exit {:?}): {stderr}",
            bin.display(),
            out.status.code()
        ));
    }
    let first = String::from_utf8_lossy(&out.stdout)
        .lines()
        .next()
        .unwrap_or("")
        .trim()
        .to_string();
    if first.is_empty() {
        return Err(format!("{} produced empty --version output", bin.display()));
    }
    Ok(first)
}

fn read_archive_bytes(
    tool: BloodTool,
    target: HostTarget,
    local_releases: Option<&Path>,
) -> Result<Vec<u8>, String> {
    if let Some(mirror) = local_releases {
        let path = mirror
            .join(tool.name())
            .join(format!("v{}", tool.pinned_version()))
            .join(archive_filename(tool, target));
        let meta = fs::metadata(&path)
            .map_err(|e| format!("cannot stat local archive {}: {e}", path.display()))?;
        if !meta.is_file() || meta.len() > MAX_ARCHIVE_BYTES as u64 {
            return Err(format!(
                "local archive {} exceeds {} byte safety cap",
                path.display(),
                MAX_ARCHIVE_BYTES
            ));
        }
        let mut bytes = Vec::new();
        fs::File::open(&path)
            .and_then(|f| f.take(MAX_ARCHIVE_BYTES as u64 + 1).read_to_end(&mut bytes))
            .map_err(|e| format!("cannot read local archive {}: {e}", path.display()))?;
        if bytes.len() > MAX_ARCHIVE_BYTES {
            return Err("local archive exceeded byte cap".into());
        }
        return Ok(bytes);
    }

    let url = archive_url(tool, target);
    if !url.starts_with("https://") {
        return Err(format!("refusing non-HTTPS URL: {url}"));
    }

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("failed to create HTTP runtime: {e}"))?;

    rt.block_on(async move {
        let client = reqwest::Client::builder()
            .https_only(true)
            .timeout(DOWNLOAD_TIMEOUT)
            .build()
            .map_err(|e| format!("failed to build HTTPS client: {e}"))?;

        let mut resp = client
            .get(&url)
            .send()
            .await
            .map_err(|e| format!("failed downloading {url}: {e}"))?;

        if !resp.status().is_success() {
            return Err(format!("download failed for {url}: HTTP {}", resp.status()));
        }
        if let Some(len) = resp.content_length() {
            if len as usize > MAX_ARCHIVE_BYTES {
                return Err(format!(
                    "archive {url} Content-Length ({len}) exceeds {MAX_ARCHIVE_BYTES} byte cap"
                ));
            }
        }

        let mut bytes = Vec::new();
        while let Some(chunk) = resp
            .chunk()
            .await
            .map_err(|e| format!("error reading response body from {url}: {e}"))?
        {
            if bytes.len().saturating_add(chunk.len()) > MAX_ARCHIVE_BYTES {
                return Err(format!(
                    "archive {url} exceeded {MAX_ARCHIVE_BYTES} byte safety cap during download"
                ));
            }
            bytes.extend_from_slice(&chunk);
        }
        Ok(bytes)
    })
}

fn ensure_dir_private_or_existing(dir: &Path) -> Result<(), String> {
    if let Ok(meta) = fs::symlink_metadata(dir) {
        if meta.file_type().is_symlink() {
            return Err(format!(
                "refusing to install into symlinked directory {}",
                dir.display()
            ));
        }
        if !meta.is_dir() {
            return Err(format!("{} exists and is not a directory", dir.display()));
        }
        return Ok(());
    }
    fs::create_dir_all(dir)
        .map_err(|e| format!("failed to create directory {}: {e}", dir.display()))
}

fn install_shim(bin_dir: &Path, tool: BloodTool) -> Result<PathBuf, String> {
    let shims_dir = shims_dir_for(bin_dir);
    ensure_dir_private_or_existing(&shims_dir)?;
    let link_path = shims_dir.join(tool.shim_name());
    if let Ok(meta) = fs::symlink_metadata(&link_path) {
        if !meta.file_type().is_symlink() {
            return Err(format!(
                "refusing to overwrite existing non-symlink shim {}",
                link_path.display()
            ));
        }
        fs::remove_file(&link_path)
            .map_err(|e| format!("failed replacing shim {}: {e}", link_path.display()))?;
    }
    let target = fs::canonicalize(bin_dir.join(tool.name()))
        .map_err(|e| format!("cannot resolve shim target: {e}"))?;
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&target, &link_path)
            .map_err(|e| format!("failed creating shim {}: {e}", link_path.display()))?;
    }
    #[cfg(not(unix))]
    {
        let _ = target;
        return Err("symlinks are only supported on Unix hosts".into());
    }
    Ok(link_path)
}

#[derive(Debug, Serialize)]
struct BootstrapToolOutcome {
    tool: BloodTool,
    version: &'static str,
    status: &'static str,
    path: String,
    version_output: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    shim: Option<String>,
}

#[derive(Debug, Serialize)]
struct BootstrapReport {
    target: HostTarget,
    bin_dir: String,
    tools: Vec<BootstrapToolOutcome>,
}

fn bootstrap_one(
    tool: BloodTool,
    target: HostTarget,
    bin_dir: &Path,
    local_releases: Option<&Path>,
    shims: bool,
    force: bool,
) -> Result<BootstrapToolOutcome, String> {
    let dest = bin_dir.join(tool.name());
    let expected_ver = tool.pinned_version();

    let expected = pins(tool, target);
    if !force && verified_binary(&dest, expected.binary) {
        let shim = shims.then(|| install_shim(bin_dir, tool)).transpose()?;
        return Ok(BootstrapToolOutcome {
            tool,
            version: expected_ver,
            status: "up-to-date",
            path: dest.display().to_string(),
            version_output: format!("{} {expected_ver}", tool.name()),
            shim: shim.map(|p| p.display().to_string()),
        });
    }

    let bytes = read_archive_bytes(tool, target, local_releases)?;
    let expected_sha = expected.archive;
    let actual_sha = sha256_hex(&bytes);
    if actual_sha != expected_sha {
        return Err(format!(
            "SHA-256 mismatch for {} (expected {expected_sha}, got {actual_sha}); refusing to install",
            archive_filename(tool, target)
        ));
    }

    let mut staging = tempfile::Builder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        staging.permissions(fs::Permissions::from_mode(0o700));
    }
    let stage = staging
        .prefix(".bee-stage-")
        .tempdir_in(bin_dir)
        .map_err(|e| format!("failed creating staging directory: {e}"))?;
    let stage_root = stage.path();
    let archive_path = stage_root.join(archive_filename(tool, target));
    {
        let mut f = fs::File::create(&archive_path)
            .map_err(|e| format!("failed creating {}: {e}", archive_path.display()))?;
        f.write_all(&bytes)
            .map_err(|e| format!("failed writing {}: {e}", archive_path.display()))?;
    }

    let unpack_dir = stage_root.join("unpack");
    fs::create_dir_all(&unpack_dir)
        .map_err(|e| format!("failed creating {}: {e}", unpack_dir.display()))?;
    inspect_and_extract_tar_gz(&archive_path, &unpack_dir)?;

    let staged_bin = find_regular_binary(&unpack_dir, tool.name()).ok_or_else(|| {
        format!(
            "regular binary `{}` not found inside {}",
            tool.name(),
            archive_filename(tool, target)
        )
    })?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&staged_bin, fs::Permissions::from_mode(0o755))
            .map_err(|e| format!("failed chmod 0755 on {}: {e}", staged_bin.display()))?;
    }

    if !verified_binary(&staged_bin, expected.binary) {
        return Err(format!(
            "binary SHA-256 or permissions mismatch for {}",
            tool.name()
        ));
    }
    let ver_line = smoke_version(&staged_bin)?;
    fs::rename(&staged_bin, &dest)
        .map_err(|e| format!("failed publishing {}: {e}", dest.display()))?;

    let shim = if shims {
        Some(install_shim(bin_dir, tool)?.display().to_string())
    } else {
        None
    };

    Ok(BootstrapToolOutcome {
        tool,
        version: expected_ver,
        status: "installed",
        path: dest.display().to_string(),
        version_output: ver_line,
        shim,
    })
}

#[derive(Debug, Serialize)]
struct ToolStatusEntry {
    tool: BloodTool,
    pinned_version: &'static str,
    installed: bool,
    path: String,
    verified: bool,
    shim_name: &'static str,
    shim_active: bool,
}

#[derive(Debug, Serialize)]
struct StatusReport {
    target: Option<HostTarget>,
    #[serde(skip_serializing_if = "Option::is_none")]
    target_error: Option<String>,
    bin_dir: String,
    shims_dir: String,
    tools: Vec<ToolStatusEntry>,
}

fn collect_status(bin_dir: &Path) -> StatusReport {
    let shims_dir = shims_dir_for(bin_dir);
    let (target, target_error) = match detect_host_target() {
        Ok(t) => (Some(t), None),
        Err(e) => (None, Some(e)),
    };
    let tools = BloodTool::ALL
        .iter()
        .map(|&tool| {
            let path = bin_dir.join(tool.name());
            let installed = path.symlink_metadata().is_ok_and(|m| m.is_file());
            let verified =
                installed && target.is_some_and(|t| verified_binary(&path, pins(tool, t).binary));
            let shim_path = shims_dir.join(tool.shim_name());
            let shim_active = verified
                && fs::read_link(&shim_path).is_ok_and(|link| {
                    fs::canonicalize(shims_dir.join(link))
                        .is_ok_and(|dest| fs::canonicalize(&path).is_ok_and(|p| dest == p))
                });
            ToolStatusEntry {
                tool,
                pinned_version: tool.pinned_version(),
                installed,
                path: path.display().to_string(),
                verified,
                shim_name: tool.shim_name(),
                shim_active,
            }
        })
        .collect();
    StatusReport {
        target,
        target_error,
        bin_dir: bin_dir.display().to_string(),
        shims_dir: shims_dir.display().to_string(),
        tools,
    }
}

fn render_policy_snippet(bin_dir: &Path) -> Result<String, String> {
    let target = detect_host_target()?;
    let mut entries = Vec::new();
    for &tool in BloodTool::ALL {
        let path = bin_dir.join(tool.name());
        if !path.try_exists().map_err(|e| e.to_string())? {
            continue;
        }
        if !verified_binary(&path, pins(tool, target).binary) {
            return Err(format!(
                "unverified executable {}; run bee tools bootstrap",
                path.display()
            ));
        }
        let canonical = fs::canonicalize(&path).map_err(|e| e.to_string())?;
        let name = canonical.to_str().ok_or("policy paths must be UTF-8")?;
        entries.push(format!("    {},", toml::Value::String(format!("!{name}"))));
    }
    if entries.is_empty() {
        return Err(format!(
            "no Blood CLI tools installed in {} (run `bee tools bootstrap` first)",
            bin_dir.display()
        ));
    }
    Ok(format!(
        "# Inode-pinned Blood CLI tools\n\
         # Paste into your operator policy under [policy.exec]; presence on disk never grants access on its own.\n\
         [policy.exec]\n\
         allow = [\n\
         {}\n\
         ]\n",
        entries.join("\n")
    ))
}

pub fn main(args: ToolsArgs) -> ExitCode {
    match args.cmd {
        ToolsCmd::Bootstrap {
            tools,
            dir,
            shims,
            local_releases,
            force,
            json,
        } => {
            let bin_dir = match dir.map(Ok).unwrap_or_else(default_bin_dir) {
                Ok(d) => d,
                Err(e) => {
                    eprintln!("bee tools bootstrap: {e}");
                    return ExitCode::from(1);
                }
            };
            let target = match detect_host_target() {
                Ok(t) => t,
                Err(e) => {
                    eprintln!("bee tools bootstrap: {e}");
                    return ExitCode::from(65);
                }
            };
            if let Err(e) = ensure_dir_private_or_existing(&bin_dir) {
                eprintln!("bee tools bootstrap: {e}");
                return ExitCode::from(1);
            }

            let selected: Vec<BloodTool> = if tools.is_empty() {
                BloodTool::ALL.to_vec()
            } else {
                let mut seen = BTreeSet::new();
                tools.into_iter().filter(|t| seen.insert(*t)).collect()
            };

            let mut outcomes = Vec::with_capacity(selected.len());
            for tool in selected {
                match bootstrap_one(
                    tool,
                    target,
                    &bin_dir,
                    local_releases.as_deref(),
                    shims,
                    force,
                ) {
                    Ok(out) => outcomes.push(out),
                    Err(e) => {
                        eprintln!("bee tools bootstrap: {}: {e}", tool.name());
                        return ExitCode::from(1);
                    }
                }
            }

            let report = BootstrapReport {
                target,
                bin_dir: bin_dir.display().to_string(),
                tools: outcomes,
            };
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report).expect("serialize BootstrapReport")
                );
            } else {
                println!(
                    "Bootstrapped Blood CLI tools ({}) into {}:",
                    report.target.as_str(),
                    report.bin_dir
                );
                for item in &report.tools {
                    if let Some(shim) = &item.shim {
                        println!(
                            "  [{:>10}] {} -> {} (shim: {})",
                            item.status, item.version_output, item.path, shim
                        );
                    } else {
                        println!(
                            "  [{:>10}] {} -> {}",
                            item.status, item.version_output, item.path
                        );
                    }
                }
                println!("\nRun `bee tools policy` to print inode-pinned [policy.exec] rules.");
            }
            ExitCode::SUCCESS
        }
        ToolsCmd::Status { dir, json } => {
            let bin_dir = match dir.map(Ok).unwrap_or_else(default_bin_dir) {
                Ok(d) => d,
                Err(e) => {
                    eprintln!("bee tools status: {e}");
                    return ExitCode::from(1);
                }
            };
            let report = collect_status(&bin_dir);
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report).expect("serialize StatusReport")
                );
            } else {
                match (&report.target, &report.target_error) {
                    (Some(t), _) => println!("Host target : {}", t.as_str()),
                    (None, Some(e)) => println!("Host target : unsupported ({e})"),
                    (None, None) => println!("Host target : unknown"),
                }
                println!("Bin dir     : {}", report.bin_dir);
                println!("Shims dir   : {}", report.shims_dir);
                for t in &report.tools {
                    let state = if t.verified {
                        "verified"
                    } else if t.installed {
                        "unverified"
                    } else {
                        "missing"
                    };
                    let shim = if t.shim_active { t.shim_name } else { "-" };
                    println!(
                        "  {:6} pin={:<6} {:10} shim={:<4}",
                        t.tool.name(),
                        t.pinned_version,
                        state,
                        shim
                    );
                }
            }
            ExitCode::SUCCESS
        }
        ToolsCmd::Policy { dir } => {
            let bin_dir = match dir.map(Ok).unwrap_or_else(default_bin_dir) {
                Ok(d) => d,
                Err(e) => {
                    eprintln!("bee tools policy: {e}");
                    return ExitCode::from(1);
                }
            };
            match render_policy_snippet(&bin_dir) {
                Ok(snippet) => {
                    print!("{snippet}");
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("bee tools policy: {e}");
                    ExitCode::from(1)
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_tool_and_target_has_a_valid_64_hex_sha256_pin() {
        for &tool in BloodTool::ALL {
            for target in [
                HostTarget::MacosArm64,
                HostTarget::LinuxX86_64,
                HostTarget::LinuxX86_64Baseline,
                HostTarget::LinuxArm64,
            ] {
                let pins = pins(tool, target);
                for sha in [pins.archive, pins.binary] {
                    assert_eq!(sha.len(), 64, "{tool:?}/{target:?}");
                    assert!(
                        sha.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
                        "non-hex sha256 for {tool:?}/{target:?}: {sha}"
                    );
                }
            }
        }
    }

    #[test]
    fn cpuinfo_v3_detection_requires_full_x86_64_v3_flag_set() {
        let v3 = "flags\t\t: fpu sse4_2 popcnt avx2 bmi1 bmi2 fma movbe abm\n";
        assert!(cpuinfo_has_x86_64_v3(v3));

        let v3_lzcnt = "flags\t\t: sse4_2 popcnt avx2 bmi1 bmi2 fma movbe lzcnt\n";
        assert!(cpuinfo_has_x86_64_v3(v3_lzcnt));

        let baseline = "flags\t\t: fpu sse4_2 popcnt\n";
        assert!(!cpuinfo_has_x86_64_v3(baseline));
    }

    #[test]
    fn tar_listing_validation_rejects_traversal_absolute_and_symlinks() {
        validate_tar_listings("bjq\n", "-rwxr-xr-x 0/0 100 2026-12-11 bjq\n")
            .expect("plain regular binary passes");

        assert!(
            validate_tar_listings("../evil\n", "-rwxr-xr-x 0/0 10 2026-12-11 ../evil\n").is_err()
        );
        assert!(validate_tar_listings(
            "/etc/passwd\n",
            "-rw-r--r-- 0/0 10 2026-12-11 /etc/passwd\n"
        )
        .is_err());
        assert!(validate_tar_listings(
            "C:\\evil.exe\n",
            "-rwxr-xr-x 0/0 10 2026-12-11 C:\\evil.exe\n"
        )
        .is_err());
        assert!(
            validate_tar_listings("bjq\n", "lrwxrwxrwx 0/0 0 2026-12-11 bjq -> /bin/sh\n").is_err()
        );
    }

    #[test]
    fn unverified_tools_are_never_executed_or_granted() {
        let tmp = tempfile::tempdir().unwrap();
        let bin = tmp.path().join("bin");
        fs::create_dir_all(&bin).unwrap();
        assert!(render_policy_snippet(&bin).is_err());

        let path = bin.join("bjq");
        let marker = tmp.path().join("ran");
        fs::write(
            &path,
            format!(
                "#!/bin/sh\ntouch '{}'\necho bjq {}\n",
                marker.display(),
                BloodTool::Bjq.pinned_version()
            ),
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        }
        assert!(!collect_status(&bin).tools.iter().any(|t| t.verified));
        assert!(render_policy_snippet(&bin).is_err());
        assert!(bootstrap_one(
            BloodTool::Bjq,
            HostTarget::LinuxX86_64,
            &bin,
            Some(tmp.path()),
            false,
            false
        )
        .is_err());
        assert!(!marker.exists());
    }

    #[test]
    fn tampered_local_archive_fails_closed_before_extraction() {
        let tmp = tempfile::tempdir().unwrap();
        let mirror = tmp.path().join("mirror");
        let bin_dir = tmp.path().join("bin");
        fs::create_dir_all(&bin_dir).unwrap();

        let target = HostTarget::LinuxX86_64;
        let tool = BloodTool::Bjq;
        let archive_dir = mirror
            .join(tool.name())
            .join(format!("v{}", tool.pinned_version()));
        fs::create_dir_all(&archive_dir).unwrap();
        fs::write(
            archive_dir.join(archive_filename(tool, target)),
            b"tampered-bytes",
        )
        .unwrap();

        let err = bootstrap_one(tool, target, &bin_dir, Some(&mirror), false, true)
            .expect_err("tampered archive must fail SHA-256 verification");
        assert!(err.contains("SHA-256 mismatch"), "{err}");
        assert!(!bin_dir.join("bjq").exists());
    }
}
