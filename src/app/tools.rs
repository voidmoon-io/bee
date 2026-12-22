//! `bee tools` — operator-side bootstrapper for SHA-256-pinned Blood CLI utilities
//! (`bgrep`, `bfd`, `bdu`, `bjq`, `bawk`).
//!
//! Lives strictly in `src/app/` (never reachable from the agent tool surface): installing binaries
//! on disk confers **zero** execution authority until an operator policy explicitly lists them in
//! `[policy.exec].allow` (ideally inode-pinned via `!`, as emitted by `bee tools policy`).

use std::collections::BTreeSet;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::time::Duration;

use clap::{Args, Subcommand, ValueEnum};
use serde::Serialize;
use sha2::{Digest, Sha256};

const RELEASE_ROOT: &str = "https://blood-lang.org/releases";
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
        /// Reinstall even when a pinned tool is already installed and passes its smoke check.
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
            Self::Bgrep => "0.1.7",
            Self::Bfd => "0.1.2",
            Self::Bdu => "0.1.1",
            Self::Bjq => "0.1.1",
            Self::Bawk => "0.1.1",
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

/// Compiled-in SHA-256 digests from the verified Blood CLI tools release manifest.
fn pinned_sha256(tool: BloodTool, target: HostTarget) -> &'static str {
    use BloodTool as T;
    use HostTarget as H;
    match (tool, target) {
        (T::Bgrep, H::MacosArm64) => {
            "703ec8375514d3df9766e55b6d1fb4808be2fe4a436f2adfa0be6fab77621880"
        }
        (T::Bgrep, H::LinuxX86_64Baseline) => {
            "a90b04b757c5e06066c7af1ce5783b796010681f3ec817fd2c4b42e4e2b57d59"
        }
        (T::Bgrep, H::LinuxX86_64) => {
            "586cddd2dbc54117ced66a79bc00991a5af8ebf37966ae2d01c52ecd222769fe"
        }
        (T::Bgrep, H::LinuxArm64) => {
            "43a42d64d1d865c31e8c68d7f28cbd7e5e68468a47aa822eaf2ba8f5c8079907"
        }
        (T::Bfd, H::MacosArm64) => {
            "98f58a5f0cd5b16379774e23f280b5c733b6664d188457c47eda6b57d6185a07"
        }
        (T::Bfd, H::LinuxX86_64Baseline) => {
            "4db5411ac587ff0eb314d0e1d683ceca46796c8e52d0ea0df933fe425297690a"
        }
        (T::Bfd, H::LinuxX86_64) => {
            "6b6a4e77f233bd51406f7d8c147645d8e9d6e4f3ce42e5243d5dc71748a8e1eb"
        }
        (T::Bfd, H::LinuxArm64) => {
            "c5345c3eaa4f64775d0448458c535bd2e4873c5e5d24878a80ca5e05e8e024da"
        }
        (T::Bdu, H::MacosArm64) => {
            "a38e2f7dbdbd5981c7fcfeecd1b9e95b36fbba3410e3356ab765a8fdd3b3203e"
        }
        (T::Bdu, H::LinuxX86_64Baseline) => {
            "5879248182be54f8ea2aa17616d3e53dd4891d4c562f17df71a803e68275e59d"
        }
        (T::Bdu, H::LinuxX86_64) => {
            "13c41889e174d4af535f68ee242743371cfec0dd9f0cbc567d53140a65ca7f78"
        }
        (T::Bdu, H::LinuxArm64) => {
            "078f9fe417faf4319e95432f9f8f04b51c0883d63dbf4e1b01708f351644f2ca"
        }
        (T::Bjq, H::MacosArm64) => {
            "925d9e7f916bc19da97105fc5376711c7f9c6b9102b64bdc4a0285b6b08f550f"
        }
        (T::Bjq, H::LinuxX86_64Baseline) => {
            "d1e54ee9a7af3a09183441ece842d0d402009f4b74042980a74ee575477f2852"
        }
        (T::Bjq, H::LinuxX86_64) => {
            "2b5ce4d23f9c1cf9895bc8fce48fe6d71578040a6929801d09ca5d13f114cab9"
        }
        (T::Bjq, H::LinuxArm64) => {
            "0cdde2d0d8165cd9e4465078700ba9a6cd37ab0f255ae63d45ad14d11d9be26d"
        }
        (T::Bawk, H::MacosArm64) => {
            "769563443294f135e85c322ff4a4e6b79a1f6188ca4f543e85c234d59cece025"
        }
        (T::Bawk, H::LinuxX86_64Baseline) => {
            "d811d127d51830664fe3a366c9a8943dde49625a77b6d51809f9168343b9a0a4"
        }
        (T::Bawk, H::LinuxX86_64) => {
            "c2a4655fe068348097517b8de778aaa184991a11551be54f61d077c5bee9faa1"
        }
        (T::Bawk, H::LinuxArm64) => {
            "0901611f1458dee32495c1066779bf5f1b74588948dfce0a4f5b94f6519cfc8d"
        }
    }
}

fn archive_filename(tool: BloodTool, target: HostTarget) -> String {
    format!(
        "{}-{}-{}.tar.gz",
        tool.name(),
        tool.pinned_version(),
        target.as_str()
    )
}

fn archive_url(tool: BloodTool, target: HostTarget) -> String {
    format!(
        "{}/{}/v{}/{}",
        RELEASE_ROOT,
        tool.name(),
        tool.pinned_version(),
        archive_filename(tool, target)
    )
}

fn default_bin_dir() -> Result<PathBuf, String> {
    if let Ok(xdg) = std::env::var("XDG_DATA_HOME") {
        let trimmed = xdg.trim();
        if !trimmed.is_empty() {
            return Ok(PathBuf::from(trimmed).join("bee/tools/bin"));
        }
    }
    let home = std::env::var("HOME")
        .map_err(|_| "HOME is unset; pass --dir <DIR> explicitly".to_string())?;
    Ok(PathBuf::from(home).join(".local/share/bee/tools/bin"))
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
        if member.as_bytes().get(1) == Some(&b':')
            && member.as_bytes()[0].is_ascii_alphabetic()
        {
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
        if meta.len() as usize > MAX_ARCHIVE_BYTES {
            return Err(format!(
                "local archive {} exceeds {} byte safety cap",
                path.display(),
                MAX_ARCHIVE_BYTES
            ));
        }
        return fs::read(&path)
            .map_err(|e| format!("cannot read local archive {}: {e}", path.display()));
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
    let target = bin_dir.join(tool.name());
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

    if !force && dest.symlink_metadata().is_ok_and(|m| m.is_file()) {
        if let Ok(ver_line) = smoke_version(&dest) {
            if ver_line.contains(expected_ver) {
                let shim = if shims {
                    Some(install_shim(bin_dir, tool)?.display().to_string())
                } else {
                    None
                };
                return Ok(BootstrapToolOutcome {
                    tool,
                    version: expected_ver,
                    status: "up-to-date",
                    path: dest.display().to_string(),
                    version_output: ver_line,
                    shim,
                });
            }
        }
    }

    let bytes = read_archive_bytes(tool, target, local_releases)?;
    let expected_sha = pinned_sha256(tool, target);
    let actual_sha = sha256_hex(&bytes);
    if actual_sha != expected_sha {
        return Err(format!(
            "SHA-256 mismatch for {} (expected {expected_sha}, got {actual_sha}); refusing to install",
            archive_filename(tool, target)
        ));
    }

    let stage_root = bin_dir.join(format!(".bee-stage-{}-{}", tool.name(), std::process::id()));
    let _ = fs::remove_dir_all(&stage_root);
    fs::create_dir_all(&stage_root)
        .map_err(|e| format!("failed creating staging dir {}: {e}", stage_root.display()))?;

    let result = (|| -> Result<BootstrapToolOutcome, String> {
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

        let bin_src = find_regular_binary(&unpack_dir, tool.name()).ok_or_else(|| {
            format!(
                "regular binary `{}` not found inside {}",
                tool.name(),
                archive_filename(tool, target)
            )
        })?;

        let staged_bin = bin_dir.join(format!(".{}.tmp.{}", tool.name(), std::process::id()));
        fs::copy(&bin_src, &staged_bin)
            .map_err(|e| format!("failed staging {}: {e}", staged_bin.display()))?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&staged_bin, fs::Permissions::from_mode(0o755))
                .map_err(|e| format!("failed chmod 0755 on {}: {e}", staged_bin.display()))?;
        }

        let ver_line = match smoke_version(&staged_bin) {
            Ok(v) => v,
            Err(e) => {
                let _ = fs::remove_file(&staged_bin);
                return Err(format!(
                    "{e} (note: prebuilt Linux Blood CLI tools require glibc >= 2.34)"
                ));
            }
        };

        fs::rename(&staged_bin, &dest).map_err(|e| {
            let _ = fs::remove_file(&staged_bin);
            format!(
                "failed publishing {} -> {}: {e}",
                staged_bin.display(),
                dest.display()
            )
        })?;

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
    })();

    let _ = fs::remove_dir_all(&stage_root);
    result
}

#[derive(Debug, Serialize)]
struct ToolStatusEntry {
    tool: BloodTool,
    pinned_version: &'static str,
    installed: bool,
    path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    version_output: Option<String>,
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
            let version_output = if installed {
                smoke_version(&path).ok()
            } else {
                None
            };
            let shim_path = shims_dir.join(tool.shim_name());
            let shim_active = shim_path.symlink_metadata().is_ok_and(|m| m.file_type().is_symlink());
            ToolStatusEntry {
                tool,
                pinned_version: tool.pinned_version(),
                installed,
                path: path.display().to_string(),
                version_output,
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
    let mut entries = Vec::new();
    for &tool in BloodTool::ALL {
        let path = bin_dir.join(tool.name());
        if path.symlink_metadata().is_ok_and(|m| m.is_file()) {
            let canonical = fs::canonicalize(&path).unwrap_or(path);
            entries.push(format!("    \"!{}\",", canonical.display()));
        }
    }
    if entries.is_empty() {
        return Err(format!(
            "no Blood CLI tools installed in {} (run `bee tools bootstrap` first)",
            bin_dir.display()
        ));
    }
    Ok(format!(
        "# Inode-pinned Blood CLI tools installed under {}\n\
         # Paste into your operator policy under [policy.exec]; presence on disk never grants access on its own.\n\
         [policy.exec]\n\
         allow = [\n\
         {}\n\
         ]\n",
        bin_dir.display(),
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
                    let state = if t.installed { "installed" } else { "missing" };
                    let ver = t.version_output.as_deref().unwrap_or("-");
                    let shim = if t.shim_active { t.shim_name } else { "-" };
                    println!(
                        "  {:6} pin={:<6} {:9} shim={:<4} {}",
                        t.tool.name(),
                        t.pinned_version,
                        state,
                        shim,
                        ver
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
                let sha = pinned_sha256(tool, target);
                assert_eq!(sha.len(), 64, "{tool:?}/{target:?}");
                assert!(
                    sha.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
                    "non-hex sha256 for {tool:?}/{target:?}: {sha}"
                );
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

        assert!(validate_tar_listings("../evil\n", "-rwxr-xr-x 0/0 10 2026-12-11 ../evil\n").is_err());
        assert!(validate_tar_listings("/etc/passwd\n", "-rw-r--r-- 0/0 10 2026-12-11 /etc/passwd\n").is_err());
        assert!(validate_tar_listings("C:\\evil.exe\n", "-rwxr-xr-x 0/0 10 2026-12-11 C:\\evil.exe\n").is_err());
        assert!(validate_tar_listings("bjq\n", "lrwxrwxrwx 0/0 0 2026-12-11 bjq -> /bin/sh\n").is_err());
    }

    #[test]
    fn policy_snippet_emits_inode_pinned_entries_for_installed_tools_only() {
        let tmp = tempfile::tempdir().unwrap();
        let bin = tmp.path().join("bin");
        fs::create_dir_all(&bin).unwrap();
        assert!(render_policy_snippet(&bin).is_err());

        fs::write(bin.join("bjq"), b"#!/bin/sh\necho bjq 0.1.1\n").unwrap();
        let snippet = render_policy_snippet(&bin).unwrap();
        assert!(snippet.contains("[policy.exec]"));
        assert!(snippet.contains("!/") && snippet.contains("/bjq\""));
        assert!(!snippet.contains("bgrep"));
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
        fs::write(archive_dir.join(archive_filename(tool, target)), b"tampered-bytes").unwrap();

        let err = bootstrap_one(tool, target, &bin_dir, Some(&mirror), false, true)
            .expect_err("tampered archive must fail SHA-256 verification");
        assert!(err.contains("SHA-256 mismatch"), "{err}");
        assert!(!bin_dir.join("bjq").exists());
    }
}
