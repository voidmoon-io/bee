//! Purple-team honeytoken deployment, persistence, HTTP callback listener, and SIEM trip checking.
//!
//! Pure domain types, synthetic decoy builders, and portable detection rule generation live in
//! [`bee_core::honeytoken`]. This module wires the runtime side behind `--features purple`:
//! - [`store`] / [`store_sqlite`]: durable SQLite & in-memory honeytoken + trip persistence
//! - [`listener`]: zero-fingerprint embedded HTTP/1.1 callback listener (`bee honey watch`)
//! - [`runtime`]: policy-enforcing deployment, SIEM trip checking, rule export, and retirement

pub mod listener;
pub mod runtime;
pub mod store;
pub mod store_sqlite;

pub use bee_core::honeytoken::{
    build_honeytoken_rule, derive_synthetic_aws_access_key, render_decoy_material,
    validate_canary_token, validate_label, DecoyArtifact, HoneytokenEvent, HoneytokenKind,
    HoneytokenRecord, HoneytokenStatus, HoneytokenTrip, TripChannel,
};
pub use listener::{HoneytokenListener, ListenerConfig};
pub use runtime::{
    CheckOutcome, CheckRequest, DeployOutcome, DeployRequest, ExportedHoneytokenRule,
    HoneytokenError, HoneytokenRuntime, RetireOutcome, RuleExportFormat, SiemCheckStatus,
};
pub use store::{HoneytokenFilter, HoneytokenStore, InMemoryHoneytokenStore};
pub use store_sqlite::SqliteHoneytokenStore;

use sha2::{Digest, Sha256};
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

/// Fill `buf` with cryptographically secure random bytes (OS CSPRNG via `libc::getrandom` on
/// Linux, falling back to `/dev/urandom` on other Unix targets).
pub fn fill_random_bytes(buf: &mut [u8]) -> Result<(), String> {
    #[cfg(target_os = "linux")]
    {
        let mut offset = 0;
        while offset < buf.len() {
            // SAFETY: `buf[offset..]` is a valid writable byte slice.
            let rc = unsafe {
                libc::getrandom(buf[offset..].as_mut_ptr().cast(), buf.len() - offset, 0)
            };
            if rc < 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(format!("CSPRNG getrandom failed: {err}"));
            }
            offset += rc as usize;
        }
        Ok(())
    }
    #[cfg(not(target_os = "linux"))]
    {
        use std::io::Read;
        let mut f = std::fs::File::open("/dev/urandom")
            .map_err(|e| format!("failed to open /dev/urandom: {e}"))?;
        f.read_exact(buf)
            .map_err(|e| format!("failed to read /dev/urandom: {e}"))
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// Mint a CSPRNG canary token (`bee_ht_<24-hex>`, 96 bits of entropy).
pub fn mint_canary_token() -> Result<String, String> {
    let mut bytes = [0u8; 12];
    fill_random_bytes(&mut bytes)?;
    Ok(format!("bee_ht_{}", hex_encode(&bytes)))
}

/// Mint a stable CSPRNG honeytoken identifier (`ht_<16-hex>`).
pub fn mint_honeytoken_id() -> Result<String, String> {
    let mut bytes = [0u8; 8];
    fill_random_bytes(&mut bytes)?;
    Ok(format!("ht_{}", hex_encode(&bytes)))
}

/// Mint a stable CSPRNG trip identifier (`trip_<16-hex>`).
pub fn mint_trip_id() -> Result<String, String> {
    let mut bytes = [0u8; 8];
    fill_random_bytes(&mut bytes)?;
    Ok(format!("trip_{}", hex_encode(&bytes)))
}

/// Compute lowercase SHA-256 hex digest of `bytes`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    hex_encode(&digest)
}

/// Current UTC timestamp formatted as RFC 3339.
pub fn now_rfc3339() -> String {
    OffsetDateTime::now_utc()
        .format(&Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_string())
}

/// Default on-disk directory for the honeytoken SQLite store under `workdir`.
pub fn default_store_dir(workdir: &std::path::Path) -> std::path::PathBuf {
    if workdir.as_os_str().is_empty() {
        std::path::PathBuf::from(".bee/honeytokens")
    } else {
        workdir.join(".bee/honeytokens")
    }
}
