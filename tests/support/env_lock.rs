//! Process-wide environment-variable lock and RAII restore guard for consolidated
//! integration test suites.
//!
//! When multiple test modules share one integration test binary under multi-threaded
//! `cargo test`, any test that calls `std::env::set_var` / `std::env::remove_var` (or
//! reads a variable another test mutates) must hold [`EnvGuard`] so mutations stay
//! serialized and the process environment is restored even on panic.

#![allow(dead_code)]

use std::ffi::{OsStr, OsString};
use std::sync::OnceLock;

use tokio::sync::{Mutex, MutexGuard};

fn env_mutex() -> &'static Mutex<()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
}

/// Holds the process-wide environment lock and restores every modified variable on drop.
pub struct EnvGuard {
    _lock: MutexGuard<'static, ()>,
    saved: Vec<(OsString, Option<OsString>)>,
}

impl EnvGuard {
    /// Acquire the process-wide env lock from an async test.
    pub async fn lock() -> Self {
        Self {
            _lock: env_mutex().lock().await,
            saved: Vec::new(),
        }
    }

    /// Acquire the process-wide env lock from a synchronous `#[test]`.
    pub fn blocking_lock() -> Self {
        Self {
            _lock: env_mutex().blocking_lock(),
            saved: Vec::new(),
        }
    }

    fn record_original(&mut self, key: &OsStr) {
        if !self.saved.iter().any(|(k, _)| k.as_os_str() == key) {
            self.saved.push((key.to_os_string(), std::env::var_os(key)));
        }
    }

    /// Set `key = val` while holding the lock, restoring the previous value on drop.
    pub fn set(&mut self, key: impl AsRef<OsStr>, val: impl AsRef<OsStr>) {
        let key = key.as_ref();
        self.record_original(key);
        // SAFETY: serialized by `ENV_LOCK` across all env-mutating tests in this binary.
        unsafe {
            std::env::set_var(key, val);
        }
    }

    /// Remove `key` while holding the lock, restoring the previous value on drop.
    pub fn remove(&mut self, key: impl AsRef<OsStr>) {
        let key = key.as_ref();
        self.record_original(key);
        // SAFETY: serialized by `ENV_LOCK` across all env-mutating tests in this binary.
        unsafe {
            std::env::remove_var(key);
        }
    }
}

impl Drop for EnvGuard {
    fn drop(&mut self) {
        for (key, orig) in self.saved.drain(..).rev() {
            match orig {
                Some(val) => {
                    // SAFETY: serialized by `ENV_LOCK` held for the lifetime of `self`.
                    unsafe {
                        std::env::set_var(&key, val);
                    }
                }
                None => {
                    // SAFETY: serialized by `ENV_LOCK` held for the lifetime of `self`.
                    unsafe {
                        std::env::remove_var(&key);
                    }
                }
            }
        }
    }
}
