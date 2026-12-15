//! A conditional-request cache for forge `GET`s.
//!
//! Each `200` that carries an `ETag` is kept under `$XDG_CACHE_HOME/bee/forge/` (else
//! `~/.cache/bee/forge/`). The next identical request sends `If-None-Match`; GitHub answers `304`
//! without charging the rate limit, and the stored body is used. Keys include a hash of the
//! credential, so switching accounts never serves one account's private data to another.
//!
//! The cache is an optimization: every I/O error is ignored and the request simply goes out
//! uncached.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::{ApiRequest, ApiResponse, Method};

static NEXT_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone)]
pub struct Cache {
    dir: PathBuf,
}

#[derive(Serialize, Deserialize)]
struct Entry {
    etag: String,
    response: ApiResponse,
}

impl Cache {
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self { dir: dir.into() }
    }

    /// The default location, or `None` when neither `XDG_CACHE_HOME` nor `HOME` is set.
    pub fn default_location() -> Option<Self> {
        if let Some(x) = std::env::var_os("XDG_CACHE_HOME").filter(|v| !v.is_empty()) {
            return Some(Self::new(PathBuf::from(x).join("bee").join("forge")));
        }
        std::env::var_os("HOME")
            .filter(|v| !v.is_empty())
            .map(|h| Self::new(PathBuf::from(h).join(".cache/bee/forge")))
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn key(req: &ApiRequest, secret: &str) -> String {
        let mut h = Sha256::new();
        h.update(Sha256::digest(secret.as_bytes()));
        h.update(
            serde_json::to_vec(&(req.service, &req.path, &req.query, &req.accept))
                .unwrap_or_default(),
        );
        let d = h.finalize();
        d.iter().take(20).map(|b| format!("{b:02x}")).collect()
    }

    fn path_for(&self, req: &ApiRequest, secret: &str) -> PathBuf {
        self.dir.join(format!("{}.json", Self::key(req, secret)))
    }

    /// Set `If-None-Match` on `req` from a stored entry. Returns the stored response to use on a 304.
    pub fn prepare(&self, req: &mut ApiRequest, secret: &str) -> Option<ApiResponse> {
        if req.method != Method::Get {
            return None;
        }
        let bytes = std::fs::read(self.path_for(req, secret)).ok()?;
        let entry: Entry = serde_json::from_slice(&bytes).ok()?;
        req.if_none_match = Some(entry.etag);
        Some(entry.response)
    }

    /// Resolve `resp` against the stored entry (a 304 becomes the stored response) and store a
    /// fresh cacheable response. Returns the response to use and whether it came from the cache.
    pub fn settle(
        &self,
        req: &ApiRequest,
        secret: &str,
        stored: Option<ApiResponse>,
        resp: ApiResponse,
    ) -> (ApiResponse, bool) {
        if resp.status == 304 {
            if let Some(mut s) = stored {
                // Fresh rate-limit numbers from the 304, cached body.
                s.ratelimit_remaining = resp.ratelimit_remaining.or(s.ratelimit_remaining);
                s.ratelimit_reset = resp.ratelimit_reset.or(s.ratelimit_reset);
                return (s, true);
            }
        }
        if req.method == Method::Get && resp.status == 200 && !resp.truncated {
            if let Some(etag) = &resp.etag {
                self.store(req, secret, etag, &resp);
            }
        }
        (resp, false)
    }

    fn store(&self, req: &ApiRequest, secret: &str, etag: &str, resp: &ApiResponse) {
        let entry = Entry {
            etag: etag.to_string(),
            response: resp.clone(),
        };
        let Ok(bytes) = serde_json::to_vec(&entry) else {
            return;
        };
        if create_private_dir(&self.dir).is_err() {
            return;
        }
        let path = self.path_for(req, secret);
        let seq = NEXT_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp = path.with_extension(format!("tmp{}.{seq}", std::process::id()));
        let Ok(mut f) = create_private_file(&tmp) else {
            return;
        };
        let write_and_rename = std::io::Write::write_all(&mut f, &bytes).and_then(|()| {
            drop(f);
            std::fs::rename(&tmp, &path)
        });
        if write_and_rename.is_err() {
            let _ = std::fs::remove_file(&tmp);
        }
    }
}

fn create_private_dir(dir: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
}

fn create_private_file(path: &Path) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::forge::{ApiBody, Service};

    fn resp(status: u16, etag: Option<&str>, body: serde_json::Value) -> ApiResponse {
        ApiResponse {
            status,
            etag: etag.map(str::to_string),
            link: None,
            ratelimit_remaining: Some(4999),
            ratelimit_reset: None,
            retry_after: None,
            scopes: None,
            body: ApiBody::Json(body),
            truncated: false,
            error: None,
        }
    }

    #[test]
    fn a_304_serves_the_stored_body_and_keys_are_per_credential() {
        let tmp = tempfile::tempdir().unwrap();
        let cache = Cache::new(tmp.path().join("forge"));
        let req = ApiRequest::get(Service::Github, "/repos/o/r");

        let mut first = req.clone();
        assert!(cache.prepare(&mut first, "tok-a").is_none());
        let (_, hit) = cache.settle(
            &first,
            "tok-a",
            None,
            resp(200, Some("\"e1\""), serde_json::json!({"n": 1})),
        );
        assert!(!hit);

        let mut second = req.clone();
        let stored = cache.prepare(&mut second, "tok-a");
        assert_eq!(second.if_none_match.as_deref(), Some("\"e1\""));
        let (got, hit) = cache.settle(
            &second,
            "tok-a",
            stored,
            resp(304, None, serde_json::Value::Null),
        );
        assert!(hit);
        assert_eq!(got.json().unwrap()["n"], 1);

        let mut other = req.clone();
        assert!(
            cache.prepare(&mut other, "tok-b").is_none(),
            "another account must miss"
        );
    }

    #[test]
    fn concurrent_stores_for_same_key_do_not_collide_or_leak_temp_files() {
        let tmp = tempfile::tempdir().unwrap();
        let cache = Cache::new(tmp.path().join("forge"));
        let req = ApiRequest::get(Service::Github, "/repos/o/r");
        std::thread::scope(|s| {
            for i in 0..16u64 {
                let c = cache.clone();
                let r = req.clone();
                s.spawn(move || {
                    c.settle(
                        &r,
                        "tok-shared",
                        None,
                        resp(200, Some(&format!("\"e{i}\"")), serde_json::json!({"n": i})),
                    );
                });
            }
        });
        let mut probe = req.clone();
        let stored = cache
            .prepare(&mut probe, "tok-shared")
            .expect("entry must be readable after concurrent stores");
        assert!(stored.json().unwrap()["n"].as_u64().is_some());
        let entries: Vec<_> = std::fs::read_dir(cache.dir())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            entries.len(),
            1,
            "no stray temp files should remain: {entries:?}"
        );
        assert!(entries[0].ends_with(".json"));
    }
}
