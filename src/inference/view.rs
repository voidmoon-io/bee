//! Read-only context view resolution for RLM inference frames (Phase 3).
//!
//! Every view is materialized into a labeled, content-addressed block with explicit [`Provenance`]:
//! - `literal`: inline string supplied by the caller or a `codemode` script slice (`Provenance::Child`
//!   by default, or caller-annotated `Remote`).
//! - `file`: read strictly inside the session's [`Sandbox`] via `bee file-worker` so kernel
//!   enforcement (BPF-LSM / Landlock / Seatbelt) mediates every open (`Provenance::Child`).
//! - `receipt`: read from the session's `EvidenceStore` under `#[cfg(feature = "findings")]`,
//!   preserving the receipt's original [`Provenance`].

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::fileops::{FileRequest, ReadRequest, WorkerOutput};
use crate::provider::Provenance;
use crate::sandbox::Sandbox;
use crate::tools::codemode::merge_provenance;
use crate::tools::exec::{bee_executable, run_child};

/// Maximum UTF-8 bytes materialized for a single view (4 MiB).
pub const MAX_VIEW_BYTES: usize = 4 * 1024 * 1024;
/// Maximum total UTF-8 bytes materialized across all views in one frame (6 MiB).
pub const MAX_TOTAL_VIEW_BYTES: usize = 6 * 1024 * 1024;
/// Maximum number of views in one frame.
pub const MAX_VIEWS_PER_FRAME: usize = 16;

/// One caller-supplied view descriptor.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ViewSpec {
    /// Inline labeled text (e.g. a slice produced inside a `codemode` RLM script).
    Literal { label: String, content: String },
    /// Workspace/target file read through `bee file-worker` inside the session's `Sandbox`.
    File {
        path: String,
        #[serde(default)]
        offset: Option<usize>,
        #[serde(default)]
        limit: Option<usize>,
    },
    /// Harness-issued evidence receipt ID (`sha256:…`), resolved through `EvidenceStore`.
    Receipt { id: String },
}

/// One materialized, read-only view ready for framing into an inference prompt.
#[derive(Debug, Clone)]
pub struct MaterializedView {
    pub label: String,
    pub content: String,
    pub sha256: String,
    pub bytes: usize,
    pub provenance: Provenance,
}

/// Compact metadata stored in traces (never duplicating raw view contents).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ViewDigest {
    pub label: String,
    pub sha256: String,
    pub bytes: usize,
}

impl MaterializedView {
    pub fn digest(&self) -> ViewDigest {
        ViewDigest {
            label: self.label.clone(),
            sha256: self.sha256.clone(),
            bytes: self.bytes,
        }
    }
}

/// Dependencies available for resolving view specs.
#[derive(Clone, Default)]
pub struct ViewResolver {
    #[cfg(feature = "findings")]
    pub evidence: Option<crate::evidence::EvidenceStore>,
}

impl ViewResolver {
    /// Resolve all `specs` in order, enforcing per-view and total byte caps and computing the
    /// strongest [`Provenance`] across all views.
    pub async fn materialize_all(
        &self,
        specs: &[ViewSpec],
        sandbox: &Sandbox,
    ) -> Result<(Vec<MaterializedView>, Provenance), String> {
        if specs.len() > MAX_VIEWS_PER_FRAME {
            return Err(format!(
                "too many context views ({}, max {MAX_VIEWS_PER_FRAME})",
                specs.len()
            ));
        }
        let mut views = Vec::with_capacity(specs.len());
        let mut total_bytes = 0usize;
        let mut strongest = Provenance::Child;

        for spec in specs {
            let remaining = MAX_TOTAL_VIEW_BYTES.saturating_sub(total_bytes);
            if remaining == 0 {
                return Err(format!(
                    "total context view size exceeds {MAX_TOTAL_VIEW_BYTES} bytes"
                ));
            }
            let cap = MAX_VIEW_BYTES.min(remaining);
            let view = self.materialize_one(spec, sandbox, cap).await?;
            total_bytes = total_bytes.saturating_add(view.bytes);
            merge_provenance(&mut strongest, &view.provenance);
            views.push(view);
        }
        Ok((views, strongest))
    }

    async fn materialize_one(
        &self,
        spec: &ViewSpec,
        sandbox: &Sandbox,
        max_bytes: usize,
    ) -> Result<MaterializedView, String> {
        match spec {
            ViewSpec::Literal { label, content } => {
                let label = label.trim();
                if label.is_empty() {
                    return Err("literal view requires a non-empty `label`".into());
                }
                if content.len() > max_bytes {
                    return Err(format!(
                        "literal view `{label}` is {} bytes, over cap {max_bytes}",
                        content.len()
                    ));
                }
                Ok(make_view(
                    label.to_string(),
                    content.clone(),
                    Provenance::Child,
                ))
            }
            ViewSpec::File {
                path,
                offset,
                limit,
            } => {
                let path = path.trim();
                if path.is_empty() {
                    return Err("file view requires a non-empty `path`".into());
                }
                let content =
                    read_file_in_sandbox(path, *offset, *limit, max_bytes, sandbox).await?;
                Ok(make_view(
                    format!("file:{path}"),
                    content,
                    Provenance::Child,
                ))
            }
            ViewSpec::Receipt { id } => self.resolve_receipt(id, max_bytes).await,
        }
    }

    #[cfg(feature = "findings")]
    async fn resolve_receipt(
        &self,
        id: &str,
        max_bytes: usize,
    ) -> Result<MaterializedView, String> {
        let Some(store) = self.evidence.clone() else {
            return Err("receipt view unavailable: evidence store is not configured".into());
        };
        let id = id.trim().to_string();
        if id.is_empty() {
            return Err("receipt view requires a non-empty `id`".into());
        }
        let receipt = tokio::task::spawn_blocking(move || store.get(&id))
            .await
            .map_err(|e| format!("receipt lookup failed: {e}"))?
            .map_err(|e| format!("receipt view `{}`: {e}", id_preview(&e.to_string())))?;
        let content = receipt.result.content;
        if content.len() > max_bytes {
            return Err(format!(
                "receipt view is {} bytes, over cap {max_bytes}; slice it via receipt_get or codemode",
                content.len()
            ));
        }
        let provenance = match receipt.result.provenance {
            Provenance::Harness => Provenance::Child,
            other => other,
        };
        Ok(make_view(
            format!("receipt:{} ({})", receipt.call_id, receipt.tool),
            content,
            provenance,
        ))
    }

    #[cfg(not(feature = "findings"))]
    async fn resolve_receipt(
        &self,
        _id: &str,
        _max_bytes: usize,
    ) -> Result<MaterializedView, String> {
        Err("receipt views require the `findings` feature".into())
    }
}

fn make_view(label: String, content: String, provenance: Provenance) -> MaterializedView {
    let bytes = content.len();
    let sha256 = format!("{:x}", Sha256::digest(content.as_bytes()));
    MaterializedView {
        label,
        content,
        sha256,
        bytes,
        provenance,
    }
}

/// Read a text file strictly inside `sandbox` via `bee file-worker`. Never opens files on the host.
async fn read_file_in_sandbox(
    path: &str,
    offset: Option<usize>,
    limit: Option<usize>,
    max_bytes: usize,
    sandbox: &Sandbox,
) -> Result<String, String> {
    let exe = bee_executable()
        .map_err(|e| format!("file view: cannot locate bee executable: {e}"))?
        .to_string_lossy()
        .into_owned();
    let req = FileRequest::Read(ReadRequest {
        path: path.to_string(),
        offset,
        limit,
        max_bytes: Some(max_bytes),
        structured_output: true,
    });
    let body = serde_json::to_vec(&req).map_err(|e| format!("file view: encoding request: {e}"))?;
    let worker_cap = max_bytes.saturating_add(64 * 1024);
    let result = run_child(
        sandbox,
        &exe,
        &["file-worker".to_string()],
        Some(body),
        worker_cap,
    )
    .await;
    if result.is_error {
        return Err(format!("file view `{path}`: {}", result.content.trim()));
    }
    let parsed: WorkerOutput = serde_json::from_str(&result.content)
        .map_err(|e| format!("file view `{path}`: invalid worker output: {e}"))?;
    if parsed.content.len() > max_bytes {
        return Err(format!(
            "file view `{path}` is {} bytes, over cap {max_bytes}",
            parsed.content.len()
        ));
    }
    Ok(parsed.content)
}

#[cfg(feature = "findings")]
fn id_preview(s: &str) -> &str {
    let cut = s.floor_char_boundary(64);
    &s[..cut]
}
