//! Harness-owned tool receipts. A receipt proves what a tool returned, not that a claim is true.

use std::collections::BTreeSet;
use std::ffi::CString;
use std::io;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::findings::storage::Storage;
use crate::provider::ToolCall;
use crate::session::durable::{Attempt, ReceiptPublication, SessionId};
use crate::tools::ToolResult;

pub use crate::session::durable::MAX_RECEIPT_BYTES;
static NEXT_SEQUENCE: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Receipt {
    pub schema_version: u32,
    pub session_id: String,
    pub sequence: u64,
    pub observed_at: String,
    pub call_id: String,
    pub tool: String,
    pub arguments: serde_json::Value,
    pub result: ToolResult,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attempt: Option<Attempt>,
    /// RFC-3339 UTC timestamp when the tool call started (MOON-363).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_at: Option<String>,
    /// RFC-3339 UTC timestamp when the tool call finished (MOON-363).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ended_at: Option<String>,
    /// Hostname where bee ran the action (MOON-363).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    /// Harness-generated opaque correlation marker for this call (MOON-363).
    /// Readable by the model; never chosen by the model.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub marker: Option<String>,
}

/// Optional timing and correlation metadata recorded alongside a [`Receipt`] (MOON-363).
#[derive(Debug, Clone, Default)]
pub struct ReceiptMeta {
    pub started_at: Option<String>,
    pub ended_at: Option<String>,
    pub host: Option<String>,
    pub marker: Option<String>,
}

/// The call metadata a history query can return without exposing the result body.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReceiptSummary {
    pub id: String,
    pub sequence: u64,
    pub observed_at: String,
    pub call_id: String,
    pub tool: String,
    pub arguments: serde_json::Value,
    pub is_error: bool,
    pub truncated: bool,
    pub original_len: Option<usize>,
    pub result_bytes: usize,
}

/// Bounded filters for [`EvidenceStore::history`]. Results are newest first.
#[derive(Debug, Clone, Default)]
pub struct ReceiptFilter {
    pub call_id: Option<String>,
    pub tool: Option<String>,
    /// Case-insensitive substring over the call id, tool and serialized arguments. Result bodies
    /// are deliberately not searched here; fetch one receipt and use its bounded `grep` view.
    pub search: Option<String>,
    /// Return entries with a sequence strictly below this pagination cursor.
    pub before: Option<u64>,
    /// Zero selects the store default; the store clamps every page to a bounded size.
    pub limit: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReceiptPage {
    pub calls: Vec<ReceiptSummary>,
    /// Pass as `before` for the next older page, or `None` when there are no more matching calls.
    pub next_before: Option<u64>,
    /// Matching calls before pagination.
    pub total: usize,
}

#[derive(Debug, Clone)]
pub struct EvidenceStore {
    root: PathBuf,
    session_id: String,
    /// Durable only: receipt IDs the session store committed. A file on disk is not provenance;
    /// the sandbox may be able to write there, so a durable citation must name a committed ID.
    committed: Option<Arc<Mutex<BTreeSet<String>>>>,
    /// Session-local call metadata, shared by clones. This never goes into the model's context;
    /// `receipt_get` projects bounded pages from it on demand.
    history: Arc<Mutex<Vec<ReceiptSummary>>>,
}

impl EvidenceStore {
    /// Reattach only using the identity loaded from the owned durable session store.
    pub fn for_session(root: impl Into<PathBuf>, session: &SessionId) -> io::Result<Self> {
        if session.0.is_empty() || session.0.len() > 256 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid session identity",
            ));
        }
        Ok(Self {
            root: root.into(),
            session_id: session.0.clone(),
            committed: Some(Arc::default()),
            history: Arc::default(),
        })
    }

    /// Durable only: these IDs were committed by the owned session store and may be cited. The
    /// session driver calls this; a caller driving the store directly vouches for the same.
    pub fn admit_committed<'a>(&self, ids: impl IntoIterator<Item = &'a String>) {
        if let Some(committed) = &self.committed {
            let mut committed = committed.lock().expect("committed receipts lock");
            committed.extend(ids.into_iter().cloned());
        }
    }

    /// Durable only: an ID evicted from the bounded committed set is no longer citable.
    #[cfg(feature = "durable-sessions")]
    pub(crate) fn forget_committed(&self, id: &str) {
        if let Some(committed) = &self.committed {
            committed
                .lock()
                .expect("committed receipts lock")
                .remove(id);
        }
        self.history
            .lock()
            .expect("receipt history lock")
            .retain(|entry| entry.id != id);
    }

    pub fn session_id(&self) -> &str {
        &self.session_id
    }

    pub fn new(root: impl Into<PathBuf>, run_id: &str) -> Self {
        Self {
            root: root.into(),
            session_id: format!(
                "{run_id}:{}:{}:{}",
                std::process::id(),
                time::OffsetDateTime::now_utc().unix_timestamp_nanos(),
                NEXT_SEQUENCE.fetch_add(1, Ordering::Relaxed)
            ),
            committed: None,
            history: Arc::default(),
        }
    }

    pub fn record(&self, call: &ToolCall, result: &ToolResult) -> io::Result<String> {
        self.record_with_meta(call, result, ReceiptMeta::default())
    }

    pub fn record_with_meta(
        &self,
        call: &ToolCall,
        result: &ToolResult,
        meta: ReceiptMeta,
    ) -> io::Result<String> {
        let receipt = Receipt {
            schema_version: 1,
            session_id: self.session_id.clone(),
            sequence: NEXT_SEQUENCE.fetch_add(1, Ordering::Relaxed),
            observed_at: time::OffsetDateTime::now_utc().to_string(),
            call_id: call.id.clone(),
            tool: call.name.clone(),
            arguments: call.arguments.clone(),
            result: result.clone(),
            attempt: None,
            started_at: meta.started_at,
            ended_at: meta.ended_at,
            host: meta.host,
            marker: meta.marker,
        };
        let bytes = serde_json::to_vec(&receipt)?;
        if bytes.len() > MAX_RECEIPT_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "receipt exceeds size limit",
            ));
        }
        let id = format!("sha256:{:x}", Sha256::digest(&bytes));
        Storage::open(&self.root)?.publish_blob(&filename(&id)?, &bytes)?;
        // A durable receipt becomes visible to the session only when its journal commits the id;
        // `publish`/`admit_committed` index it there instead.
        if self.committed.is_none() {
            self.index_receipt(id.clone(), &receipt);
        }
        Ok(id)
    }

    /// Pure preparation: persist these exact bytes with the result before publishing them.
    pub fn prepare(
        &self,
        attempt: &Attempt,
        call: &ToolCall,
        result: &ToolResult,
        observed_at: String,
    ) -> io::Result<ReceiptPublication> {
        if attempt.session.0 != self.session_id
            || attempt.number == 0
            || result.receipt_id.is_some()
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid receipt provenance",
            ));
        }
        let receipt = Receipt {
            schema_version: 2,
            session_id: self.session_id.clone(),
            sequence: attempt.operation.0,
            observed_at,
            call_id: call.id.clone(),
            tool: call.name.clone(),
            arguments: call.arguments.clone(),
            result: result.clone(),
            attempt: Some(attempt.clone()),
            started_at: None,
            ended_at: None,
            host: None,
            marker: None,
        };
        let bytes = serde_json::to_string(&receipt)?;
        let publication = ReceiptPublication {
            id: format!("sha256:{:x}", Sha256::digest(bytes.as_bytes())),
            bytes,
        };
        self.validate_prepared(&publication, attempt)?;
        Ok(publication)
    }

    pub fn validate_prepared(
        &self,
        publication: &ReceiptPublication,
        attempt: &Attempt,
    ) -> io::Result<Receipt> {
        let receipt = decode(&publication.id, publication.bytes.as_bytes())?;
        if receipt.session_id != self.session_id || receipt.attempt.as_ref() != Some(attempt) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "receipt belongs to a different session or attempt",
            ));
        }
        Ok(receipt)
    }

    /// Idempotently publish committed bytes; a conflicting existing blob is never overwritten.
    pub fn publish(&self, publication: &ReceiptPublication, attempt: &Attempt) -> io::Result<()> {
        self.validate_prepared(publication, attempt)?;
        Storage::open(&self.root)?
            .publish_blob(&filename(&publication.id)?, publication.bytes.as_bytes())?;
        let receipt = self.validate_prepared(publication, attempt)?;
        self.index_receipt(publication.id.clone(), &receipt);
        Ok(())
    }

    /// Delivery checks disk even after publication was acknowledged in an earlier activation.
    pub fn validate_published(
        &self,
        publication: &ReceiptPublication,
        attempt: &Attempt,
    ) -> io::Result<Receipt> {
        let receipt = self.validate_prepared(publication, attempt)?;
        let bytes = Storage::open(&self.root)?
            .read_blob(&filename(&publication.id)?, MAX_RECEIPT_BYTES as u64)?;
        if bytes != publication.bytes.as_bytes() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "published receipt differs from committed bytes",
            ));
        }
        Ok(receipt)
    }

    pub fn get(&self, id: &str) -> io::Result<Receipt> {
        let name = filename(id)?;
        let bytes = Storage::open(&self.root)?.read_blob(&name, MAX_RECEIPT_BYTES as u64)?;
        decode(id, &bytes)
    }

    fn index_receipt(&self, id: String, receipt: &Receipt) {
        if receipt.session_id != self.session_id {
            return;
        }
        let mut history = self.history.lock().expect("receipt history lock");
        if history.iter().any(|entry| entry.id == id) {
            return;
        }
        let attachments: usize = receipt
            .result
            .attachments
            .iter()
            .map(|attachment| attachment.byte_len)
            .sum();
        history.push(ReceiptSummary {
            id,
            sequence: receipt.sequence,
            observed_at: receipt.observed_at.clone(),
            call_id: receipt.call_id.clone(),
            tool: receipt.tool.clone(),
            arguments: receipt.arguments.clone(),
            is_error: receipt.result.is_error,
            truncated: receipt.result.truncated,
            original_len: receipt.result.original_len,
            result_bytes: receipt.result.content.len().saturating_add(attachments),
        });
    }

    /// Rebuild only the metadata of newly committed durable receipts. This runs on demand from the
    /// blocking `receipt_get` call, never while a durable session is being opened.
    fn backfill_committed(&self) {
        let Some(committed) = &self.committed else {
            return;
        };
        let committed: Vec<String> = committed
            .lock()
            .expect("committed receipts lock")
            .iter()
            .cloned()
            .collect();
        let indexed: BTreeSet<String> = self
            .history
            .lock()
            .expect("receipt history lock")
            .iter()
            .map(|entry| entry.id.clone())
            .collect();
        for id in committed.into_iter().filter(|id| !indexed.contains(id)) {
            if let Ok(receipt) = self.get(&id) {
                self.index_receipt(id, &receipt);
            }
        }
    }

    /// Search this session's call history without putting the history itself into the conversation.
    /// Pages are newest first and carry no result bodies; the returned receipt id selects a bounded
    /// result view through `receipt_get`.
    pub fn history(&self, filter: ReceiptFilter) -> ReceiptPage {
        self.backfill_committed();
        let search = filter.search.as_deref().map(str::to_lowercase);
        let mut entries: Vec<ReceiptSummary> = self
            .history
            .lock()
            .expect("receipt history lock")
            .iter()
            .filter(|entry| {
                filter
                    .call_id
                    .as_ref()
                    .is_none_or(|call_id| &entry.call_id == call_id)
                    && filter.tool.as_ref().is_none_or(|tool| &entry.tool == tool)
                    && filter.before.is_none_or(|before| entry.sequence < before)
                    && search.as_ref().is_none_or(|needle| {
                        let needle = needle.as_str();
                        entry.call_id.to_lowercase().contains(needle)
                            || entry.tool.to_lowercase().contains(needle)
                            || entry.arguments.to_string().to_lowercase().contains(needle)
                    })
            })
            .cloned()
            .collect();
        entries.sort_by_key(|entry| std::cmp::Reverse(entry.sequence));
        let total = entries.len();
        let limit = if filter.limit == 0 {
            20
        } else {
            filter.limit.clamp(1, 100)
        };
        let has_more = entries.len() > limit;
        entries.truncate(limit);
        let next_before = has_more.then(|| entries.last().map_or(0, |entry| entry.sequence));
        ReceiptPage {
            calls: entries,
            next_before,
            total,
        }
    }

    pub fn validate_citations(&self, ids: &[String]) -> io::Result<()> {
        if ids.len() > 20 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "at most 20 evidence references are allowed",
            ));
        }
        for id in ids {
            let receipt = self.get(id)?;
            if receipt.session_id != self.session_id {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "evidence belongs to a different session",
                ));
            }
            let Some(committed) = &self.committed else {
                continue;
            };
            // The ID is the digest of the bytes, so a committed ID pins exactly what was observed.
            let known = committed
                .lock()
                .map_err(|_| io::Error::other("committed receipts lock poisoned"))?
                .contains(id);
            if !known || receipt.schema_version != 2 {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "evidence was not committed by this durable session",
                ));
            }
        }
        Ok(())
    }
}

fn decode(id: &str, bytes: &[u8]) -> io::Result<Receipt> {
    filename(id)?;
    if bytes.len() > MAX_RECEIPT_BYTES || format!("sha256:{:x}", Sha256::digest(bytes)) != id {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "receipt size or digest mismatch",
        ));
    }
    let receipt: Receipt = serde_json::from_slice(bytes)?;
    let valid = match (receipt.schema_version, &receipt.attempt) {
        (1, None) => true,
        (2, Some(attempt)) => {
            attempt.session.0 == receipt.session_id
                && attempt.operation.0 == receipt.sequence
                && attempt.number > 0
                && receipt.result.receipt_id.is_none()
        }
        _ => false,
    };
    if !valid {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unsupported receipt version or invalid provenance",
        ));
    }
    Ok(receipt)
}

fn filename(id: &str) -> io::Result<CString> {
    let digest = id
        .strip_prefix("sha256:")
        .filter(|s| {
            s.len() == 64
                && s.bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        })
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid receipt id"))?;
    CString::new(format!("{digest}.json"))
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid receipt filename"))
}
