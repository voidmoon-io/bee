//! Confined `bee siem-worker` process entry point and stdio RPC loop (MOON-361).
//!
//! Runs inside its own kernel scope (network egress only to configured backend addresses, zero
//! filesystem writes, reduced reads). Receives resolved backend configs + credentials exclusively
//! via [`ToWorker::Init`] over stdin, serves typed queries, and never writes credentials to
//! stdout, stderr, or disk.

use std::collections::BTreeMap;
use std::process::ExitCode;

use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt, BufReader};

use crate::siem_config::SiemBackendKind;

use super::control::{FromWorker, ToWorker, WorkerBackendInit, MAX_CONTROL_LINE_BYTES};
use super::elastic::ElasticBackend;
use super::loki::{LokiBackend, LokiRequestLimits};
use super::{QueryPage, QueryRow, TelemetryBackend, TelemetryError};

/// Longest `raw_line`, or single string field value, a row keeps. A longer one is cut and marked
/// in place.
const MAX_ROW_TEXT_BYTES: usize = 64 * 1024;
/// Largest serialized row. A row still over it after its text is cut loses its parsed fields.
const MAX_ROW_BYTES: usize = 1024 * 1024;
/// Budget for the serialized rows of one query reply: half the control frame, which leaves the
/// envelope ample room. Rows past it are dropped and the page is marked truncated.
const MAX_REPLY_ROWS_BYTES: usize = MAX_CONTROL_LINE_BYTES / 2;
/// Field that replaces a row's parsed fields when the row was too large to keep them.
const TRUNCATED_FIELD: &str = "_truncated";

/// Process entry point for the hidden `bee siem-worker` subcommand.
pub fn run_worker_main() -> ExitCode {
    // Prevent same-uid processes from reading worker memory or environment via /proc.
    let _ = crate::set_non_dumpable();
    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("siem-worker runtime init failed: {e}");
            return ExitCode::from(1);
        }
    };
    let res = rt.block_on(async {
        let stdin = BufReader::new(tokio::io::stdin());
        let stdout = tokio::io::stdout();
        serve_stdio(stdin, stdout).await
    });
    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("siem-worker error: {e}");
            ExitCode::from(1)
        }
    }
}

/// Serve the typed `siem-worker` protocol over an arbitrary async reader/writer pair.
pub async fn serve_stdio<R, W>(mut reader: R, mut writer: W) -> Result<(), String>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let Some(first_line) = read_bounded_line(&mut reader, MAX_CONTROL_LINE_BYTES).await? else {
        return Ok(());
    };
    let init = match serde_json::from_str::<ToWorker>(&first_line) {
        Ok(ToWorker::Init { backends }) => backends,
        Ok(_) => {
            let msg = "expected init frame first".to_string();
            write_frame(
                &mut writer,
                &FromWorker::InitError {
                    detail: msg.clone(),
                },
            )
            .await?;
            return Err(msg);
        }
        Err(e) => {
            // serde_json's error text can quote raw tokens from the input; the init frame carries
            // plaintext SIEM credentials, so report only line and column.
            let msg = format!(
                "malformed init frame at line {} column {}",
                e.line(),
                e.column()
            );
            write_frame(
                &mut writer,
                &FromWorker::InitError {
                    detail: msg.clone(),
                },
            )
            .await?;
            return Err(msg);
        }
    };

    let backends = match build_backends(init) {
        Ok(b) => b,
        Err(detail) => {
            write_frame(
                &mut writer,
                &FromWorker::InitError {
                    detail: detail.clone(),
                },
            )
            .await?;
            return Err(detail);
        }
    };

    let names: Vec<String> = backends.keys().cloned().collect();
    let capabilities = backends
        .iter()
        .map(|(name, backend)| (name.clone(), backend.capabilities()))
        .collect();
    write_frame(
        &mut writer,
        &FromWorker::Ready {
            backends: names,
            capabilities,
        },
    )
    .await?;

    while let Some(line) = read_bounded_line(&mut reader, MAX_CONTROL_LINE_BYTES).await? {
        if line.trim().is_empty() {
            continue;
        }
        let req: ToWorker = match serde_json::from_str(&line) {
            Ok(req) => req,
            Err(e) => {
                // Report only line/column so malformed control frames cannot echo raw input.
                return Err(format!(
                    "malformed control frame at line {} column {}",
                    e.line(),
                    e.column()
                ));
            }
        };
        match req {
            ToWorker::Init { .. } => {
                return Err("duplicate init frame".into());
            }
            ToWorker::Shutdown => {
                write_frame(&mut writer, &FromWorker::ShuttingDown).await?;
                break;
            }
            ToWorker::Capabilities { id, backend } => {
                let result = lookup_backend(&backends, &backend).map(|b| b.capabilities());
                write_reply(&mut writer, FromWorker::Capabilities { id, result }).await?;
            }
            ToWorker::Sources { id, backend } => {
                let result = match lookup_backend(&backends, &backend) {
                    Ok(b) => b.sources().await,
                    Err(e) => Err(e),
                };
                write_reply(&mut writer, FromWorker::Sources { id, result }).await?;
            }
            ToWorker::Query {
                id,
                backend,
                native,
                window,
                limit,
            } => {
                let result = match lookup_backend(&backends, &backend) {
                    Ok(b) => b.query(&native, &window, limit).await.map(cap_query_page),
                    Err(e) => Err(e),
                };
                write_reply(&mut writer, FromWorker::Query { id, result }).await?;
            }
            ToWorker::Latency {
                id,
                backend,
                source,
            } => {
                let result = match lookup_backend(&backends, &backend) {
                    Ok(b) => b.latency(&source).await.map(|d| d.as_secs()),
                    Err(e) => Err(e),
                };
                write_reply(&mut writer, FromWorker::Latency { id, result }).await?;
            }
            ToWorker::Export { id, backend, rule } => {
                let result = match lookup_backend(&backends, &backend) {
                    Ok(b) => b.export(&rule).await,
                    Err(e) => Err(e),
                };
                write_reply(&mut writer, FromWorker::Export { id, result }).await?;
            }
            ToWorker::ListAlerts {
                id,
                backend,
                window,
                limit,
            } => {
                let result = match lookup_backend(&backends, &backend) {
                    Ok(b) => b.list_alerts(window.as_ref(), limit).await,
                    Err(e) => Err(e),
                };
                write_reply(&mut writer, FromWorker::ListAlerts { id, result }).await?;
            }
            ToWorker::ListRules { id, backend } => {
                let result = match lookup_backend(&backends, &backend) {
                    Ok(b) => b.list_rules().await,
                    Err(e) => Err(e),
                };
                write_reply(&mut writer, FromWorker::ListRules { id, result }).await?;
            }
        }
    }

    Ok(())
}

fn build_backends(
    inits: Vec<WorkerBackendInit>,
) -> Result<BTreeMap<String, Box<dyn TelemetryBackend>>, String> {
    let mut map: BTreeMap<String, Box<dyn TelemetryBackend>> = BTreeMap::new();
    for init in inits {
        let limits = Some(LokiRequestLimits {
            max_window_secs: init.max_window_secs,
            max_rows: init.max_rows,
        });
        let backend: Box<dyn TelemetryBackend> = match init.config.kind {
            SiemBackendKind::Loki => Box::new(LokiBackend::with_field_mappings(
                init.name.clone(),
                init.config,
                init.auth,
                limits,
                init.field_mappings,
            )?),
            SiemBackendKind::Elastic => Box::new(ElasticBackend::new(
                init.name.clone(),
                init.config,
                init.auth,
                limits,
                init.field_mappings,
            )?),
        };
        map.insert(init.name, backend);
    }
    Ok(map)
}

fn lookup_backend<'a>(
    backends: &'a BTreeMap<String, Box<dyn TelemetryBackend>>,
    name: &str,
) -> Result<&'a dyn TelemetryBackend, TelemetryError> {
    backends.get(name).map(|b| b.as_ref()).ok_or_else(|| {
        TelemetryError::policy_refused("backends", format!("unknown backend '{name}'"))
    })
}

/// Bound a query result so its reply fits one control frame. Whoever can write log lines
/// controls how large the rows are, and a reply over [`MAX_CONTROL_LINE_BYTES`] would cost the
/// session its worker. Over-long text is cut and marked in place, rows past the budget are
/// dropped, and either sets `truncated`.
fn cap_query_page(mut page: QueryPage) -> QueryPage {
    let mut cut = false;
    let mut total = 0usize;
    let mut keep = page.rows.len();
    for (idx, row) in page.rows.iter_mut().enumerate() {
        cut |= cap_row(row);
        let size = serialized_len(row);
        if total.saturating_add(size) > MAX_REPLY_ROWS_BYTES {
            keep = idx;
            break;
        }
        total += size;
    }
    if keep < page.rows.len() {
        page.rows.truncate(keep);
        cut = true;
    }
    page.truncated |= cut;
    page
}

/// Cut `row` down to [`MAX_ROW_BYTES`]. Returns whether anything was removed.
fn cap_row(row: &mut QueryRow) -> bool {
    let mut cut = cap_text(&mut row.raw_line);
    for value in row.fields.values_mut() {
        cut |= cap_value(value);
    }
    if serialized_len(row) > MAX_ROW_BYTES {
        row.fields.clear();
        row.fields.insert(
            TRUNCATED_FIELD.into(),
            serde_json::Value::String(format!(
                "siem-worker dropped this row's parsed fields: the row exceeded {MAX_ROW_BYTES} bytes"
            )),
        );
        cut = true;
    }
    cut
}

fn cap_value(value: &mut serde_json::Value) -> bool {
    match value {
        serde_json::Value::String(s) => cap_text(s),
        serde_json::Value::Array(items) => items.iter_mut().fold(false, |c, v| cap_value(v) | c),
        serde_json::Value::Object(map) => map.values_mut().fold(false, |c, v| cap_value(v) | c),
        _ => false,
    }
}

fn cap_text(text: &mut String) -> bool {
    if text.len() <= MAX_ROW_TEXT_BYTES {
        return false;
    }
    let end = text.floor_char_boundary(MAX_ROW_TEXT_BYTES);
    let dropped = text.len() - end;
    text.truncate(end);
    text.push_str(&format!("... [siem-worker truncated {dropped} bytes]"));
    true
}

/// The size of `value` as one JSON document, without building it.
fn serialized_len(value: &impl serde::Serialize) -> usize {
    struct Count(usize);
    impl std::io::Write for Count {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0 = self.0.saturating_add(buf.len());
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut count = Count(0);
    match serde_json::to_writer(&mut count, value) {
        Ok(()) => count.0,
        Err(_) => usize::MAX,
    }
}

/// Write a reply to the harness. One too large for a control frame is replaced by a failure of the
/// same request, so the harness gets an answer it can report instead of a frame it must reject.
async fn write_reply<W: AsyncWrite + Unpin>(
    writer: &mut W,
    reply: FromWorker,
) -> Result<(), String> {
    let line =
        serde_json::to_string(&reply).map_err(|e| format!("serialize control frame: {e}"))?;
    if line.len() > MAX_CONTROL_LINE_BYTES {
        return write_frame(writer, &too_large(reply, line.len())).await;
    }
    write_line(writer, line).await
}

/// The failure that stands in for `reply`, whose serialized form is `size` bytes.
fn too_large(reply: FromWorker, size: usize) -> FromWorker {
    let err = TelemetryError::failed(format!(
        "the backend's result is {size} bytes, over the {MAX_CONTROL_LINE_BYTES}-byte limit for \
         one siem-worker reply; narrow the request"
    ));
    match reply {
        FromWorker::Capabilities { id, .. } => FromWorker::Capabilities {
            id,
            result: Err(err),
        },
        FromWorker::Sources { id, .. } => FromWorker::Sources {
            id,
            result: Err(err),
        },
        FromWorker::Query { id, .. } => FromWorker::Query {
            id,
            result: Err(err),
        },
        FromWorker::Latency { id, .. } => FromWorker::Latency {
            id,
            result: Err(err),
        },
        FromWorker::Export { id, .. } => FromWorker::Export {
            id,
            result: Err(err),
        },
        FromWorker::ListAlerts { id, .. } => FromWorker::ListAlerts {
            id,
            result: Err(err),
        },
        FromWorker::ListRules { id, .. } => FromWorker::ListRules {
            id,
            result: Err(err),
        },
        small @ (FromWorker::Ready { .. }
        | FromWorker::InitError { .. }
        | FromWorker::ShuttingDown) => small,
    }
}

pub(crate) async fn write_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    frame: &impl serde::Serialize,
) -> Result<(), String> {
    let line = serde_json::to_string(frame).map_err(|e| format!("serialize control frame: {e}"))?;
    write_line(writer, line).await
}

async fn write_line<W: AsyncWrite + Unpin>(writer: &mut W, mut line: String) -> Result<(), String> {
    line.push('\n');
    writer
        .write_all(line.as_bytes())
        .await
        .map_err(|e| format!("write control frame: {e}"))?;
    writer
        .flush()
        .await
        .map_err(|e| format!("flush control frame: {e}"))
}

pub(crate) async fn read_bounded_line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
) -> Result<Option<String>, String> {
    let mut buf = Vec::new();
    loop {
        let available = reader
            .fill_buf()
            .await
            .map_err(|e| format!("read control frame: {e}"))?;
        if available.is_empty() {
            if buf.is_empty() {
                return Ok(None);
            }
            break;
        }
        if let Some(nl) = available.iter().position(|&b| b == b'\n') {
            if buf.len() + nl > max_bytes {
                return Err(format!(
                    "control frame exceeds maximum size ({max_bytes} bytes)"
                ));
            }
            buf.extend_from_slice(&available[..nl]);
            reader.consume(nl + 1);
            break;
        }
        if buf.len() + available.len() > max_bytes {
            return Err(format!(
                "control frame exceeds maximum size ({max_bytes} bytes)"
            ));
        }
        buf.extend_from_slice(available);
        let n = available.len();
        reader.consume(n);
    }
    String::from_utf8(buf)
        .map(Some)
        .map_err(|e| format!("control frame is not valid UTF-8: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(line: String, fields: &[(&str, serde_json::Value)]) -> QueryRow {
        QueryRow {
            source: "tetragon.process".into(),
            timestamp: "2026-12-09T12:05:00Z".into(),
            fields: fields
                .iter()
                .map(|(k, v)| ((*k).to_string(), v.clone()))
                .collect(),
            raw_line: line,
        }
    }

    fn page(rows: Vec<QueryRow>) -> QueryPage {
        QueryPage {
            rows,
            truncated: false,
            bytes_scanned: 0,
        }
    }

    #[test]
    fn a_small_page_is_returned_unchanged() {
        let original = page(vec![row(
            r#"{"binary":"/bin/cat"}"#.into(),
            &[("binary", serde_json::json!("/bin/cat"))],
        )]);
        assert_eq!(cap_query_page(original.clone()), original);
    }

    #[test]
    fn over_long_text_is_cut_and_marked_on_a_char_boundary() {
        // The cut point falls inside a two-byte character.
        let long = format!("a{}", "é".repeat(MAX_ROW_TEXT_BYTES));
        let capped = cap_query_page(page(vec![row(
            long.clone(),
            &[("msg", serde_json::json!({ "nested": [long] }))],
        )]));
        assert!(capped.truncated);
        let kept = &capped.rows[0];
        assert!(kept.raw_line.len() < MAX_ROW_TEXT_BYTES + 64);
        assert!(kept.raw_line.contains("[siem-worker truncated"));
        let nested = kept.fields["msg"]["nested"][0].as_str().unwrap();
        assert!(nested.len() < MAX_ROW_TEXT_BYTES + 64);
        assert!(nested.ends_with("bytes]"));
    }

    #[test]
    fn a_row_with_too_many_fields_keeps_its_line_and_loses_the_fields() {
        let value = serde_json::json!("v".repeat(MAX_ROW_TEXT_BYTES));
        let names: Vec<String> = (0..32).map(|i| format!("f{i}")).collect();
        let fields: Vec<(&str, serde_json::Value)> =
            names.iter().map(|n| (n.as_str(), value.clone())).collect();
        let capped = cap_query_page(page(vec![row("short line".into(), &fields)]));
        assert!(capped.truncated);
        assert_eq!(capped.rows[0].raw_line, "short line");
        assert_eq!(capped.rows[0].fields.len(), 1);
        assert!(capped.rows[0].fields.contains_key(TRUNCATED_FIELD));
        assert!(serialized_len(&capped.rows[0]) <= MAX_ROW_BYTES);
    }

    #[test]
    fn a_page_of_maximal_rows_still_fits_one_control_frame() {
        // Rows of the largest lines Loki accepts by default, more of them than the budget holds.
        let line = "x".repeat(256 * 1024);
        let rows = (0..128)
            .map(|_| row(line.clone(), &[("msg", serde_json::json!(line))]))
            .collect();
        let capped = cap_query_page(page(rows));
        assert!(capped.truncated);
        assert!(!capped.rows.is_empty());
        assert!(capped.rows.len() < 128, "rows past the budget are dropped");
        let reply = FromWorker::Query {
            id: 1,
            result: Ok(capped),
        };
        assert!(serialized_len(&reply) <= MAX_CONTROL_LINE_BYTES);
    }

    #[tokio::test]
    async fn an_oversized_reply_becomes_a_failure_for_the_same_request() {
        let rule = crate::siem::DeployedRule {
            id: "r".into(),
            name: "n".repeat(MAX_CONTROL_LINE_BYTES + 1),
            group: None,
            severity: None,
            expr: None,
            labels: BTreeMap::new(),
            annotations: BTreeMap::new(),
            enabled: true,
        };
        let mut out = Vec::new();
        write_reply(
            &mut out,
            FromWorker::ListRules {
                id: 7,
                result: Ok(vec![rule]),
            },
        )
        .await
        .unwrap();
        assert!(
            out.len() < 4096,
            "the frame must be small: {} bytes",
            out.len()
        );
        let line = String::from_utf8(out).unwrap();
        match serde_json::from_str::<FromWorker>(line.trim_end()).unwrap() {
            FromWorker::ListRules {
                id: 7,
                result: Err(TelemetryError::Failed { reason }),
            } => assert!(reason.contains("over the"), "{reason}"),
            other => panic!("unexpected reply {other:?}"),
        }
    }
}
