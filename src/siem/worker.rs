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
use super::{TelemetryBackend, TelemetryError};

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
        Ok(other) => {
            let msg = format!("expected init frame first, got {other:?}");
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
            let msg = format!("malformed init frame: {e}");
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
                return Err(format!("malformed control frame: {e}"));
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
                write_frame(&mut writer, &FromWorker::Capabilities { id, result }).await?;
            }
            ToWorker::Sources { id, backend } => {
                let result = match lookup_backend(&backends, &backend) {
                    Ok(b) => b.sources().await,
                    Err(e) => Err(e),
                };
                write_frame(&mut writer, &FromWorker::Sources { id, result }).await?;
            }
            ToWorker::Query {
                id,
                backend,
                native,
                window,
                limit,
            } => {
                let result = match lookup_backend(&backends, &backend) {
                    Ok(b) => b.query(&native, &window, limit).await,
                    Err(e) => Err(e),
                };
                write_frame(&mut writer, &FromWorker::Query { id, result }).await?;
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
                write_frame(&mut writer, &FromWorker::Latency { id, result }).await?;
            }
            ToWorker::Export { id, backend, rule } => {
                let result = match lookup_backend(&backends, &backend) {
                    Ok(b) => b.export(&rule).await,
                    Err(e) => Err(e),
                };
                write_frame(&mut writer, &FromWorker::Export { id, result }).await?;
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
                write_frame(&mut writer, &FromWorker::ListAlerts { id, result }).await?;
            }
            ToWorker::ListRules { id, backend } => {
                let result = match lookup_backend(&backends, &backend) {
                    Ok(b) => b.list_rules().await,
                    Err(e) => Err(e),
                };
                write_frame(&mut writer, &FromWorker::ListRules { id, result }).await?;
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

pub(crate) async fn write_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    frame: &impl serde::Serialize,
) -> Result<(), String> {
    let mut line =
        serde_json::to_string(frame).map_err(|e| format!("serialize control frame: {e}"))?;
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
