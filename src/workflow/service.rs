//! SQLite owns scheduling. Filesystem notifications only invalidate a prior scan.
use super::program::Application;
use crate::orchestration::RuntimeError;
use std::{future::Future, io, path::Path, time::Duration};

/// Register before reading the first page so a commit between scan and sleep
/// is still visible. The periodic rescan covers lost or unsupported notifications.
pub struct JournalChanges {
    #[cfg(target_os = "linux")]
    fd: Option<tokio::io::unix::AsyncFd<std::os::fd::OwnedFd>>,
}
impl JournalChanges {
    pub fn new(journal: &Path) -> Self {
        #[cfg(target_os = "linux")]
        {
            use rustix::fs::inotify::{self, CreateFlags, WatchFlags};
            let watch = || -> io::Result<_> {
                let fd = inotify::init(CreateFlags::NONBLOCK | CreateFlags::CLOEXEC)?;
                let dir = journal
                    .parent()
                    .filter(|p| !p.as_os_str().is_empty())
                    .unwrap_or(Path::new("."));
                inotify::add_watch(
                    &fd,
                    dir,
                    WatchFlags::MODIFY
                        | WatchFlags::CLOSE_WRITE
                        | WatchFlags::DELETE
                        | WatchFlags::MOVED_TO,
                )?;
                // SAFETY: AsyncFd owns the nonblocking inotify descriptor and
                // it stays open and unchanged until the registration is dropped.
                Ok(unsafe {
                    tokio::io::unix::AsyncFd::register_with_interest(
                        fd,
                        tokio::io::Interest::READABLE,
                    )?
                })
            };
            Self { fd: watch().ok() }
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = journal;
            Self {}
        }
    }

    pub async fn changed(&mut self) {
        #[cfg(target_os = "linux")]
        if let Some(fd) = &self.fd {
            let mut buf = [0u8; 8192];
            let read = fd.async_io(tokio::io::Interest::READABLE, |fd| {
                rustix::io::read(fd, &mut buf[..]).map_err(io::Error::from)
            });
            match tokio::time::timeout(Duration::from_secs(30), read).await {
                Ok(Err(_)) => self.fd = None,
                _ => return,
            }
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

impl Application {
    /// Stop admitting on shutdown or a fatal error. Always settle every
    /// in-flight effect before releasing the journal lease.
    pub async fn serve(
        &self,
        per_workflow: std::num::NonZeroUsize,
        mut changes: JournalChanges,
        shutdown: impl Future<Output = ()>,
    ) -> Result<(), String> {
        use futures_util::{stream::FuturesUnordered, StreamExt};
        let mut work = FuturesUnordered::new();
        let mut active = std::collections::BTreeMap::new();
        let mut cursor = String::new();
        tokio::pin!(shutdown);
        let mut version = None;
        let mut outcome = loop {
            let available = work.len() < self.runtime.max_running().get();
            let next = async {
                let read = self.runtime.wait_for_observer(
                    &cursor,
                    &active,
                    per_workflow,
                    crate::wakeup::timer::sleep_until,
                );
                // Both futures use the FIFO journal mutex. Keep polling the scan
                // while the version read waits, or it can queue behind itself.
                let watch = async {
                    loop {
                        changes.changed().await;
                        let current = self.runtime.data_version().await?;
                        if version.replace(current) != Some(current) {
                            self.runtime.notify_external_change();
                        }
                    }
                };
                tokio::select! {
                    biased;
                    result = read => result,
                    result = watch => result,
                }
            };
            tokio::select! {
                biased;
                () = &mut shutdown => break Ok(()),
                Some((id, result)) = work.next(), if !work.is_empty() => {
                    active.remove(&id);
                    if let Err(e) = result { break Err(e); }
                }
                selected = next, if available => {
                    let (id, name) = match selected {
                        Ok(run) => run,
                        Err(RuntimeError::Journal(e)) if e.is_busy() => {
                            tokio::time::sleep(Duration::from_millis(100)).await;
                            continue;
                        }
                        Err(e) => break Err(e.to_string()),
                    };
                    cursor = name;
                    active.insert(id, cursor.clone());
                    work.push(async move { (id, self.activate(id).await) });
                }
            }
        };
        while let Some((_, result)) = work.next().await {
            outcome = outcome.and(result);
        }
        outcome
    }

    async fn activate(&self, id: i64) -> Result<(), String> {
        let result = self.run_external(id).await;
        match result? {
            Ok(_) => (),
            Err(RuntimeError::Failed(_)) => eprintln!("workflow run {id} failed"),
            Err(
                RuntimeError::Cancelled
                | RuntimeError::Journal(bee_orchestrator::journal::Error::Stale),
            ) => (),
            Err(RuntimeError::Uncertain { sequence, .. }) => {
                eprintln!("workflow run {id} requires reconciliation at sequence {sequence}")
            }
            // Only rescan durable state. A committed claim remains fenced.
            Err(RuntimeError::Journal(e)) if e.is_busy() => {
                eprintln!("workflow run {id}: journal busy, checking committed state");
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            Err(e) => return Err(format!("workflow run {id}: {e}")),
        }
        Ok(())
    }
}
