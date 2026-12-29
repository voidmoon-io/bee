//! One operator-owned execution plan per external journal, one scope per activation.
use super::program::Application;
use crate::{
    orchestration::{Progress, RuntimeError},
    tools::ToolRegistry,
    Sandbox,
};
#[cfg(feature = "enforce")]
use bee_orchestrator::journal::Usage;
use std::{path::Path, time::Duration};

pub(super) struct External {
    tools: Vec<String>,
    pub fingerprint: Option<String>,
    timeout: Option<Duration>,
    #[cfg(feature = "enforce")]
    kernel: Option<std::sync::Arc<Kernel>>,
}
#[cfg(feature = "enforce")]
struct Kernel {
    supervisor: crate::supervisor::Supervisor,
    plan: bee_userspace::EnforcementPlan,
    cwd: std::path::PathBuf,
}

impl External {
    pub fn prepare(
        state: &Path,
        tools: Vec<String>,
        policy: Option<bee_core::Policy>,
        seconds: u32,
    ) -> Result<Self, String> {
        let Some(policy) = policy else {
            return Ok(Self {
                tools,
                timeout: None,
                fingerprint: None,
                #[cfg(feature = "enforce")]
                kernel: None,
            });
        };
        let limits = &policy.limits;
        if policy.mode != bee_core::Mode::Enforce
            || limits.cpu_max.is_none()
            || limits.pids_max.is_none()
            || limits.memory_max.is_none()
            || seconds == 0
        {
            return Err("workflow enforcement requires enforce mode, positive activation timeout and [policy.limits] cpu_max, memory_max and pids_max".into());
        }
        if policy.http.is_some()
            || policy.siem.is_some()
            || policy.wire.is_some()
            || policy.honeytoken.is_some()
        {
            return Err(
                "external workflows do not support HTTP, SIEM, Wire or honeytoken scopes".into(),
            );
        }
        if !policy.denies_unmatched_writes() {
            return Err("workflow policy must deny unmatched writes".into());
        }
        #[cfg(not(feature = "enforce"))]
        {
            let _ = state;
            Err("workflow --policy requires a build with --features enforce".into())
        }
        #[cfg(feature = "enforce")]
        {
            use bee_core::FsPrimitive;
            use sha2::{Digest, Sha256};
            use std::os::unix::ffi::OsStrExt;
            let cwd = std::env::current_dir()
                .and_then(|d| d.canonicalize())
                .map_err(|e| e.to_string())?;
            let resolver =
                bee_userspace::SystemResolver::with_root(&cwd).map_err(|e| e.to_string())?;
            let compiled = policy.compile(&resolver).map_err(|e| e.to_string())?;
            let state = state.canonicalize().map_err(|e| e.to_string())?;
            for rule in &compiled.fs {
                let (prefix, mode) = match rule {
                    FsPrimitive::Prefix { path, mode, .. } => {
                        (Some(Path::new(std::ffi::OsStr::from_bytes(path))), mode)
                    }
                    FsPrimitive::Postfix { mode, .. }
                    | FsPrimitive::Segment { mode, .. }
                    | FsPrimitive::BoundedStar { mode, .. } => (None, mode),
                };
                if mode.contains(bee_core::Access::Write.to_bits()) {
                    let path = prefix
                        .ok_or("workflow write grants must use explicit directory or file paths")?;
                    for private in [state.as_path(), Path::new("/sys/fs/cgroup")] {
                        if path.starts_with(private) || private.starts_with(path) {
                            return Err(format!(
                                "workflow write grant overlaps protected path {}",
                                private.display()
                            ));
                        }
                    }
                }
            }
            let compiled = crate::tools::exec::tool_scope(compiled)?;
            let plan = bee_userspace::EnforcementPlan::prepare(
                &compiled,
                bee_userspace::ScopeMode::Enforce,
            )
            .map_err(|e| e.to_string())?;
            let mut binding =
                serde_json::to_vec(&(&policy, &cwd, &state, seconds)).map_err(|e| e.to_string())?;
            // Preserve the default binding for existing installations while
            // pinning an explicitly selected cgroup hierarchy across restarts.
            if std::env::var_os(bee_userspace::cgroup::PARENT_CGROUP_ENV)
                .is_some_and(|v| !v.is_empty())
            {
                binding.extend_from_slice(
                    bee_userspace::cgroup::resolve_default_parent()
                        .as_os_str()
                        .as_bytes(),
                );
            }
            let digest = Sha256::digest(binding);
            let supervisor = crate::supervisor::Supervisor::start()?;
            let kernel = Kernel {
                supervisor,
                plan,
                cwd,
            };
            // Refuse unavailable controllers before deploying or acknowledging readiness.
            kernel.sandbox(0)?.teardown()?;
            Ok(Self {
                tools,
                fingerprint: Some(format!("{digest:x}")),
                timeout: Some(Duration::from_secs(seconds.into())),
                kernel: Some(std::sync::Arc::new(kernel)),
            })
        }
    }
    #[cfg(feature = "enforce")]
    pub fn recover(&self, db: &mut bee_orchestrator::journal::Journal) -> Result<(), String> {
        use bee_userspace::cgroup;
        if self.kernel.is_none() {
            return Ok(());
        }
        let boot = boot_id()?;
        for a in db.open_activations().map_err(|e| e.to_string())? {
            let name = format!("workflow-{}-{}", a.pid, a.run);
            let path = cgroup::resolve_default_parent().join(name);
            let live = boot == a.boot
                && path.try_exists().map_err(|e| e.to_string())?
                && cgroup::cgroup_id(&path).map_err(|e| e.to_string())? == a.cgroup;
            if live {
                // The journal lease excludes a live owner. A PID can be reused
                // even on this boot. Only reclaim the recorded cgroup identity.
                if !a.accounted {
                    let mut counters = usage(&path)?;
                    let now = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_millis() as i64;
                    counters.elapsed_ms = now.saturating_sub(a.started).max(0);
                    db.account(a.run, a.cgroup, counters)
                        .map_err(|e| e.to_string())?;
                } else {
                    cgroup::kill_scope_cgroup(&path).map_err(|e| e.to_string())?;
                }
                crate::tools::exec::remove_cgroup_tree(&path).map_err(|e| e.to_string())?;
            }
            db.close_activation(a.run, a.cgroup, !live && !a.accounted)
                .map_err(|e| e.to_string())?;
        }
        Ok(())
    }
    pub fn registry(&self) -> Result<ToolRegistry, String> {
        let mut registry = ToolRegistry::new();
        for name in &self.tools {
            registry.register(name).map_err(|e| e.to_string())?;
        }
        Ok(registry)
    }
    async fn sandbox(&self, _id: i64) -> Result<Sandbox, String> {
        #[cfg(feature = "enforce")]
        if let Some(kernel) = &self.kernel {
            let kernel = kernel.clone();
            return tokio::task::spawn_blocking(move || kernel.sandbox(_id))
                .await
                .map_err(|e| e.to_string())?;
        }
        Ok(Sandbox::host(vec![]))
    }
}

#[cfg(feature = "enforce")]
impl Kernel {
    fn sandbox(&self, id: i64) -> Result<Sandbox, String> {
        let name = format!("workflow-{}-{id}", std::process::id());
        let scope = self
            .supervisor
            .create_scope(&name, &name, None, &self.plan)?;
        let mut sandbox = Sandbox::enforced(scope, vec![]);
        sandbox.set_policy_root(Some(self.cwd.clone()));
        sandbox.set_cwd(Some(self.cwd.clone()));
        Ok(sandbox)
    }
}

#[cfg(feature = "enforce")]
fn boot_id() -> Result<String, String> {
    std::fs::read_to_string("/proc/sys/kernel/random/boot_id").map_err(|e| e.to_string())
}

#[cfg(feature = "enforce")]
fn usage(path: &Path) -> Result<Usage, String> {
    // Freeze the totals before reading them. Keep BPF enforcement attached
    // until the entire cgroup, including detached descendants, is empty.
    bee_userspace::cgroup::kill_scope_cgroup(path).map_err(|e| e.to_string())?;
    let read =
        |file: &str| std::fs::read_to_string(path.join(file)).map_err(|e| format!("{file}: {e}"));
    let counter = |file: &str, key: &str| -> Result<i64, String> {
        read(file)?
            .lines()
            .find_map(|line| {
                let (name, value) = line.split_once(' ')?;
                if name == key {
                    value.parse().ok()
                } else {
                    None
                }
            })
            .ok_or_else(|| format!("missing {key} in {file}"))
    };
    Ok(Usage {
        cpu_usec: counter("cpu.stat", "usage_usec")?,
        oom_kills: counter("memory.events", "oom_kill")?,
        pid_denials: counter("pids.events", "max")?,
        memory_peak: read("memory.peak")?
            .trim()
            .parse()
            .map_err(|_| "invalid memory.peak")?,
        pids_peak: read("pids.peak")
            .ok()
            .and_then(|v| v.trim().parse().ok())
            .unwrap_or_default(),
        ..Default::default()
    })
}

impl Application {
    pub(super) async fn run_external(
        &self,
        id: i64,
    ) -> Result<Result<Progress, RuntimeError>, String> {
        let external = self
            .external
            .as_ref()
            .ok_or("missing external execution plan")?;
        let registry = external.registry()?;
        let mut sandbox = external.sandbox(id).await?;
        #[cfg(feature = "enforce")]
        if let Some(scope) = sandbox.scope_handle() {
            if let Err(error) = self
                .runtime
                .begin_activation(id, boot_id()?, scope.cgroup_id)
                .await
            {
                return Ok(Err(error));
            }
        }
        #[cfg(feature = "enforce")]
        let started = std::time::Instant::now();
        let run = self.run_observer(id, &registry, &mut sandbox, &[], 30);
        let outcome = match external.timeout {
            Some(limit) => tokio::time::timeout(limit, run).await.ok(),
            None => Some(run.await),
        };
        registry.deps().jobs.shutdown().await;
        #[cfg(feature = "enforce")]
        if let Some(scope) = sandbox.scope_handle() {
            let cgroup = scope.cgroup_id;
            let path = scope.path.clone();
            let mut counters = tokio::task::spawn_blocking(move || usage(&path))
                .await
                .map_err(|e| e.to_string())??;
            counters.elapsed_ms = started.elapsed().as_millis() as i64;
            counters.timed_out = outcome.is_none();
            // Keep the kernel counters available until their receipt commits.
            self.runtime
                .account(id, cgroup, counters)
                .await
                .map_err(|e| e.to_string())?;
            tokio::task::spawn_blocking(move || sandbox.teardown())
                .await
                .map_err(|e| e.to_string())??;
            self.runtime
                .close_activation(id, cgroup)
                .await
                .map_err(|e| e.to_string())?;
        }
        match outcome {
            Some(result) => result,
            None => self.expire(id).await,
        }
    }

    async fn expire(&self, id: i64) -> Result<Result<Progress, RuntimeError>, String> {
        // Do not claim that a timed-out tool had no effect. Preserve its fence.
        match self.runtime.cancel(id).await {
            Ok(()) => Ok(Err(RuntimeError::Cancelled)),
            Err(RuntimeError::Journal(bee_orchestrator::journal::Error::Uncertain)) => {
                let state = self.runtime.inspect(id).await.map_err(|e| e.to_string())?;
                Ok(Err(RuntimeError::Uncertain {
                    run: id,
                    sequence: state.sequence(),
                    detail: "activation timed out".into(),
                }))
            }
            // The final SQLite commit may have won the race with the timer.
            Err(RuntimeError::Journal(bee_orchestrator::journal::Error::InvalidControl)) => {
                use bee_orchestrator::Effect;
                let state = self.runtime.inspect(id).await.map_err(|e| e.to_string())?;
                Ok(match state.effect().map_err(|e| e.to_string())? {
                    Effect::Complete(value) => Ok(Progress::Complete(value.clone())),
                    Effect::Failed(reason) => Err(RuntimeError::Failed(reason.clone())),
                    Effect::Cancelled => Err(RuntimeError::Cancelled),
                    _ => return Err(format!("cannot expire active workflow {id}")),
                })
            }
            Err(e) => Ok(Err(e)),
        }
    }
}
