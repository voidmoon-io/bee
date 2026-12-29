//! A trusted application program owns a private journal and an execution lease.
//! The registry and sandbox are borrowed only after submission grants expire.
use super::{storage, WorkflowStore};
use crate::{
    hooks::LoopHook,
    orchestration::{Progress, Runtime},
    tools::ToolRegistry,
    Sandbox,
};
pub use bee_orchestrator::subscriptions::program::{Input, Page, Program};
use std::{fs::File, path::PathBuf};

struct SessionHost<'a> {
    registry: &'a ToolRegistry,
    sandbox: &'a mut Sandbox,
    hooks: &'a [Box<dyn LoopHook>],
    timeout_secs: u64,
}

pub struct Application {
    pub(super) external: Option<super::external::External>,
    pub runtime: Runtime,
    boundaries: Vec<bee_orchestrator::subscriptions::control::Boundary>,
    pub has_observers: bool,
    tools: Vec<String>,
    #[cfg(feature = "durable-sessions")]
    pub(crate) inherited: Option<std::sync::Arc<Program>>,
    _lease: File,
}

impl Application {
    pub fn open(
        root: PathBuf,
        program: Program,
        session: Option<&str>,
        existing: bool,
    ) -> Result<Self, String> {
        let store = WorkflowStore::open(root).map_err(|e| e.to_string())?;
        Self::install(store, program, session, existing, None)
    }

    pub fn dispatch(
        root: PathBuf,
        program: Program,
        tools: Vec<String>,
        policy: Option<bee_core::Policy>,
        seconds: u32,
    ) -> Result<Self, String> {
        let store = WorkflowStore::open(root).map_err(|e| e.to_string())?;
        let external = super::external::External::prepare(store.root(), tools, policy, seconds)?;
        Self::install(store, program, None, false, Some(external))
    }

    fn install(
        store: WorkflowStore,
        program: Program,
        session: Option<&str>,
        existing: bool,
        external: Option<super::external::External>,
    ) -> Result<Self, String> {
        let version = program.version.unwrap_or(1);
        let migrate_from = program.migrate_from;
        #[cfg(feature = "durable-sessions")]
        let inherited = program.controllers().map(std::sync::Arc::new);
        let (boundaries, routes) = program.bind(session)?;
        fn collect_tools(w: &bee_orchestrator::Workflow, tools: &mut Vec<String>) {
            tools.extend(
                w.tools
                    .iter()
                    .filter(|t| t.as_str() != bee_orchestrator::SLEEP_UNTIL)
                    .cloned(),
            );
            for child in w.children.values() {
                collect_tools(child, tools);
            }
        }
        let storage::Session {
            mut journal,
            _lease,
        } = store
            .subscriptions(session.is_some(), existing)
            .map_err(|e| e.to_string())?;
        let pending = journal.pending_definitions().map_err(|e| e.to_string())?;
        let mut tools = Vec::new();
        for route in routes.iter().chain(&pending) {
            collect_tools(&route.workflow, &mut tools);
            if let Some(w) = route
                .recovery
                .as_ref()
                .and_then(|p| p.compensation.as_ref())
            {
                collect_tools(w, &mut tools);
            }
        }
        tools.sort_unstable();
        tools.dedup();
        if let Some(plan) = &external {
            Self::validate_tools(&tools, &plan.registry()?)?;
        }
        journal
            .deploy_with_executor(
                &routes,
                existing,
                version,
                migrate_from,
                external.as_ref().and_then(|p| p.fingerprint.as_deref()),
            )
            .map_err(|e| e.to_string())?;
        #[cfg(feature = "enforce")]
        if let Some(plan) = &external {
            plan.recover(&mut journal)?;
        }
        Ok(Self {
            external,
            has_observers: routes.len() > boundaries.len()
                || pending.iter().any(|r| !r.topic.starts_with("before::")),
            runtime: Runtime::new(journal, routes),
            #[cfg(feature = "durable-sessions")]
            inherited,
            boundaries,
            tools,
            _lease,
        })
    }

    pub fn controls(&self, boundary: bee_orchestrator::subscriptions::control::Boundary) -> bool {
        self.boundaries.contains(&boundary)
    }

    pub fn check_tools(&self, registry: &ToolRegistry) -> Result<(), String> {
        Self::validate_tools(&self.tools, registry)
    }

    fn validate_tools(tools: &[String], registry: &ToolRegistry) -> Result<(), String> {
        for name in tools {
            if !registry.is_codemode_callable(name)
                || registry.is_script_tool(name)
                || registry.is_vbash_tool(name)
            {
                return Err(format!(
                    "workflow requires unavailable or ineligible tool {name:?}"
                ));
            }
        }
        Ok(())
    }

    pub(super) async fn run_observer(
        &self,
        id: i64,
        registry: &ToolRegistry,
        sandbox: &mut Sandbox,
        hooks: &[Box<dyn LoopHook>],
        timeout_secs: u64,
    ) -> Result<Result<Progress, crate::orchestration::RuntimeError>, String> {
        let result = self
            .runtime
            .run(id, registry, sandbox, hooks, timeout_secs)
            .await;
        sandbox.settle().await;
        sandbox.check_cleanup()?;
        Ok(result)
    }

    /// Drain the durable queue once, in admission order. A failed or uncertain
    /// run cannot starve unrelated subscriptions. Never retry a claimed mutation.
    pub async fn drain(
        &self,
        registry: &ToolRegistry,
        sandbox: &mut Sandbox,
        hooks: &[Box<dyn LoopHook>],
        timeout_secs: u64,
        emit: impl FnMut(i64, Progress),
    ) -> Result<(), String> {
        self.check_tools(registry)?;
        if self.external.is_some() {
            return Err("external workflows require their pinned executor".into());
        }
        self.drain_with(
            Some(SessionHost {
                registry,
                sandbox,
                hooks,
                timeout_secs,
            }),
            emit,
        )
        .await
    }
    pub async fn dispatch_ready(&self, emit: impl FnMut(i64, Progress)) -> Result<(), String> {
        self.drain_with(None, emit).await
    }
    async fn drain_with(
        &self,
        mut host: Option<SessionHost<'_>>,
        mut emit: impl FnMut(i64, Progress),
    ) -> Result<(), String> {
        use futures_util::TryStreamExt;
        let mut runs = std::pin::pin!(self.runtime.ready_observers());
        let mut errors = Vec::new();
        while let Some((id, claimed)) = runs.try_next().await.map_err(|e| e.to_string())? {
            if claimed {
                errors.push(format!("run {id} has an uncertain tool claim"));
                continue;
            }
            let result = if let Some(h) = &mut host {
                self.run_observer(id, h.registry, h.sandbox, h.hooks, h.timeout_secs)
                    .await?
            } else {
                self.run_external(id).await?
            };
            match result {
                Ok(progress) => emit(id, progress),
                Err(e) => errors.push(format!("run {id}: {e}")),
            }
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors.join("\n"))
        }
    }
}

/// A trigger accepts one operator-owned wake controller. Only its source is
/// rebound per watched trigger. The trigger spec cannot grant itself authority.
#[derive(Clone)]
pub struct WakeProgram(bee_orchestrator::Subscription);

pub(crate) struct WakeGuard {
    runtime: Runtime,
}

impl WakeProgram {
    pub fn compile(program: Program) -> Result<Self, String> {
        let mut routes = program.bind_wake("trigger")?;
        routes
            .pop()
            .map(Self)
            .ok_or_else(|| "missing wake controller".into())
    }

    pub(crate) fn open(
        program: Option<&Self>,
        store: &crate::trigger::TriggerStore,
        source: &str,
        dry_run: bool,
        required: bool,
    ) -> Result<Option<WakeGuard>, String> {
        let pinned = store.has_program()?;
        if required && !pinned {
            return Err("missing pinned trigger decision journal".into());
        }
        let Some(program) = program else {
            if pinned {
                return Err("trigger state requires its pinned --workflows program".into());
            }
            return Ok(None);
        };
        let mut route = program.0.clone();
        route.source = source.into();
        let routes = vec![route];
        let journal = if dry_run {
            bee_orchestrator::journal::Journal::in_memory().map_err(|e| e.to_string())?
        } else {
            let mut journal = store
                .workflows()
                .trigger_journal(false)
                .map_err(|e| e.to_string())?;
            journal
                .bind_program(&routes, pinned)
                .map_err(|e| e.to_string())?;
            journal
        };
        Ok(Some(WakeGuard {
            runtime: Runtime::new(journal, routes),
        }))
    }
}

impl WakeGuard {
    pub(crate) async fn stop_reason(
        &self,
        source: &str,
        payload: serde_json::Value,
        sandbox: &mut Sandbox,
    ) -> Result<Option<String>, String> {
        use bee_orchestrator::subscriptions::control::{Boundary, Directive};
        use sha2::{Digest, Sha256};
        let id = format!(
            "{:x}",
            Sha256::digest(serde_json::to_vec(&payload).map_err(|e| e.to_string())?)
        );
        let event = bee_orchestrator::Event {
            origin: bee_orchestrator::Origin::Internal,
            source: source.into(),
            topic: Boundary::Wake.topic().into(),
            id,
            payload,
        };
        let decision = self
            .runtime
            .direct(Boundary::Wake, event, false, sandbox)
            .await
            .map_err(|e| e.to_string())?;
        sandbox.check_cleanup()?;
        match decision {
            Directive::Continue {} => Ok(None),
            Directive::Stop { reason } => Ok(Some(reason)),
            _ => Err("invalid wake decision".into()),
        }
    }
}
