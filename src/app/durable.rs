//! Explicit operator opt-in. No project file can silently enable transcript retention.
use clap::Args;
use std::path::PathBuf;

#[derive(Args, Debug, Default, Clone)]
pub struct DurableArgs {
    /// Persist the session in this absolute, private directory (requires durable-sessions).
    #[arg(long, requires = "session_id")]
    pub session_dir: Option<PathBuf>,
    /// Explicit trusted PsychoScript subscription program for this durable session.
    #[arg(long, requires = "session_dir")]
    pub workflows: Option<PathBuf>,
    /// Stable session identity; must match the directory on reopen.
    #[arg(long, requires = "session_dir")]
    pub session_id: Option<String>,
    /// Idempotency key for a headless submission; repeating it resumes or replays that request.
    #[arg(long, requires = "session_dir", conflicts_with = "resume")]
    pub request_id: Option<String>,
    /// Resume/replay this previously admitted request without submitting new input.
    #[arg(long, requires = "session_dir")]
    pub resume: Option<String>,
    /// Maximum charged tool attempts per durable submission, including unresolved attempts.
    #[arg(long, requires = "session_dir")]
    pub tool_call_limit: Option<u32>,
    /// Keep the process running and sleep through a quota-parked `429 Retry-After` window instead
    /// of exiting with `Parked` for later `--resume`.
    #[arg(long, requires = "session_dir")]
    pub wait_on_park: bool,
}
impl DurableArgs {
    pub fn system_prompt(&self, cfg: &super::config::EffectiveConfig, built: &str) -> String {
        if self.session_dir.is_some() {
            cfg.system
                .clone()
                .unwrap_or_else(super::run::default_system_prompt)
        } else {
            built.to_owned()
        }
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.session_dir.is_some() && !cfg!(feature = "durable-sessions") {
            return Err(
                "durable sessions require building with --features durable-sessions".into(),
            );
        }
        if self.session_dir.as_ref().is_some_and(|p| !p.is_absolute()) {
            return Err("--session-dir must be an absolute path".into());
        }
        Ok(())
    }
    #[cfg(feature = "durable-sessions")]
    pub async fn open_interactive(
        &self,
        cfg: &super::config::EffectiveConfig,
        enforcement: bee::session::Enforcement,
    ) -> Result<Option<std::sync::Arc<bee::session::driver::Session>>, String> {
        let policies = if enforcement == bee::session::Enforcement::Host {
            vec![]
        } else {
            cfg.policy.iter().chain(&cfg.ceiling).collect()
        };
        self.open(cfg, &cfg.tools, &cfg.security, &policies).await
    }

    #[cfg(feature = "durable-sessions")]
    pub async fn open(
        &self,
        cfg: &super::config::EffectiveConfig,
        tools: &[String],
        security: &bee::security::SecurityConfig,
        policies: &[&bee_core::Policy],
    ) -> Result<Option<std::sync::Arc<bee::session::driver::Session>>, String> {
        let Some(path) = &self.session_dir else {
            return Ok(None);
        };
        // Every policy the tools may run under: the active one and the ceiling a mid-session grant
        // could widen to. With none the operator chose `--host`: tools are unscoped by request, and
        // planted receipts are refused anyway because citations must name committed receipt IDs.
        let resolver = bee_userspace::SystemResolver::current();
        for policy in policies {
            if let Some(reachable) =
                bee::session::driver::tool_writable_path(policy, path, &resolver)?
            {
                return Err(format!(
                    "--session-dir must not be writable by sandboxed tools, but a configured \
                     policy or ceiling lets them write {}; move it outside every write grant or \
                     under a deny rule",
                    reachable.display()
                ));
            }
        }
        if cfg.context != Default::default() || cfg.stuck != Default::default() {
            return Err(
                "durable sessions do not yet support explicit context or stuck-detection settings"
                    .into(),
            );
        }
        if policies.iter().any(|p| p.http.is_some()) {
            return Err("durable sessions do not yet support HTTP interception".into());
        }
        let program = self
            .workflows
            .as_deref()
            .map(super::workflow::read_program)
            .transpose()?;
        let mut config = serde_json::json!({
            "provider": cfg.provider, "tools": tools, "security": security,
            "policies": policies,
            "cwd": std::env::current_dir().map_err(|e| e.to_string())?,
            "visual": (cfg.visual.level, cfg.visual.animations, cfg.visual.takeover_ttl_secs),
        });
        if let Some(program) = &program {
            // Versioned observers are pinned by the journal. Synchronous decisions
            // remain part of the session identity across deployments.
            config["workflows"] = if program.version.is_some() {
                serde_json::json!({"versioned":true,"controllers":program.controllers()})
            } else {
                serde_json::to_value(program).map_err(|e| e.to_string())?
            };
        }
        let compatibility =
            bee::session::driver::fingerprint(&config).map_err(|e| e.to_string())?;
        let session = bee::session::driver::Session::open(
            path.clone(),
            bee::session::durable::SessionId(
                self.session_id.clone().ok_or("--session-id required")?,
            ),
            compatibility,
            self.resume.clone(),
        )
        .await
        .map_err(|e| e.to_string())?;
        if let Some(program) = program {
            session.install_program(program).await?;
        }
        session
            .set_quota_park(cfg.quota_park, self.wait_on_park)
            .await;
        Ok(Some(session))
    }
}
