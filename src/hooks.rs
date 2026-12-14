//! The loop hooks lifecycle (007-dynamic-grants, 024 FR-028–FR-034) — bee's own, Rig-shaped.
//!
//! Rig's `AgentHook`/`StepEvent`/`Flow` fire inside Rig's agent loop, which bee does not use (Rig is
//! confined behind [`crate::provider::Model`]). Escalation needs the [`crate::sandbox::Sandbox`] and
//! the audit ring, which Rig cannot see — so the lifecycle lives here. A [`LoopHook`] observes a
//! [`StepEvent`] and returns a [`Flow`]; [`dispatch`] consults **every** hook that observes the event
//! and combines what they returned into one [`Dispatch`]:
//!
//! - a refusal wins: if any hook returns [`Flow::Deny`], no grant is proposed for that event (FR-034);
//! - grants proposed by several hooks are merged into one;
//! - lease releases and tool refreshes accumulate.
//!
//! Hooks are pure — `&StepEvent → Flow` — and hold no mutable access to the session. What a flow
//! means is carried out by its one consumer: `BeforeToolCall`, `KernelDenial` and `ProxyRefusal` by
//! [`crate::call::run_call`]; `TurnStart` by [`crate::turn::turn_start`], at the top of every model
//! turn in both loops. Every event offered here is dispatched, and every flow is acted on (FR-033).

use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use globset::{Glob, GlobMatcher};
use regex::{Regex, RegexBuilder};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::grants::{GrantDelta, GrantId};
use crate::provider::ToolCall;

/// A lifecycle event a hook observes. Borrows loop state; never owns it.
pub enum StepEvent<'a> {
    /// The top of a model turn — where leases expire and hooks may release them (007 US4, FR-028).
    TurnStart { turn: u32 },
    BeforeModelCall {
        convo: &'a crate::provider::Conversation,
        schemas: &'a [crate::provider::ToolSchema],
    },
    AfterToolResult {
        call: &'a ToolCall,
        result: &'a crate::tools::ToolResult,
        audit: &'a [bee_core::AuditEvent],
    },
    /// Before a tool call executes.
    BeforeToolCall(&'a ToolCall),
    /// A drained audit event denied this call (bee-specific; the reactive-escalation trigger).
    KernelDenial {
        op: &'a str,
        target: &'a str,
        /// What a denied `file_open` asked for (`read`/`write`); `None` when the kernel did not say.
        access: Option<&'a str>,
        call: &'a ToolCall,
    },
    /// The interception proxy refused this call's request to an out-of-scope `host:port` (019 US3) —
    /// the trigger for a consented target-scope widening — or, with `method` set, refused a request
    /// to an in-scope target because its method is not in `[policy.http].methods` (harness-factory
    /// 09), the trigger for a consented method widening.
    ProxyRefusal {
        host: &'a str,
        port: u16,
        method: Option<&'a str>,
        call: &'a ToolCall,
    },
}

/// The field-less discriminant of [`StepEvent`], used by [`LoopHook::observes`] to skip events a
/// hook does not care about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StepEventKind {
    TurnStart,
    BeforeModelCall,
    AfterToolResult,
    BeforeToolCall,
    KernelDenial,
    ProxyRefusal,
}

impl StepEvent<'_> {
    /// The kind of this event.
    pub fn kind(&self) -> StepEventKind {
        match self {
            StepEvent::TurnStart { .. } => StepEventKind::TurnStart,
            StepEvent::BeforeModelCall { .. } => StepEventKind::BeforeModelCall,
            StepEvent::AfterToolResult { .. } => StepEventKind::AfterToolResult,
            StepEvent::BeforeToolCall(_) => StepEventKind::BeforeToolCall,
            StepEvent::KernelDenial { .. } => StepEventKind::KernelDenial,
            StepEvent::ProxyRefusal { .. } => StepEventKind::ProxyRefusal,
        }
    }
}

/// A hook's returned action.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Flow {
    /// Observe only.
    Continue,
    Terminate(String),
    /// On `BeforeToolCall`: do not run the tool; the model is told a hook declined it (FR-031). On
    /// any event: no grant is made for it, whatever another hook proposed (FR-034).
    Deny(String),
    /// Propose a grant: the widen cycle runs, and the triggering call is retried once if it widened
    /// the scope (007 US1/US2).
    Escalate(GrantDelta),
    /// Release the named lease; the scope narrows at that turn start (007 US4, FR-032).
    Deescalate(GrantId),
    /// Re-register the MCP tools at this turn start (004 FR-043, 024 FR-030).
    RefreshTools,
}

/// A hook observing the loop lifecycle. Object-safe via `async_trait` so hooks live in a
/// `Vec<Box<dyn LoopHook>>`.
#[async_trait::async_trait]
pub trait LoopHook: Send + Sync {
    /// Observe one event and return a [`Flow`]. Awaited inline — keep it light.
    async fn on_event(&self, ev: &StepEvent<'_>) -> Flow;

    /// Filter high-frequency events without dispatching (Rig's `observes`). Default: observe all.
    fn observes(&self, _kind: StepEventKind) -> bool {
        true
    }

    /// Return a handle for propagating this hook into delegated subagents.
    ///
    /// Policy-enforcement and operator lifecycle hooks (`[[hooks.deny]]`, `[[hooks.commands]]`)
    /// override this so a subagent (or nested descendant) can never bypass configured denials or
    /// command hooks. Escalation hooks return `None` because delegation constructs the child's
    /// escalation policy explicitly.
    fn inherit_for_subagent(&self) -> Option<Box<dyn LoopHook>> {
        None
    }
}

/// What every hook observing one event returned, combined (contracts/hooks.md).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Dispatch {
    pub terminate: Option<String>,
    /// The first refusal, by registration order. When set, `escalate` is `None`.
    pub deny: Option<String>,
    /// Every proposed grant, merged.
    pub escalate: Option<GrantDelta>,
    /// Every lease a hook released.
    pub deescalate: Vec<GrantId>,
    /// Whether any hook asked for the MCP tools to be refreshed.
    pub refresh_tools: bool,
}

impl Dispatch {
    /// Fold `other` into this, keeping the precedence rule.
    pub fn merge(&mut self, other: Dispatch) {
        if self.terminate.is_none() {
            self.terminate = other.terminate;
        }
        if self.deny.is_none() {
            self.deny = other.deny;
        }
        if let Some(d) = other.escalate {
            match &mut self.escalate {
                Some(mine) => mine.merge(d),
                None => self.escalate = Some(d),
            }
        }
        if self.deny.is_some() {
            self.escalate = None;
        }
        self.deescalate.extend(other.deescalate);
        self.refresh_tools |= other.refresh_tools;
    }

    fn add(&mut self, flow: Flow) {
        let one = match flow {
            Flow::Continue => return,
            Flow::Terminate(r) => Dispatch {
                terminate: Some(r),
                ..Dispatch::default()
            },
            Flow::Deny(r) => Dispatch {
                deny: Some(r),
                ..Dispatch::default()
            },
            Flow::Escalate(d) => Dispatch {
                escalate: Some(d),
                ..Dispatch::default()
            },
            Flow::Deescalate(id) => Dispatch {
                deescalate: vec![id],
                ..Dispatch::default()
            },
            Flow::RefreshTools => Dispatch {
                refresh_tools: true,
                ..Dispatch::default()
            },
        };
        self.merge(one);
    }
}

/// Dispatch an event to every hook that observes it, in registration order, and combine their flows.
pub async fn dispatch(hooks: &[Box<dyn LoopHook>], ev: &StepEvent<'_>) -> Dispatch {
    let kind = ev.kind();
    let mut out = Dispatch::default();
    for hook in hooks {
        if hook.observes(kind) {
            out.add(hook.on_event(ev).await);
        }
    }
    out
}

/// Hook execution is an operation with the session's configured timeout.
pub(crate) async fn dispatch_bounded(
    hooks: &[Box<dyn LoopHook>],
    event: &StepEvent<'_>,
    timeout: std::time::Duration,
) -> Dispatch {
    tokio::time::timeout(timeout, dispatch(hooks, event))
        .await
        .unwrap_or_else(|_| Dispatch {
            terminate: Some("lifecycle hook timed out".into()),
            ..Dispatch::default()
        })
}

/// Default per-invocation timeout for subprocess lifecycle hooks (seconds).
pub const DEFAULT_COMMAND_HOOK_TIMEOUT_SECS: u64 = 10;

/// Maximum per-invocation timeout for subprocess lifecycle hooks (seconds).
pub const MAX_COMMAND_HOOK_TIMEOUT_SECS: u64 = 60;

/// Maximum bytes read from a subprocess hook's stdout or stderr.
const MAX_HOOK_OUTPUT_BYTES: usize = 64 * 1024;

/// Maximum compiled regex size for `[[hooks.deny]]` `args_pattern` (1 MiB).
const MAX_REGEX_BYTES: usize = 1024 * 1024;

/// Declarative `[hooks]` configuration:
/// - `[[hooks.deny]]`: narrowing-only tool-call refusal rules (allowed in user, project, and
///   explicit config; can only refuse tool calls, never allow or widen).
/// - `[[hooks.commands]]`: operator-only subprocess lifecycle hooks (allowed ONLY in trusted user
///   and explicit config; rejected in project config).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HooksConfig {
    #[serde(default)]
    pub deny: Vec<DenyHookRule>,
    #[serde(default)]
    pub commands: Vec<CommandHookConfig>,
}

/// One narrowing-only refusal rule (`[[hooks.deny]]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DenyHookRule {
    /// Exact tool name or glob pattern (e.g. `"bash"`, `"mcp__*"`, `"*"`).
    pub tool: String,
    /// Optional regex matched against the JSON-serialized tool arguments. When omitted, every call
    /// to a matching tool is refused.
    #[serde(default)]
    pub args_pattern: Option<String>,
    /// Reason returned to the model when the call is refused.
    #[serde(default)]
    pub reason: Option<String>,
}

/// Lifecycle event names selectable in `[[hooks.commands]]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HookEventName {
    TurnStart,
    BeforeModelCall,
    BeforeToolCall,
    AfterToolResult,
}

impl HookEventName {
    fn kind(self) -> StepEventKind {
        match self {
            HookEventName::TurnStart => StepEventKind::TurnStart,
            HookEventName::BeforeModelCall => StepEventKind::BeforeModelCall,
            HookEventName::BeforeToolCall => StepEventKind::BeforeToolCall,
            HookEventName::AfterToolResult => StepEventKind::AfterToolResult,
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            HookEventName::TurnStart => "turn_start",
            HookEventName::BeforeModelCall => "before_model_call",
            HookEventName::BeforeToolCall => "before_tool_call",
            HookEventName::AfterToolResult => "after_tool_result",
        }
    }
}

/// One operator-only subprocess lifecycle hook (`[[hooks.commands]]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommandHookConfig {
    /// Which lifecycle events invoke this command.
    pub events: Vec<HookEventName>,
    /// Executable path or program name (invoked directly without a shell).
    pub program: String,
    /// Fixed arguments passed to `program`.
    #[serde(default)]
    pub args: Vec<String>,
    /// Optional tool-name glob filter for tool events (`before_tool_call`, `after_tool_result`).
    #[serde(default)]
    pub tool: Option<String>,
    /// Per-invocation timeout in seconds (default 10, max 60).
    #[serde(default)]
    pub timeout_secs: Option<u64>,
}

impl HooksConfig {
    /// Combine two layers by appending rules. A later layer (such as project config) can only add
    /// narrowing `deny` rules, never remove or weaken rules from an earlier layer.
    pub fn merge(mut self, later: HooksConfig) -> HooksConfig {
        self.deny.extend(later.deny);
        self.commands.extend(later.commands);
        self
    }

    /// Validate every configured deny rule and command hook before a session starts.
    pub fn validate(&self) -> Result<(), String> {
        for (i, rule) in self.deny.iter().enumerate() {
            compile_deny_rule(rule).map_err(|e| format!("hooks.deny[{i}]: {e}"))?;
        }
        for (i, cmd) in self.commands.iter().enumerate() {
            compile_command_hook(cmd, &[]).map_err(|e| format!("hooks.commands[{i}]: {e}"))?;
        }
        Ok(())
    }

    /// Compile all configured hooks into [`LoopHook`] instances. `strip_env` lists sensitive
    /// environment variable names removed from subprocess hook environments.
    pub fn build_hooks(&self, strip_env: &[String]) -> Result<Vec<Box<dyn LoopHook>>, String> {
        let mut out: Vec<Box<dyn LoopHook>> = Vec::new();
        if !self.deny.is_empty() {
            let mut rules = Vec::with_capacity(self.deny.len());
            for (i, rule) in self.deny.iter().enumerate() {
                rules.push(compile_deny_rule(rule).map_err(|e| format!("hooks.deny[{i}]: {e}"))?);
            }
            out.push(Box::new(DenyRulesHook {
                rules: Arc::new(rules),
            }));
        }
        for (i, cmd) in self.commands.iter().enumerate() {
            let hook = compile_command_hook(cmd, strip_env)
                .map_err(|e| format!("hooks.commands[{i}]: {e}"))?;
            out.push(Box::new(hook));
        }
        Ok(out)
    }
}

struct CompiledDenyRule {
    tool_raw: String,
    tool: GlobMatcher,
    args_pattern: Option<Regex>,
    reason: Option<String>,
}

fn compile_deny_rule(rule: &DenyHookRule) -> Result<CompiledDenyRule, String> {
    if rule.tool.trim().is_empty() {
        return Err("tool pattern must not be empty".into());
    }
    let tool = Glob::new(&rule.tool)
        .map_err(|e| format!("invalid tool glob '{}': {e}", rule.tool))?
        .compile_matcher();
    let args_pattern = match &rule.args_pattern {
        Some(pat) => {
            if pat.is_empty() {
                return Err("args_pattern must not be empty when set".into());
            }
            let re = RegexBuilder::new(pat)
                .size_limit(MAX_REGEX_BYTES)
                .build()
                .map_err(|e| format!("invalid args_pattern regex: {e}"))?;
            Some(re)
        }
        None => None,
    };
    Ok(CompiledDenyRule {
        tool_raw: rule.tool.clone(),
        tool,
        args_pattern,
        reason: rule.reason.clone(),
    })
}

/// Narrowing-only hook built from `[[hooks.deny]]`: can only return `Continue` or `Deny`.
struct DenyRulesHook {
    rules: Arc<Vec<CompiledDenyRule>>,
}

#[async_trait::async_trait]
impl LoopHook for DenyRulesHook {
    fn observes(&self, kind: StepEventKind) -> bool {
        kind == StepEventKind::BeforeToolCall
    }

    fn inherit_for_subagent(&self) -> Option<Box<dyn LoopHook>> {
        Some(Box::new(DenyRulesHook {
            rules: Arc::clone(&self.rules),
        }))
    }

    async fn on_event(&self, ev: &StepEvent<'_>) -> Flow {
        let StepEvent::BeforeToolCall(call) = ev else {
            return Flow::Continue;
        };
        let mut args_json: Option<String> = None;
        for rule in self.rules.iter() {
            if !rule.tool.is_match(&call.name) {
                continue;
            }
            if let Some(re) = &rule.args_pattern {
                let text = args_json.get_or_insert_with(|| call.arguments.to_string());
                if !re.is_match(text) {
                    continue;
                }
            }
            let reason = rule.reason.clone().unwrap_or_else(|| {
                format!(
                    "tool '{}' denied by hooks.deny rule ({})",
                    call.name, rule.tool_raw
                )
            });
            return Flow::Deny(reason);
        }
        Flow::Continue
    }
}

struct CommandHookInner {
    events: Vec<StepEventKind>,
    program: String,
    args: Vec<String>,
    tool_filter: Option<GlobMatcher>,
    timeout: Duration,
    strip_env: Vec<String>,
}

struct CommandHook(Arc<CommandHookInner>);

fn compile_command_hook(
    cfg: &CommandHookConfig,
    strip_env: &[String],
) -> Result<CommandHook, String> {
    if cfg.events.is_empty() {
        return Err("events must list at least one lifecycle event".into());
    }
    if cfg.program.trim().is_empty() || cfg.program.contains('\0') {
        return Err("program must be a non-empty executable path or name".into());
    }
    let tool_filter = match &cfg.tool {
        Some(pat) => {
            if pat.trim().is_empty() {
                return Err("tool filter must not be empty when set".into());
            }
            Some(
                Glob::new(pat)
                    .map_err(|e| format!("invalid tool glob '{pat}': {e}"))?
                    .compile_matcher(),
            )
        }
        None => None,
    };
    let timeout_secs = match cfg.timeout_secs {
        Some(0) => return Err("timeout_secs must be at least 1".into()),
        Some(n) if n > MAX_COMMAND_HOOK_TIMEOUT_SECS => {
            return Err(format!(
                "timeout_secs ({n}) exceeds maximum ({MAX_COMMAND_HOOK_TIMEOUT_SECS})"
            ));
        }
        Some(n) => n,
        None => DEFAULT_COMMAND_HOOK_TIMEOUT_SECS,
    };
    let events = cfg.events.iter().map(|e| e.kind()).collect();
    Ok(CommandHook(Arc::new(CommandHookInner {
        events,
        program: cfg.program.clone(),
        args: cfg.args.clone(),
        tool_filter,
        timeout: Duration::from_secs(timeout_secs),
        strip_env: strip_env.to_vec(),
    })))
}

#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
enum CommandHookResponse {
    Continue,
    Deny { reason: Option<String> },
    Terminate { reason: Option<String> },
}

fn event_payload<'a>(
    ev: &StepEvent<'a>,
) -> Option<(HookEventName, Option<&'a str>, serde_json::Value)> {
    match ev {
        StepEvent::TurnStart { turn } => Some((
            HookEventName::TurnStart,
            None,
            serde_json::json!({
                "event": HookEventName::TurnStart.as_str(),
                "turn": turn,
            }),
        )),
        StepEvent::BeforeModelCall { convo, schemas } => Some((
            HookEventName::BeforeModelCall,
            None,
            serde_json::json!({
                "event": HookEventName::BeforeModelCall.as_str(),
                "message_count": convo.messages.len(),
                "tool_count": schemas.len(),
            }),
        )),
        StepEvent::BeforeToolCall(call) => Some((
            HookEventName::BeforeToolCall,
            Some(call.name.as_str()),
            serde_json::json!({
                "event": HookEventName::BeforeToolCall.as_str(),
                "call_id": call.id,
                "tool": call.name,
                "arguments": call.arguments,
            }),
        )),
        StepEvent::AfterToolResult {
            call,
            result,
            audit,
        } => {
            let denials = audit.iter().filter(|e| e.decision == "denied").count();
            Some((
                HookEventName::AfterToolResult,
                Some(call.name.as_str()),
                serde_json::json!({
                    "event": HookEventName::AfterToolResult.as_str(),
                    "call_id": call.id,
                    "tool": call.name,
                    "is_error": result.is_error,
                    "denials": denials,
                }),
            ))
        }
        StepEvent::KernelDenial { .. } | StepEvent::ProxyRefusal { .. } => None,
    }
}

/// RAII owner for a [`CommandHook`] subprocess. Puts the child in its own process group on Unix
/// so a timeout, stdout overflow, or future cancellation kills the entire process tree (including
/// grandchildren) and reaps the child before returning.
struct HookChildGuard {
    child: tokio::process::Child,
    #[cfg(unix)]
    pgid: Option<i32>,
    reaped: bool,
}

impl HookChildGuard {
    fn spawn(cmd: &mut tokio::process::Command, program: &str) -> Result<Self, String> {
        #[cfg(unix)]
        {
            let pre_exec_fn = || {
                // SAFETY: `setsid()` is async-signal-safe, detaches any controlling terminal so
                // hook processes cannot touch `/dev/tty` or be stopped by SIGTTIN/SIGTTOU, and
                // establishes a dedicated process group led by this child (`pgid == sid == pid`).
                if unsafe { libc::setsid() } == -1 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            };
            // SAFETY: `pre_exec_fn` only invokes async-signal-safe `setsid` and touches no Rust state.
            unsafe {
                cmd.pre_exec(pre_exec_fn);
            }
        }
        let child = cmd
            .spawn()
            .map_err(|e| format!("hook '{program}' failed to start: {e}"))?;
        #[cfg(unix)]
        let pgid = child
            .id()
            .and_then(|pid| i32::try_from(pid).ok())
            .filter(|&pid| pid > 0);
        Ok(Self {
            child,
            #[cfg(unix)]
            pgid,
            reaped: false,
        })
    }

    fn signal_kill(&mut self) {
        if self.reaped {
            return;
        }
        #[cfg(unix)]
        if let Some(pgid) = self.pgid {
            // SAFETY: `pgid` belongs to this unreaped child's process group (cannot be recycled
            // until the group leader is reaped).
            unsafe {
                let _ = libc::kill(-pgid, libc::SIGKILL);
            }
        }
        let _ = self.child.start_kill();
    }

    async fn wait(&mut self) -> std::io::Result<std::process::ExitStatus> {
        let status = self.child.wait().await?;
        self.reaped = true;
        #[cfg(unix)]
        {
            self.pgid = None;
        }
        Ok(status)
    }

    async fn kill_and_reap(&mut self) {
        if self.reaped {
            return;
        }
        self.signal_kill();
        if tokio::time::timeout(Duration::from_secs(1), self.child.wait())
            .await
            .is_ok()
        {
            self.reaped = true;
            #[cfg(unix)]
            {
                self.pgid = None;
            }
        }
    }
}

impl Drop for HookChildGuard {
    fn drop(&mut self) {
        if !self.reaped {
            self.signal_kill();
            if self.child.try_wait().ok().flatten().is_some() {
                self.reaped = true;
                #[cfg(unix)]
                {
                    self.pgid = None;
                }
            }
        }
    }
}

async fn write_stdin_all(
    mut stdin: tokio::process::ChildStdin,
    input: &[u8],
    program: &str,
) -> Result<(), String> {
    if let Err(e) = stdin.write_all(input).await {
        if e.kind() != std::io::ErrorKind::BrokenPipe {
            return Err(format!("hook '{program}' stdin error: {e}"));
        }
    }
    drop(stdin);
    Ok(())
}

/// Read up to `limit` bytes from stdout, failing fast as soon as a byte past `limit` arrives so a
/// chatty or runaway hook never blocks waiting for timeout.
async fn read_stdout_capped<R: tokio::io::AsyncRead + Unpin>(
    mut reader: R,
    limit: usize,
    program: &str,
) -> Result<Vec<u8>, String> {
    let mut buf = Vec::new();
    let mut capped = (&mut reader).take((limit + 1) as u64);
    capped
        .read_to_end(&mut buf)
        .await
        .map_err(|e| format!("hook '{program}' stdout read error: {e}"))?;
    if buf.len() > limit {
        return Err(format!("hook '{program}' stdout exceeded {limit} bytes"));
    }
    Ok(buf)
}

/// Read stderr while keeping at most `limit` bytes in memory and draining any excess until EOF so
/// a hook writing verbose diagnostics never deadlocks on a full pipe buffer.
async fn read_stderr_bounded_drain<R: tokio::io::AsyncRead + Unpin>(
    mut reader: R,
    limit: usize,
    program: &str,
) -> Result<Vec<u8>, String> {
    let mut kept = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        let n = reader
            .read(&mut chunk)
            .await
            .map_err(|e| format!("hook '{program}' stderr read error: {e}"))?;
        if n == 0 {
            break;
        }
        if kept.len() < limit {
            let take = (limit - kept.len()).min(n);
            kept.extend_from_slice(&chunk[..take]);
        }
    }
    Ok(kept)
}

#[async_trait::async_trait]
impl LoopHook for CommandHook {
    fn observes(&self, kind: StepEventKind) -> bool {
        self.0.events.contains(&kind)
    }

    fn inherit_for_subagent(&self) -> Option<Box<dyn LoopHook>> {
        Some(Box::new(CommandHook(Arc::clone(&self.0))))
    }

    async fn on_event(&self, ev: &StepEvent<'_>) -> Flow {
        let cfg = &self.0;
        let Some((event_name, tool_name, payload)) = event_payload(ev) else {
            return Flow::Continue;
        };
        if let (Some(filter), Some(tool)) = (&cfg.tool_filter, tool_name) {
            if !filter.is_match(tool) {
                return Flow::Continue;
            }
        }
        let Ok(input_bytes) = serde_json::to_vec(&payload) else {
            return Flow::Terminate(format!(
                "hook '{}' failed to encode event payload",
                cfg.program
            ));
        };

        let mut cmd = tokio::process::Command::new(&cfg.program);
        cmd.args(&cfg.args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        for var in &cfg.strip_env {
            cmd.env_remove(var);
        }
        let mut guard = match HookChildGuard::spawn(&mut cmd, &cfg.program) {
            Ok(g) => g,
            Err(reason) => return Flow::Terminate(reason),
        };

        let run = async {
            let stdin_pipe = guard
                .child
                .stdin
                .take()
                .ok_or_else(|| format!("hook '{}' missing stdin pipe", cfg.program))?;
            let stdout_pipe = guard
                .child
                .stdout
                .take()
                .ok_or_else(|| format!("hook '{}' missing stdout pipe", cfg.program))?;
            let stderr_pipe = guard
                .child
                .stderr
                .take()
                .ok_or_else(|| format!("hook '{}' missing stderr pipe", cfg.program))?;

            // Drive stdin, stdout, and stderr concurrently so large event payloads (>64 KiB) or
            // verbose stderr diagnostics never deadlock against OS pipe buffers, and stdout
            // overflows fail fast.
            let ((), stdout, stderr) = tokio::try_join!(
                write_stdin_all(stdin_pipe, &input_bytes, &cfg.program),
                read_stdout_capped(stdout_pipe, MAX_HOOK_OUTPUT_BYTES, &cfg.program),
                read_stderr_bounded_drain(stderr_pipe, MAX_HOOK_OUTPUT_BYTES, &cfg.program),
            )?;

            let status = guard
                .wait()
                .await
                .map_err(|e| format!("hook '{}' wait error: {e}", cfg.program))?;

            if !status.success() {
                let err_preview = String::from_utf8_lossy(&stderr);
                let err_line = crate::safe_text::safe_line(err_preview.trim());
                let detail = if err_line.is_empty() {
                    String::new()
                } else {
                    format!(": {err_line}")
                };
                return Err(format!("hook '{}' failed ({status}){detail}", cfg.program));
            }
            let text = std::str::from_utf8(&stdout)
                .map_err(|_| format!("hook '{}' produced non-UTF-8 stdout", cfg.program))?
                .trim();
            if text.is_empty() {
                return Ok(Flow::Continue);
            }
            let resp: CommandHookResponse = serde_json::from_str(text).map_err(|e| {
                format!("hook '{}' returned invalid JSON response: {e}", cfg.program)
            })?;
            Ok(match resp {
                CommandHookResponse::Continue => Flow::Continue,
                CommandHookResponse::Deny { reason } => {
                    let why =
                        reason.unwrap_or_else(|| format!("refused by hook '{}'", cfg.program));
                    if event_name == HookEventName::BeforeToolCall {
                        Flow::Deny(why)
                    } else {
                        Flow::Terminate(format!(
                            "hook '{}' denied {}: {why}",
                            cfg.program,
                            event_name.as_str()
                        ))
                    }
                }
                CommandHookResponse::Terminate { reason } => Flow::Terminate(
                    reason.unwrap_or_else(|| format!("terminated by hook '{}'", cfg.program)),
                ),
            })
        };

        match tokio::time::timeout(cfg.timeout, run).await {
            Ok(Ok(flow)) => flow,
            Ok(Err(reason)) => {
                guard.kill_and_reap().await;
                Flow::Terminate(reason)
            }
            Err(_) => {
                guard.kill_and_reap().await;
                Flow::Terminate(format!(
                    "hook '{}' timed out after {}s",
                    cfg.program,
                    cfg.timeout.as_secs()
                ))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bee_core::Access;

    struct Fixed(Flow, StepEventKind);
    #[async_trait::async_trait]
    impl LoopHook for Fixed {
        async fn on_event(&self, _ev: &StepEvent<'_>) -> Flow {
            self.0.clone()
        }
        fn observes(&self, kind: StepEventKind) -> bool {
            kind == self.1
        }
    }

    fn turn_ev() -> StepEvent<'static> {
        StepEvent::TurnStart { turn: 0 }
    }

    fn fs(path: &str, a: Access) -> GrantDelta {
        let mut d = GrantDelta::default();
        d.filesystem.insert(path.into(), a);
        d
    }

    fn at_turn(flows: Vec<Flow>) -> Vec<Box<dyn LoopHook>> {
        flows
            .into_iter()
            .map(|f| Box::new(Fixed(f, StepEventKind::TurnStart)) as Box<dyn LoopHook>)
            .collect()
    }

    // FR-034: a refusal outranks a grant whichever registered first.
    #[tokio::test]
    async fn deny_beats_escalate_in_either_order() {
        for flows in [
            vec![
                Flow::Escalate(fs("/a", Access::Read)),
                Flow::Deny("no".into()),
            ],
            vec![
                Flow::Deny("no".into()),
                Flow::Escalate(fs("/a", Access::Read)),
            ],
        ] {
            let d = dispatch(&at_turn(flows), &turn_ev()).await;
            assert_eq!(d.deny.as_deref(), Some("no"));
            assert_eq!(d.escalate, None);
        }
    }

    #[tokio::test]
    async fn the_first_refusal_is_the_reason() {
        let d = dispatch(
            &at_turn(vec![
                Flow::Deny("first".into()),
                Flow::Deny("second".into()),
            ]),
            &turn_ev(),
        )
        .await;
        assert_eq!(d.deny.as_deref(), Some("first"));
    }

    #[tokio::test]
    async fn escalations_from_two_hooks_merge() {
        let d = dispatch(
            &at_turn(vec![
                Flow::Escalate(fs("/a", Access::Read)),
                Flow::Escalate(fs("/b", Access::Write)),
            ]),
            &turn_ev(),
        )
        .await;
        let merged = d.escalate.expect("merged");
        assert_eq!(merged.filesystem.get("/a"), Some(&Access::Read));
        assert_eq!(merged.filesystem.get("/b"), Some(&Access::Write));
    }

    #[tokio::test]
    async fn releases_and_refreshes_accumulate_beside_the_winner() {
        let d = dispatch(
            &at_turn(vec![
                Flow::Deescalate("g0".into()),
                Flow::RefreshTools,
                Flow::Escalate(fs("/a", Access::Read)),
                Flow::Deescalate("g1".into()),
            ]),
            &turn_ev(),
        )
        .await;
        assert_eq!(d.deescalate, vec!["g0".to_string(), "g1".to_string()]);
        assert!(d.refresh_tools);
        assert!(d.escalate.is_some());
    }

    #[tokio::test]
    async fn observes_filters_events() {
        // This hook only observes BeforeToolCall, so a TurnStart event skips it.
        let hooks: Vec<Box<dyn LoopHook>> = vec![Box::new(Fixed(
            Flow::Deny("x".into()),
            StepEventKind::BeforeToolCall,
        ))];
        assert_eq!(dispatch(&hooks, &turn_ev()).await, Dispatch::default());
    }

    #[tokio::test]
    async fn all_continue_yields_nothing() {
        let hooks = at_turn(vec![Flow::Continue, Flow::Continue]);
        assert_eq!(dispatch(&hooks, &turn_ev()).await, Dispatch::default());
    }

    fn call(name: &str, args: serde_json::Value) -> ToolCall {
        ToolCall {
            id: "c1".into(),
            name: name.into(),
            arguments: args,
            signature: None,
        }
    }

    #[tokio::test]
    async fn deny_rules_hook_matches_glob_and_args_and_never_widens() {
        let cfg = HooksConfig {
            deny: vec![
                DenyHookRule {
                    tool: "bash".into(),
                    args_pattern: Some(r"rm\s+-rf".into()),
                    reason: Some("destructive rm blocked".into()),
                },
                DenyHookRule {
                    tool: "mcp__*".into(),
                    args_pattern: None,
                    reason: None,
                },
            ],
            commands: Vec::new(),
        };
        let hooks = cfg.build_hooks(&[]).unwrap();

        let bad_bash = call("bash", serde_json::json!({"command": "rm -rf /tmp/x"}));
        let d = dispatch(&hooks, &StepEvent::BeforeToolCall(&bad_bash)).await;
        assert_eq!(d.deny.as_deref(), Some("destructive rm blocked"));
        assert_eq!(d.escalate, None);

        let safe_bash = call("bash", serde_json::json!({"command": "ls -la"}));
        let d = dispatch(&hooks, &StepEvent::BeforeToolCall(&safe_bash)).await;
        assert_eq!(d, Dispatch::default());

        let mcp = call("mcp__github__delete", serde_json::json!({}));
        let d = dispatch(&hooks, &StepEvent::BeforeToolCall(&mcp)).await;
        assert!(d.deny.as_deref().unwrap().contains("mcp__*"));

        // Merging two layers only adds deny rules; an empty later layer never clears earlier rules.
        let merged = cfg.merge(HooksConfig::default());
        assert_eq!(merged.deny.len(), 2);
    }

    #[test]
    fn hooks_config_validation_rejects_invalid_globs_regexes_and_timeouts() {
        let bad_glob = HooksConfig {
            deny: vec![DenyHookRule {
                tool: "[unclosed".into(),
                args_pattern: None,
                reason: None,
            }],
            commands: Vec::new(),
        };
        assert!(bad_glob.validate().is_err());

        let bad_regex = HooksConfig {
            deny: vec![DenyHookRule {
                tool: "bash".into(),
                args_pattern: Some("(".into()),
                reason: None,
            }],
            commands: Vec::new(),
        };
        assert!(bad_regex.validate().is_err());

        let bad_timeout = HooksConfig {
            deny: Vec::new(),
            commands: vec![CommandHookConfig {
                events: vec![HookEventName::BeforeToolCall],
                program: "/bin/true".into(),
                args: Vec::new(),
                tool: None,
                timeout_secs: Some(0),
            }],
        };
        assert!(bad_timeout.validate().is_err());

        let empty_events = HooksConfig {
            deny: Vec::new(),
            commands: vec![CommandHookConfig {
                events: Vec::new(),
                program: "/bin/true".into(),
                args: Vec::new(),
                tool: None,
                timeout_secs: None,
            }],
        };
        assert!(empty_events.validate().is_err());
    }

    #[tokio::test]
    async fn command_hook_continue_deny_and_fail_closed_on_errors() {
        let tc = call("bash", serde_json::json!({"command": "echo hi"}));

        // 1. Exit 0 with empty stdout -> Continue
        let ok_cfg = HooksConfig {
            deny: Vec::new(),
            commands: vec![CommandHookConfig {
                events: vec![HookEventName::BeforeToolCall],
                program: "/bin/sh".into(),
                args: vec!["-c".into(), "cat >/dev/null".into()],
                tool: Some("bash".into()),
                timeout_secs: Some(5),
            }],
        };
        let hooks = ok_cfg.build_hooks(&[]).unwrap();
        assert_eq!(
            dispatch(&hooks, &StepEvent::BeforeToolCall(&tc)).await,
            Dispatch::default()
        );

        // 2. Exit 0 with {"action":"deny","reason":"nope"} -> Flow::Deny
        let deny_cfg = HooksConfig {
            deny: Vec::new(),
            commands: vec![CommandHookConfig {
                events: vec![HookEventName::BeforeToolCall],
                program: "/bin/sh".into(),
                args: vec![
                    "-c".into(),
                    r#"printf '{"action":"deny","reason":"blocked by script"}'"#.into(),
                ],
                tool: None,
                timeout_secs: Some(5),
            }],
        };
        let hooks = deny_cfg.build_hooks(&[]).unwrap();
        let d = dispatch(&hooks, &StepEvent::BeforeToolCall(&tc)).await;
        assert_eq!(d.deny.as_deref(), Some("blocked by script"));
        assert_eq!(d.terminate, None);

        // 3. Non-zero exit -> fail-closed Terminate
        let fail_cfg = HooksConfig {
            deny: Vec::new(),
            commands: vec![CommandHookConfig {
                events: vec![HookEventName::BeforeToolCall],
                program: "/bin/sh".into(),
                args: vec!["-c".into(), "echo boom >&2; exit 2".into()],
                tool: None,
                timeout_secs: Some(5),
            }],
        };
        let hooks = fail_cfg.build_hooks(&[]).unwrap();
        let d = dispatch(&hooks, &StepEvent::BeforeToolCall(&tc)).await;
        assert!(
            d.terminate.as_deref().is_some_and(|m| m.contains("boom")),
            "{d:?}"
        );

        // 4. Missing executable -> fail-closed Terminate
        let missing_cfg = HooksConfig {
            deny: Vec::new(),
            commands: vec![CommandHookConfig {
                events: vec![HookEventName::BeforeToolCall],
                program: "/nonexistent/bee-hook-binary".into(),
                args: Vec::new(),
                tool: None,
                timeout_secs: Some(5),
            }],
        };
        let hooks = missing_cfg.build_hooks(&[]).unwrap();
        let d = dispatch(&hooks, &StepEvent::BeforeToolCall(&tc)).await;
        assert!(
            d.terminate
                .as_deref()
                .is_some_and(|m| m.contains("failed to start")),
            "{d:?}"
        );

        // 5. Invalid JSON or disallowed action ("allow"/"escalate") -> fail-closed Terminate
        let bad_json_cfg = HooksConfig {
            deny: Vec::new(),
            commands: vec![CommandHookConfig {
                events: vec![HookEventName::BeforeToolCall],
                program: "/bin/sh".into(),
                args: vec!["-c".into(), r#"printf '{"action":"escalate"}'"#.into()],
                tool: None,
                timeout_secs: Some(5),
            }],
        };
        let hooks = bad_json_cfg.build_hooks(&[]).unwrap();
        let d = dispatch(&hooks, &StepEvent::BeforeToolCall(&tc)).await;
        assert!(
            d.terminate
                .as_deref()
                .is_some_and(|m| m.contains("invalid JSON response")),
            "{d:?}"
        );

        // 6. Timeout -> fail-closed Terminate
        let slow_cfg = HooksConfig {
            deny: Vec::new(),
            commands: vec![CommandHookConfig {
                events: vec![HookEventName::BeforeToolCall],
                program: "/bin/sh".into(),
                args: vec!["-c".into(), "sleep 10".into()],
                tool: None,
                timeout_secs: Some(1),
            }],
        };
        let hooks = slow_cfg.build_hooks(&[]).unwrap();
        let d = dispatch(&hooks, &StepEvent::BeforeToolCall(&tc)).await;
        assert!(
            d.terminate
                .as_deref()
                .is_some_and(|m| m.contains("timed out")),
            "{d:?}"
        );

        // 7. Non-matching tool filter skips execution (even if program doesn't exist)
        let filtered_cfg = HooksConfig {
            deny: Vec::new(),
            commands: vec![CommandHookConfig {
                events: vec![HookEventName::BeforeToolCall],
                program: "/nonexistent/never-invoked".into(),
                args: Vec::new(),
                tool: Some("write_file".into()),
                timeout_secs: Some(5),
            }],
        };
        let hooks = filtered_cfg.build_hooks(&[]).unwrap();
        assert_eq!(
            dispatch(&hooks, &StepEvent::BeforeToolCall(&tc)).await,
            Dispatch::default()
        );
    }

    #[tokio::test]
    async fn command_hook_handles_large_stdin_and_large_stderr_without_deadlock() {
        // Payload larger than the 64 KiB OS pipe buffer: sequential stdin write before reading
        // stdout/stderr would deadlock if the hook writes >64 KiB to stderr before draining stdin.
        let big_arg = "x".repeat(200 * 1024);
        let tc = call("write_file", serde_json::json!({"content": big_arg}));

        let cfg = HooksConfig {
            deny: Vec::new(),
            commands: vec![CommandHookConfig {
                events: vec![HookEventName::BeforeToolCall],
                program: "/bin/sh".into(),
                args: vec![
                    "-c".into(),
                    // Write 192 KiB to stderr BEFORE reading stdin, then drain stdin and continue.
                    "dd if=/dev/zero bs=1024 count=192 2>/dev/null | tr '\\0' 'e' >&2; \
                     cat >/dev/null; \
                     printf '{\"action\":\"continue\"}'"
                        .into(),
                ],
                tool: None,
                timeout_secs: Some(10),
            }],
        };
        let hooks = cfg.build_hooks(&[]).unwrap();
        let d = dispatch(&hooks, &StepEvent::BeforeToolCall(&tc)).await;
        assert_eq!(d, Dispatch::default(), "unexpected hook flow: {d:?}");

        // Large stderr on non-zero exit must still preserve the beginning of stderr and fail
        // cleanly without hanging until timeout.
        let err_cfg = HooksConfig {
            deny: Vec::new(),
            commands: vec![CommandHookConfig {
                events: vec![HookEventName::BeforeToolCall],
                program: "/bin/sh".into(),
                args: vec![
                    "-c".into(),
                    "printf 'first-diagnostic-line\\n' >&2; \
                     dd if=/dev/zero bs=1024 count=192 2>/dev/null | tr '\\0' 'z' >&2; \
                     exit 3"
                        .into(),
                ],
                tool: None,
                timeout_secs: Some(10),
            }],
        };
        let hooks = err_cfg.build_hooks(&[]).unwrap();
        let d = dispatch(&hooks, &StepEvent::BeforeToolCall(&tc)).await;
        assert!(
            d.terminate
                .as_deref()
                .is_some_and(|m| m.contains("first-diagnostic-line")),
            "{d:?}"
        );
    }

    #[tokio::test]
    async fn command_hook_fails_fast_on_stdout_overflow() {
        let tc = call("bash", serde_json::json!({"command": "echo hi"}));
        let cfg = HooksConfig {
            deny: Vec::new(),
            commands: vec![CommandHookConfig {
                events: vec![HookEventName::BeforeToolCall],
                program: "/bin/sh".into(),
                args: vec![
                    "-c".into(),
                    // Unbounded stdout stream: must fail fast with overflow rather than waiting
                    // for the 15s timeout.
                    "yes aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
                ],
                tool: None,
                timeout_secs: Some(15),
            }],
        };
        let hooks = cfg.build_hooks(&[]).unwrap();
        let started = std::time::Instant::now();
        let d = dispatch(&hooks, &StepEvent::BeforeToolCall(&tc)).await;
        let elapsed = started.elapsed();
        assert!(
            d.terminate
                .as_deref()
                .is_some_and(|m| m.contains("stdout exceeded")),
            "{d:?}"
        );
        assert!(
            elapsed < Duration::from_secs(5),
            "stdout overflow should fail fast, took {elapsed:?}"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn command_hook_timeout_kills_grandchild_process_group() {
        let dir = tempfile::tempdir().unwrap();
        let pid_file = dir.path().join("grandchild.pid");
        let tc = call("bash", serde_json::json!({"command": "echo hi"}));
        let script = format!(
            "sleep 30 & pid=$!; printf '%s' \"$pid\" > '{}'; wait",
            pid_file.display()
        );
        let cfg = HooksConfig {
            deny: Vec::new(),
            commands: vec![CommandHookConfig {
                events: vec![HookEventName::BeforeToolCall],
                program: "/bin/sh".into(),
                args: vec!["-c".into(), script],
                tool: None,
                timeout_secs: Some(1),
            }],
        };
        let hooks = cfg.build_hooks(&[]).unwrap();
        let d = dispatch(&hooks, &StepEvent::BeforeToolCall(&tc)).await;
        assert!(
            d.terminate
                .as_deref()
                .is_some_and(|m| m.contains("timed out")),
            "{d:?}"
        );
        let pid_text = std::fs::read_to_string(&pid_file).expect("grandchild pid written");
        let grandchild_pid: i32 = pid_text.trim().parse().expect("valid pid");
        // Give the kernel a brief moment to finish reaping/signaling the process group.
        let mut alive = true;
        for _ in 0..20 {
            // SAFETY: `kill(pid, 0)` only probes process existence.
            let rc = unsafe { libc::kill(grandchild_pid, 0) };
            if rc != 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH) {
                alive = false;
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(
            !alive,
            "grandchild process {grandchild_pid} survived hook timeout"
        );
    }
}
