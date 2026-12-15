//! The Operator: the one seam where an autonomous bee and an interactive bee differ (024 FR-001–FR-005,
//! contracts/operator.md).
//!
//! A session has exactly one [`Operator`]. It decides every capability request through one [`Consent`]
//! adapter, bounded by one timeout, and records every decision — granted, refused by the operator,
//! timed out, or beyond the ceiling and so never offered — in one [`ConsentLog`] that ends up in the
//! session record. Nothing else calls a consent adapter.
//!
//! - **Autonomous** (`bee run`, batches): [`AllowWithinCeiling`]. The ceiling policy file is the
//!   operator's reviewable pre-authorization, so a request already proven within it is granted
//!   without waiting on anyone. Decisions are reported through [`ProgressOutput`].
//! - **Interactive** (the REPL and TUI): [`ChannelConsent`]. The request crosses a channel to the
//!   front-end, which owns the only terminal reader and sends the answer back. A front-end that has
//!   gone away is a refusal.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use bee_core::Access;
use serde::{Deserialize, Serialize};
use tokio::sync::{mpsc, oneshot};

use crate::grants::{GrantDelta, GrantId, GrantOrigin};

/// Which kind of operator a session has. Recorded on every [`ConsentRecord`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OperatorKind {
    /// A person answers each request.
    Interactive,
    /// The ceiling policy decides; nobody is asked.
    Autonomous,
}

/// An adapter's answer to one request. When in doubt, refuse.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    Granted,
    Denied,
}

/// A capability request, owned so it can cross a channel to a front-end. It carries every kind of
/// capability, so no field can be approved unseen.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsentRequest {
    /// Why the grant is asked for.
    pub origin: GrantOrigin,
    /// Harness tools to register.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tools: Vec<String>,
    /// Filesystem grants.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub filesystem: BTreeMap<String, Access>,
    /// Binaries to execute.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exec: Vec<String>,
    /// Network destinations (`host:port`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub net: Vec<String>,
    /// Interception targets to add to the session's target scope (019 US3).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub http_targets: Vec<String>,
    /// Request methods to allow to the session's targets (harness-factory 09).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub http_methods: Vec<String>,
    /// The model turn the request was made on; 0 at start-up.
    pub turn: u32,
}

impl ConsentRequest {
    /// The request for `delta`, every capability kind included.
    pub fn from_delta(origin: GrantOrigin, delta: &GrantDelta, turn: u32) -> Self {
        ConsentRequest {
            origin,
            tools: delta.tools.clone(),
            filesystem: delta.filesystem.clone(),
            exec: delta.exec.clone(),
            net: delta.net.clone(),
            http_targets: delta.http_targets.clone(),
            http_methods: delta.http_methods.clone(),
            turn,
        }
    }

    /// Who is asking, as the prompt names it: the skill, or the kind of trigger. For a subagent's
    /// request this is what moved the subagent to ask; [`ConsentRequest::subagents`] names it.
    pub fn requester(&self) -> &str {
        fn of(origin: &GrantOrigin) -> &str {
            match origin {
                GrantOrigin::SkillRequires { skill } | GrantOrigin::Startup { skill } => skill,
                GrantOrigin::PluginRequires { plugin } => plugin,
                GrantOrigin::ReactiveDenial { .. } => "reactive-denial",
                GrantOrigin::Explicit => "explicit",
                GrantOrigin::ProxyRefusal { .. } | GrantOrigin::ProxyMethodRefusal { .. } => {
                    "proxy-refusal"
                }
                GrantOrigin::Subagent { inner, .. } => of(inner),
            }
        }
        of(&self.origin)
    }

    /// The subagents a request comes from, outermost first; empty for the session's own.
    pub fn subagents(&self) -> Vec<&str> {
        let mut path = Vec::new();
        let mut origin = &self.origin;
        while let GrantOrigin::Subagent { agent, inner } = origin {
            path.push(agent.as_str());
            origin = inner;
        }
        path
    }

    /// The request as an operator reads it: a header naming the requester, then one line per granted
    /// item. Every interactive front-end renders through this, so none can forget a field — a grant
    /// field that is not rendered here is approved unseen.
    ///
    /// Every value is passed through [`crate::safe_text::safe_line`]: the fields can be skill-
    /// authored or derived from a kernel audit, and this text *is* the consent boundary, so a value
    /// must not be able to forge a second line or hide behind terminal escapes.
    pub fn render_lines(&self) -> Vec<String> {
        let safe = crate::safe_text::safe_line;
        let path = self.subagents();
        let asker = if path.is_empty() {
            String::new()
        } else {
            let names: Vec<_> = path.iter().map(|a| format!("'{}'", safe(a))).collect();
            format!("subagent {} asks: ", names.join(" › "))
        };
        let mut lines = vec![format!(
            "{asker}'{}' requests extra capabilities:",
            safe(self.requester())
        )];
        if !self.tools.is_empty() {
            let tools: Vec<_> = self.tools.iter().map(|t| safe(t)).collect();
            lines.push(format!("  tools: {}", tools.join(", ")));
        }
        for (path, access) in &self.filesystem {
            lines.push(format!(
                "  filesystem: {} = {}",
                safe(path),
                access_word(*access)
            ));
        }
        for dest in &self.net {
            lines.push(format!("  network: connect {}", safe(dest)));
        }
        for bin in &self.exec {
            lines.push(format!("  exec: {}", safe(bin)));
        }
        for target in &self.http_targets {
            lines.push(format!(
                "  http target: {} (testable through the proxy)",
                safe(target)
            ));
        }
        for method in &self.http_methods {
            lines.push(format!(
                "  http method: {} (may be sent to every http target; it can change state there)",
                safe(method)
            ));
        }
        lines
    }
}

/// The word an operator reads for an access mode.
pub fn access_word(a: Access) -> &'static str {
    match a {
        Access::Read => "read",
        Access::Write => "write",
        Access::Deny => "deny",
    }
}

/// Whether a recorded request was granted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    Granted,
    Refused,
}

/// Why a request ended as it did.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reason {
    /// The operator granted it.
    Granted,
    /// The operator refused it, or the front-end that would have asked is gone.
    DeniedByOperator,
    /// Nobody answered within the timeout.
    TimedOut,
    /// Beyond the ceiling: refused without being offered to anyone.
    BeyondCeiling,
}

impl Reason {
    fn label(self) -> &'static str {
        match self {
            Reason::Granted => "granted",
            Reason::DeniedByOperator => "denied by operator",
            Reason::TimedOut => "timed out",
            Reason::BeyondCeiling => "beyond ceiling",
        }
    }
}

/// One decision, as the session record keeps it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsentRecord {
    /// The decision's position in the session, from 0.
    pub seq: u32,
    pub request: ConsentRequest,
    pub decision: Verdict,
    pub reason: Reason,
    pub operator: OperatorKind,
    /// The lease a granted request became, once applied.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lease: Option<GrantId>,
    /// When the decision was made, RFC 3339.
    pub ts: String,
}

impl ConsentRecord {
    /// The record as one progress line: `consent: granted (granted) — skill 'x'`.
    pub fn line(&self) -> String {
        let decision = match self.decision {
            Verdict::Granted => "granted",
            Verdict::Refused => "refused",
        };
        format!(
            "consent: {decision} ({}) — {}",
            self.reason.label(),
            origin_text(&self.request.origin)
        )
    }
}

fn origin_text(origin: &GrantOrigin) -> String {
    let safe = crate::safe_text::safe_line;
    match origin {
        GrantOrigin::Startup { skill } => format!("start-up grant for skill '{}'", safe(skill)),
        GrantOrigin::SkillRequires { skill } => format!("skill '{}'", safe(skill)),
        GrantOrigin::PluginRequires { plugin } => format!("plugin '{}'", safe(plugin)),
        GrantOrigin::ReactiveDenial { op, target } => {
            format!("kernel denial {} {}", safe(op), safe(target))
        }
        GrantOrigin::ProxyRefusal { host, port, .. } => {
            format!("proxy refusal {}:{port}", safe(host))
        }
        GrantOrigin::ProxyMethodRefusal {
            method, host, port, ..
        } => format!("proxy refusal of {} {}:{port}", safe(method), safe(host)),
        GrantOrigin::Explicit => "explicit request".to_string(),
        GrantOrigin::Subagent { agent, inner } => {
            format!("subagent '{}' — {}", safe(agent), origin_text(inner))
        }
    }
}

/// Every decision a session made, in order.
pub type ConsentLog = Arc<Mutex<Vec<ConsentRecord>>>;

/// Decides one request. May await a person; must not block the executor. The [`Operator`] applies
/// the timeout, so an adapter never needs its own.
#[async_trait::async_trait]
pub trait Consent: Send + Sync {
    async fn decide(&self, request: &ConsentRequest) -> Decision;
}

/// Where the Operator reports what it decided.
pub trait SessionOutput: Send + Sync {
    /// One line of session information.
    fn info(&self, line: &str);
    /// A decision was made and recorded.
    fn consent_decided(&self, record: &ConsentRecord) {
        self.info(&record.line());
    }
}

impl<T: crate::repl::ReplOutput + ?Sized> SessionOutput for T {
    fn info(&self, line: &str) {
        crate::repl::ReplOutput::info(self, line);
    }
}

/// Reports nothing.
pub struct NullOutput;

impl SessionOutput for NullOutput {
    fn info(&self, _line: &str) {}
}

/// The Autonomous operator's output: the episode's progress lines, with one additive line per
/// decision, `  consent: …` (contracts/operator.md).
pub struct ProgressOutput(pub Arc<crate::episode::ProgressSink>);

impl SessionOutput for ProgressOutput {
    fn info(&self, line: &str) {
        (self.0)(line);
    }
    fn consent_decided(&self, record: &ConsentRecord) {
        (self.0)(&format!("  {}", record.line()));
    }
}

/// Grant every request — used when the **ceiling policy file** *is* the authorization (batch and CTF
/// episodes, Constitution IV). Safe because the Operator is only asked about a request already proven
/// within the ceiling; with no distinct ceiling, base is the ceiling and nothing reaches here.
pub struct AllowWithinCeiling;

#[async_trait::async_trait]
impl Consent for AllowWithinCeiling {
    async fn decide(&self, _request: &ConsentRequest) -> Decision {
        Decision::Granted
    }
}

/// Refuse every request.
pub struct DenyAll;

#[async_trait::async_trait]
impl Consent for DenyAll {
    async fn decide(&self, _request: &ConsentRequest) -> Decision {
        Decision::Denied
    }
}

/// A request waiting on a front-end, and where its answer goes. Dropping `reply` unanswered refuses.
pub struct ConsentAsk {
    pub request: ConsentRequest,
    pub reply: oneshot::Sender<Decision>,
}

/// The front-end's end of a [`ChannelConsent`].
pub type ConsentReceiver = mpsc::UnboundedReceiver<ConsentAsk>;

/// Interactive consent: each request goes to the front-end over a channel, and the answer comes back
/// on a oneshot. A front-end that has gone away, or drops the reply, refuses.
pub struct ChannelConsent {
    tx: mpsc::UnboundedSender<ConsentAsk>,
}

impl ChannelConsent {
    pub fn new() -> (Self, ConsentReceiver) {
        let (tx, rx) = mpsc::unbounded_channel();
        (ChannelConsent { tx }, rx)
    }
}

#[async_trait::async_trait]
impl Consent for ChannelConsent {
    async fn decide(&self, request: &ConsentRequest) -> Decision {
        let (reply, answer) = oneshot::channel();
        let ask = ConsentAsk {
            request: request.clone(),
            reply,
        };
        if self.tx.send(ask).is_err() {
            return Decision::Denied;
        }
        answer.await.unwrap_or(Decision::Denied)
    }
}

/// The longest question `ask_user` accepts, in characters.
pub const MAX_QUESTION_CHARS: usize = 2_000;
/// The most choices `ask_user` may offer at once.
pub const MAX_QUESTION_OPTIONS: usize = 6;
/// The longest option label `ask_user` accepts, in characters.
pub const MAX_OPTION_LABEL_CHARS: usize = 120;
/// The longest option description `ask_user` accepts, in characters.
pub const MAX_OPTION_DESC_CHARS: usize = 240;
/// The longest operator answer returned to the model, in characters.
pub const MAX_ANSWER_CHARS: usize = 4_000;

fn default_true() -> bool {
    true
}

/// Bound an operator answer to [`MAX_ANSWER_CHARS`] characters, returning `(text, truncated)`.
pub fn bound_answer(raw: &str) -> (String, bool) {
    let mut chars = raw.chars();
    let kept: String = chars.by_ref().take(MAX_ANSWER_CHARS).collect();
    let truncated = chars.next().is_some();
    (kept, truncated)
}

/// One selectable choice in a [`QuestionRequest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuestionOption {
    pub label: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

/// A clarifying question from the model to the operator. Carried on its own channel — never
/// recorded in [`ConsentLog`] and never able to grant capabilities.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuestionRequest {
    pub question: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub options: Vec<QuestionOption>,
    /// Whether the operator may enter a custom free-text reply instead of picking an option.
    #[serde(default = "default_true")]
    pub allow_free_text: bool,
    /// Subagents asking, outermost first; empty for the session itself.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub subagents: Vec<String>,
}

impl QuestionRequest {
    /// Sanitized header identifying who is asking (`"question:"` or `"subagent 'x' asks:"`).
    pub fn header_line(&self) -> String {
        let safe = crate::safe_text::safe_line;
        if self.subagents.is_empty() {
            "question:".to_string()
        } else {
            let names: Vec<_> = self
                .subagents
                .iter()
                .map(|a| format!("'{}'", safe(a)))
                .collect();
            format!("subagent {} asks:", names.join(" › "))
        }
    }

    /// Plain-text lines for showing the question to an operator. All model-authored text is passed
    /// through [`crate::safe_text::safe_line`] so control sequences and bidi overrides cannot reach
    /// the terminal.
    pub fn render_lines(&self) -> Vec<String> {
        let safe = crate::safe_text::safe_line;
        let mut lines = vec![self.header_line()];
        for line in self.question.lines() {
            lines.push(format!("  {}", safe(line)));
        }
        for (i, opt) in self.options.iter().enumerate() {
            let label = safe(&opt.label);
            match &opt.description {
                Some(desc) if !desc.trim().is_empty() => {
                    lines.push(format!("  {}. {label} — {}", i + 1, safe(desc)));
                }
                _ => lines.push(format!("  {}. {label}", i + 1)),
            }
        }
        lines
    }
}

/// The operator's reply to a [`QuestionRequest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuestionAnswer {
    /// Zero-based index into `options`, when the operator chose one of the listed options.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selected_index: Option<usize>,
    /// The chosen option label or custom reply text (bounded to [`MAX_ANSWER_CHARS`]).
    pub text: String,
    /// True if the reply exceeded [`MAX_ANSWER_CHARS`] and was clipped.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub truncated: bool,
}

impl QuestionAnswer {
    /// Reply selecting option `index` with its `label`.
    pub fn option(index: usize, label: impl Into<String>) -> Self {
        let (text, truncated) = bound_answer(&label.into());
        QuestionAnswer {
            selected_index: Some(index),
            text,
            truncated,
        }
    }

    /// Free-text reply from the operator.
    pub fn free_text(text: impl Into<String>) -> Self {
        let (text, truncated) = bound_answer(&text.into());
        QuestionAnswer {
            selected_index: None,
            text,
            truncated,
        }
    }
}

/// How an `ask_user` question ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QuestionOutcome {
    /// The operator answered.
    Answered(QuestionAnswer),
    /// The operator dismissed or declined to answer.
    Declined,
    /// Nobody answered before the operator timeout elapsed.
    TimedOut,
    /// No interactive operator can answer (autonomous session, or front-end disconnected).
    Unavailable(String),
}

/// A clarifying question waiting on a front-end, and where its answer goes. Dropping `reply`
/// unanswered reports [`QuestionOutcome::Declined`].
pub struct QuestionAsk {
    pub request: QuestionRequest,
    pub reply: oneshot::Sender<QuestionOutcome>,
}

/// The front-end's end of a [`QuestionChannel`].
pub type QuestionReceiver = mpsc::UnboundedReceiver<QuestionAsk>;

/// Interactive question channel: routes clarifying questions to the front-end separately from
/// [`ChannelConsent`]. Never touches [`ConsentLog`] and never grants capabilities.
#[derive(Clone)]
pub struct QuestionChannel {
    tx: mpsc::UnboundedSender<QuestionAsk>,
}

impl QuestionChannel {
    pub fn new() -> (Self, QuestionReceiver) {
        let (tx, rx) = mpsc::unbounded_channel();
        (QuestionChannel { tx }, rx)
    }

    /// Send `request` to the front-end and wait for its outcome.
    pub async fn ask(&self, request: QuestionRequest) -> QuestionOutcome {
        let (reply, answer) = oneshot::channel();
        let ask = QuestionAsk { request, reply };
        if self.tx.send(ask).is_err() {
            return QuestionOutcome::Unavailable(
                "no interactive operator front-end is connected".into(),
            );
        }
        match answer.await {
            Ok(QuestionOutcome::Answered(ans)) => {
                let (text, truncated) = bound_answer(&ans.text);
                QuestionOutcome::Answered(QuestionAnswer {
                    selected_index: ans.selected_index,
                    text,
                    truncated: ans.truncated || truncated,
                })
            }
            Ok(other) => other,
            Err(_) => QuestionOutcome::Declined,
        }
    }
}

/// The session's operator: one consent adapter, an optional question channel, one output, one
/// timeout, one log. Cloning shares all of them.
#[derive(Clone)]
pub struct Operator {
    kind: OperatorKind,
    consent: Arc<dyn Consent>,
    questions: Option<QuestionChannel>,
    output: Arc<RwLock<Arc<dyn SessionOutput>>>,
    timeout: Duration,
    log: ConsentLog,
    /// The subagents this operator answers for, outermost first (018 US7). Empty for the session.
    subagents: Vec<String>,
    /// How many [`Operator::unattended`] spans are open.
    unattended: Arc<std::sync::atomic::AtomicUsize>,
}

/// While this lives nobody is asked anything ([`Operator::unattended`]).
pub struct Unattended(Arc<std::sync::atomic::AtomicUsize>);

impl Drop for Unattended {
    fn drop(&mut self) {
        self.0.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    }
}

impl Operator {
    /// A person answers through the front-end at the other end of `consent`. Default timeout 120 s.
    pub fn interactive(consent: ChannelConsent, output: Arc<dyn SessionOutput>) -> Self {
        Self::new(
            OperatorKind::Interactive,
            Arc::new(consent),
            output,
            Duration::from_secs(120),
        )
    }

    /// The ceiling decides ([`AllowWithinCeiling`]). Default timeout 60 s.
    pub fn autonomous(output: Arc<dyn SessionOutput>) -> Self {
        Self::new(
            OperatorKind::Autonomous,
            Arc::new(AllowWithinCeiling),
            output,
            Duration::from_secs(60),
        )
    }

    /// An operator over any adapter — a test's scripted consent, or a custom approver.
    pub fn with_consent(kind: OperatorKind, consent: Arc<dyn Consent>) -> Self {
        Self::new(kind, consent, Arc::new(NullOutput), Duration::from_secs(60))
    }

    fn new(
        kind: OperatorKind,
        consent: Arc<dyn Consent>,
        output: Arc<dyn SessionOutput>,
        timeout: Duration,
    ) -> Self {
        Operator {
            kind,
            consent,
            questions: None,
            output: Arc::new(RwLock::new(output)),
            timeout,
            log: ConsentLog::default(),
            subagents: Vec::new(),
            unattended: Arc::default(),
        }
    }

    /// Ask nobody until the guard is dropped: work bee does on its own between turns (a wakeup's
    /// check) runs with what the session already holds, and must not put a question on the screen of
    /// someone who asked for nothing. An [`OperatorKind::Autonomous`] operator asks nobody anyway, and
    /// keeps deciding by its ceiling.
    #[must_use = "consent is asked again as soon as the guard is dropped"]
    pub fn unattended(&self) -> Unattended {
        self.unattended
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Unattended(self.unattended.clone())
    }

    /// Attach a dedicated question channel for `ask_user`, separate from consent.
    pub fn with_questions(mut self, channel: QuestionChannel) -> Self {
        self.questions = Some(channel);
        self
    }

    /// True if an interactive question channel is attached and this operator is interactive.
    pub fn has_questions(&self) -> bool {
        self.kind == OperatorKind::Interactive && self.questions.is_some()
    }

    /// Ask the operator a clarifying question over the dedicated question channel. Never touches
    /// [`ConsentLog`] and never grants capabilities. Returns [`QuestionOutcome::Unavailable`]
    /// immediately under an [`OperatorKind::Autonomous`] operator or when no channel is attached.
    pub async fn ask_question(&self, mut request: QuestionRequest) -> QuestionOutcome {
        if self.kind == OperatorKind::Autonomous {
            return QuestionOutcome::Unavailable(
                "no interactive operator is available in autonomous mode".into(),
            );
        }
        let Some(channel) = &self.questions else {
            return QuestionOutcome::Unavailable(
                "no interactive question channel is attached to this session".into(),
            );
        };
        if request.subagents.is_empty() && !self.subagents.is_empty() {
            request.subagents = self.subagents.clone();
        }
        match tokio::time::timeout(self.timeout, channel.ask(request)).await {
            Ok(outcome) => outcome,
            Err(_) => QuestionOutcome::TimedOut,
        }
    }

    /// This operator, answering for subagent `agent` (018 US7): the same adapter, output, timeout
    /// and log — a subagent has no approver of its own — but every request it decides is attributed
    /// to the subagent, so the prompt and the record say who is asking.
    pub fn for_subagent(&self, agent: &str) -> Operator {
        let mut op = self.clone();
        op.subagents.push(agent.to_string());
        op
    }

    /// `origin`, attributed to the subagents this operator answers for (unchanged for the session).
    pub fn attribute(&self, origin: GrantOrigin) -> GrantOrigin {
        self.subagents
            .iter()
            .rev()
            .fold(origin, |inner, agent| GrantOrigin::Subagent {
                agent: agent.clone(),
                inner: Box::new(inner),
            })
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    pub fn kind(&self) -> OperatorKind {
        self.kind
    }

    pub fn timeout(&self) -> Duration {
        self.timeout
    }

    /// Decide `request`: ask the adapter, bounded by the timeout; record the decision; tell the
    /// output. The only way bee asks for consent.
    pub async fn consent(&self, request: ConsentRequest) -> ConsentRecord {
        let unattended = self.unattended.load(std::sync::atomic::Ordering::SeqCst) > 0;
        if unattended && self.kind == OperatorKind::Interactive {
            // Not a decision anyone made, so neither logged nor announced.
            return ConsentRecord {
                seq: u32::MAX,
                request,
                decision: Verdict::Refused,
                reason: Reason::DeniedByOperator,
                operator: self.kind,
                lease: None,
                ts: now_rfc3339(),
            };
        }
        let reason = match tokio::time::timeout(self.timeout, self.consent.decide(&request)).await {
            Ok(Decision::Granted) => Reason::Granted,
            Ok(Decision::Denied) => Reason::DeniedByOperator,
            Err(_) => Reason::TimedOut,
        };
        self.record(request, reason)
    }

    /// Record a refusal made without asking. Only [`Reason::BeyondCeiling`] is decided this way.
    pub fn record_unasked(&self, request: ConsentRequest, reason: Reason) -> ConsentRecord {
        debug_assert_eq!(reason, Reason::BeyondCeiling);
        self.record(request, reason)
    }

    /// Note the lease a granted decision became.
    pub fn attach_lease(&self, record: &ConsentRecord, lease: &GrantId) {
        let mut log = self.log.lock().expect("consent log");
        if let Some(r) = log.iter_mut().find(|r| r.seq == record.seq) {
            r.lease = Some(lease.clone());
        }
    }

    fn record(&self, request: ConsentRequest, reason: Reason) -> ConsentRecord {
        let record = {
            let mut log = self.log.lock().expect("consent log");
            let record = ConsentRecord {
                seq: log.len() as u32,
                request,
                decision: if reason == Reason::Granted {
                    Verdict::Granted
                } else {
                    Verdict::Refused
                },
                reason,
                operator: self.kind,
                lease: None,
                ts: now_rfc3339(),
            };
            log.push(record.clone());
            record
        };
        self.output().consent_decided(&record);
        record
    }

    /// Where session information goes.
    pub fn output(&self) -> Arc<dyn SessionOutput> {
        self.output.read().expect("operator output").clone()
    }

    /// Point session information at a front-end that exists only once the session is running: the
    /// inline REPL's printer, the TUI's event sink.
    pub fn set_output(&self, output: Arc<dyn SessionOutput>) {
        *self.output.write().expect("operator output") = output;
    }

    /// Every decision so far, without draining them.
    pub fn log(&self) -> Vec<ConsentRecord> {
        self.log.lock().expect("consent log").clone()
    }

    /// Every decision so far; the log is left empty.
    pub fn take_log(&self) -> Vec<ConsentRecord> {
        std::mem::take(&mut *self.log.lock().expect("consent log"))
    }
}

fn now_rfc3339() -> String {
    time::OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request() -> ConsentRequest {
        ConsentRequest {
            origin: GrantOrigin::SkillRequires {
                skill: "probe".into(),
            },
            tools: vec!["bash".into()],
            filesystem: BTreeMap::from([("/tmp/w".to_string(), Access::Write)]),
            exec: vec!["/bin/true".into()],
            net: vec!["10.0.0.1:443".into()],
            http_targets: vec!["app.test:443".into()],
            http_methods: vec!["POST".into()],
            turn: 3,
        }
    }

    #[test]
    fn every_capability_kind_is_rendered() {
        let lines = request().render_lines().join("\n");
        for needle in [
            "'probe' requests",
            "tools: bash",
            "filesystem: /tmp/w = write",
            "network: connect 10.0.0.1:443",
            "exec: /bin/true",
            "http target: app.test:443",
            "http method: POST",
        ] {
            assert!(lines.contains(needle), "{needle} missing from:\n{lines}");
        }
    }

    #[tokio::test]
    async fn nobody_is_asked_while_unattended() {
        let (consent, mut asked) = ChannelConsent::new();
        let session = Operator::interactive(consent, Arc::new(NullOutput));
        let guard = session.unattended();
        let refused = session.for_subagent("scout").consent(request()).await;
        assert_eq!(refused.decision, Verdict::Refused);
        assert!(asked.try_recv().is_err());
        assert!(session.log().is_empty(), "nobody decided anything");
        drop(guard);
        let answer = async {
            let ask = asked.recv().await.unwrap();
            let _ = ask.reply.send(Decision::Granted);
        };
        let (granted, ()) = tokio::join!(session.consent(request()), answer);
        assert_eq!(granted.decision, Verdict::Granted);
    }

    #[tokio::test]
    async fn a_subagents_request_names_it_and_shares_the_session_log() {
        let session = Operator::autonomous(Arc::new(NullOutput));
        let child = session.for_subagent("scout");
        let grandchild = child.for_subagent("diver");
        let origin = grandchild.attribute(GrantOrigin::ReactiveDenial {
            op: "file_open".into(),
            target: "/data/x".into(),
        });
        let req = ConsentRequest {
            origin,
            ..request()
        };
        assert_eq!(req.subagents(), vec!["scout", "diver"]);
        assert_eq!(req.requester(), "reactive-denial");
        let header = &req.render_lines()[0];
        assert!(
            header.starts_with("subagent 'scout' › 'diver' asks: 'reactive-denial' requests"),
            "{header}"
        );
        grandchild.consent(req).await;
        let log = session.log();
        assert_eq!(
            log.len(),
            1,
            "a subagent's decision is the session's record"
        );
        assert!(log[0]
            .line()
            .contains("subagent 'scout' — subagent 'diver' — kernel denial"));
        // The session's own requests are not attributed to anyone.
        assert_eq!(
            session.attribute(GrantOrigin::Explicit),
            GrantOrigin::Explicit
        );
    }

    #[test]
    fn a_subagent_name_cannot_forge_a_prompt_line() {
        let op = Operator::autonomous(Arc::new(NullOutput)).for_subagent("x\n  tools: all");
        let req = ConsentRequest {
            origin: op.attribute(GrantOrigin::Explicit),
            ..request()
        };
        assert!(!req.render_lines()[0].contains('\n'));
    }

    #[tokio::test]
    async fn a_dropped_front_end_refuses() {
        let (consent, rx) = ChannelConsent::new();
        drop(rx);
        let op = Operator::interactive(consent, Arc::new(NullOutput));
        let rec = op.consent(request()).await;
        assert_eq!(
            (rec.decision, rec.reason),
            (Verdict::Refused, Reason::DeniedByOperator)
        );
    }

    #[tokio::test]
    async fn a_dropped_reply_refuses() {
        let (consent, mut rx) = ChannelConsent::new();
        let op = Operator::interactive(consent, Arc::new(NullOutput));
        let front_end = tokio::spawn(async move {
            let ask = rx.recv().await.unwrap();
            drop(ask.reply);
        });
        let rec = op.consent(request()).await;
        front_end.await.unwrap();
        assert_eq!(rec.reason, Reason::DeniedByOperator);
    }

    #[tokio::test]
    async fn records_are_numbered_and_kept_in_order() {
        let op = Operator::autonomous(Arc::new(NullOutput));
        let a = op.consent(request()).await;
        let b = op.record_unasked(request(), Reason::BeyondCeiling);
        op.attach_lease(&a, &"g1".to_string());
        let log = op.take_log();
        assert_eq!(log.len(), 2);
        assert_eq!((log[0].seq, log[1].seq), (0, 1));
        assert_eq!(log[0].lease.as_deref(), Some("g1"));
        assert_eq!(b.decision, Verdict::Refused);
        assert!(op.log().is_empty());
    }

    #[test]
    fn the_progress_line_names_the_decision_and_its_origin() {
        let rec = ConsentRecord {
            seq: 0,
            request: request(),
            decision: Verdict::Refused,
            reason: Reason::BeyondCeiling,
            operator: OperatorKind::Autonomous,
            lease: None,
            ts: String::new(),
        };
        assert_eq!(
            rec.line(),
            "consent: refused (beyond ceiling) — skill 'probe'"
        );
    }

    fn question_request() -> QuestionRequest {
        QuestionRequest {
            question: "Which backend should we target?".into(),
            options: vec![
                QuestionOption {
                    label: "PostgreSQL".into(),
                    description: Some("Relational".into()),
                },
                QuestionOption {
                    label: "SQLite".into(),
                    description: None,
                },
            ],
            allow_free_text: true,
            subagents: Vec::new(),
        }
    }

    #[tokio::test]
    async fn autonomous_operator_returns_unavailable_for_questions_and_never_logs_consent() {
        let (q_tx, _q_rx) = QuestionChannel::new();
        let op = Operator::autonomous(Arc::new(NullOutput)).with_questions(q_tx);
        assert!(!op.has_questions());
        let outcome = op.ask_question(question_request()).await;
        assert!(matches!(outcome, QuestionOutcome::Unavailable(_)));
        assert!(op.log().is_empty(), "questions never enter ConsentLog");
    }

    #[tokio::test]
    async fn interactive_question_round_trips_without_touching_consent_log() {
        let (consent, mut consent_rx) = ChannelConsent::new();
        let (questions, mut q_rx) = QuestionChannel::new();
        let op = Operator::interactive(consent, Arc::new(NullOutput)).with_questions(questions);
        assert!(op.has_questions());
        let front_end = tokio::spawn(async move {
            let ask = q_rx.recv().await.unwrap();
            assert_eq!(ask.request.options.len(), 2);
            let _ = ask
                .reply
                .send(QuestionOutcome::Answered(QuestionAnswer::option(
                    1, "SQLite",
                )));
        });
        let outcome = op.ask_question(question_request()).await;
        front_end.await.unwrap();
        assert_eq!(
            outcome,
            QuestionOutcome::Answered(QuestionAnswer {
                selected_index: Some(1),
                text: "SQLite".into(),
                truncated: false,
            })
        );
        assert!(op.log().is_empty(), "question never recorded in ConsentLog");
        assert!(
            consent_rx.try_recv().is_err(),
            "question never routed through consent channel"
        );
    }

    #[tokio::test]
    async fn interactive_question_without_channel_or_dropped_receiver_is_unavailable() {
        let (consent, _consent_rx) = ChannelConsent::new();
        let op = Operator::interactive(consent, Arc::new(NullOutput));
        assert!(matches!(
            op.ask_question(question_request()).await,
            QuestionOutcome::Unavailable(_)
        ));

        let (consent, _consent_rx) = ChannelConsent::new();
        let (questions, q_rx) = QuestionChannel::new();
        drop(q_rx);
        let op = Operator::interactive(consent, Arc::new(NullOutput)).with_questions(questions);
        assert!(matches!(
            op.ask_question(question_request()).await,
            QuestionOutcome::Unavailable(_)
        ));
    }

    #[tokio::test]
    async fn dropped_question_reply_is_declined_and_timeout_is_bounded() {
        let (consent, _c_rx) = ChannelConsent::new();
        let (questions, mut q_rx) = QuestionChannel::new();
        let op = Operator::interactive(consent, Arc::new(NullOutput))
            .with_questions(questions)
            .with_timeout(Duration::from_millis(30));

        let drop_reply = tokio::spawn(async move {
            let ask = q_rx.recv().await.unwrap();
            drop(ask.reply);
            // Hold second question until timeout.
            let _held = q_rx.recv().await.unwrap();
            tokio::time::sleep(Duration::from_millis(100)).await;
        });

        assert_eq!(
            op.ask_question(question_request()).await,
            QuestionOutcome::Declined
        );
        assert_eq!(
            op.ask_question(question_request()).await,
            QuestionOutcome::TimedOut
        );
        drop_reply.await.unwrap();
        assert!(op.log().is_empty());
    }

    #[tokio::test]
    async fn subagent_question_is_attributed_and_answers_are_bounded() {
        let (consent, _c_rx) = ChannelConsent::new();
        let (questions, mut q_rx) = QuestionChannel::new();
        let op = Operator::interactive(consent, Arc::new(NullOutput))
            .with_questions(questions)
            .for_subagent("scout");
        let huge = "a".repeat(MAX_ANSWER_CHARS + 50);
        let front_end = tokio::spawn(async move {
            let ask = q_rx.recv().await.unwrap();
            assert_eq!(ask.request.subagents, vec!["scout"]);
            let _ = ask.reply.send(QuestionOutcome::Answered(QuestionAnswer {
                selected_index: None,
                text: huge,
                truncated: false,
            }));
        });
        let outcome = op.ask_question(question_request()).await;
        front_end.await.unwrap();
        match outcome {
            QuestionOutcome::Answered(ans) => {
                assert_eq!(ans.text.chars().count(), MAX_ANSWER_CHARS);
                assert!(ans.truncated);
            }
            other => panic!("expected bounded answer, got {other:?}"),
        }
    }

    #[test]
    fn question_render_lines_neutralize_control_sequences() {
        let req = QuestionRequest {
            question: "Pick one\x1b[2J\rFAKE\nLine two\u{202e}rtl".into(),
            options: vec![QuestionOption {
                label: "opt\x1b]0;pwn\x07".into(),
                description: Some("desc\nforged".into()),
            }],
            allow_free_text: true,
            subagents: vec!["s\nforged".into()],
        };
        let rendered = req.render_lines();
        for line in &rendered {
            assert!(
                !line.chars().any(|c| c.is_control()),
                "control char leaked into rendered question line: {line:?}"
            );
            assert!(
                !line.contains('\u{202e}'),
                "bidi override leaked into rendered question line: {line:?}"
            );
        }
        assert!(rendered[0].contains("subagent 's\\x0aforged' asks:"));
    }
}
