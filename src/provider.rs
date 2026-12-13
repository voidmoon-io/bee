//! The provider seam (research H3): value types every backend speaks, plus the [`Model`] trait.
//!
//! All Rig types stay behind this seam — harness code and tests depend on these plain types, never
//! on `rig-core`. Two impls ship: [`mock_model::MockModel`] (offline, scripted) and
//! `rig_model::RigModel` (Anthropic, OpenAI, Gemini and openai-compat).

use std::time::Duration;

use futures_util::stream::{self, BoxStream};
use serde::{Deserialize, Serialize};
use thiserror::Error;

pub mod failover;
pub mod framing;
pub mod limits;
pub mod media;
pub mod mock_model;
pub(crate) mod retry;
pub mod rig_model;

/// Where a tool result's content came from — which decides how it is framed for the model
/// (019-http-intercept P1, contracts/model-framing.md).
///
/// Content bee composed itself is passed through as-is. Content a scoped child printed, or a network
/// peer sent, is *data the model must not take instructions from*, and is wrapped in a nonced
/// `<untrusted-data>` envelope by [`framing::frame_tool_result`] — the single place results are
/// rendered for a provider.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Provenance {
    /// Composed entirely by bee: refusal messages, `cvss`, `http_scope`.
    #[default]
    Harness,
    /// stdout/stderr of a scoped child: `bash`, `search`, file reads, scanner output.
    Child,
    /// Bytes from a network peer, named by `source` (`http:<exchange-id>`, `mcp:<server>`).
    Remote { source: String },
}

impl Provenance {
    /// For `skip_serializing_if`: transcripts written before 019 stay byte-identical for harness results.
    pub fn is_harness(&self) -> bool {
        matches!(self, Provenance::Harness)
    }
}

/// The ordered message log the loop maintains and re-sends each turn.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Conversation {
    /// Scenario system prompt (maps to Rig `preamble`).
    pub system: String,
    /// User / assistant / tool-result turns in order.
    pub messages: Vec<Message>,
}

impl Conversation {
    /// Start a conversation from a system prompt and the first user task.
    pub fn new(system: impl Into<String>, task: impl Into<String>) -> Self {
        Conversation {
            system: system.into(),
            messages: vec![Message::User {
                text: task.into(),
                attachments: Vec::new(),
            }],
        }
    }

    pub fn push(&mut self, m: Message) {
        self.messages.push(m);
    }

    /// Inject a framed lessons `[harness-digest]` as a user message if it is not already present
    /// in `self.messages`. Never touches `self.system`, keeping the static system prompt
    /// byte-identical for prompt-cache prefix reuse (MOON-352). Returns `true` if pushed.
    pub fn ensure_lessons_digest(&mut self, digest: &str) -> bool {
        if digest.trim().is_empty() {
            return false;
        }
        let present = self
            .messages
            .iter()
            .any(|m| matches!(m, Message::User { text, .. } if text == digest));
        if present {
            return false;
        }
        self.messages.push(Message::User {
            text: digest.to_string(),
            attachments: Vec::new(),
        });
        true
    }
}

/// One reasoning / extended-thinking block returned by a model.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReasoningBlock {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
    /// Opaque redacted or encrypted reasoning payload (`redacted_thinking` / `encrypted_content`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redacted: Option<String>,
    /// Originating provider tag (`"anthropic"`, `"openai"`, `"gemini"`) so cross-provider replay
    /// never forwards foreign opaque signatures.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
}

/// Supported binary media formats for multimodal user prompts and tool results.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MediaKind {
    ImagePng,
    ImageJpeg,
    ImageGif,
    ImageWebp,
    Pdf,
}

/// A base64-encoded image or PDF attachment carried alongside text.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Attachment {
    pub kind: MediaKind,
    pub data_base64: String,
    pub byte_len: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

/// One entry in a [`Conversation`].
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "role", rename_all = "snake_case")]
pub enum Message {
    /// The initial task and any plain user text (plus optional multimodal attachments).
    User {
        text: String,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        attachments: Vec<Attachment>,
    },
    /// A model turn as recorded (reasoning, prose, and/or tool calls).
    Assistant {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        text: Option<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        tool_calls: Vec<ToolCall>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        reasoning: Vec<ReasoningBlock>,
    },
    /// A tool result fed back to the model.
    ToolResult {
        call_id: String,
        name: String,
        content: String,
        is_error: bool,
        /// How the content is framed for the model (019 P1). Defaults to `Harness` so conversations
        /// serialised before it deserialise unchanged.
        #[serde(default, skip_serializing_if = "Provenance::is_harness")]
        provenance: Provenance,
        /// Multimodal binary attachments (images, PDFs) produced by a scoped worker.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        attachments: Vec<Attachment>,
    },
}

/// Structured stop details reported alongside a refusal or safety stop (for example Anthropic's
/// `stop_details: { type: "refusal", category: "cyber", cyber_verification: { type, tier } }`
/// or Gemini's `promptFeedback.blockReason`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StopDetails {
    /// Provider detail type (e.g. `"refusal"`, `"content_filter"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail_type: Option<String>,
    /// Policy category (e.g. `"cyber"`, `"content_filter"`, `"safety"`, `"prohibited_content"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub category: Option<String>,
    /// Provider cyber-verification state when reported (e.g. `"active"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cyber_verification_type: Option<String>,
    /// Provider cyber-verification tier when reported (e.g. `"c"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cyber_verification_tier: Option<String>,
    /// HTTP status code when the stop came from an HTTP-level rejection (e.g. 400, 422, 451).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_status: Option<u16>,
}

impl StopDetails {
    pub fn is_empty(&self) -> bool {
        self.detail_type.is_none()
            && self.category.is_none()
            && self.cyber_verification_type.is_none()
            && self.cyber_verification_tier.is_none()
            && self.http_status.is_none()
    }

    /// True when the structured stop details explicitly represent a policy refusal or filter block.
    pub fn is_refusal(&self) -> bool {
        self.detail_type.as_deref().is_some_and(|t| {
            let t = t.trim();
            t.eq_ignore_ascii_case("refusal")
                || t.eq_ignore_ascii_case("content_filter")
                || t.eq_ignore_ascii_case("safety")
        }) || self.category.is_some()
    }

    /// Lowercased policy category suitable for routing-table lookup (e.g. `"cyber"`).
    pub fn normalized_category(&self) -> Option<String> {
        self.category
            .as_deref()
            .map(|c| c.trim().to_ascii_lowercase())
            .filter(|c| !c.is_empty())
    }
}

/// The return of [`Model::complete`] — a single model response.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Turn {
    /// Assistant prose, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    /// Requested tool calls; empty ⇒ a candidate `no_tool_calls` terminal state.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tool_calls: Vec<ToolCall>,
    /// Preserved reasoning / thinking blocks (including cryptographic signatures) for multi-turn replay.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reasoning: Vec<ReasoningBlock>,
    /// Why the model stopped.
    pub stop: StopReason,
    /// Structured refusal / safety metadata when the provider supplies it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stop_details: Option<StopDetails>,
    /// Token usage when the provider reports it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usage: Option<Usage>,
}

impl Turn {
    /// A text-only turn that ends the conversation (used by scripts and as a graceful fallback).
    pub fn text(msg: impl Into<String>) -> Self {
        Turn {
            text: Some(msg.into()),
            tool_calls: Vec::new(),
            reasoning: Vec::new(),
            stop: StopReason::EndTurn,
            stop_details: None,
            usage: None,
        }
    }

    /// A turn that requests one or more tool calls.
    pub fn calls(calls: Vec<ToolCall>) -> Self {
        Turn {
            text: None,
            tool_calls: calls,
            reasoning: Vec::new(),
            stop: StopReason::ToolUse,
            stop_details: None,
            usage: None,
        }
    }

    /// Attach preserved reasoning blocks to a scripted or assembled [`Turn`].
    pub fn with_reasoning(mut self, reasoning: Vec<ReasoningBlock>) -> Self {
        self.reasoning = reasoning;
        self
    }

    /// True when this turn ended in a provider refusal or content-filter stop (via either
    /// [`StopReason::is_refusal`] or structured [`StopDetails`]).
    pub fn is_refusal(&self) -> bool {
        self.stop.is_refusal()
            || self
                .stop_details
                .as_ref()
                .is_some_and(StopDetails::is_refusal)
    }

    /// Normalized refusal category if known (for example `"cyber"` or `"content_filter"`).
    pub fn refusal_category(&self) -> Option<String> {
        if let Some(cat) = self
            .stop_details
            .as_ref()
            .and_then(StopDetails::normalized_category)
        {
            return Some(cat);
        }
        match &self.stop {
            StopReason::Other(s) if self.stop.is_refusal() => Some(s.trim().to_ascii_lowercase()),
            _ => None,
        }
    }
}

/// A single tool-call request from the model.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolCall {
    /// Provider-assigned id; correlates the [`Message::ToolResult`] back to this call.
    pub id: String,
    /// Tool name; must match a registered tool.
    pub name: String,
    /// Raw arguments; validated per-tool (may be malformed → FR-016).
    pub arguments: serde_json::Value,
    /// Provider-issued thought signature attached to a function-call part (Gemini).
    /// Serialized only when present so transcripts without signatures stay byte-identical.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
}

/// Why a model turn stopped.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StopReason {
    EndTurn,
    ToolUse,
    MaxTokens,
    Other(String),
}

impl StopReason {
    /// True when the provider halted generation due to a content filter or usage-policy refusal
    /// (for example Anthropic's `stop_reason: "refusal"` or Rig's `FinishReason::ContentFilter`).
    pub fn is_refusal(&self) -> bool {
        match self {
            StopReason::Other(reason) => {
                let r = reason.trim();
                r.eq_ignore_ascii_case("content_filter")
                    || r.eq_ignore_ascii_case("refusal")
                    || r.eq_ignore_ascii_case("safety")
            }
            _ => false,
        }
    }
}

/// Normalized token usage for one model turn.
///
/// Every backend normalizes onto disjoint buckets so nothing is double-counted downstream:
/// `input_tokens` is always the **uncached** input remainder (`cache_read_tokens`,
/// `cache_write_tokens`, and `cache_write_1h_tokens` are additive), and `output_tokens` is always
/// the **non-reasoning** output remainder (`reasoning_tokens` is additive and billed at output
/// rates). The extra fields default to 0 for providers (or older transcripts) that don't report
/// them.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Usage {
    pub input_tokens: u32,
    pub output_tokens: u32,
    /// Input tokens served from the provider's prompt cache (billed at a large discount).
    #[serde(default, skip_serializing_if = "is_zero")]
    pub cache_read_tokens: u32,
    /// Input tokens written to the provider's 5-minute prompt cache (billed at the 5m write rate).
    #[serde(default, skip_serializing_if = "is_zero")]
    pub cache_write_tokens: u32,
    /// Input tokens written to the provider's 1-hour prompt cache (billed at the 1h write rate,
    /// disjoint from `cache_write_tokens`).
    #[serde(default, skip_serializing_if = "is_zero")]
    pub cache_write_1h_tokens: u32,
    /// Reasoning / extended-thinking tokens (billed as output, disjoint from `output_tokens`).
    #[serde(default, skip_serializing_if = "is_zero")]
    pub reasoning_tokens: u32,
}

impl Usage {
    /// Total tokens written to prompt cache across 5-minute and 1-hour TTL buckets.
    pub fn total_cache_write_tokens(self) -> u64 {
        u64::from(self.cache_write_tokens) + u64::from(self.cache_write_1h_tokens)
    }
}

fn is_zero(n: &u32) -> bool {
    *n == 0
}

impl std::ops::Add for Usage {
    type Output = Usage;
    /// Component-wise sum (for totalling per-episode usage).
    fn add(self, other: Usage) -> Usage {
        Usage {
            input_tokens: self.input_tokens + other.input_tokens,
            output_tokens: self.output_tokens + other.output_tokens,
            cache_read_tokens: self.cache_read_tokens + other.cache_read_tokens,
            cache_write_tokens: self.cache_write_tokens + other.cache_write_tokens,
            cache_write_1h_tokens: self.cache_write_1h_tokens + other.cache_write_1h_tokens,
            reasoning_tokens: self.reasoning_tokens + other.reasoning_tokens,
        }
    }
}

/// One incremental event from [`Model::stream`]. Text arrives in [`StreamEvent::TextDelta`]
/// chunks as the model generates; each requested tool call arrives complete as a
/// [`StreamEvent::ToolCall`]; the stream always ends with exactly one [`StreamEvent::Done`]
/// carrying the fully-assembled [`Turn`] (its `text` is the concatenation of every delta, and its
/// `usage` the provider's final count). A consumer that ignores the deltas and reads only `Done`
/// sees exactly what [`Model::complete`] would have returned.
#[derive(Debug, Clone)]
pub enum StreamEvent {
    /// A chunk of assistant prose to render incrementally.
    TextDelta(String),
    /// A fully-formed tool call the model requested.
    ToolCall(ToolCall),
    /// An incremental chunk of the model's reasoning (thinking) text for live UI display; the
    /// structured [`ReasoningBlock`]s (including cryptographic signatures and redacted payloads)
    /// are carried on [`Turn::reasoning`] in [`StreamEvent::Done`] for multi-turn replay.
    Reasoning(String),
    /// Non-text progress from the stream (e.g. tool-call argument JSON deltas or block boundaries)
    /// so stream idle timeouts stay reset while the model streams large tool calls.
    Activity,
    /// The turn finished; carries the complete [`Turn`] (text, tool calls, stop reason, usage).
    Done(Turn),
}

/// A boxed stream of [`StreamEvent`]s — the return of [`Model::stream`].
pub type EventStream = BoxStream<'static, Result<StreamEvent, ModelError>>;

/// A tool schema advertised to the model (becomes a Rig `ToolDefinition`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolSchema {
    pub name: String,
    pub description: String,
    /// JSON Schema for the tool's arguments.
    pub parameters: serde_json::Value,
}

/// Errors a [`Model`] may return. The loop — not the model — owns retry/backoff (FR-017), so a
/// transient failure is *reported*, never slept on.
#[derive(Debug, Error)]
pub enum ModelError {
    /// 429 / 5xx — the loop backs off and retries, then records `api_error`.
    #[error("transient provider error (status {status})")]
    Transient {
        status: u16,
        retry_after: Option<Duration>,
    },
    /// Authentication failed (bad/missing key).
    #[error("provider authentication failed")]
    Auth,
    /// Malformed request / non-retryable 4xx.
    #[error("provider rejected the request: {0}")]
    Request(String),
    /// The provider response could not be parsed into a [`Turn`].
    #[error("could not decode provider response: {0}")]
    Decode(String),
    /// The request does not fit the model's context window, as the provider said (Rig's
    /// `ErrorReport::is_context_overflow`). Not retried: it fails the same way every time. Its
    /// message carries [`CONTEXT_OVERFLOW`], which is how the loops recognise it once it is text.
    #[error("provider rejected the request: context window exceeded: {0}")]
    ContextOverflow(String),
    /// The provider's content filter or usage-policy classifier blocked the request or output
    /// (for example Anthropic's cyber/content-filtering 400). Not blindly retried on the same
    /// route, but eligible for multi-provider failover and clean REPL rollback so the conversation
    /// is not poisoned. Its message carries [`CONTENT_FILTER`].
    #[error("provider blocked by content filter: {0}")]
    ContentFilter(String),
}

/// The words every [`ModelError::ContextOverflow`] message carries.
pub const CONTEXT_OVERFLOW: &str = "context window exceeded";

/// The words every [`ModelError::ContentFilter`] message carries.
pub const CONTENT_FILTER: &str = "content filter";

/// True when a formatted model-error string represents a provider content-filter / usage-policy
/// block (matching [`ModelError::ContentFilter`] or raw provider error phrasing).
pub fn is_content_filter_detail(detail: &str) -> bool {
    let lower = detail.to_ascii_lowercase();
    lower.contains(CONTENT_FILTER)
        || lower.contains("content filtering policy")
        || lower.contains("content_filter")
        || lower.contains("usage policy")
        || lower.contains("blocked by our content")
        || lower.contains("output blocked")
        || lower.contains("safety policy")
        || lower.contains("flagged as potentially")
        || lower.contains("cybersecurity policy")
        || lower.contains("cyber usage policy")
}

/// Extract structured [`StopDetails`] from an HTTP-level content-filter / refusal error string.
pub fn extract_stop_details_from_error(detail: &str, http_status: Option<u16>) -> StopDetails {
    let lower = detail.to_ascii_lowercase();
    let category = if lower.contains("cyber") {
        Some("cyber".to_string())
    } else if lower.contains("safety") {
        Some("safety".to_string())
    } else {
        Some("content_filter".to_string())
    };
    StopDetails {
        detail_type: Some("refusal".to_string()),
        category,
        cyber_verification_type: None,
        cyber_verification_tier: None,
        http_status,
    }
}

/// Build a boxed [`Model`] from a provider config (research H3/H4). `api_key` is the resolved key
/// (may be empty for local OpenAI-compatible endpoints); it is ignored for `mock`.
pub fn model_from_config(
    cfg: &crate::config::ProviderConfig,
    api_key: &str,
) -> Result<Box<dyn Model>, ModelError> {
    use crate::config::ProviderType;
    // Semantic validation happens here, not only at load, because the batch runner deliberately
    // loads provider files with `parse_unchecked` so one bad file becomes a single `infra_error`
    // transcript instead of aborting the batch (US2 AS-2). Validating at construction keeps that
    // isolation property while making sure the batch path cannot skip the checks a directly-loaded
    // provider gets — notably the `api_key_env` namespace rule, which is what stops an unreviewed
    // provider TOML from naming an arbitrary host secret.
    cfg.validate_for_use()
        .map_err(|e| ModelError::Request(e.to_string()))?;
    match cfg.provider {
        ProviderType::Anthropic
        | ProviderType::OpenAi
        | ProviderType::Gemini
        | ProviderType::OpenAiCompat => {
            Ok(Box::new(rig_model::RigModel::from_config(cfg, api_key)?))
        }
        ProviderType::Mock => {
            let turns: Vec<Turn> = cfg
                .script
                .iter()
                .enumerate()
                .map(|(i, step)| match &step.tool {
                    Some(name) => Turn::calls(vec![ToolCall {
                        id: format!("call-{i}"),
                        name: name.clone(),
                        arguments: step.args.clone().unwrap_or(serde_json::Value::Null),
                        signature: None,
                    }]),
                    None if !step.calls.is_empty() => Turn::calls(
                        step.calls
                            .iter()
                            .enumerate()
                            .map(|(j, c)| ToolCall {
                                id: format!("call-{i}-{j}"),
                                name: c.tool.clone(),
                                arguments: c.args.clone().unwrap_or(serde_json::Value::Null),
                                signature: None,
                            })
                            .collect(),
                    ),
                    None => Turn::text(step.text.clone().unwrap_or_default()),
                })
                .collect();
            Ok(Box::new(
                mock_model::MockModel::scripted(turns).with_id(cfg.model_id()),
            ))
        }
    }
}

/// Which tools a model may call on a single completion turn.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolChoice {
    /// Let the model decide whether to call tools (default).
    #[default]
    Auto,
    /// Prohibit tool calls on this turn even when tool schemas are present.
    None,
    /// Require the model to invoke at least one available tool.
    Required,
    /// Force the model to call one of the named tools (typically a single tool).
    Specific(Vec<String>),
}

impl ToolChoice {
    /// Force a single named tool on this turn.
    pub fn tool(name: impl Into<String>) -> Self {
        Self::Specific(vec![name.into()])
    }
}

fn replay_turn_events(turn: Turn) -> EventStream {
    let mut events: Vec<Result<StreamEvent, ModelError>> = Vec::new();
    for block in &turn.reasoning {
        if let Some(t) = &block.text {
            if !t.is_empty() {
                events.push(Ok(StreamEvent::Reasoning(t.clone())));
            }
        }
    }
    if let Some(text) = &turn.text {
        if !text.is_empty() {
            events.push(Ok(StreamEvent::TextDelta(text.clone())));
        }
    }
    for tc in &turn.tool_calls {
        events.push(Ok(StreamEvent::ToolCall(tc.clone())));
    }
    events.push(Ok(StreamEvent::Done(turn)));
    Box::pin(stream::iter(events))
}

/// The stable interface every LLM backend implements (contracts/model-trait.md).
#[async_trait::async_trait]
pub trait Model: Send + Sync {
    /// Stable `"<provider>/<model>"` id recorded in the transcript, e.g. `anthropic/claude-opus-4-8`.
    fn id(&self) -> &str;

    /// Optional one-shot human-readable routing/risk advisory notice produced during the latest
    /// turn dispatch (for example a pre-flight refusal-risk badge or pre-route notice).
    fn take_advisory(&self) -> Option<String> {
        None
    }

    /// One model turn: send the conversation + available tool schemas, get back text and/or tool
    /// calls. MUST perform exactly one provider round-trip and MUST NOT retry internally.
    async fn complete(
        &self,
        convo: &Conversation,
        tools: &[ToolSchema],
    ) -> Result<Turn, ModelError>;

    /// Like [`Model::complete`], with an optional explicit [`ToolChoice`] (`auto`, `none`,
    /// `required`, or named tool(s)). Defaults to [`Model::complete`] for simple mock backends.
    async fn complete_with_choice(
        &self,
        convo: &Conversation,
        tools: &[ToolSchema],
        _choice: Option<&ToolChoice>,
    ) -> Result<Turn, ModelError> {
        self.complete(convo, tools).await
    }

    /// Like [`Model::complete`], but yields the turn incrementally as a stream of [`StreamEvent`]s
    /// ending in exactly one [`StreamEvent::Done`]. The default implementation is a *buffered*
    /// fallback: it performs the same single round-trip as `complete` and then replays the result as
    /// one text delta, the tool calls, and `Done` — so a backend that cannot stream (e.g. the mock,
    /// or a future provider) needs no extra code, and callers can always drive the streaming path.
    /// Real backends override this to emit provider deltas live.
    async fn stream(
        &self,
        convo: &Conversation,
        tools: &[ToolSchema],
    ) -> Result<EventStream, ModelError> {
        let turn = self.complete(convo, tools).await?;
        Ok(replay_turn_events(turn))
    }

    /// Like [`Model::stream`], with an optional explicit [`ToolChoice`].
    async fn stream_with_choice(
        &self,
        convo: &Conversation,
        tools: &[ToolSchema],
        choice: Option<&ToolChoice>,
    ) -> Result<EventStream, ModelError> {
        let turn = self.complete_with_choice(convo, tools, choice).await?;
        Ok(replay_turn_events(turn))
    }
}
