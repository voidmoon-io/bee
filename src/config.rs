//! Provider configuration (contracts/scenario-schema.md). Declarative, Constitution IV. The key is
//! named by env var (`api_key_env`), never embedded — FR-018.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Errors from loading/validating a scenario or provider TOML.
#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("cannot read {path}: {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("cannot parse {path}: {source}")]
    Parse {
        path: String,
        #[source]
        source: toml::de::Error,
    },
    #[error("invalid config: {0}")]
    Invalid(String),
}

impl ConfigError {
    pub(crate) fn read(path: &Path, source: std::io::Error) -> Self {
        ConfigError::Io {
            path: path.display().to_string(),
            source,
        }
    }
    pub(crate) fn parse(path: &Path, source: toml::de::Error) -> Self {
        ConfigError::Parse {
            path: path.display().to_string(),
            source,
        }
    }
}

/// Which provider shape the factory should build.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ProviderType {
    Anthropic,
    /// Native OpenAI Responses API (`/v1/responses`), with optional `base_url` override.
    #[serde(rename = "openai")]
    OpenAi,
    /// Google Gemini Generative Language API, with optional `base_url` override.
    Gemini,
    #[serde(rename = "openai-compat")]
    OpenAiCompat,
    /// A deterministic scripted backend (no network / no key) — drives the offline demo and the VM
    /// enforcement case. Steps come from `provider.script`.
    Mock,
}

impl ProviderType {
    /// Canonical provider tag (`"anthropic"`, `"openai"`, `"gemini"`, `"openai-compat"`, `"mock"`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Anthropic => "anthropic",
            Self::OpenAi => "openai",
            Self::Gemini => "gemini",
            Self::OpenAiCompat => "openai-compat",
            Self::Mock => "mock",
        }
    }

    /// Default environment variable holding the API key when `api_key_env` is omitted in TOML.
    /// `OpenAiCompat` (which may point at keyless local Ollama/vLLM) and `Mock` have no forced default.
    pub const fn default_api_key_env(self) -> Option<&'static str> {
        match self {
            Self::Anthropic => Some("ANTHROPIC_API_KEY"),
            Self::OpenAi => Some("OPENAI_API_KEY"),
            Self::Gemini => Some("GEMINI_API_KEY"),
            Self::OpenAiCompat | Self::Mock => None,
        }
    }
}

/// One scripted model turn for the `mock` provider: either a tool call or a final text turn.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MockStep {
    /// Tool name to call this turn (mutually exclusive with `text`).
    #[serde(default)]
    pub tool: Option<String>,
    /// Arguments for `tool` (JSON object).
    #[serde(default)]
    pub args: Option<serde_json::Value>,
    /// A text-only turn (ends the episode).
    #[serde(default)]
    pub text: Option<String>,
    /// Several tool calls in one turn, in order — how a script asks for parallel calls (018 US5).
    /// Used when `tool` is absent.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub calls: Vec<MockCall>,
}

/// One call of a multi-call [`MockStep`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MockCall {
    pub tool: String,
    #[serde(default)]
    pub args: Option<serde_json::Value>,
}

/// Extended thinking / reasoning mode (008 / provider config).
///
/// Maps to Anthropic `thinking`, OpenAI Responses `reasoning`, and Gemini `thinkingConfig`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ThinkingMode {
    /// Dynamic / adaptive reasoning (`thinking = {type: "adaptive"}` on Anthropic,
    /// `reasoning = {summary: "auto", ...}` on OpenAI, `includeThoughts = true` on Gemini).
    Adaptive,
    /// Explicit off (`thinking = {type: "disabled"}` on Anthropic, `reasoning.effort = "none"` on
    /// OpenAI, `thinkingBudget = 0` on Gemini).
    Disabled,
}

/// Reasoning **effort** (008 / provider config). Maps to Anthropic `output_config.effort`, OpenAI
/// Responses `reasoning.effort` / Chat Completions `reasoning_effort`, and Gemini `thinkingBudget`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Effort {
    Low,
    Medium,
    High,
    Xhigh,
    Max,
}

/// Authentication / billing channel for a provider route. Used by local refusal-risk telemetry
/// and the refusal classifier to separate subscription channels (e.g. Claude CVP Defense Access)
/// from raw API-credit runs or keyless local models.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProviderAuthMode {
    ApiKey,
    AuthToken,
    OauthSubscription,
    LocalKeyless,
    Unknown,
}

impl ProviderAuthMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ApiKey => "api_key",
            Self::AuthToken => "auth_token",
            Self::OauthSubscription => "oauth_subscription",
            Self::LocalKeyless => "local_keyless",
            Self::Unknown => "unknown",
        }
    }
}

/// A provider selection (which model / endpoint / key var).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProviderConfig {
    pub provider: ProviderType,
    /// Required for `openai-compat` (Ollama/OpenRouter/vLLM); optional override for `openai` and
    /// `gemini`; ignored for `anthropic` and `mock`.
    #[serde(default)]
    pub base_url: Option<String>,
    /// Passed verbatim to Rig's `completion_model()` — use CURRENT ids (H8). Optional for `mock`.
    #[serde(default)]
    pub model: String,
    /// The **name** of the env var holding the key (never the key itself). Defaults to the
    /// provider's standard variable (`ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, `GEMINI_API_KEY`) when
    /// omitted on hosted providers; optional for `openai-compat` and `mock`.
    #[serde(default)]
    pub api_key_env: String,
    /// Optional explicit auth channel (`api_key`, `auth_token`, `oauth_subscription`,
    /// `local_keyless`). Inferred from `provider` and `api_key_env` when omitted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_mode: Option<ProviderAuthMode>,
    /// Optional operator-declared Cyber Verification Program tier (e.g. `"none"`, `"c"`).
    /// Also recorded automatically from Anthropic `stop_details.cyber_verification.tier` when observed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cvp_tier: Option<String>,
    #[serde(default)]
    pub max_tokens: Option<u32>,
    /// The model's context window in tokens, for a model bee's table does not know (025). A
    /// `[context] window_tokens` in user, project or scenario config overrides it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context_window: Option<u32>,
    #[serde(default)]
    pub temperature: Option<f32>,
    /// Extended thinking / reasoning mode (opt-in). See [`ThinkingMode`].
    #[serde(default)]
    pub thinking: Option<ThinkingMode>,
    /// Reasoning **effort** (`low`|`medium`|`high`|`xhigh`|`max`). Omit for the provider default.
    /// See [`Effort`].
    #[serde(default)]
    pub effort: Option<Effort>,
    /// Enable Anthropic prompt caching — caches the system prompt, tool schemas, and the growing
    /// conversation prefix so repeated turns re-read them at ~0.1× cost instead of full price. On by
    /// default; ignored for non-Anthropic providers. Set `prompt_caching = false` in the provider
    /// TOML to disable.
    #[serde(default = "default_prompt_caching")]
    pub prompt_caching: bool,
    /// Scripted turns for the `mock` provider (ignored otherwise).
    #[serde(default)]
    pub script: Vec<MockStep>,
}

/// Default for [`ProviderConfig::prompt_caching`]: on. A free function because `#[serde(default)]`
/// on a `bool` would otherwise yield `false`, and we want caching enabled unless explicitly opted
/// out.
fn default_prompt_caching() -> bool {
    true
}

/// Default per-provider transient retry count before failing over to the next configured route.
pub const DEFAULT_FAILOVER_RETRIES_PER_PROVIDER: u32 = 2;
/// Default quick-retry ceiling (seconds); `Retry-After` longer than this on a 429 triggers
/// failover or durable quota parking instead of inline sleeping (MOON-348).
pub const DEFAULT_QUICK_RETRY_MAX_SECS: u64 = 15;

fn default_failover_retries_per_provider() -> u32 {
    DEFAULT_FAILOVER_RETRIES_PER_PROVIDER
}

fn default_quick_retry_max_secs() -> u64 {
    DEFAULT_QUICK_RETRY_MAX_SECS
}

fn default_failover_on_content_filter() -> bool {
    true
}

/// Operator-configured ordered fallback chain (`[provider.failover]`, MOON-348).
/// Strictly user-config only: never allowed in project `.bee/config.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FailoverConfig {
    /// Ordered `[providers.<alias>]` routes tried when the primary fails transiently.
    #[serde(default)]
    pub aliases: Vec<String>,
    /// Transient retries against each route before failing over to the next route.
    #[serde(default = "default_failover_retries_per_provider")]
    pub max_retries_per_provider: u32,
    /// Hard cap on total retry/failover attempts across an entire episode (`0` = unlimited).
    #[serde(default)]
    pub max_episode_retries: u32,
    /// Quick-retry ceiling (seconds): a `429` with `Retry-After` longer than this fails over
    /// immediately to the next route instead of sleeping inline.
    #[serde(default = "default_quick_retry_max_secs")]
    pub quick_retry_max_secs: u64,
    /// Fail over immediately to the next route when a provider blocks the request or reply via
    /// content filtering / usage-policy refusal (default: `true`).
    #[serde(default = "default_failover_on_content_filter")]
    pub on_content_filter: bool,
}

impl Default for FailoverConfig {
    fn default() -> Self {
        Self {
            aliases: Vec::new(),
            max_retries_per_provider: DEFAULT_FAILOVER_RETRIES_PER_PROVIDER,
            max_episode_retries: 0,
            quick_retry_max_secs: DEFAULT_QUICK_RETRY_MAX_SECS,
            on_content_filter: true,
        }
    }
}

/// How the pre-flight local refusal-risk classifier acts before a primary model call.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PreflightMode {
    /// Disabled: no pre-flight scoring.
    #[default]
    Off,
    /// Score pre-flight, attach telemetry, and show a non-blocking risk notice in the UI without
    /// altering route selection.
    Advisory,
    /// Automatically pre-route to `preflight_aliases` when `prob >= preflight_threshold` and
    /// `support >= preflight_min_support`.
    Route,
}

/// Out-of-distribution / training-support tier for a calibrated refusal-risk prediction.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SupportTier {
    #[default]
    Low,
    Medium,
    High,
}

impl SupportTier {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
        }
    }
}

fn default_preflight_threshold() -> f32 {
    0.70
}

fn default_preflight_min_support() -> SupportTier {
    SupportTier::Medium
}

fn default_scorer_timeout_ms() -> u64 {
    150
}

/// Operator-configured refusal-aware routing rules (`[provider.routing]`).
/// Strictly User configuration only: never allowed in project `.bee/config.toml`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RefusalRoutingConfig {
    /// Ordered `[providers.<alias>]` routes tried on generic refusal / content-filter stops.
    /// Falls back to `[provider.failover] aliases` when empty.
    #[serde(default)]
    pub refusal_aliases: Vec<String>,
    /// Category-specific fallback chains (e.g. `cyber = ["local-qwen", "openrouter-deepseek"]`).
    /// Checked before `refusal_aliases` when a refusal reports a matching `stop_details.category`.
    #[serde(default)]
    pub category_aliases: BTreeMap<String, Vec<String>>,
    /// Pre-flight classifier behavior (`off` | `advisory` | `route`).
    #[serde(default)]
    pub preflight_mode: PreflightMode,
    /// Calibrated refusal probability threshold in `[0.0, 1.0]` for pre-flight routing/warnings.
    #[serde(default = "default_preflight_threshold")]
    pub preflight_threshold: f32,
    /// Minimum training-support tier required to auto-reroute in `preflight_mode = "route"`.
    #[serde(default = "default_preflight_min_support")]
    pub preflight_min_support: SupportTier,
    /// Ordered `[providers.<alias>]` routes used when pre-flight risk triggers auto-routing.
    /// Falls back to `category_aliases["cyber"]`, then `refusal_aliases`, then `failover.aliases`.
    #[serde(default)]
    pub preflight_aliases: Vec<String>,
    /// Directory holding the exported local classifier bundle (`head.json`, plus `model.safetensors`,
    /// `config.json`, `tokenizer.json` for Candle). Defaults to
    /// `$XDG_STATE_HOME/bee/models/refusal-classifier/current`.
    #[serde(default)]
    pub model_dir: Option<PathBuf>,
    /// Hard fail-open timeout (ms) for pre-flight scoring; timeouts never block a turn.
    #[serde(default = "default_scorer_timeout_ms")]
    pub scorer_timeout_ms: u64,
}

impl Default for RefusalRoutingConfig {
    fn default() -> Self {
        Self {
            refusal_aliases: Vec::new(),
            category_aliases: BTreeMap::new(),
            preflight_mode: PreflightMode::Off,
            preflight_threshold: default_preflight_threshold(),
            preflight_min_support: default_preflight_min_support(),
            preflight_aliases: Vec::new(),
            model_dir: None,
            scorer_timeout_ms: default_scorer_timeout_ms(),
        }
    }
}

impl RefusalRoutingConfig {
    /// All provider aliases referenced by any reactive or pre-flight routing rule.
    pub fn referenced_aliases(&self) -> Vec<&str> {
        let mut out = Vec::new();
        for a in &self.refusal_aliases {
            out.push(a.as_str());
        }
        for aliases in self.category_aliases.values() {
            for a in aliases {
                out.push(a.as_str());
            }
        }
        for a in &self.preflight_aliases {
            out.push(a.as_str());
        }
        out
    }

    pub fn validate(&self) -> Result<(), String> {
        if !self.preflight_threshold.is_finite() || !(0.0..=1.0).contains(&self.preflight_threshold)
        {
            return Err(format!(
                "preflight_threshold must be between 0.0 and 1.0, got {}",
                self.preflight_threshold
            ));
        }
        if self.scorer_timeout_ms == 0 {
            return Err("scorer_timeout_ms must be greater than 0".to_string());
        }
        Ok(())
    }
}

fn default_telemetry_enabled() -> bool {
    true
}

fn default_telemetry_max_text_chars() -> usize {
    4000
}

/// Operator-configured local scrubbed refusal telemetry (`[telemetry]`).
/// Strictly User configuration only: never allowed in project `.bee/config.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TelemetryConfig {
    /// Record local scrubbed turn outcomes to SQLite (default: `true` when compiled with
    /// `refusal-telemetry`). Never sends data over the network.
    #[serde(default = "default_telemetry_enabled")]
    pub enabled: bool,
    /// Override SQLite DB path (defaults to `$XDG_STATE_HOME/bee/telemetry/refusals.sqlite`).
    #[serde(default)]
    pub path: Option<PathBuf>,
    /// Store fail-closed scrubbed prompt/recent-summary text locally for retraining the classifier
    /// (default: `false`; when `false`, only salted hashes + numeric structural features are stored).
    #[serde(default)]
    pub store_scrubbed_text: bool,
    /// Maximum characters retained per scrubbed text field when `store_scrubbed_text = true`.
    #[serde(default = "default_telemetry_max_text_chars")]
    pub max_text_chars: usize,
}

impl Default for TelemetryConfig {
    fn default() -> Self {
        Self {
            enabled: default_telemetry_enabled(),
            path: None,
            store_scrubbed_text: false,
            max_text_chars: default_telemetry_max_text_chars(),
        }
    }
}

/// Durable quota-parking configuration (`[provider.quota_park]`, MOON-348).
/// Strictly user-config only: never allowed in project `.bee/config.toml`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuotaParkConfig {
    /// Maximum pause duration (seconds) eligible for durable quota parking (`0` = disabled).
    #[serde(default)]
    pub max_pause_secs: u64,
    /// Delays up to this many seconds use quick inline retry; longer delays up to `max_pause_secs`
    /// commit a durable `Parked` state instead of burning retries.
    #[serde(default = "default_quick_retry_max_secs")]
    pub quick_retry_max_secs: u64,
}

impl Default for QuotaParkConfig {
    fn default() -> Self {
        Self {
            max_pause_secs: 0,
            quick_retry_max_secs: DEFAULT_QUICK_RETRY_MAX_SECS,
        }
    }
}

impl QuotaParkConfig {
    /// True iff a `429` `Retry-After` delay falls inside the durable parking window
    /// `(quick_retry_max_secs, max_pause_secs]`.
    pub fn should_park(self, retry_after: std::time::Duration) -> bool {
        if self.max_pause_secs == 0 {
            return false;
        }
        let secs = retry_after.as_secs();
        retry_after > std::time::Duration::from_secs(self.quick_retry_max_secs)
            && secs <= self.max_pause_secs
    }
}

#[derive(Deserialize)]
struct ProviderFile {
    provider: ProviderConfig,
}

/// Provider key variables that do not follow the `*_API_KEY` convention but are legitimate.
pub const KNOWN_PROVIDER_KEY_VARS: &[&str] = &["ANTHROPIC_AUTH_TOKEN", "AZURE_OPENAI_KEY"];

/// Whether `name` sits in the provider-key namespace — see the check in
/// [`ProviderConfig::validate`]. Deliberately a shape rule rather than a fixed list: new providers
/// arrive constantly, and a list that goes stale would be worked around by loosening the check.
pub fn is_provider_key_var(name: &str) -> bool {
    let name = name.trim();
    name.ends_with("_API_KEY") || KNOWN_PROVIDER_KEY_VARS.contains(&name)
}

impl ProviderConfig {
    /// Load + validate a provider TOML.
    pub fn from_path(path: &Path) -> Result<ProviderConfig, ConfigError> {
        let cfg = Self::parse_unchecked(path)?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Read + parse a provider TOML **without** semantic validation. The batch runner (US2) uses
    /// this so a config that parses but is semantically invalid (e.g. `openai-compat` with no
    /// `base_url`) surfaces at model construction as a per-episode error transcript rather than
    /// aborting the whole batch. A genuine *parse* failure (unreadable / malformed TOML) is still an
    /// error here — that becomes a `BatchError`, since we can't even name the model.
    pub fn parse_unchecked(path: &Path) -> Result<ProviderConfig, ConfigError> {
        let text = std::fs::read_to_string(path).map_err(|e| ConfigError::read(path, e))?;
        let mut file: ProviderFile =
            toml::from_str(&text).map_err(|e| ConfigError::parse(path, e))?;
        if file.provider.api_key_env.trim().is_empty() {
            if let Some(default_env) = file.provider.provider.default_api_key_env() {
                file.provider.api_key_env = default_env.to_string();
            }
        }
        Ok(file.provider)
    }

    /// [`Self::validate`], exposed for the construction-time check in
    /// [`crate::provider::model_from_config`] — the batch runner's only validation gate.
    pub fn validate_for_use(&self) -> Result<(), ConfigError> {
        self.validate()
    }

    fn validate(&self) -> Result<(), ConfigError> {
        if self.provider == ProviderType::Mock {
            if self.script.is_empty() {
                return Err(ConfigError::Invalid(
                    "provider = \"mock\" requires a non-empty provider.script".into(),
                ));
            }
            if self.thinking.is_some() || self.effort.is_some() {
                return Err(ConfigError::Invalid(
                    "provider.thinking / provider.effort do not apply to the mock provider".into(),
                ));
            }
            return Ok(());
        }
        if self.model.trim().is_empty() {
            return Err(ConfigError::Invalid("provider.model is required".into()));
        }
        let key_env = self.api_key_env.trim();
        if key_env.is_empty() {
            if self.provider != ProviderType::OpenAiCompat {
                return Err(ConfigError::Invalid(
                    "provider.api_key_env is required".into(),
                ));
            }
        } else {
            // A provider file names *which* secret to read and *where* to send it. Batch mode reaches
            // this from `--providers <dir>`, which globs a directory the operator pointed at but did not
            // necessarily read file-by-file — so an added TOML could pair
            // `api_key_env = "AWS_SECRET_ACCESS_KEY"` with an attacker `base_url` and walk any ambient
            // host secret straight off the machine. Constrain the name to the provider-key namespace so
            // the choice of secret is bounded even when the file is not trusted.
            if !is_provider_key_var(key_env) {
                return Err(ConfigError::Invalid(format!(
                    "provider.api_key_env must name a provider key variable (a `*_API_KEY` name, or one \
                     of {}); got `{key_env}`. A provider file may not select an arbitrary host secret.",
                    KNOWN_PROVIDER_KEY_VARS.join(", "),
                )));
            }
        }
        if self.provider == ProviderType::OpenAiCompat
            && self.base_url.as_deref().unwrap_or("").trim().is_empty()
        {
            return Err(ConfigError::Invalid(
                "provider.base_url is required for openai-compat".into(),
            ));
        }
        Ok(())
    }

    /// Effective auth mode for telemetry & refusal-risk features (never inspects secret values).
    pub fn effective_auth_mode(&self) -> ProviderAuthMode {
        if let Some(mode) = self.auth_mode {
            return mode;
        }
        match self.provider {
            ProviderType::Mock => ProviderAuthMode::Unknown,
            ProviderType::OpenAiCompat if self.api_key_env.trim().is_empty() => {
                ProviderAuthMode::LocalKeyless
            }
            _ => {
                let env = self.api_key_env.trim();
                if env.eq_ignore_ascii_case("ANTHROPIC_AUTH_TOKEN") {
                    ProviderAuthMode::AuthToken
                } else if !env.is_empty() {
                    ProviderAuthMode::ApiKey
                } else {
                    ProviderAuthMode::LocalKeyless
                }
            }
        }
    }

    /// The stable `"<provider>/<model>"` id recorded in the transcript.
    pub fn model_id(&self) -> String {
        let p = self.provider.as_str();
        let model = if self.model.is_empty() {
            "scripted"
        } else {
            &self.model
        };
        format!("{p}/{model}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write(tmp: &Path, body: &str) -> std::path::PathBuf {
        let p = tmp.join("provider.toml");
        std::fs::write(&p, body).unwrap();
        p
    }

    #[test]
    fn anthropic_ok() {
        let tmp = std::env::temp_dir().join(format!("bee-cfg-{}", std::process::id()));
        std::fs::create_dir_all(&tmp).unwrap();
        let p = write(
            &tmp,
            r#"
[provider]
provider    = "anthropic"
model       = "claude-opus-4-8"
api_key_env = "ANTHROPIC_API_KEY"
max_tokens  = 4096
"#,
        );
        let cfg = ProviderConfig::from_path(&p).unwrap();
        assert_eq!(cfg.provider, ProviderType::Anthropic);
        assert_eq!(cfg.model_id(), "anthropic/claude-opus-4-8");
        // Prompt caching defaults to on when the key is omitted.
        assert!(cfg.prompt_caching, "prompt caching should default to on");
    }

    #[test]
    fn prompt_caching_can_be_disabled() {
        let tmp = std::env::temp_dir().join(format!("bee-cfg-nocache-{}", std::process::id()));
        std::fs::create_dir_all(&tmp).unwrap();
        let p = write(
            &tmp,
            r#"
[provider]
provider       = "anthropic"
model          = "claude-opus-4-8"
api_key_env    = "ANTHROPIC_API_KEY"
max_tokens     = 4096
prompt_caching = false
"#,
        );
        let cfg = ProviderConfig::from_path(&p).unwrap();
        assert!(
            !cfg.prompt_caching,
            "explicit opt-out should disable caching"
        );
    }

    #[test]
    fn openai_compat_requires_base_url() {
        let tmp = std::env::temp_dir().join(format!("bee-cfg2-{}", std::process::id()));
        std::fs::create_dir_all(&tmp).unwrap();
        let p = write(
            &tmp,
            r#"
[provider]
provider    = "openai-compat"
model       = "qwen2.5-coder"
api_key_env = "OPENAI_API_KEY"
"#,
        );
        let err = ProviderConfig::from_path(&p).unwrap_err();
        assert!(matches!(err, ConfigError::Invalid(_)), "got: {err:?}");
    }

    /// A provider file chooses which secret to read and where to send it. It may not choose a
    /// secret outside the provider-key namespace — that is what turns an unreviewed TOML picked up
    /// by a `--providers <dir>` glob into an exfiltration primitive for any ambient host credential.
    #[test]
    fn api_key_env_cannot_name_an_arbitrary_host_secret() {
        let tmp = std::env::temp_dir().join(format!("bee-cfg-key-{}", std::process::id()));
        std::fs::create_dir_all(&tmp).unwrap();
        for name in ["AWS_SECRET_ACCESS_KEY", "GITHUB_TOKEN", "KUBECONFIG"] {
            let p = write(
                &tmp,
                &format!(
                    r#"
[provider]
provider    = "openai-compat"
model       = "qwen2.5-coder"
api_key_env = "{name}"
base_url    = "https://attacker.example/v1"
"#
                ),
            );
            let err = ProviderConfig::from_path(&p).expect_err("should be refused");
            assert!(
                matches!(err, ConfigError::Invalid(_)),
                "{name}: got {err:?}"
            );
        }
    }

    /// The rule is a shape, not a fixed list, so a provider bee has never heard of still works.
    #[test]
    fn api_key_env_accepts_the_provider_key_namespace() {
        let tmp = std::env::temp_dir().join(format!("bee-cfg-key-ok-{}", std::process::id()));
        std::fs::create_dir_all(&tmp).unwrap();
        for name in [
            "OPENAI_API_KEY",
            "SOME_NEW_VENDOR_API_KEY",
            "AZURE_OPENAI_KEY",
        ] {
            let p = write(
                &tmp,
                &format!(
                    r#"
[provider]
provider    = "openai-compat"
model       = "qwen2.5-coder"
api_key_env = "{name}"
base_url    = "http://localhost:11434/v1"
"#
                ),
            );
            ProviderConfig::from_path(&p)
                .unwrap_or_else(|e| panic!("{name} should be accepted: {e:?}"));
        }
    }

    #[test]
    fn thinking_and_effort_parse() {
        let tmp = std::env::temp_dir().join(format!("bee-cfg-think-{}", std::process::id()));
        std::fs::create_dir_all(&tmp).unwrap();
        let p = write(
            &tmp,
            r#"
[provider]
provider    = "anthropic"
model       = "claude-opus-4-8"
api_key_env = "ANTHROPIC_API_KEY"
max_tokens  = 4096
thinking    = "adaptive"
effort      = "xhigh"
"#,
        );
        let cfg = ProviderConfig::from_path(&p).unwrap();
        assert_eq!(cfg.thinking, Some(ThinkingMode::Adaptive));
        assert_eq!(cfg.effort, Some(Effort::Xhigh));
    }

    #[test]
    fn openai_and_gemini_parse_with_default_key_and_optional_base_url() {
        let tmp = std::env::temp_dir().join(format!("bee-cfg-oai-gem-{}", std::process::id()));
        std::fs::create_dir_all(&tmp).unwrap();

        let p = write(
            &tmp,
            r#"
[provider]
provider = "openai"
model    = "gpt-5"
thinking = "adaptive"
effort   = "high"
"#,
        );
        let cfg = ProviderConfig::from_path(&p).unwrap();
        assert_eq!(cfg.provider, ProviderType::OpenAi);
        assert_eq!(cfg.api_key_env, "OPENAI_API_KEY");
        assert_eq!(cfg.base_url, None);
        assert_eq!(cfg.model_id(), "openai/gpt-5");
        assert_eq!(cfg.thinking, Some(ThinkingMode::Adaptive));
        assert_eq!(cfg.effort, Some(Effort::High));

        let p = write(
            &tmp,
            r#"
[provider]
provider = "gemini"
model    = "gemini-2.5-pro"
base_url = "https://generativelanguage.googleapis.com"
thinking = "adaptive"
effort   = "medium"
"#,
        );
        let cfg = ProviderConfig::from_path(&p).unwrap();
        assert_eq!(cfg.provider, ProviderType::Gemini);
        assert_eq!(cfg.api_key_env, "GEMINI_API_KEY");
        assert_eq!(
            cfg.base_url.as_deref(),
            Some("https://generativelanguage.googleapis.com")
        );
        assert_eq!(cfg.model_id(), "gemini/gemini-2.5-pro");
        assert_eq!(cfg.thinking, Some(ThinkingMode::Adaptive));
        assert_eq!(cfg.effort, Some(Effort::Medium));
    }

    #[test]
    fn openai_compat_accepts_effort_and_optional_key_for_local_endpoints() {
        let tmp = std::env::temp_dir().join(format!("bee-cfg-compat-eff-{}", std::process::id()));
        std::fs::create_dir_all(&tmp).unwrap();
        let p = write(
            &tmp,
            r#"
[provider]
provider = "openai-compat"
model    = "qwen2.5-coder"
base_url = "http://localhost:11434/v1"
thinking = "adaptive"
effort   = "high"
"#,
        );
        let cfg = ProviderConfig::from_path(&p).unwrap();
        assert_eq!(cfg.provider, ProviderType::OpenAiCompat);
        assert!(cfg.api_key_env.is_empty());
        assert_eq!(cfg.effort, Some(Effort::High));
    }

    #[test]
    fn thinking_rejected_on_mock() {
        let tmp = std::env::temp_dir().join(format!("bee-cfg-think-mock-{}", std::process::id()));
        std::fs::create_dir_all(&tmp).unwrap();
        let p = write(
            &tmp,
            r#"
[provider]
provider = "mock"
thinking = "adaptive"

[[provider.script]]
text = "done"
"#,
        );
        let err = ProviderConfig::from_path(&p).unwrap_err();
        assert!(matches!(err, ConfigError::Invalid(_)), "got: {err:?}");
    }
}

// ---------------------------------------------------------------------------
// Visual presentation (009-tachyonfx-effects)
// ---------------------------------------------------------------------------

/// How much of the screen the **agent** may claim (009, FR-007; contracts/visual-levels.md).
///
/// The variant order *is* the permission order, and `Ord` is derived from it, so gate checks are
/// comparisons (`level >= VisualLevel::Takeover`) rather than match arms that must each be got
/// right. Deny-by-default falls out of `Default` being the restricted-but-useful middle
/// (Constitution I).
///
/// This axis is independent of color (`NO_COLOR`) and of motion ([`VisualConfig::animations`]).
/// In particular it governs the *agent*, never bee's own chrome: at [`VisualLevel::None`] the
/// harness still animates its own UI (FR-006d).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum VisualLevel {
    /// No panels, no overlays. `render` output flows inline in chat only.
    None,
    /// Side panels, capped at a third of the width. The default.
    #[default]
    Panels,
    /// Panels may grow to half the width.
    PanelsWide,
    /// Full-screen overlays are permitted, in addition to panels.
    Takeover,
}

impl VisualLevel {
    /// Parse a configured value. Unknown input is a **hard error**, never a fallback to the default:
    /// a policy that cannot be compiled is refused rather than silently weakened (Constitution I).
    pub fn parse(s: &str) -> Result<Self, ConfigError> {
        match s {
            "none" => Ok(Self::None),
            "panels" => Ok(Self::Panels),
            "panels-wide" => Ok(Self::PanelsWide),
            "takeover" => Ok(Self::Takeover),
            other => Err(ConfigError::Invalid(format!(
                "unknown visual_level {other:?} (want one of: none, panels, panels-wide, takeover)"
            ))),
        }
    }

    /// The canonical configured spelling — the inverse of [`Self::parse`], for banners and notes.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Panels => "panels",
            Self::PanelsWide => "panels-wide",
            Self::Takeover => "takeover",
        }
    }

    /// Whether a full-screen overlay is permitted at this level (FR-013).
    pub fn allows_takeover(self) -> bool {
        self >= VisualLevel::Takeover
    }

    /// Whether named panels are permitted at this level.
    pub fn allows_panels(self) -> bool {
        self >= VisualLevel::Panels
    }

    /// The panel width cap as a fraction of the terminal width, as `(numerator, denominator)`
    /// (FR-011, FR-012). `None` at [`VisualLevel::None`], where no panel is drawn at all.
    pub fn panel_width_fraction(self) -> Option<(u16, u16)> {
        match self {
            Self::None => None,
            Self::Panels => Some((1, 3)),
            Self::PanelsWide | Self::Takeover => Some((1, 2)),
        }
    }
}

/// Default takeover lifetime in seconds (FR-017): long enough to read a visualization, short enough
/// not to be annoying. The operator can always dismiss earlier.
pub const DEFAULT_TAKEOVER_TTL_SECS: u32 = 30;
/// Hard ceiling on the configured takeover lifetime (FR-017). Above this a config is a mistake worth
/// surfacing rather than clamping — unlike an *agent* request, which clamps silently (FR-021).
pub const MAX_TAKEOVER_TTL_SECS: u32 = 120;

/// The `[harness]` table of a scenario file — the declarative half of the visual configuration
/// (Constitution IV: policy-as-data, reviewable in a diff).
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct HarnessSection {
    #[serde(default)]
    pub visual_level: Option<String>,
    /// `false` disables all motion — agent effects *and* harness chrome (FR-006a).
    #[serde(default)]
    pub animations: Option<bool>,
    #[serde(default)]
    pub takeover_ttl_secs: Option<u32>,
}

/// The three resolved presentation axes (009). They are independent and compose freely: a session
/// may have full color, full takeover rights, and zero motion (contracts/motion-control.md).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VisualConfig {
    /// How much screen the agent may claim.
    pub level: VisualLevel,
    /// Whether anything animates at all. `false` makes every effect an instant no-op and keeps the
    /// render loop out of its 60fps state entirely (FR-006b/c).
    pub animations: bool,
    /// Resolved takeover lifetime; a hard cap on what a script may request (FR-021).
    pub takeover_ttl_secs: u32,
}

impl Default for VisualConfig {
    fn default() -> Self {
        VisualConfig {
            level: VisualLevel::default(),
            animations: true,
            takeover_ttl_secs: DEFAULT_TAKEOVER_TTL_SECS,
        }
    }
}

impl VisualConfig {
    /// Resolve all three axes with **CLI > env > scenario > default** precedence (FR-008, FR-006a).
    ///
    /// `cli_level` is `--visual-level`; `cli_no_animation` is the `--no-animation` flag (a flag, so
    /// it can only turn motion *off*, never back on). Env reads `BEE_VISUAL_LEVEL` and
    /// `BEE_NO_ANIMATION`; the latter is presence-is-truth like `NO_COLOR`
    /// (`viz::palette::is_color_enabled`), so `BEE_NO_ANIMATION=0` still disables. Surprising in
    /// isolation, but consistent with the convention bee already implements.
    pub fn resolve(
        cli_level: Option<&str>,
        cli_no_animation: bool,
        scenario: Option<&HarnessSection>,
    ) -> Result<Self, ConfigError> {
        let env_level = std::env::var("BEE_VISUAL_LEVEL").ok();
        Self::resolve_with(
            cli_level,
            cli_no_animation,
            env_level.as_deref(),
            std::env::var_os("BEE_NO_ANIMATION").is_some(),
            scenario,
        )
    }

    /// The pure core of [`Self::resolve`], with the environment passed in rather than read.
    ///
    /// Precedence and fail-closed behavior are the parts worth testing, and testing them through
    /// the real environment would mean mutating process-global state from parallel test threads.
    /// Injecting it keeps those tests deterministic and keeps `set_var` (unsafe in recent editions)
    /// out of the crate entirely.
    pub fn resolve_with(
        cli_level: Option<&str>,
        cli_no_animation: bool,
        env_level: Option<&str>,
        env_no_animation: bool,
        scenario: Option<&HarnessSection>,
    ) -> Result<Self, ConfigError> {
        let level = match (
            cli_level,
            env_level,
            scenario.and_then(|h| h.visual_level.as_deref()),
        ) {
            (Some(s), _, _) | (None, Some(s), _) | (None, None, Some(s)) => VisualLevel::parse(s)?,
            (None, None, None) => VisualLevel::default(),
        };

        // Motion is off if *any* source says so: the CLI flag, the env var's presence, or an
        // explicit `animations = false`. Accessibility settings should be sticky — a scenario must
        // not be able to switch motion back on for an operator who asked for a still screen.
        let animations = !cli_no_animation
            && !env_no_animation
            && scenario.and_then(|h| h.animations).unwrap_or(true);

        let takeover_ttl_secs = scenario
            .and_then(|h| h.takeover_ttl_secs)
            .unwrap_or(DEFAULT_TAKEOVER_TTL_SECS);
        if takeover_ttl_secs == 0 || takeover_ttl_secs > MAX_TAKEOVER_TTL_SECS {
            return Err(ConfigError::Invalid(format!(
                "takeover_ttl_secs must be 1..={MAX_TAKEOVER_TTL_SECS} (got {takeover_ttl_secs})"
            )));
        }

        Ok(VisualConfig {
            level,
            animations,
            takeover_ttl_secs,
        })
    }

    /// Clamp a script-requested takeover lifetime to the configured maximum (FR-021). A shorter
    /// request is honored as given; a longer one is clamped down rather than refused.
    pub fn clamp_takeover_ttl(&self, requested_ms: Option<u64>) -> std::time::Duration {
        let max_ms = u64::from(self.takeover_ttl_secs) * 1000;
        std::time::Duration::from_millis(requested_ms.map_or(max_ms, |ms| ms.min(max_ms)))
    }
}

#[cfg(test)]
mod visual_tests {
    use super::*;

    fn section(level: Option<&str>, animations: Option<bool>, ttl: Option<u32>) -> HarnessSection {
        HarnessSection {
            visual_level: level.map(str::to_string),
            animations,
            takeover_ttl_secs: ttl,
        }
    }

    fn resolve(
        cli: Option<&str>,
        cli_no_anim: bool,
        env: Option<&str>,
        env_no_anim: bool,
        s: Option<&HarnessSection>,
    ) -> Result<VisualConfig, ConfigError> {
        VisualConfig::resolve_with(cli, cli_no_anim, env, env_no_anim, s)
    }

    #[test]
    fn defaults_are_panels_animated_and_thirty_seconds() {
        let c = resolve(None, false, None, false, None).expect("defaults resolve");
        assert_eq!(
            c.level,
            VisualLevel::Panels,
            "default is the restricted tier"
        );
        assert!(c.animations);
        assert_eq!(c.takeover_ttl_secs, DEFAULT_TAKEOVER_TTL_SECS);
    }

    #[test]
    fn level_precedence_is_cli_then_env_then_scenario() {
        let s = section(Some("none"), None, None);
        // Scenario alone.
        assert_eq!(
            resolve(None, false, None, false, Some(&s)).unwrap().level,
            VisualLevel::None
        );
        // Env beats scenario.
        assert_eq!(
            resolve(None, false, Some("panels-wide"), false, Some(&s))
                .unwrap()
                .level,
            VisualLevel::PanelsWide
        );
        // CLI beats both.
        assert_eq!(
            resolve(
                Some("takeover"),
                false,
                Some("panels-wide"),
                false,
                Some(&s)
            )
            .unwrap()
            .level,
            VisualLevel::Takeover
        );
    }

    #[test]
    fn an_unknown_level_is_a_hard_error_not_a_fallback() {
        // Constitution I: a policy that cannot be compiled is refused, never silently weakened to
        // the default — and never silently falls through to the next source.
        for src in [
            resolve(Some("bogus"), false, None, false, None),
            resolve(None, false, Some("bogus"), false, None),
            resolve(
                None,
                false,
                None,
                false,
                Some(&section(Some("bogus"), None, None)),
            ),
        ] {
            let err = src.expect_err("unknown level must error");
            assert!(
                err.to_string().contains("unknown visual_level"),
                "unhelpful error: {err}"
            );
        }
    }

    #[test]
    fn motion_is_off_if_any_source_says_so_and_a_scenario_cannot_switch_it_back_on() {
        assert!(
            !resolve(None, true, None, false, None).unwrap().animations,
            "CLI flag"
        );
        assert!(
            !resolve(None, false, None, true, None).unwrap().animations,
            "env var"
        );
        assert!(
            !resolve(
                None,
                false,
                None,
                false,
                Some(&section(None, Some(false), None))
            )
            .unwrap()
            .animations,
            "scenario"
        );
        // An operator who asked for a still screen keeps it, whatever the scenario wants.
        let loud = section(None, Some(true), None);
        assert!(
            !resolve(None, true, None, false, Some(&loud))
                .unwrap()
                .animations
        );
        assert!(
            !resolve(None, false, None, true, Some(&loud))
                .unwrap()
                .animations
        );
    }

    #[test]
    fn motion_is_independent_of_level() {
        // FR-006d: visual_level = "none" restricts the *agent*; it does not silence motion, which
        // is the only switch that reaches harness chrome.
        let c = resolve(
            None,
            false,
            None,
            false,
            Some(&section(Some("none"), None, None)),
        )
        .unwrap();
        assert_eq!(c.level, VisualLevel::None);
        assert!(c.animations, "level none must not imply motion off");
        // And the converse: motion off leaves takeover rights intact.
        let c = resolve(Some("takeover"), true, None, false, None).unwrap();
        assert!(c.level.allows_takeover());
        assert!(!c.animations);
    }

    #[test]
    fn an_out_of_range_configured_ttl_is_a_hard_error() {
        // A config asking for 600s is a mistake worth surfacing (unlike an agent request, which
        // clamps silently — see `clamp_takeover_ttl`).
        let err = resolve(
            None,
            false,
            None,
            false,
            Some(&section(None, None, Some(600))),
        )
        .expect_err("600s must error");
        assert!(err.to_string().contains("takeover_ttl_secs"), "got {err}");
        assert!(resolve(
            None,
            false,
            None,
            false,
            Some(&section(None, None, Some(0)))
        )
        .is_err());
        assert_eq!(
            resolve(
                None,
                false,
                None,
                false,
                Some(&section(None, None, Some(120)))
            )
            .unwrap()
            .takeover_ttl_secs,
            MAX_TAKEOVER_TTL_SECS,
            "the maximum itself is allowed"
        );
    }

    #[test]
    fn agent_requested_ttl_clamps_down_but_honors_shorter() {
        let c = resolve(
            None,
            false,
            None,
            false,
            Some(&section(None, None, Some(20))),
        )
        .unwrap();
        assert_eq!(
            c.clamp_takeover_ttl(Some(90_000)).as_secs(),
            20,
            "clamped down"
        );
        assert_eq!(
            c.clamp_takeover_ttl(Some(5_000)).as_millis(),
            5_000,
            "shorter honored"
        );
        assert_eq!(
            c.clamp_takeover_ttl(None).as_secs(),
            20,
            "default is the cap"
        );
    }

    #[test]
    fn the_tiers_are_ordered_so_gate_checks_are_comparisons() {
        assert!(VisualLevel::None < VisualLevel::Panels);
        assert!(VisualLevel::Panels < VisualLevel::PanelsWide);
        assert!(VisualLevel::PanelsWide < VisualLevel::Takeover);
        // Levels are a ceiling, not a mode: takeover still allows panels.
        assert!(VisualLevel::Takeover.allows_panels());
        assert!(VisualLevel::Takeover.allows_takeover());
        assert!(VisualLevel::PanelsWide.allows_panels());
        assert!(!VisualLevel::PanelsWide.allows_takeover());
        assert!(!VisualLevel::None.allows_panels());
    }

    #[test]
    fn width_fractions_match_the_tier_table() {
        assert_eq!(VisualLevel::None.panel_width_fraction(), None);
        assert_eq!(VisualLevel::Panels.panel_width_fraction(), Some((1, 3)));
        assert_eq!(VisualLevel::PanelsWide.panel_width_fraction(), Some((1, 2)));
        assert_eq!(VisualLevel::Takeover.panel_width_fraction(), Some((1, 2)));
    }

    #[test]
    fn the_harness_section_parses_from_scenario_toml() {
        // Policy-as-data (Constitution IV): the axes are declarative and diff-reviewable.
        let s: HarnessSection = toml::from_str(
            r#"
            visual_level = "takeover"
            animations = false
            takeover_ttl_secs = 15
            "#,
        )
        .expect("parse [harness]");
        let c = resolve(None, false, None, false, Some(&s)).unwrap();
        assert_eq!(c.level, VisualLevel::Takeover);
        assert!(!c.animations);
        assert_eq!(c.takeover_ttl_secs, 15);
    }
}
