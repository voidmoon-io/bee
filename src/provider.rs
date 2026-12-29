//! The provider seam (research H3): value types every backend speaks, plus the [`Model`] trait.
//!
//! All Rig types stay behind this seam — harness code and tests depend on these plain types, never
//! on `rig-core`. Two impls ship: [`mock_model::MockModel`] (offline, scripted) and
//! `rig_model::RigModel` (Anthropic, OpenAI, Gemini and openai-compat).

pub mod failover;
pub mod framing;
pub mod limits;
pub mod mock_model;
pub mod rig_model;

pub use bee_orchestrator::conversation::*;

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
