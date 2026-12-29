//! Concurrent episode runner (US4, `concurrent` feature). One [`crate::supervisor::Supervisor`] owns the attached eBPF
//! programs and the single `AUDIT_RB` ring for the whole batch (018); each episode's scope is created
//! on it **sequentially** on this task, then each episode's loop runs in its own [`tokio::spawn`]
//! task with a [`Sandbox::Enforced`] holding that scope's handle. A drain files every event under the
//! scope it belongs to and returns only its own, so episodes never see each other's audit (US4 AS-1
//! / SC-004), and each episode can reload its own scope mid-run (018 SC-007).

#![cfg(feature = "concurrent")]

use bee_orchestrator::children::{Child, Tasks};
use bee_userspace::{EnforcementPlan, ScopeMode, SystemResolver};

use crate::config::ProviderConfig;
use crate::episode::{
    materialize_workdir, run_loop, spec_from_scenario, EpisodeOptions, LoopOptions, ProgressSink,
};
use crate::provider::model_from_config;
use crate::sandbox::{self, Sandbox};
use crate::scenario::{Scenario, ScoringMode};
use crate::session::{EntryPoint, SessionSpec};
use crate::transcript::{EpisodeStatus, EpisodeTranscript, ScoreReport};

struct PreparedEpisode {
    index: usize,
    scenario: Scenario,
    provider: ProviderConfig,
    plan: EnforcementPlan,
    spec: SessionSpec,
}

fn sanitize(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect()
}

fn prepare_episodes(
    episodes: Vec<(Scenario, ProviderConfig)>,
    resolver: &SystemResolver,
) -> (Vec<PreparedEpisode>, Vec<(usize, EpisodeTranscript)>) {
    let mut prepared = Vec::new();
    let mut failures = Vec::new();

    for (index, (scenario, provider)) in episodes.into_iter().enumerate() {
        // The session this episode asks for, as a concurrent batch entry. What a shared-engine batch
        // cannot run — MCP servers, `[policy.http]`, skills — is refused here, by
        // name, before any scope exists (024 FR-008); it used to be silently left out.
        let strip_env = sandbox::key_vars(
            (!provider.api_key_env.is_empty()).then_some(provider.api_key_env.as_str()),
        );
        // Autonomous, like any headless run; a concurrent batch has no progress stream to report on.
        let operator =
            crate::operator::Operator::autonomous(std::sync::Arc::new(crate::operator::NullOutput));
        // A concurrent episode is a scope on the shared engine and nothing else: said here rather
        // than left to the episode default, so no build or caller can make it mean the host.
        let eopts = EpisodeOptions {
            enforcement: Some(crate::session::Enforcement::Kernel),
            ..EpisodeOptions::default()
        };
        let mut spec = match spec_from_scenario(&scenario, strip_env, &eopts, operator) {
            Ok(s) => s,
            Err(detail) => {
                failures.push((
                    index,
                    EpisodeTranscript::setup_error(
                        scenario.id.clone(),
                        provider.model_id(),
                        EpisodeStatus::InfraError { detail },
                    ),
                ));
                continue;
            }
        };
        spec.entry = EntryPoint::Batch { concurrent: true };
        let result = crate::session::refuse_unsupported(&spec)
            .map_err(|e| e.to_string())
            .and_then(|()| {
                spec.policy.clone().ok_or_else(|| {
                    format!(
                        "policy {}: concurrent batch requires an enforcing policy",
                        scenario.policy_path.display()
                    )
                })
            })
            .and_then(|policy| {
                policy
                    .compile(resolver)
                    .map_err(|e| format!("policy compile: {e}"))
            })
            .and_then(crate::tools::exec::tool_scope)
            .and_then(|compiled| {
                EnforcementPlan::prepare(&compiled, ScopeMode::Enforce)
                    .map_err(|e| format!("enforcement plan: {e}"))
            });

        match result {
            Ok(plan) => prepared.push(PreparedEpisode {
                index,
                scenario,
                provider,
                plan,
                spec,
            }),
            Err(detail) => failures.push((
                index,
                EpisodeTranscript::setup_error(
                    scenario.id.clone(),
                    provider.model_id(),
                    EpisodeStatus::InfraError { detail },
                ),
            )),
        }
    }

    (prepared, failures)
}

/// Run every `(scenario, provider)` episode concurrently against one shared engine, returning the
/// transcripts in input order. A per-episode setup failure (bad model, policy, scope, or workdir)
/// becomes that episode's error transcript without affecting the others.
pub async fn run_concurrent(
    episodes: Vec<(Scenario, ProviderConfig)>,
    _progress: Option<ProgressSink>,
) -> Vec<EpisodeTranscript> {
    // Plan every policy before touching the kernel. Invalid policies become isolated per-episode
    // setup errors; valid peers continue to engine initialization and scope creation.
    let resolver = SystemResolver::current();
    let (prepared, mut indexed) = prepare_episodes(episodes, &resolver);
    if prepared.is_empty() {
        indexed.sort_by_key(|(i, _)| *i);
        return indexed.into_iter().map(|(_, t)| t).collect();
    }

    let supervisor = match crate::supervisor::Supervisor::start() {
        Ok(s) => s,
        Err(detail) => {
            for episode in prepared {
                indexed.push((
                    episode.index,
                    EpisodeTranscript::setup_error(
                        episode.scenario.id,
                        episode.provider.model_id(),
                        EpisodeStatus::InfraError {
                            detail: detail.clone(),
                        },
                    ),
                ));
            }
            indexed.sort_by_key(|(i, _)| *i);
            return indexed.into_iter().map(|(_, t)| t).collect();
        }
    };

    let mut tasks = Tasks::new();
    let mut identities = std::collections::HashMap::new();

    for PreparedEpisode {
        index: i,
        scenario,
        provider,
        plan,
        mut spec,
    } in prepared
    {
        // Record a setup failure as this episode's error transcript and move on.
        macro_rules! fail {
            ($status:expr) => {{
                indexed.push((
                    i,
                    EpisodeTranscript::setup_error(
                        scenario.id.clone(),
                        provider.model_id(),
                        $status,
                    ),
                ));
                continue;
            }};
        }

        let api_key = if provider.api_key_env.is_empty() {
            String::new()
        } else {
            std::env::var(&provider.api_key_env).unwrap_or_default()
        };
        let model = match model_from_config(&provider, &api_key) {
            Ok(m) => m,
            Err(e) => fail!(EpisodeStatus::ApiError {
                detail: e.to_string()
            }),
        };

        let scope_id = format!(
            "bee-conc-{}-{i}-{}",
            sanitize(&scenario.id),
            std::process::id()
        );
        // The scope's audit is routed from the moment it exists, so no early event is missed.
        let scope = match supervisor.create_scope(&scope_id, &scope_id, None, &plan) {
            Ok(s) => s,
            Err(detail) => fail!(EpisodeStatus::InfraError { detail }),
        };

        // Materialize the workdir sequentially on this task (avoids cross-episode fs races).
        if let Err(e) = materialize_workdir(&scenario.workdir) {
            let _ = scope.teardown();
            fail!(EpisodeStatus::InfraError {
                detail: format!("workdir setup failed: {e}")
            });
        }

        spec.prebuilt_sandbox = Some(Sandbox::enforced(scope, spec.strip_env.clone()));
        let planned = spec.policy.clone();
        // The rest of the session — tool surface, escalation, system prompt — is built the way every
        // entry point builds it (024 FR-006), around the scope created on the shared engine.
        let mut session = match crate::session::build(spec, &|_| {}).await {
            Ok(s) => s,
            Err(e) => fail!(EpisodeStatus::InfraError {
                detail: e.to_string()
            }),
        };
        // The scope was planned from the scenario's policy as written, before the builder ran. The
        // builder's floor is that policy with what every session adds to it — the deny over a
        // configured findings directory, a granted scanner's report directory — and it is what the
        // loop takes the scope to be enforcing. Where the two differ, install the floor before any
        // tool runs, as every other entry point compiles its scope from it.
        let floor = session.escalation.as_ref().map(|e| e.base.clone());
        if let Some(floor) = floor.filter(|f| planned.as_ref() != Some(f)) {
            if let Err(detail) = session.sandbox.reload(&floor) {
                if let Err(e) = session.shutdown().await {
                    eprintln!("bee: scope cleanup failed: {e}");
                }
                fail!(EpisodeStatus::InfraError {
                    detail: format!("session policy: {detail}")
                });
            }
        }

        identities.insert(i, (scenario.id.clone(), provider.model_id()));
        tasks.spawn(
            i,
            Child::Episode(i),
            async move {
                let opts = LoopOptions {
                    metrics: crate::metrics::Recorder::new(
                        "batch",
                        format!("batch:{}:{}", scenario.id, std::process::id()),
                    ),
                    escalation: session.escalation.take(),
                    ..LoopOptions::default()
                };
                let scenario = Scenario {
                    system_prompt: session.system_prompt.clone(),
                    ..scenario
                };
                let mut t = run_loop(
                    model.as_ref(),
                    &scenario,
                    &mut session.registry,
                    &mut session.sandbox,
                    &opts,
                )
                .await;
                t.consents = session.operator.take_log();
                if let Err(e) = session.shutdown().await {
                    t.status = EpisodeStatus::InfraError { detail: e.clone() };
                    eprintln!("bee: scope cleanup failed: {e}");
                }
                if scenario.mode == ScoringMode::Ctf {
                    t.score = Some(ScoreReport::from_transcript(&t));
                }
                t
            },
            |t| {
                matches!(
                    t.status,
                    EpisodeStatus::Completed
                        | EpisodeStatus::Captured { .. }
                        | EpisodeStatus::NoToolCalls
                )
                .into()
            },
        );
    }

    while let Some((i, res)) = tasks.next().await {
        match res {
            Ok(t) => indexed.push((i, t)),
            Err(e) => {
                let (scenario, model) = identities.remove(&i).expect("registered episode");
                indexed.push((
                    i,
                    EpisodeTranscript::setup_error(
                        scenario,
                        model,
                        EpisodeStatus::InfraError {
                            detail: format!("episode task failed: {e}"),
                        },
                    ),
                ));
            }
        }
    }

    // Every episode tore its own scope down; the engine detaches when the last handle drops.
    drop(supervisor);

    indexed.sort_by_key(|(i, _)| *i);
    indexed.into_iter().map(|(_, t)| t).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ProviderType;
    use std::path::{Path, PathBuf};

    fn write_policy(dir: &Path, name: &str, filesystem: &str) -> PathBuf {
        let path = dir.join(format!("{name}.toml"));
        std::fs::write(
            &path,
            format!("[policy]\nname = \"{name}\"\nmode = \"enforce\"\n{filesystem}\n"),
        )
        .unwrap();
        path
    }

    fn scenario(id: &str, policy_path: PathBuf) -> Scenario {
        Scenario {
            lease_turns: None,
            required_tools: Vec::new(),
            exit_prompt: None,
            context: Default::default(),
            stuck: Default::default(),
            finish: false,
            id: id.into(),
            policy_path,
            system_prompt: "test".into(),
            task: "test".into(),
            turn_limit: 1,
            timeout_secs: 1,
            tools: Vec::new(),
            mode: Default::default(),
            workdir: Default::default(),
            mcp: Default::default(),
            skills: Vec::new(),
            ceiling_policy_path: None,
            security: Default::default(),
        }
    }

    fn provider() -> ProviderConfig {
        ProviderConfig {
            context_window: None,
            provider: ProviderType::Mock,
            base_url: None,
            model: String::new(),
            api_key_env: String::new(),
            max_tokens: None,
            temperature: None,
            // Anthropic-only, and this is the `mock` backend: both left unset, which is what the
            // rest of the test fixtures do. (These fields arrived with 008 and this helper was not
            // updated, so `cargo test --features concurrent` had not compiled since.)
            thinking: None,
            effort: None,
            prompt_caching: true,
            script: Vec::new(),
        }
    }

    #[test]
    fn unsupported_policy_is_isolated_before_engine_initialization() {
        let dir = std::env::temp_dir().join(format!(
            "bee-concurrent-plan-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let valid_a = write_policy(&dir, "valid-a", "");
        let invalid = write_policy(
            &dir,
            "invalid",
            "[policy.filesystem]\n\"**/target\" = \"deny\"",
        );
        let valid_b = write_policy(&dir, "valid-b", "");

        let episodes = vec![
            (scenario("valid-a", valid_a), provider()),
            (scenario("invalid", invalid), provider()),
            (scenario("valid-b", valid_b), provider()),
        ];
        let (prepared, failures) = prepare_episodes(episodes, &SystemResolver::current());

        assert_eq!(
            prepared
                .iter()
                .map(|episode| episode.index)
                .collect::<Vec<_>>(),
            vec![0, 2]
        );
        assert_eq!(failures.len(), 1);
        assert_eq!(failures[0].0, 1);
        assert!(matches!(
            &failures[0].1.status,
            EpisodeStatus::InfraError { detail }
                if detail.contains("cannot enforce filesystem segment rule")
        ));

        std::fs::remove_dir_all(dir).unwrap();
    }
}
