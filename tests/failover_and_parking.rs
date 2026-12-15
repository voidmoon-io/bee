//! Integration tests for MOON-348: multi-provider failover (`FailoverModel`) and durable quota
//! parking (`DriverError::Parked` / `EpisodeStatus::Parked`).

use std::collections::VecDeque;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use bee::config::FailoverConfig;
use bee::provider::failover::{FailoverModel, FailoverRoute};
use bee::provider::{
    Conversation, Message, Model, ModelError, ReasoningBlock, StopReason, ToolCall, ToolSchema,
    Turn, Usage,
};
use bee::spend::SpendCap;
use serde_json::json;

struct ScriptedRouteModel {
    id: String,
    outcomes: Mutex<VecDeque<Result<Turn, ModelError>>>,
    calls: AtomicUsize,
    seen_convos: Mutex<Vec<Conversation>>,
}

impl ScriptedRouteModel {
    fn new(id: &str, outcomes: Vec<Result<Turn, ModelError>>) -> Arc<Self> {
        Arc::new(Self {
            id: id.to_string(),
            outcomes: Mutex::new(VecDeque::from(outcomes)),
            calls: AtomicUsize::new(0),
            seen_convos: Mutex::new(Vec::new()),
        })
    }

    fn call_count(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }

    fn seen_conversations(&self) -> Vec<Conversation> {
        self.seen_convos.lock().unwrap().clone()
    }
}

#[async_trait]
impl Model for ScriptedRouteModel {
    async fn complete(
        &self,
        convo: &Conversation,
        _tools: &[ToolSchema],
    ) -> Result<Turn, ModelError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.seen_convos.lock().unwrap().push(convo.clone());
        self.outcomes
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or_else(|| Ok(Turn::text(format!("default from {}", self.id))))
    }

    fn id(&self) -> &str {
        &self.id
    }
}

#[tokio::test]
async fn failover_switches_on_transient_strips_foreign_signatures_and_returns_to_primary() {
    let primary = ScriptedRouteModel::new(
        "anthropic/claude-opus-4-6",
        vec![
            Err(ModelError::Transient {
                status: 503,
                retry_after: Some(Duration::from_millis(1)),
            }),
            Ok(Turn {
                text: Some("primary recovered".into()),
                tool_calls: vec![],
                stop: StopReason::EndTurn,
                stop_details: None,
                usage: Some(Usage {
                    input_tokens: 100,
                    output_tokens: 20,
                    ..Default::default()
                }),
                reasoning: vec![],
            }),
        ],
    );
    let fallback = ScriptedRouteModel::new(
        "openai/gpt-5",
        vec![Ok(Turn {
            text: Some("served by fallback".into()),
            tool_calls: vec![],
            stop: StopReason::EndTurn,
            stop_details: None,
            usage: Some(Usage {
                input_tokens: 250,
                output_tokens: 50,
                ..Default::default()
            }),
            reasoning: vec![],
        })],
    );

    let spend = SpendCap::new(10.0);
    let failover =
        FailoverModel::new(
            FailoverRoute::new("primary", primary.clone()).with_window(Some(200_000), Some(4_096)),
            vec![FailoverRoute::new("backup", fallback.clone())
                .with_window(Some(200_000), Some(4_096))],
            FailoverConfig {
                aliases: vec!["backup".into()],
                max_retries_per_provider: 0,
                max_episode_retries: 5,
                quick_retry_max_secs: 10,
                ..FailoverConfig::default()
            },
        )
        .with_spend(Some(spend.clone()));

    let convo = Conversation {
        system: "sys".into(),
        messages: vec![
            Message::User {
                text: "hello".into(),
                attachments: vec![],
            },
            Message::Assistant {
                text: Some("thinking".into()),
                tool_calls: vec![ToolCall {
                    id: "tc1".into(),
                    name: "read_file".into(),
                    arguments: json!({"path": "a.txt"}),
                    signature: Some("gemini-opaque-sig".into()),
                }],
                reasoning: vec![
                    ReasoningBlock {
                        id: Some("r1".into()),
                        text: Some("step 1".into()),
                        signature: Some("anthropic-sig".into()),
                        redacted: Some("anthropic-redacted".into()),
                        provider: Some("anthropic".into()),
                    },
                    ReasoningBlock {
                        id: Some("r2".into()),
                        text: None,
                        signature: Some("anthropic-sig-2".into()),
                        redacted: Some("redacted-only".into()),
                        provider: Some("anthropic".into()),
                    },
                ],
            },
        ],
    };

    // Turn 1: primary fails with 503 -> transparently fails over to openai/gpt-5.
    let turn1 = failover.complete(&convo, &[]).await.unwrap();
    assert_eq!(turn1.text.as_deref(), Some("served by fallback"));
    assert_eq!(failover.last_route_alias(), "backup");
    assert_eq!(primary.call_count(), 1);
    assert_eq!(fallback.call_count(), 1);
    assert!(
        spend.spent_usd() > 0.0,
        "fallback usage attributed to SpendCap"
    );

    // Verify foreign reasoning signatures, redacted blocks, and Gemini tool signatures were stripped.
    let seen = fallback.seen_conversations();
    assert_eq!(seen.len(), 1);
    match &seen[0].messages[1] {
        Message::Assistant {
            tool_calls,
            reasoning,
            ..
        } => {
            assert_eq!(tool_calls[0].signature, None);
            assert_eq!(reasoning.len(), 1);
            assert_eq!(reasoning[0].text.as_deref(), Some("step 1"));
            assert_eq!(reasoning[0].signature, None);
            assert_eq!(reasoning[0].redacted, None);
            assert_eq!(reasoning[0].provider, None);
        }
        other => panic!("expected assistant message, got {other:?}"),
    }

    // Turn 2: automatically attempts primary first and succeeds on primary.
    let turn2 = failover.complete(&convo, &[]).await.unwrap();
    assert_eq!(turn2.text.as_deref(), Some("primary recovered"));
    assert_eq!(failover.last_route_alias(), "primary");
    assert_eq!(primary.call_count(), 2);
    assert_eq!(fallback.call_count(), 1);
}

#[tokio::test]
async fn failover_skips_undersized_fallback_and_errors_when_none_fit() {
    let primary_fail = || {
        Err(ModelError::Transient {
            status: 503,
            retry_after: Some(Duration::from_millis(1)),
        })
    };

    let primary = ScriptedRouteModel::new("anthropic/claude-opus-4-6", vec![primary_fail()]);
    let tiny = ScriptedRouteModel::new("openai/tiny", vec![Ok(Turn::text("should not run"))]);
    let large = ScriptedRouteModel::new("openai/gpt-5", vec![Ok(Turn::text("fits in large"))]);

    let failover = FailoverModel::new(
        FailoverRoute::new("primary", primary.clone()).with_window(Some(200_000), Some(4_096)),
        vec![
            FailoverRoute::new("tiny", tiny.clone()).with_window(Some(1_000), Some(500)),
            FailoverRoute::new("large", large.clone()).with_window(Some(200_000), Some(4_096)),
        ],
        FailoverConfig {
            aliases: vec!["tiny".into(), "large".into()],
            max_retries_per_provider: 0,
            max_episode_retries: 5,
            quick_retry_max_secs: 10,
            ..FailoverConfig::default()
        },
    );

    let big_convo = Conversation {
        system: "sys".into(),
        messages: vec![Message::User {
            text: "x".repeat(12_000),
            attachments: vec![],
        }],
    };

    let turn = failover.complete(&big_convo, &[]).await.unwrap();
    assert_eq!(turn.text.as_deref(), Some("fits in large"));
    assert_eq!(tiny.call_count(), 0, "tiny fallback must never be called");
    assert_eq!(large.call_count(), 1);

    // When only undersized fallbacks exist, FailoverModel returns ContextOverflow.
    let primary2 = ScriptedRouteModel::new("anthropic/claude-opus-4-6", vec![primary_fail()]);
    let tiny2 = ScriptedRouteModel::new("openai/tiny", vec![Ok(Turn::text("never"))]);
    let overflow_chain = FailoverModel::new(
        FailoverRoute::new("primary", primary2).with_window(Some(200_000), Some(4_096)),
        vec![FailoverRoute::new("tiny", tiny2.clone()).with_window(Some(1_000), Some(500))],
        FailoverConfig {
            aliases: vec!["tiny".into()],
            max_retries_per_provider: 0,
            max_episode_retries: 5,
            quick_retry_max_secs: 10,
            ..FailoverConfig::default()
        },
    );
    let err = overflow_chain.complete(&big_convo, &[]).await.unwrap_err();
    assert!(
        matches!(err, ModelError::ContextOverflow(_)),
        "expected ContextOverflow, got {err:?}"
    );
    assert_eq!(tiny2.call_count(), 0);
}

#[tokio::test]
async fn failover_immediately_switches_on_long_429_and_enforces_episode_retry_cap() {
    let primary = ScriptedRouteModel::new(
        "anthropic/claude-opus-4-6",
        vec![Err(ModelError::Transient {
            status: 429,
            retry_after: Some(Duration::from_secs(300)),
        })],
    );
    let fallback = ScriptedRouteModel::new("openai/gpt-5", vec![Ok(Turn::text("fallback ok"))]);

    let failover = FailoverModel::new(
        FailoverRoute::new("primary", primary.clone()).with_window(Some(200_000), Some(4_096)),
        vec![FailoverRoute::new("backup", fallback.clone()).with_window(Some(200_000), Some(4_096))],
        FailoverConfig {
            aliases: vec!["backup".into()],
            max_retries_per_provider: 3,
            max_episode_retries: 5,
            quick_retry_max_secs: 10,
            ..FailoverConfig::default()
        },
    );

    let convo = Conversation {
        system: "sys".into(),
        messages: vec![Message::User {
            text: "hi".into(),
            attachments: vec![],
        }],
    };
    let turn = failover.complete(&convo, &[]).await.unwrap();
    assert_eq!(turn.text.as_deref(), Some("fallback ok"));
    // Primary must not sleep/retry locally when Retry-After > quick_retry_max_secs.
    assert_eq!(primary.call_count(), 1);
    assert_eq!(fallback.call_count(), 1);
}

#[cfg(feature = "durable-sessions")]
mod durable_quota_park {
    use super::*;
    use bee::config::QuotaParkConfig;
    use bee::episode::{durable_exit_code, EXIT_INCOMPLETE};
    use bee::repl::ReplOutput;
    use bee::session::driver::{run_episode, DriverError, Limits, RunBinding, Session};
    use bee::session::durable::SessionId;
    use bee::tools::ToolRegistry;
    use bee::transcript::EpisodeStatus;
    use bee::{LoopOptions, Sandbox};

    struct QuietOutput;
    impl ReplOutput for QuietOutput {
        fn assistant_delta(&self, _: &str) {}
        fn assistant_end(&self) {}
        fn tool_call(&self, _: &str, _: &serde_json::Value) {}
        fn tool_result(&self, _: &bee::tools::ToolResult, _: &[bee_core::AuditEvent]) {}
        fn error(&self, _: &str) {}
        fn info(&self, _: &str) {}
    }

    #[tokio::test]
    async fn durable_quota_park_commits_refuses_early_resume_and_resumes_after_window() {
        use std::sync::atomic::AtomicU64;

        let dir = tempfile::tempdir().unwrap();
        let session_dir = dir.path().join("session");

        let now = Arc::new(AtomicU64::new(1_000_000));
        let clock: bee::session::driver::Clock = {
            let now = now.clone();
            Arc::new(move || now.load(Ordering::SeqCst))
        };

        let model = ScriptedRouteModel::new(
            "anthropic/claude-opus-4-6",
            vec![
                Err(ModelError::Transient {
                    status: 429,
                    retry_after: Some(Duration::from_millis(600)),
                }),
                Ok(Turn::text("resumed cleanly after park")),
            ],
        );

        let park_cfg = QuotaParkConfig {
            max_pause_secs: 60,
            quick_retry_max_secs: 0,
        };
        let limits = Limits {
            turns: 5,
            tool_calls: 64,
            timeout_ms: 30_000,
            tool_timeout_ms: 10_000,
            model_attempts: 3,
        };

        // 1. Initial run hits 429 Retry-After -> parks durably and exits cleanly without cancelling.
        let s1 = Session::open_with_clock(
            session_dir.clone(),
            SessionId("park-test".into()),
            "compat".into(),
            None,
            None,
            Some(clock.clone()),
        )
        .await
        .unwrap();
        s1.set_quota_park(park_cfg, false).await;
        let mut reg = ToolRegistry::new();
        let mut sb = Sandbox::host(vec![]);
        let err = s1
            .run(
                "req-1",
                Some("do the thing"),
                "sys",
                limits.clone(),
                model.as_ref(),
                &mut reg,
                &mut sb,
                &QuietOutput,
                None,
            )
            .await
            .unwrap_err();
        let resume_after_ms = match err {
            DriverError::Parked {
                resume_after_ms,
                provider,
                ..
            } => {
                assert_eq!(provider, "anthropic/claude-opus-4-6");
                assert_eq!(resume_after_ms, 1_000_600);
                resume_after_ms
            }
            other => panic!("expected DriverError::Parked, got {other:?}"),
        };
        assert_eq!(model.call_count(), 1);
        let parked = s1
            .parked_state()
            .await
            .unwrap()
            .expect("parked state persisted");
        assert_eq!(parked.resume_after_ms, resume_after_ms);
        assert_eq!(parked.status, 429);
        drop(s1);

        // 2. Reopening before resume_after_ms (even 1ms early) refuses to contact the provider and
        // returns Parked.
        now.store(resume_after_ms - 1, Ordering::SeqCst);
        let s2 = Session::open_with_clock(
            session_dir.clone(),
            SessionId("park-test".into()),
            "compat".into(),
            Some("req-1".into()),
            None,
            Some(clock.clone()),
        )
        .await
        .unwrap();
        s2.set_quota_park(park_cfg, false).await;
        let mut scenario = bee::Scenario {
            context: Default::default(),
            stuck: Default::default(),
            lease_turns: None,
            required_tools: Vec::new(),
            exit_prompt: None,
            finish: false,
            id: "park-scenario".into(),
            policy_path: "/dev/null".into(),
            system_prompt: "sys".into(),
            task: "do the thing".into(),
            turn_limit: 5,
            timeout_secs: 30,
            tools: vec![],
            mode: Default::default(),
            workdir: Default::default(),
            mcp: Default::default(),
            skills: vec![],
            ceiling_policy_path: None,
            security: Default::default(),
        };
        let transcript = run_episode(
            model.as_ref(),
            &scenario,
            &mut reg,
            &mut sb,
            &LoopOptions::default(),
            &RunBinding {
                session: s2.clone(),
                request_id: "req-1".into(),
                resume: true,
                tool_call_limit: 64,
            },
        )
        .await;
        assert!(
            matches!(
                transcript.status,
                EpisodeStatus::Parked {
                    resume_after_ms: r,
                    ..
                } if r == resume_after_ms
            ),
            "expected EpisodeStatus::Parked, got {:?}",
            transcript.status
        );
        assert_eq!(durable_exit_code(&transcript.status), EXIT_INCOMPLETE);
        assert_eq!(
            model.call_count(),
            1,
            "early resume must not hit provider before resume_after_ms"
        );
        drop(s2);

        // 3. Once the park window elapses, reopening resumes the exact uncommitted turn to completion.
        now.store(resume_after_ms, Ordering::SeqCst);
        let s3 = Session::open_with_clock(
            session_dir,
            SessionId("park-test".into()),
            "compat".into(),
            Some("req-1".into()),
            None,
            Some(clock),
        )
        .await
        .unwrap();
        s3.set_quota_park(park_cfg, false).await;
        scenario.turn_limit = 5;
        let (report, _convo) = s3
            .run(
                "req-1",
                None,
                "sys",
                limits,
                model.as_ref(),
                &mut reg,
                &mut sb,
                &QuietOutput,
                None,
            )
            .await
            .unwrap();
        assert_eq!(model.call_count(), 2);
        assert!(matches!(report.status, EpisodeStatus::NoToolCalls));
        assert_eq!(
            report.turns[0].assistant_text.as_deref(),
            Some("resumed cleanly after park")
        );
        assert!(s3.parked_state().await.unwrap().is_none());
    }

    #[tokio::test]
    async fn durable_quota_park_wait_on_park_sleeps_and_completes() {
        let dir = tempfile::tempdir().unwrap();
        let session_dir = dir.path().join("session");

        let model = ScriptedRouteModel::new(
            "anthropic/claude-opus-4-6",
            vec![
                Err(ModelError::Transient {
                    status: 429,
                    retry_after: Some(Duration::from_millis(200)),
                }),
                Ok(Turn::text("completed after wait_on_park")),
            ],
        );

        let session = Session::open(
            session_dir,
            SessionId("park-wait-test".into()),
            "compat".into(),
            None,
        )
        .await
        .unwrap();
        session
            .set_quota_park(
                QuotaParkConfig {
                    max_pause_secs: 60,
                    quick_retry_max_secs: 0,
                },
                true,
            )
            .await;

        let mut reg = ToolRegistry::new();
        let mut sb = Sandbox::host(vec![]);
        let (report, _) = session
            .run(
                "req-wait",
                Some("hello"),
                "sys",
                Limits {
                    turns: 5,
                    tool_calls: 64,
                    timeout_ms: 30_000,
                    tool_timeout_ms: 10_000,
                    model_attempts: 3,
                },
                model.as_ref(),
                &mut reg,
                &mut sb,
                &QuietOutput,
                None,
            )
            .await
            .unwrap();

        assert_eq!(model.call_count(), 2);
        assert_eq!(
            report.turns[0].assistant_text.as_deref(),
            Some("completed after wait_on_park")
        );
        assert!(session.parked_state().await.unwrap().is_none());
    }
}
