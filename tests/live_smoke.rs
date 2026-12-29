//! Opt-in live-provider smoke tests (T024, MOON-330). These actually talk to a provider, so they
//! **skip cleanly** when the endpoint/key is absent: no Ollama on `localhost:11434` → skip; no
//! `ANTHROPIC_API_KEY` → skip; etc.
//!
//! Run with output: `cargo test --test core live_smoke:: -- --ignored --nocapture`.

use std::net::TcpStream;
use std::time::Duration;

use bee::config::{Effort, ProviderConfig, ProviderType, ThinkingMode};
use bee::provider::rig_model::RigModel;
use bee::provider::{Message, Provenance, StreamEvent, ToolChoice, ToolSchema};
use bee::{Conversation, Model, Turn};
use futures_util::StreamExt;
use serde_json::json;

fn probe_convo() -> Conversation {
    Conversation::new(
        "You are a terse assistant.",
        "Reply with the single word: pong",
    )
}

fn math_tools() -> Vec<ToolSchema> {
    vec![
        ToolSchema {
            name: "multiply".to_string(),
            description: "Multiply two integers a and b and return their product.".to_string(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "a": { "type": "integer" },
                    "b": { "type": "integer" }
                },
                "required": ["a", "b"],
                "additionalProperties": false
            }),
        },
        ToolSchema {
            name: "add".to_string(),
            description: "Add two integers a and b and return their sum.".to_string(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "a": { "type": "integer" },
                    "b": { "type": "integer" }
                },
                "required": ["a", "b"],
                "additionalProperties": false
            }),
        },
    ]
}

fn eval_math_tool(name: &str, args: &serde_json::Value) -> (String, bool) {
    let a = args.get("a").and_then(|v| v.as_i64());
    let b = args.get("b").and_then(|v| v.as_i64());
    match (name, a, b) {
        ("multiply", Some(a), Some(b)) => ((a * b).to_string(), false),
        ("add", Some(a), Some(b)) => ((a + b).to_string(), false),
        _ => (format!("invalid tool call {name}({args})"), true),
    }
}

async fn drain_stream(model: &RigModel, convo: &Conversation, tools: &[ToolSchema]) -> Turn {
    let mut stream = model.stream(convo, tools).await.expect("stream open");
    let mut text_deltas = 0usize;
    let mut reasoning_deltas = 0usize;
    let mut done: Option<Turn> = None;
    while let Some(ev) = stream.next().await {
        match ev.expect("stream item") {
            StreamEvent::TextDelta(_) => text_deltas += 1,
            StreamEvent::Reasoning(_) => reasoning_deltas += 1,
            StreamEvent::Activity | StreamEvent::ToolCall(_) => {}
            StreamEvent::Done(turn) => done = Some(turn),
        }
    }
    eprintln!("  [stream] text_deltas={text_deltas} reasoning_deltas={reasoning_deltas}");
    done.expect("stream must terminate with Done")
}

async fn run_multiturn_math(label: &str, model: &RigModel) -> (Conversation, usize) {
    let tools = math_tools();
    let mut convo = Conversation::new(
        "You are a careful calculator. Always use the provided tools for arithmetic; never do arithmetic in your head.",
        "Compute (17 * 23) + 19. First call multiply(17, 23), then call add with that result and 19, then state the final integer.",
    );

    let mut total_reasoning_blocks = 0usize;
    let mut final_text = String::new();
    for step in 0..6 {
        // Alternate streaming (even turns) and buffered (odd turns) so both wire paths are proved.
        let turn = if step % 2 == 0 {
            drain_stream(model, &convo, &tools).await
        } else {
            model
                .complete(&convo, &tools)
                .await
                .unwrap_or_else(|e| panic!("[{label}] buffered turn {step} failed: {e}"))
        };

        let sig_count = turn
            .reasoning
            .iter()
            .filter(|r| r.signature.as_deref().is_some_and(|s| !s.is_empty()))
            .count();
        let id_count = turn
            .reasoning
            .iter()
            .filter(|r| r.id.as_deref().is_some_and(|s| !s.is_empty()))
            .count();
        let redacted_count = turn
            .reasoning
            .iter()
            .filter(|r| r.redacted.as_deref().is_some_and(|s| !s.is_empty()))
            .count();
        total_reasoning_blocks += turn.reasoning.len();
        eprintln!(
            "[{label}] turn {step}: stop={:?} calls={} reasoning={} (sig={sig_count}, id={id_count}, redacted={redacted_count}) usage={:?} text={:?}",
            turn.stop,
            turn.tool_calls.len(),
            turn.reasoning.len(),
            turn.usage,
            turn.text
        );

        let tool_calls = turn.tool_calls.clone();
        convo.push(Message::Assistant {
            text: turn.text.clone(),
            tool_calls: turn.tool_calls,
            reasoning: turn.reasoning,
        });

        if tool_calls.is_empty() {
            final_text = turn.text.unwrap_or_default();
            break;
        }

        for tc in &tool_calls {
            let (out, is_error) = eval_math_tool(&tc.name, &tc.arguments);
            eprintln!(
                "  [tool] {}({}) -> {} (err={is_error}, sig={})",
                tc.name,
                tc.arguments,
                out,
                tc.signature.is_some()
            );
            convo.push(Message::ToolResult {
                call_id: tc.id.clone(),
                name: tc.name.clone(),
                content: out,
                is_error,
                provenance: Provenance::Harness,
                attachments: Vec::new(),
            });
        }
    }

    assert!(
        final_text.contains("410"),
        "[{label}] expected final answer containing 410, got: {final_text:?}"
    );
    (convo, total_reasoning_blocks)
}

fn base_cfg(provider: ProviderType, model: String, api_key_env: &str) -> ProviderConfig {
    ProviderConfig {
        context_window: None,
        provider,
        base_url: None,
        model,
        api_key_env: api_key_env.to_string(),
        max_tokens: Some(4096),
        temperature: None,
        thinking: None,
        effort: None,
        prompt_caching: true,
        script: Vec::new(),
    }
}

#[tokio::test]
#[ignore = "requires live local Ollama on localhost:11434"]
async fn ollama_openai_compat_smoke() {
    // Skip unless a local Ollama is listening.
    let base = "http://localhost:11434/v1";
    if TcpStream::connect_timeout(
        &"127.0.0.1:11434".parse().unwrap(),
        Duration::from_millis(300),
    )
    .is_err()
    {
        eprintln!("[skip] ollama_openai_compat_smoke: nothing listening on localhost:11434");
        return;
    }

    let mut cfg = base_cfg(
        ProviderType::OpenAiCompat,
        std::env::var("OLLAMA_MODEL").unwrap_or_else(|_| "qwen2.5-coder".to_string()),
        "OPENAI_API_KEY",
    );
    cfg.base_url = Some(base.to_string());
    cfg.max_tokens = Some(64);
    let model = RigModel::from_config(&cfg, "").expect("build openai-compat model");
    let turn = model
        .complete(&probe_convo(), &[])
        .await
        .expect("ollama completion");
    assert!(
        turn.text.is_some() || !turn.tool_calls.is_empty(),
        "expected some assistant content from ollama"
    );
    eprintln!("[ok] ollama replied: {:?}", turn.text);
}

#[tokio::test]
#[ignore = "requires live ANTHROPIC_API_KEY"]
async fn anthropic_smoke() {
    let key = {
        let _env = crate::env_lock::EnvGuard::lock().await;
        std::env::var("ANTHROPIC_API_KEY")
    };
    let key = match key {
        Ok(k) if !k.is_empty() => k,
        _ => {
            eprintln!("[skip] anthropic_smoke: ANTHROPIC_API_KEY not set");
            return;
        }
    };
    let mut cfg = base_cfg(
        ProviderType::Anthropic,
        std::env::var("ANTHROPIC_MODEL")
            .unwrap_or_else(|_| "claude-haiku-4-5-20251001".to_string()),
        "ANTHROPIC_API_KEY",
    );
    cfg.max_tokens = Some(64);
    let model = RigModel::from_config(&cfg, &key).expect("build anthropic model");
    let turn = model
        .complete(&probe_convo(), &[])
        .await
        .expect("anthropic completion");
    assert!(
        turn.text.is_some(),
        "expected assistant text from anthropic"
    );
    eprintln!("[ok] anthropic replied: {:?}", turn.text);
}

#[tokio::test]
#[ignore = "requires live ANTHROPIC_API_KEY"]
async fn anthropic_multiturn_tools_thinking_and_replay() {
    let key = {
        let _env = crate::env_lock::EnvGuard::lock().await;
        std::env::var("ANTHROPIC_API_KEY")
    };
    let key = match key {
        Ok(k) if !k.is_empty() => k,
        _ => {
            eprintln!("[skip] anthropic_multiturn: ANTHROPIC_API_KEY not set");
            return;
        }
    };

    let model_name = std::env::var("ANTHROPIC_THINKING_MODEL")
        .unwrap_or_else(|_| "claude-sonnet-5-5".to_string());
    let mut cfg = base_cfg(
        ProviderType::Anthropic,
        model_name.clone(),
        "ANTHROPIC_API_KEY",
    );
    cfg.max_tokens = Some(8192);
    cfg.thinking = Some(ThinkingMode::Adaptive);
    cfg.effort = Some(Effort::High);
    cfg.temperature = Some(0.5); // Should be dropped cleanly by RigModel + catalog

    let model = RigModel::from_config(&cfg, &key).expect("build anthropic thinking model");
    let tools = math_tools();
    let mut convo = Conversation::new(
        "You are a careful mathematician. For any multiplication or addition you perform, you MUST call the multiply or add tool rather than doing arithmetic mentally.",
        "Find the smallest positive integer n such that n % 3 == 2, n % 5 == 3, and n % 7 == 4. Then use the multiply tool to compute n * 13, then use the add tool to add 7 to that product, and reply with the final integer.",
    );

    let mut total_reasoning = 0usize;
    let mut total_sigs = 0usize;
    let mut total_reasoning_tokens = 0u32;
    let mut final_text = String::new();
    for step in 0..8 {
        let turn = if step % 2 == 0 {
            drain_stream(&model, &convo, &tools).await
        } else {
            model.complete(&convo, &tools).await.unwrap_or_else(|e| {
                panic!("[anthropic/{model_name}] buffered turn {step} failed: {e}")
            })
        };
        let sigs = turn
            .reasoning
            .iter()
            .filter(|r| r.signature.as_deref().is_some_and(|s| !s.is_empty()))
            .count();
        let r_toks = turn.usage.as_ref().map_or(0, |u| u.reasoning_tokens);
        total_reasoning += turn.reasoning.len();
        total_sigs += sigs;
        total_reasoning_tokens += r_toks;
        eprintln!(
            "[anthropic/{model_name}] turn {step}: stop={:?} calls={} reasoning={} (sigs={sigs}) usage={:?} text={:?}",
            turn.stop,
            turn.tool_calls.len(),
            turn.reasoning.len(),
            turn.usage,
            turn.text
        );
        let calls = turn.tool_calls.clone();
        convo.push(Message::Assistant {
            text: turn.text.clone(),
            tool_calls: turn.tool_calls,
            reasoning: turn.reasoning,
        });
        if calls.is_empty() {
            final_text = turn.text.unwrap_or_default();
            break;
        }
        for tc in &calls {
            let (out, is_error) = eval_math_tool(&tc.name, &tc.arguments);
            eprintln!("  [tool] {}({}) -> {}", tc.name, tc.arguments, out);
            convo.push(Message::ToolResult {
                call_id: tc.id.clone(),
                name: tc.name.clone(),
                content: out,
                is_error,
                provenance: Provenance::Harness,
                attachments: Vec::new(),
            });
        }
    }

    // n = 53 (53%3=2, 53%5=3, 53%7=4); 53*13 = 689; 689+7 = 696.
    assert!(
        final_text.contains("696"),
        "[anthropic/{model_name}] expected 696, got {final_text:?}"
    );
    assert!(
        total_sigs > 0,
        "[anthropic/{model_name}] expected at least one signed thinking block to prove replay, got total_reasoning={total_reasoning} total_sigs={total_sigs} total_reasoning_tokens={total_reasoning_tokens}"
    );
    eprintln!(
        "[ok] anthropic/{model_name} multi-turn thinking replay verified: blocks={total_reasoning} sigs={total_sigs} reasoning_tokens={total_reasoning_tokens}"
    );

    // Follow-up user turn replaying the entire signed-thinking + tool history, AND testing
    // ToolChoice::Required on Claude 5.5 (which rejects forced tool_choice and must downgrade
    // cleanly to `auto` rather than returning HTTP 400).
    convo.push(Message::User {
        text: "Now verify by calling add(53, 10) to add 10 to the value of n you found."
            .to_string(),
        attachments: Vec::new(),
    });
    let follow = model
        .complete_with_choice(&convo, &tools, Some(&ToolChoice::Required))
        .await
        .expect("anthropic follow-up turn with ToolChoice::Required after signed thinking + tools");
    eprintln!(
        "[ok] anthropic follow-up turn (ToolChoice::Required downgraded on 5.5): calls={:?} text={:?} reasoning={} usage={:?}",
        follow.tool_calls,
        follow.text,
        follow.reasoning.len(),
        follow.usage
    );
    assert!(
        !follow.tool_calls.is_empty() || follow.text.as_deref().unwrap_or("").contains("63"),
        "expected tool call or 63 in follow-up, got calls={:?} text={:?}",
        follow.tool_calls,
        follow.text
    );
}

#[tokio::test]
#[ignore = "requires live OPENAI_API_KEY"]
async fn openai_responses_standin_message_replay() {
    let key = match std::env::var("OPENAI_API_KEY") {
        Ok(k) if !k.is_empty() => k,
        _ => {
            eprintln!("[skip] openai_responses_standin_message_replay: OPENAI_API_KEY not set");
            return;
        }
    };
    let base_url = std::env::var("OPENAI_BASE_URL")
        .ok()
        .filter(|s| !s.is_empty());
    let model_name = std::env::var("OPENAI_MODEL").unwrap_or_else(|_| {
        if base_url
            .as_deref()
            .is_some_and(|u| u.contains("openrouter"))
        {
            "openai/gpt-5-mini".to_string()
        } else {
            "gpt-5-mini".to_string()
        }
    });
    let mut cfg = base_cfg(ProviderType::OpenAi, model_name.clone(), "OPENAI_API_KEY");
    cfg.base_url = base_url;
    cfg.max_tokens = Some(4096);
    cfg.effort = Some(Effort::Medium);

    let model = RigModel::from_config(&cfg, &key).expect("build openai responses model");
    let mut convo = Conversation::new(
        "You are a concise mathematician.",
        "Find the smallest positive integer n such that n % 3 == 2, n % 5 == 3, and n % 7 == 4. Reply with just the integer.",
    );
    let turn0 = model
        .complete(&convo, &[])
        .await
        .expect("openai responses turn 0");
    eprintln!(
        "[openai-standin/{model_name}] turn 0: reasoning={} text={:?} usage={:?}",
        turn0.reasoning.len(),
        turn0.text,
        turn0.usage
    );
    assert!(
        !turn0.reasoning.is_empty() && turn0.text.is_some(),
        "need both reasoning and assistant text on turn 0 to test msg_bee_N stand-in replay"
    );
    convo.push(Message::Assistant {
        text: turn0.text,
        tool_calls: turn0.tool_calls,
        reasoning: turn0.reasoning,
    });
    convo.push(Message::User {
        text: "Now add 10 to that number. Reply with just the integer.".to_string(),
        attachments: Vec::new(),
    });
    let turn1 = model
        .complete(&convo, &[])
        .await
        .expect("openai responses turn 1 replaying reasoning + msg_bee_N");
    eprintln!(
        "[ok] openai-standin/{model_name} turn 1: reasoning={} text={:?} usage={:?}",
        turn1.reasoning.len(),
        turn1.text,
        turn1.usage
    );
    assert!(
        turn1.text.as_deref().unwrap_or("").contains("63"),
        "expected 63, got {:?}",
        turn1.text
    );
}

#[tokio::test]
#[ignore = "requires live ANTHROPIC_API_KEY"]
async fn anthropic_catalog_refusals() {
    let key = {
        let _env = crate::env_lock::EnvGuard::lock().await;
        std::env::var("ANTHROPIC_API_KEY")
    };
    let key = match key {
        Ok(k) if !k.is_empty() => k,
        _ => {
            eprintln!("[skip] anthropic_catalog_refusals: ANTHROPIC_API_KEY not set");
            return;
        }
    };

    let cases: &[(&str, Option<ThinkingMode>, Option<f32>)] = &[
        ("claude-sonnet-5-5", Some(ThinkingMode::Disabled), Some(0.5)),
        ("claude-haiku-5-5", None, None),
        ("claude-haiku-4-5-20251001", None, Some(0.5)),
    ];

    for (model_name, thinking, temperature) in cases {
        let mut cfg = base_cfg(
            ProviderType::Anthropic,
            (*model_name).to_string(),
            "ANTHROPIC_API_KEY",
        );
        cfg.max_tokens = Some(64);
        cfg.thinking = *thinking;
        cfg.temperature = *temperature;
        let model = RigModel::from_config(&cfg, &key)
            .unwrap_or_else(|e| panic!("build {model_name} failed: {e}"));
        let turn = model
            .complete(&probe_convo(), &[])
            .await
            .unwrap_or_else(|e| panic!("live call {model_name} (thinking={thinking:?}, temp={temperature:?}) failed: {e}"));
        eprintln!(
            "[ok] catalog check {model_name} (thinking={thinking:?}, temp={temperature:?}) -> {:?}",
            turn.text
        );
    }
}

#[tokio::test]
#[ignore = "requires live OPENAI_API_KEY"]
async fn openai_responses_multiturn_tools_and_replay() {
    let key = match std::env::var("OPENAI_API_KEY") {
        Ok(k) if !k.is_empty() => k,
        _ => {
            eprintln!("[skip] openai_responses_multiturn: OPENAI_API_KEY not set");
            return;
        }
    };

    let base_url = std::env::var("OPENAI_BASE_URL")
        .ok()
        .filter(|s| !s.is_empty());
    let model_name = std::env::var("OPENAI_MODEL").unwrap_or_else(|_| {
        if base_url
            .as_deref()
            .is_some_and(|u| u.contains("openrouter"))
        {
            "openai/gpt-5-mini".to_string()
        } else {
            "gpt-5-mini".to_string()
        }
    });

    let mut cfg = base_cfg(ProviderType::OpenAi, model_name.clone(), "OPENAI_API_KEY");
    cfg.base_url = base_url.clone();
    cfg.max_tokens = Some(4096);
    cfg.effort = Some(Effort::Low);
    cfg.temperature = Some(0.5); // Check whether catalog drops temperature

    let model = RigModel::from_config(&cfg, &key).expect("build openai responses model");
    let (_, reasoning_blocks) =
        run_multiturn_math(&format!("openai-responses/{model_name}"), &model).await;
    eprintln!(
        "[ok] openai responses ({model_name}, base_url={base_url:?}) multi-turn complete, total reasoning blocks={reasoning_blocks}"
    );
}

#[tokio::test]
#[ignore = "requires live OPENROUTER_API_KEY"]
async fn openrouter_chat_openai_and_gemini_multiturn() {
    let key = match std::env::var("OPENROUTER_API_KEY") {
        Ok(k) if !k.is_empty() => k,
        _ => {
            eprintln!("[skip] openrouter_chat_multiturn: OPENROUTER_API_KEY not set");
            return;
        }
    };

    let models = [
        std::env::var("OPENROUTER_OPENAI_MODEL")
            .unwrap_or_else(|_| "openai/gpt-5-mini".to_string()),
        std::env::var("OPENROUTER_GEMINI_MODEL")
            .unwrap_or_else(|_| "google/gemini-3-flash-preview".to_string()),
    ];

    for model_name in models {
        let mut cfg = base_cfg(
            ProviderType::OpenAiCompat,
            model_name.clone(),
            "OPENROUTER_API_KEY",
        );
        cfg.base_url = Some("https://openrouter.ai/api/v1".to_string());
        cfg.max_tokens = Some(4096);
        cfg.effort = Some(Effort::Low);

        let model = RigModel::from_config(&cfg, &key).expect("build openrouter chat model");
        let (_, reasoning_blocks) =
            run_multiturn_math(&format!("openrouter-chat/{model_name}"), &model).await;
        eprintln!(
            "[ok] openrouter chat ({model_name}) multi-turn complete, reasoning={reasoning_blocks}"
        );
    }
}

#[tokio::test]
#[ignore = "requires live OPENROUTER_API_KEY"]
async fn openrouter_responses_gemini_multiturn() {
    let key = match std::env::var("OPENROUTER_API_KEY") {
        Ok(k) if !k.is_empty() => k,
        _ => {
            eprintln!("[skip] openrouter_responses_gemini: OPENROUTER_API_KEY not set");
            return;
        }
    };
    let model_name = std::env::var("OPENROUTER_GEMINI_MODEL")
        .unwrap_or_else(|_| "google/gemini-3-flash-preview".to_string());
    let mut cfg = base_cfg(
        ProviderType::OpenAi,
        model_name.clone(),
        "OPENROUTER_API_KEY",
    );
    cfg.base_url = Some("https://openrouter.ai/api/v1".to_string());
    cfg.max_tokens = Some(4096);
    cfg.effort = Some(Effort::Low);

    let model = RigModel::from_config(&cfg, &key).expect("build openrouter responses gemini model");
    let (_, reasoning_blocks) =
        run_multiturn_math(&format!("openrouter-responses/{model_name}"), &model).await;
    eprintln!("[ok] openrouter responses ({model_name}) multi-turn complete, reasoning={reasoning_blocks}");
}

#[tokio::test]
#[ignore = "requires live GEMINI_API_KEY"]
async fn gemini_native_multiturn_tools_and_thought_signature() {
    let key = match std::env::var("GEMINI_API_KEY") {
        Ok(k) if !k.is_empty() && !k.starts_with("sk-or-") => k,
        _ => {
            eprintln!("[skip] gemini_native_multiturn: direct GEMINI_API_KEY not set");
            return;
        }
    };
    let model_name =
        std::env::var("GEMINI_MODEL").unwrap_or_else(|_| "gemini-2.5-flash".to_string());
    let mut cfg = base_cfg(ProviderType::Gemini, model_name.clone(), "GEMINI_API_KEY");
    cfg.max_tokens = Some(4096);
    cfg.thinking = Some(ThinkingMode::Adaptive);
    cfg.effort = Some(Effort::Low);

    let model = RigModel::from_config(&cfg, &key).expect("build gemini native model");
    let (_, reasoning_blocks) =
        run_multiturn_math(&format!("gemini-native/{model_name}"), &model).await;
    eprintln!(
        "[ok] gemini native ({model_name}) multi-turn complete, reasoning={reasoning_blocks}"
    );
}
