//! `ask_user`: ask the operator a structured clarifying question over a dedicated question
//! channel on [`Operator`]. Never enters [`crate::operator::ConsentLog`] and never grants
//! capabilities.

use serde::Deserialize;
use serde_json::{json, Value};

use crate::operator::{
    Operator, QuestionOption, QuestionOutcome, QuestionRequest, MAX_OPTION_DESC_CHARS,
    MAX_OPTION_LABEL_CHARS, MAX_QUESTION_CHARS, MAX_QUESTION_OPTIONS,
};
use crate::provider::{Provenance, ToolSchema};
use crate::sandbox::Sandbox;
use crate::tools::{Tool, ToolResult};

#[derive(Deserialize)]
#[serde(untagged)]
enum OptionInput {
    Label(String),
    Detailed(DetailedOption),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DetailedOption {
    label: String,
    #[serde(default)]
    description: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Args {
    question: String,
    #[serde(default)]
    options: Vec<OptionInput>,
    #[serde(default = "default_true")]
    allow_free_text: bool,
}

fn default_true() -> bool {
    true
}

impl Args {
    fn parse(value: Value) -> Result<QuestionRequest, String> {
        let args: Self = serde_json::from_value(value).map_err(|_| {
            "expected question (string), optional options (array of {label, description?}), and \
             optional allow_free_text (bool); unknown fields are not accepted"
                .to_string()
        })?;

        let question = args.question.trim().to_string();
        if question.is_empty() {
            return Err("question must not be empty".into());
        }
        if question.chars().count() > MAX_QUESTION_CHARS {
            return Err(format!(
                "question must be at most {MAX_QUESTION_CHARS} characters"
            ));
        }

        if args.options.len() > MAX_QUESTION_OPTIONS {
            return Err(format!(
                "at most {MAX_QUESTION_OPTIONS} options are allowed"
            ));
        }
        let mut options = Vec::with_capacity(args.options.len());
        for opt in args.options {
            let (raw_label, raw_desc) = match opt {
                OptionInput::Label(label) => (label, None),
                OptionInput::Detailed(d) => (d.label, d.description),
            };
            let label = raw_label.trim().to_string();
            if label.is_empty() {
                return Err("each option label must not be empty".into());
            }
            if label.chars().count() > MAX_OPTION_LABEL_CHARS {
                return Err(format!(
                    "each option label must be at most {MAX_OPTION_LABEL_CHARS} characters"
                ));
            }
            let description = raw_desc
                .map(|d| d.trim().to_string())
                .filter(|d| !d.is_empty());
            if let Some(desc) = &description {
                if desc.chars().count() > MAX_OPTION_DESC_CHARS {
                    return Err(format!(
                        "each option description must be at most {MAX_OPTION_DESC_CHARS} characters"
                    ));
                }
            }
            options.push(QuestionOption { label, description });
        }

        if options.is_empty() && !args.allow_free_text {
            return Err("allow_free_text cannot be false when no options are provided".into());
        }

        Ok(QuestionRequest {
            question,
            options,
            allow_free_text: args.allow_free_text,
            subagents: Vec::new(),
        })
    }
}

/// Ask the interactive operator a clarifying question with optional choices and free-text reply.
pub struct AskUserTool {
    operator: Option<Operator>,
}

impl AskUserTool {
    pub fn new(operator: Option<Operator>) -> Self {
        AskUserTool { operator }
    }
}

#[async_trait::async_trait]
impl Tool for AskUserTool {
    fn name(&self) -> &'static str {
        "ask_user"
    }

    fn effect_class(&self) -> crate::tools::EffectClass {
        crate::tools::EffectClass::SessionControl
    }

    fn schema(&self) -> ToolSchema {
        ToolSchema {
            name: self.name().into(),
            description: format!(
                "Ask the operator a concise clarifying question with up to {MAX_QUESTION_OPTIONS} \
                 short options (plus optional free-text reply) when requirements or design choices \
                 are genuinely ambiguous. Returns the operator's answer, or reports if no \
                 interactive operator is available. Never use this to ask for file, exec, or \
                 network permissions — sandbox escalation handles capabilities separately."
            ),
            parameters: json!({
                "type": "object",
                "additionalProperties": false,
                "required": ["question"],
                "properties": {
                    "question": {
                        "type": "string",
                        "minLength": 1,
                        "maxLength": MAX_QUESTION_CHARS,
                        "description": "Plain-text question to show the operator."
                    },
                    "options": {
                        "type": "array",
                        "maxItems": MAX_QUESTION_OPTIONS,
                        "description": "Optional short list of choices. Each item has a short label and optional description.",
                        "items": {
                            "type": "object",
                            "additionalProperties": false,
                            "required": ["label"],
                            "properties": {
                                "label": {
                                    "type": "string",
                                    "minLength": 1,
                                    "maxLength": MAX_OPTION_LABEL_CHARS,
                                    "description": "Short choice label."
                                },
                                "description": {
                                    "type": "string",
                                    "maxLength": MAX_OPTION_DESC_CHARS,
                                    "description": "Optional brief explanation of this choice."
                                }
                            }
                        }
                    },
                    "allow_free_text": {
                        "type": "boolean",
                        "description": "Whether the operator may type a custom answer instead of picking an option (default true)."
                    }
                }
            }),
        }
    }

    async fn call(&self, arguments: Value, _sandbox: &Sandbox) -> ToolResult {
        let request = match Args::parse(arguments) {
            Ok(req) => req,
            Err(why) => return ToolResult::invalid_args(self.name(), why),
        };
        let outcome = match &self.operator {
            Some(op) => op.ask_question(request).await,
            None => QuestionOutcome::Unavailable("no operator is attached to this session".into()),
        };
        match outcome {
            QuestionOutcome::Answered(ans) => {
                let mut body = json!({
                    "status": "answered",
                    "answer": ans.text,
                });
                if let Some(idx) = ans.selected_index {
                    body["selected_index"] = json!(idx);
                }
                if ans.truncated {
                    body["truncated"] = json!(true);
                }
                // Operator input is trusted, not untrusted data.
                ToolResult {
                    truncated: ans.truncated,
                    provenance: Provenance::Harness,
                    ..ToolResult::ok(body.to_string())
                }
            }
            QuestionOutcome::Declined => ToolResult::ok(
                json!({
                    "status": "declined",
                    "message": "The operator declined to answer. Proceed with your best judgement or explain what is blocked."
                })
                .to_string(),
            ),
            QuestionOutcome::TimedOut => ToolResult::ok(
                json!({
                    "status": "timed_out",
                    "message": "No operator response arrived before the timeout. Proceed with a safe default or ask again later."
                })
                .to_string(),
            ),
            QuestionOutcome::Unavailable(reason) => ToolResult::ok(
                json!({
                    "status": "unavailable",
                    "reason": reason,
                    "message": "No operator is available to answer questions in this session. Do not retry ask_user; choose a sensible default or report that human input is required."
                })
                .to_string(),
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Duration;

    use super::*;
    use crate::operator::{ChannelConsent, NullOutput, QuestionAnswer, QuestionChannel};

    #[tokio::test]
    async fn autonomous_operator_returns_actionable_unavailable_immediately() {
        let op = Operator::autonomous(Arc::new(NullOutput));
        let tool = AskUserTool::new(Some(op.clone()));
        assert!(!tool.is_parallel_safe());

        let res = tool
            .call(
                json!({
                    "question": "Which database?",
                    "options": [{"label": "Postgres"}, {"label": "SQLite"}]
                }),
                &Sandbox::host(Vec::new()),
            )
            .await;
        assert!(!res.is_error, "must not stall the loop as a tool error");
        assert_eq!(res.provenance, Provenance::Harness);
        let parsed: Value = serde_json::from_str(&res.content).unwrap();
        assert_eq!(parsed["status"], "unavailable");
        assert!(parsed["message"]
            .as_str()
            .unwrap()
            .contains("No operator is available"));
        assert!(op.log().is_empty(), "must never touch ConsentLog");
    }

    #[tokio::test]
    async fn missing_operator_also_returns_unavailable() {
        let tool = AskUserTool::new(None);
        let res = tool
            .call(json!({"question": "Proceed?"}), &Sandbox::host(Vec::new()))
            .await;
        assert!(!res.is_error);
        let parsed: Value = serde_json::from_str(&res.content).unwrap();
        assert_eq!(parsed["status"], "unavailable");
    }

    #[tokio::test]
    async fn interactive_operator_returns_trusted_answer_without_logging_consent() {
        let (consent, _c_rx) = ChannelConsent::new();
        let (questions, mut q_rx) = QuestionChannel::new();
        let op = Operator::interactive(consent, Arc::new(NullOutput)).with_questions(questions);
        let tool = AskUserTool::new(Some(op.clone()));

        let responder = tokio::spawn(async move {
            let ask = q_rx.recv().await.unwrap();
            assert_eq!(ask.request.question, "Pick a target");
            assert_eq!(ask.request.options.len(), 2);
            assert_eq!(ask.request.options[0].label, "staging");
            assert_eq!(
                ask.request.options[1].description.as_deref(),
                Some("live traffic")
            );
            let _ = ask
                .reply
                .send(QuestionOutcome::Answered(QuestionAnswer::option(
                    0, "staging",
                )));
        });

        let res = tool
            .call(
                json!({
                    "question": "Pick a target",
                    "options": [
                        "staging",
                        {"label": "production", "description": "live traffic"}
                    ]
                }),
                &Sandbox::host(Vec::new()),
            )
            .await;
        responder.await.unwrap();

        assert!(!res.is_error);
        assert_eq!(res.provenance, Provenance::Harness);
        let parsed: Value = serde_json::from_str(&res.content).unwrap();
        assert_eq!(parsed["status"], "answered");
        assert_eq!(parsed["selected_index"], 0);
        assert_eq!(parsed["answer"], "staging");
        assert!(op.log().is_empty());
    }

    #[tokio::test]
    async fn declined_and_timed_out_return_non_error_structured_results() {
        let (consent, _c_rx) = ChannelConsent::new();
        let (questions, mut q_rx) = QuestionChannel::new();
        let op = Operator::interactive(consent, Arc::new(NullOutput))
            .with_questions(questions)
            .with_timeout(Duration::from_millis(25));
        let tool = AskUserTool::new(Some(op.clone()));

        let responder = tokio::spawn(async move {
            let first = q_rx.recv().await.unwrap();
            let _ = first.reply.send(QuestionOutcome::Declined);
            let _second = q_rx.recv().await.unwrap();
            tokio::time::sleep(Duration::from_millis(80)).await;
        });

        let declined = tool
            .call(json!({"question": "First?"}), &Sandbox::host(Vec::new()))
            .await;
        assert!(!declined.is_error);
        assert_eq!(
            serde_json::from_str::<Value>(&declined.content).unwrap()["status"],
            "declined"
        );

        let timed_out = tool
            .call(json!({"question": "Second?"}), &Sandbox::host(Vec::new()))
            .await;
        assert!(!timed_out.is_error);
        assert_eq!(
            serde_json::from_str::<Value>(&timed_out.content).unwrap()["status"],
            "timed_out"
        );
        responder.await.unwrap();
        assert!(op.log().is_empty());
    }

    #[tokio::test]
    async fn rejects_malformed_and_out_of_bounds_arguments() {
        let tool = AskUserTool::new(None);
        let sb = Sandbox::host(Vec::new());
        let too_many_options: Vec<Value> = (0..=MAX_QUESTION_OPTIONS)
            .map(|i| json!({"label": format!("opt-{i}")}))
            .collect();
        for bad in [
            json!({}),
            json!({"question": "   "}),
            json!({"question": "q".repeat(MAX_QUESTION_CHARS + 1)}),
            json!({"question": "ok", "options": too_many_options}),
            json!({"question": "ok", "options": [{"label": "  "}]}),
            json!({"question": "ok", "options": [{"label": "l".repeat(MAX_OPTION_LABEL_CHARS + 1)}]}),
            json!({"question": "ok", "options": [{"label": "a", "description": "d".repeat(MAX_OPTION_DESC_CHARS + 1)}]}),
            json!({"question": "ok", "allow_free_text": false}),
            json!({"question": "ok", "extra": true}),
        ] {
            let res = tool.call(bad.clone(), &sb).await;
            assert!(res.is_error, "expected invalid_args for {bad}");
            assert!(res.content.starts_with("ask_user: invalid arguments:"));
        }
    }
}
