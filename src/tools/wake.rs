//! `wake_create`, `wake_list`, `wake_cancel`: the agent's way to be started again later
//! ([`crate::wakeup`]).

use std::sync::Arc;

use serde::Deserialize;
use serde_json::{json, Value};

use crate::provider::ToolSchema;
use crate::sandbox::Sandbox;
use crate::tools::{EffectClass, Tool, ToolResult};
use crate::wakeup::store::{State, Wakeup};
use crate::wakeup::{first_line, timer, when, Wakeups};

/// The wakeup tools. Registered only in a session that can be woken: the TUI and `bee acp`.
pub const WAKE_TOOLS: &[&str] = &["wake_create", "wake_list", "wake_cancel"];

pub(super) fn build(name: &str, wakeups: &Arc<Wakeups>) -> Option<Box<dyn Tool>> {
    let w = wakeups.clone();
    Some(match name {
        "wake_create" => Box::new(WakeCreate(w)),
        "wake_list" => Box::new(WakeList(w)),
        "wake_cancel" => Box::new(WakeCancel(w)),
        _ => return None,
    })
}

struct WakeCreate(Arc<Wakeups>);
struct WakeList(Arc<Wakeups>);
struct WakeCancel(Arc<Wakeups>);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateArgs {
    when: when::When,
    note: String,
    timezone: Option<String>,
    until: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CancelArgs {
    id: String,
}

#[async_trait::async_trait]
impl Tool for WakeCreate {
    fn name(&self) -> &'static str {
        "wake_create"
    }

    fn effect_class(&self) -> EffectClass {
        EffectClass::SessionControl
    }

    fn schema(&self) -> ToolSchema {
        ToolSchema {
            name: "wake_create".into(),
            description: "Start yourself again later, in this conversation. Use it instead of \
                sleeping or polling when there is nothing to do until some time, or when the user \
                asks for something later or on a schedule: create the wakeup, then end your turn. \
                When it is due you get a new turn whose message is your `note`, with the same \
                permissions you have now. Waiting costs nothing. \
                It runs while this session is open; if the session is closed when it comes due, it \
                runs, marked late, when the user next resumes the session — tell the user this if \
                the timing matters. The result says the exact time it was set for; check it."
                .into(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "when": {
                        "type": "object",
                        "description": "Exactly one of these.",
                        "properties": {
                            "at": {
                                "type": "string",
                                "description": "A date or time, once: 2027-10-01T09:00, 2027-10-01 (midnight), or RFC 3339 with an offset."
                            },
                            "after": {
                                "type": "string",
                                "description": "A wait from now, once: 20m, 2h 30m, 1d."
                            },
                            "cron": {
                                "type": "string",
                                "description": "Repeat on a 5-field cron schedule, read on `timezone`'s clock: 0 9 * * 1-5. At most every 5 minutes."
                            },
                            "every": {
                                "type": "string",
                                "description": "Repeat at an interval, first run one interval from now: 30m. At least 5m."
                            }
                        },
                        "additionalProperties": false
                    },
                    "note": {
                        "type": "string",
                        "description": "What to do when you wake, and why. Earlier conversation may have been compacted by then, so name the files, links, ids and decisions you will need."
                    },
                    "timezone": {
                        "type": "string",
                        "description": "IANA name, such as Europe/Paris. Default: this machine's."
                    },
                    "until": {
                        "type": "string",
                        "description": "For `cron` and `every`: when to stop repeating, in the form `at` takes. Default: 7 days after the first run."
                    }
                },
                "required": ["when", "note"],
                "additionalProperties": false
            }),
        }
    }

    async fn call(&self, arguments: Value, _sandbox: &Sandbox) -> ToolResult {
        let args: CreateArgs = match serde_json::from_value(arguments) {
            Ok(a) => a,
            Err(e) => return ToolResult::invalid_args("wake_create", e),
        };
        match self.0.create(
            &args.when,
            &args.note,
            args.timezone.as_deref(),
            args.until.as_deref(),
        ) {
            Ok(c) => ToolResult::ok(format!(
                "Created {}. It is now {}.",
                line(&c.wakeup, c.now),
                when::describe(c.now, &c.wakeup.tz())
            )),
            Err(e) => ToolResult::error(format!("wake_create: {e}")),
        }
    }
}

#[async_trait::async_trait]
impl Tool for WakeList {
    fn name(&self) -> &'static str {
        "wake_list"
    }

    fn effect_class(&self) -> EffectClass {
        EffectClass::SessionControl
    }

    fn schema(&self) -> ToolSchema {
        ToolSchema {
            name: "wake_list".into(),
            description: "List this session's wakeups: the ones waiting, and recent finished ones."
                .into(),
            parameters: json!({
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }),
        }
    }

    async fn call(&self, _arguments: Value, _sandbox: &Sandbox) -> ToolResult {
        let now = timer::now_unix();
        let (active, finished): (Vec<Wakeup>, Vec<Wakeup>) = self
            .0
            .list()
            .into_iter()
            .partition(|w| w.state == State::Active);
        let mut out = if active.is_empty() {
            "No wakeups are waiting.".to_string()
        } else {
            let lines: Vec<String> = active
                .iter()
                .map(|w| format!("- {}\n  note: {}", line(w, now), first_line(&w.note)))
                .collect();
            format!("Waiting:\n{}", lines.join("\n"))
        };
        if !finished.is_empty() {
            let lines: Vec<String> = finished
                .iter()
                .map(|w| format!("- {}: {}", line(w, now), first_line(&w.note)))
                .collect();
            out.push_str(&format!("\nFinished:\n{}", lines.join("\n")));
        }
        ToolResult::ok(out)
    }
}

#[async_trait::async_trait]
impl Tool for WakeCancel {
    fn name(&self) -> &'static str {
        "wake_cancel"
    }

    fn effect_class(&self) -> EffectClass {
        EffectClass::SessionControl
    }

    fn schema(&self) -> ToolSchema {
        ToolSchema {
            name: "wake_cancel".into(),
            description: "Cancel a waiting wakeup of this session, by id.".into(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "id": { "type": "string", "description": "The wakeup's id, such as w1." }
                },
                "required": ["id"],
                "additionalProperties": false
            }),
        }
    }

    async fn call(&self, arguments: Value, _sandbox: &Sandbox) -> ToolResult {
        let args: CancelArgs = match serde_json::from_value(arguments) {
            Ok(a) => a,
            Err(e) => return ToolResult::invalid_args("wake_cancel", e),
        };
        match self.0.cancel(&args.id) {
            Ok(w) => ToolResult::ok(format!("Cancelled {}.", w.id)),
            Err(e) => ToolResult::error(format!("wake_cancel: {e}")),
        }
    }
}

/// One wakeup in a line, in its own time zone.
fn line(w: &Wakeup, now: i64) -> String {
    let tz = w.tz();
    let at = |t| when::describe(t, &tz);
    match w.state {
        State::Cancelled => format!("{} (cancelled)", w.id),
        State::Done => format!("{} (ran {})", w.id, at(w.last_fired_at.unwrap_or(w.due_at))),
        State::Active => {
            let due = if w.due_at <= now {
                format!("{}, due {}", w.id, at(w.due_at))
            } else {
                format!(
                    "{}, due {} (in {})",
                    w.id,
                    at(w.due_at),
                    when::human_secs(w.due_at - now)
                )
            };
            let repeat = match &w.schedule {
                when::Schedule::Once => return due,
                when::Schedule::Cron { expr } => format!("cron `{expr}`"),
                when::Schedule::Every { span } => format!("every {span}"),
            };
            match w.until {
                Some(u) => format!("{due}, repeating {repeat} until {}", at(u)),
                None => format!("{due}, repeating {repeat}"),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::provider::ToolCall;
    use crate::tools::ToolRegistry;
    use crate::wakeup::store::WakeupStore;

    async fn call(reg: &ToolRegistry, name: &str, arguments: Value) -> ToolResult {
        let call = ToolCall {
            id: "c".into(),
            name: name.into(),
            arguments,
            signature: None,
        };
        reg.execute(&call, &Sandbox::host(Vec::new())).await
    }

    #[tokio::test]
    async fn an_agent_can_create_see_and_cancel_a_wakeup() {
        let tmp = tempfile::tempdir().unwrap();
        let wakeups = Wakeups::new(WakeupStore::new(&tmp.path().join("w"), tmp.path()));
        wakeups.attach("s1");
        let mut reg = ToolRegistry::new();
        let enabled: Vec<String> = WAKE_TOOLS.iter().map(|s| s.to_string()).collect();
        crate::wakeup::install(&mut reg, &wakeups, &enabled);

        let r = call(
            &reg,
            "wake_create",
            json!({"when": {"cron": "0 9 * * 1-5"}, "timezone": "Europe/Paris",
                   "note": "review new issues\ndetails"}),
        )
        .await;
        assert!(!r.is_error, "{}", r.content);
        for part in [
            "w1",
            "09:00 Europe/Paris",
            "(in ",
            "cron `0 9 * * 1-5`",
            "It is now",
        ] {
            assert!(r.content.contains(part), "{part}: {}", r.content);
        }
        let r = call(&reg, "wake_list", json!({})).await;
        assert!(r.content.contains("note: review new issues"));
        assert!(!r.content.contains("details"));
        let r = call(&reg, "wake_cancel", json!({"id": "w1"})).await;
        assert!(!r.is_error, "{}", r.content);
        let r = call(&reg, "wake_list", json!({})).await;
        assert!(r.content.starts_with("No wakeups are waiting."));
        assert!(r.content.contains("w1 (cancelled)"));

        let r = call(
            &reg,
            "wake_create",
            json!({"when": {"at": "2001-01-01"}, "note": "n"}),
        )
        .await;
        assert!(
            r.is_error && r.content.contains("it is now"),
            "{}",
            r.content
        );
        for name in WAKE_TOOLS {
            assert!(!reg.is_codemode_callable(name), "{name}");
        }
    }

    #[test]
    fn a_session_that_cannot_be_woken_is_not_offered_the_tools() {
        let mut reg = ToolRegistry::new();
        for name in WAKE_TOOLS {
            assert!(crate::tools::is_known_tool(name));
            reg.register(name).unwrap();
            assert!(!reg.contains(name), "{name}");
        }
    }
}
