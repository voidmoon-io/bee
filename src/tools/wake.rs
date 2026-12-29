//! `wake_create`, `wake_list`, `wake_cancel`: the agent's way to be started again later
//! ([`crate::wakeup`]).
//!
//! A wakeup with a condition is checked once before it is made, while the user is there to answer for
//! anything new it needs, so a mistyped address or a script that throws is an error now and not a wait
//! that never ends. That check is a call of its own with the session's hooks and consent, which only the
//! call lifecycle can make: it handles `wake_create` with a condition itself
//! (`prepare` and `finish`, from `crate::call`).

use crate::wakeup::condition::ConditionTool;
use std::sync::Arc;

use serde::Deserialize;
use serde_json::{json, Value};

use crate::provider::ToolSchema;
use crate::sandbox::Sandbox;
use crate::tools::{EffectClass, Tool, ToolRegistry, ToolResult};
use crate::wakeup::condition::{Condition, Seen};
use crate::wakeup::store::{State, Wakeup};
use crate::wakeup::watch::MIN_CHECK_SECS;
use crate::wakeup::{first_line, quote_seen, timer, when, Wakeups};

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
    when: WhenArgs,
    note: String,
    timezone: Option<String>,
    until: Option<String>,
    check_every: Option<String>,
}

/// `when` as the agent writes it: one key, a time or a condition.
#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct WhenArgs {
    at: Option<String>,
    after: Option<String>,
    cron: Option<String>,
    every: Option<String>,
    ci: Option<String>,
    url_down: Option<String>,
    url_up: Option<String>,
    job: Option<String>,
    script: Option<String>,
}

impl WhenArgs {
    /// The condition, if it is one, having checked that exactly one key was given.
    fn condition(&self) -> Result<Option<Condition>, String> {
        let keys = [
            &self.at,
            &self.after,
            &self.cron,
            &self.every,
            &self.ci,
            &self.url_down,
            &self.url_up,
            &self.job,
            &self.script,
        ];
        if keys.iter().filter(|k| k.is_some()).count() != 1 {
            return Err(
                "`when` takes exactly one of at, after, cron, every, ci, url_down, url_up, job, \
                 script"
                    .into(),
            );
        }
        Ok(if let Some(target) = &self.ci {
            Some(Condition::ci(target)?)
        } else if let Some(url) = &self.url_down {
            Some(Condition::UrlDown { url: url.clone() })
        } else if let Some(url) = &self.url_up {
            Some(Condition::UrlUp { url: url.clone() })
        } else if let Some(id) = &self.job {
            Some(Condition::Job { id: id.clone() })
        } else if let Some(source) = &self.script {
            Some(Condition::script(source)?)
        } else {
            None
        })
    }

    fn time(&self) -> when::When {
        when::When {
            at: self.at.clone(),
            after: self.after.clone(),
            cron: self.cron.clone(),
            every: self.every.clone(),
        }
    }
}

/// A wakeup with a condition, ready for its first check.
pub(crate) struct Pending {
    wakeups: Arc<Wakeups>,
    args: CreateArgs,
    check_every: Option<i64>,
    pub condition: Condition,
}

/// Read a `wake_create` call that waits for a condition. `None`: it is an ordinary call — it names a
/// time, or is wrong in a way the tool itself reports.
pub(crate) fn prepare(
    registry: &ToolRegistry,
    arguments: &Value,
) -> Option<Result<Pending, ToolResult>> {
    let wakeups = registry.deps().wakeups.clone()?;
    let args: CreateArgs = serde_json::from_value(arguments.clone()).ok()?;
    let condition = args.when.condition().ok()??;
    let ready = || {
        crate::wakeup::check_note(&args.note)?;
        wakeups.check_room()?;
        let check_every = match &args.check_every {
            None => None,
            Some(_) if matches!(condition, Condition::Job { .. }) => {
                return Err("a job is not polled, so `check_every` does not apply to it".into());
            }
            Some(text) => {
                let (tz, _) = when::zone(args.timezone.as_deref())?;
                let secs = when::parse_span(text, timer::now_unix(), &tz)?;
                if secs < MIN_CHECK_SECS {
                    return Err(format!("`check_every` is at least {MIN_CHECK_SECS}s"));
                }
                Some(secs)
            }
        };
        let tool = condition.tool();
        if !matches!(condition, Condition::Job { .. }) && !registry.contains(tool) {
            return Err(format!(
                "this condition is checked with `{tool}`, which this session does not have"
            ));
        }
        Ok(check_every)
    };
    Some(match ready() {
        Ok(check_every) => Ok(Pending {
            wakeups: wakeups.clone(),
            args,
            check_every,
            condition,
        }),
        Err(e) => Err(ToolResult::error(format!("wake_create: {e}"))),
    })
}

/// Create the wakeup, now that its first check has seen `first` — unless there is nothing to wait for,
/// or no way to tell.
pub(crate) fn finish(registry: &ToolRegistry, pending: Pending, first: Option<Seen>) -> ToolResult {
    let Pending {
        wakeups,
        args,
        check_every,
        condition,
    } = pending;
    let mut job = None;
    let first =
        first.unwrap_or_else(|| crate::wakeup::check::look_at_job(registry, &condition, &mut job));
    let saw = match &first {
        Seen::Met { seen } | Seen::Suspect { seen } => {
            return ToolResult::ok(format!(
                "Nothing to wait for, so no wakeup was created: waiting until {}, and it is so \
                 already. The check saw:\n{}",
                condition.describe(),
                quote_seen("wake_create", seen)
            ))
        }
        Seen::Failed { why, .. } => {
            return ToolResult::error(format!(
                "wake_create: the check does not work, so no wakeup was created:\n{}",
                quote_seen("wake_create", why)
            ))
        }
        Seen::Waiting { seen, .. } => seen.clone(),
    };
    let job = job.map(|(id, done)| (id.to_owned(), done));
    match wakeups.create_watch(
        condition,
        first,
        check_every,
        &args.note,
        args.timezone.as_deref(),
        args.until.as_deref(),
    ) {
        Ok(c) => {
            if let Some((id, done)) = job {
                wakeups.watch_job(&id, done)
            }
            ToolResult::ok(format!(
                "Created {}. It is now {}. Checked once just now, the check saw:\n{}",
                line(&c.wakeup, c.now),
                when::describe(c.now, &c.wakeup.tz()),
                quote_seen("wake_create", &saw)
            ))
        }
        Err(e) => ToolResult::error(format!("wake_create: {e}")),
    }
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
            description: "Start yourself again later, in this conversation: at a time, on a \
                schedule, or when something happens (CI finishes, a site goes down, a background \
                job ends, a script of yours says so). Use it instead of sleeping or polling when \
                there is nothing to do until then: create the wakeup, then end your turn. When it \
                is due you get a new turn whose message is your `note`, with the same permissions \
                you have now. Waiting costs nothing: bee makes the checks, between turns, without \
                a model. \
                A condition is checked once right away: a check that does not work is an error, and \
                if there is nothing left to wait for you are told instead of woken. It wakes you \
                once. You are also woken if the check stops working or `until` comes first; the \
                message says which. \
                Wakeups run while this session is open; if it is closed, a time that passes runs, \
                marked late, and conditions are checked again, when the user next resumes it — tell \
                the user this if the timing matters. The result says what was set; check it."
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
                            },
                            "ci": {
                                "type": "string",
                                "description": "When CI finishes, pass or fail: a pull request (owner/repo#12; follows new pushes), a commit or branch (owner/repo@main), or an Actions run URL. Check the commit in the result: just after a push GitHub may still show the last one."
                            },
                            "url_down": {
                                "type": "string",
                                "description": "When this URL stops answering with a 2xx status. A bad answer is confirmed before you are woken."
                            },
                            "url_up": {
                                "type": "string",
                                "description": "When this URL answers with a 2xx status."
                            },
                            "job": {
                                "type": "string",
                                "description": "When this background job ends: the id `bash` returned."
                            },
                            "script": {
                                "type": "string",
                                "description": "For anything else: TypeScript as in `codemode`, with the same `tools`, run at each check. It ends with `return { wake: boolean, reason?: string, payload?: any, next_state?: object }`. `payload` reaches you when you wake; `next_state` is `inputs.state` in the next run (null in the first), to notice a change. It runs many times with nobody watching, so it should only look. Example: const r = await tools.bash({command: 'kubectl get pods -o json'}); return {wake: !r.ok, reason: r.text};"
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
                        "description": "When to stop repeating (`cron`, `every`) or waiting (a condition): a time as `at` takes, or a span such as 2h. Default: 7 days. Not for `at` and `after`."
                    },
                    "check_every": {
                        "type": "string",
                        "description": "For ci, url_down, url_up and script: the time between checks, at least 15s. Leave it out unless the timing matters: bee starts at 30s and slows down as the wait grows."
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
        match args.when.condition() {
            Err(e) => return ToolResult::error(format!("wake_create: {e}")),
            // `crate::call` takes these before they get here.
            Ok(Some(_)) => {
                return ToolResult::error(
                    "wake_create: a condition can only be set by a direct tool call",
                )
            }
            Ok(None) => {}
        }
        if args.check_every.is_some() {
            return ToolResult::error("wake_create: `check_every` applies only to a condition");
        }
        match self.0.create(
            &args.when.time(),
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
                .map(|w| {
                    let last = w.watch.as_ref().and_then(|watch| watch.live.last.as_ref());
                    let saw = last.map_or(String::new(), |(_, seen)| {
                        format!("\n  last seen:\n{}", quote_seen(&w.id, &first_line(seen)))
                    });
                    format!("- {}\n  note: {}{saw}", line(w, now), first_line(&w.note))
                })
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
pub(crate) fn line(w: &Wakeup, now: i64) -> String {
    let tz = w.tz();
    let at = |t| when::describe(t, &tz);
    match w.state {
        State::Cancelled => format!("{} (cancelled)", w.id),
        State::Done => format!("{} (ran {})", w.id, at(w.last_fired_at.unwrap_or(w.due_at))),
        State::Active if w.watching() => {
            let Some(watch) = &w.watch else {
                return w.id.clone();
            };
            let mut out = format!("{}, waiting until {}", w.id, watch.condition.describe());
            if let Some((when, _)) = &watch.live.last {
                if *when < now {
                    let ago = when::human_secs(now - when);
                    out.push_str(&format!("; checked {ago} ago"));
                }
            }
            if !matches!(watch.condition, Condition::Job { .. }) {
                let next = when::human_secs(w.due_at - now);
                out.push_str(&format!("; next check in {next}"));
            }
            match w.until {
                Some(u) => format!("{out}; stops waiting {}", at(u)),
                None => out,
            }
        }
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
