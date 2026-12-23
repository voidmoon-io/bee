//! Intercept rules over traffic from other tools (019 US7, research R16).
//!
//! A rule is a matcher and an action: **modify** (the [`Edit`]s `http_replay` uses), **drop** (the
//! client gets a 502 naming the rule), or **hold** (the request waits for the model's decision and is
//! forwarded unchanged at its deadline — at most 300 s, never indefinitely, FR-022). Rules live in
//! worker memory only: a new session starts with none. A rewritten request is checked against scope
//! again before it is sent — a rule cannot move traffic out of scope.
//!
//! Rules apply to forwarded traffic (plain HTTP, and HTTPS on inspected hosts). Model-originated
//! requests are already exactly what the model wrote.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::sync::oneshot;

use crate::diff::Edit;

/// Longest a request may be held.
pub const MAX_HOLD_S: u32 = 300;
pub const DEFAULT_HOLD_S: u32 = 30;

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Matcher {
    #[serde(default)]
    pub host: Option<String>,
    #[serde(default)]
    pub method: Option<String>,
    #[serde(default)]
    pub path_prefix: Option<String>,
    #[serde(default)]
    pub path_regex: Option<String>,
    #[serde(default)]
    pub header_present: Option<String>,
    #[serde(default)]
    pub body_contains: Option<String>,
    /// A combq query over the request (`req.*` fields only), ANDed with the fields above.
    #[serde(default)]
    pub when: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Action {
    Modify(Vec<Edit>),
    Drop,
    Hold {
        #[serde(default = "default_hold")]
        timeout_s: u32,
    },
}

fn default_hold() -> u32 {
    DEFAULT_HOLD_S
}

/// A rule as installed: what the harness sends in `rule.add`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleSpec {
    pub id: String,
    pub matcher: Matcher,
    pub action: Action,
}

impl RuleSpec {
    /// Validate: a hold's timeout is bounded; a regex compiles within its size limit.
    pub fn validate(&self) -> Result<(), String> {
        if let Action::Hold { timeout_s } = self.action {
            if timeout_s == 0 || timeout_s > MAX_HOLD_S {
                return Err(format!("hold timeout_s must be 1–{MAX_HOLD_S}"));
            }
        }
        if let Some(re) = &self.matcher.path_regex {
            regex::RegexBuilder::new(re)
                .size_limit(1 << 20)
                .build()
                .map_err(|e| format!("path_regex: {e}"))?;
        }
        compile_when(self.matcher.when.as_deref())?;
        Ok(())
    }
}

/// A rule's `when`, parsed and limited to what a request carries before it is sent.
fn compile_when(when: Option<&str>) -> Result<Option<crate::combq::Expr>, String> {
    let Some(q) = when else { return Ok(None) };
    let expr = crate::combq::parse(q).map_err(|e| format!("when: {}", e.render(q)))?;
    if let Some(e) = &expr {
        crate::combq::eval::request_only(e).map_err(|e| format!("when: {}", e.render(q)))?;
    }
    Ok(expr)
}

struct Rule {
    spec: RuleSpec,
    path_re: Option<regex::Regex>,
    when: Option<crate::combq::Expr>,
    hits: AtomicU32,
}

/// What the model decides about a held request.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HoldDecision {
    Forward,
    Drop,
    ForwardEdited(Vec<Edit>),
}

/// The worker's rule table and its held requests.
#[derive(Default)]
pub struct Rules {
    rules: Mutex<Vec<Arc<Rule>>>,
    holds: Mutex<HashMap<String, oneshot::Sender<HoldDecision>>>,
    next_hold: AtomicU32,
    /// Hold numbers up to and including this one belonged to earlier workers of the session.
    first_hold: u32,
}

/// The number in a hold id (`H7` → 7).
pub fn hold_number(hold_id: &str) -> Option<u32> {
    hold_id.strip_prefix('H')?.parse().ok()
}

/// A request as the rules see it.
pub struct Seen<'a> {
    pub scheme: &'a str,
    pub host: &'a str,
    pub port: u16,
    pub method: &'a str,
    pub path: &'a str,
    /// The request target as sent: path and query.
    pub target: &'a str,
    pub head: &'a [u8],
    pub body: &'a [u8],
}

/// The first decisive rule for a request, or the modify rules to apply.
pub enum Verdict {
    Pass,
    Modify {
        rule_ids: Vec<String>,
        edits: Vec<Edit>,
    },
    Drop {
        rule_id: String,
    },
    Hold {
        rule_id: String,
        timeout: Duration,
    },
}

impl Rules {
    pub fn add(&self, spec: RuleSpec) -> Result<(), String> {
        spec.validate()?;
        let path_re = match &spec.matcher.path_regex {
            Some(r) => Some(regex::Regex::new(r).map_err(|e| e.to_string())?),
            None => None,
        };
        let mut rules = self
            .rules
            .lock()
            .map_err(|_| "rules lock poisoned".to_string())?;
        if rules.iter().any(|r| r.spec.id == spec.id) {
            return Err(format!("rule {} already exists", spec.id));
        }
        let when = compile_when(spec.matcher.when.as_deref())?;
        rules.push(Arc::new(Rule {
            spec,
            path_re,
            when,
            hits: AtomicU32::new(0),
        }));
        Ok(())
    }

    pub fn remove(&self, id: &str) -> bool {
        let mut rules = self.rules.lock().expect("rules lock");
        let before = rules.len();
        rules.retain(|r| r.spec.id != id);
        rules.len() != before
    }

    /// Match `req`: every modify rule's edits, in order — unless a drop or hold rule matches first,
    /// which decides alone.
    pub fn evaluate(&self, req: &Seen<'_>) -> Verdict {
        let rules = self.rules.lock().expect("rules lock").clone();
        let mut ids = Vec::new();
        let mut edits = Vec::new();
        for r in rules {
            if !matches(&r, req) {
                continue;
            }
            r.hits.fetch_add(1, Ordering::Relaxed);
            match &r.spec.action {
                Action::Drop if ids.is_empty() => {
                    return Verdict::Drop {
                        rule_id: r.spec.id.clone(),
                    }
                }
                Action::Hold { timeout_s } if ids.is_empty() => {
                    return Verdict::Hold {
                        rule_id: r.spec.id.clone(),
                        timeout: Duration::from_secs(u64::from(*timeout_s)),
                    }
                }
                Action::Modify(e) => {
                    ids.push(r.spec.id.clone());
                    edits.extend(e.iter().cloned());
                }
                // A drop or hold after a modify already matched: the modifies stand, in order.
                _ => {}
            }
        }
        if ids.is_empty() {
            Verdict::Pass
        } else {
            Verdict::Modify {
                rule_ids: ids,
                edits,
            }
        }
    }

    /// A rule table whose hold ids continue after `hold_seq`: the highest hold number an earlier
    /// worker of this session handed out. Hold ids are then unique for the whole session, so a
    /// decision made about a request the dead worker held can never land on a request this one
    /// holds.
    pub fn with_hold_seq(hold_seq: u32) -> Self {
        Rules {
            first_hold: hold_seq,
            next_hold: AtomicU32::new(hold_seq),
            ..Rules::default()
        }
    }

    /// Register a hold; the receiver yields the model's decision.
    pub fn hold(&self) -> (String, oneshot::Receiver<HoldDecision>) {
        let id = format!("H{}", self.next_hold.fetch_add(1, Ordering::Relaxed) + 1);
        let (tx, rx) = oneshot::channel();
        self.holds
            .lock()
            .expect("holds lock")
            .insert(id.clone(), tx);
        (id, rx)
    }

    /// Deliver the model's decision. `Err` if there is no such held request (already decided, or
    /// auto-forwarded at its deadline), or if it was held by an earlier worker of this session.
    pub fn release(&self, hold_id: &str, decision: HoldDecision) -> Result<(), String> {
        let tx = self
            .holds
            .lock()
            .map_err(|_| "holds lock poisoned".to_string())?
            .remove(hold_id);
        let Some(tx) = tx else {
            return Err(match hold_number(hold_id) {
                // Hold numbers start at 1: `H0` was never handed out by any worker.
                Some(n) if (1..=self.first_hold).contains(&n) => format!(
                    "{hold_id} is no longer held: the proxy worker that held it exited, and its \
                     connection went with it"
                ),
                _ => format!(
                    "{hold_id} is no longer held (already released, auto-forwarded, or never held)"
                ),
            });
        };
        tx.send(decision)
            .map_err(|_| format!("{hold_id} is no longer held: its client went away"))
    }

    /// Forget a hold whose deadline passed.
    pub fn expire(&self, hold_id: &str) {
        self.holds.lock().expect("holds lock").remove(hold_id);
    }
}

fn matches(r: &Rule, req: &Seen<'_>) -> bool {
    let m = &r.spec.matcher;
    if let Some(h) = &m.host {
        if !bee_core::pattern::normalize_host(h).eq(&bee_core::pattern::normalize_host(req.host)) {
            return false;
        }
    }
    if let Some(meth) = &m.method {
        if !meth.eq_ignore_ascii_case(req.method) {
            return false;
        }
    }
    if let Some(p) = &m.path_prefix {
        if !req.path.starts_with(p.as_str()) {
            return false;
        }
    }
    if let Some(re) = &r.path_re {
        if !re.is_match(req.path) {
            return false;
        }
    }
    if let Some(name) = &m.header_present {
        let text = String::from_utf8_lossy(req.head);
        let present = text.split('\n').skip(1).any(|l| {
            l.split_once(':')
                .is_some_and(|(k, _)| k.trim().eq_ignore_ascii_case(name))
        });
        if !present {
            return false;
        }
    }
    if let Some(needle) = &m.body_contains {
        if !req
            .body
            .windows(needle.len().max(1))
            .any(|w| w == needle.as_bytes())
        {
            return false;
        }
    }
    if let Some(e) = &r.when {
        let mut view = crate::combq::eval::Request {
            scheme: req.scheme,
            host: req.host,
            port: req.port,
            method: req.method,
            target: req.target,
            head: req.head,
            body: req.body,
        };
        if !crate::combq::eval::eval(e, &mut view) {
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seen<'a>(path: &'a str, head: &'a [u8]) -> Seen<'a> {
        Seen {
            scheme: "http",
            host: "app.test",
            port: 80,
            method: "GET",
            path,
            target: path,
            head,
            body: b"",
        }
    }

    fn when(q: &str) -> RuleSpec {
        RuleSpec {
            id: "W".into(),
            matcher: Matcher {
                when: Some(q.into()),
                ..Default::default()
            },
            action: Action::Drop,
        }
    }

    #[test]
    fn a_when_query_decides_the_request() {
        let r = Rules::default();
        r.add(when(
            r#"req.header["x-debug"] eq "1" and (req.query cont "admin" or req.ext eq ".php")"#,
        ))
        .unwrap();
        let drop = |target: &str, head: &[u8]| {
            let mut s = seen(target, head);
            s.path = "/ignored";
            matches!(r.evaluate(&s), Verdict::Drop { .. })
        };
        let dbg = b"GET / HTTP/1.1\r\nX-Debug: 1\r\n\r\n";
        assert!(drop("/x?role=ADMIN", dbg));
        assert!(drop("/index.php", dbg));
        assert!(!drop("/x?role=user", dbg));
        assert!(!drop("/x?role=admin", b"GET / HTTP/1.1\r\n\r\n"));
    }

    #[test]
    fn a_when_query_may_only_read_the_request() {
        for q in [
            "resp.code eq 200",
            r#""token""#,
            r#"origin eq "tool""#,
            "req.created_at gt -1m",
        ] {
            let e = when(q).validate().unwrap_err();
            assert!(e.starts_with("when: "), "{q}: {e}");
        }
        let e = when("req.port cont 1").validate().unwrap_err();
        assert!(e.contains("does not apply") && e.contains('^'), "{e}");
        when(r#"req.body regex "pass(word)?=" and req.tls eq false"#)
            .validate()
            .unwrap();
    }

    #[test]
    fn modifies_accumulate_and_a_drop_first_wins() {
        let r = Rules::default();
        r.add(RuleSpec {
            id: "R1".into(),
            matcher: Matcher {
                path_prefix: Some("/api".into()),
                ..Default::default()
            },
            action: Action::Modify(vec![Edit::SetHeader {
                name: "X".into(),
                value: "1".into(),
            }]),
        })
        .unwrap();
        assert!(matches!(
            r.evaluate(&seen("/api/x", b"GET / HTTP/1.1\r\n\r\n")),
            Verdict::Modify { .. }
        ));
        assert!(matches!(r.evaluate(&seen("/other", b"")), Verdict::Pass));
        r.add(RuleSpec {
            id: "R0".into(),
            matcher: Matcher::default(),
            action: Action::Drop,
        })
        .unwrap();
        // R1 matched first, so its modify stands and R0's drop does not override it.
        assert!(matches!(
            r.evaluate(&seen("/api/x", b"")),
            Verdict::Modify { .. }
        ));
        assert!(matches!(
            r.evaluate(&seen("/other", b"")),
            Verdict::Drop { .. }
        ));
    }

    #[test]
    fn a_hold_longer_than_the_cap_is_refused() {
        let spec = RuleSpec {
            id: "R".into(),
            matcher: Matcher::default(),
            action: Action::Hold { timeout_s: 301 },
        };
        assert!(spec.validate().is_err());
    }

    #[tokio::test]
    async fn a_release_reaches_the_held_request_once() {
        let r = Rules::default();
        let (id, rx) = r.hold();
        r.release(&id, HoldDecision::Forward).unwrap();
        assert_eq!(rx.await.unwrap(), HoldDecision::Forward);
        assert!(r.release(&id, HoldDecision::Drop).is_err());
    }

    /// A restarted worker continues the session's hold numbering, and says why an id the dead
    /// worker handed out can no longer be released.
    #[tokio::test]
    async fn hold_ids_continue_after_an_earlier_worker() {
        let first = Rules::default();
        let (h1, _rx1) = first.hold();
        let (h2, _rx2) = first.hold();
        assert_eq!((h1.as_str(), h2.as_str()), ("H1", "H2"));

        let restarted = Rules::with_hold_seq(2);
        let (h3, rx3) = restarted.hold();
        assert_eq!(h3, "H3", "never H1 again");
        let e = restarted.release("H1", HoldDecision::Forward).unwrap_err();
        assert!(e.contains("no longer held") && e.contains("exited"), "{e}");
        // The decision meant for the dead worker's H1 reached nothing.
        restarted.release(&h3, HoldDecision::Drop).unwrap();
        assert_eq!(rx3.await.unwrap(), HoldDecision::Drop);
        let e = restarted.release("H9", HoldDecision::Forward).unwrap_err();
        assert!(e.contains("no longer held") && !e.contains("exited"), "{e}");
    }

    /// Review of #170: hold ids start at `H1`, so `H0` was never held by anyone — before a restart
    /// (`first_hold` 0) or after one — and must not be blamed on a dead worker.
    #[test]
    fn h0_was_never_held() {
        for rules in [Rules::default(), Rules::with_hold_seq(3)] {
            let e = rules.release("H0", HoldDecision::Forward).unwrap_err();
            assert!(e.contains("never held") && !e.contains("exited"), "{e}");
        }
        let e = Rules::with_hold_seq(3)
            .release("H3", HoldDecision::Forward)
            .unwrap_err();
        assert!(
            e.contains("exited"),
            "the boundary itself was the dead worker's: {e}"
        );
    }
}
