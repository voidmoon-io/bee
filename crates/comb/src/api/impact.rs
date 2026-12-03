//! `http_impact` (impact-pivot issue 02): does a recorded exchange show the bug's *impact*, and its
//! control not?
//!
//! The behavior of a web bug is easy to show — a reflected value, a 200 where a 403 belongs. Its
//! impact is a different claim: another tenant's record in the body, a canary read back, a session
//! cookie set for someone else. This checks that claim the way `repro_run` checks a local one: a
//! signal the model names must appear in the exchange and must not appear in a control exchange.
//!
//! Two refusals keep the check from passing on nothing (harness-factory issue 08):
//!
//! - **The control must be a sibling of the exploit**: same scheme, host, port, method and path.
//!   An unrelated exchange — a 404 on another path — lacks almost any signal, so it controls for
//!   nothing. The query string may differ: it is where many exploits live (`?id=` of another
//!   tenant), and requiring it equal would refuse the most common sibling.
//! - **The signal must not be something bee sent**: an impact signal that occurs in the exploit's
//!   request (head or body, as forwarded or as originally written, raw, content-decoded, or
//!   percent-decoded) proves only that the target reflects input. Reflection is a behavior, not an
//!   impact. Other encodings a target may decode (HTML entities, JSON `\u` escapes, base64, case
//!   folding) are not undone here; a signal smuggled through one of them is not caught.
//!
//! `check: "behavior"` (harness-factory issue 11) runs the same comparison for a *behavior*
//! signal — the reflected value, the 200 body where a 403 belongs — so a `behavior-reproduced`
//! checkpoint on HTTP can rest on a controlled check rather than the model's word. The sibling
//! check still applies; the reflection refusal does not, because reflection is a legitimate
//! behavior. Its verdict is `behavior_supported`, never `impact_supported`, so a behavior check
//! cannot label a finding's impact proven.
//!
//! The result carries no target bytes — only whether the signal matched where — so it is harness
//! data, not `http:<id>` content.

use serde_json::{json, Value};

use super::{invalid, only_keys, CallError, Reply, ToolDef};
use crate::ops;
use crate::sidecar::Interceptor;

const BOUND: usize = 2 * 1024;
const MAX_SIGNAL_BYTES: usize = 1024;

pub(super) fn def() -> ToolDef {
    ToolDef {
        name: "http_impact",
        description: "Check whether a recorded exchange shows a bug's IMPACT, not just its \
                      behavior: `contains` (a signal only the impact produces — another tenant's \
                      id, a canary read back) must appear in exchange `id`'s response and must \
                      NOT appear in `control`'s, an exchange that differs only by not exploiting. \
                      The control must be a sibling: same scheme, host, port, method and path \
                      (the query may differ). The signal must not occur in the exploit's own \
                      request (raw or percent-decoded): a reflected value is behavior, not impact. \
                      `where` is `body` (default), `headers`, or `any`. impact_supported is \
                      `supported`, `not-supported`, or `unknown` when a body was evicted or \
                      truncated. With `check: \"behavior\"` the signal is the bug's BEHAVIOR \
                      instead (a reflected value is allowed): same sibling control, verdict in \
                      `behavior_supported`; use it as the effect of a behavior-reproduced \
                      checkpoint. Returns no target content.",
        parameters: json!({
            "type": "object",
            "additionalProperties": false,
            "required": ["id", "control", "contains"],
            "properties": {
                "id": { "type": "string", "description": "the exploiting exchange" },
                "control": { "type": "string", "description": "the non-exploiting exchange" },
                "contains": { "type": "string", "minLength": 1, "maxLength": MAX_SIGNAL_BYTES },
                "where": { "type": "string", "enum": ["body", "headers", "any"] },
                "check": { "type": "string", "enum": ["impact", "behavior"] }
            }
        }),
    }
}

fn has(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

/// One pass of percent-decoding; with `plus_space`, `+` is a space (form encoding). A `%` not
/// followed by two hex digits stays as it is.
fn percent_decode(b: &[u8], plus_space: bool) -> Vec<u8> {
    let hex = |c: u8| (c as char).to_digit(16).map(|d| d as u8);
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        let pair = if b[i] == b'%' {
            b.get(i + 1)
                .zip(b.get(i + 2))
                .and_then(|(&h, &l)| Some((hex(h)?, hex(l)?)))
        } else {
            None
        };
        match (b[i], pair) {
            (_, Some((hi, lo))) => {
                out.push(hi << 4 | lo);
                i += 3;
            }
            (b'+', None) if plus_space => {
                out.push(b' ');
                i += 1;
            }
            (c, None) => {
                out.push(c);
                i += 1;
            }
        }
    }
    out
}

/// Whether `signal` occurs in any of `sent`, raw or percent-decoded. Decoding repeats (bounded) so
/// a double-encoded signal (`%2541`) is found too.
fn sent_contains(sent: &[Vec<u8>], signal: &[u8]) -> bool {
    sent.iter().any(|bytes| {
        [false, true].into_iter().any(|plus_space| {
            let mut cur = bytes.clone();
            for _ in 0..4 {
                if has(&cur, signal) {
                    return true;
                }
                let next = percent_decode(&cur, plus_space);
                if next == cur {
                    return false;
                }
                cur = next;
            }
            has(&cur, signal)
        })
    })
}

/// Why `control` cannot serve as the control for `exploit`, if it cannot: it must be the same
/// request but for the exploit — same scheme, host, port, method and path. The query may differ.
fn not_sibling(exploit: &ops::RequestText, control: &ops::RequestText) -> Option<String> {
    let differs = |what: &str| {
        Some(format!(
            "control is not a sibling of the exploit: {what} differs"
        ))
    };
    if exploit.method.is_none() || exploit.path.is_none() {
        return Some(
            "control is not a sibling of the exploit: the exploit has no recorded method and path"
                .into(),
        );
    }
    if exploit.scheme != control.scheme {
        return differs("scheme");
    }
    if !exploit.host.eq_ignore_ascii_case(&control.host) || exploit.port != control.port {
        return differs("host or port");
    }
    if exploit.method != control.method {
        return differs("method");
    }
    if exploit.path != control.path {
        return differs("path");
    }
    None
}

fn holds(text: &ops::ResponseText, signal: &[u8], place: &str) -> bool {
    match place {
        "headers" => has(&text.head, signal),
        "body" => has(&text.body, signal),
        _ => has(&text.head, signal) || has(&text.body, signal),
    }
}

pub(super) fn call(icpt: &Interceptor, args: &Value) -> Result<Reply, CallError> {
    only_keys(args, &["id", "control", "contains", "where", "check"])?;
    let s = |k: &str| args.get(k).and_then(Value::as_str);
    let id = s("id").ok_or_else(|| invalid("`id` is required"))?;
    let control = s("control").ok_or_else(|| invalid("`control` is required"))?;
    let signal = s("contains").ok_or_else(|| invalid("`contains` is required"))?;
    let place = s("where").unwrap_or("body");
    if !matches!(place, "body" | "headers" | "any") {
        return Err(invalid("`where` is `body`, `headers`, or `any`"));
    }
    let check = s("check").unwrap_or("impact");
    if !matches!(check, "impact" | "behavior") {
        return Err(invalid("`check` is `impact` or `behavior`"));
    }
    if signal.is_empty() || signal.len() > MAX_SIGNAL_BYTES {
        return Err(invalid(format!(
            "`contains` must be 1 to {MAX_SIGNAL_BYTES} bytes"
        )));
    }
    if id == control {
        return Err(invalid("`control` must be a different exchange"));
    }
    let exploit_req = ops::request_text(icpt, id)?;
    let control_req = ops::request_text(icpt, control)?;
    if let Some(why) = not_sibling(&exploit_req, &control_req) {
        return Err(invalid(why));
    }
    if check == "impact" && !exploit_req.complete {
        return Err(invalid(
            "the exploit's request body is not fully stored (evicted, truncated, or in an \
             undecodable encoding), so the signal cannot be shown absent from what bee sent",
        ));
    }
    if check == "impact" && sent_contains(&exploit_req.sent, signal.as_bytes()) {
        return Err(invalid(
            "the impact signal occurs in the exploit's own request (raw or percent-decoded); a \
             reflected value shows behavior, not impact — pick a signal only the impact produces",
        ));
    }
    let exploit = ops::response_text(icpt, id)?;
    let ctl = ops::response_text(icpt, control)?;
    let in_exchange = holds(&exploit, signal.as_bytes(), place);
    let in_control = holds(&ctl, signal.as_bytes(), place);
    let body_matters = place != "headers";
    // An absence in an incomplete body is not an absence.
    let unknown =
        body_matters && ((!in_exchange && !exploit.complete) || (!in_control && !ctl.complete));
    let verdict = if unknown {
        "unknown"
    } else if in_exchange && !in_control {
        "supported"
    } else {
        "not-supported"
    };
    let verdict_key = if check == "impact" {
        "impact_supported"
    } else {
        "behavior_supported"
    };
    let mut v = json!({
        "id": id,
        "control": control,
        "check": check,
        "where": place,
        "in_exchange": in_exchange,
        "in_control": in_control,
        "complete": exploit.complete && ctl.complete,
    });
    v[verdict_key] = json!(verdict);
    Ok(Reply::json(&v, BOUND, None))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req(method: &str, path: &str) -> ops::RequestText {
        ops::RequestText {
            scheme: Some("http".into()),
            host: "Target.example".into(),
            port: 80,
            method: Some(method.into()),
            path: Some(path.into()),
            sent: Vec::new(),
            complete: true,
        }
    }

    #[test]
    fn percent_decoding_handles_plus_bad_escapes_and_double_encoding() {
        assert_eq!(percent_decode(b"a%41b", false), b"aAb");
        assert_eq!(percent_decode(b"a+b", false), b"a+b");
        assert_eq!(percent_decode(b"a+b", true), b"a b");
        assert_eq!(percent_decode(b"50%", false), b"50%");
        assert_eq!(percent_decode(b"%zz%4", false), b"%zz%4");
        let sent = vec![b"GET /?q=welcome%2C%2561dmin HTTP/1.1\r\n".to_vec()];
        assert!(sent_contains(&sent, b"welcome,%61dmin"));
        assert!(sent_contains(&sent, b"welcome,admin"));
        assert!(sent_contains(
            &[b"x=welcome+admin".to_vec()],
            b"welcome admin"
        ));
        assert!(!sent_contains(&sent, b"tenant-b"));
    }

    #[test]
    fn a_sibling_shares_scheme_host_port_method_and_path_but_not_query() {
        let exploit = req("GET", "/records");
        assert_eq!(not_sibling(&exploit, &req("GET", "/records")), None);
        let mut other_host = req("GET", "/records");
        other_host.host = "target.EXAMPLE".into();
        assert_eq!(
            not_sibling(&exploit, &other_host),
            None,
            "host case is not a difference"
        );
        for (control, what) in [
            (req("GET", "/missing"), "path"),
            (req("POST", "/records"), "method"),
            (
                ops::RequestText {
                    port: 8080,
                    ..req("GET", "/records")
                },
                "host or port",
            ),
            (
                ops::RequestText {
                    scheme: Some("https".into()),
                    ..req("GET", "/records")
                },
                "scheme",
            ),
        ] {
            let why = not_sibling(&exploit, &control).expect("refused");
            assert!(why.contains("not a sibling") && why.contains(what), "{why}");
        }
    }
}
