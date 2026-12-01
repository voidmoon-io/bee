//! `http_impact` (impact-pivot issue 02): does a recorded exchange show the bug's *impact*, and its
//! control not?
//!
//! The behavior of a web bug is easy to show — a reflected value, a 200 where a 403 belongs. Its
//! impact is a different claim: another tenant's record in the body, a canary read back, a session
//! cookie set for someone else. This checks that claim the way `repro_run` checks a local one: a
//! signal the model names must appear in the exchange and must not appear in a control exchange.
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
                      `where` is `body` (default), `headers`, or `any`. impact_supported is \
                      `supported`, `not-supported`, or `unknown` when a body was evicted or \
                      truncated. Returns no target content.",
        parameters: json!({
            "type": "object",
            "additionalProperties": false,
            "required": ["id", "control", "contains"],
            "properties": {
                "id": { "type": "string", "description": "the exploiting exchange" },
                "control": { "type": "string", "description": "the non-exploiting exchange" },
                "contains": { "type": "string", "minLength": 1, "maxLength": MAX_SIGNAL_BYTES },
                "where": { "type": "string", "enum": ["body", "headers", "any"] }
            }
        }),
    }
}

fn holds(text: &ops::ResponseText, signal: &[u8], place: &str) -> bool {
    let has = |b: &[u8]| b.windows(signal.len()).any(|w| w == signal);
    match place {
        "headers" => has(&text.head),
        "body" => has(&text.body),
        _ => has(&text.head) || has(&text.body),
    }
}

pub(super) fn call(icpt: &Interceptor, args: &Value) -> Result<Reply, CallError> {
    only_keys(args, &["id", "control", "contains", "where"])?;
    let s = |k: &str| args.get(k).and_then(Value::as_str);
    let id = s("id").ok_or_else(|| invalid("`id` is required"))?;
    let control = s("control").ok_or_else(|| invalid("`control` is required"))?;
    let signal = s("contains").ok_or_else(|| invalid("`contains` is required"))?;
    let place = s("where").unwrap_or("body");
    if !matches!(place, "body" | "headers" | "any") {
        return Err(invalid("`where` is `body`, `headers`, or `any`"));
    }
    if signal.is_empty() || signal.len() > MAX_SIGNAL_BYTES {
        return Err(invalid(format!(
            "`contains` must be 1 to {MAX_SIGNAL_BYTES} bytes"
        )));
    }
    if id == control {
        return Err(invalid("`control` must be a different exchange"));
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
    let v = json!({
        "id": id,
        "control": control,
        "where": place,
        "in_exchange": in_exchange,
        "in_control": in_control,
        "impact_supported": verdict,
        "complete": exploit.complete && ctl.complete,
    });
    Ok(Reply::json(&v, BOUND, None))
}
