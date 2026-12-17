//! `comb script`: run a TypeScript function body from stdin in PsychoScript and print its value.
//!
//! The VM can propose any tool name, so every call is authorized here, at dispatch, against the
//! host's own list — the `tools` namespace the script sees is a convenience, not the boundary.
//!
//! - **Offline** (no `--policy`): `http_history` over the read-only store, nothing else.
//! - **Live** (`--policy`): a proxy session of the script's own, scoped by the policy's
//!   `[policy.http]` table exactly like `comb serve`, with the Repeater tools. The proxy, not the
//!   script, decides what may be reached: out-of-scope hosts, disallowed methods and pacing limits
//!   come back to the script as failed results it can read. Enforcement is advisory (by host name),
//!   as for every standalone session.

use std::io::Read;
use std::path::Path;

use bee_script::{psychoscript, Request, Response, MAX_SOURCE};
use comb::api::{self, CallError, NoPayloadFiles};
use comb::control::WireCtx;
use comb::ops::OpError;
use comb::sidecar::{Enforcement, Interceptor, InterceptorConfig, SpawnFn};
use comb::{query, store::Store};
use serde_json::{json, Value};

use crate::serve::{call_error, ADVISORY_REASON};
use crate::ScopedSession;

pub const DEFAULT_CALLS: u16 = 16;
pub const MAX_CALLS: u16 = 256;
const MAX_HISTORY_BYTES: usize = 24 * 1024;

/// What a live script may call: Repeater — read, send, re-send with edits, map. Fuzzing and
/// interactive interception stay with `comb serve` and bee.
pub const LIVE_TOOLS: &[&str] = &[
    "http_scope",
    "http_send",
    "http_get",
    "http_history",
    "http_replay",
    "http_sitemap",
];

pub fn run_offline(project: &Path, max_calls: usize) -> Result<Value, String> {
    let source = read_source()?;
    let store = Store::open_read(project).map_err(|e| format!("store: {e}"))?;
    drive(source, &["http_history"], max_calls, |name, args| {
        if name != "http_history" {
            return Err(format!(
                "offline script tool unavailable: {name} (pass --policy for live tools)"
            ));
        }
        let mut filter: query::HistoryFilter =
            serde_json::from_value(args).map_err(|e| format!("http_history: {e}"))?;
        filter.all_sessions.get_or_insert(true);
        let history = query::history(&store, &filter).map_err(|e| e.to_string())?;
        let text = serde_json::to_string(&history).map_err(|e| e.to_string())?;
        if text.len() > MAX_HISTORY_BYTES {
            return Err("http_history exceeds 24 KiB, narrow the filter or lower limit".into());
        }
        Ok(json!({"ok": true, "is_error": false, "text": text, "data": history}))
    })
}

pub fn run_live(session: ScopedSession, max_calls: usize) -> Result<Value, String> {
    let source = read_source()?;
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("runtime: {e}"))?;
    let session_id = session.session_id.clone();
    let icpt = rt.block_on(start(session))?;
    let wire = WireCtx {
        call_id: format!("script-{session_id}"),
        turn: 0,
        origin: "tool".into(),
    };
    let result = drive(source, LIVE_TOOLS, max_calls, |name, mut args| {
        if !LIVE_TOOLS.contains(&name) {
            return Err(format!("script tool unavailable: {name}"));
        }
        // Like the offline reader: a fresh script session has no history of its own, so read
        // across sessions unless the script says otherwise.
        if name == "http_history" {
            if let Some(o) = args.as_object_mut() {
                o.entry("all_sessions").or_insert(Value::Bool(true));
            } else if args.is_null() {
                args = json!({"all_sessions": true});
            }
        }
        let reply = rt.block_on(api::call(&icpt, name, args, &wire, &NoPayloadFiles));
        live_result(name, reply)
    });
    rt.block_on(icpt.shutdown());
    rt.shutdown_timeout(std::time::Duration::from_secs(1));
    result
}

async fn start(s: ScopedSession) -> Result<Interceptor, String> {
    // The worker needs a listener; nothing is told its address, since the script's own sends are
    // the only traffic.
    let listener =
        std::net::TcpListener::bind("127.0.0.1:0").map_err(|e| format!("listen: {e}"))?;
    let exe = s.worker_exe.clone();
    let sid = s.session_id.clone();
    let spawn: SpawnFn = Box::new(move || {
        let mut c = std::process::Command::new(&exe);
        c.args(["worker", "--session", &sid]);
        Ok(c)
    });
    Interceptor::start(
        InterceptorConfig {
            session_id: s.session_id,
            project_root: s.project_root,
            http_scope: s.http_scope,
            enforcement: Enforcement::Advisory {
                reason: ADVISORY_REASON.into(),
            },
            resolver: comb::sidecar::system_resolver(),
            admit: None,
            attribution: None,
            ca_bundle: None,
        },
        listener,
        spawn,
    )
    .await
}

/// Shape a reply like bee's codemode `ToolResult`. A malformed call is the script's bug and ends
/// it; a refusal or a failed exchange is an answer the script should see and act on.
fn live_result(name: &str, reply: Result<api::Reply, CallError>) -> Result<Value, String> {
    match reply {
        Ok(r) => {
            let mut v = json!({
                "ok": !r.is_error,
                "is_error": r.is_error,
                "text": r.text,
                "provenance": r.source,
            });
            if let Ok(data) = serde_json::from_str::<Value>(&r.text) {
                v["data"] = data;
            }
            Ok(v)
        }
        Err(CallError::Op(OpError::Invalid(m))) => Err(format!("{name}: {m}")),
        Err(CallError::UnknownTool(n)) => Err(format!("script tool unavailable: {n}")),
        Err(e) => {
            let text = e.to_string();
            let failure = call_error(Value::Null, e)["error"].take();
            Ok(json!({"ok": false, "is_error": true, "text": text, "failure": failure}))
        }
    }
}

fn read_source() -> Result<String, String> {
    let mut source = String::new();
    std::io::stdin()
        .take(MAX_SOURCE as u64 + 1)
        .read_to_string(&mut source)
        .map_err(|e| format!("script stdin: {e}"))?;
    Ok(source)
}

/// Run the suspend / dispatch / resume loop until the script completes.
fn drive(
    source: String,
    tools: &[&str],
    max_calls: usize,
    mut dispatch: impl FnMut(&str, Value) -> Result<Value, String>,
) -> Result<Value, String> {
    let tools: Vec<String> = tools.iter().map(|t| (*t).to_owned()).collect();
    let mut request = Request::Start {
        source,
        inputs: json!({}),
        visual: false,
        tools: tools.clone(),
    };
    let mut remaining = max_calls;
    let mut call = |name: &str, args: Value| -> Result<Value, String> {
        remaining = remaining
            .checked_sub(1)
            .ok_or_else(|| format!("script exceeded {max_calls} tool calls"))?;
        dispatch(name, args)
    };
    loop {
        let (snapshot, result) = match psychoscript::evaluate(request)? {
            Response::Complete { value } => return Ok(value),
            Response::Error { message } => return Err(message),
            Response::Call {
                name,
                arguments,
                snapshot,
            } => (snapshot, call(&name, arguments)?),
            Response::Batch { calls, snapshot } => {
                let results = calls
                    .into_iter()
                    .map(|c| call(&c.name, c.arguments))
                    .collect::<Result<Vec<_>, _>>()?;
                (snapshot, Value::Array(results))
            }
        };
        request = Request::Resume {
            snapshot,
            result,
            tools: tools.clone(),
        };
    }
}
