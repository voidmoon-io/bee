//! Bounded Python execution in a disposable `bee python-worker` process.
//!
//! Deprecated for codemode in favor of TypeScript via [`crate::script::psychoscript`]; retained
//! for legacy Python codemode scripts, visual render scripts, workflows, and triggers.
use monty::{MontyRun, RunProgress};
use monty_types::{
    CompileOptions, MontyObject, ObjectRef, OsPolicy, PrintWriter, ResourceLimits, ResourceTracker,
};
use serde_json::Value;
use std::{
    io::{Read, Write},
    path::PathBuf,
    time::Duration,
};

pub use crate::script::{
    ProposedCall, Request, Response, MAX_BATCH_CALLS, MAX_CHECKPOINT, MAX_SOURCE,
};

pub use crate::script::PYTHON_RUNTIME_ID as RUNTIME_ID;
const MAX_FRAME: usize = 24 * 1024 * 1024;
const MEMORY: usize = 64 * 1024 * 1024;

pub fn executable() -> Result<PathBuf, String> {
    crate::tools::exec::bee_executable()
}

/// Offline compile-check for a Monty `codemode` / trigger probe script.
/// Validates byte bounds and Monty Python syntax/compilation with zero execution.
pub fn compile_check(source: &str) -> Result<(), String> {
    if source.trim().is_empty() {
        return Err("Python script is empty".into());
    }
    if source.len() > MAX_SOURCE {
        return Err(format!("Python source exceeds {} KiB", MAX_SOURCE / 1024));
    }
    MontyRun::new(
        source.to_string(),
        "bee.py",
        vec![
            "inputs".into(),
            "call_tool".into(),
            "call_tools".into(),
            "_bee_sprite".into(),
            "_bee_animation".into(),
        ],
        CompileOptions::default(),
    )
    .map(|_| ())
    .map_err(|e| e.to_string())
}

pub async fn execute(request: Request, sandbox: &crate::Sandbox) -> Result<Response, String> {
    let input = serde_json::to_vec(&request).map_err(|e| e.to_string())?;
    if input.len() > MAX_FRAME {
        return Err("Python request exceeds byte limit".into());
    }
    let exe = executable()?;
    let result = tokio::time::timeout(
        Duration::from_secs(3),
        crate::tools::exec::run_worker(
            sandbox,
            exe.to_str().ok_or("worker path is not UTF-8")?,
            &[
                "python-worker".into(),
                "--parent".into(),
                std::process::id().to_string(),
            ],
            input,
            MAX_FRAME,
        ),
    )
    .await
    .map_err(|_| "Python worker deadline exceeded".to_string())?;
    if result.is_error || result.truncated {
        return Err(result.content);
    }
    serde_json::from_str(&result.content)
        .map_err(|e| format!("invalid Python worker response: {e}"))
}

fn limits() -> ResourceLimits {
    ResourceLimits {
        max_memory: Some(MEMORY),
        max_feed_duration: Some(Duration::from_secs(1)),
        max_recursion_depth: 64,
        ..ResourceLimits::default()
    }
}

pub fn from_json(value: Value) -> MontyObject {
    match value {
        Value::Null => MontyObject::none(),
        Value::Bool(v) => MontyObject::bool(v),
        Value::Number(v) => v
            .as_i64()
            .map(MontyObject::int)
            .or_else(|| v.as_u64().map(|v| MontyObject::bigint(v.into())))
            .or_else(|| v.as_f64().map(MontyObject::float))
            .unwrap_or_else(|| MontyObject::string(v.to_string())),
        Value::String(v) => MontyObject::string(v),
        Value::Array(v) => MontyObject::list(v.into_iter().map(from_json)),
        Value::Object(v) => MontyObject::dict(
            v.into_iter()
                .map(|(k, v)| (MontyObject::string(k), from_json(v))),
        ),
    }
}
fn to_json(value: ObjectRef<'_>, depth: usize) -> Result<Value, String> {
    if depth > 32 {
        return Err("Python result nesting exceeds 32".into());
    }
    if value.type_name() == "NoneType" {
        return Ok(Value::Null);
    }
    if let Some(v) = value.as_bool() {
        return Ok(Value::Bool(v));
    }
    if let Some(v) = value.as_int() {
        return Ok(v.into());
    }
    if value.type_name() == "int" {
        return value
            .to_string()
            .parse::<u64>()
            .map(Value::from)
            .map_err(|_| "Python integer exceeds JSON range".into());
    }
    if let Some(v) = value.as_float() {
        return serde_json::Number::from_f64(v)
            .map(Value::Number)
            .ok_or("non-finite result".into());
    }
    if let Some(v) = value.as_str() {
        return Ok(v.into());
    }
    if let Some(v) = value.pairs() {
        return v
            .into_iter()
            .map(|(k, v)| {
                Ok((
                    k.as_str().ok_or("result keys must be strings")?.to_string(),
                    to_json(v, depth + 1)?,
                ))
            })
            .collect::<Result<serde_json::Map<_, _>, String>>()
            .map(Value::Object);
    }
    if matches!(value.type_name(), "list" | "tuple") {
        return value
            .items()
            .ok_or("invalid sequence")?
            .into_iter()
            .map(|v| to_json(v, depth + 1))
            .collect::<Result<Vec<_>, _>>()
            .map(Value::Array);
    }
    Err(format!(
        "unsupported Python result type {}",
        value.type_name()
    ))
}

const MODULE_CHECKPOINT_ERROR: &str = "codemode cannot suspend across `call_tool` while an \
    imported Python module (e.g. `import re` / `import json`) is held in scope; move `import ...` \
    inside a helper function called after `call_tool`, or drop `del <module>` before calling a \
    tool";

fn checkpoint_snapshot(progress: &RunProgress) -> Result<Result<Vec<u8>, String>, String> {
    match postcard::to_allocvec(progress) {
        Ok(snapshot) if snapshot.len() > MAX_CHECKPOINT => {
            Err("Python checkpoint exceeds byte limit".into())
        }
        // A snapshot that serializes may still not deserialize (023 follow-up 08). Prove it resumes
        // now, before the proposed call runs, rather than after its effect has happened.
        Ok(snapshot) => Ok(postcard::from_bytes::<RunProgress>(&snapshot)
            .map(|_| snapshot)
            .map_err(|err| format_checkpoint_error(&err))),
        Err(err) => Ok(Err(format_checkpoint_error(&err))),
    }
}

fn format_checkpoint_error(err: &postcard::Error) -> String {
    let detail = err.to_string();
    let lower = detail.to_ascii_lowercase();
    if matches!(
        err,
        postcard::Error::WontImplement | postcard::Error::NotYetImplemented
    ) || lower.contains("never implement")
        || lower.contains("unimplemented")
        || lower.contains("module")
    {
        MODULE_CHECKPOINT_ERROR.to_string()
    } else {
        format!("cannot serialize Python checkpoint across tool call: {detail}")
    }
}

fn evaluate(request: Request) -> Result<Response, String> {
    let progress = match request {
        Request::Start {
            source,
            inputs,
            visual,
            tools: _,
        } => {
            if source.len() > MAX_SOURCE {
                return Err("Python source exceeds 64 KiB".into());
            }
            let source = if visual {
                format!(
                    "{}\n{}\n_bee_output\n",
                    include_str!("python/visual.py"),
                    source
                )
            } else {
                source
            };
            let policy = OsPolicy {
                datetime: monty_types::DateTimeSource::CallHost,
                sleep: monty_types::SleepMode::CallHost,
                random_start: monty_types::RandomStart::CallHost,
                ..OsPolicy::default()
            };
            let runner = MontyRun::new(
                source,
                "bee.py",
                vec![
                    "inputs".into(),
                    "call_tool".into(),
                    "call_tools".into(),
                    "_bee_sprite".into(),
                    "_bee_animation".into(),
                ],
                CompileOptions::default(),
            )
            .map_err(|e| e.to_string())?
            .with_os_policy(policy);
            runner
                .start(
                    vec![
                        from_json(inputs),
                        MontyObject::function(if visual { "denied" } else { "call_tool" }, None),
                        MontyObject::function(if visual { "denied" } else { "call_tools" }, None),
                        from_json(
                            serde_json::to_value(crate::viz::bee::sprite())
                                .map_err(|e| e.to_string())?,
                        ),
                        from_json(
                            serde_json::to_value(crate::viz::bee::animation())
                                .map_err(|e| e.to_string())?,
                        ),
                    ],
                    ResourceTracker::new(limits()),
                    PrintWriter::Disabled,
                )
                .map_err(|e| e.to_string())?
        }
        Request::Resume {
            snapshot,
            result,
            tools: _,
        } => {
            if snapshot.len() > MAX_CHECKPOINT {
                return Err("Python checkpoint exceeds byte limit".into());
            }
            let RunProgress::FunctionCall(mut call) =
                postcard::from_bytes(&snapshot).map_err(|e| format_checkpoint_error(&e))?
            else {
                return Err("expected suspended Python call".into());
            };
            call.tracker_mut().tighten_limits(&limits());
            call.resume(from_json(result), PrintWriter::Disabled)
                .map_err(|e| e.to_string())?
        }
    };
    match progress {
        RunProgress::Complete(value) => {
            let value = to_json(value.as_ref(), 0)?;
            if serde_json::to_vec(&value).map_err(|e| e.to_string())?.len() > 1024 * 1024 {
                return Err("Python result exceeds 1 MiB".into());
            }
            Ok(Response::Complete { value })
        }
        RunProgress::FunctionCall(ref call) if call.function_name == "call_tools" => {
            if call.args.args().len() != 1 || call.args.kwargs().len() != 0 {
                return Err("call_tools requires one list of calls".into());
            }
            let value = to_json(call.args.arg(0).ok_or("missing calls")?, 0)?;
            let calls: Vec<ProposedCall> = serde_json::from_value(value)
                .map_err(|_| "each call requires only name and arguments".to_string())?;
            if calls.is_empty() || calls.len() > MAX_BATCH_CALLS {
                return Err(format!("call_tools requires between 1 and {} calls; split a longer list into chunks of {}", crate::script::MAX_BATCH_CALLS, crate::script::MAX_BATCH_CALLS));
            }
            if calls
                .iter()
                .any(|c| c.name.is_empty() || c.name.len() > 256 || !c.arguments.is_object())
            {
                return Err("each call requires a bounded name and dict arguments".into());
            }
            let snapshot = match checkpoint_snapshot(&progress)? {
                Ok(snapshot) => snapshot,
                Err(message) => return Ok(Response::Error { message }),
            };
            Ok(Response::Batch { calls, snapshot })
        }
        RunProgress::FunctionCall(ref call) if call.function_name == "call_tool" => {
            if call.args.args().len() != 2 || call.args.kwargs().len() != 0 {
                return Err("call_tool requires name and arguments".into());
            }
            let name = call
                .args
                .arg(0)
                .and_then(|v| v.as_str())
                .ok_or("tool name must be a string")?
                .to_string();
            let arguments = to_json(call.args.arg(1).ok_or("missing arguments")?, 0)?;
            if !arguments.is_object() {
                return Err("tool arguments must be a dict".into());
            }
            let snapshot = match checkpoint_snapshot(&progress)? {
                Ok(snapshot) => snapshot,
                Err(message) => return Ok(Response::Error { message }),
            };
            Ok(Response::Call {
                name,
                arguments,
                snapshot,
            })
        }
        _ => Err("Python host access denied: function or OS capability not found. Python \
                  scripts call tools as call_tool(\"name\", {...}) or call_tools([...]); there is no \
                  `tools.<name>(...)` namespace in Python"
            .into()),
    }
}

pub fn worker_main(parent: u32) -> std::process::ExitCode {
    // Arm before reading or compiling untrusted input, then close the fork/exec parent-death race.
    #[cfg(target_os = "linux")]
    {
        // SAFETY: `prctl(PR_SET_PDEATHSIG, SIGKILL)` only configures the calling thread's parent-death signal.
        let rc = unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) };
        // SAFETY: `getppid` is a side-effect-free syscall returning the current parent PID.
        let ppid = unsafe { libc::getppid() };
        if rc != 0 || ppid as u32 != parent {
            return std::process::ExitCode::FAILURE;
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = parent;

    let response = (|| {
        monty_alloc::set_hard_limit(monty_types::memory_limit_with_headroom(Some(MEMORY), false))
            .map_err(str::to_string)?;
        let mut bytes = Vec::new();
        std::io::stdin()
            .take((MAX_FRAME + 1) as u64)
            .read_to_end(&mut bytes)
            .map_err(|e| e.to_string())?;
        if bytes.len() > MAX_FRAME {
            return Err("Python request exceeds byte limit".into());
        }
        evaluate(serde_json::from_slice(&bytes).map_err(|e| e.to_string())?)
    })()
    .unwrap_or_else(|message| Response::Error { message });
    match serde_json::to_vec(&response) {
        Ok(bytes) if bytes.len() <= MAX_FRAME => {
            if std::io::stdout().write_all(&bytes).is_ok() {
                std::process::ExitCode::SUCCESS
            } else {
                std::process::ExitCode::FAILURE
            }
        }
        _ => std::process::ExitCode::FAILURE,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn imported_module_across_suspension_returns_actionable_error() {
        for source in [
            "import re\ndef parse(s):\n    return re.findall(r'\\d+', s)\n\
             call_tool('read_file', {'path': 'a.txt'})\n",
            "import json\ncall_tools([{'name': 'read_file', 'arguments': {'path': 'a.txt'}}])\n",
        ] {
            let resp = evaluate(Request::Start {
                source: source.into(),
                inputs: json!({}),
                visual: false,
                tools: Vec::new(),
            })
            .expect("returns Response::Error rather than Err");
            let Response::Error { message } = resp else {
                panic!("expected Response::Error, got {resp:?}");
            };
            assert_eq!(message, MODULE_CHECKPOINT_ERROR);
            assert!(!message.contains("PostCard"), "{message}");
        }
    }

    #[test]
    fn import_after_call_tool_and_second_step_checkpoint_failure_behave_cleanly() {
        // Recommended pattern: `import re` inside a helper invoked only after `call_tool`.
        let ok_source = "def parse(s):\n    import re\n    return re.findall(r'\\d+', s)\n\
                         res = call_tool('read_file', {'path': 'a.txt'})\n\
                         parse(res['content'])\n";
        let first = evaluate(Request::Start {
            source: ok_source.into(),
            inputs: json!({}),
            visual: false,
            tools: Vec::new(),
        })
        .unwrap();
        let Response::Call {
            name,
            arguments,
            snapshot,
        } = first
        else {
            panic!("expected Call, got {first:?}");
        };
        assert_eq!(name, "read_file");
        assert_eq!(arguments, json!({"path": "a.txt"}));
        let done = evaluate(Request::Resume {
            snapshot,
            result: json!({"content": "counts 12 and 34", "is_error": false}),
            tools: Vec::new(),
        })
        .unwrap();
        let Response::Complete { value } = done else {
            panic!("expected Complete, got {done:?}");
        };
        assert_eq!(value, json!(["12", "34"]));

        // Step 1 succeeds without imports; step 2 imports `re` before a second `call_tool` and
        // returns the actionable diagnostic without panicking.
        let two_step = "first = call_tool('read_file', {'path': 'a.txt'})\n\
                        import re\n\
                        second = call_tool('read_file', {'path': 'b.txt'})\n\
                        [first, second]\n";
        let Response::Call { snapshot, .. } = evaluate(Request::Start {
            source: two_step.into(),
            inputs: json!({}),
            visual: false,
            tools: Vec::new(),
        })
        .unwrap() else {
            panic!("step 1 should suspend cleanly");
        };
        let second = evaluate(Request::Resume {
            snapshot,
            result: json!({"content": "alpha", "is_error": false}),
            tools: Vec::new(),
        })
        .unwrap();
        let Response::Error { message } = second else {
            panic!("expected Error on step 2, got {second:?}");
        };
        assert_eq!(message, MODULE_CHECKPOINT_ERROR);

        let other = format_checkpoint_error(&postcard::Error::SerializeBufferFull);
        assert!(
            other.starts_with("cannot serialize Python checkpoint across tool call:"),
            "{other}"
        );
    }
}
