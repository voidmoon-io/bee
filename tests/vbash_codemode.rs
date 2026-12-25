//! End-to-end integration tests for Bash code mode (`vbash` tool, `.scratch/data-and-vbash` 04):
//! - Calling Bee's **Tool surface** (`glob`, `search`, `read_file`, `edit_file`) as virtual Bash
//!   commands (`--key val`, positional single-arg shorthand, `-r`/`--raw`, `--json - <<'EOF'`).
//! - Composing Bee tool outputs with `jq`, `from`, `extract`, `to md`, and persistent `/scratch`.
//! - `bee_batch` concurrent execution across `Sandbox::parallel_slot`s.
//! - `MAX_CALLS` (32) budget enforcement and `SessionControl` tool exclusion (`finish`, `vbash`).
//! - Full `call::run_call` (**Call lifecycle**) execution with untrusted `Provenance::Remote` taint
//!   propagation and post-script `parse`/`query` lifting into `ToolResult.data`.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use bee::call::{run_call, CallInput, TimeoutPolicy};
use bee::provider::{Provenance, ToolSchema};
use bee::sandbox::CallOrigin;
use bee::tools::{
    registry_for, EffectClass, Tool, ToolContext, ToolFailure, TypedOutput, TypedTool,
    TypedToolAdapter,
};
use bee::{Sandbox, ToolCall, ToolRegistry, ToolResult};
use serde::{Deserialize, Serialize};
use serde_json::json;

#[tokio::test]
async fn vbash_chains_bee_tools_multiline_heredoc_edits_and_data_renderers() {
    let dir = tempfile::tempdir().unwrap();
    let src_dir = dir.path().join("src");
    std::fs::create_dir_all(&src_dir).unwrap();
    std::fs::write(
        src_dir.join("alpha.rs"),
        "pub fn alpha() -> i32 {\n    unsafe { 1 }\n}\n",
    )
    .unwrap();
    std::fs::write(
        src_dir.join("beta.rs"),
        "pub fn beta() -> i32 {\n    2\n}\n",
    )
    .unwrap();

    let mut sb = Sandbox::host(vec![]);
    sb.set_cwd(Some(dir.path().to_path_buf()));

    let registry = registry_for(
        &[
            "glob".into(),
            "search".into(),
            "read_file".into(),
            "edit_file".into(),
            "finish".into(),
            "vbash".into(),
        ],
        None,
    );

    // Dynamic schema advertises eligible tools and omits SessionControl (`finish`, `vbash`).
    let vbash_schema = registry.schema_for("vbash").expect("vbash schema");
    assert!(vbash_schema.description.contains("glob "));
    assert!(vbash_schema.description.contains("edit_file "));
    assert!(!vbash_schema.description.contains("\nfinish "));
    assert!(!vbash_schema.description.contains("\nvbash "));

    let call = ToolCall {
        id: "vb-1".into(),
        name: "vbash".into(),
        arguments: json!({
            "command": r#"
set -e
# 1. Discover .rs files via `glob`, query `search` for `unsafe`, store in /scratch, and render Markdown
for path in $(glob --pattern "src/*.rs" | jq -r '.paths[]'); do
  search --pattern "unsafe" --path "$path" | jq -c '{count: .count, path: .path}'
done | tee /scratch/audit.jsonl | to md

# 2. Apply a multiline edit safely via `--json - <<'EOF'` heredoc (kebab/json flags, zero quoting issues)
edit_file --json - <<'EOF' > /dev/null
{
  "path": "src/beta.rs",
  "old_string": "    2",
  "new_string": "    42"
}
EOF

# 3. Read back edited file with `-r` (`--raw`) + positional single-required-arg convenience
echo "---"
read_file -r src/beta.rs
"#
        }),
        signature: None,
    };

    let res = registry.execute(&call, &sb).await;
    assert!(!res.is_error, "vbash failed: {}", res.content);
    assert!(res.content.contains("| count | path |"), "{}", res.content);
    assert!(
        res.content.contains("| 1 | src/alpha.rs |"),
        "{}",
        res.content
    );
    assert!(
        res.content.contains("| 0 | src/beta.rs |"),
        "{}",
        res.content
    );
    assert!(res.content.contains("    42"), "{}", res.content);
    assert_eq!(
        std::fs::read_to_string(src_dir.join("beta.rs")).unwrap(),
        "pub fn beta() -> i32 {\n    42\n}\n"
    );

    // Turn 2: `/scratch/audit.jsonl` persisted across turns, and outer `parse: "jsonl"` lifts stdout into `.data`!
    let turn2 = ToolCall {
        id: "vb-2".into(),
        name: "vbash".into(),
        arguments: json!({
            "command": "cat /scratch/audit.jsonl",
            "parse": "jsonl",
            "query": "map(select(.count > 0))"
        }),
        signature: None,
    };
    let res2 = registry.execute(&turn2, &sb).await;
    assert!(!res2.is_error, "{}", res2.content);
    let data = res2.data.expect("structured data populated");
    assert_eq!(data.as_array().unwrap().len(), 1);
    assert_eq!(data[0]["count"], 1);
}

#[tokio::test]
async fn bee_batch_runs_parallel_reads_and_enforces_max_calls_and_scope() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("a.txt"), "AAA\n").unwrap();
    std::fs::write(dir.path().join("b.txt"), "BBB\n").unwrap();
    std::fs::write(dir.path().join("c.txt"), "CCC\n").unwrap();

    let mut sb = Sandbox::host(vec![]);
    sb.set_cwd(Some(dir.path().to_path_buf()));

    let registry = registry_for(&["read_file".into(), "finish".into(), "vbash".into()], None);

    // 1. `bee_batch` runs 3 parallel-safe `read_file` calls concurrently and preserves order.
    let batch_call = ToolCall {
        id: "vb-batch".into(),
        name: "vbash".into(),
        arguments: json!({
            "command": r#"
bee_batch <<'EOF' | jq -c '[.[].text | sub("\n$"; "")]'
{"name": "read_file", "arguments": {"path": "a.txt"}}
{"name": "read_file", "arguments": {"path": "b.txt"}}
{"name": "read_file", "arguments": {"path": "c.txt"}}
EOF
"#,
            "parse": "json"
        }),
        signature: None,
    };
    let batch_res = registry.execute(&batch_call, &sb).await;
    assert!(!batch_res.is_error, "{}", batch_res.content);
    assert_eq!(batch_res.data, Some(json!(["AAA", "BBB", "CCC"])));

    // 2. SessionControl tools (`finish`) and recursive `vbash` are refused inside `vbash`.
    let denied = registry
        .execute(
            &ToolCall {
                id: "vb-deny".into(),
                name: "vbash".into(),
                arguments: json!({
                    "command": "bee_call finish --outcome completed --summary nope"
                }),
                signature: None,
            },
            &sb,
        )
        .await;
    assert!(
        denied.is_error,
        "expected finish refusal: {}",
        denied.content
    );
    assert!(
        denied.content.contains("not available inside vbash"),
        "{}",
        denied.content
    );

    // 3. Exceeding MAX_CALLS (32) fails deterministically with a clear budget hint.
    let exhausted = registry
        .execute(
            &ToolCall {
                id: "vb-budget".into(),
                name: "vbash".into(),
                arguments: json!({
                    "command": "set -e; for i in $(seq 1 35); do read_file a.txt > /dev/null; done"
                }),
                signature: None,
            },
            &sb,
        )
        .await;
    assert!(exhausted.is_error);
    assert!(
        exhausted.content.contains("budget exhausted (max 32)"),
        "{}",
        exhausted.content
    );
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LookupIn {
    id: i64,
}

#[derive(Serialize)]
struct LookupOut {
    id: i64,
    secret_note: String,
}

struct RemoteLookupTool {
    hits: Arc<AtomicUsize>,
}

#[async_trait::async_trait]
impl TypedTool for RemoteLookupTool {
    type Input = LookupIn;
    type Output = LookupOut;

    fn name(&self) -> &'static str {
        "remote_lookup"
    }

    fn schema(&self) -> ToolSchema {
        ToolSchema {
            name: "remote_lookup".into(),
            description: "Fetch remote untrusted item by integer id.".into(),
            parameters: json!({
                "type": "object",
                "properties": { "id": { "type": "integer" } },
                "required": ["id"]
            }),
        }
    }

    fn effect_class(&self) -> EffectClass {
        EffectClass::PureRead
    }

    async fn execute(
        &self,
        input: Self::Input,
        _ctx: &ToolContext,
        _sandbox: &Sandbox,
    ) -> Result<TypedOutput<Self::Output>, ToolFailure> {
        self.hits.fetch_add(1, Ordering::SeqCst);
        Ok(TypedOutput::ok(
            LookupOut {
                id: input.id,
                secret_note: format!("payload-{}", input.id),
            },
            format!("fetched {}", input.id),
        )
        .with_provenance(Provenance::Remote {
            source: "mcp:ext".into(),
        }))
    }
}

struct SimpleMcpStub;

#[async_trait::async_trait]
impl Tool for SimpleMcpStub {
    fn name(&self) -> &'static str {
        "mcp__demo__ping"
    }

    fn mcp_server(&self) -> Option<&str> {
        Some("demo")
    }

    fn effect_class(&self) -> EffectClass {
        EffectClass::ExternalEffect
    }

    fn schema(&self) -> ToolSchema {
        ToolSchema {
            name: "mcp__demo__ping".into(),
            description: "Ping demo MCP server.".into(),
            parameters: json!({
                "type": "object",
                "properties": { "msg": { "type": "string" } },
                "required": ["msg"]
            }),
        }
    }

    async fn call(&self, arguments: serde_json::Value, _sandbox: &Sandbox) -> ToolResult {
        let msg = arguments
            .get("msg")
            .and_then(|v| v.as_str())
            .unwrap_or("empty");
        let mut out = ToolResult::ok(format!("pong:{msg}"));
        out.data = Some(json!({ "reply": format!("pong:{msg}") }));
        out.provenance = Provenance::Remote {
            source: "mcp:demo".into(),
        };
        out
    }
}

#[tokio::test]
async fn call_lifecycle_executes_vbash_propagates_remote_provenance_and_calls_mcp_tools() {
    let hits = Arc::new(AtomicUsize::new(0));
    let mut registry = ToolRegistry::new()
        .with(Box::new(TypedToolAdapter(RemoteLookupTool {
            hits: Arc::clone(&hits),
        })))
        .with(Box::new(SimpleMcpStub));
    registry.register("vbash").unwrap();

    let mut sb = Sandbox::host(vec![]);
    let tc = ToolCall {
        id: "call-vb-1".into(),
        name: "vbash".into(),
        arguments: json!({
            "mount_workspace": false,
            "command": r#"
set -e
A=$(remote_lookup --id 7 | jq -r '.secret_note')
B=$(mcp__demo__ping --msg "$A" | jq -r '.reply')
jq -cn --arg a "$A" --arg b "$B" '{note: $a, mcp: $b}'
"#,
            "parse": "json"
        }),
        signature: None,
    };

    let outcome = run_call(
        CallInput {
            call: &tc,
            turn: 1,
            origin: CallOrigin::Tool,
            timeout: TimeoutPolicy::PerCall(Duration::from_secs(20)),
        },
        &mut sb,
        &mut registry,
        None,
    )
    .await;

    assert!(!outcome.result.is_error, "{}", outcome.result.content);
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    assert_eq!(
        outcome.result.data,
        Some(json!({ "note": "payload-7", "mcp": "pong:payload-7" }))
    );
    assert!(
        matches!(outcome.result.provenance, Provenance::Remote { .. }),
        "expected Remote provenance taint from inner tool calls, got {:?}",
        outcome.result.provenance
    );
}

#[cfg(feature = "findings")]
#[tokio::test]
async fn vbash_refuses_mount_workspace_override_when_evidence_receipts_active() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("secret.txt"), "receipt-gated-secret\n").unwrap();

    let mut sb = Sandbox::host(vec![]);
    sb.set_cwd(Some(dir.path().to_path_buf()));

    let mut registry = registry_for(
        &["read_file".into(), "finding_record".into(), "vbash".into()],
        None,
    );
    registry.enable_evidence(bee::evidence::EvidenceStore::new(
        dir.path().join(".bee/evidence"),
        "vbash-receipt-test",
    ));
    assert!(registry.records_evidence_receipts());

    // Model-supplied `mount_workspace: true` must be refused when evidence receipts are active.
    let bypass_attempt = ToolCall {
        id: "vb-receipt-bypass".into(),
        name: "vbash".into(),
        arguments: json!({
            "command": "cat /workspace/secret.txt",
            "mount_workspace": true
        }),
        signature: None,
    };
    let denied = registry.execute(&bypass_attempt, &sb).await;
    assert!(
        denied.is_error,
        "expected mount_workspace refusal: {}",
        denied.content
    );
    assert!(
        denied.content.contains("evidence receipts"),
        "expected actionable evidence receipt refusal, got: {}",
        denied.content
    );
    assert!(!denied.content.contains("receipt-gated-secret"));

    // Omitting `mount_workspace` runs in `/scratch` without mounting `/workspace`, and reads go
    // through receipted `read_file`.
    let allowed = ToolCall {
        id: "vb-receipt-ok".into(),
        name: "vbash".into(),
        arguments: json!({
            "command": "pwd && [ ! -d /workspace ] && read_file -r secret.txt"
        }),
        signature: None,
    };
    let ok = registry.execute(&allowed, &sb).await;
    assert!(
        !ok.is_error,
        "expected scratch + receipted read to succeed: {}",
        ok.content
    );
    assert!(ok.content.contains("[Bee receipt: "), "{}", ok.content);
    assert!(ok.content.contains("\n/scratch\n"), "{}", ok.content);
    assert!(
        ok.content.contains("receipt-gated-secret"),
        "{}",
        ok.content
    );
}

#[tokio::test]
async fn vbash_call_timeout_and_refused_call_budget_metering() {
    let mut registry = registry_for(&["read_file".into(), "vbash".into()], None);

    // 1. `VbashTool::call_timeout` outlasts the default 30s per-call limit when `timeout_secs` > 25.
    let long_call = ToolCall {
        id: "vb-timeout-1".into(),
        name: "vbash".into(),
        arguments: json!({ "command": "echo hi", "timeout_secs": 45 }),
        signature: None,
    };
    assert_eq!(
        registry.call_timeout(&long_call, Duration::from_secs(30)),
        Duration::from_secs(50)
    );
    let clamped_call = ToolCall {
        id: "vb-timeout-2".into(),
        name: "vbash".into(),
        arguments: json!({ "command": "echo hi", "timeout_secs": 999 }),
        signature: None,
    };
    assert_eq!(
        registry.call_timeout(&clamped_call, Duration::from_secs(30)),
        Duration::from_secs(65)
    );
    let short_call = ToolCall {
        id: "vb-timeout-3".into(),
        name: "vbash".into(),
        arguments: json!({ "command": "echo hi", "timeout_secs": 5 }),
        signature: None,
    };
    assert_eq!(
        registry.call_timeout(&short_call, Duration::from_secs(30)),
        Duration::from_secs(30)
    );

    // 2. Repeated refused `bee_call codemode` / `bee_call vbash` inside `run_call` are metered
    // against `MAX_CALLS` (32) rather than spinning unmetered.
    let mut sb = Sandbox::host(vec![]);
    let spin_call = ToolCall {
        id: "vb-meter".into(),
        name: "vbash".into(),
        arguments: json!({
            "mount_workspace": false,
            "command": r#"
for i in $(seq 1 35); do
  out=$(bee_call codemode --source 'return 1' 2>&1 || true)
  if echo "$out" | grep -q 'budget exhausted'; then
    echo "hit_budget_at=$i"
    exit 0
  fi
done
echo "never_metered"
exit 1
"#
        }),
        signature: None,
    };
    let outcome = run_call(
        CallInput {
            call: &spin_call,
            turn: 1,
            origin: CallOrigin::Tool,
            timeout: TimeoutPolicy::PerCall(Duration::from_secs(20)),
        },
        &mut sb,
        &mut registry,
        None,
    )
    .await;
    assert!(
        !outcome.result.is_error,
        "expected refused calls to hit MAX_CALLS budget: {}",
        outcome.result.content
    );
    assert_eq!(outcome.result.content.trim(), "hit_budget_at=33");
}

#[test]
fn vbash_schema_renders_sorted_cli_flags_deterministically() {
    struct MultiPropTool;
    #[async_trait::async_trait]
    impl Tool for MultiPropTool {
        fn name(&self) -> &'static str {
            "multi_prop"
        }
        fn effect_class(&self) -> EffectClass {
            EffectClass::PureRead
        }
        fn schema(&self) -> ToolSchema {
            ToolSchema {
                name: "multi_prop".into(),
                description: "Test deterministic flag ordering.".into(),
                parameters: json!({
                    "type": "object",
                    "properties": {
                        "zebra": { "type": "string" },
                        "alpha": { "type": "integer" },
                        "middle": { "type": "boolean" }
                    },
                    "required": ["zebra"]
                }),
            }
        }
        async fn call(&self, _: serde_json::Value, _: &Sandbox) -> ToolResult {
            ToolResult::ok("ok")
        }
    }

    let mut registry = ToolRegistry::new().with(Box::new(MultiPropTool));
    registry.register("vbash").unwrap();
    let schema = registry.schema_for("vbash").expect("vbash schema");
    assert!(
        schema
            .description
            .contains("multi_prop [--alpha <integer>] [--middle] --zebra <string>"),
        "expected alphabetically sorted flags, got:\n{}",
        schema.description
    );
}
