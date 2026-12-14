use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use bee_data::{
    describe_shape, extract, lift, query, query_all, render, run_pipeline, DataError, DataLimits,
    ExtractMode, ExtractOptions, FieldType, LiftFormat, LiftOptions, PipelineSpec, RenderFormat,
};
use proptest::prelude::*;
use serde_json::{json, Value};

#[test]
fn lifts_structured_formats_and_roundtrips_renderers() {
    let limits = DataLimits::default();
    let opts = LiftOptions::default();

    // TOML -> jq -> Markdown table
    let toml_src = r#"
[package]
name = "demo"

[dependencies]
alpha = { version = "1.0", optional = true }
beta = { version = "2.1", optional = false }
gamma = { version = "0.4", optional = true }
"#;
    let out = run_pipeline(
        toml_src,
        &PipelineSpec {
            from: Some(LiftFormat::Toml),
            query: Some(
                "[.dependencies | to_entries[] | select(.value.optional) | {crate: .key, ver: .value.version}]"
                    .into(),
            ),
            to: Some(RenderFormat::Md),
            ..PipelineSpec::default()
        },
        &limits,
    )
    .expect("toml -> jq -> md succeeds");

    assert_eq!(
        out.value,
        json!([
            { "crate": "alpha", "ver": "1.0" },
            { "crate": "gamma", "ver": "0.4" },
        ])
    );
    let md = out.rendered.expect("markdown rendered");
    assert!(md.contains("| crate | ver |"), "{md}");
    assert!(md.contains("| alpha | 1.0 |"), "{md}");
    assert_eq!(out.shape, "array[2] of object{crate, ver}");

    // Multi-document YAML -> CSV -> lift CSV back
    let yaml_src =
        "---\nhost: web-1\nport: 443\ntls: true\n---\nhost: web-2\nport: 8080\ntls: false\n";
    let lifted_yaml = lift(LiftFormat::Yaml, yaml_src, &opts, &limits).expect("yaml stream");
    let csv_text = render(RenderFormat::Csv, &lifted_yaml, &limits).expect("csv render");
    let roundtrip = lift(LiftFormat::Csv, &csv_text, &opts, &limits).expect("csv lift");
    assert_eq!(roundtrip, lifted_yaml);
}

#[test]
fn lifts_cli_tables_markdown_tables_and_logfmt() {
    let limits = DataLimits::default();
    let opts = LiftOptions::default();

    // CLI column output with multi-word trailing column (`COMMAND`)
    let ps_table = "\
PID   USER   CPU%  COMMAND
101   root   0.5   /usr/sbin/sshd -D
2042  bee    12.4  bee run --scenario audit.toml
";
    let rows = lift(LiftFormat::Table, ps_table, &opts, &limits).expect("cli table");
    assert_eq!(
        rows,
        json!([
            { "pid": 101, "user": "root", "cpu_pct": 0.5, "command": "/usr/sbin/sshd -D" },
            { "pid": 2042, "user": "bee", "cpu_pct": 12.4, "command": "bee run --scenario audit.toml" }
        ])
    );

    // Markdown table lifting skips separator row
    let md_table = "\
| Method | Path | Status |
| :--- | --- | ---: |
| GET | /api/health | 200 |
| POST | /api/login | 401 |
";
    let md_rows = lift(LiftFormat::Table, md_table, &opts, &limits).expect("md table");
    assert_eq!(
        md_rows,
        json!([
            { "method": "GET", "path": "/api/health", "status": 200 },
            { "method": "POST", "path": "/api/login", "status": 401 }
        ])
    );

    // Logfmt with quoted strings, escapes, integers, and bare flags
    let logfmt = "level=error status=503 msg=\"upstream \\\"auth\\\" timed out\" retryable\n\
                  level=info status=200 msg=\"ok\" latency_ms=14.2";
    let log_rows = lift(LiftFormat::Logfmt, logfmt, &opts, &limits).expect("logfmt");
    assert_eq!(
        log_rows,
        json!([
            { "level": "error", "status": 503, "msg": "upstream \"auth\" timed out", "retryable": true },
            { "level": "info", "status": 200, "msg": "ok", "latency_ms": 14.2 }
        ])
    );
}

#[test]
fn lifts_security_and_dev_domain_formats() {
    let limits = DataLimits::default();
    let opts = LiftOptions::default();

    // ripgrep output (with and without column)
    let rg_out = "src/lib.rs:42:9:pub fn run() {\nsrc/main.rs:10:fn main() {}";
    let rg_val = lift(LiftFormat::Rg, rg_out, &opts, &limits).expect("rg");
    assert_eq!(
        rg_val,
        json!([
            { "path": "src/lib.rs", "line": 42, "column": 9, "text": "pub fn run() {" },
            { "path": "src/main.rs", "line": 10, "text": "fn main() {}" }
        ])
    );

    // Unified diff
    let diff = "\
diff --git a/src/auth.rs b/src/auth.rs
--- a/src/auth.rs
+++ b/src/auth.rs
@@ -14,2 +14,3 @@ fn check()
-    let allow = true;
+    let allow = verify_token()?;
+    audit_check(allow);
";
    let diff_val = lift(LiftFormat::Diff, diff, &opts, &limits).expect("diff");
    assert_eq!(diff_val[0]["path"], "src/auth.rs");
    assert_eq!(diff_val[0]["added"], 2);
    assert_eq!(diff_val[0]["removed"], 1);
    assert_eq!(diff_val[0]["hunks"][0]["old_start"], 14);

    // Raw HTTP request with Unix `\n` line endings and JSON body
    let http_req = "POST /v1/users?role=admin&active=1 HTTP/1.1\nHost: api.example.test\nContent-Type: application/json\n\n{\"username\":\"alice\"}";
    let http_val = lift(LiftFormat::Http, http_req, &opts, &limits).expect("http");
    assert_eq!(http_val["kind"], "request");
    assert_eq!(http_val["method"], "POST");
    assert_eq!(http_val["path"], "/v1/users");
    assert_eq!(http_val["query"]["role"], "admin");
    assert_eq!(http_val["headers"]["host"], "api.example.test");
    assert_eq!(http_val["body_json"]["username"], "alice");

    // JWT inspection marks verified: false
    let hdr = URL_SAFE_NO_PAD.encode(r#"{"alg":"HS256","typ":"JWT"}"#);
    let claims = URL_SAFE_NO_PAD.encode(r#"{"sub":"u_123","admin":true}"#);
    let token = format!("Bearer {hdr}.{claims}.fakesig");
    let jwt_val = lift(LiftFormat::Jwt, &token, &opts, &limits).expect("jwt");
    assert_eq!(jwt_val["header"]["alg"], "HS256");
    assert_eq!(jwt_val["claims"]["sub"], "u_123");
    assert_eq!(jwt_val["has_signature"], true);
    assert_eq!(jwt_val["verified"], false);
}

#[test]
fn extracts_template_and_named_regex_records() {
    let limits = DataLimits::default();
    let logs = "\
10.0.0.1 - alice [13/Dec/2026:10:00:01] \"GET /admin HTTP/1.1\" 403 512
noise line that does not match
10.0.0.2 - bob [13/Dec/2026:10:00:02] \"POST /login HTTP/1.1\" 200 1024
";
    let extracted = extract(
        "{ip} - {user} [{ts}] \"{method} {path} HTTP/{_}\" {status:int} {bytes:int}",
        logs,
        &ExtractOptions::default(),
        &limits,
    )
    .expect("template extract");

    assert_eq!(
        extracted,
        json!([
            {
                "ip": "10.0.0.1",
                "user": "alice",
                "ts": "13/Dec/2026:10:00:01",
                "method": "GET",
                "path": "/admin",
                "status": 403,
                "bytes": 512
            },
            {
                "ip": "10.0.0.2",
                "user": "bob",
                "ts": "13/Dec/2026:10:00:02",
                "method": "POST",
                "path": "/login",
                "status": 200,
                "bytes": 1024
            }
        ])
    );

    let mut regex_opts = ExtractOptions {
        mode: ExtractMode::Regex,
        ..ExtractOptions::default()
    };
    regex_opts.types.insert("code".into(), FieldType::Int);
    let re_rows = extract(
        r"error\[E(?P<code>\d+)\]: (?P<msg>.+)",
        "error[E0382]: borrow of moved value: `x`",
        &regex_opts,
        &limits,
    )
    .expect("regex extract");
    assert_eq!(
        re_rows,
        json!([{ "code": 382, "msg": "borrow of moved value: `x`" }])
    );
}

#[test]
fn jaq_fuel_meter_stops_infinite_recursion_and_non_emitting_loops() {
    let limits = DataLimits {
        max_jq_steps: 5_000,
        max_jq_live_contexts: 32,
        max_output_items: 100,
        ..DataLimits::default()
    };

    // 1. Deep mutual/self recursion trips live-context or step ceiling instead of overflowing stack.
    let rec_err = query("def f: f; f", &json!(null), &limits).expect_err("recursion must abort");
    assert!(
        matches!(
            rec_err,
            DataError::LimitExceeded {
                limit: "max_jq_live_contexts" | "max_jq_steps",
                ..
            }
        ),
        "unexpected error: {rec_err:?}"
    );

    // 2. Non-emitting infinite tail loop (`until(false; . + 1)`) trips step fuel deterministically.
    let loop_err =
        query("0 | until(false; . + 1)", &json!(null), &limits).expect_err("loop must abort");
    assert!(
        matches!(
            loop_err,
            DataError::LimitExceeded {
                limit: "max_jq_steps",
                ..
            }
        ),
        "unexpected error: {loop_err:?}"
    );

    // 3. Large stream generator stops at max_output_items.
    let stream_err =
        query_all("range(0; 1000000)", &json!(null), &limits).expect_err("stream cap must fire");
    assert_eq!(
        stream_err,
        DataError::LimitExceeded {
            limit: "max_output_items",
            detail: "jq filter emitted more than 100 values".into(),
        }
    );
}

proptest! {
    #[test]
    fn arbitrary_inputs_never_panic_across_all_lifters(
        raw in ".*",
        fmt_idx in 0usize..18,
    ) {
        let formats = [
            LiftFormat::Auto,
            LiftFormat::Json,
            LiftFormat::Jsonl,
            LiftFormat::Yaml,
            LiftFormat::Toml,
            LiftFormat::Csv,
            LiftFormat::Tsv,
            LiftFormat::Dotenv,
            LiftFormat::Table,
            LiftFormat::Logfmt,
            LiftFormat::Kv,
            LiftFormat::Headers,
            LiftFormat::Rg,
            LiftFormat::Diff,
            LiftFormat::Http,
            LiftFormat::Url,
            LiftFormat::Jwt,
            LiftFormat::Lines,
        ];
        let limits = DataLimits {
            max_input_bytes: 16 * 1024,
            max_rows: 128,
            max_depth: 16,
            max_nodes: 2048,
            ..DataLimits::default()
        };
        let res = lift(formats[fmt_idx], &raw, &LiftOptions::default(), &limits);
        if let Ok(val) = res {
            let shape = describe_shape(&val);
            prop_assert!(!shape.is_empty());
            let _ = render(RenderFormat::Json, &val, &limits);
            let _ = render(RenderFormat::Md, &val, &limits);
        }
    }

    #[test]
    fn arbitrary_templates_and_lines_never_panic(
        tpl in "[a-zA-Z0-9_{}: \\-\"\\[\\]]{0,64}",
        body in ".{0,256}",
    ) {
        let limits = DataLimits::default();
        let _ = extract(&tpl, &body, &ExtractOptions::default(), &limits);
    }

    #[test]
    fn json_array_of_records_roundtrips_markdown_and_csv(
        rows in prop::collection::vec(
            (1i64..10_000, "[a-z]{1,12}", any::<bool>()),
            1..20
        )
    ) {
        let limits = DataLimits::default();
        let val = Value::Array(
            rows.iter()
                .map(|(id, name, ok)| json!({ "id": id, "name": name, "ok": ok }))
                .collect(),
        );
        let csv = render(RenderFormat::Csv, &val, &limits).unwrap();
        let from_csv = lift(LiftFormat::Csv, &csv, &LiftOptions::default(), &limits).unwrap();
        prop_assert_eq!(&from_csv, &val);

        let md = render(RenderFormat::Md, &val, &limits).unwrap();
        let from_md = lift(LiftFormat::Table, &md, &LiftOptions::default(), &limits).unwrap();
        prop_assert_eq!(&from_md, &val);
    }
}
