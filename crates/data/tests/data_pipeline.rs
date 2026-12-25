use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use bee_data::{
    describe_shape, extract, lift, query, query_all, render, run_pipeline, validate_query,
    DataError, DataLimits, ExtractMode, ExtractOptions, FieldType, LiftFormat, LiftOptions,
    PipelineSpec, RenderFormat,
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

#[test]
fn jaq_blocks_ambient_env_halt_log_and_localtime_filters() {
    let limits = DataLimits::default();
    let blocked = [
        "env",
        "now",
        "halt",
        "halt(0)",
        "halt_error",
        "halt_error(1)",
        "debug",
        "debug(\"msg\")",
        "debug_empty",
        "stderr",
        "stderr_empty",
        "localtime",
        "strflocaltime(\"%Y\")",
    ];
    for expr in blocked {
        let val_err = validate_query(expr, &limits).expect_err(&format!(
            "validate_query must reject ambient filter `{expr}`"
        ));
        assert!(
            matches!(val_err, DataError::Compile { .. }),
            "expected Compile error for `{expr}`, got {val_err:?}"
        );
        let run_err = query(expr, &json!(null), &limits)
            .expect_err(&format!("query must reject ambient filter `{expr}`"));
        assert!(
            matches!(run_err, DataError::Compile { .. }),
            "expected Compile error for `{expr}`, got {run_err:?}"
        );
    }

    // Pure UTC time, regex, format, math, and json filters continue to work.
    assert_eq!(
        query(
            "fromdateiso8601 | strftime(\"%Y-%m-%d\")",
            &json!("2026-12-13T00:00:00Z"),
            &limits
        )
        .expect("utc time"),
        json!("2026-12-13")
    );
    assert_eq!(
        query("test(\"^bee-[0-9]+$\")", &json!("bee-42"), &limits).expect("regex"),
        json!(true)
    );
    assert_eq!(
        query("@base64", &json!("bee"), &limits).expect("base64"),
        json!("YmVl")
    );
    assert_eq!(
        query("fromjson | .a | tonumber", &json!("{\"a\":\"7\"}"), &limits).expect("fromjson"),
        json!(7)
    );
    assert_eq!(
        query("{x: 1} | tojson | fromjson", &json!(null), &limits).expect("tojson roundtrip"),
        json!({"x": 1})
    );
    assert_eq!(
        query("[[1, 2], [3, 4]] | transpose", &json!(null), &limits).expect("transpose"),
        json!([[1, 3], [2, 4]])
    );
    assert_eq!(
        query("contains([2])", &json!([1, 2, 3]), &limits).expect("contains"),
        json!(true)
    );
    assert_eq!(
        query("has(\"k\")", &json!({"k": 1}), &limits).expect("has"),
        json!(true)
    );
    assert_eq!(
        query("indices(\"ab\")", &json!("ababab"), &limits).expect("indices"),
        json!([0, 2, 4])
    );
    assert_eq!(
        query("bsearch(3)", &json!([1, 2, 3, 4]), &limits).expect("bsearch"),
        json!(2)
    );
}

#[test]
fn jaq_blocks_string_multiply_concat_fromjson_dag_and_output_amplification() {
    let limits = DataLimits {
        max_input_bytes: 16 * 1024,
        max_depth: 12,
        max_nodes: 2_000,
        max_jq_steps: 50_000,
        max_jq_live_contexts: 64,
        max_output_items: 1_000,
        max_output_bytes: 8 * 1024,
        ..DataLimits::default()
    };

    // 1. 1-step string multiplication (i64 and BigInt) must fail cleanly, never OOM or panic.
    for expr in [
        "\"a\" * 10000000000",
        "\"a\" * 999999999999999999999999999999",
    ] {
        let err = query(expr, &json!(null), &limits).expect_err(expr);
        assert!(
            matches!(
                err,
                DataError::LimitExceeded {
                    limit: "max_output_bytes",
                    ..
                }
            ),
            "unexpected error for `{expr}`: {err:?}"
        );
    }
    assert_eq!(
        query(
            "\"\" * 999999999999999999999999999999",
            &json!(null),
            &limits
        )
        .expect("empty mul"),
        json!("")
    );
    assert_eq!(
        query("\"a\" * 0", &json!(null), &limits).expect("zero mul"),
        json!(null)
    );
    assert_eq!(
        query("\"a\" * -5", &json!(null), &limits).expect("neg mul"),
        json!(null)
    );

    // 2. Exponential string doubling via `+` stops at max_output_bytes.
    let dbl_err = query(
        "\"aaaa\" | reduce range(20) as $_ (.; . + .)",
        &json!(null),
        &limits,
    )
    .expect_err("string doubling must fail");
    assert!(
        matches!(
            dbl_err,
            DataError::LimitExceeded {
                limit: "max_output_bytes",
                ..
            }
        ),
        "unexpected error: {dbl_err:?}"
    );

    // 3. Deeply nested JSON in `fromjson` never overflows the native stack and enforces max_depth.
    let very_deep = format!("{}{}", "[".repeat(250), "]".repeat(250));
    let deep_err = query("fromjson", &json!(very_deep), &limits).expect_err("deep fromjson");
    assert!(
        matches!(
            deep_err,
            DataError::Eval { .. }
                | DataError::LimitExceeded {
                    limit: "max_depth",
                    ..
                }
        ),
        "unexpected error: {deep_err:?}"
    );
    let over_limit_depth = format!("{}{}", "[".repeat(20), "]".repeat(20));
    let depth_err =
        query("fromjson", &json!(over_limit_depth), &limits).expect_err("max_depth fromjson");
    assert!(
        matches!(
            depth_err,
            DataError::LimitExceeded {
                limit: "max_depth",
                ..
            }
        ),
        "unexpected error: {depth_err:?}"
    );

    // 4. Shared-reference DAG expansion is bounded across output conversion, tojson, contains,
    // equality comparison, and error formatting.
    for expr in [
        "reduce range(18) as $_ ([\"x\"]; [., .])",
        "reduce range(18) as $_ ([\"x\"]; [., .]) | tojson",
        "reduce range(18) as $_ ([\"x\"]; [., .]) | contains(.)",
        "reduce range(24) as $_ ([\"x\"]; [., .]) | . == .",
    ] {
        let err = query(expr, &json!(null), &limits).expect_err(expr);
        assert!(
            matches!(
                err,
                DataError::LimitExceeded {
                    limit: "max_depth" | "max_nodes" | "max_output_bytes",
                    ..
                }
            ),
            "unexpected error for `{expr}`: {err:?}"
        );
    }
    // Eleven doublings is the deepest DAG `max_depth: 12` lets a filter build; expanded it is
    // still twice `max_nodes`.
    let err_fmt = query(
        "reduce range(11) as $_ ([\"x\"]; [., .]) | error",
        &json!(null),
        &limits,
    )
    .expect_err("error on DAG must fail fast with bounded message");
    assert!(
        matches!(err_fmt, DataError::Eval { ref detail } if detail.len() <= 4096),
        "expected bounded Eval error, got: {err_fmt:?}"
    );

    // 5. Cumulative output bytes across emitted stream items stops before unbounded allocation.
    let big_str = "x".repeat(1024);
    let amp_err = query_all(". as $s | range(0; 200) | $s", &json!(big_str), &limits)
        .expect_err("stream amplification must trip max_output_bytes");
    assert!(
        matches!(
            amp_err,
            DataError::LimitExceeded {
                limit: "max_output_bytes",
                ..
            }
        ),
        "unexpected error: {amp_err:?}"
    );
    let arr_amp_err = query("[. as $s | range(0; 200) | $s]", &json!(big_str), &limits)
        .expect_err("array amplification must trip max_output_bytes");
    assert!(
        matches!(
            arr_amp_err,
            DataError::LimitExceeded {
                limit: "max_output_bytes",
                ..
            }
        ),
        "unexpected error: {arr_amp_err:?}"
    );
}

#[test]
fn tabular_renderers_reject_sparse_quadratic_matrices_and_padding_blowup() {
    let limits = DataLimits {
        max_nodes: 10_000,
        max_output_items: 2_000,
        max_output_bytes: 64 * 1024,
        ..DataLimits::default()
    };

    // 300 1-key objects with distinct keys => 601 JSON nodes, but 300x300 = 90,000 tabular cells.
    let sparse_objects = Value::Array((0..300).map(|i| json!({ format!("k{i}"): 1 })).collect());
    for fmt in [
        RenderFormat::Csv,
        RenderFormat::Tsv,
        RenderFormat::Md,
        RenderFormat::Table,
    ] {
        let err =
            render(fmt, &sparse_objects, &limits).expect_err("sparse matrix must be rejected");
        assert!(
            matches!(
                err,
                DataError::LimitExceeded {
                    limit: "max_nodes" | "max_output_bytes",
                    ..
                }
            ),
            "unexpected error for {fmt:?}: {err:?}"
        );
    }

    // Jagged array-of-arrays: 1 wide row + 299 narrow rows => 90,000 tabular cells.
    let mut jagged = vec![Value::Array((0..300).map(|i| json!(i)).collect())];
    jagged.extend((0..299).map(|_| json!([1])));
    let jagged_val = Value::Array(jagged);
    let err = render(RenderFormat::Csv, &jagged_val, &limits)
        .expect_err("jagged matrix must be rejected");
    assert!(
        matches!(
            err,
            DataError::LimitExceeded {
                limit: "max_nodes" | "max_output_bytes",
                ..
            }
        ),
        "unexpected error: {err:?}"
    );

    // Text table padding explosion: 1 wide cell + 100 short rows.
    let mut pad_rows = vec![json!({ "a": "x".repeat(2000), "b": "1" })];
    for _ in 0..100 {
        pad_rows.push(json!({ "a": "y", "b": "2" }));
    }
    let pad_err = render(RenderFormat::Table, &Value::Array(pad_rows), &limits)
        .expect_err("table padding explosion must be rejected");
    assert!(
        matches!(
            pad_err,
            DataError::LimitExceeded {
                limit: "max_output_bytes",
                ..
            }
        ),
        "unexpected error: {pad_err:?}"
    );
}

#[test]
fn lift_fixes_tsv_skip_lines_pipe_table_and_plain_diff_limits() {
    let limits = DataLimits::default();

    // 1. TSV table via LiftFormat::Table applies skip_lines exactly once.
    let tsv_with_banner = "Banner line 1\nBanner line 2\nname\tcount\nalpha\t1\nbeta\t2\n";
    let opts = LiftOptions {
        skip_lines: 2,
        ..LiftOptions::default()
    };
    let rows = lift(LiftFormat::Table, tsv_with_banner, &opts, &limits).expect("tsv skip_lines");
    assert_eq!(
        rows,
        json!([
            { "name": "alpha", "count": 1 },
            { "name": "beta", "count": 2 }
        ])
    );

    // 2. Pipe table rows with a leading `|` and no trailing `|` do not shift columns.
    let leading_only = "| Method | Path | Status\n| --- | --- | ---\n| GET | /api | 200\n";
    let pipe_rows = lift(
        LiftFormat::Table,
        leading_only,
        &LiftOptions::default(),
        &limits,
    )
    .expect("pipe");
    assert_eq!(
        pipe_rows,
        json!([{ "method": "GET", "path": "/api", "status": 200 }])
    );

    // 3. Plain unified diff without `diff --git` still enforces max_rows on files and hunks.
    let small_limits = DataLimits {
        max_rows: 2,
        ..DataLimits::default()
    };
    let plain_diff = "\
--- a/f1.rs
+++ b/f1.rs
@@ -1,1 +1,1 @@
-a
+b
--- a/f2.rs
+++ b/f2.rs
@@ -1,1 +1,1 @@
-a
+b
--- a/f3.rs
+++ b/f3.rs
@@ -1,1 +1,1 @@
-a
+b
";
    let diff_err = lift(
        LiftFormat::Diff,
        plain_diff,
        &LiftOptions::default(),
        &small_limits,
    )
    .expect_err("plain unified diff must enforce max_rows");
    assert!(
        matches!(
            diff_err,
            DataError::LimitExceeded {
                limit: "max_rows",
                ..
            }
        ),
        "unexpected error: {diff_err:?}"
    );
}

#[test]
fn extract_fixes_col_prefix_named_groups_and_skip_prefix_template_fields() {
    let limits = DataLimits::default();

    // 1. Unmatched named group starting with `col` must not fall back to positional capture 1.
    let regex_opts = ExtractOptions {
        mode: ExtractMode::Regex,
        ..ExtractOptions::default()
    };
    let rows = extract(
        r"^(?P<item>\w+)(?: (?P<color>red|blue))?$",
        "apple\nberry blue\n",
        &regex_opts,
        &limits,
    )
    .expect("named regex with col-prefixed optional group");
    assert_eq!(
        rows,
        json!([
            { "item": "apple" },
            { "item": "berry", "color": "blue" }
        ])
    );

    // 2. User template field starting with `__skip_` is captured instead of dropped as wildcard.
    let tpl_rows = extract(
        "{__skip_id}:{_}:{label}",
        "42:ignored:ok\n",
        &ExtractOptions::default(),
        &limits,
    )
    .expect("template with __skip_ field");
    assert_eq!(tpl_rows, json!([{ "__skip_id": "42", "label": "ok" }]));
}

fn assert_limit(result: Result<Value, DataError>, expected: &str, what: &str) {
    match result {
        Err(DataError::LimitExceeded { limit, .. }) if limit == expected => {}
        other => panic!("{what}: expected {expected} limit error, got {other:?}"),
    }
}

#[test]
fn yaml_alias_fan_out_is_refused_before_it_is_expanded() {
    let limits = DataLimits::default();
    let opts = LiftOptions::default();
    let list = |item: &str, n: usize| vec![item; n].join(", ");

    // One level: a 20,000-element anchor referenced 6,000 times is 120 million nodes.
    let single = format!(
        "a: &a [{}]\nb: [{}]\n",
        list("0", 20_000),
        list("*a", 6_000)
    );
    // Three levels: 1,000 x 1,000 x 1,000 scalars from under 12 KiB of input.
    let triple = format!(
        "a: &a [{}]\nb: &b [{}]\nc: [{}]\n",
        list("0", 1_000),
        list("*a", 1_000),
        list("*b", 1_000)
    );
    for (name, doc) in [("single-level", &single), ("three-level", &triple)] {
        let started = std::time::Instant::now();
        assert_limit(
            lift(LiftFormat::Yaml, doc, &opts, &limits),
            "max_nodes",
            name,
        );
        assert!(
            started.elapsed() < std::time::Duration::from_secs(10),
            "{name} alias fan-out took {:?} to refuse",
            started.elapsed()
        );
    }

    // Few nodes but a large scalar: 1,000 copies of a 64 KiB string is 64 MiB of text.
    let wide = format!(
        "a: &a \"{}\"\nb: [{}]\n",
        "x".repeat(64 * 1024),
        list("*a", 1_000)
    );
    assert_limit(
        lift(LiftFormat::Yaml, &wide, &opts, &limits),
        "max_input_bytes",
        "aliased scalar",
    );

    // The same bound holds in every document of a stream.
    let stream = format!("--- 1\n--- 2\n---\n{triple}");
    assert_limit(
        lift(LiftFormat::Yaml, &stream, &opts, &limits),
        "max_nodes",
        "later document",
    );

    // Ordinary aliases still expand, and malformed input is still a parse error.
    let shared = "base: &base {x: 1, y: [1, 2]}\ncopy: *base\nlist: [*base, *base]\n";
    let base = json!({ "x": 1, "y": [1, 2] });
    assert_eq!(
        lift(LiftFormat::Yaml, shared, &opts, &limits).expect("aliases expand"),
        json!({ "base": base, "copy": base, "list": [base, base] })
    );
    assert!(matches!(
        lift(LiftFormat::Yaml, "a: [1, 2\nb: *missing\n", &opts, &limits),
        Err(DataError::Parse { format: "yaml", .. })
    ));
}

#[test]
fn table_lift_refuses_rows_times_columns_before_building_cells() {
    let limits = DataLimits::default();
    let opts = LiftOptions::default();

    // 1,000 header columns over 1,000 one-cell rows pad out to a million cells from 4 KiB.
    let spaced = format!("{}\n{}", "a ".repeat(1_000), "x\n".repeat(1_000));
    let piped = format!("|{}\n{}", "a|".repeat(1_000), "|x|\n".repeat(1_000));
    let aligned = format!("{}\n{}", "a  ".repeat(1_000), "x\n".repeat(1_000));
    for (name, table) in [
        ("whitespace", &spaced),
        ("pipe", &piped),
        ("aligned", &aligned),
    ] {
        assert_limit(
            lift(LiftFormat::Table, table, &opts, &limits),
            "max_nodes",
            name,
        );
    }

    // A ragged table inside the budget still pads short rows.
    let rows = lift(LiftFormat::Table, "a b c\n1\n2 3\n", &opts, &limits).expect("small table");
    assert_eq!(
        rows,
        json!([{ "a": 1, "b": "", "c": "" }, { "a": 2, "b": 3, "c": "" }])
    );
}

#[test]
fn jaq_slice_update_on_invalid_utf8_text_does_not_panic() {
    let limits = DataLimits::default();
    let input = json!(null);

    // `@base64d` and `tostring` both yield text that is not valid UTF-8; character offsets must
    // be taken on those bytes, not on a lossily re-encoded copy that is longer.
    for expr in [
        r#""/w==" | @base64d | .[0:1] |= "a""#,
        r#"[255] | tobytes | tostring | .[0:1] |= "a""#,
    ] {
        assert_eq!(query(expr, &input, &limits).expect(expr), json!("a"));
    }
    // "é", a space, then one invalid byte: three characters over four bytes.
    assert_eq!(
        query(r#""w6kg/w==" | @base64d | .[1:3] |= "X""#, &input, &limits).expect("mixed"),
        json!("éX")
    );
    assert_eq!(
        query(r#""w6kg/w==" | @base64d | .[-1:] |= "X""#, &input, &limits).expect("tail"),
        json!("é X")
    );
    // Valid text keeps slicing by character.
    assert_eq!(
        query(r#""héllo" | .[1:3] |= "X""#, &input, &limits).expect("valid"),
        json!("hXlo")
    );
    assert_eq!(
        query(r#""héllo" | .[9:] |= "X""#, &input, &limits).expect("past end"),
        json!("hélloX")
    );

    // A panic inside the evaluator must come back as an error, never unwind out of `query`.
    // `jaq-std` multiplies this timestamp without an overflow check, which panics in builds
    // with overflow checks enabled and wraps otherwise.
    let overflow = query(r#"99999999999999999 | strftime("%Y")"#, &input, &limits);
    assert!(
        matches!(overflow, Ok(_) | Err(DataError::Eval { .. })),
        "unexpected result: {overflow:?}"
    );
}

#[test]
fn jaq_integer_arithmetic_is_capped_in_width() {
    let limits = DataLimits::default();
    let input = json!(null);

    // Squaring doubles the width each step: 2^(2^40) would need 128 GiB.
    assert_limit(
        query("reduce range(40) as $i (2; . * .)", &input, &limits),
        "max_output_bytes",
        "repeated squaring",
    );
    assert_limit(
        query(
            "reduce range(5000) as $i (9223372036854775807; . + .)",
            &input,
            &limits,
        ),
        "max_output_bytes",
        "repeated doubling",
    );

    // Integers past 64 bits still work below the cap.
    assert_eq!(
        query("9223372036854775807 + 1", &input, &limits).expect("promote"),
        json!(9_223_372_036_854_775_808_u64)
    );
    assert_eq!(
        query(
            "(9223372036854775808 * 9223372036854775808) % 7",
            &input,
            &limits
        )
        .expect("wide product"),
        json!(1)
    );
}

#[test]
fn jaq_filter_nesting_is_bounded_before_parsing() {
    let limits = DataLimits::default();
    let wrap =
        |open: &str, n: usize, close: &str| format!("{}1{}", open.repeat(n), close.repeat(n));
    let chain = |op: &str, n: usize| format!("1{}", op.repeat(n));

    // Each of these is within `max_query_bytes` yet thousands of syntax-tree levels deep.
    let too_deep = [
        ("parens", wrap("(", 8_000, ")")),
        ("unclosed parens", "(".repeat(16_000)),
        ("arrays", wrap("[", 8_000, "]")),
        ("objects", wrap("{a:", 3_000, "}")),
        ("negation", wrap("-", 16_000, "")),
        ("try", wrap("try ", 4_000, "")),
        ("conditionals", wrap("if 1 then 1 else ", 700, " end")),
        ("definitions", wrap("def f: ", 1_600, "; 1")),
        ("labels", wrap("label $x|", 1_800, "")),
        ("bindings", wrap("1 as $x|", 2_000, "")),
        ("interpolation", wrap("\"\\(", 3_000, ")\"")),
        ("calls", wrap("first(", 2_300, ")")),
        ("indexing", wrap(".[", 5_000, "]")),
        ("pipes", chain("|1", 8_000)),
        ("sums", chain("+1", 8_000)),
        ("commas", chain(",1", 8_000)),
        ("alternatives", chain("//1", 5_000)),
        ("disjunctions", chain(" or 1", 3_000)),
        ("updates", format!(".{}", "|=.".repeat(5_000))),
        ("definition after pipe", wrap("1|def f: 1; ", 1_200, "")),
        (
            "commas inside an object value",
            format!("{{a: if 1 then 1{} else 1 end}}", ",1".repeat(5_000)),
        ),
    ];
    for (name, filter) in &too_deep {
        assert!(filter.len() <= limits.max_query_bytes, "{name} too long");
        assert_limit(
            validate_query(filter, &limits).map(|()| Value::Null),
            "max_depth",
            name,
        );
        assert_limit(query(filter, &json!(null), &limits), "max_depth", name);
    }

    // Realistic shapes stay well inside the bound: moderate nesting, long literal lists, wide
    // objects, several definitions, and brackets that are only text.
    let fields: Vec<String> = (0..300).map(|i| format!("f{i}: (.f{i} // {i})")).collect();
    let accepted = [
        ("nested parens", wrap("(", 40, ")")),
        ("literal list", format!("[{}]", vec!["1"; 90].join(","))),
        ("negative list", format!("[{}]", vec!["-1"; 45].join(","))),
        ("pipeline", chain(" | . + 1", 45)),
        ("wide object", format!("{{{}}}", fields.join(", "))),
        (
            "definitions",
            (0..40)
                .map(|i| format!("def f{i}: . + {i} | . * 2 | tostring; "))
                .chain(["f0 | f1".to_string()])
                .collect::<String>(),
        ),
        (
            "call arguments",
            "reduce range(10) as $i (0; . + $i + 1 + 2 + 3) | limit(3; ., ., .)".to_string(),
        ),
        (
            "brackets in a string",
            format!("\"{}\"", "([{".repeat(4_000)),
        ),
        (
            "brackets in a comment",
            format!(". # {}\n| 1", "([{".repeat(4_000)),
        ),
        (
            "escaped quotes",
            format!("\"{}\" | 1", "\\\"(".repeat(4_000)),
        ),
    ];
    for (name, filter) in &accepted {
        if let Err(err) = validate_query(filter, &limits) {
            panic!("{name} must compile, got {err:?}");
        }
    }
    assert_eq!(
        query(&wrap("[", 40, "]"), &json!(null), &limits)
            .expect("nested arrays")
            .to_string(),
        wrap("[", 40, "]")
    );

    // The deepest filters the bound lets through compile on this thread's stack, and evaluating
    // them ends in a value or at the live-context limit, never in a stack overflow.
    for filter in [
        wrap("-", 100, ""),
        wrap("(", 50, ")"),
        wrap("{a:", 50, "}"),
        wrap(".[", 50, "]"),
        wrap("try ", 50, ""),
        chain("|1", 100),
        chain("+1", 100),
        chain(",1", 100),
    ] {
        if let Err(err) = validate_query(&filter, &limits) {
            panic!("`{filter}` must compile, got {err:?}");
        }
        let ran = query(&filter, &json!(null), &limits);
        assert!(
            matches!(
                ran,
                Ok(_)
                    | Err(DataError::Eval { .. })
                    | Err(DataError::LimitExceeded {
                        limit: "max_jq_live_contexts",
                        ..
                    })
            ),
            "`{filter}`: {ran:?}"
        );
    }
}

#[test]
fn jaq_values_cannot_be_nested_past_max_depth() {
    let limits = DataLimits::default();
    let input = json!(null);

    // Each step adds one level; without a bound on construction the value reaches a depth that
    // overflows the native stack when it is dropped.
    for expr in [
        "reduce range(100000) as $i (null; [.])",
        "reduce range(100000) as $i (null; {a: .})",
        "reduce range(100000) as $i ([0]; .[0] = .)",
        "reduce range(100000) as $i ({}; .a = .)",
        "reduce range(100000) as $i ([0]; .[] |= [.])",
        "reduce range(100000) as $i ([0]; map([.]))",
        "reduce range(100000) as $i ({a: 0}; map_values({a: .}))",
        "[range(100)] | reduce .[] as $i (null; [., $i])",
    ] {
        assert_limit(query(expr, &input, &limits), "max_depth", expr);
    }

    // Nesting inside the limit is unaffected, including updates that rebuild their container.
    let nested = query("reduce range(30) as $i (0; [.])", &input, &limits).expect("30 levels");
    assert_eq!(
        nested.to_string(),
        format!("{}0{}", "[".repeat(30), "]".repeat(30))
    );
    assert_eq!(
        query(
            ".a.b.c |= [., {d: .}] | .a.b.e = .a",
            &json!({ "a": { "b": { "c": 1 } } }),
            &limits
        )
        .expect("nested update"),
        json!({ "a": { "b": { "c": [1, { "d": 1 }], "e": { "b": { "c": [1, { "d": 1 }] } } } } })
    );
}

#[test]
fn yaml_expansion_check_reports_what_it_cannot_walk() {
    // A caller whose own parse skips parts of the input relies on this being an error: nothing
    // after the point where the walk stopped was counted.
    let too_deep = format!("skipped: {}{}\n", "[".repeat(200), "]".repeat(200));
    assert!(matches!(
        bee_data::check_yaml_expansion(&too_deep, 1_000, 1_000),
        Err(DataError::Parse { format: "yaml", .. })
    ));
    assert!(matches!(
        bee_data::check_yaml_expansion("a: [1, 2\n", 1_000, 1_000),
        Err(DataError::Parse { format: "yaml", .. })
    ));

    // A tag and what it tags each count as a node; scalar keys cost text but no nodes.
    assert_eq!(
        bee_data::check_yaml_expansion("a: !tag [1, 2]\nb: !other x\n", 7, 16),
        Ok(())
    );
    assert!(matches!(
        bee_data::check_yaml_expansion("a: !tag [1, 2]\nb: !other x\n", 6, 16),
        Err(DataError::LimitExceeded {
            limit: "max_nodes",
            ..
        })
    ));
    assert!(matches!(
        bee_data::check_yaml_expansion("key: value\n", 10, 7),
        Err(DataError::LimitExceeded {
            limit: "max_input_bytes",
            ..
        })
    ));
    // An empty stream is one null document.
    assert_eq!(bee_data::check_yaml_expansion("", 1, 0), Ok(()));
}
