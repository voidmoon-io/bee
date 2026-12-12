//! The chunking pattern the codemode description teaches for more calls than one step admits
//! runs as written, and the batch-limit errors say how to chunk (agent feedback #159).

use bee::provider::ToolCall;
use bee::tools::ToolResult;
use bee::Sandbox;
use serde_json::{json, Value};

async fn codemode(src: &str, paths: &[String]) -> ToolResult {
    let names = vec!["codemode".to_string(), "read_file".to_string()];
    let reg = bee::tools::registry_for(&names, None);
    reg.execute(
        &ToolCall {
            id: "cm-1".into(),
            name: "codemode".into(),
            arguments: json!({ "source": src, "inputs": { "paths": paths } }),
            signature: None,
        },
        &Sandbox::host(vec![]),
    )
    .await
}

fn files(t: &tempfile::TempDir, n: usize) -> Vec<String> {
    (0..n)
        .map(|i| {
            let p = t.path().join(format!("f{i}.txt"));
            std::fs::write(&p, format!("file {i}\n")).unwrap();
            p.to_string_lossy().into_owned()
        })
        .collect()
}

#[tokio::test]
async fn the_documented_chunking_example_runs_past_the_batch_limit() {
    let t = tempfile::tempdir().unwrap();
    // 4 + 1: the trailing chunk is a single call.
    let paths = files(&t, 5);
    let src = "const paths = inputs.paths; const out = []; \
               for (let i = 0; i < paths.length; i += 4) \
                 out.push(...await Promise.all(paths.slice(i, i + 4).map(path => tools.read_file({ path })))); \
               return out.map(r => r.ok);";
    let out = codemode(src, &paths).await;
    assert!(!out.is_error, "{}", out.content);
    assert_eq!(
        out.data,
        Some(Value::from(vec![true; 5])),
        "{}",
        out.content
    );
    // In order: each result is its own file.
    let src = src.replace(
        "out.map(r => r.ok)",
        "out.map((r, i) => r.text.includes(`file ${i}`))",
    );
    let out = codemode(&src, &paths).await;
    assert_eq!(
        out.data,
        Some(Value::from(vec![true; 5])),
        "{}",
        out.content
    );
}

#[tokio::test]
async fn both_batch_limit_errors_say_how_to_chunk() {
    let t = tempfile::tempdir().unwrap();
    let paths = files(&t, 5);
    for src in [
        "return await Promise.all(inputs.paths.map(path => tools.read_file({ path })));",
        "return await call_tools(inputs.paths.map(path => ({ name: 'read_file', arguments: { path } })));",
    ] {
        let out = codemode(src, &paths).await;
        assert!(out.is_error, "{src}: {}", out.content);
        assert!(out.content.contains("chunks of 4"), "{src}: {}", out.content);
    }
}
