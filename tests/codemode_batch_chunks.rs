//! The chunking pattern the codemode description teaches for more calls than one step admits
//! runs as written (agent feedback #159).

use bee::provider::ToolCall;
use bee::Sandbox;
use serde_json::json;

#[tokio::test]
async fn the_documented_chunking_example_runs_past_the_batch_limit() {
    let t = tempfile::tempdir().unwrap();
    let paths: Vec<String> = (0..6)
        .map(|i| {
            let p = t.path().join(format!("f{i}.txt"));
            std::fs::write(&p, format!("file {i}\n")).unwrap();
            p.to_string_lossy().into_owned()
        })
        .collect();
    let names = vec!["codemode".to_string(), "read_file".to_string()];
    let reg = bee::tools::registry_for(&names, None);
    let src = "const paths = inputs.paths; const out = []; \
               for (let i = 0; i < paths.length; i += 4) \
                 out.push(...await Promise.all(paths.slice(i, i + 4).map(path => tools.read_file({ path })))); \
               return out.map(r => r.ok);";
    let out = reg
        .execute(
            &ToolCall {
                id: "cm-1".into(),
                name: "codemode".into(),
                arguments: json!({ "source": src, "inputs": { "paths": paths } }),
                signature: None,
            },
            &Sandbox::host(vec![]),
        )
        .await;
    assert!(!out.is_error, "{}", out.content);
    assert_eq!(
        out.data,
        Some(json!([true, true, true, true, true, true])),
        "{}",
        out.content
    );
}
