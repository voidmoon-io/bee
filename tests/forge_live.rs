//! Live GitHub smoke test for the forge read tools. Ignored by default: it needs the network and a
//! GitHub credential (GH_TOKEN, or a `gh` login). Run with
//! `cargo test --test forge_live -- --ignored --nocapture`.

use std::sync::Arc;

use bee::forge::{creds, ApiResponse, WorkerRequest, WorkerResponse};
use bee::sandbox::Sandbox;
use bee::tools::forge::{
    CredSource, GhList, GhRead, GhSearch, GithubApi, ListArgs, ReadArgs, SearchArgs, Transport,
};
use bee::tools::runtime::{ToolContext, ToolFailure, TypedTool};

/// Execs this build's `bee forge-worker` directly (no sandbox), the way the real transport does.
struct BinTransport;

#[async_trait::async_trait]
impl Transport for BinTransport {
    async fn run(&self, _s: &Sandbox, req: WorkerRequest) -> Result<Vec<ApiResponse>, ToolFailure> {
        use tokio::io::AsyncWriteExt;
        let mut child = tokio::process::Command::new(env!("CARGO_BIN_EXE_bee"))
            .arg("forge-worker")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let mut stdin = child.stdin.take().unwrap();
        stdin
            .write_all(&serde_json::to_vec(&req).unwrap())
            .await
            .unwrap();
        drop(stdin);
        let out = child.wait_with_output().await.unwrap();
        assert!(out.status.success());
        Ok(serde_json::from_slice::<WorkerResponse>(&out.stdout)
            .unwrap()
            .responses)
    }
}

async fn api() -> GithubApi {
    let cred = creds::github()
        .await
        .expect("a GitHub credential")
        .credential;
    GithubApi::new(Arc::new(BinTransport), CredSource::Fixed(cred), None)
}

fn read(r: &str) -> ReadArgs {
    serde_json::from_value(serde_json::json!({ "ref": r })).unwrap()
}

#[tokio::test]
#[ignore = "network + GitHub credential"]
async fn live_reads_lists_and_searches() {
    let sb = Sandbox::host(Vec::new());
    let ctx = ToolContext::default();
    let api = api().await;

    let pr = GhRead(api.clone())
        .execute(
            read("https://github.com/rust-lang/rust/pull/120000"),
            &ctx,
            &sb,
        )
        .await
        .unwrap();
    println!("--- PR ---\n{}", &pr.summary[..pr.summary.len().min(1500)]);
    assert_eq!(pr.data["kind"], "pull");

    let cve = GhRead(api.clone())
        .execute(read("CVE-2021-44228"), &ctx, &sb)
        .await
        .unwrap();
    println!(
        "--- CVE ---\n{}",
        &cve.summary[..cve.summary.len().min(800)]
    );
    assert!(cve.summary.contains("GHSA-jfh8-c2jp-5v3q"));

    let file = GhRead(api.clone())
        .execute(read("rust-lang/rust:README.md"), &ctx, &sb)
        .await
        .unwrap();
    assert_eq!(file.data["kind"], "file");

    let commits: ListArgs = serde_json::from_value(
        serde_json::json!({"repo": "curl/curl", "kind": "commits", "limit": 5}),
    )
    .unwrap();
    let list = GhList(api.clone())
        .execute(commits, &ctx, &sb)
        .await
        .unwrap();
    println!("--- commits ---\n{}", list.summary);
    assert!(list.data["next_cursor"].is_string());

    let advisories: ListArgs = serde_json::from_value(
        serde_json::json!({"repo": "curl/curl", "kind": "advisories", "limit": 3}),
    )
    .unwrap();
    let adv = GhList(api.clone()).execute(advisories, &ctx, &sb).await;
    println!(
        "--- repo advisories ---\n{:?}",
        adv.as_ref().map(|o| &o.summary)
    );

    let q: SearchArgs = serde_json::from_value(serde_json::json!({"kind": "advisories", "query": "ecosystem:npm package:lodash", "limit": 3})).unwrap();
    let s = GhSearch(api.clone()).execute(q, &ctx, &sb).await.unwrap();
    println!("--- advisory search ---\n{}", s.summary);

    let q: SearchArgs = serde_json::from_value(
        serde_json::json!({"kind": "commits", "query": "repo:curl/curl CVE-2023", "limit": 3}),
    )
    .unwrap();
    let s = GhSearch(api).execute(q, &ctx, &sb).await.unwrap();
    println!("--- commit search ---\n{}", s.summary);
}

#[tokio::test]
#[ignore = "network + Linear key (LINEAR_API_KEY or `bee auth linear`)"]
async fn live_linear_reads_and_lists() {
    use bee::tools::linear::{LinearApi, LinearCreds, LinearList, LinearRead};
    let cred = creds::linear().expect("a Linear key").credential;
    let api = LinearApi::new(Arc::new(BinTransport), LinearCreds::Fixed(cred));
    let sb = Sandbox::host(Vec::new());
    let ctx = ToolContext::default();

    let teams: bee::tools::linear::ListArgs =
        serde_json::from_value(serde_json::json!({"kind": "teams"})).unwrap();
    let t = LinearList(api.clone())
        .execute(teams, &ctx, &sb)
        .await
        .unwrap();
    println!("--- teams ---\n{}", t.summary);

    let issues: bee::tools::linear::ListArgs = serde_json::from_value(
        serde_json::json!({"kind": "issues", "team": "MOON", "state": "backlog", "limit": 5}),
    )
    .unwrap();
    let l = LinearList(api.clone())
        .execute(issues, &ctx, &sb)
        .await
        .unwrap();
    println!("--- MOON backlog ---\n{}", l.summary);

    for kind in [
        "projects",
        "cycles",
        "labels",
        "states",
        "users",
        "documents",
    ] {
        let a: bee::tools::linear::ListArgs =
            serde_json::from_value(serde_json::json!({"kind": kind, "limit": 3})).unwrap();
        let r = LinearList(api.clone())
            .execute(a, &ctx, &sb)
            .await
            .unwrap_or_else(|e| panic!("{kind}: {e:?}"));
        println!("--- {kind} ---\n{}", r.summary);
    }

    let read: bee::tools::linear::ReadArgs =
        serde_json::from_value(serde_json::json!({"ref": "MOON-373"})).unwrap();
    let i = LinearRead(api.clone())
        .execute(read, &ctx, &sb)
        .await
        .unwrap();
    println!(
        "--- MOON-373 ---\n{}",
        &i.summary[..i.summary.len().min(1200)]
    );
    assert_eq!(i.data["identifier"], "MOON-373");
}
