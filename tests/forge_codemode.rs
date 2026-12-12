//! Forge tools from codemode: one read and one convergent write, from TypeScript and from Python.
//! A fake GitHub stands in for the forge worker, so these run offline. They check that scripts get
//! the parsed `data` the tools return, and that a repeated `gh_ensure_comment` posts exactly once.

use std::sync::{Arc, Mutex};

use bee::forge::{ApiBody, ApiRequest, ApiResponse, AuthScheme, Credential, Method, WorkerRequest};
use bee::provider::ToolCall;
use bee::sandbox::Sandbox;
use bee::tools::forge::{CredSource, GhRead, GithubApi, Transport};
use bee::tools::gh_ensure::GhEnsureComment;
use bee::tools::runtime::{ToolFailure, TypedToolAdapter};
use serde_json::{json, Value};

/// One issue, `acme/widget#7`, whose comments live in memory.
#[derive(Default)]
struct FakeGithub {
    comments: Mutex<Vec<Value>>,
    posts: Mutex<usize>,
}

fn answer(status: u16, body: Value) -> ApiResponse {
    ApiResponse {
        status,
        etag: None,
        link: None,
        ratelimit_remaining: None,
        ratelimit_reset: None,
        retry_after: None,
        scopes: None,
        body: ApiBody::Json(body),
        truncated: false,
        error: None,
    }
}

impl FakeGithub {
    fn handle(&self, c: &ApiRequest) -> ApiResponse {
        let issue = "/repos/acme/widget/issues/7";
        match (&c.method, c.path.as_str()) {
            (Method::Get, p) if p == issue => answer(
                200,
                json!({
                    "number": 7, "title": "Parser rejects empty input", "state": "open",
                    "body": "Steps: run with an empty file.", "user": {"login": "octo"},
                    "labels": [{"name": "bug"}], "comments": self.comments.lock().unwrap().len(),
                    "html_url": "https://github.com/acme/widget/issues/7",
                    "created_at": "2026-12-01T00:00:00Z", "updated_at": "2026-12-02T00:00:00Z"
                }),
            ),
            (Method::Get, p) if p == format!("{issue}/comments") => {
                answer(200, Value::Array(self.comments.lock().unwrap().clone()))
            }
            (Method::Post, p) if p == format!("{issue}/comments") => {
                *self.posts.lock().unwrap() += 1;
                let mut all = self.comments.lock().unwrap();
                let id = 100 + all.len() as u64;
                let c = json!({
                    "id": id,
                    "body": c.body.as_ref().and_then(|b| b["body"].as_str()).unwrap_or_default(),
                    "user": {"login": "bee"},
                    "html_url": format!("https://github.com/acme/widget/issues/7#issuecomment-{id}"),
                    "created_at": "2026-12-12T00:00:00Z"
                });
                all.push(c.clone());
                answer(201, c)
            }
            _ => answer(404, json!({"message": "Not Found"})),
        }
    }
}

struct Shared(Arc<FakeGithub>);

#[async_trait::async_trait]
impl Transport for Shared {
    async fn run(&self, _s: &Sandbox, req: WorkerRequest) -> Result<Vec<ApiResponse>, ToolFailure> {
        Ok(req.calls.iter().map(|c| self.0.handle(c)).collect())
    }
}

fn registry(fake: &Arc<FakeGithub>) -> bee::tools::ToolRegistry {
    let cred = Credential {
        secret: "fake".into(),
        scheme: AuthScheme::Bearer,
    };
    let api = GithubApi::new(
        Arc::new(Shared(Arc::clone(fake))),
        CredSource::Fixed(cred),
        None,
    );
    bee::tools::registry_for(&["codemode".into()], None)
        .with(Box::new(TypedToolAdapter(GhRead(api.clone()))))
        .with(Box::new(TypedToolAdapter(GhEnsureComment(api))))
}

async fn run(fake: &Arc<FakeGithub>, arguments: Value) -> Value {
    let call = ToolCall {
        id: "outer".into(),
        name: "codemode".into(),
        arguments,
        signature: None,
    };
    let out = registry(fake).execute(&call, &Sandbox::host(vec![])).await;
    assert!(!out.is_error, "codemode failed: {}", out.content);
    let v: Value = serde_json::from_str(&out.content).unwrap();
    v["value"].clone()
}

#[test]
fn the_codemode_catalog_declares_forge_tools() {
    let fake = Arc::new(FakeGithub::default());
    let schema = registry(&fake)
        .schemas()
        .into_iter()
        .find(|s| s.name == "codemode")
        .expect("codemode advertised");
    assert!(
        schema.description.contains("gh_read("),
        "{}",
        schema.description
    );
    assert!(schema.description.contains("gh_ensure_comment("));
}

#[tokio::test]
async fn a_typescript_script_reads_an_issue_and_ensures_one_comment() {
    let fake = Arc::new(FakeGithub::default());
    let source = r#"
const issue = await tools.gh_read({ ref: "acme/widget#7" });
const first = await tools.gh_ensure_comment({ ref: "acme/widget#7", key: "triage", body: "Looks like a parser bug." });
const again = await tools.gh_ensure_comment({ ref: "acme/widget#7", key: "triage", body: "Looks like a parser bug." });
return {
  title: issue.data.title,
  read_ok: issue.ok,
  first: [first.changed, first.data.action],
  again: [again.changed],
};
"#;
    let v = run(&fake, json!({ "source": source })).await;
    assert_eq!(v["title"], "Parser rejects empty input", "{v}");
    assert_eq!(v["read_ok"], true);
    assert_eq!(v["first"], json!([true, "created"]));
    assert_eq!(v["again"], json!([false]));
    assert_eq!(*fake.posts.lock().unwrap(), 1);
    let comments = fake.comments.lock().unwrap();
    assert!(comments[0]["body"]
        .as_str()
        .unwrap()
        .contains("<!-- bee:triage -->"));
}

/// A fresh run over the same issue finds the keyed comment and posts nothing: convergence comes
/// from the marker on GitHub, not from a cache in one process.
#[tokio::test]
async fn a_second_run_finds_the_comment_and_changes_nothing() {
    let fake = Arc::new(FakeGithub::default());
    let source = r#"
const r = await tools.gh_ensure_comment({ ref: "acme/widget#7", key: "triage", body: "Same text." });
return [r.changed, r.data.action];
"#;
    assert_eq!(
        run(&fake, json!({ "source": source })).await,
        json!([true, "created"])
    );
    assert_eq!(
        run(&fake, json!({ "source": source })).await,
        json!([false, "unchanged"])
    );
    assert_eq!(*fake.posts.lock().unwrap(), 1);
}

#[cfg(feature = "legacy-python")]
#[tokio::test]
async fn a_python_script_reads_an_issue_and_ensures_one_comment() {
    let fake = Arc::new(FakeGithub::default());
    let source = "issue = call_tool('gh_read', {'ref': 'acme/widget#7'})\n\
                  first = call_tool('gh_ensure_comment', {'ref': 'acme/widget#7', 'key': 'triage', 'body': 'From Python.'})\n\
                  again = call_tool('gh_ensure_comment', {'ref': 'acme/widget#7', 'key': 'triage', 'body': 'From Python.'})\n\
                  [issue['is_error'], 'Parser rejects empty input' in issue['content'], \
                  first['is_error'], 'created' in first['content'], 'unchanged' in again['content'] or 'changed: false' in again['content']]";
    let v = run(&fake, json!({ "source": source, "language": "python" })).await;
    assert_eq!(v, json!([false, true, false, true, true]), "{v}");
    assert_eq!(*fake.posts.lock().unwrap(), 1);
}
