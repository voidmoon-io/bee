//! A review can cover adjacent independent edits, but execution stays serial.
//! Decisions live for one model response and are bound to call position, exact
//! worker request and the file identity/content digest checked by the worker.
use super::*;
use crate::{
    fileops::review::{Approval, Preview},
    provider::ToolCall,
    tools::ToolRegistry,
};
use std::{
    collections::{BTreeMap, HashSet},
    sync::{Arc, Mutex},
};

#[derive(Default)]
pub(crate) struct Choice {
    pub selected: Vec<bool>,
    pub feedback: String,
}
pub(crate) struct EditAsk {
    pub previews: Vec<Preview>,
    pub reply: tokio::sync::oneshot::Sender<Vec<Choice>>,
}
struct Saved {
    request: Vec<u8>,
    digest: String,
    choice: Choice,
}
#[derive(Clone, Default)]
pub(crate) struct Queue(Arc<Mutex<BTreeMap<usize, Saved>>>);
pub(crate) struct Scope {
    queue: Queue,
    at: usize,
    following: Vec<FileRequest>,
}
tokio::task_local! {pub(crate) static SCOPE:Scope;}

fn parse(call: &ToolCall) -> Option<FileRequest> {
    let args = call.arguments.clone();
    Some(match call.name.as_str() {
        "edit_file" => FileRequest::Edit(edit_request(args).ok()?),
        "write_file" => {
            let a: WriteArgs = serde_json::from_value(args).ok()?;
            FileRequest::Write(WriteRequest {
                path: a.path,
                content: a.content,
                expected_sha256: a.expected_sha256,
                structured_output: true,
            })
        }
        "ensure_line" => {
            let mut r: EnsureLineRequest = serde_json::from_value(args).ok()?;
            r.structured_output = true;
            FileRequest::EnsureLine(r)
        }
        _ => return None,
    })
}

impl Queue {
    pub(crate) fn scope(&self, at: usize, calls: &[ToolCall], registry: &ToolRegistry) -> Scope {
        let mut following = vec![];
        if !self
            .0
            .lock()
            .expect("edit review queue poisoned")
            .contains_key(&at)
        {
            let mut paths = HashSet::new();
            for (offset, call) in calls[at..].iter().take(8).enumerate() {
                if !matches!(
                    call.name.as_str(),
                    "edit_file" | "write_file" | "ensure_line"
                ) || !registry.contains(&call.name)
                    || registry.is_codemode_only(&call.name)
                {
                    break;
                }
                let Some(path) = call.arguments.get("path").and_then(|p| p.as_str()) else {
                    break;
                };
                // Normalize redundant "./" without opening a model-provided path here.
                // Parent traversal can depend on symlinks, so review it separately.
                use std::path::{Component, Path, PathBuf};
                let parts = Path::new(path).components();
                if parts.clone().any(|c| c == Component::ParentDir)
                    || !paths.insert(
                        parts
                            .filter(|c| *c != Component::CurDir)
                            .collect::<PathBuf>(),
                    )
                {
                    break;
                }
                if offset > 0 {
                    let Some(req) = parse(call) else { break };
                    following.push(req);
                }
            }
        }
        Scope {
            queue: self.clone(),
            at,
            following,
        }
    }
}

async fn preview(
    tool: &str,
    req: &FileRequest,
    sandbox: &Sandbox,
) -> Result<Preview, Box<ToolResult>> {
    let raw = run_file_worker_with_cap(
        tool,
        &FileRequest::Review {
            request: Box::new(req.clone()),
            approval: None,
        },
        sandbox,
        READ_WORKER_CAP,
    )
    .await;
    if raw.is_error {
        return Err(Box::new(raw));
    }
    if raw.truncated {
        return Err(Box::new(ToolResult::error("edit preview too large")));
    }
    serde_json::from_str(&raw.content)
        .map_err(|_| Box::new(ToolResult::error("edit preview unavailable")))
}

pub(super) async fn reviewed(
    tool: &str,
    req: &FileRequest,
    sandbox: &Sandbox,
    tx: &EditSender,
) -> ToolResult {
    let (queue, at) = SCOPE
        .try_with(|s| (s.queue.clone(), s.at))
        .unwrap_or_default();
    let saved = queue
        .0
        .lock()
        .expect("edit review queue poisoned")
        .remove(&at);
    let request = serde_json::to_vec(req).expect("typed file request");
    let saved = if let Some(saved) = saved {
        if saved.request != request {
            return ToolResult::error("edit differs from reviewed request");
        }
        saved
    } else {
        let first = match preview(tool, req, sandbox).await {
            Ok(p) => p,
            Err(e) => return *e,
        };
        if first.count == 0 {
            let mut r = ToolResult::ok("unchanged");
            r.changed = Some(false);
            return r;
        }
        let mut requests = vec![request];
        let mut previews = vec![first];
        let following = SCOPE.try_with(|s| s.following.clone()).unwrap_or_default();
        for next in following {
            let Ok(p) = preview(tool, &next, sandbox).await else {
                break;
            };
            if p.count == 0 {
                break;
            }
            requests.push(serde_json::to_vec(&next).expect("typed file request"));
            previews.push(p);
        }
        let digests = previews
            .iter()
            .map(|p| p.digest.clone())
            .collect::<Vec<_>>();
        let (reply, rx) = tokio::sync::oneshot::channel();
        if tx.send(EditAsk { previews, reply }).is_err() {
            return ToolResult::error("edit review unavailable");
        }
        let mut choices = rx.await.unwrap_or_default().into_iter();
        let mut map = queue.0.lock().expect("edit review queue poisoned");
        for (offset, (request, digest)) in requests.into_iter().zip(digests).enumerate() {
            map.insert(
                at + offset,
                Saved {
                    request,
                    digest,
                    choice: choices.next().unwrap_or_default(),
                },
            );
        }
        map.remove(&at).expect("first review was just inserted")
    };
    let Choice { selected, feedback } = saved.choice;
    let mut result = if !selected.contains(&true) {
        ToolResult::error("operator rejected the edit")
    } else {
        let commit = FileRequest::Review {
            request: Box::new(req.clone()),
            approval: Some(Approval {
                digest: saved.digest,
                selected,
            }),
        };
        run_structured_file_worker_with_cap(tool, &commit, sandbox, DEFAULT_OUTPUT_CAP)
            .await
            .0
    };
    if !feedback.is_empty() {
        result
            .content
            .push_str(&format!("\nOperator review feedback:\n{feedback}"));
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn queue_stops_at_dependencies_and_unavailable_tools() {
        let registry = ToolRegistry::new().with(Box::new(WriteFile));
        let call = |path: &str| ToolCall {
            id: path.into(),
            name: "write_file".into(),
            arguments: json!({"path":path,"content":"value"}),
            signature: None,
        };
        let calls = [call("z"), call("a"), call("./z"), call("b")];
        let queue = Queue::default();
        let scope = queue.scope(0, &calls, &registry);
        assert_eq!(scope.following.len(), 1);
        assert!(matches!(&scope.following[0],FileRequest::Write(w) if w.path=="a"));
        assert!(queue
            .scope(0, &calls, &ToolRegistry::new())
            .following
            .is_empty());
        let mut barrier = call("another");
        barrier.name = "bash".into();
        assert!(queue
            .scope(0, &[call("x"), barrier, call("y")], &registry)
            .following
            .is_empty());
    }
}
