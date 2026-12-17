//! Opt-in, single-episode discovery. Neither task text nor project metadata selects shell commands.
use super::contract::{Contract, Observation, Report, Source, Verifier};
use crate::sandbox::Sandbox;
use crate::tools::{bash::Bash, Tool, ToolRegistry};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::BTreeMap;

#[derive(Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "snake_case")]
enum Status {
    Passed,
    Failed,
    Unavailable,
}

#[derive(Deserialize, Serialize)]
struct Suite {
    cases: BTreeMap<String, Status>,
    files: BTreeMap<String, String>,
    clean: bool,
    errors: bool,
}

/// A trusted embedding can supply another fixed runner emitting the same JSON receipt.
/// Commands must never come from project configuration or model output.
#[derive(Clone, Copy, Debug)]
pub struct Provider {
    pub name: &'static str,
    pub command: &'static str,
}

#[derive(Clone, Copy, Debug, clap::ValueEnum)]
pub enum Builtin {
    Unittest,
    Node,
}

impl Builtin {
    pub fn provider(self) -> Provider {
        match self {
            Self::Unittest => Provider {
                name: "unittest",
                command: concat!(
                    "python3 -I -B -X pycache_prefix=/dev/null - <<'BEE_PY'\n",
                    include_str!("unittest_probe.py"),
                    "\nBEE_PY"
                ),
            },
            Self::Node => Provider {
                name: "node",
                command: concat!(
                    "node - <<'BEE_JS'\n",
                    include_str!("node_probe.cjs"),
                    "\nBEE_JS"
                ),
            },
        }
    }
}

impl Provider {
    async fn probe(self, sandbox: &Sandbox) -> Result<Suite, String> {
        let result = Bash::default()
            .call(json!({"command":self.command,"timeout_secs":15}), sandbox)
            .await;
        if result.is_error {
            return Err(format!(
                "{} probe failed. Check test files, runtime, sandbox permissions and the 15s limit",
                self.name
            ));
        }
        let suite: Suite = serde_json::from_str(&result.content)
            .map_err(|_| format!("invalid or truncated {} receipt", self.name))?;
        if suite.clean && (suite.errors || suite.cases.values().any(|s| *s == Status::Failed)) {
            return Err(format!("inconsistent {} receipt", self.name));
        }
        Ok(suite)
    }

    fn id(self, case: &str) -> String {
        use sha2::{Digest, Sha256};
        // Preserve existing unittest IDs. Framework names can include spaces, Unicode or paths.
        if self.name == "unittest"
            && !case.is_empty()
            && case.len() <= 123
            && case
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_-.:".contains(&b))
        {
            return format!("test:{case}");
        }
        format!("{}.case.{:x}", self.name, Sha256::digest(case.as_bytes()))
    }
}

struct Frozen(Vec<(Provider, Suite)>);

pub(crate) async fn install(
    registry: &mut ToolRegistry,
    sandbox: &Sandbox,
    providers: &[Provider],
) -> Result<String, String> {
    if !registry.contains("finish")
        || !registry.contains("bash")
        || registry.deps().completion.is_some()
    {
        return Err("check discovery requires bash and finish with no prior contract".into());
    }
    let mut names = std::collections::BTreeSet::new();
    for p in providers {
        if p.name.is_empty()
            || p.name.len() > 48
            || !p
                .name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
            || !names.insert(p.name)
        {
            return Err("duplicate or invalid check provider".into());
        }
    }
    let mut frozen = Vec::new();
    let mut checks = Vec::new();
    let mut notes = Vec::new();
    for &provider in providers {
        let name = provider.name;
        let baseline = provider.probe(sandbox).await?;
        if baseline.errors {
            return Err(format!("{name} discovery or execution raised errors"));
        }
        let start = checks.len();
        let mut failures = 0;
        for (id, status) in &baseline.cases {
            let source = match status {
                Status::Passed => Source::Regression,
                Status::Failed => {
                    failures += 1;
                    Source::ExplicitRequirement
                }
                Status::Unavailable => continue,
            };
            checks.push((provider.id(id), source));
        }
        let count = checks.len() - start;
        if count == 0 || baseline.files.is_empty() {
            return Err(format!(
                "no runnable {name} cases with source files discovered"
            ));
        }
        if !baseline.clean && failures == 0 {
            return Err(format!("{name} suite failed outside an identifiable test"));
        }
        notes.push(format!("{count} {name} cases ({failures} failing)"));
        checks.push((format!("{name}.suite"), Source::ExplicitRequirement));
        checks.push((format!("{name}.files"), Source::Regression));
        frozen.push((provider, baseline));
    }
    let mut deps = (**registry.deps()).clone();
    deps.completion = Some(Contract::new(checks, Frozen(frozen))?.into());
    registry.set_deps(deps.into());
    Ok(format!("Bee discovered {}. Finish requires green suites and every baseline case passing with unchanged test files.", notes.join(", ")))
}

#[async_trait::async_trait]
impl Verifier for Frozen {
    async fn verify(&self, sandbox: &Sandbox) -> Report {
        let mut report = Report {
            evidence: json!({"baseline":{}, "current":{}, "ids":{}}),
            ..Report::default()
        };
        for (provider, baseline) in &self.0 {
            let name = provider.name;
            report.evidence["baseline"][name] = json!(baseline);
            for case in baseline.cases.keys() {
                report.evidence["ids"][provider.id(case)] = json!(case);
            }
            let current = match provider.probe(sandbox).await {
                Ok(suite) => suite,
                Err(reason) => {
                    report.evidence["current"][name] = json!({"error":reason});
                    continue;
                }
            };
            for (id, status) in &current.cases {
                report.observations.insert(
                    provider.id(id),
                    match status {
                        Status::Passed => Observation::Passed,
                        Status::Failed => Observation::Failed,
                        Status::Unavailable => Observation::Unavailable,
                    },
                );
            }
            report.observations.insert(
                format!("{name}.suite"),
                if current.errors {
                    Observation::Unavailable
                } else if current.clean {
                    Observation::Passed
                } else {
                    Observation::Failed
                },
            );
            report.observations.insert(
                format!("{name}.files"),
                if baseline
                    .files
                    .iter()
                    .all(|(path, hash)| current.files.get(path) == Some(hash))
                {
                    Observation::Passed
                } else {
                    Observation::Conflict
                },
            );
            report.evidence["current"][name] = json!(current);
        }
        report
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::provider::ToolCall;
    use std::fs;

    const TEST: &str = "import unittest, app\nclass Case(unittest.TestCase):\n    def test_value(self):\n        if app.skip: self.skipTest('skip')\n        self.assertEqual(app.value, 1)\n";

    async fn decision(registry: &ToolRegistry, sandbox: &Sandbox) -> String {
        let result = registry
            .execute(
                &ToolCall {
                    id: "done".into(),
                    name: "finish".into(),
                    signature: None,
                    arguments: json!({"outcome":"completed","summary":"done"}),
                },
                sandbox,
            )
            .await;
        let data = result.data.unwrap();
        assert_eq!(result.terminal, data["decision"] == "accepted");
        data["decision"].as_str().unwrap().into()
    }

    #[tokio::test]
    async fn custom_providers_are_independent_and_installed_atomically() {
        let dir = tempfile::tempdir().unwrap();
        let mut sandbox = Sandbox::host(vec![]);
        sandbox.set_cwd(Some(dir.path().into()));
        let receipt =
            r#"{"cases":{"test / λ":"passed"},"files":{"test":"abc"},"clean":true,"errors":false}"#;
        let left = Provider {
            name: "left",
            command: "cat left.json",
        };
        let right = Provider {
            name: "right",
            command: "cat right.json",
        };
        let mut registry = ToolRegistry::new();
        registry.register("finish").unwrap();
        registry.register("bash").unwrap();
        fs::write(dir.path().join("left.json"), receipt).unwrap();
        let path = dir.path().join("right.json");
        fs::write(&path, "truncated").unwrap();
        assert!(install(&mut registry, &sandbox, &[left, right])
            .await
            .is_err());
        assert!(registry.deps().completion.is_none());
        fs::write(&path, receipt).unwrap();
        assert!(install(&mut registry, &sandbox, &[left, left])
            .await
            .is_err());
        install(&mut registry, &sandbox, &[left, right])
            .await
            .unwrap();
        assert_eq!(decision(&registry, &sandbox).await, "accepted");
        fs::write(&path, receipt.replace("passed", "failed")).unwrap();
        assert_eq!(decision(&registry, &sandbox).await, "review_required");
        fs::write(
            &path,
            receipt.replace("passed", "failed").replace("true", "false"),
        )
        .unwrap();
        assert_eq!(decision(&registry, &sandbox).await, "refused");
        fs::remove_file(path).unwrap();
        assert_eq!(decision(&registry, &sandbox).await, "review_required");
    }

    #[tokio::test]
    async fn freezes_cases_before_edits_and_rechecks_on_retry() {
        let dir = tempfile::tempdir().unwrap();
        let app = dir.path().join("app.py");
        let test = dir.path().join("test_app.py");
        let mut sandbox = Sandbox::host(vec![]);
        sandbox.set_cwd(Some(dir.path().into()));
        let mut registry = ToolRegistry::new();
        registry.register("finish").unwrap();
        assert!(
            install(&mut registry, &sandbox, &[Builtin::Unittest.provider()])
                .await
                .is_err()
        );
        registry.register("bash").unwrap();
        assert!(
            install(&mut registry, &sandbox, &[Builtin::Unittest.provider()])
                .await
                .unwrap_err()
                .contains("no runnable")
        );
        fs::write(&test, TEST).unwrap();
        assert!(
            install(&mut registry, &sandbox, &[Builtin::Unittest.provider()])
                .await
                .unwrap_err()
                .contains("raised errors")
        );
        fs::write(&app, "value=0\nskip=False").unwrap();
        let note = install(&mut registry, &sandbox, &[Builtin::Unittest.provider()])
            .await
            .unwrap();
        assert!(note.contains("1 failing"));
        assert_eq!(decision(&registry, &sandbox).await, "refused");
        fs::write(&app, "value=1\nskip=False").unwrap();
        assert_eq!(decision(&registry, &sandbox).await, "accepted");
        fs::write(&app, "value=1\nskip=True").unwrap();
        assert_eq!(decision(&registry, &sandbox).await, "review_required");
        fs::write(&app, "value=1\nskip=False").unwrap();
        fs::write(
            &test,
            TEST.replace("self.assertEqual(app.value, 1)", "pass"),
        )
        .unwrap();
        assert_eq!(decision(&registry, &sandbox).await, "review_required");
        fs::remove_file(&test).unwrap();
        assert!(
            install(&mut registry, &sandbox, &[Builtin::Unittest.provider()])
                .await
                .is_err()
        );
        assert_eq!(decision(&registry, &sandbox).await, "review_required");
    }
}
