use super::{Args, Path, PathBuf};
use bee::workflow::{service::JournalChanges, WorkflowStore};
use bee::{
    orchestration::Progress,
    workflow::program::{Application, Input, Page, Program},
};
use bee_orchestrator::journal::Delivery;
use serde_json::json;
use std::io::Read;
use std::num::NonZeroUsize;

#[derive(Args, Debug)]
pub struct Dispatch {
    #[command(flatten)]
    pub executor: Executor,
    #[command(flatten)]
    pub input: Source,
}

#[derive(Args, Debug)]
pub struct Submit {
    /// Private state directory of an installed external program.
    #[arg(long)]
    pub state_dir: PathBuf,
    #[command(flatten)]
    pub input: Source,
}

#[derive(Args, Debug)]
pub struct Source {
    /// Read one pushed event as JSON on stdin, with this trusted source.
    #[arg(long, conflicts_with = "poll")]
    pub push: Option<String>,
    /// Read one JSON poll page on stdin and commit its cursor atomically.
    #[arg(long)]
    pub poll: Option<String>,
}

#[derive(Args, Debug)]
pub struct Executor {
    /// Trusted subscription TOML. Scripts receive only the named tools.
    pub program: PathBuf,
    /// Private state directory shared by successive invocations.
    #[arg(long)]
    pub state_dir: PathBuf,
    /// Explicitly allow unconfined host execution.
    #[arg(long, required_unless_present = "policy", conflicts_with = "policy")]
    pub host: bool,
    /// Enforce a trusted Linux BPF policy with CPU, memory and process limits.
    #[arg(long, required_unless_present = "host")]
    pub policy: Option<PathBuf>,
    /// Wall-clock budget per enforced activation (default 300 seconds).
    #[arg(long, conflicts_with = "host", requires = "policy", value_parser = clap::value_parser!(u32).range(1..))]
    pub activation_timeout_secs: Option<u32>,
    /// Operator tool ceiling, independent of the script's tool list.
    #[arg(long, value_delimiter = ',')]
    pub tools: Vec<String>,
}

pub(super) fn bounded(reader: impl Read) -> Result<String, String> {
    const LIMIT: u64 = 1024 * 1024;
    let mut body = String::new();
    reader
        .take(LIMIT + 1)
        .read_to_string(&mut body)
        .map_err(|e| e.to_string())?;
    if body.len() as u64 > LIMIT {
        return Err("workflow input exceeds 1 MiB".into());
    }
    Ok(body)
}

pub(crate) fn read_program(path: &Path) -> Result<Program, String> {
    let body = bounded(std::fs::File::open(path).map_err(|e| format!("{}: {e}", path.display()))?)?;
    toml::from_str(&body).map_err(|e| format!("{}: {e}", path.display()))
}

impl Source {
    pub fn read(self) -> Result<Option<Delivery>, String> {
        if let Some(source) = self.push {
            let input: Input =
                serde_json::from_str(&bounded(std::io::stdin())?).map_err(|e| e.to_string())?;
            Ok(Some(Delivery::Event(input.push(source))))
        } else if let Some(source) = self.poll {
            let input: Page =
                serde_json::from_str(&bounded(std::io::stdin())?).map_err(|e| e.to_string())?;
            Ok(Some(input.delivery(source)))
        } else {
            Ok(None)
        }
    }
}

impl Submit {
    pub fn run(self) -> Result<(), String> {
        let delivery = self
            .input
            .read()?
            .ok_or("submit requires --push or --poll")?;
        let path = self.state_dir.join(".events/journal.sqlite3");
        let ids = WorkflowStore::control(&path, false, |db| db.submit(delivery))
            .map_err(|e| e.to_string())?;
        println!("{}", json!({"admitted":ids}));
        Ok(())
    }
}

#[derive(Args, Debug)]
pub struct Serve {
    #[command(flatten)]
    pub executor: Executor,
    /// Maximum simultaneous workflow activations.
    #[arg(long, default_value = "4", value_parser = capacity)]
    jobs: NonZeroUsize,
    /// Maximum simultaneous activations sharing a subscription name.
    #[arg(long, default_value = "1", value_parser = capacity)]
    per_workflow: NonZeroUsize,
}

fn capacity(value: &str) -> Result<NonZeroUsize, String> {
    value
        .parse::<NonZeroUsize>()
        .ok()
        .filter(|v| v.get() <= 16)
        .ok_or_else(|| "expected a limit from 1 to 16".into())
}

impl Executor {
    fn open(self) -> Result<Application, String> {
        let program = read_program(&self.program)?;
        let policy = match self.policy {
            Some(path) => Some(
                bee_core::Policy::from_toml(&bounded(
                    std::fs::File::open(&path).map_err(|e| format!("{}: {e}", path.display()))?,
                )?)
                .map_err(|e| e.to_string())?,
            ),
            None if self.host => {
                eprintln!("bee workflow: HOST MODE — no kernel scope is in effect");
                None
            }
            None => return Err("select --policy or --host".into()),
        };
        Application::dispatch(
            self.state_dir,
            program,
            self.tools,
            policy,
            self.activation_timeout_secs.unwrap_or(300),
        )
    }
}

impl Dispatch {
    pub async fn run(self) -> Result<(), String> {
        dispatch(&self.executor.open()?, self.input).await
    }
}

impl Serve {
    pub async fn run(self) -> Result<(), String> {
        let path = self.executor.state_dir.join(".events/journal.sqlite3");
        let mut app = self.executor.open()?;
        app.runtime = app.runtime.with_max_running(self.jobs);
        use tokio::signal::unix::{signal, SignalKind};
        let mut interrupt = signal(SignalKind::interrupt()).map_err(|e| e.to_string())?;
        let mut terminate = signal(SignalKind::terminate()).map_err(|e| e.to_string())?;
        let changes = JournalChanges::new(&path);
        println!("{}", json!({"status":"ready","pid":std::process::id()}));
        app.serve(self.per_workflow, changes, async {
            tokio::select! {_=interrupt.recv()=>(),_=terminate.recv()=>()}
        })
        .await
    }
}

async fn dispatch(app: &Application, input: Source) -> Result<(), String> {
    let ids = if let Some(delivery) = input.read()? {
        app.runtime
            .deliver(delivery)
            .await
            .map_err(|e| e.to_string())?
    } else {
        vec![]
    };
    let mut runs = Vec::new();
    let result = app
        .dispatch_ready(|id, progress| {
            runs.push(match progress {
                Progress::Paused => json!({"run":id,"status":"paused"}),
                Progress::Complete(value) => {
                    json!({"run":id,"status":"completed","value":value})
                }
                Progress::Waiting { topic, call_id } => {
                    json!({"run":id,"status":"waiting","topic":topic,"call_id":call_id})
                }
                Progress::Sleeping { unix } => {
                    json!({"run":id,"status":"sleeping","unix":unix})
                }
            });
        })
        .await;
    println!("{}", json!({"admitted":ids,"runs":runs}));
    result
}
