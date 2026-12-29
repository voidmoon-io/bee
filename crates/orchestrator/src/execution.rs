//! In-process command and effect boundary. Delivery receipts describe adapter attempts.
//! The durable journal alone determines whether an operation may be replayed.
use crate::conversation::{
    Conversation, EventStream, Model, ModelError, StreamEvent, ToolCall, ToolChoice, ToolSchema,
    Turn, Usage,
};
use crate::spend::{Account, Pricing, SpendCap};
use futures_util::StreamExt;
use std::{
    future::Future,
    path::PathBuf,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex,
    },
    time::Instant,
};
use tokio::sync::broadcast;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Command {
    Human,
    Resume,
    Workflow(i64),
    Stages,
    Publish,
    Poll,
    Steer,
    Cancel,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Purpose {
    Conversation,
    Compaction,
    ProgressJudge,
    Secondary,
    Inference,
    Diagnostic,
    Flush,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Operation {
    Input(Command),
    Enforcement(crate::hooks::StepEventKind),
    Child(crate::children::Child),
    Turn(TurnPhase),
    Script {
        resume: bool,
    },
    Model {
        purpose: Purpose,
        model: String,
        streaming: bool,
    },
    Tool {
        id: String,
        name: String,
    },
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Status {
    Requested,
    Completed(Option<Usage>),
    Failed,
    Refused,
    Interrupted,
    Waiting,
    Uncertain,
}
#[derive(Clone, Debug)]
pub struct Receipt {
    pub workspace: Option<Arc<std::path::Path>>,
    pub source: Arc<str>,
    pub request: Option<Arc<str>>,
    pub run: u64,
    pub sequence: u64,
    pub operation: u64,
    pub parent: Option<u64>,
    pub effect: Operation,
    pub status: Status,
}
#[derive(Clone, Debug)]
pub struct Ingress(broadcast::Sender<Receipt>);
impl Default for Ingress {
    fn default() -> Self {
        Self(broadcast::channel(256).0)
    }
}
impl Ingress {
    pub fn subscribe(&self) -> broadcast::Receiver<Receipt> {
        self.0.subscribe()
    }
    pub async fn bind<T>(&self, f: impl Future<Output = T>) -> T {
        BUS.scope(self.clone(), f).await
    }
}
tokio::task_local! {
 static BUS:Ingress;
 static CURRENT:Context;
}
static NEXT: AtomicU64 = AtomicU64::new(1);
fn id() -> u64 {
    NEXT.fetch_add(1, Ordering::Relaxed)
}
#[derive(Clone)]
struct Context {
    #[cfg(feature = "sqlite")]
    stage: Option<crate::journal::StageEffects>,
    ingress: Option<Ingress>,
    workspace: Option<Arc<std::path::Path>>,
    source: Arc<str>,
    request: Option<Arc<str>>,
    run: u64,
    sequence: Arc<Mutex<u64>>,
    parent: Option<u64>,
    deadline: Option<Instant>,
    accounts: Vec<Arc<dyn Account>>,
}
impl Context {
    fn root(source: Arc<str>) -> Self {
        Self {
            #[cfg(feature = "sqlite")]
            stage: None,
            ingress: BUS.try_with(Clone::clone).ok(),
            workspace: None,
            source,
            request: None,
            run: id(),
            sequence: Default::default(),
            parent: None,
            deadline: None,
            accounts: Vec::new(),
        }
    }
    fn current() -> Self {
        CURRENT
            .try_with(Clone::clone)
            .unwrap_or_else(|_| Self::root("host".into()))
    }
}
pub struct Submission {
    pub command: Command,
    pub source: String,
    pub request: Option<String>,
    pub workspace: Option<PathBuf>,
    pub deadline: Option<Instant>,
    accounts: Vec<Arc<dyn Account>>,
}
impl Submission {
    pub fn new(command: Command, source: impl Into<String>) -> Self {
        Self {
            command,
            source: source.into(),
            request: None,
            workspace: None,
            deadline: None,
            accounts: Vec::new(),
        }
    }
    pub fn track<P: Pricing>(&mut self, cap: Option<SpendCap<P>>) {
        if let Some(c) = cap {
            self.accounts.push(Arc::new(c));
        }
    }
    pub async fn run<T, O: Into<Outcome>>(
        self,
        f: impl Future<Output = T>,
        classify: impl FnOnce(&T) -> O,
    ) -> T {
        let mut ctx = Context::current();
        ctx.source = self.source.into();
        if let Some(root) = self.workspace {
            ctx.workspace = Some(root.into())
        }
        if let Some(request) = self.request {
            ctx.request = Some(request.into())
        }
        if let Some(at) = self.deadline {
            ctx.deadline = Some(ctx.deadline.map_or(at, |old| old.min(at)))
        }
        ctx.accounts.extend(self.accounts);
        Attempt::new(ctx, Operation::Input(self.command))
            .run(f, classify)
            .await
    }
}
struct Attempt {
    ctx: Context,
    op: u64,
    effect: Operation,
    open: bool,
}
impl Attempt {
    fn new(ctx: Context, effect: Operation) -> Self {
        let a = Self {
            ctx,
            op: id(),
            effect,
            open: true,
        };
        a.emit(Status::Requested);
        a
    }
    fn child(&self) -> Context {
        let mut c = self.ctx.clone();
        c.parent = Some(self.op);
        c
    }
    fn emit(&self, status: Status) {
        let c = &self.ctx;
        if let Some(bus) = &c.ingress {
            let mut seq = c.sequence.lock().unwrap_or_else(|e| e.into_inner());
            *seq += 1;
            let _ = bus.0.send(Receipt {
                workspace: c.workspace.clone(),
                source: c.source.clone(),
                request: c.request.clone(),
                run: c.run,
                sequence: *seq,
                operation: self.op,
                parent: c.parent,
                effect: self.effect.clone(),
                status,
            });
        }
    }
    fn close(&mut self, status: Status) {
        if self.open {
            self.open = false;
            if let (Operation::Model { model, .. }, Status::Completed(Some(u))) =
                (&self.effect, &status)
            {
                let mut seen = Default::default();
                for cap in &self.ctx.accounts {
                    cap.charge(model, u, &mut seen);
                }
            }
            self.emit(status)
        }
    }
    async fn run<T, O: Into<Outcome>>(
        mut self,
        f: impl Future<Output = T>,
        classify: impl FnOnce(&T) -> O,
    ) -> T {
        let value = CURRENT.scope(self.child(), f).await;
        self.close(match classify(&value).into() {
            Outcome::Completed => Status::Completed(None),
            Outcome::Failed => Status::Failed,
            Outcome::Refused => Status::Refused,
            Outcome::Waiting => Status::Waiting,
            Outcome::Interrupted => Status::Interrupted,
            Outcome::Uncertain => Status::Uncertain,
        });
        value
    }
    fn model(purpose: Purpose, model: &dyn Model, streaming: bool) -> Result<Self, ModelError> {
        let mut a = Self::new(
            Context::current(),
            Operation::Model {
                purpose,
                model: model.id().into(),
                streaming,
            },
        );
        if let Some(reason) = a.ctx.accounts.iter().find_map(|cap| cap.blocked()) {
            a.close(Status::Refused);
            return Err(ModelError::Request(reason));
        }
        if a.ctx.deadline.is_some_and(|d| Instant::now() >= d) {
            a.close(Status::Refused);
            return Err(ModelError::Request("episode deadline exceeded".into()));
        }
        Ok(a)
    }
}
impl Drop for Attempt {
    fn drop(&mut self) {
        self.close(Status::Interrupted)
    }
}

/// Classify the adapter reply before any retry decision. A missing outcome
/// must be reconciled by the durable owner.
pub enum Outcome {
    Waiting,
    Interrupted,
    Completed,
    Failed,
    Refused,
    Uncertain,
}
impl From<bool> for Outcome {
    fn from(ok: bool) -> Self {
        if ok {
            Self::Completed
        } else {
            Self::Failed
        }
    }
}
pub(crate) async fn enforce(
    kind: crate::hooks::StepEventKind,
    task: impl Future<Output = crate::hooks::Dispatch>,
) -> crate::hooks::Dispatch {
    Attempt::new(Context::current(), Operation::Enforcement(kind))
        .run(task, |decision| {
            if decision.terminate.is_some() || decision.deny.is_some() {
                Outcome::Refused
            } else {
                Outcome::Completed
            }
        })
        .await
}
pub async fn tool<T>(
    call: &ToolCall,
    execute: impl Future<Output = T>,
    classify: impl FnOnce(&T) -> Outcome,
) -> T {
    let attempt = Attempt::new(
        Context::current(),
        Operation::Tool {
            id: call.id.clone(),
            name: call.name.clone(),
        },
    );
    attempt.run(execute, classify).await
}
pub async fn complete(
    purpose: Purpose,
    model: &dyn Model,
    conversation: &Conversation,
    schemas: &[ToolSchema],
    choice: Option<&ToolChoice>,
) -> Result<Turn, ModelError> {
    let mut a = Attempt::model(purpose, model, false)?;
    #[cfg(feature = "sqlite")]
    let claim = stage_effects()
        .map(|r| {
            r.model(model.id(), &(conversation, schemas, choice))
                .map(|id| (r, id))
        })
        .transpose()?;
    let result = CURRENT
        .scope(a.child(), async {
            match choice {
                Some(c) => {
                    model
                        .complete_with_choice(conversation, schemas, Some(c))
                        .await
                }
                None => model.complete(conversation, schemas).await,
            }
        })
        .await;
    #[cfg(feature = "sqlite")]
    if let Some((r, id)) = claim {
        r.model_result(id, result.as_ref().ok())?;
    }
    a.close(match &result {
        Ok(t) => Status::Completed(t.usage),
        Err(_) => Status::Failed,
    });
    result
}
pub async fn stream(
    model: &dyn Model,
    conversation: &Conversation,
    schemas: &[ToolSchema],
) -> Result<EventStream, ModelError> {
    let mut a = Attempt::model(Purpose::Conversation, model, true)?;
    #[cfg(feature = "sqlite")]
    let mut claim = stage_effects()
        .map(|r| {
            r.model(model.id(), &(conversation, schemas))
                .map(|id| (r, id))
        })
        .transpose()?;
    let stream = match CURRENT
        .scope(a.child(), model.stream(conversation, schemas))
        .await
    {
        Ok(s) => s,
        Err(e) => {
            #[cfg(feature = "sqlite")]
            if let Some((r, id)) = claim {
                r.model_result(id, None)?;
            }
            a.close(Status::Failed);
            return Err(e);
        }
    };
    Ok(Box::pin(stream.map(move |item| {
        match &item {
            Ok(StreamEvent::Done(t)) => {
                #[cfg(feature = "sqlite")]
                if let Some((r, id)) = claim.take() {
                    r.model_result(id, Some(t))?;
                }
                a.close(Status::Completed(t.usage));
            }
            Err(_) => {
                #[cfg(feature = "sqlite")]
                if let Some((r, id)) = claim.take() {
                    r.model_result(id, None)?;
                }
                a.close(Status::Failed);
            }
            _ => {}
        }
        item
    })))
}
/// Capture the caller before crossing a Tokio task boundary.
pub fn inherit<T>(f: impl Future<Output = T>) -> impl Future<Output = T> {
    CURRENT.scope(Context::current(), f)
}
/// Attach a local cap to the execution that polls this future.
pub async fn metered<T, P: Pricing>(cap: Option<SpendCap<P>>, f: impl Future<Output = T>) -> T {
    let mut ctx = Context::current();
    if let Some(c) = cap {
        ctx.accounts.push(Arc::new(c))
    }
    CURRENT.scope(ctx, f).await
}

/// Each handler invocation is a scope for the adapter attempts it issues.
/// A completed handler has returned a control event, including a terminal stop.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TurnPhase {
    Model(u32),
    Reply,
    Tools(usize),
    Finalize,
}
impl<T> From<&crate::engine::Effect<T>> for TurnPhase {
    fn from(effect: &crate::engine::Effect<T>) -> Self {
        use crate::engine::Effect;
        match effect {
            Effect::Model { index } => Self::Model(*index),
            Effect::Reply(_) => Self::Reply,
            Effect::Tools { next, .. } => Self::Tools(*next),
            Effect::Finalize(_) => Self::Finalize,
        }
    }
}
#[doc(hidden)]
pub async fn interpret<T>(phase: TurnPhase, handler: impl Future<Output = T>) -> T {
    Attempt::new(Context::current(), Operation::Turn(phase))
        .run(handler, |_| true)
        .await
}

/// The child inherits the caller's submission, charge accounts and causal ID.
pub async fn child<T>(
    key: crate::children::Child,
    f: impl Future<Output = T>,
    classify: impl FnOnce(&T) -> Outcome,
) -> T {
    Attempt::new(Context::current(), Operation::Child(key))
        .run(f, classify)
        .await
}

/// One sandboxed evaluation. The owner of the checkpoint decides whether
/// the script can resume. Receipts never include source, snapshots or values.
pub async fn script(
    request: &bee_script::Request,
    worker: impl Future<Output = Result<bee_script::Response, String>>,
) -> Result<bee_script::Response, String> {
    use bee_script::Response;
    let mut attempt = Attempt::new(
        Context::current(),
        Operation::Script {
            resume: matches!(request, bee_script::Request::Resume { .. }),
        },
    );
    if attempt
        .ctx
        .deadline
        .is_some_and(|deadline| Instant::now() >= deadline)
    {
        attempt.close(Status::Refused);
        return Err("script deadline exceeded".into());
    }
    attempt
        .run(worker, |result| match result {
            Ok(Response::Complete { .. }) => Outcome::Completed,
            Ok(Response::Call { .. } | Response::Batch { .. }) => Outcome::Waiting,
            Ok(Response::Error { .. }) | Err(_) => Outcome::Failed,
        })
        .await
}

#[cfg(feature = "sqlite")]
pub async fn with_stage_effects<T>(
    tools: crate::journal::StageEffects,
    f: impl Future<Output = T>,
) -> T {
    // Cancellation drops the parent while nested task contexts may still exist.
    struct Guard(crate::journal::StageEffects);
    impl Drop for Guard {
        fn drop(&mut self) {
            self.0.close();
        }
    }
    let _guard = Guard(tools.clone());
    let mut ctx = Context::current();
    ctx.stage = Some(tools);
    CURRENT.scope(ctx, f).await
}

#[cfg(feature = "sqlite")]
pub fn stage_effects() -> Option<crate::journal::StageEffects> {
    CURRENT.try_with(|c| c.stage.clone()).ok().flatten()
}
