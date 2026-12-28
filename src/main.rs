//! `bee` — the bee application and its sole host executable (ADR-0002). It adds no enforcement
//! logic of its own: every command here assembles `bee-core` + `bee-userspace` and gets out of the
//! way (constitution Principle V). See `contracts/cli.md` for the command surface + exit codes.
//!
//! The command tree grows over the consolidation (`.scratch/application-consolidation/`): `check`,
//! `validate`, and `exec` live here today; `run`, `repl`, and `metrics` arrive with the later
//! issues. Bare `bee` prints help — starting a session is always something the operator asked for.

mod app;

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use bee_core::Policy;
use bee_userspace::{spawn, EnforcementPlan, Engine, EngineError, SandboxBackend, SystemResolver};
use clap::{Parser, Subcommand};

fn resolve_exec_parent_cgroup(explicit: Option<&str>) -> String {
    if let Some(p) = explicit {
        return p.to_string();
    }
    #[cfg(target_os = "linux")]
    {
        bee_userspace::cgroup::resolve_default_parent()
            .to_string_lossy()
            .into_owned()
    }
    #[cfg(not(target_os = "linux"))]
    {
        "/sys/fs/cgroup/bee".to_string()
    }
}

// Monty enforces each Python worker's memory limit through this allocator.
#[cfg(feature = "legacy-python")]
#[global_allocator]
static PYTHON_ALLOCATOR: monty_alloc::LimitedAllocator = monty_alloc::LimitedAllocator;

// Exit codes (contracts/cli.md).
const EX_POLICY: u8 = 64;
const EX_UNSUPPORTED: u8 = 65;
const EX_PRIVILEGED: u8 = 66;
const EX_INTERNAL: u8 = 70;

#[derive(Parser)]
#[command(
    name = "bee",
    version,
    about = "eBPF-enforced sandbox harness for coding agents",
    // Bare `bee` prints help rather than defaulting into a command: starting a session is always
    // something the operator asked for (ADR-0002).
    arg_required_else_help = true
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run a headless harness session: one agent episode, a batch of them, or a concurrent batch.
    // Boxed because the session commands carry a far larger argument set than the diagnostics, and
    // an unboxed variant would make every `Cmd` the size of the biggest one.
    #[command(after_long_help = app::run::EXIT_CODES)]
    Run(Box<app::run::RunArgs>),
    /// Chat interactively with a sandboxed coding agent in the full-screen TUI. Needs a terminal;
    /// use `bee run` for headless sessions and `bee acp` for editor clients.
    Repl(Box<app::repl::ReplArgs>),
    /// Serve the Agent Client Protocol on stdin/stdout, so an ACP client (t3code, Zed) can run bee
    /// sessions — each in its own kernel scope.
    #[cfg(feature = "acp")]
    Acp(Box<app::acp::AcpArgs>),
    /// Report on recorded LLM usage, cost, and latency.
    Metrics(app::metrics::MetricsArgs),
    /// Inspect, export, or purge local scrubbed refusal telemetry and test-score prompts locally.
    #[command(subcommand_required = true)]
    Telemetry(app::telemetry::TelemetryArgs),
    /// Show prepaid API credit balances, burn pace, and spend-down recommendations.
    Credits(app::credits::CreditsArgs),
    /// Read the project's finding ledger, and adjudicate what is in it.
    ///
    /// Adjudication lives here, on the operator's side of the boundary, rather than in the agent's
    /// tool surface: a verdict is only worth anything because a person formed it (016 FR-020).
    #[cfg(feature = "findings")]
    Findings(app::findings::FindingsArgs),
    /// Run the built-in source audit workflow (pin → collect → triage → prove → cold review)
    /// and write `audit-report.md`, `audit-report.json`, and `audit.sarif`.
    ///
    /// `bee audit report` renders the same reports from the existing finding ledger only.
    #[cfg(feature = "findings")]
    Audit(Box<app::audit::AuditArgs>),
    /// Inspect, diff, roll back, and promote reversible runtime harness-state revisions (MOON-353).
    #[command(subcommand_required = true)]
    Harness(app::harness::HarnessArgs),
    /// Work with recorded HTTP traffic: export it as HAR (019-http-intercept).
    #[cfg(feature = "intercept")]
    #[command(subcommand_required = true)]
    Http(app::http::HttpArgs),
    /// Deploy, monitor, export detection rules for, and retire purple-team honeytokens.
    #[cfg(feature = "purple")]
    #[command(subcommand_required = true)]
    Honey(app::honey::HoneyArgs),
    /// Sign in to, sign out of, and list remote MCP servers (OAuth 2.1). Sign-in is always the
    /// operator's action: a session only uses credentials stored here.
    #[cfg(feature = "mcp")]
    #[command(subcommand_required = true)]
    Mcp(app::mcp::McpArgs),
    /// Credentials for the GitHub and Linear tools: show the GitHub source, save a Linear API key.
    Auth(app::auth::AuthArgs),
    /// Triage the inbox the agent `feedback` tool writes: list entries, mark them filed or dismissed.
    #[command(subcommand_required = true)]
    Feedback(app::feedback::FeedbackArgs),
    /// Plugins (script or subprocess tools in tool.toml): list, validate, test, remove, approve,
    /// and review agent-written candidates.
    #[command(subcommand_required = true)]
    Plugin(app::plugin::PluginArgs),
    /// Operator-side bootstrapper for SHA-256-pinned Blood CLI tools (bgrep, bfd, bdu, bjq, bawk).
    #[command(subcommand_required = true)]
    Tools(app::tools::ToolsArgs),
    /// Operator-side setup, status, and sandbox policy generator for Zword (`zword-mcp`).
    #[command(subcommand_required = true)]
    Zword(app::zword::ZwordArgs),
    /// Evaluate deterministic cron & event triggers (zero-LLM Monty probes waking agents on trigger).
    #[command(subcommand_required = true)]
    Trigger(app::trigger::TriggerArgs),
    /// Validate and run declarative typed multi-stage workflows over deterministic stages and
    /// attenuated subagents (MOON-351).
    #[command(subcommand_required = true)]
    Workflow(app::workflow::WorkflowArgs),
    /// Run a declarative `$5`-capped offline self-improvement cycle: mine dev artifacts, propose
    /// one reversible candidate edit, evaluate paired on frozen holdout, and emit a gate report
    /// (MOON-355; never auto-promotes).
    Refine(Box<app::refine::RefineArgs>),
    /// Replay recorded visualizations from transcripts or export visual scripts (ANSI / HTML / SVG).
    #[command(subcommand_required = true)]
    Viz(app::viz::VizArgs),
    /// Print sandbox backend & kernel support diagnostics and exit (never attaches).
    Check {
        /// Check a specific backend (`ebpf`, `landlock`, `seatbelt`, `host`). Default reports all
        /// backends and exits 0 iff eBPF-LSM is supported.
        #[arg(long, value_name = "BACKEND")]
        sandbox: Option<SandboxBackend>,
    },
    /// Run deterministic environment, config, policy, and provider diagnostics, optionally asking
    /// a configured LLM (`--ask`) for tailored troubleshooting guidance.
    Doctor(Box<app::doctor::DoctorArgs>),
    /// Initialize `~/.config/bee/` with sane, open-leaning starter config, provider, and policy files.
    Init(Box<app::init::InitArgs>),
    /// Compile-check a policy, trigger, or multi-stage workflow, or check attenuation against a parent ceiling.
    Validate {
        /// Policy TOML to compile-check (or parent ceiling when combined with `--workflow`).
        #[arg(long, conflicts_with = "trigger")]
        policy: Option<PathBuf>,
        /// Trigger workflow TOML to validate (cron/event, Monty syntax, probe & action policies).
        #[arg(long, conflicts_with_all = ["policy", "workflow"])]
        trigger: Option<PathBuf>,
        /// Declarative multi-stage workflow TOML (or directory containing `workflow.toml`) to validate.
        #[arg(long, conflicts_with = "trigger")]
        workflow: Option<PathBuf>,
        /// If given, verify `--policy` (or every policy in `--trigger`/`--workflow`) is a subset of this parent policy.
        #[arg(long)]
        parent: Option<PathBuf>,
    },
    /// Run one host command inside a scope — a diagnostic for exercising a policy against a single
    /// process, with no agent involved. The primary journeys are `bee run` and `bee repl`.
    Exec {
        #[arg(long)]
        policy: Option<PathBuf>,
        /// Parent policy to attenuate against (subagent mode): the effective policy is
        /// `parent.derive(policy)`. Refuses to run if `policy` exceeds `parent` (FR-005).
        #[arg(long)]
        parent: Option<PathBuf>,
        /// Override the policy's `mode` (enforce|observe). Defaults to the policy file's mode.
        #[arg(long)]
        mode: Option<String>,
        /// Sandbox enforcement backend: `ebpf` (default), `landlock`, `seatbelt`, or `host`.
        /// Never silently downgrades if the requested backend is unavailable.
        #[arg(long, value_name = "BACKEND", default_value = "ebpf")]
        sandbox: SandboxBackend,
        /// Parent cgroup v2 directory for the scope (defaults to `BEE_PARENT_CGROUP`,
        /// `/sys/fs/cgroup/bee`, or a delegated container/slice subtree).
        #[arg(long)]
        parent_cgroup: Option<String>,
        /// Test-only (ADR 0005): run inside a Wire BPF-LSM scope (`FLAG_WIRE_SCOPE`) permitting
        /// `AF_PACKET` bind/sendmsg strictly on these interface indexes. Never in shipping builds.
        #[cfg(feature = "vm-test")]
        #[arg(long = "wire-ifindex", hide = true)]
        wire_ifindex: Vec<u32>,
        /// Test-only (ADR 0005): permitted raw-IP destination CIDRs (`WIRE_NET`) for a Wire
        /// BPF-LSM scope (e.g. `10.9.0.0/24`, `fd00:9::/64`). Never in shipping builds.
        #[cfg(feature = "vm-test")]
        #[arg(long = "wire-net", hide = true)]
        wire_net: Vec<String>,
        /// Command and args after `--`.
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },
    /// Internal: run a ripgrep-library search and print `path:line:text`. The `search` tool execs
    /// this subcommand through the sandbox so the search runs *inside the scope* — every file it
    /// opens is mediated by the LSM. Hidden: it is not an operator-facing command, only the seam the
    /// tool uses to keep the library search under enforcement.
    #[command(hide = true)]
    SearchWorker(bee::search::SearchArgs),
    /// Internal: serve one `read_file` / `edit_file` request (JSON on stdin) inside the scope. Same
    /// seam as `search-worker`: every open is mediated by the LSM, never done by the harness.
    #[command(hide = true)]
    FileWorker,
    /// Internal: serve one `web_fetch` request (JSON on stdin) inside the scope so the kernel
    /// network policy mediates every socket opened by the fetch.
    #[cfg(feature = "fetch")]
    #[command(hide = true)]
    FetchWorker,
    /// Internal: run a batch of GitHub/Linear API calls (JSON on stdin, credential included) inside
    /// the scope, so the kernel network policy mediates every socket and no other child sees the token.
    #[command(hide = true)]
    ForgeWorker,
    /// Internal: run one `git push` or `git fetch` for `git_push` / `git_fetch`, with the token on
    /// stdin and handed to git only through an askpass reading an inherited pipe.
    #[command(hide = true)]
    GitPushWorker,
    /// Internal: run a structural (tree-sitter) search and print `path:line:text`. Same seam as
    /// `search-worker` and for the same reason — the `ast_grep` tool execs this through the sandbox
    /// so the parse runs *inside the scope*, with every file it opens mediated by the LSM.
    #[cfg(feature = "astgrep")]
    #[command(hide = true)]
    AstgrepWorker(bee::astgrep::AstGrepArgs),
    /// Internal: read repository history and print one commit per line. Same seam again — the
    /// `git_log` tool execs this through the sandbox, so the object files and packs `gix` opens are
    /// mediated by the LSM rather than read from the harness.
    #[cfg(feature = "gitlog")]
    #[command(hide = true)]
    GitlogWorker(bee::gitlog::GitLogArgs),
    #[cfg(feature = "source")]
    #[command(hide = true)]
    SourceWorker(bee::source::WorkerArgs),
    /// Bounded Python interpreter for visual scripts and legacy codemode (internal, deprecated for codemode).
    #[cfg(feature = "legacy-python")]
    #[command(hide = true)]
    PythonWorker {
        #[arg(long)]
        parent: u32,
    },
    /// Bounded TypeScript / JavaScript interpreter (PsychoScript) for codemode (internal).
    #[command(hide = true)]
    PsychoscriptWorker {
        #[arg(long)]
        parent: u32,
    },
    /// Confined pure-Rust virtual Bash sandbox (`bashkit` + `bee-data` builtins, internal).
    #[cfg(feature = "vbash")]
    #[command(hide = true)]
    BashkitWorker {
        #[arg(long)]
        parent: u32,
        #[arg(long, default_value_t = false)]
        rpc: bool,
    },
    /// Internal: read a scanner's SARIF report and print normalised findings as JSONL.
    ///
    /// The second child of the scanner pipeline, and the reason there are two: the report is
    /// megabytes of mostly rule catalogue (research R4), so it is written to a file rather than
    /// piped — and reading that file in the *harness* would open a path inside the sandbox, which
    /// Constitution III forbids. So the normaliser is itself a scope-joined child.
    #[cfg(feature = "scanners")]
    #[command(hide = true)]
    SarifWorker(bee::sarif::SarifArgs),
    /// Internal: the session's HTTP(S) interception proxy (019-http-intercept).
    ///
    /// Spawned once per session by the harness into its own kernel scope — the *proxy scope* —
    /// with the harness-bound listening socket as fd 3 and the control channel on stdio. Hidden for
    /// the same reason as the other workers: it is a seam, not an operator command.
    #[cfg(feature = "intercept")]
    #[command(hide = true)]
    ProxyWorker {
        #[arg(long)]
        session: String,
    },
    /// Internal: the process that owns a Wire lab's namespaces (ADR 0005). Spawned by a lab;
    /// not run by hand.
    #[cfg(all(feature = "wire", target_os = "linux"))]
    #[command(hide = true)]
    LabHolder {
        #[arg(long)]
        profile: String,
    },
    /// Internal: confined Wire raw-socket worker (ADR 0005). Spawned inside the lab's user and
    /// network namespaces; not run by hand.
    #[cfg(all(feature = "wire", target_os = "linux"))]
    #[command(hide = true)]
    WireWorker {
        #[arg(long)]
        session: String,
        #[arg(long)]
        netns_ino: u64,
        #[arg(long)]
        iface: String,
    },
    /// Internal: typed, zero-shell Wire lab guest agent (ADR 0005 Decision 6). Runs inside a
    /// disposable QEMU lab VM listening on a virtio-serial or Unix socket; not run by hand.
    #[cfg(all(feature = "wire", target_os = "linux"))]
    #[command(hide = true)]
    WireGuestAgent {
        #[arg(long)]
        socket: PathBuf,
        #[arg(long, default_value = "eth0")]
        iface: String,
    },
    /// Internal: confined telemetry query worker (MOON-361).
    ///
    /// Spawned once per SIEM-enabled session into its own kernel scope (egress only to configured
    /// telemetry backends, zero FS writes, reduced reads), holding backend credentials exclusively
    /// via its private stdin init handshake.
    #[cfg(feature = "purple")]
    #[command(hide = true)]
    SiemWorker,
    /// Test-only (026 T003): a scripted ACP agent standing in for an external harness. Never in a
    /// shipping build.
    #[cfg(all(feature = "acp", any(feature = "test-support", feature = "vm-test")))]
    #[command(hide = true)]
    AcpFakeHarness,
}

fn main() -> ExitCode {
    // git runs `$GIT_ASKPASS "<prompt>"` for `git_push`; answer before argument parsing.
    if std::env::var_os(bee::forge::push::ASKPASS_MODE_ENV).is_some() {
        let args: Vec<String> = std::env::args().collect();
        if args.len() == 2 {
            return ExitCode::from(bee::forge::push::askpass_main(&args[1]));
        }
    }
    // Before anything can replace it: every later worker spawn is checked against this file.
    bee::binary::pin();
    match Cli::parse().cmd {
        #[cfg(feature = "legacy-python")]
        Cmd::PythonWorker { parent } => bee::python::worker_main(parent),
        Cmd::PsychoscriptWorker { parent } => bee::script::psychoscript::worker_main(parent),
        #[cfg(feature = "vbash")]
        Cmd::BashkitWorker { parent, rpc } => bee::vbash::worker_main(parent, rpc),
        Cmd::Run(args) => app::run::main(*args),
        Cmd::Repl(args) => app::repl::main(*args),
        #[cfg(feature = "acp")]
        Cmd::Acp(args) => app::acp::main(*args),
        Cmd::Metrics(args) => app::metrics::main(args),
        Cmd::Telemetry(args) => app::telemetry::main(args),
        Cmd::Credits(args) => app::credits::main(args),
        #[cfg(feature = "findings")]
        Cmd::Findings(args) => app::findings::main(args),
        #[cfg(feature = "findings")]
        Cmd::Audit(args) => app::audit::main(*args),
        Cmd::Harness(args) => app::harness::main(args),
        #[cfg(feature = "intercept")]
        Cmd::Http(args) => app::http::main(args),
        #[cfg(feature = "purple")]
        Cmd::Honey(args) => app::honey::main(args),
        #[cfg(feature = "mcp")]
        Cmd::Mcp(args) => app::mcp::main(args),
        Cmd::Auth(args) => app::auth::main(args),
        Cmd::Feedback(args) => app::feedback::main(args),
        Cmd::Plugin(args) => app::plugin::main(args),
        Cmd::Tools(args) => app::tools::main(args),
        Cmd::Zword(args) => app::zword::main(args),
        Cmd::Trigger(args) => app::trigger::main(args),
        Cmd::Workflow(args) => app::workflow::main(args),
        Cmd::Refine(args) => app::refine::main(*args),
        Cmd::Viz(args) => app::viz::main(args),
        Cmd::Check { sandbox } => cmd_check(sandbox),
        Cmd::Doctor(args) => app::doctor::main(*args),
        Cmd::Init(args) => app::init::main(*args),
        Cmd::Validate {
            policy,
            trigger,
            workflow,
            parent,
        } => match (policy, trigger, workflow) {
            (parent_as_policy, None, Some(workflow)) => {
                let ceiling = parent.as_deref().or(parent_as_policy.as_deref());
                app::workflow::cmd_validate(&workflow, ceiling, false, false)
            }
            (Some(policy), None, None) => cmd_validate(&policy, parent.as_deref()),
            (None, Some(trigger), None) => {
                app::trigger::cmd_validate(&trigger, parent.as_deref(), false, false)
            }
            _ => {
                eprintln!(
                    "usage: bee validate --policy <FILE> | --trigger <FILE> | --workflow <FILE|DIR> [--parent <FILE>]"
                );
                ExitCode::from(EX_POLICY)
            }
        },
        Cmd::Exec {
            policy,
            parent,
            mode,
            sandbox,
            parent_cgroup,
            #[cfg(feature = "vm-test")]
            wire_ifindex,
            #[cfg(feature = "vm-test")]
            wire_net,
            command,
        } => {
            #[cfg(not(feature = "vm-test"))]
            let wire_ifindex: Vec<u32> = Vec::new();
            #[cfg(not(feature = "vm-test"))]
            let wire_net: Vec<String> = Vec::new();
            cmd_exec(
                policy.as_deref(),
                parent.as_deref(),
                mode.as_deref(),
                sandbox,
                parent_cgroup.as_deref(),
                &wire_ifindex,
                &wire_net,
                &command,
            )
        }
        Cmd::SearchWorker(args) => cmd_search_worker(&args),
        Cmd::FileWorker => ExitCode::from(bee::fileops::run(
            &mut std::io::stdin().lock(),
            &mut std::io::stdout().lock(),
            &mut std::io::stderr().lock(),
        )),
        Cmd::GitPushWorker => ExitCode::from(bee::forge::push::run_worker(
            &mut std::io::stdin().lock(),
            &mut std::io::stdout().lock(),
            &mut std::io::stderr().lock(),
        )),
        Cmd::ForgeWorker => ExitCode::from(bee::forge::run_worker(
            &mut std::io::stdin().lock(),
            &mut std::io::stdout().lock(),
            &mut std::io::stderr().lock(),
        )),
        #[cfg(feature = "fetch")]
        Cmd::FetchWorker => ExitCode::from(bee::fetch::run_worker(
            &mut std::io::stdin().lock(),
            &mut std::io::stdout().lock(),
            &mut std::io::stderr().lock(),
        )),
        #[cfg(feature = "astgrep")]
        Cmd::AstgrepWorker(args) => cmd_astgrep_worker(&args),
        #[cfg(feature = "gitlog")]
        Cmd::GitlogWorker(args) => cmd_gitlog_worker(&args),
        #[cfg(feature = "source")]
        Cmd::SourceWorker(args) => {
            let result = serde_json::from_str(&args.request)
                .map_err(|e| e.to_string())
                .and_then(bee::source::query);
            match result {
                Ok(value) => {
                    println!("{value}");
                    ExitCode::SUCCESS
                }
                Err(error) => {
                    eprintln!("source worker: {error}");
                    ExitCode::from(4)
                }
            }
        }
        #[cfg(feature = "scanners")]
        Cmd::SarifWorker(args) => cmd_sarif_worker(&args),
        #[cfg(feature = "intercept")]
        Cmd::ProxyWorker { session } => bee::intercept::worker::run(&session),
        #[cfg(all(feature = "wire", target_os = "linux"))]
        Cmd::LabHolder { profile } => comb::wire::lab::holder_main(&profile),
        #[cfg(all(feature = "wire", target_os = "linux"))]
        Cmd::WireWorker {
            session,
            netns_ino,
            iface,
        } => comb::wire::worker::run_with_hook(&session, netns_ino, &iface, || {
            // ADR 0005 Decision 2 #4: seal filesystem access (zero writes, including
            // `/proc/sys/net` sysctls) after the packet socket is open and before the first
            // request is read.
            bee_userspace::landlock::restrict_no_fs()
                .map_err(|e| format!("install Landlock filesystem restriction: {e}"))?;
            // ADR 0005 Decision 2 #5: install the Wire seccomp profile last (denies wrong arch,
            // io_uring_*, and every socket family/type outside AF_PACKET RAW|DGRAM and
            // AF_INET|AF_INET6 RAW).
            if bee_userspace::seccomp::probe_seccomp() {
                bee_userspace::SeccompFilter::for_wire()
                    .apply()
                    .map_err(|e| format!("install Wire seccomp filter: {e}"))?;
            }
            Ok(())
        }),
        #[cfg(all(feature = "wire", target_os = "linux"))]
        Cmd::WireGuestAgent { socket, iface } => {
            let rt = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("wire guest agent: runtime: {e}");
                    return ExitCode::from(1);
                }
            };
            match rt.block_on(comb::wire::guest::run_unix_server(&socket, &iface)) {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("wire guest agent: {e}");
                    ExitCode::from(1)
                }
            }
        }
        #[cfg(feature = "purple")]
        Cmd::SiemWorker => bee::siem::worker::run_worker_main(),
        #[cfg(all(feature = "acp", any(feature = "test-support", feature = "vm-test")))]
        Cmd::AcpFakeHarness => bee::acp::fake_harness::main(),
    }
}

/// Normalise a scanner report inside the scope. Reached only via the `scan` tool.
///
/// Exit 0 means *the report was read and normalised* — which includes a report that legitimately
/// held no results. A read or parse failure exits non-zero with a diagnostic, so "could not read the
/// scanner's answer" can never be mistaken for "the scanner had no answer" (Constitution I).
#[cfg(feature = "scanners")]
fn cmd_sarif_worker(args: &bee::sarif::SarifArgs) -> ExitCode {
    match bee::sarif::run_worker(args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("bee sarif-worker: {e}");
            ExitCode::from(1)
        }
    }
}

/// Run the `ast_grep` tool's structural search, printing `path:line:text`. Reached only via the
/// tool, which execs `bee astgrep-worker …` inside the scope (see [`bee::astgrep`]).
///
/// The exit code carries the fail-closed distinction the whole feature rests on: **0 with no output
/// means parsed and found nothing**, while an unsupported language or an unparseable pattern exits
/// non-zero with a diagnostic. A refusal must never be readable as a clean scan (Constitution I).
#[cfg(feature = "astgrep")]
fn cmd_astgrep_worker(args: &bee::astgrep::AstGrepArgs) -> ExitCode {
    match bee::astgrep::run_worker(args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("bee astgrep-worker: {e}");
            ExitCode::from(1)
        }
    }
}

/// Run the `git_log` tool's history query. Reached only via the tool, which execs
/// `bee gitlog-worker …` inside the scope (see [`bee::gitlog`]).
///
/// The exit code is the contract: **0 with no output means the history was read and nothing matched**,
/// while a path outside any repository exits [`bee::gitlog::EXIT_NOT_A_REPOSITORY`] and an
/// unanswerable request exits [`bee::gitlog::EXIT_FAILED`]. The wrapper turns those into `Unavailable`
/// and `Failed`; without distinct codes all three would arrive as silence (Constitution I).
#[cfg(feature = "gitlog")]
fn cmd_gitlog_worker(args: &bee::gitlog::GitLogArgs) -> ExitCode {
    ExitCode::from(bee::gitlog::run_worker(args) as u8)
}

/// Run the `search` tool's library search, streaming results to stdout. Reached only via the tool,
/// which execs `bee search-worker …` inside the scope (see [`bee::search`]). A search/IO error exits
/// non-zero so the tool reports an error result; a file the LSM denied simply yields no matches.
fn cmd_search_worker(args: &bee::search::SearchArgs) -> ExitCode {
    let mut stdout = std::io::stdout().lock();
    match bee::search::run(args, &mut stdout) {
        Ok(_) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("bee search-worker: {e}");
            ExitCode::from(1)
        }
    }
}

fn cmd_check(sandbox: Option<SandboxBackend>) -> ExitCode {
    let support = bee_userspace::detect_all();
    println!("{support}");
    match sandbox {
        Some(backend) => {
            if support.is_backend_supported(backend) {
                println!("=> {backend} backend available");
                ExitCode::SUCCESS
            } else {
                ExitCode::from(EX_UNSUPPORTED)
            }
        }
        None => {
            if support.ebpf.is_supported() {
                println!("=> enforcement available");
                ExitCode::SUCCESS
            } else {
                ExitCode::from(EX_UNSUPPORTED)
            }
        }
    }
}

fn cmd_validate(policy: &Path, parent: Option<&Path>) -> ExitCode {
    let child = match Policy::from_path(policy) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("policy error: {e}");
            return ExitCode::from(EX_POLICY);
        }
    };
    let (effective, attenuation) = match parent {
        None => (child, false),
        Some(parent_path) => match Policy::from_path(parent_path) {
            Ok(parent) => match parent.derive(&SystemResolver::current(), child) {
                Ok(derived) => (derived, true),
                Err(e) => {
                    eprintln!("attenuation violation: {e}");
                    return ExitCode::from(EX_POLICY);
                }
            },
            Err(e) => {
                eprintln!("parent policy error: {e}");
                return ExitCode::from(EX_POLICY);
            }
        },
    };

    let resolver = SystemResolver::current();
    let mut compiled = match effective.compile(&resolver) {
        Ok(compiled) => compiled,
        Err(e) => {
            eprintln!("compile error: {e}");
            return ExitCode::from(EX_POLICY);
        }
    };
    for warning in bee_userspace::resolve::exec_path_warnings(&compiled) {
        eprintln!("warning: {warning}");
    }
    // `[policy.http]` (019): compile the proxy scope too, and check the tool scope as a session
    // would install it — with the proxy loopback as its only network rule. The port is chosen at
    // session start; any value exercises the same plan.
    let worker = match std::env::current_exe().and_then(|p| p.canonicalize()) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("cannot resolve the bee binary for the proxy scope: {e}");
            return ExitCode::from(EX_POLICY);
        }
    };
    match effective.compile_http(&resolver, &worker) {
        Ok(Some(http)) => {
            let proxy_scope = http.proxy_scope;
            compiled = bee_core::compiler::with_proxy_loopback(compiled, 1);
            if let Err(e) = EnforcementPlan::prepare(&proxy_scope, effective.mode.into()) {
                eprintln!("enforcement plan error (proxy scope): {e}");
                return ExitCode::from(EX_POLICY);
            }
        }
        Ok(None) => {}
        Err(e) => {
            eprintln!("compile error: {e}");
            return ExitCode::from(EX_POLICY);
        }
    }
    let compiled_siem = match effective.compile_siem() {
        Ok(siem) => siem,
        Err(e) => {
            eprintln!("compile error: {e}");
            return ExitCode::from(EX_POLICY);
        }
    };
    if let Err(e) = EnforcementPlan::prepare(&compiled, effective.mode.into()) {
        eprintln!("enforcement plan error: {e}");
        return ExitCode::from(EX_POLICY);
    }

    if attenuation {
        println!("attenuation OK: child is a runnable subset of parent");
    } else {
        println!("policy '{}' is valid and runnable", effective.name);
    }
    if let Some(siem) = compiled_siem {
        println!(
            "siem: backends=[{}] sources=[{}] max_window={}s max_rows={} scan_bytes={}",
            siem.backends.join(", "),
            siem.sources.join(", "),
            siem.max_window_secs,
            siem.max_rows,
            siem.scan_bytes
        );
    }
    ExitCode::SUCCESS
}

/// `bee exec` — compile, plan, and run one host command in a scope. Diagnostic: no agent, no
/// session, no provider. The enforcement path it exercises is the same one the sessions use, which
/// is what makes it worth keeping as a harness-free way to prove a policy enforces.
#[allow(clippy::too_many_arguments)]
fn cmd_exec(
    policy: Option<&Path>,
    parent: Option<&Path>,
    mode: Option<&str>,
    sandbox: SandboxBackend,
    parent_cgroup: Option<&str>,
    wire_ifindex: &[u32],
    wire_net: &[String],
    command: &[String],
) -> ExitCode {
    if sandbox == SandboxBackend::Host {
        if policy.is_some() || parent.is_some() {
            eprintln!(
                "refusing to run: --sandbox host cannot be combined with --policy or --parent"
            );
            return ExitCode::from(EX_POLICY);
        }
        app::session::announce_host_mode("bee exec");
        let (program, args) = command.split_first().expect("clap requires >=1 arg");
        let mut cmd =
            match spawn::hardened_command::<fn() -> std::io::Result<()>>(program, args, None) {
                Ok(c) => c,
                Err(spawn::SpawnError::PrivilegedTarget(t)) => {
                    eprintln!("refusing to sandbox privileged target: {t}");
                    return ExitCode::from(EX_PRIVILEGED);
                }
                Err(e) => {
                    eprintln!("{e}");
                    return ExitCode::from(EX_INTERNAL);
                }
            };
        return match cmd.status() {
            Ok(status) => ExitCode::from(status.code().unwrap_or(1) as u8),
            Err(e) => {
                eprintln!("spawn failed: {e}");
                ExitCode::from(EX_INTERNAL)
            }
        };
    }

    let Some(policy) = policy else {
        use clap::CommandFactory;
        let mut cmd = Cli::command();
        let sub = cmd.find_subcommand_mut("exec").expect("exec subcommand");
        let err = sub.error(
            clap::error::ErrorKind::MissingRequiredArgument,
            format!(
                "the following required arguments were not provided:\n  --policy <POLICY> (required for --sandbox {sandbox})"
            ),
        );
        let _ = err.print();
        return ExitCode::from(EX_POLICY);
    };

    if let Some(m) = mode {
        if m != "enforce" && m != "observe" {
            eprintln!("invalid --mode '{m}' (expected enforce|observe)");
            return ExitCode::from(EX_POLICY);
        }
    }
    let child = match Policy::from_path(policy) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("policy error: {e}");
            return ExitCode::from(EX_POLICY);
        }
    };
    // Subagent mode: attenuate the child against its parent, refusing any over-grant (FR-005).
    let policy = match parent {
        None => child,
        Some(parent_path) => {
            let parent = match Policy::from_path(parent_path) {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("parent policy error: {e}");
                    return ExitCode::from(EX_POLICY);
                }
            };
            match parent.derive(&SystemResolver::current(), child) {
                Ok(derived) => derived,
                Err(e) => {
                    eprintln!("refusing to run: attenuation violation: {e}");
                    return ExitCode::from(EX_POLICY);
                }
            }
        }
    };
    // The policy's `mode` field is the source of truth; `--mode` overrides it if given.
    let mode_str: &str = mode.unwrap_or(match policy.mode {
        bee_core::Mode::Enforce => "enforce",
        bee_core::Mode::Observe => "observe",
    });
    // Compile before touching the kernel so every unsupported capability fails early.
    let mut compiled = match policy.compile(&SystemResolver::current()) {
        Ok(compiled) => compiled,
        Err(e) => {
            eprintln!("compile error: {e}");
            return ExitCode::from(EX_POLICY);
        }
    };
    compiled.mode = if mode_str == "observe" {
        bee_core::Mode::Observe
    } else {
        bee_core::Mode::Enforce
    };

    match sandbox {
        SandboxBackend::Host => unreachable!("handled above"),
        SandboxBackend::Landlock => exec_landlock(&compiled, command),
        SandboxBackend::Seatbelt => exec_seatbelt(&compiled, command),
        SandboxBackend::Ebpf => {
            let scope_mode = if mode_str == "observe" {
                bee_userspace::ScopeMode::Observe
            } else {
                bee_userspace::ScopeMode::Enforce
            };
            let plan = if wire_ifindex.is_empty() && wire_net.is_empty() {
                EnforcementPlan::prepare(&compiled, scope_mode)
            } else {
                let parsed_nets = match wire_net
                    .iter()
                    .map(|cidr| bee_userspace::parse_wire_cidr(cidr))
                    .collect::<Result<Vec<_>, _>>()
                {
                    Ok(nets) => nets,
                    Err(e) => {
                        eprintln!("enforcement plan error: {e}");
                        return ExitCode::from(EX_POLICY);
                    }
                };
                EnforcementPlan::wire_scope_with_nets(
                    &compiled,
                    scope_mode,
                    wire_ifindex,
                    &parsed_nets,
                )
            };
            let plan = match plan {
                Ok(plan) => plan,
                Err(e) => {
                    eprintln!("enforcement plan error: {e}");
                    return ExitCode::from(EX_POLICY);
                }
            };
            #[cfg(not(feature = "enforce"))]
            let _ = &plan;

            // Fail-closed: refuse to run if the kernel cannot enforce (SC-007).
            let resolved_parent = resolve_exec_parent_cgroup(parent_cgroup);
            match Engine::init() {
                Ok(engine) => {
                    #[cfg(feature = "enforce")]
                    {
                        enforce_exec(
                            engine,
                            &policy.name,
                            mode_str,
                            &resolved_parent,
                            command,
                            &plan,
                        )
                    }
                    #[cfg(not(feature = "enforce"))]
                    {
                        let _ = (engine, resolved_parent, command, mode_str);
                        unreachable!("init() cannot return Ok without the enforce feature")
                    }
                }
                Err(EngineError::Unsupported(diag)) => {
                    eprintln!("refusing to run: kernel cannot enforce (fail-closed)\n{diag}");
                    ExitCode::from(EX_UNSUPPORTED)
                }
                Err(EngineError::EnforceFeatureDisabled) => {
                    eprintln!(
                        "kernel supports BPF-LSM but this `bee` was built without enforcement.\n\
                         Rebuild with `--features enforce` on the nightly bpf toolchain to attach \
                         policies, or pass `--sandbox landlock` for unprivileged Linux enforcement."
                    );
                    ExitCode::from(EX_INTERNAL)
                }
                Err(EngineError::Load(d)) => {
                    eprintln!("failed to load/attach enforcement: {d}");
                    ExitCode::from(EX_INTERNAL)
                }
            }
        }
    }
}

#[cfg(target_os = "linux")]
fn exec_landlock(compiled: &bee_core::CompiledPolicy, command: &[String]) -> ExitCode {
    let plan = match bee_userspace::LandlockPlan::prepare_host(compiled) {
        Ok(p) => p,
        Err(e @ bee_userspace::LandlockPlanError::UnsupportedAbi { .. }) => {
            eprintln!("refusing to run: {e}");
            return ExitCode::from(EX_UNSUPPORTED);
        }
        Err(e) => {
            eprintln!("landlock plan error: {e}");
            return ExitCode::from(EX_POLICY);
        }
    };
    let (program, args) = command.split_first().expect("clap requires >=1 arg");
    let mut cmd = match plan.command(program, args) {
        Ok(c) => c,
        Err(spawn::SpawnError::PrivilegedTarget(t)) => {
            eprintln!("refusing to sandbox privileged target: {t}");
            return ExitCode::from(EX_PRIVILEGED);
        }
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(EX_INTERNAL);
        }
    };
    eprintln!(
        "bee: sandbox landlock (ABI v{} + seccomp{}) — enforce mode",
        plan.abi,
        if plan.network_enforced() {
            ", TCP port-level network filter"
        } else {
            ""
        }
    );
    match cmd.status() {
        Ok(status) => ExitCode::from(status.code().unwrap_or(1) as u8),
        Err(e) => {
            eprintln!("spawn failed: {e}");
            ExitCode::from(EX_INTERNAL)
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn exec_landlock(_compiled: &bee_core::CompiledPolicy, _command: &[String]) -> ExitCode {
    eprintln!("refusing to run: --sandbox landlock is only supported on Linux (fail-closed)");
    ExitCode::from(EX_UNSUPPORTED)
}

#[cfg(target_os = "macos")]
fn exec_seatbelt(compiled: &bee_core::CompiledPolicy, command: &[String]) -> ExitCode {
    if !bee_userspace::seatbelt::probe_available() {
        eprintln!(
            "refusing to run: macOS Seatbelt (/usr/bin/sandbox-exec) is not available (fail-closed)"
        );
        return ExitCode::from(EX_UNSUPPORTED);
    }
    let plan = match bee_userspace::SeatbeltPlan::prepare(compiled) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("seatbelt plan error: {e}");
            return ExitCode::from(EX_POLICY);
        }
    };
    let (program, args) = command.split_first().expect("clap requires >=1 arg");
    let mut cmd = match plan.command(program, args) {
        Ok(c) => c,
        Err(spawn::SpawnError::PrivilegedTarget(t)) => {
            eprintln!("refusing to sandbox privileged target: {t}");
            return ExitCode::from(EX_PRIVILEGED);
        }
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(EX_INTERNAL);
        }
    };
    eprintln!("bee: sandbox seatbelt (experimental) — enforce mode");
    match cmd.status() {
        Ok(status) => ExitCode::from(status.code().unwrap_or(1) as u8),
        Err(e) => {
            eprintln!("spawn failed: {e}");
            ExitCode::from(EX_INTERNAL)
        }
    }
}

#[cfg(not(target_os = "macos"))]
fn exec_seatbelt(_compiled: &bee_core::CompiledPolicy, _command: &[String]) -> ExitCode {
    eprintln!(
        "refusing to run: --sandbox seatbelt is only supported on macOS (fail-closed; never downgrades)"
    );
    ExitCode::from(EX_UNSUPPORTED)
}

/// Full enforce path: create a scope cgroup, register it for enforcement, spawn the hardened command
/// into it, and stream audit events until it exits.
#[cfg(feature = "enforce")]
fn enforce_exec(
    mut engine: Engine,
    policy_name: &str,
    mode: &str,
    parent_cgroup: &str,
    command: &[String],
    plan: &EnforcementPlan,
) -> ExitCode {
    let scope_id = format!(
        "{}-{}",
        policy_name
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
            .collect::<String>(),
        std::process::id()
    );

    let scope = match engine.create_scope(&scope_id, parent_cgroup, plan) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("create scope failed: {e}");
            return ExitCode::from(EX_INTERNAL);
        }
    };
    let mut audit = match engine.take_audit_reader(&scope_id) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("audit reader failed: {e}");
            let _ = scope.teardown();
            return ExitCode::from(EX_INTERNAL);
        }
    };
    let join = match scope.join_closure() {
        Ok(j) => j,
        Err(e) => {
            eprintln!("cgroup join setup failed: {e}");
            let _ = scope.teardown();
            return ExitCode::from(EX_INTERNAL);
        }
    };

    let (program, args) = command.split_first().expect("clap requires >=1 arg");
    let cmd_res = if plan.is_wire_scope() {
        spawn::hardened_wire_command(program, args, Some(join))
    } else {
        spawn::hardened_command(program, args, Some(join))
    };
    let mut cmd = match cmd_res {
        Ok(c) => c,
        Err(spawn::SpawnError::PrivilegedTarget(t)) => {
            eprintln!("refusing to sandbox privileged target: {t}");
            let _ = scope.teardown();
            return ExitCode::from(EX_PRIVILEGED);
        }
        Err(e) => {
            eprintln!("{e}");
            let _ = scope.teardown();
            return ExitCode::from(EX_INTERNAL);
        }
    };

    eprintln!(
        "bee: scope '{scope_id}' (cgroup id {}) — {mode} mode",
        scope.cgroup_id
    );
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("spawn failed: {e}");
            let _ = scope.teardown();
            return ExitCode::from(EX_INTERNAL);
        }
    };

    let mut print = |ev: bee_core::AuditEvent| eprintln!("{}", ev.to_json());
    let code = loop {
        let _ = audit.poll(200);
        audit.drain(&mut print);
        match child.try_wait() {
            Ok(Some(status)) => {
                audit.drain(&mut print); // final flush
                break status.code().unwrap_or(1) as u8;
            }
            Ok(None) => continue,
            Err(e) => {
                eprintln!("wait failed: {e}");
                break 1;
            }
        }
    };
    let _ = scope.teardown();
    ExitCode::from(code)
}
