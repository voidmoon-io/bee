//! Bee subprocess adapter for the shared PsychoScript runtime.
use super::{Request, Response, MAX_FRAME};
pub use bee_script::psychoscript::{compile_check, evaluate, RUNTIME_ID};
use std::time::Duration;

/// Execute one step (`Start` or `Resume`) inside a disposable sandboxed `bee psychoscript-worker`.
pub async fn execute(request: Request, sandbox: &crate::Sandbox) -> Result<Response, String> {
    bee_orchestrator::execution::script(
        &request,
        super::execute_json_worker(
            sandbox,
            &request,
            &super::JsonWorkerSpec {
                subcommand: "psychoscript-worker",
                label: "TypeScript",
                max_frame: MAX_FRAME,
                timeout: Duration::from_secs(3),
                request_too_large: "TypeScript request exceeds byte limit",
            },
        ),
    )
    .await
}

/// Entry point for the hidden `bee psychoscript-worker --parent <pid>` subprocess.
pub fn worker_main(parent: u32) -> std::process::ExitCode {
    if bee_userspace::hardening::arm_parent_death_signal(parent).is_err() {
        return std::process::ExitCode::FAILURE;
    }

    let response = super::read_bounded_json(
        std::io::stdin(),
        MAX_FRAME,
        "TypeScript request exceeds byte limit",
    )
    .and_then(evaluate)
    .unwrap_or_else(|message| Response::Error { message });

    super::write_bounded_json(std::io::stdout(), &response, MAX_FRAME)
}
