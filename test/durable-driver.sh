#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
# CI already runs the full headless suite without durable-sessions.
cargo test --offline --locked --no-default-features --features durable-sessions --test durable -- durable_driver:: durable_command:: durable_evidence:: durable_codemode:: durable_milestones:: durable_plugins:: durable_session_dir::
cargo test --offline --locked -p bee-orchestrator --test durable_sessions
cargo test --offline --locked --features durable-sessions,repro --test durable -- durable_driver:: durable_command:: durable_evidence:: durable_investigation::
cargo test --offline --locked --features durable-sessions,repro --lib -- session:: repl::
cargo test --offline --locked --features durable-sessions,repro --test core -- episode_loop:: run_command:: repl_command:: hardening:: fail_closed_tools:: dynamic_grants:: descendant_cleanup:: panel_replay:: tui_fallback::
cargo test --offline --locked --features durable-sessions,repro --test sec -- evidence_receipts:: finding_ledger:: pinned_source:: hunt_checkpoints:: controlled_reproduction:: pinned_reproduction::
cargo clippy --offline --locked --features durable-sessions,repro --all-targets -- -D warnings
