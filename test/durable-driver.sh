#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
cargo test --offline --no-default-features --features durable-sessions --test durable -- durable_driver:: durable_command:: durable_evidence::
cargo test --offline --no-default-features --features durable-sessions --test core durable_sessions::
cargo test --offline --features durable-sessions,repro --test durable -- durable_driver:: durable_command:: durable_evidence::
cargo test --offline --features durable-sessions,repro --lib session::
cargo test --offline --features durable-sessions,repro --lib repl::
cargo test --offline --features durable-sessions,repro --test core -- episode_loop:: run_command:: repl_command:: hardening:: fail_closed_tools:: dynamic_grants:: descendant_cleanup:: panel_replay:: tui_restore:: tui_fallback:: durable_sessions::
cargo test --offline --features durable-sessions,repro --test sec -- evidence_receipts:: finding_ledger:: pinned_source:: hunt_checkpoints:: controlled_reproduction:: pinned_reproduction::
cargo test --offline --no-default-features --test core -- durable_sessions:: episode_loop:: fail_closed_tools::
cargo clippy --offline --features durable-sessions,repro --all-targets -- -D warnings
