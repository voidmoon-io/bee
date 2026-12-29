#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
cargo test --offline --locked --no-default-features --features durable-sessions,repro --test durable durable_investigation::
cargo test --offline --locked --features repro --test sec -- controlled_reproduction:: pinned_reproduction::
# Run the TUI build last so the CLI is ready for the Tear models.
bash test/durable-driver.sh
# Kernel recovery is a separate gate: bash test/vm/durable.sh (requires the running VM).
