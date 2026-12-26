# Reverse Engineering with Zword in Bee

[Zword](https://github.com/jlgore/zword) is a fast, self-contained Rust reverse engineering engine
built for AI agents. Bee integrates Zword through its sandboxed MCP client (`--features mcp`),
running `zword-mcp` inside a dedicated per-server sandbox scope with zero network egress,
credential stripping, untrusted-data provenance framing, and inode-pinned binary execution.

## Prerequisites

1. Install `zword-mcp` (and optionally `zword`) from <https://github.com/jlgore/zword> so
   `zword-mcp --version` works.
2. Build Bee with MCP support (and `findings` if you want evidence receipts and the finding ledger):

   ```bash
   cargo build --features mcp,findings
   # or the full host-stable build:
   cargo build --features full
   ```

## Quick start (sandboxed stdio — recommended)

Configure `zword-mcp` in one command:

```bash
./target/debug/bee zword setup \
  --import-root ~/samples \
  --policy-out ~/.config/bee/policy-zword.toml
```

What `bee zword setup` does:

- Resolves `zword-mcp` to its canonical executable path (verified regular executable file).
- Creates a private content-addressed store directory (`~/.local/share/bee/zword/store`, mode
  `0700` on Unix) and ensures it never overlaps any `--import-root`.
- Writes or merges a `[[mcp.servers]]` entry named `zword` into `~/.config/bee/mcp.toml`
  (preserving any existing MCP servers) with host-application bounds:
  - `--tools compact` (22 direct tools, ~32 KiB schema footprint, plus `discover_tools` /
    `invoke_read_tool` / `invoke_tool` for specialist tools),
  - `--call-budget-ms 5000`, `--max-output-bytes 65536`, `--idle-shutdown-secs 600`,
  - `--no-local-session` (prevents external same-user GUIs from attaching to the sandboxed server),
  - `tool_timeout_secs = 120` (scoped to `zword` only, keeping the 30s default for other servers).
- Emits a least-privilege, zero-egress sandbox policy (`~/.config/bee/policy-zword.toml`) with
  `zword-mcp` inode-pinned (`!/abs/path/to/zword-mcp`). Because `zword-mcp` re-execs itself for
  worker-process crash/memory isolation, that single pin covers both the server and its workers.

Enable the MCP config in `~/.config/bee/config.toml` (operator-only; project `.bee/config.toml`
cannot declare `[mcp]`):

```toml
[mcp]
config = "mcp.toml"
```

Install the Bee-tailored `zword` agent skill:

```bash
cp -r skills/zword ~/.claude/skills/
```

Verify everything before starting a session:

```bash
./target/debug/bee zword status
./target/debug/bee validate --policy ~/.config/bee/policy-zword.toml
```

Start a sandboxed interactive reverse-engineering session:

```bash
./target/debug/bee repl \
  --sandbox landlock \
  --policy ~/.config/bee/policy-zword.toml \
  --mcp-config ~/.config/bee/mcp.toml
```

### Letting Bee's sandbox control readable files (`--allow-path-open`)

If you prefer passing arbitrary in-policy absolute file paths instead of copying samples into an
import root, pass `--allow-path-open` to `bee zword setup` (stdio mode only — refused with
`--http`):

```bash
./target/debug/bee zword setup --allow-path-open --read-project \
  --policy-out ~/.config/bee/policy-zword.toml
```

Under Landlock or eBPF enforcement, Bee's `[policy.filesystem]` remains authoritative over which
files `zword-mcp` can open, while Zword additionally blocks `/dev`, `/proc`, `/sys`, special files,
and its own store.

### Keeping large tool catalogs out of the prompt (`--codemode`)

Pass `--codemode` to `bee zword setup` to set `codemode = true` on the `zword` MCP server entry.
Zword's `mcp__zword__*` tools are then omitted from the top-level prompt and discovered on demand
inside `codemode` scripts via `mcp_list_tools` and `mcp_describe_tool`.

## Shared local HTTP server (multi-agent workflows)

When running multiple Bee sessions (or `bee repl --workspace`) against the same large binaries or
firmware images, you can share one `zword-mcp` server and its in-memory caches over loopback HTTP:

```bash
export ZWORD_MCP_HTTP_TOKEN="$(openssl rand -hex 32)"
zword-mcp --listen 127.0.0.1:8765 \
  --store ~/.local/share/bee/zword/store \
  --import-root ~/samples \
  --tools compact
```

Configure Bee to connect to it (Bee writes only the `token_env` variable name, never the secret,
and adds `127.0.0.1` to `[mcp] allowed_domains`):

```bash
./target/debug/bee zword setup \
  --http http://127.0.0.1:8765/mcp \
  --token-env ZWORD_MCP_HTTP_TOKEN
```

Bee automatically strips `ZWORD_MCP_HTTP_TOKEN` from all tool child environments so no tool can
read the bearer token.

## Generating policies and inspecting status

```bash
# Print a fresh inode-pinned, zero-egress sandbox policy (also pin `zword` CLI with --include-cli)
./target/debug/bee zword policy --include-cli --read-project

# Check binary paths, inode pins, configured store/import roots, and skill status
./target/debug/bee zword status
./target/debug/bee zword status --json
```

## Security model

- **Per-server sandbox confinement**: under `--features enforce` (BPF-LSM) or `--sandbox landlock`,
  stdio `zword-mcp` runs inside Bee's sandbox with zero network egress, stripped credentials, and
  inode-pinned execution.
- **No sample execution**: Zword never runs analyzed binaries on the host; run-time evaluation uses
  `mcp__zword__emulate_function` over lifted IR.
- **Untrusted data framing**: every `mcp__zword__*` response carries `Provenance::Remote` so Bee
  frames it inside `<untrusted-data>` envelopes alongside Zword's own `untrusted_text` markers.
- **Step metrics**: `bee metrics steps` classifies `mcp__zword__*` calls under `analysis`.
- **Evidence receipts & finding ledger**: with `--features findings`, Zword MCP tool results
  receive durable Bee `receipt_id`s that agents can cite in `record_finding.evidence_refs`
  alongside Zword's `binary_id`, instruction addresses/bytes, and `decompilation.artifact_id`.
