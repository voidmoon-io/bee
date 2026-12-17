# 07: Distributed Deception Ledger (Postgres source of truth)

Status: needs-triage

## Goal

Make the deception engine distributable. Seeders, listeners, the IaC broker and Deception Agents can run on many nodes. They all read and write one shared ledger, which is the source of truth for every honeytoken, needle, seed attribution, trip and chain. Today's per-workspace SQLite store (`.bee/honeytokens/honeytokens.sqlite`) becomes the single-node and offline backend, not the authority.

## Decision

**PlanetScale Postgres, reached through Cloudflare Hyperdrive from Workers**, behind the existing `HoneytokenStore` trait (`src/honeytoken/store.rs`). SQLite stays as the single-node/offline backend and optional local outbox.

- **Cloudflare Workers** (edge ingest: persona listeners, EventBridge/CloudTrail webhooks) connect through **Hyperdrive**.
- **Rust Bee nodes** (seeders, IaC broker, deception agents) connect **directly** to PlanetScale over TLS.
- The ledger lives outside the canary AWS account, so a Tier-1 role can never discover it.

Why Postgres: transactions enforce cross-node invariants (`max_active`, single escalation per chain step, unique needles), research queries are plain SQL, and it needs no new kind of infrastructure.

Considered and set aside: DynamoDB (IAM auth and zero ops, but analytics would need S3 + Athena, and Global Tables are last-writer-wins), D1/Durable Objects as the primary store, NATS/Kafka, replicated SQLite.

### Hyperdrive constraints

- **Turn off Hyperdrive query caching** for the ledger config. Needle lookups and cap checks must never read stale data.
- Transaction-mode pooling: invariants must fit inside one transaction (`SELECT … FOR UPDATE`, conditional inserts). No session state, session advisory locks or `LISTEN/NOTIFY` over Hyperdrive.
- Wake-ups: Workers push to a Cloudflare Queue (or call the trigger webhook) after committing a trip. Rust nodes may use `LISTEN/NOTIFY` on a direct connection if PlanetScale's direct port supports it (verify).

## Scope

1. **Schema (append-only event log + projections):**
   - `deception_events`: `event_id` (UUIDv7, idempotency key), `node_id`, `chain_id`, `kind`, `payload jsonb`, `recorded_at`. It is append-only, and an operator role revokes `UPDATE`/`DELETE` on it.
   - Projections: `honeytokens`, `needles` (unique index on the needle value), `seed_attributions`, `trips`, `chains`, `nodes`.
   - The ledger never stores secret material. AWS secret keys and SSH private keys are kept only as SHA-256 digests. Public identifiers that act as needles (access key IDs, ARNs, key fingerprints) are stored in clear.
2. **`PostgresHoneytokenStore`** implementing `HoneytokenStore`, selected by `[honeytoken.ledger] url_env = "..."` in **User** config only. The connection string never appears in project config or model-visible output.
3. **Cross-node invariants in transactions:**
   - Pre-send attribution: `neocloud_prompt` commits the attribution row to the ledger **before** the request leaves the node. If the ledger is unreachable, the seeder refuses to send, unless policy explicitly allows a local outbox.
   - Escalation: `honey_escalate` takes a row lock on the chain (`SELECT … FOR UPDATE`) so two Deception Agents can never double-escalate the same step. `max_active` and `max_tier` are checked inside the same transaction.
4. **Local outbox + sync (optional, policy-gated):** a node may write to local SQLite first and drain to Postgres with idempotent `event_id`s. This is for listeners that must never drop a trip during a ledger outage.
5. **Node identity:** each node registers a `node_id` with role (`seeder`, `listener`, `iac_broker`, `agent`) and heartbeat, so trips and attributions are traceable to the node that produced them.
6. **Migration:** `bee honey ledger migrate --from sqlite` imports existing v2 rows idempotently. Schema migrations are versioned SQL in the repo. Workers never run DDL.
7. **Least-privilege roles:** `ingest` (Workers via Hyperdrive: insert-only on `deception_events`/`trips`, select on `needles`), `seeder`, `broker`, `agent`. Each Hyperdrive config holds only the `ingest` credential.

## Acceptance Criteria

- Store conformance tests run the same suite against SQLite and Postgres (Postgres via a testcontainer or `DATABASE_URL`, skipped when absent).
- Concurrency tests: two simulated agents escalating one chain produce exactly one Tier-1 asset, and N parallel seeders never exceed `max_active` or reuse a needle.
- A seeder with the ledger down refuses to send (default) and never transmits an unattributed credential.
- Outbox replay after an outage is idempotent (no duplicate trips/attributions).
- No ledger URL, password, or secret digest preimage appears in receipts, tool output, or logs.
