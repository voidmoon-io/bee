# Deception Control Plane: Architecture

Status: draft (2026-12-13). Decisions: Worker lives in this repo at `control-plane/`, written in TypeScript, and all IaC (control plane and deception stacks) uses **Alchemy** (alchemy.run), not tofu/terraform. Supersedes the "Rust nodes connect directly to Postgres" part of issue 07 and the "Bee runs tofu locally" part of issue 02.

## Shape

```text
 Bee nodes (anywhere)                 Cloudflare                                   Clouds
┌──────────────────┐  HTTPS (node-   ┌─────────────────────────────────────┐      ┌───────────────────────┐
│ bee              │  signed JWT)    │ Control-plane Worker  (API)         │      │ AWS canary accounts   │
│  enroll node     │────────────────▶│  • node + agent registry            │ OIDC │  IAM OIDC provider →  │
│  register agent  │                 │  • policy enforcement (server-side) │─────▶│  deployer role        │
│  deploy / lease  │◀── WebSocket ───│  • ledger API ── Hyperdrive ──┐     │ JWT  ├───────────────────────┤
│  receive trips   │    (trips)      │  • OIDC issuer (/.well-known) │     │      │ GCP projects          │
└──────────────────┘                 │  • trip ingest (EventBridge)  │     │      │  Workload Identity    │
                                     ├───────────────────────────────┼─────┤      │  Federation → SA      │
                                     │ Workflows: deploy / teardown  │     │      └───────────┬───────────┘
                                     │ Containers: Alchemist apply   │     │                  │
                                     │ Alchemy state: CF DO store    │     │                  │ CloudTrail /
                                     │ Durable Objects: per-agent    │     │                  │ Audit Logs
                                     │   event stream, per-chain lock│     │                  │
                                     └───────────────────────────────┼─────┘                  │
                                                                     ▼                        │
                                                     PlanetScale Postgres (ledger)   ◀────────┘
                                                                                     (EventBridge API
                                                                                      destination → Worker)
```

**The Worker is the only component that holds ledger credentials or cloud trust.** Bee nodes hold only their own node key. A compromised node can do no more than its agent's server-side scope allows. It can never deploy outside that scope, read other agents' data, or obtain cloud credentials beyond the credentials it is leased.

## Components

### 1. Control-plane Worker (API)
- REST API (`/v1/...`) with an OpenAPI spec. The Rust client in Bee is generated from or checked against it.
- Sole client of PlanetScale via Hyperdrive (caching **off**; invariants are single transactions).
- **Policy moves server-side.** `max_tier`, `max_active`, allowed targets/accounts, allowed seed channels and TTLs are enforced here. Bee's `[policy.honeytoken]` still narrows locally, but the server is the authority.

### 2. OIDC issuer + cloud federation
- The Worker publishes `/.well-known/openid-configuration` + JWKS on a **bland issuer domain**. It mints short-lived (≤5 min) JWTs for itself, with `aud` per cloud and `sub = deployer:<target_id>`.
- **AWS:** each canary account has an IAM OIDC provider for the issuer. A deployer role trusts it with `aud` and `sub` conditions, and the Worker calls `AssumeRoleWithWebIdentity`. The deployer role itself is bounded: it can only create resources carrying `DeceptionBoundary`.
- **GCP:** Workload Identity Federation pool/provider → impersonate a per-project deployer service account.
- **Azure (later):** app registration with federated credentials.
- Signing key in Worker secrets, `kid`-rotated. Old keys stay in JWKS until their tokens expire.
- **Anti-fingerprint:** the deployer role, OIDC provider and federation artifacts are tells if an attacker can see them. `DeceptionBoundary` and the SCP must deny Tier-0/1/2 principals `iam:ListOpenIDConnectProviders`, `iam:GetOpenIDConnectProvider`, `iam:GetRole` on the deployer role, and CloudTrail reads. The issuer domain and role names must look unremarkable.

### 3. Deploy execution (Alchemy)
- **Workflows** (durable, retried) orchestrate each deployment: validate → reserve in ledger → mint OIDC → exchange for short-lived cloud creds → apply → register assets/needles → mark live. Teardown at `ttl_at` uses the same path.
- **Containers** (Bun image) run **Alchemy programmatically** (`Alchemist.plan/apply` from `alchemy/Alchemist`). The deception stacks are baked into the image as TypeScript. Federated creds are passed as env vars (`AWS_ACCESS_KEY_ID`/`AWS_SECRET_ACCESS_KEY`/`AWS_SESSION_TOKEN`/`AWS_REGION`, `CI=true` so no profiles are read). Running Alchemy inside workerd isn't documented, so deploys stay in the Container.
- **Stacks** (`control-plane/stacks/`) replace the HCL modules. They use `AWS.IAM.User`/`AccessKey`/`Role`/`Policy`/`OpenIDConnectProvider`, `AWS.SSM.Parameter`, `AWS.SecretsManager.Secret`, `AWS.S3.Bucket`, `AWS.CloudControl.Resource` as the escape hatch, and the GCP provider. **S3 breadcrumb objects** need a small custom provider (`reconcile`/`delete`/`list` around Put/DeleteObject).
- **State:** deception stacks use `Cloudflare.state()` (DO + SQLite, encrypted, key in Secrets Store), one stack/stage per chain or deployment. **Do not** use `postgresState` through Hyperdrive, because it takes a session advisory lock that transaction pooling breaks. State holds minted secrets such as access-key secrets, so it must stay encrypted. Leases read the secret from there once, and the ledger keeps only the hash.
- Agents request **presets** (`tier0-iam-lure`, `s3_role_breadcrumb`, …) with typed parameters. A preset maps to a stack. Agents never send code.
- The same tool deploys the control plane itself: `control-plane/alchemy.run.ts` declares the Worker, Hyperdrive (→ PlanetScale), Durable Objects, Workflows, Containers, Queues and the Secrets Store.

### 4. Node enrollment, agent registration, leases
1. **Enroll node:** the operator issues a one-time enrollment token. `bee deception enroll --url <control-plane> --token <t>` generates an Ed25519 node key (stored `0600` in the user config dir) and registers its public key → `node_id`.
2. **Authenticate:** every request carries a short-lived JWT signed by the node key (`iss=node_id`, `aud=control-plane`, `jti`, ≤60 s). Cloudflare Access service tokens can be layered in front.
3. **Register agent:** `bee deception agent register --role seeder|deception|listener --scope <preset>` → `agent_id`. The scope can never exceed the node's grant. Widening needs operator approval.
4. **Deploy:** `POST /v1/deployments {preset, target, tier, parent_id, params}` → `deployment_id`. Progress and results stream over the agent's WebSocket.
5. **Lease credentials:** seeders call `POST /v1/leases {deployment_id}` to receive a secret (e.g. an AWS secret key) **once**, bound to one seed attempt. The attribution must be committed before the secret is returned. The ledger keeps only a hash.

### 5. Trip ingestion and wake-up
- **AWS:** an EventBridge rule in each canary account (CloudTrail management + data events matching deception principals) → API destination → Worker `/v1/ingest/aws`, authenticated with an HMAC/API-key connection.
- **GCP:** Audit Logs sink → Pub/Sub push → Worker `/v1/ingest/gcp` (OIDC-authenticated push).
- The Worker matches needles, writes the trip, and pushes it to the owning agent's **Durable Object**. The DO fans it out over the WebSocket to connected Bee nodes and buffers it for offline nodes. This replaces `LISTEN/NOTIFY` and polling.
- A **per-chain Durable Object** serializes escalations for that chain. Postgres stays the source of truth, and the DO only orders requests.

## What changes in Bee

- `HoneytokenStore` gains a **`ControlPlaneStore`** (HTTP client) implementation. There is no Postgres driver in Bee. SQLite remains for offline/local mode.
- New CLI: `bee deception enroll | agent register | agent list | deploy | lease | events`.
- `honey_*` tools call the control plane when one is configured. `honey_escalate` becomes `POST /v1/deployments` with `parent_id`.
- `bee trigger` can subscribe to the agent WebSocket as an event source (wake on trip, zero LLM while idle).
