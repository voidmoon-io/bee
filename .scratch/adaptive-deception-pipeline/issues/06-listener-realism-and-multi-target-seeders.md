# 06: Persona HTTP Listener Hardening & Multi-Target Seeders

Status: needs-triage

## Goal

Eliminate network/behavioral fingerprints from `bee honey watch` (`src/honeytoken/listener.rs`) and add the remaining pluggable seeders (`source_repo`, `host_fs`, `k8s`, `http_api`) onto the unified deception engine.

## Scope

1. **Route-Aware Persona Listener (`src/honeytoken/listener.rs`):**
   - Replace uniform `200 OK {"status":"ok"}` catch-all with configurable **API Personas** (e.g., `aws_sts_like`, `rest_api_401`, `webhook_ingest`, `oauth_token`) that return realistic `404` on unknown routes, `405` on wrong methods, and realistic `401`/`403` JSON errors on auth endpoints.
   - Enable HTTP/1.1 `keep_alive(true)` with realistic headers and zero `bee` leaks.
   - Move SQLite trip persistence (`record_trip`, `mark_triggered`) onto an async background channel + optional constant response floor to eliminate hit-vs-miss timing side-channels.
   - Expand `extract_canary_candidates` to parse AWS SigV4 `Authorization: AWS4-HMAC-SHA256 Credential=...`, HTTP Basic Auth (`base64(user:pass)`), Cookies, JSON/form bodies (bounded), and custom route templates (no `/c/`).
2. **Additional Seeders (`src/honeytoken/seed/`):**
   - `source_repo`: Surgical injection into existing `.env` / CI / Terraform / config files (preserving formatting, neighbor-matched `mtime`, git-plausible placement).
   - `host_fs`: `~/.aws/credentials` profile grafting, `~/.ssh/id_ed25519` (`0600`) + `~/.ssh/config` host entry, systemd env files with mtime blending.
   - `k8s`: Namespaced `Secret` / `ConfigMap` / ServiceAccount decoys aligned with real cluster conventions.
   - `http_api`: Live persona-backed webhook/API credential seeding.

## Acceptance Criteria

- Listener probe test confirms unknown path returns `404`, auth path returns `401` (identical whether token matches or not), keep-alive works, and SigV4 / Basic Auth / JSON body tokens trigger trips asynchronously without blocking the HTTP response.
- Each seeder passes `audit_stealth` and supports clean retirement / tamper detection.
