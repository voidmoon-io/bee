# HTTP method allowlist in policy

Status: done

From the 07 audit.

## Problem

"Don't send state-changing requests unless consent is granted" exists only as a prompt line in
all six `skills/pivot-*/SKILL.md` (line ~45). Neither `crates/comb` nor `[policy.http]` gates the
request method, and the "consent" the prompt mentions isn't anything the agent can check.

## Change

- `[policy.http]` gains a method allowlist, by default `GET`, `HEAD`, `OPTIONS`.
- A request with another method is refused by comb, the same way an out-of-scope host is.
- Widening the list goes through the existing escalate/consent flow, like `http_targets`.
- The pivot skills' prompt line points at the policy instead of asking for restraint.

## Acceptance

- Tests: a `POST` under the default policy is refused and audited; after a consented grant it
  goes through; a project config cannot widen the list without consent.

## Comments

- 2026-12-02: PR https://github.com/voidmoon-io/bee/pull/90 — `[policy.http] methods` (default GET/HEAD/OPTIONS), comb `refused_method`, consented `http_methods` grants bounded by the ceiling, pivot skills updated. Known limit: uninspected TLS tunnels are not method-gated.

- 2026-12-06: merged as PR #90.
