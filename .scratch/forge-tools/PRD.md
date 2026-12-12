# Forge tools: native GitHub and Linear tools

Status: in-progress (01–07 done; 08 open)

## Problem

bee reaches GitHub and Linear today only through `bash` (`gh`, `git`, `curl`) or a remote MCP
server. Both work badly for agents:

- **`bash` + `gh`** returns prose and tables that the model has to parse. Pagination is manual.
  Errors come back as exit codes plus stderr. Nothing is idempotent: an agent that retries
  `gh pr create` gets a second PR or an error. And bash only works if the token is in the child's
  environment, where any later `bash` call can read it. The local `gh` token has
  `admin:org, repo, workflow, write:packages, gist`, so that leak would be serious.
- **Linear MCP** is generic: 80+ tools, large schemas in the prompt, and results that are not
  shaped for bee's `ToolResult` (no `changed`, no `next_cursor`, no typed failure).

Agents do well with bee's file tools: `read_file`, `write_file`, `edit_file`, `ensure_line`,
`list_directory`, `glob`, `search`. They share a small, predictable shape:

| Property | What it gives the agent |
|---|---|
| One reader for any address, with `offset`/`limit` and a `[continue with offset=…]` note | Never has to guess pagination |
| Exact-unique `old_text → new_text` edit | Small, reviewable changes; no full rewrite |
| Convergent writes that report `changed: false` on a repeat | Safe retries after a crash or a lost reply |
| Typed failures (`NotFound`, `Ambiguous`, `PreconditionFailed`, …) with a hint | Recovers without guessing |
| Structured `data` for codemode next to concise model text | Scripts filter and chain without scraping |
| Executed in a sandboxed child | The kernel enforces policy, not a user-space check |

This PRD gives GitHub and Linear the same shape, plus a GitHub surface for **security-history
research on targets**.

## Decisions (operator, 2026-12-12)

- Research reads use the operator's **personal token**. No separate research profile for now.
- Linear uses a **personal API key** (`LINEAR_API_KEY`, or saved by `bee auth linear`). The
  `bee mcp login linear` token was tried first: api.linear.app rejects it with 401 because it is
  scoped to mcp.linear.app (operator re-decided, 2026-12-12).
- `gh_security_history` is **one native tool**.
- The write allowlist is **deferred**: testing happens on WSL with the operator's token. Writes
  still never target a `gh_security_history` repository.

## Use cases

### A. Engineering work on our own repos (GitHub)

1. Read an issue or PR with its comments, review threads, checks, and diff, paginated.
2. Commit locally and push a feature branch. Never push to `main` (see the repo PR workflow).
3. Open a PR for a branch, or update it if one exists. Repeating the call is a no-op.
4. Edit part of a PR or issue body (a checklist line, a status section) without resending it.
5. Comment on a PR or issue, upserted by key, so a retried "CI summary" comment is not posted twice.
6. Read CI: failing check runs and the relevant log excerpt.

### B. Security-history research on targets (GitHub, read-only)

For bounty hunting and threat modeling (`bounty-hunt`, `threat-model` bootstrap mode):

1. The repository's published advisories (GHSA) and the CVEs they map to.
2. **Fix commits**: commits that reference CVE/GHSA ids or security keywords, with their diffs
   reduced to the touched functions. Fixes show which bug classes recur and where (variant
   analysis).
3. Security-labeled or security-worded issues and PRs, including closed and reverted ones.
4. `SECURITY.md`, the disclosure policy, release notes that mention security.
5. Silent fixes: patches in a release with no advisory. A signal, not a conclusion.
6. Cross-repo: code search for the same vulnerable pattern in other repos.
7. Results are cached on disk with their fetch time, so a long hunt does not burn the rate limit
   (search is 30 requests a minute) and a later session can reuse them.

**Hard rule:** research never writes to a target. No comments, issues, reactions, stars, or
forks. A public comment on a target can disclose a vulnerability (`bounty-constitution`).

### C. Project tracking (Linear)

1. Read an issue (`MOON-333` or a URL) with comments, attachments, sub-issues, and relations.
2. List and search issues by team, state, label, project, cycle, or assignee, with a cursor.
3. Create or update an issue, deduplicated by a stable key. A retried create does not make a
   duplicate.
4. Edit part of a description or document (`old_text → new_text`), the same as `edit_file`.
5. Upsert a comment by key. Move state; add or remove labels without replacing the set.
6. The Bug Bounty board (`bounty-linear` skill): Targets, Lanes, Candidates, Findings as issues.

## Design

### Principle: issue bodies, PR bodies, and Linear descriptions are remote text files

The same engine as the file tools works on them. `forge_edit` reuses `fileops`'s exact-unique
replace and `ensure_line` logic on the fetched body, then writes it back with **optimistic
concurrency**: the write carries the `updated_at` that was read, and fails with
`PreconditionFailed` (hint: re-read) if someone else changed it. This is the `base_version`
pattern.

### Tool surface

Two small families with parallel names. Every tool works on both a direct call and in codemode
(TypeScript via PsychoScript, Python via `legacy-python`), because the codemode catalog is built
from `EffectClass`: any non-`SessionControl` tool enters it with its `.d.ts` declaration. No
separate bindings are needed, but each tool must return clean `data` (see Codemode below).

**GitHub (`gh_*`)**

| Tool | Effect class | Mirrors | Does |
|---|---|---|---|
| `gh_read { ref, offset?, limit?, include? }` | PureRead | `read_file` | Any address: URL, `owner/repo`, `owner/repo#12`, `owner/repo@ref:path`, a commit, a GHSA id, a check run. Renders markdown with comments and review threads; `include` picks `diff`, `checks`, `comments`. |
| `gh_list { repo, kind, filter?, cursor? }` | PureRead | `list_directory` | `issues`, `pulls`, `commits`, `releases`, `branches`, `tags`, `advisories`, `runs`, `labels`. |
| `gh_search { kind, query, cursor? }` | PureRead | `search` | `code`, `issues`, `commits`, `repos`, `advisories` (the global advisory database). |
| `gh_security_history { repo, since?, depth? }` | PureRead | none (composite) | Use case B as one cached call: advisories, CVE map, fix commits, security issues/PRs, `SECURITY.md`, releases, silent-fix candidates. Returns a timeline; every row has a source URL. |
| `gh_edit { ref, old_text, new_text }` / `gh_ensure_line { ref, line, … }` | ConvergentWrite | `edit_file` / `ensure_line` | Issue or PR body (title through `field: "title"`). |
| `gh_ensure_pr { repo, head, base, title, body, draft? }` | ConvergentWrite | `write_file` | Creates the PR for `head`, or updates it to match. `changed: false` if it already matches. |
| `gh_ensure_comment { ref, key, body }` | IdempotentAppend | `record_finding` | Upsert by a hidden `<!-- bee:key -->` marker. |
| `gh_ensure_issue { repo, key, title, body, labels? }` | IdempotentAppend | | Dedupes by marker; reports `changed`. |
| `git_push { remote?, branch, force_with_lease? }` | ExternalEffect | | The only tool that hands the token to git (see Credentials). Refuses protected branches. |

Local commits stay in `bash` (`git commit` needs no token). An optional `git_commit` tool can come
later if agents get commit hygiene wrong.

**Linear (`linear_*`)**

| Tool | Effect class | Mirrors |
|---|---|---|
| `linear_read { ref, offset?, limit?, include? }` | PureRead | `read_file` |
| `linear_list { kind, filter?, query?, cursor? }` | PureRead | `list_directory` / `search` |
| `linear_edit { ref, old_text, new_text, field? }` / `linear_ensure_line` | ConvergentWrite | `edit_file` / `ensure_line` |
| `linear_ensure_issue { team, key?, id?, title, description?, state?, labels_add?, labels_remove?, project?, parent?, assignee? }` | IdempotentAppend | |
| `linear_ensure_comment { ref, key, body }` | IdempotentAppend | |

Names accept human references, as the Linear API does: `MOON-333`, team keys, `"me"`. An
ambiguous name returns `Ambiguous` listing the candidates.

That is 9 GitHub tools and 5 Linear tools. They load in groups so the prompt does not grow for
sessions that don't use them: `github-read`, `github-write`, `linear-read`, `linear-write`. A
group whose credential is missing registers an `Unavailable` stub with a fix hint (`bee doctor`
style), so the model learns why rather than seeing nothing.

### Credentials

The token never enters a `bash` child, the transcript, or the store.

- **GitHub:** in this order: `[github] token_env` from config, `GH_TOKEN`/`GITHUB_TOKEN`, then
  `gh auth token` (the user's existing `gh` login, which reads gh's keyring). Run by the harness
  on the host on first use. Held in memory only. `bee auth github status` shows which source and
  scopes were used. `bee doctor` checks it.
- **Linear:** `LINEAR_API_KEY`, or `bee auth linear` storing a personal API key in
  `$XDG_STATE_HOME/bee/auth/linear.json` (0600), next to the MCP OAuth creds. Whether an existing
  `bee mcp login linear` token also works against `api.linear.app` needs a test (open question).
- **Execution:** each call execs a `bee forge-worker` child with request and token on **stdin**,
  like `file-worker` and `fetch-worker`. Its scope can reach only `api.github.com:443` /
  `api.linear.app:443` (and `uploads.github.com`, `codeload` if needed). The sandbox kernel rule
  enforces this.
- **`git_push`:** runs `git push` in a child with `GIT_ASKPASS=bee askpass-worker` and the token
  passed on an inherited pipe fd. The token is not put in the environment, the remote URL, or
  `.git/config`. The child's scope allows `github.com:443` only.

### Policy: the token is broad, so bee narrows it

A `gh` OAuth token cannot be narrowed to some repos. bee enforces it:

```toml
[github]
write = ["voidmoon-io/*", "jlgore/*"]   # writes allowed only here; default: none
protected_branches = ["main", "master", "release/*"]   # git_push refuses these
research_profile = "anonymous"           # optional: B's reads use no token, or a separate token
```

- A write outside `write` is refused with `NotGranted`. In an interactive session it can ask for a
  one-time grant through the dynamic-grants escalation (007). It is never silent.
- A `gh_security_history` target can never be in `write` (config validation).
- Every remote result is `Provenance::Remote`, so it is framed as `<untrusted-data>`. Issue and PR
  bodies of a security target are attacker-written text by definition.

### Codemode

Each tool returns `TypedOutput` with `data` holding the parsed object (issue fields, comment list,
timeline rows) and `next_cursor` for paging. That makes this kind of script work without parsing:

```ts
const h = await tools.gh_security_history({ repo: "acme/widget", since: "2022-01-01" });
const fixes = h.data.timeline.filter(r => r.kind === "fix_commit" && r.files.some(f => f.startsWith("src/parser/")));
const diffs = await Promise.all(fixes.slice(0, 8).map(f => tools.gh_read({ ref: f.url, include: ["diff"] })));
return diffs.map(d => ({ sha: d.data.sha, functions: d.data.touched_functions }));
```

The same calls work from Python codemode. Tests cover both runtimes for one read and one
convergent write.

### Caching and rate limits

- Reads go through a disk cache (`$XDG_CACHE_HOME/bee/forge/`) keyed by request, using ETag /
  `If-None-Match`. A 304 is free on GitHub's rate limit.
- `gh_security_history` results are kept with their fetch time. `max_age` decides reuse.
- On `403/429` with `x-ratelimit-reset`, the result is `Unavailable` with `retryable: true` and the
  reset time. The tool never sleeps inside a call.

## Slices

| # | Slice | Depends on |
|---|---|---|
| 01 ✅ | `forge-worker` + credential resolution (`gh auth token`, `LINEAR_API_KEY`) + `bee auth … status` + doctor check | — |
| 02 ✅ | `gh_read`, `gh_list`, `gh_search` with cache and typed data | 01 |
| 03 ✅ | `linear_read`, `linear_list` | 01 |
| 04 | Remote-text edit engine: `gh_edit`/`gh_ensure_line`, `linear_edit`/`linear_ensure_line` with optimistic concurrency | 02, 03 |
| 05 | Convergent writes: `gh_ensure_pr`, `gh_ensure_comment`, `gh_ensure_issue`, `linear_ensure_issue`, `linear_ensure_comment` + `[github] write` policy | 04 |
| 06 | `git_push` with askpass-over-fd and protected branches | 01 |
| 07 | `gh_security_history` + research profile | 02 |
| 08 | Codemode TS + Python tests, tool groups in `bee init` defaults, eval scenarios (open a PR end-to-end; security history on a known-CVE repo) | 02–07 |

## Open questions

1. GitHub Enterprise hosts: support `[github] host` now, or later?
2. Interception sessions: the forge worker ignores `HTTP(S)_PROXY` so the token never passes through
   comb. Under an intercepting policy (loopback-only egress) the forge tools therefore cannot
   connect. Decide whether to add a comb pass-through that never records `Authorization`.

## Comments

### 2026-12-12 — slices 01–02 landed on `feat/forge-tools`

- `src/forge/` — `bee forge-worker` (batched calls, fixed hosts, no proxy, same-host redirects,
  token on stdin only), credential resolution (`GH_TOKEN` → `GITHUB_TOKEN` → `gh auth token`),
  and the ETag cache (`$XDG_CACHE_HOME/bee/forge`, keyed per credential).
- `src/tools/forge.rs` — `gh_read`, `gh_list`, `gh_search` as `TypedTool`s (PureRead, RetrySafe,
  parallel-safe, codemode-eligible, `Provenance::Remote`). `/pull/N` and `#N` both resolve through
  the issue endpoint, which says whether the number is a PR.
- `bee doctor` reports `tools.github` when a `gh_*` tool is enabled. The tools join the default set
  when a credential is likely available.
- `tests/forge_live.rs` (ignored by default) ran green against api.github.com: PR with checks,
  CVE → GHSA, file at default branch, commit list with cursor, advisory search with GitHub's
  `after=` cursor, commit search.

### 2026-12-12 — slice 03 on `feat/forge-linear`

- `src/forge/linear.rs`: refs (`MOON-123`, linear.app URLs, `project:`/`document:` slugIds), GraphQL
  documents, filter builder, renderers, GraphQL error classification. Every query and filter key is
  checked against Linear's published schema by `queries_only_use_schema_fields` when
  `LINEAR_SCHEMA` points at `packages/sdk/src/schema.graphql`.
- `src/tools/linear.rs`: `linear_read` (issue/project/document, comments paged and in order),
  `linear_list` (issues, projects, teams, cycles, labels, states, users, documents).
- `bee auth linear` saves a checked key (0600, hidden input); `--status`, `--remove`.
  `bee auth github` shows the GitHub source, login, and scopes. `bee doctor` reports `tools.linear`.

### 2026-12-12 — slice 04 on `feat/forge-edit`

`gh_edit` / `gh_ensure_line` (issue and PR body or title) and `linear_edit` / `linear_ensure_line`
(issue, document, project text) run `fileops::apply` / `ensure_line` over the fetched text through
the shared `tools/remote_text.rs`, then PATCH (GitHub) or mutate by UUID (Linear). A text that no
longer matches is `PreconditionFailed` with a re-read hint; a failed GitHub PATCH is
`outcome_unknown`.

Live-tested with `bee run` (Sonnet 5.5) against throwaway MOON-376 and voidmoon-io/bee#131: edit,
ensure, repeat ensure, repeat edit, all converge (`changed:false` on repeats). Findings fixed:

- Linear stores `- [x]` as `- [X]`, so a repeated ensure re-inserted the line. Edit and ensure
  strings now pass through `linear::as_stored` first.
- Legacy Python codemode has no `tools.<name>` namespace; the codemode description and the
  denial error now say to use `call_tool("name", {...})`.
- A zero-result `gh_search` for `issues` / `pulls` now points at the other kind.

### 2026-12-12 — slice 05 on `feat/forge-ensure`

`gh_ensure_comment` (with `absent`), `gh_ensure_issue`, `gh_ensure_pr`, `linear_ensure_issue`,
`linear_ensure_comment`. Comments and issues are found again by a hidden `<!-- bee:<key> -->`
marker; PRs by head branch. GitHub issue lookup combines search (old issues) with the newest 100
(search-index lag); Linear's description filter is exact. Duplicate markers are `Ambiguous`; a
lost write is `outcome_unknown` and a retry is safe. The `[github] write` allowlist is deferred
(operator decision, 2026-12-12).

The `feedback` tool now files bug/confusion/suggestion entries as a deduped GitHub issue on
voidmoon-io/bee (label `agent-feedback`) through `gh_ensure_issue`; `BEE_FEEDBACK_REPO`
overrides the repo, `off` disables. The first live run filed #136 (its suggestion, a visible
`changed` flag in ensure summaries, is fixed here).

Live-tested with `bee run` (Sonnet 5.5): every tool went created → unchanged → updated on
throwaway targets (#131 comment, #134, #135, a MOON issue, MOON-376 comment).

### 2026-12-12 — slice 06 on `feat/forge-push`

`git_push {branch?, remote?, dir?, set_upstream=true, force_with_lease=false}`. The tool resolves
branch and remote on the host, refuses main/master/release/* and the remote's default branch, and
execs `bee git-push-worker` with the token on stdin. The worker runs git with
`GIT_ASKPASS=<bee>` (askpass mode via `BEE_ASKPASS_MODE`), the token on an inherited pipe at fd 3,
`credential.helper=`, `core.hooksPath=/dev/null`, and a `remote.<name>.pushurl` of
`https://github.com/<owner>/<repo>.git` (ssh remotes work). After a push it records the tracking
ref; force pushes use an explicit `--force-with-lease=refs/heads/B:<tracking sha>`.

Live runs found three bugs, all fixed: `pipe2` returned fd 3, so `dup2(3, 3)` kept CLOEXEC (#140);
a bare `--force-with-lease` is always stale in a single-branch clone (#141); and a missing
tracking ref after a push. The final run passed created → unchanged → main refused → non-ff
rejected → forced, and no token appeared in transcripts or `.git/`.

Follow-up: agents could not `git fetch` an ssh remote from a credential-stripped bash; a
`git_fetch` (same worker) would close that gap.

### 2026-12-12 — slice 07 on `feat/forge-history`

`gh_security_history {repo, since?, depth=quick|full}` in two worker batches: repo, repo-published
advisories, releases, manifests (package.json, Cargo.toml, pyproject.toml, go.mod,
composer.json), SECURITY.md with GitHub's fallbacks; then global advisories per inferred package
(kept only when `source_code_location` is this repo), CVE and GHSA commit searches, security
issue/PR search, and (full) a silent-fix search. Output: a CVE map (fix commits, reverts,
releases, threads; GHSA ids alias to their CVE), a dated timeline with a URL per row, dependency
updates citing CVEs kept apart, silent-fix candidates, and the policy excerpt.

Live runs on expressjs/express and curl/curl filed #145–#149; all fixed: failed searches say
"unavailable", the map takes ids from every row, CI/dependency commits (by message, bot author,
or files touched — CI, lockfiles, requirements) are not fixes, releases without notes are named,
the policy shows 40 lines plus a pointer, reverts are labelled, and a repo with no GitHub
advisories says the project may publish elsewhere.
