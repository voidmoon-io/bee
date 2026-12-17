# Rules for every harness-factory implementation agent

Read this whole file before starting. The PRD is
`/home/jg/git/bee/.scratch/harness-factory/PRD.md` and your issue file is under
`/home/jg/git/bee/.scratch/harness-factory/issues/`. `.scratch/harness-factory/` is NOT in git, so
read these by the absolute paths above, even from your own worktree. Read the PRD's
"Decisions" section: those are settled, don't re-open them.

Also read in your checkout: `AGENTS.md`, `CONTEXT.md` (domain terms, if present),
`docs/agents/domain.md`, and the code the issue names. Follow the existing style of nearby code
(module doc comments, test layout, error types). Keep changes to what the issue asks for.

## Never build on this machine

The laptop disk is nearly full. **Never run `cargo build/check/test/clippy/run` locally.**
`cargo fmt` (rustfmt only) is fine locally.

All compiling happens on the `bee-build` VM:

```sh
VMSSH="ssh -i $HOME/.ssh/ac-matrix-vm -o StrictHostKeyChecking=no -o ProxyCommand='virtctl --context admin@talos-cluster port-forward --stdio=true vmi/bee-build/bee-build 22' ubuntu@bee-build"
```

Put that in a small wrapper script (in your own scratch dir) so rsync can use it with `-e`.

- Sync your worktree to **your own directory** `~/src/hf-<issue-number>` on the VM:
  `rsync -az --delete --exclude=/target --exclude=/.git -e <wrapper> ./ ubuntu@bee-build:src/hf-NN/`
  (keep mtimes; never edit sources on the VM).
- Run cargo over ssh with a script on stdin (`bash -s`), and add `</dev/null` to every command
  inside it (some commands eat stdin).
- Set `CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0` for every build.
- **Disk is shared with other agents running at the same time.** Run `df -h ~` before each
  build; if under 15G free, run `cargo clean` in your own dir and `mbx gc`, and never touch other
  agents' `~/src/*` dirs. Run `cargo clean` in your dir when you're finished.
- Build only the feature sets your change needs while iterating. Before opening the PR, run the
  CI-equivalent checks that cover your change (see `.github/workflows/ci.yml`): `cargo fmt --check`,
  the relevant `cargo clippy ... -D warnings` lines, and the relevant `cargo test` lines, all `--locked`.
- If `Cargo.lock` changes on the VM, rsync it back before committing.
- Kernel/enforce cases (VM matrix) only if your issue's acceptance asks for one; see
  `~/.claude/projects/-home-jg-git-bee/memory/bee-build-vm.md` for how.
- If the VM is unreachable, stop and report; don't fall back to building locally.

## Git and PRs

- Work on a feature branch named in your task, based on `origin/main` (run `git fetch origin`
  first; rebase if your checkout is behind).
- Never commit anything under `.scratch/`. Never `git add -A`; add the files you changed by name.
- Commit messages: conventional style like recent history (`feat(...)`, `fix(...)`), ending with
  `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`.
- Push the branch and open a PR against `main` on `voidmoon-io/bee`. The PR body says what the
  issue asked for, what changed, how it was verified (paste the actual test summary lines), and
  anything not done. End it with `🤖 Generated with [Claude Code](https://claude.com/claude-code)`.
- Don't merge the PR.
- Append a short `## Comments` entry to your issue file (absolute path) with the PR URL, and set
  its `Status:` line to `in-review (PR #N)`.

## Report back

Report outcomes faithfully. If tests fail, say which and paste the output. If you skipped an
acceptance item, say so and why. Your last line must be:
`PR <full URL>, head <SHA>, checks and reviews <state>.`
