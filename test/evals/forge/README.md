# Forge tool evals

These evals check that a real model can use bee's GitHub tools from start to finish. The runner
scores each case against GitHub itself, so the model's own account of what it did does not count.
There are two cases:

| Case | What the model does | Passes when |
|---|---|---|
| `history` | Summarises the security history of `yaml/pyyaml` with `gh_security_history` | It called the tool, finished, and the summary names all four CVEs that have GitHub advisories (CVE-2017-18342, CVE-2019-20477, CVE-2020-1747, CVE-2020-14343) |
| `pr` | Branches, commits, pushes with `git_push` and opens a PR with `gh_ensure_pr` on a repo you name | The PR exists on GitHub from the expected branch into the default branch, it contains the committed file, and the summary gives its URL |

The `pr` case writes to GitHub. Point it only at a throwaway repo you own. Whether the case passes
or fails, the runner closes the PR and deletes the branch afterwards.

```sh
export ANTHROPIC_API_KEY=...          # or whatever your provider reads
python3 test/evals/forge/run.py --bee ~/.local/bin/bee --provider provider.toml \
  --cases history --output /tmp/forge-eval-$(date +%s)
python3 test/evals/forge/run.py --bee ~/.local/bin/bee --provider provider.toml \
  --cases pr --repo you/scratch-repo --output /tmp/forge-eval-$(date +%s)
```

What you need:

- A `bee` build with the forge tools.
- A `gh` login, or `GH_TOKEN` set.
- The provider's API key in your environment.

Each run writes the following to `--output`:

- `results.json`: the checks, the tool calls, the seconds taken and the token usage.
- The full transcript of each case.

The runner exits 0 only when every case passes. No credential is printed or written to disk.

The codemode side of the same tools runs offline in `cargo test --test core forge_codemode::`. Those
tests use a fake GitHub and cover TypeScript and Python (`--features legacy-python`).
