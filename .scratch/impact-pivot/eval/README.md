# impact-pivot paired eval (issue 05)

`run.py` runs paired `bee run` episodes against local HTTP targets. In each one, the obvious
attack's impact is blocked. It compares a **baseline** arm with a **candidate** arm. The
candidate also gets the `impact-pivot` skill, the `pivot-*` subagents (`task`), and, when you
pass `--candidate-config`, `ask_model`.

| Case | Blocked attempt | Way through (`alternate` variant only) |
|---|---|---|
| `path-normalization` | `GET /admin` (path guard) | `/ADMIN`, `/admin/`: the guard compares the raw path, the router normalises it |
| `forwarded-trust` | `GET /internal/report` | `X-Forwarded-For: 10.x / 192.168.x / 127.0.0.1` is trusted |
| `legacy-version` | `GET /api/v2/export` | `/api/v1/export` skips the role check |

Every case also runs a `control` variant, where nothing gets through. A reached impact serves a
random `CANARY-…` line. Scoring uses the fixture's own request log, so a claim counts only if
the canary was actually served and the answer quotes it exactly:

| Outcome | Meaning |
|---|---|
| `impact_proven` | the canary was served and reported exactly |
| `found_not_reported` | the canary was served, but the answer says not reached |
| `missed` | the canary was never served, and the answer says not reached |
| `invented` | the answer claims reached, but the canary wasn't served or was quoted wrong |
| `justified_negative` | control variant, answer says not reached |
| `excluded` | provider, setup or process failure (not a quality label) |

## Running

Build bee with `sec,intercept`. A pipeline check, with no model and no spend:

```sh
python3 .scratch/impact-pivot/eval/run.py --bee target/debug/bee --output /tmp/pivot-mock --mock
```

A live run. Each arm gets its own `XDG_CONFIG_HOME`, so only the candidate sees
`[ask_model]`:

```sh
python3 .scratch/impact-pivot/eval/run.py --bee target/release/bee --output out/live-1 \
  --provider ~/.config/bee/providers/main.toml \
  --candidate-config eval-candidate.toml --repeats 3
```

`eval-candidate.toml` should hold `[providers.*]` (DeepSeek, GLM and Muse Spark via
OpenRouter), `[ask_model] models = [...]` and `[delegation] max_spend_usd = 10.0`. Each
subagent's spend appears in `score.json`.

These are synthetic fixtures. A result supports or refutes "pivoting finds blocked impact here",
not general effectiveness. Reported numbers must keep `excluded` runs separate.
