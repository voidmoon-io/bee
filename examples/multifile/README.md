# Two-file completion experiment

Run from the repository root on Linux with Bubblewrap, user namespaces,
Python 3.10+ at /usr/bin/python3 and a merged /usr layout.

```sh
cargo build --no-default-features --example multifile
cd examples/multifile
python3 -B -m unittest test_multifile
python3 -B run.py
```

The last command uses intentionally invalid responses to exercise the turn
limit. For paid calls use `python3 -B run.py --live` with an OpenRouter key
redirected to stdin. Save stdout to a new JSONL file. The driver reuses the
DeepSeek Flash request settings in ../completion_contract/live.py.

Each trial sends the two starting files and task to the model. The driver
replays the same first submission into three Bee episodes through a MockModel
adapter. Bee processes Finish calls and routes retry feedback through the
conversation. Plain accepts immediately. Review always requests another
submission. Guided requests a second submission only on failed probes and
includes the failed expectations. A second rejection exhausts the turn limit.
Each response supplies two complete files, without repository or shell tools.

The Python driver runs generated modules in fresh Bubblewrap namespaces
with a temporary filesystem and read-only /usr. It checks returned values
outside the worker. Final scoring adds withheld examples. Probes are authored
per task and cover selected behavior only. They cannot prove implementation
details such as whether pages delegates to chunks. The worker runs candidate
code alongside probes, so this is a cooperative benchmark only.

In results.jsonl, all first submissions passed all probes across five tasks
run twice. Review used 7,540 tokens and the other arms each used 2,856.
Actual shared spend was $0.00198362. The trial exercised no live repairs.
The offline tests exercise a known repair and check reference solutions.
