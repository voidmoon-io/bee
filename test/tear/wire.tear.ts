// comb-wire codec model: load a frame, then edit, re-automate and truncate it through the real
// codec (crates/comb-wire/examples/wire_cli.rs), checking the codec's promises after every step.
//
// Build the host first: cargo build -p comb-wire --example wire_cli
// Set WIRE_TEST_BIN to an absolute path to test another build.
import { assert, choice, host, test, type Choice } from "@anomaly/tear/mbt";
import { resolve } from "node:path";
import { corpus } from "./wire-corpus";

const binary =
  process.env.WIRE_TEST_BIN ?? resolve(import.meta.dir, "../../target/debug/examples/wire_cli");

type Field = { path: string; bits: number; value: number; state: string };
type View = {
  hex: string;
  edit_error: string | null;
  captured_exact: boolean;
  declared_exact: boolean;
  json_exact: boolean;
  kinds: string[];
  fields: Field[];
  anomalies: string[];
};
type Action =
  | { op: "load"; frame: string }
  | { op: "set"; path: string; value: number }
  | { op: "auto"; path: string }
  | { op: "truncate"; keep: number };
type Reply = {
  error: string | null;
  before: { kinds: string[]; pinned: string[] };
  after: { kinds: string[]; field: Field | null };
};

function wireCli(hex: string, edit?: unknown): View {
  const out = Bun.spawnSync([binary], {
    stdin: Buffer.from(JSON.stringify({ first: "ethernet", hex, edit })),
    stdout: "pipe",
    stderr: "pipe",
  });
  if (out.exitCode !== 0) throw new Error(`wire_cli exited ${out.exitCode}: ${out.stderr}`);
  return JSON.parse(out.stdout.toString());
}

type App = { view: View | null };

const wire = host<App, Action, Reply, View | null>({
  open: () => ({ view: null }),
  act(app, a) {
    const before = app.view;
    let view: View;
    if (a.op === "load") view = wireCli(corpus[a.frame]);
    else if (a.op === "truncate") view = wireCli(before!.hex.slice(0, a.keep * 2));
    else if (a.op === "set") view = wireCli(before!.hex, { set: { path: a.path, value: { uint: a.value } } });
    else view = wireCli(before!.hex, { auto: { path: a.path } });
    app.view = view;
    const path = a.op === "set" || a.op === "auto" ? a.path : null;
    return {
      error: view.edit_error,
      before: {
        kinds: before?.kinds ?? [],
        pinned: (before?.fields ?? []).filter(f => f.state === "pinned").map(f => f.path),
      },
      after: { kinds: view.kinds, field: view.fields.find(f => f.path === path) ?? null },
    };
  },
  observe: app => app.view,
});

const sameKinds = (a: string[], b: string[]) => a.length === b.length && a.every((k, i) => k === b[i]);

export default test<Action, null, { wire: typeof wire }>({
  id: "wire-codec",
  maxSteps: 12,
  hosts: { wire },
  state: () => null,
  choices(w): Choice<Action>[] {
    const loads = Object.keys(corpus).map(frame => choice<Action>({ op: "load", frame }));
    const view = w.snapshots.wire;
    if (!view) return loads;
    const edits = view.fields.flatMap(f => {
      const max = 2 ** f.bits - 1;
      const sets = [0, 1, max].map(value => choice<Action>({ op: "set", path: f.path, value }, 4));
      const computed = f.state !== "plain";
      return computed ? [...sets, choice<Action>({ op: "auto", path: f.path }, 12)] : sets;
    });
    const len = view.hex.length / 2;
    const cuts = len > 14 ? [len - 1, len - 4, 14 + Math.floor((len - 14) / 2)] : [];
    return [
      ...loads,
      ...edits,
      ...cuts.map(keep => choice<Action>({ op: "truncate", keep }, 4)),
    ];
  },
  act(w, a) {
    w.hosts.wire.send(a);
  },
  reply(_w, sent, reply) {
    const r = reply as Reply;
    const a = sent.action as Action;
    if (r.error !== null) {
      // A refused edit is fine; it must say why.
      assert(r.error.length > 0, "edit-error-explains");
      return;
    }
    const unchanged = sameKinds(r.before.kinds, r.after.kinds);
    if (a.op === "set" && unchanged && r.after.field) {
      assert(r.after.field.value === a.value, "edit-sticks",
        `${a.path} = ${a.value}, read back ${r.after.field.value}`);
    }
    if (a.op === "auto" && unchanged && r.after.field) {
      const otherLies = r.before.pinned.filter(p => p !== a.path);
      if (otherLies.length === 0) {
        assert(r.after.field.state !== "pinned", "auto-heals",
          `${a.path} is still a lie after auto: ${JSON.stringify(r.after.field)}`);
      }
    }
  },
  check(w) {
    const v = w.snapshots.wire;
    if (!v) return;
    w.collect(v.kinds.join(">"), "stack");
    assert(v.captured_exact, "byte-exact-captured", v.hex);
    assert(v.declared_exact, "byte-exact-declared", v.hex);
    assert(v.json_exact, "json-exact", v.hex);
  },
});
