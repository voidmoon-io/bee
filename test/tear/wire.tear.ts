// comb-wire codec model: load a frame, then edit, re-automate and truncate it through the real
// codec (crates/comb-wire/examples/wire_cli.rs), checking the codec's promises after every step.
//
// Build the host first: cargo build -p comb-wire --example wire_cli
// Set WIRE_TEST_BIN to an absolute path to test another build.
import { assert, choice, host, test, type Choice } from "@anomaly/tear/mbt";
import { resolve } from "node:path";
import { corpus, stacks } from "./wire-corpus";

const binary =
  process.env.WIRE_TEST_BIN ?? resolve(import.meta.dir, "../../target/debug/examples/wire_cli");

type Field = { path: string; bits: number; offset: number; expected: number | null; value: number; state: string };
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
  | { op: "load"; frame: keyof typeof corpus }
  | { op: "set"; path: string; value: number }
  | { op: "auto"; path: string }
  | { op: "truncate"; keep: number };
type Reply = { before: View | null; after: View };

// Read the original bit range even if changing a discriminator changed the stack.
function readBits(hex: string, field: Field): number {
  const bytes = Buffer.from(hex, "hex");
  let value = 0;
  for (let i = field.offset; i < field.offset + field.bits; i++) {
    value = value * 2 + ((bytes[i >> 3] >> (7 - (i & 7))) & 1);
  }
  return value;
}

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
    return { before, after: view };
  },
  observe: app => app.view,
});

export default test<Action, null, { wire: typeof wire }>({
  id: "wire-codec",
  maxSteps: 12,
  hosts: { wire },
  state: () => null,
  choices(w): Choice<Action>[] {
    const loads = (Object.keys(corpus) as (keyof typeof corpus)[]).map(frame => choice<Action>({ op: "load", frame }));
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
    const { before, after } = reply as Reply;
    const a = sent.action as Action;
    if (a.op === "load" || a.op === "truncate") {
      const input = a.op === "load" ? corpus[a.frame] : before!.hex.slice(0, a.keep * 2);
      assert(after.hex === input && after.edit_error === null, "input-exact");
      if (a.op === "load") {
        assert(after.kinds.join(">") === stacks[a.frame], "seed-dispatch", a.frame);
        const anomaly = a.frame === "ndp_zero" ? "LengthMismatch" :
          a.frame === "ipv4_options" ? "BadChecksum" : null;
        assert(anomaly === null ? after.anomalies.length === 0 :
          after.anomalies.length === 1 && after.anomalies[0].includes(anomaly), "seed-anomalies", a.frame);
        if (a.frame === "quoted_echo6") {
          assert(after.fields.find(f => f.path === "icmpv6[1].checksum")?.state === "preserve_stale",
            "quoted-checksum");
        }
      }
      return;
    }
    const field = before!.fields.find(f => f.path === a.path)!;
    const expected = a.op === "set" ? a.value : field.state === "auto" ? field.value : field.expected;
    // A new more-fragments flag can invalidate an inner automatic checksum or length.
    const fragment = a.op === "set" && a.value === 1 && /\.(mf|m)$/.test(a.path);
    if (after.edit_error !== null) {
      assert((expected === null || fragment) && after.edit_error.includes("pin a value"),
        "unexpected-refusal", after.edit_error);
      assert(after.hex === before!.hex, "refusal-atomic");
      return;
    }
    assert(expected !== null, "missing-context-needs-pin", a.path);
    assert(after.hex.length === before!.hex.length, "edit-size");
    assert(readBits(after.hex, field) === expected, "edit-sticks", a.path);
    if (a.op === "auto" && after.kinds.join(">") === before!.kinds.join(">")) {
      assert(after.fields.find(f => f.path === a.path)?.state === "auto", "auto-heals", a.path);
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
