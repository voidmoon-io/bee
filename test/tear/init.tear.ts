import { assert, choice, host, test } from "@anomaly/tear/mbt";
import { existsSync, readFileSync } from "node:fs";
import { bee, open, close } from "./cli";

type Action = { op: "init"; model: string };
const config = host({
  open, close,
  async act(dir: string, a: Action) {
    const { code, err } = await bee(dir, "init", "--provider", "mock", "--model", a.model);
    return { ok: code === 0, rejected: /exist/i.test(err) };
  },
  observe(dir: string) {
    const path = dir + "/bee/provider.toml";
    if (!existsSync(path)) return null;
    const file = Bun.TOML.parse(readFileSync(path, "utf8")) as { provider: { model: string } };
    return file.provider.model;
  },
});

export default test<Action, { winner: string | null }, { config: typeof config }>({
  id: "first-init-wins", maxSteps: 8, concurrency: 2, hosts: { config },
  state: () => ({ winner: null }),
  choices: () => ["a", "b"].map(model => choice<Action>({ op: "init", model })),
  act(w, a) { w.hosts.config.send(a); },
  reply(w, sent, result) {
    const r = result as { ok: boolean; rejected: boolean };
    assert(r.ok || r.rejected, "expected-init-result");
    if (r.ok) {
      assert(w.state.winner === null, "only-one-creator");
      w.state.winner = sent.action.model;
    }
  },
  check(w) {
    if (w.step > 0) assert(w.state.winner !== null, "one-creator-succeeded");
    assert(w.snapshots.config === w.state.winner, "preserve-first-model");
  },
});
