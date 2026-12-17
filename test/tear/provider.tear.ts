import { assert, choice, host, test } from "@anomaly/tear/mbt";
import { readFileSync } from "node:fs";
import { bee, close, open } from "./cli";

type Action = { op: "configure"; model: string };
type Reply = { accepted: boolean; resolved: string | null; previewSafe?: boolean };

// Each init/doctor pair gets its own home so concurrent writes cannot mask
// serialization bugs. The requested name is already on the sent action.
const provider = host({
  open: () => ({}),
  async act(_: object, a: Action): Promise<Reply> {
    const dir = open();
    try {
      const init = await bee(dir, "init", "--provider", "mock", "--model", a.model);
      if (init.code !== 0) return { accepted: false, resolved: null };
      const path = dir + "/bee/provider.toml";
      const before = readFileSync(path);
      const preview = await bee(dir, "init", "--force", "--dry-run", "--provider", "mock",
        "--model", "preview-only");
      const report = await bee(dir, "doctor", "--json");
      const resolved = JSON.parse(report.out).providers[0]?.model ?? null;
      return { accepted: true, resolved, previewSafe: preview.code === 0 && before.equals(readFileSync(path)) };
    } finally {
      close(dir);
    }
  },
  observe: () => ({}),
});

export default test<Action, undefined, { provider: typeof provider }>({
  id: "provider-roundtrip", hosts: { provider }, concurrency: 2, maxSteps: 6,
  choices: () => ["org/model", "local\\test", 'local"test'].map(model =>
    choice<Action>({ op: "configure", model })),
  act(w, a) { w.hosts.provider.send(a); },
  reply(_, sent, result) {
    const r = result as Reply;
    if (sent.action.model === "org/model") assert(r.accepted, "ordinary-name-accepted");
    if (r.accepted) {
      assert(r.previewSafe, "dry-run-preserves-provider");
      assert(r.resolved === sent.action.model, "accepted-name-roundtrips");
    }
  },
});
