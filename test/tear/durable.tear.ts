import { assert, choice, host, test } from "@anomaly/tear/mbt";
import { existsSync, statSync, writeFileSync } from "node:fs";
import { bee, close, open } from "./cli";

type Action = { op: "submit" | "resume"; id: string };

const session = host({
  open() {
    const dir = open();
    writeFileSync(dir + "/provider.toml", `
[provider]
provider = "mock"
[[provider.script]]
tool = "bash"
args = { command = "printf x >> effects" }
[[provider.script]]
text = "done"
`);
    return dir;
  },
  close,
  async act(dir: string, a: Action) {
    const args = a.op === "resume" ? ["--resume", a.id] : ["--task", "test", "--request-id", a.id];
    const { code, out, err } = await bee(dir, "run", "--host", "--tools", "bash",
      "--provider", dir + "/provider.toml", "--session-dir", dir + "/session",
      "--session-id", "trial", ...args);
    if (code && err.includes("already has an active writer")) return "busy";
    if (!code && JSON.parse(out).status.status === "completed") return "completed";
    return err.replaceAll(dir, "<home>");
  },
  observe(dir: string) {
    const path = dir + "/effects";
    return existsSync(path) ? statSync(path).size : 0;
  },
});

export default test<Action, string[], { session: typeof session }>({
  id: "durable-effects", hosts: { session }, concurrency: 2, maxSteps: 8,
  state: () => [],
  choices(w) {
    return [
      ...["a", "b"].map(id => choice<Action>({ op: "submit", id })),
      ...w.state.map(id => choice<Action>({ op: "resume", id })),
    ];
  },
  act(w, a) { w.hosts.session.send(a); },
  reply(w, sent, result) {
    if (result === "busy") return;
    assert(result === "completed", "request-completes");
    if (!w.state.includes(sent.action.id)) w.state.push(sent.action.id);
  },
  check(w) {
    if (w.step > 0) assert(w.state.length > 0, "writer-made-progress");
    assert(w.snapshots.session === w.state.length, "one-effect-per-request");
  },
});
