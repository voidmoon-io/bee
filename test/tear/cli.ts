import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

const binary = process.env.BEE_TEST_BIN ?? resolve(import.meta.dir, "../../target/release/bee");

export function open() {
  return mkdtempSync(join(tmpdir(), "bee-tear-"));
}

export function close(dir: string) {
  rmSync(dir, { recursive: true, force: true });
}

export async function bee(dir: string, ...args: string[]) {
  const child = Bun.spawn([binary, ...args], {
    cwd: dir, env: { HOME: dir, XDG_CONFIG_HOME: dir, PATH: "/usr/bin:/bin" },
    stdin: "ignore", stdout: "pipe", stderr: "pipe",
  });
  const [code, out, err] = await Promise.all([
    child.exited, new Response(child.stdout).text(), new Response(child.stderr).text(),
  ]);
  return { code, out, err };
}
