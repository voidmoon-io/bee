// Fixed command. No workflow input, path or model output is interpolated.
if (!inputs.workflow_inputs.scan) {
  if (!inputs.workflow_inputs.snapshot && !inputs.workflow_inputs.source && !inputs.workflow_inputs.security) throw new Error("Provide snapshot or enable a scan");
  return { enabled: false };
}
const result = await tools.bash({ timeout_secs: 75, command: `python3 -I - <<'PY'
import json, pathlib, subprocess
root = pathlib.Path.cwd()
paths = subprocess.check_output(["git", "ls-files", "-z", "*Cargo.lock"]).decode().split(chr(0))
paths = [p for p in paths if pathlib.Path(p).name == "Cargo.lock"]
if not paths or any(not (root / p).is_file() or (root / p).resolve() != root / p for p in paths):
    raise SystemExit("Missing or symlinked Cargo lockfile")
cmd = ["osv-scanner", "scan", "source", "--offline", "--format", "json"]
for path in paths:
    cmd.extend(["-L", path])
run = subprocess.run(cmd, text=True, capture_output=True, timeout=60)
if run.returncode not in (0, 1):
    raise SystemExit("OSV failed: " + run.stderr[-500:])
# OSV omits clean files from results. Require positive coverage for each input.
lines = run.stderr.splitlines()
if not any("Loaded crates.io local db from " in line for line in lines):
    raise SystemExit("No crates.io database loaded")
counts = {}
for path in paths:
    prefix = "Scanned " + str(root / path) + " file and found "
    counts[path] = int(next(line[len(prefix):].split()[0] for line in lines if line.startswith(prefix)))
    if counts[path] <= 0:
        raise SystemExit("Empty lockfile scan")
matches = []
for source in json.loads(run.stdout)["results"] or []:
    path = str(pathlib.Path(source["source"]["path"]).relative_to(root))
    if path not in counts:
        raise SystemExit("Unexpected OSV source")
    for item in source["packages"]:
        pkg = item["package"]
        for group in item["groups"]:
            ids = sorted(group["ids"])
            advisory = next((x for x in ids if x.startswith("RUSTSEC-")), ids[0])
            matches.append([paths.index(path), pkg["name"], pkg["version"], advisory])
if bool(matches) != (run.returncode == 1):
    raise SystemExit("OSV result and status disagree")
print(json.dumps(dict(enabled=True, paths=paths, counts=counts, matches=matches), separators=(",", ":")))
PY` });
if (result.is_error) throw new Error("Dependency scan failed: " + result.content);
return JSON.parse(result.content);
