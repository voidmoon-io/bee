// Fixed, local Rust maintenance checks. Only metadata leaves the subprocess.
if (!inputs.workflow_inputs.source) return { enabled: false };
const result = await tools.bash({ timeout_secs: 75, command: `python3 -I - <<'PY'
import collections, hashlib, json, pathlib, re, subprocess
root = pathlib.Path.cwd()
paths = subprocess.check_output(["git", "ls-files", "-z", "*.rs"]).decode().split(chr(0))
paths = sorted(set(paths) - {""})
if not paths:
    raise SystemExit("No tracked Rust source files")
rules = {
    "ignored-test": r"^#\\[ignore\\b",
    "deprecated": r"^#\\[deprecated\\b",
    "unfinished": r"^(?:todo|unimplemented)!\\s*[(\\[{]",
    "maintenance-note": r"^//+\\s*(?:TODO|FIXME|HACK)\\b",
    "merge-marker": r"^(?:<<<<<<< |>>>>>>> )",
}
patterns = [(key, re.compile(pattern)) for key, pattern in rules.items()]
documented_ignores = 0
matches = []
for path in paths:
    file = root / path
    if file.resolve() != file or not file.is_file():
        raise SystemExit("Missing or symlinked source file")
    seen = collections.Counter()
    with file.open(encoding="utf-8") as stream:
        for number, line in enumerate(stream, 1):
            text = line.strip()
            if re.match(r'^#\\[ignore\\s*=\\s*"[^"]*[^"\\s][^"]*"\\s*\\]', text):
                documented_ignores += 1
                continue
            for rule, pattern in patterns:
                if pattern.match(text):
                    digest = hashlib.sha256(text.encode()).hexdigest()[:24]
                    seen[rule, digest] += 1
                    matches.append([path, number, rule, digest, seen[rule, digest]])
                    break
print(json.dumps(dict(enabled=True, files=len(paths), documented_ignores=documented_ignores, matches=matches), separators=(",", ":")))
PY` });
if (result.is_error) throw new Error("Source scan failed: " + result.content);
return JSON.parse(result.content);
