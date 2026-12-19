// Only derived fields leave this stage. The runner forwards all runtime inputs
// and stage outputs to agents, so read the private snapshot inside the script.
const local = inputs.workflow_inputs.snapshot;
const { scan, source, security } = inputs.outputs;
let data = local ? JSON.parse((await tools.read_file({ path: local })).content) : inputs.workflow_inputs;
if (scan?.enabled || source?.enabled || security?.enabled) {
  const approvals = data.approvals ?? {};
  const findings = (scan?.matches ?? []).map(([index, name, version, advisory]) => {
    const path = scan.paths[index];
    const id = [path, name, version, advisory].join(":");
    return { id, path, approved: approvals[id] };
  });
  for (const [path, line, rule, digest, occurrence] of source?.matches ?? []) {
    const id = ["rust", path, rule, digest, occurrence].join(":");
    findings.push({ id, path, line, rule, approved: approvals[id] });
  }
  for (const [path, line, rule, digest, occurrence] of security?.matches ?? []) {
    const id = ["security", path, rule, digest, occurrence].join(":");
    findings.push({ id, path, line, rule, approved: approvals[id] });
  }
  data = { baseline: data.baseline ?? { findings: [] }, current: { findings }, coverage_complete: true };
}
const { baseline, current, changed_paths, coverage_complete } = data;
const scope = changed_paths == null ? null : new Set(changed_paths);
if (changed_paths?.some(path => typeof path !== "string" || !path)) {
  throw new Error("Expected nonempty changed paths");
}

const states = new Set(["confirmed", "false_positive", "fixed", "duplicate", "deferred"]);
function index(view) {
  if (!Array.isArray(view.findings)) throw new Error("Expected a Bee finding view");
  const entries = new Map();
  for (const f of view.findings) {
    if (typeof f.id !== "string" || !f.id || typeof f.path !== "string" || !f.path || entries.has(f.id)) {
      throw new Error("Missing finding ID or path, or duplicate ID in view");
    }
    if (f.verdict != null && !states.has(f.verdict.state)) {
      throw new Error("Unknown human verdict");
    }
    entries.set(f.id, f);
  }
  return entries;
}

const previous = index(baseline);
const rows = [];
const currentById = index(current);
for (const f of currentById.values()) {
  if (scope && !scope.has(f.path)) continue;
  const prior = previous.get(f.id);
  rows.push({
    id: f.id,
    ...(local == null ? { path: f.path } : {}),
    ...(f.rule && (source?.enabled || security?.enabled) ? { path: f.path, line: f.line, rule: f.rule } : {}),
    is_new: !prior,
    verdict: f.verdict?.state ?? prior?.verdict?.state ?? null,
    impact: f.impact === "proven" ? "proven" : "asserted",
  });
}
const complete = coverage_complete === true &&
  [baseline, current].every(v => v.skipped === undefined || v.skipped === 0);
if (local != null && complete) {
  for (const row of rows) {
    if (!row.is_new || row.verdict) continue;
    const { approved: packet, cached_advisory: cached } = currentById.get(row.id);
    if (cached != null) {
      if (packet || !["supported", "contradicted", "insufficient", "disagreement"].includes(cached)) {
        throw new Error("Invalid cached advisory");
      }
      row.cached = cached;
    }
    if (!packet) continue;
    const { claim, evidence } = packet;
    if (![claim, evidence].every(v => typeof v === "string" && v.trim() && v.length <= 2000)) {
      throw new Error("Invalid approved packet");
    }
    row.packet = { claim, evidence };
  }
}
return { rows, complete };
