const { compare, triage } = inputs.outputs;
const counts = { review: 0, needs_evidence: 0, known: 0, adjudicated: 0 };
for (const item of triage) counts[item.action]++;
const pending = counts.review + counts.needs_evidence;
const decision = !compare.complete ? "incomplete" :
    pending && inputs.workflow_inputs.gate ? "gate_failed" :
    pending ? "review" : "clear";

// Keep untrusted ledger text out of the publishable summary.
const advisories = inputs.outputs.assess?.advisories;
const scan = inputs.outputs.scan;
const summary = scan?.enabled ? {
  unique_advisories: new Set(scan.matches.map(m => m[3])).size,
  lockfiles: scan.paths.map((path, i) => ({
    path, packages: scan.counts[path], matches: scan.matches.filter(m => m[0] === i).length,
  })),
} : null;
const source = inputs.outputs.source;
const rules = {};
for (const match of source?.matches ?? []) rules[match[2]] = (rules[match[2]] ?? 0) + 1;
const maintenance = source?.enabled ? {
  files: source.files, documented_ignores: source.documented_ignores, matches: source.matches.length, rules,
} : null;
const security = inputs.outputs.security;
const findings = security?.enabled ? {
  files: security.files, matches: security.matches.length,
  rules: security.rules, categories: security.categories, severities: security.severities,
} : null;
const markdown = [
  ...(maintenance ? [
    "## Rust source maintenance",
    "- Files scanned: " + maintenance.files,
    "- Documented test exclusions (informational): " + maintenance.documented_ignores,
    "- Review markers: " + maintenance.matches,
    ...Object.entries(rules).map(([name, count]) => "- " + name + ": " + count),
    "",
  ] : []),
  ...(findings ? [
    "## Security pattern scan",
    "- Files scanned: " + findings.files,
    "- Pattern matches: " + findings.matches,
    ...Object.entries(findings.rules).map(([name, count]) => "- " + name + ": " + count),
    "Pattern matches are review candidates, not confirmed vulnerabilities.",
    "",
  ] : []),
  summary ? "## Bee dependency advisory scan" : "## Bee finding comparison",
  ...(summary ? [
    "- Lockfiles scanned: " + summary.lockfiles.length,
    "- Distinct advisory IDs: " + summary.unique_advisories,
    "- Lockfile matches: " + scan.matches.length,
    "Matches include maintenance notices. Reachability has not been evaluated.",
  ] : []),
  "",
  "Decision: **" + decision + "**",
  "",
  (summary || maintenance || findings ? "- New matches awaiting review: " : "- New findings awaiting review: ") + pending,
  "  - Proven impact: " + counts.review,
  "  - Needs evidence: " + counts.needs_evidence,
  "- Previously seen without verdict: " + counts.known,
  "- With human verdict: " + counts.adjudicated,
  ...(advisories ? ["- AI assessments: " + advisories.length + " of " + pending] : []),
].join("\n");
return { decision, counts, pending, markdown,
  ...(maintenance ? { source: maintenance } : {}),
  ...(findings ? { security: findings } : {}),
  ...(summary ? { scan: summary } : {}),
  ...(advisories ? { advisories } : {}) };

