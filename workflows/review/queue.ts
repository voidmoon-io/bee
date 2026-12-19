const { compare, triage } = inputs.outputs;
const items = [];
const ids = [];
for (const [i, row] of compare.rows.entries()) {
  if (!row.packet || !["review", "needs_evidence"].includes(triage[i].action)) continue;
  ids.push(row.id);
  items.push(row.packet);
}
return { ids, items };
