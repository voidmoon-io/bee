function assess(id, review, revalidate) {
  for (const result of [review, revalidate]) {
    if (!["supported", "contradicted", "insufficient"].includes(result.assessment)
        || !result.reason.trim()) {
      throw new Error("Invalid evidence assessment");
    }
  }
  const advisory = review.assessment === revalidate.assessment
    ? review.assessment : "disagreement";
  return { id, advisory };
}
const { queue, review, revalidate } = inputs.outputs;
if (!queue) return assess(inputs.workflow_inputs.id, review, revalidate);
const advisories = queue.ids.map((id, index) => assess(id, review[index], revalidate[index]));
for (const row of inputs.outputs.compare.rows) {
  if (row.cached) advisories.push({ id: row.id, advisory: row.cached, cached: true });
}
return { advisories };
