// Delivery experiment metrics; durations are elapsed time, never summed across parallel jobs.
export function secondsBetween(start, end) {
  if (start == null || end == null) return null;
  for (const value of [start, end]) {
    if (typeof value !== "string" || !/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?Z$/.test(value)
        || !Number.isFinite(Date.parse(value))) throw new Error("expected an unambiguous UTC timestamp");
  }
  const delta = Date.parse(end) - Date.parse(start);
  if (delta < 0) throw new Error("timestamps are out of order");
  return delta / 1000;
}

export function summarize(record) {
  const times = record.timestamps ?? {};
  if (record.delivered === true && (!times.ready_to_deliver || !times.started)) {
    throw new Error("a delivered task requires start and ready evidence");
  }
  if (times.first_useful_feedback && !times.submitted) {
    throw new Error("feedback requires the tracked submission time");
  }
  return {
    id: record.id,
    arm: record.arm ?? null,
    task_elapsed_s: record.delivered === true ? secondsBetween(times.started, times.ready_to_deliver) : null,
    submission_to_first_feedback_s: secondsBetween(times.submitted, times.first_useful_feedback),
    runner_queue_s: secondsBetween(times.queued, times.job_started),
    runner_execution_s: secondsBetween(times.job_started, times.job_finished),
    verified: record.delivered === true,
    human_reviews: record.human_reviews ?? null,
    integration_rework_count: record.integration_rework_count ?? null,
    agent_cost_units: record.agent_cost_units ?? null,
  };
}
