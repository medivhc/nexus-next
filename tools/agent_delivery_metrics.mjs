import { readFile } from "node:fs/promises";
import { secondsBetween, summarize } from "./agent_delivery_math.mjs";

const file = process.argv[2];
if (!file) {
  console.error("usage: node tools/agent_delivery_metrics.mjs cohort.json");
  process.exitCode = 2;
} else {
  try {
    const data = JSON.parse(await readFile(file, "utf8"));
    const historical_jobs = (data.historical_jobs ?? []).map((job) => ({
      label: job.label, pr: job.pr, runner_execution_s: secondsBetween(job.started_at, job.completed_at),
      job_outcome: job.job_outcome, observed: job.observed, source: job.source,
    }));
    const cases = (data.cases ?? []).map(summarize);
    console.log(JSON.stringify({ historical_jobs, cases, comparable_completed_cases: cases.filter((r) => r.verified).length }, null, 2));
  } catch (error) {
    console.error(error.message);
    process.exitCode = 1;
  }
}
