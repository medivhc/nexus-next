import assert from "node:assert/strict";
import test from "node:test";
import { secondsBetween, summarize } from "./agent_delivery_math.mjs";

test("keeps unknown separate from zero and refuses reversed or local dates", () => {
  assert.equal(secondsBetween(null, "2026-12-05T01:06:27Z"), null);
  assert.equal(secondsBetween("2026-12-05T01:06:27Z", "2026-12-05T01:06:27Z"), 0);
  assert.throws(() => secondsBetween("2026-12-05T01:06:27Z", "2026-12-05T01:00:00Z"));
  assert.throws(() => secondsBetween("2026-12-05T01:06:27", "2026-12-05T01:07:00Z"));
});
test("does not call a failed or pending task complete", () => {
  const timestamps = { started: "2026-12-05T01:00:00Z", submitted: "2026-12-05T01:01:00Z",
    first_useful_feedback: "2026-12-05T01:03:00Z", ready_to_deliver: "2026-12-05T01:04:00Z" };
  assert.equal(summarize({ id: "A", delivered: false, timestamps }).task_elapsed_s, null);
  assert.equal(summarize({ id: "A", delivered: true, timestamps }).task_elapsed_s, 240);
  assert.equal(summarize({ id: "A", delivered: true, timestamps }).submission_to_first_feedback_s, 120);
  assert.throws(() => summarize({ id: "A", delivered: true }));
});
