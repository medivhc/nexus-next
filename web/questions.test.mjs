import { test } from "node:test";
import assert from "node:assert/strict";
import { buildReply, declineReply, replySummary, secondsLeft } from "./questions.mjs";

const q = (type, options = []) => ({ id: "0000000a", node: "home", agent: "ci", type, prompt: "？", options, deadline_ms: 0 });

// covers: R139
test("each question type turns card input into the answer the agent receives", () => {
  assert.deepEqual(buildReply(q("confirm"), { value: false }), { kind: "confirm", value: false });
  assert.ok(buildReply(q("confirm"), {}).error);
  const single = q("single", ["staging", "prod"]);
  assert.deepEqual(buildReply(single, { index: 1 }), { kind: "single", index: 1 });
  assert.ok(buildReply(single, { index: 2 }).error, "不存在的选项");
  const multi = q("multi", ["npm", "cargo", "pip"]);
  assert.deepEqual(buildReply(multi, { indices: [2, 0, 2] }), { kind: "multi", indices: [0, 2] });
  assert.ok(buildReply(multi, { indices: [] }).error, "多选至少一项");
  assert.deepEqual(buildReply(q("text"), { text: "修复登录" }), { kind: "text", text: "修复登录" });
  assert.ok(buildReply(q("text"), { text: "  " }).error);
  assert.ok(buildReply(q("text"), { text: "长".repeat(501) }).error, "文本回答有长度上限");
  assert.deepEqual(declineReply("  等我开完会 "), { kind: "decline", note: "等我开完会" });
  assert.equal([...declineReply("说".repeat(300)).note].length, 256);
});

// covers: R139
test("summaries and countdown say what the agent will get", () => {
  const multi = q("multi", ["npm", "cargo", "pip"]);
  assert.equal(replySummary(multi, { kind: "multi", indices: [0, 2] }), "已回答：npm、pip");
  assert.equal(replySummary(multi, { kind: "decline", note: "" }), "已拒答");
  assert.equal(secondsLeft(95_000, 0), "还剩 1 分 35 秒，超时后 agent 收到 timeout");
  assert.equal(secondsLeft(0, 5_000), "还剩 0 秒，超时后 agent 收到 timeout");
});
