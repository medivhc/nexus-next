import { test } from "node:test";
import assert from "node:assert/strict";
import {
  approvalCard, endConfirmText, inboxView, mountInbox, NO_APPROVAL_GRANT, outcomeLabel, sessionCard,
} from "./inbox.mjs";

// 最小的假 DOM：只实现卡片用到的部分。
class FakeEl {
  constructor(tag) {
    this.tag = tag;
    this.children = [];
    this.dataset = {};
    this.attrs = {};
    this.className = "";
    this.hidden = false;
    this.disabled = false;
    this._text = "";
    const self = this;
    this.classList = { add: (c) => { self.className = `${self.className} ${c}`.trim(); } };
  }
  set textContent(t) { this.children = []; this._text = String(t); }
  get textContent() { return this._text + this.children.map((c) => c.textContent).join(""); }
  append(...kids) { for (const k of kids) { k.parent = this; this.children.push(k); } }
  insertBefore(k, ref) { k.parent = this; this.children.splice(this.children.indexOf(ref), 0, k); }
  remove() { if (this.parent) this.parent.children = this.parent.children.filter((c) => c !== this); }
  setAttribute(k, v) { this.attrs[k] = v; }
  closest() { return null; }
  all() { return [this, ...this.children.flatMap((c) => c.all())]; }
  querySelectorAll(sel) { return this.all().filter((e) => e.className.split(" ").includes(sel.replace(".", ""))); }
  buttons() { return this.all().filter((e) => e.tag === "button"); }
  button(text) { return this.buttons().find((b) => b.textContent === text); }
}
const doc = { createElement: (t) => new FakeEl(t), createTextNode: (t) => { const e = new FakeEl("#text"); e.textContent = t; return e; } };
const flush = () => new Promise((r) => setTimeout(r, 0));

const ticket = (over = {}) => ({
  id: "0000000a", node: "home", agent: "ci", via: "home", capability: "term.exec", resource: "home",
  detail: "echo ok", reason: "发版", created_at_ms: 0, deadline_ms: 60_000, signature_required: false, ...over,
});
const question = { id: "0000000b", node: "home", agent: "ci", type: "confirm", prompt: "继续部署吗？", options: [], reason: "", deadline_ms: 0 };
const agentSession = { node: "home", name: "deploy", agent: "ci", clients: 0, created_at_ms: 5, cols: 80, rows: 24 };
const device = (over = {}) => ({ node: "home", approver: true, approvals: [], questions: [], recent: [], sessions: [], ...over });

// covers: R171
test("the view merges devices, hides what the passkey cannot see and explains why", () => {
  const data = {
    devices: [
      device({ approvals: [ticket({ id: "b", deadline_ms: 9 }), ticket({ id: "a", deadline_ms: 3 })], questions: [question],
        recent: [{ kind: "approval", id: "x", node: "home", agent: "ci", summary: "ls", outcome: "approved_once", at_ms: 1 },
          { kind: "question", id: "y", node: "home", agent: "ci", summary: "？", outcome: "answered", at_ms: 2 }],
        sessions: [agentSession] }),
      device({ node: "laptop", approver: false }),
    ],
    unreachable: ["nas"],
    outdated: [],
  };
  const v = inboxView(data);
  assert.deepEqual(v.approvals.map((a) => a.id), ["a", "b"], "按截止时间排序");
  assert.deepEqual(v.recent.map((r) => r.id), ["y", "x"], "最近的结局新的在前");
  assert.equal(v.sessions.length, 1);
  assert.equal(v.noApprovalGrant, false);
  assert.ok(v.visible);
  // 本页已经裁决、等刷新确认的单子不再显示成待办。
  assert.deepEqual(inboxView(data, new Set(["a/home/a"])).approvals.map((a) => a.id), ["b"]);

  // F171-2：没有任何审批授权，只有会话：说明“没有审批授权”。
  const sessionsOnly = inboxView({ devices: [device({ approver: false, sessions: [agentSession] })], unreachable: [], outdated: [] });
  assert.equal(sessionsOnly.noApprovalGrant, true);
  assert.deepEqual([sessionsOnly.approvals.length, sessionsOnly.questions.length, sessionsOnly.recent.length], [0, 0, 0]);
  assert.ok(sessionsOnly.visible);
  // 什么都看不到：整个收件箱不出现。
  assert.equal(inboxView({ devices: [device({ approver: false })], unreachable: [], outdated: [] }).visible, false);
  // F171-6：版本较旧的设备要说明。
  assert.ok(inboxView({ devices: [device({ approver: false })], unreachable: [], outdated: ["home"] }).visible);
});

// covers: R171
test("outcomes and confirmations use the agreed wording", () => {
  assert.equal(outcomeLabel("approved_ttl"), "限时放行");
  assert.equal(outcomeLabel("approval_timeout"), "超时（按拒绝）");
  assert.equal(outcomeLabel("new_kind"), "未知结局（new_kind）");
  assert.equal(endConfirmText(agentSession), "结束会话 home/deploy？此操作记入审计");
});

// covers: R171
test("tickets offer once, ten minutes and deny with a note; signed tickets offer nothing", async () => {
  const calls = [];
  const card = approvalCard(doc, ticket(), async (kind, note) => { calls.push([kind, note]); });
  assert.deepEqual(card.buttons().map((b) => b.textContent), ["放行一次", "放行 10 分钟", "拒绝"]);
  card.all().find((e) => e.tag === "input").value = "  先跑单测 ";
  card.button("拒绝").onclick();
  await flush();
  card.button("放行 10 分钟").onclick();
  await flush();
  assert.deepEqual(calls, [["deny", "先跑单测"], ["ttl", ""]]);

  // 失败时说明原因，按钮恢复。
  const failing = approvalCard(doc, ticket(), async () => { throw new Error("审批单已有结局"); });
  failing.button("放行一次").onclick();
  await flush();
  assert.ok(failing.textContent.includes("审批单已有结局"));
  assert.ok(failing.buttons().every((b) => !b.disabled));

  // F171-4：需本人签名的单子只显示，不给任何按钮。
  const signed = approvalCard(doc, ticket({ signature_required: true }), async () => assert.fail("不应裁决"));
  assert.equal(signed.buttons().length, 0);
  assert.ok(signed.textContent.includes("需本人签名"));
});

// covers: R171
test("agent sessions: read-only view toggles, enter, and end only after confirming", async () => {
  const log = [];
  let confirmAnswer = false;
  const actions = {
    watch: (s, host, onEnd) => { log.push(`watch ${s.name}`); return () => log.push("stop"); },
    enter: (s) => log.push(`enter ${s.name}`),
    confirm: (text) => { log.push(text); return confirmAnswer; },
    kill: async (s) => { log.push(`kill ${s.name}`); },
  };
  const card = sessionCard(doc, agentSession, actions);
  card.button("只读查看").onclick();
  assert.ok(card.textContent.includes("只读：不发送按键、不改变尺寸"));
  card.button("停止查看").onclick();
  card.button("结束").onclick();
  await flush();
  confirmAnswer = true;
  card.button("结束").onclick();
  await flush();
  card.button("进入终端").onclick();
  assert.deepEqual(log, [
    "watch deploy", "stop",
    "结束会话 home/deploy？此操作记入审计",
    "结束会话 home/deploy？此操作记入审计", "kill deploy",
    "enter deploy",
  ], "取消确认时不结束");
  assert.ok(card.textContent.includes("已结束"));
});

// covers: R171
test("the mounted inbox renders sections, notes and decides through the session", async () => {
  const root = new FakeEl("div");
  root.querySelectorAll = () => [];
  let data = {
    devices: [device({ approver: false, sessions: [agentSession] })],
    unreachable: ["nas"], outdated: ["old"],
  };
  const decided = [];
  const session = {
    inbox: async () => JSON.stringify(data),
    approval_decide: async (...args) => { decided.push(args); },
    question_answer: async () => "answered",
    session_kill: async () => {},
  };
  const timers = [];
  const views = [];
  const stop = mountInbox(doc, root, session, { watch: () => () => {}, enter: () => {}, confirm: () => true, onView: (v) => views.push(v) }, {
    setTimer: (fn) => { timers.push(fn); return timers.length; }, clearTimer: () => {},
  });
  await flush();
  assert.equal(root.hidden, false);
  const text = root.textContent;
  assert.ok(text.includes(NO_APPROVAL_GRANT), text);
  assert.ok(text.includes("old 的 Nexus 版本较旧"), text);
  assert.ok(text.includes("没能问到：nas"), text);
  assert.ok(text.includes("home / deploy"), text);
  assert.ok(!text.includes("放行一次"), "没有审批授权时没有审批单");

  data = { devices: [device({ approvals: [ticket()] })], unreachable: [], outdated: [] };
  await timers.at(-1)();
  const card = root.all().find((e) => e.dataset.key === "home/0000000a");
  assert.ok(card, "单子出现在收件箱里");
  // R175：每次刷新把视图交给门户（标待办数）。
  assert.deepEqual(views.map((v) => v.approvals.length), [0, 1]);
  assert.ok(!root.textContent.includes(NO_APPROVAL_GRANT));
  card.button("放行一次").onclick();
  await flush();
  assert.deepEqual(decided, [["home", "0000000a", "once", 600000, ""]]);
  assert.ok(!root.all().some((e) => e.dataset.key === "home/0000000a"), "裁决后卡片去掉");
  stop();
});
