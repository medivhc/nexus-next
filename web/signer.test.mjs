import { test } from "node:test";
import assert from "node:assert/strict";
import { makeSign, resultBanner, signedActions, signerError, signerRow, signersSection, statusPill, UV_UNSUPPORTED } from "./signer.mjs";
import { approvalCard, mountInbox } from "./inbox.mjs";

// 最小的假 DOM：只实现用到的部分（同 inbox.test.mjs）。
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
  byClass(c) { return this.all().find((e) => e.className.split(" ").includes(c)); }
}
const doc = { createElement: (t) => new FakeEl(t) };
const flush = () => new Promise((r) => setTimeout(r, 0));
const named = (name, message = name) => Object.assign(new Error(message), { name });

const ticket = (over = {}) => ({
  id: "0000000a", node: "home", agent: "ci", via: "home", capability: "term.exec", resource: "home",
  detail: "echo ok", reason: "发版", created_at_ms: 0, deadline_ms: 60_000, signature_required: true, ...over,
});

// covers: R172
test("makeSign asks only this login's passkey for a user-verified assertion over the target's challenge", async () => {
  let asked = null;
  const credentials = {
    get: async (o) => {
      asked = o;
      return { rawId: new Uint8Array([1, 2]).buffer, response: { clientDataJSON: new Uint8Array([3]).buffer, authenticatorData: new Uint8Array([4]).buffer, signature: new Uint8Array([5]).buffer } };
    },
  };
  const cred = new Uint8Array([1, 2]);
  const challenge = new Uint8Array(32).fill(7);
  const a = await makeSign(credentials, "bewith.link", cred)(challenge);
  assert.equal(asked.publicKey.challenge, challenge, "挑战原样交给认证器（由目标设备算出）");
  assert.equal(asked.publicKey.rpId, "bewith.link");
  assert.equal(asked.publicKey.userVerification, "required");
  assert.deepEqual(asked.publicKey.allowCredentials, [{ type: "public-key", id: cred }]);
  assert.deepEqual([...a.credential_id, ...a.client_data_json, ...a.authenticator_data, ...a.signature], [1, 2, 3, 4, 5]);
  await assert.rejects(makeSign(undefined, "x", cred)(challenge), { name: "NotSupportedError" });
});

// covers: R172
test("errors are sorted into cancelled, missing user verification and outdated device", () => {
  assert.equal(signerError(named("NotAllowedError")).kind, "cancelled");
  assert.match(signerError(named("NotAllowedError")).text, /仍在等待/);
  assert.equal(signerError(named("NotSupportedError")).kind, "unsupported");
  const uv = signerError(new Error("签名裁决不被接受：通行密钥没有做用户验证（Face ID、指纹或设备 PIN）"));
  assert.deepEqual(uv, { kind: "uv", text: UV_UNSUPPORTED });
  const old = signerError(new Error("home 的版本较旧，不支持网页签名审批：需升级该设备"));
  assert.equal(old.kind, "outdated");
  assert.match(old.text, /home.*需升级该设备/);
  assert.equal(signerError(new Error("签名裁决不被接受：签名不符")).kind, "denied");
  assert.deepEqual(statusPill("enrolled"), ["已登记", "pill-online"]);
  assert.deepEqual(statusPill("whatever"), statusPill("error"));
});

// covers: R172
test("a signer row shows the status pill and offers enrol or remove", async () => {
  const calls = [];
  const actions = { enroll: async (n) => calls.push(["enroll", n]), remove: async (n) => calls.push(["remove", n]) };
  const not = signerRow(doc, "home", "not", "", actions);
  assert.equal(not.byClass("signer-pill").textContent, "未登记");
  not.button("登记这把通行密钥").onclick();
  const yes = signerRow(doc, "home", "enrolled", "", actions);
  assert.equal(yes.byClass("signer-pill").textContent, "已登记");
  await yes.button("移除").onclick();
  assert.deepEqual(calls, [["enroll", "home"], ["remove", "home"]]);
  const uv = signerRow(doc, "home", "uv", UV_UNSUPPORTED, actions);
  assert.equal(uv.byClass("signer-pill").textContent, "不支持用户验证");
  assert.match(uv.textContent, /Face ID/);
  const old = signerRow(doc, "nas", "outdated", "nas 需升级该设备", actions);
  assert.equal(old.buttons().length, 0, "旧设备没有登记按钮");
  assert.match(old.textContent, /需升级该设备/);
});

// covers: R172
test("the signers section queries each approver device once, enrols and explains a missing UV", async () => {
  const banner = resultBanner(doc);
  const status = { home: false, nas: "old" };
  const asked = [];
  const session = {
    signer_status: async (n) => {
      asked.push(n);
      if (status[n] === "old") throw new Error(`${n} 的版本较旧，不支持网页签名审批：需升级该设备`);
      return status[n];
    },
    signer_enroll: async (n, sign) => {
      assert.equal(sign, "SIGN");
      if (status.uvBroken) throw new Error("不能登记为签名审批设备：通行密钥没有做用户验证（Face ID、指纹或设备 PIN）");
      status[n] = true;
    },
    signer_remove: async (n) => { status[n] = false; },
  };
  const s = signersSection(doc, session, "SIGN", banner);
  s.update(["nas", "home"]);
  await flush();
  s.update(["home", "nas"]);
  await flush();
  assert.deepEqual(asked.sort(), ["home", "nas"], "设备集合不变时不重复查询");
  const row = (n) => s.el.all().find((e) => e.dataset.node === n);
  assert.equal(row("home").dataset.state, "not");
  assert.equal(row("nas").dataset.state, "outdated");

  status.uvBroken = true;
  await row("home").button("登记这把通行密钥").onclick();
  assert.equal(row("home").dataset.state, "uv");
  assert.equal(banner.el.dataset.state, "fail");
  assert.match(banner.el.textContent, /验签未通过.*用户验证/);
  status.uvBroken = false;
  await row("home").button("登记这把通行密钥").onclick();
  assert.equal(row("home").dataset.state, "enrolled");
  assert.match(banner.el.textContent, /已登记/);
  await row("home").button("移除").onclick();
  assert.equal(row("home").dataset.state, "not");
});

// covers: R172
test("signature-required cards get signed approve buttons only when the page can sign", async () => {
  const plain = approvalCard(doc, ticket(), async () => {});
  assert.deepEqual(plain.buttons().map((b) => b.textContent), [], "不能签名时只显示说明");
  const kinds = [];
  const card = approvalCard(doc, ticket(), async (k) => { kinds.push(k); if (k === "ttl") throw named("NotAllowedError"); }, true);
  assert.deepEqual(card.buttons().map((b) => b.textContent), ["签名放行一次", "签名放行 10 分钟", "拒绝"]);
  await card.button("签名放行 10 分钟").onclick();
  assert.match(card.byClass("approval-status").textContent, /已取消或超时/);
  assert.equal(card.button("签名放行一次").disabled, false, "取消后可以再试");
  await card.button("签名放行一次").onclick();
  assert.equal(card.button("拒绝").disabled, true, "成功后按钮保持不可用，等刷新移除");
  const other = approvalCard(doc, ticket(), async (k, note) => { kinds.push(k); assert.equal(note, "不用"); }, true);
  other.all().find((e) => e.tag === "input").value = " 不用 ";
  await other.button("拒绝").onclick();
  assert.deepEqual(kinds, ["ttl", "once", "deny"]);
  const s = signedActions(doc, async () => {}, 256);
  assert.match(s.hint.textContent, /拒绝不需签名/);
});

// covers: R172
test("the inbox signs approvals through the session and shows the three banner states", async () => {
  const root = new FakeEl("div");
  const calls = [];
  let fail = true;
  let pendingSeen = null;
  const session = {
    inbox: async () => JSON.stringify({ devices: [{ node: "home", approver: true, approvals: [ticket()], questions: [], recent: [], sessions: [] }], unreachable: [], outdated: [] }),
    signer_status: async () => true,
    approval_decide_signed: async (node, id, kind, ttl, sign) => {
      pendingSeen = root.byClass("signer-banner").dataset.state;
      calls.push([node, id, kind, ttl, sign]);
      if (fail) throw new Error("签名裁决不被接受：签名不符：不是登记的通行密钥签的");
      return "approved_once";
    },
    approval_decide: async (...a) => calls.push(["plain", ...a]),
  };
  const timers = [];
  const stop = mountInbox(doc, root, session, { watch: () => () => {}, enter: () => {}, confirm: () => true, sign: "SIGN" },
    { setTimer: (f) => timers.push(f), clearTimer: () => {} });
  await flush();
  await flush();
  const card = root.all().find((e) => e.dataset.key === "home/0000000a");
  assert.ok(root.all().some((e) => e.id === "signer-list"), "有「签名审批设备」一节");
  await card.button("签名放行一次").onclick();
  assert.equal(pendingSeen, "pending", "状态 1：等待通行密钥验证");
  const banner = root.byClass("signer-banner");
  assert.equal(banner.dataset.state, "fail", "状态 3：验签未通过");
  assert.match(banner.textContent, /签名不符/);
  fail = false;
  await card.button("签名放行一次").onclick();
  assert.equal(banner.dataset.state, "ok", "状态 2：验签通过");
  assert.match(banner.textContent, /验签通过.*单次放行/);
  assert.deepEqual(calls.map((c) => c.slice(0, 3)), [["home", "0000000a", "once"], ["home", "0000000a", "once"]]);
  assert.equal(calls[0][4], "SIGN");
  stop();
});
