// covers: R173
import { test } from "node:test";
import assert from "node:assert/strict";
import { webcrypto } from "node:crypto";
import {
  b64url, browserEnv, DENIED_HELP, disablePush, enablePush, IOS_HINT, isIos, mountPush, newHandle, newVapidKey,
  notificationFor, NOTIFY_BODY, NOTIFY_TITLE, parseResult, pushSupport, registrationsToDrop, subscriptionParts, summarize,
} from "./push.mjs";

const IPHONE = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1";
const CHROME = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0 Safari/537.36";
const full = { hasServiceWorker: true, hasPushManager: true, hasNotification: true, permission: "default" };

test("iPhone 不在主屏幕打开时提示先添加到主屏幕；权限被拒时说明去系统设置", () => {
  assert.equal(pushSupport({ ...full, ua: IPHONE, standalone: false }).state, "ios-home");
  assert.equal(pushSupport({ ...full, ua: IPHONE, standalone: false }).message, IOS_HINT);
  assert.equal(pushSupport({ ...full, ua: IPHONE, standalone: true }).state, "ok");
  // iPadOS 自称 Macintosh：靠触摸点识别。
  assert.ok(isIos("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)", 5));
  assert.ok(!isIos("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)", 0));
  assert.equal(pushSupport({ ...full, ua: CHROME, permission: "denied" }).state, "denied");
  assert.match(pushSupport({ ...full, ua: CHROME, permission: "denied" }).message, /系统设置/);
  assert.equal(pushSupport({ ...full, ua: CHROME, hasPushManager: false }).state, "unsupported");
  assert.equal(pushSupport({ ...full, ua: CHROME }).state, "ok");
});

test("browserEnv 从浏览器全局对象读出能力与独立窗口", () => {
  const win = {
    navigator: { userAgent: IPHONE, maxTouchPoints: 5, standalone: true, serviceWorker: {} },
    PushManager: function PushManager() {},
    Notification: { permission: "granted" },
    matchMedia: () => ({ matches: false }),
  };
  assert.deepEqual(browserEnv(win), {
    ua: IPHONE, maxTouchPoints: 5, standalone: true, hasServiceWorker: true, hasPushManager: true, hasNotification: true, permission: "granted",
  });
  const desk = browserEnv({ navigator: { userAgent: CHROME }, matchMedia: () => ({ matches: true }) });
  assert.equal(desk.standalone, true);
  assert.equal(desk.hasPushManager, false);
});

test("句柄是 64 个十六进制字符；VAPID 私钥是 32 字节 base64url、公钥是 65 字节未压缩点", async () => {
  assert.match(newHandle(webcrypto), /^[0-9a-f]{64}$/);
  assert.notEqual(newHandle(webcrypto), newHandle(webcrypto));
  const k = await newVapidKey(webcrypto.subtle);
  assert.equal(k.publicRaw.length, 65);
  assert.equal(k.publicRaw[0], 4);
  assert.match(k.privateB64, /^[A-Za-z0-9_-]{43}$/);
  assert.equal(b64url(new Uint8Array([251, 255])), "-_8");
});

test("订阅拆成推送地址与密钥；不完整时报错", () => {
  const sub = { toJSON: () => ({ endpoint: "https://push.example/x", keys: { p256dh: "BAA", auth: "AQ" } }) };
  assert.deepEqual(subscriptionParts(sub), { endpoint: "https://push.example/x", p256dh: "BAA", auth: "AQ" });
  assert.throws(() => subscriptionParts({ endpoint: "https://x", keys: {} }), /不完整/);
});

test("各设备结果：已登记 / 连不上 / 版本较旧 / 被拒绝（附原因）与摘要", () => {
  const rs = [
    parseResult("home", "registered"), parseResult("nas", "registered"), parseResult("vps", "unreachable"),
    parseResult("old", "outdated"), parseResult("x", "refused:没有审批授权"),
  ];
  assert.deepEqual(rs.map((r) => r.label), ["已登记", "已登记", "连不上", "版本较旧", "被拒绝"]);
  assert.equal(rs[4].why, "没有审批授权");
  assert.equal(summarize(rs), "已登记 2 台 / 连不上 1 台 / 版本较旧 1 台 / 被拒绝 1 台");
  assert.equal(summarize([]), "还没有设备");
  assert.equal(parseResult("y", "something-new").kind, "refused");
});

function fakePush() {
  const state = { sub: null, subscribed: [], unsubscribed: 0 };
  const makeSub = (n) => ({
    endpoint: `https://push.example/sub/${n}`,
    toJSON() { return { endpoint: this.endpoint, keys: { p256dh: `P${n}`, auth: `A${n}` } }; },
    async unsubscribe() { state.unsubscribed += 1; if (state.sub === this) state.sub = null; return true; },
  });
  const registration = {
    pushManager: {
      async getSubscription() { return state.sub; },
      async subscribe(opts) { state.subscribed.push(opts); state.sub = makeSub(state.subscribed.length); return state.sub; },
    },
  };
  return { state, registration };
}

function fakeSession(replies) {
  const calls = [];
  return {
    calls,
    async web_push_register(device, endpoint, p256dh, auth, vapid, handle) {
      calls.push(["register", device, endpoint, p256dh, auth, vapid, handle]);
      const r = replies[device] ?? "registered";
      if (r instanceof Error) throw r;
      return r;
    },
    async web_push_unregister(device, endpoint) { calls.push(["unregister", device, endpoint]); return "registered"; },
  };
}

test("打开推送：订阅用新的 VAPID 公钥、userVisibleOnly，登记到每台设备（各自的句柄），旧订阅先删再退", async () => {
  const { state, registration } = fakePush();
  const session = fakeSession({ vps: "unreachable", old: "outdated" });
  const deps = { registration, subtle: webcrypto.subtle, crypto: webcrypto, session, requestPermission: async () => "granted" };
  const first = await enablePush(["home", "vps", "old"], deps);
  assert.deepEqual(first.results.map((r) => [r.device, r.kind]), [["home", "registered"], ["vps", "unreachable"], ["old", "outdated"]]);
  assert.equal(state.subscribed[0].userVisibleOnly, true);
  assert.equal(state.subscribed[0].applicationServerKey.length, 65);
  const regs = session.calls.filter((c) => c[0] === "register");
  assert.equal(regs.length, 3);
  assert.equal(new Set(regs.map((c) => c[6])).size, 3, "每台设备一个句柄");
  assert.equal(new Set(regs.map((c) => c[5])).size, 1, "同一个订阅的 VAPID 私钥");
  // 再打开一次：先在各设备上删掉旧订阅的登记，再退订，新订阅用新的 VAPID 密钥。
  session.calls.length = 0;
  await enablePush(["home"], deps);
  assert.deepEqual(session.calls[0], ["unregister", "home", "https://push.example/sub/1"]);
  assert.equal(state.unsubscribed, 1);
  assert.notDeepEqual(state.subscribed[1].applicationServerKey, state.subscribed[0].applicationServerKey);
});

test("权限被拒：不订阅、报出说明；一台都没登记上时退订", async () => {
  const { state, registration } = fakePush();
  const session = fakeSession({ home: "refused:没有审批授权", nas: new Error("断了") });
  await assert.rejects(
    enablePush(["home"], { registration, subtle: webcrypto.subtle, crypto: webcrypto, session, requestPermission: async () => "denied" }),
    (e) => e.denied === true && e.message === DENIED_HELP,
  );
  assert.equal(state.subscribed.length, 0);
  const r = await enablePush(["home", "nas"], { registration, subtle: webcrypto.subtle, crypto: webcrypto, session, requestPermission: async () => "granted" });
  assert.deepEqual(r.results.map((x) => x.kind), ["refused", "refused"]);
  assert.equal(r.results[1].why, "断了");
  assert.equal(state.sub, null, "没有设备接受时不留订阅");
});

test("关闭推送：各设备删除登记并退订；没有订阅时什么也不做", async () => {
  const { state, registration } = fakePush();
  const session = fakeSession({});
  assert.deepEqual(await disablePush(["home"], { registration, session }), []);
  await enablePush(["home", "nas"], { registration, subtle: webcrypto.subtle, crypto: webcrypto, session, requestPermission: async () => "granted" });
  session.calls.length = 0;
  const r = await disablePush(["home", "nas"], { registration, session });
  assert.equal(r.length, 2);
  assert.deepEqual(session.calls.map((c) => c.slice(0, 2)), [["unregister", "home"], ["unregister", "nas"]]);
  assert.equal(state.sub, null);
});

test("清理时只留下有推送订阅的转发程序注册", async () => {
  const withSub = { pushManager: { getSubscription: async () => ({ endpoint: "x" }) } };
  const without = { pushManager: { getSubscription: async () => null } };
  const broken = { pushManager: { getSubscription: async () => { throw new Error("x"); } } };
  const old = {};
  assert.deepEqual(await registrationsToDrop([withSub, without, broken, old]), [without, broken, old]);
});

test("通知文字固定、不含任何内容，点开到收件箱", () => {
  const n = notificationFor("https://bewith.link/");
  assert.equal(`${n.title} · ${n.options.body}`, "Nexus · 有新的待办，点开查看");
  assert.equal(n.options.data.url, "https://bewith.link/#inbox");
  assert.equal(NOTIFY_TITLE, "Nexus");
  assert.equal(NOTIFY_BODY, "有新的待办，点开查看");
});

// ---- 卡片 ----

class FakeEl {
  constructor(tag) { this.tag = tag; this.children = []; this.dataset = {}; this.attrs = {}; this.className = ""; this.hidden = false; this.disabled = false; this._text = ""; }
  set textContent(t) { this.children = []; this._text = String(t); }
  get textContent() { return this._text + this.children.map((c) => c.textContent).join(""); }
  append(...kids) { for (const k of kids) this.children.push(k); }
  setAttribute(k, v) { this.attrs[k] = v; }
  getAttribute(k) { return this.attrs[k]; }
  all() { return [this, ...this.children.flatMap((c) => c.all())]; }
  find(cls) { return this.all().find((e) => e.className.split(" ").includes(cls)); }
}
const doc = { createElement: (t) => new FakeEl(t) };
const tick = () => new Promise((r) => setTimeout(r, 0));

test("卡片：开关打开后显示各设备结果与摘要；再点关闭", async () => {
  const root = new FakeEl("div");
  let on = false;
  const ui = mountPush(doc, root, {
    env: () => ({ ...full, ua: CHROME }),
    devices: () => ["home", "vps"],
    isOn: async () => on,
    enable: async (devices) => { on = true; return { results: devices.map((d) => parseResult(d, d === "home" ? "registered" : "unreachable")) }; },
    disable: async () => { on = false; },
  });
  await tick();
  const sw = root.find("push-switch");
  assert.equal(sw.getAttribute("aria-checked"), "false");
  assert.equal(root.find("push-hint").hidden, true);
  await sw.onclick();
  assert.equal(sw.getAttribute("aria-checked"), "true");
  assert.equal(root.find("push-summary-value").textContent, "已登记 1 台 / 连不上 1 台");
  const items = root.find("push-results").children;
  assert.deepEqual(items.map((li) => [li.dataset.device, li.dataset.result]), [["home", "registered"], ["vps", "unreachable"]]);
  await sw.onclick();
  assert.equal(sw.getAttribute("aria-checked"), "false");
  assert.equal(root.find("push-results").children.length, 0);
  assert.ok(ui.refresh);
});

test("卡片：iPhone 未添加到主屏幕时开关不可用并提示；权限被拒时显示说明", async () => {
  const root = new FakeEl("div");
  mountPush(doc, root, { env: () => ({ ...full, ua: IPHONE, standalone: false }), devices: () => ["home"], isOn: async () => false, enable: async () => ({ results: [] }), disable: async () => {} });
  await tick();
  assert.equal(root.dataset.state, "ios-home");
  assert.equal(root.find("push-hint").hidden, false);
  assert.equal(root.find("push-hint").textContent, IOS_HINT);
  assert.equal(root.find("push-switch").disabled, true);

  const denied = new FakeEl("div");
  let permission = "default";
  mountPush(doc, denied, {
    env: () => ({ ...full, ua: CHROME, permission }),
    devices: () => ["home"],
    isOn: async () => false,
    enable: async () => { permission = "denied"; const e = new Error(DENIED_HELP); e.denied = true; throw e; },
    disable: async () => {},
  });
  await tick();
  await denied.find("push-switch").onclick();
  assert.equal(denied.find("push-denied").hidden, false);
  assert.equal(denied.find("push-denied").textContent, DENIED_HELP);
  assert.equal(denied.dataset.state, "denied");
  assert.equal(denied.find("push-switch").getAttribute("aria-checked"), "false");
});

test("卡片：打开失败的说明一直显示到下一次操作（浏览器权限状态没变时也是）", async () => {
  const root = new FakeEl("div");
  let fail = true;
  mountPush(doc, root, {
    env: () => ({ ...full, ua: CHROME }),
    devices: () => ["home"],
    isOn: async () => false,
    enable: async () => { if (fail) { const e = new Error(DENIED_HELP); e.denied = true; throw e; } return { results: [parseResult("home", "registered")] }; },
    disable: async () => {},
  });
  await tick();
  await root.find("push-switch").onclick();
  assert.equal(root.find("push-denied").hidden, false);
  assert.equal(root.dataset.state, "denied");
  fail = false;
  await root.find("push-switch").onclick();
  assert.equal(root.find("push-denied").hidden, true);
  assert.equal(root.find("push-switch").getAttribute("aria-checked"), "true");
});
