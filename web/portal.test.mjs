// 网页门户外框（R175）的页面逻辑单元测试：载入进度、分区、有效期、设备卡片。
// 运行方式：node --test web/portal.test.mjs
// covers: R175
import test from "node:test";
import assert from "node:assert/strict";
import {
  LOGIN_STEPS, SHARE_STEPS, BOOT_STEPS, createProgress, progressStart, progressBytes, progressDone, progressFail,
  progressReset, progressFailed, progressView, progressElapsedMs, formatBytes, formatElapsed, relayHost,
  describeFailure, fetchWithProgress, SECTIONS, routeSection, inboxBadge, expiryState, EXPIRY_WARN_MS,
  deviceCardModel, mountProgress, mountSections,
} from "./portal.mjs";

// ---- 一个够用的假 DOM ----
function createFakeDoc() {
  class FakeElement {
    constructor(tag) {
      this.tagName = tag.toUpperCase();
      this.className = "";
      this.dataset = {};
      this.children = [];
      this.attrs = {};
      this.hidden = false;
      this.style = {};
      this._text = "";
      const self = this;
      this.classList = {
        toggle(c, on) {
          const set = new Set(self.className.split(" ").filter(Boolean));
          if (on) set.add(c); else set.delete(c);
          self.className = [...set].join(" ");
        },
        contains: (c) => self.className.split(" ").includes(c),
      };
    }
    get textContent() { return this._text + this.children.map((c) => c.textContent).join(""); }
    set textContent(v) { this.children = []; this._text = String(v); }
    append(...nodes) { for (const n of nodes) this.children.push(n); }
    setAttribute(k, v) { this.attrs[k] = String(v); }
    getAttribute(k) { return this.attrs[k] ?? null; }
    focus() { this.focused = true; }
    all() { return this.children.flatMap((c) => [c, ...c.all()]); }
    querySelector(sel) { return this.all().find((e) => e.className.split(" ").includes(sel.slice(1))) || null; }
    click() { if (this.onclick) this.onclick({}); }
  }
  return { createElement: (t) => new FakeElement(t) };
}

test("六步登录进度的顺序与文案", () => {
  assert.deepEqual(LOGIN_STEPS.map((s) => s.label), [
    "下载网页节点核心", "准备本机（清理上次留下的数据）", "通行密钥验证", "连接中继", "登录设备", "读取设备列表",
  ]);
  assert.deepEqual(SHARE_STEPS.map((s) => s.id), ["core", "prepare", "relay", "open"]);
  assert.deepEqual(BOOT_STEPS.map((s) => s.id), ["core", "prepare"]);
});

test("进度：进行中、字节与百分比、完成", () => {
  let p = createProgress(LOGIN_STEPS);
  p = progressStart(p, "core", 1000);
  p = progressBytes(p, "core", 820 * 1024, 1.25 * 1024 * 1024);
  let v = progressView(p, 3400);
  assert.equal(v.items[0].state, "running");
  assert.equal(v.items[0].percent, 64);
  assert.equal(v.items[0].bytesText, "820 KB / 1.25 MB");
  assert.equal(v.items[1].stateText, "等待中");
  assert.equal(v.elapsedText, "已用 2.4 秒");
  assert.equal(v.running, true);
  p = progressDone(p, "core", 4000);
  v = progressView(p, 9999);
  assert.equal(v.items[0].percent, 100);
  assert.equal(v.items[0].stateText, "已完成");
  assert.equal(v.elapsedText, "已用 3.0 秒", "结束后不再增加");
  assert.equal(v.done, false);
});

test("不知道总数时只显示字节，没有百分比", () => {
  let p = progressStart(createProgress(SHARE_STEPS), "core", 0);
  p = progressBytes(p, "core", 2048, 0);
  const it = progressView(p, 0).items[0];
  assert.equal(it.percent, null);
  assert.equal(it.bytesText, "2 KB");
});

test("等用户点按钮的时间不计入已用时间", () => {
  let p = createProgress(LOGIN_STEPS);
  p = progressDone(progressStart(p, "core", 0), "core", 1000);
  p = progressDone(progressStart(p, "prepare", 1000), "prepare", 1500);
  // 用户 10 秒后才点登录。
  p = progressStart(p, "passkey", 11500);
  assert.equal(progressElapsedMs(p, 12000), 2000);
});

test("失败：停在这一步、给原因；重试从这一步起重来，前面的保留", () => {
  let p = createProgress(LOGIN_STEPS);
  for (const id of ["core", "prepare", "passkey"]) p = progressDone(progressStart(p, id, 0), id, 10);
  p = progressStart(p, "relay", 10, "经 relay.example.net");
  p = progressFail(p, "relay", 15010, "连接中继超时（15 秒）");
  const v = progressView(p, 20000);
  assert.equal(v.failed.id, "relay");
  assert.equal(v.failed.error, "连接中继超时（15 秒）");
  assert.equal(v.items[3].detail, "经 relay.example.net");
  assert.equal(v.items[4].state, "pending");
  assert.equal(progressFailed(p).id, "relay");
  p = progressReset(p, "passkey");
  assert.deepEqual(p.steps.map((s) => s.state), ["done", "done", "pending", "pending", "pending", "pending"]);
  assert.equal(progressFailed(p), null);
  assert.throws(() => progressStart(p, "nope", 0));
});

test("字节与时间的格式", () => {
  assert.equal(formatBytes(1023), "1023 B");
  assert.equal(formatBytes(1536), "2 KB");
  assert.equal(formatBytes(3 * 1024 * 1024), "3.00 MB");
  assert.equal(formatElapsed(2400), "已用 2.4 秒");
  assert.equal(formatElapsed(65000), "已用 1 分 5 秒");
});

test("中继主机与失败原因", () => {
  assert.equal(relayHost("https://relay.example.net/"), "relay.example.net");
  assert.equal(relayHost("http://localhost:8090"), "localhost:8090");
  assert.equal(relayHost("不是网址"), "不是网址");
  const notAllowed = Object.assign(new Error("The operation either timed out or was not allowed."), { name: "NotAllowedError" });
  assert.equal(describeFailure("passkey", notAllowed), "通行密钥验证被取消或超时");
  const unsupported = Object.assign(new Error("no"), { name: "NotSupportedError" });
  assert.match(describeFailure("passkey", unsupported), /不支持通行密钥/);
  assert.equal(describeFailure("relay", new Error("连接中继超时（15 秒）")), "连接中继超时（15 秒）");
  assert.match(describeFailure("core", new Error("WebAssembly.instantiate(): bad magic")), /无法加载网页节点核心/);
  assert.equal(describeFailure("core", new Error("下载失败：HTTP 404")), "下载失败：HTTP 404");
  assert.equal(describeFailure("login", "访问被拒绝"), "访问被拒绝");
});

function fakeResponse(chunks, headers = {}, status = 200) {
  let i = 0;
  return {
    ok: status >= 200 && status < 300, status,
    headers: { get: (k) => headers[k.toLowerCase()] ?? null },
    body: { getReader: () => ({ read: async () => (i < chunks.length ? { done: false, value: chunks[i++] } : { done: true }) }) },
  };
}

test("下载核心：按块报告进度，拼出全部字节", async () => {
  const seen = [];
  const out = await fetchWithProgress(async () => fakeResponse([new Uint8Array([1, 2]), new Uint8Array([3])], { "content-length": "3" }),
    "x.wasm", (l, t) => seen.push([l, t]));
  assert.deepEqual([...out], [1, 2, 3]);
  assert.deepEqual(seen, [[0, 3], [2, 3], [3, 3]]);
});

test("压缩传输时 Content-Length 不是总数：只报字节", async () => {
  const seen = [];
  await fetchWithProgress(async () => fakeResponse([new Uint8Array(10)], { "content-length": "4", "content-encoding": "gzip" }),
    "x.wasm", (l, t) => seen.push([l, t]));
  assert.deepEqual(seen.at(-1), [10, 0]);
});

test("下载失败与不完整都报错", async () => {
  await assert.rejects(fetchWithProgress(async () => fakeResponse([], {}, 404), "x", () => {}), /HTTP 404/);
  await assert.rejects(fetchWithProgress(async () => fakeResponse([new Uint8Array(2)], { "content-length": "5" }), "x", () => {}), /不完整/);
});

test("分区与收件箱待办数", () => {
  assert.deepEqual(SECTIONS.map((s) => s.label), ["设备", "收件箱", "文件", "本机硬件"]);
  assert.equal(routeSection("files"), "files");
  assert.equal(routeSection("admin"), "devices");
  assert.equal(inboxBadge(null), 0);
  assert.equal(inboxBadge({ approvals: [1, 2], questions: [3], sessions: [4, 5] }), 3, "agent 会话不算待办");
});

test("有效期：平时显示到期时间，到期前 5 分钟提示，过期", () => {
  const fmt = () => "21:30";
  const exp = 1_000_000_000;
  assert.deepEqual(expiryState(exp, exp - EXPIRY_WARN_MS - 1, fmt), { label: "21:30 前有效", warn: false, expired: false, notice: "" });
  const soon = expiryState(exp, exp - EXPIRY_WARN_MS, fmt);
  assert.equal(soon.warn, true);
  assert.equal(soon.notice, "登录还有 5 分钟到期，到期后需要重新用通行密钥登录。");
  assert.equal(expiryState(exp, exp - 10_000, fmt).notice, "登录还有 1 分钟到期，到期后需要重新用通行密钥登录。");
  const gone = expiryState(exp, exp, fmt);
  assert.equal(gone.expired, true);
  assert.equal(gone.label, "登录已过期");
  // 默认格式为 时:分
  assert.match(expiryState(Date.now() + 3600_000, Date.now()).label, /^\d\d:\d\d 前有效$/);
});

test("设备卡片：路径与状态如实，RTT 一律未测", () => {
  assert.deepEqual(deviceCardModel("home", null).status, { label: "查询中", kind: "pending" });
  const relay = deviceCardModel("home", { reachable: true, kind: "relay", observed_at: 1, error: null });
  assert.deepEqual([relay.status.label, relay.path.label, relay.rtt.label], ["在线", "经中继", "RTT 未测"]);
  assert.equal(deviceCardModel("h", { reachable: true, kind: "direct" }).path.label, "直连");
  assert.equal(deviceCardModel("h", { reachable: true, kind: null }).path.label, "路径未知");
  const off = deviceCardModel("h", { reachable: null, kind: null, error: "unreachable" });
  assert.deepEqual([off.status.kind, off.path.kind], ["offline", "unknown"]);
  assert.equal(deviceCardModel("h", { reachable: null, error: "denied" }).status.label, "状态未知（无授权）");
  assert.equal(deviceCardModel("h", { reachable: null, error: "unknown" }).status.label, "状态未知");
  for (const m of [relay, off]) assert.ok(!/\d+\s*ms/.test(JSON.stringify(m)), "不出现编出来的毫秒数");
});

test("进度的 DOM：每步状态、进度条、失败的原因与重试", () => {
  const doc = createFakeDoc();
  const host = doc.createElement("div");
  const retried = [];
  const ui = mountProgress(doc, host, { title: "正在打开 Nexus", subtitle: "x", onRetry: (id) => retried.push(id) });
  let p = progressBytes(progressStart(createProgress(LOGIN_STEPS), "core", 0), "core", 50, 100);
  ui.render(p, 500);
  const steps = () => host.all().filter((e) => e.className === "boot-step");
  assert.equal(steps().length, 6);
  assert.equal(steps()[0].dataset.state, "running");
  assert.equal(host.querySelector(".boot-fill").style.width, "50%");
  assert.match(host.textContent, /50%/);
  assert.match(host.textContent, /已用 0\.5 秒/);
  p = progressFail(progressDone(p, "core", 600), "prepare", 700, "坏了");
  ui.render(p, 800);
  assert.equal(steps()[1].dataset.state, "failed");
  assert.equal(ui.card.dataset.state, "failed");
  assert.match(host.textContent, /坏了/);
  const retry = host.querySelector(".boot-retry");
  assert.ok(retry.focused, "失败时焦点在重试上");
  retry.click();
  assert.deepEqual(retried, ["prepare"]);
});

test("分区导航：切换、只显示一个面板、待办角标", () => {
  const doc = createFakeDoc();
  const nav = doc.createElement("nav");
  const panels = Object.fromEntries(SECTIONS.map((s) => [s.id, doc.createElement("section")]));
  const changes = [];
  const sec = mountSections(doc, nav, panels, { onChange: (id) => changes.push(id) });
  assert.equal(nav.children.length, 4);
  assert.equal(sec.current(), "devices");
  assert.deepEqual(SECTIONS.map((s) => panels[s.id].hidden), [false, true, true, true]);
  nav.children[2].click();
  assert.equal(sec.current(), "files");
  assert.deepEqual(SECTIONS.map((s) => panels[s.id].hidden), [true, true, false, true]);
  assert.equal(nav.children[2].getAttribute("aria-selected"), "true");
  assert.equal(nav.children[0].getAttribute("aria-selected"), "false");
  sec.setBadge("inbox", 2);
  const badge = nav.children[1].children[2];
  assert.equal(badge.hidden, false);
  assert.equal(badge.textContent, "2");
  assert.equal(nav.children[1].getAttribute("aria-label"), "收件箱（2 项待办）");
  sec.setBadge("inbox", 0);
  assert.equal(badge.hidden, true);
  assert.deepEqual(changes, ["devices", "files"]);
});
