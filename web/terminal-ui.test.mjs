// 网页终端的手机辅助键（R169）与会话选择（R170）的页面逻辑单元测试。
// 运行方式：node --test web/terminal-ui.test.mjs
// covers: R169, R170
import test from "node:test";
import assert from "node:assert/strict";
import {
  KEY_BAR, keyBytes, applyModifiers, StickyModifiers, shouldShowKeyBar, keyboardInset,
  sessionNameError, sessionPickerModel, describeSessionsError, mountKeyBar, mountSessionPicker,
  CLIPBOARD_DENIED,
} from "./terminal-ui.mjs";

// ---- 一个够用的假 DOM ----
function createFakeDoc() {
  class FakeElement {
    constructor(tag) {
      this.tagName = tag.toUpperCase();
      this.className = "";
      this.dataset = {};
      this.children = [];
      this.attrs = {};
      this.listeners = {};
      this.hidden = false;
      this.disabled = false;
      this.textContent = "";
      this.value = "";
      this.type = "";
    }
    set innerHTML(v) { if (v === "") this.children = []; }
    append(...nodes) { for (const n of nodes) this.children.push(n); }
    remove() { this.removed = true; }
    setAttribute(k, v) { this.attrs[k] = String(v); }
    getAttribute(k) { return this.attrs[k] ?? null; }
    addEventListener(type, fn) { (this.listeners[type] ||= []).push(fn); }
    removeEventListener(type, fn) { this.listeners[type] = (this.listeners[type] || []).filter((f) => f !== fn); }
    dispatch(type, extra = {}) {
      const ev = { type, defaultPrevented: false, preventDefault() { this.defaultPrevented = true; }, ...extra };
      for (const fn of this.listeners[type] || []) fn(ev);
      if (type === "click" && this.onclick) this.onclick(ev);
      if (type === "submit" && this.onsubmit) this.onsubmit(ev);
      return ev;
    }
    find(predicate) {
      if (predicate(this)) return this;
      for (const c of this.children) {
        const hit = c.find(predicate);
        if (hit) return hit;
      }
      return null;
    }
    findAll(predicate, out = []) {
      if (predicate(this)) out.push(this);
      for (const c of this.children) c.findAll(predicate, out);
      return out;
    }
    get text() { return [this.textContent, ...this.children.map((c) => c.text)].join(""); }
  }
  return { createElement: (tag) => new FakeElement(tag) };
}
const hasClass = (n, c) => typeof n.className === "string" && n.className.split(" ").includes(c);
const byClass = (root, c) => root.find((n) => hasClass(n, c));
const byKey = (root, id) => root.find((n) => n.dataset && n.dataset.key === id);
const tick = async () => { for (let i = 0; i < 5; i++) await new Promise((r) => setTimeout(r, 0)); };

// ---- F169-3：辅助键发出与 xterm 桌面键盘相同的序列 ----
test("F169-3 辅助键栏包含规定的键，顺序固定", () => {
  assert.deepEqual(KEY_BAR.map((k) => k.id),
    ["esc", "tab", "ctrl", "alt", "up", "down", "left", "right", "pipe", "tilde", "slash", "dash", "home", "end", "pgup", "pgdn", "paste"]);
  const labels = Object.fromEntries(KEY_BAR.map((k) => [k.id, k.label]));
  assert.equal(labels.paste, "粘贴");
  assert.equal(labels.up, "↑");
});

test("F169-3 方向键、Esc、Tab、Home、End、翻页与 xterm 默认序列一致", () => {
  const none = { ctrl: false, alt: false };
  assert.equal(keyBytes("esc", none), "\x1b");
  assert.equal(keyBytes("tab", none), "\t");
  assert.equal(keyBytes("up", none), "\x1b[A");
  assert.equal(keyBytes("down", none), "\x1b[B");
  assert.equal(keyBytes("right", none), "\x1b[C");
  assert.equal(keyBytes("left", none), "\x1b[D");
  assert.equal(keyBytes("home", none), "\x1b[H");
  assert.equal(keyBytes("end", none), "\x1b[F");
  assert.equal(keyBytes("pgup", none), "\x1b[5~");
  assert.equal(keyBytes("pgdn", none), "\x1b[6~");
  assert.equal(keyBytes("pipe", none), "|");
  assert.equal(keyBytes("tilde", none), "~");
  assert.equal(keyBytes("slash", none), "/");
  assert.equal(keyBytes("dash", none), "-");
});

test("F169-3 应用光标模式（vim/less）下方向键与 Home/End 用 SS3 序列", () => {
  const none = { ctrl: false, alt: false };
  assert.equal(keyBytes("up", none, { appCursor: true }), "\x1bOA");
  assert.equal(keyBytes("left", none, { appCursor: true }), "\x1bOD");
  assert.equal(keyBytes("home", none, { appCursor: true }), "\x1bOH");
  assert.equal(keyBytes("end", none, { appCursor: true }), "\x1bOF");
  assert.equal(keyBytes("pgup", none, { appCursor: true }), "\x1b[5~");
});

test("F169-3 带修饰的方向键与翻页按 xterm 的修饰参数编码", () => {
  assert.equal(keyBytes("up", { ctrl: true, alt: false }), "\x1b[1;5A");
  assert.equal(keyBytes("left", { ctrl: false, alt: true }), "\x1b[1;3D");
  assert.equal(keyBytes("right", { ctrl: true, alt: true }), "\x1b[1;7C");
  assert.equal(keyBytes("up", { ctrl: true, alt: false }, { appCursor: true }), "\x1b[1;5A");
  assert.equal(keyBytes("home", { ctrl: true, alt: false }), "\x1b[1;5H");
  assert.equal(keyBytes("pgdn", { ctrl: true, alt: false }), "\x1b[6;5~");
  assert.equal(keyBytes("esc", { ctrl: false, alt: true }), "\x1b\x1b");
  assert.equal(keyBytes("tilde", { ctrl: false, alt: true }), "\x1b~");
  assert.equal(keyBytes("dash", { ctrl: true, alt: false }), "\x1f");
});

// ---- F169-2：一次性 Ctrl/Alt ----
test("F169-2 Ctrl 作用于软键盘输入的字符：c → 0x03，大写同样，特殊符号按 xterm", () => {
  const ctrl = { ctrl: true, alt: false };
  assert.equal(applyModifiers("c", ctrl), "\x03");
  assert.equal(applyModifiers("C", ctrl), "\x03");
  assert.equal(applyModifiers("a", ctrl), "\x01");
  assert.equal(applyModifiers("z", ctrl), "\x1a");
  assert.equal(applyModifiers("[", ctrl), "\x1b");
  assert.equal(applyModifiers(" ", ctrl), "\x00");
  assert.equal(applyModifiers("?", ctrl), "\x7f");
  assert.equal(applyModifiers("d", { ctrl: false, alt: true }), "\x1bd");
  assert.equal(applyModifiers("x", { ctrl: true, alt: true }), "\x1b\x18");
  assert.equal(applyModifiers("ls", { ctrl: false, alt: false }), "ls");
  // 输入法一次提交多个字时只修饰第一个字。
  assert.equal(applyModifiers("cd", ctrl), "\x03d");
  assert.equal(applyModifiers("", ctrl), "");
});

test("F169-2 一次性修饰：点一下锁定，用一次后自动解除；再点一下取消且不发字节", () => {
  const changes = [];
  const m = new StickyModifiers((s) => changes.push({ ...s }));
  assert.deepEqual(m.state, { ctrl: false, alt: false });
  m.toggle("ctrl");
  assert.deepEqual(m.state, { ctrl: true, alt: false });
  assert.deepEqual(m.consume(), { ctrl: true, alt: false });
  assert.deepEqual(m.state, { ctrl: false, alt: false });
  m.toggle("alt");
  m.toggle("alt");
  assert.deepEqual(m.state, { ctrl: false, alt: false });
  assert.deepEqual(m.consume(), { ctrl: false, alt: false });
  assert.ok(changes.length >= 3);
  assert.equal(m.active, false);
  m.toggle("ctrl");
  assert.equal(m.active, true);
});

// ---- F169-1、F169-6：何时显示 ----
test("F169-1 触屏或窄屏显示辅助键，桌面宽屏无触屏不显示", () => {
  assert.equal(shouldShowKeyBar({ touch: true, width: 1280 }), true);
  assert.equal(shouldShowKeyBar({ touch: false, width: 390 }), true);
  assert.equal(shouldShowKeyBar({ touch: false, width: 1280 }), false);
});

test("F169-6 只读终端（访客、收件箱只读查看）不显示辅助键", () => {
  assert.equal(shouldShowKeyBar({ touch: true, width: 390, readOnly: true }), false);
  assert.equal(shouldShowKeyBar({ touch: false, width: 390, readOnly: true }), false);
});

// ---- F169-4：按可见视口留出软键盘的高度 ----
test("F169-4 软键盘占去的高度按 visualViewport 计算，收起后为 0", () => {
  assert.equal(keyboardInset({ innerHeight: 800, vvHeight: 800, vvOffsetTop: 0 }), 0);
  assert.equal(keyboardInset({ innerHeight: 800, vvHeight: 470, vvOffsetTop: 0 }), 330);
  assert.equal(keyboardInset({ innerHeight: 800, vvHeight: 470, vvOffsetTop: 30 }), 300);
  assert.equal(keyboardInset({ innerHeight: 600, vvHeight: 640, vvOffsetTop: 0 }), 0);
  assert.equal(keyboardInset({ innerHeight: 800, vvHeight: 799.5, vvOffsetTop: 0 }), 0);
});

// ---- 辅助键栏的 DOM 行为 ----
function mountBar(opts = {}) {
  const doc = createFakeDoc();
  const host = doc.createElement("div");
  const sent = [];
  const messages = [];
  const bar = mountKeyBar({
    doc, host,
    send: (s) => sent.push(s),
    appCursor: () => false,
    readClipboard: "readClipboard" in opts ? opts.readClipboard : async () => "pasted",
    onMessage: (m) => messages.push(m),
  });
  return { doc, host, sent, messages, bar };
}

test("F169-2/3 点辅助键发出序列；Ctrl 高亮后下一个辅助键带上修饰并解除", () => {
  const { host, sent, bar } = mountBar();
  const root = byClass(host, "term-keys");
  assert.ok(root, "应当有辅助键栏");
  byKey(root, "up").dispatch("click");
  assert.deepEqual(sent, ["\x1b[A"]);
  const ctrl = byKey(root, "ctrl");
  ctrl.dispatch("click");
  assert.equal(ctrl.getAttribute("aria-pressed"), "true");
  byKey(root, "left").dispatch("click");
  assert.equal(sent.at(-1), "\x1b[1;5D");
  assert.equal(ctrl.getAttribute("aria-pressed"), "false");
  // 再点一下取消锁定，不发字节。
  ctrl.dispatch("click");
  ctrl.dispatch("click");
  assert.equal(sent.length, 2);
  assert.equal(ctrl.getAttribute("aria-pressed"), "false");
  bar.dispose();
});

test("F169-2 Ctrl 锁定时软键盘输入 c 变成 0x03，之后恢复原样", () => {
  const { host, bar } = mountBar();
  const root = byClass(host, "term-keys");
  byKey(root, "ctrl").dispatch("click");
  assert.equal(bar.transform("c"), "\x03");
  assert.equal(byKey(root, "ctrl").getAttribute("aria-pressed"), "false");
  assert.equal(bar.transform("c"), "c");
});

test("辅助键按下时不抢走终端的焦点（不收起软键盘）", () => {
  const { host } = mountBar();
  const ev = byKey(byClass(host, "term-keys"), "esc").dispatch("mousedown");
  assert.equal(ev.defaultPrevented, true);
});

test("粘贴键按普通输入发出剪贴板内容", async () => {
  const { host, sent, messages } = mountBar({ readClipboard: async () => "echo hi" });
  byKey(byClass(host, "term-keys"), "paste").dispatch("click");
  await tick();
  assert.deepEqual(sent, ["echo hi"]);
  assert.deepEqual(messages, []);
});

test("F169-5 剪贴板读取被拒时提示且不发送任何字节", async () => {
  const { host, sent, messages } = mountBar({ readClipboard: async () => { throw new Error("NotAllowedError"); } });
  const root = byClass(host, "term-keys");
  byKey(root, "ctrl").dispatch("click");
  byKey(root, "paste").dispatch("click");
  await tick();
  assert.deepEqual(sent, []);
  assert.deepEqual(messages, [CLIPBOARD_DENIED]);
  assert.equal(CLIPBOARD_DENIED, "浏览器不允许读取剪贴板，请长按终端粘贴");
});

test("没有剪贴板接口时同样提示", async () => {
  const { host, sent, messages } = mountBar({ readClipboard: null });
  byKey(byClass(host, "term-keys"), "paste").dispatch("click");
  await tick();
  assert.deepEqual(sent, []);
  assert.deepEqual(messages, [CLIPBOARD_DENIED]);
});

test("卸下辅助键栏后从页面移除", () => {
  const { host, bar } = mountBar();
  const root = byClass(host, "term-keys");
  bar.dispose();
  assert.equal(root.removed, true);
});

// ---- R170 会话名规则与选择视图 ----
test("F170-2 会话名规则与 nexus ssh --session 相同：字母数字 - _，1–64 个", () => {
  assert.equal(sessionNameError("main"), null);
  assert.equal(sessionNameError("build_2-x"), null);
  assert.equal(sessionNameError("a".repeat(64)), null);
  assert.match(sessionNameError(""), /会话名/);
  assert.match(sessionNameError("a".repeat(65)), /64/);
  assert.match(sessionNameError("my session"), /字母、数字、- 和 _/);
  assert.match(sessionNameError("a/b"), /字母、数字、- 和 _/);
  assert.match(sessionNameError("会话"), /字母、数字、- 和 _/);
  assert.match(sessionNameError("../x"), /字母、数字、- 和 _/);
});

test("F170-1 会话列表的视图：名称、客户端数，带 agent 标签的会话标出 agent", () => {
  const vm = sessionPickerModel({ device: "home", state: "ok", sessions: [
    { name: "main", clients: 1 },
    { name: "build", clients: 0, agent: "ci-bot" },
  ] });
  assert.equal(vm.title, "home / 会话");
  assert.equal(vm.empty, null);
  assert.equal(vm.error, null);
  assert.equal(vm.suggested, "main");
  assert.deepEqual(vm.items.map((i) => i.name), ["main", "build"]);
  assert.equal(vm.items[0].meta, "1 个客户端已连接");
  assert.equal(vm.items[0].agent, null);
  assert.equal(vm.items[1].meta, "无客户端连接");
  assert.equal(vm.items[1].agent, "ci-bot");
});

test("F170-3 没有会话时显示空态文案", () => {
  const vm = sessionPickerModel({ device: "home", state: "ok", sessions: [] });
  assert.equal(vm.empty, "这台设备上还没有会话，打开即新建 main");
  assert.deepEqual(vm.items, []);
});

test("F170-3 列出失败时说明原因，仍建议 main", () => {
  const vm = sessionPickerModel({ device: "home", state: "error", error: "连不上设备：timeout" });
  assert.equal(vm.items.length, 0);
  assert.equal(vm.empty, null);
  assert.match(vm.error, /读不到会话列表/);
  assert.match(vm.error, /连不上设备/);
  assert.match(vm.error, /仍可直接打开 main 或输入名称/);
  assert.equal(vm.suggested, "main");
});

test("F170-3 失败原因的分类：版本较旧、无权、连不上", () => {
  assert.equal(describeSessionsError("连不上设备：closed").reason, "连不上设备");
  assert.equal(describeSessionsError("没有 term.session.list@home 的授权").reason, "这把通行密钥无权列出会话");
  assert.equal(describeSessionsError("回应无法理解：Unknown").reason, "对方版本较旧");
  assert.equal(describeSessionsError("weird").reason, "原因不明");
  assert.equal(describeSessionsError("weird").detail, "weird");
});

test("加载中的视图不显示空态", () => {
  const vm = sessionPickerModel({ device: "home", state: "loading" });
  assert.equal(vm.loading, true);
  assert.equal(vm.empty, null);
});

// ---- 会话选择的 DOM 行为 ----
function mountPicker(list) {
  const doc = createFakeDoc();
  const host = doc.createElement("div");
  const opened = [];
  const picker = mountSessionPicker({ doc, host, device: "home", listSessions: list, onOpen: (n) => opened.push(n) });
  return { host, opened, picker };
}

test("F170-1 点会话即进入该会话", async () => {
  const { host, opened } = mountPicker(async () => JSON.stringify([{ name: "main", clients: 1 }, { name: "build", clients: 0, agent: "ci" }]));
  await tick();
  const items = host.findAll((n) => hasClass(n, "term-session"));
  assert.equal(items.length, 2);
  assert.ok(byClass(items[1], "term-session-agent"), "build 应标出 agent");
  assert.equal(byClass(items[0], "term-session-agent"), null);
  items[1].dispatch("click");
  assert.deepEqual(opened, ["build"]);
});

test("F170-2 输入新名称打开；非法名称本地提示，不发起打开", async () => {
  const { host, opened } = mountPicker(async () => "[]");
  await tick();
  assert.match(byClass(host, "term-picker-empty").textContent, /打开即新建 main/);
  const form = byClass(host, "term-picker-new");
  const input = byClass(host, "term-picker-name");
  assert.equal(input.value, "main");
  input.value = "my session";
  form.dispatch("submit");
  assert.deepEqual(opened, []);
  assert.match(byClass(host, "term-picker-invalid").textContent, /字母、数字、- 和 _/);
  input.value = " work ";
  form.dispatch("submit");
  assert.deepEqual(opened, ["work"]);
});

test("F170-3 列出失败时说明原因，仍可打开 main", async () => {
  const { host, opened } = mountPicker(async () => { throw new Error("连不上设备：timeout"); });
  await tick();
  assert.match(byClass(host, "term-picker-error").textContent, /连不上设备/);
  byClass(host, "term-picker-new").dispatch("submit");
  assert.deepEqual(opened, ["main"]);
});

test("卸下后迟到的列表结果不再画到页面上", async () => {
  let resolve;
  const { host, picker } = mountPicker(() => new Promise((r) => { resolve = r; }));
  picker.dispose();
  resolve(JSON.stringify([{ name: "late", clients: 0 }]));
  await tick();
  assert.equal(host.findAll((n) => hasClass(n, "term-session")).length, 0);
});
