// M9.1 临时分享前端逻辑与渲染路径单元测试（Node 内置 test runner，零外部依赖）。
// 运行方式：node --test web/share.test.mjs
import test from "node:test";
import assert from "node:assert/strict";
import {
  browserTier,
  classifyShareError,
  desktopCommand,
  RELEASES_URL,
  shellQuote,
  suggestedPort,
  formatExpiry,
  formatRemainingUses,
  formatShareMeta,
  isSingleFileShare,
  mountShareView,
  normalizeReplyHeaders,
  parseShareTarget,
  renderStateBox,
} from "./share.mjs";

function createFakeDoc() {
  class FakeElement {
    constructor(tag) {
      this.tagName = tag.toUpperCase();
      this.className = "";
      this.dataset = {};
      this.children = [];
      this.hidden = false;
      this.disabled = false;
      this.textContent = "";
      this.href = "";
      this.src = "";
      this.title = "";
      this.target = "";
      this.rel = "";
      this.alt = "";
      this.onclick = null;
    }
    set innerHTML(v) {
      if (v === "") this.children = [];
    }
    append(...nodes) {
      for (const n of nodes) this.children.push(n);
    }
    find(predicate) {
      if (predicate(this)) return this;
      for (const c of this.children) {
        const hit = c.find(predicate);
        if (hit) return hit;
      }
      return null;
    }
    findAll(predicate, acc = []) {
      if (predicate(this)) acc.push(this);
      for (const c of this.children) c.findAll(predicate, acc);
      return acc;
    }
  }
  return {
    createElement: (tag) => new FakeElement(tag),
  };
}

function baseHelpers(overrides = {}) {
  return {
    setStatus: () => {},
    ensureForwarder: async () => {},
    registerGuestService: () => "0123456789abcdef0123456789abcdef",
    unregisterGuestService: () => {},
    createObjectURL: () => "blob:mock",
    revokeObjectURL: () => {},
    triggerDownload: () => {},
    createTerminal: () => ({
      cols: 80,
      rows: 24,
      written: [],
      write(chunk) { this.written.push(chunk); },
      fit() {},
      dispose() {},
    }),
    addResizeListener: () => {},
    removeResizeListener: () => {},
    ...overrides,
  };
}

test("parseShareTarget parses Drive, Service, Terminal, and unknown targets", () => {
  assert.deepEqual(parseShareTarget({ Drive: { ws: "work", path: "/public" } }), {
    kind: "drive",
    ws: "work",
    path: "/public",
    label: "work:/public",
    title: "文件与目录分享（只读）",
  });
  assert.deepEqual(parseShareTarget({ Service: { name: "web" } }), {
    kind: "service",
    name: "web",
    label: "web",
    title: "网页服务分享：web",
  });
  assert.deepEqual(parseShareTarget({ Terminal: { session: "main" } }), {
    kind: "terminal",
    session: "main",
    label: "main",
    title: "只读终端分享：main",
  });
  assert.equal(parseShareTarget(null).kind, "unknown");
});

test("formatRemainingUses and formatExpiry render human-readable metadata", () => {
  assert.equal(formatRemainingUses(null), "不限次数");
  assert.equal(formatRemainingUses(undefined), "未知");
  for (const invalid of ["0", -1, 1.5, Infinity, {}]) assert.equal(formatRemainingUses(invalid), "未知");
  assert.equal(formatExpiry(Number.MAX_SAFE_INTEGER).text, "未知");
  assert.equal(formatRemainingUses(0), "剩余 0 次（本次为最后一次）");
  assert.equal(formatRemainingUses(3), "剩余 3 次");

  const now = 1_700_000_000_000;
  const future = formatExpiry(now + 45 * 60 * 1000, now);
  assert.equal(future.expired, false);
  assert.match(future.text, /约 45 分钟后过期/);

  const past = formatExpiry(now - 1000, now);
  assert.equal(past.expired, true);
  assert.match(past.text, /已过期/);

  const meta = formatShareMeta(
    {
      id: "abcd1234",
      device: "home",
      target: { Service: { name: "web" } },
      expires_at: now + 2 * 3600 * 1000,
      remaining_uses: 1,
    },
    now,
  );
  assert.equal(meta.items.find((i) => i.label === "剩余次数").value, "剩余 1 次");
  assert.match(meta.items.find((i) => i.label === "过期时间").value, /约 2 小时后过期/);
});

test("classifyShareError distinguishes expired/revoked, forbidden, and generic errors", () => {
  assert.equal(classifyShareError(new Error("这项分享已过期")).kind, "expired");
  assert.equal(classifyShareError(new Error("这项分享已被撤销")).kind, "expired");
  assert.equal(classifyShareError(new Error("这项分享的使用次数已用完")).kind, "expired");
  assert.equal(classifyShareError(new Error("分享链接无效")).kind, "expired");
  assert.equal(classifyShareError(new Error("不能越界访问单文件分享之外的路径")).kind, "forbidden");
  assert.equal(classifyShareError(new Error("Access denied")).kind, "forbidden");
  assert.equal(classifyShareError(new Error("连不上中继：timeout")).kind, "error");
});

test("normalizeReplyHeaders accepts both array and JSON string", () => {
  assert.deepEqual(normalizeReplyHeaders([["Content-Type", "text/html"]]), [["Content-Type", "text/html"]]);
  assert.deepEqual(normalizeReplyHeaders('[["X-A","1"]]'), [["X-A", "1"]]);
  assert.deepEqual(normalizeReplyHeaders("invalid"), []);
});

test("isSingleFileShare detects single-file shares accurately", () => {
  assert.equal(isSingleFileShare("/public/hello.txt", [{ name: "hello.txt", kind: "file" }]), true);
  assert.equal(isSingleFileShare("/public", [{ name: "hello.txt", kind: "file" }]), false);
  assert.equal(isSingleFileShare("/public", [{ name: "sub", kind: "dir" }]), false);
});

test("mountShareView renders Drive directory, empty state, and file preview", async () => {
  const doc = createFakeDoc();
  const titleEl = doc.createElement("h1");
  const metaEl = doc.createElement("p");
  const bodyEl = doc.createElement("div");

  const guest = {
    async drive_list(subPath) {
      if (subPath === "") {
        return JSON.stringify([
          { name: "empty", kind: "dir", size: 0, target: null },
          { name: "hello.txt", kind: "file", size: 11, target: null },
        ]);
      }
      if (subPath === "empty") return JSON.stringify([]);
      throw new Error("不能越界访问");
    },
    async drive_read(subPath) {
      assert.equal(subPath, "hello.txt");
      return { size: 11, truncated: false, bytes: new TextEncoder().encode("hello guest") };
    },
  };

  const cleanup = await mountShareView({
    guest,
    info: {
      id: "11223344",
      device: "laptop",
      target: { Drive: { ws: "work", path: "/public" } },
      expires_at: Date.now() + 3600_000,
      remaining_uses: 2,
    },
    titleEl,
    metaEl,
    bodyEl,
    helpers: baseHelpers(),
    doc,
  });

  assert.equal(titleEl.textContent, "文件与目录分享（只读）");
  const links = bodyEl.findAll((el) => el.tagName === "A");
  assert.deepEqual(links.map((a) => a.textContent), ["empty/", "hello.txt"]);

  await links[1].onclick({ preventDefault() {} });
  const pre = bodyEl.find((el) => el.className === "share-preview-text");
  assert.equal(pre.hidden, false);
  assert.equal(pre.textContent, "hello guest");

  await links[0].onclick({ preventDefault() {} });
  const emptyBox = bodyEl.find((el) => el.dataset.state === "empty");
  assert.ok(emptyBox, "空目录应渲染 empty 状态");
  cleanup();
});

test("mountShareView renders Service share in-page iframe and cleans up token", async () => {
  const doc = createFakeDoc();
  const titleEl = doc.createElement("h1");
  const metaEl = doc.createElement("p");
  const bodyEl = doc.createElement("div");
  let unregistered = null;

  const cleanup = await mountShareView({
    guest: {},
    info: {
      id: "55667788",
      device: "home",
      target: { Service: { name: "web" } },
      expires_at: Date.now() + 3600_000,
      remaining_uses: null,
    },
    titleEl,
    metaEl,
    bodyEl,
    helpers: baseHelpers({
      registerGuestService: () => "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      unregisterGuestService: (token) => { unregistered = token; },
    }),
    doc,
  });

  const iframe = bodyEl.find((el) => el.tagName === "IFRAME");
  assert.ok(iframe, "网页服务分享应在页内渲染 iframe");
  assert.equal(iframe.src, "svc/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/");
  cleanup();
  assert.equal(unregistered, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
});

test("mountShareView renders Terminal share via watch_terminal and surfaces revocation error", async () => {
  const doc = createFakeDoc();
  const titleEl = doc.createElement("h1");
  const metaEl = doc.createElement("p");
  const bodyEl = doc.createElement("div");
  const fakeTerm = {
    cols: 80,
    rows: 24,
    written: [],
    disposed: false,
    write(chunk) { this.written.push(chunk); },
    fit() {},
    dispose() { this.disposed = true; },
  };
  let callbacks = null;
  let left = false;

  const guest = {
    watch_terminal(cols, rows, onOutput, onNotice, onEnd) {
      assert.equal(cols, 80);
      assert.equal(rows, 24);
      callbacks = { onOutput, onNotice, onEnd };
      return { leave() { left = true; } };
    },
  };

  const cleanup = await mountShareView({
    guest,
    info: {
      id: "99aabbcc",
      device: "home",
      target: { Terminal: { session: "main" } },
      expires_at: Date.now() + 3600_000,
      remaining_uses: 0,
    },
    titleEl,
    metaEl,
    bodyEl,
    helpers: baseHelpers({ createTerminal: () => fakeTerm }),
    doc,
  });

  callbacks.onOutput(new TextEncoder().encode("SHARED_OUTPUT"));
  assert.equal(fakeTerm.written.length, 1);

  callbacks.onEnd(-1, "这项分享已被撤销");
  const expiredBox = bodyEl.find((el) => el.dataset.state === "expired");
  assert.ok(expiredBox, "终端分享撤销后应显示失效状态");

  cleanup();
  assert.equal(fakeTerm.disposed, true);
  assert.equal(left, false);
});

test("renderStateBox sets semantic data-state attribute for loading/empty/expired/forbidden", () => {
  const doc = createFakeDoc();
  const container = doc.createElement("div");
  for (const kind of ["loading", "empty", "expired", "forbidden"]) {
    const box = renderStateBox(container, { kind, title: kind, detail: "detail" }, doc);
    assert.equal(box.dataset.state, kind);
  }
});

// R160、R161：原始 TCP 服务分享的三档落地页。
test("parseShareTarget parses raw TCP shares with protocol and view-only flag", () => {
  const vnc = parseShareTarget({ Tcp: { name: "desktop", proto: "vnc", view_only: true } });
  assert.deepEqual(vnc, { kind: "tcp", name: "desktop", proto: "vnc", client: "vnc", viewOnly: true, label: "desktop（vnc）", title: "远程桌面分享：desktop" });
  const ssh = parseShareTarget({ Tcp: { name: "ssh", proto: "tcp", view_only: false } });
  assert.equal(ssh.title, "SSH 服务分享：ssh");
  assert.equal(ssh.client, "ssh");
  assert.equal(parseShareTarget({ Tcp: { name: "db", proto: "tcp", view_only: false } }).title, "TCP 服务分享：db");
  assert.equal(ssh.viewOnly, false);
  const meta = formatShareMeta({ id: "1", device: "home", target: { Tcp: { name: "desktop", proto: "vnc", view_only: true } }, expires_at: Date.now() + 60000, remaining_uses: 1 });
  assert.equal(meta.target.kind, "tcp");
});

test("desktopCommand quotes the link and suggests a local port per protocol", () => {
  const link = "https://anchor.example/#share=ab&node=cd&hint=ef";
  const ssh = desktopCommand(link, "ssh");
  assert.equal(ssh.command, `nexus connect --share '${link}' --listen 127.0.0.1:2222`);
  assert.match(ssh.next, /ssh -p 2222/);
  assert.equal(desktopCommand(link, "vnc").listen, "127.0.0.1:5901");
  assert.equal(desktopCommand(link, "postgres").listen, "127.0.0.1:15000");
  assert.equal(shellQuote("a'b"), `'a'\\''b'`);
  assert.equal(suggestedPort("rdp"), 13389);
});

test("browserTier offers the browser for VNC and SSH services and explains tcp honestly", () => {
  assert.equal(browserTier({ proto: "vnc", viewOnly: true }).available, true);
  assert.match(browserTier({ proto: "vnc", viewOnly: true }).detail, /只读观看/);
  assert.match(browserTier({ proto: "vnc", viewOnly: true }).detail, /不经锚点明文转发/);
  const ssh = browserTier({ proto: "ssh", client: "ssh" });
  assert.equal(ssh.available, true);
  assert.match(ssh.detail, /不上传、不保存/);
  assert.match(ssh.detail, /主机密钥指纹/);
  const tcpSsh = browserTier({ proto: "tcp", client: "ssh" });
  assert.equal(tcpSsh.available, false);
  assert.match(tcpSsh.detail, /--proto ssh/);
  assert.equal(browserTier({ proto: "rdp" }).available, false);
});

test("mountShareView renders three tiers for a VNC share and opens the desktop with the guest", async () => {
  const doc = createFakeDoc();
  const titleEl = doc.createElement("h1");
  const metaEl = doc.createElement("div");
  const bodyEl = doc.createElement("div");
  const opened = [];
  let copied = null;
  const helpers = baseHelpers({
    openDesktop: (guest, password, viewOnly, host, onEnd) => {
      opened.push({ guest, password, viewOnly, host });
      onEnd(-1, "这项分享已被撤销");
      return () => {};
    },
    copyText: async (t) => { copied = t; },
  });
  const guest = { tag: "guest" };
  const link = "https://anchor.example/#share=ab&node=cd&hint=ef";
  await mountShareView({ guest, info: { id: "01", device: "home", target: { Tcp: { name: "desktop", proto: "vnc", view_only: true } }, expires_at: Date.now() + 3600000, remaining_uses: null },
    titleEl, metaEl, bodyEl, helpers, doc, transportVerified: true, link });
  assert.equal(titleEl.textContent, "远程桌面分享：desktop");
  const tiers = bodyEl.findAll((n) => n.dataset && n.dataset.tier).map((n) => [n.dataset.tier, n.dataset.available]);
  assert.deepEqual(tiers, [["browser", "true"], ["desktop", undefined], ["mobile", "true"]]);
  assert.equal(bodyEl.find((n) => n.className === "share-app-open").href, `nexus://share?page=${encodeURIComponent("https://anchor.example/")}#share=ab&node=cd&hint=ef`);
  const metaText = metaEl.findAll((n) => n.className === "share-pill-value").map((n) => n.textContent).join("|");
  assert.match(metaText, /只读观看/);

  const form = bodyEl.find((n) => n.className === "share-desk-form");
  form.children[0].value = "pw";
  form.onsubmit({ preventDefault() {} });
  assert.equal(opened.length, 1);
  assert.equal(opened[0].guest, guest);
  assert.equal(opened[0].password, "pw");
  assert.equal(opened[0].viewOnly, true);
  const notice = bodyEl.find((n) => n.dataset && n.dataset.state === "expired");
  assert.ok(notice, "撤销后应当显示失效状态");

  const copy = bodyEl.find((n) => n.className && n.className.includes("share-copy"));
  await copy.onclick();
  assert.equal(copied, `nexus connect --share '${link}' --listen 127.0.0.1:5901`);
  const downloads = bodyEl.findAll((n) => n.className === "share-download").map((n) => n.href);
  assert.deepEqual(downloads, [RELEASES_URL, RELEASES_URL]);
});

test("SSH share (R164) offers the browser terminal and keeps the desktop command", async () => {
  const doc = createFakeDoc();
  const titleEl = doc.createElement("h1");
  const metaEl = doc.createElement("div");
  const bodyEl = doc.createElement("div");
  const opened = [];
  const helpers = baseHelpers({ openSsh: (guest, target, host, onEnd) => { opened.push({ guest, target, host }); onEnd("lost"); return () => {}; } });
  const guest = { tag: "g" };
  await mountShareView({ guest, info: { id: "03", device: "home", target: { Tcp: { name: "ssh", proto: "ssh", view_only: false } }, expires_at: Date.now() + 3600000, remaining_uses: 2 },
    titleEl, metaEl, bodyEl, helpers, doc, link: "https://a/#share=1" });
  assert.equal(titleEl.textContent, "SSH 服务分享：ssh");
  const tiers = bodyEl.findAll((n) => n.dataset && n.dataset.tier).map((n) => [n.dataset.tier, n.dataset.available]);
  assert.deepEqual(tiers, [["browser", "true"], ["desktop", undefined], ["mobile", "true"]]);
  const metaText = metaEl.findAll((n) => n.className === "share-pill-value").map((n) => n.textContent).join("|");
  assert.match(metaText, /交互终端/);
  const open = bodyEl.find((n) => n.className === "share-ssh-open");
  assert.equal(open.textContent, "在浏览器里打开 SSH 终端");
  open.onclick();
  assert.equal(opened.length, 1);
  assert.equal(opened[0].guest, guest);
  assert.equal(opened[0].target.device, "home");
  assert.equal(open.textContent, "重新连接");
  assert.match(bodyEl.find((n) => n.className === "share-cmd").textContent, /--listen 127\.0\.0\.1:2222/);
});

test("SSH published as plain tcp keeps the browser tier off and the desktop command", async () => {
  const doc = createFakeDoc();
  const bodyEl = doc.createElement("div");
  await mountShareView({ guest: {}, info: { id: "02", device: "home", target: { Tcp: { name: "ssh", proto: "tcp", view_only: false } }, expires_at: Date.now() + 3600000, remaining_uses: 1 },
    titleEl: doc.createElement("h1"), metaEl: doc.createElement("div"), bodyEl, helpers: baseHelpers(), doc, link: "https://a/#share=1" });
  const browser = bodyEl.find((n) => n.dataset && n.dataset.tier === "browser");
  assert.equal(browser.dataset.available, "false");
  assert.equal(bodyEl.find((n) => n.className === "share-desk-form"), null);
  assert.match(bodyEl.find((n) => n.className === "share-cmd").textContent, /--listen 127\.0\.0\.1:2222/);
});

test("R166: app link for the Android guest view, and the in-app card", async () => {
  const { appShareLink, inNexusApp, mountTcpShare } = await import("./share.mjs");
  assert.equal(appShareLink("https://a.example/sub/#share=01&node=02&hint=03&hk=SHA256:x+y"),
    "nexus://share?page=https%3A%2F%2Fa.example%2Fsub%2F#share=01&node=02&hint=03&hk=SHA256:x+y");
  assert.equal(appShareLink("http://127.0.0.1:8080/#share=01"), "nexus://share?page=http%3A%2F%2F127.0.0.1%3A8080%2F#share=01");
  for (const bad of ["", "not a url", "https://a.example/#enroll=1", "javascript:alert(1)#share=1", "https://u:p@a.example/#share=1", "https://a.example/?x=1#share=1"]) {
    assert.equal(appShareLink(bad), "", bad);
  }
  assert.equal(inNexusApp("Mozilla/5.0 (Linux; Android 14) Chrome/120 Mobile Safari/537.36 NexusGuest/1"), true);
  assert.equal(inNexusApp("Mozilla/5.0 Chrome/120"), false);

  const doc = createFakeDoc();
  const bodyEl = doc.createElement("div");
  mountTcpShare({ guest: {}, target: { name: "ssh", proto: "ssh", client: "ssh" }, bodyEl, helpers: baseHelpers({}), doc,
    link: "https://a.example/#share=01", inApp: true });
  const mobile = bodyEl.find((n) => n.dataset && n.dataset.tier === "mobile");
  assert.equal(mobile.dataset.available, "true");
  assert.ok(bodyEl.find((n) => n.className === "muted share-in-app"), "在 App 里说明正在以访客身份打开");
  assert.equal(bodyEl.find((n) => n.className === "share-app-open"), null, "在 App 里不再给跳转按钮");
});
