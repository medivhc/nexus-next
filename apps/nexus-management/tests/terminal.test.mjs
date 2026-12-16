// covers: R156
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { createServer } from "node:http";
import { test } from "node:test";
import { chromium } from "playwright-core";

const origin = new URL("../dist/", import.meta.url);
const contentTypes = { ".html": "text/html", ".js": "text/javascript", ".css": "text/css" };
// 与 Android ManagementActivity 相同的严格 CSP。
const CSP = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; font-src 'self'; "
  + "form-action 'none'; frame-ancestors 'none'; base-uri 'none'";

async function serve() {
  const server = createServer(async (request, response) => {
    const path = new URL(request.url, "http://127.0.0.1").pathname;
    const file = path === "/" ? "index.html" : path.slice(1);
    if (!/^(index\.html|assets\/[0-9a-zA-Z_-]+\.(js|css))$/.test(file)) {
      response.writeHead(404).end();
      return;
    }
    try {
      const body = await readFile(new URL(file, origin));
      response.writeHead(200, {
        "Content-Type": contentTypes[file.slice(file.lastIndexOf("."))],
        "Content-Security-Policy": CSP,
      }).end(body);
    } catch {
      response.writeHead(404).end();
    }
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  return server;
}

/** 模拟本机桥接：home 在线、laptop 离线、vault 拒绝终端；home 上有会话 main。 */
function bridge(data) {
  window.testRequests = [];
  window.terminalInputs = [];
  window.addEventListener("DOMContentLoaded", () => {
    const channel = new MessageChannel();
    const pendingReads = [];
    let output = [];
    let ended = null;
    const enc = (text) => btoa(String.fromCharCode(...new TextEncoder().encode(text)));
    const flushReads = () => {
      while (pendingReads.length && (output.length || ended)) {
        const id = pendingReads.shift();
        const reply = { id, ok: true, data: { data: enc(output.join("")), end: ended } };
        output = [];
        channel.port1.postMessage(JSON.stringify(reply));
      }
    };
    window.emitOutput = (text) => { output.push(text); flushReads(); };
    window.endSession = (end) => { ended = end; flushReads(); };
    channel.port1.onmessage = ({ data: raw }) => {
      const { request, id } = JSON.parse(raw);
      window.testRequests.push(request);
      const ok = (payload) => channel.port1.postMessage(JSON.stringify({ id, ok: true, data: payload }));
      const fail = (code, message) => channel.port1.postMessage(JSON.stringify({ id, ok: false, error: { code, message } }));
      switch (request.operation) {
        case "devices": return ok(data.devices);
        case "paths": return ok({ paths: [], readAt: null });
        case "services": return ok({ services: [], readAt: null });
        // R192：发布本机服务面板在设备页常驻挂载，进终端前就会读本机登记；
        // 夹具须按真实契约返回 services 数组，默认的 { ok: true } 会让面板渲染抛错。
        case "local_service_registrations": return ok({ services: [] });
        case "session_list":
          if (request.device === "vault") return fail("denied", "没有授权");
          return ok({ sessions: data.sessions.filter((s) => !s.killed), readAt: 1733000000000 });
        case "session_kill":
          data.sessions.find((s) => s.name === request.session).killed = true;
          return ok({ ok: true });
        case "terminal_open":
          if (request.device === "home" && request.session === "gone") return fail("session_ended", "没有这个会话");
          output.push("\x1b[1mhome$\x1b[0m ");
          ended = null;
          return ok({ handle: "0123456789abcdef0123456789abcdef", device: request.device, session: request.session });
        case "terminal_read":
          pendingReads.push(id);
          return flushReads();
        case "terminal_input":
          window.terminalInputs.push(request.data);
          if (request.data.includes("\r")) {
            const line = window.terminalInputs.join("").split("\r")[0];
            window.emitOutput(`\r\n${line === "echo hi" ? "hi" : "?"}\r\nhome$ `);
          }
          return ok({ ok: true });
        default:
          return ok({ ok: true });
      }
    };
    window.postMessage("nexus-management-port", location.origin, [channel.port2]);
  });
}

test("terminal tab lists sessions, attaches, types, sends extra keys, detaches and kills under strict CSP", async () => {
  const server = await serve();
  let browser;
  try {
    browser = await chromium.launch({ executablePath: process.env.CHROMIUM || "/usr/bin/chromium", headless: true, args: ["--no-sandbox"] });
    const page = await browser.newPage({ viewport: { width: 385, height: 740 }, hasTouch: true, isMobile: true });
    const violations = [];
    page.on("console", (message) => {
      if (/Content Security Policy|Refused to/i.test(message.text())) violations.push(message.text());
    });
    const fixture = {
      devices: {
        readAt: 1733000000000,
        devices: [
          { id: "phone-id", name: "phone", online: true, isSelf: true, kind: null, rttMs: null, observedAt: null },
          { id: "home-id", name: "home", online: true, isSelf: false, kind: "direct", rttMs: 12, observedAt: null },
          { id: "laptop-id", name: "laptop", online: false, isSelf: false, kind: null, rttMs: null, observedAt: null },
          { id: "vault-id", name: "vault", online: true, isSelf: false, kind: "relay", rttMs: 40, observedAt: null },
        ],
      },
      sessions: [{ name: "main", clients: 1, createdAt: 1733000000000, cols: 80, rows: 24 }],
    };
    const pageErrors = [];
    page.on("pageerror", (error) => pageErrors.push(error.message));
    await page.addInitScript(bridge, fixture);
    await page.goto(`http://127.0.0.1:${server.address().port}/#devices`);
    // covers: R192 — 未选中本机（默认 home）时发布面板已在设备页挂载，
    // 且不影响侧栏「终端」入口可达。
    await page.getByRole("region", { name: "发布本机服务" }).waitFor();
    await page.getByRole("button", { name: "终端" }).click();

    // 默认选中第一台在线的远端设备，列出它的会话。
    const sessions = page.getByRole("region", { name: "终端会话" });
    await sessions.getByText("main", { exact: true }).waitFor();
    assert.match(await sessions.innerText(), /1 个客户端 · 80×24/);

    // 离线设备：不请求会话列表，说明原因，附着按钮不可用。
    await page.getByRole("button", { name: /^laptop/ }).click();
    await page.getByRole("alert").filter({ hasText: "laptop 离线" }).waitFor();
    assert.equal(await page.getByRole("button", { name: "附着或新建" }).isDisabled(), true);
    assert.equal((await page.evaluate(() => testRequests)).filter((r) => r.operation === "session_list" && r.device === "laptop").length, 0);

    // 没有权限：给出可执行的说明。
    await page.getByRole("button", { name: /^vault/ }).click();
    await page.getByRole("alert").filter({ hasText: "没有 vault 的终端权限" }).waitFor();

    // 已结束的会话：附着失败时说明，可以新建。
    await page.getByRole("button", { name: /^home/ }).click();
    await page.getByRole("textbox", { name: "会话名" }).fill("gone");
    await page.getByRole("button", { name: "附着或新建" }).click();
    await page.getByRole("alert").filter({ hasText: "会话 gone 已经结束或不存在" }).waitFor();
    await page.getByRole("button", { name: "返回会话列表" }).click();

    // 附着 main，看到远端输出，键入命令。
    await page.getByRole("button", { name: "附着会话 main" }).click();
    const terminal = page.getByRole("region", { name: "终端" });
    await terminal.getByRole("status").filter({ hasText: "已附着" }).waitFor();
    const open = (await page.evaluate(() => testRequests)).filter((r) => r.operation === "terminal_open").at(-1);
    assert.equal(open.device, "home");
    assert.equal(open.session, "main");
    assert.equal(open.create, false);
    assert.ok(open.cols >= 20 && open.rows >= 5, `尺寸来自页面：${open.cols}x${open.rows}`);
    await page.locator(".xterm-accessibility-tree").getByText("home$", { exact: false }).first().waitFor();
    await page.locator(".xterm-helper-textarea").focus();
    await page.keyboard.type("echo hi");
    await page.keyboard.press("Enter");
    await page.locator(".xterm-accessibility-tree").getByText(/^hi\s*$/).first().waitFor();
    assert.equal((await page.evaluate(() => terminalInputs)).join(""), "echo hi\r");

    // 软键盘收起后可以用“键盘”重新聚焦终端。
    await page.locator(".xterm-helper-textarea").blur();
    await terminal.getByRole("button", { name: "弹出键盘" }).click();
    assert.equal(await page.evaluate(() => document.activeElement?.classList.contains("xterm-helper-textarea")), true);

    // 附加按键栏：Ctrl-C、方向键。
    await terminal.getByRole("button", { name: "发送 Ctrl-C" }).click();
    await terminal.getByRole("button", { name: "上箭头" }).click();
    await page.waitForFunction(() => terminalInputs.join("").endsWith("\x03\x1b[A"));

    const ctrl = terminal.getByRole("button", { name: "下一键 Ctrl" });
    const alt = terminal.getByRole("button", { name: "下一键 Alt" });
    await ctrl.tap();
    assert.equal(await ctrl.getAttribute("aria-pressed"), "true");
    await page.keyboard.press("l");
    await page.keyboard.press("a");
    await page.waitForFunction(() => terminalInputs.join("").endsWith("\x0ca"));
    assert.equal(await ctrl.getAttribute("aria-pressed"), "false");
    await alt.tap();
    await page.keyboard.press("b");
    await page.keyboard.press("a");
    await page.waitForFunction(() => terminalInputs.join("").endsWith("\x1bba"));
    assert.equal(await alt.getAttribute("aria-pressed"), "false");

    // 只接受显式确认的单行文字，发送内容不附加回车。
    await terminal.getByRole("button", { name: "打开粘贴确认" }).tap();
    const paste = terminal.getByRole("textbox", { name: "待发送文本" });
    const send = terminal.getByRole("button", { name: "发送文本" });
    await paste.fill("line1\nline2");
    assert.ok(await send.isDisabled());
    assert.equal((await page.evaluate(() => terminalInputs.join(""))).includes("line1"), false);
    await paste.fill("安全文本");
    assert.equal((await page.evaluate(() => terminalInputs.join(""))).includes("安全文本"), false);
    await send.tap();
    await page.waitForFunction(() => terminalInputs.join("").endsWith("\x1bba安全文本"));

    // 画布渲染、没有 CSP 违规、手机宽度下不横向滚动、按键栏在视口内。
    assert.ok(await page.locator(".terminal-host canvas").count() > 0, "使用画布渲染器");
    assert.deepEqual(violations, []);
    assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth), true);
    const keys = await terminal.getByRole("toolbar", { name: "附加按键" }).boundingBox();
    assert.ok(keys && keys.x >= 0 && keys.x + keys.width <= 385, JSON.stringify(keys));

    // 会话在远端退出：显示退出码，句柄不再使用。
    await terminal.getByRole("button", { name: "打开粘贴确认" }).tap();
    await terminal.getByRole("textbox", { name: "待发送文本" }).fill("不可发送");
    await page.evaluate(() => endSession({ reason: "exited", code: 0, message: "" }));
    await terminal.getByRole("alert").filter({ hasText: "会话 main 已结束（退出码 0）" }).waitFor();
    assert.equal(await terminal.getByRole("button", { name: "发送 Esc" }).isDisabled(), true);
    assert.equal(await terminal.getByRole("button", { name: "打开粘贴确认" }).isDisabled(), true);
    assert.equal(await terminal.getByRole("textbox", { name: "待发送文本" }).count(), 0);
    assert.equal((await page.evaluate(() => terminalInputs.join(""))).includes("不可发送"), false);
    await page.getByRole("button", { name: "返回会话列表" }).click();

    // 再附着一次，然后断开：发 terminal_close，会话继续运行。
    await page.getByRole("button", { name: "附着会话 main" }).click();
    await terminal.getByRole("status").filter({ hasText: "已附着" }).waitFor();
    await page.getByRole("button", { name: "断开（会话继续运行）" }).click();
    await page.waitForFunction(() => testRequests.some((r) => r.operation === "terminal_close"));

    // 结束会话需要二次确认。
    await page.getByRole("button", { name: "结束会话 main" }).click();
    assert.equal((await page.evaluate(() => testRequests)).filter((r) => r.operation === "session_kill").length, 0);
    await page.getByRole("button", { name: "确认结束会话 main" }).click();
    await page.getByRole("status").filter({ hasText: "已结束 home 上的会话 main" }).waitFor();
    await page.getByText("home 上还没有会话", { exact: false }).waitFor();
    const kill = (await page.evaluate(() => testRequests)).find((r) => r.operation === "session_kill");
    assert.deepEqual(kill, { operation: "session_kill", device: "home", session: "main" });

    // 只用了白名单里的操作（paths/services/local_service_registrations 来自默认打开的“设备与服务”）。
    const used = new Set((await page.evaluate(() => testRequests)).map((r) => r.operation));
    for (const operation of used) {
      assert.ok(["devices", "paths", "services", "local_service_registrations", "session_list", "session_kill", "terminal_open", "terminal_read", "terminal_input", "terminal_resize", "terminal_close"].includes(operation), operation);
    }
    assert.deepEqual(violations, []);
    assert.deepEqual(pageErrors, []);
  } finally {
    if (browser) await browser.close();
    await new Promise((resolve) => server.close(resolve));
  }
});
