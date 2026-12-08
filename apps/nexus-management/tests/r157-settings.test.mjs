import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { createServer } from "node:http";
import { test } from "node:test";
import { chromium } from "playwright-core";

const origin = new URL("../dist/", import.meta.url);
const contentTypes = { ".html": "text/html", ".js": "text/javascript", ".css": "text/css" };
const SECRET = "fixture-secret-value-must-never-render";

/** 静态页面；`headless` 为真时像 nexus ui 一样注入传输标记，并在同源提供 /api/query。 */
async function withPage(options, run) {
  const apiCalls = [];
  const server = createServer(async (request, response) => {
    const path = new URL(request.url, "http://127.0.0.1").pathname;
    if (options.headless && path === "/api/query" && request.method === "POST") {
      let body = "";
      for await (const chunk of request) body += chunk;
      apiCalls.push({ body: JSON.parse(body), contentType: request.headers["content-type"], origin: request.headers.origin });
      if (options.expired) {
        response.writeHead(401, { "Content-Type": "text/html" }).end("<p>需要登录</p>");
        return;
      }
      const op = JSON.parse(body).operation;
      const data = op === "devices"
        ? { readAt: 1733000000000, devices: [{ id: "a", name: "headless-box", online: true, isSelf: true, kind: null, rttMs: null, observedAt: null }] }
        : op === "network_settings"
          ? { isAdmin: false, anchor: { url: null, rosterVersion: 3 }, exit: { enabled: false }, runtime: { observedAt: 1, unavailable: null, launch: null }, readAt: 1 }
          : null;
      const reply = data ? { ok: true, data } : { ok: false, error: { code: "unsupported", message: `测试后端未提供 ${op}` } };
      response.writeHead(200, { "Content-Type": "application/json" }).end(JSON.stringify(reply));
      return;
    }
    const file = path === "/" ? "index.html" : path.slice(1);
    if (!/^(index\.html|assets\/[0-9a-zA-Z_-]+\.(js|css))$/.test(file)) {
      response.writeHead(404).end();
      return;
    }
    try {
      let body = await readFile(new URL(file, origin));
      if (options.headless && file === "index.html") {
        body = Buffer.from(body.toString().replace("<head>", '<head><meta name="nexus-transport" content="http">'));
      }
      response.writeHead(200, { "Content-Type": contentTypes[file.slice(file.lastIndexOf("."))] }).end(body);
    } catch {
      response.writeHead(404).end();
    }
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  let browser;
  try {
    browser = await chromium.launch({ executablePath: process.env.CHROMIUM || "/usr/bin/chromium", headless: true, args: ["--no-sandbox"] });
    const page = await browser.newPage({ viewport: options.viewport ?? { width: 1280, height: 900 } });
    const errors = [];
    page.on("pageerror", (error) => errors.push(String(error)));
    if (!options.headless) await page.addInitScript(bridge, { SECRET });
    await page.goto(`http://127.0.0.1:${server.address().port}/`);
    await run(page, apiCalls);
    assert.deepEqual(errors, []);
  } finally {
    await browser?.close();
    server.close();
  }
}

/** Android 桥的受控假数据（真实 IPC 由 crates/nexus-cli/tests/management.rs 覆盖）。 */
function bridge({ SECRET }) {
  window.calls = [];
  const now = 1733000000000;
  const state = {
    rules: [
      { index: 1, match: "exact:a.example.org", outbound: "拒绝" },
      { index: 2, match: "10.20.0.0/16", outbound: "直连" },
    ],
    staleOnce: true,
    entries: [
      { name: "api-token-demo", version: 3, updatedAt: now, devices: ["laptop-a", "server-b"], secret: SECRET },
      { name: "db-password-demo", version: 1, updatedAt: now, devices: ["laptop-a"], secret: SECRET },
    ],
    exit: false,
    anchor: null,
    isAdmin: true,
  };
  window.fixtureState = state;
  const handlers = {
    devices: () => ({ readAt: now, devices: [{ id: "l", name: "laptop-a", online: true, isSelf: true, kind: null, rttMs: null, observedAt: now, role: "admin" }] }),
    routes: () => ({ rules: state.rules }),
    app_routes: () => ({ rules: [] }),
    route_default: () => ({ outbound: "直连" }),
    rule_replace_preview: (r) => {
      const before = state.rules[r.index - 1];
      const match = r.rule.match_kind === "domain_exact" ? `exact:${r.rule.value}` : r.rule.value;
      const outbound = r.rule.action.kind === "exit" ? `经 ${r.rule.action.destination} 出去` : r.rule.action.kind === "direct" ? "直连" : "拒绝";
      return {
        preview: `p${state.staleOnce ? 1 : 2}`, index: r.index, before: { match: before.match, outbound: before.outbound }, match, outbound,
        canApply: true, issues: [], introducedIssues: [], resolvedIssueCount: 0,
      };
    },
    rule_replace: (r) => {
      if (state.staleOnce) {
        state.staleOnce = false;
        throw { code: "preview_stale", message: "修改预览已失效或不可应用，请重新预览" };
      }
      if (r.preview !== "p2") throw { code: "preview_stale", message: "wrong preview" };
      const rule = state.rules[r.index - 1];
      rule.outbound = `经 ${r.rule.action.destination} 出去`;
      return { total: state.rules.length, audit: { issues: [] } };
    },
    vault_overview: () => ({
      isAdmin: state.isAdmin,
      devices: [{ name: "laptop-a", isSelf: true }, { name: "server-b", isSelf: false }, { name: "phone-c", isSelf: false }],
      // 回应里只有元数据：即使假数据里带着秘密也不会被转发给页面。
      entries: state.entries.map(({ secret: _drop, ...meta }) => meta),
      agents: [{ label: "build-bot", notAfter: now, grants: [{ device: "server-b", entry: "api-token-demo" }] }],
      rotateNeeded: [{ device: "old-tablet", entries: ["api-token-demo"] }],
      readAt: now,
    }),
    vault_audit: () => ({ readAt: now, records: [
      { at: now, via: "laptop-a", principal: { kind: "agent", label: "build-bot" }, entry: "api-token-demo", outcome: "deny", reason: "NoMatchingGrant" },
      { at: now, via: "laptop-a", principal: { kind: "device", label: "laptop-a" }, entry: "db-password-demo", outcome: "allow", reason: null },
      { at: now, via: "laptop-a", principal: { kind: "device", label: "laptop-a" }, action: "grant", entry: "api-token-demo", device: "server-b", outcome: "allow", reason: null },
    ] }),
    vault_grant_set: (r) => {
      const entry = state.entries.find((e) => e.name === r.name);
      if (r.expected !== r.name) throw { code: "confirmation_required", message: "请输入条目名确认修改授权" };
      if (r.version !== entry.version) throw { code: "invalid_state", message: "Vault 条目已经变了，请刷新后重新操作" };
      entry.devices = ["laptop-a", ...r.devices];
      entry.version += 1;
      return { name: entry.name, version: entry.version, updatedAt: now, devices: entry.devices };
    },
    vault_remove: (r) => {
      if (r.expected !== r.name) throw { code: "confirmation_required", message: "请输入条目名确认删除" };
      state.entries = state.entries.filter((e) => e.name !== r.name);
      return { ok: true, name: r.name };
    },
    network_settings: () => ({
      isAdmin: true,
      anchor: { url: state.anchor, rosterVersion: 4 },
      exit: { enabled: state.exit },
      runtime: { observedAt: now, unavailable: null, launch: {
        startedAt: now, version: "0.0.0-test", supervisor: "none",
        params: [{ key: "relay", value: "https://relay.example.net" }, { key: "proxy", value: "127.0.0.1:1080" }],
        pendingRestart: [{ kind: "supervisor_args", detail: "保活安装的参数与运行中的不同", nextStep: "systemctl --user restart nexus" }],
      } },
      readAt: now,
    }),
    connectivity_doctor: () => ({
      node: "laptop-a", at: now, interfaces: [], readAt: now, config_revision: 2, peers: [], events: [],
      transit: {
        local_enabled: false, admin_authorized: false, requests_allowed: false, active: [], denied: 0, last_denial: null,
        limits: { max_connections: 4, max_bandwidth: 0, max_bytes: 0, max_duration_ms: 0 },
      },
      relays: [{
        id: "relay-a", url: "https://relay.example.net", region: null, scope: "Wan", insecure: false, priority: 10, source: "config",
        served_by: null, dialable: true, excluded: null, home: true, connected: true, last_error: null, last_probe: null,
      }],
      rendezvous: [{ id: "pkarr-a", url: "https://pkarr.example.net", region: null, insecure: false, priority: 10, source: "config", last_ok: null, last_error: null, last_error_at: null }],
    }),
    network_exit_set: (r) => {
      if (!r.confirmed) throw { code: "confirmation_required", message: "x" };
      state.exit = r.enabled;
      return { enabled: state.exit };
    },
    network_anchor_set: (r) => {
      if (!r.confirmed) throw { code: "confirmation_required", message: "x" };
      state.anchor = r.url;
      return { url: r.url, rosterVersion: 5, pushed: 2, unreachable: [] };
    },
  };
  window.addEventListener("DOMContentLoaded", () => {
    const channel = new MessageChannel();
    channel.port1.onmessage = ({ data }) => {
      const message = JSON.parse(data);
      window.calls.push(message.request);
      const handler = handlers[message.request.operation];
      const reply = { id: message.id, ok: true };
      try {
        if (!handler) throw { code: "unsupported", message: `测试后端未提供 ${message.request.operation}` };
        reply.data = handler(message.request);
      } catch (error) {
        reply.ok = false;
        reply.error = error;
      }
      channel.port1.postMessage(JSON.stringify(reply));
    };
    window.postMessage("nexus-management-port", location.origin, [channel.port2]);
  });
}

// covers: R157
test("edits a rule through a diff preview, recovers from a stale preview, and keeps LKG rollback", async () => {
  await withPage({}, async (page) => {
    await page.getByRole("button", { name: "规则诊断" }).click();
    await page.getByRole("button", { name: "编辑第 2 条规则" }).click();
    const form = page.getByRole("form", { name: "编辑第 2 条规则" });
    assert.equal(await form.getByLabel("匹配值").inputValue(), "10.20.0.0/16");
    await form.getByLabel("操作").selectOption("exit");
    await form.getByLabel("出口设备", { exact: true }).fill("exit-a");
    await form.getByRole("button", { name: "预览修改" }).click();
    const diff = page.getByLabel("修改前后差异");
    await diff.waitFor();
    assert.match(await diff.innerText(), /修改前 #2\s+10\.20\.0\.0\/16\s+直连/);
    assert.match(await diff.innerText(), /修改后 #2\s+10\.20\.0\.0\/16\s+经 exit-a 出去/);
    assert.match(await diff.innerText(), /LKG/);
    await diff.getByRole("button", { name: "确认替换" }).click();
    // 规则在别处被改过：不替换，提示重新预览。
    await page.getByRole("alert").filter({ hasText: "请重新预览" }).waitFor();
    await page.getByRole("button", { name: "重新预览" }).click();
    await page.getByLabel("修改前后差异").getByRole("button", { name: "确认替换" }).click();
    await page.getByRole("status").filter({ hasText: "已修改第 2 条规则" }).waitFor();
    assert.match(await page.locator(".rule-list").innerText(), /10\.20\.0\.0\/16 → 经 exit-a 出去/);
    assert.equal(await page.evaluate(() => calls.filter((c) => c.operation === "rule_replace").length), 2);
    assert.equal(await page.getByRole("button", { name: "恢复上一版" }).isEnabled(), true);
  });
});

// covers: R157
test("vault page shows metadata, a grant matrix and audit but never a value; granting, revocation and deletion need the typed name", async () => {
  await withPage({}, async (page) => {
    await page.getByRole("button", { name: "Vault" }).click();
    const main = page.locator("main");
    await page.getByRole("region", { name: "Vault 条目" }).getByText("api-token-demo", { exact: true }).waitFor();
    assert.match(await main.innerText(), /安全与凭据/);
    assert.match(await main.innerText(), /界面永远不显示秘密的值/);
    assert.doesNotMatch(await page.content(), /fixture-secret-value/);
    assert.equal(await page.getByRole("button", { name: /查看|显示|复制/ }).count(), 0);
    const matrix = page.getByRole("region", { name: "授权矩阵" });
    assert.match(await matrix.innerText(), /build-bot/);
    assert.match(await page.getByRole("region", { name: "需轮换清单" }).innerText(), /old-tablet[\s\S]*api-token-demo/);
    const audit = page.getByRole("region", { name: "取用审计" });
    await audit.getByText("agent build-bot").waitFor();
    assert.match(await audit.innerText(), /拒绝/);
    assert.match(await audit.innerText(), /新增授权 · server-b/);
    // 本机（管理设备）那一列不能撤销也不用授权；其他设备未授权的格子可以新增授权。
    assert.equal(await matrix.getByRole("button", { name: /laptop-a/ }).count(), 0);
    assert.equal(await matrix.getByRole("button", { name: /^授权/ }).count(), 3);

    await matrix.getByRole("button", { name: "撤销 server-b 对 api-token-demo 的授权" }).click();
    const confirm = page.getByRole("group", { name: "确认撤销授权" });
    const ok = confirm.getByRole("button", { name: "确认撤销" });
    assert.equal(await ok.isDisabled(), true);
    await confirm.getByLabel(/请输入条目名/).fill("api-token");
    assert.equal(await ok.isDisabled(), true);
    await confirm.getByLabel(/请输入条目名/).fill("api-token-demo");
    await ok.click();
    await page.getByRole("status").filter({ hasText: "已撤销 server-b" }).waitFor();
    const grant = await page.evaluate(() => calls.find((c) => c.operation === "vault_grant_set"));
    assert.deepEqual(grant, { operation: "vault_grant_set", name: "api-token-demo", devices: [], version: 3, expected: "api-token-demo" });

    // 新增授权：确认抽屉列出将获得访问权的设备；取消不发请求；输对条目名后才发。
    const grants = () => page.evaluate(() => calls.filter((c) => c.operation === "vault_grant_set").length);
    await matrix.getByRole("button", { name: "授权 phone-c 读取 db-password-demo" }).click();
    const add = page.getByRole("group", { name: "确认新增授权" });
    assert.match(await add.innerText(), /将获得访问权的设备：phone-c/);
    assert.match(await add.innerText(), /保留授权：laptop-a/);
    assert.match(await add.innerText(), /nexus vault get db-password-demo/);
    assert.doesNotMatch(await add.innerText(), /fixture-secret-value/);
    await add.getByRole("button", { name: "取消" }).click();
    assert.equal(await grants(), 1);
    await matrix.getByRole("button", { name: "授权 phone-c 读取 db-password-demo" }).click();
    const addOk = add.getByRole("button", { name: "确认新增授权" });
    assert.equal(await addOk.isDisabled(), true);
    await add.getByLabel(/请输入条目名/).fill("db-password-demo");
    await addOk.click();
    await page.getByRole("status").filter({ hasText: "已授权 phone-c 读取 db-password-demo" }).waitFor();
    assert.deepEqual(await page.evaluate(() => calls.filter((c) => c.operation === "vault_grant_set").at(-1)),
      { operation: "vault_grant_set", name: "db-password-demo", devices: ["phone-c"], version: 1, expected: "db-password-demo" });
    await matrix.getByRole("button", { name: "撤销 phone-c 对 db-password-demo 的授权" }).waitFor();

    // 版本冲突：条目在别处被改过，界面给出错误、不假装成功。
    await matrix.getByRole("button", { name: "授权 server-b 读取 db-password-demo" }).click();
    await page.evaluate(() => { fixtureState.entries.find((e) => e.name === "db-password-demo").version += 1; });
    await add.getByLabel(/请输入条目名/).fill("db-password-demo");
    await add.getByRole("button", { name: "确认新增授权" }).click();
    await page.getByRole("alert").filter({ hasText: "请刷新后重新操作" }).waitFor();
    await add.getByRole("button", { name: "取消" }).click();

    await page.getByRole("button", { name: "删除条目 db-password-demo" }).click();
    const remove = page.getByRole("group", { name: "确认删除 Vault 条目" });
    await remove.getByRole("button", { name: "取消" }).click();
    assert.equal(await page.evaluate(() => calls.filter((c) => c.operation === "vault_remove").length), 0);
    await page.getByRole("button", { name: "删除条目 db-password-demo" }).click();
    await page.getByRole("group", { name: "确认删除 Vault 条目" }).getByLabel(/请输入条目名/).fill("db-password-demo");
    await page.getByRole("group", { name: "确认删除 Vault 条目" }).getByRole("button", { name: "确认删除" }).click();
    await page.getByRole("status").filter({ hasText: "已删除条目 db-password-demo" }).waitFor();
    assert.doesNotMatch(await page.content(), /fixture-secret-value/);
  });
});

// covers: R157
test("network settings mark launch parameters as restart-only and confirm anchor and exit changes", async () => {
  await withPage({ viewport: { width: 390, height: 844 } }, async (page) => {
    await page.getByRole("button", { name: "网络参数" }).click();
    const launch = page.getByRole("region", { name: "常驻程序启动参数" });
    await launch.getByText("https://relay.example.net").waitFor();
    assert.ok(await launch.getByText("需重启生效").count() >= 3);
    assert.match(await launch.innerText(), /保活安装的参数与运行中的不同/);
    assert.match(await page.getByRole("region", { name: "中继与碰头服务" }).innerText(), /relay-a[\s\S]*当前主中继[\s\S]*pkarr-a/);
    assert.match(await page.getByRole("region", { name: "锚点" }).innerText(), /未设置/);

    const exit = page.getByRole("region", { name: "本机出口" });
    await exit.getByRole("button", { name: "开放本机出口" }).click();
    assert.equal(await page.evaluate(() => calls.filter((c) => c.operation === "network_exit_set").length), 0);
    await page.getByRole("group", { name: "确认开放本机出口" }).getByRole("button", { name: "确认" }).click();
    await exit.getByText("已开放").waitFor();

    const anchor = page.getByRole("region", { name: "锚点" });
    await anchor.getByLabel(/新的锚点地址/).fill("https://anchor.example.net");
    await anchor.getByRole("button", { name: "预览修改" }).click();
    await page.getByRole("group", { name: "确认修改锚点" }).getByRole("button", { name: "确认设置" }).click();
    await page.getByRole("status").filter({ hasText: "锚点已设为 https://anchor.example.net" }).waitFor();
    await anchor.getByText("https://anchor.example.net", { exact: true }).waitFor();

    await page.getByRole("region", { name: "中继与碰头服务" }).getByRole("button", { name: "去「连通韧性」页配置" }).click();
    await page.getByRole("heading", { level: 1, name: "连通韧性" }).waitFor();
  });
});

// covers: R158
test("pages served by nexus ui use same-origin JSON requests and explain an expired session", async () => {
  await withPage({ headless: true }, async (page, apiCalls) => {
    await page.getByRole("button", { name: "网络参数" }).click();
    await page.getByRole("region", { name: "无头网页入口" }).waitFor();
    assert.ok(apiCalls.some((call) => call.body.operation === "network_settings"));
    for (const call of apiCalls) {
      assert.equal(call.contentType, "application/json");
      assert.match(call.origin, /^http:\/\/127\.0\.0\.1:\d+$/);
    }
  });
  await withPage({ headless: true, expired: true }, async (page) => {
    await page.getByRole("button", { name: "网络参数" }).click();
    await page.getByRole("alert").filter({ hasText: "重新运行 nexus ui" }).first().waitFor();
  });
});

// covers: R157
test("vault page on a member device is read-only: no grant, revoke or delete buttons", async () => {
  await withPage({}, async (page) => {
    await page.evaluate(() => { fixtureState.isAdmin = false; });
    await page.getByRole("button", { name: "Vault" }).click();
    await page.getByRole("region", { name: "Vault 条目" }).getByText("api-token-demo", { exact: true }).waitFor();
    assert.match(await page.locator("main").innerText(), /本机不是管理设备/);
    const matrix = page.getByRole("region", { name: "授权矩阵" });
    assert.equal(await matrix.getByRole("button").count(), 0);
    assert.equal(await page.getByRole("button", { name: /删除条目/ }).count(), 0);
    assert.equal(await page.evaluate(() => calls.filter((c) => c.operation === "vault_grant_set").length), 0);
  });
});
