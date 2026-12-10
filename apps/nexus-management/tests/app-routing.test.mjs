import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { createServer } from "node:http";
import { test } from "node:test";
import { chromium } from "playwright-core";

// R175/R177 · 桌面「路由与分流 → 应用分流」：每个应用一种走法、出口与 SOCKS5 下拉、SOCKS5 先测试再选用。
// 管理桥是受控假数据；SOCKS5 测试本身由 crates/nexus-cli/src/management_socks5.rs 的单元测试覆盖。

const origin = new URL("../dist/", import.meta.url);
const contentTypes = { ".html": "text/html", ".js": "text/javascript", ".css": "text/css" };

async function withPage(hash, fixture, run, viewport = { width: 1280, height: 900 }) {
  const server = createServer(async (request, response) => {
    const path = new URL(request.url, "http://127.0.0.1").pathname;
    const file = path === "/" ? "index.html" : path.slice(1);
    if (!/^(index\.html|assets\/[0-9a-zA-Z_-]+\.(js|css))$/.test(file)) {
      response.writeHead(404).end();
      return;
    }
    try {
      const body = await readFile(new URL(file, origin));
      response.writeHead(200, { "Content-Type": contentTypes[file.slice(file.lastIndexOf("."))] }).end(body);
    } catch {
      response.writeHead(404).end();
    }
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  let browser;
  try {
    browser = await chromium.launch({ executablePath: process.env.CHROMIUM || "/usr/bin/chromium", headless: true, args: ["--no-sandbox"] });
    const page = await browser.newPage({ viewport });
    const errors = [];
    page.on("pageerror", (error) => errors.push(String(error)));
    await page.addInitScript(bridge, fixture);
    await page.goto(`http://127.0.0.1:${server.address().port}/${hash}`);
    await run(page);
    assert.deepEqual(errors, []);
  } finally {
    await browser?.close();
    server.close();
  }
}

function bridge(fixture) {
  window.calls = [];
  const now = Date.now();
  let revision = 4;
  let config = {
    routes: [], dns_rules: [], exit_policies: {},
    app_routes: fixture === "empty" ? [] : [{ selector: { linux_service: "sync.service" }, action: { route: "Direct" } }],
    app_domain_routes: [],
  };
  let upstreams = [
    { address: "127.0.0.1:7890", ok: true, checkedAt: now - 60_000, error: "" },
    { address: "proxy.lan:1080", ok: false, checkedAt: now - 120_000, error: "连接被拒绝（代理没在运行或端口不对）" },
  ];
  const view = () => ({ upstreams: structuredClone(upstreams), probeTarget: "www.gstatic.com:80" });
  const handlers = {
    devices: () => ({ readAt: now, devices: [
      { id: "self", name: "home-linux", online: true, isSelf: true, kind: null, rttMs: null, observedAt: now },
      { id: "a", name: "sg-vps", online: true, isSelf: false, kind: null, rttMs: null, observedAt: now },
      { id: "b", name: "jp-exit", online: false, isSelf: false, kind: null, rttMs: null, observedAt: now },
    ] }),
    managed_capabilities: (r) => {
      if (r.device !== ".") throw { code: "invalid_input", message: "只读本机" };
      return { capabilities: { schema_version: 1, platform: fixture === "windows" ? "other" : "linux", node: [], scopes: ["read_policy", "write_policy"],
        app_routing: { readiness: fixture === "windows" ? "unsupported" : "ready", selectors: fixture === "windows" ? [] : ["linux_service"],
          capture_scope: "", tcp: true, udp: true, activation: ["hot_update"] },
        active_revision: revision, policy_fields: ["application_routes"], route_actions: ["direct", "exit", "socks5"] } };
    },
    managed_state: () => ({ state: { applications: { observed_at: now, apps: [
      { selector: { linux_service: "browser.service" }, last_flow_at: now, visible_or_managed: true },
      { selector: { linux_service: "backup.service" }, last_flow_at: null, visible_or_managed: true },
    ] } } }),
    managed_policy: (r) => {
      if (r.device !== ".") throw { code: "invalid_input", message: "只写本机" };
      return { policy: { active_revision: revision, config: structuredClone(config) } };
    },
    managed_preview: (r) => {
      if (r.device !== "." || r.expected_revision !== revision) throw { code: "stale", message: "版本已变" };
      return { preview: { token: "p" + revision, activation: "hot_update", closes_disallowed_flows: false, expires_at: now + 60_000, warnings: [] } };
    },
    managed_apply: (r) => {
      if (r.device !== "." || r.preview.token !== "p" + revision || r.queue !== false) throw { code: "bad", message: "预检不对" };
      config = JSON.parse(r.candidate);
      revision += 1;
      return { operation: { operation_id: "0".repeat(32), status: "applied", active_revision: revision, error: null } };
    },
    socks5_upstreams: () => view(),
    socks5_upstream_test: (r) => {
      const ok = r.address === "10.0.0.9:1080" || r.address === "127.0.0.1:7890";
      const known = upstreams.some((u) => u.address === r.address);
      const item = { address: r.address, ok, checkedAt: Date.now(), error: ok ? "" : "连接被拒绝（代理没在运行或端口不对）" };
      if (known) upstreams = upstreams.map((u) => (u.address === r.address ? item : u));
      else if (r.add && ok) upstreams.push(item);
      return { ...view(), address: r.address, ok, error: ok ? null : item.error };
    },
    socks5_upstream_remove: (r) => { upstreams = upstreams.filter((u) => u.address !== r.address); return view(); },
  };
  window.currentConfig = () => config;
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

const calls = (page, operation) => page.evaluate((op) => window.calls.filter((c) => c.operation === op), operation);
const routes = (page) => page.evaluate(() => window.currentConfig().app_routes);

// covers: R177
test("desktop app routing: one mode per app, exit and SOCKS5 from dropdowns, saved to the local policy", async () => {
  await withPage("#app-routing", "full", async (page) => {
    const panel = page.getByRole("region", { name: "应用分流" });
    await panel.getByText("已设置 1 个应用：直连 1 · 设备出口 0 · SOCKS5 0").waitFor();
    const table = panel.getByRole("table", { name: "应用走法" });
    // 有设置时默认只看已设置的。
    assert.match(await table.innerText(), /sync\.service[\s\S]*直连/);
    assert.doesNotMatch(await table.innerText(), /browser\.service/);
    await panel.getByRole("button", { name: "全部应用" }).click();
    await table.getByText("browser.service").waitFor();

    await panel.getByRole("button", { name: "修改 browser.service 的走法" }).click();
    const drawer = page.getByRole("dialog", { name: "browser.service 走哪里？" });
    const exitSelect = drawer.getByLabel("设备出口");
    await exitSelect.locator("option", { hasText: "sg-vps" }).waitFor({ state: "attached" });
    assert.deepEqual(await exitSelect.locator("option").allInnerTexts(),
      ["选择设备…", "sg-vps · 在线", "jp-exit · 离线", "其他设备名…"]);
    await exitSelect.selectOption("sg-vps");
    await panel.getByText("browser.service：出口 · sg-vps，已生效").waitFor();
    assert.deepEqual(await routes(page), [
      { selector: { linux_service: "sync.service" }, action: { route: "Direct" } },
      { selector: { linux_service: "browser.service" }, action: { route: { Exit: "sg-vps" } } },
    ]);

    // SOCKS5 下拉只列测试通过的上游。
    await panel.getByRole("button", { name: "修改 browser.service 的走法" }).click();
    const socks = drawer.getByLabel("SOCKS5 上游");
    await socks.locator("option", { hasText: "127.0.0.1:7890" }).waitFor({ state: "attached" });
    assert.deepEqual(await socks.locator("option").allInnerTexts(), ["选择 SOCKS5…", "127.0.0.1:7890"]);
    await socks.selectOption("127.0.0.1:7890");
    await panel.getByText("browser.service：SOCKS5 · 127.0.0.1:7890，已生效").waitFor();
    assert.deepEqual((await routes(page))[1], { selector: { linux_service: "browser.service" }, action: { route: { Socks5: "127.0.0.1:7890" } } });

    // 改回按规则：去掉这个应用的整应用动作。
    await panel.getByRole("button", { name: "修改 browser.service 的走法" }).click();
    await drawer.getByLabel("按规则（默认）").click();
    await panel.getByText("browser.service：按规则，已生效").waitFor();
    assert.deepEqual(await routes(page), [{ selector: { linux_service: "sync.service" }, action: { route: "Direct" } }]);
    assert.ok((await calls(page, "managed_apply")).every((c) => c.device === "."), "只写本机策略");
  });
});

// covers: R175
test("desktop SOCKS5 upstreams are added only after a passing test", async () => {
  await withPage("#app-routing", "full", async (page) => {
    const section = page.getByRole("region", { name: "SOCKS5 上游" });
    await section.getByText("127.0.0.1:7890").waitFor();
    assert.match(await section.innerText(), /测试失败：连接被拒绝/);
    const input = section.getByLabel("SOCKS5 地址");
    await input.fill("127.0.0.1");
    assert.equal(await section.getByRole("button", { name: "测试并添加" }).isDisabled(), true);
    await input.fill("10.0.0.8:1080");
    await section.getByRole("button", { name: "测试并添加" }).click();
    await section.getByText("10.0.0.8:1080 测试失败：连接被拒绝（代理没在运行或端口不对）（没有加入）").waitFor();
    assert.equal(await section.getByRole("listitem", { name: "SOCKS5 10.0.0.8:1080" }).count(), 0);
    await input.fill("10.0.0.9:1080");
    await section.getByRole("button", { name: "测试并添加" }).click();
    await section.getByText("已添加 10.0.0.9:1080，现在可以给应用选用").waitFor();
    await section.getByRole("listitem", { name: "SOCKS5 10.0.0.9:1080" }).getByText("已验证", { exact: false }).waitFor();
    await section.getByRole("listitem", { name: "SOCKS5 proxy.lan:1080" }).getByRole("button", { name: "删除" }).click();
    await section.getByRole("listitem", { name: "SOCKS5 proxy.lan:1080" }).waitFor({ state: "detached" });
    assert.deepEqual((await calls(page, "socks5_upstream_test")).map((c) => [c.address, c.add]),
      [["10.0.0.8:1080", true], ["10.0.0.9:1080", true]]);
  });
});

// covers: R177
test("desktop app routing explains when this platform has no per-app routing", async () => {
  await withPage("#app-routing", "windows", async (page) => {
    await page.getByText("本机平台还不支持按应用分流", { exact: false }).waitFor();
    await page.getByRole("region", { name: "SOCKS5 上游" }).getByText("127.0.0.1:7890").waitFor();
  });
});
