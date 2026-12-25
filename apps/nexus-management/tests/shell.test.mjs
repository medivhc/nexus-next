import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { createServer } from "node:http";
import { test } from "node:test";
import { chromium } from "playwright-core";

const origin = new URL("../dist/", import.meta.url);
const contentTypes = { ".html": "text/html", ".js": "text/javascript", ".css": "text/css" };

async function withPage(viewport, failDoctor, run, hash = "", hasForwarding = false) {
  const server = createServer(async (request, response) => {
    const path = new URL(request.url, "http://127.0.0.1").pathname;
    if (path === "/favicon.ico") {
      response.writeHead(204).end();
      return;
    }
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
    browser = await chromium.launch({
      executablePath: process.env.CHROMIUM || "/usr/bin/chromium",
      headless: true,
      args: ["--no-sandbox"],
    });
    const page = await browser.newPage({ viewport });
    const consoleErrors = [];
    page.on("console", (message) => { if (message.type() === "error") consoleErrors.push(message.text()); });
    page.on("pageerror", (error) => consoleErrors.push(String(error)));
    await page.addInitScript(({ failDoctor, hasForwarding }) => {
      const now = 1733000000000;
      const data = {
        devices: {
          readAt: now,
          devices: [
            { id: "self-id", name: "home-linux", online: true, isSelf: true, kind: "linux", rttMs: null, observedAt: now,
              role: "admin", host: { source: "manual", id: "opaque-host-id", reason: null }, sameHostAs: ["sg-vps"],
              capabilities: ["relay", "terminal"] },
            { id: "vps-id", name: "sg-vps", online: true, isSelf: false, kind: "linux", rttMs: 41, observedAt: now,
              role: "member", host: { source: "manual", id: "opaque-host-id", reason: null }, sameHostAs: ["home-linux"],
              capabilities: [] },
            { id: "phone-id", name: "pixel-9", online: false, isSelf: false, kind: "android", rttMs: null, observedAt: null },
          ],
        },
        connectivity_doctor: {
          node: "home-linux", at: now, interfaces: ["eth0"], config_revision: 7, readAt: now,
          relays: [{
            id: "sg-primary", url: "https://relay-sg.example.net", region: "sg", scope: "Wan", insecure: false, priority: 10,
            source: "config", served_by: null, dialable: true, excluded: null, home: true, connected: true, last_error: null, last_probe: null,
          }, {
            id: "only-candidate", url: "https://relay-other.example.net", region: null, scope: "Wan", insecure: false, priority: 20,
            source: "config", served_by: null, dialable: true, excluded: null, home: false, connected: false, last_error: null, last_probe: null,
          }],
          rendezvous: [],
          transit: {
            local_enabled: true, admin_authorized: false, requests_allowed: true,
            active: hasForwarding ? [{ requester: "work-win", target: "pixel-9", started_at: now, expires_at: now + 60000, bytes: 1024 }] : [], denied: 0, last_denial: null,
            limits: { max_connections: 4, max_bandwidth: 0, max_bytes: 0, max_duration_ms: 0 },
          },
          peers: [
            { name: "sg-vps", online: true, active_path: "relay", path_count: 1, rtt_ms: null, verdict: "ok", evidence: "" },
            { name: "work-win", online: true, active_path: "direct", path_count: 2, rtt_ms: 27, verdict: "ok", evidence: "" },
            { name: "peer-via", online: true, active_path: "transit", path_count: 1, rtt_ms: null, verdict: "ok", evidence: "" },
            { name: "pixel-9", online: false, active_path: null, path_count: 1, rtt_ms: null, verdict: "unknown", evidence: "" },
          ], events: [],
        },
        flows: { source: "observed", flows: [
          { flow_id: 201, observed_at: now, ingress: "tun", target: "ip#fixture:19182", protocol: "tcp",
            app_id: "fixture.direct", matched_rule_id: null, matched_rule_kind: null, policy_version: 7,
            decision: "direct", decision_reason: "no_matching_rule", decision_detail: null, fallback_reason: null,
            exit_identity: null, exit_device: null, path_kind: "direct", path_id: null, path_scope: "target",
            path_observed_at: now, outcome: "established", error_code: null },
          { flow_id: 202, observed_at: now, ingress: "tun", target: "ip#fixture:19182", protocol: "tcp",
            app_id: "fixture.proxy", matched_rule_id: null, matched_rule_kind: null, policy_version: 7,
            decision: "socks5_upstream", decision_reason: "android_application_policy", decision_detail: null,
            fallback_reason: null, exit_identity: null, exit_device: null, path_kind: null, path_id: null,
            path_scope: null, path_observed_at: null, outcome: "established", error_code: null },
        ] },
        local_recovery_readiness: { readiness: failDoctor ? null : {
          state: "unconfirmed", generated_at: now, checked_at: null,
        } },
        enrollment_list: {
          discovery_url: null, sync_error: null, audit: [], readAt: now,
          records: [
            { request_id: "req-1", network_id: "n", device_id: "d1", fingerprint: "f1", device_name: "work-win", platform: "windows",
              provider_url: "x", challenge_sas: "AB12CD34", created_at_ms: now, expires_at_ms: now + 600000, status: "pending",
              decided_at_ms: null, decided_by: null, reason: null, grant_id: null },
            { request_id: "req-2", network_id: "n", device_id: "d2", fingerprint: "f2", device_name: "old", platform: "linux",
              provider_url: "x", challenge_sas: "EF56GH78", created_at_ms: now, expires_at_ms: now, status: "approved",
              decided_at_ms: now, decided_by: "self", reason: null, grant_id: "g" },
          ],
        },
      };
      window.addEventListener("DOMContentLoaded", () => {
        const channel = new MessageChannel();
        channel.port1.onmessage = ({ data: raw }) => {
          const { request, id } = JSON.parse(raw);
          let reply = data[request.operation]
            ? { id, ok: true, data: data[request.operation] }
            : { id, ok: false, error: { code: "unsupported", message: `测试后端未提供 ${request.operation}` } };
          if (request.operation === "connectivity_doctor" && failDoctor) {
            reply = { id, ok: false, error: { code: "unreachable", message: "本机连通性服务未响应" } };
          }
          channel.port1.postMessage(JSON.stringify(reply));
        };
        window.postMessage("nexus-management-port", location.origin, [channel.port2]);
      });
    }, { failDoctor, hasForwarding });
    await page.goto(`http://127.0.0.1:${server.address().port}/${hash}`);
    await run(page, consoleErrors);
  } finally {
    if (browser) await browser.close();
    await new Promise((resolve) => server.close(resolve));
  }
}

const sections = [
  ["总览与拓扑", ["总览与拓扑"]],
  ["设备与服务", ["设备与服务", "终端"]],
  ["路由与分流", ["规则诊断", "应用分流", "DNS 规则", "代理订阅"]],
  ["连接与诊断", ["实际连接"]],
  ["跨节点管理", ["跨节点管理"]],
  ["安全与凭据", ["入网审批", "收件箱", "agent 提问", "签名审批", "手机传感器", "Vault", "恢复分片"]],
  ["网络设置", ["网络参数", "连通韧性"]],
];

// covers: R121, R163
test("the Android device entry opens the device list while keeping the terminal reachable", async () => {
  await withPage({ width: 390, height: 844 }, false, async (page) => {
    const nav = page.getByRole("navigation", { name: "管理导航" });
    await page.getByRole("heading", { level: 1, name: "设备与服务" }).waitFor();
    assert.equal(await nav.getByRole("button", { name: "设备与服务" }).getAttribute("aria-current"), "page");
    await nav.getByRole("button", { name: "终端" }).click();
    await page.getByRole("heading", { level: 1, name: "终端" }).waitFor();
  }, "#devices");
});

// covers: R163, R121, R148, R145
test("groups pages into seven sections and opens on an honest overview", async () => {
  await withPage({ width: 1280, height: 900 }, false, async (page) => {
    const nav = page.getByRole("navigation", { name: "管理导航" });
    const groups = nav.getByRole("group");
    assert.deepEqual(await groups.evaluateAll((items) => items.map((item) => item.getAttribute("aria-label"))), sections.map(([name]) => name));
    for (const [section, pages] of sections) {
      const group = nav.getByRole("group", { name: section });
      assert.deepEqual(await group.getByRole("button").allInnerTexts(), pages);
    }

    // Default overview, current page marked in nav and heading.
    assert.equal(await nav.getByRole("button", { name: "总览与拓扑" }).getAttribute("aria-current"), "page");
    await page.getByRole("heading", { level: 1, name: "总览与拓扑" }).waitFor();

    const self = page.getByRole("region", { name: "本机节点" });
    await self.getByText("home-linux", { exact: true }).waitFor();
    const devices = page.getByRole("region", { name: "设备概览" });
    await devices.getByText("在线 2 / 共 3", { exact: true }).waitFor();
    const home = devices.getByRole("listitem").filter({ has: page.getByText("home-linux", { exact: true }) });
    await home.getByText("名册角色：管理员；能力：relay、terminal").waitFor();
    await home.getByText("同机：sg-vps（手工标记）").waitFor();
    await devices.getByText("名册角色：成员；能力：无").waitFor();
    const offline = devices.getByRole("listitem").filter({ has: page.getByText("pixel-9", { exact: true }) });
    await offline.getByText("名册角色：未知；能力：未知").waitFor();
    await offline.getByText("同机归属：未知").waitFor();
    assert.equal(await devices.getByText("opaque-host-id", { exact: true }).count(), 0);
    const connectivity = page.getByRole("region", { name: "连通性概览" });
    await connectivity.getByText("rev #7", { exact: true }).waitFor();
    await connectivity.getByText("sg-primary", { exact: true }).waitFor();
    await connectivity.getByText("本机已开·待授权", { exact: true }).waitFor();
    const topology = page.getByRole("region", { name: "本机观测拓扑" });
    const viaRelay = topology.getByRole("listitem").filter({ hasText: "home-linux → sg-vps" });
    await viaRelay.getByText("中继", { exact: true }).waitFor();
    await viaRelay.getByText("RTT 未测", { exact: true }).waitFor();
    assert.equal(await viaRelay.getByText("sg-primary", { exact: true }).count(), 0);
    await topology.getByRole("listitem").filter({ hasText: "home-linux → sg-primary" }).getByText("已连接").waitFor();
    await topology.getByRole("listitem").filter({ hasText: "home-linux → work-win" }).getByText("RTT 27 ms").waitFor();
    await topology.getByRole("listitem").filter({ hasText: "home-linux → peer-via" }).getByText("同伴转接").waitFor();
    assert.equal(await topology.getByText(/pixel-9|only-candidate/).count(), 0);
    await topology.getByText("当前没有报告经过本机的转接会话。").waitFor();
    const todo = page.getByRole("region", { name: "待办" });
    await todo.getByText("1 个入网申请待审批", { exact: true }).waitFor();
    for (const card of [self, devices, connectivity, todo]) assert.match(await card.innerText(), /读取时间/);

    // Not-yet-wired sources are labelled honestly.
    const pending = page.getByRole("region", { name: "尚未接入" });
    assert.equal(await pending.getByText("未接入", { exact: true }).count(), 1);
    const recovery = page.getByRole("region", { name: "本机恢复就绪" });
    await recovery.getByText("尚未核对恢复码", { exact: true }).waitFor();
    assert.match(await recovery.innerText(), /不代表分片备份或恢复演练已通过/);

    // Cross-page jumps keep nav and heading in sync.
    await todo.getByRole("button", { name: "去审批" }).click();
    await page.getByRole("heading", { level: 1, name: "入网审批" }).waitFor();
    assert.match(await page.locator(".page-heading").innerText(), /安全与凭据/);
    assert.equal(await nav.getByRole("button", { name: "入网审批" }).getAttribute("aria-current"), "page");

    await nav.getByRole("button", { name: "总览与拓扑" }).click();
    await page.getByRole("region", { name: "连通性概览" }).getByRole("button", { name: "打开中继与转接设置" }).click();
    await page.getByRole("heading", { level: 1, name: "连通韧性" }).waitFor();
    assert.match(await page.locator(".page-heading").innerText(), /网络设置/);
  });
});

// covers: R163
test("isolates a failed overview card and keeps every section reachable on a narrow dark screen", async () => {
  await withPage({ width: 390, height: 844 }, true, async (page, consoleErrors) => {
    const connectivity = page.getByRole("region", { name: "连通性概览" });
    await connectivity.getByRole("alert").filter({ hasText: "本机连通性服务未响应" }).waitFor();
    await page.getByRole("region", { name: "本机恢复就绪" }).getByText("本机没有网络签发身份，不适用。").waitFor();
    await page.getByRole("region", { name: "设备概览" }).getByText("在线 2 / 共 3", { exact: true }).waitFor();
    await page.getByRole("region", { name: "待办" }).getByText("1 个入网申请待审批", { exact: true }).waitFor();
    assert.equal(await page.getByRole("region", { name: "总览" }).getByText(/^0$/).count(), 0);

    await page.getByRole("button", { name: "暗夜" }).click();
    const nav = page.getByRole("navigation", { name: "管理导航" });
    for (const [section, pages] of sections) {
      for (const name of pages) {
        await nav.getByRole("button", { name, exact: true }).click();
        await page.getByRole("heading", { level: 1, name }).waitFor();
        assert.match(await page.locator(".page-heading").innerText(), new RegExp(section));
        const overflow = await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
        assert.ok(overflow <= 0, `${name} 页横向溢出 ${overflow}px`);
      }
    }
    assert.deepEqual(consoleErrors.filter((text) => !/本机连通性服务未响应|测试后端未提供|status of 404/.test(text)), []);
  });
});

// covers: R134, R163
test("shows an observed local transit session in the narrow topology", async () => {
  await withPage({ width: 390, height: 844 }, false, async (page) => {
    const topology = page.getByRole("region", { name: "本机观测拓扑" });
    const row = topology.getByRole("listitem").filter({ hasText: "work-win → home-linux → pixel-9" });
    await row.getByText("承载中", { exact: true }).waitFor();
    assert.equal(await topology.getByText("当前没有报告经过本机的转接会话。").count(), 0);
  }, "", true);
});

test("Android embedded sections show real child destinations without a second primary menu", async () => {
  // 阶段 2 新 IA：连接/设备/路由/安全/诊断，跨节点管理归设备、连通性归诊断、规则/DNS 归路由。
  const cases = [
    ["#mobile-topology", "总览与拓扑", ["设备与服务", "终端", "跨节点管理", "总览与拓扑"], "终端", "终端"],
    ["#mobile-devices", "设备与服务", ["设备与服务", "终端", "跨节点管理", "总览与拓扑"], "终端", "终端"],
    ["#mobile-routes", "应用分流", ["应用分流", "规则诊断", "DNS 规则", "代理订阅"], "DNS 规则", "DNS 规则"],
    ["#mobile-diagnostics", "实际连接", ["实际连接", "连通韧性"], "连通韧性", "连通韧性"],
    ["#mobile-security", "入网审批", ["入网审批", "收件箱", "agent 提问", "签名审批", "Vault", "恢复分片", "本机确认"], "本机确认", "跨节点管理"],
  ];
  // Reuse one page and process; distinct navigations still remount the packaged app.
  await withPage({ width: 320, height: 640 }, false, async (page, errors) => {
    for (const [hash, initial, labels, click, next] of cases) {
      const url = new URL(page.url());
      url.searchParams.set("case", hash.slice(1));
      url.hash = hash;
      await page.goto(url.href);
      const nav = page.getByRole("navigation", { name: "本栏功能" });
      await page.getByRole("heading", { name: initial, exact: true, level: 1 }).waitFor();
      assert.deepEqual(await nav.getByRole("button").allTextContents(), labels);
      assert.equal(await page.getByRole("navigation", { name: "管理导航" }).count(), 0);
      await nav.getByRole("button", { name: click, exact: true }).click();
      await page.getByRole("heading", { name: next, exact: true, level: 1 }).waitFor();
      assert.equal(await nav.getByRole("button", { name: click, exact: true }).getAttribute("aria-current"), "page");
      await page.evaluate(() => window.dispatchEvent(new Event("nexus-show-enrollment")));
      await page.getByRole("heading", {
        name: hash === "#mobile-security" ? "入网审批" : next, exact: true, level: 1,
      }).waitFor();
      if (hash === "#mobile-devices" || hash === "#mobile-topology") {
        await page.evaluate(() => window.dispatchEvent(new Event("nexus-show-topology")));
        await page.getByRole("region", { name: "本机观测拓扑" }).waitFor();
      }

    }
    assert.deepEqual(errors, []);
  });
});

test("Android 代理订阅二级面板只渲染代理订阅且不绘制二级导航", async () => {
  await withPage({ width: 360, height: 640 }, false, async (page, errors) => {
    const url = new URL(page.url());
    url.searchParams.set("case", "mobile-proxy");
    url.hash = "#mobile-proxy";
    await page.goto(url.href);
    await page.getByRole("heading", { name: "代理订阅", exact: true, level: 1 }).waitFor();
    await page.getByRole("region", { name: "统一分流预检" }).waitFor();
    assert.equal(await page.getByRole("navigation", { name: "本栏功能" }).count(), 0);
    assert.equal(await page.getByRole("navigation", { name: "管理导航" }).count(), 0);
    assert.equal(await page.getByRole("heading", { name: "应用分流", exact: true, level: 1 }).count(), 0);
    assert.deepEqual(errors, []);
  });
});


test("native theme snapshot on cold page and subsequent theme changes do not persist a forced web preference", async () => {
  await withPage({ width: 360, height: 640 }, false, async (page) => {
    await page.addInitScript(() => {
      window.localStorage.setItem("nexus-management-theme", "light");
      window.__nexusNativeTheme = { mode: "dark", resolved: "dark" };
    });
    for (const hash of ["#mobile-proxy", "#mobile-diagnostics", "#mobile-devices"]) {
      const url = new URL(page.url());
      url.searchParams.set("theme", hash.slice(1));
      url.hash = hash;
      await page.goto(url.href);
      await page.waitForFunction(() => document.documentElement.dataset.theme === "dark");
      await page.evaluate(() => {
        window.__nexusNativeTheme = { mode: "system", resolved: "light" };
        window.dispatchEvent(new CustomEvent("nexus-native-theme"));
      });
      await page.waitForFunction(() => document.documentElement.dataset.theme === "light");
      await page.evaluate(() => {
        window.__nexusNativeTheme = { mode: "system", resolved: "dark" };
        window.dispatchEvent(new CustomEvent("nexus-native-theme"));
      });
      await page.waitForFunction(() => document.documentElement.dataset.theme === "dark");
      assert.equal(await page.evaluate(() => localStorage.getItem("nexus-management-theme")), "light");
    }
  });
});


test("mobile diagnostics selects exact flow ID even when target protocol and result are identical", async () => {
  await withPage({ width: 320, height: 640 }, false, async (page) => {
    await page.getByRole("button", { name: "暂停自动刷新", exact: true }).click();
    const proxy = page.getByRole("button", { name: "连接 #202 · ip#fixture:19182 · tcp · established", exact: true });
    const direct = page.getByRole("button", { name: "连接 #201 · ip#fixture:19182 · tcp · established", exact: true });
    await proxy.click();
    assert.equal(await proxy.getAttribute("aria-pressed"), "true");
    assert.equal(await direct.getAttribute("aria-pressed"), "false");
    const detail = page.getByRole("region", { name: "所选连接归因 · 连接 #202 · 经上游 SOCKS5 代理 · fixture.proxy", exact: true });
    await detail.getByRole("heading", { name: "连接 #202", exact: true }).waitFor();
    await detail.getByText("经上游 SOCKS5 代理", { exact: true }).waitFor();
    await detail.getByText("fixture.proxy", { exact: true }).waitFor();
    assert.equal(await detail.getByRole("heading", { name: "连接 #201", exact: true }).count(), 0);
  }, "#mobile-diagnostics");
});
