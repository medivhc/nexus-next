import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { test } from "node:test";
import { chromium } from "playwright-core";

const dist = new URL("../dist/", import.meta.url);

// covers: R124, R125
test("selects a remote app and confirms a VPN rebuild only on the target device", async () => {
  const browser = await chromium.launch({
    executablePath: process.env.CHROMIUM || "/usr/bin/chromium",
    headless: true,
    args: ["--no-sandbox"],
  });
  try {
    const page = await browser.newPage({ viewport: { width: 390, height: 790 } });
    const origin = "http://nexus-management.test";
    await page.route(`${origin}/**`, async (route) => {
      const path = new URL(route.request().url()).pathname;
      if (path === "/") {
        return route.fulfill({ contentType: "text/html", body: await readFile(new URL("index.html", dist)) });
      }
      if (!/^\/assets\/[\w-]+\.(js|css)$/.test(path)) return route.fulfill({ status: 404 });
      return route.fulfill({
        contentType: path.endsWith(".js") ? "text/javascript" : "text/css",
        body: await readFile(new URL(path.slice(1), dist)),
      });
    });
    await page.addInitScript(() => {
      const now = 1733000000000;
      const phone = "phone-id";
      const selector = { android_package: "test.work.app" };
      const operationId = "02".repeat(16);
      const publisher = "01".repeat(32);
      const config = { routes: [], dns_rules: [], exit_policies: { jp: {} }, app_routes: null };
      const preview = {
        target: Array(32).fill(1), expected_revision: 3, config_digest: Array(32).fill(2), grant_revision: 1,
        expires_at: now + 60000, activation: "vpn_rebuild", closes_disallowed_flows: false, warnings: ["需要始终开启 VPN"],
      };
      let operation = { operation_id: operationId, target: phone, active_revision: 3, status: "awaiting_local_confirmation", error: null };
      let candidate;
      window.requests = [];
      window.addEventListener("DOMContentLoaded", () => {
        const channel = new MessageChannel();
        channel.port1.onmessage = ({ data: raw }) => {
          const { id, request } = JSON.parse(raw);
          const { operation: name, device } = request;
          window.requests.push(request);
          if (window.simulatedUnreachable && device === phone && name.startsWith("managed_")) {
            channel.port1.postMessage(JSON.stringify({ id, ok: false, error: { code: "unreachable", message: "设备离线" } }));
            return;
          }
          const data = {
            devices: { readAt: now, devices: [
              { id: "local-id", name: "本机", online: true, isSelf: true, kind: null, rttMs: null, observedAt: now },
              { id: phone, name: "手机", online: true, isSelf: false, kind: "relay", rttMs: 25, observedAt: now },
              { id: "home-id", name: "home", online: false, isSelf: false, kind: null, rttMs: null, observedAt: now },
            ] },
            paths: { paths: [] },
            services: { services: [] },
            managed_capabilities: { capabilities: {
              platform: "android", active_revision: 3, scopes: ["read_state", "read_diagnostics", "read_policy", "write_policy"],
              policy_fields: ["domain_route", "cidr_route", "dns_rules", "exit_policies", "application_routes", "app_domain_routes"],
              route_actions: ["direct", "reject", "policy"],
              app_routing: { readiness: "ready", selectors: ["android_package"], capture_scope: "packages", tcp: true, udp: true },
            } },
            managed_state: { state: request.view === "applications"
              ? { applications: { observed_at: now, apps: [{ selector, visible_or_managed: true, last_flow_at: null }] } }
              : { summary: { info: { name: device, version: "test", started_at: now, now }, active_revision: 3, vpn_active: true } } },
            managed_policy: { policy: { active_revision: 3, config } },
            managed_preview: { preview },
            managed_apply: { operation },
            managed_operation: { operation },
            managed_grants: { grants: [{ node: phone, revision: 1, scopes: ["read_state"] }] },
          };
          if (name === "managed_apply") candidate = JSON.parse(request.candidate);
          if (name === "managed_policy_pending") {
            data[name] = { pending: candidate ? { publisher, operation_id: operationId, preview, candidate, confirmed: false } : null };
          }
          if (name === "managed_policy_confirm") {
            candidate = undefined;
            operation = { ...operation, active_revision: 4, status: "applied" };
            data[name] = { operation };
          }
          if (name === "managed_events") {
            const sequence = request.cursor ? 2 : 1;
            data[name] = { events: { next_cursor: `1:${sequence}`, gap: false, items: [
              { sequence, observed_at: now, level: "info", module: "policy", kind: `event-${sequence}`, operation_id: null, active_revision: 3 },
            ] } };
          }
          channel.port1.postMessage(JSON.stringify({ id, ok: true, data: data[name] }));
        };
        window.postMessage("nexus-management-port", location.origin, [channel.port2]);
      });
    });
    await page.goto(origin);
    await page.getByRole("button", { name: "跨节点管理" }).click();
    await page.getByRole("button", { name: "编辑当前配置" }).click();
    await page.getByRole("combobox", { name: "应用或受管服务" }).selectOption({ label: "test.work.app" });
    await page.getByRole("combobox", { name: "应用出口" }).selectOption({ label: "jp" });
    await page.getByRole("button", { name: "加入候选规则" }).click();
    // R150：同一个应用，只对 example.com 经出口设备 home。
    await page.getByRole("textbox", { name: "只对这些目标（可选）" }).fill("Example.com");
    await page.getByRole("combobox", { name: "应用出口" }).selectOption({ label: "指定出口设备" });
    // R177：出口设备从网络里的设备里选，不再手填。
    await page.getByRole("combobox", { name: "出口设备" }).selectOption("home");
    await page.getByRole("button", { name: "加入候选规则" }).click();
    await page.getByRole("button", { name: "在目标预检" }).click();
    await page.getByText("重建 VPN，需目标本机确认").waitFor();
    assert.equal(await page.getByRole("button", { name: "批准重建 VPN" }).count(), 0);
    await page.getByRole("button", { name: "确认发布" }).click();
    await page.getByText("等待目标本机确认", { exact: true }).waitFor();
    const publication = await page.evaluate(() => requests.find(({ operation }) => operation === "managed_apply"));
    assert.equal(publication.device, "phone-id");
    assert.deepEqual(JSON.parse(publication.candidate).app_routes, [
      { selector: { android_package: "test.work.app" }, action: { route: { Policy: "jp" } } },
    ]);
    assert.deepEqual(JSON.parse(publication.candidate).app_domain_routes, [
      { selector: { android_package: "test.work.app" }, matcher: { Domain: "example.com" }, outbound: { Exit: "home" } },
    ]);
    await page.getByRole("button", { name: "读取日志", exact: true }).click();
    await page.getByText("event-1", { exact: false }).waitFor();
    await page.getByRole("button", { name: "跟随日志", exact: true }).click();
    await page.getByText("event-2", { exact: false }).waitFor();
    await page.getByRole("button", { name: "停止跟随日志" }).click();
    assert.match(await page.getByRole("region", { name: "日志与服务探测" }).innerText(), /event-1/);
    assert.equal(await page.evaluate(() => requests.find(({ cursor }) => cursor)?.cursor), "1:1");
    await page.evaluate(() => { window.simulatedUnreachable = true; });
    await page.getByRole("button", { name: "刷新状态" }).click();
    await page.getByText(/目标暂不可达/).waitFor();
    await page.getByText(/最近目标采样/).waitFor();
    await page.getByRole("button", { name: /本机.*在线/ }).click();
    const local = page.getByRole("region", { name: "本机 VPN 确认" });
    await local.getByRole("button", { name: "批准重建 VPN" }).click();
    await local.getByText("已生效", { exact: true }).waitFor();
    assert.deepEqual(
      await page.evaluate(() => requests.find(({ operation }) => operation === "managed_policy_confirm")),
      { operation: "managed_policy_confirm", publisher: "01".repeat(32), operation_id: "02".repeat(16), approve: true },
    );
  } finally {
    await browser.close();
  }
});
