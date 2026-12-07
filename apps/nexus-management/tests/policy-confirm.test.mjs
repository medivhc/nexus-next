import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { test } from "node:test";
import { chromium } from "playwright-core";

const dist = new URL("../dist/", import.meta.url);

// covers: R153
test("an Android confirmation notice opens the local confirmation with the publisher's name", async () => {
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
      const publisher = "ab".repeat(32);
      const operationId = "02".repeat(16);
      const preview = {
        target: Array(32).fill(1), expected_revision: 3, config_digest: Array(32).fill(2), grant_revision: 1,
        expires_at: 1, activation: "vpn_rebuild", closes_disallowed_flows: false,
        warnings: ["设备所有者需要确认。VPN 重建期间活动连接可能中断"],
      };
      let pending = true;
      window.requests = [];
      window.addEventListener("DOMContentLoaded", () => {
        const channel = new MessageChannel();
        channel.port1.onmessage = ({ data: raw }) => {
          const { id, request } = JSON.parse(raw);
          window.requests.push(request);
          const data = {
            devices: { readAt: 1, devices: [] },
            managed_policy_pending: { pending: pending ? {
              publisher, operation_id: operationId, preview, confirmed: false,
              candidate: { routes: [], dns_rules: [], exit_policies: {}, app_routes: [] },
            } : null },
            managed_policy_status: { policy_status: {
              active_revision: pending ? 3 : 4,
              source: pending ? { kind: "local" } : { kind: "remote", publisher, name: "laptop", operation_id: operationId },
              pending: pending ? {
                publisher, publisher_name: "laptop", operation_id: operationId, expected_revision: 3,
                warnings: preview.warnings, confirmed: false,
              } : null,
            } },
            managed_policy_confirm: { operation: {
              operation_id: operationId, target: "phone", active_revision: 4, status: "applied", error: null,
            } },
          };
          if (request.operation === "managed_policy_confirm") pending = false;
          channel.port1.postMessage(JSON.stringify({ id, ok: true, data: data[request.operation] }));
        };
        window.postMessage("nexus-management-port", location.origin, [channel.port2]);
      });
    });
    await page.goto(`${origin}/#confirm`);
    const local = page.getByRole("region", { name: "本机 VPN 确认" });
    await local.getByText("当前生效：版本 3 · 本机修改").waitFor();
    await local.getByText("laptop", { exact: false }).first().waitFor();
    await local.getByRole("button", { name: "批准重建 VPN" }).click();
    await local.getByText("已生效", { exact: true }).waitFor();
    await local.getByText("当前生效：版本 4 · 由管理设备 laptop 下发").waitFor();
    assert.deepEqual(
      await page.evaluate(() => requests.find(({ operation }) => operation === "managed_policy_confirm")),
      { operation: "managed_policy_confirm", publisher: "ab".repeat(32), operation_id: "02".repeat(16), approve: true },
    );
    await page.getByRole("button", { name: "查看跨节点管理" }).click();
    assert.equal(await local.count(), 0);
  } finally {
    await browser.close();
  }
});
