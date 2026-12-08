import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { test } from "node:test";
import { chromium } from "playwright-core";

const appOrigin = "https://appassets.androidplatform.net";
const dist = new URL("../dist/", import.meta.url);

test("Android VPN confirmation displays policy impact and does not offer unsafe approval", async () => {
  const browser = await chromium.launch({
    executablePath: process.env.CHROMIUM || "/usr/bin/chromium", headless: true, args: ["--no-sandbox"],
  });
  try {
    const page = await browser.newPage({ viewport: { width: 320, height: 720 } });
    await page.route(`${appOrigin}/**`, async (route) => {
      const file = new URL(route.request().url()).pathname.slice(1);
      if (file === "favicon.ico") return route.fulfill({ status: 204 });
      assert.match(file, /^(index\.html|assets\/[\w-]+\.(js|css))$/);
      const contentType = file.endsWith(".html") ? "text/html" : file.endsWith(".js") ? "text/javascript" : "text/css";
      await route.fulfill({ status: 200, contentType, body: await readFile(new URL(file, dist)) });
    });
    await page.addInitScript(() => {
      window.fixtureProtection = { always_on: null, lockdown: null };
      window.fixtureDecisions = [];
      const candidate = {
        publisher: "admin-node", operation_id: "operation-test", confirmed: false,
        preview: { expected_revision: 4, warnings: [], closes_disallowed_flows: true },
        candidate: { app_routes: [] },
      };
      const channel = new MessageChannel();
      channel.port1.onmessage = ({ data }) => {
        const { id, request } = JSON.parse(data);
        let value;
        switch (request.operation) {
          case "managed_policy_pending": value = { pending: window.fixtureDecisions.length ? null : candidate }; break;
          case "managed_policy_status": value = { policy_status: { active_revision: 4, source: { kind: "local" } } }; break;
          case "android_vpn_capture_protection": value = window.fixtureProtection; break;
          case "managed_policy_confirm":
            window.fixtureDecisions.push(request.approve);
            value = { operation: { status: "rejected", active_revision: 4, error: null } };
            break;
          default: throw new Error(`Unexpected request: ${request.operation}`);
        }
        channel.port1.postMessage(JSON.stringify({ id, ok: true, data: value }));
      };
      window.addEventListener("DOMContentLoaded", () =>
        window.postMessage("nexus-management-port", location.origin, [channel.port2]), { once: true });
    });
    await page.goto(`${appOrigin}/index.html#confirm`);
    await page.getByText("系统始终开启 VPN", { exact: true }).waitFor();
    await page.getByText("阻止未使用 VPN 的连接", { exact: true }).waitFor();
    await page.getByText("不再符合新规则的连接将被关闭；重建期间其他活动连接也可能中断。").waitFor();
    const approval = page.getByRole("button", { name: "批准重建 VPN" });
    const reject = page.getByRole("button", { name: "拒绝本次变更" });
    assert.equal(await approval.isDisabled(), true);
    assert.equal(await reject.isEnabled(), true);
    await page.evaluate(() => { window.fixtureProtection = { always_on: true, lockdown: true }; });
    await page.getByRole("button", { name: "读取待确认变更" }).click();
    await page.waitForFunction(() => {
      const approved = [...document.querySelectorAll("button")].find((button) => button.textContent === "批准重建 VPN");
      return !!approved && !approved.disabled;
    });
    await page.evaluate(() => { window.fixtureProtection = { always_on: true, lockdown: false }; });
    await page.getByRole("button", { name: "读取待确认变更" }).click();
    await page.getByText("未开启", { exact: true }).waitFor();
    assert.equal(await approval.isDisabled(), true);
    await reject.click();
    await page.getByText("没有待确认的 VPN 接管变更。").waitFor();
    assert.deepEqual(await page.evaluate(() => window.fixtureDecisions), [false]);
    await page.getByText("当前生效：版本 4", { exact: false }).waitFor();
  } finally {
    await browser.close();
  }
});
