import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { createServer } from "node:http";
import { test } from "node:test";
import { chromium } from "playwright-core";

const origin = new URL("../dist/", import.meta.url);
const mime = { ".html": "text/html", ".js": "text/javascript", ".css": "text/css" };

test("320px Android diagnostics follow one observed flow to rule, outlet and scoped path evidence", async () => {
  const server = createServer(async (request, response) => {
    const path = new URL(request.url, "http://127.0.0.1").pathname;
    const file = path === "/" ? "index.html" : path.slice(1);
    if (path === "/favicon.ico") return response.writeHead(204).end();
    if (!/^(index\.html|assets\/[\w-]+\.(js|css))$/.test(file)) return response.writeHead(404).end();
    try {
      response.writeHead(200, { "Content-Type": mime[file.slice(file.lastIndexOf("."))] })
        .end(await readFile(new URL(file, origin)));
    } catch { response.end(); }
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  let browser;
  try {
    browser = await chromium.launch({ executablePath: process.env.CHROMIUM || "/usr/bin/chromium", args: ["--no-sandbox"] });
    const page = await browser.newPage({ viewport: { width: 320, height: 640 } });
    await page.addInitScript(() => {
      const t = 1733000000000;
      const a = {
        flow_id: 1, observed_at: t, ingress: "android_vpn", target: "target-a:443", protocol: "tcp",
        app_id: "test.android.app", matched_rule_id: 42, matched_rule_kind: "app_domain", policy_version: "rev-42",
        decision: "exit", decision_reason: "matched_rule", decision_detail: null, fallback_reason: null,
        exit_identity: null, exit_device: "fixture-outlet", path_kind: "relay", path_id: "1",
        path_scope: "overlay", path_observed_at: t, outcome: "established", error_code: null,
      };
      const b = { ...a, flow_id: 2, target: "target-b:443", exit_device: null, path_scope: "target" };
      const c = { ...a, flow_id: 3, target: "target-c:443", exit_device: "different-outlet" };
      const event = { at: t + 3000, kind: "path.changed", node: "fixture-outlet", path: "relay" };
      const events = [
        { ...event, kind: "relay.candidate.unhealthy", node: null },
        { ...event, node: "another-outlet", path: "direct" },
        { ...event, at: t - 61_000, path: "direct" },
        { ...event, kind: "transit.denied", path: "direct" },
        { ...event, detail: "internal-source-text-not-rendered" },
      ];
      window.calls = [];
      window.addEventListener("DOMContentLoaded", () => {
        const channel = new MessageChannel();
        channel.port1.onmessage = ({ data: raw }) => {
          const { request, id } = JSON.parse(raw);
          window.calls.push(request.operation);
          const data = request.operation === "flows" ? { source: "observed", flows: [a, b, c] }
            : request.operation === "connectivity_doctor" ? { events } : null;
          channel.port1.postMessage(JSON.stringify(
            data ? { id, ok: true, data } : { id, ok: false, error: { code: "unsupported", message: request.operation } }
          ));
        };
        window.postMessage("nexus-management-port", location.origin, [channel.port2]);
      });
    });
    await page.goto(`http://127.0.0.1:${server.address().port}/#mobile-diagnostics`);
    await page.getByRole("button", { name: "暂停自动刷新" }).click();
    const list = page.getByRole("list", { name: "连接列表" });
    await list.getByRole("button", { name: /target-a/ }).click();
    const details = page.getByLabel("所选连接归因", { exact: true });
    await details.getByText("rev-42", { exact: true }).waitFor();
    await details.getByText("42", { exact: true }).waitFor();
    await details.getByText("fixture-outlet", { exact: true }).waitFor();
    await page.waitForFunction(() => document.activeElement?.getAttribute("aria-label") === "所选连接归因");
    assert.deepEqual(await page.evaluate(() => window.calls), ["flows"]);
    await details.getByRole("button", { name: "读取出口事件" }).click();
    const related = details.getByRole("list", { name: "同一出口的路径变化" });
    await related.getByText(/路径变更至/).waitFor();
    assert.equal(await related.getByRole("listitem").count(), 1);
    assert.equal(await details.getByText("internal-source-text-not-rendered").count(), 0);

    await list.getByRole("button", { name: /target-b/ }).click();
    await details.getByText(/无可关联的 Nexus 出口/).waitFor();
    assert.equal(await related.count(), 0);
    assert.equal(await details.getByRole("button", { name: "读取出口事件" }).count(), 0);
    await list.getByRole("button", { name: /target-c/ }).click();
    assert.equal(await related.count(), 0);
    await details.getByRole("button", { name: "读取出口事件" }).click();
    await details.getByRole("status").getByText(/没有可对照的路径变化/).waitFor();
    assert.deepEqual(await page.evaluate(() => window.calls), ["flows", "connectivity_doctor", "connectivity_doctor"]);
    assert.equal(await page.evaluate(() => document.documentElement.scrollWidth), 320);
  } finally {
    if (browser) await browser.close();
    await new Promise((resolve) => server.close(resolve));
  }
});
