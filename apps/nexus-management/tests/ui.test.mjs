import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { createServer } from "node:http";
import { test } from "node:test";
import { chromium } from "playwright-core";

const origin = new URL("../dist/", import.meta.url);
const contentTypes = {
  ".html": "text/html",
  ".js": "text/javascript",
  ".css": "text/css",
};

test("browses a device, reads only its observed flow, and probes on explicit request", async () => {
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
    browser = await chromium.launch({
      executablePath: process.env.CHROMIUM || "/usr/bin/chromium",
      headless: true,
      args: ["--no-sandbox"],
    });
    const page = await browser.newPage({ viewport: { width: 385, height: 740 } });
    const fixture = {
      devices: {
        readAt: 1733000000000,
        devices: [
          { id: "phone-id", name: "phone", online: true, isSelf: true, kind: null, rttMs: null, observedAt: null },
          { id: "home-id", name: "home", online: true, isSelf: false, kind: "relay", rttMs: 25, observedAt: null },
          { id: "laptop-id", name: "laptop", online: false, isSelf: false, kind: null, rttMs: null, observedAt: null },
        ],
      },
      paths: {
        paths: [{ kind: "relay", local: "relay", remote: "anchor", rttMs: 39, txBytes: 1024, rxBytes: 2048, metered: false, observedAt: null }],
      },
      services: { services: [{ name: "web", protocol: "http" }] },
      health: {
        probe_type: "http_head", reachable: true, connect_ms: 55, ttfb_ms: 123, total_ms: 128,
        observed_at: 1733000000000, state: "observed", error: null, source: "phone",
      },
      routes: { rules: [] },
      rule_preview: { preview: "v1", canApply: true, index: 1, outbound: "拒绝", match: "exact:proof.test", issues: [] },
      rule_apply: { total: 1 },
      rule_rollback: { ok: true },
      flows: {
        source: "observed",
        flows: [{
          flow_id: 17, observed_at: 1733000000000, ingress: "proxy", target: "host~123:443", protocol: "tcp",
          app_id: null, matched_rule_id: 4, matched_rule_kind: "domain_suffix", policy_version: "a2",
          decision: "fixed", decision_reason: "已验证固定出口", decision_detail: null, fallback_reason: null,
          exit_identity: "device-identity", exit_device: "jp", path_kind: "relay", path_id: "via-anchor",
          path_scope: "overlay", path_observed_at: 1733000000000, outcome: "established", error_code: null,
        }],
      },
    };
    await page.addInitScript((data) => {
      window.testRequests = [];
      window.addEventListener("DOMContentLoaded", () => {
        const channel = new MessageChannel();
        channel.port1.onmessage = ({ data: raw }) => {
          const envelope = JSON.parse(raw);
          const { request, kind, id } = envelope;
          window.testRequests.push(envelope);
          let reply = { id, ok: true };
          if (kind === "open") {
            reply.data = { address: "http://web.home.internal", launched: true };
          } else if (request.operation === "service_health") {
            reply.data = { health: request.probe ? data.health : { ...data.health, state: "unknown", observed_at: null, reachable: null } };
          } else if (request.operation === "services" && request.device === "laptop-id") {
            reply = { id, ok: false, error: { code: "unreachable", message: "设备离线" } };
          } else if (request.operation === "rule_apply") {
            data.routes.rules = [{ index: 1, match: "exact:proof.test", outbound: "拒绝" }];
            reply.data = data.rule_apply;
          } else if (request.operation === "rule_rollback") {
            data.routes.rules = [];
            reply.data = data.rule_rollback;
          } else {
            reply.data = data[request.operation];
          }
          channel.port1.postMessage(JSON.stringify(reply));
        };
        window.postMessage("nexus-management-port", location.origin, [channel.port2]);
      });
    }, fixture);
    await page.goto(`http://127.0.0.1:${server.address().port}`);
    const health = page.getByRole("region", { name: "服务诊断" });
    await health.waitFor();
    assert.match(await health.innerText(), /节点往返时间\s+25 毫秒/);
    assert.match(await page.locator("main").innerText(), /路径往返时间估计\s+39 毫秒/);
    assert.match(await health.innerText(), /HTTP 首字节耗时\s+未测/);
    assert.equal(await page.evaluate(() => testRequests.filter((entry) => entry.request.probe).length), 0);
    await page.getByRole("button", { name: "检查服务" }).click();
    await health.getByText("123 毫秒", { exact: true }).waitFor();
    assert.equal(await page.evaluate(() => testRequests.filter((entry) => entry.request.probe).length), 1);
    assert.match(await health.innerText(), /服务观测设备\s+phone/);
    await page.getByRole("button", { name: "打开服务" }).click();
    await page.getByText("http://web.home.internal", { exact: true }).waitFor();
    await page.getByRole("button", { name: "laptop 离线" }).click();
    await page.getByRole("alert").filter({ hasText: "设备离线" }).waitFor();
    assert.equal(await page.getByRole("button", { name: "打开服务" }).count(), 0);
    await page.getByRole("button", { name: "实际连接" }).click();
    await page.getByRole("heading", { name: "连接 #17" }).waitFor();
    assert.match(await page.locator("main").innerText(), /命中规则\s+4/);
    assert.match(await page.locator("main").innerText(), /授权出口\s+jp/);
    assert.match(await page.locator("main").innerText(), /实际路径\s+中继 · via-anchor/);
    await page.getByRole("textbox", { name: "按目标、应用或协议筛选" }).fill("udp");
    await page.getByText("没有匹配的连接。", { exact: true }).waitFor();
    await page.getByRole("button", { name: "规则诊断" }).click();
    await page.getByRole("textbox", { name: "匹配值" }).fill("proof.test");
    await page.getByRole("button", { name: "预览新规则" }).click();
    await page.getByText("新规则 1 · exact:proof.test → 拒绝", { exact: true }).waitFor();
    assert.equal(await page.evaluate(() => testRequests.filter((entry) => entry.request.operation === "rule_apply").length), 0);
    await page.getByRole("button", { name: "确认应用" }).click();
    await page.getByText("exact:proof.test → 拒绝", { exact: true }).waitFor();
    await page.getByRole("button", { name: "恢复上一版" }).click();
    assert.equal(await page.evaluate(() => testRequests.filter((entry) => entry.request.operation === "rule_rollback").length), 0);
    await page.getByRole("button", { name: "确认恢复" }).click();
    await page.getByText("当前没有自定义规则。", { exact: true }).waitFor();
  } finally {
    if (browser) await browser.close();
    await new Promise((resolve) => server.close(resolve));
  }
});
