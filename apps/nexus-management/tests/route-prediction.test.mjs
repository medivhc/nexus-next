import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { createServer } from "node:http";
import { test } from "node:test";
import { chromium } from "playwright-core";

const origin = new URL("../dist/", import.meta.url);
const contentTypes = { html: "text/html", js: "text/javascript", css: "text/css" };

// covers: R150, R151
test("mobile rules use the native app-aware prediction contract without implying measured traffic", async () => {
  const server = createServer(async (request, response) => {
    const path = new URL(request.url, "http://localhost").pathname;
    const file = path === "/" ? "index.html" : path.slice(1);
    if (file === "favicon.ico") return response.writeHead(204).end();
    if (!/^(index\.html|assets\/[0-9a-zA-Z_-]+\.(js|css))$/.test(file)) return response.writeHead(404).end();
    try {
      const body = await readFile(new URL(file, origin));
      response.writeHead(200, { "Content-Type": contentTypes[file.split(".").at(-1)] }).end(body);
    } catch {
      response.writeHead(404).end();
    }
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  let browser;
  try {
    browser = await chromium.launch({ executablePath: process.env.CHROMIUM || "/usr/bin/chromium", args: ["--no-sandbox"] });
    const page = await browser.newPage({ viewport: { width: 360, height: 740 } });
    await page.addInitScript(() => {
      window.previewRequests = [];
      window.addEventListener("DOMContentLoaded", () => {
        const channel = new MessageChannel();
        channel.port1.onmessage = ({ data: raw }) => {
          const { request, id } = JSON.parse(raw);
          let data;
          if (["routes", "app_routes"].includes(request.operation)) data = { rules: [] };
          if (request.operation === "route_default") data = { outbound: "直连", raw: null };
          if (request.operation === "route_preview") {
            window.previewRequests.push(request);
            if (request.app === "bad name") {
              channel.port1.postMessage(JSON.stringify({ id, ok: false, error: { code: "invalid_input", message: "应用名无效" } }));
              return;
            }
            data = request.target === "blocked.test:443" ? {
              source: "predicted", layer: "hard",
              explanation: { Rule: { index: 2, rule: { outbound: "Reject" } } },
            } : request.app ? {
              source: "predicted", layer: "app_domain",
              explanation: { AppDomain: { index: 1, rule: { outbound: { Exit: "home" } }, captured: false } },
            } : {
              source: "predicted", layer: "global", explanation: { Default: { outbound: "Direct" } },
            };
          }
          channel.port1.postMessage(JSON.stringify(data === undefined
            ? { id, ok: false, error: { code: "unsupported", message: "fixture: unsupported operation" } }
            : { id, ok: true, data }));
        };
        window.postMessage("nexus-management-port", location.origin, [channel.port2]);
      });
    });
    await page.goto(`http://127.0.0.1:${server.address().port}/#mobile-routes`);
    await page.getByRole("button", { name: "规则诊断", exact: true }).click();
    const panel = page.getByRole("region", { name: "预测匹配结果" });
    const target = panel.getByLabel("目标");
    const app = panel.getByLabel("指定应用");
    const submit = panel.getByRole("button", { name: "预览", exact: true });
    await app.fill("com.example.browser");
    await target.fill("cross.test:443");
    await submit.click();
    await panel.getByText("第 2 层 · 应用内规则").waitFor();
    await panel.getByText("经出口设备 home").waitFor();
    await panel.getByText(/此应用未被本机接管/).waitFor();
    await panel.getByText("此预测未测量出口是否计费").waitFor();
    await target.fill("blocked.test:443");
    assert.equal(await panel.getByText("经出口设备 home").count(), 0, "changing the form invalidates the old result");
    await submit.click();
    await panel.getByText("第 1 层 · 系统硬约束").waitFor();
    await panel.getByText("拒绝阻断").waitFor();
    await app.fill("");
    await target.fill("cross.test:443");
    await submit.click();
    await panel.getByText("第 4 层 · 全局规则或兜底").waitFor();
    await app.fill("bad name");
    await submit.click();
    await panel.getByRole("alert").waitFor();
    assert.match(await panel.getByRole("alert").innerText(), /应用名无效/);
    assert.deepEqual(await page.evaluate(() => window.previewRequests), [
      { operation: "route_preview", target: "cross.test:443", app: "com.example.browser" },
      { operation: "route_preview", target: "blocked.test:443", app: "com.example.browser" },
      { operation: "route_preview", target: "cross.test:443" },
      { operation: "route_preview", target: "cross.test:443", app: "bad name" },
    ]);
  } finally {
    if (browser) await browser.close();
    await new Promise((resolve) => server.close(resolve));
  }
});
