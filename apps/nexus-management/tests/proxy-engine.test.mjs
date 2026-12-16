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

test("imports subscription, enables local proxy engine, and switches proxy group member (R142)", async () => {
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
    const page = await browser.newPage({ viewport: { width: 412, height: 840 } });
    await page.addInitScript(() => {
      window.testRequests = [];
      const state = {
        enabled: false,
        running: false,
        hasSub: false,
        selected: "HK-01",
      };
      window.addEventListener("DOMContentLoaded", () => {
        const channel = new MessageChannel();
        channel.port1.onmessage = ({ data: raw }) => {
          const envelope = JSON.parse(raw);
          const { request, id } = envelope;
          window.testRequests.push(envelope);
          let data = {};
          switch (request.operation) {
            case "devices":
              data = { devices: [], readAt: 1733000000000 };
              break;
            case "route_default":
              data = { outbound: state.enabled ? "经上游代理 127.0.0.1:17891" : "直连", raw: null };
              break;
            case "proxy_engine_status":
              data = {
                enabled: state.enabled,
                state: state.running ? "running" : "stopped",
                running: state.running,
                pid: state.running ? 4242 : null,
                socks_addr: state.running ? "127.0.0.1:17891" : null,
                has_subscription: state.hasSub,
                has_subscription_url: state.hasSub,
                subscription_name: state.hasSub ? "主力机场" : null,
                subscription_url_redacted: state.hasSub ? "https://sub.example.test/<redacted>?<redacted>" : null,
                updated_at_ms: state.hasSub ? 1733000000000 : null,
                started_at_ms: state.running ? 1733000001000 : null,
                restart_count: 0,
                binary_found: true,
                binary_path: "/data/app/lib/libclashrs.so",
                stripped_keys: state.hasSub ? ["tun", "allow-lan"] : [],
                last_error: null,
                fail_closed: state.enabled,
              };
              break;
            case "unified_route_status":
              data = { active: state.unified === true, rule_count: 0 };
              break;
            case "unified_route_preview":
              if (JSON.parse(request.plan).rules[0] !== "MATCH,REJECT") throw new Error("wrong plan");
              data = { dry_run: true, rule_count: 0, outlet_count: 0, preview: "fixture-receipt" };
              break;
            case "unified_route_apply":
              if (request.preview !== "fixture-receipt" || request.confirmed !== true) throw new Error("missing confirmation");
              state.unified = true;
              data = { active: true, rule_count: 0 };
              break;
            case "proxy_engine_import":
              state.hasSub = true;
              data = {
                subscription_name: request.name || "主力机场",
                subscription_url_redacted: "https://sub.example.test/<redacted>?<redacted>",
                stripped_keys: ["tun", "allow-lan"],
                has_proxies: true,
                has_proxy_providers: false,
                has_proxy_groups: true,
                has_rules: true,
                updated_at_ms: 1733000000000,
              };
              break;
            case "proxy_engine_toggle":
              state.enabled = request.enabled;
              state.running = request.enabled;
              data = {
                enabled: state.enabled,
                state: state.running ? "running" : "stopped",
                running: state.running,
              };
              break;
            case "proxy_engine_groups":
              data = {
                groups: [
                  {
                    name: "Proxy",
                    kind: "Selector",
                    now: state.selected,
                    selectable: true,
                    members: [
                      { name: "HK-01", kind: "Vless", delay_ms: 42, alive: true },
                      { name: "JP-02", kind: "Hysteria2", delay_ms: 68, alive: true },
                    ],
                  },
                ],
              };
              break;
            case "proxy_engine_select":
              state.selected = request.proxy;
              data = { ok: true, group: request.group, proxy: request.proxy };
              break;
            case "proxy_engine_delay":
              data = { target: request.target, is_group: request.is_group, result: { "HK-01": 39, "JP-02": 55 } };
              break;
            // covers: R190
            case "proxy_engine_hits":
              data = {
                engine_enabled: state.enabled,
                engine_running: state.running,
                recording: state.recording !== false,
                total: state.hitsCleared ? 0 : 4,
                recent: state.hitsCleared ? [] : [{
                  at_ms: 1733000002000, host: "www.example.com", port: 443, network: "tcp",
                  rule_type: "DOMAIN-SUFFIX", rule_payload: "example.com",
                  chain: ["Proxy", "HK-01"], upload: 10, download: 20, closed: true,
                }],
              };
              break;
            case "proxy_engine_stats":
              data = {
                engine_enabled: state.enabled,
                engine_running: state.running,
                recording: state.recording !== false,
                total: state.hitsCleared ? 0 : 4,
                direct: state.hitsCleared ? 0 : 1,
                proxy: state.hitsCleared ? 0 : 3,
                reject: 0,
                direct_ratio: state.hitsCleared ? 0 : 0.25,
                proxy_ratio: state.hitsCleared ? 0 : 0.75,
                reject_ratio: 0,
                upload: state.hitsCleared ? 0 : 40,
                download: state.hitsCleared ? 0 : 80,
                rules: state.hitsCleared ? [] : [{
                  rule_type: "DOMAIN-SUFFIX", payload: "example.com", count: 3,
                  upload: 30, download: 60, last_at_ms: 1733000002000,
                  recent_hosts: ["www.example.com"],
                }],
                hosts: state.hitsCleared ? [] : [{
                  name: "www.example.com", count: 3, upload: 30, download: 60,
                  last_at_ms: 1733000002000,
                }],
                groups: [], nodes: [],
                never_hit: state.running ? [{ rule_type: "GEOIP", payload: "CN", target: "DIRECT" }] : null,
                all_rules: state.running ? [
                  {
                    rule_type: "DOMAIN-SUFFIX", payload: "example.com", target: "Proxy",
                    count: state.hitsCleared ? 0 : 3, upload: 30, download: 60,
                    last_at_ms: 1733000002000, recent_hosts: ["www.example.com"],
                    never_hit: state.hitsCleared === true,
                  },
                  {
                    rule_type: "GEOIP", payload: "CN", target: "DIRECT", count: 0,
                    upload: 0, download: 0, last_at_ms: 0, recent_hosts: [], never_hit: true,
                  },
                ] : null,
              };
              break;
            case "proxy_engine_test":
              data = {
                target: request.target, host: "www.example.com", port: null,
                matched: { rule_type: "DOMAIN-SUFFIX", payload: "example.com", target: "Proxy", raw: "DOMAIN-SUFFIX,example.com,Proxy" },
                approximate: true, skipped: ["GEOIP,CN,DIRECT"],
                engine_running: true, chain: ["Proxy", "HK-01"], current_node: "HK-01",
              };
              break;
            case "proxy_engine_hits_record":
              state.recording = request.recording;
              data = { recording: request.recording };
              break;
            case "proxy_engine_hits_clear":
              state.hitsCleared = true;
              data = { ok: true };
              break;
            default:
              data = {};
          }
          channel.port1.postMessage(JSON.stringify({ id, ok: true, data }));
        };
        window.postMessage("nexus-management-port", location.origin, [channel.port2]);
      });
    });

    const address = server.address();
    await page.goto(`http://127.0.0.1:${address.port}/`);
    await page.getByRole("button", { name: "代理订阅" }).click();
    await page.getByText("引擎状态（R142 · clash-rs 托管）").waitFor();
    const unified = page.getByRole("region", { name: "统一分流预检" });
    await unified.getByText("当前未启用统一分流。", { exact: true }).waitFor();
    await unified.getByLabel("规则计划 JSON").fill(JSON.stringify({rules:["MATCH,REJECT"], fixed_socks5:[]}));
    await unified.getByRole("button", { name: "预检统一分流计划" }).click();
    await unified.getByText(/未修改当前设置，也未探测任何出口/).waitFor();
    await unified.getByText("当前未启用统一分流。", { exact: true }).waitFor();
    const confirm = unified.getByRole("button", { name: "确认启用统一分流" });
    assert.equal(await confirm.isDisabled(), true);
    assert.equal(await page.evaluate(() => window.testRequests.filter(({ request }) => request?.operation === "unified_route_apply").length), 0);
    await unified.getByRole("checkbox").check();
    await confirm.click();
    await unified.getByText(/当前已启用统一分流/).waitFor();
    assert.equal(await page.evaluate(() => window.testRequests.filter(({ request }) => request?.operation === "unified_route_apply").length), 1);

    await page.getByLabel("订阅名称（可选）").fill("主力机场");
    await page.getByLabel("Clash 订阅链接（URL）").fill("https://sub.example.test/clash?token=secret");
    await page.getByText("订阅下载高级选项", { exact: true }).click();
    await page.getByRole("button", { name: "FlClash 0.9.5 默认值（Android）" }).click();
    await page.getByRole("button", { name: "安全清洗并保存订阅" }).click();
    await page.getByText("https://sub.example.test/<redacted>?<redacted>", { exact: true }).waitFor();
    const importUa = await page.evaluate(() =>
      window.testRequests.find((entry) => entry.request?.operation === "proxy_engine_import")?.request.user_agent,
    );
    assert.equal(importUa, "FlClash/v0.9.5 clash-verge Platform/android");
    await page.getByText("https://sub.example.test/<redacted>?<redacted>", { exact: true }).waitFor();
    await page.getByText("tun, allow-lan", { exact: true }).waitFor();

    await page.getByRole("button", { name: "启用本地代理引擎" }).click();
    await page.getByRole("button", { name: /JP-02/ }).waitFor();
    await page.getByRole("button", { name: /JP-02/ }).click();
    await page.getByText("已将策略组 Proxy 切换到 JP-02").waitFor();
    await page.getByRole("button", { name: "整组测速" }).click();
    await page.getByText("55 ms").waitFor();

    const selectCalls = await page.evaluate(() =>
      window.testRequests.filter(
        (entry) => entry.request?.operation === "proxy_engine_select" && entry.request?.proxy === "JP-02",
      ),
    );
    assert.equal(selectCalls.length, 1, "expected proxy_engine_select call for JP-02");

    // R190：订阅命中区——统计概览、规则列表与从未命中标识、点规则看最近域名、
    // 域名测试（近似标注）、记录开关与清空。
    const hitsSection = page.getByRole("region", { name: "订阅命中" });
    await hitsSection.getByText("订阅命中（R190 · 采样）").waitFor();
    await hitsSection.getByText("4 条", { exact: true }).waitFor();
    await hitsSection.getByText(/1（25\.0%）/).waitFor();
    await hitsSection.getByText("GEOIP,CN", { exact: false }).first().waitFor();
    await hitsSection.getByText(/从未命中/).first().waitFor();
    await hitsSection.getByRole("button", { name: /DOMAIN-SUFFIX,example\.com/ }).click();
    await hitsSection.getByText(/最近命中域名：www\.example\.com/).waitFor();
    await hitsSection.getByText(/www\.example\.com:443/).waitFor();

    await hitsSection.getByLabel("域名或 IP（可带 :端口）").fill("www.example.com");
    await hitsSection.getByRole("button", { name: "测试命中规则" }).click();
    await hitsSection.getByText(/命中规则 DOMAIN-SUFFIX/).waitFor();
    await hitsSection.getByText(/当前节点 HK-01/).waitFor();
    await hitsSection.getByText(/结果为近似/).waitFor();

    await hitsSection.getByRole("button", { name: "关闭命中记录" }).click();
    await hitsSection.getByRole("button", { name: "开启命中记录" }).waitFor();
    await hitsSection.getByRole("button", { name: "开启命中记录" }).click();
    await hitsSection.getByRole("button", { name: "关闭命中记录" }).waitFor();

    await hitsSection.getByRole("button", { name: "清空命中记录" }).click();
    await hitsSection.getByText("0 条", { exact: true }).waitFor();
    const hitsOps = await page.evaluate(() =>
      window.testRequests
        .map((entry) => entry.request?.operation)
        .filter((op) => ["proxy_engine_test", "proxy_engine_hits_record", "proxy_engine_hits_clear"].includes(op)),
    );
    assert.deepEqual(hitsOps, [
      "proxy_engine_test",
      "proxy_engine_hits_record",
      "proxy_engine_hits_record",
      "proxy_engine_hits_clear",
    ]);
  } finally {
    await browser?.close();
    server.close();
  }
});
