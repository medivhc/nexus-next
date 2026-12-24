import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { createServer } from "node:http";
import { test } from "node:test";
import { chromium } from "playwright-core";
import ts from "typescript";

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
    // covers: D4, R155, R274. The bridge is a fixture; native CAS has a real IPC test.
    const fixture = {
      devices: {
        readAt: 1733000000000,
        devices: [
          { id: "phone-id", name: "phone", online: true, isSelf: true, kind: null, rttMs: null, observedAt: null,
            role: "admin", host: { source: "unknown", id: null, reason: "Android" }, sameHostAs: [], capabilities: [] },
          { id: "home-id", name: "home", online: true, isSelf: false, kind: "relay", rttMs: 25, observedAt: null,
            role: "member", host: { source: "manual", id: "rack1", reason: null }, sameHostAs: ["nas"], capabilities: ["exit", "storage"] },
          { id: "laptop-id", name: "laptop", online: false, isSelf: false, kind: null, rttMs: null, observedAt: null },
        ],
      },
      local_service_registrations: { services: [] },
      local_share_services: { services: [{ name: "desktop", protocol: "vnc" }, { name: "ssh", protocol: "ssh" }, { name: "game", protocol: "udp" }] },
      local_shares: { shares: [
        { id: "0123abcd", kind: "service", target: "public-web", state: "active", expires_at: 1733086400000, remaining_uses: 2 },
        { id: "0123abce", kind: "drive", target: "work:/used", state: "exhausted", expires_at: 1733086400000, remaining_uses: 0 },
        { id: "0123abcf", kind: "service", target: "old-web", state: "expired", expires_at: 1733086400000, remaining_uses: null },
        { id: "0123abdd", kind: "terminal", target: "watched", state: "revoked", expires_at: 1733086400000, remaining_uses: null }
      ] },
      paths: {
        paths: [{ kind: "relay", local: "relay", remote: "anchor", rttMs: 39, txBytes: 1024, rxBytes: 2048, metered: false, observedAt: null }],
      },
      services: { services: [{ name: "web", protocol: "http" }] },
      health: {
        probe_type: "http_head", reachable: true, connect_ms: 55, ttfb_ms: 123, total_ms: 128,
        observed_at: 1733000000000, state: "observed", error: null, source: "phone",
      },
      routes: { rules: [] },
      local_dns_probe: { probe: { name: "private-proof.test", tun_enabled: false, dns_rule: "block_nxdomain:block-proof",
        route: "default:direct", a: { rcode: "servfail", addrs: [], fake_ip: false },
        aaaa: { rcode: "servfail", addrs: [], fake_ip: false } } },
      dns_rules: { rules: [{ id: "block-proof", matcher: "exact:private-proof.test", action: "BlockNxdomain" }] },
      dns_explain: { source: "predicted", result: { BlockedNxdomain: { rule_id: "block-proof" } } },
      http_debug_rules: { rules: [{ id: "local-demo", host: "exact:api.test", enabled: true, kind: "fault", status: 503 }] },
      http_debug_preview: { source: "predicted", match: { id: "local-demo", host: "exact:api.test", enabled: true, kind: "fault", status: 503 } },
      rule_preview: { preview: "v1", canApply: true, index: 1, outbound: "拒绝", match: "exact:proof.test", issues: [] },
      rule_apply: { total: 1 },
      rule_rollback: { ok: true },
      app_routes: { rules: [] },
      app_rule_preview: {
        preview: "a1", canApply: true, index: 1, app: "browser.service", match: "example.com", outbound: "经 home 出去",
        issues: [{ rule_index: 1, message: "应用规则第 1 条（browser.service · example.com）与全局第 1 条规则（exact:proof.test → 拒绝）重叠的部分按全局硬约束处理，不按应用规则" }],
      },
      app_rule_apply: { index: 1, warnings: ["本机此刻没有接管 browser.service 的流量，规则已保存但暂不生效"] },
      app_rule_remove: { ok: true },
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
      window.flowFixture = data.flows;
      window.deviceFixture = data.devices;
      window.healthFixture = data.health;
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
            // Like the daemon: an unprobed read keeps the publisher's probe type but carries no timings.
            const health = window.healthFixture;
            reply.data = { health: request.probe ? health : { ...health, state: "unknown", observed_at: null, reachable: null,
              connect_ms: null, ttfb_ms: null, total_ms: null } };
          } else if (request.operation === "services" && request.device === "laptop-id") {
            reply = { id, ok: false, error: { code: "unreachable", message: "设备离线" } };
          } else if (request.operation === "local_service_publish") {
            if (request.name !== "fixture-web" || request.port !== 8081 || request.protocol !== "http" || !request.confirmed || request.device) {
              throw new Error("unexpected publish request");
            }
            const host = request.host ?? "127.0.0.1";
            if (request.host !== undefined && request.host !== "192.168.1.20" && request.host !== "::1") {
              throw new Error("unexpected publish host");
            }
            data.local_service_registrations.services = [{ name: "fixture-web", host, port: 8081, protocol: "http", revision: "a".repeat(64) }];
            if (!data.services.services.some((row) => row.name === "fixture-web")) {
              data.services.services.push({ name: "fixture-web", protocol: "http" });
            }
            reply.data = { path: "phone/fixture-web" };
          } else if (request.operation === "local_service_remove") {
            if (request.name !== "fixture-web" || request.revision !== "a".repeat(64) || !request.confirmed) throw new Error("unexpected removal");
            data.local_service_registrations.services = [];
            data.services.services = data.services.services.filter((row) => row.name !== "fixture-web");
            reply.data = { name: request.name, removed: true };
          } else if (request.operation === "local_share_create" && request.service === "ssh") {
            if (!request.confirmed || request.allow_input !== false) throw new Error("unexpected ssh share create");
            reply.data = { id: "0789abcd", url: "https://anchor.example/#share=00&node=11&hint=22&hk=SHA256:EXAMPLEfakeFingerprint", kind: "tcp",
              target: "ssh", proto: "ssh", view_only: false, expires_at: 1733086400000, max_uses: null,
              host_key_fingerprint: "SHA256:EXAMPLEfakeFingerprint" };
          } else if (request.operation === "local_share_create") {
            if (!request.confirmed || request.service !== "desktop" || request.ttl_minutes !== 30 || request.max_uses !== 2 || request.allow_input !== false) {
              throw new Error("unexpected share create");
            }
            reply.data = { id: "0456abcd", url: "https://anchor.example/#share=00&node=11&hint=22", kind: "tcp", target: "desktop",
              proto: "vnc", view_only: true, expires_at: 1733086400000, max_uses: 2 };
            data.local_shares.shares.push({ id: "0456abcd", kind: "tcp", target: "desktop", proto: "vnc", view_only: true,
              state: "active", expires_at: 1733086400000, remaining_uses: 2 });
          } else if (request.operation === "local_share_revoke") {
            const share = data.local_shares.shares.find((row) => row.id === request.id);
            if (!request.confirmed || !share) throw new Error("unexpected revoke");
            share.state = "revoked";
            reply.data = { id: request.id, revoked: true };
          } else if (request.operation === "http_fault_preview") {
            const draft = request.draft;
            const rule = draft.kind === "add" ?
              { id: draft.id, host: "exact:" + draft.host, enabled: true, kind: "fault", status: draft.status, editable: true } :
              data.http_debug_rules.rules.find((rule) => rule.id === draft.id);
            reply.data = { preview: "fault-" + draft.kind, rule, path: draft.path ?? "/v1/" };
          } else if (request.operation === "http_fault_apply") {
            const draft = request.draft;
            if (request.preview !== "fault-" + draft.kind) throw new Error("unexpected confirmation");
            if (draft.kind === "add") data.http_debug_rules.rules.push({
              id: draft.id, host: "exact:" + draft.host, enabled: true, kind: "fault", status: draft.status, editable: true,
            });
            else data.http_debug_rules.rules = data.http_debug_rules.rules.filter((rule) => rule.id !== draft.id);
            reply.data = { applied: true };
          } else if (request.operation === "dns_change_preview") {
            const { kind: changeKind, id: ruleId, domain } = request.change;
            const rule = changeKind === "add" ? { id: ruleId, matcher: "exact:" + domain, action: "BlockNxdomain" } :
              data.dns_rules.rules.find((row) => row.id === ruleId);
            reply.data = { preview: "dns-" + changeKind, ...rule };
          } else if (request.operation === "dns_change_apply") {
            const { kind: changeKind, id: ruleId, domain } = request.change;
            if (request.preview !== "dns-" + changeKind) throw new Error("wrong preview");
            if (changeKind === "add") {
              data.dns_rules.rules.push({ id: ruleId, matcher: "exact:" + domain, action: "BlockNxdomain" });
            } else {
              data.dns_rules.rules = data.dns_rules.rules.filter((row) => row.id !== ruleId);
            }
            reply.data = { applied: true };
          } else if (request.operation === "rule_apply") {
            data.routes.rules = [{ index: 1, match: "exact:proof.test", outbound: "拒绝" }];
            reply.data = data.rule_apply;
          } else if (request.operation === "rule_rollback") {
            data.routes.rules = [];
            reply.data = data.rule_rollback;
          } else if (request.operation === "app_rule_apply") {
            data.app_routes.rules = [{ index: 1, app: "browser.service", label: "browser.service · example.com", match: "example.com", outbound: "经 home 出去", captured: false }];
            reply.data = data.app_rule_apply;
          } else if (request.operation === "app_rule_remove") {
            data.app_routes.rules = [];
            reply.data = data.app_rule_remove;
          } else {
            reply.data = data[request.operation];
          }
          channel.port1.postMessage(JSON.stringify(reply));
        };
        window.postMessage("nexus-management-port", location.origin, [channel.port2]);
      });
    }, fixture);
    await page.goto(`http://127.0.0.1:${server.address().port}`);
    // covers: R192 — 跨节点管理（managed）页不显示发布本机服务面板。此刻还没访问过
    // 设备页，不存在 hidden 的同名面板混淆计数；managed_* 夹具未提供，面板区停在
    // 读取状态不影响守卫断言。
    await page.getByRole("button", { name: "跨节点管理" }).click();
    await page.getByRole("region", { name: "目标与能力" }).waitFor();
    assert.equal(await page.getByRole("region", { name: "发布本机服务" }).count(), 0);
    await page.getByRole("button", { name: "设备与服务" }).click();
    const health = page.getByRole("region", { name: "服务诊断" });
    await health.waitFor();
    assert.match(await health.innerText(), /节点往返时间\s+25 毫秒/);
    // R148：信任角色与能力标签分开显示，带同机提示。
    assert.match(await page.locator("main").innerText(), /信任角色\s+成员/);
    assert.match(await page.locator("main").innerText(), /能力标签\s+\[exit\] \[storage\]/);
    assert.match(await page.locator("main").innerText(), /同机归属\s+手工标签 rack1，同机：nas/);
    assert.match(await page.getByRole("region", { name: "设备列表" }).innerText(), /同机：nas/);
    assert.match(await page.locator("main").innerText(), /路径往返时间估计\s+39 毫秒/);
    assert.match(await health.innerText(), /HTTP 首字节耗时\s+未测/);
    assert.match(await health.innerText(), /HTTP 总耗时\s+未测/);
    // R119：已登记 HTTP 检查、只是还没检查时，不提示去登记。
    assert.equal(await health.getByRole("note").count(), 0);
    assert.equal(await page.evaluate(() => testRequests.filter((entry) => entry.request.probe).length), 0);
    await page.getByRole("button", { name: "检查服务" }).click();
    await health.getByText("123 毫秒", { exact: true }).waitFor();
    assert.equal(await page.evaluate(() => testRequests.filter((entry) => entry.request.probe).length), 1);
    assert.match(await health.innerText(), /服务观测设备\s+phone/);
    assert.match(await health.innerText(), /HTTP 总耗时\s+128 毫秒/);
    // covers: R119, R121 — 发布方没登记 HTTP 健康检查时，只测建连；首字节和总耗时为何没结果要直接显示
    // （Android WebView 触屏看不到 title 悬停提示）。
    await page.evaluate(() => {
      window.healthFixture = { ...window.healthFixture, probe_type: "tcp_connect", ttfb_ms: null, total_ms: null };
    });
    await page.getByRole("button", { name: "检查服务" }).click();
    const note = health.getByRole("note");
    await note.waitFor();
    assert.match(await note.innerText(), /没有为这个服务登记 HTTP 健康检查路径/);
    assert.match(await note.innerText(), /nexus service health-check web --http-path \/health/);
    assert.match(await health.innerText(), /服务连接耗时\s+55 毫秒/);
    assert.match(await health.innerText(), /HTTP 首字节耗时\s+未测/);
    assert.match(await health.innerText(), /HTTP 总耗时\s+未测/);
    await page.evaluate(() => {
      window.healthFixture = { ...window.healthFixture, probe_type: "http_head", ttfb_ms: 123, total_ms: 128 };
    });
    await page.getByRole("button", { name: "打开服务" }).click();
    await page.getByText("http://web.home.internal", { exact: true }).waitFor();
    // Device list stays mounted while navigating away. Returning must see the new daemon snapshot.
    await page.getByRole("button", { name: "代理订阅", exact: true }).click();
    await page.evaluate(() => { window.deviceFixture.devices.find((device) => device.id === "laptop-id").online = true; });
    await page.getByRole("button", { name: "设备与服务" }).click();
    await page.getByRole("button", { name: "laptop 在线" }).waitFor();
    await page.getByRole("button", { name: "代理订阅", exact: true }).click();
    await page.evaluate(() => { window.deviceFixture.devices.find((device) => device.id === "laptop-id").online = false; });
    await page.getByRole("button", { name: "设备与服务" }).click();
    await page.getByRole("button", { name: "laptop 离线" }).click();
    await page.getByRole("alert").filter({ hasText: "设备离线" }).waitFor();
    assert.equal(await page.getByRole("button", { name: "打开服务" }).count(), 0);
    await page.getByRole("button", { name: "实际连接" }).click();
    await page.getByRole("heading", { name: "连接 #17" }).waitFor();
    assert.match(await page.locator("main").innerText(), /命中规则\s+4/);
    assert.match(await page.locator("main").innerText(), /授权出口\s+jp/);
    assert.match(await page.locator("main").innerText(), /实际路径\s+中继 · via-anchor/);
    const flowPanel = page.getByRole("region", { name: "实时连接归因" });
    await page.getByRole("button", { name: /host~123:443/ }).click();
    await page.evaluate(() => {
      const original = window.flowFixture.flows[0];
      window.flowFixture.flows.unshift({ ...original, flow_id: 18, target: "host~456:443" });
    });
    await page.getByRole("button", { name: /host~456:443/ }).waitFor();
    assert.equal(await page.getByRole("heading", { name: "连接 #17" }).count(), 1);
    await page.getByRole("button", { name: "暂停自动刷新" }).click();
    await flowPanel.getByText(/自动刷新已暂停/).waitFor();
    await page.evaluate(() => { window.flowFixture.flows.pop(); });
    await page.getByRole("button", { name: "刷新连接" }).click();
    await flowPanel.getByText("所选连接不在当前列表；请选择另一条连接。", { exact: true }).waitFor();
    assert.equal(await page.getByRole("heading", { name: "连接 #18" }).count(), 0);
    await page.getByRole("textbox", { name: "按目标、应用或协议筛选" }).fill("udp");
    await page.getByText("没有匹配的连接。", { exact: true }).waitFor();
    await page.getByRole("button", { name: "DNS 规则" }).click();
    const dns = page.getByRole("region", { name: "本机 DNS 规则" });
    await dns.getByText("block-proof", { exact: true }).waitFor();
    await dns.getByLabel("新规则编号").fill("ad-proof");
    await dns.getByLabel("精确域名").fill("ad.example.test");
    await dns.getByRole("button", { name: "预览 DNS 新规则" }).click();
    const edit = dns.getByRole("group", { name: "确认 DNS 规则改动" });
    await edit.getByText(/新增 ad-proof.*exact:ad.example.test/).waitFor();
    await edit.getByRole("button", { name: "取消改动" }).click();
    assert.equal(await page.evaluate(() => testRequests.filter(({ request }) => request.operation === "dns_change_apply").length), 0);
    await dns.getByRole("button", { name: "预览 DNS 新规则" }).click();
    await edit.getByRole("button", { name: "确认 DNS 改动" }).click();
    await dns.getByText("DNS 规则已保存。", { exact: true }).waitFor();
    await dns.getByRole("button", { name: "删除 ad-proof" }).click();
    await edit.getByText(/删除 ad-proof/).waitFor();
    await edit.getByRole("button", { name: "确认 DNS 改动" }).click();
    await dns.getByText("DNS 规则已删除。", { exact: true }).waitFor();
    await dns.getByRole("button", { name: "删除 ad-proof" }).waitFor({ state: "detached" });
    await dns.getByText("block-proof", { exact: true }).waitFor();
    assert.deepEqual(await page.evaluate(() => testRequests.filter(({ request }) => request.operation === "dns_change_apply")
      .map(({ request }) => [request.change.kind, request.change.id, request.preview])), [["add", "ad-proof", "dns-add"], ["remove", "ad-proof", "dns-remove"]]);
    const explanation = page.getByRole("region", { name: "DNS 规则解释" });
    await explanation.getByLabel("域名").fill("private-proof.test");
    await explanation.getByRole("button", { name: "解释规则" }).click();
    await explanation.getByText(/NXDOMAIN · 规则 block-proof/).waitFor();
    assert.equal(await page.evaluate(() => testRequests.some((entry) => entry.request.operation === "local_dns_probe")), false);
    const probe = page.getByRole("region", { name: "本机 DNS 实测" });
    await probe.getByLabel("测试域名").fill("private-proof.test");
    await probe.getByRole("button", { name: "查询 A 和 AAAA" }).click();
    await probe.getByText("未启用 Nexus 虚拟网卡，没有发送 DNS 查询。").waitFor();
    assert.equal(await probe.getByText(/SERVFAIL/).count(), 0);
    const http = page.getByRole("region", { name: "本机 HTTP 调试" });
    await http.getByLabel("HTTP 域名").fill("api.test");
    await http.getByLabel("HTTP 路径").fill("/v1/item");
    await http.getByRole("button", { name: "预览 HTTP 匹配" }).click();
    await http.getByText("将匹配 local-demo · 故障模拟 · HTTP 503", { exact: true }).waitFor();
    assert.deepEqual(await page.evaluate(() => testRequests.find((entry) => entry.request.operation === "http_debug_preview").request),
      { operation: "http_debug_preview", host: "api.test", path: "/v1/item" });
    // R109: applying a .test fault requires confirmation; removing it must not affect other rules.
    await http.getByLabel("故障编号").fill("local-fault-proof");
    await http.getByLabel("测试域名").fill("lab.example.test");
    await http.getByLabel("测试路径").fill("/v1/");
    await http.getByRole("button", { name: "预览故障规则" }).click();
    const confirmFault = http.getByRole("group", { name: "确认故障规则改动" });
    await confirmFault.getByText(/新增 local-fault-proof.*HTTP 503/).waitFor();
    assert.equal(await page.evaluate(() => testRequests.filter(({ request }) => request.operation === "http_fault_apply").length), 0);
    await confirmFault.getByRole("button", { name: "取消故障改动" }).click();
    await http.getByRole("button", { name: "预览故障规则" }).click();
    await confirmFault.getByRole("button", { name: "确认故障规则改动" }).click();
    await http.getByText("已保存故障规则。", { exact: true }).waitFor();
    await http.getByRole("button", { name: "移除 local-fault-proof" }).click();
    await confirmFault.getByRole("button", { name: "确认故障规则改动" }).click();
    await http.getByText("已移除故障规则。", { exact: true }).waitFor();
    await http.getByRole("button", { name: "移除 local-fault-proof" }).waitFor({ state: "detached" });
    assert.deepEqual(await page.evaluate(() => testRequests.filter(({ request }) => request.operation === "http_fault_apply")
      .map(({ request }) => [request.draft.kind, request.draft.id, request.preview])), [
      ["add", "local-fault-proof", "fault-add"], ["remove", "local-fault-proof", "fault-remove"],
    ]);
    await page.getByRole("button", { name: "规则诊断" }).click();
    await page.getByRole("textbox", { name: "匹配值" }).fill("proof.test");
    await page.getByRole("button", { name: "预览新规则" }).click();
    await page.getByText("新规则 #1 · proof.test → 拒绝", { exact: true }).waitFor();
    assert.equal(await page.evaluate(() => testRequests.filter((entry) => entry.request.operation === "rule_apply").length), 0);
    await page.getByRole("button", { name: "确认应用" }).click();
    await page.getByRole("region", { name: "本机规则管理" }).getByText("exact:proof.test → 拒绝", { exact: true }).waitFor();
    // R150/R151：应用内规则——填了应用就是只对这个应用的规则，预览列出被全局硬约束挡住的部分。
    await page.getByRole("textbox", { name: "应用（留空表示所有应用）" }).fill("browser.service");
    await page.getByRole("combobox", { name: "匹配方式" }).selectOption("domain");
    await page.getByRole("textbox", { name: "匹配值" }).fill("example.com");
    await page.getByRole("combobox", { name: "操作" }).selectOption("exit");
    await page.getByRole("textbox", { name: "出口设备" }).fill("home");
    await page.getByRole("button", { name: "预览新规则" }).click();
    await page.getByText("新应用规则 #1 · browser.service · example.com → 经 home 出去", { exact: true }).waitFor();
    assert.match(await page.locator("main").innerText(), /按全局硬约束处理/);
    const appPreview = (await page.evaluate(() => testRequests.filter((entry) => entry.request.operation === "app_rule_preview")))[0].request;
    assert.deepEqual(appPreview, { operation: "app_rule_preview", app: "browser.service", rule: { match_kind: "domain", value: "example.com", action: { kind: "exit", destination: "home" } } });
    await page.getByRole("button", { name: "确认应用" }).click();
    await page.getByText("已加为应用规则第 1 条。", { exact: true }).waitFor();
    assert.match(await page.locator("main").innerText(), /暂不生效/);
    const table = page.getByRole("table", { name: "规则列表" });
    assert.match(await table.innerText(), /应用\s+匹配\s+出口/);
    assert.match(await table.innerText(), /应用 1\s+browser\.service（未接管，暂不生效）\s+example\.com\s+经 home 出去/);
    await page.getByRole("button", { name: "删除应用规则 browser.service · example.com" }).click();
    await page.getByText("已删除应用规则 browser.service · example.com。", { exact: true }).waitFor();
    const removed = (await page.evaluate(() => testRequests.filter((entry) => entry.request.operation === "app_rule_remove")))[0].request;
    assert.deepEqual(removed, { operation: "app_rule_remove", index: 1, expected: "browser.service · example.com" });
    await page.getByRole("button", { name: "恢复上一版" }).click();
    assert.equal(await page.evaluate(() => testRequests.filter((entry) => entry.request.operation === "rule_rollback").length), 0);
    await page.getByRole("button", { name: "确认恢复" }).click();
    await page.getByText("当前没有自定义规则。", { exact: true }).waitFor();
    await page.getByRole("button", { name: "设备与服务", exact: true }).click();
    assert.equal(await page.getByRole("region", { name: "本机临时分享" }).count(), 0);
    // covers: R192 — 当前选中的是 laptop（非本机），发布本机服务面板仍直接可见且只有一个，
    // 带 ADB 引导文案；下面的 publish/取消流程就在未选中本机时完成。
    assert.equal(await page.getByRole("region", { name: "设备列表" }).getByRole("button", { name: /laptop/ }).getAttribute("aria-pressed"), "true");
    const publisher = page.getByRole("region", { name: "发布本机服务" });
    assert.equal(await publisher.count(), 1);
    await publisher.getByText(/nexus connect phone\/adb-pair --listen 127\.0\.0\.1:15556/).waitFor();
    await publisher.getByText(/adb pair 127\.0\.0\.1:15556/).waitFor();
    await publisher.getByText(/nexus connect phone\/adb --listen 127\.0\.0\.1:15555/).waitFor();
    await publisher.getByText(/adb connect 127\.0\.0\.1:15555/).waitFor();
    await publisher.getByText(/配对端口只监听局域网地址/).waitFor();
    await publisher.getByText(/目标主机填该对话框显示的局域网 IP（只填 IP，不要带 :端口）/).waitFor();
    await publisher.getByText(/本机端口填对话框里的配对端口/).waitFor();
    await publisher.getByText(/协议从默认 HTTP 改为 TCP/).waitFor();
    await publisher.getByText(/目标主机保持 127\.0\.0\.1/).waitFor();
    await publisher.getByText(/本机端口填「无线调试」主页面显示的端口/).waitFor();
    await publisher.getByText(/协议同样选 TCP/).waitFor();
    await publisher.getByText(/配对\/调试完成后，请在下方「已登记的本机服务」取消发布/).waitFor();
    await publisher.getByText(/发布 ADB 端口意味着获授权设备可以调试本机/).waitFor();
    await publisher.getByText(/无线调试端口每次重新开启都会变化，端口变化后需要重新发布/).waitFor();
    assert.equal(await publisher.getByRole("textbox", { name: "目标主机" }).inputValue(), "127.0.0.1");
    // 面板在设备列表之后、详情区之前（移动端少滚动）。
    assert.equal(await page.evaluate(() => {
      const panel = document.querySelector('[aria-label="发布本机服务"]');
      const list = document.querySelector('[aria-label="设备列表"]');
      const detail = [...document.querySelectorAll("h2")].find((node) => node.textContent === "已发布服务");
      return Boolean(panel && list && detail
        && (list.compareDocumentPosition(panel) & Node.DOCUMENT_POSITION_FOLLOWING)
        && (panel.compareDocumentPosition(detail) & Node.DOCUMENT_POSITION_FOLLOWING));
    }), true);
    await publisher.getByRole("textbox", { name: "服务名" }).fill("fixture-web");
    await publisher.getByRole("spinbutton", { name: "本机端口" }).fill("8081");
    await publisher.getByRole("button", { name: "预览发布" }).click();
    await publisher.getByText("fixture-web → 127.0.0.1:8081（HTTP）").waitFor();
    assert.equal(await page.evaluate(() => window.testRequests.filter(({ request }) => request?.operation === "local_service_publish").length), 0);
    await publisher.getByRole("button", { name: "取消发布" }).click();
    await publisher.getByRole("button", { name: "预览发布" }).click();
    await publisher.getByRole("button", { name: "确认发布", exact: true }).click();
    await publisher.getByRole("status").filter({ hasText: "未验证应用是否正在监听" }).waitFor();
    assert.equal(await page.evaluate(() => window.testRequests.filter(({ request }) => request?.operation === "local_service_publish").length), 1);
    await publisher.getByRole("button", { name: "取消发布 fixture-web", exact: true }).click();
    await publisher.getByRole("button", { name: "保留服务", exact: true }).click();
    assert.equal(await page.evaluate(() => window.testRequests.filter(({ request }) => request?.operation === "local_service_remove").length), 0);
    await publisher.getByRole("button", { name: "取消发布 fixture-web", exact: true }).click();
    await publisher.getByRole("button", { name: "确认取消发布", exact: true }).click();
    await publisher.getByRole("status").filter({ hasText: "已取消发布 fixture-web" }).waitFor();
    await publisher.getByText("本机暂无可取消发布的 HTTP/TCP 服务。").waitFor();
    // R287：非法目标主机在预览前被拒绝，不发请求；各类固定文案
    const publishCount = () => page.evaluate(() => window.testRequests.filter(({ request }) => request?.operation === "local_service_publish").length);
    const beforeInvalid = await publishCount();
    for (const [host, message] of [
      ["169.254.169.254", /不能发布链路本地或云元数据地址/],
      ["8.8.8.8", /只能发布本机回环或局域网私有地址/],
      ["0.0.0.0", /不能发布未指定地址/],
      ["example.com", /目标主机须为 IPv4 或 IPv6 字面地址/],
    ]) {
      await publisher.getByRole("textbox", { name: "服务名" }).fill("fixture-web");
      await publisher.getByRole("textbox", { name: "目标主机" }).fill(host);
      await publisher.getByRole("spinbutton", { name: "本机端口" }).fill("8081");
      await publisher.getByRole("button", { name: "预览发布" }).click();
      await publisher.getByRole("alert").filter({ hasText: message }).waitFor();
      assert.equal(await publishCount(), beforeInvalid, `非法主机 ${host} 不得发请求`);
    }
    // IPv6 回环预览 [::1]:8081
    await publisher.getByRole("textbox", { name: "服务名" }).fill("fixture-web");
    await publisher.getByRole("textbox", { name: "目标主机" }).fill("::1");
    await publisher.getByRole("spinbutton", { name: "本机端口" }).fill("8081");
    await publisher.getByRole("button", { name: "预览发布" }).click();
    await publisher.getByText("fixture-web → [::1]:8081（HTTP）").waitFor();
    await publisher.getByRole("button", { name: "取消发布" }).click();
    // 非回环目标：预览/完整风险文案/请求带 host/列表与取消确认显示实际地址
    await publisher.getByRole("textbox", { name: "服务名" }).fill("fixture-web");
    await publisher.getByRole("textbox", { name: "目标主机" }).fill("192.168.1.20");
    await publisher.getByRole("spinbutton", { name: "本机端口" }).fill("8081");
    await publisher.getByRole("button", { name: "预览发布" }).click();
    const confirmGroup = publisher.getByRole("group", { name: "确认发布本机服务" });
    await confirmGroup.getByText("fixture-web → 192.168.1.20:8081（HTTP）").waitFor();
    await confirmGroup.getByText("注意：192.168.1.20:8081 是局域网地址，不是仅本机回环。发布后，获得访问授权的 Nexus 设备可以经 Nexus 连接这个地址；请只确认你信任这些设备访问该服务。").waitFor();
    await publisher.getByRole("button", { name: "确认发布", exact: true }).click();
    await publisher.getByRole("status").filter({ hasText: "未验证应用是否正在监听" }).waitFor();
    const lastPublish = (await page.evaluate(() => window.testRequests.filter(({ request }) => request?.operation === "local_service_publish")));
    assert.deepEqual(lastPublish[lastPublish.length - 1].request, {
      operation: "local_service_publish", name: "fixture-web", host: "192.168.1.20", port: 8081, protocol: "http", confirmed: true,
    });
    await publisher.getByText(/192\.168\.1\.20:8081/).waitFor();
    await publisher.getByRole("button", { name: "取消发布 fixture-web", exact: true }).click();
    await publisher.getByText("移除 fixture-web → 192.168.1.20:8081 的登记。不会停止应用；已建立的连接不会因此被主动断开。").waitFor();
    await publisher.getByRole("button", { name: "确认取消发布", exact: true }).click();
    await publisher.getByRole("status").filter({ hasText: "已取消发布 fixture-web" }).waitFor();
    // 选中本机后发布面板仍只有一个（不与详情区重复渲染）。
    await page.getByRole("region", { name: "设备列表" }).getByRole("button", { name: /phone/ }).click();
    assert.equal(await page.getByRole("region", { name: "发布本机服务" }).count(), 1);
    // covers: R192 — serviceRevision 刷新：选中本机后再发布，详情区「已发布服务」
    // 重新读取并出现新服务（发布前详情里没有 fixture-web）。
    const published = page.locator("section.panel").filter({
      has: page.getByRole("heading", { name: "已发布服务", exact: true }),
    });
    await published.getByRole("button", { name: /web/ }).first().waitFor();
    assert.equal(await published.getByRole("button", { name: /fixture-web/ }).count(), 0);
    await publisher.getByRole("textbox", { name: "服务名" }).fill("fixture-web");
    await publisher.getByRole("spinbutton", { name: "本机端口" }).fill("8081");
    await publisher.getByRole("button", { name: "预览发布" }).click();
    await publisher.getByRole("button", { name: "确认发布", exact: true }).click();
    await published.getByRole("button", { name: /fixture-web/ }).waitFor();
    const sharing = page.getByRole("region", { name: "本机临时分享" });
    for (const status of ["有效", "已过期", "已用尽", "已撤销"]) await sharing.getByText(new RegExp(status)).first().waitFor();
    assert.equal(await sharing.getByRole("button", { name: "撤销分享", exact: true }).count(), 1);
    await sharing.getByRole("button", { name: "撤销分享", exact: true }).click();
    await sharing.getByRole("button", { name: "取消", exact: true }).click();
    assert.equal(await page.evaluate(() => window.testRequests.some(({ request }) => request?.operation === "local_share_revoke")), false);
    await sharing.getByRole("button", { name: "撤销分享", exact: true }).click();
    await sharing.getByRole("button", { name: "确认撤销", exact: true }).click();
    await sharing.getByText("本机已撤销该分享。").waitFor();
    await sharing.getByRole("listitem").filter({ hasText: "public-web" }).getByText(/已撤销/).waitFor();
    assert.deepEqual(await page.evaluate(() => window.testRequests.find(({ request }) => request?.operation === "local_share_revoke").request),
      { operation: "local_share_revoke", id: "0123abcd", confirmed: true });
    // covers: D2, R160, R161 — 新建服务分享：UDP 不可选，VNC 才出现“允许操作”，默认只读；链接只在创建结果里显示一次。
    const creator = sharing.getByLabel("新建服务分享");
    const picker = creator.getByRole("combobox", { name: "服务" });
    assert.equal(await picker.locator("option", { hasText: "game · UDP" }).isDisabled(), true);
    await picker.selectOption("ssh");
    assert.equal(await creator.getByRole("checkbox").count(), 0);
    await picker.selectOption("desktop");
    await creator.getByRole("checkbox", { name: /允许访客操作键盘鼠标/ }).waitFor();
    await creator.getByRole("radio", { name: "30 分钟" }).check();
    await creator.getByRole("textbox", { name: "最多打开次数" }).fill("2");
    // 先确认再创建：确认框列出服务与范围、只读、有效期、次数上限和「链接即凭据」；取消不发请求。
    const shareCreates = () => page.evaluate(() => window.testRequests.filter(({ request }) => request?.operation === "local_share_create").length);
    await creator.getByRole("button", { name: "创建分享", exact: true }).click();
    const confirmShare = creator.getByRole("group", { name: "确认创建分享" });
    const facts = await confirmShare.innerText();
    assert.match(facts, /分享的服务：desktop（VNC）· 范围：只此一个服务/);
    assert.match(facts, /只读观看/);
    assert.match(facts, /有效期：30 分钟/);
    assert.match(facts, /次数上限：2 次/);
    assert.match(facts, /链接即凭据/);
    assert.equal(await shareCreates(), 0, "确认前不发请求");
    assert.equal(await creator.getByRole("button", { name: "创建分享", exact: true }).isDisabled(), true);
    await confirmShare.getByRole("button", { name: "取消", exact: true }).click();
    assert.equal(await confirmShare.count(), 0);
    assert.equal(await shareCreates(), 0, "取消不发请求");
    await creator.getByRole("button", { name: "创建分享", exact: true }).click();
    await confirmShare.getByRole("button", { name: "确认创建", exact: true }).click();
    await creator.getByText(/已创建分享 0456abcd（desktop · VNC · 只读观看）/).waitFor();
    assert.equal(await shareCreates(), 1);
    assert.equal(await creator.getByRole("textbox", { name: "分享链接" }).inputValue(), "https://anchor.example/#share=00&node=11&hint=22");
    await sharing.getByRole("listitem").filter({ hasText: "desktop" }).getByText(/远程桌面 VNC · 只读/).waitFor();
    assert.equal(await sharing.locator("ul.rule-list").getByText("#share=").count(), 0, "列表不显示访客链接");
    // covers: D2, R164 — SSH 服务分享：说明没有只读模式，创建结果显示主机密钥指纹（与访客页面核对用）。
    await picker.selectOption("ssh");
    await creator.getByText(/SSH 是交互式终端，没有只读模式/).waitFor();
    await creator.getByRole("button", { name: "创建分享", exact: true }).click();
    assert.match(await confirmShare.innerText(), /浏览器里的 SSH 终端/);
    await confirmShare.getByRole("button", { name: "确认创建", exact: true }).click();
    await creator.getByText(/已创建分享 0789abcd（ssh · SSH）/).waitFor();
    await creator.getByText("SHA256:EXAMPLEfakeFingerprint", { exact: true }).waitFor();
    await creator.getByText(/访客可在浏览器里直接打开 SSH 终端，也可/).waitFor();
  } finally {
    if (browser) await browser.close();
    await new Promise((resolve) => server.close(resolve));
  }
});

// covers: R277
test("manages enrollment invite, request, five-state queue, approve/reject/revoke, audit, and discovery migration", async () => {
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
    const page = await browser.newPage({ viewport: { width: 1024, height: 900 } });
    const fixture = {
      devices: { readAt: 1733000000000, devices: [
                { id: "a".repeat(64), name: "signer-fixture", role: "admin", online: true, isSelf: true },
        { id: "member-id", name: "member-fixture", role: "member", online: true, isSelf: false },
      ] },
      enrollment_grants: { grants: [] },
      enrollment_list: {
        discovery_url: "http://127.0.0.1:8080",
        sync_error: null,
        readAt: 1733000000000,
        records: [
          {
            request_id: "11111111111111111111111111111111",
            network_id: "net-root-01",
            device_id: "dev-pixel",
            fingerprint: "AA:BB:CC:DD:11:22:33:44",
            device_name: "pixel-9",
            platform: "android",
            provider_url: "http://127.0.0.1:8080",
            challenge_sas: "7KQ4-9XZ2",
            created_at_ms: 1733000000000,
            expires_at_ms: 1733000600000,
            status: "pending",
            decided_at_ms: null,
            decided_by: null,
            reason: null,
            grant_id: null,
          },
          {
            request_id: "22222222222222222222222222222222",
            network_id: "net-root-01",
            device_id: "dev-stranger",
            fingerprint: "55:66:77:88:99:AA:BB:CC",
            device_name: "stranger-box",
            platform: "linux",
            provider_url: "http://127.0.0.1:8080",
            challenge_sas: "ABCD-EFGH",
            created_at_ms: 1732999900000,
            expires_at_ms: 1733000500000,
            status: "pending",
            decided_at_ms: null,
            decided_by: null,
            reason: null,
            grant_id: null,
          },
          {
            request_id: "33333333333333333333333333333333",
            network_id: "net-root-01",
            device_id: "dev-old",
            fingerprint: "01:02:03:04:05:06:07:08",
            device_name: "expired-pc",
            platform: "windows",
            provider_url: "http://127.0.0.1:8080",
            challenge_sas: "1111-2222",
            created_at_ms: 1732990000000,
            expires_at_ms: 1732990600000,
            status: "expired",
            decided_at_ms: 1732990600000,
            decided_by: "admin",
            reason: "申请超时未审批",
            grant_id: null,
          },
        ],
        audit: [
          {
            timestamp_ms: 1733000000000,
            action: "requested",
            actor: "dev-pixel",
            target_device: "dev-pixel",
            target_name: "pixel-9",
            request_id: "11111111111111111111111111111111",
            detail: "通过 http://127.0.0.1:8080 提交入网申请（SAS 7KQ4-9XZ2）",
          },
        ],
      },
      discovery_status: {
        discovery_url: "http://127.0.0.1:8080",
        pinned_ca_sha256: null,
        official_default_deployed: false,
        revision: 1,
        published: true,
        publish_error: null,
        peers_notified: 0,
        peers_unreachable: [],
      },
    };

    await page.addInitScript((data) => {
      window.testRequests = [];
      window.addEventListener("DOMContentLoaded", () => {
        const channel = new MessageChannel();
        channel.port1.onmessage = ({ data: raw }) => {
          const envelope = JSON.parse(raw);
          const { request, id } = envelope;
          window.testRequests.push(envelope);
          const reply = { id, ok: true, data: null };
          if (request.operation === "devices") {
            reply.data = window.testSignerKnown !== false ? data.devices :
              { ...data.devices, devices: data.devices.devices.filter((device) => device.role !== "admin") };
          } else if (request.operation === "enrollment_grant_set") {
            if (!request.confirmed || request.device_id !== "member-id") throw new Error("unexpected grant");
            data.enrollment_grants.grants = request.days == null ? [] : [
              { device_id: "member-id", device: "member-fixture", expires_at: Date.now() + request.days * 86400000 }
            ];
            reply.data = data.enrollment_grants;
          } else if (request.operation === "android_enrollment_notice_status" || request.operation === "android_enrollment_notice_disable") {
            reply.data = { enabled: false };
          } else if (request.operation === "android_enrollment_notice_enable") {
            if (request.signer !== "node:" + "a".repeat(64)) throw new Error("notice must pin the selected public key");
            reply.data = { enabled: true };
          } else if (request.operation === "enrollment_approver_inbox") {
            if (request.signer !== "node:" + "a".repeat(64)) throw new Error("inbox must use the selected public key");
            reply.data = { grant_expires_at: Date.now() + 3600_000, pending: [{
              request_id: "55555555555555555555555555555555",
              device: "delegated-fixture", platform: "linux", fingerprint: "fingerprint-only",
              expires_at: Date.now() + 1800_000,
            }] };
          } else if (request.operation === "enrollment_approver_submit") {
            if (request.signer !== "node:" + "a".repeat(64)) throw new Error("decision must use the selected public key");
            reply.data = { request_id: request.request_id, approved: request.approve, delivered: false };
          } else if (request.operation === "enrollment_invite") {
            reply.data = {
              invite: "nxi1-mockinvitecode",
              network_id: "net-root-01",
              discovery_url: request.discovery_url || data.discovery_status.discovery_url,
              expires_at_ms: 1733086400000,
            };
          } else if (request.operation === "enrollment_request") {
            reply.data = {
              record: {
                request_id: "44444444444444444444444444444444",
                network_id: "net-root-01",
                device_id: "dev-new",
                fingerprint: "DE:AD:BE:EF:00:11:22:33",
                device_name: request.name || "my-laptop",
                platform: request.platform || "linux",
                provider_url: request.discovery_url || "http://127.0.0.1:8080",
                challenge_sas: "MNPQ-RSTV",
                created_at_ms: 1733000100000,
                expires_at_ms: 1733000700000,
                status: "pending",
                decided_at_ms: null,
                decided_by: null,
                reason: null,
                grant_id: null,
              },
              joined: false,
              roster_version: null,
              note: "已提交入网申请，等待管理员核对短认证串（SAS）后批准",
              diagnosis: {
                stage: "pending_approval",
                status: "info",
                label: "等待管理员审批",
                detail: "申请已提交，等待管理员核对 SAS（MNPQ-RSTV）与公钥指纹后批准",
                suggestion: "在管理设备上运行 nexus enroll list 查看待审批记录",
                reason: null,
              },
            };
            data.enrollment_status = reply.data;
          } else if (request.operation === "enrollment_status" && data.enrollment_status) {
            reply.data = {
              ...data.enrollment_status,
              record: { ...data.enrollment_status.record, status: "approved" },
              joined: true,
              roster_version: 8,
              note: "管理员已批准，本机已加入网络",
              diagnosis: {
                stage: "ok",
                status: "ok",
                label: "入网链路正常",
                detail: "已批准并入网，名册版本 8",
                suggestion: null,
                reason: null,
              },
            };
          } else if (request.operation === "enrollment_approve_start") {
            const rec = data.enrollment_list.records.find((r) => r.request_id === request.request_id);
            const operationId = "a".repeat(32);
            data.testApprove = { rec, name: request.name, operationId, polls: 0 };
            reply.data = { operation_id: operationId };
          } else if (request.operation === "enrollment_approve_progress") {
            const op = data.testApprove;
            if (op && request.operation_id === op.operationId && op.polls++ < 2) {
              reply.data = {
                operation_id: op.operationId,
                phase: "connecting",
                message: "正在向发现服务投递裁决，等待申请方取回（最长约 15 秒）…",
                history: ["preparing", "writing_roster", "connecting"],
                done: false,
                result: null,
                error: null,
              };
            } else if (op && request.operation_id === op.operationId) {
              const rec = op.rec;
              rec.status = "approved";
              if (op.name) rec.device_name = op.name;
              data.enrollment_list.audit.push({
                timestamp_ms: 1733000200000,
                action: "approved",
                actor: "admin",
                target_device: rec.device_id,
                target_name: rec.device_name,
                request_id: rec.request_id,
                detail: "批准入网并签发授权 grant-01",
              });
              reply.data = {
                operation_id: op.operationId,
                phase: "done",
                message: `已批准：${rec.device_name}，名册版本 2`,
                history: ["preparing", "writing_roster", "connecting", "broadcasting", "done"],
                done: true,
                result: { record: rec, roster_version: 2, delivered: true, delivery_error: null },
                error: null,
              };
            } else {
              reply.data = { error: { code: "not_found", message: "批准操作已过期或不存在，请刷新队列查看最新状态" } };
            }
          } else if (request.operation === "enrollment_reject") {
            const rec = data.enrollment_list.records.find((r) => r.request_id === request.request_id);
            rec.status = "rejected";
            rec.reason = request.reason || "管理员拒绝入网";
            data.enrollment_list.audit.push({
              timestamp_ms: 1733000250000,
              action: "rejected",
              actor: "admin",
              target_device: rec.device_id,
              target_name: rec.device_name,
              request_id: rec.request_id,
              detail: `拒绝入网：${rec.reason}`,
            });
            reply.data = { record: rec, roster_version: null, delivered: true, delivery_error: null };
          } else if (request.operation === "enrollment_revoke") {
            const rec = data.enrollment_list.records.find((r) => r.device_name === request.device);
            if (rec) {
              rec.status = "revoked";
              rec.reason = request.reason || "管理员撤销访问";
            }
            data.enrollment_list.audit.push({
              timestamp_ms: 1733000300000,
              action: "revoked",
              actor: "admin",
              target_device: rec?.device_id ?? null,
              target_name: request.device,
              request_id: null,
              detail: `撤销设备访问：${request.reason || "管理员撤销访问"}`,
            });
            reply.data = { name: request.device, node_id: "dev-pixel", roster_version: 3, pushed: 1, unreachable: [] };
          } else if (request.operation === "discovery_migrate") {
            data.discovery_status = {
              discovery_url: request.url,
              pinned_ca_sha256: request.pinned_ca_sha256 || null,
              official_default_deployed: false,
              revision: 2,
              published: true,
              publish_error: null,
              peers_notified: 1,
              peers_unreachable: [],
            };
            data.enrollment_list.discovery_url = request.url;
            data.enrollment_list.audit.push({
              timestamp_ms: 1733000400000,
              action: "provider_migrated",
              actor: "admin",
              target_device: null,
              target_name: null,
              request_id: null,
              detail: `发现服务迁移至 ${request.url}`,
            });
            reply.data = data.discovery_status;
          } else {
            reply.data = data[request.operation];
          }
          channel.port1.postMessage(JSON.stringify(reply));
        };
        window.postMessage("nexus-management-port", location.origin, [channel.port2]);
      });
    }, fixture);

    await page.route("https://appassets.androidplatform.net/**", async (route) => {
      const url = new URL(route.request().url());
      const response = await route.fetch({ url: `http://127.0.0.1:${server.address().port}${url.pathname}` });
      await route.fulfill({ response });
    });
    await page.goto("https://appassets.androidplatform.net/index.html#enrollment");
    const queue = page.getByRole("region", { name: "入网审批队列" });
    const grants = page.getByRole("region", { name: "管理入网审批员" });
    await grants.getByLabel("授权设备").selectOption({ label: "member-fixture" });
    await grants.getByLabel("授权期限").selectOption("1");
    await grants.getByRole("button", { name: "准备授权" }).click();
    await grants.getByText(/member-fixture 普通成员入网审批权，有效 1 天/).waitFor();
    assert.equal(await page.evaluate(() => window.testRequests.some((entry) => entry.request?.operation === "enrollment_grant_set")), false);
    await grants.getByRole("button", { name: "确认授予审批权" }).click();
    await grants.getByText("已授予普通成员入网审批权。").waitFor();
    await grants.getByRole("button", { name: "撤销审批权", exact: true }).click();
    await grants.getByRole("button", { name: "确认撤销审批权" }).click();
    await grants.getByText("已撤销入网审批权。").waitFor();
    const delegated = page.getByRole("region", { name: "受委托审批普通设备" });
    await page.evaluate(() => { window.testSignerKnown = false; });
    await delegated.getByRole("button", { name: "刷新签发设备" }).click();
    await delegated.getByText("当前名册未报告管理员设备。", { exact: true }).waitFor();
    await page.evaluate(() => { window.testSignerKnown = true; });
    await delegated.getByRole("button", { name: "刷新签发设备" }).click();
    const signers = delegated.getByRole("group", { name: "选择签发设备" });
    const signer = signers.getByRole("button", { name: "选择签发设备 signer-fixture" });
    await signer.waitFor();
    assert.equal(await signers.getByRole("button").count(), 1);
    await signer.click();
    assert.equal(await signer.getAttribute("aria-pressed"), "true");
    assert.equal(await page.evaluate(() => window.testRequests.filter((entry) => entry.request?.operation === "enrollment_approver_inbox").length), 0);
    await delegated.getByRole("button", { name: "查看委托收件箱" }).click();
    await delegated.getByText("delegated-fixture", { exact: true }).waitFor();
    await delegated.getByRole("button", { name: "开启本次连接的入网提醒" }).click();
    await delegated.getByRole("status").filter({ hasText: "已开启本次 VPN 连接的入网提醒。" }).waitFor();
    assert.equal(await page.evaluate(() => window.testRequests.filter((entry) => entry.request?.operation === "enrollment_approver_submit").length), 0);
    await delegated.getByRole("button", { name: "关闭入网提醒" }).click();
    await delegated.getByRole("status").filter({ hasText: "已关闭入网提醒。" }).waitFor();
    await delegated.getByRole("button", { name: "核对并批准" }).click();
    const code = delegated.getByLabel("完整校验串（来自申请设备）");
    await code.fill("1234");
    await delegated.getByRole("button", { name: "确认批准普通设备" }).click();
    assert.equal(await page.evaluate(() => window.testRequests.filter((entry) => entry.request?.operation === "enrollment_approver_submit").length), 0);
    await code.fill("ABCD-EFGH");
    await delegated.getByRole("button", { name: "确认批准普通设备" }).click();
    await delegated.getByText("签发设备已裁决，结果待送达。尚未确认申请设备入网。", { exact: true }).waitFor();
    assert.doesNotMatch(await delegated.innerText(), /ABCD-EFGH/);
    await queue.getByText("AA:BB:CC:DD:11:22:33:44", { exact: true }).waitFor();
    assert.match(await queue.innerText(), /SAS 校验串\s+7KQ4-9XZ2/);
    assert.match(await queue.innerText(), /平台\s+android/);
    assert.match(await queue.innerText(), /发现提供方\s+http:\/\/127\.0\.0\.1:8080/);

    // Approve pixel-9: start returns an operation id, then poll shows stages and result.
    await queue.getByRole("button", { name: "批准入网" }).click();
    await page.locator('[data-phase="connecting"]').waitFor();
    await page.getByText("正在向发现服务投递裁决，等待申请方取回（最长约 15 秒）…").waitFor();
    await page.getByRole("status").filter({ hasText: "已批准 pixel-9 入网" }).waitFor();

    // Reject stranger-box with explicit reason
    await queue.getByRole("button", { name: /stranger-box/ }).click();
    await queue.getByRole("textbox", { name: "拒绝原因（可选）" }).fill("未核对 SAS");
    await queue.getByRole("button", { name: "拒绝申请" }).click();
    await page.getByRole("status").filter({ hasText: "已拒绝 stranger-box" }).waitFor();

    // Revoke approved pixel-9 with confirmation
    await queue.getByRole("button", { name: /已批准 \(1\)/ }).click();
    await queue.getByRole("textbox", { name: "撤销原因（可选）" }).fill("测试撤销");
    await queue.getByRole("button", { name: "撤销该设备" }).click();
    await queue.getByRole("button", { name: "确认撤销设备" }).click();
    await page.getByRole("status").filter({ hasText: "已撤销设备 pixel-9" }).waitFor();
    await queue.getByRole("button", { name: /已撤销 \(1\)/ }).click();
    await queue.getByRole("button", { name: /已拒绝 \(1\)/ }).click();
    await queue.getByRole("button", { name: /已过期 \(1\)/ }).click();

    // Generate invite
    const inviteSection = page.getByRole("region", { name: "生成入网邀请" });
    await inviteSection.getByRole("button", { name: "生成邀请" }).click();
    await inviteSection.getByText("nxi1-mockinvitecode", { exact: true }).waitFor();

    // Submit enrollment request with custom discovery URL
    const reqSection = page.getByRole("region", { name: "提交入网申请" });
    await reqSection.getByRole("textbox", { name: "邀请码" }).fill("nxi1-mockinvitecode");
    await reqSection.getByRole("textbox", { name: "设备名（可选）" }).fill("workstation");
    await reqSection.getByRole("combobox", { name: "发现服务来源" }).selectOption("custom");
    await reqSection.getByRole("textbox", { name: "自定义发现地址" }).fill("https://self-disc.example.com");
    await reqSection.getByRole("button", { name: "提交入网申请" }).click();
    await reqSection.getByText("MNPQ-RSTV", { exact: true }).waitFor();
    // R277：管理端透出与 CLI 同一结构的入网诊断摘要（待审批或已入网两种阶段）。
    const enrollmentDiagnosis = reqSection.locator('[aria-label="入网分阶段诊断"]');
    await enrollmentDiagnosis.waitFor();
    assert.ok(["pending_approval", "ok"].includes(await enrollmentDiagnosis.getAttribute("data-stage")));
    await reqSection.getByText(/已加入（名册版本 8）/).waitFor();

    // Check discovery status (official default not deployed) and execute migration
    const discSection = page.getByRole("region", { name: "发现服务状态与迁移" });
    assert.match(await discSection.innerText(), /尚未部署/);
    await discSection.getByRole("textbox", { name: "新发现服务地址" }).fill("https://disc-new.example.com");
    await discSection.getByRole("textbox", { name: "固定 TLS 证书 SHA-256 指纹（可选）" }).fill("a".repeat(64));
    await discSection.getByRole("button", { name: "执行迁移" }).click();
    await page.getByRole("status").filter({ hasText: "发现服务已迁移至 https://disc-new.example.com" }).waitFor();

    // Audit log reflects approval, rejection, revocation, and migration
    const auditSection = page.getByRole("region", { name: "入网与发现审计日志" });
    // 审计日志在迁移完成后异步刷新：先等到迁移记录出现，再读全文。
    await auditSection.getByText(/发现迁移/).first().waitFor();
    const auditText = await auditSection.innerText();
    assert.match(auditText, /批准入网/);
    assert.match(auditText, /拒绝申请/);
    assert.match(auditText, /撤销访问/);
    assert.match(auditText, /发现迁移/);
  } finally {
    if (browser) await browser.close();
    await new Promise((resolve) => server.close(resolve));
  }
});

// covers: R100, R101, R121
test("toggles light/dark theme with persistence and completes D3 safe rule deletion, conflict highlighting, and LKG rollback", async () => {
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
    const page = await browser.newPage({ viewport: { width: 1280, height: 900 } });
    await page.addInitScript(() => {
      window.testRequests = [];
      let rules = [
        { index: 1, match: "shadow.example", outbound: "直连" },
        { index: 2, match: "exact:sub.shadow.example", outbound: "拒绝" },
      ];
      let lkg = null;
      let staleOnce = true;
      const computeIssues = (list) => {
        if (list.length === 2 && list[0].match === "shadow.example" && list[1].match === "exact:sub.shadow.example") {
          return [{
            rule_index: 2,
            kind: "shadowed",
            shadowed_by: 1,
            message: "第 2 条规则（exact:sub.shadow.example）被第 1 条（shadow.example）完全遮蔽，永不可达",
          }];
        }
        return [];
      };
      window.addEventListener("DOMContentLoaded", () => {
        const channel = new MessageChannel();
        channel.port1.onmessage = ({ data: raw }) => {
          const envelope = JSON.parse(raw);
          const { request, id } = envelope;
          window.testRequests.push(envelope);
          let reply = { id, ok: true, data: {} };
          if (request.operation === "devices") {
            reply.data = { readAt: 1733000000000, devices: [] };
          } else if (request.operation === "routes") {
            reply.data = { rules };
          } else if (request.operation === "route_default") {
            reply.data = { outbound: "直连", raw: "Direct" };
          } else if (request.operation === "route_audit") {
            reply.data = { source: "predicted", audit: { issues: computeIssues(rules) } };
          } else if (request.operation === "rule_remove_preview") {
            const target = rules.find((r) => r.index === request.index);
            const remaining = rules.filter((r) => r.index !== request.index).map((r, i) => ({ ...r, index: i + 1 }));
            const before = computeIssues(rules).length;
            const remainingIssues = computeIssues(remaining);
            reply.data = {
              preview: staleOnce ? "stale-token" : "fresh-token",
              index: target.index,
              match: target.match,
              outbound: target.outbound,
              remainingCount: remaining.length,
              remainingIssues,
              resolvedIssueCount: Math.max(0, before - remainingIssues.length),
            };
          } else if (request.operation === "rule_remove") {
            if (request.preview === "stale-token") {
              staleOnce = false;
              reply = { id, ok: false, error: { code: "preview_stale", message: "删除预览已失效，请重新预览" } };
            } else {
              lkg = rules.map((r) => ({ ...r }));
              rules = rules.filter((r) => r.index !== request.index).map((r, i) => ({ ...r, index: i + 1 }));
              reply.data = { total: rules.length, audit: { issues: computeIssues(rules) } };
            }
          } else if (request.operation === "rule_rollback") {
            if (lkg) rules = lkg;
            reply.data = { ok: true };
          }
          channel.port1.postMessage(JSON.stringify(reply));
        };
        window.postMessage("nexus-management-port", location.origin, [channel.port2]);
      });
    });

    await page.goto(`http://127.0.0.1:${server.address().port}`);
    await page.getByRole("button", { name: "设备与服务" }).click();

    // Theme switching & persistence across reload
    const themeGroup = page.getByRole("group", { name: "界面主题" });
    await themeGroup.getByRole("button", { name: "暗夜" }).click();
    assert.equal(await page.evaluate(() => document.documentElement.dataset.theme), "dark");
    await page.reload();
    assert.equal(await page.evaluate(() => document.documentElement.dataset.theme), "dark");
    await page.getByRole("group", { name: "界面主题" }).getByRole("button", { name: "浅色" }).click();
    assert.equal(await page.evaluate(() => document.documentElement.dataset.theme), "light");

    // Navigate to Rules & verify 4-layer stack
    await page.getByRole("button", { name: "规则诊断" }).click();
    await page.getByRole("region", { name: "系统内置硬约束" }).waitFor();
    await page.getByRole("region", { name: "按应用分流说明" }).waitFor();
    await page.getByRole("region", { name: "全局兜底出站" }).getByText("当前：直连").waitFor();

    const editor = page.getByRole("region", { name: "本机规则管理" });
    await editor.getByText("shadow.example → 直连", { exact: true }).waitFor();
    await editor.getByText("exact:sub.shadow.example → 拒绝", { exact: true }).waitFor();

    // Run conflict audit and verify inline shadowed highlight
    await editor.getByRole("button", { name: "检查冲突" }).click();
    await editor.getByText("被 #1 遮蔽", { exact: true }).waitFor();
    await editor.getByText("1 项冲突", { exact: true }).waitFor();

    // Trigger read-only delete preview on rule #1 (no rule_remove request yet)
    await editor.getByRole("button", { name: "删除第 1 条规则" }).click();
    const confirmBox = editor.getByRole("group", { name: "确认删除本机规则" });
    await confirmBox.getByText("预计消除 1 项规则冲突", { exact: true }).waitFor();
    assert.equal(await page.evaluate(() => testRequests.filter((e) => e.request.operation === "rule_remove").length), 0);

    // First confirm hits stale preview rejection -> alert shown, rule remains intact
    await confirmBox.getByRole("button", { name: "确认删除" }).click();
    await editor.getByRole("alert").filter({ hasText: "删除预览已失效，请重新预览" }).waitFor();
    await editor.getByText("shadow.example → 直连", { exact: true }).waitFor();

    // Re-preview and confirm delete -> rule #1 removed, conflict cleared
    await editor.getByRole("button", { name: "删除第 1 条规则" }).click();
    await editor.getByRole("group", { name: "确认删除本机规则" }).getByRole("button", { name: "确认删除" }).click();
    await editor.getByRole("status").filter({ hasText: "已删除规则。可以恢复删除前的规则。" }).waitFor();
    assert.equal(await editor.getByText("shadow.example → 直连", { exact: true }).count(), 0);
    await editor.getByText("0 冲突", { exact: true }).waitFor();

    // Roll back via LKG restores deleted rule #1
    await editor.getByRole("button", { name: "恢复上一版" }).click();
    await editor.getByRole("button", { name: "确认恢复" }).click();
    await editor.getByText("shadow.example → 直连", { exact: true }).waitFor();
  } finally {
    if (browser) await browser.close();
    await new Promise((resolve) => server.close(resolve));
  }
});



test("R287 shared publish host vectors and parser match Rust", async () => {
  // covers: R287 F287-4 F287-5
  const source = await readFile(new URL("../src/publishHost.ts", import.meta.url), "utf8");
  const compiled = ts.transpileModule(source, {
    compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2020 },
  }).outputText;
  const mod = await import(`data:text/javascript;base64,${Buffer.from(compiled).toString("base64")}`);
  const vectors = JSON.parse(await readFile(
    new URL("../../../crates/nexus-net-core/tests/fixtures/publish_host_vectors.json", import.meta.url), "utf8"));
  assert.ok(vectors.length >= 50);
  for (const row of vectors) {
    const result = mod.parsePublishHost(row.input);
    if (row.accepted) {
      assert.equal(result.ok, true, `${row.input} 应被接受`);
      assert.equal(result.host, row.canonical, `${row.input} 规范值`);
      assert.equal(result.loopback, row.canonical === "::1" || row.canonical.startsWith("127."), `${row.input} loopback`);
    } else {
      assert.equal(result.ok, false, `${row.input} 应被拒绝`);
      assert.equal(result.message, row.message, `${row.input} 错误文案`);
    }
  }
});
