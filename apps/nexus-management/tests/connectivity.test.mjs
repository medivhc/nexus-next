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

// covers: R121, R126, R128, R130, R132, R134, R135
test("displays connectivity resilience doctor, probes relays, enforces two-stage removal, toggles Peer Transit and LAN Gateway", async () => {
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
      const now = 1733000000000;
      const state = {
        revision: 3,
        relays: [
          {
            id: "sg-primary",
            url: "https://relay-sg.example.net",
            region: "sg",
            scope: "Wan",
            insecure: false,
            priority: 10,
            source: "config",
            served_by: null,
            dialable: true,
            excluded: null,
            home: true,
            connected: true,
            last_error: null,
            last_probe: null,
          },
          {
            id: "lan-office",
            url: "http://192.0.2.5:3340",
            region: "office",
            scope: "Lan",
            insecure: true,
            priority: 5,
            source: "config",
            served_by: "home-linux",
            dialable: false,
            excluded: "本机不在 192.0.2.0/24 网段内",
            home: false,
            connected: false,
            last_error: null,
            last_probe: null,
          },
        ],
        rendezvous: [
          {
            id: "pkarr-a",
            url: "https://pkarr-a.example.net",
            region: "jp",
            priority: 20,
            insecure: false,
            source: "config",
            last_ok: now,
            last_error: null,
            last_error_at: null,
          },
        ],
        transit: {
          local_enabled: false,
          limits: { max_connections: 8, max_bandwidth: 0, max_bytes: 0, max_duration_ms: 0 },
          admin_authorized: false,
          requests_allowed: true,
          active: [],
          denied: 1,
          last_denial: "管理员策略未授权本机承担转接",
        },
        gateway: {
          ticket: "",
          enabled: false,
          name: "work-laptop",
        },
        peers: [
          {
            name: "home-linux",
            online: true,
            active_path: "direct",
            path_count: 2,
            rtt_ms: 14,
            verdict: "ok",
            evidence: "直连 QUIC 活跃，最近往返 14ms",
          },
          {
            name: "sg-vps",
            online: true,
            active_path: "transit",
            path_count: 1,
            rtt_ms: null,
            verdict: "direct_failed",
            evidence: "直连 UDP 受限，已切换同伴转接",
          },
        ],
        events: [
          {
            at: now,
            kind: "relay.home.changed",
            node: null,
            path: "relay",
            candidate: "sg-primary",
            result: "ok",
            detail: "主中继已切换至 sg-primary",
          },
        ],
      };

      window.addEventListener("DOMContentLoaded", () => {
        const channel = new MessageChannel();
        channel.port1.onmessage = ({ data: raw }) => {
          const envelope = JSON.parse(raw);
          const { id, request } = envelope;
          window.testRequests.push(envelope);
          let reply = { id, ok: true, data: {} };
          switch (request.operation) {
            case "devices":
              reply.data = { devices: [], readAt: now };
              break;
            case "connectivity_doctor":
              reply.data = {
                node: request.node || "work-laptop",
                at: now,
                readAt: now,
                interfaces: ["eth0 (198.51.100.10)"],
                relays: state.relays,
                rendezvous: state.rendezvous,
                transit: state.transit,
                peers: state.peers,
                events: state.events,
                config_revision: state.revision,
              };
              break;
            case "connectivity_gateway_status":
              reply.data = state.gateway;
              break;
            case "connectivity_gateway_set":
              state.gateway = {
                name: "work-laptop",
                enabled: request.on,
                ticket: request.on ? "nxg1-mock-lan-gateway-ticket" : "",
              };
              reply.data = state.gateway;
              break;
            case "connectivity_relay_probe": {
              const probe = {
                kind: "relay",
                target: request.target,
                url: "https://relay-sg.example.net",
                ok: true,
                rtt_ms: 28,
                at: now + 1000,
                steps: [
                  { name: "TCP/TLS 握手", ok: true, elapsed_ms: 12, detail: "TLS 1.3" },
                  { name: "真实转发往返", ok: true, elapsed_ms: 28, detail: "双端点转发通过" },
                ],
              };
              const r = state.relays.find((item) => item.id === request.target);
              if (r) r.last_probe = probe;
              reply.data = { probe };
              break;
            }
            case "connectivity_relay_rm":
              state.revision += 1;
              state.relays = state.relays.filter((item) => item.id !== request.id);
              reply.data = { revision: state.revision, pushed: 2, unreachable: [], probe: null };
              break;
            case "connectivity_rendezvous_probe":
              reply.data = {
                probe: {
                  kind: "rendezvous",
                  target: request.target,
                  url: "https://pkarr-a.example.net",
                  ok: true,
                  rtt_ms: 19,
                  at: now + 2000,
                  steps: [{ name: "发布并查回临时记录", ok: true, elapsed_ms: 19, detail: "签名校验通过" }],
                },
              };
              break;
            case "connectivity_transit_enable":
              state.transit = {
                ...state.transit,
                local_enabled: true,
                limits: {
                  max_connections: request.max_connections,
                  max_bandwidth: 10_000_000,
                  max_bytes: 0,
                  max_duration_ms: 0,
                },
              };
              reply.data = { transit: state.transit, readAt: now };
              break;
            case "connectivity_transit_policy":
              state.revision += 1;
              if (request.servers_mode === "any" || request.servers_mode === "listed") {
                state.transit = { ...state.transit, admin_authorized: true };
              }
              reply.data = { revision: state.revision, pushed: 2, unreachable: [], probe: null };
              break;
            case "connectivity_transit_disable":
              state.transit = { ...state.transit, local_enabled: false };
              reply.data = { transit: state.transit, readAt: now };
              break;
            default:
              reply.data = {};
          }
          channel.port1.postMessage(JSON.stringify(reply));
        };
        window.postMessage("nexus-management-port", location.origin, [channel.port2]);
      });
    });

    await page.goto(`http://127.0.0.1:${server.address().port}/`);
    await page.getByRole("button", { name: "连通韧性" }).click();

    // Doctor summary & honest unmeasured telemetry
    const summary = page.getByRole("region", { name: "连通性体检摘要" });
    await summary.getByText("rev #3", { exact: true }).waitFor();
    await summary.getByText("eth0 (198.51.100.10)", { exact: true }).waitFor();

    // Relay pool renders distinct states & probes with step-by-step report
    const relaySection = page.getByRole("region", { name: "中继候选池" });
    await relaySection.getByText("当前主中继", { exact: true }).waitFor();
    await relaySection.getByText("未入拨号池", { exact: true }).waitFor();
    await relaySection.getByText(/本机不在 192\.0\.2\.0\/24 网段内/).waitFor();
    await relaySection.getByRole("button", { name: "探测中继 sg-primary" }).click();
    await page.getByText("真实往返 28 毫秒", { exact: true }).waitFor();
    await page.getByText("双端点转发通过", { exact: true }).waitFor();

    // Two-stage confirmation before removing relay
    await relaySection.getByRole("button", { name: "移除中继 lan-office" }).click();
    assert.equal(await page.evaluate(() => testRequests.filter((e) => e.request.operation === "connectivity_relay_rm").length), 0);
    await page.getByRole("group", { name: "确认移除中继" }).getByRole("button", { name: "确认移除" }).click();
    await page.getByRole("status").filter({ hasText: "已移除中继 lan-office" }).waitFor();
    assert.equal(await relaySection.getByText("lan-office", { exact: true }).count(), 0);

    // Rendezvous probe
    await page.getByRole("region", { name: "碰头服务候选池" }).getByRole("button", { name: "探测碰头服务 pkarr-a" }).click();
    await page.getByText("签名校验通过", { exact: true }).waitFor();

    // Peer Transit two-key warning -> admin authorization -> disable
    const transitSection = page.getByRole("region", { name: "Peer Transit 转接服务" });
    await transitSection.getByRole("textbox", { name: "带宽上限（如 10MB/s）" }).fill("10MB/s");
    await transitSection.getByRole("button", { name: "启用本机转接" }).click();
    await transitSection.getByText(/本机已开启转接，但管理策略尚未授权本机/).waitFor();

    await transitSection.locator("summary").click();
    await transitSection.getByRole("combobox", { name: "允许承担转接的设备" }).selectOption("any");
    await transitSection.getByRole("button", { name: "更新转接策略" }).click();
    await transitSection.getByText("已启用且获授权", { exact: true }).waitFor();

    await transitSection.getByRole("button", { name: "停用本机转接" }).click();
    await transitSection.getByText("未开启", { exact: true }).waitFor();

    // LAN Gateway toggle & ticket
    const gwSection = page.getByRole("region", { name: "LAN Gateway 入网网关" });
    await gwSection.getByRole("button", { name: "开启局域网网关" }).click();
    await gwSection.getByText("nxg1-mock-lan-gateway-ticket", { exact: true }).waitFor();
    await gwSection.getByRole("button", { name: "关闭局域网网关" }).click();
    await gwSection.getByText("未开启", { exact: true }).first().waitFor();

    // Peer attribution & structured events
    const peerSection = page.getByRole("region", { name: "对端连通性归因" });
    await peerSection.getByText("直连 P2P", { exact: true }).waitFor();
    await peerSection.getByText("同伴转接 ≤2跳", { exact: true }).waitFor();
    await peerSection.getByText("RTT 未测", { exact: true }).waitFor();
    await page.getByRole("region", { name: "连通性事件流" }).getByText("relay.home.changed", { exact: true }).waitFor();
  } finally {
    if (browser) await browser.close();
    await new Promise((resolve) => server.close(resolve));
  }
});
