import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { createServer } from "node:http";
import { test } from "node:test";
import { chromium } from "playwright-core";

// R141 · 手机传感器（Android「安全 → 手机传感器」#sensors、D7「安全与凭据 → 手机传感器」）与收件箱里按次的审批单。
// Android 桥是受控假数据；真实 IPC、协议与审计由 crates/nexus-cli/tests/phone_sensors.rs 覆盖。

const origin = new URL("../dist/", import.meta.url);
const contentTypes = { ".html": "text/html", ".js": "text/javascript", ".css": "text/css" };

async function withPage(hash, fixture, run, viewport = { width: 1280, height: 900 }) {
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
    browser = await chromium.launch({ executablePath: process.env.CHROMIUM || "/usr/bin/chromium", headless: true, args: ["--no-sandbox"] });
    const page = await browser.newPage({ viewport });
    const errors = [];
    page.on("pageerror", (error) => errors.push(String(error)));
    await page.addInitScript(bridge, fixture);
    await page.goto(`http://127.0.0.1:${server.address().port}/${hash}`);
    await run(page);
    assert.deepEqual(errors, []);
  } finally {
    await browser?.close();
    server.close();
  }
}

function bridge(fixture) {
  window.calls = [];
  const now = Date.now();
  const state = {
    kinds: [
      { kind: "photo", enabled: false, agents: [], available: true },
      { kind: "audio", enabled: true, agents: ["ci-bot"], available: true },
      { kind: "location", enabled: false, agents: [], available: fixture !== "offline" },
    ],
    hostOnline: fixture !== "offline",
    active: null,
  };
  const inbox = {
    approvals: [
      { id: "0000000d", node: "phone-demo", agent: "ci-bot", via: "home-demo", capability: "sensor.microphone", resource: "phone-demo",
        detail: "手机传感器：短录音（最长 10 秒）", reason: "确认会议室噪音", createdAt: now, deadline: now + 40_000, perCall: true },
    ],
    questions: [], sessions: [], recent: [], notApprover: [], unreachable: [], outdated: [],
  };
  const handlers = {
    devices: () => ({ readAt: now, devices: [{ id: "l", name: "phone-demo", online: true, isSelf: true, kind: null, rttMs: null, observedAt: now, role: "member" }] }),
    sensor_status: () => structuredClone(state),
    sensor_set: (r) => {
      if (r.agents.some((a) => !/^[A-Za-z0-9_-]+$/.test(a))) throw { code: "invalid_input", message: "agent 名不合法" };
      const k = state.kinds.find((x) => x.kind === r.kind);
      k.enabled = r.enabled;
      k.agents = [...r.agents].sort();
      return structuredClone(state);
    },
    inbox_list: () => ({ ...inbox, readAt: Date.now() }),
    inbox_decide: (r) => {
      inbox.approvals = inbox.approvals.filter((a) => a.id !== r.id);
      return { node: r.node, id: r.id, outcome: "approved_once", until: null };
    },
  };
  window.addEventListener("DOMContentLoaded", () => {
    const channel = new MessageChannel();
    channel.port1.onmessage = ({ data }) => {
      const message = JSON.parse(data);
      window.calls.push(message.request);
      const handler = handlers[message.request.operation];
      const reply = { id: message.id, ok: true };
      try {
        if (!handler) throw { code: "unsupported", message: `测试后端未提供 ${message.request.operation}` };
        reply.data = handler(message.request);
      } catch (error) {
        reply.ok = false;
        reply.error = error;
      }
      channel.port1.postMessage(JSON.stringify(reply));
    };
    window.postMessage("nexus-management-port", location.origin, [channel.port2]);
  });
}

const calls = (page, operation) => page.evaluate((op) => window.calls.filter((c) => c.operation === op), operation);

// covers: R141
test("Android #sensors page toggles each sensor and the agents it is open to", async () => {
  await withPage("#sensors", "full", async (page) => {
    await page.getByText("默认全部关闭", { exact: false }).first().waitFor();
    const photo = page.getByRole("region", { name: "手机传感器：拍照（一张，后置摄像头）" });
    assert.match(await photo.innerText(), /已关闭/);
    assert.match(await photo.innerText(), /可采集/);
    await photo.getByRole("button", { name: "打开拍照（一张，后置摄像头）" }).click();
    await photo.getByText("已打开").waitFor();
    await photo.getByLabel("添加 agent 名").fill("bad name");
    assert.equal(await photo.getByRole("button", { name: "开放给它" }).isDisabled(), true);
    await photo.getByLabel("添加 agent 名").fill("ci-bot");
    await photo.getByRole("button", { name: "开放给它" }).click();
    await photo.getByRole("button", { name: "不再对 ci-bot 开放" }).waitFor();
    const audio = page.getByRole("region", { name: "手机传感器：短录音（最长 30 秒）" });
    await audio.getByRole("button", { name: "不再对 ci-bot 开放" }).click();
    await audio.getByText("（无）", { exact: false }).waitFor();
    assert.deepEqual((await calls(page, "sensor_set")).map((c) => [c.kind, c.enabled, c.agents]), [
      ["photo", true, []],
      ["photo", true, ["ci-bot"]],
      ["audio", true, []],
    ]);
    // 页面不能发起采集或扮演采集方。
    const ops = new Set((await page.evaluate(() => window.calls)).map((c) => c.operation));
    assert.equal(ops.has("sensor_capture") || ops.has("sensor_host_poll"), false);
  }, { width: 412, height: 1400 });
});

// covers: R141
test("sensors page says when the phone app cannot capture", async () => {
  await withPage("#sensors", "offline", async (page) => {
    await page.getByText("现在不在可采集状态", { exact: false }).waitFor();
    const loc = page.getByRole("region", { name: "手机传感器：单次定位（一次）" });
    assert.match(await loc.innerText(), /未测/);
  }, { width: 412, height: 1400 });
});

// covers: R141
test("inbox offers only once or deny for a phone sensor ticket", async () => {
  await withPage("#inbox", "full", async (page) => {
    const pending = page.getByRole("region", { name: "待审批" });
    const card = pending.getByRole("article").filter({ hasText: "短录音" });
    await card.waitFor();
    assert.match(await card.innerText(), /ci-bot 想用 phone-demo 的手机传感器/);
    assert.match(await card.innerText(), /只能在这台手机上单次放行/);
    assert.equal(await card.getByRole("button", { name: "放行 10 分钟" }).count(), 0);
    await card.getByRole("button", { name: "放行一次" }).click();
    await pending.getByText("没有等待裁决的审批单。").waitFor();
    assert.deepEqual((await calls(page, "inbox_decide")).map((c) => c.decision), [{ kind: "once" }]);
  });
});
