import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { createServer } from "node:http";
import { test } from "node:test";
import { chromium } from "playwright-core";

// R165 · D7「安全与凭据 · 恢复分片」：管理设备的就位状态与确认分发、持片设备的放片/拒绝确认、
// 用分片恢复的说明、空态与读取失败。Android 桥是受控假数据（设备名虚构）；
// 真实常驻程序上的白名单 IPC 由 crates/nexus-cli/tests/recovery_shares_ui.rs 覆盖。

const origin = new URL("../dist/", import.meta.url);
const contentTypes = { ".html": "text/html", ".js": "text/javascript", ".css": "text/css" };

async function withPage(fixture, run, viewport = { width: 1280, height: 900 }) {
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
    await page.goto(`http://127.0.0.1:${server.address().port}/#recovery`);
    await page.getByRole("heading", { level: 1, name: "恢复分片" }).waitFor();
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
  const holders = [
    { name: "home-demo", placed: true, online: true },
    { name: "office-demo", placed: true, online: false },
    { name: "nas-demo", placed: false, online: null },
  ];
  const state = {
    failNext: false,
    admin: fixture === "admin" || fixture === "admin-empty" || fixture === "slow",
    distribution: fixture === "admin" || fixture === "slow"
      ? { setId: "1a2b3c4d", threshold: 2, total: 3, placed: 2, createdAt: now - 3600_000, stale: false, holders,
          nextStep: "还有持片设备没有放置：它们上线后可以重新运行 `nexus recovery shares create --threshold 2 --to home-demo,office-demo,nas-demo`" }
      : null,
    held: fixture === "holder" ? { setId: "1a2b3c4d", index: 2, threshold: 2, total: 3, receivedAt: now - 7200_000, stale: false } : null,
    requests: fixture === "holder" ? [
      { id: "3f9a1c2e", requester: "office-demo", requestedAt: now - 60_000, state: "pending" },
      { id: "77aa88bb", requester: "nas-demo", requestedAt: now - 30_000, state: "pending" },
    ] : [],
  };
  window.fixtureState = state;
  const overview = () => {
    if (fixture === "broken" || state.failNext) throw { code: "daemon_unreachable", message: "连不上本机常驻程序，请确认 Nexus 已启动" };
    return {
      admin: state.admin, distribution: state.distribution, held: state.held,
      pendingRequests: state.requests.filter((r) => r.state === "pending").length, requests: state.requests,
      candidates: [
        { name: "home-demo", online: true }, { name: "office-demo", online: false }, { name: "nas-demo", online: true },
      ],
      readAt: Date.now(),
    };
  };
  const handlers = {
    devices: () => ({ readAt: now, devices: [{ id: "l", name: "laptop-demo", online: true, isSelf: true, kind: null, rttMs: null, observedAt: now, role: "admin" }] }),
    recovery_shares_overview: overview,
    recovery_shares_create: (r) => {
      if (r.replaces !== (state.distribution?.setId ?? null)) throw { code: "stale", message: "分片状态在别处变了" };
      const hs = r.to.map((name) => ({ name, placed: name !== "office-demo", online: name !== "office-demo" }));
      state.distribution = { setId: "5e6f7a8b", threshold: r.threshold, total: hs.length, placed: hs.filter((h) => h.placed).length,
        createdAt: Date.now(), stale: false, holders: hs, nextStep: null };
      return { setId: "5e6f7a8b", threshold: r.threshold, total: hs.length, placed: state.distribution.placed,
        failed: r.to.includes("office-demo") ? [{ device: "office-demo", reason: "连接超时（离线？）" }] : [], oldNotDropped: [], nextStep: null };
    },
    recovery_shares_decide: (r) => {
      const found = state.requests.find((x) => x.id === r.id);
      if (!found || found.requester !== r.requester) throw { code: "stale", message: "请求设备与界面显示的不一致" };
      found.state = r.release ? "released" : "denied";
      return { id: r.id, released: r.release, requests: state.requests };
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
      // slow：名册里有离线设备时读一次要几秒，比定时刷新的间隔还长。
      const delay = fixture === "slow" && message.request.operation === "recovery_shares_overview" ? 6500 : 0;
      setTimeout(() => channel.port1.postMessage(JSON.stringify(reply)), delay);
    };
    window.postMessage("nexus-management-port", location.origin, [channel.port2]);
  });
}

const calls = (page, operation) => page.evaluate((op) => window.calls.filter((c) => c.operation === op), operation);

// covers: R165
test("admin sees placement with honest online state and redistributes only after confirming", async () => {
  await withPage("admin", async (page) => {
    assert.match(await page.locator(".page-heading").innerText(), /安全与凭据/);
    await page.getByText("agent 与网页登录不能读取或放出分片", { exact: false }).waitFor();
    const card = page.getByRole("region", { name: "分片就位" });
    await card.getByText("已确认放置 2/3 片").waitFor();
    const text = await card.innerText();
    assert.match(text, /还原需要 2 片/);
    assert.match(text, /可还原/);
    const rows = await card.locator("tbody tr").allInnerTexts();
    assert.match(rows[0], /home-demo\s+已放置\s+在线/);
    assert.match(rows[1], /office-demo\s+已放置\s+离线/);
    assert.match(rows[2], /nas-demo\s+未放置\s+未知/, "在线情况读不到时显示未知，不写离线");
    assert.match(text, /下一步：还有持片设备没有放置/);
    // 用分片恢复只有命令行说明，没有一键接管按钮。
    const guide = page.getByRole("region", { name: "用分片恢复" });
    assert.match(await guide.innerText(), /nexus recover --from-shares --wait 120/);
    assert.match(await guide.innerText(), /管理界面不提供一键接管/);
    assert.equal(await guide.getByRole("button").count(), 0);

    await card.getByRole("button", { name: "重新分发…" }).click();
    const confirm = card.getByRole("group", { name: "确认分发恢复分片" });
    // 预选当前持片设备，阈值沿用 2；不勾“已了解”不能分发。
    for (const name of ["home-demo", "office-demo", "nas-demo"]) assert.equal(await confirm.getByLabel(name).isChecked(), true);
    assert.match(await confirm.innerText(), /任意 2 台持片设备的主人同时同意放片，就能在网络里任一设备上接管管理身份/);
    assert.match(await confirm.innerText(), /nexus rotate-root/);
    const submit = confirm.getByRole("button", { name: "确认分发" });
    assert.equal(await submit.isDisabled(), true);
    await confirm.getByLabel("我已了解以上风险").check();
    // 只剩 1 台时不能分发。
    await confirm.getByLabel("home-demo").uncheck();
    await confirm.getByLabel("nas-demo").uncheck();
    assert.equal(await submit.isDisabled(), true);
    await confirm.getByLabel("nas-demo").check();
    await confirm.getByLabel("home-demo").check();
    await confirm.getByLabel("还原需要的片数（阈值 k）").selectOption("3");
    assert.match(await confirm.innerText(), /3-of-3/);
    assert.deepEqual(await calls(page, "recovery_shares_create"), [], "确认前不发请求");
    await submit.click();
    const status = card.getByRole("status").filter({ hasText: "已分发" });
    await status.waitFor();
    assert.match(await status.innerText(), /已确认放置 2\/3 片，还原需要 3 片/);
    assert.match(await status.innerText(), /没有放到 office-demo：连接超时/);
    const sent = await calls(page, "recovery_shares_create");
    assert.equal(sent.length, 1);
    assert.deepEqual({ ...sent[0], to: [...sent[0].to].sort() },
      { operation: "recovery_shares_create", threshold: 3, to: ["home-demo", "nas-demo", "office-demo"], replaces: "1a2b3c4d", confirmed: true });
    await card.getByText("不够还原").waitFor();
  });
});

// covers: R165
test("admin without shares sees an empty state and cancel sends nothing", async () => {
  await withPage("admin-empty", async (page) => {
    const card = page.getByRole("region", { name: "分片就位" });
    await card.getByText("未分发：本机是管理设备，还没有分发恢复分片。").waitFor();
    await card.getByRole("button", { name: "分发恢复分片…" }).click();
    const confirm = card.getByRole("group", { name: "确认分发恢复分片" });
    for (const name of ["home-demo", "office-demo", "nas-demo"]) assert.equal(await confirm.getByLabel(name).isChecked(), false);
    assert.match(await confirm.innerText(), /离线（放不上，之后可重新分发）/);
    await confirm.getByRole("button", { name: "取消" }).click();
    await card.getByRole("button", { name: "分发恢复分片…" }).waitFor();
    assert.deepEqual(await calls(page, "recovery_shares_create"), []);
  });
});

// covers: R165
test("holder releases only after typing the request id and denies with a confirmation", async () => {
  await withPage("holder", async (page) => {
    assert.equal(await page.getByRole("region", { name: "分片就位" }).count(), 0, "成员设备没有分发入口");
    const card = page.getByRole("region", { name: "放片请求" });
    await card.getByText("本机持有第 2 片，共 3 片，还原需要 2 片", { exact: false }).waitFor();
    await card.getByRole("button", { name: "放片给 office-demo" }).click();
    const confirm = card.getByRole("group", { name: "确认放片" });
    const text = await confirm.innerText();
    assert.match(text, /放片前请带外核实（打电话或当面）/);
    assert.match(text, /对方凑齐 2 片即可接管管理身份/);
    const submit = confirm.getByRole("button", { name: "确认放片" });
    assert.equal(await submit.isDisabled(), true);
    await confirm.getByLabel("请输入请求编号").fill("77aa88bb");
    assert.equal(await submit.isDisabled(), true, "输入别的请求编号不能放片");
    await confirm.getByLabel("请输入请求编号").fill("3F9A1C2E");
    await submit.click();
    await card.getByRole("status").filter({ hasText: "已向 office-demo 放片" }).waitFor();

    await card.getByRole("button", { name: "拒绝 nas-demo 的请求" }).click();
    const deny = card.getByRole("group", { name: "确认拒绝放片" });
    assert.match(await deny.innerText(), /拒绝后这个请求不能再放片/);
    await deny.getByRole("button", { name: "确认拒绝" }).click();
    await card.getByRole("status").filter({ hasText: "已拒绝 nas-demo" }).waitFor();

    const decided = (await calls(page, "recovery_shares_decide")).map(({ id, requester, release, confirmed }) => [id, requester, release, confirmed]);
    assert.deepEqual(decided, [["3f9a1c2e", "office-demo", true, true], ["77aa88bb", "nas-demo", false, true]]);
    await page.waitForFunction(() => document.querySelectorAll('[aria-label="放片请求"] tbody tr').length === 2
      && !document.querySelector('[aria-label="放片请求"] tbody button'));
    const rows = await card.locator("tbody tr").allInnerTexts();
    assert.match(rows[0], /已放片/);
    assert.match(rows[1], /已拒绝/);
  });
});

// covers: R165
test("plain members, read failures and the narrow Android layout stay honest", async () => {
  await withPage("member", async (page) => {
    await page.getByText("本机不是管理设备，也没有持有恢复分片。", { exact: false }).waitFor();
  });
  await withPage("broken", async (page) => {
    await page.getByRole("alert").filter({ hasText: "连不上本机常驻程序" }).waitFor();
    assert.equal(await page.getByRole("region", { name: "分片就位" }).count(), 0);
    await page.getByRole("region", { name: "用分片恢复" }).waitFor();
  });
  await withPage("admin", async (page) => {
    await page.getByText("已确认放置 2/3 片").waitFor();
    await page.evaluate(() => { window.fixtureState.failNext = true; });
    await page.getByRole("alert").filter({ hasText: "读取失败，保留上次数据" }).waitFor({ timeout: 8000 });
    await page.getByText("已确认放置 2/3 片").waitFor();
    const width = await page.evaluate(() => document.documentElement.scrollWidth);
    assert.ok(width <= 390, `窄屏不横向溢出：${width}`);
  }, { width: 390, height: 844 });
});

// covers: R165
test("a read slower than the refresh interval still completes instead of reading forever", async () => {
  await withPage("slow", async (page) => {
    await page.getByText("已确认放置 2/3 片").waitFor({ timeout: 15_000 });
  });
});
