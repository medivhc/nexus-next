import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { createServer } from "node:http";
import { test } from "node:test";
import { chromium } from "playwright-core";

// R137、R138 ·「安全与凭据 → 签名审批」与 Vault 条目的“需本人签名释放”开关。Android 桥是受控假数据；
// 真实 IPC、验签和协议由 crates/nexus-cli/tests/signed_approval.rs 覆盖。

const origin = new URL("../dist/", import.meta.url);
const contentTypes = { ".html": "text/html", ".js": "text/javascript", ".css": "text/css" };

async function withPage(hash, fixture, run) {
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
    const page = await browser.newPage({ viewport: { width: 1280, height: 900 } });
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
    signers: fixture === "empty" ? [] : [
      { device: "phone-demo", kind: "strongbox", kindText: "Android Keystore · StrongBox", label: "Pixel 示例", enrolledAt: now },
      { device: "tablet-demo", kind: "software", kindText: "软件密钥（仅测试）", label: "", enrolledAt: now },
    ],
    allowSoftware: fixture !== "empty",
    entries: [
      { name: "openai_key", version: 3, updatedAt: now, devices: ["laptop-demo", "home-demo"], signedRelease: false, maxTtlMs: 0 },
      { name: "db_password", version: 1, updatedAt: now, devices: ["laptop-demo"], signedRelease: true, maxTtlMs: 600_000 },
    ],
  };
  window.fixtureState = state;
  const handlers = {
    devices: () => ({ readAt: now, devices: [{ id: "l", name: "laptop-demo", online: true, isSelf: true, kind: null, rttMs: null, observedAt: now, role: "admin" }] }),
    signer_status: () => ({ signers: state.signers, allowSoftware: state.allowSoftware }),
    signer_remove: (r) => {
      if (r.expected !== r.device) throw { code: "confirmation_required", message: "请输入设备名确认移除登记" };
      state.signers = state.signers.filter((s) => s.device !== r.device);
      return { signers: state.signers, allowSoftware: state.allowSoftware };
    },
    signed_approvals: () => ({
      unreachable: fixture === "empty" ? ["nas-demo"] : [],
      approvals: fixture === "empty" ? [] : [
        { id: "0000000a", node: "home-demo", agent: "ci-bot", via: "home-demo", capability: "vault.read", resource: "home-demo/vault/db_password",
          detail: "读取 Vault 条目 db_password（需本人签名释放）", reason: null, deadline: now + 40_000, signatureRequired: true, maxTtlMs: 600_000 },
        { id: "0000000b", node: "home-demo", agent: "ops-bot", via: "home-demo", capability: "term.exec", resource: "home-demo",
          detail: "uptime", reason: null, deadline: now + 40_000, signatureRequired: false, maxTtlMs: null },
      ],
    }),
    vault_overview: () => ({
      isAdmin: fixture !== "member",
      devices: [{ name: "laptop-demo", isSelf: true }, { name: "home-demo", isSelf: false }],
      entries: state.entries,
      agents: [],
      rotateNeeded: [],
      readAt: now,
    }),
    vault_audit: () => ({ readAt: now, records: [] }),
    vault_policy_set: (r) => {
      const entry = state.entries.find((e) => e.name === r.name);
      if (r.expected !== r.name) throw { code: "confirmation_required", message: "请输入条目名确认修改释放策略" };
      if (r.version !== entry.version) throw { code: "invalid_state", message: "Vault 条目已经变了，请刷新后重新操作" };
      entry.version += 1;
      entry.signedRelease = r.signed;
      entry.maxTtlMs = r.max_ttl_ms;
      return { name: entry.name, version: entry.version, updatedAt: now, devices: entry.devices, signedRelease: r.signed, maxTtlMs: r.max_ttl_ms };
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

const calls = (page, op) => page.evaluate((op) => window.calls.filter((c) => c.operation === op), op);

async function openPage(page, title) {
  const nav = page.getByRole("navigation", { name: "管理导航" });
  await nav.getByRole("button", { name: title }).click();
  await page.getByRole("heading", { level: 1, name: title }).waitFor();
}

// covers: R137
test("lists enrolled signers and signed tickets read-only, removing a signer needs the device name", async () => {
  await withPage("", "full", async (page) => {
    await openPage(page, "签名审批");
    assert.match(await page.locator(".page-heading").innerText(), /安全与凭据/);
    await page.getByText("只能在登记的手机上用指纹或面容放行", { exact: false }).waitFor();
    const signers = page.getByRole("region", { name: "签名审批设备" });
    await signers.getByText("Android Keystore · StrongBox").waitFor();
    await signers.getByText("软件密钥（仅测试）").waitFor();
    await signers.getByText("本机接受软件密钥登记（仅测试）", { exact: false }).waitFor();

    const tickets = page.getByRole("region", { name: "需本人签名的待审批单" });
    const card = tickets.getByRole("article", { name: "ci-bot 在 home-demo 上的签名审批单" });
    await card.waitFor();
    assert.match(await card.innerText(), /需本人签名/);
    assert.match(await card.innerText(), /只能在手机上放行/);
    assert.match(await card.innerText(), /限时放行最长 10 分钟/);
    assert.equal(await tickets.getByRole("article").count(), 1, "不需要签名的审批单不列在这里");
    assert.equal(await tickets.getByRole("button").count(), 0, "页面不能放行签名审批单");

    await signers.getByRole("button", { name: "移除 phone-demo 的签名审批登记" }).click();
    const confirm = page.getByRole("group", { name: "确认移除签名审批登记" });
    const go = confirm.getByRole("button", { name: "确认移除" });
    await confirm.getByLabel("请输入设备名").fill("phone");
    assert.equal(await go.isDisabled(), true);
    await confirm.getByLabel("请输入设备名").fill("phone-demo");
    await go.click();
    await signers.getByText("已移除 phone-demo 的签名审批登记", { exact: false }).waitFor();
    assert.deepEqual((await calls(page, "signer_remove")).map((c) => [c.device, c.expected]), [["phone-demo", "phone-demo"]]);
    // 页面没有登记、放行或打开软件密钥的操作。
    const ops = new Set((await page.evaluate(() => window.calls)).map((c) => c.operation));
    for (const bad of ["signer_enroll", "approval_decide_signed", "signer_allow_software", "approval_decide"]) assert.ok(!ops.has(bad), bad);
  });
});

// covers: R137
test("empty state explains enrollment needs a strong-biometric phone", async () => {
  await withPage("#signed-approval", "empty", async (page) => {
    await page.getByRole("heading", { level: 1, name: "签名审批" }).waitFor();
    await page.getByText("不支持强生物识别的手机不能登记", { exact: false }).waitFor();
    await page.getByText("没有待签名的审批单。").waitFor();
    await page.getByText("连不上：nas-demo", { exact: false }).waitFor();
  });
});

// covers: R138
test("vault entry signed-release toggle needs the entry name and sends the ttl cap", async () => {
  await withPage("", "full", async (page) => {
    await openPage(page, "Vault");
    const entries = page.getByRole("region", { name: "Vault 条目" });
    await entries.getByText("最长 10 分钟").waitFor();
    await entries.getByRole("button", { name: "修改 openai_key 的签名释放" }).click();
    const confirm = page.getByRole("group", { name: "确认修改签名释放" });
    assert.equal(await confirm.getByLabel("需本人签名释放").isChecked(), true);
    await confirm.getByLabel("限时放行上限").selectOption({ label: "最长 5 分钟" });
    assert.match(await confirm.innerText(), /拒绝、超时或验签失败时不输出秘密/);
    const go = confirm.getByRole("button", { name: "确认修改" });
    assert.equal(await go.isDisabled(), true);
    await confirm.getByLabel("请输入条目名").fill("openai_key");
    await go.click();
    await page.getByText("openai_key 已标为需本人签名释放", { exact: false }).waitFor();
    assert.deepEqual(
      (await calls(page, "vault_policy_set")).map((c) => [c.name, c.signed, c.max_ttl_ms, c.version, c.expected]),
      [["openai_key", true, 300_000, 3, "openai_key"]],
    );
  });
});

// covers: R138
test("member device sees the signed-release state read-only", async () => {
  await withPage("", "member", async (page) => {
    await openPage(page, "Vault");
    const entries = page.getByRole("region", { name: "Vault 条目" });
    await entries.getByText("最长 10 分钟").waitFor();
    assert.equal(await entries.getByRole("button", { name: /签名释放/ }).count(), 0);
  });
});
