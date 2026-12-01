import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { createServer } from "node:http";
import { test } from "node:test";
import { chromium } from "playwright-core";

const invitation = "nexus-enroll:browser-fixture-token";
const defaultProvider = "https://discovery.test";
const oneTimeProvider = "https://invite.test";

function guestRequest(id, name, state = "pending") {
  const now = Date.now();
  return {
    id, name, state, platform: "android", fingerprint: "fake-public-fingerprint",
    verification: "4821-7193", provider: oneTimeProvider, created_at: now,
    expires_at: state === "expired" ? now - 1 : now + 900_000,
  };
}

test("admins share invitations and verify applicants before approval, rejection, and revocation", async () => {
  const server = createServer(async (request, response) => {
    const path = new URL(request.url, "http://127.0.0.1").pathname;
    const file = path === "/" ? "index.html" : path.slice(1);
    if (!/^(index\.html|assets\/[0-9a-zA-Z_-]+\.(js|css))$/.test(file)) {
      response.writeHead(404).end();
      return;
    }
    try {
      const contents = await readFile(new URL(`../dist/${file}`, import.meta.url));
      const type = file.endsWith(".js") ? "text/javascript" : file.endsWith(".css") ? "text/css" : "text/html";
      response.writeHead(200, { "Content-Type": type }).end(contents);
    } catch {
      response.writeHead(404).end();
    }
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const url = `http://127.0.0.1:${server.address().port}`;
  let browser;
  try {
    browser = await chromium.launch({
      executablePath: process.env.CHROMIUM || "/usr/bin/chromium",
      headless: true,
      args: ["--no-sandbox"],
    });
    let provider = { url: null, source: "unconfigured" };
    let request;
    let providerOffline = false;
    const queue = [guestRequest("second", "second-phone"), guestRequest("expired", "expired-phone", "expired")];
    const decisions = [];
    const revocations = [];
    const configured = [];

    async function client(role) {
      const context = await browser.newContext({ viewport: { width: 390, height: 750 } });
      await context.grantPermissions(["clipboard-read", "clipboard-write"], { origin: url });
      const page = await context.newPage();
      await page.exposeFunction("testControl", (input) => {
        switch (input.operation) {
          case "devices":
            return { devices: [], readAt: Date.now() };
          case "enroll_provider":
            return provider;
          case "enroll_configure":
            assert.equal(role, "admin");
            configured.push(input.provider);
            provider = input.provider ? { url: input.provider, source: "custom" } : { url: null, source: "unconfigured" };
            return provider;
          case "enroll_status":
            return {
              joined: role === "admin" || request?.state === "approved",
              can_manage: role === "admin",
              request: role === "admin" ? null : request ?? null,
            };
          case "enroll_invite":
            assert.equal(role, "admin");
            assert.equal(input.provider, oneTimeProvider);
            assert.equal(input.ttl_ms, 900_000);
            return { invitation, provider: oneTimeProvider, expires_at: Date.now() + input.ttl_ms };
          case "enroll_request":
            assert.equal(role, "guest");
            assert.equal(input.invitation, invitation);
            request = guestRequest("first", input.name);
            queue.unshift(request);
            return { request };
          case "enroll_list":
            assert.equal(role, "admin");
            if (providerOffline) throw new Error("发现服务暂时不可用");
            return { requests: queue };
          case "enroll_decide": {
            assert.equal(role, "admin");
            decisions.push([input.id, input.approve]);
            const entry = queue.find((item) => item.id === input.id);
            assert.equal(entry.state, "pending");
            entry.state = input.approve ? "approved" : "rejected";
            return { request: entry };
          }
          case "enroll_revoke":
            assert.equal(role, "admin");
            revocations.push(input.name);
            assert.equal(request.state, "approved");
            request.state = "revoked";
            return { name: input.name };
          default:
            throw new Error("Unexpected test operation");
        }
      });
      await page.addInitScript(() => {
        window.addEventListener("DOMContentLoaded", () => {
          const channel = new MessageChannel();
          channel.port1.onmessage = async ({ data }) => {
            const envelope = JSON.parse(data);
            try {
              const reply = await window.testControl(envelope.request);
              channel.port1.postMessage(JSON.stringify({ id: envelope.id, ok: true, data: reply }));
            } catch (error) {
              channel.port1.postMessage(JSON.stringify({ id: envelope.id, ok: false, error: { message: error.message } }));
            }
          };
          window.postMessage("nexus-management-port", location.origin, [channel.port2]);
        });
      });
      await page.goto(url);
      await page.getByRole("button", { name: "设备入网" }).click();
      return page;
    }

    const admin = await client("admin");
    await admin.getByText("未配置发现服务", { exact: true }).waitFor();
    const create = admin.getByRole("button", { name: "创建邀请" });
    assert.equal(await create.isDisabled(), true);
    await admin.getByLabel("网络发现服务", { exact: true }).selectOption("official");
    await admin.getByRole("button", { name: "保存发现服务" }).click();
    await admin.getByText("已更新发现服务。网络身份和已授权设备保持原有配置。").waitFor();
    assert.deepEqual(configured, [null]);
    await admin.getByLabel("网络发现服务", { exact: true }).selectOption("custom");
    await admin.getByLabel("自建发现服务地址", { exact: true }).fill(defaultProvider);
    await admin.getByRole("button", { name: "保存发现服务" }).click();
    await admin.getByText(defaultProvider, { exact: true }).waitFor();
    assert.deepEqual(configured, [null, defaultProvider]);
    await admin.getByLabel("本次邀请的发现服务").selectOption("custom");
    await admin.getByLabel("本次邀请的自建地址").fill(oneTimeProvider);
    await create.click();
    await admin.getByRole("button", { name: "复制邀请链接" }).click();
    await admin.getByText("邀请链接已复制").waitFor();
    assert.equal(await admin.evaluate(() => navigator.clipboard.readText()), invitation);

    const guest = await client("guest");
    await guest.getByLabel("邀请链接", { exact: true }).fill(invitation);
    await guest.getByLabel("设备名称（可选）").fill("demo-phone");
    await guest.getByRole("button", { name: "提交入网申请" }).click();
    await guest.getByText("等待批准", { exact: true }).waitFor();
    await guest.getByText("4821-7193", { exact: true }).waitFor();
    assert.equal(await guest.getByLabel("邀请链接", { exact: true }).count(), 0);
    assert.equal(await guest.getByRole("region", { name: "管理入网申请" }).count(), 0);
    assert.equal(await guest.evaluate(() => localStorage.length + sessionStorage.length), 0);

    await admin.getByRole("button", { name: "刷新" }).click();
    const applicant = admin.getByRole("article", { name: "demo-phone" });
    await applicant.getByText("fake-public-fingerprint").waitFor();
    await applicant.getByRole("button", { name: "批准", exact: true }).click();
    const approve = applicant.getByRole("button", { name: "确认批准" });
    assert.equal(await approve.isDisabled(), true);
    assert.deepEqual(decisions, []);
    await applicant.getByRole("checkbox").check();
    await approve.click();
    await applicant.getByText("已批准", { exact: true }).waitFor();
    assert.deepEqual(decisions, [["first", true]]);
    // The applicant observes the admin decision through bounded automatic polling.
    await guest.getByText("本机已加入网络。").waitFor({ timeout: 12_000 });

    const expired = admin.getByRole("article", { name: "expired-phone" });
    await expired.getByText("已过期").waitFor();
    assert.equal(await expired.getByRole("button", { name: "批准" }).count(), 0);
    const second = admin.getByRole("article", { name: "second-phone" });
    await second.getByRole("button", { name: "拒绝", exact: true }).click();
    assert.deepEqual(decisions, [["first", true]]);
    await second.getByRole("button", { name: "确认拒绝" }).click();
    await second.getByText("已拒绝", { exact: true }).waitFor();

    await applicant.getByRole("button", { name: "撤销访问", exact: true }).click();
    assert.deepEqual(revocations, []);
    await applicant.getByRole("button", { name: "确认撤销访问" }).click();
    await applicant.getByText("已撤销", { exact: true }).waitFor();
    assert.deepEqual(revocations, ["demo-phone"]);
    await guest.getByRole("button", { name: "刷新" }).click();
    await guest.getByText("已撤销", { exact: true }).waitFor();

    providerOffline = true;
    await admin.getByRole("button", { name: "刷新" }).click();
    await admin.getByRole("alert").filter({ hasText: "发现服务暂时不可用" }).waitFor();
    assert.equal(await applicant.getByText("已撤销", { exact: true }).count(), 1);
  } finally {
    if (browser) await browser.close();
    await new Promise((resolve) => server.close(resolve));
  }
});
