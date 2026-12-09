import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { createServer } from "node:http";
import { test } from "node:test";
import { chromium } from "playwright-core";

// R139 · D7「agent 提问」：四种题型的回答、拒答、倒计时与结束后的灰卡。Android 桥是受控假数据；
// 真实 IPC 和协议由 crates/nexus-cli/tests/ask_human.rs 覆盖。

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
  const q = (id, type, prompt, options, extra = {}) => ({
    id, node: "home-demo", agent: "ci-bot", type, prompt, options, reason: null,
    createdAt: now, deadline: now + 90_000, ...extra,
  });
  const state = {
    questions: fixture === "empty" || fixture === "slow" ? [] : [
      q("0000000a", "confirm", "继续部署到 staging 吗？", [], { reason: "发版前确认" }),
      q("0000000b", "single", "部署到哪里？", ["staging", "prod", "canary"]),
      q("0000000c", "multi", "要清理哪些缓存？", ["npm", "cargo", "pip"]),
      q("0000000d", "text", "提交说明写什么？", []),
      q("0000000e", "confirm", "要删除旧分支吗？", [], { agent: "cleanup-bot" }),
    ],
  };
  window.fixtureState = state;
  const handlers = {
    devices: () => ({ readAt: now, devices: [{ id: "l", name: "laptop-demo", online: true, isSelf: true, kind: null, rttMs: null, observedAt: now, role: "admin" }] }),
    question_list: () => {
      if (fixture === "denied") throw { code: "denied", message: "访问被拒绝：这台设备不是 home-demo 的审批设备" };
      return { questions: state.questions, unreachable: fixture === "empty" ? ["nas-demo"] : [], readAt: Date.now() };
    },
    question_answer: (r) => {
      const found = state.questions.find((x) => x.id === r.id && x.node === r.node);
      if (!found) throw { code: "invalid_state", message: "问题已经有结局" };
      state.questions = state.questions.filter((x) => x !== found);
      return { node: r.node, id: r.id, outcome: r.reply.kind === "decline" ? "declined" : "answered", declined: r.reply.kind === "decline" };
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
      const send = () => channel.port1.postMessage(JSON.stringify(reply));
      // 慢设备：每次读问题都比刷新间隔（3 秒）还久。
      if (fixture === "slow" && message.request.operation === "question_list") setTimeout(send, 4500);
      else send();
    };
    window.postMessage("nexus-management-port", location.origin, [channel.port2]);
  });
}

const answers = (page) => page.evaluate(() => window.calls.filter((c) => c.operation === "question_answer"));

// covers: R139
test("answers all four question types and declines one from the D7 page", async () => {
  await withPage("", "full", async (page) => {
    const nav = page.getByRole("navigation", { name: "管理导航" });
    await nav.getByRole("button", { name: "agent 提问" }).click();
    await page.getByRole("heading", { level: 1, name: "agent 提问" }).waitFor();
    assert.match(await page.locator(".page-heading").innerText(), /安全与凭据/);
    await page.getByText("agent 只能提问，不能代答", { exact: false }).waitFor();

    const cards = page.getByRole("region", { name: "等待回答的问题" });
    const confirm = cards.getByRole("article", { name: "ci-bot 的问题" }).filter({ hasText: "继续部署到 staging 吗？" });
    assert.match(await confirm.innerText(), /理由：发版前确认/);
    assert.match(await confirm.getByRole("timer").innerText(), /还剩 1 分 \d+ 秒，超时后 agent 收到 timeout/);
    await confirm.getByRole("button", { name: "是", exact: true }).click();

    const single = cards.getByRole("article").filter({ hasText: "部署到哪里？" });
    const submitSingle = single.getByRole("button", { name: "提交回答" });
    assert.equal(await submitSingle.isDisabled(), true, "没选时不能提交");
    await single.getByLabel("prod").check();
    await submitSingle.click();

    const multi = cards.getByRole("article").filter({ hasText: "要清理哪些缓存？" });
    assert.match(await multi.innerText(), /至少选 1 项，最多 3 项/);
    await multi.getByLabel("pip").check();
    await multi.getByLabel("npm").check();
    await multi.getByRole("button", { name: "提交回答" }).click();

    const text = cards.getByRole("article").filter({ hasText: "提交说明写什么？" });
    await text.getByLabel("回答内容").fill("修复登录超时");
    assert.match(await text.innerText(), /6 \/ 500/);
    assert.equal(await text.getByLabel("回答内容").getAttribute("maxlength"), "500");
    await text.getByRole("button", { name: "提交回答" }).click();

    const decline = cards.getByRole("article", { name: "cleanup-bot 的问题" });
    await decline.getByLabel("拒答说明（可不填）").fill("等我开完会");
    await decline.getByRole("button", { name: "拒答" }).click();

    await cards.getByText("现在没有等待回答的问题。").waitFor();
    const ended = page.getByRole("region", { name: "最近结束的问题" });
    assert.match(await ended.innerText(), /已回答：prod/);
    assert.match(await ended.innerText(), /已回答：npm、pip/);
    assert.match(await ended.innerText(), /已拒答：等我开完会/);

    const replies = (await answers(page)).map((c) => [c.id, c.reply]);
    assert.deepEqual(replies, [
      ["0000000a", { kind: "confirm", value: true }],
      ["0000000b", { kind: "single", index: 1 }],
      ["0000000c", { kind: "multi", indices: [0, 2] }],
      ["0000000d", { kind: "text", text: "修复登录超时" }],
      ["0000000e", { kind: "decline", note: "等我开完会" }],
    ]);
  });
});

// covers: R139
test("a question that disappears becomes a gray ended card; Android #questions opens the page", async () => {
  await withPage("#questions", "full", async (page) => {
    await page.getByRole("heading", { level: 1, name: "agent 提问" }).waitFor();
    const cards = page.getByRole("region", { name: "等待回答的问题" });
    await cards.getByText("要删除旧分支吗？").waitFor();
    // 在别处回答或超时：下次刷新时卡片移到「最近结束」，不再能操作。
    await page.evaluate(() => {
      window.fixtureState.questions = window.fixtureState.questions.filter((q) => q.id !== "0000000e");
    });
    const ended = page.getByRole("region", { name: "最近结束的问题" });
    await ended.getByText("要删除旧分支吗？").waitFor({ timeout: 8000 });
    assert.match(await ended.innerText(), /已结束：在别的审批设备上回答了，或提问的 agent 已撤销/);
    assert.equal(await ended.getByRole("button").count(), 0);
  });
});

// covers: R139
test("empty and permission states are explicit", async () => {
  await withPage("#questions", "empty", async (page) => {
    await page.getByText("现在没有等待回答的问题。").waitFor();
    assert.match(await page.getByRole("region", { name: "等待回答的问题" }).innerText(), /没能问到：nas-demo/);
  });
  await withPage("#questions", "denied", async (page) => {
    await page.getByRole("alert").filter({ hasText: "不是 home-demo 的审批设备" }).first().waitFor();
  });
});

// covers: R139
test("a read slower than the refresh interval still lands instead of staying on loading forever", async () => {
  await withPage("#questions", "slow", async (page) => {
    await page.getByText("现在没有等待回答的问题。").waitFor({ timeout: 12000 });
    assert.equal((await page.evaluate(() => window.calls.filter((c) => c.operation === "question_list"))).length, 1);
  });
});
