import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { createServer } from "node:http";
import { test } from "node:test";
import { chromium } from "playwright-core";

// R140 · 收件箱（D7「安全与凭据 → 收件箱」、Android「安全」标签与通知落点）。Android 桥是受控假数据；
// 真实 IPC、协议与审计由 crates/nexus-cli/tests/agent_inbox.rs 覆盖。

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
  const state = fixture === "empty" || fixture === "slow"
    ? { approvals: [], questions: [], sessions: [], recent: [], notApprover: [], unreachable: ["nas-demo"], outdated: [] }
    : {
        approvals: [
          { id: "0000000a", node: "home-demo", agent: "ci-bot", via: "home-demo", capability: "term.exec", resource: "home-demo",
            detail: "cargo publish", reason: "发版", createdAt: now, deadline: now + 40_000 },
          { id: "0000000b", node: "home-demo", agent: "ci-bot", via: "home-demo", capability: "term.exec", resource: "home-demo",
            detail: "rm -rf build", reason: null, createdAt: now, deadline: now + 60_000 },
        ],
        questions: [
          { id: "0000000c", node: "home-demo", agent: "ci-bot", type: "single", prompt: "部署到哪里？", options: ["staging", "prod"],
            reason: null, createdAt: now, deadline: now + 90_000 },
        ],
        sessions: [{ node: "home-demo", name: "deploy-7", agent: "ci-bot", clients: 1, cols: 100, rows: 30, createdAt: now - 60_000 }],
        recent: [
          { kind: "approval", id: "00000001", node: "home-demo", agent: "ci-bot", summary: "git push", outcome: "approved_once", at: now - 5_000 },
          { kind: "question", id: "00000002", node: "home-demo", agent: "ci-bot", summary: "继续吗？", outcome: "answered", at: now - 9_000 },
          { kind: "approval", id: "00000003", node: "home-demo", agent: "ops-bot", summary: "reboot", outcome: "approval_timeout", at: now - 20_000 },
        ],
        notApprover: ["nas-demo"],
        unreachable: [],
        outdated: ["old-pi"],
      };
  window.fixtureState = state;
  let reads = 0;
  const handlers = {
    devices: () => ({ readAt: now, devices: [{ id: "l", name: "phone-demo", online: true, isSelf: true, kind: null, rttMs: null, observedAt: now, role: "member" }] }),
    inbox_list: () => ({ ...state, readAt: Date.now() }),
    inbox_decide: (r) => {
      const found = state.approvals.find((a) => a.id === r.id && a.node === r.node);
      if (!found) throw { code: "invalid_state", message: "审批单已经有结局" };
      state.approvals = state.approvals.filter((a) => a !== found);
      const outcome = r.decision.kind === "once" ? "approved_once" : r.decision.kind === "ttl" ? "approved_ttl" : "denied_by_user";
      state.recent = [{ kind: "approval", id: r.id, node: r.node, agent: found.agent, summary: found.detail, outcome, at: Date.now() }, ...state.recent];
      return { node: r.node, id: r.id, outcome, until: null };
    },
    question_answer: (r) => {
      state.questions = state.questions.filter((q) => q.id !== r.id);
      return { node: r.node, id: r.id, outcome: "answered", declined: false };
    },
    terminal_watch: (r) => ({ handle: "a".repeat(32), device: r.device, session: r.session, readOnly: true }),
    terminal_open: (r) => ({ handle: "b".repeat(32), device: r.device, session: r.session }),
    terminal_read: () => {
      reads += 1;
      return { data: reads === 1 ? btoa("building crate...\r\n") : "", end: null };
    },
    terminal_close: () => ({ ok: true }),
    terminal_resize: () => ({ ok: true }),
    terminal_input: () => ({ ok: true }),
    session_kill: (r) => {
      state.sessions = state.sessions.filter((s) => !(s.node === r.device && s.name === r.session));
      return { ok: true };
    },
  };
  window.addEventListener("DOMContentLoaded", () => {
    const channel = new MessageChannel();
    channel.port1.onmessage = ({ data }) => {
      const message = JSON.parse(data);
      window.calls.push(message.request);
      const handler = handlers[message.request.operation];
      const reply = { id: message.id, ok: true };
      const send = () => channel.port1.postMessage(JSON.stringify(reply));
      try {
        if (!handler) throw { code: "unsupported", message: `测试后端未提供 ${message.request.operation}` };
        reply.data = handler(message.request);
      } catch (error) {
        reply.ok = false;
        reply.error = error;
      }
      // 长轮询的读：没有数据时稍等再回，免得页面空转。
      if (message.request.operation === "terminal_read" && !reply.data?.data) setTimeout(send, 300);
      // 慢设备：每次读收件箱都比刷新间隔（5 秒）还久。
      else if (fixture === "slow" && message.request.operation === "inbox_list") setTimeout(send, 6500);
      else send();
    };
    window.postMessage("nexus-management-port", location.origin, [channel.port2]);
  });
}

const calls = (page, operation) => page.evaluate((op) => window.calls.filter((c) => c.operation === op), operation);

// covers: R140
test("desktop D7 inbox shows pending items, decides, answers and lists recent outcomes", async () => {
  await withPage("", "full", async (page) => {
    const nav = page.getByRole("navigation", { name: "管理导航" });
    await nav.getByRole("button", { name: "收件箱" }).click();
    await page.getByRole("heading", { level: 1, name: "收件箱" }).waitFor();
    assert.match(await page.locator(".page-heading").innerText(), /安全与凭据/);
    await page.getByText("回答只是数据，不构成授权", { exact: false }).waitFor();
    // 只显示本机有权看到的内容，并说明原因。
    assert.match(await page.locator(".inbox-scope").innerText(), /本机不是 nas-demo 的审批设备/);
    await page.getByText("old-pi 的 Nexus 版本较旧", { exact: false }).waitFor();

    const pending = page.getByRole("region", { name: "待审批" });
    assert.match(await pending.getByRole("heading").innerText(), /待审批（2）/);
    const first = pending.getByRole("article").filter({ hasText: "cargo publish" });
    assert.match(await first.innerText(), /理由：发版/);
    assert.match(await first.getByRole("timer").innerText(), /还剩 \d+ 秒，超时按拒绝/);
    await first.getByRole("button", { name: "放行一次" }).click();

    const second = pending.getByRole("article").filter({ hasText: "rm -rf build" });
    await second.getByRole("button", { name: "拒绝…" }).click();
    await second.getByLabel("拒绝说明（可不填，会告诉 agent）").fill("先跑测试");
    await second.getByRole("button", { name: "确认拒绝" }).click();
    await pending.getByText("没有等待裁决的审批单。").waitFor();
    assert.deepEqual((await calls(page, "inbox_decide")).map((c) => [c.id, c.decision]), [
      ["0000000a", { kind: "once" }],
      ["0000000b", { kind: "deny", note: "先跑测试" }],
    ]);

    const questions = page.getByRole("region", { name: "待回答的问题" });
    const q = questions.getByRole("article").filter({ hasText: "部署到哪里？" });
    await q.getByLabel("prod").check();
    await q.getByRole("button", { name: "提交回答" }).click();
    await questions.getByText("没有等待回答的问题。").waitFor();
    assert.deepEqual((await calls(page, "question_answer")).map((c) => c.reply), [{ kind: "single", index: 1 }]);

    const recent = page.getByRole("region", { name: "最近的裁决" });
    await recent.getByText("拒绝", { exact: true }).waitFor({ timeout: 8000 });
    const text = await recent.innerText();
    assert.match(text, /单次放行/);
    assert.match(text, /问题：继续吗？/);
    assert.match(text, /已回答/);
    assert.match(text, /超时（按拒绝）/);
  });
});

// covers: R140
test("agent sessions can be watched read-only, entered, or ended with confirmation", async () => {
  await withPage("#inbox", "full", async (page) => {
    await page.getByRole("heading", { level: 1, name: "收件箱" }).waitFor();
    const sessions = page.getByRole("region", { name: "agent 的终端会话" });
    assert.match(await sessions.innerText(), /home-demo \/ deploy-7/);
    assert.match(await sessions.innerText(), /agent ci-bot · 1 个客户端 · 100×30/);

    await sessions.getByRole("button", { name: "只读查看 home-demo/deploy-7" }).click();
    const watch = sessions.getByRole("group", { name: "只读查看 home-demo/deploy-7 的输出" });
    await watch.getByText("正在查看").waitFor();
    await page.waitForFunction(() => window.calls.some((c) => c.operation === "terminal_read"));
    await watch.locator(".terminal-host").click();
    await page.keyboard.type("rm -rf /");
    await page.keyboard.press("Enter");
    await page.waitForTimeout(400);
    assert.equal((await calls(page, "terminal_input")).length, 0, "只读查看不发送按键");
    assert.equal((await calls(page, "terminal_resize")).length, 0, "只读查看不改变尺寸");
    assert.deepEqual((await calls(page, "terminal_watch")).map((c) => [c.device, c.session]), [["home-demo", "deploy-7"]]);
    await sessions.getByRole("button", { name: "停止查看 home-demo/deploy-7" }).click();
    await page.waitForFunction(() => window.calls.some((c) => c.operation === "terminal_close"));

    // 进入终端：附着已有会话，不新建。
    await sessions.getByRole("button", { name: "进入终端 home-demo/deploy-7" }).click();
    await sessions.getByRole("region", { name: "终端" }).getByText("已附着").waitFor();
    const open = (await calls(page, "terminal_open")).at(-1);
    assert.deepEqual([open.device, open.session, open.create], ["home-demo", "deploy-7", false]);
    await sessions.getByRole("button", { name: "断开（会话继续运行）" }).click();

    await sessions.getByRole("button", { name: "结束会话 home-demo/deploy-7" }).click();
    await sessions.getByText("记入目标设备的审计", { exact: false }).waitFor();
    await sessions.getByRole("button", { name: "确认结束会话 home-demo/deploy-7" }).click();
    await sessions.getByText("没有 agent 建立的终端会话。").waitFor();
    assert.deepEqual((await calls(page, "session_kill")).map((c) => [c.device, c.session]), [["home-demo", "deploy-7"]]);
  });
});

// covers: R140
test("empty state, Android notification landing and the security tab entry", async () => {
  await withPage("#inbox", "empty", async (page) => {
    await page.getByText("现在没有待办", { exact: false }).waitFor();
    assert.match(await page.locator(".metadata").first().innerText(), /没能问到：nas-demo/);
  });
  // 通知点进来：#mobile-inbox 只有收件箱与 agent 提问两个页面。
  await withPage("#mobile-inbox", "full", async (page) => {
    await page.getByRole("heading", { level: 1, name: "收件箱" }).waitFor();
    const pane = page.getByRole("navigation", { name: "本栏功能" });
    assert.deepEqual(await pane.getByRole("button").allInnerTexts(), ["收件箱", "agent 提问"]);
    await page.getByRole("region", { name: "待审批" }).getByText("cargo publish").waitFor();
  }, { width: 412, height: 915 });
  // Android「安全」标签里也能进收件箱。
  await withPage("#mobile-security", "full", async (page) => {
    const pane = page.getByRole("navigation", { name: "本栏功能" });
    await pane.getByRole("button", { name: "收件箱" }).click();
    await page.getByRole("heading", { level: 1, name: "收件箱" }).waitFor();
  }, { width: 412, height: 915 });
});

// covers: R140
test("a read slower than the refresh interval still lands instead of being discarded forever", async () => {
  await withPage("#inbox", "slow", async (page) => {
    await page.getByText("现在没有待办", { exact: false }).waitFor({ timeout: 15000 });
    // 读完才定下一次刷新：第一次读还没回来时不会再发第二次。
    assert.equal((await calls(page, "inbox_list")).length, 1);
  });
});
