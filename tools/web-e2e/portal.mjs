// 网页门户外框（R179）的浏览器端到端检查：真实 Chromium + 虚拟认证器 + 两台设备的常驻程序（laptop 是开发用锚点，home 只以它为中继）。
// F179-1 六步载入进度（限速下核心下载有字节与百分比）→ F179-2 中继连不上停在“连接中继”、原因与重试 →
// F179-3 手机分段标签 / 桌面左侧导航、各分区入口可达、设备卡片不编造测量 → 到期前提示 →
// F179-4 退出并清理（离开会话、注销转发程序、清空存储、回到登录）→ F179-5 访客分享页的载入进度。
//
// 用法：node portal.mjs --nexus <nexus 可执行文件> --dist <web/dist> [--chrome <路径>] [--page-port 8100] [--shots <截图目录>]
//
// covers: R179
import { chromium } from "playwright-core";
import { spawn, execFileSync } from "node:child_process";
import { mkdtempSync, mkdirSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { parseArgs } from "node:util";

const { values: opt } = parseArgs({
  options: {
    nexus: { type: "string" },
    dist: { type: "string" },
    chrome: { type: "string", default: "/usr/bin/google-chrome" },
    "page-port": { type: "string", default: "8100" },
    shots: { type: "string" },
  },
});
for (const k of ["nexus", "dist"]) if (!opt[k]) throw new Error(`缺少 --${k}`);

const root = mkdtempSync(join(tmpdir(), "nexus-web-portal-"));
const pageUrl = `http://localhost:${opt["page-port"]}`;
const children = [];
const t0 = Date.now();
const log = (...a) => console.log(`[${((Date.now() - t0) / 1000).toFixed(1)}s]`, ...a);

function background(cmd, args, env = {}) {
  const p = spawn(cmd, args, { env: { ...process.env, ...env }, stdio: ["ignore", "pipe", "pipe"] });
  let out = "";
  p.stdout.on("data", (d) => (out += d));
  p.stderr.on("data", (d) => (out += d));
  children.push(p);
  return { proc: p, output: () => out };
}

const dataDir = (n) => join(root, n, "data");
const nexusEnv = (node) => ({ ...process.env, NEXUS_AGENT_SOCKET: join(root, node, "agent.sock"), HOME: join(root, node) });
function nexus(node, args) {
  const out = execFileSync(opt.nexus, ["--data-dir", dataDir(node), ...args], { env: nexusEnv(node), encoding: "utf8" });
  return out.trim().startsWith("{") ? JSON.parse(out) : out;
}

async function waitFor(what, fn, ms = 15000) {
  const end = Date.now() + ms;
  for (;;) {
    try {
      const v = await fn();
      if (v) return v;
    } catch (e) {
      if (Date.now() > end) throw new Error(`${what}：${e.message}`);
    }
    if (Date.now() > end) throw new Error(`${what}：${ms} 毫秒内没有等到`);
    await new Promise((r) => setTimeout(r, 200));
  }
}

// 记下载入进度里每一步出现过的状态（页面每次重画都记一笔）。
const RECORD_BOOT = () => {
  window.__boot = [];
  new MutationObserver(() => {
    for (const li of document.querySelectorAll("#boot .boot-step")) {
      const rec = {
        step: li.dataset.step, state: li.dataset.state,
        right: li.querySelector(".boot-state")?.textContent || "",
        bytes: li.querySelector(".boot-bytes")?.textContent || "",
        detail: li.querySelector(".boot-detail")?.textContent || "",
        error: li.querySelector(".boot-error")?.textContent || "",
      };
      const last = window.__boot.findLast((r) => r.step === rec.step);
      if (!last || JSON.stringify(last) !== JSON.stringify(rec)) window.__boot.push(rec);
    }
  }).observe(document, { childList: true, subtree: true });
};

let browser;
const shots = [];
try {
  for (const n of ["laptop", "home"]) {
    mkdirSync(join(root, n), { recursive: true });
    const extra = n === "laptop" ? ["--anchor-dev", `127.0.0.1:${opt["page-port"]}`, "--page-dir", opt.dist] : ["--relay", pageUrl];
    background(opt.nexus, ["--data-dir", dataDir(n), "daemon", "--name", n, ...extra, "--no-discovery",
      "--agent-socket", join(root, n, "agent.sock")], { HOME: join(root, n), SHELL: "/bin/sh", PS1: "$ " });
  }
  await waitFor("锚点", () => fetch(pageUrl).then((r) => r.ok));
  await waitFor("常驻程序", () => nexus("laptop", ["status", "--json"]) && nexus("home", ["status", "--json"]));
  nexus("laptop", ["init", "--skip-recovery-check", "--name", "laptop", "--json"]);
  const { code } = nexus("home", ["join", "--json"]);
  nexus("laptop", ["device", "approve", code, "--name", "home", "--json"]);
  nexus("laptop", ["anchor", "set", pageUrl, "--json"]);
  log("网络就绪");

  browser = await chromium.launch({ executablePath: opt.chrome, args: ["--no-sandbox"] });
  const phoneOpts = { viewport: { width: 390, height: 844 }, deviceScaleFactor: 2, isMobile: true, hasTouch: true };
  const desktopOpts = { viewport: { width: 1440, height: 900 }, deviceScaleFactor: 2 };
  const shot = async (page, name) => {
    if (!opt.shots) return;
    mkdirSync(opt.shots, { recursive: true });
    const path = join(opt.shots, `${name}.png`);
    await page.screenshot({ path });
    shots.push(path);
  };
  async function newPage(contextOpts) {
    const context = await browser.newContext(contextOpts);
    const page = await context.newPage();
    page.on("console", (m) => { if (m.type() === "error") console.log("页面错误：", m.text()); });
    page.on("pageerror", (e) => console.log("页面异常：", e.message));
    await page.addInitScript(RECORD_BOOT);
    const cdp = await context.newCDPSession(page);
    await cdp.send("WebAuthn.enable");
    await cdp.send("WebAuthn.addVirtualAuthenticator", {
      options: { protocol: "ctap2", transport: "internal", hasResidentKey: true, hasUserVerification: true,
        isUserVerified: true, automaticPresenceSimulation: true },
    });
    return { context, page, cdp };
  }
  async function enrollIn(page, label) {
    const { url } = nexus("laptop", ["web", "enroll", "--label", label, "--grant", "term.session.*@**", "--grant", "node.info@**",
      "--grant", "approval.*@**", "--json"]);
    await page.goto(url);
    await page.click("#enroll-go");
    await page.waitForSelector(`text=已登记为 ${label}`, { timeout: 30000 });
  }
  const bootLog = (page) => page.evaluate(() => window.__boot);

  // ---- F179-1：手机视口，限速下打开页面 ----
  const phone = await newPage(phoneOpts);
  await enrollIn(phone.page, "phone");
  // 每秒约 1.5 MB：核心下载持续一两秒，能看到中间的字节与百分比。
  await phone.cdp.send("Network.enable");
  await phone.cdp.send("Network.emulateNetworkConditions", { offline: false, latency: 20, downloadThroughput: 1.5 * 1024 * 1024, uploadThroughput: -1 });
  await phone.page.goto(pageUrl);
  await phone.page.waitForSelector("#boot:not([hidden]) .boot-step[data-step='core'][data-state='running']", { timeout: 10000 });
  await waitFor("核心下载中出现百分比", async () => (await bootLog(phone.page)).some((r) => r.step === "core" && r.state === "running" && /^\d+%$/.test(r.right) && Number.parseInt(r.right) > 0 && Number.parseInt(r.right) < 100), 20000);
  await shot(phone.page, "phone-loading");
  await phone.page.waitForSelector("#login-go", { state: "visible", timeout: 30000 });
  await phone.cdp.send("Network.emulateNetworkConditions", { offline: false, latency: 0, downloadThroughput: -1, uploadThroughput: -1 });
  await shot(phone.page, "phone-login");
  await phone.page.tap("#login-go");
  await phone.page.waitForSelector("#device-list li", { timeout: 30000 });
  const log1 = await bootLog(phone.page);
  const core = log1.filter((r) => r.step === "core" && r.state === "running" && r.bytes.includes(" / "));
  if (!core.length || !/MB$/.test(core.at(-1).bytes)) throw new Error(`核心下载没有显示字节数：${JSON.stringify(log1.filter((r) => r.step === "core"))}`);
  const order = ["core", "prepare", "passkey", "relay", "login", "devices"];
  for (const id of order) {
    if (!log1.some((r) => r.step === id && r.state === "running")) throw new Error(`第 ${id} 步没有显示进行中`);
    if (!log1.some((r) => r.step === id && r.state === "done")) throw new Error(`第 ${id} 步没有完成`);
  }
  const relayRow = log1.find((r) => r.step === "relay" && r.detail);
  if (!relayRow || relayRow.detail !== `经 localhost:${opt["page-port"]}`) throw new Error(`连接中继没有显示经哪个锚点：${JSON.stringify(relayRow)}`);
  const elapsed = await phone.page.textContent("#boot .boot-elapsed");
  if (!/^已用 \d+\.\d 秒$/.test(elapsed)) throw new Error(`已用时间：${elapsed}`);
  log(`F179-1 六步进度：核心下载 ${core.at(-1).bytes}，${relayRow.detail}，${elapsed}`);

  // ---- F179-3（手机）：分段标签、设备卡片、各分区 ----
  const nav = phone.page.locator("#portal-nav");
  const navBox = await nav.boundingBox();
  const navDir = await nav.evaluate((e) => getComputedStyle(e).display);
  if (navDir !== "grid" || navBox.width < 340 || navBox.height > 60) throw new Error(`手机视口应为顶部分段标签：${navDir} ${JSON.stringify(navBox)}`);
  const labels = await nav.locator("[data-nav]").allTextContents();
  if (labels.join("|") !== "设备|收件箱|文件|本机硬件") throw new Error(`分区：${labels}`);
  const card = phone.page.locator("#device-list li.device-card", { has: phone.page.locator(".name", { hasText: /^home$/ }) });
  await waitFor("设备卡片状态", async () => (await card.getAttribute("data-status")) !== "pending", 15000);
  const cardText = await card.textContent();
  if (!cardText.includes("在线") || !cardText.includes("RTT 未测") || /\d+\s*ms/.test(cardText)) throw new Error(`设备卡片：${cardText}`);
  const pathText = await card.locator(".device-sub").textContent();
  if (!["直连", "经中继", "路径未知"].includes(pathText)) throw new Error(`路径：${pathText}`);
  for (const sel of [".open-terminal", ".open-diagnostics"]) if (!(await card.locator(sel).isVisible())) throw new Error(`卡片缺少 ${sel}`);
  const expiry = await phone.page.textContent("#expiry");
  if (!/^\d\d:\d\d 前有效$/.test(expiry)) throw new Error(`有效期：${expiry}`);
  if (!(await phone.page.isVisible("#logout"))) throw new Error("顶部条缺少「退出并清理」");
  const pageWidth = await phone.page.evaluate(() => document.documentElement.scrollWidth);
  if (pageWidth > 390) throw new Error(`手机页面被撑宽到 ${pageWidth}`);
  await shot(phone.page, "phone-home");
  for (const [id, sel] of [["inbox", "#panel-inbox"], ["files", "#panel-files"], ["hardware", "#hw-camera"]]) {
    await phone.page.tap(`[data-nav='${id}']`);
    await phone.page.waitForSelector(sel, { state: "visible" });
    if (await phone.page.isVisible("#device-list")) throw new Error(`切到 ${id} 后设备列表应隐藏`);
  }
  await shot(phone.page, "phone-hardware");
  await phone.page.tap("[data-nav='devices']");
  log(`F179-3 手机：分段标签、卡片（${pathText}、RTT 未测）、各分区可达`);

  // 收件箱待办数：agent 命中 ask 时标出 1。
  const { credential } = nexus("laptop", ["agent", "issue", "--label", "ci", "--ttl", "1h", "--ask", "term.exec@home", "--json"]);
  const agent = spawn(opt.nexus, ["--data-dir", dataDir("laptop"), "exec", "home", "--", "echo", "hi"],
    { env: { ...nexusEnv("laptop"), NEXUS_AGENT: credential }, stdio: "ignore" });
  children.push(agent);
  await phone.page.waitForSelector("[data-nav='inbox'] .nav-badge:not([hidden]):has-text('1')", { timeout: 20000 });
  await phone.page.waitForSelector("#inbox-summary:not([hidden])");
  await shot(phone.page, "phone-home-badge");
  await phone.page.tap("#inbox-summary .link-button");
  await phone.page.locator("#approval-list .approval").getByRole("button", { name: "拒绝", exact: true }).tap();
  await phone.page.waitForSelector("[data-nav='inbox'] .nav-badge", { state: "hidden", timeout: 15000 });
  await phone.page.tap("[data-nav='devices']");
  log("收件箱待办数：出现 1、处理后消失");

  // 先进终端：F179-4 要验证退出时离开会话。
  await card.locator(".open-terminal").tap();
  await phone.page.tap(".term-picker #term-open", { timeout: 20000 });
  const sessionsOf = () => nexus("home", ["session", "ls", "home", "--json"]).sessions || [];
  await waitFor("终端连上", () => sessionsOf().find((s) => s.name === "main")?.clients === 1, 20000);

  // ---- F179-5：访客分享页的载入进度（另一个浏览器，没有登录） ----
  const share = nexus("home", ["share", "create", "--terminal", "main", "--ttl", "1h", "--json"]);
  const guest = await newPage(desktopOpts);
  await guest.page.goto(share.url);
  await guest.page.waitForSelector("#share-body .share-xterm .xterm-rows", { timeout: 30000 });
  // The xterm DOM is created before watch_terminal attaches asynchronously.
  // Prove the guest really attached (and received output), otherwise clients===1
  // below can be satisfied by the phone before the guest's late attach.
  await guest.page.waitForSelector("#share-body .share-term-state:has-text('已连接（只读）')", { timeout: 20000 });
  await waitFor("访客已作为第二个客户端附着", () => sessionsOf().find((s) => s.name === "main")?.clients === 2, 20000);
  // A connected label can follow an empty Restore. Prove the attached guest
  // receives fresh terminal output from the phone, not merely a pre-created DOM.
  await phone.page.locator("#xterm .xterm-helper-textarea").focus();
  await phone.page.keyboard.type("echo portal-guest-ready-$((19+23))\n");
  await waitFor("手机和访客都收到新终端输出", async () => {
    const [phoneRows, guestRows] = await Promise.all([
      phone.page.$eval("#xterm .xterm-rows", (e) => e.innerText),
      guest.page.$eval("#share-body .share-xterm .xterm-rows", (e) => e.innerText),
    ]);
    return phoneRows.includes("portal-guest-ready-42") && guestRows.includes("portal-guest-ready-42");
  }, 20000);
  await waitFor("新输出后仍有两个客户端", () => sessionsOf().find((s) => s.name === "main")?.clients === 2, 20000);
  const g = await bootLog(guest.page);
  for (const id of ["core", "prepare", "relay", "open"]) {
    if (!g.some((r) => r.step === id && r.state === "done")) throw new Error(`访客进度缺少 ${id}：${JSON.stringify(g)}`);
  }
  if (g.some((r) => ["passkey", "login", "devices"].includes(r.step))) throw new Error("访客分享不应有通行密钥/登录设备步骤");
  log("F179-5 访客分享：核心下载 → 准备本机 → 连接中继 → 打开分享；实际附着，手机和访客收到同一新输出（2 个客户端）");
  // 访客离开页面（只读查看主动离开），之后终端上只剩手机这一个客户端。
  await guest.page.goto("about:blank");
  await guest.context.close();
  await waitFor("访客离开", () => sessionsOf().find((s) => s.name === "main")?.clients === 1, 20000);
  // A count of one does not identify the remaining client. Exercise the phone
  // itself before measuring logout; its computed marker cannot match input echo.
  await phone.page.locator("#xterm .xterm-helper-textarea").focus();
  await phone.page.keyboard.type("echo portal-logout-ready-$((37+5))\n");
  await waitFor("访客离开后手机仍可收发终端", async () =>
    (await phone.page.$eval("#xterm .xterm-rows", (e) => e.innerText)).includes("portal-logout-ready-42"), 20000);
  await waitFor("退出前只剩手机客户端", () => sessionsOf().find((s) => s.name === "main")?.clients === 1, 20000);
  log("访客已离开，手机仍可收发终端（1 个客户端）");

  // ---- F179-4：退出并清理 ----
  await phone.page.evaluate(async () => {
    localStorage.setItem("left", "1");
    sessionStorage.setItem("left", "1");
    document.cookie = "left=1; path=/";
    await new Promise((ok) => { const r = indexedDB.open("left-db"); r.onsuccess = () => { r.result.close(); ok(); }; r.onerror = ok; });
    await (await caches.open("left-cache")).put("/x", new Response("x"));
    await navigator.serviceWorker.register("sw.js", { scope: "./" });
    await navigator.serviceWorker.ready;
  });
  const before = await phone.page.evaluate(async () => (await navigator.serviceWorker.getRegistrations()).length);
  if (before < 1) throw new Error("测试前提：应当有一个转发程序");
  const loggedOutAt = Date.now();
  await phone.page.tap("#logout");
  await phone.page.waitForSelector("#login-go", { state: "visible", timeout: 15000 });
  // 主动离开：远早于设备 15 秒没心跳判定断开。
  await waitFor("退出后离开终端会话", () => sessionsOf().find((s) => s.name === "main")?.clients === 0, 20000);
  const leftMs = Date.now() - loggedOutAt;
  if (leftMs > 8000) throw new Error(`退出 ${leftMs} 毫秒后才离开会话：不是主动离开`);
  const stored = await phone.page.evaluate(async () => ({
    local: localStorage.length, session: sessionStorage.length, cookies: document.cookie,
    idb: (await indexedDB.databases()).length, caches: (await caches.keys()).length,
    workers: (await navigator.serviceWorker.getRegistrations()).length,
  }));
  if (Object.values(stored).some((v) => v)) throw new Error(`退出后浏览器里还有：${JSON.stringify(stored)}`);
  if ((await phone.page.textContent("#who")) !== "" || await phone.page.isVisible("#logout")) throw new Error("退出后顶部条仍显示登录信息");
  if (await phone.page.isVisible("#device-list li")) throw new Error("退出后不应看到设备");
  log(`F179-4 退出并清理：${leftMs} 毫秒内离开会话、注销转发程序、清空存储、回到登录`);

  // 退出后可以重新登录。
  await phone.page.tap("#login-go");
  await phone.page.waitForSelector("#device-list li", { timeout: 30000 });
  // 到期前 5 分钟提示：把页面里的 Date.now 拨到到期前 4 分钟（登录最长 12 小时，等不了；只拨页面时钟）。
  await phone.page.evaluate(() => {
    const m = /^(\d\d):(\d\d)/.exec(document.querySelector("#expiry").textContent);
    const real = Date.now.bind(Date);
    const target = new Date(real());
    target.setHours(Number(m[1]), Number(m[2]), 0, 0);
    if (target.getTime() < real()) target.setDate(target.getDate() + 1);
    const skew = target.getTime() - 4 * 60 * 1000 - real();
    Date.now = () => real() + skew;
  });
  await phone.page.waitForSelector("#expiry-warn:not([hidden])", { timeout: 20000 });
  const warn = await phone.page.textContent("#expiry-warn");
  if (!/登录还有 [45] 分钟到期/.test(warn)) throw new Error(`到期提示：${warn}`);
  await shot(phone.page, "phone-expiry-warn");
  log(`到期前提示：${warn}`);
  await phone.context.close();

  // ---- F179-2：中继连不上，停在“连接中继”，重试后继续（桌面视口） ----
  const desk = await newPage(desktopOpts);
  await enrollIn(desk.page, "desk");
  let blockRelay = true;
  await desk.page.routeWebSocket(/.*/, (ws) => {
    if (blockRelay) ws.close({ code: 1011, reason: "blocked by test" });
    else ws.connectToServer();
  });
  await desk.page.goto(pageUrl);
  await desk.page.click("#login-go", { timeout: 30000 });
  const failed = desk.page.locator("#boot .boot-step[data-step='relay'][data-state='failed']");
  await failed.waitFor({ timeout: 40000 });
  const reason = await failed.locator(".boot-error").textContent();
  if (!reason.includes("连接中继超时（15 秒）")) throw new Error(`失败原因：${reason}`);
  for (const id of ["login", "devices"]) {
    if ((await desk.page.getAttribute(`#boot .boot-step[data-step='${id}']`, "data-state")) !== "pending") throw new Error(`${id} 应停在等待`);
  }
  await shot(desk.page, "desktop-relay-failed");
  blockRelay = false;
  await failed.locator(".boot-retry").click();
  await desk.page.waitForSelector("#device-list li", { timeout: 30000 });
  log(`F179-2 中继连不上：停在连接中继（${reason.trim()}），重试后登录成功`);

  // ---- F179-3（桌面）：左侧导航 ----
  const dnav = desk.page.locator("#portal-nav");
  const dBox = await dnav.boundingBox();
  if (dBox.x > 2 || dBox.width > 260 || dBox.height < 600) throw new Error(`桌面应为左侧导航：${JSON.stringify(dBox)}`);
  const listBox = await desk.page.locator("#device-list").boundingBox();
  if (listBox.x < dBox.x + dBox.width) throw new Error("设备列表应在导航右侧");
  if (!(await desk.page.isVisible("#path-badge"))) throw new Error("桌面顶部条应显示经锚点路径");
  await waitFor("桌面卡片状态", async () => (await desk.page.getAttribute("#device-list li.device-card", "data-status")) !== "pending");
  await shot(desk.page, "desktop-home");
  for (const id of ["inbox", "files", "hardware"]) {
    await desk.page.click(`[data-nav='${id}']`);
    await desk.page.waitForSelector(`#panel-${id}`, { state: "visible" });
  }
  await shot(desk.page, "desktop-hardware");
  log("F179-3 桌面：左侧导航、各分区可达");
  await desk.context.close();

  console.log(JSON.stringify({ result: "通过", shots }));
} catch (e) {
  console.error("失败：", e.message);
  process.exitCode = 1;
} finally {
  if (browser) await browser.close();
  for (const c of children) c.kill("SIGTERM");
}
