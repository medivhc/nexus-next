// 网页通行密钥签名审批（R172）的浏览器端到端检查：真实的 Chromium（手机视口、触屏）+ 虚拟认证器 + 两台设备的常驻程序。
// 路径：通行密钥登录 → 收件箱「签名审批设备」→ 认证器不做用户验证（UV=0）时登记被 home 拒绝并说明 → 带 UV 登记 →
// agent 命中需签名的单子 → UV=0 的签名被 home 拒绝（单子保持等待、记审计）→ 签名放行一次 → 签名放行 10 分钟 →
// 拒绝不需签名 → 移除登记。验签全在 home 的常驻程序上。
// 与 run.mjs 相同的布置：laptop 是开发用的锚点（同一端口上提供页面和中继），home 只以它为中继。
//
// 用法：node signed.mjs --nexus <nexus 可执行文件> --dist <web/dist> [--chrome <路径>] [--page-port 8090] [--shots <截图目录>]
//
// covers: R172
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
    "page-port": { type: "string", default: "8090" },
    shots: { type: "string" },
  },
});
for (const k of ["nexus", "dist"]) if (!opt[k]) throw new Error(`缺少 --${k}`);

const root = mkdtempSync(join(tmpdir(), "nexus-web-signed-"));
const pageUrl = `http://localhost:${opt["page-port"]}`;
const children = [];
const t0 = Date.now();
const log = (...a) => console.log(`[${((Date.now() - t0) / 1000).toFixed(1)}s]`, ...a);

function background(cmd, args, env = {}, stdin = "ignore") {
  const p = spawn(cmd, args, { env: { ...process.env, ...env }, stdio: [stdin, "pipe", "pipe"] });
  let out = "";
  p.stdout.on("data", (d) => (out += d));
  p.stderr.on("data", (d) => (out += d));
  children.push(p);
  return { proc: p, output: () => out };
}

const dataDir = (n) => join(root, n, "data");
const nexusEnv = (node) => ({ ...process.env, NEXUS_AGENT_SOCKET: join(root, node, "agent.sock"), HOME: join(root, node) });
function nexus(node, args, input) {
  const out = execFileSync(opt.nexus, ["--data-dir", dataDir(node), ...args], { env: nexusEnv(node), encoding: "utf8", input });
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

let browser;
let shot = async () => {};
try {
  const daemonArgs = {
    laptop: ["--anchor-dev", `127.0.0.1:${opt["page-port"]}`, "--page-dir", opt.dist],
    home: ["--relay", pageUrl],
  };
  for (const n of ["laptop", "home"]) {
    mkdirSync(join(root, n), { recursive: true });
    background(opt.nexus, ["--data-dir", dataDir(n), "daemon", "--name", n, ...daemonArgs[n], "--no-discovery",
      "--agent-socket", join(root, n, "agent.sock")], { HOME: join(root, n), SHELL: "/bin/sh", PS1: "$ " });
  }
  await waitFor("锚点", () => fetch(pageUrl).then((r) => r.ok));
  await waitFor("常驻程序", () => nexus("laptop", ["status", "--json"]) && nexus("home", ["status", "--json"]));
  nexus("laptop", ["init", "--skip-recovery-check", "--name", "laptop", "--json"]);
  const { code } = nexus("home", ["join", "--json"]);
  nexus("laptop", ["device", "approve", code, "--name", "home", "--json"]);
  nexus("laptop", ["anchor", "set", pageUrl, "--json"]);
  nexus("home", ["approval", "timeout", "5m", "--json"]);
  const { credential } = nexus("laptop", ["agent", "issue", "--label", "ci", "--ttl", "1h", "--sign", "term.exec@home", "--json"]);
  log("网络就绪");

  browser = await chromium.launch({ executablePath: opt.chrome, args: ["--no-sandbox"] });
  const context = await browser.newContext({ viewport: { width: 390, height: 844 }, deviceScaleFactor: 3, isMobile: true, hasTouch: true });
  const page = await context.newPage();
  page.on("console", (m) => { if (m.type() === "error") console.log("页面错误：", m.text()); });
  page.on("pageerror", (e) => console.log("页面异常：", e.message));
  if (opt.shots) {
    mkdirSync(opt.shots, { recursive: true });
    shot = (name) => page.screenshot({ path: join(opt.shots, `${name}.png`), fullPage: true });
  }
  const cdp = await context.newCDPSession(page);
  await cdp.send("WebAuthn.enable");
  const { authenticatorId } = await cdp.send("WebAuthn.addVirtualAuthenticator", {
    options: { protocol: "ctap2", transport: "internal", hasResidentKey: true, hasUserVerification: true,
      isUserVerified: true, automaticPresenceSimulation: true },
  });
  // 让认证器的回应不带 UV 位（模拟不做用户验证的浏览器/认证器）：页面照常提交，由 home 拒绝。
  const badUv = (on) => cdp.send("WebAuthn.setResponseOverrideBits", { authenticatorId, isBadUV: on });

  const { url } = nexus("laptop", ["web", "enroll", "--label", "phone", "--grant", "approval.*@**", "--grant", "node.info@**", "--json"]);
  await page.goto(url);
  await page.click("#enroll-go");
  await page.waitForSelector("text=已登记为 phone", { timeout: 20000 });
  await page.goto(pageUrl);
  await page.click("#login-go");
  await page.waitForSelector("#device-list li", { timeout: 20000 });
  log("通行密钥登录");

  await page.tap("[data-nav='inbox']");
  const inbox = page.locator("#inbox");
  const banner = inbox.locator(".signer-banner");
  const row = inbox.locator("#signer-list .signer-row[data-node='home']");
  await row.locator(".signer-pill", { hasText: "未登记" }).waitFor({ timeout: 20000 });
  await shot("1-signer-not-enrolled");

  // 认证器没做用户验证：home 拒绝登记，页面说明不支持用户验证。
  await badUv(true);
  await row.getByRole("button", { name: "登记 home 的签名审批设备" }).tap();
  await row.locator(".signer-pill", { hasText: "不支持用户验证" }).waitFor({ timeout: 20000 });
  if (!(await row.textContent()).includes("Face ID")) throw new Error("应当说明需要用户验证");
  if ((await banner.getAttribute("data-state")) !== "fail") throw new Error("横幅应当是验签未通过");
  if ((nexus("home", ["approval", "signer", "ls", "--json"]).signers || []).length) throw new Error("UV=0 不应登记");
  await shot("2-signer-uv-unsupported");
  log("UV=0 登记被拒并说明");

  await badUv(false);
  await row.getByRole("button", { name: "登记 home 的签名审批设备" }).tap();
  await row.locator(".signer-pill", { hasText: "已登记" }).waitFor({ timeout: 20000 });
  const signers = nexus("home", ["approval", "signer", "ls", "--json"]).signers;
  if (signers.length !== 1 || signers[0].device !== "phone" || signers[0].kind !== "passkey") throw new Error(`home 的签名设备：${JSON.stringify(signers)}`);
  await shot("3-signer-enrolled");
  log("登记：home 的签名设备列表出现 phone（passkey）");

  const runAgent = (marker) => {
    const p = spawn(opt.nexus, ["--data-dir", dataDir("laptop"), "exec", "home", "--reason", "发版", "--", "echo", marker], {
      env: { ...nexusEnv("laptop"), NEXUS_AGENT: credential }, stdio: ["ignore", "pipe", "ignore"],
    });
    children.push(p);
    const st = { stdout: "", closed: false, proc: p };
    p.stdout.setEncoding("utf8");
    p.stdout.on("data", (c) => { st.stdout += c; });
    p.once("close", () => { st.closed = true; });
    return st;
  };
  const decideEvents = (outcome, reason) => nexus("home", ["audit", "--json"]).events
    .filter((e) => e.capability === "approval.decide" && e.outcome === outcome && (!reason || e.reason === reason));

  // 需签名的单子：UV=0 的签名被拒、单子保持等待；带 UV 的签名放行一次。
  const a1 = runAgent("signed-once");
  const t1 = inbox.locator("#approval-list .approval").filter({ hasText: "echo signed-once" });
  await t1.waitFor({ timeout: 15000 });
  for (const name of ["签名放行一次", "签名放行 10 分钟", "拒绝"]) {
    if (!(await t1.getByRole("button", { name, exact: true }).isVisible())) throw new Error(`缺少按钮 ${name}`);
  }
  await shot("4-signed-ticket");
  await badUv(true);
  await t1.getByRole("button", { name: "签名放行一次", exact: true }).tap();
  await waitFor("UV=0 被拒", async () => (await banner.getAttribute("data-state")) === "fail", 20000);
  if (!(await banner.textContent()).includes("用户验证")) throw new Error(`横幅应说明用户验证：${await banner.textContent()}`);
  if (!(await t1.isVisible()) || a1.closed) throw new Error("UV=0 的签名不应改变单子");
  if (!decideEvents("deny", "bad_approval_signature").length) throw new Error("home 应记下被拒的签名");
  await shot("5-signed-uv-rejected");
  log("UV=0 签名被 home 拒绝，单子保持等待，记审计");

  await badUv(false);
  await t1.getByRole("button", { name: "签名放行一次", exact: true }).tap();
  await waitFor("放行后命令退出", () => a1.closed, 20000);
  if (a1.proc.exitCode !== 0 || a1.stdout !== "signed-once\n") throw new Error(`放行后命令输出不对：${a1.proc.exitCode} ${a1.stdout}`);
  if ((await banner.getAttribute("data-state")) !== "ok" || !(await banner.textContent()).includes("验签通过")) {
    throw new Error(`横幅应当是验签通过：${await banner.textContent()}`);
  }
  if (!decideEvents("allow").some((e) => e.principal?.passkey === "phone")) throw new Error("home 审计的签名者应是 phone");
  await t1.waitFor({ state: "detached", timeout: 10000 });
  await shot("6-signed-ok");
  log("签名放行一次：home 验签通过，审计签名者 phone");

  const a2 = runAgent("signed-ttl");
  const t2 = inbox.locator("#approval-list .approval").filter({ hasText: "echo signed-ttl" });
  await t2.waitFor({ timeout: 15000 });
  await t2.getByRole("button", { name: "签名放行 10 分钟", exact: true }).tap();
  await waitFor("限时放行后命令退出", () => a2.closed, 20000);
  if (a2.proc.exitCode !== 0) throw new Error(`限时放行后命令失败：${a2.proc.exitCode}`);
  if (!(await banner.textContent()).includes("限时放行")) throw new Error(`横幅：${await banner.textContent()}`);
  log("签名放行 10 分钟");

  // 拒绝不需签名：换一个只能签名放行的凭据（限时放行只对 ci 生效）。
  const { credential: ops } = nexus("laptop", ["agent", "issue", "--label", "ops", "--ttl", "1h", "--sign", "term.exec@home", "--json"]);
  const a3p = spawn(opt.nexus, ["--data-dir", dataDir("laptop"), "exec", "home", "--", "echo", "never"], {
    env: { ...nexusEnv("laptop"), NEXUS_AGENT: ops }, stdio: ["ignore", "pipe", "ignore"],
  });
  children.push(a3p);
  let a3out = "";
  let a3closed = false;
  a3p.stdout.on("data", (c) => { a3out += c; });
  a3p.once("close", () => { a3closed = true; });
  const t3 = inbox.locator("#approval-list .approval").filter({ hasText: "echo never" });
  await t3.waitFor({ timeout: 15000 });
  await t3.getByRole("button", { name: "拒绝", exact: true }).tap();
  await waitFor("拒绝后命令退出", () => a3closed, 20000);
  if (a3p.exitCode === 0 || a3out) throw new Error(`拒绝后命令不应执行：${a3p.exitCode} ${a3out}`);
  log("拒绝不需签名");

  await row.getByRole("button", { name: "移除 home 的签名审批设备" }).tap();
  await row.locator(".signer-pill", { hasText: "未登记" }).waitFor({ timeout: 20000 });
  if ((nexus("home", ["approval", "signer", "ls", "--json"]).signers || []).length) throw new Error("移除后 home 不应再列出");
  await shot("7-signer-removed");
  log("移除登记");
  console.log(JSON.stringify({ result: "通过" }));
} catch (e) {
  console.error("失败：", e.message);
  await shot("failure").catch(() => {});
  process.exitCode = 1;
} finally {
  if (browser) await browser.close();
  for (const c of children) c.kill("SIGTERM");
}
