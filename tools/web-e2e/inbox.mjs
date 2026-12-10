// 网页收件箱（R171）的浏览器端到端检查：真实的 Chromium（手机视口、触屏）+ 虚拟认证器 + 两台设备的常驻程序。
// 路径：通行密钥登录 → 收件箱 → 放行一次 → 只读查看 agent 会话 → 结束会话（确认）→ 目标设备审计。
// 与 run.mjs 相同的布置：laptop 是开发用的锚点（同一端口上提供页面和中继），home 只以它为中继。
//
// 用法：node inbox.mjs --nexus <nexus 可执行文件> --dist <web/dist> [--chrome <路径>] [--page-port 8090] [--shots <截图目录>]
//
// covers: R171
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

const root = mkdtempSync(join(tmpdir(), "nexus-web-inbox-"));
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
  log("网络就绪");

  // agent 在 home 上开一个会话 deploy（伪终端里运行 ssh，出现提示符后按 Ctrl-] 离开，会话继续运行）。
  const { credential } = nexus("laptop", ["agent", "issue", "--label", "ci", "--ttl", "1h",
    "--grant", "term.session.*@home/session/deploy", "--ask", "term.exec@home", "--json"]);
  const sshCmd = `stty cols 100 rows 30; ${opt.nexus} --data-dir ${dataDir("laptop")} --agent ${credential} ssh home --session deploy`;
  const agentTerm = background("script", ["-qfec", sshCmd, "/dev/null"], nexusEnv("laptop"), "pipe");
  await waitFor("agent 会话的提示符", () => agentTerm.output().includes("$ "), 20000).catch((e) => { throw new Error(`${e.message}：${agentTerm.output()}`); });
  agentTerm.proc.stdin.write("echo agent-was-here\r");
  await waitFor("agent 会话的输出", () => agentTerm.output().includes("agent-was-here\r\n"), 10000);
  agentTerm.proc.stdin.write("\x1d");
  await waitFor("agent 离开会话", () => agentTerm.proc.exitCode !== null, 10000);

  browser = await chromium.launch({ executablePath: opt.chrome, args: ["--no-sandbox"] });
  // 手机视口：iPhone 13 大小、触屏。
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
  await cdp.send("WebAuthn.addVirtualAuthenticator", {
    options: { protocol: "ctap2", transport: "internal", hasResidentKey: true, hasUserVerification: true,
      isUserVerified: true, automaticPresenceSimulation: true },
  });

  const { url } = nexus("laptop", ["web", "enroll", "--label", "phone", "--grant", "approval.*@**",
    "--grant", "term.session.*@**", "--grant", "node.info@**", "--json"]);
  await page.goto(url);
  await page.click("#enroll-go");
  await page.waitForSelector("text=已登记为 phone", { timeout: 20000 });
  await page.goto(pageUrl);
  await page.click("#login-go");
  await page.waitForSelector("#device-list li", { timeout: 20000 });
  log("通行密钥登录");

  // 收件箱：agent 会话出现。
  await page.tap("[data-nav='inbox']"); // R179：收件箱是单独的分区
  const inbox = page.locator("#inbox");
  const sessionCard = inbox.locator(".inbox-session").filter({ hasText: "home / deploy" });
  await sessionCard.waitFor({ timeout: 15000 });
  if (!(await sessionCard.textContent()).includes("agent ci")) throw new Error("会话卡片应标出 agent");
  await shot("1-inbox-session");

  // agent 命中 ask：单子出现，放行一次。
  const marker = "approved-in-inbox";
  const agent = spawn(opt.nexus, ["--data-dir", dataDir("laptop"), "exec", "home", "--reason", "发版", "--", "echo", marker], {
    env: { ...nexusEnv("laptop"), NEXUS_AGENT: credential }, stdio: ["ignore", "pipe", "ignore"],
  });
  children.push(agent);
  let stdout = "";
  let closed = false;
  agent.stdout.setEncoding("utf8");
  agent.stdout.on("data", (c) => { stdout += c; });
  agent.once("close", () => { closed = true; });
  const ticket = inbox.locator("#approval-list .approval").filter({ hasText: `echo ${marker}` });
  await ticket.waitFor({ timeout: 15000 });
  await shot("2-inbox-ticket");
  if (closed) throw new Error("命令应当在裁决之前保持等待");
  for (const name of ["放行一次", "放行 10 分钟", "拒绝"]) {
    if (!(await ticket.getByRole("button", { name, exact: true }).isVisible())) throw new Error(`缺少按钮 ${name}`);
  }
  await ticket.getByRole("button", { name: "放行一次", exact: true }).tap();
  await waitFor("放行后命令退出", () => closed, 15000);
  if (agent.exitCode !== 0 || stdout !== `${marker}\n`) throw new Error(`放行后命令输出不对：${agent.exitCode} ${stdout}`);
  await ticket.waitFor({ state: "detached", timeout: 10000 });
  const recent = inbox.locator("#inbox-recent li").filter({ hasText: "单次放行" });
  await recent.waitFor({ timeout: 15000 });
  log("收件箱放行一次，结局进入最近的裁决");

  // 只读查看：看得到会话之前的输出；按键不发给会话；会话尺寸不变。
  const before = nexus("home", ["session", "ls", "home", "--json"]).sessions.find((s) => s.name === "deploy");
  await sessionCard.getByRole("button", { name: "只读查看 home/deploy" }).tap();
  const watchRows = sessionCard.locator(".xterm-rows");
  await waitFor("只读查看的输出", async () => (await watchRows.innerText()).includes("agent-was-here"), 15000);
  await sessionCard.locator(".xterm").click();
  await page.keyboard.type("echo leaked\n");
  await page.setViewportSize({ width: 360, height: 700 });
  await new Promise((r) => setTimeout(r, 1500));
  if ((await watchRows.innerText()).includes("leaked")) throw new Error("只读查看不应发出按键");
  const during = nexus("home", ["session", "ls", "home", "--json"]).sessions.find((s) => s.name === "deploy");
  if (!before.cols || during.cols !== before.cols || during.rows !== before.rows) {
    throw new Error(`只读查看改变了会话尺寸：${JSON.stringify(before)} → ${JSON.stringify(during)}`);
  }
  // 手机视口里会话的宽度在查看框里横向滚动，不把整页撑宽。
  // （手机视口里 innerWidth 会随内容变宽，以页头的宽度为准。）
  const overflow = await page.evaluate(() =>
    document.querySelector("#inbox .inbox-session").getBoundingClientRect().right - document.querySelector("header").getBoundingClientRect().right);
  if (overflow > 1) throw new Error(`只读查看把页面撑宽了 ${overflow} 像素`);
  await shot("3-inbox-watch");
  log("只读查看：有输出、不发按键、不改尺寸");

  // 结束：先确认（文案），会话结束，目标设备审计记下这把通行密钥。
  let dialogText = "";
  page.once("dialog", (d) => { dialogText = d.message(); d.accept(); });
  await sessionCard.getByRole("button", { name: "结束 home/deploy" }).tap();
  await waitFor("确认对话框", () => dialogText, 5000);
  if (dialogText !== "结束会话 home/deploy？此操作记入审计") throw new Error(`确认文案：${dialogText}`);
  await waitFor("会话结束", () => !(nexus("home", ["session", "ls", "home", "--json"]).sessions || []).some((s) => s.name === "deploy"));
  await sessionCard.waitFor({ state: "detached", timeout: 15000 });
  const events = nexus("home", ["audit", "--json"]).events;
  if (!events.some((e) => e.capability === "term.session.kill" && e.outcome === "allow" && e.principal?.passkey === "phone")) {
    throw new Error("目标设备缺少通行密钥结束会话的审计记录");
  }
  await shot("4-inbox-ended");
  log("结束会话：确认、会话结束、目标设备审计");
  console.log(JSON.stringify({ result: "通过" }));
} catch (e) {
  console.error("失败：", e.message);
  await shot("failure").catch(() => {});
  process.exitCode = 1;
} finally {
  if (browser) await browser.close();
  for (const c of children) c.kill("SIGTERM");
}
