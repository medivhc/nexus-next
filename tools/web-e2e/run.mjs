// 浏览器端到端测试（测试方案 L4）：真实的 Chromium + 虚拟认证器 + 两台设备的常驻程序。
// laptop 同时是开发用的锚点（--anchor-dev）：在同一个端口上提供页面和中继，浏览器的一切流量都经它。
// 只覆盖关键路径：登记、登录、进会话、输入输出、离开后会话还在、随需审批、浏览工作区和下载、打开网页服务、远程桌面、硬件能力、临时分享（含远程桌面分享）、浏览器里不留存储。
//
// 用法：node run.mjs --nexus <nexus 可执行文件> --dist <web/dist> [--sshd <test_sshd 可执行文件>] [--chrome <路径>] [--page-port 8080] [--jupyter <jupyter 命令>]
// --sshd：`cargo build -p nexus-web-ssh --features test-server --example test_sshd` 编出的测试用 SSH 服务端（R164，第 6 步；CI 总是给，不给时跳过第 6 步并说明）。
// 给了 --jupyter 时另外在 home 上发布一个 JupyterLab，在页面里打开它、经 WebSocket 让内核执行代码（FP-13.1-05，手动）。
//
// covers: R28, R29, R30, R32, R34, R35, R36, R70, R71, R72, R73, R78, R96, R114, R115, R121, R160, R161, R164, R170
import { chromium } from "playwright-core";
import { spawn, execFileSync } from "node:child_process";
import { mkdtempSync, mkdirSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { parseArgs } from "node:util";
import { fileURLToPath } from "node:url";
import { gzipSync } from "node:zlib";

const { values: opt } = parseArgs({
  options: {
    nexus: { type: "string" },
    dist: { type: "string" },
    sshd: { type: "string" },
    chrome: { type: "string", default: "/usr/bin/google-chrome" },
    "page-port": { type: "string", default: "8080" },
    jupyter: { type: "string" },
  },
});
for (const k of ["nexus", "dist"]) if (!opt[k]) throw new Error(`缺少 --${k}`);

const root = mkdtempSync(join(tmpdir(), "nexus-web-e2e-"));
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
const nexusEnv = (node) => ({ ...process.env, NEXUS_AGENT_SOCKET: join(root, node, "agent.sock"), HOME: join(root, node), NEXUS_PUBLIC_RELAY_FALLBACK: "off", NEXUS_ALLOW_LOOPBACK_RELAYS: "1" });
function nexus(node, args, input) {
  const out = execFileSync(opt.nexus, ["--data-dir", dataDir(node), ...args], {
    env: nexusEnv(node),
    encoding: "utf8",
    input,
  });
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
try {
  // laptop 是锚点（页面和中继），home 只以它为中继。
  const daemonArgs = {
    laptop: ["--anchor-dev", `127.0.0.1:${opt["page-port"]}`, "--page-dir", opt.dist],
    home: ["--relay", pageUrl],
  };
  for (const n of ["laptop", "home"]) {
    mkdirSync(join(root, n), { recursive: true });
    background(opt.nexus, ["--data-dir", dataDir(n), "daemon", "--name", n, ...daemonArgs[n], "--no-discovery",
      "--agent-socket", join(root, n, "agent.sock")], { HOME: join(root, n), SHELL: "/bin/sh", PS1: "$ ", NEXUS_PUBLIC_RELAY_FALLBACK: "off", NEXUS_ALLOW_LOOPBACK_RELAYS: "1" });
  }
  await waitFor("锚点", () => fetch(pageUrl).then((r) => r.ok));
  await waitFor("常驻程序", () => nexus("laptop", ["status", "--json"]) && nexus("home", ["status", "--json"]));
  nexus("laptop", ["init", "--skip-recovery-check", "--name", "laptop", "--json"]);
  const { code } = nexus("home", ["join", "--json"]);
  nexus("laptop", ["device", "approve", code, "--name", "home", "--json"]);
  nexus("laptop", ["anchor", "set", pageUrl, "--json"]);
  // 工作区（R70）：laptop 同时是存储设备。
  nexus("laptop", ["drive", "serve", "on", "--json"]);
  nexus("laptop", ["drive", "create", "work", "--json"]);
  nexus("laptop", ["drive", "put", "work:/notes/hello.txt", "--json"], "hello from the workspace\n");
  nexus("laptop", ["drive", "put", "work:/dot.svg", "--json"],
    '<svg xmlns="http://www.w3.org/2000/svg" width="8" height="8"><circle cx="4" cy="4" r="4"/></svg>');
  nexus("laptop", ["drive", "commit", "work", "-m", "e2e", "--json"]);
  // 网页服务（R71）：home 上一个普通的 HTTP 服务器托管的小网站。
  const site = join(root, "site");
  mkdirSync(join(site, "static"), { recursive: true });
  writeFileSync(join(site, "index.html"), `<!doctype html><title>home web</title>
<p id="msg">waiting</p><img id="pic" src="dot.svg"><a id="about" href="/about.html">about</a>
<script src="/static/app.js"></script>`);
  writeFileSync(join(site, "static", "app.js"), `document.getElementById("msg").textContent = "script ran";`);
  writeFileSync(join(site, "dot.svg"), '<svg xmlns="http://www.w3.org/2000/svg" width="8" height="8"><circle cx="4" cy="4" r="4"/></svg>');
  writeFileSync(join(site, "about.html"), `<!doctype html><title>about</title><p id="about-text">about page</p><a id="live" href="/live.html">live</a>`);
  // WebSocket 和事件流（R114、R115，FP-13.1-04）。
  writeFileSync(join(site, "live.html"), `<!doctype html><title>live</title><p id="ws">waiting</p><p id="sse">no events</p>
<script>
const ws = new WebSocket("ws://" + location.host + "/ws");
ws.onopen = () => ws.send("hi");
ws.onmessage = (e) => { document.getElementById("ws").textContent = "echo:" + e.data; };
let n = 0;
new EventSource("/events").onmessage = () => { n += 1; document.getElementById("sse").textContent = "events:" + n; };
</script>`);
  const sitePort = String(Number(opt["page-port"]) + 1);
  background("python3", [fileURLToPath(new URL("live_site.py", import.meta.url)), sitePort, site]);
  await waitFor("网站", () => fetch(`http://127.0.0.1:${sitePort}/`).then((r) => r.ok));
  nexus("home", ["publish", "web", "--port", sitePort, "--proto", "http", "--json"]);
  nexus("home", ["publish", "ungranted", "--port", sitePort, "--proto", "http", "--json"]);
  // 远程桌面（R78）：home 上一个最小的 VNC 服务端。
  const vncPort = String(Number(opt["page-port"]) + 2);
  background("python3", [fileURLToPath(new URL("fake_vnc.py", import.meta.url)), vncPort]);
  await waitFor("VNC 服务端", () => new Promise((ok) => {
    import("node:net").then(({ connect }) => {
      const s = connect(Number(vncPort), "127.0.0.1", () => { s.destroy(); ok(true); });
      s.on("error", () => ok(false));
    });
  }));
  nexus("home", ["publish", "desktop", "--port", vncPort, "--proto", "vnc", "--json"]);
  // 网页 SSH 终端（R164）：home 上一个测试用 SSH 服务端（russh，固定主机密钥，回显 shell）。
  const sshPort = String(Number(opt["page-port"]) + 4);
  let sshdInfo = null;
  if (opt.sshd) {
    const sshd = background(opt.sshd, [sshPort, "guest", "pa55"]);
    sshdInfo = await waitFor("SSH 服务端", () => {
      const line = sshd.output().split("\n").find((l) => l.startsWith("{"));
      return line ? JSON.parse(line) : null;
    });
    nexus("home", ["publish", "ssh", "--port", sshPort, "--proto", "ssh", "--json"]);
  }
  const jupyterPort = String(Number(opt["page-port"]) + 3);
  if (opt.jupyter) {
    mkdirSync(join(root, "notebooks"), { recursive: true });
    background(opt.jupyter, ["lab", "--no-browser", "--ip", "127.0.0.1", "--port", jupyterPort,
      "--allow-root", "--IdentityProvider.token=e2e-token", `--ServerApp.root_dir=${join(root, "notebooks")}`]);
    await waitFor("JupyterLab", () => fetch(`http://127.0.0.1:${jupyterPort}/api/status?token=e2e-token`).then((r) => r.ok), 60000);
    nexus("home", ["publish", "jlab", "--port", jupyterPort, "--proto", "http", "--json"]);
  }
  log("网络就绪");

  // 假的摄像头和麦克风，权限弹窗自动同意（硬件能力，R72）。
  browser = await chromium.launch({ executablePath: opt.chrome,
    args: ["--no-sandbox", "--use-fake-device-for-media-stream", "--use-fake-ui-for-media-stream"] });
  const context = await browser.newContext();
  const page = await context.newPage();
  page.on("console", (m) => { if (m.type() === "error") console.log("页面错误：", m.text()); });
  page.on("pageerror", (e) => console.log("页面异常：", e.message));
  const cdp = await context.newCDPSession(page);
  await cdp.send("WebAuthn.enable");
  await cdp.send("WebAuthn.addVirtualAuthenticator", {
    options: { protocol: "ctap2", transport: "internal", hasResidentKey: true, hasUserVerification: true,
      isUserVerified: true, automaticPresenceSimulation: true },
  });

  // 登记（R29）。
  // 不给 --page：登记链接指向名册里的锚点。
  const { url } = nexus("laptop", ["web", "enroll", "--label", "phone", "--grant", "term.session.*@**",
    "--grant", "node.info@**", "--grant", "drive.read@**", "--grant", "svc.connect@home/svc/web",
    "--grant", "svc.connect@home/svc/desktop", "--grant", "svc.connect@home/svc/jlab",
    "--grant", "approval.*@home/**", "--json"]);
  if (!url.startsWith(`${pageUrl}/#enroll=`)) throw new Error(`登记链接没有指向锚点：${url}`);
  await page.goto(url);
  await page.click("#enroll-go");
  await page.waitForSelector("text=已登记为 phone", { timeout: 20000 });
  const keys = nexus("home", ["web", "ls", "--json"]).passkeys.map((k) => k.label);
  if (keys.join() !== "phone") throw new Error(`home 上的通行密钥：${keys}`);
  log("登记成功");

  // 上手成本（R36，FP-2.5-05）：打开页面 → 点登录并选通行密钥 → 点终端并在会话选择里打开 main（R170），每步计时。
  const steps = [];
  let mark = Date.now();
  const step = (name) => { const now = Date.now(); steps.push({ step: name, ms: now - mark }); mark = now; };
  await page.goto(pageUrl);
  await page.waitForSelector("#login-go");
  step("打开页面");
  const loginStart = Date.now();
  await page.click("#login-go");
  await page.waitForSelector("#device-list li", { timeout: 20000 });
  step("点「用通行密钥登录」并选通行密钥");
  const devices = await page.$$eval("#device-list .name", (els) => els.map((e) => e.textContent));
  if ([...devices].sort().join() !== "home,laptop") throw new Error(`设备列表：${devices}`);
  const loginMs = Date.now() - loginStart;
  const homeRow = page.locator("#device-list li:has-text('home')");
  // R170：「终端」先打开会话选择；还没有会话时显示空态，打开即新建 main。
  await homeRow.locator(".open-terminal").click();
  await page.waitForSelector(".term-picker-empty:has-text('打开即新建 main')", { timeout: 20000 });
  await page.click("#term-open");
  const screen = () => page.$eval(".xterm-rows", (e) => e.innerText);
  await waitFor("提示符", async () => (await screen()).includes("$"), 20000);
  step("点 home 的「终端」并打开 main");
  const toPromptMs = Date.now() - loginStart;
  await page.keyboard.type("echo hello-$((6*7))\n");
  await waitFor("命令输出", async () => (await screen()).includes("hello-42"));
  log(`登录 ${loginMs} 毫秒；从点登录到出现提示符 ${toPromptMs} 毫秒`);
  if (toPromptMs > 2000) throw new Error(`从点登录到出现提示符用了 ${toPromptMs} 毫秒，超过 2 秒`);

  // 离开后会话还在（终端的常驻会话）。
  await page.click("#term-leave");
  await page.waitForSelector("#device-list li");
  const clientsOf = (name) => (nexus("home", ["session", "ls", "home", "--json"]).sessions || []).find((s) => s.name === name);
  if (!clientsOf("main")) throw new Error("离开后 home 上应当还有会话 main");

  // R96：有权限的通行密钥在浏览器里放行一次，正在等待裁决的命令才执行。
  const { credential } = nexus("laptop", ["agent", "issue", "--label", "browser-approval", "--ttl", "10m", "--ask", "term.exec@home", "--json"]);
  if (typeof credential !== "string" || !credential.startsWith("nxa1-")) throw new Error("未取得审批测试所需的 agent 凭据");
  const marker = "approved-in-browser";
  const agent = spawn(opt.nexus, ["--data-dir", dataDir("laptop"), "exec", "home", "--", "echo", marker], {
    env: { ...nexusEnv("laptop"), NEXUS_AGENT: credential },
    stdio: ["ignore", "pipe", "ignore"],
  });
  children.push(agent);
  let stdout = "";
  let closed = false;
  agent.stdout.setEncoding("utf8");
  agent.stdout.on("data", (chunk) => { stdout += chunk; });
  agent.once("error", () => { closed = true; });
  agent.once("close", () => { closed = true; });
  await page.click("[data-nav='inbox']"); // R179：收件箱是单独的分区
  const approval = page.locator("#approval-list .approval").filter({
    has: page.getByText("browser-approval 想在 home 上 term.exec", { exact: true }),
  });
  await approval.getByText(`echo ${marker}`, { exact: true }).waitFor({ timeout: 15000 });
  if (closed || stdout) throw new Error("命令应当在网页裁决之前保持等待");
  await approval.getByRole("button", { name: "放行一次", exact: true }).click();
  await waitFor("裁决后命令退出", () => closed, 15000);
  if (agent.exitCode !== 0 || stdout !== `${marker}\n`) throw new Error("放行后命令没有返回预期的完整输出");
  await approval.waitFor({ state: "detached", timeout: 10000 });
  const events = nexus("home", ["audit", "--json"]).events;
  if (!events.some((entry) => entry.capability === "approval.decide" && entry.outcome === "allow" && entry.principal?.passkey === "phone")) {
    throw new Error("目标设备缺少通行密钥放行的审计记录");
  }
  log("通行密钥审批：请求等待、放行一次、执行结果和目标设备审计");
  await page.click("[data-nav='devices']");

  // R121：真实 WebNode 查询经过锚点，服务授权与服务转发使用同一通行密钥。
  await homeRow.locator(".open-diagnostics").click();
  const diagnostics = page.locator("#diagnostics");
  await diagnostics.getByText("网页门户可达", { exact: true }).waitFor({ timeout: 15000 });
  await diagnostics.getByText("中继 · 网页节点经锚点访问", { exact: true }).waitFor();
  const diagnosticValue = (label) => diagnostics.getByText(label, { exact: true }).locator("xpath=following-sibling::dd[1]").textContent();
  if (await diagnosticValue("节点往返时间") !== "未测") throw new Error("网页节点不应当报告原生 RTT");
  const serviceSelect = diagnostics.getByLabel("已授权服务");
  await serviceSelect.waitFor();
  const serviceNames = await serviceSelect.locator("option").evaluateAll((items) => items.map(({ value }) => value).filter(Boolean).sort());
  const expectedServices = opt.jupyter ? ["desktop", "jlab", "web"] : ["desktop", "web"];
  if (serviceNames.join() !== expectedServices.join()) throw new Error(`诊断列出了超出授权的服务：${serviceNames}`);
  await serviceSelect.selectOption("web");
  const opener = diagnostics.getByRole("link", { name: "打开服务 ↗" });
  await opener.waitFor();
  if (await diagnosticValue("HTTP 首字节耗时") !== "未测") throw new Error("没有测量的服务耗时必须显示未测");
  nexus("home", ["service", "health-check", "web", "--http-path", "/health", "--json"]);
  nexus("laptop", ["service", "health", "home/web", "--probe", "--json"]);
  const refreshDiagnostics = diagnostics.getByRole("button", { name: "刷新" });
  await refreshDiagnostics.click();
  await diagnostics.getByText("服务观测来源：发布设备 home", { exact: true }).waitFor({ timeout: 15000 });
  const report = nexus("home", ["service", "health", "home/web", "--json"]);
  if (await diagnosticValue("服务状态") !== "可达" || report.source !== "home" || report.ttfb_ms < 100) {
    throw new Error("发布节点未记录有效的 HTTP 健康观测");
  }
  const pretty = new Intl.NumberFormat("zh-CN", { maximumFractionDigits: 2 });
  for (const [title, raw] of [["服务连接耗时", report.connect_ms], ["HTTP 首字节耗时", report.ttfb_ms], ["HTTP 总耗时", report.total_ms]]) {
    if (typeof raw !== "number" || await diagnosticValue(title) !== `${pretty.format(raw)} 毫秒`) throw new Error(`界面与发布设备的 ${title} 不同`);
  }
  if (await diagnosticValue("节点往返时间") !== "未测") throw new Error("服务样本不属于路径 RTT");
  const [fromDiagnostics] = await Promise.all([context.waitForEvent("page"), opener.click()]);
  await fromDiagnostics.waitForSelector("#msg:has-text('script ran')", { timeout: 20000 });
  await fromDiagnostics.close();
  nexus("home", ["service", "health-check", "web", "--clear", "--json"]);
  await refreshDiagnostics.click();
  await waitFor("取消健康配置后样本失效", async () => (await diagnosticValue("HTTP 首字节耗时")) === "未测");
  if (await diagnostics.getByText("服务观测来源：发布设备 home", { exact: true }).isVisible()) throw new Error("界面保留了已失效的采样来源");
  await page.click("#diagnostics-return");
  log("网页诊断：授权服务、中继路径、发布设备的健康观测与失效、打开服务");

  // 页面被冻结 20 秒（超过设备判定断线的 15 秒）后自动恢复（R34，FP-2.5-03）。
  await homeRow.locator(".open-terminal").click();
  await page.click(".term-session[data-session='main']", { timeout: 20000 });
  await waitFor("提示符", async () => (await screen()).includes("$"), 20000);
  const cdpPage = await context.newCDPSession(page);
  await cdpPage.send("Page.setWebLifecycleState", { state: "frozen" });
  await new Promise((r) => setTimeout(r, 20000));
  await cdpPage.send("Page.setWebLifecycleState", { state: "active" });
  await page.keyboard.type("echo back-$((40+2))\n");
  await waitFor("冻结后恢复", async () => (await screen()).includes("back-42"), 20000);
  log("冻结 20 秒后恢复");

  // 浏览工作区、预览、下载（R70，FP-8.1-01、02）。
  await page.click("#term-leave");
  await page.click("[data-nav='files']");
  await page.waitForSelector("#ws-list li:has-text('work')", { timeout: 20000 });
  await page.click("#ws-list li:has-text('work') button");
  await page.click("#file-list a[data-kind='dir']:has-text('notes')");
  await page.click("#file-list a:has-text('hello.txt')");
  await waitFor("文本预览", async () => (await page.textContent("#preview-text")).includes("hello from the workspace"));
  const [download] = await Promise.all([page.waitForEvent("download"), page.click("#preview-download")]);
  const { readFileSync } = await import("node:fs");
  const saved = join(root, "downloaded.txt");
  await download.saveAs(saved);
  if (readFileSync(saved, "utf8") !== "hello from the workspace\n") throw new Error("下载的内容不对");
  await page.click("#files-back");
  await page.click("#file-list a:has-text('dot.svg')");
  await page.waitForSelector("#preview-image:not([hidden])");
  await waitFor("图片预览", () => page.$eval("#preview-image", (i) => i.complete && i.naturalWidth === 8));
  await page.click("#files-back");
  await page.waitForSelector("#ws-list li"); // 回到进来时的分区（文件）
  log("浏览工作区、预览、下载");
  await page.click("[data-nav='hardware']");

  // 硬件能力（R72，FP-8.3-05）：页面上逐项开启；页面显示的命令原样在设备上能用；关闭后立即拒绝。
  await context.grantPermissions(["geolocation", "camera", "microphone"], { origin: pageUrl });
  await context.setGeolocation({ latitude: 31.2304, longitude: 121.4737, accuracy: 12.5 });
  const hwCmd = (await page.textContent("#hw-cmd")).trim().split("\n");
  if (!hwCmd[0].startsWith("nexus hw ls ") || !hwCmd[1].startsWith("nexus hw capture ")) throw new Error(`页面上的命令：${hwCmd}`);
  const run = (cmd) => nexus("home", [...cmd.split(/\s+/).slice(1), "--json"]);
  if (run(hwCmd[0]).capabilities.length !== 0) throw new Error("默认应当一项都不开放");
  await page.click("#hw-location");
  await page.waitForSelector("#hw-location:has-text('关闭')");
  await page.click("#hw-camera");
  await page.waitForSelector("#hw-camera:has-text('关闭')");
  const caps = run(hwCmd[0]).capabilities;
  if ([...caps].sort().join() !== "camera,location") throw new Error(`开放的能力：${caps}`);
  const loc = run(hwCmd[1]);
  if (Math.abs(loc.lat_e7 - 312304000) > 10 || Math.abs(loc.lon_e7 - 1214737000) > 10) throw new Error(`位置：${JSON.stringify(loc)}`);
  const cam = run(hwCmd[1].replace(" location ", " camera "));
  if (cam.mime !== "image/jpeg" || Buffer.from(cam.data_base64, "base64").subarray(0, 2).toString("hex") !== "ffd8") {
    throw new Error(`照片：${cam.mime} ${cam.data_base64?.slice(0, 16)}`);
  }
  await waitFor("页面显示谁用过", async () => (await page.textContent("#hw-active")).length > 0);
  await page.click("#hw-location");
  await page.waitForSelector("#hw-location:has-text('开启')");
  let refused = null;
  try { run(hwCmd[1]); } catch (e) { refused = e.status; }
  if (refused !== 105) throw new Error(`关闭位置后采集应当被拒绝（105），实际：${refused}`);
  await page.click("#hw-camera");
  log("硬件能力：开启、设备上取用、关闭");
  await page.click("[data-nav='devices']");

  // 打开网页服务（R71，FP-8.2-03）：新标签页，相对路径的图片、绝对路径的脚本、绝对路径的链接都经 Nexus 到 home。
  const link = await page.waitForSelector("#device-list li:has-text('home') a.svc:has-text('web')", { timeout: 20000 }).catch(async (error) => {
    const state = await page.locator("#device-list li:has-text('home') .device-services").textContent({ timeout: 1000 }).catch(() => "设备行不可用");
    throw new Error(`${error.message}\n服务入口状态：${state || "未收到授权服务列表"}`);
  });
  const [svcPage] = await Promise.all([context.waitForEvent("page"), link.click()]);
  svcPage.on("pageerror", (e) => console.log("服务页面异常：", e.message));
  await svcPage.waitForSelector("#msg:has-text('script ran')", { timeout: 20000 });
  await waitFor("服务页面的图片", () => svcPage.$eval("#pic", (i) => i.complete && i.naturalWidth === 8));
  if (!new URL(svcPage.url()).pathname.match(/^\/svc\/[0-9a-f]{32}\/$/)) throw new Error(`服务页面的地址：${svcPage.url()}`);
  await svcPage.click("#about");
  await svcPage.waitForSelector("#about-text", { timeout: 20000 });
  if (!svcPage.url().includes("/svc/") || !svcPage.url().endsWith("/about.html")) throw new Error(`绝对路径的链接没有留在服务里：${svcPage.url()}`);
  // 服务页面里的 WebSocket 和事件流（R114、R115）：回声显示出来，事件流还没结束时已经显示了 3 条。
  await svcPage.click("#live");
  await svcPage.waitForSelector("#ws:has-text('echo:hi')", { timeout: 20000 });
  await svcPage.waitForSelector("#sse:has-text('events:3')", { timeout: 20000 });
  const wsCount = () => fetch(`http://127.0.0.1:${sitePort}/ws-count`).then((r) => r.text()).then(Number);
  if (await wsCount() !== 1) throw new Error(`网站上应当开着 1 个 WebSocket，实际 ${await wsCount()}`);
  log("服务页面里的 WebSocket 和事件流");
  // 不认得的令牌：不转发。
  const stranger = await context.newPage();
  const resp = await stranger.goto(`${pageUrl}/svc/${"0".repeat(32)}/`);
  if (resp.status() !== 503) throw new Error(`不认得的令牌应当是 503，实际 ${resp.status()}`);
  await stranger.close();
  await svcPage.close();
  await waitFor("服务的页面关掉后 WebSocket 关闭", () => wsCount().then((n) => n === 0));
  log("打开网页服务");

  if (opt.jupyter) {
    // 真实服务（FP-13.1-05）：JupyterLab 整个界面经 Nexus 加载；在它的页面里建内核，经 WebSocket 执行代码。
    const jl = await page.waitForSelector("#device-list li:has-text('home') a.svc:has-text('jlab')", { timeout: 20000 });
    const href = await jl.getAttribute("href");
    const lab = await context.newPage();
    lab.on("pageerror", (e) => console.log("JupyterLab 页面异常：", e.message));
    await lab.goto(new URL(`${href}lab?token=e2e-token`, pageUrl).href);
    await lab.waitForSelector(".jp-LabShell", { timeout: 60000 });
    const output = await lab.evaluate(async () => {
      const auth = { Authorization: "token e2e-token", "Content-Type": "application/json" };
      const kernel = await (await fetch("/api/kernels", { method: "POST", headers: auth, body: "{}" })).json();
      const ws = new WebSocket(`ws://${location.host}/api/kernels/${kernel.id}/channels?token=e2e-token`);
      return await new Promise((resolve, reject) => {
        setTimeout(() => reject(new Error("内核 30 秒没有输出")), 30000);
        ws.onerror = () => reject(new Error("WebSocket 出错"));
        ws.onmessage = (e) => {
          const m = JSON.parse(e.data);
          if (m.msg_type === "stream") { resolve(m.content.text); ws.close(); }
        };
        ws.onopen = () => ws.send(JSON.stringify({
          header: { msg_id: crypto.randomUUID(), username: "e2e", session: crypto.randomUUID(), msg_type: "execute_request", version: "5.3", date: new Date().toISOString() },
          parent_header: {}, metadata: {}, channel: "shell", buffers: [],
          content: { code: "print(6 * 7)", silent: false, store_history: false, user_expressions: {}, allow_stdin: false, stop_on_error: true },
        }));
      });
    });
    if (output.trim() !== "42") throw new Error(`内核的输出：${JSON.stringify(output)}`);
    await lab.close();
    log("JupyterLab：界面加载、内核经 WebSocket 执行代码");
  }

  // 远程桌面（R78，FP-11.6-01）：页面里的画布显示 home 的画面，键盘鼠标经 Nexus 到 VNC 服务端。
  await page.click("#device-list li:has-text('home') button.desk:has-text('desktop')");
  await page.waitForSelector("#desktop:not([hidden])");
  const px = (x, y) => page.$eval("#desk-canvas", (c, [x, y]) => {
    if (c.width === 0) return null;
    return [...c.getContext("2d").getImageData(x, y, 1, 1).data.slice(0, 3)];
  }, [x, y]);
  await waitFor("远程桌面的画面", async () => JSON.stringify(await px(0, 0)) === "[0,0,255]", 20000);
  const size = await page.$eval("#desk-canvas", (c) => [c.width, c.height]);
  if (size.join("x") !== "64x48") throw new Error(`画面尺寸：${size}`);
  await page.focus("#desk-canvas");
  await page.keyboard.press("a");
  // 'a' 的键码 0x61：颜色是 (0x61, 0x40, 0x80)。
  await waitFor("按键改变画面", async () => JSON.stringify(await px(0, 0)) === "[97,64,128]");
  const box = await (await page.$("#desk-canvas")).boundingBox();
  // 点画面上的 (10, 20)：按画布显示的大小换算。
  await page.mouse.click(box.x + (10.25 * box.width) / 64, box.y + (20.25 * box.height) / 48);
  // 页面坐标到画面坐标有取整：白点应当在 (10, 20) 一个像素以内，而且只有一个。
  const white = () => page.$eval("#desk-canvas", (c) => {
    const d = c.getContext("2d").getImageData(0, 0, c.width, c.height).data;
    const out = [];
    for (let i = 0; i < d.length; i += 4) if (d[i] === 255 && d[i + 1] === 255 && d[i + 2] === 255) out.push([(i / 4) % c.width, Math.floor(i / 4 / c.width)]);
    return out;
  });
  const dots = await waitFor("点击画出白点", async () => { const w = await white(); return w.length ? w : null; });
  if (dots.length !== 1 || Math.abs(dots[0][0] - 10) > 1 || Math.abs(dots[0][1] - 20) > 1) throw new Error(`白点：${JSON.stringify(dots)}`);
  await page.click("#desk-leave");
  await page.waitForSelector("#device-list li");
  log("远程桌面：画面、键盘、鼠标");
  await homeRow.locator(".open-terminal").click();
  await page.click(".term-session[data-session='main']", { timeout: 20000 });
  await waitFor("提示符", async () => (await screen()).includes("$"), 20000);

  // 关闭即离开（R32，FP-2.5-02）：关掉页面，同一个浏览器里不留任何东西，home 上的客户端离开。
  await waitFor("会话有客户端", () => clientsOf("main")?.clients === 1);
  await page.close({ runBeforeUnload: true });
  // 页面来得及时主动离开；来不及时（例如直接被杀掉）设备 15 秒没有心跳就判定断开。
  await waitFor("关闭页面后客户端离开", () => clientsOf("main")?.clients === 0, 30000);
  const after = await context.newPage();
  await after.goto(pageUrl);
  // 页面打开时先清掉残留的（转发程序等），然后才显示登录。
  await after.waitForSelector("#login-go", { state: "visible", timeout: 10000 });
  const stored = await after.evaluate(async () => ({
    local: localStorage.length, session: sessionStorage.length, cookies: document.cookie,
    idb: (await indexedDB.databases()).length, caches: (await caches.keys()).length,
    workers: (await navigator.serviceWorker.getRegistrations()).length,
  }));
  if (Object.values(stored).some((v) => v)) throw new Error(`关闭后浏览器里有存储：${JSON.stringify(stored)}`);
  // 重新打开后是登录界面：没有任何东西能恢复之前的登录。
  if (await after.isVisible("#device-list li")) throw new Error("重新打开页面后不应当直接看到设备");
  log("关闭后不留存储");

  // 临时分享（M9.1，R73，FP-9.1-04）：使用全新无登录浏览器上下文，验证目录/文件预览、页内网页服务、只读终端与撤销失效状态。
  const guestCtx = await browser.newContext();
  try {
    // 1. 文件/目录分享（含剩余次数与过期时间、目录导航与文件预览）
    const driveShare = nexus("laptop", ["share", "create", "--drive", "work:/notes", "--ttl", "1h", "--max-uses", "2", "--json"]);
    const drivePage = await guestCtx.newPage();
    drivePage.on("pageerror", (e) => console.log("分享页异常：", e.message));
    await drivePage.goto(driveShare.url);
    await drivePage.waitForSelector("#share-view:not([hidden])", { timeout: 20000 });
    await drivePage.waitForSelector("#share-body .share-file-list a:has-text('hello.txt')", { timeout: 20000 });
    const driveMeta = await drivePage.textContent("#share-meta");
    if (!driveMeta.includes("剩余 1 次") || !driveMeta.includes("过期时间") ||
        !driveMeta.includes("浏览器至分享设备端到端加密")) {
      throw new Error(`分享元信息缺少剩余次数、过期时间或传输保护范围：${driveMeta}`);
    }
    await drivePage.click("#share-body .share-file-list a:has-text('hello.txt')");
    await waitFor("分享文件预览", async () => (await drivePage.textContent("#share-body .share-preview-text")).includes("hello from the workspace"), 20000);
    await drivePage.close();

    // 2. 网页服务分享（页内 iframe，验证 GuestSession.http_fetch 返回 headers 与 reason）
    const svcShare = nexus("home", ["share", "create", "--service", "web", "--ttl", "1h", "--json"]);
    const svcSharePage = await guestCtx.newPage();
    svcSharePage.on("pageerror", (e) => console.log("服务分享页异常：", e.message));
    await svcSharePage.goto(svcShare.url);
    const frameEl = await svcSharePage.waitForSelector("#share-body iframe.share-service-frame", { timeout: 20000 });
    const frame = await frameEl.contentFrame();
    if (!frame) throw new Error("网页服务分享 iframe 未挂载");
    await frame.waitForSelector("#msg:has-text('script ran')", { timeout: 20000 });
    await svcSharePage.close();

    // 3. 只读终端分享（验证 GuestSession.watch_terminal 输出）
    const termShare = nexus("home", ["share", "create", "--terminal", "main", "--ttl", "1h", "--json"]);
    const termSharePage = await guestCtx.newPage();
    termSharePage.on("pageerror", (e) => console.log("终端分享页异常：", e.message));
    await termSharePage.goto(termShare.url);
    await termSharePage.waitForSelector("#share-body .share-xterm .xterm-rows", { timeout: 20000 });
    await waitFor("只读终端输出", async () => {
      const text = await termSharePage.$eval("#share-body .share-xterm .xterm-rows", (e) => e.innerText);
      return text.includes("back-42") || text.includes("$");
    }, 20000);
    await termSharePage.close();

    // 4. 撤销后打开显示失效状态
    nexus("home", ["share", "revoke", svcShare.id, "--json"]);
    const revokedPage = await guestCtx.newPage();
    await revokedPage.goto(svcShare.url);
    await revokedPage.waitForSelector("#share-body .share-state[data-state='expired']", { timeout: 20000 });
    await revokedPage.close();
    log("临时分享（文件/目录、网页服务、只读终端、撤销失效）");

    // 5. 远程桌面分享（R160、R161）：三档落地页；浏览器直连默认只读，访客按键不改变画面；撤销后断开并显示失效。
    const deskShare = nexus("home", ["share", "create", "--service", "desktop", "--ttl", "1h", "--json"]);
    if (deskShare.kind !== "tcp" || deskShare.proto !== "vnc" || deskShare.view_only !== true) {
      throw new Error(`远程桌面分享应当默认只读：${JSON.stringify(deskShare)}`);
    }
    const deskPage = await guestCtx.newPage();
    deskPage.on("pageerror", (e) => console.log("远程桌面分享页异常：", e.message));
    await deskPage.goto(deskShare.url);
    await deskPage.waitForSelector("#share-body .share-tier[data-tier='browser'][data-available='true']", { timeout: 20000 });
    const tiers = await deskPage.$$eval("#share-body .share-tier", (els) => els.map((e) => e.dataset.tier));
    if (tiers.join() !== "browser,desktop,mobile") throw new Error(`分享落地页的三档：${tiers}`);
    const cmdText = await deskPage.textContent("#share-body .share-cmd");
    if (!cmdText.startsWith("nexus connect --share '") || !cmdText.includes("#share=") || !cmdText.endsWith("--listen 127.0.0.1:5901")) {
      throw new Error(`桌面命令行：${cmdText}`);
    }
    const deskMeta = await deskPage.textContent("#share-meta");
    if (!deskMeta.includes("只读观看") || !deskMeta.includes("端到端加密")) throw new Error(`远程桌面分享元信息：${deskMeta}`);
    await deskPage.click("#share-body .share-desk-open");
    const sharePx = (x, y) => deskPage.$eval("#share-body .share-desk-canvas", (c, [x, y]) => {
      if (c.width === 0) return null;
      return [...c.getContext("2d").getImageData(x, y, 1, 1).data.slice(0, 3)];
    }, [x, y]);
    await waitFor("分享的远程桌面画面", async () => JSON.stringify(await sharePx(0, 0)) === "[0,0,255]", 20000);
    await deskPage.waitForSelector("#share-body .share-desk-state:has-text('已连接（只读）')");
    await deskPage.focus("#share-body .share-desk-canvas");
    await deskPage.keyboard.press("a");
    const deskBox = await (await deskPage.$("#share-body .share-desk-canvas")).boundingBox();
    await deskPage.mouse.click(deskBox.x + deskBox.width / 2, deskBox.y + deskBox.height / 2);
    await new Promise((r) => setTimeout(r, 1500));
    if (JSON.stringify(await sharePx(0, 0)) !== "[0,0,255]") throw new Error("只读分享的访客按键不应改变画面");
    nexus("home", ["share", "revoke", deskShare.id, "--json"]);
    await deskPage.waitForSelector("#share-body .share-desk-notice .share-state[data-state='expired']", { timeout: 30000 });
    await deskPage.close();
    log("远程桌面分享：三档落地页、只读观看、撤销后断开");

    // 6. SSH 服务分享（R164）：浏览器档“在浏览器里打开 SSH 终端” → 主机密钥指纹与分享者一致 → 错误密码可重试 →
    // 登录、whoami → 撤销后会话断开并显示失效。SSH 客户端是按需加载的独立 WebAssembly 模块。
    if (!sshdInfo) {
      log("跳过 SSH 服务分享（第 6 步）：没有给 --sshd");
    } else {
    const sshShare = nexus("home", ["share", "create", "--service", "ssh", "--ttl", "1h", "--json"]);
    if (sshShare.kind !== "tcp" || sshShare.proto !== "ssh" || sshShare.view_only !== false) {
      throw new Error(`SSH 分享：${JSON.stringify(sshShare)}`);
    }
    if (sshShare.host_key_fingerprint !== sshdInfo.fingerprint || !sshShare.url.includes(`&hk=${sshdInfo.fingerprint}`)) {
      throw new Error(`分享者看到的主机密钥指纹 ${sshShare.host_key_fingerprint} 与服务端 ${sshdInfo.fingerprint} 不一致`);
    }
    const sshPage = await guestCtx.newPage();
    sshPage.on("pageerror", (e) => console.log("SSH 分享页异常：", e.message));
    sshPage.on("console", (m) => { if (m.type() === "error") console.log("SSH 分享页错误：", m.text()); });
    const sshModuleLoads = [];
    sshPage.on("request", (r) => { if (r.url().includes("/ssh-pkg/")) sshModuleLoads.push(r.url()); });
    await sshPage.goto(sshShare.url);
    await sshPage.waitForSelector("#share-body .share-tier[data-tier='browser'][data-available='true'] .share-ssh-open", { timeout: 20000 });
    const sshTiers = await sshPage.$$eval("#share-body .share-tier", (els) => els.map((e) => e.dataset.tier));
    if (sshTiers.join() !== "browser,desktop,mobile") throw new Error(`SSH 分享落地页的三档：${sshTiers}`);
    const openText = await sshPage.textContent("#share-body .share-ssh-open");
    if (openText !== "在浏览器里打开 SSH 终端") throw new Error(`浏览器档按钮：${openText}`);
    const sshMeta = await sshPage.textContent("#share-meta");
    if (!sshMeta.includes("交互终端") || !sshMeta.includes("端到端加密")) throw new Error(`SSH 分享元信息：${sshMeta}`);
    if (sshModuleLoads.length) throw new Error("SSH 模块应当在点开终端后才加载");
    await sshPage.click("#share-body .share-ssh-open");
    await sshPage.waitForSelector("#share-body .share-ssh-hostkey[data-verdict='match']", { timeout: 30000 });
    if (!sshModuleLoads.length) throw new Error("点开后应当加载 SSH 模块");
    const shownFp = (await sshPage.textContent("#share-body .share-ssh-fingerprint")).trim();
    if (shownFp !== sshdInfo.fingerprint) throw new Error(`访客页显示的指纹 ${shownFp}，服务端 ${sshdInfo.fingerprint}`);
    await sshPage.click("#share-body .share-ssh-accept");
    await sshPage.waitForSelector("#share-body .share-ssh-login", { timeout: 20000 });
    await sshPage.fill("#share-body .share-ssh-user", "guest");
    await sshPage.fill("#share-body .share-ssh-password", "wrong");
    await sshPage.click("#share-body .share-ssh-login-go");
    await sshPage.waitForSelector("#share-body .share-ssh-error:not([hidden])", { timeout: 20000 });
    if ((await sshPage.inputValue("#share-body .share-ssh-password")) !== "") throw new Error("提交后密码框应当清空");
    await sshPage.fill("#share-body .share-ssh-password", "pa55");
    await sshPage.click("#share-body .share-ssh-login-go");
    await sshPage.waitForSelector("#share-body .share-ssh-xterm .xterm-rows", { timeout: 20000 });
    const sshRows = () => sshPage.$eval("#share-body .share-ssh-xterm .xterm-rows", (e) => e.innerText);
    await waitFor("SSH 提示符", async () => (await sshRows()).includes("$"), 20000);
    await sshPage.click("#share-body .share-ssh-xterm");
    await sshPage.keyboard.type("whoami");
    await sshPage.keyboard.press("Enter");
    await waitFor("whoami 输出", async () => /\nguest\s*\n/.test(await sshRows()), 20000);
    nexus("home", ["share", "revoke", sshShare.id, "--json"]);
    await sshPage.waitForSelector("#share-body .share-ssh-notice .share-state[data-state='expired']", { timeout: 30000 });
    const sshStore = await sshPage.evaluate(async () => ({ local: localStorage.length, session: sessionStorage.length,
      idb: (await indexedDB.databases()).length, cookies: document.cookie }));
    if (sshStore.local || sshStore.session || sshStore.idb || sshStore.cookies) throw new Error(`SSH 分享页留下了存储：${JSON.stringify(sshStore)}`);
    await sshPage.close();
    log("SSH 服务分享：三档落地页、指纹一致、浏览器内登录、撤销后断开");
    }
  } finally {
    await guestCtx.close();
  }

  // 体积预算（FP-2.5-04）。
  const wasm = new Uint8Array(await fetch(`${pageUrl}/pkg/nexus_web_bg.wasm`).then((r) => r.arrayBuffer()));
  const gzipBytes = gzipSync(wasm, { level: 9 }).length;
  if (gzipBytes > 1.25 * 1024 * 1024) throw new Error(`WebAssembly gzip 后 ${gzipBytes} 字节，超过 1.25 MB 预算`);

  console.log(JSON.stringify({
    result: "通过", steps, step_count: steps.length, login_ms: loginMs, login_to_prompt_ms: toPromptMs,
    wasm_bytes: wasm.byteLength, wasm_gzip_bytes: gzipBytes,
  }));
} catch (e) {
  console.error("失败：", e.message);
  process.exitCode = 1;
} finally {
  if (browser) await browser.close();
  for (const c of children) c.kill("SIGTERM");
}
