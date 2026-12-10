// 手机视口下的网页终端（R169 辅助键与视口、R170 会话选择）：真实的 Chromium（触屏、390×844）+ 虚拟认证器 + 两台设备的常驻程序。
// laptop 是开发用的锚点（页面和中继），home 只以它为中继；与 run.mjs 相同的拓扑，只走手机终端这一条路径。
// 软键盘无法在无头浏览器里真正弹出：用两种方式模拟——缩小布局视口（Android 默认行为）与只缩小 visualViewport（iOS 行为）。
//
// 用法：node mobile-terminal.mjs --nexus <nexus 可执行文件> --dist <web/dist> [--chrome <路径>] [--page-port 8090] [--shots <截图目录>]
//
// covers: R169, R170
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

const root = mkdtempSync(join(tmpdir(), "nexus-web-mobile-"));
const pageUrl = `http://localhost:${opt["page-port"]}`;
const children = [];
const t0 = Date.now();
const log = (...a) => console.log(`[${((Date.now() - t0) / 1000).toFixed(1)}s]`, ...a);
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
const shot = async (page, name) => { if (opt.shots) await page.screenshot({ path: join(opt.shots, `${name}.png`) }); };
const sessionOf = (name) => (nexus("home", ["session", "ls", "home", "--json"]).sessions || []).find((s) => s.name === name);

let browser;
try {
  const daemonArgs = {
    laptop: ["--anchor-dev", `127.0.0.1:${opt["page-port"]}`, "--page-dir", opt.dist],
    home: ["--relay", pageUrl],
  };
  for (const n of ["laptop", "home"]) {
    mkdirSync(join(root, n), { recursive: true });
    const p = spawn(opt.nexus, ["--data-dir", dataDir(n), "daemon", "--name", n, ...daemonArgs[n], "--no-discovery",
      "--agent-socket", join(root, n, "agent.sock")], {
      env: { ...process.env, HOME: join(root, n), SHELL: "/bin/sh", PS1: "$ " }, stdio: "ignore",
    });
    children.push(p);
  }
  await waitFor("锚点", () => fetch(pageUrl).then((r) => r.ok));
  await waitFor("常驻程序", () => nexus("laptop", ["status", "--json"]) && nexus("home", ["status", "--json"]));
  nexus("laptop", ["init", "--skip-recovery-check", "--name", "laptop", "--json"]);
  const { code } = nexus("home", ["join", "--json"]);
  nexus("laptop", ["device", "approve", code, "--name", "home", "--json"]);
  nexus("laptop", ["anchor", "set", pageUrl, "--json"]);
  log("网络就绪");

  browser = await chromium.launch({ executablePath: opt.chrome, args: ["--no-sandbox"] });
  const phone = { viewport: { width: 390, height: 844 }, isMobile: true, hasTouch: true, deviceScaleFactor: 3 };
  const context = await browser.newContext(phone);
  const page = await context.newPage();
  const pageErrors = [];
  page.on("pageerror", (e) => { pageErrors.push(e.message); console.log("页面异常：", e.message); });
  const cdp = await context.newCDPSession(page);
  await cdp.send("WebAuthn.enable");
  await cdp.send("WebAuthn.addVirtualAuthenticator", {
    options: { protocol: "ctap2", transport: "internal", hasResidentKey: true, hasUserVerification: true,
      isUserVerified: true, automaticPresenceSimulation: true },
  });
  const { url } = nexus("laptop", ["web", "enroll", "--label", "phone", "--grant", "term.session.*@**", "--grant", "node.info@**", "--json"]);
  await page.goto(url);
  await page.tap("#enroll-go");
  await page.waitForSelector("text=已登记为 phone", { timeout: 20000 });
  await page.goto(pageUrl);
  await page.tap("#login-go");
  await page.waitForSelector("#device-list li", { timeout: 20000 });
  const homeRow = page.locator("#device-list li:has-text('home')");
  const screen = () => page.$eval("#xterm .xterm-rows", (e) => e.innerText);
  const title = () => page.textContent("#term-title");
  log("手机视口登录");

  // F170-3 空态 → F170-2 非法名称本地提示 → 新名称 build 打开即新建。
  await homeRow.locator(".open-terminal").tap();
  await page.waitForSelector(".term-picker-empty", { timeout: 20000 });
  if ((await page.textContent(".term-picker-empty")) !== "这台设备上还没有会话，打开即新建 main") throw new Error("空态文案不对");
  await shot(page, "1-picker-empty");
  if ((await title()) !== "home / 会话") throw new Error(`会话选择的标题：${await title()}`);
  await page.fill("#term-new-name", "my session");
  await page.tap("#term-open");
  await page.waitForSelector(".term-picker-invalid:has-text('只能用字母、数字、- 和 _')");
  if (sessionOf("my session")) throw new Error("非法名称不应发出请求");
  await page.fill("#term-new-name", "build");
  await page.tap("#term-open");
  await waitFor("build 的提示符", async () => (await screen()).includes("$"), 20000);
  if ((await title()) !== "home / build") throw new Error(`终端标题：${await title()}`);
  if (!sessionOf("build")) throw new Error("home 上应当新建了会话 build");
  log("会话选择：空态、非法名称、新建 build");

  // F169-1：手机视口显示辅助键栏，键栏在可见区域底部。
  const bar = page.locator("#terminal .term-keys");
  await bar.waitFor();
  const keys = await bar.locator(".term-key").allTextContents();
  const want = ["Esc", "Tab", "Ctrl", "Alt", "↑", "↓", "←", "→", "|", "~", "/", "-", "Home", "End", "PgUp", "PgDn", "粘贴"];
  if (keys.join(" ") !== want.join(" ")) throw new Error(`辅助键：${keys}`);
  const barBox = async () => bar.boundingBox();
  const vh = () => page.evaluate(() => Math.round(visualViewport.height));
  if (Math.abs((await barBox()).y + (await barBox()).height - (await vh())) > 2) throw new Error("辅助键栏不在可见区域底部");
  await shot(page, "2-terminal-keybar");
  log("辅助键栏显示在底部");

  // F169-2/3：在对端读取原始字节。sh 的 read 读一行，od 显示十六进制。
  const key = (id) => page.tap(`#terminal .term-key[data-key='${id}']`);
  const bytesOf = async (marker, input) => {
    await page.keyboard.type(`read -r x; printf '%s' "$x" | od -An -tx1 | sed 's/^/${marker}:/'\n`);
    await input();
    await page.keyboard.press("Enter");
    return waitFor(`${marker} 的字节`, async () => {
      const line = (await screen()).split("\n").find((l) => l.startsWith(`${marker}:`));
      return line ? line.slice(marker.length + 1).trim() : null;
    });
  };
  const ctrlA = await bytesOf("CA", async () => { await key("ctrl"); await page.keyboard.type("a"); });
  if (ctrlA !== "01") throw new Error(`Ctrl 后输入 a：${ctrlA}`);
  if ((await page.getAttribute("#terminal .term-key[data-key='ctrl']", "aria-pressed")) !== "false") throw new Error("Ctrl 用后没有解除");
  const up = await bytesOf("UP", () => key("up"));
  if (up !== "1b 5b 41") throw new Error(`↑：${up}`);
  const mixed = await bytesOf("MX", async () => { await key("esc"); await key("tab"); await key("home"); await key("pgup"); await key("tilde"); });
  if (mixed !== "1b 09 1b 5b 48 1b 5b 35 7e 7e") throw new Error(`Esc Tab Home PgUp ~：${mixed}`);
  const ctrlLeft = await bytesOf("CL", async () => { await key("ctrl"); await key("left"); });
  if (ctrlLeft !== "1b 5b 31 3b 35 44") throw new Error(`Ctrl+←：${ctrlLeft}`);
  // 再点一下取消锁定：不发字节，下一个 a 原样。
  const cancelled = await bytesOf("CN", async () => { await key("ctrl"); await key("ctrl"); await page.keyboard.type("a"); });
  if (cancelled !== "61") throw new Error(`取消 Ctrl 后输入 a：${cancelled}`);
  // Ctrl+C 打断正在运行的命令。
  await page.keyboard.type("sleep 30; echo slept-$((3+4))\n");
  await new Promise((r) => setTimeout(r, 500));
  await key("ctrl");
  await page.keyboard.type("c");
  await page.keyboard.type("echo after-$((1+1))\n");
  await waitFor("Ctrl+C 打断 sleep", async () => (await screen()).includes("after-2"), 5000);
  if ((await screen()).includes("slept-7")) throw new Error("Ctrl+C 没有打断 sleep");
  log("一次性 Ctrl、方向键、Esc/Tab/Home/PgUp/~、Ctrl+C 字节正确");

  // F169-5：剪贴板读取被拒时提示，不发字节。
  const before = await screen();
  await key("paste");
  await page.waitForSelector("#status:has-text('浏览器不允许读取剪贴板，请长按终端粘贴')", { timeout: 5000 });
  await new Promise((r) => setTimeout(r, 500));
  if ((await screen()) !== before) throw new Error("剪贴板被拒后终端内容变了");
  // 允许读剪贴板后，粘贴按普通输入发出。
  await context.grantPermissions(["clipboard-read", "clipboard-write"], { origin: pageUrl });
  await page.evaluate(() => navigator.clipboard.writeText("echo pasted-$((3*3))"));
  await key("paste");
  await waitFor("粘贴的内容回显", async () => (await screen()).includes("echo pasted-$((3*3))"));
  await page.keyboard.press("Enter");
  await waitFor("粘贴后执行", async () => (await screen()).includes("pasted-9"));
  log("粘贴：被拒时提示不发送；允许时按输入发出");

  // F169-4：软键盘弹出（可见高度变小）→ 行数减少并发给对端；收起后恢复。
  await waitFor("尺寸稳定", async () => sessionOf("build")?.rows > 0);
  const rows0 = await page.evaluate(() => document.querySelector("#xterm .xterm-rows").childElementCount);
  const peer0 = sessionOf("build").rows;
  // Android：布局视口一起变小。
  await page.setViewportSize({ width: 390, height: 480 });
  await waitFor("Android 键盘弹出后对端行数减少", async () => sessionOf("build").rows < peer0);
  const peerOpen = sessionOf("build").rows;
  if (Math.abs((await barBox()).y + (await barBox()).height - (await vh())) > 2) throw new Error("键盘弹出后辅助键栏被挡住");
  await page.setViewportSize({ width: 390, height: 844 });
  await waitFor("Android 键盘收起后恢复", async () => sessionOf("build").rows === peer0);
  // iOS：布局视口不变，只有 visualViewport 变小。
  await page.evaluate(() => {
    const proto = Object.getPrototypeOf(window.visualViewport);
    const real = Object.getOwnPropertyDescriptor(proto, "height");
    window.__restoreVV = () => { Object.defineProperty(proto, "height", real); visualViewport.dispatchEvent(new Event("resize")); };
    Object.defineProperty(proto, "height", { configurable: true, get: () => 500 });
    visualViewport.dispatchEvent(new Event("resize"));
  });
  await waitFor("iOS 键盘弹出后对端行数减少", async () => sessionOf("build").rows < peer0);
  const iosOpen = sessionOf("build").rows;
  await shot(page, "3-ios-keyboard");
  const iosBarBottom = await page.evaluate(() => document.querySelector("#terminal .term-keys").getBoundingClientRect().bottom);
  if (Math.abs(iosBarBottom - 500) > 2) throw new Error(`iOS 键盘弹出后辅助键栏底边 ${iosBarBottom}，应在可见区域底部 500`);
  await page.evaluate(() => window.__restoreVV());
  await waitFor("iOS 键盘收起后恢复", async () => sessionOf("build").rows === peer0);
  log(`视口：页面 ${rows0} 行、对端 ${peer0} 行 → Android 键盘 ${peerOpen} 行、iOS 键盘 ${iosOpen} 行 → 收起后 ${peer0} 行`);

  // F170-1：离开后再点「终端」，列出 build（以及刚才没建的 main 不在），点 build 进入。
  await page.tap("#term-leave");
  await page.waitForSelector("#device-list li");
  await homeRow.locator(".open-terminal").tap();
  await page.waitForSelector(".term-session[data-session='build']", { timeout: 20000 });
  await shot(page, "4-picker-list");
  const listed = await page.$$eval(".term-session", (els) => els.map((e) => e.dataset.session));
  if (listed.join() !== "build") throw new Error(`会话列表：${listed}`);
  const meta = await page.textContent(".term-session[data-session='build'] .term-session-meta");
  if (meta !== "无客户端连接") throw new Error(`客户端数：${meta}`);
  await page.tap(".term-session[data-session='build']");
  await waitFor("回到 build", async () => (await screen()).includes("pasted-9"), 20000);
  if ((await title()) !== "home / build") throw new Error(`终端标题：${await title()}`);
  log("会话列表：列出 build、客户端数、点选进入");

  // F170-4：能列出但没有终端授权时，进入失败并说明（权限不因列表放宽）。
  const ctx2 = await browser.newContext(phone);
  const page2 = await ctx2.newPage();
  const cdp2 = await ctx2.newCDPSession(page2);
  await cdp2.send("WebAuthn.enable");
  await cdp2.send("WebAuthn.addVirtualAuthenticator", {
    options: { protocol: "ctap2", transport: "internal", hasResidentKey: true, hasUserVerification: true,
      isUserVerified: true, automaticPresenceSimulation: true },
  });
  const listOnly = nexus("laptop", ["web", "enroll", "--label", "lister", "--grant", "term.session.list@**", "--grant", "node.info@**", "--json"]);
  await page2.goto(listOnly.url);
  await page2.tap("#enroll-go");
  await page2.waitForSelector("text=已登记为 lister", { timeout: 20000 });
  await page2.goto(pageUrl);
  await page2.tap("#login-go");
  await page2.waitForSelector("#device-list li", { timeout: 20000 });
  await page2.locator("#device-list li:has-text('home') .open-terminal").tap();
  await page2.waitForSelector(".term-session[data-session='build']", { timeout: 20000 });
  await page2.tap(".term-session[data-session='build']");
  await page2.waitForSelector("#device-list li", { timeout: 20000 });
  const denied = await page2.textContent("#error");
  if (!denied) throw new Error("没有终端授权时应说明进入失败");
  log(`只有列出授权：进入失败并说明（${denied.trim().slice(0, 60)}）`);
  await ctx2.close();

  // F170-3：读不到会话列表（这把通行密钥没有 term.session.list）时说明原因，仍可打开 main。
  const ctx3 = await browser.newContext(phone);
  const page3 = await ctx3.newPage();
  const cdp3 = await ctx3.newCDPSession(page3);
  await cdp3.send("WebAuthn.enable");
  await cdp3.send("WebAuthn.addVirtualAuthenticator", {
    options: { protocol: "ctap2", transport: "internal", hasResidentKey: true, hasUserVerification: true,
      isUserVerified: true, automaticPresenceSimulation: true },
  });
  const attachOnly = nexus("laptop", ["web", "enroll", "--label", "attacher", "--grant", "term.session.attach@**", "--grant", "node.info@**", "--json"]);
  await page3.goto(attachOnly.url);
  await page3.tap("#enroll-go");
  await page3.waitForSelector("text=已登记为 attacher", { timeout: 20000 });
  await page3.goto(pageUrl);
  await page3.tap("#login-go");
  await page3.waitForSelector("#device-list li", { timeout: 20000 });
  await page3.locator("#device-list li:has-text('home') .open-terminal").tap();
  await page3.waitForSelector(".term-picker-error", { timeout: 20000 });
  const why = await page3.textContent(".term-picker-error");
  await shot(page3, "5-picker-error");
  if (!why.includes("读不到会话列表") || !why.includes("仍可直接打开 main")) throw new Error(`读取失败说明：${why}`);
  await page3.tap("#term-open");
  await waitFor("仍可打开 main", async () => (await page3.$eval("#xterm .xterm-rows", (e) => e.innerText)).includes("$"), 20000);
  log(`列出失败：${why.trim()}；仍可打开 main`);
  await ctx3.close();

  // F169-6：访客的只读终端不显示辅助键。
  const share = nexus("home", ["share", "create", "--terminal", "build", "--ttl", "1h", "--json"]);
  const guest = await browser.newContext(phone);
  const gp = await guest.newPage();
  await gp.goto(share.url);
  await gp.waitForSelector("#share-body .share-xterm .xterm-rows", { timeout: 20000 });
  if (await gp.locator(".term-keys").count()) throw new Error("访客只读终端不应显示辅助键");
  await guest.close();
  log("访客只读终端没有辅助键");

  // F169-1：桌面宽屏、无触屏不显示辅助键。
  await page.tap("#term-leave");
  await page.waitForSelector("#device-list li");
  const desk = await browser.newContext({ viewport: { width: 1280, height: 800 } });
  const dp = await desk.newPage();
  const cdpd = await desk.newCDPSession(dp);
  await cdpd.send("WebAuthn.enable");
  await cdpd.send("WebAuthn.addVirtualAuthenticator", {
    options: { protocol: "ctap2", transport: "internal", hasResidentKey: true, hasUserVerification: true,
      isUserVerified: true, automaticPresenceSimulation: true },
  });
  const deskKey = nexus("laptop", ["web", "enroll", "--label", "desk", "--grant", "term.session.*@**", "--grant", "node.info@**", "--json"]);
  await dp.goto(deskKey.url);
  await dp.click("#enroll-go");
  await dp.waitForSelector("text=已登记为 desk", { timeout: 20000 });
  await dp.goto(pageUrl);
  await dp.click("#login-go");
  await dp.waitForSelector("#device-list li", { timeout: 20000 });
  await dp.locator("#device-list li:has-text('home') .open-terminal").click();
  await dp.click(".term-session[data-session='build']", { timeout: 20000 });
  await waitFor("桌面进入 build", async () => (await dp.$eval("#xterm .xterm-rows", (e) => e.innerText)).includes("$"), 20000);
  if (await dp.locator(".term-keys").count()) throw new Error("桌面宽屏无触屏不应显示辅助键");
  await desk.close();
  log("桌面宽屏无触屏不显示辅助键");

  if (pageErrors.length) throw new Error(`页面异常：${pageErrors.join("; ")}`);
  console.log(JSON.stringify({ result: "通过", peer_rows: peer0, android_keyboard_rows: peerOpen, ios_keyboard_rows: iosOpen }));
} catch (e) {
  console.error("失败：", e);
  process.exitCode = 1;
} finally {
  if (browser) await browser.close();
  for (const p of children) p.kill();
}
