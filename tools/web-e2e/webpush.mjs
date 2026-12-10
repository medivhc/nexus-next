// 网页推送通知与可安装网页应用（R173）的浏览器端到端检查：真实的 Chromium + 虚拟认证器 + 两台设备的常驻程序
// + 本机回环上的假推送服务（按 RFC 8291 解密、按 RFC 8292 验 VAPID 签名）。
//
// 哪些是真的、哪些是替身（如实记在输出的 JSON 里）：
// - 真的：manifest 与图标（CDP Page.getInstallabilityErrors 判定可安装）；页面的推送卡片与 push.mjs；网页节点核心经
//   Nexus 把订阅登记到设备；设备的 RFC 8291 加密与 VAPID 签名、HTTP 发送；转发程序 sw.js 的 push 处理（推送事件由
//   CDP ServiceWorker.deliverPushMessage 交给浏览器的推送派发路径）与 showNotification。
// - 替身：PushManager.subscribe/getSubscription。无头 Chromium 连不上浏览器厂商的推送服务（FCM），而且就算能订阅，
//   推送也只能经 FCM 送达，测试截不到。所以页面里的 PushManager 换成替身：它用 WebCrypto 生成真实的 P-256 订阅密钥
//   和 auth，推送地址指向本机的假推送服务。脚本先试一次真实的 subscribe，把结果记为 real_push_service。
// - 替身：通知的点击。浏览器没有点击系统通知的接口，脚本在转发程序里派发一个合成的 notificationclick；
//   页面开着时它让页面切到收件箱。页面关着时的 clients.openWindow 需要真实的用户点击，这里不验证。
//
// 用法：node webpush.mjs --nexus <nexus 可执行文件> --dist <web/dist> [--chrome <路径>] [--page-port 8110] [--shots <截图目录>]
//
// covers: R173
import { chromium } from "playwright-core";
import { spawn, execFileSync } from "node:child_process";
import { createServer } from "node:http";
import crypto from "node:crypto";
import { mkdtempSync, mkdirSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { parseArgs } from "node:util";

const { values: opt } = parseArgs({
  options: {
    nexus: { type: "string" },
    dist: { type: "string" },
    chrome: { type: "string", default: "/usr/bin/google-chrome" },
    "page-port": { type: "string", default: "8110" },
    shots: { type: "string" },
  },
});
for (const k of ["nexus", "dist"]) if (!opt[k]) throw new Error(`缺少 --${k}`);

const root = mkdtempSync(join(tmpdir(), "nexus-web-push-"));
const pageUrl = `http://localhost:${opt["page-port"]}`;
const children = [];
const t0 = Date.now();
const log = (...a) => console.log(`[${((Date.now() - t0) / 1000).toFixed(1)}s]`, ...a);
const evidence = { real_push_service: null, push_events: "cdp-deliverPushMessage", notification_click: "synthetic", subscription: "stubbed-pushmanager" };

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

// ---- 假推送服务：记下每个请求（请求行、头、正文），按状态码回应 ----

const pushed = [];
let pushStatus = 201;
const pushServer = createServer((req, res) => {
  const chunks = [];
  req.on("data", (c) => chunks.push(c));
  req.on("end", () => {
    pushed.push({ method: req.method, url: req.url, headers: req.headers, raw: req.rawHeaders.join("\n"), body: Buffer.concat(chunks) });
    res.writeHead(pushStatus, { "Content-Length": "0" });
    res.end();
  });
});
await new Promise((r) => pushServer.listen(0, "127.0.0.1", r));
const pushBase = `http://127.0.0.1:${pushServer.address().port}`;

const unb64 = (s) => Buffer.from(s, "base64url");

/** RFC 8291：用订阅私钥解开 aes128gcm 消息体。 */
function decrypt(body, sub) {
  const salt = body.subarray(0, 16);
  const rs = body.readUInt32BE(16);
  const idlen = body[20];
  const keyid = body.subarray(21, 21 + idlen);
  const sealed = body.subarray(21 + idlen);
  if (rs < 18 || idlen !== 65) throw new Error(`aes128gcm 头不对：rs=${rs} idlen=${idlen}`);
  const ecdh = crypto.createECDH("prime256v1");
  ecdh.setPrivateKey(unb64(sub.priv.d));
  const shared = ecdh.computeSecret(keyid);
  const uaPublic = unb64(sub.keys.p256dh);
  const info = Buffer.concat([Buffer.from("WebPush: info\0"), uaPublic, keyid]);
  const ikm = Buffer.from(crypto.hkdfSync("sha256", shared, unb64(sub.keys.auth), info, 32));
  const cek = Buffer.from(crypto.hkdfSync("sha256", ikm, salt, Buffer.from("Content-Encoding: aes128gcm\0"), 16));
  const nonce = Buffer.from(crypto.hkdfSync("sha256", ikm, salt, Buffer.from("Content-Encoding: nonce\0"), 12));
  const d = crypto.createDecipheriv("aes-128-gcm", cek, nonce);
  d.setAuthTag(sealed.subarray(sealed.length - 16));
  let plain = Buffer.concat([d.update(sealed.subarray(0, sealed.length - 16)), d.final()]);
  let end = plain.length;
  while (end > 0 && plain[end - 1] === 0) end--;
  if (plain[end - 1] !== 2) throw new Error("最后一条记录应以 0x02 结尾");
  return plain.subarray(0, end - 1).toString();
}

/** RFC 8292：Authorization: vapid t=<JWT>, k=<公钥>；k 是订阅时的 applicationServerKey，签名对，aud 是推送地址的源。 */
function verifyVapid(authorization, sub) {
  const m = /^vapid t=([^,]+), k=(.+)$/.exec(authorization || "");
  if (!m) throw new Error(`不是 vapid 授权：${authorization}`);
  const [jwt, k] = [m[1], m[2]];
  if (k !== sub.asKey) throw new Error("k 应当是订阅时的 applicationServerKey");
  const [h, c, s] = jwt.split(".");
  const header = JSON.parse(unb64(h));
  const claims = JSON.parse(unb64(c));
  if (header.alg !== "ES256") throw new Error(`alg ${header.alg}`);
  if (claims.aud !== new URL(sub.endpoint).origin) throw new Error(`aud ${claims.aud}`);
  const now = Date.now() / 1000;
  if (!(claims.exp > now && claims.exp <= now + 24 * 3600)) throw new Error(`exp ${claims.exp}`);
  if (!String(claims.sub).startsWith("mailto:")) throw new Error(`sub ${claims.sub}`);
  const raw = unb64(k);
  const key = crypto.createPublicKey({ key: { kty: "EC", crv: "P-256", x: raw.subarray(1, 33).toString("base64url"), y: raw.subarray(33).toString("base64url") }, format: "jwk" });
  if (!crypto.verify("sha256", Buffer.from(`${h}.${c}`), { key, dsaEncoding: "ieee-p1363" }, unb64(s))) throw new Error("VAPID 签名不对");
  return claims;
}

// ---- 页面里的 PushManager 替身（见文件头）：真实的 P-256 订阅密钥与 auth，推送地址指向假推送服务 ----

const STUB = ({ base, saved }) => {
  if (!self.PushManager) return;
  const b64 = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  window.__push = { sub: saved, log: [] };
  const wrap = (j) => ({
    endpoint: j.endpoint,
    toJSON: () => ({ endpoint: j.endpoint, expirationTime: null, keys: j.keys }),
    unsubscribe: async () => { window.__push.log.push(`unsubscribe ${j.endpoint}`); if (window.__push.sub && window.__push.sub.endpoint === j.endpoint) window.__push.sub = null; return true; },
  });
  PushManager.prototype.getSubscription = async function () { return window.__push.sub ? wrap(window.__push.sub) : null; };
  PushManager.prototype.subscribe = async function (opts) {
    if (!opts || opts.userVisibleOnly !== true) throw new DOMException("userVisibleOnly 必须为 true", "NotAllowedError");
    const pair = await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
    const p256dh = b64(await crypto.subtle.exportKey("raw", pair.publicKey));
    const priv = await crypto.subtle.exportKey("jwk", pair.privateKey);
    const auth = b64(crypto.getRandomValues(new Uint8Array(16)));
    const id = b64(crypto.getRandomValues(new Uint8Array(12)));
    window.__push.sub = { endpoint: `${base}/wpush/${id}`, keys: { p256dh, auth }, priv, asKey: b64(opts.applicationServerKey) };
    window.__push.log.push(`subscribe ${window.__push.sub.endpoint}`);
    return wrap(window.__push.sub);
  };
};

let browser;
let context;
let shot = async () => {};
try {
  const daemonArgs = {
    laptop: ["--anchor-dev", `127.0.0.1:${opt["page-port"]}`, "--page-dir", opt.dist],
    home: ["--relay", pageUrl],
  };
  for (const n of ["laptop", "home"]) {
    mkdirSync(join(root, n), { recursive: true });
    // 假推送服务在本机回环上、用明文 http：只有测试开关打开时设备才肯发（R136 同样的约定）。
    background(opt.nexus, ["--data-dir", dataDir(n), "daemon", "--name", n, ...daemonArgs[n], "--no-discovery",
      "--agent-socket", join(root, n, "agent.sock")], { HOME: join(root, n), SHELL: "/bin/sh", PS1: "$ ", NEXUS_PUSH_ALLOW_LOOPBACK_HTTP: "1" });
  }
  await waitFor("锚点", () => fetch(pageUrl).then((r) => r.ok));
  await waitFor("常驻程序", () => nexus("laptop", ["status", "--json"]) && nexus("home", ["status", "--json"]));
  nexus("laptop", ["init", "--skip-recovery-check", "--name", "laptop", "--json"]);
  const { code } = nexus("home", ["join", "--json"]);
  nexus("laptop", ["device", "approve", code, "--name", "home", "--json"]);
  nexus("laptop", ["anchor", "set", pageUrl, "--json"]);
  nexus("home", ["approval", "timeout", "5m", "--json"]);
  const { credential } = nexus("laptop", ["agent", "issue", "--label", "deploybot", "--ttl", "1h", "--ask", "term.exec@home", "--json"]);
  log("网络就绪");

  // 可安装性判定不认无痕会话：主上下文用持久的用户目录。另起一个浏览器给权限被拒、iPhone 两种情形。
  context = await chromium.launchPersistentContext(join(root, "chrome-profile"), {
    executablePath: opt.chrome, args: ["--no-sandbox"], viewport: { width: 390, height: 844 }, deviceScaleFactor: 3, isMobile: true, hasTouch: true,
  });
  await context.grantPermissions(["notifications"], { origin: pageUrl });
  browser = await chromium.launch({ executablePath: opt.chrome, args: ["--no-sandbox"] });
  const page = context.pages()[0] || await context.newPage();
  page.on("console", (m) => { if (m.type() === "error") console.log("页面错误：", m.text()); });
  page.on("pageerror", (e) => console.log("页面异常：", e.message));
  if (opt.shots) {
    mkdirSync(opt.shots, { recursive: true });
    shot = (name, p = page) => p.screenshot({ path: join(opt.shots, `${name}.png`), fullPage: true });
  }
  const cdp = await context.newCDPSession(page);

  // ---- F173-1：manifest 与图标，Chromium 判定可安装 ----
  await page.goto(pageUrl);
  await page.waitForSelector("#login-go", { timeout: 30000 });
  const head = await page.evaluate(() => ({
    manifest: document.querySelector("link[rel=manifest]")?.href,
    theme: document.querySelector("meta[name=theme-color]")?.content,
    apple: document.querySelector("link[rel=apple-touch-icon]")?.href,
  }));
  if (!head.manifest || !head.theme || !head.apple) throw new Error(`页面头缺少 manifest/theme-color/apple-touch-icon：${JSON.stringify(head)}`);
  const manifest = await (await fetch(head.manifest)).json();
  if (manifest.display !== "standalone" || manifest.name !== "Nexus" || !manifest.start_url) throw new Error(`manifest：${JSON.stringify(manifest)}`);
  for (const icon of [...manifest.icons.map((i) => new URL(i.src, head.manifest).href), head.apple]) {
    const r = await fetch(icon);
    const buf = Buffer.from(await r.arrayBuffer());
    if (!r.ok || buf.subarray(1, 4).toString() !== "PNG") throw new Error(`图标取不到或不是 PNG：${icon}`);
  }
  if (!manifest.icons.some((i) => i.purpose === "maskable")) throw new Error("缺少 maskable 图标");
  // 可安装性要求页面由转发程序控制（Chromium 不再要求 fetch 处理）；先等转发程序在场再问。
  const installErrors = await waitFor("可安装性判定", async () => {
    const r = await cdp.send("Page.getInstallabilityErrors");
    return r.installabilityErrors.length === 0 ? r : (evidence.installability_last = r.installabilityErrors, null);
  }, 5000).catch(async () => (await cdp.send("Page.getInstallabilityErrors")));
  evidence.installability_errors = installErrors.installabilityErrors;
  if (installErrors.installabilityErrors.length) throw new Error(`Chromium 判定不可安装：${JSON.stringify(installErrors.installabilityErrors)}`);
  const appManifest = await cdp.send("Page.getAppManifest");
  if (appManifest.errors.length) throw new Error(`manifest 解析错误：${JSON.stringify(appManifest.errors)}`);
  log("F173-1：manifest、图标、theme-color、apple-touch-icon 齐全，Page.getInstallabilityErrors 为空");

  // 真实的推送服务：试一次（无头 Chromium 通常连不上 FCM），只记录结果。
  evidence.real_push_service = await page.evaluate(async () => {
    try {
      const reg = await navigator.serviceWorker.register("sw.js", { scope: "./" });
      await navigator.serviceWorker.ready;
      const k = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign"]);
      const raw = await crypto.subtle.exportKey("raw", k.publicKey);
      const sub = await Promise.race([
        reg.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: raw }),
        new Promise((_, rej) => setTimeout(() => rej(new Error("10 秒内没有结果")), 10000)),
      ]);
      const host = new URL(sub.endpoint).host;
      await sub.unsubscribe();
      return `available (${host})`;
    } catch (e) {
      return `unavailable: ${e.name || ""} ${e.message}`;
    }
  });
  log(`真实推送服务：${evidence.real_push_service}`);

  // ---- 登录（替身 PushManager 从这里开始生效）----
  await context.addInitScript(STUB, { base: pushBase, saved: null });
  await cdp.send("WebAuthn.enable");
  const { authenticatorId } = await cdp.send("WebAuthn.addVirtualAuthenticator", {
    options: { protocol: "ctap2", transport: "internal", hasResidentKey: true, hasUserVerification: true,
      isUserVerified: true, automaticPresenceSimulation: true },
  });
  const { url } = nexus("laptop", ["web", "enroll", "--label", "phone", "--grant", "approval.*@**", "--grant", "node.info@**", "--json"]);
  await page.goto("about:blank"); // 只改 # 后面的部分不会重新载入页面
  await page.goto(url);
  await page.click("#enroll-go");
  await page.waitForSelector("text=已登记为 phone", { timeout: 20000 });
  const login = async (p) => {
    await p.goto("about:blank");
    await p.goto(pageUrl);
    await p.click("#login-go");
    await p.waitForSelector("#device-list li", { timeout: 30000 });
  };
  await login(page);
  log("通行密钥登录");

  // ---- 推送卡片：打开推送，各设备登记结果 ----
  await page.tap("[data-nav='inbox']");
  const card = page.locator("#push-card");
  await card.waitFor({ state: "visible", timeout: 15000 });
  const toggle = card.getByRole("switch", { name: "推送通知" });
  if ((await toggle.getAttribute("aria-checked")) !== "false") throw new Error("开关一开始应当是关");
  await shot("1-push-off");
  await toggle.tap();
  await waitFor("开关打开", async () => (await toggle.getAttribute("aria-checked")) === "true", 20000);
  const results = await card.locator(".push-result").evaluateAll((els) => els.map((e) => [e.dataset.device, e.dataset.result, e.textContent]));
  const summary = await card.locator(".push-summary-value").textContent();
  if (JSON.stringify(results.map((r) => r.slice(0, 2))) !== JSON.stringify([["home", "registered"], ["laptop", "registered"]])) {
    throw new Error(`各设备登记结果：${JSON.stringify(results)}`);
  }
  if (summary !== "已登记 2 台") throw new Error(`摘要：${summary}`);
  const sub = await page.evaluate(() => window.__push.sub);
  const status = nexus("home", ["push", "status", "--json"]);
  if (!status.targets.some((t) => t.device === "web:phone" && t.endpoint_host === "127.0.0.1")) throw new Error(`home 上没有网页推送登记：${JSON.stringify(status)}`);
  const doctor = JSON.parse(execFileSync(opt.nexus, ["--data-dir", dataDir("home"), "doctor", "--json"], { env: nexusEnv("home"), encoding: "utf8" }).trim());
  const check = doctor.checks.find((c) => c.name === "push:web:phone");
  if (!check || !check.detail.includes("未测")) throw new Error(`doctor：${JSON.stringify(check)}`);
  await shot("2-push-on");
  log(`打开推送：${summary}；home 的 push status 与 doctor 列出 web:phone`);

  // ---- F173-2：agent 命中 ask → home 发出加密、带 VAPID 的推送，解密后只有句柄 ----
  const marker = "zq-secret-cmd";
  const agent = spawn(opt.nexus, ["--data-dir", dataDir("laptop"), "exec", "home", "--reason", "迁移生产库", "--", "echo", marker], {
    env: { ...nexusEnv("laptop"), NEXUS_AGENT: credential }, stdio: ["ignore", "pipe", "ignore"],
  });
  children.push(agent);
  let stdout = "";
  let closed = false;
  agent.stdout.setEncoding("utf8");
  agent.stdout.on("data", (c) => { stdout += c; });
  agent.once("close", () => { closed = true; });
  const p = await waitFor("推送服务收到推送", () => pushed[0], 20000);
  if (p.method !== "POST" || p.url !== new URL(sub.endpoint).pathname) throw new Error(`请求：${p.method} ${p.url}`);
  if (p.headers["content-encoding"] !== "aes128gcm") throw new Error(`Content-Encoding：${p.headers["content-encoding"]}`);
  if (p.headers["user-agent"]) throw new Error("推送不应带 User-Agent");
  const claims = verifyVapid(p.headers.authorization, sub);
  const handle = decrypt(p.body, sub);
  if (!/^[0-9a-f]{64}$/.test(handle)) throw new Error(`解密后应当只有句柄：${handle}`);
  const seen = p.raw + p.body.toString("latin1");
  for (const s of ["deploybot", marker, "迁移生产库", "term.exec", "home", "laptop", "phone", handle]) {
    if (seen.includes(s)) throw new Error(`推送服务看到了 ${s}`);
  }
  evidence.vapid_aud = claims.aud;
  log("F173-2：推送服务收到 aes128gcm + VAPID（ES256 验签通过），解密后只有 64 位十六进制句柄，请求里没有任何业务信息");

  // 推送交给转发程序：显示“Nexus · 有新的待办，点开查看”。
  const regs = [];
  cdp.on("ServiceWorker.workerRegistrationUpdated", (e) => regs.push(...e.registrations));
  await cdp.send("ServiceWorker.enable");
  const reg = await waitFor("转发程序的注册", () => regs.find((r) => r.scopeURL === `${pageUrl}/` && !r.isDeleted));
  await cdp.send("ServiceWorker.deliverPushMessage", { origin: pageUrl, registrationId: reg.registrationId, data: handle });
  const shown = await waitFor("通知", () => page.evaluate(async () => {
    const r = await navigator.serviceWorker.getRegistration("./");
    const ns = await r.getNotifications();
    return ns.length ? ns.map((n) => ({ title: n.title, body: n.body, tag: n.tag, url: n.data && n.data.url })) : null;
  }), 10000);
  if (shown[0].title !== "Nexus" || shown[0].body !== "有新的待办，点开查看" || shown[0].url !== `${pageUrl}/#inbox`) {
    throw new Error(`通知：${JSON.stringify(shown)}`);
  }
  log(`转发程序显示通知：${shown[0].title} · ${shown[0].body}`);

  // 点开（合成的 notificationclick）：开着的门户切到收件箱，单子从设备取回，放行。
  await page.tap("[data-nav='devices']");
  const sw = await waitFor("转发程序", () => context.serviceWorkers().filter((w) => w.url() === `${pageUrl}/sw.js`).at(-1));
  const clickInfo = await sw.evaluate(async () => {
    const [n] = await self.registration.getNotifications();
    let err = "";
    try { self.dispatchEvent(new NotificationEvent("notificationclick", { notification: n })); } catch (e) { err = String(e); /* 合成事件的 waitUntil 会抛出 */ }
    const ws = await self.clients.matchAll({ type: "window", includeUncontrolled: true });
    return { err, windows: ws.map((w) => w.url) };
  });
  await waitFor("切到收件箱", async () => (await page.locator("#panel-inbox").isVisible()), 10000);
  const ticket = page.locator("#inbox #approval-list .approval").filter({ hasText: `echo ${marker}` });
  await ticket.waitFor({ timeout: 15000 });
  await shot("3-inbox-after-click");
  await ticket.getByRole("button", { name: "放行一次", exact: true }).tap();
  await waitFor("放行后命令退出", () => closed, 15000);
  if (agent.exitCode !== 0 || stdout !== `${marker}\n`) throw new Error(`放行后命令输出不对：${agent.exitCode} ${stdout}`);
  log("点开通知：门户切到收件箱，从设备取回单子并放行");

  // ---- F173-3：网页关闭推送 → 各设备删除登记，之后不再推送 ----
  const homeHasWeb = () => nexus("home", ["push", "status", "--json"]).targets.some((t) => t.device === "web:phone");
  const askOnce = (tag) => {
    const a = spawn(opt.nexus, ["--data-dir", dataDir("laptop"), "exec", "home", "--", "echo", tag], {
      env: { ...nexusEnv("laptop"), NEXUS_AGENT: credential }, stdio: "ignore",
    });
    children.push(a);
    return a;
  };
  await page.tap("[data-nav='inbox']");
  await toggle.tap();
  await waitFor("开关关闭", async () => (await toggle.getAttribute("aria-checked")) === "false", 20000);
  await waitFor("home 删除登记", () => !homeHasWeb());
  if (!(await page.evaluate(() => window.__push.log.some((l) => l.startsWith("unsubscribe"))))) throw new Error("关闭推送应当退订");
  let count = pushed.length;
  askOnce("after-off");
  await new Promise((r) => setTimeout(r, 3000));
  if (pushed.length !== count) throw new Error("关闭推送后不应再推送");
  log("F173-3：关闭推送后 home 删除登记、页面退订、不再推送");

  // ---- 「退出并清理」：先关闭推送，再注销转发程序 ----
  await toggle.tap();
  await waitFor("再次打开", async () => (await toggle.getAttribute("aria-checked")) === "true", 20000);
  await waitFor("home 再次登记", () => homeHasWeb());
  await page.click("#logout");
  await page.waitForSelector("#login-go", { state: "visible", timeout: 20000 });
  await waitFor("退出后 home 删除登记", () => !homeHasWeb());
  const regsAfterLogout = await page.evaluate(async () => (await navigator.serviceWorker.getRegistrations()).length);
  if (regsAfterLogout !== 0) throw new Error(`退出并清理后仍有 ${regsAfterLogout} 个转发程序注册`);
  log("退出并清理：各设备删除登记、转发程序注销");

  // ---- 关闭页面（不退出）：有推送订阅的转发程序留下，之后的推送照样显示通知 ----
  await page.click("#login-go");
  await page.waitForSelector("#device-list li", { timeout: 30000 });
  await page.tap("[data-nav='inbox']");
  await toggle.tap();
  await waitFor("第三次打开", async () => (await toggle.getAttribute("aria-checked")) === "true", 20000);
  const sub3 = await page.evaluate(() => window.__push.sub);
  // 通行密钥（虚拟认证器跟着页面）：搬到后面的浏览器上下文里用。
  const { credentials } = await cdp.send("WebAuthn.getCredentials", { authenticatorId });
  await page.close();
  const keep = await context.newPage();
  const cdp2 = await context.newCDPSession(keep);
  const regs2 = [];
  cdp2.on("ServiceWorker.workerRegistrationUpdated", (e) => regs2.push(...e.registrations));
  await cdp2.send("ServiceWorker.enable");
  await new Promise((r) => setTimeout(r, 1500));
  const alive = regs2.filter((r) => r.scopeURL === `${pageUrl}/`);
  if (!alive.length || alive[alive.length - 1].isDeleted) throw new Error(`关闭页面后转发程序被注销了：${JSON.stringify(regs2)}`);
  count = pushed.length;
  askOnce("page-closed");
  const p3 = await waitFor("页面关闭后的推送", () => pushed[count], 20000);
  const handle3 = decrypt(p3.body, sub3);
  verifyVapid(p3.headers.authorization, sub3);
  await cdp2.send("ServiceWorker.deliverPushMessage", { origin: pageUrl, registrationId: alive[alive.length - 1].registrationId, data: handle3 });
  const sw3 = await waitFor("转发程序", () => context.serviceWorkers().filter((w) => w.url() === `${pageUrl}/sw.js`).at(-1));
  await waitFor("页面关闭时的通知", () => sw3.evaluate(async () => (await self.registration.getNotifications()).some((n) => n.body === "有新的待办，点开查看")), 10000);
  log("关闭页面（不退出）：转发程序留下，推送照样显示通知（点开时新开窗口需要真实点击，未验证）");

  // ---- F173-4：权限被拒、iPhone 未添加到主屏幕（另开浏览器上下文，搬入同一把通行密钥）----
  const loginIn = async (ctx) => {
    const pg = await ctx.newPage();
    pg.on("pageerror", (e) => console.log("页面异常：", e.message));
    const c = await ctx.newCDPSession(pg);
    await c.send("WebAuthn.enable");
    const { authenticatorId: id } = await c.send("WebAuthn.addVirtualAuthenticator", {
      options: { protocol: "ctap2", transport: "internal", hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true },
    });
    for (const cred of credentials) await c.send("WebAuthn.addCredential", { authenticatorId: id, credential: cred });
    await login(pg);
    await pg.tap("[data-nav='inbox']");
    await pg.locator("#push-card").waitFor({ state: "visible", timeout: 15000 });
    return pg;
  };
  const deniedCtx = await browser.newContext({ viewport: { width: 390, height: 844 }, isMobile: true, hasTouch: true });
  await deniedCtx.addInitScript(STUB, { base: pushBase, saved: null });
  const denied = await loginIn(deniedCtx);
  await denied.evaluate(() => { Notification.requestPermission = async () => "denied"; });
  await denied.locator("#push-card").getByRole("switch", { name: "推送通知" }).tap();
  const deniedText = await waitFor("权限被拒的说明", async () => {
    const w = denied.locator("#push-card .push-denied");
    return (await w.isVisible()) && (await w.textContent());
  }, 10000);
  if (!deniedText.includes("系统设置")) throw new Error(`权限被拒的说明：${deniedText}`);
  if ((await denied.locator("#push-card .switch").getAttribute("aria-checked")) !== "false") throw new Error("权限被拒时开关应当保持关");
  await shot("4-permission-denied", denied);
  evidence.permission_denied = "Notification.requestPermission 换成返回 denied（无头 Chromium 没有权限提示框）";

  const iosCtx = await browser.newContext({
    viewport: { width: 390, height: 844 }, deviceScaleFactor: 3, isMobile: true, hasTouch: true,
    userAgent: "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1",
  });
  const ios = await loginIn(iosCtx);
  const hint = ios.locator("#push-card .push-hint");
  await hint.waitFor({ state: "visible", timeout: 10000 });
  if (!(await hint.textContent()).includes("添加到主屏幕")) throw new Error(`iPhone 提示：${await hint.textContent()}`);
  if (!(await ios.locator("#push-card .switch").isDisabled())) throw new Error("iPhone 未添加到主屏幕时开关应当不可用");
  await shot("5-ios-home-hint", ios);
  log("F173-4：权限被拒时说明去系统设置、开关保持关；iPhone 未添加到主屏幕时提示且开关不可用");

  console.log(JSON.stringify({ result: "通过", evidence }));
} catch (e) {
  console.error("失败：", e.message);
  await shot("failure").catch(() => {});
  process.exitCode = 1;
} finally {
  if (context) await context.close();
  if (browser) await browser.close();
  pushServer.close();
  for (const c of children) c.kill("SIGTERM");
}
