// 从网页往工作区上传（R178）的浏览器端到端检查：真实的 Chromium（桌面视口）+ 虚拟认证器 + 两台设备的常驻程序。
// 路径：通行密钥登录 → 「文件」分区 → 浏览 notes → 「上传」选文件 → 进度行“已提交 · 版本 xxxxxxxx”、列表刷新
// → laptop `drive sync` 读到相同内容、历史里有“网页上传：a.txt” → 同名覆盖（覆盖 / 取消）→ 旧版本在历史里
// → 拖拽上传 → 超过 100 MB 本地拒绝（存储设备没有新的审计记录）→ 只读的通行密钥不显示上传入口。
// 与 inbox.mjs 相同的布置：laptop 是开发用的锚点（同一端口上提供页面和中继），home 只以它为中继，是存储设备。
//
// 用法：node upload.mjs --nexus <nexus 可执行文件> --dist <web/dist> [--chrome <路径>] [--page-port 8091] [--shots <截图目录>]
//
// covers: R178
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
    "page-port": { type: "string", default: "8091" },
    shots: { type: "string" },
  },
});
for (const k of ["nexus", "dist"]) if (!opt[k]) throw new Error(`缺少 --${k}`);

const root = mkdtempSync(join(tmpdir(), "nexus-web-upload-"));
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

const headOf = () => nexus("home", ["drive", "ls", "--json"]).workspaces.find((w) => w.name === "notes")?.head;
const driveWrites = () => nexus("home", ["audit", "--json"]).events.filter((e) => e.capability === "drive.write").length;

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
      "--agent-socket", join(root, n, "agent.sock")], { HOME: join(root, n), SHELL: "/bin/sh" });
  }
  await waitFor("锚点", () => fetch(pageUrl).then((r) => r.ok));
  await waitFor("常驻程序", () => nexus("laptop", ["status", "--json"]) && nexus("home", ["status", "--json"]));
  nexus("laptop", ["init", "--skip-recovery-check", "--name", "laptop", "--json"]);
  const { code } = nexus("home", ["join", "--json"]);
  nexus("laptop", ["device", "approve", code, "--name", "home", "--json"]);
  nexus("laptop", ["anchor", "set", pageUrl, "--json"]);
  // home 是存储设备；laptop 上的 notes 已有一次提交并推到 home。
  nexus("home", ["drive", "serve", "on", "--json"]);
  nexus("laptop", ["drive", "create", "notes", "--replica", "home", "--json"]);
  nexus("laptop", ["drive", "put", "notes:/readme.md", "--json"], "# notes\n");
  const first = nexus("laptop", ["drive", "commit", "notes", "-m", "first", "--json"]);
  if (first.sync.state !== "pushed") throw new Error(`第一次提交应当推到 home：${JSON.stringify(first)}`);
  log("网络与工作区就绪");

  browser = await chromium.launch({ executablePath: opt.chrome, args: ["--no-sandbox"] });
  async function loggedIn(label, grants, viewport) {
    const context = await browser.newContext({ viewport });
    const page = await context.newPage();
    page.on("console", (m) => { if (m.type() === "error") console.log(`页面错误（${label}）：`, m.text()); });
    page.on("pageerror", (e) => console.log(`页面异常（${label}）：`, e.message));
    const cdp = await context.newCDPSession(page);
    await cdp.send("WebAuthn.enable");
    await cdp.send("WebAuthn.addVirtualAuthenticator", {
      options: { protocol: "ctap2", transport: "internal", hasResidentKey: true, hasUserVerification: true,
        isUserVerified: true, automaticPresenceSimulation: true },
    });
    const args = ["web", "enroll", "--label", label];
    for (const g of grants) args.push("--grant", g);
    const { url } = nexus("laptop", [...args, "--json"]);
    await page.goto(url);
    await page.click("#enroll-go");
    await page.waitForSelector(`text=已登记为 ${label}`, { timeout: 20000 });
    await page.goto(pageUrl);
    await page.click("#login-go");
    await page.waitForSelector("#device-list li", { timeout: 20000 });
    return page;
  }
  async function openNotes(page) {
    await page.click("[data-nav='files']"); // R179：工作区在「文件」分区里
    await page.locator("#ws-list li").filter({ hasText: "notes" }).getByRole("button", { name: "浏览" }).click();
    await page.locator("#file-list li").filter({ hasText: "readme.md" }).waitFor({ timeout: 15000 });
  }

  const page = await loggedIn("phone", ["node.info@**", "drive.read@**", "drive.write@home/drive/notes"], { width: 1280, height: 800 });
  if (opt.shots) {
    mkdirSync(opt.shots, { recursive: true });
    shot = (name) => page.screenshot({ path: join(opt.shots, `${name}.png`), fullPage: true });
  }
  log("通行密钥登录");
  await openNotes(page);
  const bar = page.locator("#files-upload .upload-bar");
  await bar.waitFor({ state: "visible", timeout: 15000 });
  if (!(await page.locator("#files-upload .upload-drop-hint").isVisible())) throw new Error("桌面应当提示可以拖拽");

  // F178-1：选文件上传 → 进度行“已提交 · 版本 xxxxxxxx”、列表刷新；另一台设备同步后内容相同、历史可查。
  const body1 = `hello from the browser ${Date.now()}\n`;
  await page.locator("#files-upload .upload-button input").setInputFiles({ name: "a.txt", mimeType: "text/plain", buffer: Buffer.from(body1) });
  const row1 = page.locator("#files-upload .upload-row").filter({ hasText: "a.txt" }).first();
  await row1.locator(".upload-state").filter({ hasText: /^已提交 · 版本 [0-9a-f]{8}$/ }).waitFor({ timeout: 30000 });
  const v1 = (await row1.locator(".upload-state").innerText()).slice(-8);
  if ((await row1.locator(".upload-progress").evaluate((e) => e.value)) !== 100) {
    throw new Error("进度应当到 100%");
  }
  await page.locator("#file-list li").filter({ hasText: "a.txt" }).waitFor({ timeout: 15000 });
  if (!headOf()?.startsWith(v1)) throw new Error(`存储设备的头 ${headOf()} 应当是页面显示的版本 ${v1}`);
  await shot("1-uploaded");
  const sync = nexus("laptop", ["drive", "sync", "notes", "--json"]);
  if (!["pulled", "same"].includes(sync.state)) throw new Error(`laptop 同步：${JSON.stringify(sync)}`);
  if (nexus("laptop", ["drive", "cat", "notes:/a.txt"]) !== body1) throw new Error("laptop 同步后内容不同");
  const top = nexus("laptop", ["drive", "log", "notes", "--json"]).commits[0];
  if (!top.commit.startsWith(v1) || top.message !== "网页上传：a.txt" || top.device !== "phone") {
    throw new Error(`历史不对：${JSON.stringify(top)}`);
  }
  log(`上传 a.txt：版本 ${v1}，laptop 同步后内容相同，历史“网页上传：a.txt”`);

  // F178-3：同名文件先问“覆盖 / 取消”；先取消（不提交），再覆盖（旧版本留在历史里）。
  const body2 = "second version\n";
  const input = page.locator("#files-upload .upload-button input");
  await input.setInputFiles({ name: "a.txt", mimeType: "text/plain", buffer: Buffer.from(body2) });
  const row2 = page.locator("#files-upload .upload-row").nth(1);
  await row2.getByRole("button", { name: "覆盖" }).waitFor({ timeout: 15000 });
  if (!(await row2.innerText()).includes("已有同名文件 a.txt")) throw new Error("应当说明已有同名文件");
  await shot("2-overwrite-prompt");
  await row2.getByRole("button", { name: "取消" }).click();
  await row2.locator(".upload-state").filter({ hasText: "已取消" }).waitFor({ timeout: 5000 });
  if (!headOf()?.startsWith(v1)) throw new Error("取消覆盖不应提交");
  await input.setInputFiles({ name: "a.txt", mimeType: "text/plain", buffer: Buffer.from(body2) });
  const row3 = page.locator("#files-upload .upload-row").nth(2);
  await row3.getByRole("button", { name: "覆盖" }).click({ timeout: 15000 });
  await row3.locator(".upload-state").filter({ hasText: /^已提交 · 版本 [0-9a-f]{8}$/ }).waitFor({ timeout: 30000 });
  nexus("laptop", ["drive", "sync", "notes", "--json"]);
  if (nexus("laptop", ["drive", "cat", "notes:/a.txt"]) !== body2) throw new Error("覆盖后内容不对");
  if (nexus("laptop", ["drive", "cat", "notes:/a.txt", "--at", v1]) !== body1) throw new Error("旧版本应当留在历史里");
  log("同名：取消不提交；覆盖产生新版本，旧版本可读");

  // 桌面拖拽到目录区上传。
  await page.evaluate(() => {
    const dt = new DataTransfer();
    dt.items.add(new File(["dropped\n"], "dropped.txt", { type: "text/plain" }));
    const files = document.querySelector("#files");
    files.dispatchEvent(new DragEvent("dragover", { dataTransfer: dt, bubbles: true, cancelable: true }));
    files.dispatchEvent(new DragEvent("drop", { dataTransfer: dt, bubbles: true, cancelable: true }));
  });
  const row4 = page.locator("#files-upload .upload-row").filter({ hasText: "dropped.txt" });
  await row4.locator(".upload-state").filter({ hasText: /^已提交 · 版本 / }).waitFor({ timeout: 30000 });
  await page.locator("#file-list li").filter({ hasText: "dropped.txt" }).waitFor({ timeout: 15000 });
  log("拖拽上传");

  // F178-5：超过 100 MB 在本地拒绝，不发请求。
  const writes = driveWrites();
  const head = headOf();
  await page.evaluate(() => {
    const dt = new DataTransfer();
    dt.items.add(new File([new Uint8Array(100 * 1024 * 1024 + 1)], "huge.bin"));
    const input = document.querySelector("#files-upload .upload-button input");
    input.files = dt.files;
    input.dispatchEvent(new Event("change"));
  });
  const row5 = page.locator("#files-upload .upload-row").filter({ hasText: "huge.bin" });
  await row5.locator(".upload-state").filter({ hasText: "超过单个文件 100.0 MB 的上限" }).waitFor({ timeout: 10000 });
  await new Promise((r) => setTimeout(r, 1000));
  if (driveWrites() !== writes || headOf() !== head) throw new Error("超过上限的文件不应发出请求");
  await shot("3-rows");
  log("超过 100 MB：本地拒绝，存储设备没有新的写入审计");

  // F178-2：只能读的通行密钥看不到上传入口，页面说明怎么授权。
  const reader = await loggedIn("reader", ["node.info@**", "drive.read@**"], { width: 390, height: 844 });
  await openNotes(reader);
  const note = reader.locator("#files-upload .upload-denied");
  await note.waitFor({ timeout: 15000 });
  if (!(await note.innerText()).includes("drive.write@home/drive/notes")) throw new Error("应当说明需要的授权");
  if (await reader.locator("#files-upload .upload-bar").isVisible()) throw new Error("没有写授权时不应显示上传入口");
  const denied = nexus("home", ["audit", "--json"]).events.some((e) => e.capability === "drive.write" && e.outcome === "deny" && e.principal?.passkey === "reader");
  if (!denied) throw new Error("存储设备应当记下 reader 的写入被拒");
  if (opt.shots) await reader.screenshot({ path: join(opt.shots, "4-no-grant.png"), fullPage: true });
  log("只读通行密钥：不显示上传入口并说明；存储设备记下拒绝");
  console.log(JSON.stringify({ result: "通过" }));
} catch (e) {
  console.error("失败：", e.message);
  await shot("failure").catch(() => {});
  process.exitCode = 1;
} finally {
  if (browser) await browser.close();
  for (const c of children) c.kill("SIGTERM");
}
