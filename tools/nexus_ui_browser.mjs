// tools/nexus_ui_check.py 的浏览器部分：用 nexus ui 打印的链接登录，走一遍 R157 的三个页面。
import assert from "node:assert/strict";
import { createRequire } from "node:module";
import { join } from "node:path";

const require = createRequire(join(process.cwd(), "package.json"));
const { chromium } = require("playwright-core");
const [link, chrome, secret] = process.argv.slice(2);

const browser = await chromium.launch({ executablePath: chrome, headless: true, args: ["--no-sandbox"] });
try {
  const page = await browser.newPage({ viewport: { width: 1280, height: 900 } });
  const errors = [];
  page.on("pageerror", (e) => errors.push(String(e)));
  await page.goto(link);
  assert.equal(new URL(page.url()).pathname, "/", "登录后跳回首页，链接里的令牌不留在地址栏");
  await page.getByRole("heading", { level: 1, name: "总览与拓扑" }).waitFor();

  await page.getByRole("button", { name: "规则诊断" }).click();
  await page.getByRole("button", { name: "编辑第 2 条规则" }).click();
  const form = page.getByRole("form", { name: "编辑第 2 条规则" });
  await form.getByLabel("操作").selectOption("reject");
  await form.getByRole("button", { name: "预览修改" }).click();
  const diff = page.getByLabel("修改前后差异");
  await diff.waitFor();
  console.log("编辑预览：", (await diff.innerText()).replace(/\s+/g, " "));
  await diff.getByRole("button", { name: "确认替换" }).click();
  await page.getByRole("status").filter({ hasText: "已修改第 2 条规则" }).waitFor();
  assert.match(await page.locator(".rule-list").innerText(), /10\.20\.0\.0\/16 → 拒绝/);
  await page.getByRole("button", { name: "恢复上一版" }).click();
  await page.getByRole("button", { name: "确认恢复" }).click();
  await page.getByRole("status").filter({ hasText: "已恢复上一份可用规则" }).waitFor();
  assert.match(await page.locator(".rule-list").innerText(), /10\.20\.0\.0\/16 → 直连/);
  console.log("规则编辑与回滚：通过");

  await page.getByRole("button", { name: "Vault" }).click();
  await page.getByRole("region", { name: "Vault 条目" }).getByText("ui_token", { exact: true }).waitFor();
  await page.getByRole("region", { name: "取用审计" }).waitFor();
  assert.ok(!(await page.content()).includes(secret), "页面不能含秘密值");
  console.log("Vault 页：", (await page.getByRole("region", { name: "Vault 条目" }).innerText()).replace(/\s+/g, " "));

  await page.getByRole("button", { name: "网络参数" }).click();
  const launch = page.getByRole("region", { name: "常驻程序启动参数" });
  await launch.getByText("需重启生效").first().waitFor();
  await page.getByRole("region", { name: "无头网页入口" }).waitFor();
  console.log("网络参数：", (await launch.innerText()).replace(/\s+/g, " ").slice(0, 400));
  assert.deepEqual(errors, []);
} finally {
  await browser.close();
}
