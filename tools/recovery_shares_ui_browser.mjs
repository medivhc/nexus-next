// tools/recovery_shares_ui_check.py 的浏览器部分（R165）：用 nexus ui 打印的链接登录，在恢复分片页走一步。
// 步骤：distribute（管理设备分发）、release <请求设备>（持片设备放片）、stale（持片设备看到分片已失效）。
import assert from "node:assert/strict";
import { createRequire } from "node:module";
import { join } from "node:path";

const require = createRequire(join(process.cwd(), "package.json"));
const { chromium } = require("playwright-core");
const [link, chrome, step, requester] = process.argv.slice(2);

const browser = await chromium.launch({ executablePath: chrome, headless: true, args: ["--no-sandbox"] });
try {
  const page = await browser.newPage({ viewport: { width: 1280, height: 900 } });
  const errors = [];
  page.on("pageerror", (e) => errors.push(String(e)));
  await page.goto(link);
  await page.getByRole("heading", { level: 1, name: "总览与拓扑" }).waitFor();
  await page.getByRole("navigation", { name: "管理导航" }).getByRole("button", { name: "恢复分片" }).click();
  await page.getByRole("heading", { level: 1, name: "恢复分片" }).waitFor();

  if (step === "distribute") {
    const card = page.getByRole("region", { name: "分片就位" });
    await card.getByText("未分发：本机是管理设备", { exact: false }).waitFor();
    await card.getByRole("button", { name: "分发恢复分片…" }).click();
    let confirm = card.getByRole("group", { name: "确认分发恢复分片" });
    await confirm.getByRole("button", { name: "取消" }).click();
    await card.getByRole("button", { name: "分发恢复分片…" }).click();
    confirm = card.getByRole("group", { name: "确认分发恢复分片" });
    for (const name of ["home", "office", "nas"]) await confirm.getByLabel(name, { exact: false }).first().check();
    await confirm.getByLabel("我已了解以上风险").check();
    await confirm.getByRole("button", { name: "确认分发" }).click();
    await card.getByRole("status").filter({ hasText: "已确认放置 3/3 片" }).waitFor({ timeout: 60_000 });
    await card.getByText("可还原").waitFor();
    console.log("分发：", (await card.innerText()).replace(/\s+/g, " ").slice(0, 200));
  } else if (step === "release") {
    const card = page.getByRole("region", { name: "放片请求" });
    const row = card.locator("tbody tr").filter({ hasText: requester });
    await row.getByText("待确认").waitFor();
    const id = (await row.locator("td").first().innerText()).trim();
    await card.getByRole("button", { name: `放片给 ${requester}` }).click();
    const confirm = card.getByRole("group", { name: "确认放片" });
    assert.match(await confirm.innerText(), /放片前请带外核实/);
    await confirm.getByLabel("请输入请求编号").fill(id);
    await confirm.getByRole("button", { name: "确认放片" }).click();
    await card.getByRole("status").filter({ hasText: `已向 ${requester} 放片` }).waitFor();
    console.log(`放片：请求 ${id} 来自 ${requester}`);
  } else if (step === "stale") {
    await page.getByRole("region", { name: "放片请求" }).getByText("已因根轮换失效", { exact: false }).waitFor();
    console.log("持片设备页面显示分片已失效");
  } else {
    throw new Error(`未知步骤 ${step}`);
  }
  assert.ok(!(await page.content()).includes("sealed"), "页面不含分片数据");
  assert.deepEqual(errors, []);
} catch (error) {
  // 失败时把页面正文打出来，便于定位（不含令牌：登录后地址栏已没有令牌）。
  const text = await browser.contexts()[0]?.pages()[0]?.locator("main").innerText().catch(() => "") ?? "";
  console.error(`页面正文：${text.replace(/\s+/g, " ").slice(0, 1500)}`);
  throw error;
} finally {
  await browser.close();
}
