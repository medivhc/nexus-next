import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { test } from "node:test";
import { chromium } from "playwright-core";

// Use the real portal shell and stylesheet. Only the section visibility is
// staged; credentials and application traffic are not involved in style tests.
const index = await readFile(new URL("../../../web/index.html", import.meta.url), "utf8");
const css = await readFile(new URL("../../../web/app.css", import.meta.url), "utf8");
const shell = index.replace(/<script\b[^>]*>.*?<\/script>/gs, "")
  .replace(/<link rel="stylesheet"[^>]*>/g, "");

function contrast(a, b) {
  const luminance = (rgb) => rgb.match(/\d+/g).slice(0, 3).map(Number).reduce((sum, n, i) => {
    const s = n / 255;
    return sum + [0.2126, 0.7152, 0.0722][i] * (s <= 0.04045 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4);
  }, 0);
  const [hi, lo] = [luminance(a), luminance(b)].sort((x, y) => y - x);
  return (hi + 0.05) / (lo + 0.05);
}

test("portal follows the design palette without reducing button contrast or losing keyboard focus", async () => {
  const browser = await chromium.launch({
    executablePath: process.env.CHROMIUM || "/usr/bin/chromium",
    headless: true,
    args: ["--no-sandbox"],
  });
  try {
    for (const [colorScheme, canvas] of [["light", "rgb(244, 246, 250)"], ["dark", "rgb(11, 15, 23)"]]) {
      const page = await browser.newPage({ colorScheme, viewport: { width: 390, height: 844 } });
      try {
        await page.setContent(shell);
        await page.addStyleTag({ content: css });
        await page.evaluate(() => {
          document.querySelector("#login").hidden = false;
          document.querySelector("#who").textContent = "demo-workstation-".repeat(10);
          document.querySelector("#status").textContent = "等待登录";
        });
        await page.keyboard.press("Tab");
        const state = await page.evaluate(() => {
          const button = document.querySelector("#login-go");
          const style = getComputedStyle(button);
          return {
            body: getComputedStyle(document.body).backgroundColor,
            canvas: getComputedStyle(document.documentElement).backgroundColor,
            mist: getComputedStyle(document.body).backgroundImage,
            text: style.color, fill: style.backgroundColor, outline: style.outlineStyle,
            hasFocus: document.activeElement === button,
            overflow: document.documentElement.scrollWidth > innerWidth,
          };
        });
        assert.equal(state.body, canvas, colorScheme);
        assert.equal(state.canvas, canvas, colorScheme);
        assert.match(state.mist, /radial-gradient\(/, colorScheme);
        assert.ok(contrast(state.text, state.fill) >= 4.5, colorScheme);
        assert.equal(state.hasFocus, true, colorScheme);
        assert.equal(state.outline, "solid", colorScheme);
        assert.equal(state.overflow, false, colorScheme);
      } finally {
        await page.close();
      }
    }
  } finally {
    await browser.close();
  }
});
