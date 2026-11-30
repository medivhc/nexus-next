import { test } from "node:test";
import assert from "node:assert/strict";
import { drawFrame, keysymFor, rfbButtons, toScreen, wheelButton } from "./desktop.mjs";

test("printable keys map to their code point, others to X11 Unicode keysyms", () => {
  assert.equal(keysymFor({ key: "a", code: "KeyA" }), 0x61);
  assert.equal(keysymFor({ key: "A", code: "KeyA" }), 0x41);
  assert.equal(keysymFor({ key: " ", code: "Space" }), 0x20);
  assert.equal(keysymFor({ key: "é" }), 0xe9);
  assert.equal(keysymFor({ key: "中" }), 0x01004e2d);
  assert.equal(keysymFor({ key: "😀" }), 0x0101f600);
});

test("function and modifier keys use the X11 table", () => {
  assert.equal(keysymFor({ key: "Enter", code: "Enter" }), 0xff0d);
  assert.equal(keysymFor({ key: "Backspace" }), 0xff08);
  assert.equal(keysymFor({ key: "ArrowLeft" }), 0xff51);
  assert.equal(keysymFor({ key: "F1" }), 0xffbe);
  assert.equal(keysymFor({ key: "F12" }), 0xffc9);
  assert.equal(keysymFor({ key: "Shift", code: "ShiftRight" }), 0xffe2);
  assert.equal(keysymFor({ key: "Control", code: "ControlLeft" }), 0xffe3);
  assert.equal(keysymFor({ key: "Alt" }), 0xffe9);
});

test("unknown keys and control characters are not sent", () => {
  assert.equal(keysymFor({ key: "Unidentified" }), null);
  assert.equal(keysymFor({ key: "Dead" }), null);
  assert.equal(keysymFor({ key: "\u0007" }), null);
  assert.equal(keysymFor({ key: "" }), null);
});

test("mouse buttons, wheel and coordinates", () => {
  assert.equal(rfbButtons(0), 0);
  assert.equal(rfbButtons(1), 1);
  assert.equal(rfbButtons(2), 4, "browser right is RFB bit 2");
  assert.equal(rfbButtons(4), 2, "browser middle is RFB bit 1");
  assert.equal(rfbButtons(7), 7);
  assert.equal(wheelButton(-3), 8);
  assert.equal(wheelButton(5), 16);
  assert.equal(wheelButton(0), 0);
  // 画布按一半大小显示：页面坐标放大一倍；超出范围时夹在画面以内。
  assert.deepEqual(toScreen(10, 20, 32, 24, 64, 48), [20, 40]);
  assert.deepEqual(toScreen(-5, 1000, 32, 24, 64, 48), [0, 47]);
});

test("frames are drawn onto the canvas", () => {
  const calls = [];
  const canvas = { width: 0, height: 0 };
  const ctx = {
    putImageData: (img, x, y) => calls.push(["put", img.w, img.h, x, y]),
    drawImage: (...a) => calls.push(["copy", ...a.slice(1)]),
  };
  class FakeImageData { constructor(data, w, h) { this.w = w; this.h = h; } }
  assert.equal(drawFrame(canvas, ctx, { kind: "ready", width: 64, height: 48, name: "x" }, FakeImageData), "x");
  assert.deepEqual([canvas.width, canvas.height], [64, 48]);
  drawFrame(canvas, ctx, { kind: "pixels", x: 1, y: 2, width: 3, height: 4, rgba: new Uint8ClampedArray(48) }, FakeImageData);
  drawFrame(canvas, ctx, { kind: "copy", x: 5, y: 6, width: 2, height: 2, src_x: 0, src_y: 0 }, FakeImageData);
  drawFrame(canvas, ctx, { kind: "bell" }, FakeImageData);
  assert.deepEqual(calls, [["put", 3, 4, 1, 2], ["copy", 0, 0, 2, 2, 5, 6, 2, 2]]);
});
