// 网页里看远程桌面（M11.6，R78）：浏览器的键盘鼠标事件换成 RFB 的键码和鼠标按键，以及把画面事件画到画布上。
// 协议本身在网页节点核心里（WebAssembly）；这里只有换算和绘制，用 node --test web/desktop.test.mjs 测试。

// 功能键：KeyboardEvent.key → X11 键码。
const SPECIAL = {
  Backspace: 0xff08, Tab: 0xff09, Enter: 0xff0d, Escape: 0xff1b, Delete: 0xffff,
  Home: 0xff50, ArrowLeft: 0xff51, ArrowUp: 0xff52, ArrowRight: 0xff53, ArrowDown: 0xff54,
  PageUp: 0xff55, PageDown: 0xff56, End: 0xff57, Insert: 0xff63,
  ShiftLeft: 0xffe1, ShiftRight: 0xffe2, ControlLeft: 0xffe3, ControlRight: 0xffe4,
  MetaLeft: 0xffe7, MetaRight: 0xffe8, AltLeft: 0xffe9, AltRight: 0xffea,
  CapsLock: 0xffe5, ContextMenu: 0xff67, PrintScreen: 0xff61, Pause: 0xff13, ScrollLock: 0xff14, NumLock: 0xff7f,
};
// 修饰键按 code 区分左右；没有 code 时按 key。
const MODIFIER_BY_KEY = { Shift: 0xffe1, Control: 0xffe3, Meta: 0xffe7, Alt: 0xffe9, AltGraph: 0xfe03, OS: 0xffeb };

/** 一个键盘事件的 X11 键码；不认识的键返回 null（不发送）。 */
export function keysymFor(ev) {
  if (ev.code && ev.code in SPECIAL && /^(Shift|Control|Meta|Alt)/.test(ev.code)) return SPECIAL[ev.code];
  if (ev.key in MODIFIER_BY_KEY) return MODIFIER_BY_KEY[ev.key];
  if (ev.key in SPECIAL) return SPECIAL[ev.key];
  const f = /^F([1-9]|1[0-9]|2[0-4])$/.exec(ev.key || "");
  if (f) return 0xffbe + Number(f[1]) - 1;
  // 可打印字符：Latin-1 就是码位，其他按 X11 的 Unicode 键码（0x01000000 + 码位）。
  const chars = [...(ev.key || "")];
  if (chars.length !== 1) return null;
  const cp = chars[0].codePointAt(0);
  if (cp < 0x20 || (cp >= 0x7f && cp < 0xa0)) return null;
  return cp <= 0xff ? cp : 0x01000000 + cp;
}

/** 浏览器的 MouseEvent.buttons（左 1、右 2、中 4）换成 RFB 的按键位（左 1、中 2、右 4）。 */
export function rfbButtons(buttons) {
  return (buttons & 1) | ((buttons & 4) ? 2 : 0) | ((buttons & 2) ? 4 : 0);
}

/** 滚轮：向上是第 3 位，向下是第 4 位。没有滚动时 0。 */
export function wheelButton(deltaY) {
  if (deltaY < 0) return 8;
  if (deltaY > 0) return 16;
  return 0;
}

/** 页面上的位置（相对画布左上角，CSS 像素）换成画面坐标。 */
export function toScreen(offsetX, offsetY, cssWidth, cssHeight, width, height) {
  const clamp = (v, max) => Math.max(0, Math.min(max - 1, Math.floor(v)));
  return [clamp((offsetX * width) / (cssWidth || 1), width), clamp((offsetY * height) / (cssHeight || 1), height)];
}

/** 把一个画面事件画到画布上。返回桌面名字（ready 时），其他时候 undefined。 */
export function drawFrame(canvas, ctx, ev, ImageDataCtor = globalThis.ImageData) {
  switch (ev.kind) {
    case "ready":
    case "resize":
      canvas.width = ev.width;
      canvas.height = ev.height;
      return ev.name;
    case "pixels":
      if (ev.width > 0 && ev.height > 0) ctx.putImageData(new ImageDataCtor(ev.rgba, ev.width, ev.height), ev.x, ev.y);
      return undefined;
    case "copy":
      ctx.drawImage(canvas, ev.src_x, ev.src_y, ev.width, ev.height, ev.x, ev.y, ev.width, ev.height);
      return undefined;
    default:
      return undefined;
  }
}
