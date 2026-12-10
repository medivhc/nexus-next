// 网页终端的手机辅助键（R169）与会话选择（R170）。
// 纯逻辑（键→字节、一次性修饰、会话名规则、选择视图）不碰浏览器；mount* 只用传进来的 doc，便于单元测试。
// 只读终端（访客分享、收件箱只读查看）不调用 mountKeyBar，或用 shouldShowKeyBar({ readOnly: true }) 判定为不显示。

export const CLIPBOARD_DENIED = "浏览器不允许读取剪贴板，请长按终端粘贴";

/** 辅助键栏，按显示顺序。kind：mod 修饰键、key 发序列、paste 粘贴。 */
export const KEY_BAR = [
  { id: "esc", label: "Esc", kind: "key" },
  { id: "tab", label: "Tab", kind: "key" },
  { id: "ctrl", label: "Ctrl", kind: "mod" },
  { id: "alt", label: "Alt", kind: "mod" },
  { id: "up", label: "↑", kind: "key", aria: "上" },
  { id: "down", label: "↓", kind: "key", aria: "下" },
  { id: "left", label: "←", kind: "key", aria: "左" },
  { id: "right", label: "→", kind: "key", aria: "右" },
  { id: "pipe", label: "|", kind: "key" },
  { id: "tilde", label: "~", kind: "key" },
  { id: "slash", label: "/", kind: "key" },
  { id: "dash", label: "-", kind: "key" },
  { id: "home", label: "Home", kind: "key" },
  { id: "end", label: "End", kind: "key" },
  { id: "pgup", label: "PgUp", kind: "key" },
  { id: "pgdn", label: "PgDn", kind: "key" },
  { id: "paste", label: "粘贴", kind: "paste" },
];

// 方向键与 Home/End：CSI 或（应用光标模式）SS3 后跟一个字母；翻页：CSI n ~。与 xterm.js 的默认键盘一致。
const CURSOR = { up: "A", down: "B", right: "C", left: "D", home: "H", end: "F" };
const TILDE = { pgup: "5", pgdn: "6" };
const CHARS = { esc: "\x1b", tab: "\t", pipe: "|", tilde: "~", slash: "/", dash: "-" };

/** xterm 的修饰参数：1 + (Shift 1) + (Alt 2) + (Ctrl 4)。 */
const modParam = (mods) => 1 + (mods.alt ? 2 : 0) + (mods.ctrl ? 4 : 0);

/** 一个辅助键在给定修饰下发出的字节（字符串，每个字符一个字节）。 */
export function keyBytes(id, mods = {}, { appCursor = false } = {}) {
  const modded = mods.ctrl || mods.alt;
  if (CURSOR[id]) {
    if (modded) return `\x1b[1;${modParam(mods)}${CURSOR[id]}`;
    return (appCursor ? "\x1bO" : "\x1b[") + CURSOR[id];
  }
  if (TILDE[id]) return modded ? `\x1b[${TILDE[id]};${modParam(mods)}~` : `\x1b[${TILDE[id]}~`;
  if (id === "esc" || id === "tab") return (mods.alt ? "\x1b" : "") + CHARS[id];
  if (CHARS[id]) return applyModifiers(CHARS[id], mods);
  return "";
}

/** Ctrl 加在一个字符上得到的控制字符；没有对应的控制字符时原样返回。 */
function ctrlChar(ch) {
  const c = ch.charCodeAt(0);
  if (ch.length !== 1) return ch;
  if (c >= 0x61 && c <= 0x7a) return String.fromCharCode(c - 0x60); // a-z
  if (c >= 0x40 && c <= 0x5f) return String.fromCharCode(c - 0x40); // @ A-Z [ \ ] ^ _
  if (ch === " " || ch === "2") return "\x00";
  if (ch === "?" || ch === "8") return "\x7f";
  if (ch === "-") return "\x1f";
  if (ch === "/") return "\x1f";
  if (ch >= "3" && ch <= "7") return String.fromCharCode(c - 0x33 + 0x1b); // 3→ESC … 7→0x1f
  return ch;
}

/** 把一次性修饰加到软键盘的输入上：只修饰第一个字（输入法一次提交多个字时其余原样）。 */
export function applyModifiers(text, mods = {}) {
  if (!text || !(mods.ctrl || mods.alt)) return text;
  const [first, ...rest] = Array.from(text);
  const head = (mods.alt ? "\x1b" : "") + (mods.ctrl ? ctrlChar(first) : first);
  return head + rest.join("");
}

/** 一次性锁定的 Ctrl/Alt：点一下锁定，再点取消；consume() 取出当前修饰并全部解除。 */
export class StickyModifiers {
  constructor(onChange = () => {}) {
    this.state = { ctrl: false, alt: false };
    this.onChange = onChange;
  }
  get active() { return this.state.ctrl || this.state.alt; }
  toggle(name) {
    this.state = { ...this.state, [name]: !this.state[name] };
    this.onChange(this.state);
  }
  consume() {
    const used = this.state;
    if (this.active) {
      this.state = { ctrl: false, alt: false };
      this.onChange(this.state);
    }
    return used;
  }
}

/** 是否显示辅助键：只读终端从不显示；触屏或窄屏（≤ 640px）显示；桌面宽屏无触屏不显示。 */
export function shouldShowKeyBar({ touch = false, width = Infinity, readOnly = false } = {}) {
  if (readOnly) return false;
  return Boolean(touch) || width <= 640;
}

/** 软键盘（或其他遮挡）在布局视口底部占去的高度；不足 1px 视为 0。 */
export function keyboardInset({ innerHeight, vvHeight, vvOffsetTop = 0 }) {
  const inset = innerHeight - vvHeight - vvOffsetTop;
  return inset >= 1 ? Math.round(inset) : 0;
}

/**
 * 在 host 里放辅助键栏。send(string) 发出字节；appCursor() 告诉当前是否应用光标模式；
 * readClipboard() 读剪贴板（可为 null）；onMessage(text) 显示提示。
 * 返回 transform(data)：软键盘输入经它带上一次性修饰；dispose() 移除。
 */
export function mountKeyBar({ doc, host, send, appCursor = () => false, readClipboard, onMessage = () => {} }) {
  const root = doc.createElement("div");
  root.className = "term-keys";
  root.setAttribute("role", "toolbar");
  root.setAttribute("aria-label", "终端辅助键");
  const modButtons = {};
  const mods = new StickyModifiers((s) => {
    for (const [name, b] of Object.entries(modButtons)) {
      b.setAttribute("aria-pressed", String(Boolean(s[name])));
      b.className = s[name] ? "term-key is-on" : "term-key";
    }
  });
  let disposed = false;
  const paste = async () => {
    let text;
    try {
      if (!readClipboard) throw new Error("no clipboard");
      text = await readClipboard();
    } catch {
      if (!disposed) onMessage(CLIPBOARD_DENIED);
      return;
    }
    if (disposed || !text) return;
    send(text);
  };
  for (const k of KEY_BAR) {
    const b = doc.createElement("button");
    b.type = "button";
    b.className = "term-key";
    b.dataset.key = k.id;
    b.textContent = k.label;
    b.setAttribute("tabindex", "-1");
    if (k.aria) b.setAttribute("aria-label", k.aria);
    // 按下时不让按钮拿走焦点：终端的输入框保持焦点，软键盘不收起。
    b.addEventListener("mousedown", (e) => e.preventDefault());
    if (k.kind === "mod") {
      b.setAttribute("aria-pressed", "false");
      modButtons[k.id] = b;
      b.onclick = () => mods.toggle(k.id);
    } else if (k.kind === "paste") {
      // 粘贴不带修饰：剪贴板内容按普通输入发出；锁定的修饰保留给下一个键。
      b.onclick = () => { paste(); };
    } else {
      b.onclick = () => send(keyBytes(k.id, mods.consume(), { appCursor: appCursor() }));
    }
    root.append(b);
  }
  host.append(root);
  return {
    element: root,
    transform: (data) => (mods.active ? applyModifiers(data, mods.consume()) : data),
    dispose: () => { disposed = true; root.remove(); },
  };
}

// ---- R170 会话选择 ----

/** 与 `nexus ssh <设备> --session` 相同的会话名规则（nexus-core-proto 的 valid_segment）。合法时返回 null。 */
export function sessionNameError(name) {
  if (!name) return "请输入会话名";
  if (name.length > 64) return "会话名最多 64 个字符";
  if (!/^[A-Za-z0-9_-]+$/.test(name)) return `会话名 “${name}” 不合法：只能用字母、数字、- 和 _`;
  return null;
}

/** 读不到会话列表时的原因分类，detail 是原始说明。 */
export function describeSessionsError(message) {
  const detail = String(message || "");
  let reason = "原因不明";
  if (/连不上|unreachable|timed? ?out|超时/i.test(detail)) reason = "连不上设备";
  else if (/授权|denied|权限|无权/i.test(detail)) reason = "这把通行密钥无权列出会话";
  else if (/版本|无法理解|不认识|unknown|unsupported/i.test(detail)) reason = "对方版本较旧";
  return { reason, detail };
}

/** 会话选择页的视图：state 是 loading、ok 或 error。 */
export function sessionPickerModel({ device, state, sessions = [], error = null }) {
  const vm = { title: `${device} / 会话`, suggested: "main", loading: state === "loading", items: [], empty: null, error: null };
  if (state === "error") {
    const { reason, detail } = describeSessionsError(error);
    vm.error = `读不到会话列表（${reason}${detail && detail !== reason ? `：${detail}` : ""}）。仍可直接打开 main 或输入名称。`;
    return vm;
  }
  if (state !== "ok") return vm;
  vm.items = sessions.map((s) => ({
    name: s.name,
    agent: s.agent || null,
    meta: s.clients > 0 ? `${s.clients} 个客户端已连接` : "无客户端连接",
  }));
  if (!vm.items.length) vm.empty = "这台设备上还没有会话，打开即新建 main";
  return vm;
}

/**
 * 在 host 里画会话选择：listSessions() 返回 Promise<JSON 字符串>（即网页节点的 session.sessions(device)）；
 * onOpen(name) 进入会话。返回 dispose()。
 */
export function mountSessionPicker({ doc, host, device, listSessions, onOpen }) {
  let disposed = false;
  const root = doc.createElement("div");
  root.className = "term-picker";
  const listBox = doc.createElement("div");
  listBox.className = "term-picker-body";
  const form = doc.createElement("form");
  form.className = "term-picker-new";
  const label = doc.createElement("label");
  label.className = "muted";
  label.textContent = "打开或新建会话";
  const input = doc.createElement("input");
  input.className = "term-picker-name";
  input.id = "term-new-name";
  input.value = "main";
  input.setAttribute("autocomplete", "off");
  input.setAttribute("autocapitalize", "off");
  input.setAttribute("spellcheck", "false");
  input.setAttribute("aria-label", "会话名");
  const go = doc.createElement("button");
  go.id = "term-open";
  go.textContent = "打开";
  const invalid = doc.createElement("p");
  invalid.className = "term-picker-invalid";
  invalid.setAttribute("role", "alert");
  invalid.hidden = true;
  const rule = doc.createElement("p");
  rule.className = "muted";
  rule.textContent = "只能用字母、数字、- 和 _；不存在即新建。";
  form.append(label, input, go, invalid, rule);
  form.onsubmit = (e) => {
    if (e && e.preventDefault) e.preventDefault();
    const name = String(input.value || "").trim();
    const bad = sessionNameError(name);
    invalid.hidden = !bad;
    invalid.textContent = bad || "";
    if (!bad) onOpen(name);
  };
  root.append(listBox, form);
  host.append(root);

  const render = (vm) => {
    listBox.innerHTML = "";
    if (vm.loading) {
      const p = doc.createElement("p");
      p.className = "muted term-picker-loading";
      p.textContent = "正在读取会话列表…";
      listBox.append(p);
      return;
    }
    if (vm.error) {
      const p = doc.createElement("p");
      p.className = "term-picker-error";
      p.setAttribute("role", "alert");
      p.textContent = vm.error;
      listBox.append(p);
      return;
    }
    if (vm.empty) {
      const p = doc.createElement("p");
      p.className = "muted term-picker-empty";
      p.textContent = vm.empty;
      listBox.append(p);
      return;
    }
    const ul = doc.createElement("ul");
    ul.className = "term-session-list";
    for (const item of vm.items) {
      const li = doc.createElement("li");
      const b = doc.createElement("button");
      b.type = "button";
      b.className = "term-session";
      b.dataset.session = item.name;
      const name = doc.createElement("span");
      name.className = "term-session-name";
      name.textContent = item.name;
      b.append(name);
      if (item.agent) {
        const tag = doc.createElement("span");
        tag.className = "term-session-agent";
        tag.textContent = "agent";
        tag.setAttribute("title", `由 agent ${item.agent} 建立`);
        b.append(tag);
      }
      const meta = doc.createElement("span");
      meta.className = "muted term-session-meta";
      meta.textContent = item.meta;
      b.append(meta);
      b.onclick = () => onOpen(item.name);
      li.append(b);
      ul.append(li);
    }
    listBox.append(ul);
  };

  render(sessionPickerModel({ device, state: "loading" }));
  let pending;
  try { pending = Promise.resolve(listSessions()); } catch (e) { pending = Promise.reject(e); }
  pending
    .then((json) => {
      if (disposed) return;
      const sessions = typeof json === "string" ? JSON.parse(json) : json;
      render(sessionPickerModel({ device, state: "ok", sessions: Array.isArray(sessions) ? sessions : [] }));
    })
    .catch((e) => {
      if (disposed) return;
      render(sessionPickerModel({ device, state: "error", error: e && e.message ? e.message : String(e) }));
    });

  return {
    element: root,
    focusName: () => input.focus && input.focus(),
    dispose: () => { disposed = true; root.remove(); },
  };
}
