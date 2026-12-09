// 网页门户的外框（R175）：载入进度的状态机、分区（设备 / 收件箱 / 文件 / 本机硬件）、登录有效期、设备卡片的显示模型。
// 这里只有纯逻辑和少量 DOM 组装，app.js 负责接到网页节点核心；单测见 portal.test.mjs。

// ---- 载入进度 ----

/** 登录页的六步。 */
export const LOGIN_STEPS = [
  { id: "core", label: "下载网页节点核心" },
  { id: "prepare", label: "准备本机（清理上次留下的数据）" },
  { id: "passkey", label: "通行密钥验证" },
  { id: "relay", label: "连接中继" },
  { id: "login", label: "登录设备" },
  { id: "devices", label: "读取设备列表" },
];

/** 访客分享页：核心下载、连接、打开分享。 */
export const SHARE_STEPS = [
  { id: "core", label: "下载网页节点核心" },
  { id: "prepare", label: "准备本机（清理上次留下的数据）" },
  { id: "relay", label: "连接中继" },
  { id: "open", label: "打开分享" },
];

/** 登记页只需要前两步，之后等用户创建通行密钥。 */
export const BOOT_STEPS = LOGIN_STEPS.slice(0, 2);

const STATE_TEXT = { pending: "等待中", running: "进行中", done: "已完成", failed: "失败" };

export function createProgress(steps) {
  return { steps: steps.map((s) => ({ id: s.id, label: s.label, state: "pending", detail: "", loaded: 0, total: 0, error: "", startedAt: null, endedAt: null })) };
}

function update(p, id, fn) {
  if (!p.steps.some((s) => s.id === id)) throw new Error(`没有这一步：${id}`);
  return { ...p, steps: p.steps.map((s) => (s.id === id ? { ...s, ...fn(s) } : s)) };
}

export function progressStart(p, id, now, detail = "") {
  return update(p, id, (s) => ({ state: "running", detail: detail || s.detail, error: "", loaded: 0, total: 0, startedAt: now, endedAt: null }));
}

export function progressBytes(p, id, loaded, total) {
  return update(p, id, () => ({ loaded, total: total > 0 ? total : 0 }));
}

export function progressDetail(p, id, detail) {
  return update(p, id, () => ({ detail }));
}

export function progressDone(p, id, now, detail) {
  return update(p, id, (s) => ({ state: "done", detail: detail ?? s.detail, startedAt: s.startedAt ?? now, endedAt: now }));
}

export function progressFail(p, id, now, reason) {
  return update(p, id, (s) => ({ state: "failed", error: reason || "未知原因", startedAt: s.startedAt ?? now, endedAt: now }));
}

/** 重试：从 `id` 起（含）的各步回到等待。前面已完成的不重做。 */
export function progressReset(p, id) {
  const at = p.steps.findIndex((s) => s.id === id);
  if (at < 0) throw new Error(`没有这一步：${id}`);
  return { ...p, steps: p.steps.map((s, i) => (i < at ? s : { ...s, state: "pending", error: "", loaded: 0, total: 0, startedAt: null, endedAt: null })) };
}

/** 第一步失败的（没有时 null）。 */
export function progressFailed(p) {
  return p.steps.find((s) => s.state === "failed") || null;
}

/** 字节数：1023 B、820 KB、1.25 MB。 */
export function formatBytes(n) {
  if (!(n >= 0)) return "";
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${Math.round(n / 1024)} KB`;
  return `${(n / 1024 / 1024).toFixed(2)} MB`;
}

/** 已用时间：只算真正在进行的时间（各步开始到结束之和），等用户点按钮的时间不算。 */
export function progressElapsedMs(p, now) {
  let ms = 0;
  for (const s of p.steps) if (s.startedAt !== null) ms += (s.endedAt ?? now) - s.startedAt;
  return Math.max(0, ms);
}

export function formatElapsed(ms) {
  return ms < 60000 ? `已用 ${(ms / 1000).toFixed(1)} 秒` : `已用 ${Math.floor(ms / 60000)} 分 ${Math.round((ms % 60000) / 1000)} 秒`;
}

/** 给页面显示的每一步。 */
export function progressView(p, now) {
  const items = p.steps.map((s, i) => {
    const item = { id: s.id, index: i + 1, label: s.label, state: s.state, stateText: STATE_TEXT[s.state], detail: s.detail, error: s.error, percent: null, bytesText: "" };
    if (s.loaded > 0 || s.total > 0) {
      item.bytesText = s.total > 0 ? `${formatBytes(s.loaded)} / ${formatBytes(s.total)}` : formatBytes(s.loaded);
      if (s.total > 0) item.percent = Math.min(100, Math.floor((s.loaded / s.total) * 100));
    }
    if (s.state === "done" && s.id === "core" && s.total > 0) item.percent = 100;
    return item;
  });
  const failed = items.find((i) => i.state === "failed") || null;
  const running = items.some((i) => i.state === "running");
  return { items, failed, running, done: items.every((i) => i.state === "done"), elapsedText: formatElapsed(progressElapsedMs(p, now)) };
}

/** 中继地址里给人看的部分（主机名和端口）。 */
export function relayHost(url) {
  try { return new URL(url).host || String(url); } catch { return String(url || ""); }
}

/** 一步失败的原因，写成给人看的话。 */
export function describeFailure(step, err) {
  const name = err && err.name;
  const msg = String(err && err.message ? err.message : err || "");
  if (step === "passkey") {
    if (name === "NotAllowedError") return "通行密钥验证被取消或超时";
    if (name === "NotSupportedError" || name === "SecurityError") return `这个浏览器不支持通行密钥（${msg || name}）`;
  }
  if (step === "core" && /WebAssembly|wasm/i.test(msg) && !/HTTP/.test(msg)) return `这个浏览器无法加载网页节点核心：${msg}`;
  return msg || "未知原因";
}

/**
 * 下载并报告进度，返回全部字节（Uint8Array）。`onProgress(loaded, total)`；total 为 0 表示不知道总数
 * （没有 Content-Length，或传输时压缩过：那时 Content-Length 不是解压后的大小）。
 */
export async function fetchWithProgress(fetchFn, url, onProgress) {
  const resp = await fetchFn(url);
  if (!resp.ok) throw new Error(`下载失败：HTTP ${resp.status}`);
  const encoded = resp.headers.get("content-encoding");
  const length = Number(resp.headers.get("content-length")) || 0;
  const total = encoded && encoded !== "identity" ? 0 : length;
  if (!resp.body || !resp.body.getReader) {
    const all = new Uint8Array(await resp.arrayBuffer());
    onProgress(all.length, total || all.length);
    return all;
  }
  const reader = resp.body.getReader();
  const chunks = [];
  let loaded = 0;
  onProgress(0, total);
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    chunks.push(value);
    loaded += value.length;
    onProgress(loaded, total);
  }
  const out = new Uint8Array(loaded);
  let at = 0;
  for (const c of chunks) { out.set(c, at); at += c.length; }
  if (total && loaded !== total) throw new Error(`下载不完整：${formatBytes(loaded)} / ${formatBytes(total)}`);
  return out;
}

// ---- 分区 ----

export const SECTIONS = [
  { id: "devices", label: "设备" },
  { id: "inbox", label: "收件箱" },
  { id: "files", label: "文件" },
  { id: "hardware", label: "本机硬件" },
];

/** 要去的分区：不认识的回到设备。 */
export function routeSection(requested) {
  return SECTIONS.some((s) => s.id === requested) ? requested : "devices";
}

/** 收件箱标的待办数：待审批与待回答（agent 会话不算待办）。 */
export function inboxBadge(view) {
  if (!view) return 0;
  return (view.approvals ? view.approvals.length : 0) + (view.questions ? view.questions.length : 0);
}

// ---- 登录有效期 ----

export const EXPIRY_WARN_MS = 5 * 60 * 1000;

const hhmm = (ms) => {
  const d = new Date(ms);
  return `${String(d.getHours()).padStart(2, "0")}:${String(d.getMinutes()).padStart(2, "0")}`;
};

/** 顶部条的有效期：到期前 5 分钟起提示。 */
export function expiryState(expiresAt, now, fmt = hhmm) {
  const left = expiresAt - now;
  if (left <= 0) return { label: "登录已过期", warn: true, expired: true, notice: "登录已过期：退出后重新用通行密钥登录。" };
  const label = `${fmt(expiresAt)} 前有效`;
  if (left <= EXPIRY_WARN_MS) {
    const min = Math.max(1, Math.ceil(left / 60000));
    return { label, warn: true, expired: false, notice: `登录还有 ${min} 分钟到期，到期后需要重新用通行密钥登录。` };
  }
  return { label, warn: false, expired: false, notice: "" };
}

// ---- 设备卡片 ----

/**
 * 设备卡片的状态与路径。`report` 是网页节点核心 diagnostic_path 的结果（还在查时为 null）。
 * 网页节点不测 RTT：一律“未测”，不编数字。
 */
export function deviceCardModel(name, report) {
  const rtt = { label: "RTT 未测", kind: "unknown" };
  if (!report) return { name, status: { label: "查询中", kind: "pending" }, path: { label: "路径未知", kind: "unknown" }, rtt };
  if (report.reachable) {
    const path = report.kind === "direct" ? { label: "直连", kind: "direct" }
      : report.kind === "relay" ? { label: "经中继", kind: "relay" } : { label: "路径未知", kind: "unknown" };
    return { name, status: { label: "在线", kind: "online" }, path, rtt };
  }
  const status = report.error === "unreachable" ? { label: "连不上", kind: "offline" }
    : report.error === "denied" ? { label: "状态未知（无授权）", kind: "unknown" }
      : report.error === "unsupported_version" ? { label: "版本较旧", kind: "unknown" } : { label: "状态未知", kind: "unknown" };
  return { name, status, path: { label: "路径未知", kind: "unknown" }, rtt };
}

// ---- DOM ----

function el(doc, tag, cls, text) {
  const e = doc.createElement(tag);
  if (cls) e.className = cls;
  if (text !== undefined) e.textContent = text;
  return e;
}

/**
 * 把进度画进 `host`。返回 { render(progress, now) }；`onRetry(stepId)` 由「重试」按钮调用。
 * 每步一个 li[data-step][data-state]。
 */
export function mountProgress(doc, host, { title, subtitle, onRetry }) {
  host.textContent = "";
  const card = el(doc, "div", "boot-card");
  const icon = el(doc, "div", "boot-icon");
  icon.setAttribute("aria-hidden", "true");
  const h = el(doc, "h1", "boot-title", title);
  const sub = el(doc, "p", "boot-sub muted", subtitle);
  const list = el(doc, "ol", "boot-steps");
  list.setAttribute("aria-label", "载入进度");
  const foot = el(doc, "div", "boot-foot");
  const elapsed = el(doc, "p", "boot-elapsed");
  elapsed.setAttribute("aria-live", "polite");
  const note = el(doc, "p", "boot-note muted", "关掉页面后这台电脑上不留下任何东西");
  foot.append(elapsed, note);
  card.append(icon, h, sub, list, foot);
  host.append(card);
  let lastFailed = "";
  return {
    card,
    setTitle(t, s) { h.textContent = t; if (s !== undefined) sub.textContent = s; },
    render(p, now) {
      const v = progressView(p, now);
      card.dataset.state = v.failed ? "failed" : v.done ? "done" : v.running ? "running" : "idle";
      list.textContent = "";
      for (const it of v.items) {
        const li = el(doc, "li", "boot-step");
        li.dataset.step = it.id;
        li.dataset.state = it.state;
        const mark = el(doc, "span", "boot-mark", it.state === "done" ? "✓" : it.state === "failed" ? "✕" : String(it.index));
        mark.setAttribute("aria-hidden", "true");
        const body = el(doc, "div", "boot-body");
        const head = el(doc, "div", "boot-head");
        head.append(el(doc, "span", "boot-label", it.label));
        const right = it.percent !== null && it.state === "running" ? `${it.percent}%` : it.stateText;
        head.append(el(doc, "span", "boot-state", right));
        body.append(head);
        if (it.detail) body.append(el(doc, "div", "boot-detail", it.detail));
        if (it.bytesText && (it.state === "running" || it.state === "done")) {
          if (it.percent !== null) {
            const bar = el(doc, "div", "boot-bar");
            const fill = el(doc, "span", "boot-fill");
            fill.style.width = `${it.percent}%`;
            bar.append(fill);
            bar.setAttribute("role", "progressbar");
            bar.setAttribute("aria-valuenow", String(it.percent));
            bar.setAttribute("aria-valuemin", "0");
            bar.setAttribute("aria-valuemax", "100");
            body.append(bar);
          }
          body.append(el(doc, "div", "boot-bytes", it.bytesText));
        }
        if (it.state === "failed") {
          body.append(el(doc, "div", "boot-error", it.error));
          if (onRetry) {
            const retry = el(doc, "button", "boot-retry", "重试");
            retry.type = "button";
            retry.onclick = () => onRetry(it.id);
            body.append(retry);
          }
        }
        li.append(mark, body);
        list.append(li);
      }
      elapsed.textContent = v.elapsedText;
      if (v.failed && v.failed.id !== lastFailed) {
        const b = list.querySelector(".boot-retry");
        if (b) b.focus();
      }
      lastFailed = v.failed ? v.failed.id : "";
    },
  };
}

/**
 * 分区导航：`nav` 里每个分区一个按钮（button[data-nav]），对应 `panels[id]`。手机上是分段标签、
 * 桌面上是左侧窄导航（由 CSS 决定）。返回 { go(id), current(), setBadge(id, n) }。
 */
export function mountSections(doc, nav, panels, { initial = "devices", onChange } = {}) {
  nav.textContent = "";
  nav.setAttribute("role", "tablist");
  const buttons = {};
  const badges = {};
  let current = null;
  for (const s of SECTIONS) {
    const b = el(doc, "button", "nav-item");
    b.type = "button";
    b.dataset.nav = s.id;
    b.setAttribute("role", "tab");
    b.append(el(doc, "span", `nav-icon nav-icon-${s.id}`), el(doc, "span", "nav-label", s.label));
    const badge = el(doc, "span", "nav-badge");
    badge.hidden = true;
    b.append(badge);
    b.onclick = () => go(s.id);
    buttons[s.id] = b;
    badges[s.id] = badge;
    nav.append(b);
  }
  function go(id) {
    const to = routeSection(id);
    current = to;
    for (const s of SECTIONS) {
      const on = s.id === to;
      buttons[s.id].setAttribute("aria-selected", on ? "true" : "false");
      buttons[s.id].classList.toggle("is-active", on);
      if (panels[s.id]) panels[s.id].hidden = !on;
    }
    if (onChange) onChange(to);
    return to;
  }
  go(initial);
  return {
    go,
    current: () => current,
    setBadge(id, n) {
      const badge = badges[id];
      if (!badge) return;
      badge.hidden = !(n > 0);
      badge.textContent = n > 0 ? String(n) : "";
      buttons[id].setAttribute("aria-label", n > 0 ? `${SECTIONS.find((s) => s.id === id).label}（${n} 项待办）` : SECTIONS.find((s) => s.id === id).label);
    },
  };
}
