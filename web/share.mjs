// M9.1 临时分享前端逻辑与视图渲染（纯 ES 模块，可直接在 Node 里单测）。

export const SHARE_PREVIEW_MAX = 1 << 20;

const IMAGE_TYPES = {
  png: "image/png",
  jpg: "image/jpeg",
  jpeg: "image/jpeg",
  gif: "image/gif",
  webp: "image/webp",
  svg: "image/svg+xml",
};

export function humanSize(n) {
  if (n < 1024) return `${n} B`;
  if (n < 1 << 20) return `${(n / 1024).toFixed(1)} KB`;
  if (n < 1 << 30) return `${(n / (1 << 20)).toFixed(1)} MB`;
  return `${(n / (1 << 30)).toFixed(1)} GB`;
}

export function mimeTypeOf(name) {
  const ext = name.includes(".") ? name.split(".").pop().toLowerCase() : "";
  return IMAGE_TYPES[ext] || "application/octet-stream";
}

export function normalizeReplyHeaders(raw) {
  if (Array.isArray(raw)) return raw;
  if (typeof raw === "string") {
    try {
      const parsed = JSON.parse(raw);
      return Array.isArray(parsed) ? parsed : [];
    } catch {
      return [];
    }
  }
  return [];
}

export function parseShareTarget(target) {
  if (target && typeof target === "object") {
    if (target.Drive) {
      const ws = String(target.Drive.ws || "");
      const path = String(target.Drive.path || "/");
      return { kind: "drive", ws, path, label: `${ws}:${path}`, title: "文件与目录分享（只读）" };
    }
    if (target.Service) {
      const name = String(target.Service.name || "");
      return { kind: "service", name, label: name, title: `网页服务分享：${name}` };
    }
    if (target.Terminal) {
      const session = String(target.Terminal.session || "");
      return { kind: "terminal", session, label: session, title: `只读终端分享：${session}` };
    }
    if (target.Tcp) {
      const name = String(target.Tcp.name || "");
      const proto = String(target.Tcp.proto || "tcp");
      // SSH 服务一般发布成 tcp：名字是 ssh（或以 ssh 开头）时按 SSH 给出引导。
      const client = proto === "tcp" && name.toLowerCase().startsWith("ssh") ? "ssh" : proto;
      const viewOnly = target.Tcp.view_only === true;
      const title = proto === "vnc" ? `远程桌面分享：${name}` : `${protoLabel(client)}服务分享：${name}`;
      return { kind: "tcp", name, proto, client, viewOnly, label: `${name}（${proto}）`, title };
    }
  }
  return { kind: "unknown", label: "未知目标", title: "临时分享（只读）" };
}

export function formatRemainingUses(remaining) {
  if (remaining === null) return "不限次数";
  if (!Number.isSafeInteger(remaining) || remaining < 0) return "未知";
  if (remaining === 0) return "剩余 0 次（本次为最后一次）";
  return `剩余 ${remaining} 次`;
}

export function formatExpiry(expiresAtMs, nowMs = Date.now()) {
  const ts = expiresAtMs;
  if (!Number.isSafeInteger(ts) || ts <= 0 || !Number.isFinite(new Date(ts).getTime())) return { text: "未知", expired: false };
  const dateText = new Date(ts).toLocaleString();
  const diff = ts - nowMs;
  if (diff <= 0) return { text: `${dateText}（已过期）`, expired: true };
  const mins = Math.floor(diff / 60000);
  if (mins < 1) return { text: `${dateText}（不足 1 分钟后过期）`, expired: false };
  if (mins < 60) return { text: `${dateText}（约 ${mins} 分钟后过期）`, expired: false };
  const hours = Math.floor(mins / 60);
  if (hours < 24) return { text: `${dateText}（约 ${hours} 小时后过期）`, expired: false };
  const days = Math.floor(hours / 24);
  return { text: `${dateText}（约 ${days} 天后过期）`, expired: false };
}

// ---- 原始 TCP 服务分享（R160、R161）：浏览器直连 / 桌面命令行 / 手机 App 三档。 ----

export const RELEASES_URL = "https://github.com/medivhc/nexus-next/releases/latest";

/** R166：Nexus Android 应用的访客 WebView 在 UA 末尾加 `NexusGuest/`。 */
export function inNexusApp(ua = (globalThis.navigator && globalThis.navigator.userAgent) || "") {
  return /\bNexusGuest\/\d/.test(String(ua));
}

/** R166：用 Nexus Android 应用打开同一条分享链接的地址（`nexus://share?page=<页面地址>#share=…`）；不是分享链接时返回空串。 */
export function appShareLink(link) {
  let u;
  try {
    u = new URL(String(link || ""));
  } catch {
    return "";
  }
  if ((u.protocol !== "https:" && u.protocol !== "http:") || !u.hash.startsWith("#share=") || u.username || u.password || u.search) return "";
  return `nexus://share?page=${encodeURIComponent(u.origin + u.pathname)}${u.hash}`;
}

function protoLabel(proto) {
  return { ssh: "SSH ", rdp: "远程桌面（RDP）", tcp: "TCP ", vnc: "远程桌面" }[proto] ?? `${proto} `;
}

/** 访客在本机监听的建议端口：不与常见本机服务撞上。 */
export function suggestedPort(proto) {
  return { ssh: 2222, vnc: 5901, rdp: 13389 }[proto] ?? 15000;
}

/** 单引号包住给 shell 用（链接里的单引号转义）。 */
export function shellQuote(text) {
  return `'${String(text).replace(/'/g, `'\\''`)}'`;
}

/** 桌面命令行档（R161）：分享链接本身就是只授权这一个服务的临时凭据，不经本机常驻程序，不做本机探活。 */
export function desktopCommand(link, proto) {
  const listen = `127.0.0.1:${suggestedPort(proto)}`;
  const command = `nexus connect --share ${shellQuote(link)} --listen ${listen}`;
  const port = suggestedPort(proto);
  const next = {
    ssh: `然后在本机运行 ssh -p ${port} <用户名>@127.0.0.1 登录（用户名和密码或密钥由分享者另外告诉你）。`,
    vnc: `然后用本机的 VNC 查看器连接 ${listen}。`,
    rdp: `然后用远程桌面客户端连接 ${listen}。`,
  }[proto] ?? `然后用对应的客户端连接 ${listen}。`;
  return { command, listen, next };
}

/** 三档里浏览器直连这一档能不能用，以及为什么。 */
export function browserTier(target) {
  if (target.proto === "vnc") {
    return { available: true, detail: target.viewOnly
      ? "零下载。画面经端到端加密的连接直接来自分享设备，不经锚点明文转发；这项分享只读观看，键盘鼠标由分享设备拦下。"
      : "零下载。画面经端到端加密的连接直接来自分享设备，不经锚点明文转发；分享者允许你操作键盘鼠标。" };
  }
  if (target.proto === "ssh") {
    return { available: true, detail: "零下载。SSH 在你的浏览器里运行，经端到端加密的连接直达分享设备，锚点和分享设备只转交密文；"
      + "用户名、密码和私钥只在本页内存里使用，不上传、不保存。连接前会显示 SSH 主机密钥指纹供你核对。" };
  }
  if (target.client === "ssh") {
    return { available: false, detail: "分享者把这个服务发布成了普通 TCP：请用桌面命令行连接，或请分享者用 --proto ssh 发布后，就能在浏览器里打开 SSH 终端。" };
  }
  return { available: false, detail: `浏览器不能直接连 ${target.proto} 服务，请用桌面命令行连接。` };
}

export function formatShareMeta(info, nowMs = Date.now()) {
  const target = parseShareTarget(info && info.target);
  const expiry = formatExpiry(info && info.expires_at, nowMs);
  const usesText = formatRemainingUses(info && info.remaining_uses);
  const device = info && info.device ? String(info.device) : "未知设备";
  const id = info && info.id ? String(info.id) : "-";
  return {
    target,
    title: target.title,
    expired: expiry.expired,
    items: [
      { label: "目标", value: target.label },
      { label: "设备", value: device },
      { label: "编号", value: id },
      { label: "剩余次数", value: usesText },
      { label: "过期时间", value: expiry.text },
    ],
  };
}

export function classifyShareError(err) {
  const message = String(err && err.message ? err.message : err || "未知错误");
  const lower = message.toLowerCase();
  if (
    /已过期|已被撤销|已撤销|使用次数已用完|分享链接无效|分享链接里缺少|分享码格式不对|设备标识格式不对|分享的路径已不存在|已取消发布|expired|revoked/.test(
      message,
    ) ||
    lower.includes("expired") ||
    lower.includes("revoked")
  ) {
    return { kind: "expired", title: "分享已失效或过期", detail: message };
  }
  if (/不能越界|无权限|没有权限|权限|拒绝/.test(message) || lower.includes("denied") || lower.includes("forbidden")) {
    return { kind: "forbidden", title: "无权限访问", detail: message };
  }
  return { kind: "error", title: "无法访问分享内容", detail: message };
}

export function isSingleFileShare(targetPath, entries) {
  if (!Array.isArray(entries) || entries.length !== 1 || entries[0].kind !== "file") return false;
  const parts = String(targetPath || "").split("/").filter(Boolean);
  return parts.length > 0 && parts[parts.length - 1] === entries[0].name;
}

export function renderStateBox(container, { kind, title, detail = "" }, doc = document) {
  container.innerHTML = "";
  const box = doc.createElement("div");
  box.className = `share-state share-state-${kind}`;
  box.dataset.state = kind;
  const heading = doc.createElement("p");
  heading.className = "share-state-title";
  heading.textContent = title;
  box.append(heading);
  if (detail) {
    const p = doc.createElement("p");
    p.className = "share-state-detail muted";
    p.textContent = detail;
    box.append(p);
  }
  container.append(box);
  return box;
}

export function renderShareMeta(metaEl, info, nowMs = Date.now(), doc = document, transportVerified = false) {
  const meta = formatShareMeta(info, nowMs);
  metaEl.innerHTML = "";
  const wrap = doc.createElement("div");
  wrap.className = "share-meta-list";
  const items = transportVerified
    ? [...meta.items, { label: "传输保护", value: "浏览器至分享设备端到端加密" }]
    : [...meta.items];
  if (meta.target.kind === "tcp") {
    const scope = meta.target.proto === "ssh" ? "仅限这一个服务（交互终端，按 SSH 账户权限）"
      : meta.target.proto !== "vnc" ? "仅限这一个服务" : meta.target.viewOnly ? "只读观看（键盘鼠标由分享设备拦下）" : "允许操作";
    items.push({ label: "权限", value: scope });
  }
  for (const item of items) {
    const pill = doc.createElement("span");
    pill.className = "share-pill";
    const k = doc.createElement("span");
    k.className = "share-pill-label";
    k.textContent = `${item.label}：`;
    const v = doc.createElement("span");
    v.className = "share-pill-value";
    v.textContent = item.value;
    pill.append(k, v);
    wrap.append(pill);
  }
  metaEl.append(wrap);
  return meta;
}

export async function mountShareView({ guest, info, titleEl, metaEl, bodyEl, helpers, doc = document, transportVerified = false, link = "" }) {
  const meta = renderShareMeta(metaEl, info, Date.now(), doc, transportVerified);
  titleEl.textContent = meta.title;
  if (meta.target.kind === "drive") {
    return mountDriveShare({ guest, target: meta.target, bodyEl, helpers, doc });
  }
  if (meta.target.kind === "service") {
    return mountServiceShare({ guest, target: meta.target, bodyEl, helpers, doc });
  }
  if (meta.target.kind === "terminal") {
    return mountTerminalShare({ guest, target: meta.target, bodyEl, helpers, doc });
  }
  if (meta.target.kind === "tcp") {
    return mountTcpShare({ guest, target: { ...meta.target, device: info && info.device ? String(info.device) : "" }, bodyEl, helpers, doc, link });
  }
  renderStateBox(bodyEl, { kind: "error", title: "不支持的分享类型", detail: "当前页面无法识别这个分享目标。" }, doc);
  return () => {};
}

async function mountDriveShare({ guest, target, bodyEl, helpers, doc }) {
  let previewUrl = null;
  const revokePreview = () => {
    if (previewUrl && helpers.revokeObjectURL) {
      helpers.revokeObjectURL(previewUrl);
      previewUrl = null;
    }
  };

  bodyEl.innerHTML = "";
  const bar = doc.createElement("div");
  bar.className = "share-toolbar";
  const backBtn = doc.createElement("button");
  backBtn.className = "share-btn-secondary";
  backBtn.textContent = "返回上级";
  backBtn.hidden = true;
  const pathEl = doc.createElement("span");
  pathEl.className = "share-path";
  const refreshBtn = doc.createElement("button");
  refreshBtn.className = "share-btn-secondary";
  refreshBtn.textContent = "刷新";
  bar.append(backBtn, pathEl, refreshBtn);

  const listWrap = doc.createElement("div");
  listWrap.className = "share-list-wrap";

  const previewWrap = doc.createElement("div");
  previewWrap.className = "share-preview";
  previewWrap.hidden = true;
  const previewBar = doc.createElement("div");
  previewBar.className = "share-toolbar";
  const previewName = doc.createElement("span");
  previewName.className = "share-preview-name";
  const previewSize = doc.createElement("span");
  previewSize.className = "muted";
  const downloadBtn = doc.createElement("button");
  downloadBtn.className = "share-btn-secondary";
  downloadBtn.textContent = "下载";
  previewBar.append(previewName, previewSize, downloadBtn);
  const previewNote = doc.createElement("p");
  previewNote.className = "muted share-preview-note";
  const previewText = doc.createElement("pre");
  previewText.className = "share-preview-text";
  previewText.hidden = true;
  const previewImg = doc.createElement("img");
  previewImg.className = "share-preview-image";
  previewImg.alt = "";
  previewImg.hidden = true;
  previewWrap.append(previewBar, previewNote, previewText, previewImg);

  bodyEl.append(bar, listWrap, previewWrap);

  let currentPath = "";

  async function downloadFile(subPath, name) {
    helpers.setStatus("下载中…");
    try {
      const f = await guest.drive_read(subPath, Number.MAX_SAFE_INTEGER);
      helpers.triggerDownload(f.bytes, mimeTypeOf(name), name);
      helpers.setStatus("");
    } catch (e) {
      helpers.setStatus("");
      const classified = classifyShareError(e);
      renderStateBox(listWrap, classified, doc);
      previewWrap.hidden = true;
    }
  }

  async function openPreview(subPath, name) {
    revokePreview();
    previewWrap.hidden = false;
    previewName.textContent = name;
    previewSize.textContent = "";
    previewText.hidden = true;
    previewImg.hidden = true;
    previewText.textContent = "";
    previewNote.textContent = "正在读取文件预览…";
    downloadBtn.onclick = () => downloadFile(subPath, name);
    helpers.setStatus("读取中…");
    let f;
    try {
      f = await guest.drive_read(subPath, SHARE_PREVIEW_MAX);
    } catch (e) {
      helpers.setStatus("");
      previewWrap.hidden = true;
      renderStateBox(listWrap, classifyShareError(e), doc);
      return;
    }
    helpers.setStatus("");
    const data = f.bytes;
    previewSize.textContent = humanSize(f.size);
    previewNote.textContent = "";
    const mime = mimeTypeOf(name);
    if (mime.startsWith("image/")) {
      if (f.truncated) {
        previewNote.textContent = "图片太大，无法在线预览，可点击下载查看。";
        return;
      }
      previewUrl = helpers.createObjectURL(data, mime);
      previewImg.src = previewUrl;
      previewImg.hidden = false;
      return;
    }
    let decoded = null;
    if (!data.includes(0)) {
      try {
        decoded = new TextDecoder("utf-8", { fatal: !f.truncated }).decode(data);
      } catch {
        decoded = null;
      }
    }
    if (decoded === null) {
      previewNote.textContent = "该文件不是文本或常见图片，无法预览，可点击下载。";
      return;
    }
    previewText.textContent = decoded;
    previewText.hidden = false;
    if (f.truncated) {
      previewNote.textContent = `仅显示前 ${humanSize(data.length)}，点击下载可获取完整文件。`;
    }
  }

  async function loadDir(subPath) {
    currentPath = subPath;
    revokePreview();
    previewWrap.hidden = true;
    const base = target.path.endsWith("/") ? target.path.slice(0, -1) : target.path;
    pathEl.textContent = subPath ? `${target.ws}:${base}/${subPath}` : target.label;
    const parent = subPath.includes("/") ? subPath.slice(0, subPath.lastIndexOf("/")) : "";
    backBtn.hidden = !subPath;
    backBtn.onclick = () => loadDir(parent);
    refreshBtn.onclick = () => loadDir(currentPath);

    renderStateBox(listWrap, { kind: "loading", title: "加载目录中…", detail: "正在获取只读文件列表。" }, doc);
    let entries;
    try {
      entries = JSON.parse(await guest.drive_list(subPath));
    } catch (e) {
      renderStateBox(listWrap, classifyShareError(e), doc);
      return;
    }
    if (!entries.length) {
      renderStateBox(listWrap, { kind: "empty", title: "空目录", detail: "这个分享目录下暂时没有文件或子目录。" }, doc);
      return;
    }
    listWrap.innerHTML = "";
    const ul = doc.createElement("ul");
    ul.className = "share-file-list";
    for (const entry of entries) {
      const li = doc.createElement("li");
      const full = subPath ? `${subPath}/${entry.name}` : entry.name;
      const a = doc.createElement("a");
      a.href = "#";
      a.dataset.kind = entry.kind;
      a.textContent = entry.kind === "dir" ? `${entry.name}/` : entry.name;
      const meta = doc.createElement("span");
      meta.className = "muted";
      meta.textContent =
        entry.kind === "file" ? humanSize(entry.size) : entry.kind === "symlink" ? `→ ${entry.target || ""}` : "目录";
      if (entry.kind === "dir") {
        a.onclick = (ev) => {
          ev.preventDefault();
          loadDir(full);
        };
      } else if (entry.kind === "file") {
        a.onclick = (ev) => {
          ev.preventDefault();
          openPreview(full, entry.name);
        };
      } else {
        a.onclick = (ev) => ev.preventDefault();
      }
      li.append(a, meta);
      ul.append(li);
    }
    listWrap.append(ul);

    if (!subPath && isSingleFileShare(target.path, entries)) {
      await openPreview(entries[0].name, entries[0].name);
    }
  }

  await loadDir("");
  return () => revokePreview();
}

async function mountServiceShare({ guest, target, bodyEl, helpers, doc }) {
  renderStateBox(bodyEl, { kind: "loading", title: "正在准备网页服务…", detail: `正在初始化 ${target.name} 的转发通道。` }, doc);
  let token;
  try {
    await helpers.ensureForwarder();
    token = helpers.registerGuestService(guest, target.name);
  } catch (e) {
    renderStateBox(bodyEl, classifyShareError(e), doc);
    return () => {};
  }

  const serviceUrl = `svc/${token}/`;
  bodyEl.innerHTML = "";
  const bar = doc.createElement("div");
  bar.className = "share-toolbar";
  const label = doc.createElement("span");
  label.className = "share-path";
  label.textContent = `网页服务：${target.name}`;
  const reloadBtn = doc.createElement("button");
  reloadBtn.className = "share-btn-secondary";
  reloadBtn.textContent = "重新加载";
  const openTab = doc.createElement("a");
  openTab.className = "svc share-open-tab";
  openTab.href = serviceUrl;
  openTab.target = "_blank";
  openTab.rel = "noopener noreferrer";
  openTab.textContent = "新标签页打开 ↗";
  bar.append(label, reloadBtn, openTab);

  const frame = doc.createElement("iframe");
  frame.className = "share-service-frame";
  frame.src = serviceUrl;
  frame.title = `网页服务：${target.name}`;
  reloadBtn.onclick = () => {
    frame.src = serviceUrl;
  };
  bodyEl.append(bar, frame);

  return () => {
    helpers.unregisterGuestService(token);
  };
}

function mountTerminalShare({ guest, target, bodyEl, helpers, doc }) {
  bodyEl.innerHTML = "";
  const wrap = doc.createElement("div");
  wrap.className = "share-terminal-wrap";

  const bar = doc.createElement("div");
  bar.className = "share-toolbar";
  const label = doc.createElement("span");
  label.className = "share-path";
  label.textContent = `终端会话：${target.session}`;
  const badge = doc.createElement("span");
  badge.className = "share-badge";
  badge.textContent = "只读观看（按键输入已禁用）";
  const stateEl = doc.createElement("span");
  stateEl.className = "muted share-term-state";
  stateEl.textContent = "连接中…";
  const leaveBtn = doc.createElement("button");
  leaveBtn.className = "share-btn-secondary";
  leaveBtn.textContent = "断开";
  bar.append(label, badge, stateEl, leaveBtn);

  const host = doc.createElement("div");
  host.className = "share-xterm";
  const noticeBox = doc.createElement("div");
  noticeBox.className = "share-term-notice";
  noticeBox.hidden = true;

  wrap.append(bar, noticeBox, host);
  bodyEl.append(wrap);

  const term = helpers.createTerminal(host);
  let closed = false;
  let handle = null;

  const cleanup = () => {
    if (closed) return;
    closed = true;
    helpers.removeResizeListener(onResize);
    if (handle) {
      try {
        handle.leave();
      } catch {
        // 已断开
      }
      handle = null;
    }
  };

  const onResize = () => term.fit();
  helpers.addResizeListener(onResize);

  let receivedOutput = false;
  handle = guest.watch_terminal(
    term.cols,
    term.rows,
    (data) => {
      if (!receivedOutput) {
        receivedOutput = true;
        stateEl.textContent = "已连接（只读）";
      }
      term.write(data);
    },
    (notice) => {
      stateEl.textContent = notice === "reconnecting" ? "连接中断，正在重连…" : "已连接（只读）";
    },
    (code, message) => {
      helpers.removeResizeListener(onResize);
      handle = null;
      closed = true;
      leaveBtn.disabled = true;
      if (code === -1 && message) {
        stateEl.textContent = "连接已断开";
        noticeBox.hidden = false;
        renderStateBox(noticeBox, classifyShareError(message), doc);
      } else if (code !== 0) {
        stateEl.textContent = `会话已结束（退出码 ${code}）`;
      } else {
        stateEl.textContent = "已断开观看";
      }
    },
  );

  leaveBtn.onclick = () => {
    stateEl.textContent = "已断开观看";
    leaveBtn.disabled = true;
    cleanup();
  };

  return () => {
    cleanup();
    term.dispose();
  };
}

function el(doc, tag, className, text) {
  const e = doc.createElement(tag);
  if (className) e.className = className;
  if (text !== undefined) e.textContent = text;
  return e;
}

/** 原始 TCP 服务分享的落地页（R160、R161、R164）。`helpers.openDesktop(guest, password, viewOnly, host, onEnd)` 挂远程桌面画布，
 * `helpers.openSsh(guest, target, host, onEnd)` 挂浏览器内 SSH 终端，都返回离开函数。 */
export function mountTcpShare({ guest, target, bodyEl, helpers, doc = document, link = "", inApp = inNexusApp() }) {
  bodyEl.innerHTML = "";
  const tiers = el(doc, "div", "share-tiers");
  let leaveDesktop = null;

  // 1. 浏览器直连
  const browserCard = el(doc, "section", "share-tier");
  browserCard.dataset.tier = "browser";
  const bt = browserTier(target);
  browserCard.dataset.available = String(bt.available);
  browserCard.append(el(doc, "h2", "", "浏览器直接打开"), el(doc, "p", "muted", bt.detail));
  const deskHost = el(doc, "div", "share-desktop");
  deskHost.hidden = true;
  if (bt.available && target.proto === "ssh") {
    // R164：浏览器内 SSH 终端。`helpers.openSsh(guest, target, host, onEnd)` 挂终端，返回离开函数。
    const go = el(doc, "button", "share-ssh-open", "在浏览器里打开 SSH 终端");
    go.type = "button";
    go.onclick = () => {
      if (leaveDesktop) leaveDesktop();
      deskHost.hidden = false;
      go.disabled = true;
      leaveDesktop = helpers.openSsh(guest, target, deskHost, () => {
        go.disabled = false;
        go.textContent = "重新连接";
      });
    };
    browserCard.append(go);
  } else if (bt.available) {
    const form = el(doc, "form", "share-desk-form");
    const pw = el(doc, "input");
    pw.type = "password";
    pw.autocomplete = "off";
    pw.placeholder = "远程桌面密码（没有就留空）";
    pw.className = "share-desk-password";
    const go = el(doc, "button", "share-desk-open", "在此页打开远程桌面");
    form.append(pw, go);
    form.onsubmit = (e) => {
      e.preventDefault();
      if (leaveDesktop) leaveDesktop();
      deskHost.hidden = false;
      go.disabled = true;
      leaveDesktop = helpers.openDesktop(guest, pw.value, target.viewOnly, deskHost, (code, message) => {
        leaveDesktop = null;
        go.disabled = false;
        if (code !== 0 && message) {
          const box = el(doc, "div", "share-desk-notice");
          deskHost.append(box);
          renderStateBox(box, classifyShareError(message), doc);
        }
      });
    };
    browserCard.append(form);
  }

  // 2. 桌面命令行
  const desktopCard = el(doc, "section", "share-tier");
  desktopCard.dataset.tier = "desktop";
  const cmd = desktopCommand(link, target.client ?? target.proto);
  desktopCard.append(
    el(doc, "h2", "", "桌面命令行"),
    el(doc, "p", "muted", "在装了 Nexus 的电脑上运行。不需要加入网络：这条分享链接就是只授权这一个服务、带有效期、可随时被撤销的临时凭据，请像密码一样保管。"),
  );
  const pre = el(doc, "pre", "share-cmd", cmd.command);
  const copy = el(doc, "button", "share-btn-secondary share-copy", "复制命令");
  copy.type = "button";
  copy.onclick = async () => {
    try {
      await helpers.copyText(cmd.command);
      copy.textContent = "已复制";
    } catch {
      copy.textContent = "复制失败，请手动选中复制";
    }
  };
  const download = el(doc, "a", "share-download", "还没有安装？下载标准安装包");
  download.href = RELEASES_URL;
  download.target = "_blank";
  download.rel = "noopener noreferrer";
  desktopCard.append(pre, copy, el(doc, "p", "share-next", cmd.next), download);

  // 3. 手机 App（R166）：Android 上由 Nexus 应用以访客身份打开同一个页面。
  const mobileCard = el(doc, "section", "share-tier");
  mobileCard.dataset.tier = "mobile";
  mobileCard.append(el(doc, "h2", "", "手机 Nexus App"));
  if (inApp) {
    mobileCard.dataset.available = "true";
    mobileCard.append(el(doc, "p", "muted share-in-app", "你正在 Nexus App 里以访客身份打开这条分享：不使用本机的 Nexus 身份，关闭后不留访客数据。"));
  } else {
    const appLink = appShareLink(link);
    mobileCard.dataset.available = String(Boolean(appLink));
    mobileCard.append(el(doc, "p", "muted", "Android 上可以用 Nexus App 以访客身份打开这条分享（不需要加入网络）；也可以在聊天里长按链接 → 分享 → Nexus。"
      + "这条链接就是凭据，请像密码一样保管。"));
    if (appLink) {
      const open = el(doc, "a", "share-app-open", "用 Nexus App 打开");
      open.href = appLink;
      mobileCard.append(open);
    }
    const apk = el(doc, "a", "share-download", "下载 Android 安装包");
    apk.href = RELEASES_URL;
    apk.target = "_blank";
    apk.rel = "noopener noreferrer";
    mobileCard.append(apk);
  }

  tiers.append(browserCard, desktopCard, mobileCard);
  bodyEl.append(tiers, deskHost);
  return () => {
    if (leaveDesktop) leaveDesktop();
    leaveDesktop = null;
  };
}
