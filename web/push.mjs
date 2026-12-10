// R173：网页推送通知。有审批授权的通行密钥登录可以「打开推送通知」：浏览器授予通知权限后订阅 Web Push，
// 经 Nexus 通道把订阅连同随机句柄登记到各设备（网页节点核心的 web_push_register）。之后设备有命中 ask 的审批单
// 或给本人的问题时，按 RFC 8291 加密、RFC 8292（VAPID）签名推送，内容只有句柄；转发程序（sw.js）显示
// “Nexus · 有新的待办，点开查看”，点开进入门户收件箱，登录后才从设备取回内容。
//
// VAPID 密钥：每次打开推送时由浏览器（WebCrypto，ECDSA P-256）新生成一对，公钥作为订阅的 applicationServerKey，
// 私钥随登记经 Nexus 端到端通道交给各设备，页面不保存它（关闭再打开推送即换一对）。页面不使用任何浏览器存储：
// 打开推送后留在浏览器里的只有转发程序的注册和浏览器自己管理的推送订阅；「退出并清理」或关闭推送时一并删除。
//
// 这里的函数不直接碰全局对象：浏览器能力、WebCrypto、注册对象和登录对象都由调用方传入，便于 node --test。

export const NOTIFY_TITLE = "Nexus";
export const NOTIFY_BODY = "有新的待办，点开查看";
export const DENIED_HELP = "浏览器拒绝了通知权限，请在系统设置里允许（iPhone：设置 → 通知 → Nexus；电脑：点地址栏左侧的站点设置）";
export const IOS_HINT = "在 iPhone 上需先『添加到主屏幕』再从主屏幕打开，才能打开推送通知";
export const DESCRIPTION = "关掉页面后仍能收到审批和提问提醒；推送里不含任何内容，点开后才从你的设备取回";

/** 无填充的 base64url。 */
export function b64url(bytes) {
  const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let s = "";
  for (const x of b) s += String.fromCharCode(x);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

/** 唤醒句柄：32 字节随机数的十六进制（与 R136 相同的格式）。 */
export function newHandle(cryptoObj) {
  return Array.from(cryptoObj.getRandomValues(new Uint8Array(32)), (x) => x.toString(16).padStart(2, "0")).join("");
}

/** 是不是 iPhone / iPad 上的浏览器（iPadOS 自称 Macintosh，但有触摸点）。 */
export function isIos(ua, maxTouchPoints = 0) {
  return /iPhone|iPad|iPod/.test(ua) || (/Macintosh/.test(ua) && maxTouchPoints > 1);
}

/**
 * 这个浏览器能不能打开推送。`env`：{ ua, maxTouchPoints, standalone, hasServiceWorker, hasPushManager, hasNotification, permission }。
 * 结果 { state, message }：state 为 ok、denied（权限被拒）、ios-home（iPhone 需先添加到主屏幕）、unsupported。
 */
export function pushSupport(env) {
  const ios = isIos(env.ua || "", env.maxTouchPoints || 0);
  if (ios && !env.standalone) return { state: "ios-home", message: IOS_HINT };
  if (!env.hasServiceWorker || !env.hasPushManager || !env.hasNotification) {
    return { state: "unsupported", message: "这个浏览器不支持推送通知" };
  }
  if (env.permission === "denied") return { state: "denied", message: DENIED_HELP };
  return { state: "ok", message: "" };
}

/** 从浏览器全局对象取 pushSupport 的输入。 */
export function browserEnv(win) {
  const nav = win.navigator || {};
  return {
    ua: nav.userAgent || "",
    maxTouchPoints: nav.maxTouchPoints || 0,
    standalone: nav.standalone === true || !!(win.matchMedia && win.matchMedia("(display-mode: standalone)").matches),
    hasServiceWorker: "serviceWorker" in nav,
    hasPushManager: "PushManager" in win,
    hasNotification: "Notification" in win,
    permission: win.Notification ? win.Notification.permission : "default",
  };
}

/** 新的 VAPID 密钥对：{ publicRaw: Uint8Array(65), privateB64: base64url 的 32 字节私钥 }。 */
export async function newVapidKey(subtle) {
  const pair = await subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
  const publicRaw = new Uint8Array(await subtle.exportKey("raw", pair.publicKey));
  const jwk = await subtle.exportKey("jwk", pair.privateKey);
  return { publicRaw, privateB64: jwk.d };
}

/** 订阅里要登记给设备的部分（toJSON 给的是 base64url）。 */
export function subscriptionParts(sub) {
  const j = typeof sub.toJSON === "function" ? sub.toJSON() : sub;
  const keys = j.keys || {};
  if (!j.endpoint || !keys.p256dh || !keys.auth) throw new Error("浏览器给出的推送订阅不完整");
  return { endpoint: j.endpoint, p256dh: keys.p256dh, auth: keys.auth };
}

const RESULT = {
  registered: "已登记",
  unreachable: "连不上",
  outdated: "版本较旧",
  refused: "被拒绝",
};

/** 网页节点核心给的结果文本（registered / unreachable / outdated / refused:<说明>）。 */
export function parseResult(device, text) {
  const s = String(text);
  const kind = s.startsWith("refused") ? "refused" : RESULT[s] ? s : "refused";
  const why = kind === "refused" ? s.replace(/^refused:?/, "") : "";
  return { device, kind, label: RESULT[kind], why };
}

/** 各设备结果的摘要：“已登记 3 台 / 连不上 1 台”。 */
export function summarize(results) {
  const order = ["registered", "unreachable", "outdated", "refused"];
  const parts = order
    .map((k) => [k, results.filter((r) => r.kind === k).length])
    .filter(([, n]) => n > 0)
    .map(([k, n]) => `${RESULT[k]} ${n} 台`);
  return parts.join(" / ") || "还没有设备";
}

/**
 * 打开推送：请求通知权限，换一个新订阅（新的 VAPID 密钥），登记到 `devices` 的每一台。
 * `deps`：{ registration, subtle, crypto, session, requestPermission }。返回 { results, endpoint }。
 * 权限被拒时抛出带 `denied: true` 的错误。
 */
export async function enablePush(devices, deps) {
  const permission = await deps.requestPermission();
  if (permission !== "granted") {
    const e = new Error(DENIED_HELP);
    e.denied = true;
    throw e;
  }
  const pm = deps.registration.pushManager;
  const old = await pm.getSubscription();
  // 旧订阅（以前打开过）：先在各设备上删掉它的登记，再退订；新订阅用新的 VAPID 密钥。
  if (old) {
    const oldEndpoint = old.endpoint;
    await Promise.allSettled(devices.map((d) => deps.session.web_push_unregister(d, oldEndpoint)));
    await old.unsubscribe();
  }
  const vapid = await newVapidKey(deps.subtle);
  const sub = await pm.subscribe({ userVisibleOnly: true, applicationServerKey: vapid.publicRaw });
  const parts = subscriptionParts(sub);
  const results = await Promise.all(devices.map(async (d) => {
    try {
      const r = await deps.session.web_push_register(d, parts.endpoint, parts.p256dh, parts.auth, vapid.privateB64, newHandle(deps.crypto));
      return parseResult(d, r);
    } catch (e) {
      return parseResult(d, `refused:${e && e.message ? e.message : e}`);
    }
  }));
  // 一台都没登记上：退订，不留一个没用的订阅。
  if (!results.some((r) => r.kind === "registered")) await sub.unsubscribe();
  return { results, endpoint: parts.endpoint };
}

/** 关闭推送：在各设备上删除登记、退订。没有订阅时什么也不做。返回各设备结果。 */
export async function disablePush(devices, deps) {
  const sub = await deps.registration?.pushManager?.getSubscription();
  if (!sub) return [];
  const endpoint = sub.endpoint;
  const results = await Promise.all(devices.map(async (d) => {
    try { return parseResult(d, await deps.session.web_push_unregister(d, endpoint)); } catch (e) {
      return parseResult(d, `refused:${e && e.message ? e.message : e}`);
    }
  }));
  await sub.unsubscribe();
  return results;
}

/**
 * 清理时要注销的转发程序注册：有推送订阅的那一个留下（推送要靠它在页面关闭时显示通知），其余全部注销。
 */
export async function registrationsToDrop(regs) {
  const drop = [];
  for (const r of regs) {
    let sub = null;
    try { sub = r.pushManager ? await r.pushManager.getSubscription() : null; } catch { sub = null; }
    if (!sub) drop.push(r);
  }
  return drop;
}

/** 转发程序收到推送时显示的通知（sw.js 用同样的文字）。 */
export function notificationFor(scope) {
  return {
    title: NOTIFY_TITLE,
    options: { body: NOTIFY_BODY, tag: "nexus-inbox", renotify: true, data: { url: new URL("./#inbox", scope).href } },
  };
}

// ---- DOM ----

function el(doc, tag, cls, text) {
  const e = doc.createElement(tag);
  if (cls) e.className = cls;
  if (text !== undefined) e.textContent = text;
  return e;
}

/**
 * 推送通知卡片（Stitch 45c139a6… State 4）：开关、iPhone 主屏幕提示、各设备登记结果、权限被拒说明。
 * `api`：{ env(), devices(), isOn(), enable(devices), disable(devices) }，由 app.js 接到浏览器与登录对象。
 * 返回 { refresh() }。
 */
export function mountPush(doc, root, api) {
  root.textContent = "";
  root.hidden = false;
  const head = el(doc, "div", "push-head");
  const text = el(doc, "div", "push-text");
  text.append(el(doc, "h2", "push-title", "打开推送通知"), el(doc, "p", "muted", DESCRIPTION));
  const toggle = el(doc, "button", "switch push-switch", "推送通知");
  toggle.type = "button";
  toggle.setAttribute("role", "switch");
  toggle.setAttribute("aria-checked", "false");
  toggle.setAttribute("aria-label", "推送通知");
  head.append(text, toggle);
  const hint = el(doc, "p", "push-hint");
  hint.hidden = true;
  const summary = el(doc, "div", "push-summary");
  summary.hidden = true;
  const summaryLabel = el(doc, "span", "", "设备登记结果");
  const summaryValue = el(doc, "span", "push-summary-value");
  summary.append(summaryLabel, summaryValue);
  const list = el(doc, "ul", "push-results");
  const warn = el(doc, "p", "push-denied");
  warn.setAttribute("role", "alert");
  warn.hidden = true;
  root.append(head, hint, summary, list, warn);

  let busy = false;
  let lastError = "";
  const setOn = (on) => toggle.setAttribute("aria-checked", on ? "true" : "false");
  const showResults = (results) => {
    list.textContent = "";
    summary.hidden = results.length === 0;
    summaryValue.textContent = summarize(results);
    for (const r of results) {
      const li = el(doc, "li", `push-result push-${r.kind}`);
      li.dataset.device = r.device;
      li.dataset.result = r.kind;
      li.append(el(doc, "span", "push-device", r.device), el(doc, "span", `pill pill-${r.kind === "registered" ? "online" : r.kind === "unreachable" ? "offline" : "unknown"}`, r.label));
      if (r.why) li.append(el(doc, "span", "push-why muted", r.why));
      list.append(li);
    }
  };
  const showSupport = () => {
    const s = pushSupport(api.env());
    hint.hidden = s.state !== "ios-home" && s.state !== "unsupported";
    hint.textContent = hint.hidden ? "" : s.message;
    // 上一次打开失败的说明（权限被拒或别的原因）一直显示到下一次操作；否则按浏览器的权限状态说明。
    const text = lastError || (s.state === "denied" ? s.message : "");
    warn.hidden = !text;
    warn.textContent = text;
    toggle.disabled = busy || s.state === "ios-home" || s.state === "unsupported";
    root.dataset.state = s.state;
    if (lastError === DENIED_HELP) root.dataset.state = "denied";
    return s;
  };
  async function refresh() {
    showSupport();
    try { setOn(await api.isOn()); } catch { setOn(false); }
  }
  toggle.onclick = async () => {
    if (busy) return;
    const on = toggle.getAttribute("aria-checked") === "true";
    busy = true;
    toggle.disabled = true;
    lastError = "";
    warn.hidden = true;
    root.dataset.busy = "true";
    try {
      const devices = api.devices();
      if (on) {
        showResults([]);
        await api.disable(devices);
        setOn(false);
      } else {
        const { results } = await api.enable(devices);
        showResults(results);
        setOn(results.some((r) => r.kind === "registered"));
      }
    } catch (e) {
      setOn(false);
      lastError = e && e.denied ? DENIED_HELP : `没能打开推送通知：${e && e.message ? e.message : e}`;
    } finally {
      busy = false;
      delete root.dataset.busy;
      showSupport();
    }
  };
  refresh();
  return { refresh, showResults };
}
