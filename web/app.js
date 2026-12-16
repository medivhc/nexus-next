// 网页节点的页面：通行密钥（浏览器的 WebAuthn）+ 网页节点核心（WebAssembly）+ 终端显示（xterm.js）。
// 不使用任何浏览器存储：临时身份和登录凭证只在内存里，关掉页面即消失。
import init, { Browser } from "./pkg/nexus_web.js";
import { classifyShareError, mountShareView, normalizeReplyHeaders, renderStateBox } from "./share.mjs";
import { drawFrame, keysymFor, rfbButtons, toScreen, wheelButton } from "./desktop.mjs";
import { mountInbox } from "./inbox.mjs";
import { makeSign } from "./signer.mjs";
import { mountUpload } from "./upload.mjs";
import { browserEnv, disablePush, enablePush, mountPush, registrationsToDrop } from "./push.mjs";
import { linkHostKey, mountSshTerminal } from "./ssh.mjs";
import { keyboardInset, mountKeyBar, mountSessionPicker, sessionPickerModel, shouldShowKeyBar } from "./terminal-ui.mjs";
import {
  BOOT_STEPS, LOGIN_STEPS, SHARE_STEPS, createProgress, deviceCardModel, describeFailure, expiryState, fetchWithProgress,
  inboxBadge, mountProgress, mountSections, progressBytes, progressDetail, progressDone, progressFail, progressReset,
  progressStart, progressView, relayHost,
} from "./portal.mjs";

const $ = (id) => document.getElementById(id);
let disposeDiagnostics = null;
let diagnosticsView = null;
const show = (id) => {
  diagnosticsView = null;
  if (disposeDiagnostics) {
    disposeDiagnostics();
    disposeDiagnostics = null;
  }
  if (id !== "devices") inboxStop();
  for (const s of ["boot", "enroll", "login", "share-view", "devices", "diagnostics", "files", "terminal", "desktop"]) $(s).hidden = s !== id;
  document.body.dataset.view = id;
};
const status = (text) => { $("status").textContent = text; };
const fail = (e) => { $("error").textContent = String(e && e.message ? e.message : e); };
const bytes = (buf) => new Uint8Array(buf);

// 中继来自登记链接或通行密钥里的入口信息；都没有时是页面所在的站点（锚点在同一台机器上提供页面和中继）。
const relay = location.origin;
const rpId = location.hostname;

// ---- 载入进度（R179）：状态机在 portal.mjs，这里接到真实的下载、清理、通行密钥和网页节点核心。 ----

const now = () => performance.now();
let progress = createProgress(LOGIN_STEPS);
let progressUi = null;
let coreReady = false;

function renderProgress() {
  if (progressUi) progressUi.render(progress, now());
}
setInterval(() => { if (progressUi && !$("boot").hidden && progressView(progress, now()).running) renderProgress(); }, 200);

function startProgress(steps, title, subtitle, onRetry) {
  progress = createProgress(steps);
  progressUi = mountProgress(document, $("boot"), { title, subtitle, onRetry });
  renderProgress();
}

async function runStep(id, fn, detail = "") {
  progress = progressStart(progress, id, now(), detail);
  renderProgress();
  const r = await fn();
  progress = progressDone(progress, id, now());
  renderProgress();
  return r;
}

// 正在进行的一步失败：停在那一步，写明原因，等「重试」。
function failRunning(e) {
  const running = progress.steps.find((st) => st.state === "running");
  if (running) progress = progressFail(progress, running.id, now(), describeFailure(running.id, e));
  show("boot");
  renderProgress();
}

// 下载网页节点核心（边下边报字节数）并启动；准备本机：清掉上次可能留下的存储和转发程序。
async function prepare() {
  if (!coreReady) {
    await runStep("core", async () => {
      const wasm = await fetchWithProgress(fetch, new URL("pkg/nexus_web_bg.wasm", location.href), (loaded, total) => {
        progress = progressBytes(progress, "core", loaded, total);
      });
      await init({ module_or_path: wasm });
      coreReady = true;
    });
  } else if (progress.steps[0].state !== "done") {
    progress = progressDone(progressStart(progress, "core", now()), "core", now());
  }
  await runStep("prepare", () => wipe());
}

async function enroll(link) {
  show("enroll");
  $("enroll-go").onclick = async () => {
    $("error").textContent = "";
    try {
      const browser = new Browser(relay);
      const cred = await navigator.credentials.create({
        publicKey: {
          rp: { id: rpId, name: "Nexus" },
          user: { id: Browser.user_handle(link), name: "Nexus", displayName: "Nexus" },
          challenge: crypto.getRandomValues(new Uint8Array(32)),
          pubKeyCredParams: [{ type: "public-key", alg: -7 }],
          authenticatorSelection: { residentKey: "required", userVerification: "required" },
        },
      });
      const spki = cred.response.getPublicKey();
      if (!spki) throw new Error("这个浏览器不支持读取通行密钥的公钥");
      status("连接中…");
      const label = await browser.enroll(link, bytes(cred.rawId), bytes(spki), rpId);
      history.replaceState(null, "", location.pathname + location.search);
      status("");
      $("enroll").querySelector(".gate-card").innerHTML =
        `<div class="gate-icon is-done" aria-hidden="true"></div><h1>已登记为 ${escapeHtml(label)}</h1><p>现在可以 <a href="${location.pathname + location.search}">登录</a>。</p>`;
    } catch (e) { status(""); fail(e); }
  };
}

function login() {
  show("login");
  $("login-go").onclick = () => attemptLogin();
}

// 通行密钥验证 → 连接中继 → 登录设备 → 读取设备列表。每次尝试都用新的临时身份：一个身份只能登录一次，
// 所以重试连接中继或登录也要重新验证通行密钥。
async function attemptLogin() {
  $("error").textContent = "";
  progress = progressReset(progress, "passkey");
  show("boot");
  progressUi.setTitle("正在登录", "端到端安全连接初始化中");
  renderProgress();
  try {
    const browser = new Browser(relay);
    const issuedAt = Date.now();
    const got = await runStep("passkey", async () => {
      if (!navigator.credentials || !window.PublicKeyCredential) {
        throw Object.assign(new Error("没有 WebAuthn"), { name: "NotSupportedError" });
      }
      const g = await navigator.credentials.get({
        publicKey: { challenge: browser.challenge(issuedAt), rpId, userVerification: "required" },
      });
      if (!g.response.userHandle) throw new Error("这个通行密钥不是 Nexus 的");
      return g;
    });
    const r = got.response;
    progress = progressStart(progress, "relay", now());
    renderProgress();
    const session = await browser.login(
      bytes(r.userHandle), issuedAt, bytes(got.rawId),
      bytes(r.clientDataJSON), bytes(r.authenticatorData), bytes(r.signature),
      (stage, detail) => {
        if (stage === "relay") progress = progressDetail(progress, "relay", `经 ${relayHost(detail)}`);
        if (stage === "login") progress = progressStart(progressDone(progress, "relay", now()), "login", now());
        renderProgress();
      },
    );
    progress = progressDone(progress, "login", now());
    // R172：签名审批只用这次登录的通行密钥。
    loginCredential = bytes(got.rawId);
    await runStep("devices", async () => enterPortal(session));
  } catch (e) {
    failRunning(e);
  }
}

// ---- 门户（R179）：顶部条、分区（设备 / 收件箱 / 文件 / 本机硬件）、有效期、退出并清理。 ----

let sections = null;
let portalSection = "devices";
let expiryTimer = null;

function enterPortal(session) {
  currentSession = session;
  const who = $("who");
  who.textContent = "";
  const label = document.createElement("span");
  label.className = "who-label";
  label.textContent = session.label();
  const exp = document.createElement("span");
  exp.id = "expiry";
  who.append(label, exp);
  $("logout").hidden = false;
  $("path-badge").hidden = false;
  $("logout").onclick = () => logout();
  // 推送通知点开时进来的（#inbox）：直接到收件箱。
  portalSection = location.hash === "#inbox" ? "inbox" : "devices";
  const tickExpiry = () => {
    const st = expiryState(session.expires_at_ms(), Date.now());
    exp.textContent = st.label;
    exp.classList.toggle("is-warn", st.warn);
    $("expiry-warn").hidden = !st.notice;
    $("expiry-warn").textContent = st.notice;
  };
  clearInterval(expiryTimer);
  tickExpiry();
  expiryTimer = setInterval(tickExpiry, 15000);
  devices(session);
}

// 退出并清理：离开所有会话（终端、远程桌面、只读查看、网页服务的 WebSocket、硬件）、注销转发程序、
// 清空页面存储，回到登录页。各处在 pagehide 上挂的清理就是“离开”，这里照样触发一次。
async function logout() {
  const session = currentSession;
  $("logout").disabled = true;
  status("正在退出并清理…");
  try {
    // 推送通知（R173）：退出并清理时一并关闭（在各设备上删除登记、退订），之后转发程序随清理注销。
    if (session) {
      await Promise.race([pushOff(session).catch(() => {}), new Promise((r) => setTimeout(r, 8000))]);
    }
    dispatchEvent(new Event("pagehide"));
    // 登录对象稍后再释放：立即释放会让终端来不及向设备发出“离开”（设备要等 15 秒没心跳才判定断开）。
    if (session) setTimeout(() => { try { session.free(); } catch { /* 已释放 */ } }, 3000);
    await wipe();
  } finally {
    clearInterval(expiryTimer);
    currentSession = null;
    $("who").textContent = "";
    $("logout").hidden = true;
    $("logout").disabled = false;
    $("path-badge").hidden = true;
    $("expiry-warn").hidden = true;
    if (sections) sections.setBadge("inbox", 0);
    $("inbox-summary").hidden = true;
    $("push-card").hidden = true;
    pushUi = null;
    pushDevices = [];
    $("error").textContent = "";
    status("");
    progress = progressReset(progress, "passkey");
    login();
  }
}

function devices(session) {
  if (currentSession !== session) return; // 已经退出
  show("devices");
  if (!sections) {
    const panels = { devices: $("panel-devices"), inbox: $("panel-inbox"), files: $("panel-files"), hardware: $("panel-hardware") };
    sections = mountSections(document, $("portal-nav"), panels, { initial: portalSection, onChange: (id) => { portalSection = id; } });
  } else {
    sections.go(portalSection);
  }
  const list = $("device-list");
  list.innerHTML = "";
  const names = JSON.parse(session.devices());
  $("device-count").textContent = `共 ${names.length} 台`;
  if (names.length === 0) {
    const li = document.createElement("li");
    li.className = "device-empty muted";
    li.textContent = "这把通行密钥没有可见的设备。";
    list.append(li);
  }
  for (const name of names) {
    const li = document.createElement("li");
    li.className = "device-card";
    li.dataset.device = name;
    const head = document.createElement("div");
    head.className = "device-head";
    const nameEl = document.createElement("span");
    nameEl.className = "name";
    nameEl.textContent = name;
    const statusPill = document.createElement("span");
    const rtt = document.createElement("span");
    head.append(nameEl, statusPill, rtt);
    const sub = document.createElement("div");
    sub.className = "device-sub";
    const paint = (report) => {
      const m = deviceCardModel(name, report);
      li.dataset.status = m.status.kind;
      statusPill.className = `pill pill-${m.status.kind}`;
      statusPill.textContent = m.status.label;
      rtt.className = "pill pill-unmeasured";
      rtt.textContent = m.rtt.label;
      sub.textContent = m.path.label;
      sub.dataset.path = m.path.kind;
    };
    paint(null);
    const serviceActions = document.createElement("div");
    serviceActions.className = "device-services";
    const actions = document.createElement("div");
    actions.className = "device-actions";
    const open = document.createElement("button");
    open.textContent = "终端";
    open.className = "open-terminal";
    open.setAttribute("aria-label", `${name} 终端`);
    open.onclick = () => pickSession(session, name);
    const detail = document.createElement("button");
    detail.textContent = "详情";
    detail.className = "open-diagnostics secondary";
    detail.setAttribute("aria-label", `${name} 设备详情`);
    detail.onclick = () => deviceDiagnostics(session, name);
    actions.append(open, detail);
    li.append(head, sub, serviceActions, actions);
    list.append(li);
    session.diagnostic_path(name).then((json) => {
      if (currentSession === session && li.isConnected) paint(JSON.parse(json));
    }, () => { if (li.isConnected) paint({ reachable: null, error: "unknown" }); });
    webServices(session, name, serviceActions);
  }
  hardwareControls(session);
  workspaces(session);
  inbox(session);
}

function renderInboxSummary(view) {
  const box = $("inbox-summary");
  const n = inboxBadge(view);
  if (sections) sections.setBadge("inbox", n);
  const items = [];
  if (view.approvals.length) items.push(`${view.approvals.length} 张待审批`);
  if (view.questions.length) items.push(`${view.questions.length} 个待回答的问题`);
  if (view.sessions.length) items.push(`${view.sessions.length} 个 agent 终端会话`);
  box.hidden = items.length === 0;
  box.textContent = "";
  if (!items.length) return;
  const h = document.createElement("h2");
  h.textContent = "收件箱摘要";
  if (n) {
    const pill = document.createElement("span");
    pill.className = "pill pill-danger";
    pill.textContent = `${n} 待处理`;
    h.append(pill);
  }
  const p = document.createElement("p");
  p.textContent = items.join(" · ");
  const go = document.createElement("button");
  go.type = "button";
  go.className = "link-button";
  go.textContent = "打开收件箱 →";
  go.onclick = () => sections.go("inbox");
  box.append(h, p, go);
}

async function deviceDiagnostics(session, device) {
  show("diagnostics");
  const view = {};
  diagnosticsView = view;
  $("diagnostics-return").onclick = () => devices(session);
  $("diagnostics-title").textContent = device;
  const target = $("diagnostics-content");
  target.textContent = "正在加载设备详情…";
  try {
    const { mountDiagnostics } = await import("./diagnostics.js");
    if (diagnosticsView !== view || currentSession !== session) return;
    disposeDiagnostics = mountDiagnostics(target, {
      session, device, prepareOpening: async (service) => {
        if (service.proto === "vnc") return { action: () => desktop(session, device, service.name, "") };
        if (service.proto !== "http") return null;
        await ensureForwarder();
        if (diagnosticsView !== view || currentSession !== session) throw new Error("设备详情已关闭");
        return { href: registerWebService(device, service.name) };
      },
    });
  } catch {
    if (diagnosticsView === view) target.textContent = "无法加载设备详情";
  }
}

// ---- 收件箱（R171）：待审批（M12.2）、agent 的提问（R139）、agent 的终端会话与最近的结局；逻辑在 inbox.mjs。 ----

let inboxDispose = null;
let loginCredential = null;

function inboxStop() {
  if (inboxDispose) inboxDispose();
  inboxDispose = null;
}

// ---- 推送通知（R173）：有审批授权时在收件箱顶部显示开关；逻辑在 push.mjs。 ----

let pushUi = null;
let pushDevices = [];

async function pushRegistration() {
  return navigator.serviceWorker ? navigator.serviceWorker.getRegistration("./") : undefined;
}

async function pushOff(session) {
  const reg = await pushRegistration();
  if (!reg || !reg.pushManager) return;
  const devices = pushDevices.length ? pushDevices : JSON.parse(session.devices());
  await disablePush(devices, { registration: reg, session });
}

function pushCard(session, devices) {
  pushDevices = devices || [];
  const root = $("push-card");
  if (!pushDevices.length) { root.hidden = true; return; }
  if (pushUi && pushUi.session === session) { root.hidden = false; return; }
  pushUi = mountPush(document, root, {
    env: () => browserEnv(self),
    devices: () => pushDevices,
    isOn: async () => !!(await (await pushRegistration())?.pushManager?.getSubscription()),
    enable: async (list) => {
      await ensureForwarder();
      return enablePush(list, {
        registration: await navigator.serviceWorker.ready,
        subtle: crypto.subtle,
        crypto,
        session,
        requestPermission: () => Notification.requestPermission(),
      });
    },
    disable: () => pushOff(session),
  });
  pushUi.session = session;
}

function inbox(session) {
  inboxStop();
  inboxDispose = mountInbox(document, $("inbox"), session, {
    watch: (s, host, onEnd) => watchSession(session, s, host, onEnd),
    enter: (s) => terminal(session, s.node, s.name),
    confirm: (text) => confirm(text),
    sign: loginCredential ? makeSign(navigator.credentials, rpId, loginCredential) : null,
    onView: (view) => {
      $("inbox-unavailable").hidden = view.visible;
      renderInboxSummary(view);
      pushCard(session, view.approverDevices);
    },
  });
  addEventListener("pagehide", inboxStop, { once: true });
}

// 只读查看：按会话当前的尺寸显示，不接收键盘输入、不发尺寸（网页节点核心也丢弃按键和尺寸）。返回停止函数。
function watchSession(session, s, host, onEnd) {
  const term = new window.Terminal({ cursorBlink: false, disableStdin: true, fontSize: 12, scrollback: 2000,
    cols: Math.max(s.cols, 20), rows: Math.max(s.rows, 5) }); // 只影响显示，附着仍按会话的尺寸
  term.open(host);
  let done = false;
  const finish = () => {
    if (done) return false;
    done = true;
    term.dispose();
    return true;
  };
  const t = session.watch(s.node, s.name, s.cols, s.rows,
    (data) => term.write(data),
    () => {},
    (code, message) => { if (finish()) onEnd(message || (code ? `会话已结束（退出码 ${code}）` : "会话已结束")); });
  return () => { if (finish()) t.leave(); };
}

// ---- 本机硬件能力发布（M8.3）：默认关闭、逐项在浏览器中明确同意、页面显示谁在用、关闭即停止。 ----

const hwStreams = { camera: null, microphone: null };

function stopHardwareAll(session) {
  for (const key of ["camera", "microphone"]) {
    if (hwStreams[key]) {
      for (const t of hwStreams[key].getTracks()) t.stop();
      hwStreams[key] = null;
    }
  }
  try { session.hardware_clear(); } catch {}
}

function renderHardwareStatus(session) {
  const enabled = new Set(JSON.parse(session.hardware_enabled()));
  for (const [kind, id] of [["camera", "hw-camera"], ["microphone", "hw-microphone"], ["location", "hw-location"]]) {
    const btn = $(id);
    if (btn) {
      btn.textContent = enabled.has(kind) ? "关闭" : "开启";
      btn.setAttribute("aria-checked", enabled.has(kind) ? "true" : "false");
    }
  }
  const active = JSON.parse(session.hardware_active());
  const banner = $("hw-active");
  if (banner) {
    banner.textContent = active.length
      ? `正在使用：${active.map((a) => `${a.caller}（${a.kind}）`).join("、")}`
      : "当前无人使用本机硬件。";
  }
}

// 页面提供给网页节点核心的采集：摄像头拍一张，麦克风录几秒，位置取一次。只用已经同意开启时拿到的流。
const MIC_CLIP_MS = 3000;

async function captureHardware(kind) {
  if (kind === "camera") {
    const stream = hwStreams.camera;
    if (!stream) throw new Error("摄像头没有开启");
    const video = document.createElement("video");
    video.muted = true;
    video.playsInline = true;
    video.srcObject = stream;
    await video.play();
    const canvas = document.createElement("canvas");
    canvas.width = video.videoWidth || 640;
    canvas.height = video.videoHeight || 480;
    canvas.getContext("2d").drawImage(video, 0, 0, canvas.width, canvas.height);
    video.pause();
    video.srcObject = null;
    const blob = await new Promise((resolve, reject) =>
      canvas.toBlob((b) => (b ? resolve(b) : reject(new Error("拍照失败"))), "image/jpeg", 0.85),
    );
    return { mime: "image/jpeg", data: new Uint8Array(await blob.arrayBuffer()) };
  }
  if (kind === "microphone") {
    const stream = hwStreams.microphone;
    if (!stream) throw new Error("麦克风没有开启");
    const rec = new MediaRecorder(stream);
    const chunks = [];
    rec.ondataavailable = (e) => { if (e.data.size) chunks.push(e.data); };
    const done = new Promise((resolve) => (rec.onstop = resolve));
    const started = performance.now();
    rec.start();
    await new Promise((r) => setTimeout(r, MIC_CLIP_MS));
    rec.stop();
    await done;
    const blob = new Blob(chunks, { type: rec.mimeType || "audio/webm" });
    return { mime: blob.type, duration_ms: Math.round(performance.now() - started), data: new Uint8Array(await blob.arrayBuffer()) };
  }
  if (kind === "location") {
    const pos = await new Promise((resolve, reject) =>
      navigator.geolocation.getCurrentPosition(resolve, reject, { timeout: 10000, maximumAge: 0 }),
    );
    return { lat: pos.coords.latitude, lon: pos.coords.longitude, accuracy: pos.coords.accuracy, timestamp: pos.timestamp };
  }
  throw new Error(`未知的硬件能力：${kind}`);
}

function hardwareControls(session) {
  renderHardwareStatus(session);
  $("hw-cmd").textContent = `${session.hardware_command()}\n${session.hardware_command("location")}`;
  session.hardware_serve(captureHardware, () => renderHardwareStatus(session));
  const toggle = async (kind) => {
    $("error").textContent = "";
    const enabled = new Set(JSON.parse(session.hardware_enabled()));
    try {
      if (enabled.has(kind)) {
        if (hwStreams[kind]) {
          for (const t of hwStreams[kind].getTracks()) t.stop();
          hwStreams[kind] = null;
        }
        session.hardware_disable(kind);
      } else {
        if (kind === "camera") {
          hwStreams.camera = await navigator.mediaDevices.getUserMedia({ video: true });
        } else if (kind === "microphone") {
          hwStreams.microphone = await navigator.mediaDevices.getUserMedia({ audio: true });
        } else if (kind === "location") {
          await new Promise((resolve, reject) =>
            navigator.geolocation.getCurrentPosition(resolve, reject, { timeout: 10000 }),
          );
        }
        session.hardware_enable(kind);
      }
      renderHardwareStatus(session);
    } catch (e) { fail(e); }
  };
  $("hw-camera").onclick = () => toggle("camera");
  $("hw-microphone").onclick = () => toggle("microphone");
  $("hw-location").onclick = () => toggle("location");
  addEventListener("pagehide", () => stopHardwareAll(session), { once: true });
}

// ---- 网页服务（M8.2 & M9.1）：请求经转发程序（sw.js）交回这里，由网页节点核心或访客分享会话发出。 ----
// 令牌 → { device, service, jar } 或 { guest, name, jar }：令牌和 cookie 只在内存里。

const services = new Map();
let currentSession = null;
let shareCleanup = null;

function randomToken() {
  return Array.from(crypto.getRandomValues(new Uint8Array(16)), (b) => b.toString(16).padStart(2, "0")).join("");
}

// 注册转发程序（只在有网页服务可开时）；离开页面时注销。
async function ensureForwarder() {
  if (!("serviceWorker" in navigator)) throw new Error("这个浏览器不支持打开网页服务");
  const workerUrl = new URL("sw.js", location.href).href;
  const current = await navigator.serviceWorker.getRegistration("./");
  if (current?.active?.scriptURL === workerUrl && current.active.state === "activated") return;
  let deadline;
  try {
    await Promise.race([
      navigator.serviceWorker.register("sw.js", { scope: "./" }).then(() => navigator.serviceWorker.ready),
      new Promise((_, reject) => {
        deadline = setTimeout(() => reject(new Error("网页服务转发器未能及时启动")), 7000);
      }),
    ]);
  } finally {
    clearTimeout(deadline);
  }
}

// 清掉这个站点下的一切浏览器存储和转发程序：页面自己不用存储，网页服务的页面和它同源，可能用了。
// 有推送订阅的转发程序注册留下（R173：页面关闭后靠它显示通知）；「退出并清理」先关闭推送，所以那时它也被注销。
async function wipe() {
  try { localStorage.clear(); sessionStorage.clear(); } catch { /* 不可用 */ }
  for (const c of document.cookie.split(";")) {
    const name = c.split("=")[0].trim();
    if (name) document.cookie = `${name}=; Max-Age=0; path=/`;
  }
  const jobs = [];
  if (navigator.serviceWorker) {
    jobs.push(navigator.serviceWorker.getRegistrations().then(registrationsToDrop).then((rs) => Promise.all(rs.map((r) => r.unregister()))));
  }
  if (self.indexedDB && indexedDB.databases) jobs.push(indexedDB.databases().then((dbs) => dbs.forEach((d) => indexedDB.deleteDatabase(d.name))));
  if (self.caches) jobs.push(caches.keys().then((ks) => Promise.all(ks.map((k) => caches.delete(k)))));
  await Promise.allSettled(jobs);
}

function remember(jar, setCookie) {
  const [pair, ...attrs] = setCookie.split(";");
  const eq = pair.indexOf("=");
  if (eq <= 0) return;
  const name = pair.slice(0, eq).trim();
  const value = pair.slice(eq + 1).trim();
  const gone = attrs.some((a) => {
    const [k, v = ""] = a.split("=").map((x) => x.trim());
    if (k.toLowerCase() === "max-age") return Number(v) <= 0;
    if (k.toLowerCase() === "expires") return Date.parse(v) < Date.now();
    return false;
  });
  if (gone) jar.delete(name); else jar.set(name, value);
}

function svcHeaders(svc, headers) {
  const out = headers.filter(([k]) => k.toLowerCase() !== "cookie");
  if (svc.jar.size) out.push(["Cookie", [...svc.jar].map(([k, v]) => `${k}=${v}`).join("; ")]);
  return out;
}

// 打开着的 WebSocket（R114）：登录的页面关闭或退出时都以 1001 关闭。
const sockets = new Set();

async function onForward(event) {
  const m = event.data;
  // 推送通知被点开、门户页面已开着（R173）：切到收件箱。
  if (m && m.type === "nexus-open-inbox") {
    if (sections && currentSession) sections.go("inbox");
    return;
  }
  const port = event.ports[0];
  if (!m || !port) return;
  const svc = services.get(m.token);
  const usable = svc && (svc.guest || currentSession);
  if (m.type === "nexus-probe") { port.postMessage({ known: !!usable }); return; }
  if (m.type === "nexus-ws") return openSocket(svc, usable, m, port);
  if (m.type !== "nexus-http") return;
  if (!usable) { port.postMessage({ unknown: true }); return; }
  const headers = svcHeaders(svc, m.headers);
  const label = svc.guest ? `分享/${svc.name}` : `${svc.device}/${svc.service}`;
  try {
    if (svc.guest) {
      // 临时分享：回应读完再交回。
      const r = await svc.guest.http_fetch(m.method, m.path, JSON.stringify(headers), new Uint8Array(m.body));
      const replyHeaders = normalizeReplyHeaders(r.headers);
      const body = r.body.buffer.slice(r.body.byteOffset, r.body.byteOffset + r.body.byteLength);
      for (const [k, v] of replyHeaders) if (k.toLowerCase() === "set-cookie") remember(svc.jar, v);
      port.postMessage({ status: r.status, reason: r.reason || "", headers: replyHeaders, body }, [body]);
      return;
    }
    // 登录后打开的服务：头先交回，正文按转发程序的要求一段一段给（R115）。
    const st = await currentSession.http_stream(svc.device, svc.service, m.method, m.path, JSON.stringify(headers), new Uint8Array(m.body));
    const replyHeaders = JSON.parse(st.headers());
    for (const [k, v] of replyHeaders) if (k.toLowerCase() === "set-cookie") remember(svc.jar, v);
    port.onmessage = async (e) => {
      if (!e.data || e.data.type === "cancel") { st.free(); port.close(); return; }
      try {
        const part = await st.next();
        if (part === undefined) { port.postMessage({ done: true }); st.free(); port.close(); return; }
        const chunk = part.buffer.slice(part.byteOffset, part.byteOffset + part.byteLength);
        port.postMessage({ chunk }, [chunk]);
      } catch (err) {
        port.postMessage({ error: `${label}：${err && err.message ? err.message : err}` });
        st.free();
        port.close();
      }
    };
    port.postMessage({ status: st.status(), reason: st.reason(), headers: replyHeaders, stream: true });
  } catch (e) {
    port.postMessage({ error: `${label}：${e && e.message ? e.message : e}`, status: 502 });
  }
}

// 服务页面里的 WebSocket（svc-ws.js 经转发程序交来的端口）：用网页节点核心经 Nexus 接到服务（R114）。
function openSocket(svc, usable, m, port) {
  const closeWith = (code, reason) => { port.postMessage({ type: "close", code, reason, clean: false }); port.close(); };
  if (!usable) return closeWith(1006, "登录的页面已经关闭或退出了：回到 Nexus 的页面重新登录，再打开这个服务");
  if (svc.guest) return closeWith(1006, "临时分享打开的服务里不支持 WebSocket");
  const headers = svcHeaders(svc, []);
  const seed = crypto.getRandomValues(new Uint8Array(16));
  let ended = false;
  const entry = {};
  const handle = currentSession.websocket(
    svc.device, svc.service, m.path, JSON.stringify(headers), JSON.stringify(m.protocols || []), seed,
    (protocol) => port.postMessage({ type: "open", protocol }),
    (data, text) => {
      if (text) port.postMessage({ type: "message", text: true, data });
      else { const buf = data.buffer.slice(data.byteOffset, data.byteOffset + data.byteLength); port.postMessage({ type: "message", text: false, data: buf }, [buf]); }
    },
    (code, reason, clean) => {
      ended = true;
      sockets.delete(entry);
      port.postMessage({ type: "close", code, reason, clean });
      port.close();
      try { handle.free(); } catch { /* 已经释放 */ }
    },
  );
  entry.close = (code, reason) => { if (!ended) handle.close(code, reason); };
  sockets.add(entry);
  port.onmessage = (e) => {
    const d = e.data;
    if (!d || ended) return;
    if (d.type === "send") { if (d.text) handle.send_text(d.data); else handle.send_binary(new Uint8Array(d.data)); }
    else if (d.type === "close") handle.close(d.code, d.reason || "");
  };
}

function closeSockets() {
  for (const s of [...sockets]) s.close(1001, "");
  sockets.clear();
}
if (navigator.serviceWorker) navigator.serviceWorker.onmessage = onForward;

function registerWebService(device, service) {
  const token = randomToken();
  services.set(token, { device, service, jar: new Map() });
  return `svc/${token}/`;
}

// 设备后面列出它上面的网页服务：每个是一个在新标签页打开的链接。
async function webServices(session, device, actions) {
  const current = () => currentSession === session && actions.isConnected;
  const unavailable = (reason) => {
    if (!current()) return;
    const retry = document.createElement("button");
    retry.className = "desk";
    retry.textContent = `重试服务列表（${reason}）`;
    retry.onclick = () => { actions.replaceChildren(); webServices(session, device, actions); };
    actions.append(retry);
  };
  let report;
  try {
    report = JSON.parse(await session.diagnostic_services(device));
    if (report.error === "unreachable" && current()) {
      await new Promise((resolve) => setTimeout(resolve, 250));
      if (!current()) return;
      report = JSON.parse(await session.diagnostic_services(device));
    }
  } catch {
    return unavailable("查询失败");
  }
  if (!current()) return;
  if (report.error === "denied") return;
  if (!report.services) return unavailable("查询失败");
  for (const s of report.services.filter((s) => s.proto === "vnc")) {
    const b = document.createElement("button");
    b.className = "desk";
    b.textContent = `${s.name}（远程桌面）`;
    b.onclick = () => desktop(session, device, s.name, "");
    actions.append(b);
  }
  const list = report.services.filter((s) => s.proto === "http");
  if (list.length === 0) return;
  try { await ensureForwarder(); } catch { return unavailable("转发器未就绪"); }
  if (!current()) return;
  for (const s of list) {
    const a = document.createElement("a");
    a.className = "svc";
    a.href = registerWebService(device, s.name);
    a.target = "_blank";
    a.rel = "noopener noreferrer";
    a.textContent = `${s.name} ↗`;
    a.title = `在新标签页打开 ${device}/${s.name}（这个页面要一直开着）`;
    actions.append(a);
  }
}

// ---- 工作区（M8.1）：只读浏览、预览、下载。内容只在内存里。 ----

// R241：预览每次读 1 MiB，文本可以「显示更多」接着读；下载按 8 MiB 一段读，拼成 Blob（网页节点核心里不留整个文件）。
const PREVIEW_MAX = 1 << 20;
const DOWNLOAD_STEP = 8 << 20;
const IMAGE_TYPES = { png: "image/png", jpg: "image/jpeg", jpeg: "image/jpeg", gif: "image/gif", webp: "image/webp", svg: "image/svg+xml" };

function humanSize(n) {
  if (n < 1024) return `${n} B`;
  if (n < 1 << 20) return `${(n / 1024).toFixed(1)} KB`;
  if (n < 1 << 30) return `${(n / (1 << 20)).toFixed(1)} MB`;
  return `${(n / (1 << 30)).toFixed(1)} GB`;
}

function typeOf(name) {
  const ext = name.includes(".") ? name.split(".").pop().toLowerCase() : "";
  return IMAGE_TYPES[ext] || "application/octet-stream";
}

async function workspaces(session) {
  const list = $("ws-list");
  list.innerHTML = "";
  $("ws-none").hidden = true;
  try {
    const all = JSON.parse(await session.workspaces());
    $("ws-none").hidden = all.length > 0;
    for (const w of all) {
      const li = document.createElement("li");
      li.innerHTML = `<span class="name">${escapeHtml(w.name)}</span><span class="muted">${escapeHtml(w.device)}</span>`;
      const open = document.createElement("button");
      open.textContent = "浏览";
      open.onclick = () => browse(session, w.name, "", w.device);
      li.append(open);
      list.append(li);
    }
  } catch (e) { fail(e); }
}

// R178：当前目录的上传入口（逻辑在 upload.mjs）；同一目录刷新列表时保留进度行。
let uploadMount = null;
function uploadHere(session, ws, path, device) {
  const key = `${ws}:/${path}`;
  if (uploadMount?.key === key) return;
  uploadMount?.dispose();
  const touch = matchMedia("(pointer: coarse)").matches || navigator.maxTouchPoints > 0;
  uploadMount = mountUpload(document, $("files-upload"), session, {
    ws, dir: path, device, touch, win: window, dropTarget: $("files"),
    onCommitted: () => browse(session, ws, path, device),
  });
  uploadMount.key = key;
}

async function browse(session, ws, path, device = "") {
  $("error").textContent = "";
  show("files");
  $("preview").hidden = true;
  $("files-path").textContent = `${ws}:/${path}`;
  const parent = path.includes("/") ? path.slice(0, path.lastIndexOf("/")) : "";
  $("files-back").onclick = () => (path ? browse(session, ws, parent, device) : (uploadMount?.dispose(), uploadMount = null, devices(session)));
  uploadHere(session, ws, path, device);
  const list = $("file-list");
  list.innerHTML = "";
  let entries;
  try { entries = JSON.parse(await session.list(ws, path)); } catch (e) { return fail(e); }
  if (entries.length === 0) list.innerHTML = `<li class="muted">（空）</li>`;
  for (const e of entries) {
    const li = document.createElement("li");
    const full = path ? `${path}/${e.name}` : e.name;
    const a = document.createElement("a");
    a.href = "#";
    a.dataset.kind = e.kind;
    a.textContent = e.kind === "dir" ? `${e.name}/` : e.name;
    const info = document.createElement("span");
    info.className = "muted";
    info.textContent = e.kind === "file" ? humanSize(e.size) : e.kind === "symlink" ? `→ ${e.target}` : "";
    if (e.kind === "dir") a.onclick = (ev) => { ev.preventDefault(); browse(session, ws, full, device); };
    else if (e.kind === "file") a.onclick = (ev) => { ev.preventDefault(); preview(session, ws, full, e.name); };
    else a.onclick = (ev) => ev.preventDefault();
    li.append(a, info);
    list.append(li);
  }
}

let previewUrl = null;
async function preview(session, ws, path, name) {
  $("error").textContent = "";
  if (previewUrl) { URL.revokeObjectURL(previewUrl); previewUrl = null; }
  const [text, img, note, more] = [$("preview-text"), $("preview-image"), $("preview-note"), $("preview-more")];
  text.hidden = img.hidden = more.hidden = true;
  more.onclick = null;
  text.textContent = note.textContent = "";
  $("preview").hidden = false;
  $("preview-name").textContent = name;
  $("preview-size").textContent = "";
  $("preview-download").onclick = () => download(session, ws, path, name);
  status("读取中…");
  let f;
  try { f = await session.read(ws, path, PREVIEW_MAX); } catch (e) { status(""); return fail(e); }
  status("");
  const data = f.bytes();
  $("preview-size").textContent = humanSize(f.size());
  const type = typeOf(name);
  if (type.startsWith("image/")) {
    if (f.truncated()) { note.textContent = "图片太大，没有预览；可以下载。"; return; }
    previewUrl = URL.createObjectURL(new Blob([data], { type }));
    img.src = previewUrl;
    img.hidden = false;
    return;
  }
  // 分段读：一个字符可能跨两段，用 stream 模式解码，没读完的字节留到下一段。
  const decoder = new TextDecoder("utf-8", { fatal: true });
  let decoded = null;
  if (!data.includes(0)) {
    try { decoded = decoder.decode(data, { stream: f.truncated() }); } catch { decoded = null; }
  }
  if (decoded === null) { note.textContent = "不是文本或图片，没有预览；可以下载。"; return; }
  text.textContent = decoded;
  text.hidden = false;
  let shown = data.length;
  const total = f.size();
  const showMore = (truncated) => {
    more.hidden = !truncated;
    note.textContent = truncated ? `已显示 ${humanSize(shown)}，共 ${humanSize(total)}；可以继续显示，或下载完整的文件。` : "";
  };
  showMore(f.truncated());
  more.onclick = async () => {
    more.disabled = true;
    status("读取中…");
    try {
      const next = await session.read_range(ws, path, shown, PREVIEW_MAX);
      const part = next.bytes();
      if (part.includes(0)) throw new Error("后面的内容不是文本，没有继续显示；可以下载");
      text.append(decoder.decode(part, { stream: next.truncated() }));
      shown += part.length;
      showMore(next.truncated() && part.length > 0);
    } catch (e) { fail(e); } finally { status(""); more.disabled = false; }
  };
}

async function download(session, ws, path, name) {
  $("error").textContent = "";
  status("下载中…");
  try {
    // 按段读，每段交给 Blob（浏览器可以把它放到磁盘上），网页节点核心只拿着一段。
    const parts = [];
    let offset = 0;
    for (;;) {
      const f = await session.read_range(ws, path, offset, DOWNLOAD_STEP);
      const part = f.bytes();
      parts.push(part);
      offset += part.length;
      const total = f.size();
      status(`下载中 ${total ? Math.floor((offset / total) * 100) : 100}%`);
      if (!f.truncated() || part.length === 0) break;
    }
    const url = URL.createObjectURL(new Blob(parts, { type: typeOf(name) }));
    const a = document.createElement("a");
    a.href = url;
    a.download = name;
    document.body.append(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 10000);
    status("");
  } catch (e) { status(""); fail(e); }
}

// R170：先选会话（列出设备上的会话，或输入名称新建），再进终端。进入的授权仍由设备按 R30 判定。
function pickSession(session, device) {
  show("terminal");
  $("xterm").hidden = true;
  const box = $("term-picker");
  box.hidden = false;
  box.innerHTML = "";
  $("term-title").textContent = sessionPickerModel({ device, state: "loading" }).title;
  const picker = mountSessionPicker({
    doc: document, host: box, device,
    listSessions: () => session.sessions(device),
    onOpen: (name) => { picker.dispose(); $("error").textContent = ""; terminal(session, device, name); },
  });
  $("term-leave").onclick = () => { picker.dispose(); devices(session); };
}

function terminal(session, device, name) {
  show("terminal");
  $("term-picker").hidden = true;
  $("xterm").hidden = false;
  $("term-title").textContent = `${device} / ${name}`;
  const host = $("xterm");
  host.innerHTML = "";
  const term = new window.Terminal({ cursorBlink: true, fontSize: 14, scrollback: 2000 });
  const fit = new window.FitAddon.FitAddon();
  term.loadAddon(fit);
  term.open(host);
  fit.fit();
  const enc = new TextEncoder();
  const t = session.open(device, name, term.cols, term.rows,
    (data) => term.write(data),
    (notice) => status(notice === "reconnecting" ? "连接中断，正在重连…" : ""),
    (code, message) => {
      removeEventListener("resize", onResize);
      removeEventListener("pagehide", leave);
      phone.dispose();
      term.dispose();
      status("");
      if (code !== 0 || message) fail(message || `会话已结束（退出码 ${code}）`);
      devices(session);
    });
  term.onData((d) => t.keys(enc.encode(phone.transform(d))));
  term.onBinary((d) => t.keys(Uint8Array.from(d, (c) => c.charCodeAt(0))));
  term.onResize(({ cols, rows }) => t.resize(cols, rows));
  const phone = phoneTerminal(term, fit, (s) => t.keys(enc.encode(s)));
  const onResize = () => fit.fit();
  const leave = () => t.leave();
  addEventListener("resize", onResize);
  addEventListener("pagehide", leave);
  $("term-leave").onclick = leave;
  term.focus();
}

// R169：可交互终端在触屏或窄屏上加辅助键栏，并按可见视口（软键盘弹出/收起）重新适配行列；
// 行列变化经 term.onResize 发给对端。只读终端（访客、收件箱只读查看）不调用这里。
function phoneTerminal(term, fit, send) {
  const section = $("terminal");
  const touch = navigator.maxTouchPoints > 0 || matchMedia("(pointer: coarse)").matches;
  const bar = shouldShowKeyBar({ touch, width: innerWidth })
    ? mountKeyBar({
      doc: document, host: section, send,
      appCursor: () => Boolean(term.modes && term.modes.applicationCursorKeysMode),
      readClipboard: navigator.clipboard && navigator.clipboard.readText ? () => navigator.clipboard.readText() : null,
      onMessage: (text) => { status(text); setTimeout(() => { if ($("status").textContent === text) status(""); }, 4000); },
    })
    : null;
  const vv = window.visualViewport;
  const refit = () => {
    if (vv) section.style.bottom = `${keyboardInset({ innerHeight, vvHeight: vv.height, vvOffsetTop: vv.offsetTop })}px`;
    fit.fit();
  };
  if (vv) { vv.addEventListener("resize", refit); vv.addEventListener("scroll", refit); }
  refit();
  return {
    transform: (d) => (bar ? bar.transform(d) : d),
    dispose: () => {
      if (vv) { vv.removeEventListener("resize", refit); vv.removeEventListener("scroll", refit); }
      section.style.bottom = "";
      if (bar) bar.dispose();
    },
  };
}

// ---- 远程桌面（M11.6）：画面画到画布上，键盘鼠标交给网页节点核心。密码只在内存里。 ----

function desktop(session, device, name, password) {
  show("desktop");
  $("error").textContent = "";
  $("desk-title").textContent = `${device} / ${name}`;
  $("desk-auth").hidden = true;
  const canvas = $("desk-canvas");
  const ctx = canvas.getContext("2d");
  canvas.width = 0;
  canvas.height = 0;
  let buttons = 0;
  const d = session.desktop(device, name, password,
    (ev) => {
      if (ev.kind === "ready") status("");
      if (ev.kind === "bell") return;
      drawFrame(canvas, ctx, ev);
    },
    (notice) => status(notice === "reconnecting" ? "连接中断，正在重连…" : ""),
    (code, message) => {
      cleanup();
      status("");
      // 要密码或密码不对：在这里问，不离开。
      if (code !== 0 && /密码|认证/.test(message)) {
        fail(message);
        const form = $("desk-auth");
        form.hidden = false;
        $("desk-password").value = "";
        $("desk-password").focus();
        form.onsubmit = (e) => { e.preventDefault(); desktop(session, device, name, $("desk-password").value); };
        return;
      }
      if (code !== 0 || message) fail(message);
      devices(session);
    });
  const point = (e) => toScreen(e.offsetX, e.offsetY, canvas.clientWidth, canvas.clientHeight, canvas.width || 1, canvas.height || 1);
  const onMouse = (e) => {
    e.preventDefault();
    buttons = rfbButtons(e.buttons);
    const [x, y] = point(e);
    d.pointer(buttons, x, y);
  };
  const onWheel = (e) => {
    e.preventDefault();
    const bit = wheelButton(e.deltaY);
    if (!bit) return;
    const [x, y] = point(e);
    d.pointer(buttons | bit, x, y);
    d.pointer(buttons, x, y);
  };
  const onKey = (down) => (e) => {
    const k = keysymFor(e);
    if (k === null) return;
    e.preventDefault();
    d.key(k, down);
  };
  const keydown = onKey(true);
  const keyup = onKey(false);
  const menu = (e) => e.preventDefault();
  canvas.addEventListener("mousemove", onMouse);
  canvas.addEventListener("mousedown", onMouse);
  canvas.addEventListener("mouseup", onMouse);
  canvas.addEventListener("wheel", onWheel, { passive: false });
  canvas.addEventListener("keydown", keydown);
  canvas.addEventListener("keyup", keyup);
  canvas.addEventListener("contextmenu", menu);
  const leave = () => d.leave();
  addEventListener("pagehide", leave);
  $("desk-leave").onclick = leave;
  function cleanup() {
    canvas.removeEventListener("mousemove", onMouse);
    canvas.removeEventListener("mousedown", onMouse);
    canvas.removeEventListener("mouseup", onMouse);
    canvas.removeEventListener("wheel", onWheel);
    canvas.removeEventListener("keydown", keydown);
    canvas.removeEventListener("keyup", keyup);
    canvas.removeEventListener("contextmenu", menu);
    removeEventListener("pagehide", leave);
    $("desk-leave").onclick = () => devices(session);
  }
  status("正在连接远程桌面…");
  canvas.focus();
}

// 访客看被分享的 VNC 远程桌面（R160）：画布挂在分享页里；只读分享不挂键盘鼠标（分享设备也会拦下）。返回离开函数。
function guestDesktop(guest, password, viewOnly, host, onEnd) {
  host.innerHTML = "";
  const bar = document.createElement("div");
  bar.className = "share-toolbar";
  const badge = document.createElement("span");
  badge.className = "share-badge";
  badge.textContent = viewOnly ? "只读观看" : "可操作";
  const state = document.createElement("span");
  state.className = "muted share-desk-state";
  state.textContent = "连接中…";
  const leaveBtn = document.createElement("button");
  leaveBtn.className = "share-btn-secondary share-desk-leave";
  leaveBtn.type = "button";
  leaveBtn.textContent = "断开";
  bar.append(badge, state, leaveBtn);
  const canvas = document.createElement("canvas");
  canvas.className = "share-desk-canvas";
  canvas.tabIndex = 0;
  canvas.setAttribute("aria-label", "远程桌面");
  host.append(bar, canvas);
  const ctx = canvas.getContext("2d");
  let buttons = 0;
  let ended = false;
  const d = guest.desktop(password,
    (ev) => {
      if (ev.kind === "ready") state.textContent = viewOnly ? "已连接（只读）" : "已连接";
      if (ev.kind === "bell") return;
      drawFrame(canvas, ctx, ev);
    },
    (notice) => { state.textContent = notice === "reconnecting" ? "连接中断，正在重连…" : (viewOnly ? "已连接（只读）" : "已连接"); },
    (code, message) => {
      ended = true;
      cleanup();
      state.textContent = code === 0 ? "已断开" : "连接已断开";
      leaveBtn.disabled = true;
      onEnd(code, message);
    });
  const point = (e) => toScreen(e.offsetX, e.offsetY, canvas.clientWidth, canvas.clientHeight, canvas.width || 1, canvas.height || 1);
  const onMouse = (e) => { e.preventDefault(); buttons = rfbButtons(e.buttons); const [x, y] = point(e); d.pointer(buttons, x, y); };
  const onWheel = (e) => {
    e.preventDefault();
    const bit = wheelButton(e.deltaY);
    if (!bit) return;
    const [x, y] = point(e);
    d.pointer(buttons | bit, x, y);
    d.pointer(buttons, x, y);
  };
  const onKey = (down) => (e) => { const k = keysymFor(e); if (k === null) return; e.preventDefault(); d.key(k, down); };
  const keydown = onKey(true);
  const keyup = onKey(false);
  const menu = (e) => e.preventDefault();
  const listeners = viewOnly ? [] : [["mousemove", onMouse], ["mousedown", onMouse], ["mouseup", onMouse], ["wheel", onWheel],
    ["keydown", keydown], ["keyup", keyup], ["contextmenu", menu]];
  for (const [ev, fn] of listeners) canvas.addEventListener(ev, fn, ev === "wheel" ? { passive: false } : undefined);
  const leave = () => { if (!ended) d.leave(); };
  addEventListener("pagehide", leave);
  leaveBtn.onclick = leave;
  function cleanup() {
    for (const [ev, fn] of listeners) canvas.removeEventListener(ev, fn);
    removeEventListener("pagehide", leave);
  }
  canvas.focus();
  return leave;
}

// 网页 SSH 终端（R164）：SSH 客户端是单独的 WebAssembly 模块，只在访客点开时才下载（不占主模块体积）。
let sshModule = null;
async function loadSsh() {
  if (!sshModule) {
    sshModule = import("./ssh-pkg/nexus_web_ssh.js").then(async (m) => { await m.default(); return m.SshTerminal; });
    sshModule.catch(() => { sshModule = null; });
  }
  return sshModule;
}

function createInteractiveTerminal(host) {
  const term = new window.Terminal({ cursorBlink: true, fontSize: 14, scrollback: 5000 });
  const fit = new window.FitAddon.FitAddon();
  term.loadAddon(fit);
  term.open(host);
  fit.fit();
  const encoder = new TextEncoder();
  return {
    get cols() { return term.cols; },
    get rows() { return term.rows; },
    write: (data) => term.write(data),
    onData: (fn) => term.onData((text) => fn(encoder.encode(text))),
    fit: () => fit.fit(),
    focus: () => term.focus(),
    dispose: () => term.dispose(),
  };
}

function guestSsh(guest, target, host, onEnd) {
  return mountSshTerminal({
    guest,
    target,
    host,
    expectedFingerprint: linkHostKey(location.href),
    helpers: {
      loadSsh,
      createTerminal: createInteractiveTerminal,
      addResizeListener: (fn) => addEventListener("resize", fn),
      removeResizeListener: (fn) => removeEventListener("resize", fn),
    },
    onEnd,
  });
}

function escapeHtml(s) {
  return s.replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
}

function createReadonlyTerminal(host) {
  const term = new window.Terminal({ cursorBlink: false, disableStdin: true, fontSize: 14, scrollback: 2000 });
  const fit = new window.FitAddon.FitAddon();
  term.loadAddon(fit);
  term.open(host);
  fit.fit();
  return {
    get cols() { return term.cols; },
    get rows() { return term.rows; },
    write: (data) => term.write(data),
    fit: () => fit.fit(),
    dispose: () => term.dispose(),
  };
}

function triggerBlobDownload(data, mime, name) {
  const url = URL.createObjectURL(new Blob([data], { type: mime }));
  const a = document.createElement("a");
  a.href = url;
  a.download = name;
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 10000);
}

// 访客分享（R179 载入进度）：核心下载 → 准备本机 → 连接中继 → 打开分享。连中继失败停在进度里可重试；
// 分享本身的结局（过期、撤销、无权）仍按分享页的说明显示。
async function openShare(link) {
  if (shareCleanup) {
    shareCleanup();
    shareCleanup = null;
  }
  $("error").textContent = "";
  $("who").textContent = "访客";
  document.title = "临时分享 · Nexus";
  progress = progressReset(progress, "relay");
  show("boot");
  renderProgress();
  let guest;
  try {
    const browser = new Browser(relay);
    progress = progressStart(progress, "relay", now());
    renderProgress();
    guest = await browser.open_share(link, (stage, detail) => {
      if (stage === "relay") progress = progressDetail(progress, "relay", `经 ${relayHost(detail)}`);
      if (stage === "open") progress = progressStart(progressDone(progress, "relay", now()), "open", now());
      renderProgress();
    });
    progress = progressDone(progress, "open", now());
    renderProgress();
  } catch (e) {
    const atRelay = progress.steps.find((st) => st.id === "relay").state === "running";
    if (atRelay) return failRunning(e);
    progress = progressFail(progress, "open", now(), describeFailure("open", e));
    show("share-view");
    $("share-title").textContent = "临时分享（只读）";
    $("share-meta").innerHTML = "";
    renderStateBox($("share-body"), classifyShareError(e));
    return;
  }
  show("share-view");
  $("share-title").textContent = "临时分享（只读）";
  $("share-meta").innerHTML = "";
  try {
    const info = JSON.parse(guest.info());
    shareCleanup = await mountShareView({
      guest,
      info,
      titleEl: $("share-title"),
      metaEl: $("share-meta"),
      // open_share returned an Iroh session authenticated to the sharing device in the link.
      transportVerified: true,
      bodyEl: $("share-body"),
      // 桌面命令行档（R161）里给访客复制的就是这条完整的分享链接。
      link: location.href,
      helpers: {
        openDesktop: guestDesktop,
        openSsh: guestSsh,
        copyText: (text) => navigator.clipboard.writeText(text),
        setStatus: status,
        ensureForwarder,
        registerGuestService: (g, name) => {
          const token = randomToken();
          services.set(token, { guest: g, name, jar: new Map() });
          return token;
        },
        unregisterGuestService: (token) => services.delete(token),
        createObjectURL: (data, mime) => URL.createObjectURL(new Blob([data], { type: mime })),
        revokeObjectURL: (url) => URL.revokeObjectURL(url),
        triggerDownload: triggerBlobDownload,
        createTerminal: createReadonlyTerminal,
        addResizeListener: (fn) => addEventListener("resize", fn),
        removeResizeListener: (fn) => removeEventListener("resize", fn),
      },
    });
  } catch (e) {
    status("");
    renderStateBox($("share-body"), classifyShareError(e));
  }
}

// 关闭页面：注销转发程序，清掉网页服务的页面可能留下的存储（R32）。
addEventListener("pagehide", () => {
  if (shareCleanup) { shareCleanup(); shareCleanup = null; }
  diagnosticsView = null;
  if (disposeDiagnostics) { disposeDiagnostics(); disposeDiagnostics = null; }
  closeSockets();
  currentSession = null;
  services.clear();
  wipe();
});
// 打开页面：先显示载入进度（下载核心、准备本机），再按链接进入登记、访客分享或登录。
const hash = location.hash.slice(1);
const mode = hash.startsWith("enroll=") ? "enroll" : hash.startsWith("share=") ? "share" : "login";
const afterPrepare = () => (mode === "enroll" ? enroll(hash) : mode === "share" ? openShare(hash) : login());
const retry = (id) => {
  if (id === "core" || id === "prepare") {
    progress = progressReset(progress, id);
    renderProgress();
    prepare().then(afterPrepare, failRunning);
  } else if (mode === "share") {
    openShare(hash);
  } else {
    attemptLogin();
  }
};
show("boot");
if (mode === "share") startProgress(SHARE_STEPS, "正在打开分享", "访客临时分享 · 端到端加密", retry);
else if (mode === "enroll") startProgress(BOOT_STEPS, "正在打开 Nexus", "准备登记通行密钥", retry);
else startProgress(LOGIN_STEPS, "正在打开 Nexus", "端到端安全连接初始化中", retry);
prepare().then(afterPrepare, failRunning);
