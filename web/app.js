// 网页节点的页面：通行密钥（浏览器的 WebAuthn）+ 网页节点核心（WebAssembly）+ 终端显示（xterm.js）。
// 不使用任何浏览器存储：临时身份和登录凭证只在内存里，关掉页面即消失。
import init, { Browser } from "./pkg/nexus_web.js";
import { classifyShareError, mountShareView, normalizeReplyHeaders, renderStateBox } from "./share.mjs";
import { drawFrame, keysymFor, rfbButtons, toScreen, wheelButton } from "./desktop.mjs";
import { questionCard, questionKey, secondsLeft as questionSecondsLeft } from "./questions.mjs";
import { linkHostKey, mountSshTerminal } from "./ssh.mjs";
import { keyboardInset, mountKeyBar, mountSessionPicker, sessionPickerModel, shouldShowKeyBar } from "./terminal-ui.mjs";

const $ = (id) => document.getElementById(id);
let disposeDiagnostics = null;
let diagnosticsView = null;
const show = (id) => {
  diagnosticsView = null;
  if (disposeDiagnostics) {
    disposeDiagnostics();
    disposeDiagnostics = null;
  }
  for (const s of ["enroll", "login", "share-view", "devices", "diagnostics", "files", "terminal", "desktop"]) $(s).hidden = s !== id;
};
const status = (text) => { $("status").textContent = text; };
const fail = (e) => { $("error").textContent = String(e && e.message ? e.message : e); };
const bytes = (buf) => new Uint8Array(buf);

// 中继来自登记链接或通行密钥里的入口信息；都没有时是页面所在的站点（锚点在同一台机器上提供页面和中继）。
const relay = location.origin;
const rpId = location.hostname;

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
      $("enroll").innerHTML = `<h1>已登记为 ${escapeHtml(label)}</h1><p>现在可以 <a href="${location.pathname + location.search}">登录</a>。</p>`;
    } catch (e) { status(""); fail(e); }
  };
}

async function login() {
  show("login");
  $("login-go").onclick = async () => {
    $("error").textContent = "";
    try {
      // 每次尝试都用新的临时身份：一个身份只能登录一次。
      const browser = new Browser(relay);
      const issuedAt = Date.now();
      const got = await navigator.credentials.get({
        publicKey: { challenge: browser.challenge(issuedAt), rpId, userVerification: "required" },
      });
      const r = got.response;
      if (!r.userHandle) throw new Error("这个通行密钥不是 Nexus 的");
      status("连接中…");
      const session = await browser.login(
        bytes(r.userHandle), issuedAt, bytes(got.rawId),
        bytes(r.clientDataJSON), bytes(r.authenticatorData), bytes(r.signature),
      );
      status("");
      $("who").textContent = `${session.label()} · ${new Date(session.expires_at_ms()).toLocaleTimeString()} 前有效`;
      currentSession = session;
      devices(session);
    } catch (e) { status(""); fail(e); }
  };
}

function devices(session) {
  show("devices");
  const list = $("device-list");
  list.innerHTML = "";
  for (const name of JSON.parse(session.devices())) {
    const li = document.createElement("li");
    li.innerHTML = `<span class="name">${escapeHtml(name)}</span>`;
    const open = document.createElement("button");
    open.textContent = "终端";
    open.className = "open-terminal";
    open.onclick = () => pickSession(session, name);
    const detail = document.createElement("button");
    detail.textContent = "设备详情";
    detail.className = "open-diagnostics";
    detail.onclick = () => deviceDiagnostics(session, name);
    const serviceActions = document.createElement("span");
    serviceActions.className = "device-services";
    li.append(open, detail, serviceActions);
    list.append(li);
    webServices(session, name, serviceActions);
  }
  hardwareControls(session);
  workspaces(session);
  approvals(session);
  questions(session);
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

// ---- 随需审批（M12.2）：能审批的通行密钥在这里看到各设备的待审批单，放行或拒绝。 ----

const APPROVAL_POLL_MS = 3000;
const APPROVAL_TTL_MS = 10 * 60 * 1000;
let approvalTimer = null;
let approvalTick = null;
// 每次重新开始刷新加一：旧的刷新循环看到代数变了就停下。
let approvalGen = 0;
// 正在处理的单子：裁决请求发出后到下一次刷新前，按钮保持禁用。
const approvalBusy = new Set();

function approvalsStop() {
  approvalGen++;
  clearTimeout(approvalTimer);
  clearInterval(approvalTick);
  approvalTimer = approvalTick = null;
}

function secondsLeft(deadlineMs) {
  const s = Math.max(0, Math.round((deadlineMs - Date.now()) / 1000));
  return s >= 60 ? `${Math.floor(s / 60)} 分 ${s % 60} 秒后自动拒绝` : `${s} 秒后自动拒绝`;
}

function approvalCard(session, a) {
  const li = document.createElement("li");
  li.className = "approval";
  li.dataset.key = `${a.node}/${a.id}`;
  const head = document.createElement("div");
  head.className = "approval-head";
  head.innerHTML =
    `<span class="approval-what">${escapeHtml(a.agent)} 想在 ${escapeHtml(a.node)} 上 ${escapeHtml(a.capability)}</span>` +
    `<span class="muted">经 ${escapeHtml(a.via)} · ${escapeHtml(a.resource)}</span>` +
    `<span class="approval-left" data-deadline="${a.deadline_ms}">${secondsLeft(a.deadline_ms)}</span>`;
  const detail = document.createElement("div");
  detail.className = "approval-detail";
  detail.textContent = a.detail || "（没有操作摘要）";
  const reason = document.createElement("p");
  reason.className = "muted";
  reason.textContent = a.reason ? `理由：${a.reason}` : "未说明原因";
  const actions = document.createElement("div");
  actions.className = "approval-actions";
  const once = document.createElement("button");
  once.textContent = "放行一次";
  const ttl = document.createElement("button");
  ttl.className = "secondary";
  ttl.textContent = "放行 10 分钟";
  const note = document.createElement("input");
  note.placeholder = "拒绝说明（可不填）";
  note.maxLength = 256;
  const deny = document.createElement("button");
  deny.className = "deny";
  deny.textContent = "拒绝";
  const buttons = [once, ttl, deny];
  const key = li.dataset.key;
  const decide = async (kind) => {
    approvalBusy.add(key);
    buttons.forEach((b) => (b.disabled = true));
    try {
      await session.approval_decide(a.node, a.id, kind, APPROVAL_TTL_MS, note.value.trim());
      li.remove();
    } catch (e) {
      fail(e);
      buttons.forEach((b) => (b.disabled = false));
    } finally {
      approvalBusy.delete(key);
      $("approvals").hidden = $("approval-list").children.length === 0;
    }
  };
  once.onclick = () => decide("once");
  ttl.onclick = () => decide("ttl");
  deny.onclick = () => decide("deny");
  actions.append(once, ttl, note, deny);
  li.append(head, detail, reason, actions);
  return li;
}

async function approvalsRefresh(session, gen) {
  try {
    const { approvals } = JSON.parse(await session.approvals());
    if (gen !== approvalGen) return;
    const list = $("approval-list");
    const keep = new Set(approvals.map((a) => `${a.node}/${a.id}`));
    // 已经有结局的卡片去掉；已经显示的卡片原样保留，免得打断正在写的拒绝说明。
    for (const li of [...list.children]) {
      if (!keep.has(li.dataset.key) && !approvalBusy.has(li.dataset.key)) li.remove();
    }
    const shown = new Set([...list.children].map((li) => li.dataset.key));
    for (const a of approvals) {
      if (!shown.has(`${a.node}/${a.id}`)) list.append(approvalCard(session, a));
    }
    $("approvals").hidden = list.children.length === 0;
  } catch (e) { /* 连不上时下次再试 */ }
  if (gen === approvalGen) approvalTimer = setTimeout(() => approvalsRefresh(session, gen), APPROVAL_POLL_MS);
}

function approvals(session) {
  approvalsStop();
  $("approval-list").innerHTML = "";
  $("approvals").hidden = true;
  approvalTick = setInterval(() => {
    for (const el of document.querySelectorAll(".approval-left")) el.textContent = secondsLeft(Number(el.dataset.deadline));
  }, 1000);
  approvalsRefresh(session, approvalGen);
  addEventListener("pagehide", approvalsStop, { once: true });
}

// ---- agent 的提问（R139）：和审批单同样的资格（approval.*），卡片在审批卡片区下方。 ----

let questionTimer = null;
let questionTick = null;
let questionGen = 0;
// 正在发送回答或刚回答过的卡片：留在页面上显示结局，下次刷新不移除也不重复添加。
const questionHeld = new Set();

function questionsStop() {
  questionGen++;
  clearTimeout(questionTimer);
  clearInterval(questionTick);
  questionTimer = questionTick = null;
}

async function questionsRefresh(session, gen) {
  try {
    const { questions } = JSON.parse(await session.questions());
    if (gen !== questionGen) return;
    const list = $("question-list");
    const keep = new Set(questions.map(questionKey));
    for (const li of [...list.children]) {
      if (keep.has(li.dataset.key) || questionHeld.has(li.dataset.key)) continue;
      // 在别处回答、超时或 agent 被撤销：灰掉，留一会儿再去掉。
      if (!li.classList.contains("is-ended")) {
        li.classList.add("is-ended");
        li.querySelectorAll("button, input, textarea").forEach((c) => (c.disabled = true));
        const s = li.querySelector(".question-status");
        if (s) s.textContent = Number(li.querySelector(".question-left")?.dataset.deadline) <= Date.now()
          ? "已超时：agent 收到 timeout，没有当成任何选项" : "已结束：在别处回答了，或提问的 agent 已撤销";
        setTimeout(() => li.remove(), 15000);
      }
    }
    const shown = new Set([...list.children].map((li) => li.dataset.key));
    for (const q of questions) {
      if (shown.has(questionKey(q))) continue;
      list.append(questionCard(document, q, async (reply) => {
        questionHeld.add(questionKey(q));
        try {
          await session.question_answer(q.node, q.id, JSON.stringify(reply));
          setTimeout(() => {
            questionHeld.delete(questionKey(q));
            for (const li of [...$("question-list").children]) if (li.dataset.key === questionKey(q)) li.remove();
            $("questions").hidden = $("question-list").children.length === 0;
          }, 15000);
        } catch (e) {
          questionHeld.delete(questionKey(q));
          throw e;
        }
      }));
    }
    $("questions").hidden = list.children.length === 0;
  } catch (e) { /* 连不上时下次再试 */ }
  if (gen === questionGen) questionTimer = setTimeout(() => questionsRefresh(session, gen), APPROVAL_POLL_MS);
}

function questions(session) {
  questionsStop();
  questionHeld.clear();
  $("question-list").innerHTML = "";
  $("questions").hidden = true;
  questionTick = setInterval(() => {
    for (const el of document.querySelectorAll(".question-left")) {
      if (!el.closest(".is-ended")) el.textContent = questionSecondsLeft(Number(el.dataset.deadline));
    }
  }, 1000);
  questionsRefresh(session, questionGen);
  addEventListener("pagehide", questionsStop, { once: true });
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
    if (btn) btn.textContent = enabled.has(kind) ? "关闭" : "开启";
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
async function wipe() {
  try { localStorage.clear(); sessionStorage.clear(); } catch { /* 不可用 */ }
  for (const c of document.cookie.split(";")) {
    const name = c.split("=")[0].trim();
    if (name) document.cookie = `${name}=; Max-Age=0; path=/`;
  }
  const jobs = [];
  if (navigator.serviceWorker) jobs.push(navigator.serviceWorker.getRegistrations().then((rs) => Promise.all(rs.map((r) => r.unregister()))));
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

const PREVIEW_MAX = 1 << 20;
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
      open.onclick = () => browse(session, w.name, "");
      li.append(open);
      list.append(li);
    }
  } catch (e) { fail(e); }
}

async function browse(session, ws, path) {
  $("error").textContent = "";
  show("files");
  $("preview").hidden = true;
  $("files-path").textContent = `${ws}:/${path}`;
  const parent = path.includes("/") ? path.slice(0, path.lastIndexOf("/")) : "";
  $("files-back").onclick = () => (path ? browse(session, ws, parent) : devices(session));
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
    if (e.kind === "dir") a.onclick = (ev) => { ev.preventDefault(); browse(session, ws, full); };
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
  const [text, img, note] = [$("preview-text"), $("preview-image"), $("preview-note")];
  text.hidden = img.hidden = true;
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
  let decoded = null;
  if (!data.includes(0)) {
    // 只读了开头时，最后一个字符可能被截断：那时不要求严格。
    try { decoded = new TextDecoder("utf-8", { fatal: !f.truncated() }).decode(data); } catch { decoded = null; }
  }
  if (decoded === null) { note.textContent = "不是文本或图片，没有预览；可以下载。"; return; }
  text.textContent = decoded;
  text.hidden = false;
  if (f.truncated()) note.textContent = `只显示了开头的 ${humanSize(data.length)}；完整的文件可以下载。`;
}

async function download(session, ws, path, name) {
  $("error").textContent = "";
  status("下载中…");
  try {
    const f = await session.read(ws, path, Number.MAX_SAFE_INTEGER);
    const url = URL.createObjectURL(new Blob([f.bytes()], { type: typeOf(name) }));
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

async function openShare(link) {
  if (shareCleanup) {
    shareCleanup();
    shareCleanup = null;
  }
  show("share-view");
  $("error").textContent = "";
  $("who").textContent = "访客";
  document.title = "临时分享 · Nexus";
  $("share-title").textContent = "临时分享（只读）";
  $("share-meta").innerHTML = "";
  renderStateBox($("share-body"), {
    kind: "loading",
    title: "正在打开分享…",
    detail: "正在连接分享设备并校验访问权限。",
  });
  status("正在打开分享…");
  try {
    const browser = new Browser(relay);
    const guest = await browser.open_share(link);
    status("");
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
await wipe();
await init();

const hash = location.hash.slice(1);
if (hash.startsWith("enroll=")) enroll(hash);
else if (hash.startsWith("share=")) openShare(hash);
else login();
