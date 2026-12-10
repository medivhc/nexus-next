// 网页服务的转发程序（M8.2，R71；M13.1 流式回应 R115、WebSocket R114）。只在登录的页面打开网页服务时注册，离开时注销。不保存任何东西。
//
// 网页服务在新标签页里打开，地址是 /svc/<令牌>/<路径>。令牌是登录的页面随机生成的，只有它知道令牌对应哪个设备和服务：
// 这里收到请求后把令牌和请求交给登录的页面（那里有网页节点核心），由它经 Nexus 发出，回应交还浏览器。
// 一个服务的页面拿不到别的服务的令牌，所以只能访问它自己。
// 服务的页面里用绝对路径（/static/app.js）发的请求，按发出它的标签页（或 Referer）归到同一个令牌。
// 回应流式交回：登录的页面先交回状态码和头，正文按浏览器的读取一段一段要（R115）。
// 服务的页面开头注入 svc-ws.js：页面里的 WebSocket 经它交给登录的页面（R114）。

const PREFIX = "/svc/";
// 注入到服务页面里的脚本：页面站点自己的文件，不转发给服务。
const SHIM = new URL("svc-ws.js", self.registration.scope).href;

self.addEventListener("install", () => self.skipWaiting());
self.addEventListener("activate", (e) => e.waitUntil(self.clients.claim()));

// 地址里的令牌和剩下的路径（含查询）。
function split(url) {
  const u = new URL(url);
  if (u.origin !== self.location.origin || !u.pathname.startsWith(PREFIX)) return null;
  const rest = u.pathname.slice(PREFIX.length);
  const slash = rest.indexOf("/");
  const token = slash < 0 ? rest : rest.slice(0, slash);
  if (!/^[0-9a-f]{32}$/.test(token)) return null;
  return { token, path: (slash < 0 ? "/" : rest.slice(slash)) + u.search };
}

async function targetOf(event) {
  const direct = split(event.request.url);
  if (direct) return direct;
  const u = new URL(event.request.url);
  if (u.origin !== self.location.origin) return null;
  // 绝对路径：看是哪个标签页发的。
  const from = event.clientId ? await self.clients.get(event.clientId) : null;
  const owner = (from && split(from.url)) || (event.request.referrer && split(event.request.referrer));
  return owner ? { token: owner.token, path: u.pathname + u.search } : null;
}

// 登录的页面：不在 /svc/ 下面的窗口。可能有几个，问到认得这个令牌的那个为止；都不认得时为 null。
async function appFor(token) {
  const windows = await self.clients.matchAll({ type: "window", includeUncontrolled: true });
  const apps = windows.filter((c) => c.url.startsWith(self.location.origin + "/") && !new URL(c.url).pathname.startsWith(PREFIX));
  for (const app of apps) {
    const known = await new Promise((resolve) => {
      const ch = new MessageChannel();
      ch.port1.onmessage = (m) => resolve(!!(m.data && m.data.known));
      app.postMessage({ type: "nexus-probe", token }, [ch.port2]);
      setTimeout(() => resolve(false), 10000);
    });
    if (known) return app;
  }
  return null;
}

const GONE = "登录的页面已经关闭或退出了：回到 Nexus 的页面重新登录，再打开这个服务";

function plain(status, text) {
  return new Response(text, { status, headers: { "Content-Type": "text/plain; charset=utf-8" } });
}

// 请求头里的 Origin、Referer 是页面站点时改成服务自己（http://localhost），和发给服务的 Host 一致。
function asService(value, token) {
  if (!value.startsWith(self.location.origin)) return value;
  let rest = value.slice(self.location.origin.length) || "/";
  const own = `${PREFIX}${token}`;
  if (rest === own || rest.startsWith(own + "/") || rest.startsWith(own + "?")) rest = rest.slice(own.length) || "/";
  return rest === "/" && !value.endsWith("/") ? "http://localhost" : `http://localhost${rest}`;
}

// 服务的页面（HTML）开头加一行加载 svc-ws.js 的脚本：在 <!doctype …> 之后，其余不动。
function injectShim(body) {
  const tag = new TextEncoder().encode(`<script src="${SHIM}"></script>`);
  const inject = (bytes) => {
    const text = new TextDecoder("latin1").decode(bytes.subarray(0, 1024));
    const m = text.match(/^(\ufeff|\xef\xbb\xbf)?\s*(<!doctype[^>]*>)?/i);
    const at = m ? m[0].length : 0;
    const out = new Uint8Array(bytes.length + tag.length);
    out.set(bytes.subarray(0, at), 0);
    out.set(tag, at);
    out.set(bytes.subarray(at), at + tag.length);
    return out;
  };
  let pending = new Uint8Array(0);
  let done = false;
  return body.pipeThrough(new TransformStream({
    transform(chunk, c) {
      if (done) return c.enqueue(chunk);
      const joined = new Uint8Array(pending.length + chunk.length);
      joined.set(pending, 0);
      joined.set(chunk, pending.length);
      pending = joined;
      if (pending.length >= 512) { c.enqueue(inject(pending)); done = true; }
    },
    flush(c) { if (!done) c.enqueue(inject(pending)); },
  }));
}

function bytesStream(buf) {
  return new ReadableStream({ start(c) { if (buf.byteLength) c.enqueue(new Uint8Array(buf)); c.close(); } });
}

async function forward(event, target) {
  const req = event.request;
  const body = ["GET", "HEAD"].includes(req.method) ? new ArrayBuffer(0) : await req.arrayBuffer();
  const headers = [];
  for (const [k, v] of req.headers) {
    if (["cookie", "host", "connection"].includes(k)) continue;
    headers.push([k, k === "origin" || k === "referer" ? asService(v, target.token) : v]);
  }
  const app = await appFor(target.token);
  if (!app) return plain(503, GONE);
  const ch = new MessageChannel();
  const port = ch.port1;
  const first = await new Promise((resolve) => {
    port.onmessage = (m) => resolve(m.data);
    app.postMessage({ type: "nexus-http", token: target.token, method: req.method, path: target.path, headers, body }, [ch.port2, ...(body.byteLength ? [body] : [])]);
  });
  if (!first || first.unknown) return plain(503, GONE);
  if (first.error) return plain(first.status || 502, first.error);
  const nullBody = [101, 204, 205, 304].includes(first.status) || req.method === "HEAD";
  const html = first.headers.some(([k, v]) => k.toLowerCase() === "content-type" && /^\s*text\/html/i.test(v));
  const h = new Headers();
  for (const [k, v] of first.headers) {
    const lower = k.toLowerCase();
    if (lower === "set-cookie" || lower === "content-encoding") continue;
    if (lower === "content-length" && html) continue;
    if (lower === "location") { h.append(k, relocate(v, target.token)); continue; }
    try { h.append(k, v); } catch { /* 浏览器不接受的头：跳过 */ }
  }
  let stream = null;
  if (!nullBody) {
    if (first.stream) {
      // 流式：浏览器每读一次向登录的页面要一段；不再读时告诉它关掉。
      stream = new ReadableStream({
        pull(c) {
          return new Promise((resolve) => {
            port.onmessage = (m) => {
              const d = m.data || {};
              if (d.chunk) c.enqueue(new Uint8Array(d.chunk));
              else if (d.done) { c.close(); port.close(); }
              else c.error(new Error(d.error || "回应中断"));
              resolve();
            };
            port.postMessage({ type: "pull" });
          });
        },
        cancel() { port.postMessage({ type: "cancel" }); port.close(); },
      }, { highWaterMark: 0 });
    } else {
      port.close();
      stream = bytesStream(first.body);
    }
    if (html) stream = injectShim(stream);
  } else {
    if (first.stream) port.postMessage({ type: "cancel" });
    port.close();
  }
  return new Response(stream, { status: first.status, statusText: first.reason || "", headers: h });
}

// 服务页面里的 WebSocket（svc-ws.js）要连回服务：把它的消息端口交给认得这个令牌的登录的页面。
self.addEventListener("message", (event) => {
  const d = event.data;
  const port = event.ports[0];
  if (!d || d.type !== "nexus-ws" || !port || !/^[0-9a-f]{32}$/.test(d.token)) return;
  // 只能为自己的令牌开：发消息的标签页必须在 /svc/<令牌>/ 下面。
  const from = event.source && event.source.url ? split(event.source.url) : null;
  if (!from || from.token !== d.token) { port.postMessage({ type: "close", code: 1008, reason: "不认得的服务", clean: false }); return; }
  event.waitUntil((async () => {
    const app = await appFor(d.token);
    if (!app) { port.postMessage({ type: "close", code: 1006, reason: GONE, clean: false }); return; }
    app.postMessage({ type: "nexus-ws", token: d.token, path: String(d.path), protocols: (d.protocols || []).map(String) }, [port]);
  })());
});

// 跳转留在这个服务里：本服务的绝对路径、http://localhost… 改写到 /svc/<令牌>/…
function relocate(location, token) {
  if (location.startsWith("/") && !location.startsWith("//")) return `${PREFIX}${token}${location}`;
  try {
    const u = new URL(location);
    if (["localhost", "127.0.0.1"].includes(u.hostname)) return `${PREFIX}${token}${u.pathname}${u.search}${u.hash}`;
  } catch { /* 相对路径：原样 */ }
  return location;
}

self.addEventListener("fetch", (event) => {
  const u = new URL(event.request.url);
  if (u.origin !== self.location.origin) return;
  // 注入的脚本是页面站点自己的文件。
  if (u.href === SHIM) return;
  // 登录的页面自己的文件：不管。只有 /svc/ 下面的地址，或来自服务页面的请求才转发。
  if (!u.pathname.startsWith(PREFIX) && !event.clientId && !event.request.referrer) return;
  event.respondWith((async () => {
    const target = await targetOf(event);
    if (!target) return fetch(event.request);
    // 服务的页面里点了绝对路径的链接：地址换到 /svc/<令牌>/ 下面，之后刷新、再点链接都还在这个服务里。
    // 用 307：表单的 POST 跳转后仍是 POST、请求体不丢（302 会被浏览器改成 GET）。
    if (event.request.mode === "navigate" && !split(event.request.url)) {
      return Response.redirect(new URL(`${PREFIX}${target.token}${target.path}`, self.location.origin).href, 307);
    }
    try { return await forward(event, target); } catch (e) { return plain(502, String(e && e.message ? e.message : e)); }
  })());
});

// ---- 网页推送通知（R173）：推送内容只是设备发来的不透明句柄（浏览器已按 RFC 8291 解密），这里不读它，
// 一律显示同一句话；点开进入门户收件箱，登录后才从设备取回内容。文字与 push.mjs 的 NOTIFY_* 一致。 ----
const NOTIFY_TITLE = "Nexus";
const NOTIFY_BODY = "有新的待办，点开查看";
const INBOX_URL = new URL("./#inbox", self.registration.scope).href;

self.addEventListener("push", (event) => {
  event.waitUntil(self.registration.showNotification(NOTIFY_TITLE, {
    body: NOTIFY_BODY,
    tag: "nexus-inbox",
    renotify: true,
    icon: new URL("icons/icon-192.png", self.registration.scope).href,
    data: { url: INBOX_URL },
  }));
});

self.addEventListener("notificationclick", (event) => {
  event.notification.close();
  event.waitUntil((async () => {
    // 已经开着的门户页面（不在 /svc/ 下面）：带到前面并切到收件箱；没有就新开一个。
    const windows = await self.clients.matchAll({ type: "window", includeUncontrolled: true });
    const app = windows.find((c) => c.url.startsWith(self.location.origin + "/") && !new URL(c.url).pathname.startsWith(PREFIX));
    if (app) {
      app.postMessage({ type: "nexus-open-inbox" });
      if ("focus" in app) return app.focus();
      return undefined;
    }
    return self.clients.openWindow(INBOX_URL);
  })());
});
