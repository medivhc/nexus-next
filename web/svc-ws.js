// 网页服务的页面里的 WebSocket（M13.1，R114）。转发程序（sw.js）把这个脚本注入到服务的每个页面开头。
//
// 浏览器的 WebSocket 不经过转发程序，所以这里把服务页面里的 WebSocket 换成一个同样接口的实现：
// 连回这个服务自己的地址时，经转发程序把一个消息端口交给登录的页面，之后两边直接经这个端口收发，
// 由登录的页面（网页节点核心）经 Nexus 接到服务、说 WebSocket。指向别的站点的照常用浏览器自己的 WebSocket。
(() => {
  "use strict";
  const Native = self.WebSocket;
  const m = location.pathname.match(/^\/svc\/([0-9a-f]{32})(\/|$)/);
  if (!Native || !m || !navigator.serviceWorker) return;
  const token = m[1];
  const prefix = `/svc/${token}`;
  const open = new Set();

  // 地址是这个服务自己时返回服务上的路径（含查询），否则返回 null。
  function servicePath(url) {
    const u = new URL(url, location.href);
    if (!["ws:", "wss:", "http:", "https:"].includes(u.protocol)) throw new SyntaxError(`WebSocket 地址不合法：${url}`);
    let path;
    if (u.host === location.host) path = u.pathname;
    else if (["localhost", "127.0.0.1", "[::1]"].includes(u.hostname)) path = u.pathname;
    else return null;
    if (path === prefix || path.startsWith(prefix + "/")) path = path.slice(prefix.length) || "/";
    return path + u.search;
  }

  class NexusWebSocket extends EventTarget {
    constructor(url, protocols) {
      super();
      const path = servicePath(url);
      if (path === null) return new Native(url, protocols);
      const list = protocols === undefined ? [] : Array.isArray(protocols) ? protocols.map(String) : [String(protocols)];
      if (new Set(list).size !== list.length) throw new DOMException("子协议重复", "SyntaxError");
      this.url = new URL(url, location.href).href.replace(/^http/, "ws");
      this.readyState = 0;
      this.protocol = "";
      this.extensions = "";
      this.bufferedAmount = 0;
      this.binaryType = "blob";
      this.onopen = this.onmessage = this.onerror = this.onclose = null;
      const ch = new MessageChannel();
      this._port = ch.port1;
      this._port.onmessage = (e) => this._receive(e.data);
      open.add(this);
      navigator.serviceWorker.ready.then((reg) => {
        const sw = navigator.serviceWorker.controller || reg.active;
        sw.postMessage({ type: "nexus-ws", token, path, protocols: list }, [ch.port2]);
      }, () => this._receive({ type: "close", code: 1006, reason: "转发程序不可用", clean: false }));
    }

    _fire(type, init) {
      const ev = type === "message" ? new MessageEvent("message", init) : type === "close" ? new CloseEvent("close", init) : new Event(type);
      const handler = this["on" + type];
      if (typeof handler === "function") handler.call(this, ev);
      this.dispatchEvent(ev);
    }

    _receive(d) {
      if (!d || this.readyState === 3) return;
      if (d.type === "open") {
        this.readyState = 1;
        this.protocol = d.protocol || "";
        this._fire("open");
      } else if (d.type === "message") {
        let data = d.data;
        if (!d.text) data = this.binaryType === "arraybuffer" ? data : new Blob([data]);
        this._fire("message", { data, origin: new URL(this.url).origin });
      } else if (d.type === "close") {
        const wasOpen = this.readyState === 1 || this.readyState === 2;
        this.readyState = 3;
        open.delete(this);
        this._port.close();
        if (!d.clean) {
          if (d.reason && !wasOpen) console.warn(`WebSocket ${this.url}：${d.reason}`);
          this._fire("error");
        }
        this._fire("close", { code: d.code, reason: d.reason || "", wasClean: !!d.clean });
      }
    }

    send(data) {
      if (this.readyState === 0) throw new DOMException("WebSocket 还没有打开", "InvalidStateError");
      if (this.readyState !== 1) return;
      if (typeof data === "string") return this._port.postMessage({ type: "send", text: true, data });
      if (data instanceof Blob) {
        // 按顺序：Blob 读出来以前后面的消息先排队。
        const job = (this._queue || Promise.resolve()).then(() => data.arrayBuffer()).then((buf) => this._port.postMessage({ type: "send", text: false, data: buf }, [buf]));
        this._queue = job;
        return;
      }
      const view = ArrayBuffer.isView(data) ? new Uint8Array(data.buffer, data.byteOffset, data.byteLength) : new Uint8Array(data);
      const copy = view.slice().buffer;
      const post = () => this._port.postMessage({ type: "send", text: false, data: copy }, [copy]);
      if (this._queue) this._queue = this._queue.then(post); else post();
    }

    close(code, reason) {
      if (code !== undefined && code !== 1000 && !(code >= 3000 && code <= 4999)) throw new DOMException(`关闭码不合法：${code}`, "InvalidAccessError");
      if (reason !== undefined && new TextEncoder().encode(reason).length > 123) throw new DOMException("关闭原因太长", "SyntaxError");
      if (this.readyState >= 2) return;
      this.readyState = 2;
      this._port.postMessage({ type: "close", code: code ?? 1000, reason: reason ?? "" });
    }
  }
  for (const [k, v] of Object.entries({ CONNECTING: 0, OPEN: 1, CLOSING: 2, CLOSED: 3 })) {
    Object.defineProperty(NexusWebSocket, k, { value: v });
    Object.defineProperty(NexusWebSocket.prototype, k, { value: v });
  }
  self.WebSocket = NexusWebSocket;

  // 服务的页面关掉或离开：告诉登录的页面关掉连接。
  addEventListener("pagehide", () => {
    for (const ws of open) ws._port.postMessage({ type: "close", code: 1001, reason: "" });
  });
})();
