// 网页 SSH 终端（R164）：访客在分享页里用浏览器内的 SSH 客户端登录被分享的 SSH 服务。
// 纯 ES 模块，DOM 和外部对象都由调用方传入，可直接在 Node 里单测（web/ssh.test.mjs）。
//
// 字节流：网页节点 GuestSession.tcp_stream（端到端加密到分享设备）⇄ SSH 客户端（单独按需加载的 WebAssembly 模块）。
// 锚点和分享设备只看到 SSH 密文；用户名、密码、私钥只在这个页面的内存里经过，不上传、不保存（页面也不用任何浏览器存储）。

import { classifyShareError, renderStateBox } from "./share.mjs";

function el(doc, tag, className, text) {
  const e = doc.createElement(tag);
  if (className) e.className = className;
  if (text !== undefined) e.textContent = text;
  return e;
}

/** 分享链接里分享者那边读到的主机密钥指纹（`&hk=SHA256:…`）；没有时 null。 */
export function linkHostKey(link) {
  const fragment = String(link || "").split("#").slice(1).join("#");
  for (const kv of fragment.split("&")) {
    if (kv.startsWith("hk=")) {
      const v = decodeURIComponent(kv.slice(3));
      return v.startsWith("SHA256:") ? v : null;
    }
  }
  return null;
}

/** 主机密钥核对结果：match（与分享者一致）、unknown（链接里没有，须口头核对）、mismatch（不一致，阻止连接）。 */
export function hostKeyVerdict(fingerprint, expected) {
  if (!expected) return { kind: "unknown", text: "分享链接里没有主机密钥指纹：请先向分享者核对上面的指纹，一致再继续。" };
  if (fingerprint === expected) return { kind: "match", text: "与分享者创建分享时看到的指纹一致（来自分享链接）。" };
  return { kind: "mismatch", text: `与分享者看到的指纹（${expected}）不一致，已阻止连接：可能有人冒充分享设备上的 SSH 服务，请联系分享者。` };
}

/**
 * 在 `host` 里挂一个 SSH 终端。`helpers`：
 * - `loadSsh()`：按需加载 SSH 模块，返回 `SshTerminal` 构造函数；
 * - `createTerminal(host)`：交互终端（`write`、`onData(fn)`、`cols`、`rows`、`fit`、`focus`、`dispose`）；
 * - `addResizeListener` / `removeResizeListener`。
 * `onEnd(kind, detail)` 在会话结束时调用一次。返回离开函数。
 */
export function mountSshTerminal({ guest, target, host, expectedFingerprint, helpers, doc = document, onEnd = () => {} }) {
  host.innerHTML = "";
  const bar = el(doc, "div", "share-toolbar");
  const label = el(doc, "span", "share-path", `SSH · ${target.name}`);
  const state = el(doc, "span", "muted share-ssh-state", "正在连接…");
  const leaveBtn = el(doc, "button", "share-btn-secondary share-ssh-leave", "断开");
  leaveBtn.type = "button";
  bar.append(label, state, leaveBtn);
  const panel = el(doc, "div", "share-ssh-panel");
  const termHost = el(doc, "div", "share-xterm share-ssh-xterm");
  termHost.hidden = true;
  host.append(bar, panel, termHost);

  let ssh = null;
  let stream = null;
  let term = null;
  let ended = false;
  let resizeFn = null;
  const outbox = [];

  const send = (bytes) => {
    if (bytes === null || bytes === undefined) {
      if (stream) stream.close();
      return;
    }
    if (stream) stream.write(bytes);
    else outbox.push(bytes);
  };

  function cleanup() {
    if (resizeFn) helpers.removeResizeListener(resizeFn);
    resizeFn = null;
    try { if (ssh) ssh.close(); } catch { /* 已关闭 */ }
    try { if (stream) stream.close(); } catch { /* 已关闭 */ }
  }

  function finish(kind, box, detail) {
    if (ended) return;
    ended = true;
    cleanup();
    leaveBtn.disabled = true;
    state.textContent = kind === "exited" ? "会话已结束" : "连接已断开";
    const notice = el(doc, "div", "share-ssh-notice");
    panel.innerHTML = "";
    panel.append(notice);
    renderStateBox(notice, box, doc);
    onEnd(kind, detail);
  }

  // 连接断了：问一次分享设备，区分“分享被撤销/过期”与普通断线。
  async function lost(fallback) {
    let box = { kind: "error", title: "连接已断开", detail: fallback || "到 SSH 服务的连接断开了。" };
    try {
      await guest.check_service();
    } catch (e) {
      box = classifyShareError(e);
    }
    finish("lost", box, box.detail);
  }

  function showHostKey(key) {
    const verdict = hostKeyVerdict(key.fingerprint, expectedFingerprint);
    state.textContent = "核对主机密钥";
    panel.innerHTML = "";
    const card = el(doc, "section", "share-ssh-hostkey");
    card.dataset.verdict = verdict.kind;
    card.append(
      el(doc, "h3", "", "核对 SSH 主机密钥"),
      el(doc, "p", "muted", `密钥类型：${key.algorithm}`),
      el(doc, "pre", "share-ssh-fingerprint", key.fingerprint),
      el(doc, "p", `share-ssh-verdict share-ssh-verdict-${verdict.kind}`, verdict.text),
    );
    const actions = el(doc, "div", "share-toolbar");
    if (verdict.kind !== "mismatch") {
      const ok = el(doc, "button", "share-ssh-accept", verdict.kind === "match" ? "继续" : "指纹一致，继续");
      ok.type = "button";
      ok.onclick = async () => {
        ok.disabled = true;
        state.textContent = "正在建立加密连接…";
        try {
          await ssh.decide(true);
        } catch (e) {
          await lost(String(e && e.message ? e.message : e));
          return;
        }
        showLogin();
      };
      actions.append(ok);
    }
    const cancel = el(doc, "button", "share-btn-secondary share-ssh-cancel", "取消");
    cancel.type = "button";
    cancel.onclick = () => {
      if (ssh) ssh.decide(false).catch(() => {});
      finish("cancelled", { kind: verdict.kind === "mismatch" ? "forbidden" : "error", title: "已取消连接", detail: verdict.kind === "mismatch" ? verdict.text : "没有发送任何登录信息。" }, "");
    };
    actions.append(cancel);
    card.append(actions);
    panel.append(card);
    if (verdict.kind === "mismatch") {
      // 不一致时不留继续的路：直接拒绝这把密钥，连接结束。
      ssh.decide(false).catch(() => {});
    }
  }

  function showLogin(error = "") {
    state.textContent = "登录";
    panel.innerHTML = "";
    const form = el(doc, "form", "share-ssh-login");
    const user = el(doc, "input", "share-ssh-user");
    user.placeholder = "用户名";
    user.autocomplete = "off";
    const method = el(doc, "select", "share-ssh-method");
    for (const [value, text] of [["password", "密码"], ["key", "私钥"]]) {
      const o = el(doc, "option", "", text);
      o.value = value;
      method.append(o);
    }
    method.value = "password";
    const pw = el(doc, "input", "share-ssh-password");
    pw.type = "password";
    pw.autocomplete = "off";
    pw.placeholder = "密码";
    const keyFile = el(doc, "input", "share-ssh-keyfile");
    keyFile.type = "file";
    keyFile.hidden = true;
    const pass = el(doc, "input", "share-ssh-passphrase");
    pass.type = "password";
    pass.autocomplete = "off";
    pass.placeholder = "私钥口令（没有就留空）";
    pass.hidden = true;
    method.onchange = () => {
      const key = method.value === "key";
      pw.hidden = key;
      keyFile.hidden = !key;
      pass.hidden = !key;
    };
    const go = el(doc, "button", "share-ssh-login-go", "登录");
    const note = el(doc, "p", "muted share-ssh-note", "用户名、密码和私钥只在本页内存里使用，经端到端加密的 SSH 连接直接交给分享设备上的 SSH 服务；不会上传到锚点，也不会保存。");
    const err = el(doc, "p", "share-ssh-error", error);
    err.hidden = !error;
    form.append(user, method, pw, keyFile, pass, go, note, err);
    form.onsubmit = async (e) => {
      e.preventDefault();
      go.disabled = true;
      err.hidden = true;
      state.textContent = "正在登录…";
      let ok;
      try {
        if (method.value === "key") {
          const file = keyFile.files && keyFile.files[0];
          if (!file) throw new Error("请选择私钥文件");
          const pem = await file.text();
          ok = await ssh.login_key(user.value, pem, pass.value);
        } else {
          ok = await ssh.login_password(user.value, pw.value);
        }
      } catch (e2) {
        const message = String(e2 && e2.message ? e2.message : e2);
        if (/断开|连接/.test(message)) {
          await lost(message);
          return;
        }
        ok = null;
        err.textContent = message;
      } finally {
        // 凭据不在页面上多留：提交后立即清空输入框。
        pw.value = "";
        pass.value = "";
        if (keyFile.value !== undefined) keyFile.value = "";
      }
      if (ok === true) {
        openShell(user.value);
        return;
      }
      go.disabled = false;
      state.textContent = "登录";
      if (ok === false) err.textContent = "用户名或密码（私钥）不对，请重试。";
      err.hidden = false;
    };
    panel.append(form);
  }

  async function openShell(user) {
    panel.innerHTML = "";
    termHost.hidden = false;
    term = helpers.createTerminal(termHost);
    term.onData((data) => ssh.write(data));
    resizeFn = () => {
      term.fit();
      ssh.resize(term.cols, term.rows);
    };
    helpers.addResizeListener(resizeFn);
    try {
      await ssh.open_shell(term.cols, term.rows, (bytes) => term.write(bytes), (kind, code) => {
        if (kind === "exited") {
          finish("exited", { kind: "ended", title: code === null || code === undefined ? "会话已结束" : `会话已结束（退出码 ${code}）`, detail: "远端的 shell 已经退出。" }, "");
        } else {
          lost();
        }
      });
    } catch (e) {
      await lost(String(e && e.message ? e.message : e));
      return;
    }
    state.textContent = `已连接 · ${user}@${target.device || target.name}`;
    if (term.focus) term.focus();
  }

  leaveBtn.onclick = () => finish("left", { kind: "ended", title: "已断开", detail: "你断开了 SSH 会话。" }, "");

  (async () => {
    let SshTerminal;
    try {
      state.textContent = "正在加载 SSH 客户端…";
      SshTerminal = await helpers.loadSsh();
    } catch (e) {
      finish("error", { kind: "error", title: "SSH 客户端加载失败", detail: String(e && e.message ? e.message : e) }, "");
      return;
    }
    if (ended) return;
    ssh = new SshTerminal(send);
    state.textContent = "正在连接分享设备上的 SSH 服务…";
    try {
      stream = await guest.tcp_stream((bytes) => ssh.feed(bytes), () => ssh.feed_end());
    } catch (e) {
      const box = classifyShareError(e);
      finish("lost", box, box.detail);
      return;
    }
    for (const b of outbox.splice(0)) stream.write(b);
    let key;
    try {
      key = await ssh.start();
    } catch (e) {
      await lost(String(e && e.message ? e.message : e));
      return;
    }
    if (!ended) showHostKey(key);
  })();

  return () => {
    if (!ended) finish("left", { kind: "ended", title: "已断开", detail: "你断开了 SSH 会话。" }, "");
    if (term) term.dispose();
  };
}
