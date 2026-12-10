// R172：网页门户里，登录用的通行密钥登记为各设备的签名审批设备，并对需本人签名的审批单签名放行。
// 设计稿：Stitch 45c139a6b1724dbe851228f67ec2a719 的状态 1–3（登记状态、需签名审批卡与生物识别、验签结果）。
//
// 页面只负责调用 navigator.credentials.get 和显示：挑战由目标设备给出（裁决内容的摘要），
// 验签（站点、用户验证、ES256、签名计数）全在目标设备上，结果与原因原样显示。只用 textContent 写入文字。

export const SIGN_TTL_MS = 10 * 60 * 1000;
export const SIGN_TIMEOUT_MS = 60 * 1000;

export const UV_UNSUPPORTED =
  "这个浏览器或认证器没有做用户验证（Face ID、指纹或设备 PIN），不能用作签名审批设备；请换支持用户验证的设备，或在手机 Nexus 应用上签名。";
export const SIGNERS_INTRO =
  "登记后，这把通行密钥可以对该设备上「需本人签名」的审批单签名放行；每次都要 Face ID、指纹或设备 PIN。拒绝不需签名。";

/**
 * 页面的签名函数：对目标设备给的挑战做一次只限这次登录的通行密钥、要求用户验证的断言。
 * 交给 Session.signer_enroll / approval_decide_signed。
 */
export function makeSign(credentials, rpId, credentialId) {
  return async (challenge) => {
    if (!credentials) throw Object.assign(new Error("没有 WebAuthn"), { name: "NotSupportedError" });
    const g = await credentials.get({
      publicKey: {
        challenge,
        rpId,
        allowCredentials: [{ type: "public-key", id: credentialId }],
        userVerification: "required",
        timeout: SIGN_TIMEOUT_MS,
      },
    });
    if (!g) throw Object.assign(new Error("没有得到签名"), { name: "NotAllowedError" });
    const r = g.response;
    return {
      credential_id: new Uint8Array(g.rawId),
      client_data_json: new Uint8Array(r.clientDataJSON),
      authenticator_data: new Uint8Array(r.authenticatorData),
      signature: new Uint8Array(r.signature),
    };
  };
}

/** 把签名或登记的失败归类：cancelled（用户取消/超时）、unsupported、uv（没做用户验证）、outdated（需升级）、denied、other。 */
export function signerError(e) {
  const name = e && e.name;
  const msg = String(e && e.message ? e.message : e);
  if (name === "NotAllowedError" || name === "AbortError") {
    return { kind: "cancelled", text: "已取消或超时：没有签名，审批单仍在等待。" };
  }
  if (name === "NotSupportedError" || name === "SecurityError") {
    return { kind: "unsupported", text: "这个浏览器不能用通行密钥签名。" };
  }
  if (msg.includes("用户验证")) return { kind: "uv", text: UV_UNSUPPORTED };
  if (msg.includes("需升级该设备")) return { kind: "outdated", text: msg };
  return { kind: msg.includes("访问被拒绝") || msg.includes("不被接受") ? "denied" : "other", text: msg };
}

const PILL = {
  loading: ["查询中", "pill-pending"],
  enrolled: ["已登记", "pill-online"],
  not: ["未登记", "pill-unknown"],
  uv: ["不支持用户验证", "pill-offline"],
  outdated: ["需升级该设备", "pill-offline"],
  error: ["查询失败", "pill-offline"],
};

/** 登记状态的徽标文字与样式。 */
export const statusPill = (state) => PILL[state] ?? PILL.error;

function maker(doc) {
  return (tag, cls, text) => {
    const e = doc.createElement(tag);
    if (cls) e.className = cls;
    if (text !== undefined) e.textContent = text;
    return e;
  };
}

/**
 * 一台设备的登记行：设备名、状态徽标、「登记这把通行密钥」或「移除」、说明。
 * `actions` 有 enroll(node) / remove(node) → Promise（成功后由调用方重新渲染）。
 */
export function signerRow(doc, node, state, note, actions) {
  const el = maker(doc);
  const li = el("li", "signer-row");
  li.dataset.node = node;
  li.dataset.state = state;
  const [text, cls] = statusPill(state);
  const head = el("div", "signer-head");
  head.append(el("span", "signer-node", node), el("span", `pill ${cls} signer-pill`, text));
  li.append(head);
  if (state === "enrolled" || state === "not" || state === "uv") {
    const bar = el("div", "approval-actions");
    const enrolled = state === "enrolled";
    const b = el("button", enrolled ? "deny" : null, enrolled ? "移除" : "登记这把通行密钥");
    b.setAttribute("aria-label", `${enrolled ? "移除" : "登记"} ${node} 的签名审批设备`);
    b.onclick = async () => {
      b.disabled = true;
      try {
        await (enrolled ? actions.remove(node) : actions.enroll(node));
      } finally {
        b.disabled = false;
      }
    };
    bar.append(b);
    li.append(bar);
  }
  if (note) li.append(el("p", "muted signer-note", note));
  return li;
}

/**
 * 结果横幅：pending（等待验证）、ok（验签通过）、fail（未通过或已取消）。返回 { el, pending, ok, fail, clear }。
 */
export function resultBanner(doc) {
  const el = maker(doc);
  const box = el("div", "signer-banner");
  box.hidden = true;
  box.setAttribute("role", "status");
  const set = (state, title, detail) => {
    box.hidden = false;
    box.dataset.state = state;
    box.className = `signer-banner is-${state}`;
    box.textContent = "";
    box.append(el("strong", null, title));
    if (detail) box.append(el("span", "signer-banner-detail", detail));
  };
  return {
    el: box,
    pending: (what) => set("pending", "等待通行密钥验证…", `${what}：请完成 Face ID、指纹或设备 PIN。`),
    ok: (title, detail) => set("ok", title, detail),
    fail: (e) => {
      const c = signerError(e);
      set(c.kind === "cancelled" ? "cancelled" : "fail", c.kind === "cancelled" ? "没有签名" : "验签未通过", c.text);
      return c;
    },
    clear: () => {
      box.hidden = true;
      box.textContent = "";
    },
  };
}

/**
 * 需本人签名的审批单的操作区：「签名放行一次」「签名放行 10 分钟」（各做一次带用户验证的断言）和拒绝（不需签名）。
 * `decide(kind, note)` 同 approvalCard：once / ttl 走签名，deny 不签名。
 */
export function signedActions(doc, decide, noteMax) {
  const el = maker(doc);
  const actions = el("div", "approval-actions");
  const once = el("button", "signed-once", "签名放行一次");
  const ttl = el("button", "secondary signed-ttl", "签名放行 10 分钟");
  const note = el("input");
  note.placeholder = "拒绝说明（可不填）";
  note.maxLength = noteMax;
  const deny = el("button", "deny", "拒绝");
  const status = el("p", "muted approval-status");
  const buttons = [once, ttl, deny];
  const go = async (kind) => {
    buttons.forEach((b) => (b.disabled = true));
    status.textContent = "";
    try {
      await decide(kind, kind === "deny" ? note.value.trim() : "");
    } catch (e) {
      status.textContent = signerError(e).text;
      buttons.forEach((b) => (b.disabled = false));
    }
  };
  once.onclick = () => go("once");
  ttl.onclick = () => go("ttl");
  deny.onclick = () => go("deny");
  actions.append(once, ttl, note, deny);
  const hint = el("p", "muted approval-signed", "需本人签名：放行要用登记的通行密钥做一次 Face ID、指纹或设备 PIN；拒绝不需签名。");
  return { hint, actions, status };
}

/**
 * 「签名审批设备」一节：列出这把通行密钥有审批授权的设备及登记状态。`session` 有 signer_status、signer_enroll、
 * signer_remove；`sign` 是 makeSign 的结果；`banner` 是 resultBanner。返回 { el, update(nodes) }：
 * 设备集合变化时才重新查询（每次查询是一次到该设备的请求）。
 */
export function signersSection(doc, session, sign, banner) {
  const el = maker(doc);
  const box = el("div", "inbox-section signers");
  box.hidden = true;
  const list = el("ul");
  list.id = "signer-list";
  box.append(el("h2", null, "签名审批设备"), el("p", "muted", SIGNERS_INTRO), list);
  const states = new Map();
  const notes = new Map();
  let nodes = [];

  const render = () => {
    list.textContent = "";
    for (const n of nodes) list.append(signerRow(doc, n, states.get(n) ?? "loading", notes.get(n) ?? "", actions));
    box.hidden = nodes.length === 0;
  };
  const query = async (n) => {
    try {
      states.set(n, (await session.signer_status(n)) ? "enrolled" : "not");
      notes.delete(n);
    } catch (e) {
      const c = signerError(e);
      states.set(n, c.kind === "outdated" ? "outdated" : "error");
      notes.set(n, c.text);
    }
    render();
  };
  const actions = {
    enroll: async (n) => {
      banner.pending(`登记为 ${n} 的签名审批设备`);
      try {
        await session.signer_enroll(n, sign);
        states.set(n, "enrolled");
        notes.delete(n);
        banner.ok("已登记", `这把通行密钥现在是 ${n} 的签名审批设备。`);
      } catch (e) {
        const c = banner.fail(e);
        if (c.kind === "uv") states.set(n, "uv");
        if (c.kind === "outdated") states.set(n, "outdated");
        notes.set(n, c.text);
      }
      render();
    },
    remove: async (n) => {
      try {
        await session.signer_remove(n);
        states.set(n, "not");
        notes.delete(n);
        banner.ok("已移除", `这把通行密钥不再是 ${n} 的签名审批设备。`);
      } catch (e) {
        banner.fail(e);
      }
      render();
    },
  };
  return {
    el: box,
    update(next) {
      const sorted = [...new Set(next)].sort();
      if (sorted.join("\n") === nodes.join("\n")) return;
      nodes = sorted;
      for (const n of nodes) if (!states.has(n)) states.set(n, "loading");
      render();
      for (const n of nodes) if (states.get(n) === "loading") query(n);
    },
  };
}
