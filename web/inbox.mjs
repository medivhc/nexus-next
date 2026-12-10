// R171：网页门户的「收件箱」，与桌面/Android 收件箱（R140）内容一致：各设备的待审批单、待回答的问题、
// agent 正在运行的终端会话、最近的结局；连不上的设备、版本较旧的设备分别列出。
// 可见范围由各目标设备按这把通行密钥的授权判定（网页节点核心的 Browser.inbox()），这里只负责显示。
// 只用 textContent 写入设备和 agent 给的文字，不拼 HTML。轮询、只读查看与进入终端的页面切换由 app.js 提供。
import { questionCard, questionKey, secondsLeft as questionSecondsLeft } from "./questions.mjs";
import { resultBanner, signedActions, signersSection } from "./signer.mjs";

export const POLL_MS = 3000;
export const APPROVAL_TTL_MS = 10 * 60 * 1000;
export const NOTE_MAX = 256;
export const RECENT_MAX = 20;

const OUTCOME = {
  approved_once: "单次放行",
  approved_ttl: "限时放行",
  denied_by_user: "拒绝",
  approval_timeout: "超时（按拒绝）",
  cancelled: "已取消",
  answered: "已回答",
  declined: "已拒答",
  timeout: "超时（没有当成任何选项）",
};

/** 结局的说法；以后加了新结局照样能显示。 */
export const outcomeLabel = (outcome) => OUTCOME[outcome] ?? `未知结局（${outcome}）`;
export const approvalKey = (a) => `${a.node}/${a.id}`;
export const sessionKey = (s) => `${s.node}/${s.name}`;
export const endConfirmText = (s) => `结束会话 ${s.node}/${s.name}？此操作记入审计`;
export const NO_APPROVAL_GRANT = "这把通行密钥没有审批授权，只显示 agent 会话。";

export function approvalSecondsLeft(deadlineMs, now = Date.now()) {
  const s = Math.max(0, Math.round((deadlineMs - now) / 1000));
  return s >= 60 ? `${Math.floor(s / 60)} 分 ${s % 60} 秒后自动拒绝` : `${s} 秒后自动拒绝`;
}

/**
 * 把 Browser.inbox() 的 JSON 整理成页面要显示的内容。`handled` 是已经在本页裁决/回答、等下一次刷新确认的键
 * （"a/<node>/<id>"、"q/<node>/<id>"），不再显示成待办。
 */
export function inboxView(data, handled = new Set()) {
  const devices = data.devices ?? [];
  const approver = devices.filter((d) => d.approver);
  const approvals = approver.flatMap((d) => d.approvals)
    .filter((a) => !handled.has(`a/${approvalKey(a)}`))
    .sort((a, b) => a.deadline_ms - b.deadline_ms || a.node.localeCompare(b.node) || a.id.localeCompare(b.id));
  const questions = approver.flatMap((d) => d.questions)
    .filter((q) => !handled.has(`q/${questionKey(q)}`))
    .sort((a, b) => a.deadline_ms - b.deadline_ms || a.node.localeCompare(b.node) || a.id.localeCompare(b.id));
  const sessions = devices.flatMap((d) => d.sessions)
    .sort((a, b) => a.node.localeCompare(b.node) || a.created_at_ms - b.created_at_ms || a.name.localeCompare(b.name));
  const recent = approver.flatMap((d) => d.recent)
    .sort((a, b) => b.at_ms - a.at_ms || a.id.localeCompare(b.id))
    .slice(0, RECENT_MAX);
  const unreachable = data.unreachable ?? [];
  const outdated = data.outdated ?? [];
  const noApprovalGrant = devices.length > 0 && approver.length === 0;
  // 都看不到的设备不出现；整个收件箱只在有可看的内容（或要说明的旧版本设备）时显示。
  const visible = approver.length > 0 || sessions.length > 0 || outdated.length > 0;
  const idle = !approvals.length && !questions.length && !sessions.length;
  // 有审批授权的设备（R172：可以把这把通行密钥登记为它们的签名审批设备；R173：推送通知登记到这些设备，按名字排序）。
  const approverNodes = approver.map((d) => d.node);
  const approverDevices = [...approverNodes].sort();
  return { approvals, questions, sessions, recent, unreachable, outdated, noApprovalGrant, visible, idle, approverNodes, approverDevices };
}

function maker(doc) {
  return (tag, cls, text) => {
    const e = doc.createElement(tag);
    if (cls) e.className = cls;
    if (text !== undefined) e.textContent = text;
    return e;
  };
}

/**
 * 一张审批单卡片。`decide(kind, note)` 发出裁决（kind 是 once、ttl、deny），成功时 resolve；失败时 reject，按钮恢复。
 * 需本人签名的单子（R137）：`signed` 为真（页面能用通行密钥签名，R172）时给出签名放行按钮，否则只显示。
 */
export function approvalCard(doc, a, decide, signed = false) {
  const el = maker(doc);
  const li = el("li", "approval");
  li.dataset.key = approvalKey(a);
  const head = el("div", "approval-head");
  const left = el("span", "approval-left", approvalSecondsLeft(a.deadline_ms));
  left.dataset.deadline = String(a.deadline_ms);
  head.append(
    el("span", "approval-what", `${a.agent} 想在 ${a.node} 上 ${a.capability}`),
    el("span", "muted", `经 ${a.via} · ${a.resource}`),
    left,
  );
  const detail = el("div", "approval-detail", a.detail || "（没有操作摘要）");
  const reason = el("p", "muted", a.reason ? `理由：${a.reason}` : "未说明原因");
  const actions = el("div", "approval-actions");
  if (a.signature_required && signed) {
    li.classList.add("is-signed");
    const s = signedActions(doc, decide, NOTE_MAX);
    li.append(head, detail, reason, s.hint, s.actions, s.status);
    return li;
  }
  if (a.signature_required) {
    li.classList.add("is-signed");
    actions.append(el("p", "muted approval-signed", "需本人签名：请在登记的签名审批设备（手机）上用生物识别放行，网页不能放行。"));
    li.append(head, detail, reason, actions);
    return li;
  }
  const once = el("button", null, "放行一次");
  const ttl = el("button", "secondary", "放行 10 分钟");
  const note = el("input");
  note.placeholder = "拒绝说明（可不填）";
  note.maxLength = NOTE_MAX;
  const deny = el("button", "deny", "拒绝");
  const status = el("p", "muted approval-status");
  const buttons = [once, ttl, deny];
  const go = async (kind) => {
    buttons.forEach((b) => (b.disabled = true));
    status.textContent = "";
    try {
      await decide(kind, kind === "deny" ? note.value.trim() : "");
    } catch (e) {
      status.textContent = String(e && e.message ? e.message : e);
      buttons.forEach((b) => (b.disabled = false));
    }
  };
  once.onclick = () => go("once");
  ttl.onclick = () => go("ttl");
  deny.onclick = () => go("deny");
  actions.append(once, ttl, note, deny);
  li.append(head, detail, reason, actions, status);
  return li;
}

/**
 * 一个 agent 会话。`actions` 有 watch(s, host) → 返回停止函数、enter(s)、kill(s) → Promise、confirm(text) → bool。
 * 只读查看在卡片里展开，再点「停止查看」收起。
 */
export function sessionCard(doc, s, actions) {
  const el = maker(doc);
  const li = el("li", "inbox-session");
  li.dataset.key = sessionKey(s);
  const head = el("div", "approval-head");
  head.append(
    el("span", "approval-what", `${s.node} / ${s.name}`),
    el("span", "muted", `agent ${s.agent} · ${s.clients} 个客户端 · ${s.cols}×${s.rows}`),
  );
  const bar = el("div", "approval-actions");
  const watch = el("button", "secondary", "只读查看");
  watch.setAttribute("aria-label", `只读查看 ${s.node}/${s.name}`);
  const enter = el("button", null, "进入终端");
  enter.setAttribute("aria-label", `进入终端 ${s.node}/${s.name}`);
  const kill = el("button", "deny", "结束");
  kill.setAttribute("aria-label", `结束 ${s.node}/${s.name}`);
  const status = el("p", "muted inbox-session-status");
  const host = el("div", "inbox-watch");
  host.hidden = true;
  let stop = null;
  const stopWatch = () => {
    if (stop) stop();
    stop = null;
    host.hidden = true;
    watch.textContent = "只读查看";
  };
  li.stopWatch = stopWatch;
  watch.onclick = () => {
    if (stop) return stopWatch();
    host.hidden = false;
    host.textContent = "";
    const note = el("p", "muted", "只读：不发送按键、不改变尺寸");
    const screen = el("div", "inbox-watch-host");
    host.append(note, screen);
    watch.textContent = "停止查看";
    stop = actions.watch(s, screen, (message) => {
      stop = null;
      watch.textContent = "只读查看";
      note.textContent = message ? `已停止：${message}` : "已停止";
    });
  };
  enter.onclick = () => {
    stopWatch();
    actions.enter(s);
  };
  kill.onclick = async () => {
    if (!actions.confirm(endConfirmText(s))) return;
    kill.disabled = true;
    status.textContent = "";
    try {
      await actions.kill(s);
      stopWatch();
      status.textContent = "已结束";
      li.classList.add("is-ended");
    } catch (e) {
      status.textContent = String(e && e.message ? e.message : e);
      kill.disabled = false;
    }
  };
  bar.append(watch, enter, kill);
  li.append(head, bar, status, host);
  return li;
}

function recentItem(doc, r) {
  const el = maker(doc);
  const li = el("li", "inbox-recent-item");
  const when = new Date(r.at_ms).toLocaleTimeString();
  li.append(
    el("span", `inbox-outcome outcome-${r.outcome}`, outcomeLabel(r.outcome)),
    el("span", null, ` ${r.agent} · ${r.node} · ${r.kind === "question" ? "提问" : "审批"}：`),
    el("span", "inbox-summary", r.summary),
    el("span", "muted", ` ${when}`),
  );
  return li;
}

/** 保留已经显示的卡片（免得打断正在写的说明或正在看的会话），去掉不在 `items` 里且不忙的，追加新的。 */
function syncList(list, items, keyOf, make, busy) {
  const keep = new Set(items.map(keyOf));
  for (const li of [...list.children]) {
    if (!keep.has(li.dataset.key) && !busy.has(li.dataset.key)) {
      if (li.stopWatch) li.stopWatch();
      li.remove();
    }
  }
  const shown = new Set([...list.children].map((li) => li.dataset.key));
  for (const item of items) if (!shown.has(keyOf(item))) list.append(make(item));
}

/**
 * 在 `root` 里挂上收件箱并开始轮询。`session` 是登录后的 Browser 会话（inbox、approval_decide、question_answer、
 * session_kill）；`helpers` 有 watch(s, host, onEnd) → 停止函数、enter(s)、confirm(text)，可选 onView(view)（每次刷新后，门户用来标待办数，R179），
 * 可选 sign（R172：signer.mjs 的 makeSign；有它时显示「签名审批设备」一节和签名放行按钮）。返回停止函数。
 */
export function mountInbox(doc, root, session, helpers, { pollMs = POLL_MS, setTimer = setTimeout, clearTimer = clearTimeout } = {}) {
  const el = maker(doc);
  root.textContent = "";
  root.hidden = true;
  const title = el("h1", null, "收件箱");
  const meta = el("p", "muted inbox-meta");
  const notes = el("div", "inbox-notes");
  const section = (heading, id) => {
    const box = el("div", "inbox-section");
    const h = el("h2", null, heading);
    const list = el("ul");
    list.id = id;
    box.append(h, list);
    box.hidden = true;
    return { box, h, list };
  };
  const approvals = section("待你审批", "approval-list");
  const questions = section("agent 的提问", "question-list");
  const sessions = section("agent 的终端会话", "inbox-sessions");
  const recent = section("最近的裁决", "inbox-recent");
  const empty = el("p", "muted inbox-empty", "现在没有待办：没有待审批单、待回答的问题，也没有 agent 正在运行的终端会话。");
  empty.hidden = true;
  questions.box.insertBefore(el("p", "muted", "agent 只能提问，不能代答；回答原样交给 agent，只是数据，不构成任何授权。"), questions.list);
  const banner = resultBanner(doc);
  const signers = helpers.sign ? signersSection(doc, session, helpers.sign, banner) : null;
  root.append(title, meta, notes, banner.el, empty, approvals.box, questions.box, sessions.box, recent.box);
  if (signers) root.append(signers.el);

  const handled = new Set();
  const busy = new Set();
  let timer = null;
  let tick = null;
  let live = true;

  const refreshSoon = () => {
    if (!live) return;
    clearTimer(timer);
    timer = setTimer(refresh, 0);
  };
  const signedCard = (a) => Boolean(a.signature_required && helpers.sign);
  const makeApproval = (a) => approvalCard(doc, a, async (kind, note) => {
    busy.add(approvalKey(a));
    const signing = signedCard(a) && kind !== "deny";
    try {
      if (signing) {
        banner.pending(`${kind === "ttl" ? "签名放行 10 分钟" : "签名放行一次"}：${a.agent} 在 ${a.node} 上 ${a.capability}`);
        let outcome;
        try {
          outcome = await session.approval_decide_signed(a.node, a.id, kind, APPROVAL_TTL_MS, helpers.sign);
        } catch (e) {
          banner.fail(e);
          throw e;
        }
        banner.ok("验签通过", `${a.node} 已核对通行密钥签名：${outcomeLabel(outcome)}（${a.agent} · ${a.capability}）。`);
      } else {
        await session.approval_decide(a.node, a.id, kind, APPROVAL_TTL_MS, note);
      }
      handled.add(`a/${approvalKey(a)}`);
      for (const li of [...approvals.list.children]) if (li.dataset.key === approvalKey(a)) li.remove();
      refreshSoon();
    } finally {
      busy.delete(approvalKey(a));
    }
  }, signedCard(a));
  const makeQuestion = (q) => questionCard(doc, q, async (reply) => {
    busy.add(questionKey(q));
    try {
      await session.question_answer(q.node, q.id, JSON.stringify(reply));
      handled.add(`q/${questionKey(q)}`);
      refreshSoon();
    } finally {
      busy.delete(questionKey(q));
    }
  });
  const sessionActions = {
    watch: helpers.watch,
    enter: helpers.enter,
    confirm: helpers.confirm,
    kill: async (s) => {
      await session.session_kill(s.node, s.name);
      refreshSoon();
    },
  };

  function render(view) {
    root.hidden = !view.visible;
    const bits = [];
    if (view.unreachable.length) bits.push(`没能问到：${view.unreachable.join("、")}`);
    bits.push(`约每 ${Math.round(pollMs / 1000)} 秒刷新`);
    meta.textContent = bits.join(" · ");
    notes.textContent = "";
    if (view.noApprovalGrant) notes.append(el("p", "notice inbox-no-grant", NO_APPROVAL_GRANT));
    if (view.outdated.length) {
      notes.append(el("p", "notice inbox-outdated",
        `${view.outdated.join("、")} 的 Nexus 版本较旧：只显示待审批单与问题，看不到会话与最近的裁决，请升级。`));
    }
    syncList(approvals.list, view.approvals, approvalKey, makeApproval, busy);
    syncList(questions.list, view.questions, questionKey, makeQuestion, busy);
    syncList(sessions.list, view.sessions, sessionKey, (s) => sessionCard(doc, s, sessionActions), new Set());
    recent.list.textContent = "";
    for (const r of view.recent) recent.list.append(recentItem(doc, r));
    approvals.h.textContent = `待你审批（${view.approvals.length}）`;
    questions.h.textContent = `agent 的提问（${view.questions.length}）`;
    sessions.h.textContent = `agent 的终端会话（${view.sessions.length}）`;
    approvals.box.hidden = approvals.list.children.length === 0;
    questions.box.hidden = questions.list.children.length === 0;
    sessions.box.hidden = sessions.list.children.length === 0;
    recent.box.hidden = view.recent.length === 0;
    empty.hidden = !view.idle;
    if (signers) signers.update(view.approverNodes);
    if (helpers.onView) helpers.onView(view);
  }

  async function refresh() {
    timer = null;
    try {
      const view = inboxView(JSON.parse(await session.inbox()), handled);
      if (!live) return;
      render(view);
    } catch { /* 连不上时下次再试 */ }
    if (live && timer === null) timer = setTimer(refresh, pollMs);
  }

  tick = setInterval(() => {
    for (const e of root.querySelectorAll(".approval-left")) e.textContent = approvalSecondsLeft(Number(e.dataset.deadline));
    for (const e of root.querySelectorAll(".question-left")) {
      if (!e.closest(".is-ended")) e.textContent = questionSecondsLeft(Number(e.dataset.deadline));
    }
  }, 1000);
  refresh();
  return () => {
    live = false;
    clearTimer(timer);
    clearInterval(tick);
    for (const li of [...sessions.list.children]) if (li.stopWatch) li.stopWatch();
  };
}
