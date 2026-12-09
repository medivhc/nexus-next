// R139：网页节点上 agent 提给本人的问题（W2 审批卡片区里的同款卡片）。
// 这里只放与 DOM 无关的逻辑（组织回答、倒计时文字）和卡片的构造；轮询与发送在 app.js。

export const TEXT_MAX = 500;
export const NOTE_MAX = 256;
const KIND = { confirm: "确认", single: "单选", multi: "多选", text: "短文本" };

export const questionKey = (q) => `${q.node}/${q.id}`;
export const kindLabel = (type) => KIND[type] ?? type;

export function secondsLeft(deadlineMs, now = Date.now()) {
  const s = Math.max(0, Math.round((deadlineMs - now) / 1000));
  const left = s >= 60 ? `${Math.floor(s / 60)} 分 ${s % 60} 秒` : `${s} 秒`;
  return `还剩 ${left}，超时后 agent 收到 timeout`;
}

/**
 * 把卡片上的输入组织成回答（与 Browser.question_answer 的 JSON 一致）。
 * `input` 是 { value }（确认）、{ index }（单选）、{ indices }（多选）、{ text }（短文本）。
 * 输入不完整时返回 { error }，不发请求。
 */
export function buildReply(q, input) {
  switch (q.type) {
    case "confirm":
      return typeof input.value === "boolean" ? { kind: "confirm", value: input.value } : { error: "请选择是或否" };
    case "single":
      return Number.isInteger(input.index) && input.index >= 0 && input.index < q.options.length
        ? { kind: "single", index: input.index } : { error: "请选一项" };
    case "multi": {
      const picks = [...new Set(input.indices ?? [])].filter((i) => Number.isInteger(i) && i >= 0 && i < q.options.length).sort((a, b) => a - b);
      return picks.length ? { kind: "multi", indices: picks } : { error: "至少选一项（不想回答请拒答）" };
    }
    case "text": {
      const text = input.text ?? "";
      if (!text.trim()) return { error: "回答不能为空（不想回答请拒答）" };
      if ([...text].length > TEXT_MAX) return { error: `最长 ${TEXT_MAX} 个字符` };
      return { kind: "text", text };
    }
    default:
      return { error: "不认识的题型" };
  }
}

export function declineReply(note) {
  return { kind: "decline", note: [...(note ?? "").trim()].slice(0, NOTE_MAX).join("") };
}

/** 回答之后卡片上的一句话。 */
export function replySummary(q, reply) {
  switch (reply.kind) {
    case "confirm": return `已回答：${reply.value ? "是" : "否"}`;
    case "single": return `已回答：${q.options[reply.index]}`;
    case "multi": return `已回答：${reply.indices.map((i) => q.options[i]).join("、")}`;
    case "text": return "已回答（短文本）";
    case "decline": return reply.note ? `已拒答：${reply.note}` : "已拒答";
    default: return "";
  }
}

/**
 * 一张问题卡片。`send(reply)` 发出回答并在成功时 resolve；失败时 reject，卡片恢复可操作。
 * 只用 textContent 写入 agent 给的文字，不拼 HTML。
 */
export function questionCard(doc, q, send) {
  const el = (tag, cls, text) => {
    const e = doc.createElement(tag);
    if (cls) e.className = cls;
    if (text !== undefined) e.textContent = text;
    return e;
  };
  const li = el("li", "approval question");
  li.dataset.key = questionKey(q);
  const head = el("div", "approval-head");
  head.append(
    el("span", "approval-what", `${q.agent} 在 ${q.node} 上提问`),
    el("span", "muted", kindLabel(q.type)),
  );
  const left = el("span", "approval-left question-left", secondsLeft(q.deadline_ms));
  left.dataset.deadline = String(q.deadline_ms);
  head.append(left);
  const prompt = el("div", "question-prompt", q.prompt);
  const reason = el("p", "muted", q.reason ? `理由：${q.reason}` : "未说明原因");
  const body = el("div", "question-body");
  const actions = el("div", "approval-actions");
  const status = el("p", "muted question-status");
  const controls = [];
  const input = {};
  const submit = el("button", null, "提交回答");
  controls.push(submit);
  const answer = async (reply) => {
    if (reply.error) {
      status.textContent = reply.error;
      return;
    }
    controls.forEach((c) => (c.disabled = true));
    status.textContent = "";
    try {
      await send(reply);
      status.textContent = replySummary(q, reply);
      li.classList.add("is-ended");
    } catch (e) {
      status.textContent = String(e && e.message ? e.message : e);
      controls.forEach((c) => (c.disabled = false));
    }
  };
  if (q.type === "confirm") {
    const yes = el("button", null, "是");
    const no = el("button", "secondary", "否");
    yes.onclick = () => answer(buildReply(q, { value: true }));
    no.onclick = () => answer(buildReply(q, { value: false }));
    controls.splice(0, 1, yes, no);
    actions.append(yes, no);
  } else if (q.type === "single" || q.type === "multi") {
    const name = `q-${q.node}-${q.id}`;
    input.indices = [];
    q.options.forEach((option, i) => {
      const label = el("label", "question-option");
      const box = el("input");
      box.type = q.type === "single" ? "radio" : "checkbox";
      box.name = name;
      box.onchange = () => {
        if (q.type === "single") input.index = i;
        else input.indices = box.checked ? [...input.indices, i] : input.indices.filter((x) => x !== i);
      };
      controls.push(box);
      label.append(box, doc.createTextNode(` ${option}`));
      body.append(label);
    });
    if (q.type === "multi") body.append(el("p", "muted", `至少选 1 项，最多 ${q.options.length} 项`));
    submit.onclick = () => answer(buildReply(q, input));
    actions.append(submit);
  } else {
    const area = el("textarea");
    area.maxLength = TEXT_MAX;
    area.rows = 3;
    area.setAttribute("aria-label", "回答内容");
    const count = el("span", "muted", `0 / ${TEXT_MAX}`);
    area.oninput = () => { count.textContent = `${[...area.value].length} / ${TEXT_MAX}`; };
    controls.push(area);
    body.append(area, count);
    submit.onclick = () => answer(buildReply(q, { text: area.value }));
    actions.append(submit);
  }
  const note = el("input");
  note.placeholder = "拒答说明（可不填）";
  note.maxLength = NOTE_MAX;
  const decline = el("button", "deny", "拒答");
  decline.onclick = () => answer(declineReply(note.value));
  controls.push(note, decline);
  actions.append(note, decline);
  li.append(head, prompt, reason, body, actions, status);
  return li;
}
