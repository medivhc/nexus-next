import { useEffect, useRef, useState } from "react";
import { errorText, query } from "./api";
import type { HumanQuestion, QuestionReply } from "./api";
import { observationTime } from "./shared/ServiceDiagnostics";
import { Badge } from "./shared/ui";
import "./questions.css";

const POLL_MS = 3000;
const TEXT_MAX = 500;
const NOTE_MAX = 256;
const KIND_LABEL: Record<HumanQuestion["type"], string> = { confirm: "确认", single: "单选", multi: "多选", text: "短文本" };

/** 一张已经结束的卡片：本机回答过的，或在列表里消失的（超时、被别的审批设备回答、agent 撤销）。 */
type Ended = { question: HumanQuestion; state: "answered" | "declined" | "gone"; summary: string; at: number };

const keyOf = (q: HumanQuestion) => `${q.node}/${q.id}`;

export function secondsLeft(deadline: number, now: number): string {
  const s = Math.max(0, Math.round((deadline - now) / 1000));
  return s >= 60 ? `还剩 ${Math.floor(s / 60)} 分 ${s % 60} 秒` : `还剩 ${s} 秒`;
}

/**
 * R139 · D7「安全与凭据」：agent 提给本人的问题。四种题型各自的回答控件、倒计时、拒答，以及结束后的灰卡。
 * agent 只能提问，回答只是数据，不构成任何授权。谁能看到和回答由问题所在设备按审批资格判定。
 */
export function QuestionsPanel({ refresh, active }: { refresh: number; active: boolean }) {
  const [questions, setQuestions] = useState<HumanQuestion[]>();
  const [unreachable, setUnreachable] = useState<string[]>([]);
  const [readAt, setReadAt] = useState<number | null>(null);
  const [error, setError] = useState("");
  const [ended, setEnded] = useState<Ended[]>([]);
  const [now, setNow] = useState(() => Date.now());
  const [poll, setPoll] = useState(0);
  // 读完（成功或失败）才定下一次刷新：读一次超过间隔也不会被下一次刷新作废而永远停在「正在读取」。
  const [settled, setSettled] = useState(0);
  const answeredHere = useRef(new Set<string>());
  const shown = useRef<HumanQuestion[]>([]);

  useEffect(() => {
    let live = true;
    query("question_list", {}).then(
      (data) => {
        if (!live) return;
        setError("");
        setReadAt(data.readAt);
        setUnreachable(data.unreachable);
        const still = new Set(data.questions.map(keyOf));
        const gone = shown.current.filter((q) => !still.has(keyOf(q)) && !answeredHere.current.has(keyOf(q)));
        if (gone.length) {
          const at = Date.now();
          setEnded((list) => [
            ...gone.map((q) => ({
              question: q,
              state: "gone" as const,
              summary: q.deadline <= at
                ? "已超时：agent 收到 timeout，没有当成任何选项"
                : "已结束：在别的审批设备上回答了，或提问的 agent 已撤销",
              at,
            })),
            ...list,
          ].slice(0, 10));
        }
        shown.current = data.questions;
        setQuestions(data.questions);
      },
      (failure) => { if (live) setError(errorText(failure)); },
    ).finally(() => { if (live) setSettled((n) => n + 1); });
    return () => { live = false; };
  }, [refresh, poll]);

  useEffect(() => {
    if (!active || !settled) return;
    const timer = window.setTimeout(() => setPoll((n) => n + 1), POLL_MS);
    return () => window.clearTimeout(timer);
  }, [active, settled]);

  useEffect(() => {
    if (!active) return;
    const tick = window.setInterval(() => setNow(Date.now()), 1000);
    return () => window.clearInterval(tick);
  }, [active]);

  function finished(q: HumanQuestion, state: "answered" | "declined", summary: string) {
    answeredHere.current.add(keyOf(q));
    shown.current = shown.current.filter((item) => keyOf(item) !== keyOf(q));
    setQuestions((list) => (list ?? []).filter((item) => keyOf(item) !== keyOf(q)));
    setEnded((list) => [{ question: q, state, summary, at: Date.now() }, ...list].slice(0, 10));
  }

  return (
    <div className="route-stack questions-panel">
      <p className="notice" role="note">agent 只能提问，不能代答；回答只是数据，不构成任何授权，不能替代审批。没人回答到时限，agent 收到 timeout。</p>
      <section className="panel" aria-label="等待回答的问题">
        <h2>等待回答</h2>
        <p className="metadata">
          {error ? "刷新失败，保留上次数据 · " : ""}读取时间 {observationTime(readAt)} · 约每 3 秒刷新
          {unreachable.length > 0 && ` · 没能问到：${unreachable.join("、")}`}
        </p>
        {error && <p className="notice" role="alert">{error}</p>}
        {questions === undefined
          ? !error && <p className="muted" role="status">正在读取…</p>
          : questions.length === 0
            ? <p className="muted empty-state">现在没有等待回答的问题。</p>
            : (
              <ul className="question-list">
                {questions.map((q) => (
                  <li key={keyOf(q)}><QuestionCard question={q} now={now} onDone={finished} /></li>
                ))}
              </ul>
            )}
      </section>
      {ended.length > 0 && (
        <section className="panel" aria-label="最近结束的问题">
          <h2>最近结束</h2>
          <ul className="question-list">
            {ended.map((e) => (
              <li key={`${keyOf(e.question)}/${e.at}`}>
                <article className="question-card is-ended" aria-label={`${e.question.agent} 的问题（已结束）`}>
                  <header className="question-head">
                    <strong>{e.question.agent} 在 {e.question.node} 上提问</strong>
                    <Badge tone={e.state === "gone" ? "unknown" : e.state === "declined" ? "danger" : "teal"}>
                      {e.state === "answered" ? "已回答" : e.state === "declined" ? "已拒答" : "已结束"}
                    </Badge>
                  </header>
                  <p className="question-prompt">{e.question.prompt}</p>
                  <p className="muted">{e.summary}（{observationTime(e.at)}）</p>
                </article>
              </li>
            ))}
          </ul>
        </section>
      )}
    </div>
  );
}

export function QuestionCard({ question: q, now, onDone }: {
  question: HumanQuestion;
  now: number;
  onDone: (q: HumanQuestion, state: "answered" | "declined", summary: string) => void;
}) {
  const [single, setSingle] = useState<number>();
  const [multi, setMulti] = useState<number[]>([]);
  const [text, setText] = useState("");
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState(false);
  const [failure, setFailure] = useState("");
  const expired = q.deadline <= now;

  async function send(reply: QuestionReply, summary: string) {
    setBusy(true);
    setFailure("");
    try {
      await query("question_answer", { node: q.node, id: q.id, reply });
      onDone(q, reply.kind === "decline" ? "declined" : "answered", summary);
    } catch (error) {
      setFailure(errorText(error));
      setBusy(false);
    }
  }

  const disabled = busy || expired;
  const label = `${q.agent} 的问题`;
  return (
    <article className="question-card" aria-label={label}>
      <header className="question-head">
        <strong>{q.agent} 在 {q.node} 上提问</strong>
        <Badge tone="primary">{KIND_LABEL[q.type]}</Badge>
        <span className="question-left" role="timer">{expired ? "已到时限" : `${secondsLeft(q.deadline, now)}，超时后 agent 收到 timeout`}</span>
      </header>
      <p className="question-prompt">{q.prompt}</p>
      <p className="muted">{q.reason ? `理由：${q.reason}` : "未说明原因"}</p>
      {q.type === "confirm" && (
        <div className="actions">
          <button type="button" className="primary" disabled={disabled} onClick={() => void send({ kind: "confirm", value: true }, "已回答：是")}>是</button>
          <button type="button" disabled={disabled} onClick={() => void send({ kind: "confirm", value: false }, "已回答：否")}>否</button>
        </div>
      )}
      {q.type === "single" && (
        <form aria-label={`${label}的选项`} onSubmit={(event) => {
          event.preventDefault();
          if (single !== undefined) void send({ kind: "single", index: single }, `已回答：${q.options[single]}`);
        }}>
          <fieldset className="question-options" disabled={disabled}>
            <legend className="muted">选一项</legend>
            {q.options.map((option, i) => (
              <label key={i} className="question-option">
                <input type="radio" name={`${keyOf(q)}-single`} checked={single === i} onChange={() => setSingle(i)} /> {option}
              </label>
            ))}
          </fieldset>
          <button type="submit" className="primary" disabled={disabled || single === undefined}>提交回答</button>
        </form>
      )}
      {q.type === "multi" && (
        <form aria-label={`${label}的选项`} onSubmit={(event) => {
          event.preventDefault();
          const picks = [...multi].sort((a, b) => a - b);
          if (picks.length) void send({ kind: "multi", indices: picks }, `已回答：${picks.map((i) => q.options[i]).join("、")}`);
        }}>
          <fieldset className="question-options" disabled={disabled}>
            <legend className="muted">至少选 1 项，最多 {q.options.length} 项</legend>
            {q.options.map((option, i) => (
              <label key={i} className="question-option">
                <input
                  type="checkbox"
                  checked={multi.includes(i)}
                  onChange={(event) => setMulti((list) => event.target.checked ? [...list, i] : list.filter((x) => x !== i))}
                /> {option}
              </label>
            ))}
          </fieldset>
          <button type="submit" className="primary" disabled={disabled || multi.length === 0}>提交回答</button>
        </form>
      )}
      {q.type === "text" && (
        <form aria-label={`${label}的回答`} onSubmit={(event) => {
          event.preventDefault();
          if (text.trim()) void send({ kind: "text", text }, "已回答（短文本）");
        }}>
          <label className="field">
            回答内容
            <textarea value={text} maxLength={TEXT_MAX} rows={3} disabled={disabled} onChange={(event) => setText(event.target.value)} />
          </label>
          <p className="metadata">{[...text].length} / {TEXT_MAX}</p>
          <button type="submit" className="primary" disabled={disabled || !text.trim()}>提交回答</button>
        </form>
      )}
      <div className="actions question-decline">
        <label className="field">
          拒答说明（可不填）
          <input value={note} maxLength={NOTE_MAX} disabled={disabled} onChange={(event) => setNote(event.target.value)} />
        </label>
        <button type="button" className="btn-danger-ghost" disabled={disabled} onClick={() => void send({ kind: "decline", note: note.trim() }, note.trim() ? `已拒答：${note.trim()}` : "已拒答")}>拒答</button>
      </div>
      {failure && <p className="notice" role="alert">{failure}</p>}
    </article>
  );
}
