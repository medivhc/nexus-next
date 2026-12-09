import { useEffect, useRef, useState } from "react";
import { Terminal } from "@xterm/xterm";
import { CanvasAddon } from "@xterm/addon-canvas";
import "@xterm/xterm/css/xterm.css";
import { errorText, query } from "./api";
import type { Device, HumanQuestion, InboxApproval, InboxDecision, InboxOutcome, InboxSession, InboxView, TerminalEnd } from "./api";
import { QuestionCard, secondsLeft } from "./QuestionsPanel";
import { TerminalView, terminalError } from "./TerminalPanel";
import { observationTime } from "./shared/ServiceDiagnostics";
import { Badge } from "./shared/ui";
import type { BadgeTone } from "./shared/ui";
import "./questions.css";
import "./inbox.css";

const POLL_MS = 5000;
const NOTE_MAX = 256;

const OUTCOME: Record<string, { text: string; tone: BadgeTone }> = {
  approved_once: { text: "单次放行", tone: "teal" },
  approved_ttl: { text: "限时放行", tone: "teal" },
  denied_by_user: { text: "拒绝", tone: "danger" },
  approval_timeout: { text: "超时（按拒绝）", tone: "unknown" },
  cancelled: { text: "已取消", tone: "unknown" },
  answered: { text: "已回答", tone: "primary" },
  declined: { text: "已拒答", tone: "danger" },
  timeout: { text: "超时（没有当成任何选项）", tone: "unknown" },
};

export function outcomeLabel(outcome: string) {
  return OUTCOME[outcome] ?? { text: `未知结局（${outcome}）`, tone: "unknown" as BadgeTone };
}

const keyOf = (item: { node: string; id: string }) => `${item.node}/${item.id}`;
const sessionKey = (s: InboxSession) => `${s.node}/${s.name}`;

/**
 * R140 · 收件箱（D7「安全与凭据」，Android「安全」标签与审批/提问通知的落点）：一处看到 agent 的待审批单、
 * 待回答的问题、正在运行的终端会话和最近的结局。只显示本机有权看到的内容；看不到的设备说明原因。
 */
export function InboxPanel({ refresh, active }: { refresh: number; active: boolean }) {
  const [view, setView] = useState<InboxView>();
  const [error, setError] = useState("");
  const [poll, setPoll] = useState(0);
  // 读完（成功或失败）才定下一次刷新：读一次超过间隔也不会被下一次刷新作废而永远停在「正在读取」。
  const [settled, setSettled] = useState(0);
  const [now, setNow] = useState(() => Date.now());
  const handled = useRef(new Set<string>());

  useEffect(() => {
    let live = true;
    query("inbox_list", {}).then(
      (data) => {
        if (!live) return;
        setError("");
        setView(data);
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

  function done(key: string) {
    handled.current.add(key);
    setPoll((n) => n + 1);
  }

  const approvals = (view?.approvals ?? []).filter((a) => !handled.current.has(`a/${keyOf(a)}`));
  const questions = (view?.questions ?? []).filter((q) => !handled.current.has(`q/${keyOf(q)}`));
  const sessions = view?.sessions ?? [];
  const idle = view && !approvals.length && !questions.length && !sessions.length;

  return (
    <div className="route-stack inbox-panel">
      <p className="notice" role="note">agent 的待办集中在这里。回答只是数据，不构成授权；没人裁决的审批单超时按拒绝。</p>
      <p className="metadata">
        {error && view ? "刷新失败，保留上次数据 · " : ""}读取时间 {observationTime(view?.readAt)} · 约每 5 秒刷新
        {view && view.unreachable.length > 0 && ` · 没能问到：${view.unreachable.join("、")}`}
      </p>
      {error && <p className="notice" role="alert">{error}</p>}
      {view && view.notApprover.length > 0 && (
        <p className="notice inbox-scope" role="note">
          本机不是 {view.notApprover.join("、")} 的审批设备：看不到{view.notApprover.length > 1 ? "它们" : "它"}的待审批单、问题和最近的裁决。
          需要时在那台设备上执行 <code>nexus device set-approver &lt;本机&gt; on</code>。agent 的终端会话仍会列出。
        </p>
      )}
      {view && view.outdated.length > 0 && (
        <p className="notice" role="note">{view.outdated.join("、")} 的 Nexus 版本较旧：只显示待审批单与问题，看不到会话与最近的裁决，请升级。</p>
      )}
      {view === undefined && !error && <p className="muted" role="status">正在读取…</p>}
      {idle && <p className="muted empty-state">现在没有待办：没有待审批单、待回答的问题，也没有 agent 正在运行的终端会话。</p>}

      {view && (
        <div className="inbox-grid">
          <section className="panel" aria-label="待审批">
            <h2>待审批（{approvals.length}）</h2>
            {approvals.length === 0
              ? <p className="muted">没有等待裁决的审批单。</p>
              : <ul className="question-list">
                  {approvals.map((a) => (
                    <li key={keyOf(a)}><ApprovalCard approval={a} now={now} onDone={() => done(`a/${keyOf(a)}`)} /></li>
                  ))}
                </ul>}
          </section>
          <section className="panel" aria-label="待回答的问题">
            <h2>待回答的问题（{questions.length}）</h2>
            {questions.length === 0
              ? <p className="muted">没有等待回答的问题。</p>
              : <ul className="question-list">
                  {questions.map((q: HumanQuestion) => (
                    <li key={keyOf(q)}><QuestionCard question={q} now={now} onDone={() => done(`q/${keyOf(q)}`)} /></li>
                  ))}
                </ul>}
          </section>
          <AgentSessions sessions={sessions} onChanged={() => setPoll((n) => n + 1)} />
          <Recent recent={view.recent} />
        </div>
      )}
    </div>
  );
}

function ApprovalCard({ approval: a, now, onDone }: { approval: InboxApproval; now: number; onDone: () => void }) {
  const [busy, setBusy] = useState(false);
  const [denying, setDenying] = useState(false);
  const [note, setNote] = useState("");
  const [failure, setFailure] = useState("");
  const expired = a.deadline <= now;

  async function decide(decision: InboxDecision) {
    setBusy(true);
    setFailure("");
    try {
      await query("inbox_decide", { node: a.node, id: a.id, decision });
      onDone();
    } catch (error) {
      const code = typeof error === "object" && error !== null && "code" in error ? String((error as { code: unknown }).code) : "";
      setFailure(code === "invalid_state" ? "这张单子已经有结局（在别的审批设备上裁决了，或已超时）。" : errorText(error));
      setBusy(false);
    }
  }

  const disabled = busy || expired;
  return (
    <article className="question-card" aria-label={`${a.agent} 的审批单`}>
      <header className="question-head">
        <strong>{a.perCall ? `${a.agent} 想用 ${a.node} 的手机传感器` : `${a.agent} 想在 ${a.node} 上 ${a.capability}`}</strong>
        <span className="question-left" role="timer">{expired ? "已到时限，按拒绝处理" : `${secondsLeft(a.deadline, now)}，超时按拒绝`}</span>
      </header>
      <p className="question-prompt mono">{a.detail}</p>
      <p className="muted">{a.reason ? `理由：${a.reason}` : "未说明原因"} · 经由 {a.via}</p>
      {a.perCall && <p className="muted">只能在这台手机上单次放行；放行后打开采集页完成这一次采集，结果只交给它一次。</p>}
      <div className="actions">
        <button type="button" className="primary" disabled={disabled} onClick={() => void decide({ kind: "once" })}>放行一次</button>
        {/* R141：手机传感器每次只能单次放行，没有限时放行。 */}
        {!a.perCall && <button type="button" disabled={disabled} onClick={() => void decide({ kind: "ttl" })}>放行 10 分钟</button>}
        {!denying && <button type="button" className="btn-danger-ghost" disabled={disabled} onClick={() => setDenying(true)}>拒绝…</button>}
      </div>
      {denying && (
        <div className="actions question-decline">
          <label className="field">
            拒绝说明（可不填，会告诉 agent）
            <input value={note} maxLength={NOTE_MAX} disabled={disabled} onChange={(event) => setNote(event.target.value)} />
          </label>
          <button type="button" className="danger" disabled={disabled} onClick={() => void decide({ kind: "deny", note: note.trim() })}>确认拒绝</button>
          <button type="button" disabled={busy} onClick={() => setDenying(false)}>取消</button>
        </div>
      )}
      {failure && <p className="notice" role="alert">{failure}</p>}
    </article>
  );
}

type Open = { key: string; mode: "watch" | "attach" };

function AgentSessions({ sessions, onChanged }: { sessions: InboxSession[]; onChanged: () => void }) {
  const [open, setOpen] = useState<Open>();
  const [confirmKill, setConfirmKill] = useState<string>();
  const [status, setStatus] = useState("");
  const [failure, setFailure] = useState("");
  const opened = open && sessions.find((s) => sessionKey(s) === open.key);

  async function kill(s: InboxSession) {
    setFailure("");
    setStatus("");
    try {
      await query("session_kill", { device: s.node, session: s.name });
      setStatus(`已结束 ${s.node} 上的会话 ${s.name}，记入 ${s.node} 的审计。`);
      setConfirmKill(undefined);
      if (open?.key === sessionKey(s)) setOpen(undefined);
      onChanged();
    } catch (error) {
      setFailure(terminalError(error, s.node, s.name));
    }
  }

  return (
    <section className="panel inbox-sessions" aria-label="agent 的终端会话">
      <h2>agent 正在运行的终端会话（{sessions.length}）</h2>
      {open && opened && open.mode === "attach"
        ? <TerminalView key={open.key} device={{ name: opened.node } as Device} session={opened.name} create={false}
            onLeave={() => { setOpen(undefined); onChanged(); }} />
        : sessions.length === 0
          ? <p className="muted">没有 agent 建立的终端会话。</p>
          : <ul className="choices" aria-label="agent 会话列表">
              {sessions.map((s) => (
                <li key={sessionKey(s)} className="session-row inbox-session">
                  <div>
                    <strong>{s.node} / {s.name}</strong>
                    <span className="muted"> · agent {s.agent} · {s.clients} 个客户端 · {s.cols}×{s.rows} · 创建于 {observationTime(s.createdAt)}</span>
                  </div>
                  <div className="session-actions">
                    {open?.key === sessionKey(s) && open.mode === "watch"
                      ? <button type="button" aria-label={`停止查看 ${s.node}/${s.name}`} onClick={() => setOpen(undefined)}>停止查看</button>
                      : <button type="button" aria-label={`只读查看 ${s.node}/${s.name}`} onClick={() => setOpen({ key: sessionKey(s), mode: "watch" })}>只读查看</button>}
                    <button type="button" className="primary" aria-label={`进入终端 ${s.node}/${s.name}`}
                      onClick={() => setOpen({ key: sessionKey(s), mode: "attach" })}>进入终端</button>
                    {confirmKill === sessionKey(s)
                      ? <>
                          <button type="button" className="danger" aria-label={`确认结束会话 ${s.node}/${s.name}`} onClick={() => void kill(s)}>确认结束</button>
                          <button type="button" onClick={() => setConfirmKill(undefined)}>取消</button>
                        </>
                      : <button type="button" aria-label={`结束会话 ${s.node}/${s.name}`} onClick={() => setConfirmKill(sessionKey(s))}>结束会话</button>}
                  </div>
                  {open?.key === sessionKey(s) && open.mode === "watch" && <WatchView session={s} />}
                </li>
              ))}
            </ul>}
      {confirmKill && <p className="notice">结束后会话里正在运行的程序都会被终止，不能恢复；这次操作记入目标设备的审计。</p>}
      {open && !opened && <p className="notice" role="alert">会话已经结束。</p>}
      <p className="muted">只读查看不发送按键、不改变会话尺寸；进入终端和结束会话由目标设备按终端权限判定（R04、R30）。</p>
      {status && <p className="service-address" role="status">{status}</p>}
      {failure && <p className="notice" role="alert">{failure}</p>}
    </section>
  );
}

function decode(data: string): Uint8Array {
  const raw = atob(data);
  const bytes = new Uint8Array(raw.length);
  for (let i = 0; i < raw.length; i++) bytes[i] = raw.charCodeAt(i);
  return bytes;
}

/** 只读查看：按会话当前尺寸附着，不接收键盘输入，不调整尺寸。 */
function WatchView({ session }: { session: InboxSession }) {
  const host = useRef<HTMLDivElement>(null);
  const [state, setState] = useState<"connecting" | "watching" | "ended">("connecting");
  const [notice, setNotice] = useState("");

  useEffect(() => {
    let active = true;
    let handle: string | undefined;
    const term = new Terminal({ disableStdin: true, cursorBlink: false, fontSize: 13, scrollback: 2000, cols: session.cols, rows: session.rows, screenReaderMode: true });
    term.loadAddon(new CanvasAddon());
    term.open(host.current!);
    (async () => {
      try {
        const opened = await query("terminal_watch", { device: session.node, session: session.name });
        if (!active) {
          void query("terminal_close", { handle: opened.handle }).catch(() => {});
          return;
        }
        handle = opened.handle;
        setState("watching");
        while (active) {
          const read = await query("terminal_read", { handle: opened.handle, wait_ms: 8000 });
          if (!active) break;
          if (read.data) term.write(decode(read.data));
          if (read.end) {
            handle = undefined;
            setNotice(endText(read.end, session.name));
            setState("ended");
            break;
          }
        }
      } catch (error) {
        if (!active) return;
        handle = undefined;
        setNotice(terminalError(error, session.node, session.name));
        setState("ended");
      }
    })();
    return () => {
      active = false;
      if (handle) void query("terminal_close", { handle }).catch(() => {});
      term.dispose();
    };
  }, [session.node, session.name]);

  return (
    <div className="inbox-watch" role="group" aria-label={`只读查看 ${session.node}/${session.name} 的输出`}>
      <p className="metadata">
        <Badge tone="unknown">只读</Badge> 不发送按键、不改变尺寸 · <span role="status">{state === "connecting" ? "正在附着…" : state === "watching" ? "正在查看" : "已停止"}</span>
      </p>
      <div className="terminal-host inbox-watch-host" ref={host} />
      {notice && <p className="notice" role="alert">{notice}</p>}
    </div>
  );
}

function endText(end: TerminalEnd, session: string) {
  if (end.reason === "exited") return `会话 ${session} 已结束${end.code != null ? `（退出码 ${end.code}）` : ""}。`;
  if (end.reason === "session_ended") return `会话 ${session} 已经结束。`;
  return end.message;
}

function Recent({ recent }: { recent: InboxOutcome[] }) {
  return (
    <section className="panel inbox-recent" aria-label="最近的裁决">
      <h2>最近的裁决</h2>
      {recent.length === 0
        ? <p className="muted">还没有记录。只保留各设备常驻程序本次运行以来最近的结局，重启后清空。</p>
        : <ul className="inbox-recent-list">
            {recent.map((r) => {
              const label = outcomeLabel(r.outcome);
              return (
                <li key={`${r.kind}/${r.node}/${r.id}`} className="inbox-recent-row">
                  <span className="mono">{observationTime(r.at)}</span>
                  <span>{r.node} · {r.agent}</span>
                  <span className="inbox-summary">{r.kind === "question" ? `问题：${r.summary}` : r.summary}</span>
                  <Badge tone={label.tone}>{label.text}</Badge>
                </li>
              );
            })}
          </ul>}
    </section>
  );
}
