import { useEffect, useRef, useState } from "react";
import type { FormEvent } from "react";
import { Terminal } from "@xterm/xterm";
import { FitAddon } from "@xterm/addon-fit";
import { CanvasAddon } from "@xterm/addon-canvas";
import "@xterm/xterm/css/xterm.css";
import { errorText, query } from "./api";
import type { Device, TerminalEnd, TerminalSession } from "./api";
import { observationTime } from "./shared/ServiceDiagnostics";
import { Response, useRequest } from "./shared/request";

/** R156：手机与桌面共用的终端标签。PTY 在远端设备上，本机只附着它的常驻会话。 */
export function TerminalPanel({ refresh }: { refresh: number }) {
  const devices = useRequest(() => query("devices", {}), [refresh]);
  const [selected, setSelected] = useState<string>();
  const [attached, setAttached] = useState<{ device: Device; session: string; create: boolean }>();
  return (
    <Response state={devices}>
      {({ devices: list }) => {
        if (!list.length) return <p className="notice">当前网络没有设备。请先在 Nexus 中创建或加入网络。</p>;
        const device = list.find((item) => item.id === selected)
          ?? list.find((item) => !item.isSelf && item.online) ?? list.find((item) => !item.isSelf) ?? list[0];
        if (attached) {
          return <TerminalView key={`${attached.device.id}/${attached.session}`} {...attached} onLeave={() => setAttached(undefined)} />;
        }
        return (
          <div className="device-layout">
            <section className="panel" aria-label="终端设备">
              <h2>设备</h2>
              <ul className="choices">
                {list.map((item) => (
                  <li key={item.id}>
                    <button type="button" className="choice" aria-pressed={item.id === device.id} onClick={() => setSelected(item.id)}>
                      <strong>{item.name}</strong>
                      <span className={item.online ? "online" : "muted"}>{item.online ? "在线" : "离线"}{item.isSelf ? " · 本机" : ""}</span>
                    </button>
                  </li>
                ))}
              </ul>
            </section>
            <Sessions key={device.id} device={device} onAttach={(session, create) => setAttached({ device, session, create })} />
          </div>
        );
      }}
    </Response>
  );
}

const sessionPattern = /^[A-Za-z0-9_-]{1,64}$/;

function Sessions({ device, onAttach }: { device: Device; onAttach: (session: string, create: boolean) => void }) {
  const [reload, setReload] = useState(0);
  const sessions = useRequest<{ sessions: TerminalSession[]; readAt: number | null }>(
    () => device.online || device.isSelf
      ? query("session_list", { device: device.name })
      : Promise.reject({ code: "offline", message: `${device.name} 离线，无法列出或附着它的会话。设备上线后点“刷新”。` }),
    [device.id, device.online, reload],
  );
  const [name, setName] = useState("main");
  const [confirmKill, setConfirmKill] = useState<string>();
  const [status, setStatus] = useState("");
  const [failure, setFailure] = useState("");
  const usable = device.online || device.isSelf;
  async function kill(session: string) {
    setFailure("");
    setStatus("");
    try {
      await query("session_kill", { device: device.name, session });
      setStatus(`已结束 ${device.name} 上的会话 ${session}`);
      setConfirmKill(undefined);
      setReload((n) => n + 1);
    } catch (error) {
      setFailure(terminalError(error, device.name, session));
    }
  }
  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!sessionPattern.test(name)) {
      setFailure("会话名只能用字母、数字、- 和 _（最长 64 个字符）");
      return;
    }
    onAttach(name, true);
  }
  return (
    <section className="panel" aria-label="终端会话">
      <div className="managed-heading">
        <h2>{device.name} 的会话</h2>
        <button type="button" onClick={() => setReload((n) => n + 1)}>刷新会话</button>
      </div>
      {device.isSelf && <p className="muted">本机是 Android 时没有终端；桌面上的本机会话可以附着。</p>}
      {sessions.error
        ? <p className="notice" role="alert">{sessions.errorCode === "offline" ? sessions.error : terminalError({ code: sessions.errorCode, message: sessions.error }, device.name)}</p>
        : sessions.value === undefined
          ? <p className="muted" role="status">正在读取…</p>
          : sessions.value.sessions.length
            ? <ul className="choices" aria-label="会话列表">
                {sessions.value.sessions.map((session) => (
                  <li key={session.name} className="session-row">
                    <div>
                      <strong>{session.name}</strong>
                      <span className="muted"> · {session.clients} 个客户端 · {session.cols}×{session.rows} · 创建于 {observationTime(session.createdAt)}</span>
                    </div>
                    <div className="session-actions">
                      <button type="button" className="primary" aria-label={`附着会话 ${session.name}`} onClick={() => onAttach(session.name, false)}>附着</button>
                      {confirmKill === session.name
                        ? <>
                            <button type="button" aria-label={`确认结束会话 ${session.name}`} className="danger" onClick={() => void kill(session.name)}>确认结束</button>
                            <button type="button" onClick={() => setConfirmKill(undefined)}>取消</button>
                          </>
                        : <button type="button" aria-label={`结束会话 ${session.name}`} onClick={() => setConfirmKill(session.name)}>结束会话</button>}
                    </div>
                  </li>
                ))}
              </ul>
            : <p className="muted">{device.name} 上还没有会话，可以在下面新建。</p>}
      {confirmKill && <p className="notice">结束后会话里正在运行的程序都会被终止，不能恢复。</p>}
      <form className="actions" onSubmit={submit}>
        <label className="field">会话名
          <input value={name} maxLength={64} autoCapitalize="none" autoCorrect="off" spellCheck={false} onChange={(event) => setName(event.target.value.trim())} />
        </label>
        <button type="submit" className="primary" disabled={!usable}>附着或新建</button>
      </form>
      {status && <p className="service-address" role="status">{status}</p>}
      {failure && <p className="notice" role="alert">{failure}</p>}
    </section>
  );
}

/** 按错误代码给出用户能照着做的说明。 */
export function terminalError(error: unknown, device: string, session?: string): string {
  const code = typeof error === "object" && error !== null && "code" in error ? String((error as { code: unknown }).code) : "";
  switch (code) {
    case "unreachable":
    case "timeout":
      return `连不上 ${device}：设备可能离线或网络不通。设备上线后再试。`;
    case "unknown_node":
      return `网络里没有 ${device} 这台设备。`;
    case "denied":
    case "denied_by_user":
      return `本机没有 ${device} 的终端权限。需要在管理设备上为本机授予终端访问后再试。`;
    case "session_ended":
    case "not_found":
      return session ? `会话 ${session} 已经结束或不存在。可以用“附着或新建”重新开一个。` : `会话已经结束。`;
    case "daemon_unreachable":
      return "连不上本机的 Nexus。请先在首页启动 VPN（桌面上启动 nexus daemon）。";
    case "too_many_terminals":
      return "同时打开的终端太多，请先断开一个。";
    case "version":
      return `${device} 的 Nexus 版本较旧，请先升级它。`;
    default:
      return errorText(error);
  }
}

function decode(data: string): Uint8Array {
  const raw = atob(data);
  const bytes = new Uint8Array(raw.length);
  for (let i = 0; i < raw.length; i++) bytes[i] = raw.charCodeAt(i);
  return bytes;
}

const extraKeys: { label: string; name: string; data: string }[] = [
  { label: "Esc", name: "发送 Esc", data: "\x1b" },
  { label: "Tab", name: "发送 Tab", data: "\t" },
  { label: "Ctrl-C", name: "发送 Ctrl-C", data: "\x03" },
  { label: "Ctrl-D", name: "发送 Ctrl-D", data: "\x04" },
  { label: "↑", name: "上箭头", data: "\x1b[A" },
  { label: "↓", name: "下箭头", data: "\x1b[B" },
  { label: "←", name: "左箭头", data: "\x1b[D" },
  { label: "→", name: "右箭头", data: "\x1b[C" },
];

type MobileModifier = "ctrl" | "alt";

// The touch modifier is one-shot and only changes a supported ASCII character. Multi-character
// IME input, pasted text and terminal escape sequences never get reinterpreted as shortcuts.
function modifiedKey(modifier: MobileModifier, data: string): string | undefined {
  if (data.length !== 1) return;
  if (modifier === "alt" && /^[ -~]$/.test(data)) return "\x1b" + data;
  if (/^[a-z@\[\\\]\^_]$/i.test(data) || data === " ") {
    return String.fromCharCode(data === " " ? 0 : data.toUpperCase().charCodeAt(0) & 0x1f);
  }
}

const maxPasteLength = 4096;
function isSafePaste(value: string): boolean {
  // No Enter, escape, control characters or Unicode line separators in explicit paste.
  return value.length > 0 && value.length <= maxPasteLength && !/[\x00-\x1f\x7f-\x9f\u2028\u2029]/u.test(value);
}

export function TerminalView({ device, session, create, onLeave }: { device: Device; session: string; create: boolean; onLeave: () => void }) {
  const host = useRef<HTMLDivElement>(null);
  const handleRef = useRef<string | undefined>(undefined);
  const sendRef = useRef<(data: string) => void>(() => {});
  const focusRef = useRef<() => void>(() => {});
  const modifierRef = useRef<MobileModifier | undefined>(undefined);
  const [modifier, setModifier] = useState<MobileModifier>();
  const [paste, setPaste] = useState<string>();
  function selectModifier(next?: MobileModifier) {
    modifierRef.current = next;
    setModifier(next);
  }
  const [state, setState] = useState<"connecting" | "attached" | "ended">("connecting");
  const [notice, setNotice] = useState("");
  const [ending, setEnding] = useState<TerminalEnd | null>(null);

  useEffect(() => {
    let active = true;
    const term = new Terminal({ cursorBlink: true, fontSize: 14, scrollback: 2000, screenReaderMode: true, convertEol: false });
    const fit = new FitAddon();
    term.loadAddon(fit);
    // 画布渲染器要在 open 之前装上：它在打开时接管渲染，默认的 DOM 渲染器（会往页面里注入 <style>，
    // 在严格 CSP 的 style-src 'self' 下被拦截）就不会被创建。没有画布时 xterm 自己退回默认渲染器。
    term.loadAddon(new CanvasAddon());
    term.open(host.current!);
    focusRef.current = () => term.focus();
    const refit = () => { try { fit.fit(); } catch { /* 隐藏时没有尺寸 */ } };
    refit();
    // 输入按顺序发送，避免乱序；发送失败时提示一次。
    let queue = "";
    let sending = false;
    const flush = async () => {
      if (sending || !queue || !handleRef.current) return;
      sending = true;
      const data = queue.slice(0, 16_000);
      queue = queue.slice(data.length);
      try {
        await query("terminal_input", { handle: handleRef.current, data });
      } catch (error) {
        if (active) setNotice(terminalError(error, device.name, session));
      } finally {
        sending = false;
        if (queue) void flush();
      }
    };
    sendRef.current = (data: string) => {
      if (!active || !handleRef.current) return;
      queue += data;
      void flush();
    };
    const input = term.onData((data) => {
      const armed = modifierRef.current;
      if (armed) {
        selectModifier(undefined);
        sendRef.current(modifiedKey(armed, data) ?? data);
      } else {
        sendRef.current(data);
      }
    });
    const clearInput = () => {
      queue = "";
      selectModifier(undefined);
      setPaste(undefined);
    };
    const resized = term.onResize(({ cols, rows }) => {
      if (handleRef.current) void query("terminal_resize", { handle: handleRef.current, cols, rows }).catch(() => {});
    });
    const observer = new ResizeObserver(refit);
    observer.observe(host.current!);
    window.visualViewport?.addEventListener("resize", refit);

    (async () => {
      try {
        const opened = await query("terminal_open", { device: device.name, session, cols: term.cols, rows: term.rows, create });
        if (!active) {
          void query("terminal_close", { handle: opened.handle }).catch(() => {});
          return;
        }
        handleRef.current = opened.handle;
        setState("attached");
        term.focus();
        while (active) {
          const read = await query("terminal_read", { handle: opened.handle, wait_ms: 8000 });
          if (!active) break;
          if (read.data) term.write(decode(read.data));
          if (read.end) {
            handleRef.current = undefined;
            clearInput();
            setEnding(read.end);
            setState("ended");
            break;
          }
        }
      } catch (error) {
        if (!active) return;
        handleRef.current = undefined;
        clearInput();
        setNotice(terminalError(error, device.name, session));
        setState("ended");
      }
    })();

    return () => {
      active = false;
      input.dispose();
      resized.dispose();
      observer.disconnect();
      window.visualViewport?.removeEventListener("resize", refit);
      const handle = handleRef.current;
      handleRef.current = undefined;
      if (handle) void query("terminal_close", { handle }).catch(() => {});
      term.dispose();
    };
  }, [device.name, session, create]);

  return (
    <section className="panel terminal-panel" aria-label="终端">
      <div className="managed-heading">
        <h2>{device.name} / {session}</h2>
        <span role="status" className={state === "attached" ? "online" : "muted"}>
          {state === "connecting" ? "正在附着…" : state === "attached" ? "已附着" : "已断开"}
        </span>
      </div>
      <div className="terminal-host" ref={host} />
      <div className="terminal-keys" role="toolbar" aria-label="附加按键">
        <button type="button" aria-label="弹出键盘" disabled={state !== "attached"} onClick={() => focusRef.current()}>键盘</button>
        <button type="button" aria-label="下一键 Ctrl" aria-pressed={modifier === "ctrl"} disabled={state !== "attached"}
          onClick={() => { selectModifier(modifierRef.current === "ctrl" ? undefined : "ctrl"); focusRef.current(); }}>Ctrl</button>
        <button type="button" aria-label="下一键 Alt" aria-pressed={modifier === "alt"} disabled={state !== "attached"}
          onClick={() => { selectModifier(modifierRef.current === "alt" ? undefined : "alt"); focusRef.current(); }}>Alt</button>
        <button type="button" aria-label="打开粘贴确认" aria-expanded={paste !== undefined} disabled={state !== "attached"}
          onClick={() => { selectModifier(undefined); setPaste(paste === undefined ? "" : undefined); }}>粘贴</button>
        {extraKeys.map((key) => (
          <button key={key.label} type="button" aria-label={key.name} disabled={state !== "attached"}
            onClick={() => { selectModifier(undefined); sendRef.current(key.data); }}>{key.label}</button>
        ))}
      </div>
      {paste !== undefined && state === "attached" && (
        <div role="group" aria-label="确认粘贴到远端">
          <label className="field">待发送文本
            <textarea autoFocus
              value={paste} maxLength={maxPasteLength + 1}
              onChange={(event) => setPaste(event.target.value)} />
          </label>
          <p className="muted">可长按粘贴。只发送单行文本，不发送回车。</p>
          {paste !== "" && !isSafePaste(paste) && <p className="notice" role="alert">文本过长，或包含换行及控制字符。</p>}
          <div className="actions">
            <button type="button" disabled={!isSafePaste(paste)} onClick={() => {
              if (!handleRef.current || !isSafePaste(paste)) return;
              sendRef.current(paste);
              setPaste(undefined);
              focusRef.current();
            }}>发送文本</button>
            <button type="button" onClick={() => { setPaste(undefined); focusRef.current(); }}>取消粘贴</button>
          </div>
        </div>
      )}
      {ending && <p className="notice" role="alert">{endingText(ending, session)}</p>}
      {notice && <p className="notice" role="alert">{notice}</p>}
      <div className="actions">
        <button type="button" onClick={onLeave}>{state === "attached" ? "断开（会话继续运行）" : "返回会话列表"}</button>
      </div>
    </section>
  );
}

function endingText(end: TerminalEnd, session: string): string {
  if (end.reason === "exited") return `会话 ${session} 已结束${end.code != null ? `（退出码 ${end.code}）` : ""}。`;
  if (end.reason === "session_ended") return `会话 ${session} 已经结束。`;
  return end.message;
}
