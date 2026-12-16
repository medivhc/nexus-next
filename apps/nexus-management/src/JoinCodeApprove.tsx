import { useState } from "react";
import { errorText, query } from "./api";
import { useRequest } from "./shared/request";

/** 加入码太长时只显示开头和结尾，确认时能认出是哪一个，又不撑破界面。 */
function shortened(code: string) {
  const text = code.trim();
  return text.length <= 24 ? text : `${text.slice(0, 12)}…${text.slice(-6)}`;
}

/**
 * R198：管理设备上粘贴新设备显示的短加入码、长加入码或二维码里的文字，确认后批准入网。
 * 与 `nexus device approve` 同一后端；只有持根密钥的管理设备显示这一块。
 */
export function JoinCodeApprove({ refresh, onApproved }: { refresh: number; onApproved?: () => void }) {
  const roster = useRequest(() => query("devices", {}), [refresh]);
  // 刷新时沿用上一次读到的设备列表，免得表单在刷新的一瞬间被卸掉、丢掉正在填的内容。
  const devices = roster.error ? [] : roster.value?.devices ?? [];
  if (!devices.some((row) => row.isSelf && row.role === "admin")) return null;
  return <JoinCodeForm onApproved={onApproved} />;
}

function JoinCodeForm({ onApproved }: { onApproved?: () => void }) {
  const [code, setCode] = useState("");
  const [name, setName] = useState("");
  const [pending, setPending] = useState<{ code: string; name: string }>();
  const [busy, setBusy] = useState(false);
  const [status, setStatus] = useState("");
  const [error, setError] = useState("");

  async function approve() {
    if (!pending || busy) return;
    setBusy(true);
    setError("");
    setStatus("");
    try {
      const result = await query("join_code_approve", {
        code: pending.code,
        name: pending.name || null,
        confirmed: true,
      });
      const missed = result.unreachable.length ? `，暂时没联系上 ${result.unreachable.join("、")}` : "";
      setStatus(`已批准 ${result.name} 加入网络，名册版本 ${result.roster_version}${missed}。`);
      setCode("");
      setName("");
      onApproved?.();
    } catch (e) {
      setError(errorText(e));
    } finally {
      setPending(undefined);
      setBusy(false);
    }
  }

  return <section className="panel" aria-label="用加入码批准">
    <h2>用加入码批准</h2>
    <p className="muted">
      新设备运行 <code>nexus join</code> 或打开 Nexus 应用后会显示加入码和二维码。把短加入码、长加入码，
      或扫码得到的文字粘贴到这里。加入码 10 分钟内有效，用一次就失效。
    </p>
    {error && <p className="notice" role="alert">{error}</p>}
    {status && <p className="service-address" role="status">{status}</p>}
    <form className="actions rule-form" onSubmit={(event) => {
      event.preventDefault();
      const text = code.trim();
      if (!text || busy) return;
      setError("");
      setStatus("");
      setPending({ code: text, name: name.trim() });
    }}>
      <label className="field">加入码
        <textarea value={code} rows={2} spellCheck={false} autoCapitalize="off" autoComplete="off"
          placeholder="例如 7KQ4M-9XZ21，或 nxj2-…"
          onChange={(event) => { setCode(event.target.value); setPending(undefined); }} disabled={busy} required />
      </label>
      <label className="field">设备名（可不填，默认用新设备自己报的名字）
        <input value={name} autoCapitalize="off" autoComplete="off" placeholder="例如 home-pc"
          onChange={(event) => { setName(event.target.value); setPending(undefined); }} disabled={busy} />
      </label>
      <button type="submit" disabled={busy || !code.trim()}>准备批准</button>
    </form>
    {pending && <div className="actions" role="group" aria-label="确认批准">
      <p>批准加入码 <code>{shortened(pending.code)}</code> 对应的设备加入网络{pending.name ? `，名字设为 ${pending.name}` : ""}？</p>
      <button type="button" disabled={busy} onClick={() => void approve()}>确认批准</button>
      <button type="button" disabled={busy} onClick={() => setPending(undefined)}>取消</button>
    </div>}
  </section>;
}
