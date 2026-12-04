import { useState } from "react";
import type { FormEvent } from "react";
import { errorText, query } from "./api";
import { observationTime } from "./shared/ServiceDiagnostics";

type Inbox = Awaited<ReturnType<typeof readInbox>>;
const readInbox = (signer: string) => query("enrollment_approver_inbox", { signer });

export function DelegatedEnrollment() {
  const [signer, setSigner] = useState("");
  const [inbox, setInbox] = useState<Inbox>();
  const [selection, setSelection] = useState<{ id: string; approve: boolean }>();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [status, setStatus] = useState("");

  async function load(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (busy || !signer.trim()) return;
    setBusy(true);
    setError("");
    setStatus("");
    setSelection(undefined);
    setInbox(undefined);
    try {
      setInbox(await readInbox(signer.trim()));
    } catch (e) {
      setError(errorText(e));
    } finally {
      setBusy(false);
    }
  }

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!selection || busy) return;
    const row = inbox?.pending.find((item) => item.request_id === selection.id);
    if (!row) return;
    const sas = selection.approve ? String(new FormData(event.currentTarget).get("sas") ?? "").trim() : null;
    event.currentTarget.reset();
    if (selection.approve && (!sas || !/^[A-Za-z0-9]{4}-[A-Za-z0-9]{4}$/.test(sas))) {
      setError("请从申请设备核对完整的 XXXX-XXXX 校验串。");
      return;
    }
    setBusy(true);
    setError("");
    setStatus("");
    try {
      const result = await query("enrollment_approver_submit", {
        signer: signer.trim(), request_id: row.request_id, approve: selection.approve, sas,
      });
      setStatus(result.delivered
        ? (result.approved ? "签发设备已批准并送交发现服务。申请设备还需确认入网。" : "签发设备已拒绝并送交发现服务。")
        : "签发设备已裁决，结果待送达。尚未确认申请设备入网。");
      setInbox(undefined);
      setSelection(undefined);
    } catch (e) {
      setError(errorText(e));
    } finally {
      setBusy(false);
    }
  }

  return <section className="panel" aria-label="受委托审批普通设备">
    <h2>受委托审批普通设备</h2>
    <p className="muted">需先由管理员给本设备授权。由在线签发设备签发入网，手机不保存网络根密钥。</p>
    <form onSubmit={(event) => void load(event)} className="actions rule-form">
      <label className="field">签发设备<input required maxLength={128} value={signer} disabled={busy}
        onChange={(event) => { setSigner(event.target.value); setInbox(undefined); setSelection(undefined); setError(""); setStatus(""); }} />
      </label>
      <button type="submit" disabled={busy}>查看委托收件箱</button>
    </form>
    {busy && <p role="status">正在联系签发设备…</p>}
    {error && <p role="alert" className="notice">{error}</p>}
    {status && <p role="status">{status}</p>}
    {inbox && <>
      <p className="muted">本次授权有效至 {observationTime(inbox.grant_expires_at)}</p>
      {!inbox.pending.length && <p className="muted">没有待审批的普通设备。</p>}
      <ul className="rule-list">{inbox.pending.map((item) => <li key={item.request_id}>
        <strong>{item.device}</strong> · {item.platform || "平台未知"} · {observationTime(item.expires_at)} 前有效
        <p className="mono">公钥指纹：{item.fingerprint}</p>
        <div className="actions">
          <button type="button" disabled={busy} onClick={() => { setError(""); setSelection({ id: item.request_id, approve: true }); }}>核对并批准</button>
          <button type="button" disabled={busy} onClick={() => { setError(""); setSelection({ id: item.request_id, approve: false }); }}>拒绝申请</button>
        </div>
        {selection?.id === item.request_id && <form key={String(selection.approve)} onSubmit={(event) => void submit(event)}>
          {selection.approve && <label className="field">完整校验串（来自申请设备）
            <input name="sas" type="password" autoComplete="off" maxLength={9} required disabled={busy}
              pattern="[A-Za-z0-9]{4}[-][A-Za-z0-9]{4}" placeholder="XXXX-XXXX" />
          </label>}
          <div className="actions">
            <button type="submit" disabled={busy}>{selection.approve ? "确认批准普通设备" : "确认拒绝申请"}</button>
            <button type="button" disabled={busy} onClick={() => setSelection(undefined)}>取消裁决</button>
          </div>
        </form>}
      </li>)}</ul>
    </>}
  </section>;
}
