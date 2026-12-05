import { useState } from "react";
import { errorText, query } from "./api";
import type { Device } from "./api";
import { observationTime } from "./shared/ServiceDiagnostics";
import { useRequest, Response } from "./shared/request";

export function EnrollmentGrants({ refresh }: { refresh: number }) {
  const roster = useRequest(() => query("devices", {}), [refresh]);
  const devices = roster.refreshing || roster.error ? [] : roster.value?.devices ?? [];
  if (!devices.some((row) => row.isSelf && row.role === "admin")) return null;
  return <GrantEditor devices={devices} refresh={refresh} />;
}

function GrantEditor({ devices, refresh }: { devices: Device[]; refresh: number }) {
  const [generation, setGeneration] = useState(0);
  const grants = useRequest(() => query("enrollment_grants", {}), [refresh, generation]);
  const [id, setId] = useState("");
  const [days, setDays] = useState(7);
  const [pending, setPending] = useState<{ device: Device; days: number | null }>();
  const [busy, setBusy] = useState(false);
  const [status, setStatus] = useState("");
  const [error, setError] = useState("");
  const members = devices.filter((row) => !row.isSelf && row.role === "member");
  const device = members.find((row) => row.id === id);
  const allowed = !busy && !grants.refreshing && !grants.error && !!grants.value;
  async function save() {
    if (!pending || !allowed || !devices.some((row) => row.id === pending.device.id && row.name === pending.device.name)) return;
    setBusy(true);
    setError("");
    setStatus("");
    try {
      const updated = await query("enrollment_grant_set", { device_id: pending.device.id, days: pending.days, confirmed: true });
      const present = updated.grants.some((row) => row.device_id === pending.device.id);
      if (present !== (pending.days !== null)) {
        setError("本机未确认授权状态，请刷新后检查。");
      } else {
        setStatus(present ? "已授予普通成员入网审批权。" : "已撤销入网审批权。");
      }
    } catch (e) {
      setError(errorText(e));
    } finally {
      setPending(undefined);
      setGeneration((n) => n + 1);
      setBusy(false);
    }
  }
  return <section className="panel" aria-label="管理入网审批员">
    <h2>管理入网审批员</h2>
    <p className="muted">只授权批准普通成员入网。不会授予管理网络或再授权的权限，也不会发送网络根密钥。</p>
    {error && <p role="alert">{error}</p>}
    {status && <p role="status">{status}</p>}
    <Response state={grants}>{({ grants: rows }) => <>
      {!rows.length ? <p className="muted">没有有效的入网审批授权。</p> : <ul className="rule-list">{rows.map((row) => (
        <li key={row.device_id}>
          <strong>{row.device}</strong> · {observationTime(row.expires_at)} 前有效
          <button type="button" disabled={!allowed || !devices.some((d) => d.id === row.device_id)} onClick={() => {
            const device = devices.find((d) => d.id === row.device_id);
            if (device) setPending({ device, days: null });
          }}>撤销审批权</button>
        </li>
      ))}</ul>}
      <form className="actions rule-form" onSubmit={(event) => {
        event.preventDefault();
        if (device && allowed) setPending({ device, days });
      }}>
        <label className="field">授权设备<select value={device ? id : ""} onChange={(event) => {
          setId(event.target.value); setPending(undefined);
        }} disabled={!allowed} required>
          <option value="">选择本网络的普通成员</option>
          {members.map((row) => <option key={row.id} value={row.id}>{row.name}</option>)}
        </select></label>
        <label className="field">授权期限<select value={days} onChange={(event) => {
          setDays(Number(event.target.value)); setPending(undefined);
        }} disabled={!allowed}>
          <option value={1}>1 天</option><option value={7}>7 天</option><option value={30}>30 天</option>
        </select></label>
        <button type="submit" disabled={!allowed || !device}>准备授权</button>
      </form>
    </>}</Response>
    {pending && <div className="actions">
      <p>{pending.days == null ? `撤销 ${pending.device.name} 的入网审批权？`
        : `授予 ${pending.device.name} 普通成员入网审批权，有效 ${pending.days} 天？`}</p>
      <button type="button" disabled={!allowed} onClick={() => void save()}>
        {pending.days == null ? "确认撤销审批权" : "确认授予审批权"}
      </button>
      <button type="button" disabled={busy} onClick={() => setPending(undefined)}>取消</button>
    </div>}
  </section>;
}
