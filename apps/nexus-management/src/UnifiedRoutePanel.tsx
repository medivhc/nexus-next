import { useState } from "react";
import type { FormEvent } from "react";
import { errorText, query } from "./api";
import { Response, useRequest } from "./shared/request";

export function UnifiedRoutePanel({ refresh }: { refresh: number }) {
  const [version, setVersion] = useState(0);
  const current = useRequest(() => query("unified_route_status", {}), [refresh, version]);
  const [receipt, setReceipt] = useState("");
  const [confirmed, setConfirmed] = useState(false);
  const [plan, setPlan] = useState("");
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState("");
  const [failure, setFailure] = useState("");

  async function preview(event: FormEvent) {
    event.preventDefault();
    if (busy || !plan.trim()) return;
    setBusy(true);
    setReceipt("");
    setConfirmed(false);
    setMessage("");
    setFailure("");
    try {
      const result = await query("unified_route_preview", { plan });
      if (!result.dry_run) throw new Error("没有收到只读预检结果");
      setReceipt(result.preview ?? "");
      setMessage(`通过：${result.rule_count} 条规则，${result.outlet_count} 个固定出口。未修改当前设置，也未探测任何出口。`);
    } catch (error) {
      setFailure(errorText(error));
    } finally {
      setBusy(false);
    }
  }

  async function activate() {
    if (busy || !receipt || !confirmed) return;
    setBusy(true);
    setFailure("");
    try {
      const result = await query("unified_route_apply", { plan, preview: receipt, confirmed: true });
      if (!result.active) throw new Error("本机核心未确认启用");
      setMessage("统一分流已启用。请检查实际连接路径；这里未探测出口。");
    } catch (error) {
      setMessage("");
      setFailure(errorText(error));
    } finally {
      setReceipt("");
      setConfirmed(false);
      setBusy(false);
      setVersion((n) => n + 1);
    }
  }

  return <section className="panel" aria-label="统一分流预检">
    <h2>统一分流预检</h2>
    <Response state={current}>{(state) => state.active === true ?
      <p>当前已启用统一分流（{state.rule_count} 条规则）。这里不证明出口在线。</p> :
      state.active === false ? <p>当前未启用统一分流。</p> : <p>当前状态无法确认。</p>}</Response>
    <p className="muted">只粘贴 Nexus 生成的规则计划 JSON。不要粘贴订阅链接、订阅 YAML 或凭据。预检不启动代理、不应用计划；需另行确认才启用。</p>
    <form onSubmit={(event) => void preview(event)}>
      <label className="field">规则计划 JSON<textarea rows={4} maxLength={131072} value={plan} disabled={busy}
        onChange={(event) => { setPlan(event.target.value); setReceipt(""); setConfirmed(false); setMessage(""); setFailure(""); }} /></label>
      <button type="submit" disabled={busy || !plan.trim()}>预检统一分流计划</button>
    </form>
    {receipt && <div role="group" aria-label="确认启用统一分流">
      <label><input type="checkbox" checked={confirmed} disabled={busy}
        onChange={(event) => setConfirmed(event.target.checked)} />
        我已核对计划和固定出口。应用后会按计划改变流量走向，受影响的现有连接可能中断。
      </label>
      <button type="button" disabled={busy || !confirmed} onClick={() => void activate()}>确认启用统一分流</button>
    </div>}
    {message && <p role="status">{message}</p>}
    {failure && <p role="alert">{failure}</p>}
  </section>;
}
