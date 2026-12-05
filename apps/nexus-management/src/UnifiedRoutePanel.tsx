import { useState } from "react";
import type { FormEvent } from "react";
import { errorText, query } from "./api";
import { Response, useRequest } from "./shared/request";

export function UnifiedRoutePanel({ refresh }: { refresh: number }) {
  const current = useRequest(() => query("unified_route_status", {}), [refresh]);
  const [plan, setPlan] = useState("");
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState("");
  const [failure, setFailure] = useState("");

  async function preview(event: FormEvent) {
    event.preventDefault();
    if (busy || !plan.trim()) return;
    setBusy(true);
    setMessage("");
    setFailure("");
    try {
      const result = await query("unified_route_preview", { plan });
      if (!result.dry_run) throw new Error("没有收到只读预检结果");
      setMessage(`通过：${result.rule_count} 条规则，${result.outlet_count} 个固定出口。未修改当前设置，也未探测任何出口。`);
    } catch (error) {
      setFailure(errorText(error));
    } finally {
      setBusy(false);
    }
  }

  return <section className="panel" aria-label="统一分流预检">
    <h2>统一分流预检</h2>
    <Response state={current}>{(state) => state.active === true ?
      <p>当前已启用统一分流（{state.rule_count} 条规则）。这里不证明出口在线。</p> :
      state.active === false ? <p>当前未启用统一分流。</p> : <p>当前状态无法确认。</p>}</Response>
    <p className="muted">只粘贴 Nexus 生成的规则计划 JSON。不要粘贴订阅链接、订阅 YAML 或凭据。这里只做格式和规则检查，不开始代理、不应用计划。</p>
    <form onSubmit={(event) => void preview(event)}>
      <label className="field">规则计划 JSON<textarea rows={4} maxLength={131072} value={plan} disabled={busy}
        onChange={(event) => { setPlan(event.target.value); setMessage(""); setFailure(""); }} /></label>
      <button type="submit" disabled={busy || !plan.trim()}>预检统一分流计划</button>
    </form>
    {message && <p role="status">{message}</p>}
    {failure && <p role="alert">{failure}</p>}
  </section>;
}
