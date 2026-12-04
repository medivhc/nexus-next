import { useState } from "react";
import type { FormEvent } from "react";
import { errorText, query } from "./api";
import type { DnsAction, DnsDecision } from "./api";
import { Response, useRequest } from "./shared/request";
import type { Load } from "./shared/request";

function actionText(action: DnsAction) {
  if (typeof action === "object") return "改写 · " + action.Override.ips.join("、") + " · TTL " + action.Override.ttl + " 秒";
  if (action === "Allow") return "白名单放行";
  if (action === "BlockNxdomain") return "拒绝 · NXDOMAIN";
  return "拒绝 · NODATA（空应答）";
}

function explain(result: DnsDecision) {
  if (result === "PrivateInternal") return ".internal 私有名称，由 Nexus 处理，不交给公网 DNS。此处不确认服务在线。";
  if (result === "Default") return "没有命中自定义 DNS 规则，按默认解析路径处理。";
  if ("Allowed" in result) return "白名单放行 · 规则 " + result.Allowed.rule_id;
  if ("BlockedNxdomain" in result) return "拒绝 · NXDOMAIN · 规则 " + result.BlockedNxdomain.rule_id;
  if ("BlockedNodata" in result) return "拒绝 · NODATA（空应答） · 规则 " + result.BlockedNodata.rule_id;
  return actionText({ Override: result.Overridden }) + " · 规则 " + result.Overridden.rule_id;
}

export function DnsPanel({ refresh }: { refresh: number }) {
  const rules = useRequest(() => query("dns_rules", {}), [refresh]);
  const [domain, setDomain] = useState("");
  const [result, setResult] = useState<Load<{ domain: string; decision: DnsDecision }>>({});
  const [busy, setBusy] = useState(false);

  async function inspect(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (busy || !domain.trim()) return;
    const submitted = domain.trim();
    setBusy(true);
    setResult({});
    try {
      const response = await query("dns_explain", { domain: submitted });
      setResult({ value: { domain: submitted, decision: response.result } });
    } catch (error) {
      setResult({ error: errorText(error) });
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="rules-layout">
      <section className="panel" aria-label="本机 DNS 规则">
        <h2>本机 DNS 规则</h2>
        <p className="notice">.internal 私有名称优先；白名单优先于拦截和改写。</p>
        <Response state={rules}>
          {({ rules: rows }) => !rows.length ? <p className="muted">没有自定义 DNS 规则。</p> : (
            <div style={{ overflow: "auto" }}><table className="rule-table">
              <thead><tr><th scope="col">规则</th><th scope="col">匹配</th><th scope="col">动作</th></tr></thead>
              <tbody>{rows.map((rule) => <tr key={rule.id}><td>{rule.id}</td><td>{rule.matcher}</td><td>{actionText(rule.action)}</td></tr>)}</tbody>
            </table></div>
          )}
        </Response>
      </section>
      <section className="panel" aria-label="DNS 规则解释">
        <h2>DNS 规则解释</h2>
        <p className="muted">仅预览当前规则，不发起真实 DNS 查询，也不会改变网络配置。</p>
        <form className="actions rule-form" onSubmit={(event) => void inspect(event)}>
          <label className="field">域名<input required maxLength={254} disabled={busy} value={domain}
            onChange={(event) => { setDomain(event.target.value); setResult({}); }} placeholder="example.org" /></label>
          <button type="submit" disabled={busy}>解释规则</button>
        </form>
        {(busy || result.error || result.value) && <Response state={result}>
          {(value) => <p><span className="mono">{value.domain}</span>：{explain(value.decision)}</p>}
        </Response>}
      </section>
    </div>
  );
}
