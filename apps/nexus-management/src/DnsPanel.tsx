import { useState } from "react";
import type { FormEvent } from "react";
import { errorText, query } from "./api";
import type { DnsAction, DnsDecision, DnsEdit, DnsEditPreview, HttpDebugRule, HttpFaultEdit, LocalDnsAnswer } from "./api";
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

const desktopProbe = (domain: string) => query("local_dns_probe", { domain });
type Probe = Awaited<ReturnType<typeof desktopProbe>>["probe"];

function answerText(answer: LocalDnsAnswer) {
  const label = { ok: "NOERROR", nxdomain: "NXDOMAIN", servfail: "SERVFAIL", timeout: "超时", other: "其他回应" }[answer.rcode];
  return label + (answer.addrs.length ? " · " + answer.addrs.join("、") : " · 无地址")
    + (answer.fake_ip ? "（Nexus 临时地址，不代表服务在线）" : "");
}

function DnsRuntimeProbe() {
  const [domain, setDomain] = useState("");
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<Load<Probe>>({});

  async function run(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (busy || !domain.trim()) return;
    setBusy(true);
    setResult({});
    try {
      setResult({ value: (await desktopProbe(domain.trim())).probe });
    } catch (error) {
      setResult({ error: errorText(error) });
    } finally {
      setBusy(false);
    }
  }

  return <section className="panel" aria-label="本机 DNS 实测">
    <h2>本机 DNS 实测</h2>
    <p className="muted">手动查询才会运行。开启 Nexus 虚拟网卡时，使用本机 Nexus 的 DNS 处理流程；公网域名在规则允许时可能交给配置的解析器。</p>
    <form className="actions rule-form" onSubmit={(event) => void run(event)}>
      <label className="field">测试域名<input required value={domain} maxLength={254} disabled={busy}
        onChange={(event) => { setDomain(event.target.value); setResult({}); }} /></label>
      <button type="submit" disabled={busy}>查询 A 和 AAAA</button>
    </form>
    {(busy || result.error || result.value) && <Response state={result}>
      {(value) => <>
        <p className="mono">{value.name}</p>
        {value.tun_enabled ? <dl className="facts">
          <dt>A</dt><dd>{answerText(value.a)}</dd>
          <dt>AAAA</dt><dd>{answerText(value.aaaa)}</dd>
        </dl> : <p className="notice" role="status">未启用 Nexus 虚拟网卡，没有发送 DNS 查询。</p>}
        <dl className="facts">
          <dt>DNS 规则</dt><dd>{value.dns_rule}</dd>
          <dt>路由判定</dt><dd>{value.route}</dd>
        </dl>
      </>}
    </Response>}
  </section>;
}

function HttpDebugPanel({ refresh }: { refresh: number }) {
  const [version, setVersion] = useState(0);
  const rules = useRequest(() => query("http_debug_rules", {}), [refresh, version]);
  const [fault, setFault] = useState<{ draft: HttpFaultEdit; view: { preview: string; rule: HttpDebugRule; path: string } }>();
  const [faultMessage, setFaultMessage] = useState("");
  const [faultError, setFaultError] = useState("");
  const [savingFault, setSavingFault] = useState(false);

  async function prepareFault(draft: HttpFaultEdit) {
    if (savingFault || fault || rules.error || rules.refreshing) return;
    setSavingFault(true);
    setFaultMessage("");
    setFaultError("");
    try {
      setFault({ draft, view: await query("http_fault_preview", { draft }) });
    } catch (error) {
      setFaultError(errorText(error));
    } finally {
      setSavingFault(false);
    }
  }

  async function applyFault() {
    if (!fault || savingFault) return;
    setSavingFault(true);
    setFaultError("");
    try {
      const result = await query("http_fault_apply", { draft: fault.draft, preview: fault.view.preview });
      if (!result.applied) throw new Error("未确认保存故障规则");
      setFaultMessage(fault.draft.kind === "remove" ? "已移除故障规则。" : "已保存故障规则。");
    } catch (error) {
      setFaultError(errorText(error));
    } finally {
      setFault(undefined);
      setSavingFault(false);
      setVersion((n) => n + 1);
    }
  }
  const [preview, setPreview] = useState<Load<{ match: HttpDebugRule | null }>>({});
  const [busy, setBusy] = useState(false);
  function description(rule: HttpDebugRule) {
    const labels = { map_local: "本机模拟", fault: "故障模拟", redirect: "重定向", headers: "改写请求头" };
    return labels[rule.kind] + (rule.status === null ? "" : ` · HTTP ${rule.status}`);
  }
  async function inspect(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (busy) return;
    const data = new FormData(event.currentTarget);
    setBusy(true);
    setPreview({ refreshing: true });
    try {
      setPreview({ value: await query("http_debug_preview", { host: String(data.get("host") ?? ""), path: String(data.get("path") ?? "") }) });
    } catch (error) {
      setPreview({ error: errorText(error) });
    } finally {
      setBusy(false);
    }
  }
  return <section className="panel" aria-label="本机 HTTP 调试">
    <h2>本机 HTTP 调试</h2>
    <p className="muted">仅预览显式 HTTP 代理的规则。不会发请求、改配置或解密 HTTPS；匹配不代表实际放行。不显示模拟响应正文、请求头值或转发目标。</p>
    <Response state={rules}>{({ rules: entries }) => !entries.length ? <p>没有 HTTP 调试规则。</p> :
      <ul className="rule-list">{entries.map((entry) =>
        <li key={entry.id}>{entry.id} · {entry.host} · {description(entry)}{entry.enabled ? "" : " · 已停用"}
          {entry.editable && <button type="button" disabled={savingFault || !!fault || !!rules.refreshing || !!rules.error}
            onClick={() => void prepareFault({ kind: "remove", id: entry.id })}>移除 {entry.id}</button>}
        </li>)}</ul>}</Response>
    <form className="actions rule-form" onSubmit={(event) => {
      event.preventDefault();
      const data = new FormData(event.currentTarget);
      void prepareFault({ kind: "add", id: String(data.get("id") ?? ""), host: String(data.get("host") ?? ""),
        path: String(data.get("path") ?? ""), status: Number(data.get("status")) });
    }}>
      <label className="field">故障编号<input name="id" required maxLength={128} /></label>
      <label className="field">测试域名<input name="host" required maxLength={253} placeholder="api.example.test" /></label>
      <label className="field">测试路径<input name="path" required maxLength={1024} defaultValue="/" /></label>
      <label className="field">模拟状态码<input name="status" type="number" required min={400} max={599} defaultValue={503} /></label>
      <button type="submit" disabled={savingFault || !!fault || !!rules.refreshing || !!rules.error}>预览故障规则</button>
    </form>
    {fault && <div className="notice" role="group" aria-label="确认故障规则改动">
      <p>{fault.draft.kind === "remove" ? "移除" : "新增"} {fault.view.rule.id} · {fault.view.rule.host} · {fault.view.path} · {description(fault.view.rule)}</p>
      <p>仅本机显式 HTTP 代理，限 .test 精确域名。</p>
      <button type="button" disabled={savingFault} onClick={() => void applyFault()}>确认故障规则改动</button>{" "}
      <button type="button" disabled={savingFault} onClick={() => setFault(undefined)}>取消故障改动</button>
    </div>}
    {faultMessage && <p role="status">{faultMessage}</p>}
    {faultError && <p role="alert">{faultError}</p>}
    <form className="actions rule-form" onSubmit={(event) => void inspect(event)} onChange={() => { if (!busy) setPreview({}); }}>
      <label className="field">HTTP 域名<input required name="host" maxLength={253} disabled={busy} /></label>
      <label className="field">HTTP 路径<input required name="path" defaultValue="/" maxLength={1024} disabled={busy} /></label>
      <button type="submit" disabled={busy}>预览 HTTP 匹配</button>
    </form>
    {(busy || preview.value || preview.error) && <Response state={preview}>
      {({ match }) => <p>{match ? `将匹配 ${match.id} · ${description(match)}` : "不匹配任何 HTTP 调试规则。"}</p>}
    </Response>}
  </section>;
}

export function DnsPanel({ refresh }: { refresh: number }) {
  const [version, setVersion] = useState(0);
  const rules = useRequest(() => query("dns_rules", {}), [refresh, version]);
  const [edit, setEdit] = useState<{ change: DnsEdit; preview: DnsEditPreview }>();
  const [editBusy, setEditBusy] = useState(false);
  const [draftAction, setDraftAction] = useState("nxdomain");
  const [editMessage, setEditMessage] = useState("");
  const [editError, setEditError] = useState("");

  async function previewEdit(change: DnsEdit) {
    if (editBusy || edit || rules.refreshing || rules.error) return;
    setEditMessage("");
    setEditError("");
    setEditBusy(true);
    try {
      setEdit({ change, preview: await query("dns_change_preview", { change }) });
    } catch (e) {
      setEditError(errorText(e));
    } finally {
      setEditBusy(false);
    }
  }

  async function applyEdit() {
    if (!edit || editBusy) return;
    setEditBusy(true);
    setEditError("");
    try {
      const response = await query("dns_change_apply", { change: edit.change, preview: edit.preview.preview });
      if (!response.applied) throw new Error("未确认 DNS 规则改动");
      setEditMessage(edit.change.kind === "remove" ? "DNS 规则已删除。" : "DNS 规则已保存。");
    } catch (e) {
      setEditError(errorText(e));
    } finally {
      setEdit(undefined);
      setVersion((n) => n + 1);
      setEditBusy(false);
    }
  }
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
              <thead><tr><th scope="col">规则</th><th scope="col">匹配</th><th scope="col">动作</th><th scope="col">管理</th></tr></thead>
              <tbody>{rows.map((rule) => <tr key={rule.id}><td>{rule.id}</td><td>{rule.matcher}</td><td>{actionText(rule.action)}</td><td>
                <button type="button" disabled={editBusy || !!edit || rules.refreshing || !!rules.error}
                  onClick={() => void previewEdit({ kind: "remove", id: rule.id })}>删除 {rule.id}</button>
              </td></tr>)}</tbody>
            </table></div>
          )}
        </Response>
        <form className="actions rule-form" onSubmit={(event) => {
          event.preventDefault();
          const data = new FormData(event.currentTarget);
          const action = data.get("action");
          const core = { kind: "add" as const, id: String(data.get("id") ?? ""), domain: String(data.get("domain") ?? "") };
          if (action === "override") {
            void previewEdit({ ...core, action, address: String(data.get("address") ?? ""), ttl: Number(data.get("ttl")) });
          } else if (action === "allow" || action === "nxdomain" || action === "nodata") {
            void previewEdit({ ...core, action });
          }
        }}>
          <label className="field">新规则编号<input name="id" required maxLength={64} /></label>
          <label className="field">精确域名<input name="domain" required maxLength={254} placeholder="tracker.example.org" /></label>
          <label className="field">DNS 动作<select name="action" value={draftAction} onChange={(event) => setDraftAction(event.target.value)}>
            <option value="nxdomain">拒绝 NXDOMAIN</option>
            <option value="nodata">返回空应答</option><option value="allow">白名单放行</option>
            <option value="override">改写到指定 IP</option>
          </select></label>
          {draftAction === "override" && <>
            <label className="field">改写地址<input name="address" required maxLength={45} placeholder="192.0.2.10" /></label>
            <label className="field">TTL（秒）<input name="ttl" type="number" min={1} max={86400} defaultValue={30} required /></label>
          </>}
          <button type="submit" disabled={editBusy || !!edit || rules.refreshing || !!rules.error}>预览 DNS 新规则</button>
        </form>
        {edit && <div className="notice" role="group" aria-label="确认 DNS 规则改动">
          <p>{edit.change.kind === "remove" ? "删除" : "新增"} {edit.preview.id}：{edit.preview.matcher} · {actionText(edit.preview.action)}</p>
          <p className="muted">仅更改本机规则；已缓存的 DNS 结果可能暂时不会变化。</p>
          <button type="button" disabled={editBusy} onClick={() => void applyEdit()}>确认 DNS 改动</button>{" "}
          <button type="button" disabled={editBusy} onClick={() => setEdit(undefined)}>取消改动</button>
        </div>}
        {editMessage && <p role="status">{editMessage}</p>}
        {editError && <p className="notice" role="alert">{editError}</p>}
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
      {location.origin !== "https://appassets.androidplatform.net" && <DnsRuntimeProbe />}
      <HttpDebugPanel refresh={refresh} />
    </div>
  );
}
