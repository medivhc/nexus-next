import { useEffect, useState } from "react";
import type { FormEvent } from "react";
import { errorText, query } from "./api";
import type { AppRouteRule, AppRulePreview, RouteRule, RuleDraft, RuleIssue, RulePreview } from "./api";

type Candidate =
  | { scope: "global"; rule: RuleDraft; result: RulePreview }
  | { scope: "app"; app: string; rule: RuleDraft; result: AppRulePreview };

export function RouteEditor() {
  const [kind, setKind] = useState<RuleDraft["match_kind"]>("domain_exact");
  const [value, setValue] = useState("");
  const [app, setApp] = useState("");
  const [action, setAction] = useState<RuleDraft["action"]["kind"]>("reject");
  const [destination, setDestination] = useState("");
  const [rules, setRules] = useState<RouteRule[]>();
  const [appRules, setAppRules] = useState<AppRouteRule[]>([]);
  const [candidate, setCandidate] = useState<Candidate>();
  const [issues, setIssues] = useState<RuleIssue[]>();
  const [confirmRollback, setConfirmRollback] = useState(false);
  const [busy, setBusy] = useState(false);
  const [status, setStatus] = useState("");
  const [warnings, setWarnings] = useState<string[]>([]);
  const [failure, setFailure] = useState("");

  useEffect(() => {
    let active = true;
    query("routes", {}).then(
      ({ rules }) => { if (active) setRules(rules); },
      (error: unknown) => { if (active) setFailure(errorText(error)); },
    );
    // 较旧的常驻程序没有应用内规则：列表只显示全局规则。
    query("app_routes", {}).then(
      ({ rules }) => { if (active) setAppRules(rules); },
      () => undefined,
    );
    return () => { active = false; };
  }, []);

  async function perform(operation: () => Promise<void>) {
    setBusy(true);
    setStatus("");
    setWarnings([]);
    setFailure("");
    try {
      await operation();
    } catch (error) {
      setFailure(errorText(error));
    } finally {
      setBusy(false);
    }
  }

  async function refreshRules() {
    const current = await query("routes", {});
    setRules(current.rules);
    setAppRules((await query("app_routes", {})).rules);
    setIssues(undefined);
  }

  function preview(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const rule: RuleDraft = {
      match_kind: kind,
      value: value.trim(),
      action: action === "exit" || action === "policy" ? { kind: action, destination: destination.trim() } : { kind: action },
    };
    const target = app.trim();
    setCandidate(undefined);
    void perform(async () => setCandidate(target
      ? { scope: "app", app: target, rule, result: await query("app_rule_preview", { app: target, rule }) }
      : { scope: "global", rule, result: await query("rule_preview", { rule }) }));
  }

  async function apply() {
    if (!candidate?.result.canApply) return;
    await perform(async () => {
      if (candidate.scope === "app") {
        const added = await query("app_rule_apply", { app: candidate.app, rule: candidate.rule, preview: candidate.result.preview });
        setStatus(`已加为应用规则第 ${added.index} 条。`);
        setWarnings(added.warnings);
      } else {
        await query("rule_apply", { rule: candidate.rule, preview: candidate.result.preview });
        setStatus("已应用规则。可以恢复应用前的规则。");
      }
      setCandidate(undefined);
      await refreshRules();
    });
  }

  async function removeAppRule(rule: AppRouteRule) {
    await perform(async () => {
      await query("app_rule_remove", { index: rule.index, expected: rule.label });
      setStatus(`已删除应用规则 ${rule.label}。`);
      await refreshRules();
    });
  }

  async function rollback() {
    await perform(async () => {
      await query("rule_rollback", {});
      setCandidate(undefined);
      setConfirmRollback(false);
      setStatus("已恢复上一份可用的全局规则。");
      await refreshRules();
    });
  }

  const empty = rules && rules.length === 0 && appRules.length === 0;
  return (
    <section className="panel" aria-label="本机规则管理">
      <h2>本机规则</h2>
      {rules && (empty
        ? <p className="muted">当前没有自定义规则。</p>
        : <table className="rule-table" aria-label="规则列表">
          <thead><tr><th>#</th><th>应用</th><th>匹配</th><th>出口</th><th></th></tr></thead>
          <tbody>
            {rules.map((rule) => <tr key={`g${rule.index}`}>
              <td>{rule.index}</td><td>所有应用</td><td>{rule.match}</td><td>{rule.outbound}</td><td></td>
            </tr>)}
            {appRules.map((rule) => <tr key={`a${rule.index}`}>
              <td>应用 {rule.index}</td>
              <td>{rule.app}{!rule.captured && <span className="muted">（未接管，暂不生效）</span>}</td>
              <td>{rule.match}</td><td>{rule.outbound}</td>
              <td><button type="button" disabled={busy} aria-label={`删除应用规则 ${rule.label}`} onClick={() => void removeAppRule(rule)}>删除</button></td>
            </tr>)}
          </tbody>
        </table>)}
      {appRules.length > 0 && <p className="metadata">优先级：内部服务与全局拒绝/出口策略 → 应用内规则 → 应用的整体出口 → 其余全局规则。</p>}
      <div className="actions">
        <button type="button" disabled={busy} onClick={() => void perform(async () => setIssues((await query("route_audit", {})).audit.issues))}>检查冲突</button>
        <button type="button" disabled={busy || confirmRollback} onClick={() => setConfirmRollback(true)}>恢复上一版</button>
      </div>
      {issues && (issues.length ? <ul>{issues.map((issue, index) => <li key={index}>{issue.message}</li>)}</ul> : <p role="status">未发现规则冲突。</p>)}
      {confirmRollback && (
        <div className="notice">
          <p>将用最近保存的可用快照替换当前的全局规则（应用内规则不变）。</p>
          <div className="actions">
            <button type="button" disabled={busy} onClick={() => setConfirmRollback(false)}>取消</button>
            <button type="button" disabled={busy} onClick={() => void rollback()}>确认恢复</button>
          </div>
        </div>
      )}
      <form onSubmit={preview}>
        <fieldset disabled={busy}>
          <legend>添加规则</legend>
          <label className="field">应用（留空表示所有应用）
            <input maxLength={255} value={app} placeholder="browser.service 或 com.android.chrome" onChange={(event) => { setApp(event.target.value); setCandidate(undefined); }} />
          </label>
          <label className="field">匹配方式
            <select value={kind} onChange={(event) => { setKind(event.target.value as typeof kind); setCandidate(undefined); }}>
              <option value="domain_exact">精确域名</option>
              <option value="domain">域名及子域</option>
              <option value="cidr">地址段</option>
            </select>
          </label>
          <label className="field">匹配值
            <input required maxLength={512} value={value} placeholder={kind === "cidr" ? "192.0.2.0/24" : "example.org"} onChange={(event) => { setValue(event.target.value); setCandidate(undefined); }} />
          </label>
          <label className="field">操作
            <select value={action} onChange={(event) => { setAction(event.target.value as typeof action); setCandidate(undefined); }}>
              <option value="reject">拒绝</option>
              <option value="direct">直连</option>
              <option value="exit">指定出口设备</option>
              <option value="policy">指定出口策略</option>
            </select>
          </label>
          {(action === "exit" || action === "policy") && (
            <label className="field">{action === "exit" ? "出口设备" : "出口策略"}
              <input required maxLength={128} value={destination} onChange={(event) => { setDestination(event.target.value); setCandidate(undefined); }} />
            </label>
          )}
          <button type="submit">预览新规则</button>
        </fieldset>
      </form>
      {candidate && (
        <div className="notice">
          <p>{candidate.scope === "app"
            ? `新应用规则 ${candidate.result.index} · ${candidate.result.app} · ${candidate.result.match} → ${candidate.result.outbound}`
            : `新规则 ${candidate.result.index} · ${candidate.result.match} → ${candidate.result.outbound}`}</p>
          {candidate.result.issues.length > 0 && <ul>{candidate.result.issues.map((issue, index) => <li key={index}>{issue.message}</li>)}</ul>}
          <button type="button" disabled={busy || !candidate.result.canApply} onClick={() => void apply()}>确认应用</button>
        </div>
      )}
      {status && <p className="service-address" role="status">{status}</p>}
      {warnings.length > 0 && <ul aria-label="应用规则提示">{warnings.map((warning) => <li key={warning}>{warning}</li>)}</ul>}
      {failure && <p className="notice" role="alert">{failure}</p>}
    </section>
  );
}
