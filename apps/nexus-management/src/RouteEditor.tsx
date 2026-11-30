import { useEffect, useState } from "react";
import type { FormEvent } from "react";
import { errorText, query } from "./api";
import type { RouteRule, RuleDraft, RuleIssue, RulePreview } from "./api";

export function RouteEditor() {
  const [kind, setKind] = useState<RuleDraft["match_kind"]>("domain_exact");
  const [value, setValue] = useState("");
  const [action, setAction] = useState<RuleDraft["action"]["kind"]>("reject");
  const [destination, setDestination] = useState("");
  const [rules, setRules] = useState<RouteRule[]>();
  const [candidate, setCandidate] = useState<{ rule: RuleDraft; result: RulePreview }>();
  const [issues, setIssues] = useState<RuleIssue[]>();
  const [confirmRollback, setConfirmRollback] = useState(false);
  const [busy, setBusy] = useState(false);
  const [status, setStatus] = useState("");
  const [failure, setFailure] = useState("");

  useEffect(() => {
    let active = true;
    query("routes", {}).then(
      ({ rules }) => { if (active) setRules(rules); },
      (error: unknown) => { if (active) setFailure(errorText(error)); },
    );
    return () => { active = false; };
  }, []);

  async function perform(operation: () => Promise<void>) {
    setBusy(true);
    setStatus("");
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
    setIssues(undefined);
  }

  function preview(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const rule: RuleDraft = {
      match_kind: kind,
      value: value.trim(),
      action: action === "exit" || action === "policy" ? { kind: action, destination: destination.trim() } : { kind: action },
    };
    setCandidate(undefined);
    void perform(async () => setCandidate({ rule, result: await query("rule_preview", { rule }) }));
  }

  async function apply() {
    if (!candidate?.result.canApply) return;
    await perform(async () => {
      await query("rule_apply", { rule: candidate.rule, preview: candidate.result.preview });
      setCandidate(undefined);
      setStatus("已应用规则。可以恢复应用前的规则。");
      await refreshRules();
    });
  }

  async function rollback() {
    await perform(async () => {
      await query("rule_rollback", {});
      setCandidate(undefined);
      setConfirmRollback(false);
      setStatus("已恢复上一份可用规则。");
      await refreshRules();
    });
  }

  return (
    <section className="panel" aria-label="本机规则管理">
      <h2>本机规则</h2>
      {rules && (rules.length
        ? <ol className="rule-list">{rules.map((rule) => <li key={rule.index}>{rule.match} → {rule.outbound}</li>)}</ol>
        : <p className="muted">当前没有自定义规则。</p>)}
      <div className="actions">
        <button type="button" disabled={busy} onClick={() => void perform(async () => setIssues((await query("route_audit", {})).audit.issues))}>检查冲突</button>
        <button type="button" disabled={busy || confirmRollback} onClick={() => setConfirmRollback(true)}>恢复上一版</button>
      </div>
      {issues && (issues.length ? <ul>{issues.map((issue, index) => <li key={index}>{issue.message}</li>)}</ul> : <p role="status">未发现规则冲突。</p>)}
      {confirmRollback && (
        <div className="notice">
          <p>将用最近保存的可用快照替换当前规则。</p>
          <div className="actions">
            <button type="button" disabled={busy} onClick={() => setConfirmRollback(false)}>取消</button>
            <button type="button" disabled={busy} onClick={() => void rollback()}>确认恢复</button>
          </div>
        </div>
      )}
      <form onSubmit={preview}>
        <fieldset disabled={busy}>
          <legend>添加规则</legend>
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
          <p>新规则 {candidate.result.index} · {candidate.result.match} → {candidate.result.outbound}</p>
          {candidate.result.issues.length > 0 && <ul>{candidate.result.issues.map((issue, index) => <li key={index}>{issue.message}</li>)}</ul>}
          <button type="button" disabled={busy || !candidate.result.canApply} onClick={() => void apply()}>确认应用</button>
        </div>
      )}
      {status && <p className="service-address" role="status">{status}</p>}
      {failure && <p className="notice" role="alert">{failure}</p>}
    </section>
  );
}
