import { useState } from "react";
import type { FormEvent } from "react";
import { errorText, query } from "./api";
import type { RouteRule, RuleDraft, RuleIssue, RuleReplacePreview } from "./api";
import { Badge, ConfirmSurface } from "./shared/ui";

type Kind = RuleDraft["match_kind"];
type Action = RuleDraft["action"]["kind"];

/** 把列表里显示的规则还原成表单初值；界面不支持的动作（上游代理、自适应）不预填。 */
function initial(rule: RouteRule): { kind: Kind; value: string; action: Action; destination: string; supported: boolean } {
  const kind: Kind = rule.match.startsWith("exact:") ? "domain_exact" : rule.match.includes("/") ? "cidr" : "domain";
  const value = kind === "domain_exact" ? rule.match.slice("exact:".length) : rule.match;
  if (rule.outbound === "拒绝") return { kind, value, action: "reject", destination: "", supported: true };
  if (rule.outbound === "直连") return { kind, value, action: "direct", destination: "", supported: true };
  const exit = /^经 (.+) 出去$/.exec(rule.outbound);
  if (exit) return { kind, value, action: "exit", destination: exit[1], supported: true };
  const policy = /^按出口策略 (.+)$/.exec(rule.outbound);
  if (policy) return { kind, value, action: "policy", destination: policy[1], supported: true };
  return { kind, value, action: "reject", destination: "", supported: false };
}

function display(match: string) {
  return match.startsWith("exact:") ? match.slice("exact:".length) : match;
}

/**
 * R157：编辑本机第 N 条规则。先只读预览修改前后与冲突变化，确认后按预览原样替换；
 * 替换前常驻程序保存 LKG 快照，可用「恢复上一版」撤回。规则在别处被改过时预览失效，需重新预览。
 */
export function RuleEdit({ rule, onCancel, onDone }: {
  rule: RouteRule;
  onCancel: () => void;
  onDone: (message: string, issues: RuleIssue[] | undefined) => Promise<void>;
}) {
  const start = initial(rule);
  const [kind, setKind] = useState<Kind>(start.kind);
  const [value, setValue] = useState(start.value);
  const [action, setAction] = useState<Action>(start.action);
  const [destination, setDestination] = useState(start.destination);
  const [candidate, setCandidate] = useState<{ draft: RuleDraft; result: RuleReplacePreview }>();
  const [busy, setBusy] = useState(false);
  const [failure, setFailure] = useState("");
  const [stale, setStale] = useState(false);

  function draft(): RuleDraft {
    return {
      match_kind: kind,
      value: value.trim(),
      action: action === "exit" || action === "policy" ? { kind: action, destination: destination.trim() } : { kind: action },
    };
  }

  async function run(operation: () => Promise<void>) {
    setBusy(true);
    setFailure("");
    setStale(false);
    try {
      await operation();
    } catch (error) {
      const code = typeof error === "object" && error !== null && "code" in error ? (error as { code: unknown }).code : undefined;
      setStale(code === "preview_stale" || code === "invalid_state");
      setFailure(errorText(error));
    } finally {
      setBusy(false);
    }
  }

  function preview(event?: FormEvent<HTMLFormElement>) {
    event?.preventDefault();
    const next = draft();
    setCandidate(undefined);
    void run(async () => setCandidate({ draft: next, result: await query("rule_replace_preview", { index: rule.index, rule: next }) }));
  }

  function apply() {
    if (!candidate?.result.canApply) return;
    void run(async () => {
      const replaced = await query("rule_replace", { index: rule.index, rule: candidate.draft, preview: candidate.result.preview });
      await onDone(`已修改第 ${rule.index} 条规则。可以恢复修改前的规则。`, replaced?.audit?.issues);
    });
  }

  const changed = () => setCandidate(undefined);
  return (
    <ConfirmSurface tone="warn" title={`编辑第 ${rule.index} 条规则`}>
      <p className="mono">当前：{display(rule.match)} → {rule.outbound}</p>
      {!start.supported && <p className="notice">这条规则的动作（{rule.outbound}）不能在界面里编辑；保存会把它替换成下面选择的动作。</p>}
      <form onSubmit={preview} aria-label={`编辑第 ${rule.index} 条规则`}>
        <fieldset disabled={busy}>
          <label className="field">匹配方式
            <select value={kind} onChange={(e) => { setKind(e.target.value as Kind); changed(); }}>
              <option value="domain_exact">精确域名</option>
              <option value="domain">域名及子域</option>
              <option value="cidr">地址段</option>
            </select>
          </label>
          <label className="field">匹配值
            <input required maxLength={512} value={value} onChange={(e) => { setValue(e.target.value); changed(); }} />
          </label>
          <label className="field">操作
            <select value={action} onChange={(e) => { setAction(e.target.value as Action); changed(); }}>
              <option value="reject">拒绝</option>
              <option value="direct">直连</option>
              <option value="exit">指定出口设备</option>
              <option value="policy">指定出口策略</option>
            </select>
          </label>
          {(action === "exit" || action === "policy") && (
            <label className="field">{action === "exit" ? "出口设备" : "出口策略"}
              <input required maxLength={128} value={destination} onChange={(e) => { setDestination(e.target.value); changed(); }} />
            </label>
          )}
          <div className="actions">
            <button type="button" onClick={onCancel}>取消编辑</button>
            <button type="submit" className="primary">{busy && !candidate ? "正在预检…" : "预览修改"}</button>
          </div>
        </fieldset>
      </form>

      {candidate && (
        <div className="rule-diff" aria-label="修改前后差异">
          <table className="rule-table">
            <thead><tr><th></th><th>匹配</th><th>出口</th></tr></thead>
            <tbody>
              <tr><td>修改前 #{rule.index}</td><td className="mono">{display(candidate.result.before.match)}</td><td>{candidate.result.before.outbound}</td></tr>
              <tr><td>修改后 #{rule.index}</td><td className="mono">{display(candidate.result.match)}</td><td>{candidate.result.outbound}</td></tr>
            </tbody>
          </table>
          {candidate.result.issues.length > 0 && (
            <div className="confirm-issues" role="alert">
              <p>修改后的规则本身有冲突，不能保存：</p>
              <ul>{candidate.result.issues.map((issue, i) => <li key={i}>{issue.message}</li>)}</ul>
            </div>
          )}
          {candidate.result.introducedIssues.length > 0 && (
            <div className="confirm-issues">
              <p className="muted">修改后其他规则会出现 {candidate.result.introducedIssues.length} 项新冲突：</p>
              <ul>{candidate.result.introducedIssues.map((issue, i) => <li key={i}>{issue.message}</li>)}</ul>
            </div>
          )}
          {candidate.result.resolvedIssueCount > 0 && (
            <p className="confirm-delta"><Badge tone="teal">预计消除 {candidate.result.resolvedIssueCount} 项规则冲突</Badge></p>
          )}
          <p className="muted">替换前自动保存当前规则为 LKG 快照，可随时「恢复上一版」。</p>
          <div className="actions">
            <button type="button" disabled={busy} onClick={() => setCandidate(undefined)}>取消</button>
            <button type="button" className="primary" disabled={busy || !candidate.result.canApply} onClick={apply}>
              {busy ? "正在替换…" : "确认替换"}
            </button>
          </div>
        </div>
      )}
      {failure && (
        <p className="notice" role="alert">
          {failure}
          {stale && <> <button type="button" onClick={() => preview()}>重新预览</button></>}
        </p>
      )}
    </ConfirmSurface>
  );
}
