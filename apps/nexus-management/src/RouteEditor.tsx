import { useEffect, useState } from "react";
import type { FormEvent } from "react";
import { errorText, query } from "./api";
import type { AppRouteRule, AppRulePreview, RouteRule, RuleDraft, RuleIssue, RulePreview, RuleRemovePreview } from "./api";
import { observationTime } from "./shared/ServiceDiagnostics";
import { Badge, ConfirmSurface, LockIcon } from "./shared/ui";
import { RuleEdit } from "./RuleEdit";
import type { BadgeTone } from "./shared/ui";

type Candidate =
  | { scope: "global"; rule: RuleDraft; result: RulePreview }
  | { scope: "app"; app: string; rule: RuleDraft; result: AppRulePreview };

function describeMatchKind(matcher: string): { label: string; tone: BadgeTone } {
  if (matcher.startsWith("exact:")) return { label: "精确域名", tone: "primary" };
  if (matcher.includes("/")) return { label: "CIDR", tone: "transit" };
  return { label: "域名及子域", tone: "neutral" };
}

function describeOutbound(outbound: string): { label: string; tone: BadgeTone } {
  if (outbound === "拒绝") return { label: "Fail-Closed 阻断", tone: "danger" };
  if (outbound === "直连") return { label: "直连", tone: "teal" };
  if (outbound.startsWith("按出口策略")) return { label: "出口策略 · 硬约束", tone: "transit" };
  if (outbound.startsWith("经上游代理")) return { label: "上游代理", tone: "warn" };
  if (outbound.startsWith("按实测")) return { label: "自适应选路", tone: "primary" };
  if (outbound.startsWith("经 ")) return { label: "指定出口", tone: "primary" };
  return { label: "自定义动作", tone: "neutral" };
}

function describeIssueKind(issue: RuleIssue): { label: string; tone: BadgeTone } {
  switch (issue.kind) {
    case "duplicate":
      return { label: issue.shadowed_by ? `与 #${issue.shadowed_by} 重复` : "重复规则", tone: "warn" };
    case "shadowed":
      return { label: issue.shadowed_by ? `被 #${issue.shadowed_by} 遮蔽` : "被遮蔽不可达", tone: "warn" };
    case "invalid_upstream":
      return { label: "无效上游", tone: "danger" };
    case "overbroad":
      return { label: "超广前缀告警", tone: "danger" };
    default:
      return { label: "规则冲突", tone: "warn" };
  }
}

export function RouteEditor() {
  const [kind, setKind] = useState<RuleDraft["match_kind"]>("domain_exact");
  const [value, setValue] = useState("");
  const [app, setApp] = useState("");
  const [action, setAction] = useState<RuleDraft["action"]["kind"]>("reject");
  const [destination, setDestination] = useState("");
  const [rules, setRules] = useState<RouteRule[]>();
  const [defaultOutbound, setDefaultOutbound] = useState<string | null>(null);
  const [appRules, setAppRules] = useState<AppRouteRule[]>([]);
  const [candidate, setCandidate] = useState<Candidate>();
  const [removeCandidate, setRemoveCandidate] = useState<RuleRemovePreview>();
  // R157：正在编辑的规则（同一时间只编辑一条）。
  const [editing, setEditing] = useState<RouteRule>();
  const [issues, setIssues] = useState<RuleIssue[]>();
  const [confirmRollback, setConfirmRollback] = useState(false);
  const [overbroadConfirmed, setOverbroadConfirmed] = useState(false);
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
    query("route_default", {}).then(
      (result) => {
        if (active && result && typeof result.outbound === "string" && result.outbound.trim()) {
          setDefaultOutbound(result.outbound);
        }
      },
      () => {
        // Older mocks or transports without route_default fall back to the static default label.
      },
    );
    // 较旧的常驻程序没有应用内规则：列表只显示全局规则。
    query("app_routes", {}).then(
      ({ rules }) => { if (active) setAppRules(rules ?? []); },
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

  async function refreshRules(nextIssues?: RuleIssue[]) {
    const current = await query("routes", {});
    setRules(current.rules);
    // 较旧的常驻程序没有应用内规则。
    setAppRules(await query("app_routes", {}).then(({ rules }) => rules ?? [], () => []));
    setIssues(nextIssues);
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
    setOverbroadConfirmed(false);
    setRemoveCandidate(undefined);
    setConfirmRollback(false);
    void perform(async () => setCandidate(target
      ? { scope: "app", app: target, rule, result: await query("app_rule_preview", { app: target, rule }) }
      : { scope: "global", rule, result: await query("rule_preview", { rule }) }));
  }

  async function apply() {
    if (!candidate?.result.canApply) return;
    await perform(async () => {
      if (candidate.scope === "app") {
        const added = await query("app_rule_apply", { app: candidate.app, rule: candidate.rule, preview: candidate.result.preview });
        setCandidate(undefined);
        setRemoveCandidate(undefined);
        setStatus(`已加为应用规则第 ${added.index} 条。`);
        setWarnings(added.warnings);
        await refreshRules(undefined);
        return;
      }
      const applied = await query("rule_apply", { rule: candidate.rule, preview: candidate.result.preview });
      setCandidate(undefined);
      setRemoveCandidate(undefined);
      setStatus("已应用规则。可以恢复应用前的规则。");
      await refreshRules(applied?.audit?.issues);
    });
  }

  async function removeAppRule(rule: AppRouteRule) {
    setCandidate(undefined);
    setRemoveCandidate(undefined);
    setConfirmRollback(false);
    await perform(async () => {
      await query("app_rule_remove", { index: rule.index, expected: rule.label });
      setStatus(`已删除应用规则 ${rule.label}。`);
      await refreshRules(undefined);
    });
  }

  async function previewRemove(index: number) {
    setEditing(undefined);
    setCandidate(undefined);
    setConfirmRollback(false);
    setRemoveCandidate(undefined);
    await perform(async () => {
      setRemoveCandidate(await query("rule_remove_preview", { index }));
    });
  }

  async function confirmRemove() {
    if (!removeCandidate) return;
    await perform(async () => {
      const removed = await query("rule_remove", {
        index: removeCandidate.index,
        preview: removeCandidate.preview,
      });
      setRemoveCandidate(undefined);
      setStatus("已删除规则。可以恢复删除前的规则。");
      await refreshRules(removed?.audit?.issues);
    });
  }

  async function rollback() {
    await perform(async () => {
      await query("rule_rollback", {});
      setCandidate(undefined);
      setRemoveCandidate(undefined);
      setConfirmRollback(false);
      setEditing(undefined);
      setStatus("已恢复上一份可用规则。");
      await refreshRules(undefined);
    });
  }

  const issuesByRule = new Map<number, RuleIssue[]>();
  if (issues) {
    for (const issue of issues) {
      const bucket = issuesByRule.get(issue.rule_index) ?? [];
      bucket.push(issue);
      issuesByRule.set(issue.rule_index, bucket);
    }
  }

  return (
    <div className="route-stack">
      <section className="panel layer-card layer-locked" aria-label="系统内置硬约束">
        <div className="layer-header">
          <div className="layer-title">
            <span className="layer-tag">第 1 层</span>
            <LockIcon />
            <h3>.internal 与系统硬约束</h3>
          </div>
          <Badge tone="primary">锁定优先 · 不可覆盖</Badge>
        </div>
        <ul className="locked-rules">
          <li>
            <code className="mono">&lt;服务&gt;.&lt;设备&gt;.internal</code>
            <span className="muted">→ Nexus 私有服务直达（始终绕过公网代理）</span>
            <Badge tone="teal">内置直达</Badge>
          </li>
          <li>
            <code className="mono">非法 .internal 名称</code>
            <span className="muted">→ 严格阻断，不泄漏到公网 DNS</span>
            <Badge tone="danger">Fail-Closed</Badge>
          </li>
        </ul>
      </section>

      <section className="panel rule-editor" aria-label="本机规则管理">
        <div className="layer-header">
          <div className="layer-title">
            <span className="layer-tag">第 2 层</span>
            <h2>本机规则</h2>
            {rules && <Badge tone="neutral" mono>{rules.length} 条规则</Badge>}
            {issues !== undefined && (
              <Badge tone={issues.length === 0 ? "teal" : "warn"} mono>
                {issues.length === 0 ? "0 冲突" : `${issues.length} 项冲突`}
              </Badge>
            )}
          </div>
          <div className="actions inline-actions">
            <button
              type="button"
              disabled={busy}
              onClick={() => void perform(async () => setIssues((await query("route_audit", {})).audit.issues))}
            >
              检查冲突
            </button>
            <button
              type="button"
              disabled={busy || confirmRollback}
              onClick={() => {
                setRemoveCandidate(undefined);
                setEditing(undefined);
                setConfirmRollback(true);
              }}
            >
              恢复上一版
            </button>
          </div>
        </div>
        <p className="muted layer-hint">按自上而下顺序匹配，首条命中生效；新增、编辑或删除前均先只读预览并自动保存 LKG 快照。</p>

        {rules && (rules.length
          ? (
            <ol className="rule-list">
              {rules.map((rule) => {
                const matchMeta = describeMatchKind(rule.match);
                const outboundMeta = describeOutbound(rule.outbound);
                const rowIssues = issuesByRule.get(rule.index) ?? [];
                const isSelectedForRemove = removeCandidate?.index === rule.index;
                return (
                  <li
                    key={rule.index}
                    className={`rule-row${rowIssues.length > 0 ? " has-issue" : ""}${isSelectedForRemove ? " is-removing" : ""}`}
                  >
                    <div className="rule-row-main">
                      <span className="rule-index mono">#{rule.index}</span>
                      <div className="rule-row-body">
                        <div className="rule-row-badges">
                          <Badge tone={matchMeta.tone}>{matchMeta.label}</Badge>
                          <Badge tone={outboundMeta.tone}>{outboundMeta.label}</Badge>
                          <Badge tone={(rule.hitCount ?? 0) > 0 ? "teal" : "neutral"}>
                            {(rule.hitCount ?? 0) > 0
                              ? `命中 ${rule.hitCount} 次${rule.lastHitAt ? ` · ${observationTime(rule.lastHitAt)}` : ""}`
                              : "暂无命中"}
                          </Badge>
                          {rowIssues.map((issue, idx) => {
                            const issueMeta = describeIssueKind(issue);
                            return <Badge key={idx} tone={issueMeta.tone}>{issueMeta.label}</Badge>;
                          })}
                        </div>
                        <span className="rule-expression mono">{rule.match} → {rule.outbound}</span>
                      </div>
                      <button
                        type="button"
                        disabled={busy}
                        aria-label={`编辑第 ${rule.index} 条规则`}
                        onClick={() => {
                          setCandidate(undefined);
                          setRemoveCandidate(undefined);
                          setConfirmRollback(false);
                          setStatus("");
                          setEditing(rule);
                        }}
                      >
                        编辑
                      </button>
                      <button
                        type="button"
                        className="btn-danger-ghost"
                        disabled={busy}
                        aria-label={`删除第 ${rule.index} 条规则`}
                        onClick={() => void previewRemove(rule.index)}
                      >
                        删除
                      </button>
                    </div>
                    {rowIssues.length > 0 && (
                      <ul className="rule-row-issues">
                        {rowIssues.map((issue, idx) => <li key={idx}>{issue.message}</li>)}
                      </ul>
                    )}
                  </li>
                );
              })}
            </ol>
          )
          : <p className="muted empty-state">当前没有自定义规则。</p>)}

        {appRules.length > 0 && (
          <div aria-label="应用内规则">
            <h3>应用内规则</h3>
            <table className="rule-table" aria-label="规则列表">
              <thead><tr><th>#</th><th>应用</th><th>匹配</th><th>出口</th><th></th></tr></thead>
              <tbody>
                {appRules.map((rule) => <tr key={`a${rule.index}`}>
                  <td className="mono">应用 {rule.index}</td>
                  <td>{rule.app}{!rule.captured && <span className="muted">（未接管，暂不生效）</span>}</td>
                  <td className="mono">{rule.match}</td><td>{rule.outbound}{(rule.hitCount ?? 0) > 0 && <span className="muted">（命中 {rule.hitCount} 次）</span>}</td>
                  <td><button type="button" className="btn-danger-ghost" disabled={busy} aria-label={`删除应用规则 ${rule.label}`} onClick={() => void removeAppRule(rule)}>删除</button></td>
                </tr>)}
              </tbody>
            </table>
            <p className="metadata">优先级：内部服务与全局拒绝/出口策略 → 应用内规则 → 应用的整体出口 → 其余全局规则。</p>
          </div>
        )}

        {issues && (issues.length
          ? (
            <div className="audit-summary" role="status">
              <p className="audit-summary-title">共发现 {issues.length} 项规则冲突（已高亮对应规则行）：</p>
              <ul>{issues.map((issue, index) => <li key={index}>{issue.message}</li>)}</ul>
            </div>
          )
          : <p className="audit-clean" role="status">未发现规则冲突。</p>)}

        {editing && (
          <RuleEdit
            key={`${editing.index}:${editing.match}:${editing.outbound}`}
            rule={editing}
            onCancel={() => setEditing(undefined)}
            onDone={async (message, nextIssues) => {
              setEditing(undefined);
              setStatus(message);
              await refreshRules(nextIssues);
            }}
          />
        )}

        {removeCandidate && (
          <ConfirmSurface tone="danger" title="确认删除本机规则">
            <p className="confirm-rule mono">
              第 {removeCandidate.index} 条 · {removeCandidate.match} → {removeCandidate.outbound}
            </p>
            <p className="muted">
              删除后剩余 {removeCandidate.remainingCount} 条自定义规则；应用前将自动保存当前规则为 LKG 快照，可随时恢复上一版。
            </p>
            {removeCandidate.resolvedIssueCount > 0 && (
              <p className="confirm-delta">
                <Badge tone="teal">预计消除 {removeCandidate.resolvedIssueCount} 项规则冲突</Badge>
              </p>
            )}
            {removeCandidate.remainingIssues.length > 0 && (
              <div className="confirm-issues">
                <p className="muted">删除后仍存在 {removeCandidate.remainingIssues.length} 项冲突：</p>
                <ul>
                  {removeCandidate.remainingIssues.map((issue, idx) => <li key={idx}>{issue.message}</li>)}
                </ul>
              </div>
            )}
            <div className="actions">
              <button type="button" disabled={busy} onClick={() => setRemoveCandidate(undefined)}>取消删除</button>
              <button type="button" className="danger" disabled={busy} onClick={() => void confirmRemove()}>确认删除</button>
            </div>
          </ConfirmSurface>
        )}

        {confirmRollback && (
          <ConfirmSurface tone="warn" title="恢复上一版 LKG 快照">
            <p>将用最近保存的可用快照替换当前规则（全局规则与应用内规则一起恢复）。</p>
            <div className="actions">
              <button type="button" disabled={busy} onClick={() => setConfirmRollback(false)}>取消</button>
              <button type="button" className="primary" disabled={busy} onClick={() => void rollback()}>确认恢复</button>
            </div>
          </ConfirmSurface>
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
            <button type="submit" className="primary" disabled={busy}>{busy ? "正在预检规则…" : "预览新规则"}</button>
          </fieldset>
        </form>

        {candidate && (() => {
          const previewMatchMeta = describeMatchKind(candidate.result.match);
          const previewOutboundMeta = describeOutbound(candidate.result.outbound);
          const hasOverbroad = candidate.result.issues.some((i) => i.kind === "overbroad");
          const displayMatch = candidate.result.match.startsWith("exact:")
            ? candidate.result.match.slice("exact:".length)
            : candidate.result.match;
          return (
            <ConfirmSurface tone={candidate.result.canApply && !hasOverbroad ? "warn" : "danger"} title="新增规则只读预览">
              <div className="rule-row-badges">
                <Badge tone={previewMatchMeta.tone}>{previewMatchMeta.label}</Badge>
                <Badge tone={previewOutboundMeta.tone}>{previewOutboundMeta.label}</Badge>
                {hasOverbroad && <Badge tone="danger">高风险 · 超广前缀</Badge>}
              </div>
              <p className="mono">{candidate.scope === "app"
                ? `新应用规则 #${candidate.result.index} · ${candidate.result.app} · ${displayMatch} → ${candidate.result.outbound}`
                : `新规则 #${candidate.result.index} · ${displayMatch} → ${candidate.result.outbound}`}</p>
              {candidate.result.issues.length > 0 && (
                <ul>{candidate.result.issues.map((issue, index) => <li key={index}>{issue.message}</li>)}</ul>
              )}
              {hasOverbroad && (
                <label className="field">
                  <input
                    type="checkbox"
                    checked={overbroadConfirmed}
                    onChange={(e) => setOverbroadConfirmed(e.target.checked)}
                  />
                  我已确认该超广前缀规则的影响范围，仍要应用
                </label>
              )}
              <div className="actions">
                <button type="button" disabled={busy} onClick={() => setCandidate(undefined)}>取消</button>
                <button
                  type="button"
                  className="primary"
                  disabled={busy || !candidate.result.canApply || (hasOverbroad && !overbroadConfirmed)}
                  onClick={() => void apply()}
                >
                  {busy ? "正在应用…" : "确认应用"}
                </button>
              </div>
            </ConfirmSurface>
          );
        })()}

        {status && <p className="service-address" role="status">{status}</p>}
        {warnings.length > 0 && <ul aria-label="应用规则提示">{warnings.map((warning) => <li key={warning}>{warning}</li>)}</ul>}
        {failure && <p className="notice" role="alert">{failure}</p>}
      </section>

      <section className="panel layer-card layer-subtle" aria-label="按应用分流说明">
        <div className="layer-header">
          <div className="layer-title">
            <span className="layer-tag">第 3 层</span>
            <h3>按应用分流与受管策略</h3>
          </div>
          <Badge tone="neutral">跨节点管理 / Android VPN</Badge>
        </div>
        <p className="muted">
          应用的整体出口（<code>app_routes</code>）属于目标节点策略，请在「跨节点管理」中预检下发，或在 Android 客户端 VPN 模式中配置；某个应用访问某些域名时的例外，用上面“应用”一栏加为应用内规则。
        </p>
      </section>

      <section className="panel layer-card layer-fallback" aria-label="全局兜底出站">
        <div className="layer-header">
          <div className="layer-title">
            <span className="layer-tag">第 4 层</span>
            <h3>全局兜底出站</h3>
          </div>
          <Badge tone={defaultOutbound && defaultOutbound !== "直连" ? "warn" : "teal"}>
            {defaultOutbound ? `当前：${defaultOutbound}` : "默认直连 (Direct)"}
          </Badge>
        </div>
        <p className="muted">
          未命中以上规则的公网流量将按此默认出站转发；若已启用本地代理订阅引擎，故障时保持 fail-closed，不静默降级直连。
        </p>
      </section>
    </div>
  );
}
