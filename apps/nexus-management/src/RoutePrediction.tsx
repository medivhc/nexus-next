import { useState } from "react";
import type { FormEvent } from "react";
import { errorText, query } from "./api";

type Result = Awaited<ReturnType<typeof predict>>;
type Outcome = { target: string; app: string; result: Result } | null;
const layers = {
  hard: "第 1 层 · 系统硬约束",
  app_domain: "第 2 层 · 应用内规则",
  app_default: "第 3 层 · 整应用出口",
  global: "第 4 层 · 全局规则或兜底",
} as const;

function predict(target: string, app: string) {
  return query("route_preview", app ? { target, app } : { target });
}

function record(value: unknown): Record<string, unknown> | undefined {
  return value !== null && typeof value === "object" && !Array.isArray(value)
    ? value as Record<string, unknown> : undefined;
}

function outbound(value: unknown): string | undefined {
  if (value === "Direct") return "直连";
  if (value === "Reject") return "拒绝阻断";
  const entry = record(value);
  if (typeof entry?.Exit === "string") return `经出口设备 ${entry.Exit}`;
  if (typeof entry?.Policy === "string") return `按出口策略 ${entry.Policy}`;
  if (typeof entry?.Socks5 === "string") return `经 SOCKS5 上游 ${entry.Socks5}`;
  if (Array.isArray(entry?.Adaptive)) return "按实测自适应选路";
  return undefined;
}

function explain(value: unknown) {
  if (value === "BadInternalName") return { label: "内部名称不合法 · 拒绝阻断" };
  const entry = record(value);
  if (!entry) return null;
  const service = record(entry.Service);
  if (typeof service?.device === "string" && typeof service.service === "string") {
    return { label: `Nexus 内部服务 ${service.device}/${service.service}` };
  }
  for (const kind of ["AppDomain", "AppDefault", "Rule", "Unified", "Default"]) {
    const detail = record(entry[kind]);
    if (!detail) continue;
    return {
      label: outbound(record(detail.rule)?.outbound ?? detail.outbound) ?? "常驻程序未返回可识别的出口",
      index: typeof detail.index === "number" ? detail.index : undefined,
      captured: typeof detail.captured === "boolean" ? detail.captured : undefined,
    };
  }
  return null;
}

export function RoutePrediction() {
  const [target, setTarget] = useState("");
  const [app, setApp] = useState("");
  const [outcome, setOutcome] = useState<Outcome>(null);
  const [failure, setFailure] = useState("");
  const [busy, setBusy] = useState(false);

  function clear() {
    setOutcome(null);
    setFailure("");
  }

  async function handlePreview(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    clear();
    const probeTarget = target.trim();
    const probeApp = app.trim();
    if (!probeTarget) {
      setFailure("请输入域名或 IP 地址及端口。");
      return;
    }
    setBusy(true);
    try {
      const result = await predict(probeTarget, probeApp);
      setOutcome({ target: probeTarget, app: probeApp, result });
    } catch (error) {
      setFailure(errorText(error));
    } finally {
      setBusy(false);
    }
  }

  const decision = explain(outcome?.result.explanation);
  return <section className="panel rules-explain-panel" aria-label="预测匹配结果">
    <h2>预测匹配结果</h2>
    <p className="muted">只读查询当前规则，不建立连接。实际传输结果可在「实际连接」查看。</p>
    <form onSubmit={(event) => void handlePreview(event)} className="actions rule-form">
      <label className="field">目标
        <input required maxLength={512} placeholder="example.org:443" value={target} disabled={busy}
          onChange={(event) => { setTarget(event.target.value); clear(); }} />
      </label>
      <label className="field">指定应用（可选）
        <input maxLength={255} autoCapitalize="none" spellCheck={false} placeholder="com.android.chrome"
          value={app} disabled={busy} onChange={(event) => { setApp(event.target.value); clear(); }} />
      </label>
      <button type="submit" className="primary" disabled={busy}>{busy ? "正在预览…" : "预览"}</button>
    </form>
    <p className="muted">域名规则依赖 Nexus DNS；应用自行使用 DoH 或使用 IP 直连时，预测的域名命中不代表实际连接也会命中。</p>
    {failure && <p className="notice" role="alert">{failure}</p>}
    {outcome && <div role="status">
      <dl className="facts">
        <dt>预测目标</dt><dd className="mono">{outcome.target}{outcome.app ? ` · ${outcome.app}` : " · 未指定应用"}</dd>
        <dt>匹配层</dt><dd>{outcome.result.layer ? layers[outcome.result.layer] ?? "未知" : "常驻程序未报告匹配层"}</dd>
        {decision?.index != null && <><dt>命中规则</dt><dd>#{decision.index}</dd></>}
        <dt>路由动作</dt><dd>{decision?.label ?? "常驻程序未返回可识别的判定"}</dd>
        <dt>出口计费</dt><dd>此预测未测量出口是否计费</dd>
      </dl>
      {decision?.captured === false && <p className="notice">此应用未被本机接管：预测为规则内判定，当前实际流量不会按此应用规则转发。</p>}
      <details><summary>原始判定</summary><pre className="mono">{JSON.stringify(outcome.result.explanation, null, 2)}</pre></details>
    </div>}
  </section>;
}
