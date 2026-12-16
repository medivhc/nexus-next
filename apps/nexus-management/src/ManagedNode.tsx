import { Fragment, useEffect, useState } from "react";
import type { FormEvent } from "react";
import { errorText, query } from "./api";
import type { Device } from "./api";
import type {
  AppSelector, EventLevel, FlowPage, ManagedCapabilities, ManagedEvents, ManagedServiceHealth, ManagedState,
  ManagementScope, PolicyField, PolicyOperation, PolicyPreview, PolicySnapshot, RouteAction, StateView,
  PolicyStatus,
} from "./managed-types";
import { milliseconds, observationTime, pathKind, ServiceDiagnostics } from "./shared/ServiceDiagnostics";
import { Response, useRequest } from "./shared/request";

const views: { id: StateView; label: string }[] = [
  { id: "summary", label: "设备状态" },
  { id: "network", label: "网络接口" },
  { id: "applications", label: "应用" },
  { id: "flows", label: "观测连接" },
  { id: "peers", label: "对等节点" },
  { id: "traffic", label: "流量" },
  { id: "services", label: "服务样本" },
  { id: "exits", label: "出口策略" },
];

const scopes: { id: ManagementScope; label: string }[] = [
  { id: "read_state", label: "读取设备状态" },
  { id: "read_diagnostics", label: "读取诊断与日志" },
  { id: "probe", label: "发起服务探测" },
  { id: "read_policy", label: "读取联网策略" },
  { id: "write_policy", label: "发布联网策略" },
];

const readiness = { ready: "已就绪", unsupported: "不支持", prerequisite_missing: "接管条件未满足", permission_required: "需要本机授权" };
const captureScopes: Record<string, string> = {
  vpn_captured_apps: "全量接管（按应用归因）",
  vpn_full_capture: "全量接管（未开按应用归因；按应用规则需先配置受管应用并重建 VPN）",
  fake_ip: "仅 fake-ip 网段（流量未全量接管）",
  none: "未接管",
  isolated_service_network_namespace: "隔离服务网络命名空间",
};
const statuses = { queued: "等待目标上线", awaiting_local_confirmation: "等待目标本机确认", applied: "已生效", rejected: "目标拒绝应用" };
const levels: Record<EventLevel, string> = { info: "信息", warning: "警告", error: "错误" };
const platformNames = { linux: "Linux", android: "Android", other: "其他" };
const transportTypes: Record<string, string> = { wifi: "Wi-Fi", cellular: "蜂窝", ethernet: "有线", other: "其他" };
const policyFields: Record<PolicyField, string> = {
  domain_route: "域名路由", cidr_route: "CIDR 路由", dns_rules: "DNS 规则", exit_policies: "出口约束", application_routes: "应用分流", app_domain_routes: "应用内按域名分流",
};
const routeActions: Record<RouteAction, string> = {
  direct: "直连", reject: "拒绝", exit: "Nexus 出口", socks5: "SOCKS5 上游", policy: "出口策略", adaptive: "自适应选路",
};
const yesNo = (value: boolean | null) => value == null ? "未知" : value ? "是" : "否";
const bytes = (value: number | null) => value == null ? "未记录" : `${new Intl.NumberFormat("zh-CN").format(value)} 字节`;

function appName(selector: AppSelector) {
  return "android_package" in selector ? selector.android_package : selector.linux_service;
}

export function ManagedNode({ device, devices }: { device: Device; devices: Device[] }) {
  const target = device.isSelf ? "." : device.id;
  const [view, setView] = useState<StateView>("summary");
  const [refresh, setRefresh] = useState(0);
  const capabilities = useRequest(() => query("managed_capabilities", { device: target }), [target, refresh]);
  const observed = useRequest(() => query("managed_state", { device: target, view, limit: 50 }), [target, view, refresh]);
  const advertised = capabilities.value?.capabilities;
  const [lastObservedAt, setLastObservedAt] = useState<number>();
  useEffect(() => {
    const sample = observed.value?.state;
    if (!sample) return;
    const at = "summary" in sample ? sample.summary.info.now : Object.values(sample)[0]?.observed_at;
    if (at != null) setLastObservedAt((previous) => Math.max(previous ?? at, at));
  }, [observed.value]);
  const unreachable = observed.errorCode === "unreachable" || capabilities.errorCode === "unreachable";
  const online = !unreachable && (observed.value != null || device.online);
  return (
    <div className="detail-layout">
      <section className="panel" aria-label="目标与能力">
        <div className="managed-heading">
          <h2>{device.name}</h2>
          <button type="button" onClick={() => setRefresh((n) => n + 1)}>刷新状态</button>
        </div>
        <p className={online ? "online" : "muted"}>
          {unreachable ? "目标暂不可达" : online ? "在线" : "上次读取时离线"}
          {device.isSelf ? " · 本机" : ` · 节点 RPC 往返 ${milliseconds(device.rttMs)}`}
        </p>
        {!online && (lastObservedAt ?? device.observedAt) != null &&
          <p className="metadata">最近目标采样 {observationTime(lastObservedAt ?? device.observedAt)}</p>}
        <Response state={capabilities}>{({ capabilities: caps }) => <Capabilities capabilities={caps} />}</Response>
      </section>
      <section className="panel" aria-label="远程诊断">
        <h2>远程诊断</h2>
        <div className="actions filter-bar">
          {views.map((item) => (
            <button key={item.id} type="button" aria-pressed={view === item.id} onClick={() => setView(item.id)}>
              {item.label}
            </button>
          ))}
        </div>
        <Response state={observed}>{({ state }) => "flows" in state
          ? <FlowPanel device={target} initial={state.flows} />
          : <Observations value={state} />}</Response>
      </section>
      <Diagnostics device={target} displayName={device.name} capabilities={advertised} />
      <PolicyPanel device={target} capabilities={advertised} />
      {device.isSelf && advertised?.platform === "android" && <LocalConfirmation />}
      {device.isSelf && <GrantPanel devices={devices.filter((item) => !item.isSelf)} />}
    </div>
  );
}

function Capabilities({ capabilities: caps }: { capabilities: ManagedCapabilities }) {
  const app = caps.app_routing;
  const granted = scopes.filter(({ id }) => caps.scopes.includes(id)).map(({ label }) => label);
  return <dl className="facts">
    <dt>平台</dt><dd>{platformNames[caps.platform]}</dd>
    <dt>生效版本</dt><dd>{caps.active_revision}</dd>
    <dt>已授权操作</dt><dd>{granted.join("、") || "无"}</dd>
    <dt>规则类型</dt><dd>{caps.policy_fields.map((field) => policyFields[field]).join("、") || "未提供"}</dd>
    <dt>路由动作</dt><dd>{caps.route_actions.map((action) => routeActions[action]).join("、") || "未提供"}</dd>
    <dt>应用分流</dt><dd>{readiness[app.readiness]}</dd>
    <dt>接管范围</dt><dd>{captureScopes[app.capture_scope] || app.capture_scope || "未知"}</dd>
    <dt>应用标识</dt><dd>{app.selectors.map((kind) => kind === "android_package" ? "Android 包名" : "Linux 受管服务").join("、") || "未提供"}</dd>
    <dt>应用转发协议</dt><dd>{[app.tcp ? "TCP" : "", app.udp ? "UDP" : ""].filter(Boolean).join(" / ") || "未提供"}</dd>
  </dl>;
}

function Observations({ value }: { value: ManagedState }) {
  if ("summary" in value) {
    const { info, active_revision, vpn_active } = value.summary;
    return <dl className="facts">
      <dt>Nexus 版本</dt><dd>{info.version}</dd>
      <dt>启动时间</dt><dd>{observationTime(info.started_at)}</dd>
      <dt>目标采样时间</dt><dd>{observationTime(info.now)}</dd>
      <dt>VPN 状态</dt><dd>{vpn_active == null ? "未报告" : vpn_active ? "已接管" : "未启用"}</dd>
      <dt>实际生效版本</dt><dd>{active_revision}</dd>
    </dl>;
  }
  if ("network" in value) return <Samples at={value.network.observed_at} empty={!value.network.links.length}>
    {value.network.links.map((link) => <li key={link.name}>
      <strong>{link.name}</strong> · {transportTypes[link.transport ?? ""] ?? "类型未知"}
      <span className="muted">计费 {yesNo(link.metered)} · 已验证 {yesNo(link.validated)} · 正在使用 {yesNo(link.active)}</span>
    </li>)}
  </Samples>;
  if ("applications" in value) return <Samples at={value.applications.observed_at} empty={!value.applications.apps.length}>
    {value.applications.apps.map((app) => <li key={appName(app.selector)}>
      <strong>{appName(app.selector)}</strong>{app.visible_or_managed && <> · 可见或受管</>}
      <span className="muted">最近观测到联网 {observationTime(app.last_flow_at)}</span>
      <span className="muted">系统进程状态未提供</span>
    </li>)}
  </Samples>;
  if ("flows" in value) return <Samples at={value.flows.observed_at} empty={!value.flows.flows.length}>
    {value.flows.flows.map((flow) => <li key={flow.flow_id}>
      <strong>{flow.target ?? "目标未知"}</strong> · {flow.protocol.toUpperCase()} · {flow.outcome}
      <span className="muted">{flow.app_id ?? "应用归属未知"} · 出口 {flow.exit_device ?? flow.decision} · {pathKind(flow.path_kind)}</span>
      <span className="muted">策略 {flow.policy_version} · 规则 {flow.matched_rule_id ?? "未命中"} · {observationTime(flow.observed_at)}</span>
      {flow.error_code && <span className="muted">失败原因 {flow.error_code}</span>}
    </li>)}
  </Samples>;
  if ("peers" in value) return <Samples at={value.peers.observed_at} empty={!value.peers.peers.length}>
    {value.peers.peers.map((peer) => <li key={peer.name}>
      <strong>{peer.name}</strong> · {pathKind(peer.path)}
      <span className="muted">路径 RTT {milliseconds(peer.transport_rtt_ms)}</span>
      {peer.paths?.map((path, index) => <span key={`${path.path}-${index}`} className="muted">
        {pathKind(path.path)}{path.selected ? " · 当前选用" : ""} · RTT {milliseconds(path.transport_rtt_ms)} · 丢包 {path.lost_packets}
      </span>)}
    </li>)}
  </Samples>;
  if ("services" in value) return <Samples at={value.services.observed_at} empty={!value.services.services.length}>
    {value.services.services.map((sample) => <li key={sample.service}>
      <strong>{sample.service}</strong> · {sample.protocol ?? "协议未知"} · {sample.state}
      <span className="muted">建连 {milliseconds(sample.connect_ms)} · HTTP 首字节 {milliseconds(sample.ttfb_ms)} · {observationTime(sample.observed_at)}</span>
      {sample.error && <span className="muted">{sample.error}</span>}
    </li>)}
  </Samples>;
  if ("exits" in value) return <>
    <p className="muted">本机提供出口 {yesNo(value.exits.local_enabled)}</p>
    <Samples at={value.exits.observed_at} empty={!value.exits.tags.length && !value.exits.policies.length}>
      {value.exits.tags.map((tag) => <li key={`tag-${tag.device}`}>
        <strong>{tag.device}</strong> · {tag.region ?? "地域未知"} · 稳定出口 {yesNo(tag.stable)}
      </li>)}
      {value.exits.policies.map((policy) => <li key={`policy-${policy.name}`}>
        <strong>{policy.name}</strong> · {policy.decision?.device ?? "无可用出口"}
        {policy.decision && <span className="muted">{policy.decision.reason}</span>}
      </li>)}
    </Samples>
  </>;
  return <Samples at={value.traffic.observed_at} empty={!value.traffic.counters.length}>
    {value.traffic.counters.map((counter, index) => <li key={`${counter.scope}-${index}`}>
      <strong>{counter.scope}</strong> · 发送 {bytes(counter.sent_bytes)} · 接收 {bytes(counter.received_bytes)}
      <span className="muted">累计起点 {observationTime(counter.started_at)}</span>
      {counter.sample_interval_ms != null && <span className="muted">
        最近 {counter.sample_interval_ms} ms 内 · 发送 {bytes(counter.sent_bytes_per_sec)}/秒 · 接收 {bytes(counter.received_bytes_per_sec)}/秒
      </span>}
    </li>)}
  </Samples>;
}

function Samples({ at, empty, children }: { at: number; empty: boolean; children: React.ReactNode }) {
  return <>
    <p className="metadata managed-observation">目标采样时间 {observationTime(at)}</p>
    {empty ? <p className="muted">暂无观测样本。</p> : <ul className="managed-samples">{children}</ul>}
  </>;
}

function FlowPanel({ device, initial }: { device: string; initial: FlowPage }) {
  const [page, setPage] = useState(initial);
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState("");
  return <>
    <button type="button" disabled={busy} onClick={async () => {
      setBusy(true);
      setNotice("");
      try {
        const { state } = await query("managed_state", { device, view: "flows", limit: 50, cursor: page.next_cursor });
        if (!("flows" in state)) return;
        const next = state.flows;
        setPage(next.gap ? next : { ...next, flows: [...next.flows.slice().reverse(), ...page.flows].slice(0, 100) });
        if (next.gap) setNotice("部分旧连接记录已不可读取，已刷新为目标当前记录。");
        else if (!next.flows.length) setNotice("暂无新连接。");
      } catch (error) {
        setNotice(errorText(error));
      } finally {
        setBusy(false);
      }
    }}>读取新连接</button>
    {notice && <p className="muted" role="status">{notice}</p>}
    <Observations value={{ flows: page }} />
  </>;
}

function Diagnostics({ device, displayName, capabilities }: { device: string; displayName: string; capabilities?: ManagedCapabilities }) {
  const [mode, setMode] = useState<"logs" | "probe">("logs");
  return <section className="panel" aria-label="日志与服务探测">
    <h2>日志与服务探测</h2>
    <div className="actions filter-bar">
      <button type="button" aria-pressed={mode === "logs"} onClick={() => setMode("logs")}>日志</button>
      <button type="button" aria-pressed={mode === "probe"} onClick={() => setMode("probe")}>主动探测</button>
    </div>
    {mode === "logs" ? <LogPanel device={device} /> : <ProbePanel device={device} displayName={displayName} disabled={capabilities?.scopes.includes("probe") === false} />}
  </section>;
}

function LogPanel({ device }: { device: string }) {
  const [level, setLevel] = useState<EventLevel | "">("");
  const [filter, setFilter] = useState("");
  const [after, setAfter] = useState("");
  const [before, setBefore] = useState("");
  const [result, setResult] = useState<ManagedEvents>();
  const [failure, setFailure] = useState("");
  const [busy, setBusy] = useState(false);
  const [followCursor, setFollowCursor] = useState<string>();
  const following = followCursor !== undefined;
  const since = after ? Date.parse(after) : undefined;
  const until = before ? Date.parse(before) : undefined;

  useEffect(() => {
    if (followCursor === undefined) return;
    let cursor = followCursor;
    let stopped = false;
    let timer: number;
    async function follow() {
      try {
        const { events } = await query("managed_events", {
          device, level: level || undefined, module: filter.trim() || undefined, limit: 50, cursor, since, until,
        });
        if (stopped) return;
        cursor = events.next_cursor;
        setResult((previous) => mergeEvents(previous, events));
        timer = window.setTimeout(follow, 3000);
      } catch (error) {
        if (stopped) return;
        setFailure(errorText(error));
        setFollowCursor(undefined);
      }
    }
    timer = window.setTimeout(follow, 3000);
    return () => {
      stopped = true;
      window.clearTimeout(timer);
    };
  }, [device, filter, followCursor, level, since, until]);

  async function fetchPage(next: boolean) {
    setBusy(true);
    setFailure("");
    try {
      const { events } = await query("managed_events", {
        device, level: level || undefined, module: filter.trim() || undefined, limit: 50, since, until,
        cursor: next ? result?.next_cursor : undefined,
      });
      setResult((previous) => next ? mergeEvents(previous, events) : events);
    } catch (error) {
      setFailure(errorText(error));
    } finally {
      setBusy(false);
    }
  }
  return <>
    <div className="actions">
      <label className="field">级别<select value={level} disabled={busy || following} onChange={(event) => { setLevel(event.target.value as EventLevel | ""); setResult(undefined); }}>
        <option value="">全部</option><option value="info">信息</option><option value="warning">警告</option><option value="error">错误</option>
      </select></label>
      <label className="field">模块<input value={filter} disabled={busy || following} onChange={(event) => { setFilter(event.target.value); setResult(undefined); }} /></label>
      <label className="field">开始时间<input type="datetime-local" value={after} disabled={busy || following}
        onChange={(event) => { setAfter(event.target.value); setResult(undefined); }} /></label>
      <label className="field">结束时间<input type="datetime-local" value={before} disabled={busy || following}
        onChange={(event) => { setBefore(event.target.value); setResult(undefined); }} /></label>
      <button type="button" disabled={busy || following} onClick={() => void fetchPage(false)}>读取日志</button>
      <button type="button" disabled={busy || following || !result} onClick={() => void fetchPage(true)}>读取后续事件</button>
      <button type="button" disabled={busy || !result} onClick={() => {
        setFailure("");
        setFollowCursor(following ? undefined : result?.next_cursor);
      }}>{following ? "停止跟随日志" : "跟随日志"}</button>
    </div>
    {failure && <p role="alert" className="notice">{failure}</p>}
    {result?.gap && <p className="notice" role="status">事件记录有缺口，已显示仍可读取的记录。</p>}
    {result && (result.items.length ? <ul className="managed-samples">
      {result.items.map((event) => <li key={event.sequence}>
        <strong>{levels[event.level]} · {event.module}</strong> · {event.kind}
        <span className="muted">{observationTime(event.observed_at)}{event.active_revision != null && <> · 生效版本 {event.active_revision}</>}</span>
        {event.operation_id && <code>{event.operation_id}</code>}
      </li>)}
    </ul> : <p className="muted">没有符合条件的事件。</p>)}
  </>;
}

function mergeEvents(previous: ManagedEvents | undefined, page: ManagedEvents): ManagedEvents {
  if (!previous || page.gap) return page;
  return { ...page, gap: previous.gap, items: [...previous.items, ...page.items].slice(-100) };
}

function ProbePanel({ device, displayName, disabled }: { device: string; displayName: string; disabled: boolean }) {
  const [service, setService] = useState("");
  const [result, setResult] = useState<ManagedServiceHealth>();
  const [failure, setFailure] = useState("");
  const [busy, setBusy] = useState(false);
  async function probe(event: FormEvent) {
    event.preventDefault();
    setBusy(true);
    setResult(undefined);
    setFailure("");
    try {
      setResult((await query("managed_probe", { device, service: service.trim() })).probe);
    } catch (error) {
      setFailure(errorText(error));
    } finally {
      setBusy(false);
    }
  }
  return <>
    <form className="actions" onSubmit={probe}>
      <label className="field">目标设备上的已发布服务
        <input required value={service} disabled={busy || disabled} onChange={(event) => setService(event.target.value)} />
      </label>
      <button type="submit" disabled={busy || disabled}>{busy ? "探测中…" : "从目标发起探测"}</button>
    </form>
    {disabled && <p className="muted">目标尚未授予探测权限。</p>}
    {failure && <p className="notice" role="alert">{failure}</p>}
    {result && <ServiceDiagnostics data={{
      device: displayName, service: result.service, protocol: result.protocol ?? undefined,
      health: {
        probeType: result.probe_type, reachable: result.reachable,
        connectMs: result.connect_ms, ttfbMs: result.ttfb_ms, totalMs: result.total_ms,
        observedAt: result.observed_at, state: result.state, error: result.error, source: result.source,
      },
    }} />}
  </>;
}

function PolicyPanel({ device, capabilities }: { device: string; capabilities?: ManagedCapabilities }) {
  const [reload, setReload] = useState(0);
  const policy = useRequest(() => query("managed_policy", { device, previous: false }), [device, reload]);
  const active = policy.value?.policy;
  const [draft, setDraft] = useState<{ text: string; baseline: number }>();
  const [preview, setPreview] = useState<PolicyPreview>();
  const [operation, setOperation] = useState<PolicyOperation>();
  const [queue, setQueue] = useState(false);
  const [failure, setFailure] = useState("");
  const [busy, setBusy] = useState(false);
  const canWrite = capabilities?.scopes.includes("write_policy") ?? true;
  const stale = draft != null && active != null && draft.baseline !== active.active_revision;
  const knownVersion = operation?.status === "applied" ? operation.active_revision : active?.active_revision;

  function loadDraft(text: string, baseline: number) {
    setDraft({ text, baseline });
    setPreview(undefined);
    setFailure("");
  }

  async function perform(action: () => Promise<void>) {
    setBusy(true);
    setFailure("");
    try {
      await action();
    } catch (error) {
      setFailure(errorText(error));
    } finally {
      setBusy(false);
    }
  }

  function updateOperation(next: PolicyOperation) {
    setOperation(next);
    if (next.status === "applied") {
      setDraft(undefined);
      setReload((n) => n + 1);
    }
  }

  return <section className="panel" aria-label="远程联网策略">
    <div className="managed-heading">
      <h2>联网策略</h2>
      <button type="button" disabled={busy} onClick={() => setReload((n) => n + 1)}>读取当前策略</button>
    </div>
    <Response state={policy}>{({ policy: snapshot }) => <>
      <p>实际生效版本 <strong>{knownVersion ?? snapshot.active_revision}</strong></p>
      {canWrite && <div className="actions">
        <button type="button" disabled={busy} onClick={() => loadDraft(JSON.stringify(snapshot.config, null, 2), snapshot.active_revision)}>
          编辑当前配置
        </button>
        <button type="button" disabled={busy} onClick={() => void perform(async () => {
          const { policy: previous } = await query("managed_policy", { device, previous: true });
          loadDraft(JSON.stringify(previous.config, null, 2), snapshot.active_revision);
        })}>读取上一版用于回滚</button>
      </div>}
      {!canWrite && <p className="muted">目标尚未授予发布权限。</p>}
    </>}</Response>
    {draft && <div className="managed-policy-editor">
      {capabilities?.app_routing.selectors.length ? <AppRuleEditor device={device} text={draft.text}
        crossRules={capabilities.policy_fields.includes("app_domain_routes")}
        disabled={busy || stale || !canWrite} onChange={(text) => loadDraft(text, draft.baseline)} /> : null}
      <label className="field">候选策略 JSON
        <textarea rows={10} spellCheck={false} value={draft.text} disabled={busy}
          onChange={(event) => loadDraft(event.target.value, draft.baseline)} />
      </label>
      <p className="metadata">候选配置基于版本 {draft.baseline}</p>
      {stale && <p className="notice" role="alert">实际生效版本已更新。请重新读取当前配置后再预检。</p>}
      <div className="actions">
        <button type="button" disabled={busy || stale || !canWrite} onClick={() => void perform(async () => {
          setPreview(undefined);
          setPreview((await query("managed_preview", { device, expected_revision: draft.baseline, candidate: draft.text })).preview);
        })}>在目标预检</button>
      </div>
      {preview && <div className="managed-preview" aria-label="策略预检结果">
        <dl className="facts">
          <dt>计划</dt><dd>{preview.activation === "vpn_rebuild" ? "重建 VPN，需目标本机确认" : "热更新"}</dd>
          <dt>既有会话</dt><dd>{preview.closes_disallowed_flows ? "关闭不再符合规则的会话" : "沿用当前路径"}</dd>
          <dt>预检有效期</dt><dd>{observationTime(preview.expires_at)}</dd>
        </dl>
        {preview.warnings.length > 0 && <ul>{preview.warnings.map((warning) => <li key={warning}>{warning}</li>)}</ul>}
        <div className="actions">
          <label><input type="checkbox" checked={queue} disabled={busy} onChange={(event) => setQueue(event.target.checked)} />目标离线时保留待下发版本</label>
          <button type="button" className="primary" disabled={busy || stale || !canWrite} onClick={() => void perform(async () => {
            updateOperation((await query("managed_apply", { device, candidate: draft.text, preview, queue })).operation);
            setPreview(undefined);
          })}>确认发布</button>
        </div>
      </div>}
    </div>}
    {operation && <div className="managed-operation" aria-label="发布回执">
      <p className={operation.status === "rejected" ? "notice" : "service-address"} role="status">
        {statuses[operation.status]}{operation.status === "applied" && <> · 实际生效版本 {operation.active_revision}</>}
      </p>
      <code>{operation.operation_id}</code>
      {operation.error && <p className="notice" role="alert">{operation.error.message}</p>}
      {operation.status !== "applied" && operation.status !== "rejected" && (
        <div className="actions">
          <button type="button" disabled={busy} onClick={() => void perform(async () => {
            updateOperation((await query("managed_operation", { device, operation_id: operation.operation_id })).operation);
          })}>检查发布结果</button>
        </div>
      )}
    </div>}
    {failure && <p className="notice" role="alert">{failure}</p>}
  </section>;
}

function AppRuleEditor({ device, text, crossRules, disabled, onChange }: {
  device: string; text: string; crossRules: boolean; disabled: boolean; onChange: (text: string) => void;
}) {
  const [scope, setScope] = useState("");
  const [exitDevice, setExitDevice] = useState("");
  const apps = useRequest(() => query("managed_state", { device, view: "applications", limit: 50 }), [device]);
  const state = apps.value?.state;
  const observed = state && "applications" in state ? state.applications.apps : [];
  const [selected, setSelected] = useState("");
  const [outbound, setOutbound] = useState("direct");
  // R177：出口设备从网络里的设备里选（与本机「应用分流」、Android 一致），在线在前。
  const roster = useRequest(() => query("devices", {}), []);
  const peers = [...(roster.value?.devices ?? [])].filter((d) => d.name !== device)
    .sort((a, b) => (a.online === b.online ? a.name.localeCompare(b.name) : a.online ? -1 : 1));
  let config: PolicySnapshot["config"] | undefined;
  try {
    const candidate = JSON.parse(text) as PolicySnapshot["config"];
    if (candidate?.exit_policies && (candidate.app_routes === null || Array.isArray(candidate.app_routes))) config = candidate;
  } catch {
    // The JSON field remains editable and target preview reports validation errors.
  }
  const selector = observed.find((app) => JSON.stringify(app.selector) === selected)?.selector;
  const options = Object.keys(config?.exit_policies ?? {});
  const target = scope.trim();
  const canSet = config && selector && (!target || crossRules)
    && (outbound === "direct" || outbound === "reject" || (outbound === "exit" && exitDevice.trim() !== "") || options.includes(outbound.slice(7)));
  return <div className="actions">
    <label className="field">应用或受管服务
      <select value={selected} disabled={disabled || !observed.length} onChange={(event) => setSelected(event.target.value)}>
        <option value="">选择目标上的应用</option>
        {observed.map((app) => <option key={JSON.stringify(app.selector)} value={JSON.stringify(app.selector)}>{appName(app.selector)}</option>)}
      </select>
    </label>
    <label className="field">只对这些目标（可选）
      <input value={scope} disabled={disabled || !crossRules} maxLength={253}
        placeholder={crossRules ? "example.com 或 203.0.113.0/24，留空表示整个应用" : "目标版本较旧，不支持应用内按域名"}
        onChange={(event) => setScope(event.target.value)} />
    </label>
    <label className="field">应用出口
      <select value={outbound} disabled={disabled} onChange={(event) => setOutbound(event.target.value)}>
        <option value="direct">直连</option>
        <option value="reject">拒绝</option>
        <option value="exit">指定出口设备</option>
        {options.map((option) => <option key={option} value={`policy:${option}`}>{option}</option>)}
      </select>
    </label>
    {outbound === "exit" && <label className="field">出口设备
      <select value={exitDevice} disabled={disabled} onChange={(event) => setExitDevice(event.target.value)}>
        <option value="">选择设备…</option>
        {peers.map((peer) => <option key={peer.name} value={peer.name}>{peer.name} · {peer.online ? "在线" : "离线"}</option>)}
      </select>
    </label>}
    <button type="button" disabled={disabled || !canSet} onClick={() => {
      if (!config || !selector) return;
      const route = outbound === "direct" ? "Direct" : outbound === "reject" ? "Reject"
        : outbound === "exit" ? { Exit: exitDevice.trim() } : { Policy: outbound.slice(7) };
      if (target) {
        const [net, prefix] = target.split("/");
        const matcher = prefix !== undefined ? { Cidr: { net, prefix: Number(prefix) } } : { Domain: target.toLowerCase() };
        const cross = [...(config.app_domain_routes ?? []), { selector, matcher, outbound: route }];
        onChange(JSON.stringify({ ...config, app_domain_routes: cross }, null, 2));
        return;
      }
      const appRoutes = (config.app_routes ?? []).filter((rule) => JSON.stringify(rule.selector) !== selected);
      appRoutes.push({ selector, action: { route } });
      onChange(JSON.stringify({ ...config, app_routes: appRoutes }, null, 2));
    }}>加入候选规则</button>
  </div>;
}

/** R153：本机当前生效的策略版本与管理来源。 */
function policySourceText(status: PolicyStatus) {
  const { source } = status;
  if (source.kind === "default") return "默认策略（还没有修改或下发过）";
  if (source.kind === "local") return "本机修改";
  return `由管理设备 ${source.name ?? source.publisher.slice(0, 8)} 下发`;
}

const androidLocal = location.origin === "https://appassets.androidplatform.net";
const protectionLabel = (setting: boolean | null | undefined) =>
  setting === true ? "已开启" : setting === false ? "未开启" : "未确认";

export function LocalConfirmation() {
  const [reload, setReload] = useState(0);
  const pending = useRequest(() => query("managed_policy_pending", {}), [reload]);
  const status = useRequest(() => query("managed_policy_status", {}), [reload]);
  const protection = useRequest(
    () => androidLocal ? query("android_vpn_capture_protection", {}) : Promise.resolve(undefined),
    [reload],
  );
  const currentProtection = !protection.error && !protection.refreshing ? protection.value : undefined;
  const protectionReady = currentProtection?.always_on === true && currentProtection?.lockdown === true;
  useEffect(() => {
    const refresh = () => setReload((n) => n + 1);
    const onVisibility = () => { if (document.visibilityState === "visible") refresh(); };
    if (!androidLocal) return;
    window.addEventListener("nexus-pane-activate", refresh);
    document.addEventListener("visibilitychange", onVisibility);
    return () => {
      window.removeEventListener("nexus-pane-activate", refresh);
      document.removeEventListener("visibilitychange", onVisibility);
    };
  }, []);
  const publisherName = status.value?.policy_status.pending?.publisher_name;
  const [busy, setBusy] = useState(false);
  const [failure, setFailure] = useState("");
  const [result, setResult] = useState<PolicyOperation>();

  return <section className="panel" aria-label="本机 VPN 确认">
    <div className="managed-heading">
      <h2>本机 VPN 确认</h2>
      <button type="button" disabled={busy} onClick={() => setReload((n) => n + 1)}>读取待确认变更</button>
    </div>
    {status.value && <p className="muted" role="note">
      当前生效：版本 {status.value.policy_status.active_revision} · {policySourceText(status.value.policy_status)}
    </p>}
    <Response state={pending}>{({ pending: request }) => request ? <>
      <dl className="facts">
        <dt>发布节点</dt><dd>{publisherName ? <>{publisherName} <code>{request.publisher.slice(0, 8)}</code></> : <code>{request.publisher}</code>}</dd>
        <dt>操作标识</dt><dd><code>{request.operation_id}</code></dd>
        <dt>基础版本</dt><dd>{request.preview.expected_revision}</dd>
        <dt>接管变更</dt><dd>{request.confirmed ? "本机已批准，等待 VPN 生效" : "重建 VPN，扩大应用接管范围"}</dd>
        <dt>对现有连接的影响</dt><dd>{request.preview.closes_disallowed_flows
          ? "不再符合新规则的连接将被关闭；重建期间其他活动连接也可能中断。"
          : "重建期间活动连接可能中断。"}</dd>
        {androidLocal && <>
          <dt>系统始终开启 VPN</dt><dd>{protectionLabel(currentProtection?.always_on)}</dd>
          <dt>阻止未使用 VPN 的连接</dt><dd>{protectionLabel(currentProtection?.lockdown)}</dd>
        </>}
      </dl>
      {androidLocal && !request.confirmed && !protectionReady &&
        <p role="note">系统保护条件未确认，不能批准重建。可检查 Android VPN 设置后重新读取，或拒绝并保留当前策略。</p>}
      {request.preview.warnings.length > 0 && <ul>{request.preview.warnings.map((warning) => <li key={warning}>{warning}</li>)}</ul>}
      <details><summary>查看候选配置</summary><pre>{JSON.stringify(request.candidate, null, 2)}</pre></details>
      {!request.confirmed && <div className="actions">{[true, false].map((approve) =>
        <button key={String(approve)} type="button"
          disabled={busy || !!pending.refreshing || (approve && androidLocal && !protectionReady)}
          onClick={async () => {
          setBusy(true);
          setFailure("");
          try {
            const { operation } = await query("managed_policy_confirm", {
              publisher: request.publisher, operation_id: request.operation_id, approve,
            });
            setResult(operation);
            setReload((n) => n + 1);
          } catch (error) {
            setFailure(errorText(error));
          } finally {
            setBusy(false);
          }
        }}>{approve ? "批准重建 VPN" : "拒绝本次变更"}</button>)}</div>}
    </> : <p className="muted">没有待确认的 VPN 接管变更。</p>}</Response>
    {result && <p role="status">{statuses[result.status]}{result.error && ` · ${result.error.message}`}</p>}
    {failure && <p className="notice" role="alert">{failure}</p>}
  </section>;
}

function GrantPanel({ devices }: { devices: Device[] }) {
  const [target, setTarget] = useState(devices[0]?.id ?? "");
  const [selected, setSelected] = useState<ManagementScope[]>();
  const [reload, setReload] = useState(0);
  const state = useRequest(() => query("managed_grants", {}), [reload]);
  const current = state.value?.grants.find((grant) => grant.node === target);
  const draft = selected ?? current?.scopes ?? [];
  const [failure, setFailure] = useState("");
  const [notice, setNotice] = useState("");
  const [busy, setBusy] = useState(false);

  async function apply() {
    setBusy(true);
    setFailure("");
    setNotice("");
    try {
      await query("managed_grant_set", { device: target, scopes: draft });
      setNotice(draft.length ? "已保存本机管理授权。" : "已撤销该节点的本机管理授权。");
      setSelected(undefined);
      setReload((n) => n + 1);
    } catch (error) {
      setFailure(errorText(error));
    } finally {
      setBusy(false);
    }
  }

  return <section className="panel" aria-label="本机管理授权">
    <h2>本机管理授权</h2>
    <Response state={state}>{({ grants }) => <>
      <dl className="facts">
        {grants.map((grant) => <Fragment key={grant.node}>
          <dt>{devices.find((item) => item.id === grant.node)?.name ?? grant.node.slice(0, 8)}</dt>
          <dd>{scopes.filter(({ id }) => grant.scopes.includes(id)).map(({ label }) => label).join("、") || "已撤销"}</dd>
        </Fragment>)}
      </dl>
      {devices.length > 0 && <label className="field">管理节点
        <select value={target} disabled={busy} onChange={(event) => { setTarget(event.target.value); setSelected(undefined); setNotice(""); setFailure(""); }}>
          {devices.map((item) => <option key={item.id} value={item.id}>{item.name}</option>)}
        </select>
      </label>}
      {target && <fieldset>
        <legend>允许的操作</legend>
        {scopes.map(({ id, label }) => <label key={id}>
          <input type="checkbox" checked={draft.includes(id)} disabled={busy} onChange={(event) => {
            setSelected(event.target.checked ? [...draft, id] : draft.filter((scope) => scope !== id));
          }} />{label}
        </label>)}
      </fieldset>}
      <div className="actions">
        <button type="button" disabled={busy || !target || !selected} onClick={() => void apply()}>保存授权</button>
      </div>
    </>}</Response>
    {notice && <p className="service-address" role="status">{notice}</p>}
    {failure && <p className="notice" role="alert">{failure}</p>}
  </section>;
}
