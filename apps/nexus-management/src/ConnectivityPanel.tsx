import { useEffect, useState } from "react";
import type { FormEvent } from "react";
import { errorText, query } from "./api";
import type {
  ConnectivityDiagnostics,
  GatewayTicketInfo,
  PeerConnectivity,
  ProbeReport,
  RelayStatusInfo,
  RendezvousStatusInfo,
} from "./api";
import { milliseconds, observationTime } from "./shared/ServiceDiagnostics";
import { Badge, ConfirmSurface } from "./shared/ui";
import type { BadgeTone } from "./shared/ui";

const VERDICT_META: Record<string, { label: string; tone: BadgeTone }> = {
  ok: { label: "正常可达", tone: "teal" },
  local_network: { label: "本机网络异常", tone: "danger" },
  rendezvous_unreachable: { label: "碰头服务不可达", tone: "warn" },
  relay_unreachable: { label: "中继不可达", tone: "danger" },
  direct_failed: { label: "直连失败", tone: "warn" },
  transit_unauthorized: { label: "转接未授权", tone: "warn" },
  peer_unresponsive: { label: "对端无响应", tone: "danger" },
  unknown: { label: "状态未知", tone: "unknown" },
};

function peerPathBadge(path: string | null): { label: string; tone: BadgeTone } {
  switch (path) {
    case "direct":
      return { label: "直连 P2P", tone: "teal" };
    case "relay":
      return { label: "中继 Relay", tone: "warn" };
    case "transit":
      return { label: "同伴转接 ≤2跳", tone: "transit" };
    default:
      return { label: "无活跃连接", tone: "unknown" };
  }
}

function formatLimitBytes(bytes: number, suffix = ""): string {
  if (!bytes) return "不限";
  if (bytes >= 1_000_000_000) return `${(bytes / 1_000_000_000).toFixed(1)} GB${suffix}`;
  if (bytes >= 1_000_000) return `${(bytes / 1_000_000).toFixed(1)} MB${suffix}`;
  if (bytes >= 1_000) return `${(bytes / 1_000).toFixed(1)} KB${suffix}`;
  return `${bytes} B${suffix}`;
}

function formatDurationMs(ms: number): string {
  if (!ms) return "不限";
  const secs = Math.round(ms / 1000);
  if (secs % 3600 === 0) return `${secs / 3600} 小时`;
  if (secs % 60 === 0) return `${secs / 60} 分钟`;
  return `${secs} 秒`;
}

function ProbeResultCard({ probe, onClose }: { probe: ProbeReport; onClose: () => void }) {
  return (
    <div className={`conn-probe-card ${probe.ok ? "is-ok" : "is-fail"}`} role="status">
      <div className="conn-probe-head">
        <div className="layer-title">
          <Badge tone={probe.ok ? "teal" : "danger"} dot>{probe.ok ? "探测通过" : "探测失败"}</Badge>
          <span className="mono">{probe.target}</span>
          {probe.rtt_ms != null
            ? <Badge tone="primary" mono>真实往返 {milliseconds(probe.rtt_ms)}</Badge>
            : <Badge tone="unknown">往返 未测</Badge>}
        </div>
        <button type="button" className="btn-compact" onClick={onClose}>收起</button>
      </div>
      <p className="metadata mono">{probe.url} · 采样 {observationTime(probe.at)}</p>
      {probe.steps.length > 0 && (
        <ul className="conn-probe-steps">
          {probe.steps.map((step, idx) => (
            <li key={`${step.name}-${idx}`}>
              <Badge tone={step.ok ? "teal" : "danger"}>{step.ok ? "通过" : "失败"}</Badge>
              <strong>{step.name}</strong>
              <span className={step.elapsed_ms == null ? "is-unmeasured-inline" : "mono"}>
                {milliseconds(step.elapsed_ms)}
              </span>
              {step.detail && <span className="muted">{step.detail}</span>}
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

export function ConnectivityPanel({ refresh }: { refresh: number }) {
  const [targetNode, setTargetNode] = useState("");
  const [diag, setDiag] = useState<ConnectivityDiagnostics | null>(null);
  const [gateway, setGateway] = useState<GatewayTicketInfo | null>(null);
  const [knownPeers, setKnownPeers] = useState<string[]>([]);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState("");
  const [error, setError] = useState("");

  const [probeResult, setProbeResult] = useState<ProbeReport | null>(null);
  const [confirmRemove, setConfirmRemove] = useState<{ kind: "relay" | "rendezvous"; id: string; url: string } | null>(null);
  const [copiedTicket, setCopiedTicket] = useState(false);

  // Add Relay form
  const [relayUrl, setRelayUrl] = useState("");
  const [relayId, setRelayId] = useState("");
  const [relayRegion, setRelayRegion] = useState("");
  const [relayLan, setRelayLan] = useState("");
  const [relayPriority, setRelayPriority] = useState("100");
  const [relayInsecure, setRelayInsecure] = useState(false);

  // Add Rendezvous form
  const [rdvUrl, setRdvUrl] = useState("");
  const [rdvId, setRdvId] = useState("");
  const [rdvRegion, setRdvRegion] = useState("");
  const [rdvPriority, setRdvPriority] = useState("100");
  const [rdvInsecure, setRdvInsecure] = useState(false);

  // Local Peer Transit limits form
  const [maxConns, setMaxConns] = useState("8");
  const [maxBw, setMaxBw] = useState("");
  const [maxBytes, setMaxBytes] = useState("");
  const [maxDuration, setMaxDuration] = useState("");

  // Admin Transit Policy form
  const [policyRequests, setPolicyRequests] = useState<"unchanged" | "allow" | "deny">("unchanged");
  const [policyServersMode, setPolicyServersMode] = useState<"" | "disabled" | "any" | "listed">("");
  const [policyServersList, setPolicyServersList] = useState("");

  const isRemote = targetNode.trim().length > 0;

  async function reload(nodeOverride?: string) {
    const queryNode = nodeOverride !== undefined ? nodeOverride : targetNode;
    setLoading(true);
    setError("");
    try {
      const [doctorRes, gwRes] = await Promise.all([
        query("connectivity_doctor", { node: queryNode || null }),
        queryNode ? Promise.resolve(null) : query("connectivity_gateway_status", {}).catch(() => null),
      ]);
      setDiag(doctorRes);
      if (!queryNode) {
        setGateway(gwRes);
        setKnownPeers(doctorRes.peers.map((p) => p.name));
      }
    } catch (err) {
      setError(errorText(err));
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    void reload();
  }, [refresh, targetNode]);

  async function runAction(action: () => Promise<void>) {
    setBusy(true);
    setNotice("");
    setError("");
    try {
      await action();
    } catch (err) {
      setError(errorText(err));
    } finally {
      setBusy(false);
    }
  }

  async function probeRelay(target: string) {
    await runAction(async () => {
      const res = await query("connectivity_relay_probe", { target });
      setProbeResult(res.probe);
      setNotice(res.probe.ok ? `中继 ${target} 探测通过。` : `中继 ${target} 探测未通过，请查看下方分步详情。`);
      await reload();
    });
  }

  async function probeRendezvous(target: string) {
    await runAction(async () => {
      const res = await query("connectivity_rendezvous_probe", { target });
      setProbeResult(res.probe);
      setNotice(res.probe.ok ? `碰头服务 ${target} 探测通过。` : `碰头服务 ${target} 探测未通过，请查看下方分步详情。`);
      await reload();
    });
  }

  async function handleAddRelay(event: FormEvent) {
    event.preventDefault();
    const parsedPriority = Number.parseInt(relayPriority, 10);
    await runAction(async () => {
      const res = await query("connectivity_relay_add", {
        url: relayUrl.trim(),
        id: relayId.trim() || null,
        region: relayRegion.trim() || null,
        lan_prefix: relayLan.trim() || null,
        insecure: relayInsecure,
        priority: Number.isFinite(parsedPriority) && parsedPriority >= 0 && parsedPriority <= 255 ? parsedPriority : 100,
      });
      if (res.probe) setProbeResult(res.probe);
      setRelayUrl("");
      setRelayId("");
      setRelayRegion("");
      setRelayLan("");
      setRelayPriority("100");
      setRelayInsecure(false);
      setNotice(`已探测并加入中继池（配置版本 rev #${res.revision}，已下发 ${res.pushed} 台设备）。`);
      await reload();
    });
  }

  async function handleAddRendezvous(event: FormEvent) {
    event.preventDefault();
    const parsedPriority = Number.parseInt(rdvPriority, 10);
    await runAction(async () => {
      const res = await query("connectivity_rendezvous_add", {
        url: rdvUrl.trim(),
        id: rdvId.trim() || null,
        region: rdvRegion.trim() || null,
        insecure: rdvInsecure,
        priority: Number.isFinite(parsedPriority) && parsedPriority >= 0 && parsedPriority <= 255 ? parsedPriority : 100,
      });
      if (res.probe) setProbeResult(res.probe);
      setRdvUrl("");
      setRdvId("");
      setRdvRegion("");
      setRdvPriority("100");
      setRdvInsecure(false);
      setNotice(`已探测并加入碰头服务池（配置版本 rev #${res.revision}，已下发 ${res.pushed} 台设备）。`);
      await reload();
    });
  }

  async function executeRemove() {
    if (!confirmRemove) return;
    const item = confirmRemove;
    await runAction(async () => {
      const res = item.kind === "relay"
        ? await query("connectivity_relay_rm", { id: item.id })
        : await query("connectivity_rendezvous_rm", { id: item.id });
      setConfirmRemove(null);
      setNotice(`已移除${item.kind === "relay" ? "中继" : "碰头服务"} ${item.id}（配置版本 rev #${res.revision}）。`);
      await reload();
    });
  }

  async function handleEnableTransit(event: FormEvent) {
    event.preventDefault();
    const conns = Number.parseInt(maxConns, 10);
    await runAction(async () => {
      await query("connectivity_transit_enable", {
        max_connections: Number.isFinite(conns) && conns >= 0 ? conns : 8,
        max_bandwidth: maxBw.trim() || null,
        max_bytes: maxBytes.trim() || null,
        max_duration: maxDuration.trim() || null,
      });
      setNotice("已开启本机 Peer Transit 转接服务。");
      await reload();
    });
  }

  async function handleDisableTransit() {
    await runAction(async () => {
      await query("connectivity_transit_disable", {});
      setNotice("已停用本机 Peer Transit 转接服务，新的转接请求将立即拒绝。");
      await reload();
    });
  }

  async function handleTransitPolicy(event: FormEvent) {
    event.preventDefault();
    const serversList = policyServersMode === "listed"
      ? policyServersList.split(",").map((s) => s.trim()).filter(Boolean)
      : null;
    await runAction(async () => {
      const res = await query("connectivity_transit_policy", {
        requests_allowed: policyRequests === "unchanged" ? null : policyRequests === "allow",
        servers_mode: policyServersMode || null,
        servers_list: serversList,
      });
      setNotice(`已更新全网转接策略（配置版本 rev #${res.revision}，已下发 ${res.pushed} 台设备）。`);
      await reload();
    });
  }

  async function handleGatewayToggle(on: boolean) {
    await runAction(async () => {
      const next = await query("connectivity_gateway_set", { on });
      setGateway(next);
      setCopiedTicket(false);
      setNotice(on ? "已开启本机 LAN Gateway 局域网入网网关。" : "已关闭本机 LAN Gateway。");
    });
  }

  async function copyTicket() {
    if (!gateway?.ticket) return;
    try {
      await navigator.clipboard.writeText(gateway.ticket);
      setCopiedTicket(true);
    } catch {
      setError("无法访问剪贴板，请手动选中网关票据复制。");
    }
  }

  if (loading && !diag) {
    return <p className="muted" role="status">正在读取连通性诊断…</p>;
  }

  const relays = diag?.relays ?? [];
  const rendezvous = diag?.rendezvous ?? [];
  const peers = diag?.peers ?? [];
  const events = diag?.events ?? [];
  const transit = diag?.transit;
  const homeCount = relays.filter((r) => r.home).length;
  const onlinePeers = peers.filter((p) => p.online).length;

  const transitSummary = !transit
    ? { label: "未知", tone: "unknown" as BadgeTone }
    : transit.local_enabled && transit.admin_authorized
      ? { label: "已启用且获授权", tone: "teal" as BadgeTone }
      : transit.local_enabled
        ? { label: "本机已开·待授权", tone: "warn" as BadgeTone }
        : { label: "未启用", tone: "unknown" as BadgeTone };

  return (
    <div className="detail-layout">
      {error && <p className="error" role="alert">{error}</p>}
      {notice && <p className="service-address" role="status">{notice}</p>}

      <section className="panel" aria-label="连通性体检摘要">
        <div className="layer-header">
          <div className="layer-title">
            <h2>连通性韧性体检（R126–R135）</h2>
            {diag && <Badge tone="primary" mono>{diag.node}</Badge>}
            {isRemote && <Badge tone="warn">远端只读视图</Badge>}
          </div>
          <label className="field conn-node-picker">
            观测节点
            <select value={targetNode} disabled={busy} onChange={(e) => { setTargetNode(e.target.value); setProbeResult(null); }}>
              <option value="">本机</option>
              {knownPeers.map((name) => <option key={name} value={name}>{name}</option>)}
            </select>
          </label>
        </div>

        {diag && (
          <>
            <p className="metadata">
              诊断采样时间 <span className="mono">{observationTime(diag.at)}</span>
              {diag.readAt != null && <> · 界面读取 <span className="mono">{observationTime(diag.readAt)}</span></>}
            </p>
            <dl className="conn-kpi-strip">
              <div className="metric-cell">
                <dt>连接配置版本</dt>
                <dd className={diag.config_revision == null ? "metric-value is-unmeasured" : "metric-value mono"}>
                  {diag.config_revision == null ? "未下发" : `rev #${diag.config_revision}`}
                </dd>
              </div>
              <div className="metric-cell">
                <dt>主中继 / 候选池</dt>
                <dd className="metric-value mono">{homeCount} / {relays.length}</dd>
              </div>
              <div className="metric-cell">
                <dt>对端在线</dt>
                <dd className="metric-value mono">{onlinePeers} / {peers.length}</dd>
              </div>
              <div className="metric-cell">
                <dt>Peer Transit</dt>
                <dd><Badge tone={transitSummary.tone} dot>{transitSummary.label}</Badge></dd>
              </div>
            </dl>
            <div className="conn-interfaces">
              <span className="muted">本机接口：</span>
              {diag.interfaces.length > 0
                ? diag.interfaces.map((iface) => <Badge key={iface} tone="neutral" mono>{iface}</Badge>)
                : <Badge tone="unknown">未观测到接口</Badge>}
            </div>
          </>
        )}
      </section>

      {probeResult && <ProbeResultCard probe={probeResult} onClose={() => setProbeResult(null)} />}

      {confirmRemove && (
        <ConfirmSurface tone="danger" title={`确认移除${confirmRemove.kind === "relay" ? "中继" : "碰头服务"}`}>
          <p className="confirm-rule mono">{confirmRemove.id} · {confirmRemove.url}</p>
          <p className="muted">移除后将签发新的连接配置版本并同步到在线成员（仅管理设备可操作）。</p>
          <div className="actions">
            <button type="button" disabled={busy} onClick={() => setConfirmRemove(null)}>取消移除</button>
            <button type="button" className="danger" disabled={busy} onClick={() => void executeRemove()}>确认移除</button>
          </div>
        </ConfirmSurface>
      )}

      <div className="conn-two-col">
        <section className="panel" aria-label="中继候选池">
          <div className="layer-header">
            <div className="layer-title">
              <h2>中继候选池</h2>
              <Badge tone="neutral" mono>{relays.length} 个候选</Badge>
            </div>
          </div>
          <p className="muted layer-hint">
            状态严格区分：当前主中继（Home）、已连接、可拨号、未入拨号池与最近失败；新中继须通过真实转发探测方可入池。
          </p>
          {relays.length === 0 ? (
            <p className="muted empty-state">当前没有配置中继候选。</p>
          ) : (
            <ul className="conn-list">
              {relays.map((relay: RelayStatusInfo) => (
                <li key={`${relay.source}-${relay.id}`} className={`conn-item${relay.last_error ? " has-error" : ""}`}>
                  <div className="conn-item-main">
                    <div className="conn-item-body">
                      <div className="rule-row-badges">
                        <strong className="mono">{relay.id}</strong>
                        {relay.home && <Badge tone="teal" dot>当前主中继</Badge>}
                        {!relay.home && relay.connected && <Badge tone="primary" dot>已连接</Badge>}
                        {!relay.home && !relay.connected && relay.dialable && <Badge tone="neutral">可拨号</Badge>}
                        {!relay.dialable && <Badge tone="unknown">未入拨号池</Badge>}
                        <Badge tone={relay.scope === "Lan" ? "transit" : "neutral"}>
                          {relay.scope === "Lan" ? "LAN 局域网" : "WAN 公网"}
                        </Badge>
                        {relay.region && <Badge tone="neutral">{relay.region}</Badge>}
                        <Badge tone="neutral" mono>优先级 {relay.priority}</Badge>
                        {relay.served_by && <Badge tone="primary">成员中继 · {relay.served_by}</Badge>}
                      </div>
                      <p className="conn-url mono">{relay.url}</p>
                      <p className="metadata">
                        来源 {relay.source}
                        {" · "}最近探测{" "}
                        {relay.last_probe?.rtt_ms != null
                          ? <span className="mono">{milliseconds(relay.last_probe.rtt_ms)}</span>
                          : <span className="is-unmeasured-inline">未测</span>}
                        {relay.last_probe && <>（{observationTime(relay.last_probe.at)}）</>}
                      </p>
                      {relay.excluded && <p className="conn-note muted">排除原因：{relay.excluded}</p>}
                      {relay.last_error && <p className="conn-error">最近失败：{relay.last_error}</p>}
                    </div>
                    <div className="conn-item-actions">
                      <button
                        type="button"
                        disabled={busy || isRemote}
                        aria-label={`探测中继 ${relay.id}`}
                        onClick={() => void probeRelay(relay.id)}
                      >
                        探测
                      </button>
                      {relay.source === "config" && !isRemote && (
                        <button
                          type="button"
                          className="btn-danger-ghost"
                          disabled={busy}
                          aria-label={`移除中继 ${relay.id}`}
                          onClick={() => setConfirmRemove({ kind: "relay", id: relay.id, url: relay.url })}
                        >
                          移除
                        </button>
                      )}
                    </div>
                  </div>
                </li>
              ))}
            </ul>
          )}

          {!isRemote && (
            <details>
              <summary>添加中继候选（管理设备 · 先探测后入池）</summary>
              <form onSubmit={(e) => void handleAddRelay(e)} className="stack conn-form">
                <label className="field">中继地址（URL）
                  <input required type="url" value={relayUrl} onChange={(e) => setRelayUrl(e.target.value)} placeholder="https://relay.example.net" />
                </label>
                <div className="conn-form-grid">
                  <label className="field">候选标识（可选）
                    <input maxLength={128} value={relayId} onChange={(e) => setRelayId(e.target.value)} placeholder="hk-relay" />
                  </label>
                  <label className="field">地域（可选）
                    <input maxLength={64} value={relayRegion} onChange={(e) => setRelayRegion(e.target.value)} placeholder="hk" />
                  </label>
                  <label className="field">优先级（0–255）
                    <input type="number" min={0} max={255} value={relayPriority} onChange={(e) => setRelayPriority(e.target.value)} />
                  </label>
                  <label className="field">LAN 网段（仅局域网中继）
                    <input maxLength={64} value={relayLan} onChange={(e) => setRelayLan(e.target.value)} placeholder="192.168.1.0/24" />
                  </label>
                </div>
                <label className="conn-checkbox">
                  <input type="checkbox" checked={relayInsecure} onChange={(e) => setRelayInsecure(e.target.checked)} />
                  <span>允许 http 或自签名证书（仅限测试/内网；业务流量仍端到端加密）</span>
                </label>
                <div className="actions">
                  <button type="submit" className="primary" disabled={busy || !relayUrl.trim()}>探测并加入中继池</button>
                </div>
              </form>
            </details>
          )}
        </section>

        <section className="panel" aria-label="碰头服务候选池">
          <div className="layer-header">
            <div className="layer-title">
              <h2>碰头服务候选池</h2>
              <Badge tone="neutral" mono>{rendezvous.length} 个候选</Badge>
            </div>
          </div>
          <p className="muted layer-hint">用于节点地址发现与短码交换；支持多候选高可用切换与独立探测。</p>
          {rendezvous.length === 0 ? (
            <p className="muted empty-state">当前没有配置碰头服务候选。</p>
          ) : (
            <ul className="conn-list">
              {rendezvous.map((item: RendezvousStatusInfo) => (
                <li key={`${item.source}-${item.id}`} className={`conn-item${item.last_error ? " has-error" : ""}`}>
                  <div className="conn-item-main">
                    <div className="conn-item-body">
                      <div className="rule-row-badges">
                        <strong className="mono">{item.id}</strong>
                        {item.last_ok != null && !item.last_error && <Badge tone="teal" dot>最近可用</Badge>}
                        {item.last_error && <Badge tone="danger" dot>最近失败</Badge>}
                        {item.last_ok == null && !item.last_error && <Badge tone="unknown">未测</Badge>}
                        {item.region && <Badge tone="neutral">{item.region}</Badge>}
                        <Badge tone="neutral" mono>优先级 {item.priority}</Badge>
                      </div>
                      <p className="conn-url mono">{item.url}</p>
                      <p className="metadata">
                        来源 {item.source} · 最近成功 <span className="mono">{observationTime(item.last_ok)}</span>
                      </p>
                      {item.last_error && (
                        <p className="conn-error">
                          最近失败：{item.last_error}
                          {item.last_error_at != null && <>（{observationTime(item.last_error_at)}）</>}
                        </p>
                      )}
                    </div>
                    <div className="conn-item-actions">
                      <button
                        type="button"
                        disabled={busy || isRemote}
                        aria-label={`探测碰头服务 ${item.id}`}
                        onClick={() => void probeRendezvous(item.id)}
                      >
                        探测
                      </button>
                      {item.source === "config" && !isRemote && (
                        <button
                          type="button"
                          className="btn-danger-ghost"
                          disabled={busy}
                          aria-label={`移除碰头服务 ${item.id}`}
                          onClick={() => setConfirmRemove({ kind: "rendezvous", id: item.id, url: item.url })}
                        >
                          移除
                        </button>
                      )}
                    </div>
                  </div>
                </li>
              ))}
            </ul>
          )}

          {!isRemote && (
            <details>
              <summary>添加碰头服务（管理设备 · 先探测后入池）</summary>
              <form onSubmit={(e) => void handleAddRendezvous(e)} className="stack conn-form">
                <label className="field">碰头服务地址（URL）
                  <input required type="url" value={rdvUrl} onChange={(e) => setRdvUrl(e.target.value)} placeholder="https://pkarr.example.net" />
                </label>
                <div className="conn-form-grid">
                  <label className="field">候选标识（可选）
                    <input maxLength={128} value={rdvId} onChange={(e) => setRdvId(e.target.value)} placeholder="pkarr-primary" />
                  </label>
                  <label className="field">地域（可选）
                    <input maxLength={64} value={rdvRegion} onChange={(e) => setRdvRegion(e.target.value)} placeholder="sg" />
                  </label>
                  <label className="field">优先级（0–255）
                    <input type="number" min={0} max={255} value={rdvPriority} onChange={(e) => setRdvPriority(e.target.value)} />
                  </label>
                </div>
                <label className="conn-checkbox">
                  <input type="checkbox" checked={rdvInsecure} onChange={(e) => setRdvInsecure(e.target.checked)} />
                  <span>允许 http 或自签名证书（仅限测试/内网）</span>
                </label>
                <div className="actions">
                  <button type="submit" className="primary" disabled={busy || !rdvUrl.trim()}>探测并加入碰头池</button>
                </div>
              </form>
            </details>
          )}
        </section>
      </div>

      <div className="conn-two-col">
        <section className="panel" aria-label="Peer Transit 转接服务">
          <div className="layer-header">
            <div className="layer-title">
              <h2>Peer Transit 同伴转接（R132）</h2>
              <Badge tone={transitSummary.tone} dot>{transitSummary.label}</Badge>
            </div>
          </div>
          <p className="muted layer-hint">
            双钥匙安全机制：本机主动开启且获管理策略授权时才会为其他成员提供 ≤2 跳加密转接，默认关闭。
          </p>
          {transit && (
            <>
              {transit.local_enabled && !transit.admin_authorized && (
                <p className="notice" role="status">
                  本机已开启转接，但管理策略尚未授权本机，因此暂不会承担转接。
                </p>
              )}
              <dl className="facts">
                <dt>本机转接开关</dt><dd>{transit.local_enabled ? "已开启" : "未开启"}</dd>
                <dt>管理策略授权</dt><dd>{transit.admin_authorized ? "已授权本机" : "未授权"}</dd>
                <dt>成员发起转接</dt><dd>{transit.requests_allowed ? "允许" : "已禁止"}</dd>
                <dt>并发 / 带宽上限</dt>
                <dd className="mono">
                  {transit.limits.max_connections || "不限"} 路 · {formatLimitBytes(transit.limits.max_bandwidth, "/s")}
                </dd>
                <dt>单次流量 / 时长</dt>
                <dd className="mono">
                  {formatLimitBytes(transit.limits.max_bytes)} · {formatDurationMs(transit.limits.max_duration_ms)}
                </dd>
                <dt>活跃转接 / 拒绝计数</dt>
                <dd className="mono">{transit.active.length} 活跃 · {transit.denied} 次拒绝</dd>
                {transit.last_denial && <><dt>最近拒绝原因</dt><dd className="diag-error">{transit.last_denial}</dd></>}
              </dl>

              {transit.active.length > 0 && (
                <ul className="managed-samples">
                  {transit.active.map((sess, idx) => (
                    <li key={`${sess.requester}-${sess.target}-${idx}`}>
                      <strong className="mono">{sess.requester} → {sess.target}</strong>
                      <span className="muted mono">
                        已转发 {formatLimitBytes(sess.bytes)} · 截止 {observationTime(sess.expires_at)}
                      </span>
                    </li>
                  ))}
                </ul>
              )}

              {!isRemote && (
                <div className="conn-transit-controls">
                  {transit.local_enabled ? (
                    <div className="actions">
                      <button type="button" className="danger" disabled={busy} onClick={() => void handleDisableTransit()}>
                        停用本机转接
                      </button>
                    </div>
                  ) : (
                    <form onSubmit={(e) => void handleEnableTransit(e)} className="stack conn-form">
                      <div className="conn-form-grid">
                        <label className="field">最大并发数（0 不限）
                          <input type="number" min={0} value={maxConns} onChange={(e) => setMaxConns(e.target.value)} />
                        </label>
                        <label className="field">带宽上限（如 10MB/s）
                          <input value={maxBw} onChange={(e) => setMaxBw(e.target.value)} placeholder="0（不限）" />
                        </label>
                        <label className="field">单次流量（如 1GB）
                          <input value={maxBytes} onChange={(e) => setMaxBytes(e.target.value)} placeholder="0（不限）" />
                        </label>
                        <label className="field">最长时长（如 30m）
                          <input value={maxDuration} onChange={(e) => setMaxDuration(e.target.value)} placeholder="不限" />
                        </label>
                      </div>
                      <div className="actions">
                        <button type="submit" className="primary" disabled={busy}>启用本机转接</button>
                      </div>
                    </form>
                  )}

                  <details>
                    <summary>全网转接策略（仅管理设备）</summary>
                    <form onSubmit={(e) => void handleTransitPolicy(e)} className="stack conn-form">
                      <div className="conn-form-grid">
                        <label className="field">成员发起转接
                          <select value={policyRequests} onChange={(e) => setPolicyRequests(e.target.value as typeof policyRequests)}>
                            <option value="unchanged">保持不变</option>
                            <option value="allow">允许发起</option>
                            <option value="deny">禁止发起</option>
                          </select>
                        </label>
                        <label className="field">允许承担转接的设备
                          <select value={policyServersMode} onChange={(e) => setPolicyServersMode(e.target.value as typeof policyServersMode)}>
                            <option value="">保持不变</option>
                            <option value="disabled">全部禁止</option>
                            <option value="any">任意成员</option>
                            <option value="listed">指定设备列表</option>
                          </select>
                        </label>
                      </div>
                      {policyServersMode === "listed" && (
                        <label className="field">指定设备名（逗号分隔）
                          <input required value={policyServersList} onChange={(e) => setPolicyServersList(e.target.value)} placeholder="home-linux, sg-vps" />
                        </label>
                      )}
                      <div className="actions">
                        <button
                          type="submit"
                          className="primary"
                          disabled={busy || (policyRequests === "unchanged" && !policyServersMode)}
                        >
                          更新转接策略
                        </button>
                      </div>
                    </form>
                  </details>
                </div>
              )}
            </>
          )}
        </section>

        <section className="panel" aria-label="LAN Gateway 入网网关">
          <div className="layer-header">
            <div className="layer-title">
              <h2>LAN Gateway 入网网关（R135）</h2>
              {gateway && <Badge tone={gateway.enabled ? "teal" : "neutral"} dot>{gateway.enabled ? "已开启" : "未开启"}</Badge>}
            </div>
          </div>
          <p className="muted layer-hint">
            当公网碰头服务或中继不可达时，允许同一局域网内的新设备通过本机网关票据安全提交入网申请。
          </p>
          {isRemote ? (
            <p className="muted">切换到「本机」视图后可管理本机 LAN Gateway 与票据。</p>
          ) : gateway ? (
            <>
              <dl className="facts">
                <dt>网关节点</dt><dd className="mono">{gateway.name}</dd>
                <dt>当前状态</dt><dd>{gateway.enabled ? "监听局域网入网请求" : "未开启"}</dd>
              </dl>
              {gateway.ticket && (
                <div className="conn-ticket-box">
                  <p className="metadata">网关票据（用于 <code>nexus join --via &lt;票据&gt;</code>）</p>
                  <pre className="mono conn-ticket">{gateway.ticket}</pre>
                  <div className="actions">
                    <button type="button" onClick={() => void copyTicket()}>{copiedTicket ? "已复制票据" : "复制票据"}</button>
                  </div>
                </div>
              )}
              <div className="actions">
                {gateway.enabled ? (
                  <button type="button" disabled={busy} onClick={() => void handleGatewayToggle(false)}>关闭局域网网关</button>
                ) : (
                  <button type="button" className="primary" disabled={busy} onClick={() => void handleGatewayToggle(true)}>开启局域网网关</button>
                )}
              </div>
            </>
          ) : (
            <p className="muted">暂未读取到局域网网关状态。</p>
          )}
        </section>
      </div>

      <section className="panel" aria-label="对端连通性归因">
        <div className="layer-header">
          <div className="layer-title">
            <h2>对端连通性归因（R134）</h2>
            <Badge tone="neutral" mono>{peers.length} 台对端</Badge>
          </div>
        </div>
        {peers.length === 0 ? (
          <p className="muted empty-state">当前网络没有其他对端设备。</p>
        ) : (
          <ul className="conn-list">
            {peers.map((peer: PeerConnectivity) => {
              const pathBadge = peerPathBadge(peer.active_path);
              const verdictMeta = VERDICT_META[peer.verdict] ?? { label: peer.verdict, tone: "unknown" as BadgeTone };
              return (
                <li key={peer.name} className="conn-item">
                  <div className="conn-item-main">
                    <div className="conn-item-body">
                      <div className="rule-row-badges">
                        <strong className="mono">{peer.name}</strong>
                        <Badge tone={peer.online ? "teal" : "unknown"} dot>{peer.online ? "在线" : "离线"}</Badge>
                        <Badge tone={pathBadge.tone}>{pathBadge.label}</Badge>
                        <Badge tone={verdictMeta.tone}>{verdictMeta.label}</Badge>
                        {peer.rtt_ms != null
                          ? <Badge tone="neutral" mono>{milliseconds(peer.rtt_ms)}</Badge>
                          : <Badge tone="unknown">RTT 未测</Badge>}
                      </div>
                      <p className="conn-note muted">
                        活跃路径数 <span className="mono">{peer.path_count}</span> · 归因依据：{peer.evidence}
                      </p>
                    </div>
                  </div>
                </li>
              );
            })}
          </ul>
        )}
      </section>

      <section className="panel" aria-label="连通性事件流">
        <div className="layer-header">
          <div className="layer-title">
            <h2>结构化连通性事件流</h2>
            <Badge tone="neutral" mono>{events.length} 条记录</Badge>
          </div>
        </div>
        {events.length === 0 ? (
          <p className="muted empty-state">暂无连通性事件记录。</p>
        ) : (
          <ul className="managed-samples">
            {events.map((ev, idx) => (
              <li key={`${ev.at}-${ev.kind}-${idx}`}>
                <div className="rule-row-badges">
                  <Badge tone="primary" mono>{ev.kind}</Badge>
                  <Badge tone={ev.result === "ok" || ev.result === "recovered" ? "teal" : "warn"}>{ev.result}</Badge>
                  {ev.node && <Badge tone="neutral" mono>{ev.node}</Badge>}
                  {ev.path && <Badge tone="neutral">{ev.path}</Badge>}
                  {ev.candidate && <Badge tone="neutral" mono>{ev.candidate}</Badge>}
                </div>
                <span className="muted mono">{observationTime(ev.at)}{ev.detail ? ` · ${ev.detail}` : ""}</span>
              </li>
            ))}
          </ul>
        )}
      </section>
    </div>
  );
}
