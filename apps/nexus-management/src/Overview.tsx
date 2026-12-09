import type { ReactNode } from "react";
import { query } from "./api";
import type { ConnectivityDiagnostics, Device } from "./api";
import { observationTime, pathKind } from "./shared/ServiceDiagnostics";
import { Response, useRequest } from "./shared/request";
import type { Load } from "./shared/request";
import { Badge } from "./shared/ui";
import type { BadgeTone } from "./shared/ui";

type Target = "devices" | "enrollment" | "connectivity";

// R163：总览与拓扑。每张卡片独立读取，失败只影响自己；没有数据源的项目如实标为“未接入”。
export function Overview({ refresh, onNavigate, canNavigate = () => true }: {
  refresh: number; onNavigate: (tab: Target) => void; canNavigate?: (tab: Target) => boolean;
}) {
  const devices = useRequest(() => query("devices", {}), [refresh]);
  const doctor = useRequest(() => query("connectivity_doctor", { node: null }), [refresh]);
  const enrollment = useRequest(() => query("enrollment_list", {}), [refresh]);
  const recovery = useRequest(() => query("local_recovery_readiness", {}), [refresh]);
  return (
    <section className="overview-grid" aria-label="总览">
      <Card title="本机节点" state={devices}>
        {({ devices: list, readAt }) => {
          const self = list?.find((item) => item.isSelf);
          return (
            <>
              {self ? (
                <p className="overview-kpi"><span className="mono">{self.name}</span></p>
              ) : <p className="muted">后端未报告本机设备。</p>}
              {self && <Badge tone={self.online ? "teal" : "unknown"} dot>{self.online ? "在线" : "离线"}</Badge>}
              <ReadAt value={readAt} />
            </>
          );
        }}
      </Card>

      <Card title="设备概览" state={devices}>
        {({ devices: list, readAt }) => {
          const all = list ?? [];
          const online = all.filter((item) => item.online).length;
          return (
            <>
              <p className="overview-kpi">{`在线 ${online} / 共 ${all.length}`}</p>
              <ul className="overview-list">
                {all.map((item) => (
                  <DeviceSummary key={item.id} device={item} />
                ))}
              </ul>
              <ReadAt value={readAt} />
              <button type="button" onClick={() => onNavigate("devices")}>打开设备列表</button>
            </>
          );
        }}
      </Card>

      <Card title="连通性概览" state={doctor}>
        {(diag) => <ConnectivitySummary diag={diag} onOpen={canNavigate("connectivity") ? () => onNavigate("connectivity") : undefined} />}
      </Card>

      <Card title="本机观测拓扑" state={doctor}>
        {(diag) => <ObservedTopology diag={diag} />}
      </Card>

      <Card title="待办" state={enrollment}>
        {({ records, readAt }) => {
          const pending = (records ?? []).filter((item) => item.status === "pending").length;
          return (
            <>
              <p className="overview-kpi">{pending ? `${pending} 个入网申请待审批` : "没有待审批的入网申请"}</p>
              <ReadAt value={readAt} />
              {canNavigate("enrollment") && <button type="button" onClick={() => onNavigate("enrollment")}>去审批</button>}
            </>
          );
        }}
      </Card>

      <Card title="本机恢复就绪" state={recovery}>
        {({ readiness }) => {
          if (!readiness) return <p className="muted">本机没有网络签发身份，不适用。</p>;
          const labels = { confirmed: "已核对恢复码", unconfirmed: "尚未核对恢复码", skipped: "已跳过核对", unknown: "未知" };
          return <>
            <Badge tone={readiness.state === "confirmed" ? "teal" : "unknown"}>{labels[readiness.state] ?? "未知"}</Badge>
            <dl className="overview-facts">
              <dt>最近生成</dt><dd>{observationTime(readiness.generated_at)}</dd>
              <dt>最近核对</dt><dd>{observationTime(readiness.checked_at)}</dd>
            </dl>
            <p className="muted">这里只显示本机的恢复码核对记录，不代表分片备份或恢复演练已通过。</p>
          </>;
        }}
      </Card>

      <section className="panel overview-card" aria-label="尚未接入">
        <h2>尚未接入</h2>
        <p className="muted">以下信息还没有后端数据源，接入前不显示任何推测值。</p>
        <dl className="overview-pending">
          <dt>守护方式</dt><dd><Badge tone="unknown">未接入</Badge></dd>
        </dl>
      </section>
    </section>
  );
}

function DeviceSummary({ device }: { device: Device }) {
  const host = device.host;
  const same = device.sameHostAs ?? [];
  const capabilities = device.capabilities;
  const role = device.role === "admin" ? "管理员" : device.role === "member" ? "成员" : "未知";
  const hostSource = host?.source === "manual" ? "手工标记" : host?.source === "machine" ? "设备上报" : null;
  return (
    <li className="overview-device">
      <div className="overview-device-heading">
        <span className="mono">{device.name}</span>
        <Badge tone={device.online ? "teal" : "unknown"} dot>
          {device.online ? "在线" : "离线"}{device.isSelf ? " · 本机" : ""}
        </Badge>
      </div>
      <p className="metadata">
        名册角色：{role}；能力：{capabilities == null ? "未知" : capabilities.join("、") || "无"}
      </p>
      <p className="metadata">
        {hostSource && same.length ? `同机：${same.join("、")}（${hostSource}）`
          : hostSource ? `未报告其他同机节点（${hostSource}）` : "同机归属：未知"}
      </p>
    </li>
  );
}

function Card<T>({ title, state, children }: { title: string; state: Load<T>; children: (value: T) => ReactNode }) {
  return (
    <section className="panel overview-card" aria-label={title}>
      <h2>{title}</h2>
      <Response state={state}>{children}</Response>
    </section>
  );
}

function ReadAt({ value }: { value: number | null | undefined }) {
  return <p className="metadata">读取时间 {observationTime(value)}</p>;
}

function ConnectivitySummary({ diag, onOpen }: { diag: ConnectivityDiagnostics; onOpen?: () => void }) {
  const relays = diag.relays ?? [];
  const home = relays.find((item) => item.home);
  const transit = diag.transit;
  const transitState: { label: string; tone: BadgeTone } = !transit
    ? { label: "未知", tone: "unknown" }
    : transit.local_enabled && transit.admin_authorized
      ? { label: "已启用且获授权", tone: "teal" }
      : transit.local_enabled
        ? { label: "本机已开·待授权", tone: "warn" }
        : { label: "未启用", tone: "unknown" };
  return (
    <>
      <dl className="overview-facts">
        <dt>配置修订号</dt>
        <dd>{diag.config_revision == null ? <Badge tone="unknown">未下发</Badge> : <span className="mono">{`rev #${diag.config_revision}`}</span>}</dd>
        <dt>主中继</dt>
        <dd>{home ? <span className="mono">{home.id}</span> : <Badge tone="unknown">无</Badge>}</dd>
        <dt>Peer Transit</dt>
        <dd><Badge tone={transitState.tone} dot>{transitState.label}</Badge></dd>
      </dl>
      <ReadAt value={diag.readAt ?? diag.at} />
      {onOpen && <button type="button" onClick={onOpen}>打开中继与转接设置</button>}
    </>
  );
}

function ObservedTopology({ diag }: { diag: ConnectivityDiagnostics }) {
  const active = (diag.peers ?? []).filter((peer) => peer.online && peer.active_path);
  const relays = (diag.relays ?? []).filter((relay) => relay.connected);
  const forwarding = diag.transit?.active ?? [];
  return (
    <>
      <p className="muted">只显示本机观测到的路径，不代表全网拓扑。未观测到路径不等于设备离线。</p>
      <h3>到对端的活跃路径</h3>
      {!active.length ? <p className="muted">当前未观测到对端活跃路径。</p> : (
        <ul className="overview-list overview-paths">
          {active.map((peer) => (
            <li key={peer.name}>
              <span className="mono">{diag.node} → {peer.name}</span>
              <Badge tone="teal">{peer.active_path === "transit" ? "同伴转接" : pathKind(peer.active_path)}</Badge>
              <span className="metadata">RTT {peer.rtt_ms != null && Number.isFinite(peer.rtt_ms) && peer.rtt_ms >= 0
                ? `${peer.rtt_ms} ms` : "未测"}</span>
            </li>
          ))}
        </ul>
      )}
      <h3>本机已连接的中继</h3>
      <p className="muted">与某个中继相连，不代表上面的对端流量经过它。</p>
      {!relays.length ? <p className="muted">当前未报告已连接的中继。</p> : (
        <ul className="overview-list overview-paths">
          {relays.map((relay) => <li key={relay.id}><span className="mono">{diag.node} → {relay.id}</span><Badge tone="teal">已连接</Badge></li>)}
        </ul>
      )}
      <h3>本机承载的同伴转接</h3>
      {!forwarding.length ? <p className="muted">当前没有报告经过本机的转接会话。</p> : (
        <ul className="overview-list overview-paths">
          {forwarding.map((session, index) => (
            <li key={`${session.requester}:${session.target}:${session.started_at}:${index}`}>
              <span className="mono">{session.requester} → {diag.node} → {session.target}</span>
              <Badge tone="teal">承载中</Badge>
            </li>
          ))}
        </ul>
      )}
      <ReadAt value={diag.readAt ?? diag.at} />
    </>
  );
}
