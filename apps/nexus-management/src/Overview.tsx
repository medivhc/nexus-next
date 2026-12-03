import type { ReactNode } from "react";
import { query } from "./api";
import type { ConnectivityDiagnostics } from "./api";
import { observationTime } from "./shared/ServiceDiagnostics";
import { Response, useRequest } from "./shared/request";
import type { Load } from "./shared/request";
import { Badge } from "./shared/ui";
import type { BadgeTone } from "./shared/ui";

type Target = "devices" | "enrollment" | "connectivity";

// R163：总览与拓扑。每张卡片独立读取，失败只影响自己；没有数据源的项目如实标为“未接入”。
export function Overview({ refresh, onNavigate }: { refresh: number; onNavigate: (tab: Target) => void }) {
  const devices = useRequest(() => query("devices", {}), [refresh]);
  const doctor = useRequest(() => query("connectivity_doctor", { node: null }), [refresh]);
  const enrollment = useRequest(() => query("enrollment_list", {}), [refresh]);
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
                  <li key={item.id}>
                    <span className="mono">{item.name}</span>
                    <Badge tone={item.online ? "teal" : "unknown"} dot>
                      {item.online ? "在线" : "离线"}{item.isSelf ? " · 本机" : ""}
                    </Badge>
                  </li>
                ))}
              </ul>
              <ReadAt value={readAt} />
              <button type="button" onClick={() => onNavigate("devices")}>打开设备列表</button>
            </>
          );
        }}
      </Card>

      <Card title="连通性概览" state={doctor}>
        {(diag) => <ConnectivitySummary diag={diag} onOpen={() => onNavigate("connectivity")} />}
      </Card>

      <Card title="待办" state={enrollment}>
        {({ records, readAt }) => {
          const pending = (records ?? []).filter((item) => item.status === "pending").length;
          return (
            <>
              <p className="overview-kpi">{pending ? `${pending} 个入网申请待审批` : "没有待审批的入网申请"}</p>
              <ReadAt value={readAt} />
              <button type="button" onClick={() => onNavigate("enrollment")}>去审批</button>
            </>
          );
        }}
      </Card>

      <section className="panel overview-card" aria-label="尚未接入">
        <h2>尚未接入</h2>
        <p className="muted">以下信息还没有后端数据源，接入前不显示任何推测值。</p>
        <dl className="overview-pending">
          <dt>守护方式</dt><dd><Badge tone="unknown">未接入</Badge></dd>
          <dt>根身份恢复就绪</dt><dd><Badge tone="unknown">未接入</Badge></dd>
          <dt>同机分组与能力标签</dt><dd><Badge tone="unknown">未接入</Badge></dd>
        </dl>
      </section>
    </section>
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

function ConnectivitySummary({ diag, onOpen }: { diag: ConnectivityDiagnostics; onOpen: () => void }) {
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
      <button type="button" onClick={onOpen}>打开中继与转接设置</button>
    </>
  );
}
