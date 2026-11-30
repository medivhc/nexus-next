import { useEffect, useState } from "react";
import { createRoot } from "react-dom/client";
import { ServiceDiagnostics } from "../apps/nexus-management/src/shared/ServiceDiagnostics";
import type { ServiceDiagnosticsData } from "../apps/nexus-management/src/shared/ServiceDiagnostics";

type DeviceReport = { reachable: true | null; kind: string | null; observed_at: number | null; error: string | null };
type Service = { name: string; proto: string };
type HealthObservation = {
  probe_type: string | null;
  reachable: boolean | null;
  connect_ms: number | null;
  ttfb_ms: number | null;
  total_ms: number | null;
  observed_at: number | null;
  state: "unknown" | "observed" | "stale";
  error: string | null;
  source: string;
};
type HealthResult = { health: HealthObservation | null; error: string | null };
type ServiceOpening = { href: string } | { action: () => void };
type Session = {
  diagnostic_path: (device: string) => Promise<string>;
  diagnostic_services: (device: string) => Promise<string>;
  service_health: (device: string, service: string) => Promise<string>;
};

const HEALTH_SAMPLE_TTL = 5 * 60_000;

const queryErrors: Record<string, string> = {
  denied: "没有访问权限",
  unreachable: "网页门户无法连接设备",
  unsupported_version: "设备版本不支持该查询",
  unavailable: "服务已不可用",
};

const healthErrors: Record<string, string> = {
  check_unconfigured: "该协议未配置有效的探测方式",
  rate_limited: "检查过于频繁",
  node_unreachable: "检查时无法连接设备",
  service_refused: "服务拒绝连接",
  connect_timeout: "服务连接超时",
  response_timeout: "服务响应超时",
  invalid_response: "服务健康回应无效",
  http_status: "健康检查未收到成功的 HTTP 状态",
  reply_mismatch: "服务回应与已配置的检查不符",
  relay_unavailable: "检查时中继不可达",
  service_unreachable: "服务不可达",
};
type Props = {
  session: Session;
  device: string;
  prepareOpening: (service: Service) => Promise<ServiceOpening | null>;
};

function deviceState(report: DeviceReport | null) {
  if (!report) return "正在查询设备…";
  if (report.reachable) return "网页门户可达";
  switch (report.error) {
    case "denied": return "无权查看设备状态";
    case "unreachable": return "网页门户无法连接设备·在线状态未知";
    case "unsupported_version": return "设备版本不支持该查询";
    default: return "设备状态不可用";
  }
}

function PortalDiagnostics({ session, device, prepareOpening }: Props) {
  const [refresh, setRefresh] = useState(0);
  const [report, setReport] = useState<DeviceReport | null>(null);
  const [services, setServices] = useState<Service[] | null>(null);
  const [servicesError, setServicesError] = useState<string | null>(null);
  const [selection, setSelection] = useState("");
  const [opening, setOpening] = useState<{ service: string; link: ServiceOpening | null; failed: boolean } | null>(null);
  const [healthResult, setHealthResult] = useState<{ service: string; report: HealthResult } | null>(null);

  useEffect(() => {
    let active = true;
    session.diagnostic_path(device).then((raw) => JSON.parse(raw)).then((value) => {
      if (active) setReport(value);
    }).catch(() => {
      if (active) setReport({ reachable: null, kind: null, observed_at: null, error: "unknown" });
    });
    session.diagnostic_services(device).then((raw) => JSON.parse(raw)).then(({ services, error }) => {
      if (!active) return;
      if (services) setServices(services);
      else setServicesError(queryErrors[error] ?? "服务列表不可用");
    }).catch(() => {
      if (active) setServicesError("服务列表不可用");
    });
    return () => { active = false; };
  }, [session, device, refresh]);

  const service = services?.find(({ name }) => name === selection);
  useEffect(() => {
    if (!service) return;
    let active = true;
    prepareOpening(service).then((link) => {
      if (active) setOpening({ service: service.name, link, failed: false });
    }).catch(() => {
      if (active) setOpening({ service: service.name, link: null, failed: true });
    });
    session.service_health(device, service.name).then((raw) => JSON.parse(raw)).then((report) => {
      if (active) setHealthResult({ service: service.name, report });
    }).catch(() => {
      if (active) setHealthResult({ service: service.name, report: { health: null, error: "unknown" } });
    });
    return () => { active = false; };
  }, [service, session, device, prepareOpening]);

  useEffect(() => {
    const observation = healthResult?.report.health;
    if (!healthResult || !observation || observation.state !== "observed" || observation.observed_at == null) return;
    const remaining = Math.min(HEALTH_SAMPLE_TTL, Math.max(0, observation.observed_at + HEALTH_SAMPLE_TTL - Date.now()));
    const timer = setTimeout(() => {
      setHealthResult((current) => current === healthResult ? {
        ...healthResult,
        report: { ...healthResult.report, health: { ...observation, state: "stale" } },
      } : current);
    }, remaining);
    return () => clearTimeout(timer);
  }, [healthResult]);

  const selectedHealth = healthResult?.service === selection ? healthResult.report : null;
  const health = selectedHealth?.health;

  const data: ServiceDiagnosticsData = {
    device,
    service: service?.name,
    protocol: service?.proto,
    path: {
      kind: report?.kind ?? null,
      source: "网页节点经锚点访问",
      observedAt: report?.observed_at ?? null,
      rttMs: null,
    },
    health: health ? {
      probeType: health.probe_type ?? "",
      reachable: health.reachable,
      connectMs: health.connect_ms,
      ttfbMs: health.ttfb_ms,
      totalMs: health.total_ms,
      observedAt: health.observed_at,
      state: health.state,
      error: health.error ? healthErrors[health.error] ?? "检查失败" : null,
    } : undefined,
  };
  const selectedOpening = opening?.service === selection ? opening : null;

  return (
    <>
      <div className="bar">
        <span role="status">{deviceState(report)}</span>
        <button type="button" className="secondary" disabled={!report || (!services && !servicesError)} onClick={() => {
          setReport(null);
          setServices(null);
          setServicesError(null);
          setOpening(null);
          setHealthResult(null);
          setRefresh((count) => count + 1);
        }}>刷新</button>
      </div>
      <div className="diagnostic-select">
        {servicesError ? <p role="status">{servicesError}</p> : !services ? <p>正在查询服务…</p> : services.length === 0 ? <p>没有已获授权的服务</p> : (
          <label>已授权服务
            <select value={selection} onChange={(event) => { setOpening(null); setHealthResult(null); setSelection(event.currentTarget.value); }}>
              <option value="">选择服务查看诊断</option>
              {services.map(({ name, proto }) => <option key={name} value={name}>{name} · {proto.toUpperCase()}</option>)}
            </select>
          </label>
        )}
      </div>
      <ServiceDiagnostics data={data} />
      {service && !selectedHealth && <p role="status">正在查询发布设备的健康记录…</p>}
      {service && selectedHealth?.error && <p role="status">{queryErrors[selectedHealth.error] ?? "服务健康记录不可用"}</p>}
      {service && health?.observed_at != null && <p className="muted">服务观测来源：发布设备 {health.source}</p>}
      {service && selectedOpening?.failed && <p role="status">无法准备服务的打开入口</p>}
      {service && selectedOpening && !selectedOpening.failed && !selectedOpening.link && <p>用原生客户端打开此协议的服务</p>}
      {service && selectedOpening?.link && ("href" in selectedOpening.link
        ? <a className="svc" href={selectedOpening.link.href} target="_blank" rel="noopener noreferrer">打开服务 ↗</a>
        : <button type="button" onClick={selectedOpening.link.action}>打开服务</button>)}
    </>
  );
}

export function mountDiagnostics(target: HTMLElement, props: Props) {
  const root = createRoot(target);
  root.render(<PortalDiagnostics {...props} />);
  return () => root.unmount();
}
