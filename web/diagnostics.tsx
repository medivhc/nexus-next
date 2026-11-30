import { useEffect, useState } from "react";
import { createRoot } from "react-dom/client";
import { ServiceDiagnostics } from "../apps/nexus-management/src/shared/ServiceDiagnostics";
import type { ServiceDiagnosticsData } from "../apps/nexus-management/src/shared/ServiceDiagnostics";

type DeviceReport = { reachable: true | null; kind: string | null; observed_at: number | null; error: string | null };
type Service = { name: string; proto: string };
type ServiceOpening = { href: string } | { action: () => void };
type Session = {
  diagnostic_path: (device: string) => Promise<string>;
  services: (device: string) => Promise<string>;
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
  const [servicesUnavailable, setServicesUnavailable] = useState(false);
  const [selection, setSelection] = useState("");
  const [opening, setOpening] = useState<{ service: string; link: ServiceOpening | null; failed: boolean } | null>(null);

  useEffect(() => {
    let active = true;
    session.diagnostic_path(device).then((raw) => JSON.parse(raw)).then((value) => {
      if (active) setReport(value);
    }).catch(() => {
      if (active) setReport({ reachable: null, kind: null, observed_at: null, error: "unknown" });
    });
    session.services(device).then((raw) => JSON.parse(raw)).then((list) => {
      if (active) setServices(list);
    }).catch(() => {
      if (active) setServicesUnavailable(true);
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
    return () => { active = false; };
  }, [service, prepareOpening]);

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
  };
  const selectedOpening = opening?.service === selection ? opening : null;

  return (
    <>
      <div className="bar">
        <span role="status">{deviceState(report)}</span>
        <button type="button" className="secondary" disabled={!report || (!services && !servicesUnavailable)} onClick={() => {
          setReport(null);
          setServices(null);
          setServicesUnavailable(false);
          setOpening(null);
          setRefresh((count) => count + 1);
        }}>刷新</button>
      </div>
      <div className="diagnostic-select">
        {servicesUnavailable ? <p>服务列表不可用</p> : !services ? <p>正在查询服务…</p> : services.length === 0 ? <p>没有已获授权的服务</p> : (
          <label>已授权服务
            <select value={selection} onChange={(event) => { setOpening(null); setSelection(event.currentTarget.value); }}>
              <option value="">选择服务查看诊断</option>
              {services.map(({ name, proto }) => <option key={name} value={name}>{name} · {proto.toUpperCase()}</option>)}
            </select>
          </label>
        )}
      </div>
      <ServiceDiagnostics data={data} />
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
