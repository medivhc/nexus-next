import { Fragment, useEffect, useRef, useState } from "react";
import type { FormEvent } from "react";
import { errorText, isAndroidApp, openService, query } from "./api";
import type { Device, Flow, LocalForward, Path, Service, ServiceHealth } from "./api";
import { LocalShares } from "./LocalShares";
import { LocalServicePublish } from "./LocalServicePublish";
import { milliseconds, observationTime, pathKind, ServiceDiagnostics } from "./shared/ServiceDiagnostics";
import { RouteEditor } from "./RouteEditor";
import { AppRoutingPanel } from "./AppRoutingPanel";
import { RoutePrediction } from "./RoutePrediction";
import { DnsPanel } from "./DnsPanel";
import { EnrollmentPanel } from "./EnrollmentPanel";
import { LocalConfirmation, ManagedNode } from "./ManagedNode";
import { ProxyEnginePanel } from "./ProxyEnginePanel";
import { ConnectivityPanel } from "./ConnectivityPanel";
import { FlowEvidence } from "./FlowEvidence";
import { TerminalPanel } from "./TerminalPanel";
import { Overview } from "./Overview";
import { VaultPanel } from "./VaultPanel";
import { QuestionsPanel } from "./QuestionsPanel";
import { RecoverySharesPanel } from "./RecoverySharesPanel";
import { InboxPanel } from "./InboxPanel";
import { SensorsPanel } from "./SensorsPanel";
import { NetworkSettings } from "./NetworkSettings";
import { SignedApprovalPanel } from "./SignedApprovalPanel";
import { Response, useRequest } from "./shared/request";
import { BrandMark, NavIcon, ThemeToggle } from "./shared/ui";
import { useTheme } from "./theme";

type Tab = "overview" | "devices" | "terminal" | "managed" | "enrollment" | "connectivity" | "proxy" | "flows" | "rules" | "dns" | "vault" | "questions" | "recovery" | "inbox" | "signed" | "network" | "sensors" | "apps";
type Section = { title: string; pages: { id: Tab; title: string }[] };
// R163：七大分区（docs/design/DESIGN.md §5.1），页面按钮名称沿用旧标签页。
const sections: Section[] = [
  { title: "总览与拓扑", pages: [{ id: "overview", title: "总览与拓扑" }] },
  { title: "设备与服务", pages: [{ id: "devices", title: "设备与服务" }, { id: "terminal", title: "终端" }] },
  { title: "路由与分流", pages: [{ id: "rules", title: "规则诊断" }, { id: "apps", title: "应用分流" }, { id: "dns", title: "DNS 规则" }, { id: "proxy", title: "代理订阅" }] },
  { title: "连接与诊断", pages: [{ id: "flows", title: "实际连接" }] },
  { title: "跨节点管理", pages: [{ id: "managed", title: "跨节点管理" }] },
  { title: "安全与凭据", pages: [{ id: "enrollment", title: "入网审批" }, { id: "inbox", title: "收件箱" }, { id: "questions", title: "agent 提问" }, { id: "signed", title: "签名审批" }, { id: "sensors", title: "手机传感器" }, { id: "vault", title: "Vault" }, { id: "recovery", title: "恢复分片" }] },
  { title: "网络设置", pages: [{ id: "network", title: "网络参数" }, { id: "connectivity", title: "连通韧性" }] },
];

// 阶段 2：移动端 WebView 只渲染内容面板，底栏归属由原生「连接 / 设备 / 路由 / 安全 / 诊断」决定。
// 原先嵌套在「代理订阅」里的规则/DNS 已提升到「路由」；跨节点管理归「设备」；连通性归「诊断」。
const mobileSections: Record<string, { pages: Tab[]; start: Tab }> = {
  "#mobile-devices": { pages: ["devices", "terminal", "managed", "overview"], start: "devices" },
  "#mobile-topology": { pages: ["devices", "terminal", "managed", "overview"], start: "overview" },
  "#mobile-routes": { pages: ["apps", "rules", "dns", "proxy"], start: "apps" },
  // 原生「路由 → 代理订阅」独立入口：只放代理订阅（ProxyEnginePanel 含统一分流预检）。
  "#mobile-proxy": { pages: ["proxy"], start: "proxy" },
  "#mobile-diagnostics": { pages: ["flows", "connectivity"], start: "flows" },
  "#mobile-security": { pages: ["enrollment", "inbox", "questions", "signed", "vault", "recovery", "managed"], start: "enrollment" },
  // R140：Android 审批与提问通知点进来落在收件箱。
  "#mobile-inbox": { pages: ["inbox", "questions"], start: "inbox" },
  // R141：Android「安全 → 手机传感器」打开的页面（放行仍在收件箱）。
  "#sensors": { pages: ["sensors", "inbox"], start: "sensors" },
};

const DECISION_LABEL: Record<string, string> = {
  direct: "直连",
  reject: "拒绝阻断",
  exit: "经出口设备转发",
  policy: "按出口策略转发",
  adaptive: "自适应选路",
  socks5_upstream: "经上游 SOCKS5 代理",
  service: "Nexus 私有服务直达",
  dns_default: "DNS 默认解析",
  dns_bad_internal_name: "非法 .internal 名称（需 服务.设备.internal 三段式）",
  dns_unknown_internal_device: "未知 .internal 设备（名册中无此设备）",
};

const REASON_LABEL: Record<string, string> = {
  no_matching_rule: "未命中自定义规则（走默认出站）",
  unified_rule: "命中统一分流规则",
  unified_match: "命中统一分流的终止 MATCH",
  dns_policy: "DNS 策略已阻断出站",
  matched_rule: "命中自定义路由规则",
  internal_service: "命中 .internal 私有服务",
  bad_internal_name: "非法 .internal 域名格式",
  default_outbound: "按全局默认公网出站",
  app_route: "命中按应用分流规则",
  fail_closed: "触发 Fail-Closed 保护阻断",
};

function describeDecision(raw: string | null | undefined): string {
  if (!raw) return "未记录";
  if (DECISION_LABEL[raw]) return DECISION_LABEL[raw];
  if (raw.startsWith("dns_block_nxdomain:")) return `DNS 规则阻断（NXDOMAIN · ${raw.slice(19)}）`;
  if (raw.startsWith("dns_block_nodata:")) return `DNS 规则阻断（空应答 · ${raw.slice(17)}）`;
  if (raw.startsWith("dns_override:")) return `DNS 规则覆写（${raw.slice(13)}）`;
  if (raw.startsWith("dns_allow:")) return `DNS 规则放行（${raw.slice(10)}）`;
  return `未知（${raw}）`;
}

function describeReason(raw: string | null | undefined): string {
  if (!raw) return "未记录";
  return REASON_LABEL[raw] ?? `未知（${raw}）`;
}

function formatBytes(bytes: number) {
  return `${new Intl.NumberFormat("zh-CN", { maximumFractionDigits: 1 }).format(bytes / 1024)} KiB`;
}

function initialTab(): Tab {
  const mobile = mobileSections[location.hash];
  if (mobile) return mobile.start;
  switch (location.hash) {
    case "#confirm": return "managed";
    case "#enrollment": return "enrollment";
    case "#devices": return "devices";
    case "#questions": return "questions";
    case "#recovery": return "recovery";
    case "#inbox": return "inbox";
    case "#signed-approval": return "signed";
    case "#app-routing": return "apps";
    default: return "overview";
  }
}

export function App() {
  // R153：Android“需要你确认”通知打开的是 #confirm，直接到本机确认区。
  const [mobile] = useState(() => mobileSections[location.hash]);
  const [confirmFocus, setConfirmFocus] = useState(() => location.hash === "#confirm");
  const [tab, setTab] = useState<Tab>(initialTab);
  // F-1：首次访问时挂载，切换 tab 时用 hidden 保持表单状态不丢失。
  const [visited, setVisited] = useState<Set<Tab>>(() => new Set([initialTab()]));
  const [devicesVisit, setDevicesVisit] = useState(0);
  function selectTab(next: Tab) {
    // These panels stay mounted. Re-entering must not reuse a pre-rebuild roster snapshot.
    if (mobile && !mobile.pages.includes(next)) return;
    if (next === "devices") setDevicesVisit((n) => n + 1);
    setConfirmFocus(false);
    setVisited((prev) => (prev.has(next) ? prev : new Set(prev).add(next)));
    setTab(next);
  }
  useEffect(() => {
    const onHash = () => {
      if (location.hash === "#confirm") {
        setVisited((prev) => (prev.has("managed") ? prev : new Set(prev).add("managed")));
        setTab("managed");
        setConfirmFocus(true);
      } else if (location.hash === "#questions") {
        // R139：Android“有问题要问你”通知打开的是 #questions。
        setVisited((prev) => (prev.has("questions") ? prev : new Set(prev).add("questions")));
        setTab("questions");
        setConfirmFocus(false);
      } else if (location.hash === "#inbox" || location.hash === "#mobile-inbox") {
        // R140：通知再次点进来时回到收件箱并立即刷新。
        setVisited((prev) => (prev.has("inbox") ? prev : new Set(prev).add("inbox")));
        setTab("inbox");
        setConfirmFocus(false);
        setRefresh((n) => n + 1);
      } else if (location.hash === "#sensors") {
        // R141：Android「安全 → 手机传感器」再次进入。
        setVisited((prev) => (prev.has("sensors") ? prev : new Set(prev).add("sensors")));
        setTab("sensors");
        setConfirmFocus(false);
      } else if (location.hash === "#enrollment") {
        setVisited((prev) => (prev.has("enrollment") ? prev : new Set(prev).add("enrollment")));
        setTab("enrollment");
        setConfirmFocus(false);
      }
    };
    const onActivate = () => setRefresh((n) => n + 1);
    const onShowEnrollment = () => {
      if (mobile?.start === "enrollment") selectTab("enrollment");
    };
    const onShowTopology = () => {
      if (mobile?.pages.includes("overview")) {
        (window as Window & { __nexusShowTopology?: boolean }).__nexusShowTopology = false;
        selectTab("overview");
      }
    };
    window.addEventListener("nexus-show-topology", onShowTopology);
    if ((window as Window & { __nexusShowTopology?: boolean }).__nexusShowTopology) onShowTopology();
    window.addEventListener("hashchange", onHash);
    window.addEventListener("nexus-pane-activate", onActivate);
    window.addEventListener("nexus-show-enrollment", onShowEnrollment);
    return () => {
      window.removeEventListener("nexus-show-topology", onShowTopology);
      window.removeEventListener("hashchange", onHash);
      window.removeEventListener("nexus-pane-activate", onActivate);
      window.removeEventListener("nexus-show-enrollment", onShowEnrollment);
    };
  }, []);
  const [refresh, setRefresh] = useState(0);
  const { preference, setPreference } = useTheme();
  const section = sections.find((item) => item.pages.some((page) => page.id === tab))!;
  const title = section.pages.find((page) => page.id === tab)!.title;
  return (
    <div className={mobile ? "workspace workspace-mobile-pane" : "workspace"}>
      {!mobile && <aside className="sidebar">
        <div className="brand-header">
          <BrandMark />
          <p className="brand">Nexus<span>本机管理</span></p>
        </div>
        <nav aria-label="管理导航">
          {sections.map((group) => {
            const single = group.pages.length === 1 && group.pages[0].title === group.title;
            return (
              <div key={group.title} role="group" aria-label={group.title} className={single ? "nav-group" : "nav-group nav-group-nested"}>
                {!single && <p className="nav-caption" aria-hidden="true">{group.title}</p>}
                {group.pages.map((item) => (
                  <button
                    key={item.id}
                    type="button"
                    aria-current={tab === item.id ? "page" : undefined}
                    onClick={() => selectTab(item.id)}
                  >
                    <NavIcon id={item.id} />
                    <span>{item.title}</span>
                  </button>
                ))}
              </div>
            );
          })}
        </nav>
        <div className="sidebar-footer">
          <ThemeToggle preference={preference} onChange={setPreference} />
        </div>
      </aside>}
      <main>
        {mobile && mobile.pages.length > 1 && <nav className="mobile-pane-nav" aria-label="本栏功能">
          {mobile.pages.filter((id) => !(mobile.start === "enrollment" && id === "managed")).map((id) => {
            const label = sections.flatMap((group) => group.pages).find((page) => page.id === id)!.title;
            return <button type="button" key={id} aria-current={tab === id && !confirmFocus ? "page" : undefined}
              onClick={() => selectTab(id)}>{label}</button>;
          })}
          {mobile.start === "enrollment" && <button type="button" aria-current={confirmFocus ? "page" : undefined}
            onClick={() => { selectTab("managed"); setConfirmFocus(true); }}>本机确认</button>}
        </nav>}
        <header className="page-heading">
          <div>
            {section.title !== title && <p className="page-eyebrow">{section.title}</p>}
            <h1>{title}</h1>
          </div>
          {tab !== "rules" && tab !== "managed" && <button type="button" onClick={() => setRefresh((n) => n + 1)}>刷新</button>}
        </header>
        {visited.has("overview") && <div hidden={tab !== "overview"}><Overview refresh={refresh} onNavigate={selectTab} canNavigate={(next) => !mobile || mobile.pages.includes(next)} /></div>}
        {visited.has("devices") && <div hidden={tab !== "devices"}><Devices refresh={refresh} visit={devicesVisit} /></div>}
        {visited.has("terminal") && <div hidden={tab !== "terminal"}><TerminalPanel refresh={refresh} /></div>}
        {tab === "managed" && confirmFocus && <>
          <LocalConfirmation />
          <button type="button" onClick={() => setConfirmFocus(false)}>查看跨节点管理</button>
        </>}
        {visited.has("managed") && !confirmFocus && <div hidden={tab !== "managed"}><Devices refresh={0} managed /></div>}
        {visited.has("enrollment") && <div hidden={tab !== "enrollment"}><EnrollmentPanel refresh={refresh} /></div>}
        {visited.has("connectivity") && <div hidden={tab !== "connectivity"}><ConnectivityPanel refresh={refresh} /></div>}
        {visited.has("proxy") && <div hidden={tab !== "proxy"}><ProxyEnginePanel refresh={refresh} /></div>}
        {visited.has("flows") && <div hidden={tab !== "flows"}><Flows refresh={refresh} active={tab === "flows"} onDoctor={() => selectTab("connectivity")} /></div>}
        {visited.has("dns") && <div hidden={tab !== "dns"}><DnsPanel refresh={refresh} /></div>}
        {visited.has("rules") && <div hidden={tab !== "rules"}><Rules /></div>}
        {visited.has("apps") && <div hidden={tab !== "apps"}><AppRoutingPanel refresh={refresh} /></div>}
        {visited.has("vault") && <div hidden={tab !== "vault"}><VaultPanel refresh={refresh} /></div>}
        {visited.has("inbox") && <div hidden={tab !== "inbox"}><InboxPanel refresh={refresh} active={tab === "inbox"} /></div>}
        {visited.has("sensors") && <div hidden={tab !== "sensors"}><SensorsPanel refresh={refresh} /></div>}
        {visited.has("questions") && <div hidden={tab !== "questions"}><QuestionsPanel refresh={refresh} active={tab === "questions"} /></div>}
        {visited.has("recovery") && <div hidden={tab !== "recovery"}><RecoverySharesPanel refresh={refresh} active={tab === "recovery"} /></div>}
        {visited.has("signed") && <div hidden={tab !== "signed"}><SignedApprovalPanel refresh={refresh} active={tab === "signed"} /></div>}
        {visited.has("network") && <div hidden={tab !== "network"}><NetworkSettings refresh={refresh} onConnectivity={() => selectTab("connectivity")} /></div>}
      </main>
    </div>
  );
}

function Devices({ refresh, visit = 0, managed }: { refresh: number; visit?: number; managed?: boolean }) {
  const state = useRequest(() => query("devices", {}), [refresh, visit]);
  const [selected, setSelected] = useState<string>();
  // R192: publish 入口在设备页层统一渲染，revision 提升到这里，
  // 发布/取消后仍能刷新详情区的已发布服务列表。
  const [serviceRevision, setServiceRevision] = useState(0);
  return (
    <Response state={state}>
      {({ devices, readAt }) => {
        if (!devices.length) return <p className="notice">当前网络没有设备。请先在 Nexus 中创建或加入网络。</p>;
        const device = devices.find((item) => item.id === selected) ?? devices.find((item) => !item.isSelf) ?? devices[0];
        const self = devices.find((item) => item.isSelf);
        return (
          <>
            <p className="metadata">{state.error ? "保留上次设备状态 · " : ""}读取时间 {observationTime(readAt)}</p>
            <div className={!managed && self ? "device-layout device-layout-publish" : "device-layout"}>
              <section className="panel device-list" aria-label="设备列表">
                <h2>设备</h2>
                <ul className="choices">
                  {devices.map((item) => (
                    <li key={item.id}>
                      <button
                        type="button"
                        className="choice"
                        aria-pressed={item.id === device.id}
                        onClick={() => setSelected(item.id)}
                      >
                        <strong>{item.name}</strong>
                        <span className={item.online ? "online" : "muted"}>
                          {item.online ? "在线" : "离线"}{item.isSelf ? " · 本机" : ""}
                          {item.role ? ` · ${roleLabel(item.role)}` : ""}
                        </span>
                        {(item.capabilities?.length || item.sameHostAs?.length) ? (
                          <span className="muted">
                            {(item.capabilities ?? []).map((c) => `[${c}]`).join(" ")}
                            {item.sameHostAs?.length ? ` 同机：${item.sameHostAs.join("、")}` : ""}
                          </span>
                        ) : null}
                      </button>
                    </li>
                  ))}
                </ul>
              </section>
              {/* R192: 只要有本机设备就直接展示发布入口，不依赖选中本机；
                  渲染在设备列表之后、详情区之前，移动端少滚动（桌面端靠
                  device-layout-publish 把面板与详情叠进右列，见 style.css）。
                  跨节点管理（managed）管的是别的节点，不在这里发布本机端口。 */}
              {!managed && self && (
                <div className="device-publish">
                  <LocalServicePublish
                    selfName={self.name}
                    onPublished={() => setServiceRevision((n) => n + 1)}
                  />
                </div>
              )}
              {managed
                ? <ManagedNode key={device.id} device={device} devices={devices} />
                : <div key={device.id} className="detail-layout">
                    <DeviceDetail device={device} refresh={refresh} serviceRevision={serviceRevision} />
                    {device.isSelf && <LocalShares refresh={refresh} />}
                  </div>}
            </div>
          </>
        );
      }}
    </Response>
  );
}

function DeviceDetail({ device, refresh, serviceRevision }: { device: Device; refresh: number; serviceRevision: number }) {
  const paths = useRequest<{ paths: Path[]; readAt: number | null }>(
    () => device.isSelf ? Promise.resolve({ paths: [], readAt: null }) : query("paths", { device: device.id }),
    [device.id, device.isSelf, refresh],
  );
  const services = useRequest(() => query("services", { device: device.id }), [device.id, refresh, serviceRevision]);
  const [selectedPath, setSelectedPath] = useState(0);
  const [selectedService, setSelectedService] = useState<string>();
  return (
    <div className="detail-layout">
      <section className="panel">
        <h2>{device.name}</h2>
        <div className="route-strip">
          <span>本机</span>
          <span className="route-link">{device.isSelf ? "本机设备" : pathKind(device.kind)}</span>
          <span>{device.name}</span>
        </div>
        <dl className="facts">
          <dt>状态</dt><dd>{device.online ? "在线" : "离线"}</dd>
          <dt>当前路径</dt><dd>{device.isSelf ? "本机" : pathKind(device.kind)}</dd>
          <dt>节点往返时间（daemon 采样）</dt><dd>{milliseconds(device.rttMs)}{!device.online && device.rttMs != null ? `（离线前样本 · ${observationTime(device.observedAt)}）` : ""}</dd>
          <dt>链路采样时间</dt><dd>{observationTime(device.observedAt)}</dd>
          <dt>信任角色</dt><dd>{device.role ? roleLabel(device.role) : "未知"}</dd>
          <dt>能力标签</dt><dd>{capabilitiesLabel(device.capabilities)}</dd>
          <dt>同机归属</dt><dd>{hostLabel(device)}</dd>
        </dl>
      </section>
      <section className="panel">
        <h2>链路详情</h2>
        <Response state={paths}>
          {({ paths: records, readAt }) => records.length
            ? <>
                <p className="metadata">读取时间 {observationTime(readAt)}</p>
                <label className="field">
                  候选路径
                  <select value={selectedPath < records.length ? selectedPath : 0} onChange={(event) => setSelectedPath(Number(event.target.value))}>
                    {records.map((record, index) =>
                      <option key={index} value={index}>{pathKind(record.kind)} · {record.remote}</option>,
                    )}
                  </select>
                </label>
                <PathDetail path={records[selectedPath] ?? records[0]} />
              </>
            : <p className="muted">{device.isSelf ? "本机没有对端路径。" : "尚无活动链路样本。"}</p>}
        </Response>
      </section>
      <section className="panel">
        <h2>已发布服务</h2>
        <Response state={services}>
          {({ services: records }) => {
            const service = records.find((item) => item.name === selectedService) ?? records[0];
            return service
              ? <>
                  <ul className="choices service-choices">
                    {records.map((item) => (
                      <li key={item.name}>
                        <button type="button" className="choice" aria-pressed={item.name === service.name} onClick={() => setSelectedService(item.name)}>
                          <strong>{item.name}</strong><span>{item.protocol.toUpperCase()}</span>
                        </button>
                      </li>
                    ))}
                  </ul>
                  <ServiceDetail key={service.name} device={device} service={service} />
                </>
              : <p className="muted">这台设备没有向当前身份发布可用服务。</p>;
          }}
        </Response>
      </section>
    </div>
  );
}

function PathDetail({ path }: { path: Path }) {
  return (
    <dl className="facts">
      <dt>本地接口地址</dt><dd className="mono">{path.local}</dd>
      <dt>对端地址或中继</dt><dd className="mono">{path.remote}</dd>
      <dt>路径往返时间估计</dt><dd className={path.rttMs == null ? "is-unmeasured-inline" : "mono"}>{milliseconds(path.rttMs)}</dd>
      <dt>发送与接收</dt><dd className="mono">{formatBytes(path.txBytes)} / {formatBytes(path.rxBytes)}</dd>
      <dt>计费网络</dt><dd>{path.metered ? "是" : "否"}</dd>
      <dt>选择原因</dt><dd>当前传输接口未提供选路原因</dd>
      <dt>路径采样时间</dt><dd className="mono">{observationTime(path.observedAt)}</dd>
    </dl>
  );
}

function ServiceDetail({ device, service }: { device: Device; service: Service }) {
  const [probe, setProbe] = useState(0);
  const health = useRequest(
    () => query("service_health", { device: device.id, service: service.name, probe: probe > 0 }),
    [device.id, service.name, probe],
  );
  const [opening, setOpening] = useState(false);
  const [opened, setOpened] = useState<Awaited<ReturnType<typeof openService>>>();
  const [copied, setCopied] = useState(false);
  const [failure, setFailure] = useState("");
  // R209：Android 上 http 服务映射到本机回环端口，这里显示端口、剩余时间与停止按钮。
  const android = isAndroidApp();
  const [forward, setForward] = useState<LocalForward>();
  const [, tick] = useState(0);
  async function loadForward() {
    if (!android) return;
    try {
      const state = await query("android_local_forward_state", {});
      setForward(state.forwards.find((row) => row.device === device.name && row.service === service.name));
    } catch {
      // 状态查不到时只是不显示这一行；打开与停止各自会报错。
    }
  }
  useEffect(() => { void loadForward(); }, [device.name, service.name, android]);
  useEffect(() => {
    if (!forward) return;
    const timer = window.setInterval(() => tick((n) => n + 1), 1000);
    return () => window.clearInterval(timer);
  }, [forward?.expires_at_ms, forward?.port]);
  const remaining = forward ? Math.max(0, Math.ceil((forward.expires_at_ms - Date.now()) / 1000)) : 0;
  useEffect(() => {
    if (forward && remaining === 0) void loadForward();
  }, [forward?.expires_at_ms, remaining === 0]);
  const result: ServiceHealth | undefined = health.value?.health;
  async function stopForward() {
    try {
      await query("android_local_forward_stop", { device: device.name, service: service.name });
      setForward(undefined);
      setOpened(undefined);
    } catch (error) {
      setFailure(errorText(error));
    }
  }
  async function open() {
    setOpening(true);
    setFailure("");
    setOpened(undefined);
    setCopied(false);
    try {
      setOpened(await openService(device.name, service.name));
      await loadForward();
    } catch (error) {
      setFailure(errorText(error));
    } finally {
      setOpening(false);
    }
  }
  async function copyAddress() {
    if (!opened) return;
    try {
      await navigator.clipboard.writeText(opened.address);
      setCopied(true);
    } catch {
      setFailure("无法访问剪贴板，可以选中服务地址后复制。");
    }
  }
  return (
    <div className="service-detail">
      <ServiceDiagnostics data={{
        device: device.name,
        service: service.name,
        protocol: service.protocol,
        path: {
          kind: device.kind,
          source: "本机 daemon",
          observedAt: device.observedAt,
          rttMs: device.rttMs,
        },
        health: result && {
          probeType: result.probe_type,
          reachable: result.reachable,
          connectMs: result.connect_ms,
          ttfbMs: result.ttfb_ms,
          totalMs: result.total_ms,
          observedAt: result.observed_at,
          state: result.state,
          error: result.error,
          source: result.source,
        },
      }} />
      <div className="actions">
        <button type="button" onClick={() => setProbe((n) => n + 1)} disabled={health.refreshing || (health.value === undefined && health.error === undefined)}>
          {probe > 0 && health.refreshing ? "检查中…" : "检查服务"}
        </button>
        <button className="primary" type="button" disabled={opening || !device.online} onClick={() => void open()}>
          {opening ? "连接中…" : "打开服务"}
        </button>
      </div>
      {health.error && <p className="notice" role="alert">{health.error}</p>}
      {failure && <p className="notice" role="alert">{failure}</p>}
      {opened && (
        <div className="service-address">
          <p role="status">{opened.launched ? "已交给本机应用" : "服务地址"} · <code className="mono">{opened.address}</code></p>
          {opened.note && <p>{opened.note}</p>}
          <button type="button" onClick={() => void copyAddress()}>{copied ? "已复制" : "复制地址"}</button>
        </div>
      )}
      {android && forward && (
        <div className="service-address">
          <p role="status">
            本机端口 <code className="mono">{forward.port}</code> · 剩余 {Math.floor(remaining / 60)}:{String(remaining % 60).padStart(2, "0")}{" "}
            <button type="button" onClick={() => void stopForward()}>停止本机转发</button>
          </p>
          <p className="muted">仅本机可访问，其他应用也能连；停止 Nexus、切换网络或到期后端口关闭。地址栏是 127.0.0.1:端口、Host 头不改写：只认自己域名的应用可能拒绝，绝对地址重定向到原域名会离开安全上下文。</p>
          {forward.last_error && <p className="notice" role="alert">最近一次连接被拒绝：{forward.last_error}</p>}
        </div>
      )}
    </div>
  );
}

function Flows({ refresh, active, onDoctor }: { refresh: number; active: boolean; onDoctor: () => void }) {
  const [live, setLive] = useState(true);
  const [visible, setVisible] = useState(() => !document.hidden);
  const [poll, setPoll] = useState(0);
  const state = useRequest(() => query("flows", {}), [refresh, poll]);
  const [lastRead, setLastRead] = useState<number>();
  useEffect(() => {
    const update = () => setVisible(!document.hidden);
    document.addEventListener("visibilitychange", update);
    return () => document.removeEventListener("visibilitychange", update);
  }, []);
  useEffect(() => {
    if (state.value !== undefined && !state.error && !state.refreshing) setLastRead(Date.now());
  }, [state.value, state.error, state.refreshing]);
  useEffect(() => {
    if (!active || !visible || !live || state.refreshing || (!state.value && !state.error)) return;
    // Schedule the next read after the last one settles to avoid stacking reads on a slow core.
    const timer = window.setTimeout(() => setPoll((n) => n + 1), 3000);
    return () => window.clearTimeout(timer);
  }, [active, visible, live, state]);
  const [selection, setSelection] = useState<string>();
  const detail = useRef<HTMLDivElement>(null);
  const [filter, setFilter] = useState("");
  const [group, setGroup] = useState<"app" | "target">("app");
  return (
    <section className="panel" aria-labelledby="flow-title">
      <header className="flow-toolbar">
        <div>
          <h2 id="flow-title">实时连接归因</h2>
          <p className="muted">本机最近的脱敏观测，不是规则预览或远端连接清单。</p>
          <p className="muted">{state.error ? "刷新失败，保留上次数据" : live ? "约每 3 秒刷新" : "自动刷新已暂停"}{lastRead !== undefined && <> · 上次读取：{observationTime(lastRead)}</>}</p>
        </div>
        <div className="actions">
          <button type="button" onClick={() => setLive((on) => !on)}>{live ? "暂停自动刷新" : "恢复自动刷新"}</button>
          <button type="button" disabled={state.refreshing} onClick={() => setPoll((n) => n + 1)}>刷新连接</button>
          <button type="button" onClick={onDoctor}>链路体检与事件</button>
        </div>
      </header>
      <Response state={state}>
        {({ flows }) => {
          const matches = flows.filter((flow) => [flow.target, flow.app_id, flow.protocol].some((item) => String(item ?? "").toLowerCase().includes(filter.trim().toLowerCase())));
          const selected = selection === undefined ? matches[0] : matches.find((flow) => String(flow.flow_id) === selection);
          const groups = new Map<string, number>();
          for (const flow of matches) {
            const name = group === "app" ? flow.app_id ?? "未归属（共享 UID / 系统流量）" : flow.target ?? "未知目标";
            groups.set(name, (groups.get(name) ?? 0) + 1);
          }
          return (
            <>
              <label className="field">按目标、应用或协议筛选<input value={filter} onChange={(event) => setFilter(event.target.value)} /></label>
              {matches.length > 0 && (
                <details>
                  <summary>分组统计 · 最近 {matches.length} 条匹配记录</summary>
                  <label className="field">统计依据
                    <select value={group} onChange={(event) => setGroup(event.target.value === "target" ? "target" : "app")}>
                      <option value="app">应用</option>
                      <option value="target">脱敏目标</option>
                    </select>
                  </label>
                  <dl className="facts flow-summary">
                    {Array.from(groups).map(([name, count]) => <Fragment key={name}><dt>{name}</dt><dd className="mono">{count} 条</dd></Fragment>)}
                  </dl>
                </details>
              )}
              <div className="flow-layout">
                {matches.length > 0 ? (
                  <ul className="choices" aria-label="连接列表">
                    {matches.map((flow) => (
                      <li key={String(flow.flow_id)}>
                        <button type="button" className="choice" aria-label={`连接 #${flow.flow_id} · ${flow.target || "目标未记录"} · ${flow.protocol} · ${flow.outcome}`} aria-pressed={String(flow.flow_id) === String(selected?.flow_id)} onClick={() => {
                          setSelection(String(flow.flow_id));
                          if (window.matchMedia("(max-width: 540px)").matches) {
                            window.requestAnimationFrame(() => {
                              // Show the heading of the chosen connection, not just any part of a tall detail panel.
                              detail.current?.focus({ preventScroll: true });
                              detail.current?.scrollIntoView({ block: "start" });
                            });
                          }
                        }}>
                          <strong className="mono">{flow.target || "目标未记录"}</strong><span>{flow.protocol} · {flow.outcome}</span>
                        </button>
                      </li>
                    ))}
                  </ul>
                ) : <p className="muted">{flows.length ? "没有匹配的连接。" : "还没有可显示的连接记录。"}</p>}
                {selected ? <div ref={detail} tabIndex={-1} role="region" aria-label={`所选连接归因 · 连接 #${selected.flow_id} · ${describeDecision(selected.decision)} · ${selected.app_id ?? "未归属"}`}><FlowDetail flow={selected} /></div> : selection !== undefined && <p className="muted">所选连接不在当前列表；请选择另一条连接。</p>}
              </div>
            </>
          );
        }}
      </Response>
    </section>
  );
}

function FlowDetail({ flow }: { flow: Flow }) {
  return (
    <div className="flow-detail-card">
      <h2>{`连接 #${flow.flow_id}`}</h2>
      <dl className="facts">
        <dt>采样时间</dt><dd className="mono">{observationTime(flow.observed_at)}</dd>
        <dt>入口 / 协议</dt><dd className="mono">{flow.ingress} / {flow.protocol}</dd>
        <dt>应用</dt><dd>{flow.app_id ?? "未归属（共享 UID / 系统流量）"}</dd>
        <dt>命中规则</dt><dd className="mono">{flow.matched_rule_id != null ? flow.matched_rule_id : formatUnmatchedRule(flow)}</dd>
        <dt>匹配依据</dt><dd>{formatRuleKind(flow.matched_rule_kind)}</dd>
        <dt>策略版本</dt><dd className="mono">{flow.policy_version}</dd>
        <dt>策略决策（单条连接观测）</dt><dd>{describeDecision(flow.decision)}</dd>
        <dt>授权出口</dt><dd>{flow.exit_device ?? flow.exit_identity ?? "未记录"}</dd>
        {flow.exit_device && flow.exit_identity && <><dt>出口身份</dt><dd className="mono">{flow.exit_identity}</dd></>}
        <dt>实际路径</dt><dd>{pathKind(flow.path_kind)}{flow.path_id && <> · {flow.path_id}</>}</dd>
        <dt>路径观测范围</dt><dd>{flow.path_scope === "overlay" ? "Nexus 链路" : flow.path_scope === "target" ? "到目标" : "未记录"}</dd>
        <dt>路径采样时间</dt><dd className="mono">{flow.path_observed_at ? observationTime(flow.path_observed_at) : "本路径不提供"}</dd>
        <dt>结果</dt><dd>{flow.outcome}{flow.error_code && <> · {flow.error_code}</>}</dd>
        <dt>原因</dt><dd>{describeReason(flow.decision_reason)}</dd>
        {flow.decision_detail && <><dt>决策说明</dt><dd>{flow.decision_detail}</dd></>}
        {flow.fallback_reason && <><dt>回退原因</dt><dd>{flow.fallback_reason}</dd></>}
      </dl>
      <FlowEvidence key={JSON.stringify([flow.flow_id, flow.observed_at, flow.path_observed_at, flow.exit_device])} flow={flow} />
    </div>
  );
}

function Rules() {
  return <div className="rules-layout">
    <RouteEditor />
    <RoutePrediction />
  </div>;
}

function roleLabel(role: "admin" | "member"): string {
  return role === "admin" ? "管理设备" : "成员";
}

function capabilitiesLabel(caps: string[] | null | undefined): string {
  if (caps == null) return "未知";
  return caps.length ? caps.map((c) => `[${c}]`).join(" ") : "无";
}

function hostLabel(device: Device): string {
  const host = device.host;
  if (!host || host.source === "unknown") return `未知${host?.reason ? `（${host.reason}）` : ""}`;
  const source = host.source === "manual" ? "手工标签" : "machine-id 摘要";
  const same = device.sameHostAs?.length ? `，同机：${device.sameHostAs.join("、")}` : "";
  return `${source} ${host.id}${same}`;
}

function formatUnmatchedRule(flow: Flow): string {
  switch (flow.decision_reason) {
    case "published_service": return "内部服务（.internal）";
    case "no_matching_rule": return "未命中（默认出站）";
    case "android_application_policy": return "按应用整体出口";
    case "matched_http_rule": return "本地 HTTP 规则";
    default: return "未命中自定义规则";
  }
}

function formatRuleKind(kind: string | null): string {
  if (!kind) return "—";
  switch (kind) {
    case "domain":
    case "domain_suffix": return "域名后缀";
    case "domain_exact": return "精确域名";
    case "cidr": return "CIDR 网段";
    case "app_domain": return "应用内规则";
    default: return kind;
  }
}
