import React from "react";

export type ServiceDiagnosticsData = {
  device: string;
  service?: string;
  protocol?: string;
  path?: {
    kind: string | null;
    source: string;
    observedAt: number | null;
    rttMs: number | null;
  };
  health?: {
    probeType: string | null;
    reachable: boolean | null;
    connectMs: number | null;
    ttfbMs: number | null;
    totalMs: number | null;
    observedAt: number | null;
    state: string;
    error: string | null;
    source?: string | null;
  };
};

export function milliseconds(value: number | null | undefined) {
  if (value == null || !Number.isFinite(value) || value < 0) return "未测";
  return `${new Intl.NumberFormat("zh-CN", { maximumFractionDigits: 2 }).format(value)} 毫秒`;
}

export function observationTime(value: number | null | undefined) {
  if (value == null || !Number.isFinite(value) || value <= 0) return "未记录";
  const time = new Date(value);
  return Number.isNaN(time.valueOf()) ? "未记录" : time.toLocaleString("zh-CN");
}

export function pathKind(kind: string | null | undefined) {
  switch (kind) {
    case "direct":
      return "直连";
    case "relay":
      return "中继";
    default:
      return kind || "未知";
  }
}

const errors: Record<string, string> = {
  denied: "没有访问权限",
  offline: "设备离线",
  node_unreachable: "设备不可达",
  relay_unreachable: "中继不可达",
  service_refused: "服务拒绝连接",
  timeout: "检查超时",
  connect_timeout: "服务连接超时",
  response_timeout: "服务响应超时",
  unreachable: "服务不可达",
  check_unconfigured: "发布方未配置探测方式",
  unsupported_protocol: "该协议未配置有效的探测方式",
  invalid_response: "服务返回了无法识别的响应",
  http_status: "HTTP 健康端点返回失败状态",
  reply_mismatch: "服务响应与探测配置不符",
  rate_limited: "检查过于频繁",
};

export function ServiceDiagnostics({ data }: { data: ServiceDiagnosticsData }) {
  const { path, health } = data;
  const fresh = health?.state === "observed";
  const status =
    health?.state === "stale"
      ? "结果已过期"
      : !fresh || health?.reachable == null
        ? "未测"
        : health.reachable
          ? "可达"
          : "不可达";
  const statusTone =
    health?.state === "stale"
      ? "is-warn"
      : !fresh || health?.reachable == null
        ? "is-unmeasured"
        : health.reachable
          ? "is-healthy"
          : "is-danger";

  const isHttp = data.protocol?.toLowerCase() === "http";
  const nodeRtt = milliseconds(path?.rttMs);
  const connectMs = milliseconds(fresh ? health?.connectMs : null);
  const ttfbMs = milliseconds(fresh ? health?.ttfbMs : null);
  const totalMs = milliseconds(fresh ? health?.totalMs : null);
  // R119：HTTP 首字节和总耗时只来自发布方登记的 HEAD 健康检查。没登记时只测 TCP 建连，
  // 这两项永远“未测”。原因要直接写在页面上：Android WebView 等触屏环境看不到 title 悬停提示。
  const httpCheckMissing = Boolean(data.service && isHttp && health?.probeType === "tcp_connect");

  return (
    <section className="service-diagnostics" aria-label={data.service ? "服务诊断" : "链路诊断"}>
      <dl className="latency-strip">
        <div className="metric-cell">
          <dt>节点往返时间</dt>
          <dd className={nodeRtt === "未测" ? "metric-value is-unmeasured" : "metric-value mono"}>{nodeRtt}</dd>
        </div>
        {data.service && (
          <div className="metric-cell">
            <dt>服务连接耗时</dt>
            <dd className={connectMs === "未测" ? "metric-value is-unmeasured" : "metric-value mono"}>{connectMs}</dd>
          </div>
        )}
        {data.service && isHttp && (
          <>
            <div className="metric-cell">
              <dt>HTTP 首字节耗时</dt>
              <dd className={ttfbMs === "未测" ? "metric-value is-unmeasured" : "metric-value mono"}>{ttfbMs}</dd>
            </div>
            <div className="metric-cell">
              <dt>HTTP 总耗时</dt>
              <dd className={totalMs === "未测" ? "metric-value is-unmeasured" : "metric-value mono"}>{totalMs}</dd>
            </div>
          </>
        )}
      </dl>
      {httpCheckMissing && (
        <p className="muted metric-note" role="note">
          发布方没有为这个服务登记 HTTP 健康检查路径，检查只测服务建连，所以 HTTP 首字节和总耗时没有结果。
          在发布设备上运行 <code className="mono">nexus service health-check {data.service} --http-path /health</code>
          （换成该服务对 HEAD 请求返回 2xx 的路径）后再检查一次。
        </p>
      )}
      <dl className="facts">
        <dt>设备</dt>
        <dd>{data.device}</dd>
        <dt>路径</dt>
        <dd>{pathKind(path?.kind)}{path && <> · {path.source}</>}</dd>
        <dt>链路采样时间</dt>
        <dd className="mono">{observationTime(path?.observedAt)}</dd>
        {data.service && (
          <>
            <dt>服务</dt>
            <dd>{data.service}{data.protocol && <> · {data.protocol.toUpperCase()}</>}</dd>
            <dt>服务状态</dt>
            <dd className={`diag-status ${statusTone}`}>{status}</dd>
            <dt>服务检查时间</dt>
            <dd className="mono">{observationTime(health?.observedAt)}</dd>
            {health?.source && (
              <>
                <dt>服务观测设备</dt>
                <dd>{health.source}</dd>
              </>
            )}
            {health?.error && (
              <>
                <dt>检查结果</dt>
                <dd className="diag-error">{errors[health.error] || health.error}</dd>
              </>
            )}
          </>
        )}
      </dl>
    </section>
  );
}
