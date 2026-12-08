import { useState } from "react";
import type { FormEvent } from "react";
import { errorText, isHeadlessUi, query } from "./api";
import type { NetworkSettings as Settings, Readout } from "./api";
import { observationTime } from "./shared/ServiceDiagnostics";
import { Response, useRequest } from "./shared/request";
import { Badge, ConfirmSurface } from "./shared/ui";

function failed<T extends object>(value: Readout<T>): value is { error: string } {
  return "error" in value;
}

const PARAM_LABEL: Record<string, string> = {
  relay: "中继",
  rendezvous: "碰头服务",
  discovery: "地址发现",
  relay_only: "只经中继",
  tun: "完整节点（TUN）",
  tun_net: "TUN 网段",
  proxy: "统一入口",
  anchor: "锚点（本机托管）",
  serve_relay: "成员中继",
  relay_bind: "成员中继监听",
  gateway: "LAN Gateway",
  agent_socket: "agent 入口",
  host_group: "同机标签",
  managed_services: "受管服务",
  name: "节点名",
  local_only: "只在本机回环",
  acme_contact: "证书联系邮箱",
  tls_cert: "自备证书",
  scheduling: "流量调度",
};

/**
 * R157 · D8：网络参数。中继与碰头服务、锚点、本机出口即时生效；常驻程序启动参数只读，改了要重启才生效。
 */
export function NetworkSettings({ refresh, onConnectivity }: { refresh: number; onConnectivity: () => void }) {
  const [revision, setRevision] = useState(0);
  const settings = useRequest(() => query("network_settings", {}), [refresh, revision]);
  const doctor = useRequest(() => query("connectivity_doctor", { node: null }), [refresh, revision]);
  return (
    <div className="route-stack">
      <section className="panel" aria-label="中继与碰头服务">
        <div className="layer-header">
          <h2>中继与碰头服务</h2>
          <Badge tone="teal">即时生效</Badge>
        </div>
        <Response state={doctor}>
          {(report) => (
            <>
              <p className="metadata">读取时间 {observationTime(report.readAt ?? report.at)} · 配置修订 {report.config_revision ?? "未接入"}</p>
              {report.relays.length === 0
                ? <p className="muted">没有配置中继（用默认公共中继或已关闭）。</p>
                : (
                  <ul aria-label="中继">
                    {report.relays.map((relay) => (
                      <li key={relay.id}><span className="mono">{relay.id}</span> <span className="muted mono">{relay.url}</span>
                        {relay.home && <> <Badge tone="primary">当前主中继</Badge></>}</li>
                    ))}
                  </ul>
                )}
              {report.rendezvous.length === 0
                ? <p className="muted">没有配置碰头服务。</p>
                : (
                  <ul aria-label="碰头服务">
                    {report.rendezvous.map((item) => (
                      <li key={item.id}><span className="mono">{item.id}</span> <span className="muted mono">{item.url}</span></li>
                    ))}
                  </ul>
                )}
            </>
          )}
        </Response>
        <p className="metadata">中继与碰头服务是根签名的网络配置，由管理设备推送给所有设备。</p>
        <button type="button" onClick={onConnectivity}>去「连通韧性」页配置</button>
      </section>
      <Response state={settings}>
        {(data) => <SettingsBody data={data} onChanged={() => setRevision((n) => n + 1)} />}
      </Response>
      {isHeadlessUi() && (
        <section className="panel" aria-label="无头网页入口">
          <h2>无头网页入口（nexus ui）</h2>
          <ul>
            <li>只监听本机回环地址；远程主机请用 <code>ssh -L 端口:127.0.0.1:端口</code>，两端端口相同。</li>
            <li>每次启动生成新令牌，登录链接只在终端显示一次、用过即失效。</li>
            <li>校验 Host 与 Origin，其他网站和 DNS 重绑定都调不了这个接口。</li>
            <li>agent 凭据不能使用；在主机终端按 Ctrl-C 结束后本页面立即失效。</li>
          </ul>
        </section>
      )}
    </div>
  );
}

function SettingsBody({ data, onChanged }: { data: Settings; onChanged: () => void }) {
  const [anchorDraft, setAnchorDraft] = useState<string>();
  const [anchorConfirm, setAnchorConfirm] = useState<{ url: string | null }>();
  const [exitConfirm, setExitConfirm] = useState<boolean>();
  const [busy, setBusy] = useState(false);
  const [status, setStatus] = useState("");
  const [failure, setFailure] = useState("");

  async function run(operation: () => Promise<string>) {
    setBusy(true);
    setFailure("");
    setStatus("");
    try {
      setStatus(await operation());
      onChanged();
    } catch (error) {
      setFailure(errorText(error));
    } finally {
      setBusy(false);
    }
  }

  function previewAnchor(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const url = (anchorDraft ?? "").trim();
    setAnchorConfirm({ url: url || null });
  }

  const anchor = data.anchor;
  const exit = data.exit;
  const runtime = data.runtime;
  return (
    <>
      <section className="panel" aria-label="锚点">
        <div className="layer-header">
          <h2>锚点</h2>
          <Badge tone="teal">即时生效</Badge>
        </div>
        {failed(anchor)
          ? <p className="notice" role="alert">{anchor.error}</p>
          : (
            <>
              <p>当前锚点：{anchor.url ? <code className="mono">{anchor.url}</code> : <Badge tone="unknown">未设置</Badge>}
                <span className="muted">（名册版本 {anchor.rosterVersion}）</span></p>
              {data.isAdmin
                ? (
                  <form onSubmit={previewAnchor}>
                    <fieldset disabled={busy}>
                      <label className="field">新的锚点地址（https://，留空表示清除）
                        <input maxLength={256} value={anchorDraft ?? anchor.url ?? ""} placeholder="https://anchor.example.net"
                          onChange={(e) => { setAnchorDraft(e.target.value); setAnchorConfirm(undefined); }} />
                      </label>
                      <button type="submit">预览修改</button>
                    </fieldset>
                  </form>
                )
                : <p className="muted">只有管理设备能修改锚点（它写在根签名的名册里）。</p>}
              {anchorConfirm && (
                <ConfirmSurface tone="warn" title="确认修改锚点">
                  <p>{anchorConfirm.url ? <>把锚点改为 <code>{anchorConfirm.url}</code></> : "清除锚点"}，名册版本加一并推送到所有设备；网页节点与分享链接改用新地址。</p>
                  <div className="actions">
                    <button type="button" disabled={busy} onClick={() => setAnchorConfirm(undefined)}>取消</button>
                    <button type="button" className="primary" disabled={busy} onClick={() => void run(async () => {
                      const result = await query("network_anchor_set", { url: anchorConfirm.url, confirmed: true });
                      setAnchorConfirm(undefined);
                      setAnchorDraft(undefined);
                      return `锚点已${result.url ? `设为 ${result.url}` : "清除"}，已推送到 ${result.pushed} 台设备${result.unreachable.length ? `；暂未送达：${result.unreachable.join("、")}` : ""}。`;
                    })}>确认设置</button>
                  </div>
                </ConfirmSurface>
              )}
            </>
          )}
      </section>

      <section className="panel" aria-label="本机出口">
        <div className="layer-header">
          <h2>本机出口</h2>
          <Badge tone="teal">即时生效</Badge>
        </div>
        {failed(exit)
          ? <p className="notice" role="alert">{exit.error}</p>
          : (
            <>
              <p>允许网络里的其他设备经本机访问公网：{exit.enabled ? <Badge tone="warn">已开放</Badge> : <Badge tone="neutral">未开放</Badge>}</p>
              <button type="button" disabled={busy} onClick={() => setExitConfirm(!exit.enabled)}>
                {exit.enabled ? "关闭本机出口" : "开放本机出口"}
              </button>
              {exitConfirm !== undefined && (
                <ConfirmSurface tone={exitConfirm ? "danger" : "warn"} title={exitConfirm ? "确认开放本机出口" : "确认关闭本机出口"}>
                  <p>{exitConfirm
                    ? "开放后，规则指定经本机出去的设备会用本机的公网地址访问外网，流量计入本机。"
                    : "关闭后，其他设备指定经本机出去的连接会被本机拒绝。"}</p>
                  <div className="actions">
                    <button type="button" disabled={busy} onClick={() => setExitConfirm(undefined)}>取消</button>
                    <button type="button" className={exitConfirm ? "danger" : "primary"} disabled={busy} onClick={() => void run(async () => {
                      const result = await query("network_exit_set", { enabled: exitConfirm, confirmed: true });
                      setExitConfirm(undefined);
                      return result.enabled ? "本机出口已开放。" : "本机出口已关闭。";
                    })}>确认</button>
                  </div>
                </ConfirmSurface>
              )}
            </>
          )}
      </section>

      <section className="panel" aria-label="常驻程序启动参数">
        <div className="layer-header">
          <h2>常驻程序启动参数</h2>
          <Badge tone="warn">需重启生效</Badge>
        </div>
        {failed(runtime)
          ? <p className="notice" role="alert">{runtime.error}</p>
          : runtime.launch === null
            ? <p className="muted"><Badge tone="unknown">未接入</Badge> {runtime.unavailable ?? "没有启动参数"}</p>
            : (
              <>
                <p className="metadata">版本 {runtime.launch.version} · 启动于 {observationTime(runtime.launch.startedAt)} · 守护方式 {runtime.launch.supervisor}</p>
                {runtime.launch.pendingRestart.length > 0 && (
                  <div className="notice" role="status">
                    <p>有设置等待重启生效：</p>
                    <ul>{runtime.launch.pendingRestart.map((item, i) => (
                      <li key={i}>{item.detail}{item.nextStep && <> · 下一步：<code>{item.nextStep}</code></>}</li>
                    ))}</ul>
                  </div>
                )}
                {runtime.launch.params.length === 0
                  ? <p className="muted">全部使用默认值。</p>
                  : (
                    <table className="rule-table">
                      <thead><tr><th>参数</th><th>当前值</th><th></th></tr></thead>
                      <tbody>
                        {runtime.launch.params.map((param, i) => (
                          <tr key={`${param.key}-${i}`}>
                            <td>{PARAM_LABEL[param.key] ?? param.key} <span className="muted mono">{param.key}</span></td>
                            <td className="mono">{param.value}</td>
                            <td><Badge tone="warn">需重启生效</Badge></td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  )}
                <p className="metadata">这些参数在常驻程序启动时读取，界面不能直接修改。改法：带新参数重新运行 <code>nexus daemon install …</code>（会自动重启），或停掉前台的 <code>nexus daemon</code> 后带新参数重新运行。</p>
              </>
            )}
      </section>

      {status && <p className="service-address" role="status">{status}</p>}
      {failure && <p className="notice" role="alert">{failure}</p>}
    </>
  );
}
