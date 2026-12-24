import { useState } from "react";
import type { FormEvent, ReactNode } from "react";
import { errorText, query } from "./api";
import { parsePublishHost } from "./publishHost";
import { Response, useRequest } from "./shared/request";

type Registration = Awaited<ReturnType<typeof registrations>>["services"][number];
// R192 起面板在设备页常驻挂载（不依赖选中本机）：登记读取的异常响应必须
// 落到本面板的错误状态，不能在渲染时抛错把整棵管理界面卸载（侧栏一并消失）。
const registrations = async () => {
  const result = await query("local_service_registrations", {});
  if (!Array.isArray(result?.services)) throw new Error("本机服务登记读取结果格式异常，请刷新重试。");
  return result;
};

type Draft = { name: string; host: string; loopback: boolean; port: number; protocol: "tcp" | "http" };

function formatHostPort(host: string, port: number): string {
  return host.includes(":") ? `[${host}]:${port}` : `${host}:${port}`;
}

export function LocalServicePublish({ onPublished, selfName }: { onPublished: () => void; selfName?: string }) {
  const [draft, setDraft] = useState<Draft>();
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState("");
  const [error, setError] = useState("");
  const [revision, setRevision] = useState(0);
  const [removal, setRemoval] = useState<Registration>();
  const observed = useRequest(registrations, [revision]);
  const canRemove = !observed.refreshing && !observed.error
    && observed.value?.services.some((row) => row.revision === removal?.revision);
  const machineName = selfName ?? "<本机名>";

  async function removeRegistration() {
    if (!removal || busy || !canRemove) return;
    setBusy(true);
    setError("");
    setNotice("");
    try {
      const result = await query("local_service_remove", { name: removal.name, revision: removal.revision, confirmed: true });
      if (!result.removed || result.name !== removal.name) throw new Error("未能确认取消发布结果");
      setNotice(`已取消发布 ${result.name}。应用本身仍可运行。`);
      onPublished();
    } catch (e) {
      setError(errorText(e));
    } finally {
      setRemoval(undefined);
      setRevision((n) => n + 1);
      setBusy(false);
    }
  }

  function prepare(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (busy || draft || removal) return;
    const target = event.currentTarget;
    const data = new FormData(target);
    const name = String(data.get("name") ?? "");
    const hostRaw = String(data.get("host") ?? "");
    const port = Number(data.get("port"));
    const protocol = data.get("protocol");
    setNotice("");
    if (!/^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$/.test(name)
        || !Number.isInteger(port) || port < 1 || port > 65535 || (protocol !== "http" && protocol !== "tcp")) {
      setError("请输入有效服务名和 1–65535 的本机端口。");
      return;
    }
    const parsed = parsePublishHost(hostRaw);
    if (!parsed.ok) {
      setError(parsed.message);
      return;
    }
    setError("");
    setDraft({ name, host: parsed.host, loopback: parsed.loopback, port, protocol });
  }

  async function publish() {
    if (!draft || busy) return;
    setBusy(true);
    setError("");
    try {
      const args = draft.host === "127.0.0.1"
        ? { name: draft.name, port: draft.port, protocol: draft.protocol, confirmed: true as const }
        : { name: draft.name, host: draft.host, port: draft.port, protocol: draft.protocol, confirmed: true as const };
      const result = await query("local_service_publish", args);
      setNotice(`已登记 ${result.path}，未验证应用是否正在监听。`);
      setDraft(undefined);
      setRevision((n) => n + 1);
      onPublished();
    } catch (e) {
      setError(errorText(e));
      setDraft(undefined);
    } finally {
      setBusy(false);
    }
  }

  const adbGuide: ReactNode = <>
    无线调试 ADB 分两步发布（按表单字段填写，服务名和转发端口只是示例）：<br />
    1. 配对（手机「无线调试 → 使用配对码配对设备」弹出的对话框）：服务名填 <code>adb-pair</code>；目标主机填该对话框显示的局域网 IP（只填 IP，不要带 <code>:端口</code>）；本机端口填对话框里的配对端口；协议从默认 HTTP 改为 <strong>TCP</strong>。配对端口只监听局域网地址。其它设备先运行 <code>nexus connect {machineName}/adb-pair --listen 127.0.0.1:15556</code>（保持前台运行），再运行 <code>adb pair 127.0.0.1:15556 &lt;配对码&gt;</code>。<br />
    2. 连接（手机「无线调试」主页面）：服务名填 <code>adb</code>；目标主机保持 <code>127.0.0.1</code>（也可填该局域网 IP），因为连接端口在手机回环可达；本机端口填「无线调试」主页面显示的端口；协议同样选 <strong>TCP</strong>。其它设备先运行 <code>nexus connect {machineName}/adb --listen 127.0.0.1:15555</code>（保持前台运行），再运行 <code>adb connect 127.0.0.1:15555</code>。<br />
    注意：发布 ADB 端口意味着获授权设备可以调试本机，请只在需要时发布；配对/调试完成后，请在下方「已登记的本机服务」取消发布 <code>adb-pair</code> 与 <code>adb</code>，避免端口长期暴露；无线调试端口每次重新开启都会变化，端口变化后需要重新发布（局域网 IP 变化时也需重新发布）。
  </>;

  return <section className="panel" aria-label="发布本机服务">
    <h2>发布本机服务</h2>
    <p className="muted">只登记本机上监听的 HTTP/TCP 服务。目标主机默认 127.0.0.1，只接受本机回环（127.0.0.0/8、::1）或局域网私有 IPv4 地址（10.0.0.0/8、172.16.0.0/12、192.168.0.0/16）；拒绝公网、云元数据、链路本地、未指定、广播/组播地址及主机名。获现有网络规则授权的设备可经 Nexus 访问；不会创建公网分享。仅发布你确认要提供给这些设备的端口。</p>
    <p className="muted">{adbGuide}</p>
    <form className="actions rule-form" noValidate onSubmit={prepare}>
      <label className="field">服务名<input name="name" required maxLength={63} disabled={!!draft || !!removal || busy} /></label>
      <label className="field">目标主机<input name="host" required defaultValue="127.0.0.1" disabled={!!draft || !!removal || busy} /></label>
      <label className="field">本机端口<input name="port" type="number" min={1} max={65535} required disabled={!!draft || !!removal || busy} /></label>
      <label className="field">协议<select name="protocol" disabled={!!draft || !!removal || busy}>
        <option value="http">HTTP</option><option value="tcp">TCP</option>
      </select></label>
      <button type="submit" disabled={!!draft || !!removal || busy}>预览发布</button>
    </form>
    {draft && <div className="notice" role="group" aria-label="确认发布本机服务">
      <p>{draft.name} → {formatHostPort(draft.host, draft.port)}（{draft.protocol.toUpperCase()}）</p>
      {!draft.loopback && <p>注意：{formatHostPort(draft.host, draft.port)} 是局域网地址，不是仅本机回环。发布后，获得访问授权的 Nexus 设备可以经 Nexus 连接这个地址；请只确认你信任这些设备访问该服务。</p>}
      <button type="button" disabled={busy} onClick={() => void publish()}>确认发布</button>{" "}
      <button type="button" disabled={busy} onClick={() => setDraft(undefined)}>取消发布</button>
    </div>}
    <h3>已登记的本机服务</h3>
    <button type="button" disabled={busy || !!draft || !!removal} onClick={() => setRevision((n) => n + 1)}>刷新本机登记</button>
    <Response state={observed}>{({ services }) => services.length ? <ul className="rule-list">
      {services.map((row) => <li key={row.revision}>
        <strong>{row.name}</strong> · {formatHostPort(row.host ?? "127.0.0.1", row.port)} · {row.protocol.toUpperCase()}{" "}
        <button type="button" disabled={busy || !!draft || !!removal || observed.refreshing || !!observed.error}
          onClick={() => { setError(""); setNotice(""); setRemoval(row); }}>取消发布 {row.name}</button>
      </li>)}
    </ul> : <p className="muted">本机暂无可取消发布的 HTTP/TCP 服务。</p>}</Response>
    {removal && <div className="notice" role="group" aria-label="确认取消发布">
      <p>移除 {removal.name} → {formatHostPort(removal.host ?? "127.0.0.1", removal.port)} 的登记。不会停止应用；已建立的连接不会因此被主动断开。</p>
      <button type="button" disabled={busy || !canRemove} onClick={() => void removeRegistration()}>确认取消发布</button>{" "}
      <button type="button" disabled={busy} onClick={() => setRemoval(undefined)}>保留服务</button>
    </div>}
    {error && <p className="notice" role="alert">{error}</p>}
    {notice && <p role="status">{notice}</p>}
  </section>;
}
