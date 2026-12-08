import { useState } from "react";
import type { FormEvent } from "react";
import { errorText, query } from "./api";
import type { CreatedShare } from "./api";
import { Response, useRequest } from "./shared/request";
import { ConfirmSurface } from "./shared/ui";

// R160、R161、R164：为本机已发布的一个服务创建临时分享。点「创建分享」后先确认范围、只读与否、有效期、
// 次数上限与「链接即凭据」，确认后才发请求；取消不发请求。链接（SSH 还有主机密钥指纹）只在创建后显示这一次。
const durations = [{ label: "30 分钟", minutes: 30 }, { label: "1 小时", minutes: 60 }, { label: "24 小时", minutes: 1440 }];
const protoLabel: Record<string, string> = { vnc: "VNC", ssh: "SSH", http: "HTTP", rdp: "RDP", tcp: "TCP", udp: "UDP" };

export function LocalShareCreate({ onCreated }: { onCreated: () => void }) {
  const services = useRequest(() => query("local_share_services", {}), []);
  const [service, setService] = useState("");
  const [minutes, setMinutes] = useState(60);
  const [maxUses, setMaxUses] = useState("");
  const [allowInput, setAllowInput] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [created, setCreated] = useState<CreatedShare>();
  const [copied, setCopied] = useState("");
  const [pending, setPending] = useState<Draft>();
  const selected = services.value?.services.find((row) => row.name === service);
  const isVnc = selected?.protocol === "vnc";
  const locked = busy || pending !== undefined;
  const isSsh = selected?.protocol === "ssh";

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (busy || pending || !selected || selected.protocol === "udp") return;
    const uses = maxUses.trim() === "" ? null : Number(maxUses);
    if (uses !== null && (!Number.isInteger(uses) || uses < 1)) {
      setError("最多打开次数留空表示不限，否则须是大于 0 的整数。");
      return;
    }
    setError("");
    setPending({ service: selected.name, protocol: selected.protocol, minutes, maxUses: uses, allowInput: isVnc && allowInput });
  }

  async function confirmCreate() {
    if (busy || !pending) return;
    const draft = pending;
    setBusy(true);
    setError("");
    setCreated(undefined);
    setCopied("");
    try {
      const result = await query("local_share_create", {
        service: draft.service, ttl_minutes: draft.minutes, max_uses: draft.maxUses, allow_input: draft.allowInput, confirmed: true,
      });
      setPending(undefined);
      setCreated(result);
      onCreated();
    } catch (e) {
      setPending(undefined);
      setError(errorText(e));
    } finally {
      setBusy(false);
    }
  }

  async function copy() {
    if (!created) return;
    try {
      await navigator.clipboard.writeText(created.url);
      setCopied("已复制链接。");
    } catch {
      setCopied("无法自动复制，请手动选中链接复制。");
    }
  }

  return <div className="share-create" aria-label="新建服务分享">
    <h3>新建服务分享</h3>
    <p className="muted">分享链接就是只授权这一个服务的临时凭据，像密码一样发送；随时可撤销。UDP 服务暂不能分享。</p>
    <Response state={services}>
      {({ services: rows }) => !rows.length ? <p className="muted">本机还没有发布服务。</p> : (
        <form className="actions rule-form" onSubmit={(e) => void submit(e)}>
          <label className="field">服务
            <select value={service} disabled={locked} onChange={(e) => { setService(e.target.value); setAllowInput(false); }} required>
              <option value="">选择服务</option>
              {rows.map((row) => <option key={row.name} value={row.name} disabled={row.protocol === "udp"}>
                {row.name} · {protoLabel[row.protocol] ?? row.protocol}{row.protocol === "udp" ? "（UDP 暂不能分享）" : ""}
              </option>)}
            </select>
          </label>
          <fieldset className="field" disabled={locked}>
            <legend>有效期</legend>
            {durations.map((d) => <label key={d.minutes}>
              <input type="radio" name="ttl" checked={minutes === d.minutes} onChange={() => setMinutes(d.minutes)} />{d.label}
            </label>)}
          </fieldset>
          <label className="field">最多打开次数
            <input inputMode="numeric" placeholder="留空=不限" value={maxUses} disabled={locked} onChange={(e) => setMaxUses(e.target.value)} />
          </label>
          {isVnc && <label className="field">
            <input type="checkbox" checked={allowInput} disabled={locked} onChange={(e) => setAllowInput(e.target.checked)} />
            允许访客操作键盘鼠标（默认只读观看）
          </label>}
          {isSsh && <p className="muted share-ssh-hint">
            SSH 是交互式终端，没有只读模式：访客登录后能做这个 SSH 账户能做的任何事，请只把账户告诉信任的人。
            访客可在浏览器里直接打开 SSH 终端（SSH 在访客浏览器里运行，凭据不经 Nexus）；用户名和密码/私钥由你另外告诉对方。
          </p>}
          <button type="submit" disabled={locked || !selected}>创建分享</button>
        </form>
      )}
    </Response>
    {pending && <ConfirmSurface title="确认创建分享">
      <ul className="confirm-facts">
        <li>分享的服务：<strong>{pending.service}</strong>（{protoLabel[pending.protocol] ?? pending.protocol}）· 范围：只此一个服务</li>
        <li>访问方式：{pending.protocol === "vnc"
          ? (pending.allowInput ? <strong>允许访客操作键盘鼠标</strong> : "只读观看（拦下访客的键盘、鼠标与剪贴板）")
          : pending.protocol === "ssh"
            ? <>交互式终端，<strong>没有只读模式</strong>：访客打开浏览器里的 SSH 终端（或用 nexus connect --share），用你另外告诉对方的账户登录</>
            : "访客按该服务的协议连接（经 nexus connect --share）"}</li>
        <li>有效期：{durationLabel(pending.minutes)}（从创建时起算）</li>
        <li>次数上限：{pending.maxUses === null ? "不限" : `${pending.maxUses} 次`}</li>
      </ul>
      <p className="notice" role="note">链接即凭据：任何拿到链接的人都能在有效期内按上面的范围访问。链接只显示这一次，只发给信任的人；可随时在列表里撤销。</p>
      <div className="actions">
        <button type="button" disabled={busy} onClick={() => setPending(undefined)}>取消</button>
        <button type="button" className="primary" disabled={busy} onClick={() => void confirmCreate()}>确认创建</button>
      </div>
    </ConfirmSurface>}
    {error && <p role="alert">{error}</p>}
    {created && <div className="share-created" role="status">
      <p>已创建分享 {created.id}（{created.target} · {protoLabel[created.proto] ?? created.proto}{created.proto === "vnc" ? (created.view_only ? " · 只读观看" : " · 允许操作") : ""}）。</p>
      <label className="field">分享链接<input readOnly value={created.url} aria-label="分享链接" /></label>
      <button type="button" onClick={() => void copy()}>复制链接</button>
      {copied && <span className="muted">{copied}</span>}
      {created.proto === "ssh" && (created.host_key_fingerprint
        ? <p className="share-fingerprint">SSH 主机密钥指纹：<code>{created.host_key_fingerprint}</code>（访客页面会显示同一个指纹，对方问起时可核对）</p>
        : <p className="share-fingerprint-missing" role="alert">没能读取本机 SSH 服务的主机密钥（服务没在运行？）：访客页面会提示对方先向你核对指纹。</p>)}
      <p className="muted">{created.proto === "vnc" ? "访客可在浏览器里直接看远程桌面，" : created.proto === "ssh" ? "访客可在浏览器里直接打开 SSH 终端，" : ""}
        也可在装了 Nexus 的电脑上运行 nexus connect --share '&lt;链接&gt;' --listen 127.0.0.1:&lt;端口&gt;。链接只显示这一次，列表里不再显示。</p>
    </div>}
  </div>;
}

type Draft = { service: string; protocol: string; minutes: number; maxUses: number | null; allowInput: boolean };

function durationLabel(minutes: number) {
  return durations.find((d) => d.minutes === minutes)?.label ?? `${minutes} 分钟`;
}
