import { useEffect, useRef, useState } from "react";
import type { FormEvent } from "react";
import { errorText, query } from "./api";
import type { EnrollmentInvitation, EnrollmentProvider, EnrollmentRequest, EnrollmentStatus } from "./api";
import { observationTime } from "./shared/ServiceDiagnostics";

const REFRESH_MS = 5_000;
const REFRESH_WINDOW_MS = 3 * 60_000;
const states: Record<EnrollmentRequest["state"], string> = {
  pending: "等待批准",
  approved: "已批准",
  rejected: "已拒绝",
  expired: "已过期",
  revoked: "已撤销",
};
const platforms: Record<string, string> = { android: "Android", linux: "Linux", windows: "Windows", macos: "macOS" };

function providerLabel(provider: EnrollmentProvider) {
  if (provider.source === "official") return "官方发现服务";
  if (provider.source === "custom") return "自建发现服务";
  return "未配置发现服务";
}

function useEnrollment(refresh: number) {
  const [status, setStatus] = useState<EnrollmentStatus>();
  const [provider, setProvider] = useState<EnrollmentProvider>();
  const [requests, setRequests] = useState<EnrollmentRequest[]>();
  const [errors, setErrors] = useState<string[]>([]);
  const [paused, setPaused] = useState(false);
  const [revision, refreshNow] = useState(0);

  useEffect(() => {
    let active = true;
    let timer: number | undefined;
    const deadline = performance.now() + REFRESH_WINDOW_MS;
    setPaused(false);

    async function load() {
      if (!active) return;
      if (performance.now() >= deadline) {
        setPaused(true);
        return;
      }
      if (document.visibilityState === "hidden") {
        timer = window.setTimeout(load, REFRESH_MS);
        return;
      }
      const nextErrors: string[] = [];
      const [device, discovery] = await Promise.allSettled([query("enroll_status", {}), query("enroll_provider", {})]);
      if (!active) return;
      if (device.status === "fulfilled") setStatus(device.value);
      else nextErrors.push(errorText(device.reason));
      if (discovery.status === "fulfilled") setProvider(discovery.value);
      else nextErrors.push(errorText(discovery.reason));
      const manage = device.status === "fulfilled" && device.value.can_manage;
      if (manage) {
        try {
          const queue = await query("enroll_list", {});
          if (active) setRequests(queue.requests);
        } catch (error) {
          nextErrors.push(errorText(error));
        }
      }
      if (!active) return;
      setErrors([...new Set(nextErrors)]);
      if (manage || device.status === "rejected" || !device.value.joined && (
        device.value.request?.state === "pending" || device.value.request?.state === "approved"
      )) {
        timer = window.setTimeout(load, REFRESH_MS);
      }
    }
    void load();
    return () => {
      active = false;
      window.clearTimeout(timer);
    };
  }, [refresh, revision]);

  return { status, setStatus, provider, setProvider, requests, setRequests, errors, paused,
    refreshNow: () => refreshNow((value) => value + 1) };
}

function RequestDetails({ request }: { request: EnrollmentRequest }) {
  return (
    <dl className="facts enrollment-details">
      <dt>设备</dt><dd>{request.name}</dd>
      <dt>平台</dt><dd>{platforms[request.platform] ?? request.platform}</dd>
      <dt>状态</dt><dd>{states[request.state]}</dd>
      <dt>验证代码</dt><dd><code className="verification">{request.verification}</code></dd>
      <dt>公钥指纹</dt><dd><code>{request.fingerprint}</code></dd>
      <dt>发现服务</dt><dd>{request.provider}</dd>
      <dt>申请时间</dt><dd>{observationTime(request.created_at)}</dd>
      <dt>到期时间</dt><dd>{observationTime(request.expires_at)}</dd>
    </dl>
  );
}

type Decision = { id: string; action: "approve" | "reject" | "revoke" };
const actionLabels = { approve: "批准", reject: "拒绝", revoke: "撤销访问" };

export function Enrollment({ refresh }: { refresh: number }) {
  const source = useEnrollment(refresh);
  const { status, provider, requests } = source;
  const [invitation, setInvitation] = useState<EnrollmentInvitation>();
  const [inviteExpired, setInviteExpired] = useState(false);
  const [input, setInput] = useState("");
  const [name, setName] = useState("");
  const [providerMode, setProviderMode] = useState<"custom" | "official">("custom");
  const [providerUrl, setProviderUrl] = useState("");
  const [inviteMode, setInviteMode] = useState<"current" | "custom">("current");
  const [inviteUrl, setInviteUrl] = useState("");
  const [minutes, setMinutes] = useState(15);
  const [decision, setDecision] = useState<Decision>();
  const [verified, setVerified] = useState(false);
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState("");
  const [failure, setFailure] = useState("");
  const inviteField = useRef<HTMLTextAreaElement>(null);

  useEffect(() => {
    if (!invitation) return;
    const expires = invitation.expires_at - Date.now();
    setInviteExpired(expires <= 0);
    const timer = window.setTimeout(() => setInviteExpired(true), Math.max(expires, 0));
    return () => window.clearTimeout(timer);
  }, [invitation]);

  async function perform(operation: () => Promise<void>) {
    setBusy(true);
    setFailure("");
    setNotice("");
    try {
      await operation();
    } catch (error) {
      setFailure(errorText(error));
    } finally {
      setBusy(false);
    }
  }

  function sendRequest(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const link = input.trim();
    if (!link) {
      setFailure("请输入邀请链接");
      return;
    }
    void perform(async () => {
      try {
        const { request } = await query("enroll_request", { invitation: link, name: name.trim() || null });
        setInput("");
        source.setStatus({ joined: false, can_manage: false, request });
      } finally {
        // The native daemon can persist a pending application even if its
        // first attempt to reach the discovery service fails.
        source.refreshNow();
      }
    });
  }

  function configure(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    void perform(async () => {
      source.setProvider(await query("enroll_configure", { provider: providerMode === "custom" ? providerUrl.trim() : null }));
      setNotice("已更新发现服务。网络身份和已授权设备保持原有配置。");
      source.refreshNow();
    });
  }

  function makeInvitation(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    void perform(async () => {
      const provider = inviteMode === "custom" ? inviteUrl.trim() : null;
      setInvitation(await query("enroll_invite", { provider, ttl_ms: minutes * 60_000 }));
      setInviteExpired(false);
    });
  }

  async function copyInvitation() {
    if (!invitation || inviteExpired) return;
    setNotice("");
    try {
      await navigator.clipboard.writeText(invitation.invitation);
      setNotice("邀请链接已复制");
    } catch {
      inviteField.current?.focus();
      inviteField.current?.select();
      let copied = false;
      try {
        copied = document.execCommand("copy");
      } catch {
        // Some host WebViews restrict the clipboard to native actions.
      }
      setNotice(copied ? "邀请链接已复制" : "已选中邀请链接，可以手动复制");
    }
  }

  function ask(request: EnrollmentRequest, action: Decision["action"]) {
    setVerified(false);
    setDecision({ id: request.id, action });
  }

  async function decide(request: EnrollmentRequest, action: Decision["action"]) {
    await perform(async () => {
      if (action === "revoke") {
        await query("enroll_revoke", { name: request.name });
        source.setRequests((current) => current?.map((item) => item.id === request.id ? { ...item, state: "revoked" } : item));
        setNotice("已撤销该设备的入网授权");
      } else {
        const result = await query("enroll_decide", { id: request.id, approve: action === "approve" });
        source.setRequests((current) => current?.map((item) => item.id === request.id ? result.request : item));
        setNotice(action === "approve" ? "已批准申请，申请设备将自动加入" : "已拒绝申请");
      }
      setDecision(undefined);
      source.refreshNow();
    });
  }

  const pending = status?.request?.state === "pending";
  const canInvite = inviteMode === "custom" || Boolean(provider?.url);

  return (
    <div className="detail-layout enrollment">
      {source.errors.length > 0 && (
        <div className="notice" role="alert">
          {source.errors.map((error) => <div key={error}>{error}</div>)}
          {status && <div>下方显示上一次成功读取的状态。</div>}
        </div>
      )}
      {failure && <p className="notice" role="alert">{failure}</p>}
      {notice && <p className="service-address" role="status">{notice}</p>}
      {source.paused && <p className="muted" role="status">自动刷新已暂停。点击上方「刷新」继续读取。</p>}
      {!status && source.errors.length === 0 && <p className="muted" role="status">正在读取设备入网状态…</p>}
      {status && (!status.joined || status.request) && (
        <section className="panel" aria-label="本机入网申请">
          <h2>加入网络</h2>
          {status.request && (
            <>
              <RequestDetails request={status.request} />
              {pending && <p>把验证代码和公钥指纹交给管理员核对。管理员批准后，本机会自动加入。</p>}
              {status.request.state === "approved" && <p>{status.joined ? "本机已加入网络。" : "本机正在等待应用入网授权。"}</p>}
            </>
          )}
          {!status.joined && !pending && (
            <form className="enrollment-form" onSubmit={sendRequest}>
              <label className="field">邀请链接
                <textarea value={input} required maxLength={8192} autoComplete="off" spellCheck={false}
                  onChange={(event) => setInput(event.target.value)} />
              </label>
              <label className="field">设备名称（可选）
                <input value={name} maxLength={128} autoComplete="off" onChange={(event) => setName(event.target.value)} />
              </label>
              <button className="primary" type="submit" disabled={busy}>提交入网申请</button>
            </form>
          )}
        </section>
      )}
      {status?.joined && !status.can_manage && !status.request && <p className="panel">本机已加入网络。</p>}
      {status?.can_manage && (
        <>
          <section className="panel" aria-label="发现服务配置">
            <h2>发现服务</h2>
            {provider && <p>{providerLabel(provider)}{provider.url && <> · <code>{provider.url}</code></>}</p>}
            {provider?.source === "unconfigured" && <p>当前没有可用的官方默认地址。可以设置自建服务，或为本次邀请单独指定地址。</p>}
            <form className="enrollment-form" onSubmit={configure}>
              <label className="field">网络发现服务
                <select aria-label="网络发现服务" value={providerMode} onChange={(event) => setProviderMode(event.target.value === "official" ? "official" : "custom")}>
                  <option value="custom">自建发现服务</option>
                  <option value="official">官方默认地址（如已配置）</option>
                </select>
              </label>
              {providerMode === "custom" && <label className="field">自建发现服务地址
                <input type="url" value={providerUrl} required placeholder="https://discovery.example.org" onChange={(event) => setProviderUrl(event.target.value)} />
              </label>}
              <button type="submit" disabled={busy}>保存发现服务</button>
            </form>
          </section>
          <section className="panel" aria-label="入网邀请">
            <h2>创建入网邀请</h2>
            <form className="enrollment-form" onSubmit={makeInvitation}>
              <label className="field">本次邀请的发现服务
                <select aria-label="本次邀请的发现服务" value={inviteMode} onChange={(event) => setInviteMode(event.target.value === "custom" ? "custom" : "current")}>
                  <option value="current">当前网络配置</option>
                  <option value="custom">为本次邀请指定自建地址</option>
                </select>
              </label>
              {inviteMode === "custom" && <label className="field">本次邀请的自建地址
                <input type="url" value={inviteUrl} required onChange={(event) => setInviteUrl(event.target.value)} />
              </label>}
              <label className="field">有效期
                <select aria-label="有效期" value={minutes} onChange={(event) => setMinutes(Number(event.target.value))}>
                  <option value={15}>15 分钟</option>
                  <option value={60}>1 小时</option>
                  <option value={1440}>24 小时</option>
                </select>
              </label>
              <button className="primary" type="submit" disabled={busy || !canInvite}>创建邀请</button>
            </form>
            {invitation && (
              <div className="enrollment-form">
                <p>发现服务 · <code>{invitation.provider}</code></p>
                <p>{inviteExpired ? "邀请已过期" : "到期时间"} · {observationTime(invitation.expires_at)}</p>
                {!inviteExpired && (
                  <>
                    <label className="field">生成的邀请链接
                      <textarea ref={inviteField} readOnly value={invitation.invitation} autoComplete="off" spellCheck={false} />
                    </label>
                    <button type="button" onClick={() => void copyInvitation()}>复制邀请链接</button>
                    <p className="muted">只将邀请分享给要申请入网的人。</p>
                  </>
                )}
              </div>
            )}
          </section>
          <section className="panel" aria-label="管理入网申请">
            <h2>入网申请</h2>
            {requests?.length === 0 && <p className="muted">当前没有入网申请。</p>}
            {requests === undefined && source.errors.length === 0 && <p className="muted" role="status">正在读取入网申请…</p>}
            {requests?.map((request) => (
              <article className="enrollment-queue-item" key={request.id} aria-label={request.name}>
                <RequestDetails request={request} />
                {decision?.id === request.id ? (
                  <div className="notice" role="group" aria-label="确认入网操作">
                    <p>确认{actionLabels[decision.action]}设备 {request.name}？</p>
                    {decision.action === "approve" && (
                      <label><input type="checkbox" checked={verified} onChange={(event) => setVerified(event.target.checked)} />
                        我已通过其他渠道核对验证代码和公钥指纹
                      </label>
                    )}
                    <div className="actions">
                      <button type="button" onClick={() => setDecision(undefined)} disabled={busy}>取消</button>
                      <button type="button" className="primary" disabled={busy || (
                        decision.action === "approve" ? !verified || request.state !== "pending" :
                        decision.action === "reject" ? request.state !== "pending" : request.state !== "approved"
                      )} onClick={() => void decide(request, decision.action)}>确认{actionLabels[decision.action]}</button>
                    </div>
                  </div>
                ) : request.state === "pending" ? (
                  <div className="actions">
                    <button className="primary" type="button" disabled={busy} onClick={() => ask(request, "approve")}>批准</button>
                    <button type="button" disabled={busy} onClick={() => ask(request, "reject")}>拒绝</button>
                  </div>
                ) : request.state === "approved" ? (
                  <div className="actions">
                    <button type="button" disabled={busy} onClick={() => ask(request, "revoke")}>撤销访问</button>
                  </div>
                ) : null}
              </article>
            ))}
          </section>
        </>
      )}
      <p className="muted">原有长码、短码和二维码仍可在 Nexus 加入首页或 CLI 使用。</p>
    </div>
  );
}
