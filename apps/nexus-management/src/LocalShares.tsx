import { useState } from "react";
import { errorText, query } from "./api";
import type { LocalShare } from "./api";
import { observationTime } from "./shared/ServiceDiagnostics";
import { Response, useRequest } from "./shared/request";
import { LocalShareCreate } from "./LocalShareCreate";

const labels: Record<LocalShare["state"], string> = { active: "有效", expired: "已过期", exhausted: "已用尽", revoked: "已撤销" };
const kinds: Record<LocalShare["kind"], string> = { drive: "工作区", service: "网页服务", terminal: "只读终端", tcp: "TCP 服务" };

function kindText(share: LocalShare) {
  if (share.kind !== "tcp") return kinds[share.kind] ?? "未知类型";
  if (share.proto === "vnc") return share.view_only ? "远程桌面 VNC · 只读" : "远程桌面 VNC · 可操作";
  return share.proto ? share.proto.toUpperCase() : kinds.tcp;
}

export function LocalShares({ refresh }: { refresh: number }) {
  const [generation, setGeneration] = useState(0);
  const data = useRequest(() => query("local_shares", {}), [refresh, generation]);
  const [pending, setPending] = useState<LocalShare>();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [result, setResult] = useState("");
  const unavailable = busy || data.refreshing || !!data.error;
  const current = pending && data.value?.shares.find((share) => share.id === pending.id
    && share.state === "active" && share.target === pending.target && share.expires_at === pending.expires_at);

  async function revoke() {
    if (unavailable || !current) return;
    setBusy(true);
    setError("");
    setResult("");
    try {
      await query("local_share_revoke", { id: current.id, confirmed: true });
      setPending(undefined);
      setResult("本机已撤销该分享。");
    } catch (e) {
      setPending(undefined);
      setError(errorText(e));
    } finally {
      setGeneration((n) => n + 1);
      setBusy(false);
    }
  }
  return (
    <section className="panel" aria-label="本机临时分享">
      <h2>本机临时分享</h2>
      <p className="muted">只管理本机发布的分享，列表不显示访客链接。状态以本机读取结果为准。</p>
      <LocalShareCreate onCreated={() => setGeneration((n) => n + 1)} />
      {error && <p role="alert">{error}</p>}
      {result && <p role="status">{result}</p>}
      <Response state={data}>
        {({ shares }) => !shares.length ? <p className="muted">本机没有临时分享。</p> : (
          <ul className="rule-list">{shares.map((share) => (
            <li key={share.id}>
              <strong>{share.target}</strong> · {kindText(share)} · {labels[share.state] ?? "未知状态"}
              <p className="metadata">截至 {observationTime(share.expires_at)} · 剩余次数：{share.remaining_uses ?? "不限"}</p>
              {share.state === "active" && <button type="button" disabled={unavailable}
                onClick={() => { setPending(share); setResult(""); setError(""); }}>撤销分享</button>}
              {current?.id === share.id && <div className="actions">
                <span>撤销后访客无法再通过这条分享访问。</span>
                <button type="button" disabled={unavailable} onClick={() => void revoke()}>确认撤销</button>
                <button type="button" disabled={busy} onClick={() => setPending(undefined)}>取消</button>
              </div>}
            </li>
          ))}</ul>
        )}
      </Response>
    </section>
  );
}
