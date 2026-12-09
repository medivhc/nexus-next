import { useEffect, useState } from "react";
import { errorText, query } from "./api";
import type { SignedApprovalRow, SignerStatus } from "./api";
import { observationTime } from "./shared/ServiceDiagnostics";
import { Response, useRequest } from "./shared/request";
import { Badge, ConfirmSurface } from "./shared/ui";

/**
 * R137、R138 ·「安全与凭据 → 签名审批」：本机登记的签名审批设备（可移除，要再输入设备名确认）和各设备上
 * 需本人签名的待审批单（只读）。页面不能登记密钥、不能提交签名：那两件事只在登记的手机上经
 * Android Keystore 与强生物识别完成（白名单里没有这些操作）。
 */
export function SignedApprovalPanel({ refresh, active }: { refresh: number; active: boolean }) {
  const [revision, setRevision] = useState(0);
  const signers = useRequest(() => query("signer_status", {}), [refresh, revision]);
  return (
    <div className="route-stack">
      <p className="notice" role="note">
        需要本人签名确认的审批单（agent 授权写成 <code>sign.能力@资源</code>，或 Vault 条目标了“需本人签名释放”）只能在登记的手机上用指纹或面容放行；
        这里、命令行、网页登录和旧版本客户端的裁决都不被接受。
      </p>
      <Response state={signers}>
        {(data) => <Signers data={data} onChanged={() => setRevision((n) => n + 1)} />}
      </Response>
      <SignedTickets refresh={refresh} active={active} />
    </div>
  );
}

function kindBadge(kind: string, text: string) {
  return kind === "software" ? <Badge tone="danger">{text}</Badge> : kind === "strongbox" ? <Badge tone="teal">{text}</Badge> : <Badge tone="neutral">{text}</Badge>;
}

function Signers({ data, onChanged }: { data: SignerStatus; onChanged: () => void }) {
  const [pending, setPending] = useState<string>();
  const [typed, setTyped] = useState("");
  const [busy, setBusy] = useState(false);
  const [status, setStatus] = useState("");
  const [failure, setFailure] = useState("");

  async function remove() {
    if (!pending || typed !== pending) return;
    setBusy(true);
    setFailure("");
    try {
      await query("signer_remove", { device: pending, expected: typed });
      setStatus(`已移除 ${pending} 的签名审批登记。它之后的签名裁决不再被接受，要重新在手机上登记。`);
      setPending(undefined);
      onChanged();
    } catch (error) {
      setFailure(errorText(error));
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="panel" aria-label="签名审批设备">
      <h2>本机的签名审批设备</h2>
      {data.allowSoftware && (
        <p className="notice" role="alert">本机接受软件密钥登记（仅测试）。正式使用请在终端运行 <code>nexus approval signer allow-software off</code>。</p>
      )}
      {data.signers.length === 0
        ? <p className="muted empty-state">还没有登记签名审批设备。在手机 Nexus 应用「签名审批」里登记；不支持强生物识别的手机不能登记。</p>
        : (
          <table className="rule-table">
            <thead><tr><th>设备</th><th>密钥位置</th><th>说明</th><th>登记时间</th><th></th></tr></thead>
            <tbody>
              {data.signers.map((s) => (
                <tr key={s.device}>
                  <td className="mono">{s.device}</td>
                  <td>{kindBadge(s.kind, s.kindText)}</td>
                  <td>{s.label || <span className="muted">—</span>}</td>
                  <td>{observationTime(s.enrolledAt)}</td>
                  <td>
                    <button type="button" className="btn-danger-ghost" disabled={busy} aria-label={`移除 ${s.device} 的签名审批登记`}
                      onClick={() => { setPending(s.device); setTyped(""); setStatus(""); setFailure(""); }}>移除</button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      <p className="metadata">手机上新增或删除指纹/面容后，审批密钥自动失效，需要在手机上重新登记。</p>
      {pending && (
        <ConfirmSurface tone="danger" title="确认移除签名审批登记">
          <p>移除后 <strong>{pending}</strong> 不能再放行本机需要本人签名的审批单，直到在手机上重新登记。</p>
          <label className="field">请输入设备名 <code>{pending}</code> 确认
            <input value={typed} autoComplete="off" onChange={(e) => setTyped(e.target.value)} />
          </label>
          <div className="actions">
            <button type="button" disabled={busy} onClick={() => setPending(undefined)}>取消</button>
            <button type="button" className="danger" disabled={busy || typed !== pending} onClick={() => void remove()}>确认移除</button>
          </div>
        </ConfirmSurface>
      )}
      {status && <p className="service-address" role="status">{status}</p>}
      {failure && <p className="error" role="alert">{failure}</p>}
    </section>
  );
}

function ttlText(ms: number | null) {
  if (ms === null) return "—";
  if (ms === 0) return "只能单次放行";
  return ms >= 3_600_000 ? `限时放行最长 ${Math.round(ms / 3_600_000)} 小时` : `限时放行最长 ${Math.round(ms / 60_000)} 分钟`;
}

function SignedTickets({ refresh, active }: { refresh: number; active: boolean }) {
  const [poll, setPoll] = useState(0);
  const [now, setNow] = useState(Date.now());
  useEffect(() => {
    if (!active) return;
    const timer = window.setInterval(() => { setPoll((n) => n + 1); setNow(Date.now()); }, 3000);
    return () => window.clearInterval(timer);
  }, [active]);
  const tickets = useRequest(() => query("signed_approvals", {}), [refresh, poll]);
  return (
    <section className="panel" aria-label="需本人签名的待审批单">
      <h2>需本人签名的待审批单</h2>
      <Response state={tickets}>
        {(data) => {
          const rows: SignedApprovalRow[] = data.approvals.filter((a) => a.signatureRequired);
          return (
            <>
              {data.unreachable.length > 0 && <p className="notice" role="note">连不上：{data.unreachable.join("、")}（它们的审批单没有列出）。</p>}
              {rows.length === 0
                ? <p className="muted empty-state">没有待签名的审批单。</p>
                : (
                  <ul className="question-list" aria-label="待签名审批单">
                    {rows.map((a) => (
                      <li key={`${a.node}/${a.id}`}>
                        <article className="question-card" aria-label={`${a.agent} 在 ${a.node} 上的签名审批单`}>
                          <header className="question-head">
                            <strong>{a.agent} 想在 {a.node} 上 {a.capability}</strong>
                            <Badge tone="warn">需本人签名</Badge>
                            {/* Stitch D7 `0a05d927…`：本机界面没有放行按钮，只能在登记的手机上签名放行。 */}
                            <Badge>只能在手机上放行</Badge>
                          </header>
                          <p className="mono">{a.detail || a.resource}</p>
                          {a.reason && <p className="muted">理由：{a.reason}</p>}
                          <p className="metadata">
                            {ttlText(a.maxTtlMs)} · 剩余 {Math.max(0, Math.round((a.deadline - now) / 1000))} 秒 · 审批单 <span className="mono">{a.id}</span>
                          </p>
                          <p className="muted">请在登记的手机上用指纹或面容确认；超时按拒绝。</p>
                        </article>
                      </li>
                    ))}
                  </ul>
                )}
            </>
          );
        }}
      </Response>
    </section>
  );
}
