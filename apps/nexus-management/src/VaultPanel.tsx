import { useState } from "react";
import { errorText, query } from "./api";
import type { VaultEntryMeta, VaultOverview } from "./api";
import { observationTime } from "./shared/ServiceDiagnostics";
import { Response, useRequest } from "./shared/request";
import { Badge, ConfirmSurface } from "./shared/ui";

type Pending =
  | { kind: "remove"; entry: VaultEntryMeta }
  | { kind: "revoke"; entry: VaultEntryMeta; device: string }
  | { kind: "grant"; entry: VaultEntryMeta; device: string }
  | { kind: "policy"; entry: VaultEntryMeta; signed: boolean; maxTtlMs: number };

/** R138：签名限时放行上限的可选值。 */
const TTL_CHOICES: { ms: number; label: string }[] = [
  { ms: 0, label: "只能单次放行" },
  { ms: 300_000, label: "最长 5 分钟" },
  { ms: 600_000, label: "最长 10 分钟" },
  { ms: 3_600_000, label: "最长 1 小时" },
];

function policyText(entry: VaultEntryMeta) {
  if (!entry.signedRelease) return "不需要";
  const choice = TTL_CHOICES.find((c) => c.ms === (entry.maxTtlMs ?? 0));
  return choice ? choice.label : `最长 ${Math.round((entry.maxTtlMs ?? 0) / 60_000)} 分钟`;
}

/**
 * R157 · D7：Vault 条目、授权矩阵、需轮换清单与取用审计。
 * 界面里没有任何读取秘密值的操作；新增授权、撤销授权和删除条目都要再输入一遍条目名确认。
 * 新增授权由管理设备本机解开后按新授权集重新加密推送，不经界面传递秘密。
 */
export function VaultPanel({ refresh }: { refresh: number }) {
  const [revision, setRevision] = useState(0);
  const overview = useRequest(() => query("vault_overview", {}), [refresh, revision]);
  const audit = useRequest(() => query("vault_audit", {}), [refresh, revision]);
  return (
    <div className="route-stack">
      <p className="notice" role="note">界面永远不显示秘密的值。要在程序里使用，请在终端运行 <code>nexus run --secret 变量名=vault:条目 -- 程序</code>。</p>
      <Response state={overview}>
        {(data) => <VaultBody data={data} onChanged={() => setRevision((n) => n + 1)} />}
      </Response>
      <section className="panel" aria-label="取用审计">
        <h2>取用审计</h2>
        <p className="muted">包括取用（允许、拒绝、待审批）和管理设备上的授权变更。</p>
        <Response state={audit}>
          {({ records, readAt }) => (
            <>
              <p className="metadata">读取时间 {observationTime(readAt)} · 最近 {records.length} 条（最多 50 条）</p>
              {records.length === 0
                ? <p className="muted empty-state">暂无 Vault 取用记录。</p>
                : (
                  <table className="rule-table">
                    <thead><tr><th>时间</th><th>主体</th><th>条目</th><th>结果 / 变更</th></tr></thead>
                    <tbody>
                      {records.map((record, i) => (
                        <tr key={i}>
                          <td>{observationTime(record.at)}</td>
                          <td>{record.principal.kind === "agent" ? `agent ${record.principal.label}` : record.principal.label}</td>
                          <td className="mono">{record.entry}</td>
                          <td>
                            {record.action === "grant" ? <Badge tone="warn">新增授权 · {record.device}</Badge>
                              : record.action === "revoke" ? <Badge tone="neutral">撤销授权 · {record.device}</Badge>
                              : record.outcome === "deny"
                              ? <Badge tone="danger">拒绝{record.reason ? ` · ${record.reason}` : ""}</Badge>
                              : record.outcome === "ask" ? <Badge tone="warn">待审批</Badge> : <Badge tone="teal">允许</Badge>}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                )}
            </>
          )}
        </Response>
      </section>
    </div>
  );
}

function VaultBody({ data, onChanged }: { data: VaultOverview; onChanged: () => void }) {
  const [pending, setPending] = useState<Pending>();
  const [typed, setTyped] = useState("");
  const [busy, setBusy] = useState(false);
  const [status, setStatus] = useState("");
  const [failure, setFailure] = useState("");
  const devices = data.devices.map((d) => d.name);
  const self = data.devices.find((d) => d.isSelf)?.name;

  function ask(next: Pending) {
    setPending(next);
    setTyped("");
    setStatus("");
    setFailure("");
  }

  async function confirm() {
    if (!pending || typed !== pending.entry.name) return;
    setBusy(true);
    setFailure("");
    try {
      const { entry } = pending;
      if (pending.kind === "policy") {
        await query("vault_policy_set", {
          name: entry.name, signed: pending.signed, max_ttl_ms: pending.signed ? pending.maxTtlMs : 0, version: entry.version, expected: typed,
        });
        setStatus(pending.signed
          ? `${entry.name} 已标为需本人签名释放：agent 每次读取都要在登记的手机上签名放行。不支持签名审批的旧版本设备不再持有这条秘密。`
          : `${entry.name} 不再需要本人签名释放。`);
      } else if (pending.kind === "remove") {
        await query("vault_remove", { name: entry.name, expected: typed });
        setStatus(`已删除条目 ${entry.name}，已通知持有它的设备擦除。`);
      } else if (pending.kind === "grant") {
        const next = [...entry.devices.filter((d) => d !== self), pending.device];
        await query("vault_grant_set", { name: entry.name, devices: next, version: entry.version, expected: typed });
        setStatus(`已授权 ${pending.device} 读取 ${entry.name}，当前版本已加密推送给它。`);
      } else {
        const next = entry.devices.filter((d) => d !== pending.device);
        await query("vault_grant_set", { name: entry.name, devices: next.filter((d) => d !== self), version: entry.version, expected: typed });
        setStatus(`已撤销 ${pending.device} 对 ${entry.name} 的授权。它见过当前版本，建议在终端重新 nexus vault put 轮换。`);
      }
      setPending(undefined);
      onChanged();
    } catch (error) {
      setFailure(errorText(error));
    } finally {
      setBusy(false);
    }
  }

  return (
    <>
      {!data.isAdmin && (
        <p className="notice" role="note">本机不是管理设备：只能看到授权给本机的条目，不能修改授权或删除条目。</p>
      )}
      <section className="panel" aria-label="Vault 条目">
        <h2>条目</h2>
        <p className="metadata">读取时间 {observationTime(data.readAt)}</p>
        {data.entries.length === 0
          ? <p className="muted empty-state">没有 Vault 条目。在终端用 <code>nexus vault put 条目 --device 设备</code> 添加。</p>
          : (
            <table className="rule-table">
              <thead><tr><th>条目</th><th>版本</th><th>更新时间</th><th>授权设备</th><th>需本人签名释放</th><th></th></tr></thead>
              <tbody>
                {data.entries.map((entry) => (
                  <tr key={entry.name}>
                    <td className="mono">{entry.name}</td>
                    <td className="mono">{entry.version}</td>
                    <td>{observationTime(entry.updatedAt)}</td>
                    <td>{entry.devices.length}</td>
                    <td>
                      {entry.signedRelease ? <Badge tone="warn">{policyText(entry)}</Badge> : <span className="muted">不需要</span>}
                      {data.isAdmin && (
                        <button type="button" className="btn-compact" disabled={busy} aria-label={`修改 ${entry.name} 的签名释放`}
                          onClick={() => ask({ kind: "policy", entry, signed: !entry.signedRelease, maxTtlMs: entry.maxTtlMs ?? 0 })}>
                          {entry.signedRelease ? "修改" : "打开"}
                        </button>
                      )}
                    </td>
                    <td>{data.isAdmin && (
                      <button type="button" className="btn-danger-ghost" disabled={busy} aria-label={`删除条目 ${entry.name}`}
                        onClick={() => ask({ kind: "remove", entry })}>删除条目</button>
                    )}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
      </section>

      {data.entries.length > 0 && (
        <section className="panel" aria-label="授权矩阵">
          <h2>授权矩阵</h2>
          <p className="muted">新增授权：本机解开后按新的授权设备重新加密推送，不需要重新输入秘密。撤销后该设备会擦除本地密文；它已经见过当前版本，建议随后轮换。管理设备自己始终持有全部条目。{!data.isAdmin && " 成员设备只读。"}</p>
          <div className="table-scroll">
            <table className="rule-table">
              <thead><tr><th>条目</th>{devices.map((d) => <th key={d}>{d}{d === self ? "（本机）" : ""}</th>)}</tr></thead>
              <tbody>
                {data.entries.map((entry) => (
                  <tr key={entry.name}>
                    <td className="mono">{entry.name}</td>
                    {devices.map((device) => {
                      const granted = entry.devices.includes(device);
                      const editable = data.isAdmin && device !== self;
                      return (
                        <td key={device}>
                          {granted ? <Badge tone="teal">已授权</Badge> : <span className="muted">—</span>}
                          {editable && granted && (
                            <button type="button" className="btn-danger-ghost" disabled={busy}
                              aria-label={`撤销 ${device} 对 ${entry.name} 的授权`}
                              onClick={() => ask({ kind: "revoke", entry, device })}>撤销</button>
                          )}
                          {editable && !granted && (
                            <button type="button" className="btn-compact" disabled={busy}
                              aria-label={`授权 ${device} 读取 ${entry.name}`}
                              onClick={() => ask({ kind: "grant", entry, device })}>新增授权</button>
                          )}
                        </td>
                      );
                    })}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <h3>agent 的 vault.read 授权</h3>
          {data.agents === null
            ? <p className="muted"><Badge tone="unknown">未接入</Badge> 只有管理设备能列出 agent 授权。</p>
            : data.agents.length === 0
              ? <p className="muted empty-state">没有 agent 持有 Vault 读取授权。</p>
              : (
                <ul aria-label="agent 授权">
                  {data.agents.map((agent) => (
                    <li key={agent.label}>
                      <strong>{agent.label}</strong>
                      <span className="muted">（到期 {observationTime(agent.notAfter)}）</span>：
                      {agent.grants.map((g) => <code key={`${g.device}/${g.entry}`} className="mono"> {g.device}/vault/{g.entry}</code>)}
                    </li>
                  ))}
                </ul>
              )}
          {data.agents !== null && <p className="metadata">agent 授权随证书签发，撤销请在终端运行 <code>nexus agent revoke</code>。</p>}
        </section>
      )}

      {pending && (
        <ConfirmSurface tone={pending.kind === "grant" || pending.kind === "policy" ? "warn" : "danger"} title={pending.kind === "policy" ? "确认修改签名释放" : pending.kind === "remove" ? "确认删除 Vault 条目" : pending.kind === "grant" ? "确认新增授权" : "确认撤销授权"}>
          {pending.kind === "policy" ? (
            <>
              <label className="field"><span><input type="checkbox" checked={pending.signed} disabled={busy}
                onChange={(e) => setPending({ ...pending, signed: e.target.checked })} /> 需本人签名释放</span></label>
              {pending.signed && (
                <label className="field">限时放行上限
                  <select value={pending.maxTtlMs} disabled={busy} onChange={(e) => setPending({ ...pending, maxTtlMs: Number(e.target.value) })}>
                    {TTL_CHOICES.map((c) => <option key={c.ms} value={c.ms}>{c.label}</option>)}
                  </select>
                </label>
              )}
              <p>{pending.signed
                ? <>agent 每次通过 <code>nexus vault get</code> 或 <code>nexus run --secret</code> 读取 <code>{pending.entry.name}</code> 都要在登记的手机上用强生物识别签名放行；拒绝、超时或验签失败时不输出秘密，程序不启动。不支持签名审批的旧版本设备会被擦除这条秘密。</>
                : <>关闭后，持有 vault.read 授权的 agent 不再需要签名即可读取 <code>{pending.entry.name}</code>。</>}</p>
            </>
          ) : pending.kind === "grant" ? (
            <>
              <p>给条目 <code>{pending.entry.name}</code>（版本 {pending.entry.version}）新增授权。</p>
              <p>将获得访问权的设备：<strong>{pending.device}</strong></p>
              <p className="muted">保留授权：{pending.entry.devices.join("、") || "—"}</p>
              <p>本机会解开当前版本，按新的授权设备重新加密推送；<strong>{pending.device}</strong> 随后可以用 <code>nexus vault get {pending.entry.name}</code> 读到秘密的值。之后即使撤销，它也已经见过这个版本，需要轮换。</p>
            </>
          ) : (
            <p>
              {pending.kind === "remove" && <>删除条目 <code>{pending.entry.name}</code>，并通知持有它的 {pending.entry.devices.length} 台设备擦除本地密文。删除后无法恢复。</>}
              {pending.kind === "revoke" && <>撤销 <strong>{pending.device}</strong> 对 <code>{pending.entry.name}</code> 的授权。它会擦除本地密文，但已经见过当前版本，建议随后轮换。</>}
            </p>
          )}
          <label className="field">请输入条目名 <code>{pending.entry.name}</code> 确认
            <input value={typed} autoComplete="off" onChange={(e) => setTyped(e.target.value)} />
          </label>
          <div className="actions">
            <button type="button" disabled={busy} onClick={() => setPending(undefined)}>取消</button>
            <button type="button" className={pending.kind === "grant" || pending.kind === "policy" ? "primary" : "danger"} disabled={busy || typed !== pending.entry.name} onClick={() => void confirm()}>
              {pending.kind === "policy" ? "确认修改" : pending.kind === "remove" ? "确认删除" : pending.kind === "grant" ? "确认新增授权" : "确认撤销"}
            </button>
          </div>
        </ConfirmSurface>
      )}

      <section className="panel" aria-label="需轮换清单">
        <h2>需轮换清单</h2>
        {data.rotateNeeded === null
          ? <p className="muted"><Badge tone="unknown">未接入</Badge> 读取失败或本机不是管理设备。</p>
          : data.rotateNeeded.length === 0
            ? <p className="muted empty-state">没有需要轮换的条目。</p>
            : (
              <>
                <ul>
                  {data.rotateNeeded.map((item) => (
                    <li key={item.device}><strong>{item.device}</strong>（已吊销）接触过：{item.entries.map((e) => <code key={e} className="mono"> {e}</code>)}</li>
                  ))}
                </ul>
                <p className="metadata">下一步：在终端为每个条目换新秘密，<code>nexus vault put 条目 --device …</code>，写入后自动从清单移除。</p>
              </>
            )}
      </section>

      {status && <p className="service-address" role="status">{status}</p>}
      {failure && <p className="notice" role="alert">{failure}</p>}
    </>
  );
}
