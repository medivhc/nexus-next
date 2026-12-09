import { useEffect, useState } from "react";
import { errorText, query } from "./api";
import type { RecoverySharesCreated, RecoverySharesOverview, ShareRequest } from "./api";
import { observationTime } from "./shared/ServiceDiagnostics";
import { Badge, ConfirmSurface } from "./shared/ui";
import "./recovery-shares.css";

const POLL_MS = 5000;
const RECOVER_COMMAND = "nexus recover --from-shares --wait 120";
const STATE_LABEL: Record<ShareRequest["state"], string> = { pending: "待确认", released: "已放片", denied: "已拒绝" };

/**
 * R165 · D7「安全与凭据 · 恢复分片」：R162 门限分片的界面入口。
 * 管理设备看就位状态并（确认后）分发；持片设备主人核对请求设备后放片或拒绝；“用分片恢复”只给命令行说明。
 * 界面拿不到分片本身；agent 与网页登录不能读取或放出分片（常驻程序判定）。
 */
export function RecoverySharesPanel({ refresh, active }: { refresh: number; active: boolean }) {
  const [data, setData] = useState<RecoverySharesOverview>();
  const [error, setError] = useState("");
  const [poll, setPoll] = useState(0);
  const [reload, setReload] = useState(0);
  // 每读完一次加一：下一次定时刷新从读完时起算。名册里有离线设备时读一次要几秒，
  // 不能让定时器在读的途中把这次读取作废（否则页面一直停在“正在读取…”）。
  const [loaded, setLoaded] = useState(0);

  useEffect(() => {
    let live = true;
    query("recovery_shares_overview", {}).then(
      (value) => { if (live) { setData(value); setError(""); } },
      (failure) => { if (live) setError(errorText(failure)); },
    ).finally(() => { if (live) setLoaded((n) => n + 1); });
    return () => { live = false; };
  }, [refresh, poll, reload]);

  // 放片请求随时会到：页面可见时，每次读完后隔一段再读。
  useEffect(() => {
    if (!active || loaded === 0) return;
    const timer = window.setTimeout(() => setPoll((n) => n + 1), POLL_MS);
    return () => window.clearTimeout(timer);
  }, [active, loaded]);

  const changed = () => setReload((n) => n + 1);

  return (
    <div className="route-stack recovery-shares">
      <p className="notice" role="note">
        恢复分片是可选的第二条恢复路径：恢复码按 k-of-n 分给几台成员设备，管理设备失联时凑齐 k 片、每片由持片设备主人在本机确认后接管并轮换根。
        界面看不到分片本身；agent 与网页登录不能读取或放出分片。
      </p>
      {error && <p className="notice" role="alert">{data ? `读取失败，保留上次数据：${error}` : error}</p>}
      {!data
        ? !error && <p className="muted" role="status">正在读取…</p>
        : (
          <>
            <p className="metadata">读取时间 {observationTime(data.readAt)} · 约每 5 秒刷新</p>
            {data.admin && <Placement data={data} onChanged={changed} />}
            {data.held && <Holder data={data} onChanged={changed} />}
            {!data.admin && !data.held && (
              <section className="panel" aria-label="本机分片">
                <h2>本机分片</h2>
                <p className="muted empty-state">本机不是管理设备，也没有持有恢复分片。分发由管理设备在这一页或 <code>nexus recovery shares create</code> 完成。</p>
              </section>
            )}
          </>
        )}
      <RecoverGuide />
    </div>
  );
}

function Placement({ data, onChanged }: { data: RecoverySharesOverview; onChanged: () => void }) {
  const d = data.distribution;
  const [open, setOpen] = useState(false);
  const [result, setResult] = useState<RecoverySharesCreated>();
  return (
    <section className="panel" aria-label="分片就位">
      <h2>分片就位（本机是管理设备）</h2>
      {!d
        ? <p className="muted empty-state">未分发：本机是管理设备，还没有分发恢复分片。</p>
        : (
          <>
            <div className="share-kpis">
              <span className="share-kpi"><strong>已确认放置 {d.placed}/{d.total} 片</strong></span>
              <span className="share-kpi">还原需要 {d.threshold} 片</span>
              {d.stale
                ? <Badge tone="danger">已失效（根已轮换）</Badge>
                : d.placed >= d.threshold ? <Badge tone="teal">可还原</Badge> : <Badge tone="warn">不够还原</Badge>}
            </div>
            <div className="table-scroll">
              <table className="rule-table">
                <thead><tr><th>持片设备</th><th>已确认放置</th><th>当前在线</th></tr></thead>
                <tbody>
                  {d.holders.map((h) => (
                    <tr key={h.name}>
                      <td className="mono">{h.name}</td>
                      <td>{h.placed ? <Badge tone="teal">已放置</Badge> : <Badge tone="unknown">未放置</Badge>}</td>
                      <td>{h.online === null ? <Badge tone="unknown">未知</Badge> : h.online ? <Badge tone="teal" dot>在线</Badge> : <Badge tone="neutral" dot>离线</Badge>}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <p className="metadata">分片集合 <code>{d.setId}</code> · 分发时间 {observationTime(d.createdAt)}</p>
            {d.nextStep && <p className="muted">下一步：{d.nextStep}</p>}
          </>
        )}
      {result && <CreatedResult result={result} />}
      {!open && (
        <div className="actions">
          <button type="button" className={d ? undefined : "primary"} onClick={() => { setOpen(true); setResult(undefined); }}>
            {d ? "重新分发…" : "分发恢复分片…"}
          </button>
        </div>
      )}
      {open && <Distribute data={data} onCancel={() => setOpen(false)} onDone={(r) => { setOpen(false); setResult(r); onChanged(); }} />}
    </section>
  );
}

function CreatedResult({ result }: { result: RecoverySharesCreated }) {
  return (
    <div className="service-address" role="status">
      <p>已分发：已确认放置 {result.placed}/{result.total} 片，还原需要 {result.threshold} 片。</p>
      {result.failed.map((f) => <p key={f.device}>没有放到 {f.device}：{f.reason}</p>)}
      {result.oldNotDropped.length > 0 && (
        <p>旧分片没能从 {result.oldNotDropped.join("、")} 上删除（离线？）；要彻底作废旧分片，请在终端运行 <code>nexus rotate-root</code> 后重新分发。</p>
      )}
    </div>
  );
}

function Distribute({ data, onCancel, onDone }: {
  data: RecoverySharesOverview;
  onCancel: () => void;
  onDone: (result: RecoverySharesCreated) => void;
}) {
  const current = data.distribution;
  const names = data.candidates.map((c) => c.name);
  const [picked, setPicked] = useState<string[]>(() => current ? current.holders.map((h) => h.name).filter((n) => names.includes(n)) : []);
  const [threshold, setThreshold] = useState(() => current?.threshold ?? 2);
  const [understood, setUnderstood] = useState(false);
  const [busy, setBusy] = useState(false);
  const [failure, setFailure] = useState("");
  const n = picked.length;
  const k = Math.min(Math.max(threshold, 2), Math.max(n, 2));
  const valid = n >= 2 && n <= 16 && k >= 2 && k <= n;

  async function submit() {
    if (!valid || !understood) return;
    setBusy(true);
    setFailure("");
    try {
      // 按候选列表的顺序发送，分片编号稳定。
      const to = names.filter((name) => picked.includes(name));
      onDone(await query("recovery_shares_create", { threshold: k, to, replaces: current?.setId ?? null, confirmed: true }));
    } catch (error) {
      setFailure(errorText(error));
      setBusy(false);
    }
  }

  return (
    <ConfirmSurface tone="warn" title="确认分发恢复分片">
      {names.length < 2
        ? <p>名册里除本机以外不到 2 台设备，暂时不能分发。先让更多设备加入网络。</p>
        : (
          <fieldset className="question-options" disabled={busy}>
            <legend className="muted">持片设备（至少 2 台；管理设备不能给自己发片）</legend>
            {data.candidates.map((c) => (
              <label key={c.name} className="question-option">
                <input type="checkbox" checked={picked.includes(c.name)}
                  onChange={(e) => setPicked((list) => e.target.checked ? [...list, c.name] : list.filter((x) => x !== c.name))} />
                {" "}{c.name} <span className="muted">{c.online ? "在线" : "离线（放不上，之后可重新分发）"}</span>
              </label>
            ))}
          </fieldset>
        )}
      <label className="field">还原需要的片数（阈值 k）
        <select value={k} disabled={busy || n < 2} onChange={(e) => setThreshold(Number(e.target.value))}>
          {Array.from({ length: Math.max(n - 1, 1) }, (_, i) => i + 2).map((v) => <option key={v} value={v}>{v}</option>)}
        </select>
      </label>
      <ul className="confirm-list">
        <li>会生成一组新的 {k}-of-{n} 分片{current ? "，替换现有的一组" : ""}；每片只对接收设备加密，单独一片不泄露根密钥。</li>
        {current && <li>旧集合里不再持片的设备会尽力删除旧分片；要彻底作废旧分片，请在终端运行 <code>nexus rotate-root</code>。</li>}
        <li><strong>任意 {k} 台持片设备的主人同时同意放片，就能在网络里任一设备上接管管理身份</strong>（接管时同时轮换根）。请只分给你信任、且不会同时丢失的设备。</li>
        <li>离线的设备放不上；放置数少于 {k} 时分片还不能用于还原。</li>
      </ul>
      <label className="question-option">
        <input type="checkbox" checked={understood} disabled={busy} onChange={(e) => setUnderstood(e.target.checked)} /> 我已了解以上风险
      </label>
      <div className="actions">
        <button type="button" disabled={busy} onClick={onCancel}>取消</button>
        <button type="button" className="primary" disabled={busy || !valid || !understood} onClick={() => void submit()}>确认分发</button>
      </div>
      {failure && <p className="notice" role="alert">{failure}</p>}
    </ConfirmSurface>
  );
}

type Pending = { request: ShareRequest; release: boolean };

function Holder({ data, onChanged }: { data: RecoverySharesOverview; onChanged: () => void }) {
  const held = data.held!;
  const [pending, setPending] = useState<Pending>();
  const [typed, setTyped] = useState("");
  const [busy, setBusy] = useState(false);
  const [failure, setFailure] = useState("");
  const [status, setStatus] = useState("");

  function ask(request: ShareRequest, release: boolean) {
    setPending({ request, release });
    setTyped("");
    setFailure("");
    setStatus("");
  }

  async function confirm() {
    if (!pending) return;
    const { request, release } = pending;
    if (release && typed.trim().toLowerCase() !== request.id) return;
    setBusy(true);
    setFailure("");
    try {
      await query("recovery_shares_decide", { id: request.id, requester: request.requester, release, confirmed: true });
      setStatus(release
        ? `已向 ${request.requester} 放片（请求 ${request.id}）。已写入本机审计。`
        : `已拒绝 ${request.requester} 的放片请求（${request.id}）。已写入本机审计。`);
      setPending(undefined);
      onChanged();
    } catch (error) {
      setFailure(errorText(error));
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="panel" aria-label="放片请求">
      <h2>放片请求（本机持有第 {held.index} 片，共 {held.total} 片，还原需要 {held.threshold} 片）</h2>
      {held.stale && <p className="notice" role="note"><Badge tone="danger">已失效</Badge> 本机的分片已因根轮换失效，不能再放片；等管理设备重新分发。</p>}
      <p className="metadata">收到时间 {observationTime(held.receivedAt)} · 分片集合 <code>{held.setId}</code></p>
      {data.requests.length === 0
        ? <p className="muted empty-state">没有放片请求。别的设备运行 <code>nexus recover --from-shares</code> 时，请求会出现在这里（1 小时后过期）。</p>
        : (
          <div className="table-scroll">
            <table className="rule-table">
              <thead><tr><th>请求编号</th><th>请求设备</th><th>时间</th><th>状态</th><th>操作</th></tr></thead>
              <tbody>
                {data.requests.map((r) => (
                  <tr key={r.id}>
                    <td className="mono">{r.id}</td>
                    <td className="mono">{r.requester}</td>
                    <td>{observationTime(r.requestedAt)}</td>
                    <td><Badge tone={r.state === "pending" ? "warn" : r.state === "released" ? "teal" : "danger"}>{STATE_LABEL[r.state]}</Badge></td>
                    <td>
                      {r.state === "pending" && !held.stale && (
                        <div className="actions">
                          <button type="button" className="btn-danger-ghost" disabled={busy} aria-label={`放片给 ${r.requester}`} onClick={() => ask(r, true)}>放片…</button>
                          <button type="button" disabled={busy} aria-label={`拒绝 ${r.requester} 的请求`} onClick={() => ask(r, false)}>拒绝…</button>
                        </div>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      {pending && (
        <ConfirmSurface tone={pending.release ? "danger" : "warn"} title={pending.release ? "确认放片" : "确认拒绝放片"}>
          {pending.release
            ? (
              <>
                <p><strong>放片前请带外核实（打电话或当面）</strong>：管理设备确实失联，这个请求确实是本人在 <strong>{pending.request.requester}</strong> 上发起的。</p>
                <p>放片后，对方凑齐 {held.threshold} 片即可接管管理身份（批准与移除设备、签发 agent、改 Vault 授权），并轮换根密钥。管理设备其实还在线时放片，也会让它被接管。</p>
                <label className="field">请输入请求编号 <code>{pending.request.id}</code> 确认
                  <input value={typed} autoComplete="off" onChange={(e) => setTyped(e.target.value)} />
                </label>
              </>
            )
            : <p>拒绝 <strong>{pending.request.requester}</strong> 的放片请求（{pending.request.id}）。对方会看到本机在“拒绝”列表里；拒绝后这个请求不能再放片，对方要重新发起。</p>}
          <div className="actions">
            <button type="button" disabled={busy} onClick={() => setPending(undefined)}>取消</button>
            <button type="button" className={pending.release ? "danger" : "primary"}
              disabled={busy || (pending.release && typed.trim().toLowerCase() !== pending.request.id)} onClick={() => void confirm()}>
              {pending.release ? "确认放片" : "确认拒绝"}
            </button>
          </div>
          {failure && <p className="notice" role="alert">{failure}</p>}
        </ConfirmSurface>
      )}
      {status && <p className="service-address" role="status">{status}</p>}
    </section>
  );
}

function RecoverGuide() {
  return (
    <section className="panel" aria-label="用分片恢复">
      <h2>在新设备上用分片恢复</h2>
      <p className="muted">管理设备失联时，在网络里任一还在的成员设备上用命令行收集分片。管理界面不提供一键接管：接管会给出新恢复码，需要在终端抄写校验。</p>
      <ol className="confirm-list">
        <li>在要成为管理设备的成员设备上运行 <code>{RECOVER_COMMAND}</code>（本机持片时自动计入自己的一片）。</li>
        <li>通知各持片设备的主人：在各自设备的这一页（或 <code>nexus recovery shares requests</code>）核对请求设备后放片。</li>
        <li>收齐后自动接管并轮换根，终端显示新恢复码，按提示抄写校验；旧分片全部失效。</li>
        <li>按提示在新的管理设备上重新分发恢复分片。</li>
      </ol>
      <p className="metadata">还没收齐时命令以退出码 124 结束并列出等待、拒绝、离线的设备；再运行一次继续收集。</p>
    </section>
  );
}
