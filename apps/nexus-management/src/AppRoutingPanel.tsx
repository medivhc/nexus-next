import { useState } from "react";
import { errorText, query } from "./api";
import type { Device, Socks5Upstream } from "./api";
import type { AppSelector, PolicySnapshot } from "./managed-types";
import { useRequest } from "./shared/request";
import { Badge } from "./shared/ui";
import type { BadgeTone } from "./shared/ui";

// R177：桌面「路由与分流 → 应用分流」。与 Android（R168）同一套交互：每个应用一种走法
// （按规则 / 直连 / 设备出口 / SOCKS5），点「修改」在侧边抽屉里选，选中即保存到本机策略；
// 设备出口与 SOCKS5 都是下拉菜单，SOCKS5 只能选本机测试通过的上游（R175）。

type Mode = { kind: "rules" } | { kind: "direct" } | { kind: "exit"; device: string } | { kind: "socks5"; address: string };
type Rule = { selector: AppSelector; action: unknown };
type Config = PolicySnapshot["config"];

const LOCAL = ".";

export function selectorName(selector: AppSelector): string {
  return "linux_service" in selector ? selector.linux_service : selector.android_package;
}

const key = (selector: AppSelector) => JSON.stringify(selector);

/** 从策略里的整应用动作读出走法；拒绝、出口策略等其他动作原样显示、不可在这里改成别的以外的值。 */
export function modeOf(rule: Rule | undefined): Mode | { kind: "other"; label: string } {
  if (!rule) return { kind: "rules" };
  const action = rule.action as Record<string, unknown> | string;
  if (action === "bypass_capture" || (typeof action === "object" && action && "bypass_capture" in action)) return { kind: "direct" };
  const route = typeof action === "object" && action ? (action as { route?: unknown }).route : undefined;
  if (route === "Direct") return { kind: "direct" };
  if (route && typeof route === "object") {
    const r = route as Record<string, unknown>;
    if (typeof r.Exit === "string") return { kind: "exit", device: r.Exit };
    if (typeof r.Socks5 === "string") return { kind: "socks5", address: r.Socks5 };
    if (typeof r.Policy === "string") return { kind: "other", label: `出口策略 · ${r.Policy}` };
  }
  if (route === "Reject") return { kind: "other", label: "拒绝" };
  return { kind: "other", label: "自定义动作" };
}

export function modeLabel(mode: ReturnType<typeof modeOf>): { label: string; tone: BadgeTone } {
  switch (mode.kind) {
    case "rules": return { label: "按规则", tone: "neutral" };
    case "direct": return { label: "直连", tone: "warn" };
    case "exit": return { label: `出口 · ${mode.device}`, tone: "teal" };
    case "socks5": return { label: `SOCKS5 · ${mode.address}`, tone: "primary" };
    default: return { label: mode.label, tone: "transit" };
  }
}

/** 选一种走法：替换（或去掉）这个应用的整应用动作，其余配置不动。 */
export function withMode(config: Config, selector: AppSelector, mode: Mode): Config {
  const rest = (config.app_routes ?? []).filter((rule) => key(rule.selector) !== key(selector));
  if (mode.kind === "rules") return { ...config, app_routes: rest };
  const route = mode.kind === "direct" ? "Direct" : mode.kind === "exit" ? { Exit: mode.device } : { Socks5: mode.address };
  return { ...config, app_routes: [...rest, { selector, action: { route } }] };
}

function summary(rules: Rule[]): string {
  let direct = 0, exit = 0, socks = 0;
  for (const rule of rules) {
    const m = modeOf(rule);
    if (m.kind === "direct") direct++;
    else if (m.kind === "exit") exit++;
    else if (m.kind === "socks5") socks++;
  }
  const total = direct + exit + socks;
  return total ? `已设置 ${total} 个应用：直连 ${direct} · 设备出口 ${exit} · SOCKS5 ${socks}` : "还没有为单独应用设置走法，全部按规则";
}

export function AppRoutingPanel({ refresh }: { refresh: number }) {
  const [reload, setReload] = useState(0);
  const caps = useRequest(() => query("managed_capabilities", { device: LOCAL }), [refresh, reload]);
  const apps = useRequest(() => query("managed_state", { device: LOCAL, view: "applications", limit: 200 }), [refresh, reload]);
  const policy = useRequest(() => query("managed_policy", { device: LOCAL, previous: false }), [refresh, reload]);
  const devices = useRequest(() => query("devices", {}), [refresh]);
  const [filter, setFilter] = useState<"configured" | "all">();
  const [search, setSearch] = useState("");
  const [editing, setEditing] = useState<AppSelector>();
  const [busy, setBusy] = useState(false);
  const [status, setStatus] = useState("");
  const [failure, setFailure] = useState("");

  const selectors = caps.value?.capabilities.app_routing.selectors ?? [];
  const supported = selectors.length > 0;
  const config = policy.value?.policy.config;
  const rules: Rule[] = config?.app_routes ?? [];
  const state = apps.value?.state;
  const observed = state && "applications" in state ? state.applications.apps.map((app) => app.selector) : [];
  const all = new Map<string, AppSelector>();
  for (const rule of rules) all.set(key(rule.selector), rule.selector);
  for (const selector of observed) all.set(key(selector), selector);
  const effective = filter ?? (rules.length ? "configured" : "all");
  const q = search.trim().toLowerCase();
  const shown = [...all.values()]
    .filter((s) => effective === "all" || rules.some((r) => key(r.selector) === key(s)))
    .filter((s) => !q || selectorName(s).toLowerCase().includes(q))
    .sort((a, b) => {
      const ac = rules.some((r) => key(r.selector) === key(a));
      const bc = rules.some((r) => key(r.selector) === key(b));
      return ac === bc ? selectorName(a).localeCompare(selectorName(b)) : ac ? -1 : 1;
    });

  async function choose(selector: AppSelector, mode: Mode) {
    if (!policy.value) return;
    setBusy(true);
    setFailure("");
    setStatus("");
    try {
      const snapshot = policy.value.policy;
      const candidate = JSON.stringify(withMode(snapshot.config, selector, mode), null, 2);
      const { preview } = await query("managed_preview", { device: LOCAL, expected_revision: snapshot.active_revision, candidate });
      const { operation } = await query("managed_apply", { device: LOCAL, candidate, preview, queue: false });
      if (operation.status === "rejected") throw operation.error ?? { message: "本机拒绝了这次修改" };
      setStatus(`${selectorName(selector)}：${modeLabel(mode).label}${operation.status === "applied" ? "，已生效" : "，等待本机确认后生效"}`);
      setEditing(undefined);
      setReload((n) => n + 1);
    } catch (error) {
      setFailure(errorText(error));
    } finally {
      setBusy(false);
    }
  }

  const peerList: Device[] = (devices.value?.devices ?? []).filter((d) => !d.isSelf);
  return <div className="app-routing">
    <section className="panel" aria-label="应用分流">
      <div className="managed-heading">
        <h2>应用分流</h2>
        <Badge tone="neutral">本机</Badge>
      </div>
      <p className="muted">每个应用选一种走法：按规则（默认）、直连、某台设备出口或 SOCKS5。点「修改」在右侧选，选中即保存到本机策略。与手机上的「应用分流」一致。</p>
      {caps.error ? <p className="notice" role="alert">{errorText(caps.error)}</p>
        : caps.value && !supported ? <p className="notice" role="status">本机平台还不支持按应用分流（目前支持 Linux 受管服务和 Android）。下面的 SOCKS5 上游名单仍可维护。</p>
        : null}
      {supported && <>
        <p className="service-address" aria-label="应用分流摘要">{config ? summary(rules) : "正在读取本机策略…"}</p>
        <div className="actions">
          <input aria-label="搜索应用或服务" placeholder="搜索应用或服务" value={search} onChange={(e) => setSearch(e.target.value)} />
          <button type="button" aria-pressed={effective === "configured"} onClick={() => setFilter("configured")}>已设置({rules.length})</button>
          <button type="button" aria-pressed={effective === "all"} onClick={() => setFilter("all")}>全部应用</button>
        </div>
        <table className="data-table" aria-label="应用走法">
          <thead><tr><th>应用或服务</th><th>当前走法</th><th /></tr></thead>
          <tbody>
            {shown.map((selector) => {
              const meta = modeLabel(modeOf(rules.find((r) => key(r.selector) === key(selector))));
              return <tr key={key(selector)}>
                <td className="mono">{selectorName(selector)}</td>
                <td><Badge tone={meta.tone}>{meta.label}</Badge></td>
                <td><button type="button" disabled={busy || !config} aria-label={`修改 ${selectorName(selector)} 的走法`}
                  onClick={() => setEditing(selector)}>修改</button></td>
              </tr>;
            })}
          </tbody>
        </table>
        {!shown.length && <p className="muted">{effective === "configured" && !q ? "还没有为单独应用设置走法。点「全部应用」挑一个。" : "没有匹配的应用或服务。"}</p>}
      </>}
      {status && <p className="service-address" role="status">{status}</p>}
      {failure && <p className="notice" role="alert">{failure}</p>}
    </section>
    {editing && config && <ModeDrawer selector={editing} current={modeOf(rules.find((r) => key(r.selector) === key(editing)))}
      peers={peerList} busy={busy} onClose={() => setEditing(undefined)} onChoose={(mode) => void choose(editing, mode)}
      upstreamsKey={reload} />}
    <Socks5Upstreams usedBy={rules} />
  </div>;
}

function ModeDrawer({ selector, current, peers, busy, onClose, onChoose, upstreamsKey }: {
  selector: AppSelector; current: ReturnType<typeof modeOf>; peers: Device[]; busy: boolean;
  onClose: () => void; onChoose: (mode: Mode) => void; upstreamsKey: number;
}) {
  const upstreams = useRequest(() => query("socks5_upstreams", {}), [upstreamsKey]);
  const verified = (upstreams.value?.upstreams ?? []).filter((u) => u.ok).map((u) => u.address);
  const [other, setOther] = useState("");
  const sortedPeers = [...peers].sort((a, b) => (a.online === b.online ? a.name.localeCompare(b.name) : a.online ? -1 : 1));
  const name = selectorName(selector);
  return <aside className="panel app-routing-drawer" role="dialog" aria-label={`${name} 走哪里？`}>
    <div className="managed-heading">
      <h3>{name} 走哪里？</h3>
      <button type="button" onClick={onClose}>关闭</button>
    </div>
    <fieldset disabled={busy}>
      <label className="field"><input type="radio" name="mode" checked={current.kind === "rules"} onChange={() => onChoose({ kind: "rules" })} />按规则（默认）<span className="muted"> · 按域名规则分流</span></label>
      <label className="field"><input type="radio" name="mode" checked={current.kind === "direct"} onChange={() => onChoose({ kind: "direct" })} />直连<span className="muted"> · 不经过 Nexus</span></label>
      <label className="field">设备出口
        <select aria-label="设备出口" value={current.kind === "exit" ? current.device : ""} onChange={(e) => {
          if (e.target.value === "__other") return setOther(" ");
          if (e.target.value) onChoose({ kind: "exit", device: e.target.value });
        }}>
          <option value="">{sortedPeers.length ? "选择设备…" : "还没看到其他设备，可手填"}</option>
          {sortedPeers.map((p) => <option key={p.name} value={p.name}>{p.name} · {p.online ? "在线" : "离线"}</option>)}
          {current.kind === "exit" && !peers.some((p) => p.name === current.device) && <option value={current.device}>{current.device} · 未知</option>}
          <option value="__other">其他设备名…</option>
        </select>
      </label>
      {other && <div className="actions">
        <input aria-label="其他设备名" placeholder="设备名，例如 home-linux" value={other.trim()} onChange={(e) => setOther(e.target.value || " ")} />
        <button type="button" className="primary" disabled={!other.trim()} onClick={() => onChoose({ kind: "exit", device: other.trim() })}>保存</button>
      </div>}
      <label className="field">SOCKS5
        <select aria-label="SOCKS5 上游" disabled={!verified.length} value={current.kind === "socks5" && verified.includes(current.address) ? current.address : ""}
          onChange={(e) => { if (e.target.value) onChoose({ kind: "socks5", address: e.target.value }); }}>
          <option value="">{verified.length ? (current.kind === "socks5" ? `当前：${current.address}（未通过测试）` : "选择 SOCKS5…") : "还没有可用的 SOCKS5，先在下方添加并测试"}</option>
          {verified.map((a) => <option key={a} value={a}>{a}</option>)}
        </select>
      </label>
    </fieldset>
    {current.kind === "other" && <p className="muted">当前是「{current.label}」，在这里选一种走法会替换它。</p>}
    <p className="metadata">选中即保存到本机策略并热更新；认不出归属的连接会关闭。</p>
  </aside>;
}

function Socks5Upstreams({ usedBy }: { usedBy: Rule[] }) {
  const [reload, setReload] = useState(0);
  const list = useRequest(() => query("socks5_upstreams", {}), [reload]);
  const [address, setAddress] = useState("");
  const [busy, setBusy] = useState(false);
  const [note, setNote] = useState("");
  const [failure, setFailure] = useState("");
  const target = list.value?.probeTarget ?? "www.gstatic.com:80";

  async function test(addr: string, add: boolean) {
    setBusy(true);
    setFailure("");
    setNote(`正在测试 ${addr}：握手 → 经它连接 ${target}…`);
    try {
      const result = await query("socks5_upstream_test", { address: addr, add });
      if (result.ok) {
        setNote(add ? `已添加 ${addr}，现在可以给应用选用` : `${addr} 测试通过`);
        if (add) setAddress("");
      } else {
        setNote("");
        setFailure(`${addr} 测试失败：${result.error}${add ? "（没有加入）" : ""}`);
      }
      setReload((n) => n + 1);
    } catch (error) {
      setNote("");
      setFailure(errorText(error));
    } finally {
      setBusy(false);
    }
  }

  async function remove(addr: string) {
    const users = usedBy.filter((r) => { const m = modeOf(r); return m.kind === "socks5" && m.address === addr; });
    if (users.length) {
      setFailure(`${users.map((r) => selectorName(r.selector)).join("、")} 正在用 ${addr}，请先把它们改成别的走法再删除。`);
      return;
    }
    setBusy(true);
    try {
      await query("socks5_upstream_remove", { address: addr });
      setReload((n) => n + 1);
    } catch (error) {
      setFailure(errorText(error));
    } finally {
      setBusy(false);
    }
  }

  const ups: Socks5Upstream[] = list.value?.upstreams ?? [];
  const valid = /^(\[[^\]\s]+\]|[^\s:/@]+):([1-9][0-9]{0,4})$/.test(address.trim()) && Number(address.trim().split(":").pop()) <= 65535;
  return <section className="panel" aria-label="SOCKS5 上游">
    <div className="managed-heading">
      <h2>SOCKS5 上游（{ups.length}）</h2>
      <Badge tone="neutral">由本机测试</Badge>
    </div>
    <p className="muted">先添加并测试通过，才能给应用选用。测试由本机做 SOCKS5 握手并经它连接 {target}；暂不支持用户名密码。</p>
    <ul className="plain-list" aria-label="SOCKS5 上游名单">
      {ups.map((u) => <li key={u.address} aria-label={`SOCKS5 ${u.address}`}>
        <span className="mono">{u.address}</span>{" "}
        {u.ok ? <Badge tone="teal">已验证 {new Date(u.checkedAt).toLocaleString("zh-CN", { hour12: false })}</Badge>
          : u.checkedAt ? <Badge tone="danger">测试失败：{u.error}</Badge> : <Badge tone="unknown">未测试</Badge>}{" "}
        <button type="button" disabled={busy} onClick={() => void test(u.address, false)}>测试</button>{" "}
        <button type="button" disabled={busy} onClick={() => void remove(u.address)}>删除</button>
      </li>)}
    </ul>
    {!ups.length && <p className="muted">还没有添加 SOCKS5 上游。</p>}
    <form className="actions" onSubmit={(e) => { e.preventDefault(); if (valid) void test(address.trim(), true); }}>
      <input aria-label="SOCKS5 地址" placeholder="主机:端口，例如 127.0.0.1:7890" value={address} disabled={busy}
        onChange={(e) => setAddress(e.target.value)} />
      <button type="submit" className="primary" disabled={busy || !valid}>测试并添加</button>
    </form>
    {note && <p className="service-address" role="status">{note}</p>}
    {failure && <p className="notice" role="alert">{failure}</p>}
  </section>;
}
