import { useEffect, useState } from "react";
import type { FormEvent } from "react";
import { errorText, query } from "./api";
import type { ProxyEngineStatus, ProxyGroup } from "./api";
import { observationTime } from "./shared/ServiceDiagnostics";
import { UnifiedRoutePanel } from "./UnifiedRoutePanel";

function rulesWarning(mode: string | null | undefined, hasRules: boolean | undefined): string {
  if (!hasRules) return "";
  if (mode === "rule") return "";
  return `；警告：订阅含分流规则但模式为 ${mode ?? "未知"}，规则不会被执行（全部流量走单一出口），请将订阅 mode 改为 rule 后重新导入`;
}

export function ProxyEnginePanel({ refresh }: { refresh: number }) {
  const [status, setStatus] = useState<ProxyEngineStatus | null>(null);
  const [defaultOutbound, setDefaultOutbound] = useState<string>("");
  const [groups, setGroups] = useState<ProxyGroup[]>([]);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState("");
  const [error, setError] = useState("");
  const [subName, setSubName] = useState("");
  const [subUrl, setSubUrl] = useState("");
  const [subYaml, setSubYaml] = useState("");
  const [subUa, setSubUa] = useState<string | null>(null);
  const [delays, setDelays] = useState<Record<string, string>>({});

  async function reload() {
    setLoading(true);
    setError("");
    try {
      const [st, def] = await Promise.all([
        query("proxy_engine_status", {}),
        query("route_default", {}).catch(() => ({ outbound: "未知", raw: null })),
      ]);
      setStatus(st);
      setDefaultOutbound(def.outbound);
      if (st.running) {
        try {
          const g = await query("proxy_engine_groups", {});
          setGroups(g.groups);
        } catch (err) {
          setGroups([]);
          setError(errorText(err));
        }
      } else {
        setGroups([]);
      }
    } catch (err) {
      setError(errorText(err));
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    void reload();
  }, [refresh]);

  async function handleImport(event: FormEvent) {
    event.preventDefault();
    setBusy(true);
    setNotice("");
    setError("");
    try {
      const res = await query("proxy_engine_import", {
        url: subUrl.trim() || null,
        yaml: subYaml.trim() || null,
        name: subName.trim() || null,
        user_agent: subYaml.trim() ? null : subUa,
      });
      const stripped = res.stripped_keys.length ? `，已安全剥离：${res.stripped_keys.join(", ")}` : "";
      setNotice(`订阅已校验并缓存${stripped}${rulesWarning(res.mode, res.has_rules)}`);
      setSubYaml("");
      setSubUa(null);
      await reload();
    } catch (err) {
      setError(errorText(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleRefreshSaved() {
    setBusy(true);
    setNotice("");
    setError("");
    try {
      const res = await query("proxy_engine_import", { url: null, yaml: null, name: null, user_agent: subUa });
      const stripped = res.stripped_keys.length ? `，已安全剥离：${res.stripped_keys.join(", ")}` : "";
      setNotice(`已刷新订阅${stripped}${rulesWarning(res.mode, res.has_rules)}`);
      setSubUa(null);
      await reload();
    } catch (err) {
      setError(errorText(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleToggle(enabled: boolean) {
    setBusy(true);
    setNotice("");
    setError("");
    try {
      await query("proxy_engine_toggle", { enabled });
      setNotice(
        enabled
          ? "已提交启用本地代理引擎请求（故障严格 fail-closed）。"
          : "已提交停用本地代理引擎请求（VPN 通道保持接管）。",
      );
      window.setTimeout(() => void reload(), 1200);
      await reload();
    } catch (err) {
      setError(errorText(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleSelect(group: string, proxy: string) {
    setBusy(true);
    setError("");
    try {
      await query("proxy_engine_select", { group, proxy });
      setNotice(`已将策略组 ${group} 切换到 ${proxy}`);
      await reload();
    } catch (err) {
      setError(errorText(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleDelay(target: string, isGroup: boolean) {
    setBusy(true);
    setError("");
    try {
      const res = await query("proxy_engine_delay", { target, is_group: isGroup });
      const payload = res.result as Record<string, unknown> | null;
      if (isGroup && payload && typeof payload === "object") {
        const next: Record<string, string> = {};
        for (const [k, v] of Object.entries(payload)) {
          next[k] = typeof v === "number" ? `${v} ms` : String(v);
        }
        setDelays((prev) => ({ ...prev, ...next }));
      } else if (payload && typeof payload === "object" && "delay" in payload) {
        setDelays((prev) => ({ ...prev, [target]: `${payload.delay} ms` }));
      }
      await reload();
    } catch (err) {
      setError(errorText(err));
    } finally {
      setBusy(false);
    }
  }

  if (loading && !status) {
    return <p className="muted">正在读取本地代理引擎状态…</p>;
  }

  return (
    <div className="detail-layout">
      {error && <p className="error" role="alert">{error}</p>}
      {status && status.enabled && !status.running && status.state !== "error" && (
        <p className="notice" role="status">正在拉起精简内核并切换默认公网出站（故障严格 fail-closed）…</p>
      )}
      {notice && !(status?.running && notice.includes("启用本地代理引擎")) && <p className="notice">{notice}</p>}

      <UnifiedRoutePanel refresh={refresh} />
      <section className="panel">
        <h2>引擎状态（R142 · clash-rs 托管）</h2>
        <p className="muted">
          <code>.internal</code> 私有服务、Reject 与 R107 固定地域出口始终优先于本地代理引擎；启用后故障保持 fail-closed，不静默降级直连。
        </p>
        {status && (
          <>
            <dl className="facts">
              <dt>托管开关</dt><dd>{status.enabled ? "已启用" : "未启用"}</dd>
              <dt>运行状态</dt><dd>{status.state}{status.pid ? `（PID ${status.pid}）` : ""}</dd>
              <dt>当前默认公网出站</dt><dd>{defaultOutbound || "未知"}</dd>
              <dt>回环 SOCKS5</dt><dd>{status.socks_addr ?? "未分配"}</dd>
              <dt>内核二进制</dt><dd>{status.binary_found ? (status.binary_path ?? "已找到") : "未找到 clash-rs / libclashrs.so"}</dd>
              <dt>订阅名</dt><dd>{status.has_subscription ? (status.subscription_name || "未命名订阅") : "未导入"}</dd>
              <dt>订阅缓存状态</dt><dd>{status.has_subscription ? "已缓存" : "未导入"}</dd>
              <dt>订阅来源（已隐藏凭据）</dt><dd>{status.subscription_url_redacted ?? "仅本地粘贴"}</dd>
              <dt>分流规则</dt><dd>{status.has_subscription ? (status.has_rules ? `已导入（模式 ${status.mode ?? "未知"}，共 ${status.rule_count ?? 0} 条）${status.mode !== "rule" ? "；警告：模式不是 rule，规则不会被执行" : ""}` : "未导入（全局模式）") : "未导入订阅"}</dd>
              <dt>订阅 User-Agent</dt><dd>{status.has_custom_subscription_user_agent ? "已自定义" : "默认"}</dd>
              <dt>更新时间</dt><dd>{observationTime(status.updated_at_ms)}</dd>
              <dt>自动重启次数</dt><dd>{status.restart_count}</dd>
              {status.stripped_keys.length > 0 && (
                <>
                  <dt>安全剥离字段</dt>
                  <dd>{status.stripped_keys.join(", ")}</dd>
                </>
              )}
              {status.last_error && (
                <>
                  <dt>最近错误</dt>
                  <dd>{status.last_error}</dd>
                </>
              )}
            </dl>
            <div className="actions">
              {!status.enabled ? (
                <button
                  type="button"
                  className="primary"
                  disabled={busy || !status.has_subscription || !status.binary_found}
                  onClick={() => void handleToggle(true)}
                >
                  启用本地代理引擎
                </button>
              ) : (
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => void handleToggle(false)}
                >
                  停用代理引擎（VPN 保持接管）
                </button>
              )}
              {status.has_subscription_url && (
                <button type="button" disabled={busy} onClick={() => void handleRefreshSaved()}>
                  刷新已保存订阅
                </button>
              )}
            </div>
          </>
        )}
      </section>

      <section className="panel">
        <h2>导入或更新机场订阅</h2>
        <p className="muted">
          导入 Clash / Mihomo YAML 时会自动剥离 <code>tun</code>、<code>allow-lan</code>、<code>external-controller</code>、<code>script</code>、<code>dns</code> 等冲突字段并强制绑定 <code>127.0.0.1</code>。
        </p>
        <form onSubmit={(e) => void handleImport(e)} className="stack">
          <label className="field">
            订阅名称（可选）
            <input
              type="text"
              value={subName}
              onChange={(e) => setSubName(e.target.value)}
              placeholder="例如：主力机场"
            />
          </label>
          <label className="field">
            Clash 订阅链接（URL）
            <input
              type="url"
              value={subUrl}
              onChange={(e) => setSubUrl(e.target.value)}
              placeholder="https://..."
            />
          </label>
          <details>
            <summary>订阅下载高级选项</summary>
            <label className="field">
              订阅 User-Agent（仅用于 URL 下载）
              <input type="text" value={subUa ?? ""} maxLength={256}
                placeholder="未修改时沿用原设置"
                onChange={(e) => setSubUa(e.target.value)} />
            </label>
            <div className="actions">
              <button type="button" disabled={busy}
                onClick={() => setSubUa("FlClash/v0.9.5 clash-verge Platform/android")}>
                FlClash 0.9.5 默认值（Android）
              </button>
              <button type="button" disabled={busy} onClick={() => setSubUa("")}>恢复 Nexus 默认值</button>
            </div>
            <p className="muted">仅在服务商明确支持对应客户端格式时使用。点击导入或刷新后生效，不会自动换身份重试。</p>
          </details>
          <label className="field">
            或直接粘贴 Clash / Mihomo YAML 内容
            <textarea
              rows={6}
              value={subYaml}
              onChange={(e) => setSubYaml(e.target.value)}
              placeholder="proxies: ..."
            />
          </label>
          <div className="actions">
            <button type="submit" className="primary" disabled={busy || (!subUrl.trim() && !subYaml.trim())}>
              {busy ? "处理中…" : "安全清洗并保存订阅"}
            </button>
          </div>
        </form>
      </section>

      <section className="panel">
        <h2>策略组与节点选择</h2>
        {!status?.running ? (
          <p className="muted">启用并等待本地代理引擎进入运行状态后，可在此测速并切换节点。</p>
        ) : groups.length === 0 ? (
          <p className="muted">当前订阅未暴露策略组。</p>
        ) : (
          groups.map((group) => (
            <div key={group.name} className="service-detail">
              <div className="actions">
                <strong>{group.name}</strong>
                <span className="muted">{group.kind} · 当前：{group.now ?? "未选"}</span>
                <button type="button" disabled={busy} onClick={() => void handleDelay(group.name, true)}>
                  整组测速
                </button>
              </div>
              {!group.selectable && (
                <p className="muted">此策略组（{group.kind}）由算法自动接管，不支持手动切换节点。</p>
              )}
              <ul className="choices service-choices">
                {group.members.map((member) => {
                  const selected = group.now === member.name;
                  const delayLabel = delays[member.name] ?? (member.delay_ms ? `${member.delay_ms} ms` : "未测");
                  return (
                    <li key={member.name}>
                      <button
                        type="button"
                        className="choice"
                        aria-pressed={selected}
                        disabled={busy || !group.selectable}
                        onClick={() => void handleSelect(group.name, member.name)}
                      >
                        <strong>{member.name}</strong>
                        <span>{member.kind ?? ""} · {delayLabel}</span>
                      </button>
                    </li>
                  );
                })}
              </ul>
            </div>
          ))
        )}
      </section>
    </div>
  );
}
