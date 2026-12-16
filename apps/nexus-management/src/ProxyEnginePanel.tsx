import { useEffect, useState } from "react";
import type { FormEvent } from "react";
import { errorText, query } from "./api";
import type { DomainTestResult, ProxyEngineHits, ProxyEngineStats, ProxyEngineStatus, ProxyGroup } from "./api";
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
  const [hits, setHits] = useState<ProxyEngineHits | null>(null);
  const [stats, setStats] = useState<ProxyEngineStats | null>(null);
  const [selectedRule, setSelectedRule] = useState<string>("");
  const [testTarget, setTestTarget] = useState("");
  const [testResult, setTestResult] = useState<DomainTestResult | null>(null);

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
      try {
        const [h, s] = await Promise.all([
          query("proxy_engine_hits", { limit: 20 }),
          query("proxy_engine_stats", {}),
        ]);
        setHits(h);
        setStats(s);
      } catch {
        setHits(null);
        setStats(null);
      }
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

  async function handleRecordToggle(recording: boolean) {
    setBusy(true);
    setError("");
    try {
      await query("proxy_engine_hits_record", { recording });
      setNotice(recording ? "已开启订阅命中记录。" : "已关闭订阅命中记录，不再采集。");
      await reload();
    } catch (err) {
      setError(errorText(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleHitsClear() {
    setBusy(true);
    setError("");
    try {
      await query("proxy_engine_hits_clear", {});
      setNotice("已清空全部订阅命中记录与聚合。");
      setSelectedRule("");
      await reload();
    } catch (err) {
      setError(errorText(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleDomainTest(event: FormEvent) {
    event.preventDefault();
    setBusy(true);
    setError("");
    try {
      setTestResult(await query("proxy_engine_test", { target: testTarget.trim() }));
    } catch (err) {
      setTestResult(null);
      setError(errorText(err));
    } finally {
      setBusy(false);
    }
  }

  if (loading && !status) {
    return <p className="muted">正在读取本地代理引擎状态…</p>;
  }

  const ruleRows = stats
    ? (stats.all_rules ??
      stats.rules.map((r) => ({ ...r, target: "", never_hit: r.count === 0 })))
    : [];
  const selectedRuleRow = ruleRows.find((r) => `${r.rule_type}\0${r.payload}` === selectedRule);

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

      <section className="panel" aria-label="订阅命中">
        <h2>订阅命中（R190 · 采样）</h2>
        <p className="muted">
          每秒采样引擎连接并记录命中的规则与节点；短连接可能漏采。只记域名/IP 与规则归因，不记 URL 与内容。
        </p>
        {!stats ? (
          <p className="muted">暂无命中数据。</p>
        ) : (
          <>
            <dl className="facts">
              <dt>记录开关</dt><dd>{stats.recording ? "开" : "关"}</dd>
              <dt>总决策</dt><dd>{stats.total} 条</dd>
              <dt>直连 / 代理 / 拒绝</dt>
              <dd>
                {stats.direct}（{(stats.direct_ratio * 100).toFixed(1)}%）/ {stats.proxy}（
                {(stats.proxy_ratio * 100).toFixed(1)}%）/ {stats.reject}（
                {(stats.reject_ratio * 100).toFixed(1)}%）
              </dd>
              <dt>流量</dt><dd>↑{stats.upload} ↓{stats.download}</dd>
              {stats.never_hit && (
                <>
                  <dt>从未命中的规则</dt><dd>{stats.never_hit.length} 条</dd>
                </>
              )}
            </dl>
            <div className="actions">
              {stats.recording ? (
                <button type="button" disabled={busy} onClick={() => void handleRecordToggle(false)}>
                  关闭命中记录
                </button>
              ) : (
                <button type="button" disabled={busy} onClick={() => void handleRecordToggle(true)}>
                  开启命中记录
                </button>
              )}
              <button type="button" disabled={busy} onClick={() => void handleHitsClear()}>
                清空命中记录
              </button>
            </div>

            <h3>规则命中</h3>
            {ruleRows.length === 0 ? (
              <p className="muted">
                {stats.engine_running
                  ? "当前订阅没有规则或尚未产生命中。"
                  : "引擎未运行，无法读取规则全集；产生流量后这里会显示命中计数。"}
              </p>
            ) : (
              <ul className="choices service-choices">
                {ruleRows.map((rule, index) => {
                  const key = `${rule.rule_type}\0${rule.payload}`;
                  const label = rule.payload ? `${rule.rule_type},${rule.payload}` : rule.rule_type;
                  return (
                    <li key={`${key}-${index}`}>
                      <button
                        type="button"
                        className="choice"
                        aria-pressed={selectedRule === key}
                        onClick={() => setSelectedRule(selectedRule === key ? "" : key)}
                      >
                        <strong>{label}</strong>
                        <span>
                          {rule.target ? `→ ${rule.target} · ` : ""}
                          {rule.never_hit ? "从未命中" : `命中 ${rule.count} 次`}
                        </span>
                      </button>
                    </li>
                  );
                })}
              </ul>
            )}
            {selectedRuleRow && (
              <p className="muted">
                最近命中域名：
                {selectedRuleRow.recent_hosts.length
                  ? selectedRuleRow.recent_hosts.join("、")
                  : "暂无（从未命中或记录已清空）"}
              </p>
            )}

            {stats.hosts.length > 0 && (
              <>
                <h3>域名 Top</h3>
                <ul>
                  {stats.hosts.slice(0, 10).map((host) => (
                    <li key={host.name}>{host.name} ×{host.count}（↑{host.upload} ↓{host.download}）</li>
                  ))}
                </ul>
              </>
            )}

            {hits && hits.recent.length > 0 && (
              <>
                <h3>最近决策</h3>
                <ul>
                  {hits.recent.map((d, index) => (
                    <li key={`${d.at_ms}-${d.host}-${index}`}>
                      {d.host}:{d.port} [{d.network}]{" "}
                      {d.rule_payload ? `${d.rule_type},${d.rule_payload}` : d.rule_type} →{" "}
                      {d.chain.length ? d.chain.join(" → ") : "未知"}
                      {d.closed ? "" : "（进行中）"}
                    </li>
                  ))}
                </ul>
              </>
            )}
          </>
        )}

        <h3>域名测试</h3>
        <form onSubmit={(e) => void handleDomainTest(e)} className="stack">
          <label className="field">
            域名或 IP（可带 :端口）
            <input
              type="text"
              value={testTarget}
              onChange={(e) => setTestTarget(e.target.value)}
              placeholder="例如 www.example.com 或 10.1.2.3:8443"
            />
          </label>
          <div className="actions">
            <button type="submit" className="primary" disabled={busy || !testTarget.trim()}>
              测试命中规则
            </button>
          </div>
        </form>
        {testResult && (
          <div role="status">
            {testResult.matched ? (
              <p>
                命中规则 <code>{testResult.matched.raw}</code>，目标策略组 {testResult.matched.target}
                {testResult.current_node
                  ? `，当前节点 ${testResult.current_node}（${testResult.chain.join(" → ")}）`
                  : testResult.engine_running
                    ? "，当前节点未知"
                    : "（引擎未运行，无法解析当前节点）"}
                。
              </p>
            ) : (
              <p>没有命中任何可本地判定的规则。</p>
            )}
            {testResult.approximate && (
              <p className="muted">
                结果为近似：跳过了 {testResult.skipped.length} 条无法本地判定的规则（
                {testResult.skipped.join("；")}），实际可能先命中它们。
              </p>
            )}
          </div>
        )}
      </section>
    </div>
  );
}
