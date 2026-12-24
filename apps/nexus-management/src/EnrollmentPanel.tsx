import { useEffect, useState } from "react";
import type { FormEvent } from "react";
import { errorText, query } from "./api";
import type {
  EnrollmentApproveStatus,
  DiscoveryConfig,
  EnrollmentAuditEntry,
  EnrollmentInviteResult,
  EnrollmentListResult,
  EnrollmentRecord,
  EnrollmentRequestResult,
  EnrollmentStatus,
} from "./api";
import { EnrollmentGrants } from "./EnrollmentGrants";
import { DelegatedEnrollment } from "./DelegatedEnrollment";
import { observationTime } from "./shared/ServiceDiagnostics";

const STATUS_LABELS: Record<EnrollmentStatus, string> = {
  pending: "待审批",
  approved: "已批准",
  rejected: "已拒绝",
  expired: "已过期",
  revoked: "已撤销",
};

const AUDIT_LABELS: Record<EnrollmentAuditEntry["action"], string> = {
  requested: "提交申请",
  approved: "批准入网",
  rejected: "拒绝申请",
  expired: "申请过期",
  revoked: "撤销访问",
  provider_migrated: "发现迁移",
};

export function EnrollmentPanel({ refresh }: { refresh: number }) {
  const [listData, setListData] = useState<EnrollmentListResult>();
  const [listError, setListError] = useState("");
  const [discovery, setDiscovery] = useState<DiscoveryConfig>();
  const [discoveryError, setDiscoveryError] = useState("");
  const [reloadTick, setReloadTick] = useState(0);

  // 邀请生成
  const [inviteDiscovery, setInviteDiscovery] = useState("");
  const [inviteTtl, setInviteTtl] = useState("86400");
  const [inviteResult, setInviteResult] = useState<EnrollmentInviteResult>();
  const [inviteCopied, setInviteCopied] = useState(false);

  // 新设备入网申请
  const [reqInvite, setReqInvite] = useState("");
  const [reqName, setReqName] = useState("");
  const [reqPlatform, setReqPlatform] = useState("");
  const [reqDiscoveryMode, setReqDiscoveryMode] = useState<"invite" | "custom">("invite");
  const [reqCustomDiscovery, setReqCustomDiscovery] = useState("");
  const [reqResult, setReqResult] = useState<EnrollmentRequestResult>();

  // 队列筛选与审批操作
  const [statusFilter, setStatusFilter] = useState<"all" | EnrollmentStatus>("all");
  const [selectedId, setSelectedId] = useState<string>();
  const [approveName, setApproveName] = useState("");
  const [rejectReason, setRejectReason] = useState("");
  const [revokeReason, setRevokeReason] = useState("");
  const [confirmRevokeDevice, setConfirmRevokeDevice] = useState<string>();

  // 发现服务迁移
  const [migrateUrl, setMigrateUrl] = useState("");
  const [migratePin, setMigratePin] = useState("");

  const [busy, setBusy] = useState(false);
  const [feedback, setFeedback] = useState("");
  const [failure, setFailure] = useState("");
  const [approveOpId, setApproveOpId] = useState<string>();
  const [approveStatus, setApproveStatus] = useState<EnrollmentApproveStatus>();

  useEffect(() => {
    let active = true;
    setListError("");
    setDiscoveryError("");
    query("enrollment_list", {}).then(
      (value) => {
        if (!active) return;
        setListData(value);
        if (value.discovery_url && !inviteDiscovery) {
          setInviteDiscovery(value.discovery_url);
        }
      },
      (error: unknown) => {
        if (active) setListError(errorText(error));
      },
    );
    query("discovery_status", {}).then(
      (value) => {
        if (!active) return;
        setDiscovery(value);
        if (value.discovery_url) {
          setMigrateUrl((prev) => prev || value.discovery_url || "");
        }
      },
      (error: unknown) => {
        if (active) setDiscoveryError(errorText(error));
      },
    );
    return () => {
      active = false;
    };
  }, [refresh, reloadTick]);

  useEffect(() => {
    let active = true;
    void query("enrollment_status", { request_id: null }).then(
      (result) => {
        if (active) setReqResult((previous) => previous ?? result);
      },
      () => {},
    );
    return () => {
      active = false;
    };
  }, []);

  const pendingId = reqResult?.record.status === "pending" ? reqResult.record.request_id : undefined;
  useEffect(() => {
    if (!pendingId) return;
    let active = true;
    let timer: number;
    async function update() {
      try {
        const result = await query("enrollment_status", { request_id: pendingId });
        if (!active) return;
        setReqResult((previous) => previous?.record.request_id === pendingId ? result : previous);
        if (result.record.status !== "pending") {
          if (result.joined) setReloadTick((n) => n + 1);
          return;
        }
      } catch {
        // Keep the pending state visible while discovery or the local daemon is unavailable.
      }
      if (active) timer = window.setTimeout(update, 2500);
    }
    timer = window.setTimeout(update, 2500);
    return () => {
      active = false;
      window.clearTimeout(timer);
    };
  }, [pendingId]);

  useEffect(() => {
    if (!approveOpId) return;
    const opId: string = approveOpId;
    let active = true;
    let timer: number;
    async function poll() {
      try {
        const status = await query("enrollment_approve_progress", { operation_id: opId });
        if (!active) return;
        setApproveStatus(status);
        if (status.done) {
          setApproveOpId(undefined);
          setBusy(false);
          if (status.error) {
            setFailure(status.error.message);
            setApproveName("");
            bumpReload();
          } else if (status.result) {
            const res = status.result;
            setApproveName("");
            setFeedback(
              res.delivered
                ? `已批准 ${res.record.device_name} 入网（名册版本 ${res.roster_version ?? "-"}）。`
                : `已批准 ${res.record.device_name}，裁决投递暂未成功，常驻程序会自动重试：${res.delivery_error ?? "未知错误"}`,
            );
            bumpReload();
          }
          return;
        }
      } catch (error) {
        if (!active) return;
        setFailure(errorText(error));
        setApproveStatus(undefined);
        setBusy(false);
        setApproveOpId(undefined);
        bumpReload();
        return;
      }
      if (active) timer = window.setTimeout(poll, 400);
    }
    timer = window.setTimeout(poll, 300);
    return () => {
      active = false;
      window.clearTimeout(timer);
    };
  }, [approveOpId]);

  async function runAction(action: () => Promise<void>) {
    setBusy(true);
    setFeedback("");
    setFailure("");
    try {
      await action();
    } catch (error) {
      setFailure(errorText(error));
    } finally {
      setBusy(false);
    }
  }

  function bumpReload() {
    setReloadTick((n) => n + 1);
  }

  function handleInvite(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const parsedTtl = inviteTtl.trim() ? Number(inviteTtl.trim()) : null;
    if (parsedTtl !== null && (!Number.isFinite(parsedTtl) || parsedTtl < 60 || parsedTtl > 604800)) {
      setFailure("邀请有效期必须在 60 到 604800 秒之间。");
      return;
    }
    void runAction(async () => {
      const result = await query("enrollment_invite", {
        ttl_secs: parsedTtl && Number.isFinite(parsedTtl) ? parsedTtl : null,
        discovery_url: inviteDiscovery.trim() || null,
      });
      setInviteResult(result);
      setInviteCopied(false);
      setFeedback("已生成入网邀请。");
      bumpReload();
    });
  }

  function handleSubmitRequest(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!reqInvite.trim()) {
      setFailure("请填写邀请码后再提交入网申请。");
      return;
    }
    if (reqDiscoveryMode === "custom" && !reqCustomDiscovery.trim()) {
      setFailure("选择自定义发现服务时，必须填写发现服务地址。");
      return;
    }
    void runAction(async () => {
      const result = await query("enrollment_request", {
        invite: reqInvite.trim(),
        name: reqName.trim() || null,
        platform: reqPlatform.trim() || null,
        discovery_url: reqDiscoveryMode === "custom" ? reqCustomDiscovery.trim() || null : null,
      });
      setReqResult(result);
      setFeedback(result.note || "已提交入网申请。");
    });
  }

  function handlePollStatus() {
    void runAction(async () => {
      const result = await query("enrollment_status", {
        request_id: reqResult?.record.request_id ?? null,
      });
      setReqResult(result);
      setFeedback(result.note || (result.joined ? "已自动加入网络。" : "已刷新申请状态。"));
      if (result.joined) bumpReload();
    });
  }

  function handleApprove(record: EnrollmentRecord) {
    setBusy(true);
    setFeedback("");
    setFailure("");
    setApproveStatus(undefined);
    setApproveOpId(undefined);
    void query("enrollment_approve_start", {
      request_id: record.request_id,
      name: approveName.trim() || null,
    }).then(
      (started) => setApproveOpId(started.operation_id),
      (error: unknown) => {
        setFailure(errorText(error));
        setBusy(false);
        bumpReload();
      },
    );
  }

  function handleReject(record: EnrollmentRecord) {
    void runAction(async () => {
      const res = await query("enrollment_reject", {
        request_id: record.request_id,
        reason: rejectReason.trim() || null,
      });
      setRejectReason("");
      setFeedback(
        res.delivered
          ? `已拒绝 ${res.record.device_name} 的入网申请。`
          : `已拒绝 ${res.record.device_name} 的申请。裁决投递暂未成功，常驻程序会自动重试：${res.delivery_error ?? "未知错误"}`,
      );
      bumpReload();
    });
  }

  function handleRevoke(device: string) {
    void runAction(async () => {
      const res = await query("enrollment_revoke", {
        device,
        reason: revokeReason.trim() || null,
      });
      setConfirmRevokeDevice(undefined);
      setRevokeReason("");
      setFeedback(`已撤销设备 ${res.name}（名册版本 ${res.roster_version}，已通知 ${res.pushed} 台设备）。`);
      bumpReload();
    });
  }

  function handleMigrate(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    void runAction(async () => {
      const res = await query("discovery_migrate", {
        url: migrateUrl.trim(),
        pinned_ca_sha256: migratePin.trim() || null,
      });
      setDiscovery(res);
      setFeedback(
        res.published
          ? `发现服务已迁移至 ${res.discovery_url}（修订 ${res.revision}，已通知 ${res.peers_notified} 台节点；network_id 与现有授权保持不变）。`
          : `迁移未生效，当前发现服务为 ${res.discovery_url ?? "未配置"}。发布失败：${res.publish_error ?? "未知错误"}`,
      );
      bumpReload();
    });
  }

  async function copyInvite() {
    if (!inviteResult) return;
    try {
      await navigator.clipboard.writeText(inviteResult.invite);
      setInviteCopied(true);
    } catch {
      setFailure("无法访问剪贴板，请直接选中邀请码复制。");
    }
  }

  const allRecords = listData?.records ?? [];
  const filteredRecords =
    statusFilter === "all" ? allRecords : allRecords.filter((item) => item.status === statusFilter);
  const selectedRecord =
    filteredRecords.find((item) => item.request_id === selectedId) ?? filteredRecords[0];

  const counts: Record<EnrollmentStatus, number> = {
    pending: 0,
    approved: 0,
    rejected: 0,
    expired: 0,
    revoked: 0,
  };
  for (const rec of allRecords) {
    counts[rec.status] = (counts[rec.status] ?? 0) + 1;
  }

  return (
    <div className="detail-layout">
      {feedback && (
        <p className="service-address" role="status">
          {feedback}
        </p>
      )}
      {failure && (
        <p className="notice" role="alert">
          {failure}
        </p>
      )}

      <section className="panel" aria-label="入网审批队列">
        <h2>待审批与设备入网队列</h2>
        {approveStatus && !approveStatus.done && (
          <p className="service-address" role="status" aria-live="polite" data-phase={approveStatus.phase}>
            {approveStatus.message}
          </p>
        )}
        {listData?.readAt && <p className="metadata">读取时间 {observationTime(listData.readAt)}</p>}
        {listData?.sync_error && (
          <p className="notice" role="alert">
            {listData.sync_error}
          </p>
        )}
        {listError && (
          <p className="notice" role="alert">
            {listError}
          </p>
        )}
        <div className="actions filter-bar" role="group" aria-label="按入网状态筛选">
          <button
            type="button"
            aria-pressed={statusFilter === "all"}
            onClick={() => setStatusFilter("all")}
          >
            全部 ({allRecords.length})
          </button>
          {(["pending", "approved", "rejected", "expired", "revoked"] as EnrollmentStatus[]).map(
            (st) => (
              <button
                key={st}
                type="button"
                aria-pressed={statusFilter === st}
                onClick={() => setStatusFilter(st)}
              >
                {STATUS_LABELS[st]} ({counts[st]})
              </button>
            ),
          )}
        </div>

        <div className="flow-layout">
          {filteredRecords.length > 0 ? (
            <ul className="choices" aria-label="入网申请列表">
              {filteredRecords.map((rec) => (
                <li key={rec.request_id}>
                  <button
                    type="button"
                    className="choice"
                    aria-pressed={rec.request_id === selectedRecord?.request_id}
                    onClick={() => {
                      setSelectedId(rec.request_id);
                      setConfirmRevokeDevice(undefined);
                    }}
                  >
                    <strong>{rec.device_name}</strong>
                    <span className={`badge badge-${rec.status}`}>
                      {STATUS_LABELS[rec.status]} · {rec.platform} · SAS {rec.challenge_sas}
                    </span>
                  </button>
                </li>
              ))}
            </ul>
          ) : (
            <p className="muted">当前筛选下没有入网记录。</p>
          )}

          {selectedRecord && (
            <div aria-label="入网记录详情">
              <h3>
                {selectedRecord.device_name} · {STATUS_LABELS[selectedRecord.status]}
              </h3>
              <dl className="facts">
                <dt>设备名</dt>
                <dd>{selectedRecord.device_name}</dd>
                <dt>平台</dt>
                <dd>{selectedRecord.platform}</dd>
                <dt>公钥指纹</dt>
                <dd>
                  <code>{selectedRecord.fingerprint}</code>
                </dd>
                <dt>SAS 校验串</dt>
                <dd>
                  <strong>{selectedRecord.challenge_sas}</strong>
                </dd>
                <dt>发现提供方</dt>
                <dd>{selectedRecord.provider_url}</dd>
                <dt>创建时间</dt>
                <dd>{observationTime(selectedRecord.created_at_ms)}</dd>
                <dt>过期时间</dt>
                <dd>{observationTime(selectedRecord.expires_at_ms)}</dd>
                <dt>申请编号</dt>
                <dd>
                  <code>{selectedRecord.request_id}</code>
                </dd>
                {selectedRecord.reason && (
                  <>
                    <dt>原因</dt>
                    <dd>{selectedRecord.reason}</dd>
                  </>
                )}
              </dl>

              {selectedRecord.status === "pending" && (
                <div className="enrollment-actions">
                  <label className="field">
                    批准后设备名（可选）
                    <input
                      maxLength={128}
                      placeholder={selectedRecord.device_name}
                      value={approveName}
                      onChange={(e) => setApproveName(e.target.value)}
                    />
                  </label>
                  <label className="field">
                    拒绝原因（可选）
                    <input
                      maxLength={256}
                      placeholder="例如：未核对 SAS 或未知设备"
                      value={rejectReason}
                      onChange={(e) => setRejectReason(e.target.value)}
                    />
                  </label>
                  <div className="actions">
                    <button
                      type="button"
                      className="primary"
                      disabled={busy}
                      onClick={() => handleApprove(selectedRecord)}
                    >
                      {approveOpId ? "批准中…" : "批准入网"}
                    </button>
                    <button
                      type="button"
                      disabled={busy}
                      onClick={() => handleReject(selectedRecord)}
                    >
                      拒绝申请
                    </button>
                  </div>
                </div>
              )}

              {selectedRecord.status === "approved" && (
                <div className="enrollment-actions">
                  <label className="field">
                    撤销原因（可选）
                    <input
                      maxLength={256}
                      placeholder="例如：设备遗失或停用"
                      value={revokeReason}
                      onChange={(e) => setRevokeReason(e.target.value)}
                    />
                  </label>
                  {confirmRevokeDevice === selectedRecord.device_name ? (
                    <div className="notice">
                      <p>撤销后设备 {selectedRecord.device_name} 将立即从名册移除并被拒绝访问。</p>
                      <div className="actions">
                        <button
                          type="button"
                          disabled={busy}
                          onClick={() => setConfirmRevokeDevice(undefined)}
                        >
                          取消
                        </button>
                        <button
                          type="button"
                          className="primary"
                          disabled={busy}
                          onClick={() => handleRevoke(selectedRecord.device_name)}
                        >
                          确认撤销设备
                        </button>
                      </div>
                    </div>
                  ) : (
                    <div className="actions">
                      <button
                        type="button"
                        disabled={busy}
                        onClick={() => setConfirmRevokeDevice(selectedRecord.device_name)}
                      >
                        撤销该设备
                      </button>
                    </div>
                  )}
                </div>
              )}
            </div>
          )}
        </div>
      </section>

      <section className="panel" aria-label="生成入网邀请">
        <h2>生成入网邀请（管理员）</h2>
        <p className="muted">
          邀请仅关联当前私有网络，不会公开枚举网络。官方生产发现服务尚未部署，请填写自建或托管兼容地址。
        </p>
        <form onSubmit={handleInvite} noValidate>
          <fieldset disabled={busy}>
            <legend>邀请参数</legend>
            <label className="field">
              发现服务地址
              <input
                maxLength={512}
                placeholder="http://127.0.0.1:8080 或 https://discovery.example.com"
                value={inviteDiscovery}
                onChange={(e) => setInviteDiscovery(e.target.value)}
              />
            </label>
            <label className="field">
              有效期（秒）
              <input
                type="number"
                min={60}
                max={604800}
                value={inviteTtl}
                onChange={(e) => setInviteTtl(e.target.value)}
              />
            </label>
            <button type="submit" className="primary">
              生成邀请
            </button>
          </fieldset>
        </form>
        {inviteResult && (
          <div className="service-address">
            <p>
              邀请码：<code>{inviteResult.invite}</code>
            </p>
            <dl className="facts">
              <dt>网络 ID</dt>
              <dd>
                <code>{inviteResult.network_id}</code>
              </dd>
              <dt>发现服务</dt>
              <dd>{inviteResult.discovery_url ?? "未包含（申请端需手动指定）"}</dd>
              <dt>过期时间</dt>
              <dd>{observationTime(inviteResult.expires_at_ms)}</dd>
            </dl>
            <div className="actions">
              <button type="button" onClick={() => void copyInvite()}>
                {inviteCopied ? "已复制邀请" : "复制邀请码"}
              </button>
            </div>
          </div>
        )}
      </section>

      <section className="panel" aria-label="提交入网申请">
        <h2>提交入网申请（新设备）</h2>
        <p className="muted">
          使用本机持久化私钥提交私钥持有证明（PoP）申请，可沿用邀请默认发现地址或改用自定义发现地址。
        </p>
        <form onSubmit={handleSubmitRequest} noValidate>
          <fieldset disabled={busy}>
            <legend>申请信息</legend>
            <label className="field">
              邀请码
              <input
                required
                maxLength={2048}
                placeholder="nxi1-..."
                value={reqInvite}
                onChange={(e) => setReqInvite(e.target.value)}
              />
            </label>
            <label className="field">
              设备名（可选）
              <input
                maxLength={128}
                placeholder="my-laptop"
                value={reqName}
                onChange={(e) => setReqName(e.target.value)}
              />
            </label>
            <label className="field">
              平台
              <select value={reqPlatform} onChange={(e) => setReqPlatform(e.target.value)}>
                <option value="">本机平台（自动识别）</option>
                <option value="linux">linux</option>
                <option value="android">android</option>
                <option value="windows">windows</option>
                <option value="macos">macos</option>
              </select>
            </label>
            <label className="field">
              发现服务来源
              <select
                value={reqDiscoveryMode}
                onChange={(e) =>
                  setReqDiscoveryMode(e.target.value === "custom" ? "custom" : "invite")
                }
              >
                <option value="invite">默认（使用邀请中的发现地址）</option>
                <option value="custom">自定义自建发现地址</option>
              </select>
            </label>
            {reqDiscoveryMode === "custom" && (
              <label className="field">
                自定义发现地址
                <input
                  required
                  maxLength={512}
                  placeholder="https://discovery.example.com"
                  value={reqCustomDiscovery}
                  onChange={(e) => setReqCustomDiscovery(e.target.value)}
                />
              </label>
            )}
            <button type="submit" className="primary">
              提交入网申请
            </button>
          </fieldset>
        </form>
        <div className="actions">
          <button type="button" disabled={busy} onClick={handlePollStatus}>
            检查本机审批状态
          </button>
        </div>
        {reqResult && (
          <div className="service-address">
            {reqResult.diagnosis && (
              <div
                className={`enrollment-diagnosis diagnosis-${reqResult.diagnosis.status}`}
                role="status"
                aria-label="入网分阶段诊断"
                data-stage={reqResult.diagnosis.stage}
              >
                <strong>{reqResult.diagnosis.label}</strong>
                <span>{reqResult.diagnosis.detail}</span>
                {reqResult.diagnosis.suggestion && <span>建议：{reqResult.diagnosis.suggestion}</span>}
              </div>
            )}
            <dl className="facts">
              <dt>当前状态</dt>
              <dd>
                {STATUS_LABELS[reqResult.record.status]}
                {reqResult.joined ? ` · 已加入（名册版本 ${reqResult.roster_version ?? "-"}）` : ""}
              </dd>
              <dt>SAS 校验串</dt>
              <dd>
                <strong>{reqResult.record.challenge_sas}</strong>
              </dd>
              <dt>公钥指纹</dt>
              <dd>
                <code>{reqResult.record.fingerprint}</code>
              </dd>
              <dt>发现提供方</dt>
              <dd>{reqResult.record.provider_url}</dd>
              {reqResult.note && (
                <>
                  <dt>说明</dt>
                  <dd>{reqResult.note}</dd>
                </>
              )}
            </dl>
          </div>
        )}
      </section>

      <section className="panel" aria-label="发现服务状态与迁移">
        <h2>发现服务与迁移</h2>
        {discoveryError && (
          <p className="notice" role="alert">
            {discoveryError}
          </p>
        )}
        {discovery && (
          <dl className="facts">
            <dt>当前发现地址</dt>
            <dd>{discovery.discovery_url ?? "未配置"}</dd>
            <dt>官方生产默认服务</dt>
            <dd>
              {discovery.official_default_deployed
                ? "已部署"
                : "尚未部署（当前仅支持自建或托管兼容实例）"}
            </dd>
            <dt>固定证书 SHA-256</dt>
            <dd>
              <code>{discovery.pinned_ca_sha256 ?? "未设置"}</code>
            </dd>
            <dt>碰头记录修订</dt>
            <dd>
              {discovery.revision}（已发布：{discovery.published ? "是" : "否"}）
            </dd>
          </dl>
        )}
        <form onSubmit={handleMigrate}>
          <fieldset disabled={busy}>
            <legend>迁移发现服务（不改变 network_id，不作废现有成员授权）</legend>
            <label className="field">
              新发现服务地址
              <input
                required
                maxLength={512}
                placeholder="https://discovery-new.example.com"
                value={migrateUrl}
                onChange={(e) => setMigrateUrl(e.target.value)}
              />
            </label>
            <label className="field">
              固定 TLS 证书 SHA-256 指纹（可选）
              <input
                maxLength={128}
                placeholder="64 位十六进制指纹"
                value={migratePin}
                onChange={(e) => setMigratePin(e.target.value)}
              />
            </label>
            <button type="submit">执行迁移</button>
          </fieldset>
        </form>
      </section>

      <EnrollmentGrants refresh={refresh} />
      <DelegatedEnrollment refresh={refresh} rosterRevision={reloadTick} />
      <section className="panel" aria-label="入网与发现审计日志">
        <h2>审计日志</h2>
        {listData?.audit?.length ? (
          <ul className="rule-list">
            {[...listData.audit].reverse().map((entry, idx) => (
              <li key={`${entry.timestamp_ms}-${idx}`}>
                {observationTime(entry.timestamp_ms)} · [{AUDIT_LABELS[entry.action]}]{" "}
                {entry.target_name ? `${entry.target_name} · ` : ""}
                {entry.detail}
              </li>
            ))}
          </ul>
        ) : (
          <p className="muted">还没有入网或发现服务审计记录。</p>
        )}
      </section>
    </div>
  );
}
