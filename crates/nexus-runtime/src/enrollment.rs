//! 设备审批入网与发现服务运行时闭环（R122、R123）。
//!
//! 职责：
//! - 持久化待审批队列、审计日志、设备成员授权（MembershipGrant）与发现服务配置；
//! - 管理员侧：签发邀请、发布网络碰头记录、轮询发现服务待审批队列、批准/拒绝/撤销并推送名册、迁移发现服务；
//! - 申请端：凭邀请提交 PoP 签名入网申请、轮询裁决并在批准后自动校验 `MembershipGrant` + `SignedRoster` 完成入网与持久化重连。

use super::{err, internal, load, save, Node, KEY_ADDRS, KEY_ROOT_PUB, KEY_ROSTER, REQUEST_TIMEOUT};
use nexus_core_proto::crypto::{PublicKey, SecretKey};
use nexus_core_proto::enrollment::{
    normalize_discovery_url, valid_discovery_url, DiscoveryAuthPayload, EnrollmentDecisionKind,
    EnrollmentError, EnrollmentQueue, EnrollmentRecord, EnrollmentRequest, EnrollmentStatus,
    GrantId, NetworkInvite, NetworkRendezvousRecord, RequestId, SignedDiscoveryAuth,
    SignedEnrollmentRequest, SignedMembershipGrant, SignedNetworkInvite, DEFAULT_GRANT_TTL_MS,
    DEFAULT_INVITE_TTL_MS, DEFAULT_REQUEST_TTL_MS,
};
use nexus_core_proto::{NodeId, Timestamp};
use nexus_fabric::Transport;
use nexus_sys::System;
use nexus_wire::{
    CtlResponse, DiscoveryConfigReport, EnrollmentDecisionReport, EnrollmentInviteReport,
    EnrollmentListReport, EnrollmentRequestReport, ErrorCode, MembershipReport, WireError,
};
use serde::{Deserialize, Serialize};
use std::time::Duration;

pub(crate) const KEY_ENROLLMENT: &str = "enrollment-v1";

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct OutgoingEnrollment {
    pub request_id: RequestId,
    pub network_id: PublicKey,
    pub provider_url: String,
    pub admin_node_id: NodeId,
    pub admin_addr_hint: String,
    pub record: EnrollmentRecord,
    #[serde(default)]
    pub signed_request: Option<SignedEnrollmentRequest>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub(crate) struct EnrollmentState {
    pub queue: EnrollmentQueue,
    pub discovery_url: Option<String>,
    pub pinned_ca_sha256: Option<String>,
    pub record_revision: u64,
    pub outgoing: Option<OutgoingEnrollment>,
    pub membership_grant: Option<SignedMembershipGrant>,
}

impl EnrollmentState {
    pub(crate) fn load<S: System>(system: &S) -> std::io::Result<Self> {
        Ok(load(system, KEY_ENROLLMENT)?.unwrap_or_default())
    }

    pub(crate) fn save<S: System>(&self, system: &S) -> Result<(), WireError> {
        save(system, KEY_ENROLLMENT, self).map_err(internal)
    }
}

fn map_enroll_err(e: EnrollmentError) -> WireError {
    let code = match &e {
        EnrollmentError::BadSignature
        | EnrollmentError::WrongNetwork
        | EnrollmentError::SubstitutedDeviceKey
        | EnrollmentError::UnauthorizedApprover
        | EnrollmentError::Revoked
        | EnrollmentError::ReplayedGrant => ErrorCode::Denied,
        EnrollmentError::NotFound => ErrorCode::NotFound,
        EnrollmentError::Expired
        | EnrollmentError::AlreadyDecided(_)
        | EnrollmentError::AlreadyMember => ErrorCode::InvalidState,
        EnrollmentError::InvalidName(_)
        | EnrollmentError::DuplicateDeviceName(_)
        | EnrollmentError::InvalidFormat(_) => ErrorCode::InvalidInput,
    };
    err(code, e.to_string())
}

fn net_hex(network_id: PublicKey) -> String {
    NodeId(network_id.0).to_string()
}

fn normalize_pin_sha256(pin: &str) -> Result<String, WireError> {
    let cleaned: String = pin
        .chars()
        .filter(|c| !c.is_whitespace() && *c != ':')
        .collect();
    if cleaned.len() != 64 || !cleaned.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(err(
            ErrorCode::InvalidInput,
            "pinned_ca_sha256 应为 64 位十六进制 SHA-256 指纹",
        ));
    }
    Ok(cleaned.to_ascii_lowercase())
}

impl<T: Transport, S: System> Node<T, S> {
    fn sign_discovery_auth(
        &self,
        key: &SecretKey,
        network_id: PublicKey,
        method: &str,
        path: &str,
    ) -> SignedDiscoveryAuth {
        let mut nonce = [0u8; 16];
        self.system.random(&mut nonce);
        DiscoveryAuthPayload {
            signer: key.public(),
            network_id,
            method: method.to_string(),
            path: path.to_string(),
            timestamp: self.system.now(),
            nonce,
        }
        .sign(key)
    }

    fn device_secret_key(&self) -> Result<SecretKey, WireError> {
        let bytes = self
            .system
            .store_get(super::KEY_DEVICE)
            .map_err(internal)?
            .ok_or_else(|| internal("缺少本机设备私钥"))?;
        let seed: [u8; 32] = bytes
            .try_into()
            .map_err(|_| internal("本机设备私钥格式损坏"))?;
        Ok(SecretKey::from_seed(seed))
    }

    pub(crate) fn verify_cached_grant_if_present(&self) -> Result<(), WireError> {
        let state = self.enrollment.borrow();
        let Some(grant) = &state.membership_grant else {
            return Ok(());
        };
        let trust = self.trust.borrow();
        let Some(root) = trust.root else {
            return Err(err(ErrorCode::Denied, "本机未绑定网络信任根，访问已拒绝"));
        };
        let roster = trust.roster.as_ref().map(|r| &r.roster);
        grant
            .verify(&root, &self.me(), self.system.now(), roster)
            .map_err(|e| err(ErrorCode::Denied, e.to_string()))
    }

    pub(crate) async fn enrollment_invite(
        &self,
        ttl_secs: Option<u64>,
        discovery_url: Option<String>,
    ) -> Result<CtlResponse, WireError> {
        let root = self.admin_key()?;
        let roster = self
            .roster()
            .ok_or_else(|| err(ErrorCode::InvalidState, "本机没有名册，请先执行 nexus init"))?;
        let now = self.system.now();
        let ttl_ms = ttl_secs
            .map(|s| s.clamp(60, 7 * 24 * 3600) * 1000)
            .unwrap_or(DEFAULT_INVITE_TTL_MS);

        let effective_url = match discovery_url {
            Some(url) => {
                if !valid_discovery_url(&url) {
                    return Err(err(ErrorCode::InvalidInput, "发现服务地址不合法，应为 http:// 或 https:// 地址"));
                }
                let normalized = normalize_discovery_url(&url);
                let mut st = self.enrollment.borrow_mut();
                st.discovery_url = Some(normalized.clone());
                st.save(&self.system)?;
                Some(normalized)
            }
            None => self.enrollment.borrow().discovery_url.clone(),
        };

        if let Some(url) = &effective_url {
            let _ = self.publish_network_record(&root, &roster, url).await;
        }

        let mut invite_id = [0u8; 16];
        self.system.random(&mut invite_id);
        let expires_at = Timestamp(now.0.saturating_add(ttl_ms));
        let signed = NetworkInvite {
            network_id: roster.root,
            invite_id,
            admin_node_id: self.me(),
            admin_addr_hint: self.transport.local_hint(),
            discovery_url: effective_url.clone(),
            created_at: now,
            expires_at,
        }
        .sign(&root);

        Ok(CtlResponse::EnrollmentInvite(EnrollmentInviteReport {
            invite: signed.encode(),
            network_id: net_hex(roster.root),
            discovery_url: effective_url,
            expires_at,
        }))
    }

    async fn publish_network_record(
        &self,
        root: &SecretKey,
        roster: &nexus_core_proto::roster::Roster,
        provider_url: &str,
    ) -> Result<u64, String> {
        let rev = {
            let mut st = self.enrollment.borrow_mut();
            st.record_revision += 1;
            let rev = st.record_revision;
            let _ = st.save(&self.system);
            rev
        };
        let record = NetworkRendezvousRecord {
            network_id: roster.root,
            admin_node_id: self.me(),
            relay_url: roster.anchor.clone(),
            discovery_url: provider_url.to_string(),
            revision: rev,
            updated_at: self.system.now(),
        }
        .sign(root);
        let path = format!("/v1/networks/{}/record", net_hex(roster.root));
        let auth = self.sign_discovery_auth(root, roster.root, "PUT", &path);
        match tokio::time::timeout(
            REQUEST_TIMEOUT,
            self.transport.discovery_publish_record(provider_url, &record, &auth),
        )
        .await
        {
            Ok(Ok(())) => Ok(rev),
            Ok(Err(e)) => Err(e.to_string()),
            Err(_) => Err("发布网络发现记录超时".into()),
        }
    }

    pub(crate) async fn enrollment_request(
        &self,
        invite_text: &str,
        device_name: Option<String>,
        platform: Option<String>,
        discovery_override: Option<String>,
    ) -> Result<CtlResponse, WireError> {
        let _request = self.enrollment_request_lock.lock().await;
        if self.trust.borrow().root.is_some() {
            return Err(err(ErrorCode::InvalidState, "本机已经属于一个网络"));
        }
        let now = self.system.now();
        let signed_invite = SignedNetworkInvite::decode(invite_text).map_err(map_enroll_err)?;
        signed_invite.verify(now).map_err(map_enroll_err)?;

        let provider_url = match discovery_override {
            Some(u) => {
                if !valid_discovery_url(&u) {
                    return Err(err(ErrorCode::InvalidInput, "自定义发现服务地址不合法"));
                }
                normalize_discovery_url(&u)
            }
            None => signed_invite
                .invite
                .discovery_url
                .clone()
                .ok_or_else(|| {
                    err(
                        ErrorCode::InvalidInput,
                        "邀请未包含发现服务地址且官方发现服务尚未部署，请通过 --discovery 指定自建或托管兼容地址",
                    )
                })?,
        };

        let name = device_name.unwrap_or_else(|| self.configured_name.clone());
        if !nexus_core_proto::path::valid_segment(&name) {
            return Err(err(ErrorCode::InvalidInput, format!("设备名 {name:?} 不合法")));
        }
        let platform = platform.unwrap_or_else(|| std::env::consts::OS.to_string());

        let existing_pending = self
            .enrollment
            .borrow()
            .outgoing
            .clone()
            .filter(|o| {
                o.record.status == EnrollmentStatus::Pending
                    && now.0 < o.record.expires_at.0
                    && o.network_id == signed_invite.invite.network_id
                    && o.provider_url == provider_url
                    && o.record.device_name == name
                    && o.signed_request.is_some()
            });

        let (request_id, record, signed_req) = if let Some(prev) = existing_pending {
            (
                prev.request_id,
                prev.record,
                prev.signed_request.expect("checked is_some"),
            )
        } else {
            let dev_key = self.device_secret_key()?;
            let mut req_id_bytes = [0u8; 16];
            let mut challenge_nonce = [0u8; 16];
            self.system.random(&mut req_id_bytes);
            self.system.random(&mut challenge_nonce);
            let request_id = RequestId(req_id_bytes);
            let expires_at = Timestamp(now.0.saturating_add(DEFAULT_REQUEST_TTL_MS));

            let req = EnrollmentRequest {
                request_id,
                network_id: signed_invite.invite.network_id,
                device_id: self.me(),
                device_name: name.clone(),
                platform: platform.clone(),
                addr_hint: self.transport.local_hint(),
                challenge_nonce,
                provider_url: provider_url.clone(),
                created_at: now,
                expires_at,
            };
            let record = EnrollmentRecord {
                request_id,
                network_id: req.network_id,
                device_id: req.device_id,
                fingerprint: req.fingerprint(),
                device_name: name,
                platform,
                addr_hint: req.addr_hint.clone(),
                provider_url: provider_url.clone(),
                challenge_sas: req.challenge_sas(),
                created_at: now,
                expires_at,
                status: EnrollmentStatus::Pending,
                decided_at: None,
                decided_by: None,
                reason: None,
                grant_id: None,
            };
            let signed_req = req.sign(&dev_key);
            (request_id, record, signed_req)
        };

        let created = match tokio::time::timeout(
            REQUEST_TIMEOUT,
            self.transport.discovery_submit_request(&provider_url, &signed_req),
        )
        .await
        {
            Ok(Ok(created)) => created,
            Ok(Err(e)) => {
                return Err(err(ErrorCode::Unreachable, format!("向发现服务提交入网申请失败：{e}")));
            }
            Err(_) => {
                return Err(err(ErrorCode::Unreachable, "向发现服务提交入网申请超时"));
            }
        };

        {
            let mut st = self.enrollment.borrow_mut();
            st.discovery_url = Some(provider_url.clone());
            st.outgoing = Some(OutgoingEnrollment {
                request_id,
                network_id: signed_invite.invite.network_id,
                provider_url,
                admin_node_id: signed_invite.invite.admin_node_id,
                admin_addr_hint: signed_invite.invite.admin_addr_hint,
                record: record.clone(),
                signed_request: Some(signed_req),
            });
            st.save(&self.system)?;
        }

        let note = if created {
            "已提交入网申请，等待管理员核对短认证串（SAS）后批准"
        } else {
            "入网申请已存在（幂等重试），继续等待管理员审批"
        };

        Ok(CtlResponse::EnrollmentRequest(EnrollmentRequestReport {
            record,
            joined: false,
            roster_version: None,
            note: Some(note.into()),
        }))
    }

    pub(crate) async fn follow_enrollment(&self) {
        const POLL_INTERVAL: Duration = Duration::from_secs(2);
        const MAX_BACKOFF: Duration = Duration::from_secs(15);
        loop {
            tokio::time::sleep(POLL_INTERVAL).await;
            let pending = self.enrollment.borrow().outgoing.as_ref().and_then(|outgoing| {
                (outgoing.record.status == EnrollmentStatus::Pending).then_some(outgoing.request_id)
            });
            if let Some(id) = pending.filter(|_| self.trust.borrow().root.is_none()) {
                let mut backoff = POLL_INTERVAL;
                while self.enrollment_status(Some(id.to_hex())).await.is_err() {
                    tokio::time::sleep(backoff).await;
                    backoff = (backoff * 2).min(MAX_BACKOFF);
                    let same_request = self.enrollment.borrow().outgoing.as_ref().is_some_and(|o| {
                        o.request_id == id && o.record.status == EnrollmentStatus::Pending
                    });
                    if !same_request || self.trust.borrow().root.is_some() {
                        break;
                    }
                }
            }
        }
    }

    pub(crate) async fn enrollment_status(
        &self,
        request_id_override: Option<String>,
    ) -> Result<CtlResponse, WireError> {
        let _request = self.enrollment_request_lock.lock().await;
        let outgoing = self
            .enrollment
            .borrow()
            .outgoing
            .clone()
            .ok_or_else(|| err(ErrorCode::NotFound, "本机当前没有进行中的入网申请"))?;

        if let Some(id_str) = request_id_override {
            let parsed = RequestId::from_hex(&id_str)
                .ok_or_else(|| err(ErrorCode::InvalidInput, "request_id 格式无效"))?;
            if parsed != outgoing.request_id {
                return Err(err(ErrorCode::NotFound, "指定的 request_id 与本机当前申请不匹配"));
            }
        }

        if outgoing.record.status == EnrollmentStatus::Approved && self.trust.borrow().root.is_some() {
            self.verify_cached_grant_if_present()?;
            return Ok(CtlResponse::EnrollmentRequest(EnrollmentRequestReport {
                record: outgoing.record,
                joined: true,
                roster_version: Some(self.roster_version()),
                note: Some("已加入网络，缓存的设备成员授权有效".into()),
            }));
        }

        if outgoing.record.status != EnrollmentStatus::Pending {
            return Ok(CtlResponse::EnrollmentRequest(EnrollmentRequestReport {
                record: outgoing.record,
                joined: false,
                roster_version: None,
                note: None,
            }));
        }

        let now = self.system.now();
        if now.0 >= outgoing.record.expires_at.0 {
            let mut updated = outgoing.record.clone();
            updated.status = EnrollmentStatus::Expired;
            updated.reason = Some("申请已过期".into());
            {
                let mut st = self.enrollment.borrow_mut();
                if let Some(o) = st.outgoing.as_mut() {
                    o.record = updated.clone();
                }
                st.save(&self.system)?;
            }
            return Ok(CtlResponse::EnrollmentRequest(EnrollmentRequestReport {
                record: updated,
                joined: false,
                roster_version: None,
                note: Some("入网申请已过期，请重新提交".into()),
            }));
        }

        let dev_key = self.device_secret_key()?;
        let path = format!(
            "/v1/networks/{}/requests/{}/decision",
            net_hex(outgoing.network_id),
            outgoing.request_id
        );
        let auth = self.sign_discovery_auth(&dev_key, outgoing.network_id, "GET", &path);
        let decision = match tokio::time::timeout(
            REQUEST_TIMEOUT,
            self.transport.discovery_poll_decision(
                &outgoing.provider_url,
                outgoing.network_id,
                outgoing.request_id,
                &auth,
            ),
        )
        .await
        {
            Ok(Ok(d)) => d,
            Ok(Err(e)) => {
                return Err(err(ErrorCode::Unreachable, format!("查询入网裁决失败：{e}")));
            }
            Err(_) => {
                return Err(err(ErrorCode::Unreachable, "查询入网裁决超时"));
            }
        };

        let Some(signed_decision) = decision else {
            return Ok(CtlResponse::EnrollmentRequest(EnrollmentRequestReport {
                record: outgoing.record,
                joined: false,
                roster_version: None,
                note: Some("仍在等待管理员审批".into()),
            }));
        };

        signed_decision
            .verify(&outgoing.network_id, &outgoing.request_id, &self.me(), now)
            .map_err(map_enroll_err)?;

        match signed_decision.decision.kind {
            EnrollmentDecisionKind::Rejected { reason } => {
                let mut updated = outgoing.record.clone();
                updated.status = EnrollmentStatus::Rejected;
                updated.decided_at = Some(signed_decision.decision.decided_at);
                updated.decided_by = Some(signed_decision.decision.decided_by);
                updated.reason = Some(reason.clone());
                {
                    let mut st = self.enrollment.borrow_mut();
                    if let Some(o) = st.outgoing.as_mut() {
                        o.record = updated.clone();
                    }
                    st.save(&self.system)?;
                }
                Ok(CtlResponse::EnrollmentRequest(EnrollmentRequestReport {
                    record: updated,
                    joined: false,
                    roster_version: None,
                    note: Some(format!("入网申请已被拒绝：{reason}")),
                }))
            }
            EnrollmentDecisionKind::Approved { grant, roster, addrs } => {
                let (grant, roster) = (*grant, *roster);
                let _write = self.roster_write.lock().await;
                if self.trust.borrow().root.is_some() {
                    return Err(err(ErrorCode::InvalidState, "本机已经属于一个网络"));
                }
                let root_pub = roster.roster.root;
                save(&self.system, KEY_ROOT_PUB, &root_pub).map_err(internal)?;
                save(&self.system, KEY_ROSTER, &roster).map_err(internal)?;
                {
                    let mut t = self.trust.borrow_mut();
                    t.root = Some(root_pub);
                    t.roster = Some(roster.clone());
                }
                let mut all_addrs = Vec::with_capacity(addrs.len() + 1);
                if !outgoing.admin_addr_hint.is_empty() {
                    all_addrs.push((outgoing.admin_node_id, outgoing.admin_addr_hint.clone()));
                }
                all_addrs.extend(addrs);
                let _ = self.learn_hints(&all_addrs);
                let _ = save(
                    &self.system,
                    KEY_ADDRS,
                    &self.trust.borrow().addrs.iter().map(|(k, v)| (*k, v.clone())).collect::<Vec<_>>(),
                );
                if let Some(anchor) = roster.roster.anchor.as_deref() {
                    let _ = self.transport.use_relay(anchor).await;
                }
                self.roster_epoch.send_modify(|v| *v += 1);
                drop(_write);

                let mut updated = outgoing.record.clone();
                updated.device_name = grant.grant.device_name.clone();
                updated.status = EnrollmentStatus::Approved;
                updated.decided_at = Some(signed_decision.decision.decided_at);
                updated.decided_by = Some(signed_decision.decision.decided_by);
                updated.grant_id = Some(grant.grant.grant_id);
                {
                    let mut st = self.enrollment.borrow_mut();
                    st.membership_grant = Some(grant);
                    if let Some(o) = st.outgoing.as_mut() {
                        o.record = updated.clone();
                    }
                    st.save(&self.system)?;
                }

                let _ = self.broadcast_roster(None).await;

                Ok(CtlResponse::EnrollmentRequest(EnrollmentRequestReport {
                    record: updated,
                    joined: true,
                    roster_version: Some(roster.roster.version),
                    note: Some("管理员已批准，本机已自动验证授权并加入网络".into()),
                }))
            }
        }
    }

    pub(crate) async fn enrollment_list(&self) -> Result<CtlResponse, WireError> {
        let root = self.admin_key()?;
        let roster = self
            .roster()
            .ok_or_else(|| err(ErrorCode::InvalidState, "本机没有名册"))?;
        let now = self.system.now();
        let discovery_url = self.enrollment.borrow().discovery_url.clone();
        let mut sync_error = None;

        if let Some(url) = &discovery_url {
            let path = format!("/v1/networks/{}/requests", net_hex(roster.root));
            let auth = self.sign_discovery_auth(&root, roster.root, "GET", &path);
            match tokio::time::timeout(
                REQUEST_TIMEOUT,
                self.transport.discovery_poll_requests(url, roster.root, &auth),
            )
            .await
            {
                Ok(Ok(incoming)) => {
                    let mut st = self.enrollment.borrow_mut();
                    for req in incoming {
                        let _ = st.queue.submit(&req, &roster.root, now);
                    }
                    st.queue.expire_stale(now, self.me());
                    st.save(&self.system)?;
                }
                Ok(Err(e)) => {
                    sync_error = Some(format!("拉取发现服务待审批队列失败（本地队列仍可用）：{e}"));
                }
                Err(_) => {
                    sync_error = Some("拉取发现服务待审批队列超时（本地队列仍可用）".into());
                }
            }
        } else {
            let mut st = self.enrollment.borrow_mut();
            st.queue.expire_stale(now, self.me());
            st.save(&self.system)?;
        }

        let st = self.enrollment.borrow();
        Ok(CtlResponse::EnrollmentList(EnrollmentListReport {
            records: st.queue.list(),
            audit: st.queue.audit.clone(),
            discovery_url: st.discovery_url.clone(),
            sync_error,
        }))
    }

    pub(crate) async fn enrollment_approve(
        &self,
        request_id_str: &str,
        override_name: Option<String>,
    ) -> Result<CtlResponse, WireError> {
        let _write = self.roster_write.lock().await;
        let root = self.admin_key()?;
        let roster = self
            .roster()
            .ok_or_else(|| err(ErrorCode::InvalidState, "本机没有名册"))?;
        let req_id = RequestId::from_hex(request_id_str)
            .ok_or_else(|| err(ErrorCode::InvalidInput, "request_id 应为 32 位十六进制字符"))?;

        let discovery_url = self.enrollment.borrow().discovery_url.clone();
        if !self.enrollment.borrow().queue.records.contains_key(&req_id) {
            if let Some(url) = &discovery_url {
                let path = format!("/v1/networks/{}/requests", net_hex(roster.root));
                let auth = self.sign_discovery_auth(&root, roster.root, "GET", &path);
                if let Ok(Ok(incoming)) = tokio::time::timeout(
                    REQUEST_TIMEOUT,
                    self.transport.discovery_poll_requests(url, roster.root, &auth),
                )
                .await
                {
                    let mut st = self.enrollment.borrow_mut();
                    let now = self.system.now();
                    for req in incoming {
                        let _ = st.queue.submit(&req, &roster.root, now);
                    }
                }
            }
        }

        let mut grant_id_bytes = [0u8; 16];
        self.system.random(&mut grant_id_bytes);
        let grant_id = GrantId(grant_id_bytes);
        let now = self.system.now();
        let addrs = self.addr_hints();

        let (decision, signed_roster, record) = {
            let mut st = self.enrollment.borrow_mut();
            let res = st
                .queue
                .approve(
                    req_id,
                    override_name,
                    self.me(),
                    &root,
                    &roster,
                    addrs,
                    grant_id,
                    DEFAULT_GRANT_TTL_MS,
                    now,
                )
                .map_err(map_enroll_err)?;
            st.save(&self.system)?;
            res
        };

        self.adopt_roster(&signed_roster)?;
        if !record.addr_hint.is_empty() {
            let hints = vec![(record.device_id, record.addr_hint.clone())];
            let _ = self.learn_hints(&hints);
        }
        drop(_write);

        let provider_url = if !record.provider_url.is_empty() {
            Some(record.provider_url.clone())
        } else {
            discovery_url
        };
        let (delivered, delivery_error) = if let Some(url) = provider_url {
            let path = format!("/v1/networks/{}/requests/{}/decision", net_hex(roster.root), req_id);
            let auth = self.sign_discovery_auth(&root, roster.root, "POST", &path);
            match tokio::time::timeout(
                REQUEST_TIMEOUT,
                self.transport.discovery_deliver_decision(&url, &decision, &auth),
            )
            .await
            {
                Ok(Ok(())) => (true, None),
                Ok(Err(e)) => (false, Some(format!("裁决未能投递至发现服务：{e}"))),
                Err(_) => (false, Some("裁决投递至发现服务超时".into())),
            }
        } else {
            (false, Some("未配置发现服务地址".into()))
        };

        let _ = self.broadcast_roster(Some(record.device_id)).await;

        Ok(CtlResponse::EnrollmentDecision(EnrollmentDecisionReport {
            record,
            roster_version: Some(signed_roster.roster.version),
            delivered,
            delivery_error,
        }))
    }

    pub(crate) async fn enrollment_reject(
        &self,
        request_id_str: &str,
        reason: Option<String>,
    ) -> Result<CtlResponse, WireError> {
        let root = self.admin_key()?;
        let roster = self
            .roster()
            .ok_or_else(|| err(ErrorCode::InvalidState, "本机没有名册"))?;
        let req_id = RequestId::from_hex(request_id_str)
            .ok_or_else(|| err(ErrorCode::InvalidInput, "request_id 应为 32 位十六进制字符"))?;

        let discovery_url = self.enrollment.borrow().discovery_url.clone();
        if !self.enrollment.borrow().queue.records.contains_key(&req_id) {
            if let Some(url) = &discovery_url {
                let path = format!("/v1/networks/{}/requests", net_hex(roster.root));
                let auth = self.sign_discovery_auth(&root, roster.root, "GET", &path);
                if let Ok(Ok(incoming)) = tokio::time::timeout(
                    REQUEST_TIMEOUT,
                    self.transport.discovery_poll_requests(url, roster.root, &auth),
                )
                .await
                {
                    let mut st = self.enrollment.borrow_mut();
                    let now = self.system.now();
                    for req in incoming {
                        let _ = st.queue.submit(&req, &roster.root, now);
                    }
                }
            }
        }
        let now = self.system.now();

        let (decision, record) = {
            let mut st = self.enrollment.borrow_mut();
            let res = st
                .queue
                .reject(
                    req_id,
                    reason.unwrap_or_default(),
                    self.me(),
                    &root,
                    &roster.root,
                    now,
                )
                .map_err(map_enroll_err)?;
            st.save(&self.system)?;
            res
        };

        let provider_url = if !record.provider_url.is_empty() {
            Some(record.provider_url.clone())
        } else {
            discovery_url
        };
        let (delivered, delivery_error) = if let Some(url) = provider_url {
            let path = format!("/v1/networks/{}/requests/{}/decision", net_hex(roster.root), req_id);
            let auth = self.sign_discovery_auth(&root, roster.root, "POST", &path);
            match tokio::time::timeout(
                REQUEST_TIMEOUT,
                self.transport.discovery_deliver_decision(&url, &decision, &auth),
            )
            .await
            {
                Ok(Ok(())) => (true, None),
                Ok(Err(e)) => (false, Some(format!("拒绝裁决未能投递至发现服务：{e}"))),
                Err(_) => (false, Some("拒绝裁决投递超时".into())),
            }
        } else {
            (false, Some("未配置发现服务地址".into()))
        };

        Ok(CtlResponse::EnrollmentDecision(EnrollmentDecisionReport {
            record,
            roster_version: None,
            delivered,
            delivery_error,
        }))
    }

    pub(crate) async fn enrollment_revoke(
        &self,
        device_name: &str,
        reason: Option<String>,
    ) -> Result<MembershipReport, WireError> {
        self.revoke_with_reason(device_name, reason).await
    }

    pub(crate) fn discovery_status(&self) -> CtlResponse {
        let st = self.enrollment.borrow();
        CtlResponse::DiscoveryConfig(DiscoveryConfigReport {
            discovery_url: st.discovery_url.clone(),
            pinned_ca_sha256: st.pinned_ca_sha256.clone(),
            official_default_deployed: false,
            revision: st.record_revision,
            published: st.record_revision > 0,
            publish_error: None,
            peers_notified: 0,
            peers_unreachable: Vec::new(),
        })
    }

    pub(crate) async fn discovery_migrate(
        &self,
        new_url: &str,
        pinned_ca_sha256: Option<String>,
    ) -> Result<CtlResponse, WireError> {
        let root = self.admin_key()?;
        let roster = self
            .roster()
            .ok_or_else(|| err(ErrorCode::InvalidState, "本机没有名册，请先创建网络"))?;
        if !valid_discovery_url(new_url) {
            return Err(err(ErrorCode::InvalidInput, "发现服务地址不合法，应为 http:// 或 https:// 地址"));
        }
        let normalized = normalize_discovery_url(new_url);
        let pinned_ca_sha256 = match pinned_ca_sha256 {
            Some(pin) if !pin.trim().is_empty() => Some(normalize_pin_sha256(&pin)?),
            _ => None,
        };
        {
            let mut st = self.enrollment.borrow_mut();
            let old = st.discovery_url.clone();
            st.discovery_url = Some(normalized.clone());
            st.pinned_ca_sha256 = pinned_ca_sha256.clone();
            st.queue
                .record_provider_migration(self.me(), old.as_deref(), &normalized, self.system.now());
            st.save(&self.system)?;
        }

        let (published, publish_error, revision) =
            match self.publish_network_record(&root, &roster, &normalized).await {
                Ok(rev) => (true, None, rev),
                Err(e) => (false, Some(e), self.enrollment.borrow().record_revision),
            };

        let (peers_notified, peers_unreachable) = self.broadcast_roster(None).await;

        Ok(CtlResponse::DiscoveryConfig(DiscoveryConfigReport {
            discovery_url: Some(normalized),
            pinned_ca_sha256,
            official_default_deployed: false,
            revision,
            published,
            publish_error,
            peers_notified,
            peers_unreachable,
        }))
    }
}
