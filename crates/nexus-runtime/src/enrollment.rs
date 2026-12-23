//! 设备审批入网与发现服务运行时闭环（R122、R123）。
//!
//! 职责：
//! - 持久化待审批队列、审计日志、设备成员授权（MembershipGrant）与发现服务配置；
//! - 管理员侧：签发邀请、发布网络碰头记录、轮询发现服务待审批队列、批准/拒绝/撤销并推送名册、迁移发现服务；
//! - 申请端：凭邀请提交 PoP 签名入网申请、轮询裁决并在批准后自动校验 `MembershipGrant` + `SignedRoster` 完成入网与持久化重连。

use super::{err, internal, save, Node, KEY_ADDRS, KEY_ROOT_PUB, KEY_ROSTER, REQUEST_TIMEOUT};
use nexus_core_proto::crypto::{PublicKey, SecretKey};
use nexus_core_proto::enrollment::{
    discovery_url_with_pin, normalize_discovery_url, split_discovery_pin, valid_discovery_url,
    DiscoveryAuthPayload, EnrollmentDecisionKind,
    EnrollmentError, EnrollmentQueue, EnrollmentRecord, EnrollmentRequest, EnrollmentStatus,
    GrantId, NetworkInvite, NetworkRendezvousRecord, RequestId, SignedDiscoveryAuth,
    SignedEnrollmentDecision, SignedEnrollmentRequest, SignedMembershipGrant, SignedNetworkInvite, DEFAULT_GRANT_TTL_MS,
    DEFAULT_INVITE_TTL_MS, DEFAULT_REQUEST_TTL_MS,
};
use nexus_core_proto::enrollment_approver::{
    EnrollmentApproverAction, EnrollmentApproverContext, EnrollmentApproverError, SignedEnrollmentApproverVote,
};
use nexus_core_proto::{NodeId, Timestamp};
use nexus_fabric::Transport;
use nexus_sys::System;
use nexus_wire::{
    CtlResponse, DiscoveryConfigReport, EnrollmentDecisionReport, EnrollmentInviteReport,
    EnrollmentListReport, EnrollmentRequestReport, ErrorCode, MembershipReport, Response, WireError,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io;
use std::time::Duration;

pub(crate) const KEY_ENROLLMENT: &str = "enrollment-v1";

struct EnrollmentTransaction<'a> {
    _write: &'a tokio::sync::MutexGuard<'a, ()>,
    delegated_phone: Option<NodeId>,
}

impl EnrollmentTransaction<'_> {
    fn audit(&self, queue: &mut EnrollmentQueue, request_id: RequestId) {
        if let Some(phone) = self.delegated_phone {
            if let Some(entry) = queue.audit.last_mut().filter(|entry| entry.request_id == Some(request_id)) {
                entry.detail.push_str(&format!("；接受授权设备 {phone} 的签名裁决"));
            }
        }
    }
}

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
    #[serde(skip)]
    auxiliary: EnrollmentAuxiliary,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct EnrollmentAuxiliary {
    deliveries: BTreeMap<RequestId, EnrollmentDelivery>,
    previous_providers: BTreeMap<String, Timestamp>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct EnrollmentDelivery {
    provider: String,
    decision: SignedEnrollmentDecision,
    expires_at: Timestamp,
    next_attempt_at: Timestamp,
}

impl EnrollmentState {
    fn provider_url(&self) -> Option<String> {
        let url = self.discovery_url.as_deref()?;
        let pin = self.pinned_ca_sha256.as_deref().filter(|_| url.starts_with("https://"));
        Some(discovery_url_with_pin(url, pin))
    }

    fn providers(&self, now: Timestamp) -> Vec<String> {
        let current = self.provider_url();
        let mut providers = current.iter().cloned().collect::<Vec<_>>();
        providers.extend(
            self.auxiliary.previous_providers.iter()
                .filter(|(url, expires)| Some(*url) != current.as_ref() && now.0 < expires.0)
                .map(|(url, _)| url.clone())
        );
        providers
    }

    pub(crate) fn load<S: System>(system: &S) -> std::io::Result<Self> {
        let Some(bytes) = system.store_get(KEY_ENROLLMENT)? else {
            return Ok(Self::default());
        };
        let (mut state, extra) = postcard::take_from_bytes::<Self>(&bytes).map_err(io::Error::other)?;
        if !extra.is_empty() {
            state.auxiliary = postcard::from_bytes(extra).map_err(io::Error::other)?;
        }
        Ok(state)
    }

    pub(crate) fn save<S: System>(&self, system: &S) -> Result<(), WireError> {
        // Commit the queue and its signed decisions in one write, keeping the legacy prefix readable.
        let mut bytes = postcard::to_allocvec(self).map_err(internal)?;
        bytes.extend(postcard::to_allocvec(&self.auxiliary).map_err(internal)?);
        system.store_put(KEY_ENROLLMENT, &bytes).map_err(internal)
    }

    fn remember_decision(
        &mut self,
        decision: SignedEnrollmentDecision,
        record: &EnrollmentRecord,
        configured_provider: Option<String>,
    ) {
        let known = self.providers(record.decided_at.unwrap_or(record.created_at));
        let provider = if record.provider_url.is_empty() {
            configured_provider
        } else {
            known.into_iter().find(|url| split_discovery_pin(url).0 == split_discovery_pin(&record.provider_url).0)
        };
        if let Some(provider) = provider {
            self.auxiliary.deliveries.insert(record.request_id, EnrollmentDelivery {
                provider,
                decision,
                expires_at: record.expires_at,
                next_attempt_at: record.decided_at.unwrap_or(record.created_at),
            });
        }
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

    pub(crate) fn device_secret_key(&self) -> Result<SecretKey, WireError> {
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
        let _config = self.discovery_config_lock.lock().await;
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
                let configured = self.enrollment.borrow().provider_url();
                match configured {
                    Some(current) if split_discovery_pin(&current).0 == normalized => Some(current),
                    _ => Some(normalized),
                }
            }
            None => self.enrollment.borrow().provider_url(),
        };

        if let Some(url) = &effective_url {
            let revision = self.publish_network_record(&root, &roster, url).await
                .map_err(|error| err(ErrorCode::Unreachable, error))?;
            self.record_discovery_publication(url, revision)?;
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
            discovery_url: effective_url.as_deref().map(|url| split_discovery_pin(url).0.to_owned()),
            expires_at,
        }))
    }

    async fn publish_network_record(
        &self,
        root: &SecretKey,
        roster: &nexus_core_proto::roster::Roster,
        provider_url: &str,
    ) -> Result<u64, String> {
        let rev = self.enrollment.borrow().record_revision.saturating_add(1);
        let record = NetworkRendezvousRecord {
            network_id: roster.root,
            admin_node_id: self.me(),
            relay_url: None,
            discovery_url: split_discovery_pin(provider_url).0.to_string(),
            revision: rev,
            updated_at: self.system.now(),
        }
        .sign(root);
        let path = format!("/v1/networks/{}/record", net_hex(roster.root));
        let auth = self.sign_discovery_auth(root, roster.root, "PUT", &path);
        match tokio::time::timeout(
            self.transport.egress_timeout(REQUEST_TIMEOUT),
            self.transport.discovery_publish_record(provider_url, &record, &auth),
        )
        .await
        {
            Ok(Ok(())) if self.trust.borrow().root == Some(roster.root) => Ok(rev),
            Ok(Ok(())) => Err("发布期间网络根密钥已改变，请重试".into()),
            Ok(Err(e)) => Err(e.to_string()),
            Err(_) => Err("发布网络发现记录超时".into()),
        }
    }

    fn record_discovery_publication(&self, url: &str, revision: u64) -> Result<(), WireError> {
        let (url, pin) = split_discovery_pin(url);
        let mut state = self.enrollment.borrow_mut();
        let mut updated = state.clone();
        let now = self.system.now();
        updated.auxiliary.previous_providers.retain(|_, expiry| now.0 < expiry.0);
        let configured = discovery_url_with_pin(url, pin);
        if let Some(old) = state.provider_url().filter(|old| old != &configured) {
            if split_discovery_pin(&old).0 != url {
                // An invitation issued on the previous endpoint can still submit a ten-minute request.
                let expiry = Timestamp(now.0.saturating_add(7 * 24 * 3600 * 1000 + DEFAULT_REQUEST_TTL_MS));
                updated.auxiliary.previous_providers.insert(old, expiry);
            }
            updated.queue.record_provider_migration(self.me(), updated.discovery_url.as_deref(), url, now);
        }
        updated.discovery_url = Some(url.to_owned());
        updated.pinned_ca_sha256 = pin.map(str::to_owned);
        updated.record_revision = revision;
        updated.save(&self.system)?;
        *state = updated;
        Ok(())
    }

    pub(crate) async fn enrollment_request(
        &self,
        invite_text: &str,
        device_name: Option<String>,
        platform: Option<String>,
        discovery_override: Option<String>,
    ) -> Result<CtlResponse, WireError> {
        self.request_enrollment(invite_text, device_name, platform, discovery_override, None).await
    }

    /// Submit only the invitation that was reviewed for this disconnected profile.
    pub async fn staged_enrollment_request(
        &self, invite: &str, name: String, expected: PublicKey,
    ) -> Result<EnrollmentRequestReport, WireError> {
        match self.request_enrollment(invite, Some(name), Some("android".into()), None, Some(expected)).await? {
            CtlResponse::EnrollmentRequest(report) => Ok(report),
            _ => Err(internal("入网申请返回无效结果")),
        }
    }

    async fn request_enrollment(
        &self,
        invite_text: &str,
        device_name: Option<String>,
        platform: Option<String>,
        discovery_override: Option<String>,
        staged_root: Option<PublicKey>,
    ) -> Result<CtlResponse, WireError> {
        let _request = self.enrollment_request_lock.lock().await;
        if self.trust.borrow().root.is_some() {
            return Err(err(ErrorCode::InvalidState, "本机已经属于一个网络"));
        }
        let now = self.system.now();
        let signed_invite = SignedNetworkInvite::decode(invite_text).map_err(map_enroll_err)?;
        signed_invite.verify(now).map_err(map_enroll_err)?;
        if staged_root.is_some_and(|expected| signed_invite.invite.network_id != expected) {
            return Err(err(ErrorCode::Denied, "邀请与已核对的网络指纹不一致"));
        }

        let provider_url = match discovery_override {
            Some(u) => {
                if !valid_discovery_url(&u) {
                    return Err(err(ErrorCode::InvalidInput, "自定义发现服务地址不合法"));
                }
                let override_url = normalize_discovery_url(&u);
                match signed_invite.invite.discovery_url.as_deref() {
                    Some(invited) if split_discovery_pin(invited).0 == override_url => invited.to_owned(),
                    _ => override_url,
                }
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
                // The new profile is not reachable until the user selects and starts it.
                addr_hint: if staged_root.is_some() { String::new() } else { self.transport.local_hint() },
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
            self.transport.egress_timeout(REQUEST_TIMEOUT),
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
            let (base, pin) = split_discovery_pin(&provider_url);
            st.discovery_url = Some(base.to_owned());
            st.pinned_ca_sha256 = pin.map(str::to_owned);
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
        self.check_enrollment(request_id_override, None).await
    }

    /// Returns a joined report only after checking the saved signed roster and
    /// grant against both the confirmed network and this specific local identity.
    pub async fn staged_enrollment_status(&self, expected: PublicKey) -> Result<EnrollmentRequestReport, WireError> {
        let CtlResponse::EnrollmentRequest(report) = self.check_enrollment(None, Some(expected)).await? else {
            return Err(internal("入网状态返回无效结果"));
        };
        if report.joined {
            let denied = || err(ErrorCode::Denied, "已保存的成员授权不匹配此网络或设备");
            let trust = self.trust.borrow();
            let roster = trust.roster.as_ref().ok_or_else(denied)?.verify(&expected).map_err(|_| denied())?;
            let enrollment = self.enrollment.borrow();
            let grant = enrollment.membership_grant.as_ref().ok_or_else(denied)?;
            if trust.root != Some(expected) || report.record.device_id != self.me()
                || roster.device(self.me()).is_none() {
                return Err(denied());
            }
            grant.verify(&expected, &self.me(), self.system.now(), Some(roster)).map_err(|_| denied())?;
        }
        Ok(report)
    }

    async fn check_enrollment(
        &self,
        request_id_override: Option<String>,
        staged_root: Option<PublicKey>,
    ) -> Result<CtlResponse, WireError> {
        let _request = self.enrollment_request_lock.lock().await;
        let outgoing = self
            .enrollment
            .borrow()
            .outgoing
            .clone()
            .ok_or_else(|| err(ErrorCode::NotFound, "本机当前没有进行中的入网申请"))?;
        if staged_root.is_some_and(|expected| outgoing.network_id != expected) {
            return Err(err(ErrorCode::Denied, "保存的申请与已核对的网络指纹不一致"));
        }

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
            self.transport.egress_timeout(REQUEST_TIMEOUT),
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
            Ok(Err(error)) if error.kind() == io::ErrorKind::NotFound => {
                let request = outgoing.signed_request.as_ref()
                    .ok_or_else(|| err(ErrorCode::Unreachable, error.to_string()))?;
                match tokio::time::timeout(
                    self.transport.egress_timeout(REQUEST_TIMEOUT),
                    self.transport.discovery_submit_request(&outgoing.provider_url, request),
                )
                .await
                {
                    Ok(Ok(_)) => None,
                    Ok(Err(e)) => return Err(err(ErrorCode::Unreachable, format!("重投入网申请失败：{e}"))),
                    Err(_) => return Err(err(ErrorCode::Unreachable, "重投入网申请超时")),
                }
            }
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
                if staged_root.is_none() {
                    if let Some(anchor) = roster.roster.anchor.as_deref() {
                        let _ = self.transport.use_relay(anchor).await;
                    }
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

                if staged_root.is_none() {
                    let _ = self.broadcast_roster(None).await;
                }

                Ok(CtlResponse::EnrollmentRequest(EnrollmentRequestReport {
                    record: updated,
                    joined: true,
                    roster_version: Some(roster.roster.version),
                    note: Some("管理员已批准，本机已自动验证授权并加入网络".into()),
                }))
            }
        }
    }

    pub(crate) async fn sync_enrollment_requests(
        &self,
        root: &SecretKey,
        network_id: PublicKey,
    ) -> Result<Option<String>, WireError> {
        let providers = self.enrollment.borrow().providers(self.system.now());
        let path = format!("/v1/networks/{}/requests", net_hex(network_id));
        let results = futures_util::future::join_all(providers.iter().enumerate().map(|(index, provider)| {
            let auth = self.sign_discovery_auth(root, network_id, "GET", &path);
            async move {
                let timeout = self.transport.egress_timeout(if index == 0 { REQUEST_TIMEOUT } else { Duration::from_secs(2) });
                tokio::time::timeout(timeout, self.transport.discovery_poll_requests(provider, network_id, &auth)).await
            }
        })).await;

        let now = self.system.now();
        let mut state = self.enrollment.borrow_mut();
        let mut sync_error = None;
        for (provider, result) in providers.iter().zip(results) {
            match result {
                Ok(Ok(incoming)) => {
                    for request in incoming {
                        if normalize_discovery_url(&request.request.provider_url) == *provider {
                            let _ = state.queue.submit(&request, &network_id, now);
                        }
                    }
                }
                Ok(Err(error)) => {
                    sync_error.get_or_insert_with(|| format!("无法拉取 {provider} 的审批队列：{error}"));
                }
                Err(_) => {
                    sync_error.get_or_insert_with(|| format!("拉取 {provider} 的审批队列超时"));
                }
            }
        }
        state.queue.expire_stale(now, self.me());
        state.save(&self.system)?;
        Ok(sync_error)
    }

    pub(crate) async fn enrollment_list(&self) -> Result<CtlResponse, WireError> {
        let root = self.admin_key()?;
        let roster = self.roster().ok_or_else(|| err(ErrorCode::InvalidState, "本机没有名册"))?;
        let sync_error = self.sync_enrollment_requests(&root, roster.root).await?;
        let state = self.enrollment.borrow();
        Ok(CtlResponse::EnrollmentList(EnrollmentListReport {
            records: state.queue.list(),
            audit: state.queue.audit.clone(),
            discovery_url: state.discovery_url.clone(),
            sync_error,
        }))
    }

    pub(crate) async fn enrollment_approve(
        &self,
        request_id_str: &str,
        override_name: Option<String>,
    ) -> Result<CtlResponse, WireError> {
        let write = self.roster_write.lock().await;
        let root = self.admin_key()?;
        let roster = self
            .roster()
            .ok_or_else(|| err(ErrorCode::InvalidState, "本机没有名册"))?;
        let req_id = RequestId::from_hex(request_id_str)
            .ok_or_else(|| err(ErrorCode::InvalidInput, "request_id 应为 32 位十六进制字符"))?;

        if !self.enrollment.borrow().queue.records.contains_key(&req_id) {
            self.sync_enrollment_requests(&root, roster.root).await?;
        }

        let (signed_roster, record) = self.approve_pending_enrollment(
            &EnrollmentTransaction { _write: &write, delegated_phone: None }, req_id, override_name, &root, &roster, self.system.now(),
        )?;
        drop(write);

        let delivery_error = self.send_enrollment_decision(req_id).await.err();
        let _ = self.broadcast_roster(Some(record.device_id)).await;
        Ok(CtlResponse::EnrollmentDecision(EnrollmentDecisionReport {
            record,
            roster_version: Some(signed_roster.roster.version),
            delivered: delivery_error.is_none(),
            delivery_error,
        }))
    }

    pub(crate) async fn enrollment_reject(
        &self,
        request_id_str: &str,
        reason: Option<String>,
    ) -> Result<CtlResponse, WireError> {
        let write = self.roster_write.lock().await;
        let root = self.admin_key()?;
        let req_id = RequestId::from_hex(request_id_str)
            .ok_or_else(|| err(ErrorCode::InvalidInput, "request_id 应为 32 位十六进制字符"))?;
        if !self.enrollment.borrow().queue.records.contains_key(&req_id) {
            self.sync_enrollment_requests(&root, root.public()).await?;
        }

        let record = self.reject_pending_enrollment(
            &EnrollmentTransaction { _write: &write, delegated_phone: None }, req_id, reason.unwrap_or_default(), &root, self.system.now(),
        )?;
        drop(write);

        let delivery_error = self.send_enrollment_decision(req_id).await.err();
        let delivered = delivery_error.is_none();

        Ok(CtlResponse::EnrollmentDecision(EnrollmentDecisionReport {
            record,
            roster_version: None,
            delivered,
            delivery_error,
        }))
    }

    // Authorization and queue consumption must be in the same roster transaction.
    fn approve_pending_enrollment(
        &self,
        transaction: &EnrollmentTransaction<'_>,
        req_id: RequestId,
        override_name: Option<String>,
        root: &SecretKey,
        roster: &nexus_core_proto::roster::Roster,
        now: Timestamp,
    ) -> Result<(nexus_core_proto::roster::SignedRoster, EnrollmentRecord), WireError> {
        let mut grant_id = [0u8; 16];
        self.system.random(&mut grant_id);
        let discovery_url = self.enrollment.borrow().provider_url();
        let (signed_roster, record) = {
            let mut state = self.enrollment.borrow_mut();
            let mut updated = state.clone();
            let (decision, signed_roster, record) = updated.queue.approve(
                req_id,
                override_name,
                self.me(),
                root,
                roster,
                self.addr_hints(),
                GrantId(grant_id),
                DEFAULT_GRANT_TTL_MS,
                now,
            ).map_err(map_enroll_err)?;
            transaction.audit(&mut updated.queue, req_id);
            updated.remember_decision(decision, &record, discovery_url);
            updated.save(&self.system)?;
            *state = updated;
            (signed_roster, record)
        };

        self.adopt_roster(&signed_roster)?;
        if !record.addr_hint.is_empty() {
            let _ = self.learn_hints(&vec![(record.device_id, record.addr_hint.clone())]);
        }
        Ok((signed_roster, record))
    }

    fn reject_pending_enrollment(
        &self,
        transaction: &EnrollmentTransaction<'_>,
        req_id: RequestId,
        reason: String,
        root: &SecretKey,
        now: Timestamp,
    ) -> Result<EnrollmentRecord, WireError> {
        let discovery_url = self.enrollment.borrow().provider_url();
        let mut state = self.enrollment.borrow_mut();
        let mut updated = state.clone();
        let (decision, record) = updated.queue.reject(
            req_id, reason, self.me(), root, &root.public(), now,
        ).map_err(map_enroll_err)?;
        transaction.audit(&mut updated.queue, req_id);
        updated.remember_decision(decision, &record, discovery_url);
        updated.save(&self.system)?;
        *state = updated;
        Ok(record)
    }

    pub(crate) async fn enrollment_approver_decide(
        &self,
        peer: NodeId,
        vote: &SignedEnrollmentApproverVote,
    ) -> Result<Response, WireError> {
        let write = self.roster_write.lock().await;
        let transaction = EnrollmentTransaction { _write: &write, delegated_phone: Some(peer) };
        let grant = self.active_approver(peer)?;
        let root = self.admin_key()?;
        let roster = self.roster().ok_or_else(|| err(ErrorCode::InvalidState, "本机没有名册"))?;
        let member = roster.device(peer).ok_or_else(|| err(ErrorCode::Denied, "审批设备不在当前名册"))?;
        let now = self.system.now();
        let request_id = vote.vote.request;
        let action = {
            let state = self.enrollment.borrow();
            let request = state.queue.records.get(&request_id).filter(|record| {
                record.network_id == roster.root && record.status == EnrollmentStatus::Pending
            });
            vote.verify(&EnrollmentApproverContext {
                network: roster.root, signer: self.me(), authenticated_member: peer,
                authenticated_member_added_at: member.added_at, active_grant: Some(&grant),
                pending_request: request.map(|r| (r.request_id, r.device_id, r.expires_at)),
                expected_sas: request.map(|r| r.challenge_sas.as_str()),
                now,
            }).map_err(|error| match error {
                EnrollmentApproverError::ConfirmationRequired => err(ErrorCode::Denied, "请输入来自申请设备的完整核对码"),
                _ => err(ErrorCode::Denied, "入网审批已失效或与当前申请不符"),
            })?
        };
        let (record, roster_version) = match action {
            EnrollmentApproverAction::ApproveOrdinaryMember => {
                let (signed, record) = self.approve_pending_enrollment(&transaction, request_id, None, &root, &roster, now)?;
                (record, Some(signed.roster.version))
            }
            EnrollmentApproverAction::Reject => (
                self.reject_pending_enrollment(&transaction, request_id, String::new(), &root, now)?, None,
            ),
        };
        drop(write);

        let delivered = self.send_enrollment_decision(request_id).await.is_ok();
        if roster_version.is_some() {
            let _ = self.broadcast_roster(Some(record.device_id)).await;
        }
        Ok(Response::EnrollmentApproverDecided { request_id, roster_version, delivered })
    }

    async fn send_enrollment_decision(&self, id: RequestId) -> Result<(), String> {
        let _delivery = self.enrollment_delivery_lock.lock().await;
        let delivery = self.enrollment.borrow().auxiliary.deliveries.get(&id).cloned()
            .ok_or_else(|| "未配置裁决投递的发现服务".to_string())?;
        let root = self.admin_key().map_err(|e| e.message)?;
        let network_id = root.public();
        let now = self.system.now();
        if delivery.decision.decision.network_id != network_id || now.0 >= delivery.expires_at.0 {
            return Err("裁决已过期或网络根密钥已改变".into());
        }
        if let EnrollmentDecisionKind::Approved { grant, roster, .. } = &delivery.decision.decision.kind {
            let _write = self.roster_write.lock().await;
            let current = self.roster().ok_or_else(|| "本机没有名册".to_string())?;
            // A restart can interrupt approval between persisting the signed decision and adopting its roster.
            if roster.roster.version == current.version.saturating_add(1) && current.root == network_id {
                self.adopt_roster(roster).map_err(|e| e.message)?;
            }
            let current = self.roster();
            grant.verify(&network_id, &grant.grant.device_id, now, current.as_ref())
                .map_err(|e| e.to_string())?;
        }
        let provider = self.enrollment.borrow().provider_url()
            .filter(|current| split_discovery_pin(current).0 == split_discovery_pin(&delivery.provider).0)
            .unwrap_or(delivery.provider);
        let path = format!("/v1/networks/{}/requests/{id}/decision", net_hex(network_id));
        let auth = self.sign_discovery_auth(&root, network_id, "POST", &path);
        let result = tokio::time::timeout(
            self.transport.egress_timeout(REQUEST_TIMEOUT),
            self.transport.discovery_deliver_decision(&provider, &delivery.decision, &auth),
        )
        .await
        .map_err(|_| "裁决投递至发现服务超时".to_string())
        .and_then(|result| result.map_err(|e| format!("裁决未能投递至发现服务：{e}")));
        // Refresh previously delivered decisions while the request is live. The provider's mailbox is volatile.
        let interval_ms = if result.is_ok() { 30_000 } else { 3_000 };
        let mut state = self.enrollment.borrow_mut();
        if let Some(pending) = state.auxiliary.deliveries.get_mut(&id) {
            pending.next_attempt_at = Timestamp(self.system.now().0.saturating_add(interval_ms));
            state.save(&self.system).map_err(|e| e.message)?;
        }
        result
    }

    pub(crate) async fn retry_enrollment_deliveries(&self) {
        loop {
            tokio::time::sleep(Duration::from_secs(3)).await;
            let now = self.system.now();
            let root = self.trust.borrow().root;
            let due = {
                let mut state = self.enrollment.borrow_mut();
                let previous_len = state.auxiliary.deliveries.len();
                state.auxiliary.deliveries.retain(|_, delivery| {
                    Some(delivery.decision.decision.network_id) == root && now.0 < delivery.expires_at.0
                });
                if state.auxiliary.deliveries.len() != previous_len {
                    let _ = state.save(&self.system);
                }
                state.auxiliary.deliveries.iter()
                    .filter(|(_, delivery)| now.0 >= delivery.next_attempt_at.0)
                    .map(|(id, _)| *id)
                    .collect::<Vec<_>>()
            };
            for id in due {
                let _ = self.send_enrollment_decision(id).await;
            }
        }
    }

    pub(crate) async fn enrollment_revoke(
        &self,
        device_name: &str,
        reason: Option<String>,
    ) -> Result<MembershipReport, WireError> {
        self.revoke_with_reason(device_name, reason).await
    }

    fn discovery_report(&self) -> DiscoveryConfigReport {
        let st = self.enrollment.borrow();
        DiscoveryConfigReport {
            discovery_url: st.discovery_url.clone(),
            pinned_ca_sha256: st.pinned_ca_sha256.clone().filter(|_| {
                st.discovery_url.as_deref().is_some_and(|url| url.starts_with("https://"))
            }),
            official_default_deployed: false,
            revision: st.record_revision,
            published: st.record_revision > 0,
            publish_error: None,
            peers_notified: 0,
            peers_unreachable: Vec::new(),
        }
    }

    pub(crate) fn discovery_status(&self) -> CtlResponse {
        CtlResponse::DiscoveryConfig(self.discovery_report())
    }

    pub(crate) async fn discovery_migrate(
        &self,
        new_url: &str,
        pinned_ca_sha256: Option<String>,
    ) -> Result<CtlResponse, WireError> {
        let _config = self.discovery_config_lock.lock().await;
        let root = self.admin_key()?;
        let roster = self
            .roster()
            .ok_or_else(|| err(ErrorCode::InvalidState, "本机没有名册，请先创建网络"))?;
        if !valid_discovery_url(new_url) {
            return Err(err(ErrorCode::InvalidInput, "发现服务地址不合法，应为 http:// 或 https:// 地址"));
        }
        let (base, embedded_pin) = split_discovery_pin(new_url.trim());
        let pin = pinned_ca_sha256.as_deref().or(embedded_pin).map(normalize_pin_sha256).transpose()?;
        let candidate = discovery_url_with_pin(base, pin.as_deref());
        if !valid_discovery_url(&candidate) {
            return Err(err(ErrorCode::InvalidInput, "证书指纹需要 HTTPS 发现服务"));
        }

        let mut report = match self.publish_network_record(&root, &roster, &candidate).await {
            Ok(revision) => {
                self.record_discovery_publication(&candidate, revision)?;
                self.discovery_report()
            }
            Err(error) => {
                let mut current = self.discovery_report();
                current.published = false;
                current.publish_error = Some(error);
                current
            }
        };

        // Report reachability via roster distribution only after a successful migration.
        if report.published {
            (report.peers_notified, report.peers_unreachable) = self.broadcast_roster(None).await;
        }
        Ok(CtlResponse::DiscoveryConfig(report))
    }
}
