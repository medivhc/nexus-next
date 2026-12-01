//! R122/R123: Persistent private enrollment on the existing network identity and roster.

use super::{
    err, hex_encode, internal, load, load_or_create_device_key, save, AddrHints, Device,
    DeviceRole, JoinCode, Node, Outcome, SecretKey, SignedRoster, Timestamp, WireError,
    KEY_ROOT_PUB, KEY_ROSTER, REQUEST_TIMEOUT,
};
use nexus_core_proto::authz::{AuditEvent, DenyReason, PrincipalRef};
use nexus_core_proto::enrollment::{
    open_decision, seal_decision, Application, Binding, Decision, Invite, SignedApplication,
    SignedInvite, MAX_INVITE_TTL_MS, REQUEST_TTL_MS,
};
use nexus_core_proto::joincode::{base32_decode, base32_encode};
use nexus_fabric::enrollment::{EnrollmentError, EnrollmentOperation, EnrollmentReply};
use nexus_fabric::Transport;
use nexus_sys::System;
use nexus_wire::enrollment::{
    EnrollmentCommand, EnrollmentReport, EnrollmentRequest, EnrollmentState, ProviderSource,
};
use nexus_wire::ErrorCode;
use serde::{Deserialize, Serialize};
use std::cell::RefCell;
use std::io;
use std::time::Duration;
use tokio::sync::{Mutex, Notify};

const KEY_ENROLLMENT: &str = "enrollment-v1";
const MAX_INVITATIONS: usize = 16;
const MAX_LOCAL_REQUESTS: usize = 128;
const MAX_NAME_BYTES: usize = 64;
const MAX_PROVIDER_BYTES: usize = 512;
const MAX_PROVIDER_BODY: usize = 512 * 1024;

#[derive(Clone, Default, Serialize, Deserialize)]
struct LocalStore {
    provider: Option<String>,
    invitations: Vec<LocalInvite>,
    requests: Vec<LocalRequest>,
    client: Option<ClientRequest>,
}

#[derive(Clone, Serialize, Deserialize)]
struct LocalInvite {
    invite: Invite,
    admin_token: String,
    created: bool,
}

#[derive(Clone, Serialize, Deserialize)]
struct LocalRequest {
    application: Application,
    name: String,
    provider: String,
    original_body: String,
    decision: Option<LocalDecision>,
}

#[derive(Clone, Serialize, Deserialize)]
struct LocalDecision {
    approved_roster: Option<SignedRoster>,
    body: String,
    delivered: bool,
    audited: bool,
}

#[derive(Clone, Serialize, Deserialize)]
struct ClientRequest {
    invite: Invite,
    application: Application,
    name: String,
    body: String,
    submitted: bool,
    outcome: Option<String>,
    state: EnrollmentState,
}

#[derive(Serialize, Deserialize)]
struct MemberGrant {
    roster: SignedRoster,
    addrs: AddrHints,
}

pub(crate) struct EnrollmentLocal {
    store: RefCell<LocalStore>,
    write: Mutex<()>,
    wake: Notify,
    official: Option<String>,
}

impl EnrollmentLocal {
    pub(crate) fn load<S: System>(system: &S) -> io::Result<Self> {
        let store = load(system, KEY_ENROLLMENT)?.unwrap_or_default();
        let official = std::env::var("NEXUS_OFFICIAL_DISCOVERY_URL")
            .ok()
            .and_then(|url| provider_url(&url).ok());
        Ok(Self {
            store: RefCell::new(store),
            write: Mutex::new(()),
            wake: Notify::new(),
            official,
        })
    }

    pub(crate) fn has_pending_application(&self, now: Timestamp) -> bool {
        self.store
            .borrow()
            .client
            .as_ref()
            .is_some_and(|c| c.state == EnrollmentState::Pending && c.application.expires_at > now)
    }

    fn provider(&self) -> (Option<String>, ProviderSource) {
        if let Some(url) = self.store.borrow().provider.clone() {
            (Some(url), ProviderSource::Custom)
        } else if let Some(url) = self.official.clone() {
            (Some(url), ProviderSource::Official)
        } else {
            (None, ProviderSource::Unconfigured)
        }
    }
}

fn provider_url(value: &str) -> Result<String, WireError> {
    let value = value.trim().trim_end_matches('/');
    let denied = || {
        err(
            ErrorCode::InvalidInput,
            "发现服务需使用 HTTPS 或本机 HTTP，不得包含用户信息、查询参数或片段",
        )
    };
    if value.is_empty()
        || value.len() > MAX_PROVIDER_BYTES
        || value
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
        || value.contains(['?', '#', '\\'])
    {
        return Err(denied());
    }
    let (scheme, rest) = value.split_once("://").ok_or_else(denied)?;
    let authority = rest
        .split('/')
        .next()
        .filter(|s| !s.is_empty() && !s.contains(['@', '%']))
        .ok_or_else(denied)?;
    let (host, port) = if let Some(bracketed) = authority.strip_prefix('[') {
        let (host, suffix) = bracketed.split_once(']').ok_or_else(denied)?;
        if host.parse::<std::net::Ipv6Addr>().is_err() {
            return Err(denied());
        }
        let port = if suffix.is_empty() {
            None
        } else {
            Some(suffix.strip_prefix(':').ok_or_else(denied)?)
        };
        (host, port)
    } else {
        let (host, port) = authority
            .split_once(':')
            .map_or((authority, None), |(host, port)| (host, Some(port)));
        if host.is_empty()
            || !host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
        {
            return Err(denied());
        }
        (host, port)
    };
    if port.is_some_and(|port| port.parse::<u16>().ok().is_none_or(|p| p == 0)) {
        return Err(denied());
    }
    match scheme {
        "https" => Ok(value.into()),
        "http"
            if host
                .parse::<std::net::IpAddr>()
                .is_ok_and(|ip| ip.is_loopback()) =>
        {
            Ok(value.into())
        }
        _ => Err(denied()),
    }
}

fn provider_error(error: EnrollmentError) -> WireError {
    let (code, message) = match error {
        EnrollmentError::Invalid => (ErrorCode::InvalidInput, "发现服务不接受这条请求"),
        EnrollmentError::Unauthorized => (ErrorCode::Denied, "发现服务不接受当次访问凭据"),
        EnrollmentError::NotFound => (ErrorCode::NotFound, "发现服务找不到本次邀请或申请"),
        EnrollmentError::Full => (ErrorCode::InvalidState, "发现服务的申请队列已满"),
        EnrollmentError::Expired => (ErrorCode::InvalidState, "发现服务的邀请或申请已过期"),
        EnrollmentError::Conflict => (ErrorCode::InvalidState, "发现服务返回了冲突状态"),
        EnrollmentError::Unavailable => (ErrorCode::Unreachable, "暂时连不上发现服务，请重试"),
        EnrollmentError::Unsupported => (ErrorCode::InvalidState, "本节点不支持此发现服务"),
    };
    err(code, message)
}

fn report(
    application: &Application,
    name: &str,
    provider: &str,
    state: EnrollmentState,
) -> EnrollmentRequest {
    EnrollmentRequest {
        id: application.binding.id.clone(),
        name: name.into(),
        platform: application.platform.clone(),
        fingerprint: application.node.to_string(),
        verification: application.verification(),
        provider: provider.into(),
        created_at: application.created_at,
        expires_at: application.expires_at,
        state,
    }
}

fn decode_body(body: &str) -> Option<Vec<u8>> {
    if body.len() > MAX_PROVIDER_BODY {
        return None;
    }
    base32_decode(body)
}

fn join_code(application: &Application) -> Option<JoinCode> {
    let code = JoinCode::from_bytes(&application.join_code)?;
    (code.node_id == application.node
        && code.nonce == application.nonce
        && code.name.len() <= MAX_NAME_BYTES
        && super::valid_segment(&code.name))
    .then_some(code)
}

impl<T: Transport, S: System> Node<T, S> {
    fn enrollment_commit(&self, state: LocalStore) -> Result<(), WireError> {
        save(&self.system, KEY_ENROLLMENT, &state).map_err(internal)?;
        self.enrollment.store.replace(state);
        self.enrollment.wake.notify_one();
        Ok(())
    }

    fn enrollment_admin(&self) -> Result<SecretKey, WireError> {
        let denied = || err(ErrorCode::Denied, "当前名册未授权本机管理设备加入");
        let key = self.admin_key().map_err(|_| denied())?;
        let roster = self.roster().ok_or_else(denied)?;
        if roster.root != key.public()
            || !roster
                .device(self.me())
                .is_some_and(|d| d.role == DeviceRole::Admin)
        {
            return Err(err(ErrorCode::Denied, "当前名册未授权本机管理设备加入"));
        }
        Ok(key)
    }

    fn enrollment_random<const N: usize>(&self) -> [u8; N] {
        let mut bytes = [0; N];
        self.system.random(&mut bytes);
        bytes
    }

    async fn enrollment_exchange(
        &self,
        provider: &str,
        operation: EnrollmentOperation,
    ) -> Result<EnrollmentReply, WireError> {
        tokio::time::timeout(
            REQUEST_TIMEOUT,
            self.transport.enrollment_exchange(provider, operation),
        )
        .await
        .map_err(|_| err(ErrorCode::Unreachable, "连接发现服务超时"))?
        .map_err(provider_error)
    }

    pub(crate) async fn ctl_enrollment(
        &self,
        command: EnrollmentCommand,
    ) -> Result<EnrollmentReport, WireError> {
        let _guard = self.enrollment.write.lock().await;
        match command {
            EnrollmentCommand::Provider => Ok(self.enrollment_provider_report()),
            EnrollmentCommand::Configure { provider } => {
                self.enrollment_admin()?;
                let provider = provider.as_deref().map(provider_url).transpose()?;
                let mut state = self.enrollment.store.borrow().clone();
                state.provider = provider;
                self.enrollment_commit(state)?;
                Ok(self.enrollment_provider_report())
            }
            EnrollmentCommand::Invite { provider, ttl_ms } => {
                self.enrollment_invite(provider.as_deref(), ttl_ms).await
            }
            EnrollmentCommand::Request {
                invitation,
                name,
                platform,
            } => self.enrollment_apply(&invitation, name, platform).await,
            EnrollmentCommand::Status => self.enrollment_status().await,
            EnrollmentCommand::List => self.enrollment_list().await,
            EnrollmentCommand::Decide { id, approve } => self.enrollment_decide(&id, approve).await,
            EnrollmentCommand::Revoke { name } => {
                self.enrollment_admin()?;
                let revoked = self.revoke(&name).await?;
                self.enrollment_audit(
                    "device.enrollment.revoke",
                    &revoked.node_id.to_string(),
                    Outcome::Allow,
                );
                Ok(EnrollmentReport::Revoked { name: revoked.name })
            }
        }
    }

    fn enrollment_provider_report(&self) -> EnrollmentReport {
        let (url, source) = self.enrollment.provider();
        EnrollmentReport::Provider { url, source }
    }

    async fn enrollment_invite(
        &self,
        provider: Option<&str>,
        ttl_ms: u64,
    ) -> Result<EnrollmentReport, WireError> {
        let root = self.enrollment_admin()?;
        if ttl_ms == 0 || ttl_ms > MAX_INVITE_TTL_MS {
            return Err(err(
                ErrorCode::InvalidInput,
                "邀请有效期须大于零且不超过 24 小时",
            ));
        }
        let provider = match provider {
            Some(url) => provider_url(url)?,
            None => self.enrollment.provider().0.ok_or_else(|| {
                err(
                    ErrorCode::InvalidState,
                    "没有已配置的默认发现服务，请设置自建地址或传入 --provider",
                )
            })?,
        };
        let now = self.system.now();
        let mut state = self.enrollment.store.borrow().clone();
        state
            .invitations
            .retain(|i| i.invite.expires_at > now && i.invite.root == root.public());
        let candidate = state
            .invitations
            .iter()
            .find(|i| !i.created && i.invite.provider == provider)
            .cloned();
        let local = if let Some(local) = candidate {
            local
        } else {
            if state.invitations.len() >= MAX_INVITATIONS {
                return Err(err(
                    ErrorCode::InvalidState,
                    "有效邀请数量已达上限，请等待已有邀请过期",
                ));
            }
            let local = LocalInvite {
                invite: Invite {
                    root: root.public(),
                    provider: provider.clone(),
                    mailbox: hex_encode(&self.enrollment_random::<32>()),
                    client_token: hex_encode(&self.enrollment_random::<32>()),
                    private_channel: self.enrollment_random(),
                    expires_at: Timestamp(now.0.saturating_add(ttl_ms)),
                },
                admin_token: hex_encode(&self.enrollment_random::<32>()),
                created: false,
            };
            state.invitations.push(local.clone());
            self.enrollment_commit(state.clone())?;
            local
        };
        self.enrollment_create_mailbox(&local).await?;
        if self.enrollment_admin()?.public() != local.invite.root {
            return Err(err(ErrorCode::Denied, "网络管理密钥已变更，请重新创建邀请"));
        }
        if let Some(saved) = state
            .invitations
            .iter_mut()
            .find(|i| i.invite.mailbox == local.invite.mailbox)
        {
            saved.created = true;
        }
        self.enrollment_commit(state)?;
        let expires_at = local.invite.expires_at;
        Ok(EnrollmentReport::Invitation {
            invitation: local.invite.sign(&root).encode(),
            provider,
            expires_at,
        })
    }

    async fn enrollment_apply(
        &self,
        invitation: &str,
        name: Option<String>,
        platform: String,
    ) -> Result<EnrollmentReport, WireError> {
        let now = self.system.now();
        if self.trust.borrow().root.is_some() {
            return Err(err(ErrorCode::InvalidState, "本机已经属于一个网络"));
        }
        let invite = SignedInvite::parse(invitation, now)
            .ok_or_else(|| err(ErrorCode::InvalidInput, "邀请不合法、签名无效或已经过期"))?
            .invite;
        if provider_url(&invite.provider)? != invite.provider {
            return Err(err(ErrorCode::InvalidInput, "邀请中的发现服务地址不规范"));
        }
        let previous = self.enrollment.store.borrow().client.clone();
        if let Some(current) = previous
            .filter(|c| c.state == EnrollmentState::Pending && c.application.expires_at > now)
        {
            if current.invite != invite
                || name.as_deref().is_some_and(|n| n != current.name)
                || current.application.platform != platform
            {
                return Err(err(ErrorCode::InvalidState, "本机已有未结束的加入申请"));
            }
            let current = self.enrollment_submit(current).await?;
            return Ok(EnrollmentReport::Request(report(
                &current.application,
                &current.name,
                &current.invite.provider,
                current.state,
            )));
        }

        let name = name.unwrap_or_else(|| self.configured_name.clone());
        if name.len() > MAX_NAME_BYTES
            || !super::valid_segment(&name)
            || platform.is_empty()
            || platform.len() > 32
            || !platform
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(err(ErrorCode::InvalidInput, "设备名或平台不合法"));
        }
        let device = load_or_create_device_key(&self.system).map_err(internal)?;
        if device.public() != self.me().public_key() {
            return Err(err(ErrorCode::InvalidState, "本机签名密钥与传输身份不一致"));
        }
        let nonce = self.enrollment_random();
        let code = JoinCode {
            node_id: self.me(),
            nonce,
            name: name.clone(),
            addr: self.transport.local_hint(),
        };
        let application = Application {
            binding: Binding {
                root: invite.root,
                mailbox: invite.mailbox.clone(),
                id: hex_encode(&self.enrollment_random::<16>()),
                watch_token: hex_encode(&self.enrollment_random::<32>()),
            },
            node: self.me(),
            nonce,
            platform,
            join_code: code.to_bytes(),
            created_at: now,
            expires_at: Timestamp(
                now.0
                    .saturating_add(REQUEST_TTL_MS)
                    .min(invite.expires_at.0),
            ),
        };
        let ephemeral = SecretKey::from_seed(self.enrollment_random());
        let sealed = application
            .clone()
            .sign(&device)
            .seal(&invite, &ephemeral, self.enrollment_random())
            .ok_or_else(|| err(ErrorCode::InvalidInput, "无法加密此网络的申请"))?;
        if application.join_code.len() > 32 * 1024 || sealed.len() > MAX_PROVIDER_BODY / 2 {
            return Err(err(ErrorCode::InvalidInput, "设备地址提示过长"));
        }
        let client = ClientRequest {
            invite,
            application,
            name,
            body: base32_encode(&sealed),
            submitted: false,
            outcome: None,
            state: EnrollmentState::Pending,
        };
        self.enrollment_save_client(client.clone())?;
        // Admission via this invitation is root-pinned. A legacy code must not admit the
        // same device to a different network while this state is active.
        self.pending_join.replace(None);
        let client = self.enrollment_submit(client).await?;
        Ok(EnrollmentReport::Request(report(
            &client.application,
            &client.name,
            &client.invite.provider,
            client.state,
        )))
    }

    fn enrollment_save_client(&self, client: ClientRequest) -> Result<(), WireError> {
        let mut state = self.enrollment.store.borrow().clone();
        state.client = Some(client);
        self.enrollment_commit(state)
    }

    async fn enrollment_submit(
        &self,
        mut client: ClientRequest,
    ) -> Result<ClientRequest, WireError> {
        if client.submitted {
            return Ok(client);
        }
        let application = &client.application;
        let response = self
            .enrollment_exchange(
                &client.invite.provider,
                EnrollmentOperation::Submit {
                    mailbox: application.binding.mailbox.clone(),
                    client_token: client.invite.client_token.clone(),
                    id: application.binding.id.clone(),
                    watch_token: application.binding.watch_token.clone(),
                    expires_at: application.expires_at.0,
                    body: client.body.clone(),
                },
            )
            .await?;
        if !matches!(response, EnrollmentReply::Submitted) {
            return Err(err(ErrorCode::InvalidState, "发现服务没有确认申请"));
        }
        client.submitted = true;
        self.enrollment_save_client(client.clone())?;
        Ok(client)
    }
}

impl<T: Transport, S: System> Node<T, S> {
    async fn enrollment_status(&self) -> Result<EnrollmentReport, WireError> {
        // Keep showing the cached request during a network interruption. A transport
        // failure is never treated as a decision.
        let provider_unavailable = match self.enrollment_poll().await {
            Ok(()) => false,
            Err(e) if matches!(e.code, ErrorCode::Unreachable | ErrorCode::NotFound) => true,
            Err(e) => return Err(e),
        };
        let joined = self.roster().is_some_and(|r| r.device(self.me()).is_some());
        let can_manage = self.enrollment_admin().is_ok();
        let request = self
            .enrollment
            .store
            .borrow()
            .client
            .as_ref()
            .map(|client| {
                let state = if client.state == EnrollmentState::Approved
                    && !joined
                    && self.trust.borrow().root.is_some()
                {
                    EnrollmentState::Revoked
                } else {
                    client.state
                };
                report(
                    &client.application,
                    &client.name,
                    &client.invite.provider,
                    state,
                )
            });
        Ok(EnrollmentReport::Status {
            joined,
            can_manage,
            provider_unavailable,
            request,
        })
    }

    async fn enrollment_poll(&self) -> Result<(), WireError> {
        let cached = self.enrollment.store.borrow().client.clone();
        let Some(mut client) = cached.filter(|c| c.state == EnrollmentState::Pending) else {
            return Ok(());
        };
        let trusted = self.trust.borrow().root;
        if trusted == Some(client.invite.root)
            && self.roster().is_some_and(|r| r.device(self.me()).is_some())
        {
            client.state = EnrollmentState::Approved;
            client.body.clear();
            client.outcome = None;
            return self.enrollment_save_client(client);
        }
        if client.application.expires_at <= self.system.now() {
            client.state = EnrollmentState::Expired;
            client.body.clear();
            client.outcome = None;
            return self.enrollment_save_client(client);
        }
        if trusted.is_some_and(|root| root != client.invite.root) {
            return Err(err(ErrorCode::Denied, "当前网络和申请邀请不是同一网络"));
        }

        if client.outcome.is_none() {
            client = self.enrollment_submit(client).await?;
            let binding = &client.application.binding;
            let result = self
                .enrollment_exchange(
                    &client.invite.provider,
                    EnrollmentOperation::Outcome {
                        mailbox: binding.mailbox.clone(),
                        id: binding.id.clone(),
                        watch_token: binding.watch_token.clone(),
                    },
                )
                .await;
            let body = match result {
                Ok(EnrollmentReply::Outcome { body: Some(body) }) => body,
                Ok(EnrollmentReply::Outcome { body: None }) => return Ok(()),
                Ok(_) => return Err(err(ErrorCode::InvalidState, "发现服务未返回申请结果")),
                Err(e) if e.code == ErrorCode::NotFound => {
                    // A provider can lose volatile records. Re-submit the exact same
                    // proof under the same ID after the owner restores the mailbox.
                    client.submitted = false;
                    self.enrollment_save_client(client)?;
                    return Err(e);
                }
                Err(e) => return Err(e),
            };
            let decision = self.enrollment_open_outcome(&client, &body)?;
            self.enrollment_check_grant(&client, &decision)?;
            client.outcome = Some(body);
            self.enrollment_save_client(client.clone())?;
        }

        let sealed = client
            .outcome
            .as_deref()
            .expect("an authenticated outcome has been saved");
        let decision = self.enrollment_open_outcome(&client, sealed)?;
        match self.enrollment_check_grant(&client, &decision)? {
            Some(grant) => {
                let _roster_write = self.roster_write.lock().await;
                let root = client.invite.root;
                let known_root = self.trust.borrow().root;
                if known_root.is_some_and(|previous| previous != root) {
                    return Err(err(ErrorCode::Denied, "当前网络与此批准不一致"));
                }
                if client.application.expires_at <= self.system.now() {
                    return Err(err(ErrorCode::InvalidState, "加入申请已过期"));
                }
                if known_root.is_some() && self.roster().is_some() {
                    // Another membership update has already been processed. In
                    // particular, do not reinstall enrollment after revocation.
                    return Err(err(ErrorCode::Denied, "本机已有名册，不能应用历史加入批准"));
                }
                // The authenticated outcome is already durable. Save the signed
                // roster first and pin its root last, so a partial write cannot
                // leave this device with a network root but without its roster.
                self.learn_hints(&grant.addrs).map_err(internal)?;
                save(&self.system, KEY_ROSTER, &grant.roster).map_err(internal)?;
                save(&self.system, KEY_ROOT_PUB, &root).map_err(internal)?;
                {
                    let mut trust = self.trust.borrow_mut();
                    trust.root = Some(root);
                    trust.roster = Some(grant.roster);
                }
                self.roster_epoch.send_modify(|epoch| *epoch += 1);
                self.pending_join.replace(None);
                self.enrollment_push_roster();
                client.state = EnrollmentState::Approved;
            }
            None => client.state = EnrollmentState::Rejected,
        }
        client.outcome = None;
        client.body.clear();
        self.enrollment_save_client(client)
    }

    fn enrollment_open_outcome(
        &self,
        client: &ClientRequest,
        body: &str,
    ) -> Result<Decision, WireError> {
        let invalid = || err(ErrorCode::Denied, "申请结果的签名、网络或设备绑定不正确");
        let body = decode_body(body).ok_or_else(invalid)?;
        let key = load_or_create_device_key(&self.system).map_err(internal)?;
        open_decision(
            &client.invite,
            &client.application,
            &key,
            &body,
            self.system.now(),
        )
        .ok_or_else(invalid)
    }

    fn enrollment_check_grant(
        &self,
        client: &ClientRequest,
        decision: &Decision,
    ) -> Result<Option<MemberGrant>, WireError> {
        let Decision::Approved(bytes) = decision else {
            return Ok(None);
        };
        let invalid = || err(ErrorCode::Denied, "批准结果缺少本机对应的有效网络名册");
        let (grant, tail) =
            postcard::take_from_bytes::<MemberGrant>(bytes).map_err(|_| invalid())?;
        let roster = grant
            .roster
            .verify(&client.invite.root)
            .map_err(|_| invalid())?;
        if !tail.is_empty()
            || !roster
                .device(self.me())
                .is_some_and(|d| d.role == DeviceRole::Member)
            || grant.addrs.len() > roster.devices.len()
            || grant
                .addrs
                .iter()
                .any(|(id, _)| roster.device(*id).is_none())
        {
            return Err(invalid());
        }
        Ok(Some(grant))
    }

    fn enrollment_push_roster(&self) {
        if let Some(roster) = self.roster() {
            for peer in roster.devices.iter().filter(|d| d.node_id != self.me()) {
                let _ = self.push_tx.send(peer.node_id);
            }
        }
    }

    async fn enrollment_create_mailbox(&self, local: &LocalInvite) -> Result<(), WireError> {
        match self
            .enrollment_exchange(
                &local.invite.provider,
                EnrollmentOperation::Create {
                    mailbox: local.invite.mailbox.clone(),
                    admin_token: local.admin_token.clone(),
                    client_token: local.invite.client_token.clone(),
                    expires_at: local.invite.expires_at.0,
                },
            )
            .await?
        {
            EnrollmentReply::Created => Ok(()),
            _ => Err(err(ErrorCode::InvalidState, "发现服务没有确认邀请")),
        }
    }

    async fn enrollment_refresh(&self, root: &SecretKey) -> Result<(), WireError> {
        use nexus_fabric::enrollment::MAX_PENDING;
        let now = self.system.now();
        let active: Vec<_> = self
            .enrollment
            .store
            .borrow()
            .invitations
            .iter()
            .filter(|i| i.created && i.invite.root == root.public() && i.invite.expires_at > now)
            .cloned()
            .collect();
        let fetched = futures_util::future::join_all(active.iter().map(|local| async move {
            let result = self
                .enrollment_exchange(
                    &local.invite.provider,
                    EnrollmentOperation::Pending {
                        mailbox: local.invite.mailbox.clone(),
                        admin_token: local.admin_token.clone(),
                    },
                )
                .await;
            let result = match result {
                Err(e) if e.code == ErrorCode::NotFound => self
                    .enrollment_create_mailbox(local)
                    .await
                    .map(|()| EnrollmentReply::Pending {
                        requests: Vec::new(),
                    }),
                other => other,
            };
            (local, result)
        }))
        .await;
        if self.enrollment_admin()?.public() != root.public() {
            return Err(err(ErrorCode::Denied, "网络管理密钥已变更"));
        }
        let mut state = self.enrollment.store.borrow().clone();
        let mut changed = false;
        let mut failed = None;
        let mut refreshed = false;
        for (local, result) in fetched {
            let requests = match result {
                Ok(EnrollmentReply::Pending { requests }) => requests,
                Ok(_) => {
                    failed = Some(err(ErrorCode::InvalidState, "发现服务未返回申请列表"));
                    continue;
                }
                Err(e) => {
                    failed = Some(e);
                    continue;
                }
            };
            refreshed = true;
            for remote in requests.into_iter().take(MAX_PENDING) {
                if let Some(previous) = state
                    .requests
                    .iter_mut()
                    .find(|r| r.application.binding.id == remote.id)
                {
                    // The provider may have lost an acknowledged outcome. A replay
                    // of the exact cached proof requests retransmission, never a
                    // new vote or a new membership update.
                    if previous.application.binding.mailbox == local.invite.mailbox
                        && previous.application.expires_at.0 == remote.expires_at
                        && previous.application.expires_at > self.system.now()
                        && previous.original_body == remote.body
                        && self.enrollment_request_view(previous).state != EnrollmentState::Revoked
                    {
                        if let Some(decision) = previous.decision.as_mut().filter(|d| d.delivered) {
                            decision.delivered = false;
                            changed = true;
                        }
                    }
                    continue;
                }
                let Some(body) = decode_body(&remote.body) else {
                    continue;
                };
                let Some(proof) = SignedApplication::open(
                    &local.invite,
                    &remote.id,
                    root,
                    &body,
                    self.system.now(),
                ) else {
                    continue;
                };
                let application = proof.application;
                if application.expires_at.0 != remote.expires_at {
                    continue;
                }
                let Some(code) = join_code(&application) else {
                    continue;
                };
                if state.requests.len() >= MAX_LOCAL_REQUESTS {
                    if let Some(index) = state
                        .requests
                        .iter()
                        .position(|r| r.application.expires_at <= self.system.now())
                    {
                        state.requests.remove(index);
                    } else {
                        break;
                    }
                }
                state.requests.push(LocalRequest {
                    application,
                    name: code.name,
                    provider: local.invite.provider.clone(),
                    original_body: remote.body,
                    decision: None,
                });
                changed = true;
            }
        }
        if changed {
            self.enrollment_commit(state)?;
        }
        if let Some(e) = failed.filter(|_| !refreshed) {
            return Err(e);
        }
        Ok(())
    }

    fn enrollment_request_view(&self, request: &LocalRequest) -> EnrollmentRequest {
        let state = match &request.decision {
            Some(decision) => match &decision.approved_roster {
                None => EnrollmentState::Rejected,
                Some(signed) => {
                    let member = signed.roster.device(request.application.node);
                    let roster = self.roster();
                    if roster
                        .as_ref()
                        .is_some_and(|r| r.device(request.application.node) == member)
                    {
                        EnrollmentState::Approved
                    } else if roster.is_some_and(|r| r.version >= signed.roster.version) {
                        EnrollmentState::Revoked
                    } else {
                        EnrollmentState::Pending
                    }
                }
            },
            None if request.application.expires_at <= self.system.now() => EnrollmentState::Expired,
            None => EnrollmentState::Pending,
        };
        report(
            &request.application,
            &request.name,
            &request.provider,
            state,
        )
    }

    async fn enrollment_list(&self) -> Result<EnrollmentReport, WireError> {
        let root = self.enrollment_admin()?;
        if let Err(e) = self.enrollment_refresh(&root).await {
            if self.enrollment.store.borrow().requests.is_empty() {
                return Err(e);
            }
        }
        let store = self.enrollment.store.borrow();
        let mut requests: Vec<_> = store
            .requests
            .iter()
            .map(|r| self.enrollment_request_view(r))
            .collect();
        requests.sort_by(|a, b| {
            b.created_at
                .cmp(&a.created_at)
                .then_with(|| a.id.cmp(&b.id))
        });
        Ok(EnrollmentReport::Requests { requests })
    }

    async fn enrollment_decide(
        &self,
        id: &str,
        approve: bool,
    ) -> Result<EnrollmentReport, WireError> {
        let root = self.enrollment_admin()?;
        if !self
            .enrollment
            .store
            .borrow()
            .requests
            .iter()
            .any(|r| r.application.binding.id == id)
        {
            self.enrollment_refresh(&root).await?;
        }
        let _write = self.roster_write.lock().await;
        let mut state = self.enrollment.store.borrow().clone();
        let index = state
            .requests
            .iter()
            .position(|r| r.application.binding.id == id)
            .ok_or_else(|| err(ErrorCode::NotFound, "找不到此设备申请"))?;
        let request = &state.requests[index];
        let externalize =
            |local: &LocalRequest| EnrollmentReport::Request(self.enrollment_request_view(local));
        if let Some(decision) = &request.decision {
            if decision.approved_roster.is_some() != approve {
                return Err(err(
                    ErrorCode::InvalidState,
                    "此申请已裁决，不能改成相反决定",
                ));
            }
            if decision.delivered || request.application.expires_at <= self.system.now() {
                return Ok(externalize(request));
            }
        }
        let local = state
            .invitations
            .iter()
            .find(|i| i.invite.mailbox == request.application.binding.mailbox)
            .cloned()
            .ok_or_else(|| err(ErrorCode::InvalidState, "设备申请所用的邀请已过期或不可用"))?;
        let now = self.system.now();
        if request.application.expires_at <= now || local.invite.expires_at <= now {
            return Err(err(ErrorCode::InvalidState, "设备申请已经过期"));
        }
        if self.enrollment_admin()?.public() != local.invite.root
            || root.public() != local.invite.root
        {
            return Err(err(
                ErrorCode::Denied,
                "邀请属于旧的网络管理密钥，请创建新邀请",
            ));
        }
        if request.decision.is_none() {
            let join = join_code(&request.application)
                .ok_or_else(|| err(ErrorCode::Denied, "设备的加入身份不正确"))?;
            let (decision, approved_roster) = if approve {
                let mut roster = self
                    .roster()
                    .ok_or_else(|| err(ErrorCode::InvalidState, "本机没有名册"))?;
                if let Some(existing) = roster.device(join.node_id) {
                    if existing.role != DeviceRole::Member || existing.name != join.name {
                        return Err(err(ErrorCode::InvalidState, "此设备的现有身份与申请不一致"));
                    }
                } else {
                    if roster.device_by_name(&join.name).is_some() {
                        return Err(err(
                            ErrorCode::InvalidState,
                            "设备名已被占用，请让申请者换一个名字",
                        ));
                    }
                    roster.version = roster
                        .version
                        .checked_add(1)
                        .ok_or_else(|| internal("名册版本溢出"))?;
                    roster.devices.push(Device {
                        node_id: join.node_id,
                        name: join.name.clone(),
                        role: DeviceRole::Member,
                        added_at: now,
                    });
                }
                roster
                    .validate()
                    .map_err(|e| err(ErrorCode::InvalidInput, e.to_string()))?;
                let mut addrs = self.addr_hints();
                addrs.retain(|(id, _)| roster.device(*id).is_some());
                let roster = roster.sign(&root);
                let payload = postcard::to_allocvec(&MemberGrant {
                    roster: roster.clone(),
                    addrs,
                })
                .map_err(internal)?;
                (Decision::Approved(payload), Some(roster))
            } else {
                (Decision::Rejected, None)
            };
            let sealed = seal_decision(
                &local.invite,
                &request.application,
                &root,
                self.enrollment_random(),
                decision,
            )
            .ok_or_else(|| err(ErrorCode::InvalidState, "设备批准结果无法加密或名册过大"))?;
            state.requests[index].decision = Some(LocalDecision {
                approved_roster,
                body: base32_encode(&sealed),
                delivered: false,
                audited: false,
            });
            // Persist the decision intent before writing or sending an authorized roster.
            self.enrollment_commit(state.clone())?;
        }
        self.enrollment_publish_decision(index, local, state).await
    }

    async fn enrollment_publish_decision(
        &self,
        index: usize,
        local: LocalInvite,
        mut state: LocalStore,
    ) -> Result<EnrollmentReport, WireError> {
        let request = &state.requests[index];
        let decision = request.decision.as_ref().expect("decision staged");
        let application = &request.application;
        if let Some(signed) = &decision.approved_roster {
            let current = self
                .roster()
                .ok_or_else(|| err(ErrorCode::InvalidState, "本机没有名册"))?;
            if signed.roster.version == current.version.saturating_add(1) {
                if current.device(application.node).is_some() {
                    return Err(err(
                        ErrorCode::InvalidState,
                        "名册在批准前已更新，请重新申请",
                    ));
                }
                let join = join_code(application)
                    .ok_or_else(|| err(ErrorCode::Denied, "设备的加入身份不正确"))?;
                self.learn_hints(&vec![(join.node_id, join.addr)])
                    .map_err(internal)?;
                self.adopt_roster(signed)?;
                self.enrollment_push_roster();
            } else if current.version < signed.roster.version
                || current.device(application.node) != signed.roster.device(application.node)
            {
                return Err(err(ErrorCode::Denied, "设备已撤销或名册已更新，请重新申请"));
            }
        }

        let mut state_changed = false;
        if !decision.audited {
            let approved = decision.approved_roster.is_some();
            self.enrollment_audit(
                if approved {
                    "device.enrollment.approve"
                } else {
                    "device.enrollment.reject"
                },
                &application.binding.id,
                if approved {
                    Outcome::Approved
                } else {
                    Outcome::Deny(DenyReason::DeniedByUser)
                },
            );
            state.requests[index]
                .decision
                .as_mut()
                .expect("decision staged")
                .audited = true;
            state_changed = true;
        }
        if state_changed {
            self.enrollment_commit(state.clone())?;
        }
        let request = &state.requests[index];
        let decision = request.decision.as_ref().expect("decision staged");
        let binding = &request.application.binding;
        let send = || {
            self.enrollment_exchange(
                &request.provider,
                EnrollmentOperation::Decide {
                    mailbox: binding.mailbox.clone(),
                    admin_token: local.admin_token.clone(),
                    id: binding.id.clone(),
                    body: decision.body.clone(),
                },
            )
        };
        let result = match send().await {
            Err(e) if e.code == ErrorCode::NotFound => {
                // Reconstruct an empty provider after a restart, preserving exactly
                // the previously verified proof and the original operator decision.
                self.enrollment_create_mailbox(&local).await?;
                let reply = self
                    .enrollment_exchange(
                        &request.provider,
                        EnrollmentOperation::Submit {
                            mailbox: binding.mailbox.clone(),
                            client_token: local.invite.client_token.clone(),
                            id: binding.id.clone(),
                            watch_token: binding.watch_token.clone(),
                            expires_at: request.application.expires_at.0,
                            body: request.original_body.clone(),
                        },
                    )
                    .await?;
                if !matches!(reply, EnrollmentReply::Submitted) {
                    return Err(err(ErrorCode::InvalidState, "发现服务未确认恢复申请"));
                }
                send().await
            }
            other => other,
        };
        if !matches!(result?, EnrollmentReply::Decided) {
            return Err(err(ErrorCode::InvalidState, "发现服务没有确认裁决"));
        }
        state.requests[index]
            .decision
            .as_mut()
            .expect("decision staged")
            .delivered = true;
        let view = self.enrollment_request_view(&state.requests[index]);
        self.enrollment_commit(state)?;
        Ok(EnrollmentReport::Request(view))
    }

    fn enrollment_audit(&self, capability: &str, resource: &str, outcome: Outcome) {
        if let Some(roster) = self.roster() {
            self.audit(
                &roster,
                &AuditEvent {
                    at: self.system.now(),
                    peer: self.me(),
                    principal: PrincipalRef::Device(self.me()),
                    capability: capability.into(),
                    resource: format!("enrollment/{resource}"),
                    outcome,
                },
            );
        }
    }

    pub(crate) async fn follow_enrollment(&self) {
        let base_delay = Duration::from_secs(5);
        let mut delay = base_delay;
        loop {
            let wake = self.enrollment.wake.notified();
            let busy = {
                let store = self.enrollment.store.borrow();
                let now = self.system.now();
                let root = self.trust.borrow().root;
                store
                    .client
                    .as_ref()
                    .is_some_and(|c| c.state == EnrollmentState::Pending)
                    || store.invitations.iter().any(|i| {
                        i.created && i.invite.expires_at > now && Some(i.invite.root) == root
                    })
            };
            if !busy {
                wake.await;
                delay = base_delay;
                continue;
            }
            // Explicit requests poll immediately. The daemon's bounded polling is
            // independent of local UI lifetime.
            tokio::time::sleep(delay).await;
            let Ok(_lock) = self.enrollment.write.try_lock() else {
                continue;
            };
            let client = self.enrollment_poll().await;
            let mut admin = Ok(());
            if let Ok(root) = self.enrollment_admin() {
                let now = self.system.now();
                let next = self
                    .enrollment
                    .store
                    .borrow()
                    .requests
                    .iter()
                    .find(|r| {
                        r.application.binding.root == root.public()
                            && r.application.expires_at > now
                            && r.decision.as_ref().is_some_and(|d| !d.delivered)
                            && self.enrollment_request_view(r).state != EnrollmentState::Revoked
                    })
                    .map(|r| {
                        (
                            r.application.binding.id.clone(),
                            r.decision
                                .as_ref()
                                .is_some_and(|d| d.approved_roster.is_some()),
                        )
                    });
                admin = if let Some((id, approve)) = next {
                    self.enrollment_decide(&id, approve).await.map(|_| ())
                } else {
                    self.enrollment_refresh(&root).await
                };
            }
            delay = if client.is_ok() && admin.is_ok() {
                base_delay
            } else {
                (delay * 2).min(Duration::from_secs(30))
            };
        }
    }
}
