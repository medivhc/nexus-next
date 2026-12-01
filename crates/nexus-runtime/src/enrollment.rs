//! R122/R123: Persistent private enrollment on the existing network identity and roster.

use super::{
    err, hex_encode, internal, load, load_or_create_device_key, save, AddrHints, Device, DeviceRole,
    JoinCode, Node, NodeId, Outcome, PublicKey, SecretKey, SignedRoster, Timestamp, WireError,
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
        Ok(Self { store: RefCell::new(store), write: Mutex::new(()), wake: Notify::new(), official })
    }

    pub(crate) fn has_pending_application(&self, now: Timestamp) -> bool {
        self.store.borrow().client.as_ref().is_some_and(|c| {
            c.state == EnrollmentState::Pending && c.application.expires_at > now
        })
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
    let denied = || err(ErrorCode::InvalidInput, "发现服务需使用 HTTPS 或本机 HTTP，不得包含用户信息、查询参数或片段");
    if value.is_empty() || value.len() > MAX_PROVIDER_BYTES
        || value.bytes().any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
        || value.contains(['?', '#', '\\'])
    {
        return Err(denied());
    }
    let (scheme, rest) = value.split_once("://").ok_or_else(denied)?;
    let authority = rest.split('/').next().filter(|s| !s.is_empty() && !s.contains(['@', '%'])).ok_or_else(denied)?;
    match scheme {
        "https" => Ok(value.into()),
        "http" => {
            let host = if authority.starts_with('[') {
                authority.split_once(']').map(|(host, _)| host)
            } else {
                authority.split(':').next()
            };
            if matches!(host, Some("127.0.0.1" | "localhost" | "[::1")) {
                Ok(value.into())
            } else {
                Err(denied())
            }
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

fn report(application: &Application, name: &str, provider: &str, state: EnrollmentState) -> EnrollmentRequest {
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
    if body.len() > MAX_PROVIDER_BODY { return None; }
    base32_decode(body)
}

fn join_code(application: &Application) -> Option<JoinCode> {
    let code = JoinCode::from_bytes(&application.join_code)?;
    (code.node_id == application.node && code.nonce == application.nonce
        && code.name.len() <= MAX_NAME_BYTES && super::valid_segment(&code.name))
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
        let key = self.admin_key()?;
        let roster = self.roster().ok_or_else(|| err(ErrorCode::InvalidState, "本机没有名册"))?;
        if roster.root != key.public()
            || !roster.device(self.me()).is_some_and(|d| d.role == DeviceRole::Admin)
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

    async fn enrollment_exchange(&self, provider: &str, operation: EnrollmentOperation) -> Result<EnrollmentReply, WireError> {
        tokio::time::timeout(REQUEST_TIMEOUT, self.transport.enrollment_exchange(provider, operation))
            .await.map_err(|_| err(ErrorCode::Unreachable, "连接发现服务超时"))?
            .map_err(provider_error)
    }

    pub(crate) async fn ctl_enrollment(&self, command: EnrollmentCommand) -> Result<EnrollmentReport, WireError> {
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
            EnrollmentCommand::Invite { provider, ttl_ms } => self.enrollment_invite(provider.as_deref(), ttl_ms).await,
            EnrollmentCommand::Request { invitation, name, platform } => self.enrollment_apply(&invitation, name, platform).await,
            EnrollmentCommand::Status => self.enrollment_status().await,
            EnrollmentCommand::List => self.enrollment_list().await,
            EnrollmentCommand::Decide { id, approve } => self.enrollment_decide(&id, approve).await,
            EnrollmentCommand::Revoke { name } => {
                self.enrollment_admin()?;
                let revoked = self.revoke(&name).await?;
                self.enrollment_audit("device.enrollment.revoke", &revoked.node_id.to_string(), Outcome::Allow);
                Ok(EnrollmentReport::Revoked { name: revoked.name })
            }
        }
    }

    fn enrollment_provider_report(&self) -> EnrollmentReport {
        let (url, source) = self.enrollment.provider();
        EnrollmentReport::Provider { url, source }
    }

    async fn enrollment_invite(&self, provider: Option<&str>, ttl_ms: u64) -> Result<EnrollmentReport, WireError> {
        let root = self.enrollment_admin()?;
        if ttl_ms == 0 || ttl_ms > MAX_INVITE_TTL_MS {
            return Err(err(ErrorCode::InvalidInput, "邀请有效期须大于零且不超过 24 小时"));
        }
        let provider = match provider {
            Some(url) => provider_url(url)?,
            None => self.enrollment.provider().0.ok_or_else(|| err(
                ErrorCode::InvalidState, "没有已配置的默认发现服务，请设置自建地址或传入 --provider",
            ))?,
        };
        let now = self.system.now();
        let mut state = self.enrollment.store.borrow().clone();
        state.invitations.retain(|i| i.invite.expires_at > now && i.invite.root == root.public());
        let candidate = state.invitations.iter().find(|i| !i.created && i.invite.provider == provider).cloned();
        let local = if let Some(local) = candidate { local } else {
            if state.invitations.len() >= MAX_INVITATIONS {
                return Err(err(ErrorCode::InvalidState, "有效邀请数量已达上限，请等待已有邀请过期"));
            }
            let local = LocalInvite {
                invite: Invite {
                    root: root.public(), provider: provider.clone(),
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
        let response = self.enrollment_exchange(&provider, EnrollmentOperation::Create {
            mailbox: local.invite.mailbox.clone(),
            admin_token: local.admin_token.clone(),
            client_token: local.invite.client_token.clone(),
            expires_at: local.invite.expires_at.0,
        }).await?;
        if !matches!(response, EnrollmentReply::Created) {
            return Err(err(ErrorCode::InvalidState, "发现服务没有确认邀请"));
        }
        if self.enrollment_admin()?.public() != local.invite.root {
            return Err(err(ErrorCode::Denied, "网络管理密钥已变更，请重新创建邀请"));
        }
        if let Some(saved) = state.invitations.iter_mut().find(|i| i.invite.mailbox == local.invite.mailbox) {
            saved.created = true;
        }
        self.enrollment_commit(state)?;
        let expires_at = local.invite.expires_at;
        Ok(EnrollmentReport::Invitation { invitation: local.invite.sign(&root).encode(), provider, expires_at })
    }

    async fn enrollment_apply(&self, invitation: &str, name: Option<String>, platform: String) -> Result<EnrollmentReport, WireError> {
        let now = self.system.now();
        if self.trust.borrow().root.is_some() {
            return Err(err(ErrorCode::InvalidState, "本机已经属于一个网络"));
        }
        let invite = SignedInvite::parse(invitation, now)
            .ok_or_else(|| err(ErrorCode::InvalidInput, "邀请不合法、签名无效或已经过期"))?.invite;
        if provider_url(&invite.provider)? != invite.provider {
            return Err(err(ErrorCode::InvalidInput, "邀请中的发现服务地址不规范"));
        }
        let previous = self.enrollment.store.borrow().client.clone();
        if let Some(current) = previous.filter(|c| c.state == EnrollmentState::Pending && c.application.expires_at > now) {
            if current.invite != invite || name.as_deref().is_some_and(|n| n != current.name) || current.application.platform != platform {
                return Err(err(ErrorCode::InvalidState, "本机已有未结束的加入申请"));
            }
            let current = self.enrollment_submit(current).await?;
            return Ok(EnrollmentReport::Request(report(&current.application, &current.name, &current.invite.provider, current.state)));
        }

        let name = name.unwrap_or_else(|| self.configured_name.clone());
        if name.len() > MAX_NAME_BYTES || !super::valid_segment(&name)
            || platform.is_empty() || platform.len() > 32
            || !platform.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(err(ErrorCode::InvalidInput, "设备名或平台不合法"));
        }
        let device = load_or_create_device_key(&self.system).map_err(internal)?;
        if device.public() != self.me().public_key() {
            return Err(err(ErrorCode::InvalidState, "本机签名密钥与传输身份不一致"));
        }
        let nonce = self.enrollment_random();
        let code = JoinCode { node_id: self.me(), nonce, name: name.clone(), addr: self.transport.local_hint() };
        let application = Application {
            binding: Binding {
                root: invite.root, mailbox: invite.mailbox.clone(),
                id: hex_encode(&self.enrollment_random::<16>()),
                watch_token: hex_encode(&self.enrollment_random::<32>()),
            },
            node: self.me(), nonce, platform, join_code: code.to_bytes(), created_at: now,
            expires_at: Timestamp(now.0.saturating_add(REQUEST_TTL_MS).min(invite.expires_at.0)),
        };
        let ephemeral = SecretKey::from_seed(self.enrollment_random());
        let sealed = application.clone().sign(&device).seal(&invite, &ephemeral, self.enrollment_random())
            .ok_or_else(|| err(ErrorCode::InvalidInput, "无法加密此网络的申请"))?;
        if application.join_code.len() > 32 * 1024 || sealed.len() > MAX_PROVIDER_BODY / 2 {
            return Err(err(ErrorCode::InvalidInput, "设备地址提示过长"));
        }
        let client = ClientRequest {
            invite, application, name, body: base32_encode(&sealed), submitted: false,
            outcome: None, state: EnrollmentState::Pending,
        };
        self.enrollment_save_client(client.clone())?;
        // Admission via this invitation is root-pinned. A legacy code must not admit the
        // same device to a different network while this state is active.
        self.pending_join.replace(None);
        let client = self.enrollment_submit(client).await?;
        Ok(EnrollmentReport::Request(report(&client.application, &client.name, &client.invite.provider, client.state)))
    }

    fn enrollment_save_client(&self, client: ClientRequest) -> Result<(), WireError> {
        let mut state = self.enrollment.store.borrow().clone();
        state.client = Some(client);
        self.enrollment_commit(state)
    }

    async fn enrollment_submit(&self, mut client: ClientRequest) -> Result<ClientRequest, WireError> {
        if client.submitted {
            return Ok(client);
        }
        let application = &client.application;
        let response = self.enrollment_exchange(&client.invite.provider, EnrollmentOperation::Submit {
            mailbox: application.binding.mailbox.clone(), client_token: client.invite.client_token.clone(),
            id: application.binding.id.clone(), watch_token: application.binding.watch_token.clone(),
            expires_at: application.expires_at.0, body: client.body.clone(),
        }).await?;
        if !matches!(response, EnrollmentReply::Submitted) {
            return Err(err(ErrorCode::InvalidState, "发现服务没有确认申请"));
        }
        client.submitted = true;
        self.enrollment_save_client(client.clone())?;
        Ok(client)
    }
}
