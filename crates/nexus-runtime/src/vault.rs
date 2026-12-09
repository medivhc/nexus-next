//! Vault（M9.2，R74）：用户秘密加密后同步到被授权的设备，按条目授权，每次取用有记录；
//! 吊销设备时列出要轮换的条目。

use crate::{err, internal, load, load_or_create_device_key, save, valid_segment, Node};
use nexus_core_proto::authz::{Action, Assertion, AuditEvent, Context, DenyReason, Outcome, Principal, PrincipalRef};
use nexus_core_proto::path::{Capability, ResourcePath};
use nexus_core_proto::roster::DeviceRole;
use nexus_core_proto::vault as crypto_vault;
use nexus_core_proto::{NodeId, PublicKey, SecretKey};
use nexus_fabric::Transport;
use nexus_sys::System;
use nexus_core_proto::approval::SignRequirement;
use nexus_core_proto::vault::ReleasePolicy;
use nexus_wire::{
    AgentCredential, ErrorCode, Request, Response, VaultCipherEntry, VaultCipherEntryV2, VaultEntryInfo, VaultEntryInfoV2,
    VaultRotateItem, WireError,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub(crate) const KEY_VAULT: &str = "vault-v1";
/// 成员设备：本机条目来自哪台（已经不是管理设备的）设备。有值时，当前的管理设备可能还不知道本机的某些条目
/// （用恢复码换了管理设备），`vault sync` 只更新、不删除；新管理设备的清单覆盖本机全部条目后清掉。
pub(crate) const KEY_VAULT_ADMIN: &str = "vault-admin-v1";
/// 各条目的释放策略（R138）。单独存放：旧的 Vault 存储格式不变；没有记录的条目是默认策略（不要求签名）。
pub(crate) const KEY_VAULT_POLICY: &str = "vault-policy-v1";

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub(crate) struct VaultStore {
    /// 当前保存在本机的密文条目。管理设备保存全量条目；成员设备只保存授权给自己的条目。
    pub entries: BTreeMap<String, VaultCipherEntry>,
    /// 条目名 → 在当前版本下接触过该条目的设备名集合（用于设备被吊销时生成待轮换清单，重新 put 后重置）。
    pub exposed_to: BTreeMap<String, BTreeSet<String>>,
    /// 已吊销设备名 → 吊销时尚未轮换的条目列表。
    pub rotate_needed: BTreeMap<String, BTreeSet<String>>,
}

impl VaultStore {
    pub fn load<S: System>(sys: &S) -> std::io::Result<Self> {
        Ok(load(sys, KEY_VAULT)?.unwrap_or_default())
    }
}

impl<T: Transport, S: System> Node<T, S> {
    /// 各条目的释放策略（R138）。
    pub(crate) fn vault_policies(&self) -> BTreeMap<String, ReleasePolicy> {
        load(&self.system, KEY_VAULT_POLICY).ok().flatten().unwrap_or_default()
    }

    pub(crate) fn vault_policy(&self, name: &str) -> ReleasePolicy {
        self.vault_policies().get(name).copied().unwrap_or_default()
    }

    fn set_vault_policy(&self, name: &str, policy: Option<ReleasePolicy>) -> Result<(), WireError> {
        let mut all = self.vault_policies();
        match policy {
            Some(p) if p != ReleasePolicy::default() => {
                all.insert(name.to_string(), p);
            }
            _ => {
                all.remove(name);
            }
        }
        save(&self.system, KEY_VAULT_POLICY, &all).map_err(internal)
    }

    /// 把一条（按对端加密好的）条目推给一台设备。标了签名释放的条目只用 `VaultPushV2`：旧设备不认识签名要求，
    /// 不能拿到秘密，退回去擦除它手里可能有的旧副本（R138）。
    async fn vault_push_to(&self, dev: &nexus_core_proto::roster::Device, name: &str, entry: Option<VaultCipherEntry>, policy: ReleasePolicy) {
        let send = |body: Request| async move {
            tokio::time::timeout(crate::REQUEST_TIMEOUT, self.request(dev, body, None)).await.ok().and_then(|r| r.ok()).map(|(r, _)| r)
        };
        if !policy.signed {
            // 收到旧格式推送的设备同时清掉本地的签名释放策略（见 handle_vault_push）。
            let _ = send(Request::VaultPush { name: name.to_string(), entry }).await;
            return;
        }
        match send(Request::VaultPushV2 { name: name.to_string(), entry: entry.clone(), policy }).await {
            Some(Response::Error(e)) if e.code == ErrorCode::UnsupportedVersion => {
                let _ = send(Request::VaultPush { name: name.to_string(), entry: None }).await;
            }
            _ => {}
        }
    }

    fn save_vault(&self) -> Result<(), WireError> {
        save(&self.system, KEY_VAULT, &*self.vault.borrow()).map_err(internal)
    }

    fn vault_prev_admin(&self) -> Option<NodeId> {
        load::<_, Option<NodeId>>(&self.system, KEY_VAULT_ADMIN).ok().flatten().flatten()
    }

    fn set_vault_prev_admin(&self, admin: Option<NodeId>) -> Result<(), WireError> {
        save(&self.system, KEY_VAULT_ADMIN, &admin).map_err(internal)
    }

    /// 收到管理设备换了的名册时调用（恢复码，R64）：本机已有的条目是原来的管理设备给的，
    /// 新管理设备收回它们之前，同步不能按它的清单删除本机条目。
    pub(crate) fn note_admin_changed_for_vault(&self, old_admin: NodeId) {
        if self.vault.borrow().entries.is_empty() || self.vault_prev_admin().is_some() {
            return;
        }
        let _ = self.set_vault_prev_admin(Some(old_admin));
    }

    /// 管理设备：从名册里每台在线的设备收回它持有的条目，补上本机没有的或更旧的（恢复码换了管理设备后，
    /// 原来的条目只在各台设备上）。返回收不到的设备名。
    pub(crate) async fn vault_collect(&self) -> Result<Vec<String>, WireError> {
        let root = self.admin_key()?;
        let roster = self.roster().ok_or_else(|| err(ErrorCode::InvalidState, "本机没有名册"))?;
        let me_name = self.me_name();
        let self_secret = self.vault_shared_secret(&root, &PublicKey(self.me().0))?;
        let mut unreachable = Vec::new();
        let mut changed = false;
        for dev in roster.devices.iter().filter(|d| d.node_id != self.me()) {
            let reply = match self.request(dev, Request::VaultPullV2, None).await {
                Ok((Response::Error(e), _)) if e.code == ErrorCode::UnsupportedVersion => self.request(dev, Request::VaultPull, None).await,
                other => other,
            };
            let (entries, policies): (Vec<VaultCipherEntry>, BTreeMap<String, ReleasePolicy>) = match reply {
                Ok((Response::VaultEntriesV2(list), _)) => {
                    let policies = list.iter().map(|v| (v.entry.name.clone(), v.policy)).collect();
                    (list.into_iter().map(|v| v.entry).collect(), policies)
                }
                Ok((Response::VaultEntries(entries), _)) => (entries, BTreeMap::new()),
                _ => {
                    unreachable.push(dev.name.clone());
                    continue;
                }
            };
            let peer_secret = self.vault_shared_secret(&root, &PublicKey(dev.node_id.0))?;
            for mut e in entries {
                if !valid_segment(&e.name) {
                    continue;
                }
                let newer = self.vault.borrow().entries.get(&e.name).is_none_or(|have| have.version < e.version);
                if !newer {
                    continue;
                }
                let Some(plain) = crypto_vault::open(&peer_secret, &e.name, &e.sealed) else { continue };
                let mut salt = [0u8; 16];
                self.system.random(&mut salt);
                e.sealed = crypto_vault::seal(&self_secret, &e.name, salt, &plain);
                if !e.devices.contains(&me_name) {
                    e.devices.push(me_name.clone());
                    e.devices.sort();
                }
                self.set_vault_policy(&e.name, policies.get(&e.name).copied())?;
                let mut store = self.vault.borrow_mut();
                store.exposed_to.entry(e.name.clone()).or_default().extend(e.devices.iter().cloned());
                store.entries.insert(e.name.clone(), e);
                changed = true;
            }
        }
        if changed {
            self.save_vault()?;
        }
        Ok(unreachable)
    }

    fn vault_shared_secret(&self, my_secret: &SecretKey, peer_public: &PublicKey) -> Result<[u8; 32], WireError> {
        my_secret
            .diffie_hellman(peer_public)
            .ok_or_else(|| internal("Vault 密钥协商失败：对端公钥无效"))
    }

    fn me_name(&self) -> String {
        self.roster()
            .and_then(|r| r.device(self.me()).map(|d| d.name.clone()))
            .unwrap_or_else(|| self.configured_name.clone())
    }

    /// 记录一次 Vault 取用审计（包括本机用户、Agent 或远端设备拉取）。
    fn audit_vault(&self, peer: NodeId, principal: PrincipalRef, name: &str, outcome: Outcome) {
        if let Some(roster) = self.roster() {
            let me_name = self.me_name();
            self.audit(
                &roster,
                &AuditEvent {
                    at: self.system.now(),
                    peer,
                    principal,
                    capability: "vault.read".into(),
                    resource: format!("{me_name}/vault/{name}"),
                    outcome,
                },
            );
        }
    }

    /// 校验本机调用方（用户或 Agent）是否有权读取条目 `name`，返回审计用的 `PrincipalRef`。
    fn check_local_vault_read(&self, name: &str, agent: Option<&AgentCredential>, record_audit: bool) -> Result<PrincipalRef, WireError> {
        let roster = self.roster().ok_or_else(|| err(ErrorCode::InvalidState, "本机还没有加入任何网络"))?;
        let me_name = self.me_name();
        let Some(agent) = agent else {
            let p = PrincipalRef::Device(self.me());
            if record_audit {
                self.audit_vault(self.me(), p.clone(), name, Outcome::Allow);
            }
            return Ok(p);
        };
        let action = Action {
            capability: Capability::parse("vault.read").expect("内置能力名合法"),
            resource: ResourcePath::parse(&format!("{me_name}/vault/{name}"))
                .map_err(|_| err(ErrorCode::InvalidInput, format!("条目名不合法：{name}")))?,
        };
        let mut nonce = [0u8; 16];
        self.system.random(&mut nonce);
        let now = self.system.now();
        let assertion = Assertion { target: self.me(), action: action.clone(), issued_at: now, nonce };
        let signature = assertion.sign(&SecretKey::from_seed(agent.secret));
        let principal = Principal::Agent { cert: agent.cert.clone(), assertion, signature };
        let verdict = nexus_core_proto::authz::decide(&Context { roster: &roster, me: self.me(), now }, self.me(), &principal, &action);
        if record_audit {
            self.audit(&roster, &verdict.audit);
        }
        match verdict.outcome {
            Outcome::Allow => Ok(PrincipalRef::Agent { id: agent.cert.cert.agent, label: agent.cert.cert.label.clone() }),
            Outcome::Deny(r) => Err(crate::denied(&r)),
            // 列出时：需要即时批准的条目也列出来（读取时再审批，M12.4）。
            Outcome::Ask if !record_audit => Ok(PrincipalRef::Agent { id: agent.cert.cert.agent, label: agent.cert.cert.label.clone() }),
            // 读取走 vault_read_gate；这里只剩列出之外的同步调用，不挂起：明确拒绝。
            Outcome::Ask | Outcome::Approved | Outcome::Answered => Err(err(
                ErrorCode::Denied,
                "访问被拒绝：读取 Vault 条目需要本人即时批准，但 Vault 读取暂不支持等待审批（M12.1 只支持经节点间请求的操作）",
            )),
        }
    }

    /// 在管理设备上写入或更新（轮换）一条秘密，并推送给相关设备。
    pub(crate) async fn vault_put(
        &self,
        name: String,
        value: Vec<u8>,
        devices: Vec<String>,
        policy: Option<ReleasePolicy>,
        agent: Option<&AgentCredential>,
    ) -> Result<VaultEntryInfo, WireError> {
        if agent.is_some() {
            return Err(err(ErrorCode::Denied, "agent 不能写入或修改 Vault 条目"));
        }
        if let Some(p) = &policy {
            p.validate().map_err(|m| err(ErrorCode::InvalidInput, m))?;
        }
        let _root = self.admin_key()?;
        let roster = self.roster().ok_or_else(|| err(ErrorCode::InvalidState, "本机没有名册"))?;
        // 恢复码不进 Vault（R145）：否则一台被授权设备失陷就等于整个网络的根密钥泄露。
        if self.trust.borrow().root_key.is_some_and(|seed| crate::recovery::contains_recovery_code(&value, &seed)) {
            return Err(err(
                ErrorCode::InvalidInput,
                "拒绝写入：内容含有本网络的恢复码（网络根密钥）。存进 Vault 会让任何一台被授权设备失陷都变成整个网络失陷；\
                 请把恢复码离线保存（纸质或离线密码管理器）",
            ));
        }
        if !valid_segment(&name) {
            return Err(err(ErrorCode::InvalidInput, format!("条目名 {name:?} 不合法：只能用字母、数字、- 和 _")));
        }
        let me_name = self.me_name();
        let mut authorized: BTreeSet<String> = BTreeSet::new();
        authorized.insert(me_name.clone());
        for d in devices {
            if roster.device_by_name(&d).is_none() {
                return Err(err(ErrorCode::UnknownNode, format!("名册里没有设备 {d}")));
            }
            authorized.insert(d);
        }
        // 不给策略时（轮换秘密）沿用条目原来的策略。
        let policy = policy.unwrap_or_else(|| self.vault_policy(&name));
        self.vault_store_and_push(name, value, authorized, true, policy).await
    }

    /// 管理设备改一条条目的释放策略（R138）：本机解开后按新策略重新推送（版本 +1）。
    pub(crate) async fn vault_policy_set(
        &self,
        name: String,
        policy: ReleasePolicy,
        version: u64,
        agent: Option<&AgentCredential>,
    ) -> Result<VaultEntryInfo, WireError> {
        if agent.is_some() {
            return Err(err(ErrorCode::Denied, "agent 不能修改 Vault 条目的释放策略"));
        }
        policy.validate().map_err(|m| err(ErrorCode::InvalidInput, m))?;
        let root = self.admin_key()?;
        let roster = self.roster().ok_or_else(|| err(ErrorCode::InvalidState, "本机没有名册"))?;
        let entry = self.vault.borrow().entries.get(&name).cloned()
            .ok_or_else(|| err(ErrorCode::NotFound, format!("没有 Vault 条目 {name}")))?;
        if entry.version != version {
            return Err(err(ErrorCode::InvalidState, "Vault 条目已经变了，请刷新后重新操作"));
        }
        if self.vault_policy(&name) == policy {
            return Err(err(ErrorCode::InvalidInput, "释放策略没有变化"));
        }
        let self_secret = self.vault_shared_secret(&root, &PublicKey(self.me().0))?;
        let value = crypto_vault::open(&self_secret, &name, &entry.sealed)
            .ok_or_else(|| internal(format!("Vault 条目 {name} 密文校验失败")))?;
        let authorized: BTreeSet<String> = entry.devices.iter().cloned().collect();
        let info = self.vault_store_and_push(name.clone(), value, authorized, false, policy).await?;
        let me_name = self.me_name();
        self.audit(
            &roster,
            &AuditEvent {
                at: self.system.now(),
                peer: self.me(),
                principal: PrincipalRef::Device(self.me()),
                capability: "vault.policy".into(),
                resource: format!("{me_name}/vault/{name}"),
                outcome: Outcome::Allow,
            },
        );
        Ok(info)
    }

    /// 管理设备改一条条目的授权设备（R157）：不需要重新输入秘密，本机解开后按新授权集重新加密推送。
    /// 新加入的设备收到当前秘密；被移出的设备擦除本地密文。它们已经见过当前的秘密，所以接触记录保留，
    /// 吊销时照样列入待轮换。每台新增或撤销的设备各记一条审计（`vault.grant` / `vault.revoke`）。
    pub(crate) async fn vault_grant_set(
        &self,
        name: String,
        devices: Vec<String>,
        version: u64,
        agent: Option<&AgentCredential>,
    ) -> Result<VaultEntryInfo, WireError> {
        if agent.is_some() {
            return Err(err(ErrorCode::Denied, "agent 不能修改 Vault 授权"));
        }
        let root = self.admin_key()?;
        let roster = self.roster().ok_or_else(|| err(ErrorCode::InvalidState, "本机没有名册"))?;
        let entry = self.vault.borrow().entries.get(&name).cloned()
            .ok_or_else(|| err(ErrorCode::NotFound, format!("没有 Vault 条目 {name}")))?;
        if entry.version != version {
            return Err(err(ErrorCode::InvalidState, "Vault 条目已经变了，请刷新后重新操作"));
        }
        let me_name = self.me_name();
        let mut authorized: BTreeSet<String> = BTreeSet::new();
        authorized.insert(me_name);
        for d in devices {
            // 被吊销的设备已不在名册里，不能再拿到秘密。
            if roster.device_by_name(&d).is_none() {
                return Err(err(ErrorCode::UnknownNode, format!("名册里没有设备 {d}")));
            }
            authorized.insert(d);
        }
        let before: BTreeSet<String> = entry.devices.iter().cloned().collect();
        if authorized == before {
            return Err(err(ErrorCode::InvalidInput, "授权设备没有变化"));
        }
        let self_secret = self.vault_shared_secret(&root, &PublicKey(self.me().0))?;
        let value = crypto_vault::open(&self_secret, &name, &entry.sealed)
            .ok_or_else(|| internal(format!("Vault 条目 {name} 密文校验失败")))?;
        let policy = self.vault_policy(&name);
        let info = self.vault_store_and_push(name.clone(), value, authorized.clone(), false, policy).await?;
        // 审计：资源写成 `<管理设备>/vault/<条目>/<设备>`，每台新增或撤销的设备一条。
        let me_name = self.me_name();
        for (capability, changed) in [("vault.grant", authorized.difference(&before)), ("vault.revoke", before.difference(&authorized))] {
            for device in changed {
                self.audit(
                    &roster,
                    &AuditEvent {
                        at: self.system.now(),
                        peer: self.me(),
                        principal: PrincipalRef::Device(self.me()),
                        capability: capability.into(),
                        resource: format!("{me_name}/vault/{name}/{device}"),
                        outcome: Outcome::Allow,
                    },
                );
            }
        }
        Ok(info)
    }

    /// 保存一条新版本的条目并推送给授权设备；`fresh_secret` 为真表示秘密是新写入的（轮换），
    /// 接触记录重置、待轮换清单里去掉它；只改授权时保留原有接触记录。
    async fn vault_store_and_push(
        &self,
        name: String,
        value: Vec<u8>,
        authorized: BTreeSet<String>,
        fresh_secret: bool,
        policy: ReleasePolicy,
    ) -> Result<VaultEntryInfo, WireError> {
        let root = self.admin_key()?;
        let roster = self.roster().ok_or_else(|| err(ErrorCode::InvalidState, "本机没有名册"))?;
        let authorized_vec: Vec<String> = authorized.iter().cloned().collect();

        let mut salt = [0u8; 16];
        self.system.random(&mut salt);
        let self_secret = self.vault_shared_secret(&root, &PublicKey(self.me().0))?;
        let sealed = crypto_vault::seal(&self_secret, &name, salt, &value);
        let now = self.system.now();

        let (entry, prev_devices) = {
            let mut store = self.vault.borrow_mut();
            let prev = store.entries.get(&name);
            let version = prev.map_or(1, |e| e.version + 1);
            let prev_devs: Vec<String> = prev.map(|e| e.devices.clone()).unwrap_or_default();
            let entry = VaultCipherEntry {
                name: name.clone(),
                version,
                updated_at: now,
                devices: authorized_vec.clone(),
                sealed,
            };
            store.entries.insert(name.clone(), entry.clone());
            if fresh_secret {
                // 新写入/轮换后，接触过该当前版本秘密的设备重置为本次授权列表，并从待轮换清单中清除该条目。
                store.exposed_to.insert(name.clone(), authorized.clone());
                for set in store.rotate_needed.values_mut() {
                    set.remove(&name);
                }
                store.rotate_needed.retain(|_, set| !set.is_empty());
            } else {
                store.exposed_to.entry(name.clone()).or_default().extend(authorized.iter().cloned());
            }
            (entry, prev_devs)
        };
        self.save_vault()?;
        self.set_vault_policy(&name, Some(policy))?;

        // 向本次授权的设备推送按对端设备密钥加密的密文条目；向被移出授权的旧设备推送 None 以擦除其本地密文。
        // 标了签名释放的条目不推给不认识签名要求的旧设备（R138）。
        for dev in roster.devices.iter().filter(|d| d.node_id != self.me()) {
            if authorized.contains(&dev.name) {
                let peer_secret = self.vault_shared_secret(&root, &PublicKey(dev.node_id.0))?;
                let mut peer_salt = [0u8; 16];
                self.system.random(&mut peer_salt);
                let mut peer_entry = entry.clone();
                peer_entry.sealed = crypto_vault::seal(&peer_secret, &name, peer_salt, &value);
                self.vault_push_to(dev, &name, Some(peer_entry), policy).await;
            } else if prev_devices.contains(&dev.name) {
                self.vault_push_to(dev, &name, None, ReleasePolicy::default()).await;
            }
        }

        Ok(VaultEntryInfo {
            name: entry.name,
            version: entry.version,
            updated_at: entry.updated_at,
            devices: entry.devices,
        })
    }

    /// 读取并解密一条秘密；每次调用都记入审计日志。
    /// 读取一个条目前的判定：和远端请求一样经过重放检测、记住的裁决与审计，
    /// 命中 `ask` 时在本机挂起等待审批（M12.4，R118）。
    async fn vault_read_gate(&self, name: &str, agent: Option<&AgentCredential>) -> Result<PrincipalRef, WireError> {
        let Some(agent) = agent else { return self.check_local_vault_read(name, None, true) };
        let roster = self.roster().ok_or_else(|| err(ErrorCode::InvalidState, "本机还没有加入任何网络"))?;
        let me_name = self.me_name();
        let action = Action {
            capability: Capability::parse("vault.read").expect("内置能力名合法"),
            resource: ResourcePath::parse(&format!("{me_name}/vault/{name}"))
                .map_err(|_| err(ErrorCode::InvalidInput, format!("条目名不合法：{name}")))?,
        };
        let mut nonce = [0u8; 16];
        self.system.random(&mut nonce);
        let assertion = Assertion { target: self.me(), action: action.clone(), issued_at: self.system.now(), nonce };
        let signature = assertion.sign(&SecretKey::from_seed(agent.secret));
        let principal = Principal::Agent { cert: agent.cert.clone(), assertion, signature };
        // 标了需本人签名释放的条目（R138）：每次都要签名放行，限时放行不超过条目的上限。
        let policy = self.vault_policy(name);
        let force = policy.signed.then_some(SignRequirement { max_ttl_ms: policy.max_ttl_ms });
        match self.gate_with(&roster, self.me(), &principal, &action, force.as_ref())? {
            crate::approval::Gate::Allow => {}
            crate::approval::Gate::Ask => {
                let detail = if policy.signed { format!("读取 Vault 条目 {name}（需本人签名释放）") } else { format!("读取 Vault 条目 {name}") };
                self.wait_approval_with(self.me(), &principal, &action, detail, crate::ctl_reason(), force).await?;
            }
        }
        Ok(PrincipalRef::Agent { id: agent.cert.cert.agent, label: agent.cert.cert.label.clone() })
    }

    pub(crate) async fn vault_get(&self, name: &str, agent: Option<&AgentCredential>) -> Result<Vec<u8>, WireError> {
        if !valid_segment(name) {
            return Err(err(ErrorCode::InvalidInput, format!("条目名 {name:?} 不合法")));
        }
        let roster = self.roster().ok_or_else(|| err(ErrorCode::InvalidState, "本机还没有加入任何网络"))?;
        let me_name = self.me_name();
        // 先做授权判定并记审计（无论允许或拒绝都会记录一条 vault.read 审计）。
        let principal_ref = self.vault_read_gate(name, agent).await?;
        // 等待审批期间条目可能被轮换或擦除：判定之后再取。
        let entry = {
            let store = self.vault.borrow();
            store.entries.get(name).cloned()
        };
        let Some(entry) = entry else {
            return Err(err(ErrorCode::NotFound, format!("本机没有被授权的 Vault 条目 {name}")));
        };
        if !entry.devices.iter().any(|d| d == &me_name) {
            self.audit_vault(self.me(), principal_ref, name, Outcome::Deny(DenyReason::NoMatchingGrant));
            return Err(err(ErrorCode::Denied, format!("设备 {me_name} 没有被授权访问条目 {name}")));
        }
        let device_key = load_or_create_device_key(&self.system).map_err(internal)?;
        let secret = self.vault_shared_secret(&device_key, &roster.root)?;
        let plain = crypto_vault::open(&secret, name, &entry.sealed)
            .ok_or_else(|| internal(format!("Vault 条目 {name} 密文校验失败（网络根密钥轮换过的话，先运行 nexus vault sync）")))?;
        Ok(plain)
    }

    /// 列出本机可见的 Vault 条目（Agent 只看到自己有 `vault.read` 授权的条目）。
    pub(crate) fn vault_list(&self, agent: Option<&AgentCredential>) -> Result<Vec<VaultEntryInfo>, WireError> {
        let me_name = self.me_name();
        let store = self.vault.borrow();
        let mut out = Vec::new();
        for e in store.entries.values() {
            if !e.devices.iter().any(|d| d == &me_name) {
                continue;
            }
            if agent.is_some() && self.check_local_vault_read(&e.name, agent, false).is_err() {
                continue;
            }
            out.push(VaultEntryInfo {
                name: e.name.clone(),
                version: e.version,
                updated_at: e.updated_at,
                devices: e.devices.clone(),
            });
        }
        Ok(out)
    }

    /// 同 [`Self::vault_list`]，带上释放策略（R138）。
    pub(crate) fn vault_list_v2(&self, agent: Option<&AgentCredential>) -> Result<Vec<VaultEntryInfoV2>, WireError> {
        let policies = self.vault_policies();
        Ok(self
            .vault_list(agent)?
            .into_iter()
            .map(|info| {
                let policy = policies.get(&info.name).copied().unwrap_or_default();
                VaultEntryInfoV2 { info, policy }
            })
            .collect())
    }

    /// 在管理设备上删除一条秘密，并通知曾持有它的设备擦除。
    pub(crate) async fn vault_rm(&self, name: &str, agent: Option<&AgentCredential>) -> Result<(), WireError> {
        if agent.is_some() {
            return Err(err(ErrorCode::Denied, "agent 不能删除 Vault 条目"));
        }
        let _root = self.admin_key()?;
        let roster = self.roster().ok_or_else(|| err(ErrorCode::InvalidState, "本机没有名册"))?;
        let removed = {
            let mut store = self.vault.borrow_mut();
            let old = store
                .entries
                .remove(name)
                .ok_or_else(|| err(ErrorCode::NotFound, format!("没有 Vault 条目 {name}")))?;
            store.exposed_to.remove(name);
            for set in store.rotate_needed.values_mut() {
                set.remove(name);
            }
            store.rotate_needed.retain(|_, set| !set.is_empty());
            old
        };
        self.save_vault()?;
        self.set_vault_policy(name, None)?;
        for dev in roster.devices.iter().filter(|d| d.node_id != self.me() && removed.devices.contains(&d.name)) {
            let _ = self
                .request(dev, Request::VaultPush { name: name.to_string(), entry: None }, None)
                .await;
        }
        Ok(())
    }

    /// 从管理设备主动同步本机被授权的所有 Vault 条目。
    pub(crate) async fn vault_sync(&self) -> Result<Vec<VaultEntryInfo>, WireError> {
        let roster = self.roster().ok_or_else(|| err(ErrorCode::InvalidState, "本机还没有加入任何网络"))?;
        let me_name = self.me_name();
        let Some(admin) = roster.devices.iter().find(|d| d.role == DeviceRole::Admin).cloned() else {
            return Err(err(ErrorCode::InvalidState, "名册里没有管理设备"));
        };
        if admin.node_id == self.me() {
            self.vault_collect().await?;
            return self.vault_list(None);
        }
        // 先用带策略的同步（R138）；旧的管理设备不认识时退回旧的（它没有签名释放的条目）。
        let reply = match self.request(&admin, Request::VaultPullV2, None).await {
            Ok((Response::Error(e), _)) if e.code == ErrorCode::UnsupportedVersion => self.request(&admin, Request::VaultPull, None).await,
            other => other,
        };
        let reply = match reply {
            Ok((Response::VaultEntriesV2(list), minor)) => {
                let mut policies = BTreeMap::new();
                let entries = list
                    .into_iter()
                    .map(|v| {
                        policies.insert(v.entry.name.clone(), v.policy);
                        v.entry
                    })
                    .collect();
                for (n, p) in policies {
                    self.set_vault_policy(&n, Some(p))?;
                }
                Ok((Response::VaultEntries(entries), minor))
            }
            Ok((Response::VaultEntries(entries), minor)) => {
                for e in &entries {
                    self.set_vault_policy(&e.name, None)?;
                }
                Ok((Response::VaultEntries(entries), minor))
            }
            other => other,
        };
        match reply {
            Ok((Response::VaultEntries(entries), _)) => {
                // 管理设备换过（恢复码）且新的还没收回本机的条目时，只更新、不删除，免得按它更短的清单丢掉条目。
                let merge_only = self.vault_prev_admin().is_some_and(|prev| prev != admin.node_id);
                let covered = {
                    let mut store = self.vault.borrow_mut();
                    let theirs: BTreeSet<String> = entries.iter().map(|e| e.name.clone()).collect();
                    if !merge_only {
                        store.entries.clear();
                    }
                    for e in entries {
                        if e.devices.iter().any(|d| d == &me_name) {
                            store.entries.insert(e.name.clone(), e);
                        } else {
                            store.entries.remove(&e.name);
                        }
                    }
                    store.entries.keys().all(|n| theirs.contains(n))
                };
                self.save_vault()?;
                if merge_only && covered {
                    self.set_vault_prev_admin(None)?;
                }
                self.vault_list(None)
            }
            Ok((Response::Error(e), _)) => Err(e),
            Ok(other) => Err(internal(format!("管理设备的回应无法理解：{other:?}"))),
            Err(e) => Err(err(ErrorCode::Unreachable, format!("连不上管理设备 {}：{e}", admin.name))),
        }
    }

    /// 设备被吊销时调用：把该设备曾接触过的所有现存条目记入待轮换清单并返回这些条目名。
    pub(crate) fn note_device_revoked_for_vault(&self, device_name: &str) -> Vec<String> {
        let mut rotated = Vec::new();
        {
            let mut store = self.vault.borrow_mut();
            let active_names: Vec<String> = store.entries.keys().cloned().collect();
            for name in active_names {
                let exposed = store.exposed_to.get(&name).is_some_and(|s| s.contains(device_name))
                    || store.entries.get(&name).is_some_and(|e| e.devices.iter().any(|d| d == device_name));
                if exposed {
                    rotated.push(name.clone());
                }
                if let Some(entry) = store.entries.get_mut(&name) {
                    entry.devices.retain(|d| d != device_name);
                }
            }
            if !rotated.is_empty() {
                let set = store.rotate_needed.entry(device_name.to_string()).or_default();
                for n in &rotated {
                    set.insert(n.clone());
                }
            }
        }
        let _ = self.save_vault();
        rotated.sort();
        rotated
    }

    /// 列出因设备被吊销而需要轮换的条目清单。
    pub(crate) fn vault_rotate_needed(&self, device: Option<&str>) -> Result<Vec<VaultRotateItem>, WireError> {
        let store = self.vault.borrow();
        let mut out = Vec::new();
        for (dev, entries) in &store.rotate_needed {
            if let Some(filter) = device {
                if dev != filter {
                    continue;
                }
            }
            if !entries.is_empty() {
                out.push(VaultRotateItem {
                    revoked_device: dev.clone(),
                    entries: entries.iter().cloned().collect(),
                });
            }
        }
        Ok(out)
    }

    /// 根密钥轮换（M10.1）：把本机（管理设备）保存的全部条目从旧根重新加密到新根。
    /// 返回新的存储，由调用方和新根一起落盘；任何一条解不开都放弃轮换，免得秘密永久丢失。
    pub(crate) fn vault_resealed(&self, old_root: &SecretKey, new_root: &SecretKey) -> Result<VaultStore, WireError> {
        let me = PublicKey(self.me().0);
        let old_secret = self.vault_shared_secret(old_root, &me)?;
        let new_secret = self.vault_shared_secret(new_root, &me)?;
        let mut store = self.vault.borrow().clone();
        for e in store.entries.values_mut() {
            let plain = crypto_vault::open(&old_secret, &e.name, &e.sealed)
                .ok_or_else(|| internal(format!("Vault 条目 {} 密文校验失败，没有轮换根密钥", e.name)))?;
            let mut salt = [0u8; 16];
            self.system.random(&mut salt);
            e.sealed = crypto_vault::seal(&new_secret, &e.name, salt, &plain);
        }
        Ok(store)
    }

    /// 根密钥轮换（M10.1）之后：成员设备手里按旧根加密的条目已经解不开，按新根重新推送给被授权的设备。
    /// 连不上的设备之后用 `nexus vault sync` 取回。
    pub(crate) async fn vault_repush_all(&self, skip: &[String]) {
        let (Ok(root), Some(roster)) = (self.admin_key(), self.roster()) else { return };
        let Ok(self_secret) = self.vault_shared_secret(&root, &PublicKey(self.me().0)) else { return };
        let entries: Vec<VaultCipherEntry> = self.vault.borrow().entries.values().cloned().collect();
        let policies = self.vault_policies();
        for dev in roster.devices.iter().filter(|d| d.node_id != self.me() && !skip.iter().any(|s| s == &d.name)) {
            let Ok(peer_secret) = self.vault_shared_secret(&root, &PublicKey(dev.node_id.0)) else { continue };
            for e in entries.iter().filter(|e| e.devices.iter().any(|d| d == &dev.name)) {
                let Some(plain) = crypto_vault::open(&self_secret, &e.name, &e.sealed) else { continue };
                let mut salt = [0u8; 16];
                self.system.random(&mut salt);
                let mut peer_entry = e.clone();
                peer_entry.sealed = crypto_vault::seal(&peer_secret, &e.name, salt, &plain);
                let policy = policies.get(&e.name).copied().unwrap_or_default();
                self.vault_push_to(dev, &e.name, Some(peer_entry), policy).await;
            }
        }
    }

    /// 处理来自管理设备的 `Request::VaultPush`：旧格式的推送不带策略，本地的签名释放策略清掉。
    pub(crate) fn handle_vault_push(&self, peer: NodeId, name: String, entry: Option<VaultCipherEntry>) -> Response {
        self.handle_vault_push_v2(peer, name, entry, ReleasePolicy::default())
    }

    /// 处理 `Request::VaultPushV2`（R138）：连同释放策略保存。先存策略再存秘密，不会有一刻没有策略。
    pub(crate) fn handle_vault_push_v2(&self, peer: NodeId, name: String, entry: Option<VaultCipherEntry>, policy: ReleasePolicy) -> Response {
        if let Err(m) = policy.validate() {
            return Response::Error(err(ErrorCode::InvalidInput, m));
        }
        let Some(roster) = self.roster() else {
            return Response::Error(err(ErrorCode::Denied, "本机还没有加入任何网络"));
        };
        let is_admin = roster.device(peer).is_some_and(|d| d.role == DeviceRole::Admin);
        if !is_admin {
            return Response::Error(err(ErrorCode::Denied, "只有管理设备可以推送 Vault 条目"));
        }
        let me_name = self.me_name();
        let keep = entry.as_ref().is_some_and(|e| e.devices.iter().any(|d| d == &me_name));
        if let Err(e) = self.set_vault_policy(&name, keep.then_some(policy)) {
            return Response::Error(e);
        }
        {
            let mut store = self.vault.borrow_mut();
            match entry {
                Some(e) if e.devices.iter().any(|d| d == &me_name) => {
                    store.entries.insert(name, e);
                }
                _ => {
                    store.entries.remove(&name);
                }
            }
        }
        if let Err(e) = self.save_vault() {
            return Response::Error(e);
        }
        Response::Ok
    }

    /// 处理来自成员设备的 `Request::VaultPull`：不含标了签名释放的条目（旧设备不认识签名要求，R138）。
    pub(crate) fn handle_vault_pull(&self, peer: NodeId) -> Response {
        self.handle_vault_pull_inner(peer, false)
    }

    /// 处理 `Request::VaultPullV2`（R138）：连同释放策略。
    pub(crate) fn handle_vault_pull_v2(&self, peer: NodeId) -> Response {
        self.handle_vault_pull_inner(peer, true)
    }

    /// 只返回授权给该对端设备的密文条目，并逐条记审计。
    fn handle_vault_pull_inner(&self, peer: NodeId, v2: bool) -> Response {
        let policies = self.vault_policies();
        let policy_of = |n: &str| policies.get(n).copied().unwrap_or_default();
        let wrap = |entries: Vec<VaultCipherEntry>| -> Response {
            if v2 {
                Response::VaultEntriesV2(entries.into_iter().map(|e| VaultCipherEntryV2 { policy: policy_of(&e.name), entry: e }).collect())
            } else {
                Response::VaultEntries(entries)
            }
        };
        let Some(roster) = self.roster() else {
            return Response::Error(err(ErrorCode::Denied, "本机还没有加入任何网络"));
        };
        let Some(peer_dev) = roster.device(peer) else {
            return Response::Error(err(ErrorCode::Denied, "设备不在名册里"));
        };
        let Ok(root) = self.admin_key() else {
            // 管理设备来收回条目（恢复码换了管理设备之后）：交出本机持有的密文，
            // 它们是按本机和根密钥协商的密钥加密的，管理设备用根私钥就能解开。
            if peer_dev.role == DeviceRole::Admin {
                let entries: Vec<VaultCipherEntry> =
                    self.vault.borrow().entries.values().filter(|e| v2 || !policy_of(&e.name).signed).cloned().collect();
                for e in &entries {
                    self.audit_vault(peer, PrincipalRef::Device(peer), &e.name, Outcome::Allow);
                }
                return wrap(entries);
            }
            return Response::Error(err(ErrorCode::Denied, "只有管理设备可以提供 Vault 同步"));
        };
        let device_key = match load_or_create_device_key(&self.system) {
            Ok(k) => k,
            Err(e) => return Response::Error(internal(e)),
        };
        let self_secret = match self.vault_shared_secret(&device_key, &roster.root) {
            Ok(s) => s,
            Err(e) => return Response::Error(e),
        };
        let peer_secret = match self.vault_shared_secret(&root, &PublicKey(peer.0)) {
            Ok(s) => s,
            Err(e) => return Response::Error(e),
        };
        let peer_name = peer_dev.name.clone();
        let raw_entries: Vec<VaultCipherEntry> = {
            let store = self.vault.borrow();
            store
                .entries
                .values()
                .filter(|e| e.devices.iter().any(|d| d == &peer_name))
                .filter(|e| v2 || !policy_of(&e.name).signed)
                .cloned()
                .collect()
        };
        let mut entries = Vec::with_capacity(raw_entries.len());
        for mut e in raw_entries {
            let Some(plain) = crypto_vault::open(&self_secret, &e.name, &e.sealed) else {
                return Response::Error(internal(format!("Vault 条目 {} 密文校验失败", e.name)));
            };
            let mut peer_salt = [0u8; 16];
            self.system.random(&mut peer_salt);
            e.sealed = crypto_vault::seal(&peer_secret, &e.name, peer_salt, &plain);
            entries.push(e);
        }
        for e in &entries {
            self.audit_vault(peer, PrincipalRef::Device(peer), &e.name, Outcome::Allow);
        }
        wrap(entries)
    }
}
