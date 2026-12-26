//! 零信任跨设备签名增量策略同步（Track B：`R406`–`R409`）。
//!
//! 解决传统 Clash “配置不同步、改一处需逐台修改”的痛点，并保持移动端省电与零信任安全：
//! - **端到端 Ed25519 验签**：所有全局策略必须由授权公钥签发，绑定 `network_id` 防跨网重放；
//! - **严格单调 `revision`**：拒绝相同或更低版本号，防止降级/回滚攻击；
//! - **全局同步 × 本地覆写分层**：`power_profile`、`excluded_cidrs`、`app_overrides` 严格保留在本机；
//!   本地 `extra_reject_suffixes` 只能与全局并集**收紧**，不得删除全局 `Reject` 或 `R107` 硬约束；
//! - **增量差异 [`PolicyDelta`]**：供单长连 Push 通知后按需拉取最小变更，避免高频全量轮询。

use std::collections::{BTreeMap, BTreeSet};

use ring::signature::{Ed25519KeyPair, KeyPair, UnparsedPublicKey, ED25519};
use serde::{Deserialize, Serialize};

/// 同步规则条目（确定性可序列化，用于签名与增量同步）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncedRule {
    pub kind: String,
    pub pattern: String,
    pub action: String,
    pub no_resolve: bool,
}

/// 全局同步策略快照（由授权管理节点签名，跨设备同步）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GlobalPolicySnapshot {
    pub network_id: String,
    pub revision: u64,
    pub issued_at_ms: u64,
    pub reject_suffixes: Vec<String>,
    pub r107_region_rules: BTreeMap<String, String>,
    pub r107_fixed_exit_rules: BTreeMap<String, String>,
    pub proxy_rules: Vec<SyncedRule>,
    pub default_action: String,
}

impl GlobalPolicySnapshot {
    /// 生成确定性规范化字节串供 Ed25519 签名与验签（与 JSON 字段顺序无关）。
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(256);
        out.extend_from_slice(b"NXP2-POLICY-V1\0");
        write_str(&mut out, &self.network_id);
        out.extend_from_slice(&self.revision.to_le_bytes());
        out.extend_from_slice(&self.issued_at_ms.to_le_bytes());
        out.extend_from_slice(&(self.reject_suffixes.len() as u32).to_le_bytes());
        for s in &self.reject_suffixes {
            write_str(&mut out, s);
        }
        write_map(&mut out, &self.r107_region_rules);
        write_map(&mut out, &self.r107_fixed_exit_rules);
        out.extend_from_slice(&(self.proxy_rules.len() as u32).to_le_bytes());
        for r in &self.proxy_rules {
            write_str(&mut out, &r.kind);
            write_str(&mut out, &r.pattern);
            write_str(&mut out, &r.action);
            out.push(u8::from(r.no_resolve));
        }
        write_str(&mut out, &self.default_action);
        out
    }
}

fn write_str(out: &mut Vec<u8>, s: &str) {
    out.extend_from_slice(&(s.len() as u32).to_le_bytes());
    out.extend_from_slice(s.as_bytes());
}

fn write_map(out: &mut Vec<u8>, map: &BTreeMap<String, String>) {
    out.extend_from_slice(&(map.len() as u32).to_le_bytes());
    for (k, v) in map {
        write_str(out, k);
        write_str(out, v);
    }
}

/// 签名后的策略信封。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedPolicyEnvelope {
    pub snapshot: GlobalPolicySnapshot,
    pub signer_pubkey: [u8; 32],
    pub signature: [u8; 64],
}

impl SignedPolicyEnvelope {
    /// 使用 Ed25519 密钥对策略快照签名。
    pub fn sign(snapshot: GlobalPolicySnapshot, keypair: &Ed25519KeyPair) -> Option<Self> {
        let msg = snapshot.canonical_bytes();
        let sig = keypair.sign(&msg);
        let pub_bytes: [u8; 32] = keypair.public_key().as_ref().try_into().ok()?;
        let sig_bytes: [u8; 64] = sig.as_ref().try_into().ok()?;
        Some(Self {
            snapshot,
            signer_pubkey: pub_bytes,
            signature: sig_bytes,
        })
    }
}

/// 策略同步拒绝原因（fail-closed）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyncError {
    WrongNetwork,
    UnauthorizedSigner,
    InvalidSignature,
    StaleOrRollbackRevision,
    InvalidPolicy,
}

/// 设备本地省电档位（绝不被远端全局策略覆盖）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum LocalPowerProfile {
    #[default]
    UltraSaveLeaf,
    BalancedSmart,
    AlwaysOnMesh,
    OnDemandExtreme,
}

/// 设备本地覆写层（永不被跨设备同步覆盖）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalPolicyOverride {
    pub device_id: String,
    pub power_profile: LocalPowerProfile,
    /// 本机额外拒绝域名后缀（只能与全局并集收紧，不可削弱全局 `Reject`）。
    pub extra_reject_suffixes: Vec<String>,
    pub excluded_cidrs: Vec<String>,
    pub app_overrides: BTreeMap<String, String>,
}

impl LocalPolicyOverride {
    pub fn new(device_id: impl Into<String>, power_profile: LocalPowerProfile) -> Self {
        Self {
            device_id: device_id.into(),
            power_profile,
            extra_reject_suffixes: Vec::new(),
            excluded_cidrs: Vec::new(),
            app_overrides: BTreeMap::new(),
        }
    }
}

/// 合并后的设备生效策略（全局已验签策略 + 本机覆写）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EffectivePolicy {
    pub revision: u64,
    pub reject_suffixes: BTreeSet<String>,
    pub r107_region_rules: BTreeMap<String, String>,
    pub r107_fixed_exit_rules: BTreeMap<String, String>,
    pub proxy_rules: Vec<SyncedRule>,
    pub default_action: String,
    pub power_profile: LocalPowerProfile,
    pub excluded_cidrs: Vec<String>,
    pub app_overrides: BTreeMap<String, String>,
}

/// 增量变更摘要（供 Push 唤醒后按需拉取/审计）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyDelta {
    pub from_revision: u64,
    pub to_revision: u64,
    pub added_rejects: Vec<String>,
    pub removed_rejects: Vec<String>,
    pub changed_region_rules: BTreeMap<String, Option<String>>,
    pub changed_fixed_exits: BTreeMap<String, Option<String>>,
    pub rules_changed: bool,
    pub default_action_changed: bool,
}

pub fn compute_delta(from: &GlobalPolicySnapshot, to: &GlobalPolicySnapshot) -> PolicyDelta {
    let old_rej: BTreeSet<&str> = from.reject_suffixes.iter().map(String::as_str).collect();
    let new_rej: BTreeSet<&str> = to.reject_suffixes.iter().map(String::as_str).collect();
    let added_rejects = new_rej
        .difference(&old_rej)
        .map(|s| (*s).to_string())
        .collect();
    let removed_rejects = old_rej
        .difference(&new_rej)
        .map(|s| (*s).to_string())
        .collect();

    let mut changed_region_rules = BTreeMap::new();
    for (k, v) in &to.r107_region_rules {
        if from.r107_region_rules.get(k) != Some(v) {
            changed_region_rules.insert(k.clone(), Some(v.clone()));
        }
    }
    for k in from.r107_region_rules.keys() {
        if !to.r107_region_rules.contains_key(k) {
            changed_region_rules.insert(k.clone(), None);
        }
    }

    let mut changed_fixed_exits = BTreeMap::new();
    for (k, v) in &to.r107_fixed_exit_rules {
        if from.r107_fixed_exit_rules.get(k) != Some(v) {
            changed_fixed_exits.insert(k.clone(), Some(v.clone()));
        }
    }
    for k in from.r107_fixed_exit_rules.keys() {
        if !to.r107_fixed_exit_rules.contains_key(k) {
            changed_fixed_exits.insert(k.clone(), None);
        }
    }

    PolicyDelta {
        from_revision: from.revision,
        to_revision: to.revision,
        added_rejects,
        removed_rejects,
        changed_region_rules,
        changed_fixed_exits,
        rules_changed: from.proxy_rules != to.proxy_rules,
        default_action_changed: from.default_action != to.default_action,
    }
}

/// 单设备的策略同步状态机（离线保留最后一份已验签全局快照）。
#[derive(Debug, Clone)]
pub struct PolicySyncState {
    network_id: String,
    authorized_signers: BTreeSet<[u8; 32]>,
    current_global: Option<GlobalPolicySnapshot>,
    local_override: LocalPolicyOverride,
}

impl PolicySyncState {
    pub fn new(
        network_id: impl Into<String>,
        authorized_signers: impl IntoIterator<Item = [u8; 32]>,
        local_override: LocalPolicyOverride,
    ) -> Self {
        Self {
            network_id: network_id.into(),
            authorized_signers: authorized_signers.into_iter().collect(),
            current_global: None,
            local_override,
        }
    }

    pub fn last_revision(&self) -> u64 {
        self.current_global.as_ref().map_or(0, |s| s.revision)
    }

    pub fn current_global(&self) -> Option<&GlobalPolicySnapshot> {
        self.current_global.as_ref()
    }

    pub fn local_override(&self) -> &LocalPolicyOverride {
        &self.local_override
    }

    pub fn update_local_override(&mut self, next: LocalPolicyOverride) {
        self.local_override = next;
    }

    /// 校验并原子应用新的签名策略信封；失败时保持原快照不变（fail-closed）。
    pub fn apply_envelope(
        &mut self,
        env: &SignedPolicyEnvelope,
    ) -> Result<(EffectivePolicy, Option<PolicyDelta>), SyncError> {
        if env.snapshot.network_id != self.network_id {
            return Err(SyncError::WrongNetwork);
        }
        if !self.authorized_signers.contains(&env.signer_pubkey) {
            return Err(SyncError::UnauthorizedSigner);
        }
        let msg = env.snapshot.canonical_bytes();
        let peer_key = UnparsedPublicKey::new(&ED25519, env.signer_pubkey);
        peer_key
            .verify(&msg, &env.signature)
            .map_err(|_| SyncError::InvalidSignature)?;

        if env.snapshot.revision <= self.last_revision() {
            return Err(SyncError::StaleOrRollbackRevision);
        }

        let delta = self
            .current_global
            .as_ref()
            .map(|prev| compute_delta(prev, &env.snapshot));
        self.current_global = Some(env.snapshot.clone());
        Ok((self.effective_policy(), delta))
    }

    /// 计算当前生效策略（全局已验签策略 + 本地覆写；全局 `Reject` 与 `R107` 不可被本地削弱）。
    pub fn effective_policy(&self) -> EffectivePolicy {
        let mut reject_suffixes: BTreeSet<String> = self
            .local_override
            .extra_reject_suffixes
            .iter()
            .map(|s| s.to_ascii_lowercase())
            .collect();
        if let Some(ref g) = self.current_global {
            for s in &g.reject_suffixes {
                reject_suffixes.insert(s.to_ascii_lowercase());
            }
            EffectivePolicy {
                revision: g.revision,
                reject_suffixes,
                r107_region_rules: g.r107_region_rules.clone(),
                r107_fixed_exit_rules: g.r107_fixed_exit_rules.clone(),
                proxy_rules: g.proxy_rules.clone(),
                default_action: g.default_action.clone(),
                power_profile: self.local_override.power_profile,
                excluded_cidrs: self.local_override.excluded_cidrs.clone(),
                app_overrides: self.local_override.app_overrides.clone(),
            }
        } else {
            EffectivePolicy {
                revision: 0,
                reject_suffixes,
                r107_region_rules: BTreeMap::new(),
                r107_fixed_exit_rules: BTreeMap::new(),
                proxy_rules: Vec::new(),
                default_action: "REJECT".to_string(),
                power_profile: self.local_override.power_profile,
                excluded_cidrs: self.local_override.excluded_cidrs.clone(),
                app_overrides: self.local_override.app_overrides.clone(),
            }
        }
    }
}
