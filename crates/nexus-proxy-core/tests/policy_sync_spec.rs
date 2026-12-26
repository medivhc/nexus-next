// covers: R408 F408-1
// covers: R409 F409-2

use std::collections::BTreeMap;

use nexus_proxy_core::policy_sync::{
    GlobalPolicySnapshot, LocalPolicyOverride, LocalPowerProfile, PolicySyncState,
    SignedPolicyEnvelope, SyncError, SyncedRule,
};
use ring::signature::{Ed25519KeyPair, KeyPair};

fn kp(seed: u8) -> Ed25519KeyPair {
    Ed25519KeyPair::from_seed_unchecked(&[seed; 32]).unwrap()
}

fn pubkey_bytes(k: &Ed25519KeyPair) -> [u8; 32] {
    k.public_key().as_ref().try_into().unwrap()
}

fn sample_snapshot(net: &str, rev: u64, rejects: &[&str], region: &str) -> GlobalPolicySnapshot {
    let mut regions = BTreeMap::new();
    regions.insert("bank.test".to_string(), region.to_string());
    GlobalPolicySnapshot {
        network_id: net.to_string(),
        revision: rev,
        issued_at_ms: 1_700_000_000_000 + rev * 1000,
        reject_suffixes: rejects.iter().map(|s| (*s).to_string()).collect(),
        r107_region_rules: regions,
        r107_fixed_exit_rules: BTreeMap::new(),
        proxy_rules: vec![SyncedRule {
            kind: "DOMAIN-SUFFIX".to_string(),
            pattern: "example.com".to_string(),
            action: "PROXY".to_string(),
            no_resolve: false,
        }],
        default_action: "DIRECT".to_string(),
    }
}

#[test]
fn signed_policy_sync_merges_global_and_local_layers_and_emits_delta() {
    let admin = kp(1);
    let mut local = LocalPolicyOverride::new("phone-1", LocalPowerProfile::UltraSaveLeaf);
    local.extra_reject_suffixes.push("ads.local".to_string());
    local.excluded_cidrs.push("192.168.10.0/24".to_string());
    local
        .app_overrides
        .insert("com.example.chat".to_string(), "DIRECT".to_string());

    let mut state = PolicySyncState::new("home-net", [pubkey_bytes(&admin)], local);
    // 离线初始状态 fail-closed（default_action = REJECT）
    assert_eq!(state.effective_policy().default_action, "REJECT");

    let s1 = sample_snapshot("home-net", 1, &["malware.test"], "JP");
    let e1 = SignedPolicyEnvelope::sign(s1, &admin).unwrap();
    let (eff1, delta1) = state.apply_envelope(&e1).unwrap();
    assert!(delta1.is_none());
    assert_eq!(eff1.revision, 1);
    assert!(eff1.reject_suffixes.contains("malware.test"));
    assert!(eff1.reject_suffixes.contains("ads.local"));
    assert_eq!(eff1.power_profile, LocalPowerProfile::UltraSaveLeaf);
    assert_eq!(eff1.excluded_cidrs, vec!["192.168.10.0/24".to_string()]);
    assert_eq!(
        eff1.app_overrides
            .get("com.example.chat")
            .map(String::as_str),
        Some("DIRECT")
    );

    // 增量更新到 revision=2（新增 reject、变更 region）
    let s2 = sample_snapshot("home-net", 2, &["malware.test", "tracker.test"], "SG");
    let e2 = SignedPolicyEnvelope::sign(s2, &admin).unwrap();
    let (eff2, delta2) = state.apply_envelope(&e2).unwrap();
    let d = delta2.unwrap();
    assert_eq!(d.from_revision, 1);
    assert_eq!(d.to_revision, 2);
    assert_eq!(d.added_rejects, vec!["tracker.test".to_string()]);
    assert_eq!(
        d.changed_region_rules.get("bank.test"),
        Some(&Some("SG".to_string()))
    );
    // 本机省电档位与覆写不会被远端覆盖
    assert_eq!(eff2.power_profile, LocalPowerProfile::UltraSaveLeaf);
    assert!(eff2.reject_suffixes.contains("ads.local"));
}

#[test]
fn policy_sync_rejects_wrong_network_unauthorized_signer_tamper_and_rollback() {
    let admin = kp(1);
    let rogue = kp(9);
    let local = LocalPolicyOverride::new("laptop-1", LocalPowerProfile::BalancedSmart);
    let mut state = PolicySyncState::new("home-net", [pubkey_bytes(&admin)], local);

    // 1. 错误 network_id -> WrongNetwork
    let wrong_net =
        SignedPolicyEnvelope::sign(sample_snapshot("other-net", 1, &[], "JP"), &admin).unwrap();
    assert_eq!(
        state.apply_envelope(&wrong_net),
        Err(SyncError::WrongNetwork)
    );

    // 2. 未授权签名者 -> UnauthorizedSigner
    let unauth =
        SignedPolicyEnvelope::sign(sample_snapshot("home-net", 1, &[], "JP"), &rogue).unwrap();
    assert_eq!(
        state.apply_envelope(&unauth),
        Err(SyncError::UnauthorizedSigner)
    );

    // 3. 篡改载荷 -> InvalidSignature
    let mut tampered =
        SignedPolicyEnvelope::sign(sample_snapshot("home-net", 1, &["bad.test"], "JP"), &admin)
            .unwrap();
    tampered.snapshot.reject_suffixes.clear();
    assert_eq!(
        state.apply_envelope(&tampered),
        Err(SyncError::InvalidSignature)
    );
    assert_eq!(state.last_revision(), 0);

    // 4. 合法 revision=5 生效后，拒绝相同或更低 revision（防回滚）
    let e5 =
        SignedPolicyEnvelope::sign(sample_snapshot("home-net", 5, &["bad.test"], "JP"), &admin)
            .unwrap();
    assert!(state.apply_envelope(&e5).is_ok());
    let e5_dup =
        SignedPolicyEnvelope::sign(sample_snapshot("home-net", 5, &[], "US"), &admin).unwrap();
    let e4_old =
        SignedPolicyEnvelope::sign(sample_snapshot("home-net", 4, &[], "US"), &admin).unwrap();
    assert_eq!(
        state.apply_envelope(&e5_dup),
        Err(SyncError::StaleOrRollbackRevision)
    );
    assert_eq!(
        state.apply_envelope(&e4_old),
        Err(SyncError::StaleOrRollbackRevision)
    );
    // 失败后原策略必须保持不变
    assert_eq!(state.last_revision(), 5);
    assert!(state
        .effective_policy()
        .reject_suffixes
        .contains("bad.test"));
    assert_eq!(
        state
            .effective_policy()
            .r107_region_rules
            .get("bank.test")
            .map(String::as_str),
        Some("JP")
    );
}
