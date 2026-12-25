//! 移动端公共轻量内核规格测试：4 档电源、单长连 Push、UID 缓存与 25 MiB 预算（R409–R410）。
// covers: R409 F409-1, F409-2
// covers: R410 F410-1

use nexus_mesh_core::types::{NodeRole, PowerProfile};
use nexus_mobile_core::budget::{
    BudgetVerdict, MemoryFootprint, IOS_NE_HARD_LIMIT_BYTES, MOBILE_RSS_SOFT_LIMIT_BYTES,
};
use nexus_mobile_core::power::{
    resolve_effective_policy, AutoPowerRules, DeviceEnvironment, MobilePowerPolicy,
};
use nexus_mobile_core::push_hub::{MobilePushInbox, PushEnvelope, PushPayload};
use nexus_mobile_core::uid_cache::UidPackageCache;

#[test]
fn f409_1_and_2_four_power_profiles_auto_switch_and_zero_polling_invariants() {
    // 全部 4 档移动端策略均严格禁止高频后台轮询、禁止默认中转、空闲新建 TLS 握手 = 0
    for profile in [
        PowerProfile::UltraSaveLeaf,
        PowerProfile::BalancedSmart,
        PowerProfile::AlwaysOnMesh,
        PowerProfile::OnDemandExtreme,
    ] {
        let pol = MobilePowerPolicy::for_profile(profile);
        assert_eq!(pol.node_role, NodeRole::Leaf);
        assert!(!pol.allow_transit);
        assert!(!pol.idle_poll_timers_enabled);
        assert_eq!(pol.max_idle_tls_handshakes_per_hour, 0);
    }

    let ultra = MobilePowerPolicy::for_profile(PowerProfile::UltraSaveLeaf);
    assert!(ultra.use_single_push_channel);
    assert!(ultra.lazy_p2p_punch_on_traffic);
    assert!(ultra.max_idle_wakeups_per_min <= 1.0);
    assert_eq!(ultra.nat_keepalive_range_secs, (45, 180));

    let rules = AutoPowerRules::default();
    // 1. 充电 + Wi-Fi → BalancedSmart
    let p_chg = resolve_effective_policy(
        rules,
        DeviceEnvironment {
            charging: true,
            on_wifi: true,
            screen_on: true,
            screen_off_secs: 0,
            battery_pct: 80,
        },
    );
    assert_eq!(p_chg.profile, PowerProfile::BalancedSmart);

    // 2. 拔电 + 息屏 3 分钟 → UltraSaveLeaf
    let p_off = resolve_effective_policy(
        rules,
        DeviceEnvironment {
            charging: false,
            on_wifi: false,
            screen_on: false,
            screen_off_secs: 200,
            battery_pct: 65,
        },
    );
    assert_eq!(p_off.profile, PowerProfile::UltraSaveLeaf);

    // 3. 拔电 + 电量 <= 20% → OnDemandExtreme（隧道彻底休眠）
    let p_low = resolve_effective_policy(
        rules,
        DeviceEnvironment {
            charging: false,
            on_wifi: false,
            screen_on: true,
            screen_off_secs: 0,
            battery_pct: 15,
        },
    );
    assert_eq!(p_low.profile, PowerProfile::OnDemandExtreme);
    assert!(p_low.dormant_tunnel_when_idle);

    // 4. 关闭自动切换时固定保持用户指定档位
    let manual = AutoPowerRules {
        base_profile: PowerProfile::AlwaysOnMesh,
        auto_switch_enabled: false,
        ..Default::default()
    };
    let p_man = resolve_effective_policy(
        manual,
        DeviceEnvironment {
            charging: false,
            on_wifi: false,
            screen_on: false,
            screen_off_secs: 600,
            battery_pct: 10,
        },
    );
    assert_eq!(p_man.profile, PowerProfile::AlwaysOnMesh);
}

#[test]
fn f409_2_single_push_inbox_dedup_and_monotonic_revisions() {
    let mut inbox = MobilePushInbox::new();
    assert!(inbox.on_push(PushEnvelope {
        event_id: 1,
        payload: PushPayload::ApprovalPending {
            approval_id: "ap-1".into(),
            requester: "laptop".into(),
            summary: "exec ls".into(),
        },
    }));
    // 重复 event_id 幂等丢弃
    assert!(!inbox.on_push(PushEnvelope {
        event_id: 1,
        payload: PushPayload::ApprovalPending {
            approval_id: "ap-1".into(),
            requester: "laptop".into(),
            summary: "exec ls".into(),
        },
    }));
    // 策略版本单调递增，陈旧版本丢弃
    assert!(inbox.on_push(PushEnvelope {
        event_id: 2,
        payload: PushPayload::PolicyRevision { revision: 10 },
    }));
    assert!(!inbox.on_push(PushEnvelope {
        event_id: 3,
        payload: PushPayload::PolicyRevision { revision: 9 },
    }));
    assert_eq!(inbox.pending_len(), 2);
    assert_eq!(inbox.drain_all().len(), 2);
    assert_eq!(inbox.pending_len(), 0);
}

#[test]
fn f410_1_uid_cache_ttl_invalidation_and_25mib_ios_budget_guard() {
    let mut cache = UidPackageCache::new(32, 60_000);
    assert_eq!(cache.get(10123, 1_000), None);
    cache.insert(10123, "com.example.browser", 1_000);
    assert_eq!(cache.get(10123, 30_000), Some("com.example.browser"));
    // 60s TTL 过期失效
    assert_eq!(cache.get(10123, 61_000), None);
    // 广播立即失效
    cache.insert(10123, "com.example.browser", 70_000);
    cache.invalidate_uid(10123);
    assert_eq!(cache.get(10123, 70_001), None);

    // 稳态移动端内存预算（mmap 只读规则不计入私有堆）：严格落在 25 MiB 软红线内
    let healthy = MemoryFootprint {
        base_runtime_bytes: 12 * 1024 * 1024,
        fakeip_pool_bytes: 512 * 1024,
        uid_cache_bytes: cache.estimated_bytes(),
        push_inbox_bytes: 32 * 1024,
        session_tables_bytes: 2 * 1024 * 1024,
        mmap_readonly_bytes: 18 * 1024 * 1024,
    };
    assert!(healthy.private_heap_bytes() < MOBILE_RSS_SOFT_LIMIT_BYTES);
    assert!(matches!(
        healthy.evaluate(),
        BudgetVerdict::WithinSoftBudget { .. }
    ));

    // 超 25 MiB 软红线告警，超 iOS 50 MiB 硬上限阻断
    let over_soft = MemoryFootprint {
        base_runtime_bytes: 30 * 1024 * 1024,
        ..Default::default()
    };
    assert!(matches!(
        over_soft.evaluate(),
        BudgetVerdict::OverSoftBudgetTrimRecommended { .. }
    ));

    let over_ios = MemoryFootprint {
        base_runtime_bytes: IOS_NE_HARD_LIMIT_BYTES,
        ..Default::default()
    };
    assert!(matches!(
        over_ios.evaluate(),
        BudgetVerdict::ExceedsIosHardLimit { .. }
    ));
}
