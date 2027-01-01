//! 移动端公共轻量内核规格测试：4 档电源、单长连 Push、UID 缓存与 25 MiB 预算（R409–R410）。
// covers: R409 F409-1, F409-2
// covers: R410 F410-1

use nexus_mesh_core::types::{NodeRole, PowerProfile};
use nexus_mobile_core::budget::{
    BudgetVerdict, IOS_NE_HARD_LIMIT_BYTES, MOBILE_RSS_SOFT_LIMIT_BYTES, MemoryFootprint,
};
use nexus_mobile_core::power::{
    AutoPowerRules, DeviceEnvironment, MobilePowerPolicy, resolve_effective_policy,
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

#[test]
fn f410_1_uid_cache_true_lru_bounded_order_and_fail_closed_empty_package() {
    let mut cache = UidPackageCache::new(16, 60_000);
    assert_eq!(cache.cap(), 16);

    // 1. 填满 16 项：UID 1000..1016
    for uid in 1000..1016u32 {
        cache.insert(uid, format!("com.example.app{uid}"), 1_000);
    }
    assert_eq!(cache.len(), 16);
    assert_eq!(cache.order_len(), 16);

    // 2. 访问最老的 UID 1000，将其提升为 MRU
    assert_eq!(cache.get(1000, 2_000), Some("com.example.app1000"));
    // 再插入新 UID 2000：应驱逐第二老的 UID 1001，而不是热 UID 1000
    cache.insert(2000, "com.example.new", 2_000);
    assert_eq!(cache.len(), 16);
    assert_eq!(cache.order_len(), 16);
    assert_eq!(cache.get(1000, 2_001), Some("com.example.app1000"));
    assert_eq!(cache.get(1001, 2_001), None);
    assert_eq!(cache.get(2000, 2_001), Some("com.example.new"));

    // 3. 覆盖已有 UID 也提升为 MRU，不增长 order
    cache.insert(1002, "com.example.app1002.v2", 2_002);
    assert_eq!(cache.len(), 16);
    assert_eq!(cache.order_len(), 16);
    cache.insert(2001, "com.example.new2", 2_003);
    assert_eq!(cache.get(1002, 2_004), Some("com.example.app1002.v2"));
    assert_eq!(cache.get(1003, 2_004), None);

    // 4. 空包名/纯空白 fail-closed：拒绝写入，并清除该 UID 旧条目
    cache.insert(1000, "   ", 2_005);
    assert_eq!(cache.get(1000, 2_006), None);
    assert_eq!(cache.len(), cache.order_len());

    // 5. 1000 轮 TTL 过期 + invalidate_uid + 重写压力测试：order 严格等于 map 长度且 <= cap
    let mut now = 10_000u64;
    for cycle in 0..1000u32 {
        let uid = 3000 + (cycle % 24);
        cache.insert(uid, format!("com.stress.pkg{uid}"), now);
        assert_eq!(cache.order_len(), cache.len());
        assert!(cache.order_len() <= cache.cap());
        if cycle % 3 == 0 {
            cache.invalidate_uid(uid);
            assert_eq!(cache.order_len(), cache.len());
        } else if cycle % 5 == 0 {
            now += 70_000;
            assert_eq!(cache.get(uid, now), None);
            assert_eq!(cache.order_len(), cache.len());
        }
        now += 100;
    }

    // 6. shrink_to 与 purge_expired 维护不变量
    for uid in 4000..4016u32 {
        cache.insert(uid, format!("com.shrink.p{uid}"), now);
    }
    assert_eq!(cache.len(), 16);
    let evicted = cache.shrink_to(4);
    assert_eq!(evicted, 12);
    assert_eq!(cache.len(), 4);
    assert_eq!(cache.order_len(), 4);
    let purged = cache.purge_expired(now + 100_000);
    assert_eq!(purged, 4);
    assert!(cache.is_empty());
    assert_eq!(cache.order_len(), 0);
}

#[test]
fn f409_1_power_profile_parsing_legacy_mapping_and_wakeup_budgets() {
    use nexus_mobile_core::power::{
        legacy_power_mode_name, parse_power_profile, power_profile_name,
    };

    for (raw, expected) in [
        ("ultra_save_leaf", PowerProfile::UltraSaveLeaf),
        ("Ultra-Save/Leaf", PowerProfile::UltraSaveLeaf),
        ("powersave", PowerProfile::UltraSaveLeaf),
        ("leaf", PowerProfile::UltraSaveLeaf),
        ("balanced_smart", PowerProfile::BalancedSmart),
        ("balanced", PowerProfile::BalancedSmart),
        ("always_on_mesh", PowerProfile::AlwaysOnMesh),
        ("realtime", PowerProfile::AlwaysOnMesh),
        ("on_demand_extreme", PowerProfile::OnDemandExtreme),
        ("extreme", PowerProfile::OnDemandExtreme),
    ] {
        assert_eq!(parse_power_profile(raw), Some(expected), "raw={raw}");
    }
    assert_eq!(parse_power_profile("unknown_mode"), None);
    assert_eq!(parse_power_profile(""), None);

    for profile in [
        PowerProfile::UltraSaveLeaf,
        PowerProfile::BalancedSmart,
        PowerProfile::AlwaysOnMesh,
        PowerProfile::OnDemandExtreme,
    ] {
        let name = power_profile_name(profile);
        assert_eq!(parse_power_profile(name), Some(profile));
        let policy = MobilePowerPolicy::for_profile(profile);
        assert_eq!(policy.profile_name(), name);
        assert_eq!(policy.node_role_name(), "leaf");
        assert!(!policy.allow_transit);
        assert!(!policy.idle_poll_timers_enabled);
        let idle_ms = policy.idle_status_poll_interval_ms();
        let wakeups_per_min = 60_000.0 / idle_ms as f32;
        assert!(
            wakeups_per_min <= policy.max_idle_wakeups_per_min + 1e-4,
            "profile={name} idle_ms={idle_ms} wakeups={wakeups_per_min} > {}",
            policy.max_idle_wakeups_per_min
        );
        assert!(policy.busy_status_poll_interval_ms(0) == 5_000);
        assert!(policy.busy_status_poll_interval_ms(16) >= 30_000);
    }

    assert_eq!(
        legacy_power_mode_name(PowerProfile::UltraSaveLeaf),
        "powersave"
    );
    assert_eq!(
        legacy_power_mode_name(PowerProfile::OnDemandExtreme),
        "powersave"
    );
    assert_eq!(
        legacy_power_mode_name(PowerProfile::BalancedSmart),
        "balanced"
    );
    assert_eq!(
        legacy_power_mode_name(PowerProfile::AlwaysOnMesh),
        "realtime"
    );
}

#[test]
fn f410_1_budget_trim_action_and_push_inbox_trim() {
    use nexus_mobile_core::budget::TrimAction;

    let ok = MemoryFootprint {
        base_runtime_bytes: 10 * 1024 * 1024,
        ..Default::default()
    };
    assert_eq!(ok.evaluate().label(), "within_soft_budget");
    assert!(!ok.evaluate().trim_recommended());
    assert_eq!(ok.recommended_trim_action(None), TrimAction::None);
    assert_eq!(
        ok.recommended_trim_action(Some(5)),
        TrimAction::PurgeExpired
    );
    assert!(matches!(
        ok.recommended_trim_action(Some(10)),
        TrimAction::TrimModerate { .. }
    ));
    assert!(matches!(
        ok.recommended_trim_action(Some(20)),
        TrimAction::TrimModerate { .. }
    ));
    assert_eq!(
        ok.recommended_trim_action(Some(15)),
        TrimAction::TrimCritical
    );
    assert_eq!(
        ok.recommended_trim_action(Some(80)),
        TrimAction::TrimCritical
    );

    let over_soft = MemoryFootprint {
        base_runtime_bytes: 28 * 1024 * 1024,
        ..Default::default()
    };
    assert!(over_soft.evaluate().trim_recommended());
    assert!(matches!(
        over_soft.recommended_trim_action(None),
        TrimAction::TrimModerate { .. }
    ));

    let over_hard = MemoryFootprint {
        base_runtime_bytes: IOS_NE_HARD_LIMIT_BYTES,
        ..Default::default()
    };
    assert_eq!(
        over_hard.recommended_trim_action(None),
        TrimAction::TrimCritical
    );

    let mut inbox = MobilePushInbox::new();
    for id in 1..=200u64 {
        assert!(inbox.on_push(PushEnvelope {
            event_id: id,
            payload: PushPayload::PeerWake {
                peer_short_hex: format!("{id:08x}"),
            },
        }));
    }
    assert_eq!(inbox.seen_len(), 200);
    inbox.trim_history(64);
    assert_eq!(inbox.seen_len(), 64);
    assert_eq!(inbox.pending_len(), 128);
    inbox.clear_seen_history();
    assert_eq!(inbox.seen_len(), 0);
    assert_eq!(inbox.pending_len(), 128);
}
