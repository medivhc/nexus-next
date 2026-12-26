// covers: R408 F408-1
// covers: R407 F407-2

use std::collections::BTreeMap;

use nexus_proxy_core::path_planner::{
    select_optimal_path, ActiveChoice, EgressKind, FailClosedReason, FlowKind, PathCandidate,
    PathHardConstraints, PathHealth, PathStatsTracker, PlanDecision, PlanReason, PlannerConfig,
};

fn cand(id: &str, kind: EgressKind, region: Option<&str>) -> PathCandidate {
    PathCandidate {
        id: id.to_string(),
        kind,
        region: region.map(str::to_string),
        is_exit_capable: true,
        is_mobile_leaf: false,
        metered: false,
    }
}

#[test]
fn overseas_node_prefers_self_direct_zero_overhead_when_healthy() {
    let cfg = PlannerConfig::default();
    let hc = PathHardConstraints::default();
    let candidates = vec![
        cand("self", EgressKind::SelfDirect, Some("JP")),
        cand(
            "mesh-sg",
            EgressKind::MeshExit {
                node_id: "sg-vps".into(),
            },
            Some("SG"),
        ),
        cand(
            "proxy-us",
            EgressKind::ProxyOutbound {
                name: "us-trojan".into(),
            },
            Some("US"),
        ),
    ];
    let mut tracker = PathStatsTracker::new(cfg);
    tracker.record_success("self", 25.0, 0.0, Some(200.0), 1_000);
    tracker.record_success("mesh-sg", 28.0, 0.0, Some(180.0), 1_000);
    tracker.record_success("proxy-us", 26.0, 0.0, Some(180.0), 1_000);

    match select_optimal_path(
        &hc,
        &candidates,
        tracker.snapshot(),
        FlowKind::Interactive,
        None,
        1_100,
        &cfg,
    ) {
        PlanDecision::Selected {
            candidate_id, kind, ..
        } => {
            assert_eq!(candidate_id, "self");
            assert_eq!(kind, EgressKind::SelfDirect);
        }
        other => panic!("expected SelfDirect, got {other:?}"),
    }
}

#[test]
fn degraded_self_direct_fails_over_to_fastest_healthy_exit_and_respects_flow_kind() {
    let cfg = PlannerConfig::default();
    let hc = PathHardConstraints::default();
    let candidates = vec![
        cand("self", EgressKind::SelfDirect, Some("CN")),
        cand(
            "mesh-jp",
            EgressKind::MeshExit {
                node_id: "jp-vps".into(),
            },
            Some("JP"),
        ),
        cand(
            "mesh-us-bw",
            EgressKind::MeshExit {
                node_id: "us-vps".into(),
            },
            Some("US"),
        ),
    ];
    let mut tracker = PathStatsTracker::new(cfg);
    // 国内节点直连被阻断连续失败 -> 熔断冷却
    tracker.record_failure("self", 1_000);
    tracker.record_failure("self", 1_100);
    tracker.record_failure("self", 1_200);
    // jp 低延迟低带宽；us 高延迟大带宽
    tracker.record_success("mesh-jp", 35.0, 0.0, Some(15.0), 1_200);
    tracker.record_success("mesh-us-bw", 130.0, 0.0, Some(500.0), 1_200);

    // 交互流选低 TTFB 的 mesh-jp
    match select_optimal_path(
        &hc,
        &candidates,
        tracker.snapshot(),
        FlowKind::Interactive,
        None,
        1_300,
        &cfg,
    ) {
        PlanDecision::Selected { candidate_id, .. } => assert_eq!(candidate_id, "mesh-jp"),
        other => panic!("expected mesh-jp, got {other:?}"),
    }
    // 大流选高吞吐的 mesh-us-bw
    match select_optimal_path(
        &hc,
        &candidates,
        tracker.snapshot(),
        FlowKind::Bulk,
        None,
        1_300,
        &cfg,
    ) {
        PlanDecision::Selected { candidate_id, .. } => assert_eq!(candidate_id, "mesh-us-bw"),
        other => panic!("expected mesh-us-bw, got {other:?}"),
    }
}

#[test]
fn hysteresis_and_dwell_prevent_flapping_while_circuit_breaker_bypasses_dwell() {
    let cfg = PlannerConfig::default();
    let hc = PathHardConstraints::default();
    let candidates = vec![
        cand(
            "a",
            EgressKind::MeshExit {
                node_id: "a".into(),
            },
            Some("JP"),
        ),
        cand(
            "b",
            EgressKind::MeshExit {
                node_id: "b".into(),
            },
            Some("JP"),
        ),
    ];
    let mut stats = BTreeMap::new();
    stats.insert(
        "a".to_string(),
        PathHealth {
            ewma_ttfb_ms: 50.0,
            last_sample_ms: 10_000,
            ..Default::default()
        },
    );
    stats.insert(
        "b".to_string(),
        PathHealth {
            ewma_ttfb_ms: 46.0, // 仅快 ~6%，不足 15% 滞回阈值
            last_sample_ms: 10_000,
            ..Default::default()
        },
    );
    let active = ActiveChoice {
        candidate_id: "a".into(),
        selected_at_ms: 1_000,
    };

    // 1. 优势不足 15% -> 保持 a
    match select_optimal_path(
        &hc,
        &candidates,
        &stats,
        FlowKind::Interactive,
        Some(&active),
        10_000,
        &cfg,
    ) {
        PlanDecision::Selected {
            candidate_id,
            reason,
            ..
        } => {
            assert_eq!(candidate_id, "a");
            assert_eq!(reason, PlanReason::KeptByHysteresis);
        }
        other => panic!("expected KeptByHysteresis, got {other:?}"),
    }

    // 2. a 进入熔断冷却 -> 即使仍在 5s 驻留期内也立即切换至 b
    stats.get_mut("a").unwrap().cooldown_until_ms = 20_000;
    match select_optimal_path(
        &hc,
        &candidates,
        &stats,
        FlowKind::Interactive,
        Some(&active),
        2_000,
        &cfg,
    ) {
        PlanDecision::Selected {
            candidate_id,
            reason,
            ..
        } => {
            assert_eq!(candidate_id, "b");
            assert_eq!(reason, PlanReason::CircuitBreakerFailover);
        }
        other => panic!("expected CircuitBreakerFailover, got {other:?}"),
    }
}

#[test]
fn r107_hard_constraints_and_mobile_leaf_protection_fail_closed() {
    let cfg = PlannerConfig::default();
    let hc = PathHardConstraints {
        reject: false,
        required_region: Some("JP".into()),
        fixed_exit: None,
    };
    let mut mobile_jp = cand(
        "phone-jp",
        EgressKind::MeshExit {
            node_id: "phone".into(),
        },
        Some("JP"),
    );
    mobile_jp.is_mobile_leaf = true;
    let candidates = vec![
        cand("self-cn", EgressKind::SelfDirect, Some("CN")),
        mobile_jp,
    ];

    // CN 直出不符合 JP 地域，phone-jp 是移动端 Leaf 禁止做出口 -> 必须 fail-closed 拒绝！
    assert_eq!(
        select_optimal_path(
            &hc,
            &candidates,
            &BTreeMap::new(),
            FlowKind::Interactive,
            None,
            1_000,
            &cfg
        ),
        PlanDecision::FailClosed {
            reason: FailClosedReason::NoLegalCandidate
        }
    );

    // 加上合规 JP 服务器但全部处于熔断冷却 -> 必须 fail-closed 拒绝，绝不漂移回 self-cn！
    let candidates_with_server = vec![
        cand("self-cn", EgressKind::SelfDirect, Some("CN")),
        cand(
            "jp-srv",
            EgressKind::MeshExit {
                node_id: "jp-srv".into(),
            },
            Some("JP"),
        ),
    ];
    let mut tracker = PathStatsTracker::new(cfg);
    tracker.record_failure("jp-srv", 1_000);
    tracker.record_failure("jp-srv", 1_100);
    tracker.record_failure("jp-srv", 1_200);
    assert_eq!(
        select_optimal_path(
            &hc,
            &candidates_with_server,
            tracker.snapshot(),
            FlowKind::Interactive,
            None,
            1_500,
            &cfg
        ),
        PlanDecision::FailClosed {
            reason: FailClosedReason::AllCandidatesInCooldown
        }
    );
}

#[test]
fn fixed_exit_rejects_path_id_spoofing_different_exit_identity() {
    let cfg = PlannerConfig::default();
    let hc = PathHardConstraints {
        reject: false,
        required_region: None,
        fixed_exit: Some("east".into()),
    };
    let spoofed_west = cand(
        "east", // 路径 ID 伪装为 east，但真实出口指向 west
        EgressKind::MeshExit {
            node_id: "west".into(),
        },
        Some("US"),
    );
    let real_east = cand(
        "east-fast",
        EgressKind::MeshExit {
            node_id: "east".into(),
        },
        Some("US"),
    );

    // 仅存在伪装路径时必须 fail-closed
    assert_eq!(
        select_optimal_path(
            &hc,
            std::slice::from_ref(&spoofed_west),
            &BTreeMap::new(),
            FlowKind::Interactive,
            None,
            1_000,
            &cfg
        ),
        PlanDecision::FailClosed {
            reason: FailClosedReason::NoLegalCandidate
        }
    );

    // 同时存在更快但伪装的 west 与真实 east 时，仅真实 east 可入选
    let mut stats = BTreeMap::new();
    stats.insert(
        "east".into(),
        PathHealth {
            ewma_ttfb_ms: 5.0,
            last_sample_ms: 1_000,
            ..Default::default()
        },
    );
    stats.insert(
        "east-fast".into(),
        PathHealth {
            ewma_ttfb_ms: 40.0,
            last_sample_ms: 1_000,
            ..Default::default()
        },
    );
    match select_optimal_path(
        &hc,
        &[spoofed_west, real_east],
        &stats,
        FlowKind::Interactive,
        None,
        1_000,
        &cfg,
    ) {
        PlanDecision::Selected {
            candidate_id, kind, ..
        } => {
            assert_eq!(candidate_id, "east-fast");
            assert_eq!(
                kind,
                EgressKind::MeshExit {
                    node_id: "east".into()
                }
            );
        }
        other => panic!("expected east-fast, got {other:?}"),
    }
}
