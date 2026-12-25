//! STUN NAT 类型探测与全套 NAT 打洞规划状态机（R403 / F403-1, F403-2）。
//!
//! 支持：
//! - 锥形 NAT（Open / FullCone / RestrictedCone / PortRestrictedCone）并发 UDP 打洞；
//! - 对称 NAT 端口步长检测 + 生日悖论/步长预测批量打洞（严格受功耗档位发包预算与冷却约束）；
//! - UDP 不可达/耗尽时回退 TCP 同时打开（Simultaneous Open）与 `nexus-relay` 443 复用中继。

use crate::types::PowerProfile;

/// STUN 观测到的单次公网映射样本（纯数据，不依赖 `std::net`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StunObservation {
    pub stun_server_id: u16,
    pub local_port: u16,
    pub mapped_ip: [u8; 4],
    pub mapped_port: u16,
    pub same_ip_as_local: bool,
    pub unsolicited_from_other_ip_ok: bool,
    pub unsolicited_from_other_port_ok: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NatType {
    Unknown,
    OpenInternet,
    FullCone,
    RestrictedCone,
    PortRestrictedCone,
    Symmetric {
        /// 连续观测到的端口分配步长（如 +1 / +2），`None` 表示随机分配。
        port_stride: Option<i32>,
    },
}

/// 根据多台 STUN 服务器的观测结果判定 NAT 类型与对称 NAT 端口步长。
pub fn classify_nat(samples: &[StunObservation]) -> NatType {
    if samples.is_empty() {
        return NatType::Unknown;
    }
    if samples.iter().all(|s| s.same_ip_as_local) {
        return NatType::OpenInternet;
    }

    // 同一本地端口连向不同 STUN 服务端时，若映射端口或 IP 发生变化即为对称 NAT。
    let first = samples[0];
    let mut ports_for_same_local: Vec<u16> = samples
        .iter()
        .filter(|s| s.local_port == first.local_port)
        .map(|s| s.mapped_port)
        .collect();
    let distinct_ports = {
        let mut uniq = ports_for_same_local.clone();
        uniq.sort_unstable();
        uniq.dedup();
        uniq.len()
    };
    let distinct_ips = samples.iter().any(|s| s.mapped_ip != first.mapped_ip);

    if distinct_ports > 1 || distinct_ips {
        let stride = detect_port_stride(&mut ports_for_same_local);
        return NatType::Symmetric {
            port_stride: stride,
        };
    }

    if samples.iter().any(|s| s.unsolicited_from_other_ip_ok) {
        NatType::FullCone
    } else if samples.iter().any(|s| s.unsolicited_from_other_port_ok) {
        NatType::RestrictedCone
    } else {
        NatType::PortRestrictedCone
    }
}

fn detect_port_stride(ports: &mut [u16]) -> Option<i32> {
    if ports.len() < 3 {
        if ports.len() == 2 {
            let d = ports[1] as i32 - ports[0] as i32;
            if d != 0 && d.abs() <= 16 {
                return Some(d);
            }
        }
        return None;
    }
    let first_diff = ports[1] as i32 - ports[0] as i32;
    if first_diff == 0 || first_diff.abs() > 16 {
        return None;
    }
    for w in ports.windows(2) {
        if (w[1] as i32 - w[0] as i32) != first_diff {
            return None;
        }
    }
    Some(first_diff)
}

/// 按功耗档位派生的打洞预算（R403 / F403-2）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PunchBudget {
    pub max_packets: u16,
    pub cooldown_ms: u64,
    pub allow_symmetric_birthday: bool,
    pub require_active_traffic: bool,
}

impl PunchBudget {
    pub fn for_power_profile(profile: PowerProfile) -> Self {
        match profile {
            PowerProfile::UltraSaveLeaf => Self {
                max_packets: 24,
                cooldown_ms: 60_000,
                allow_symmetric_birthday: true,
                require_active_traffic: true,
            },
            PowerProfile::BalancedSmart => Self {
                max_packets: 64,
                cooldown_ms: 20_000,
                allow_symmetric_birthday: true,
                require_active_traffic: true,
            },
            PowerProfile::AlwaysOnMesh => Self {
                max_packets: 256,
                cooldown_ms: 5_000,
                allow_symmetric_birthday: true,
                require_active_traffic: false,
            },
            PowerProfile::OnDemandExtreme => Self {
                max_packets: 8,
                cooldown_ms: 120_000,
                allow_symmetric_birthday: false,
                require_active_traffic: true,
            },
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PunchPlan {
    /// 处于空闲或冷却期，推迟打洞（省电保护）。
    DeferForPower,
    /// 直接连接目标公网地址。
    DirectUdp { target_port: u16 },
    /// 锥形 NAT 双向并发 UDP 打洞。
    SimultaneousUdp { target_port: u16, probes: u16 },
    /// 对称 NAT 端口步长预测 / 生日悖论探测（严格受 `budget.max_packets` 封顶）。
    SymmetricPortPrediction {
        candidate_ports: Vec<u16>,
        fallback_tcp_simultaneous: bool,
    },
    /// UDP 路径受限，回退 TCP 同时打开 + 443 复用中继。
    TcpSimultaneousOrRelay443 { target_port: u16 },
}

/// 规划本次 NAT 打洞策略（纯函数，完全确定性）。
#[allow(clippy::too_many_arguments)]
pub fn plan_hole_punch(
    local_nat: NatType,
    remote_nat: NatType,
    remote_observed_port: u16,
    budget: PunchBudget,
    has_active_traffic: bool,
    udp_blocked: bool,
    last_attempt_ms: Option<u64>,
    now_ms: u64,
    deterministic_seed: u64,
) -> PunchPlan {
    if budget.require_active_traffic && !has_active_traffic {
        return PunchPlan::DeferForPower;
    }
    if let Some(prev) = last_attempt_ms {
        if now_ms.saturating_sub(prev) < budget.cooldown_ms {
            return PunchPlan::DeferForPower;
        }
    }
    if udp_blocked {
        return PunchPlan::TcpSimultaneousOrRelay443 {
            target_port: remote_observed_port,
        };
    }

    match (local_nat, remote_nat) {
        (_, NatType::OpenInternet) | (_, NatType::FullCone) => PunchPlan::DirectUdp {
            target_port: remote_observed_port,
        },
        (
            NatType::OpenInternet
            | NatType::FullCone
            | NatType::RestrictedCone
            | NatType::PortRestrictedCone,
            NatType::RestrictedCone | NatType::PortRestrictedCone,
        ) => PunchPlan::SimultaneousUdp {
            target_port: remote_observed_port,
            probes: budget.max_packets.clamp(1, 6),
        },
        (NatType::Symmetric { .. }, NatType::Symmetric { port_stride })
        | (_, NatType::Symmetric { port_stride })
        | (NatType::Symmetric { port_stride }, _) => {
            if !budget.allow_symmetric_birthday || budget.max_packets == 0 {
                return PunchPlan::TcpSimultaneousOrRelay443 {
                    target_port: remote_observed_port,
                };
            }
            let count = budget.max_packets as usize;
            let mut ports = Vec::with_capacity(count);
            if let Some(stride) = port_stride {
                // 优先围绕预测步长展开探测窗口。
                for step in 1..=(count as i32) {
                    let delta = step * stride;
                    let p = (remote_observed_port as i32 + delta).rem_euclid(64512) + 1024;
                    ports.push(p as u16);
                }
            } else {
                // 确定性 LCG 伪随机生成生日悖论探测端口（范围 1024..65535）。
                let mut x = deterministic_seed
                    ^ ((remote_observed_port as u64) << 16)
                    ^ 0x9E37_79B9_7F4A_7C15;
                for _ in 0..count {
                    x = x
                        .wrapping_mul(6364136223846793005)
                        .wrapping_add(1442695040888963407);
                    let port = 1024 + ((x >> 32) % (65535 - 1024)) as u16;
                    ports.push(port);
                }
            }
            PunchPlan::SymmetricPortPrediction {
                candidate_ports: ports,
                fallback_tcp_simultaneous: true,
            }
        }
        (NatType::Unknown, _) | (_, NatType::Unknown) => PunchPlan::SimultaneousUdp {
            target_port: remote_observed_port,
            probes: budget.max_packets.clamp(1, 4),
        },
    }
}
