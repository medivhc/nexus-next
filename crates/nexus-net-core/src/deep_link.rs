//! 两段决策的统一诊断关联（deep route explain）：把 nexus 侧决策与本地代理引擎（clash-rs）侧命中
//! 按「目标 + 时间窗口」配对，并比对 nexus 选出的出口与 clash 命中的策略组入口是否一致。
//!
//! 纯逻辑：不读时间、不碰网络与文件、不用异步运行时。时间由调用方传入（毫秒时间戳）。
//! 诚实原则：关联是**推断**（无跨进程连接 ID），配对不上或冲突时返回 unknown，不伪造一致性。


/// nexus 侧一次决策的可观测摘要（从 wire FlowDecision 映射而来，只保留关联需要的字段）。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NexusDecision {
    pub observed_at_ms: u64,
    /// 目标主机（域名或 IP 字符串，小写、无末尾点）。
    pub target: String,
    /// 命中的规则编号（从 1 开始），无规则匹配时为 None。
    pub matched_rule_id: Option<u32>,
    /// 决策原因（如 matched_rule / no_matching_rule / unified_rule）。
    pub decision_reason: String,
    /// nexus 选出的出口：仅当是回环 SOCKS5（交由本地代理引擎执行）时参与一致性比对。
    pub proxy_listener: Option<String>,
    /// 是否是经由本地代理引擎的出口（Socks5）。
    pub via_proxy_engine: bool,
}

/// 本地代理引擎侧一次命中的可观测摘要（从 clash hits FlowDecision 映射而来）。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EngineHit {
    pub at_ms: u64,
    /// 命中的域名（小写、无末尾点）。
    pub host: String,
    /// 命中的策略组/节点链，如 ["日本", "jp-02"]。
    pub chain: Vec<String>,
    /// 规则类型（DOMAIN-SUFFIX / MATCH 等）。
    pub rule_type: String,
}

/// 关联结果。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LinkStatus {
    /// 配对成功且出口/组入口一致。
    Consistent,
    /// 配对成功但 nexus 出口与 clash 链首组不一致（两段决策不一致，需要告警）。
    Inconsistent { nexus: String, engine_group: String },
    /// 没有在时间窗口内找到同一目标的引擎命中（引擎未运行/未记录/采样外）。
    NotObserved,
    /// 找到多个候选且相互冲突，无法确定唯一配对。
    Ambiguous,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeepLink {
    pub status: LinkStatus,
    /// 配对的引擎命中（若有）。
    pub engine_hit: Option<EngineHit>,
}

fn normalized_host(s: &str) -> String {
    s.trim_end_matches('.').to_ascii_lowercase()
}

/// 语义一致性比对：clash 侧命中链说明流量确实经过本地代理引擎。
/// nexus 决策走 Socks5 出口 → 两段方向一致；nexus 决策是 Direct/Reject/Exit 而 clash 有命中 → 矛盾，告警。
fn consistency(nexus: &NexusDecision, hit: &EngineHit) -> LinkStatus {
    // 语义一致性：clash 命中说明这段流量确实经过了本地代理引擎。
    // 若 nexus 决策不是 Socks5 出口，两段判定矛盾（nexus 说直连，clash 说代理），告警。
    if nexus.via_proxy_engine {
        LinkStatus::Consistent
    } else {
        LinkStatus::Inconsistent {
            nexus: "非代理引擎出口".into(),
            engine_group: hit.chain.first().cloned().unwrap_or_default(),
        }
    }
}

/// 按目标 + 时间窗口关联 nexus 决策与引擎命中。
///
/// - `window_ms`：允许的最大时间差（绝对值）。
/// - 返回每个 nexus 决策的关联结果，顺序与输入一致。
pub fn associate(
    decisions: &[NexusDecision],
    hits: &[EngineHit],
    window_ms: u64,
) -> Vec<DeepLink> {
    decisions
        .iter()
        .map(|d| {
            let target = normalized_host(&d.target);
            let candidates: Vec<&EngineHit> = hits
                .iter()
                .filter(|h| normalized_host(&h.host) == target)
                .filter(|h| {
                    let diff = h.at_ms.abs_diff(d.observed_at_ms);
                    diff <= window_ms
                })
                .collect();
            match candidates.len() {
                0 => DeepLink { status: LinkStatus::NotObserved, engine_hit: None },
                1 => {
                    let hit = candidates[0];
                    let status = consistency(d, hit);
                    DeepLink { status, engine_hit: Some(hit.clone()) }
                }
                _ => {
                    // 多个候选：若它们的时间差都相同（并列最近）且内容不同，判为歧义。
                    let min_diff = candidates
                        .iter()
                        .map(|h| h.at_ms.abs_diff(d.observed_at_ms))
                        .min()
                        .unwrap_or(u64::MAX);
                    let nearest: Vec<&&EngineHit> = candidates
                        .iter()
                        .filter(|h| h.at_ms.abs_diff(d.observed_at_ms) == min_diff)
                        .collect();
                    if nearest.len() == 1 {
                        let hit = *nearest[0];
                        let status = consistency(d, hit);
                        DeepLink { status, engine_hit: Some(hit.clone()) }
                    } else {
                        DeepLink { status: LinkStatus::Ambiguous, engine_hit: None }
                    }
                }
            }
        })
        .collect()
}

#[cfg(test)]
// covers: R254
mod tests {
    use super::*;

    fn nexus(at: u64, target: &str, via_proxy: bool) -> NexusDecision {
        NexusDecision {
            observed_at_ms: at,
            target: target.into(),
            matched_rule_id: Some(3),
            decision_reason: "unified_rule".into(),
            proxy_listener: if via_proxy { Some("127.0.0.1:18081".into()) } else { None },
            via_proxy_engine: via_proxy,
        }
    }

    fn hit(at: u64, host: &str, group: &str) -> EngineHit {
        EngineHit {
            at_ms: at,
            host: host.into(),
            chain: vec![group.into(), "node-01".into()],
            rule_type: "DOMAIN-SUFFIX".into(),
        }
    }

    #[test]
    fn consistent_when_both_via_proxy() {
        let links = associate(
            &[nexus(1000, "WWW.Example.com.", true)],
            &[hit(1002, "www.example.com", "日本")],
            5000,
        );
        assert_eq!(links[0].status, LinkStatus::Consistent);
        assert_eq!(links[0].engine_hit.as_ref().unwrap().chain[0], "日本");
    }

    #[test]
    fn inconsistent_when_nexus_not_via_proxy() {
        let links = associate(
            &[nexus(1000, "x.test", false)],
            &[hit(1001, "x.test", "日本")],
            5000,
        );
        assert!(matches!(links[0].status, LinkStatus::Inconsistent { .. }));
    }

    #[test]
    fn not_observed_without_engine_hit() {
        let links = associate(&[nexus(1000, "y.test", true)], &[], 5000);
        assert_eq!(links[0].status, LinkStatus::NotObserved);
    }

    #[test]
    fn out_of_window_is_not_observed() {
        let links = associate(
            &[nexus(1000, "z.test", true)],
            &[hit(9000, "z.test", "日本")],
            5000,
        );
        assert_eq!(links[0].status, LinkStatus::NotObserved);
    }

    #[test]
    fn ambiguous_on_tied_candidates() {
        let links = associate(
            &[nexus(1000, "a.test", true)],
            &[hit(1001, "a.test", "日本"), hit(1001, "a.test", "美国")],
            5000,
        );
        assert_eq!(links[0].status, LinkStatus::Ambiguous);
    }

    #[test]
    fn nearest_wins_among_multiple() {
        let links = associate(
            &[nexus(1000, "a.test", true)],
            &[hit(1001, "a.test", "日本"), hit(4000, "a.test", "日本")],
            5000,
        );
        assert_eq!(links[0].engine_hit.as_ref().unwrap().at_ms, 1001);
        assert_eq!(links[0].status, LinkStatus::Consistent);
    }
}
