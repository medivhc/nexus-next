//! CLI `route explain --deep`：两段决策的统一诊断视图。
//! 把 nexus 决策（经 CtlRequest::RouteExplain）与本地代理引擎命中（proxy_engine::hits_recent）
//! 用 nexus_net_core::deep_link 关联，输出一条可追溯链。零规则行为改动、零协议改动。

use crate::{call, proxy_engine, Ctl, CtlRequest, CtlResponse, RouteExplanation, Sink, JSON_SCHEMA,};
use nexus_net_core::deep_link::{self, EngineHit, NexusDecision};
use serde_json::json;
use std::path::Path;
use std::time::Duration;

/// 从 nexus 的 RouteExplanation 提取关联所需字段。
fn nexus_decision_from(explain: &RouteExplanation, target: &str) -> NexusDecision {
    let (matched_rule_id, outbound, reason): (Option<u32>, Option<&nexus_net_core::route::Outbound>, String) = match explain {
        RouteExplanation::Rule { index, rule } => (Some(*index), Some(&rule.outbound), "matched_rule".into()),
        RouteExplanation::Default { outbound } => (None, Some(outbound), "no_matching_rule".into()),
        RouteExplanation::Unified { index, outbound } => (
            *index,
            Some(outbound),
            if index.is_some() { "unified_rule".into() } else { "unified_match".into() },
        ),
        RouteExplanation::AppDomain { index, rule, .. } => (Some(*index), Some(&rule.outbound), "app_domain_rule".into()),
        RouteExplanation::AppDefault { outbound, .. } => (None, Some(outbound), "app_default".into()),
        RouteExplanation::Service { .. } | RouteExplanation::Device { .. } | RouteExplanation::BadInternalName => {
            (None, None, "internal_service".into())
        }
    };
    let via = matches!(outbound, Some(nexus_net_core::route::Outbound::Socks5(_)));
    let listener = match outbound {
        Some(nexus_net_core::route::Outbound::Socks5(addr)) => Some(addr.clone()),
        _ => None,
    };
    // 用当前时间作为 nexus 决策的观测时间（explain 是即时预测，非历史流）。
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    NexusDecision {
        observed_at_ms: now,
        target: target.to_ascii_lowercase(),
        matched_rule_id,
        decision_reason: reason,
        proxy_listener: listener,
        via_proxy_engine: via,
    }
}

fn status_text(s: &deep_link::LinkStatus) -> &'static str {
    match s {
        deep_link::LinkStatus::Consistent => "一致（两段都判定走本地代理引擎）",
        deep_link::LinkStatus::Inconsistent { .. } => "不一致（告警：nexus 与代理引擎判定矛盾）",
        deep_link::LinkStatus::NotObserved => "未观测到（引擎未运行/未记录/采样外）",
        deep_link::LinkStatus::Ambiguous => "歧义（时间窗口内多个候选，无法确定）",
    }
}

/// 执行深度解释。返回退出码。
pub async fn run_deep_explain<C: Ctl, K: Sink>(
    data_dir: &Path,
    ctl: &C,
    target: &str,
    json: bool,
    sink: &mut K,
    json_schema: u32,
) -> i32 {
    if nexus_net_core::Target::parse(target).is_none() {
        sink.out(format!("目标应当写成 主机:端口：{target}\n").as_bytes());
        return 2;
    }
    // nexus 侧
    let resp = match tokio::time::timeout(Duration::from_secs(20), call(ctl, CtlRequest::RouteExplain { target: target.into() })).await {
        Ok(Ok(r)) => r,
        Ok(Err(e)) => {
            sink.out(format!("无法取得 nexus 决策：{e}\n").as_bytes());
            return 1;
        }
        Err(_) => {
            sink.out("取得 nexus 决策超时\n".as_bytes());
            return 1;
        }
    };
    let CtlResponse::Explained(explain) = resp else {
        sink.out("nexus 未返回路由解释\n".as_bytes());
        return 1;
    };
    let nexus = nexus_decision_from(&explain, target);

    // clash 侧（本地落盘命中快照）
    let hits = proxy_engine::hits_recent(data_dir, 200);
    let engine_hits: Vec<EngineHit> = hits
        .recent
        .iter()
        .filter(|f| !f.closed)
        .map(|f| EngineHit {
            at_ms: f.at_ms,
            host: f.host.clone(),
            chain: f.chain.clone(),
            rule_type: f.rule_type.clone(),
        })
        .collect();

    let links = deep_link::associate(std::slice::from_ref(&nexus), &engine_hits, 5000);
    let link = &links[0];

    if json {
        let value = json!({
            "schema": json_schema,
            "target": target,
            "nexus": {
                "matched_rule_id": nexus.matched_rule_id,
                "decision_reason": nexus.decision_reason,
                "proxy_listener": nexus.proxy_listener,
                "via_proxy_engine": nexus.via_proxy_engine,
            },
            "engine": link.engine_hit.as_ref().map(|h| json!({
                "host": h.host,
                "chain": h.chain,
                "rule_type": h.rule_type,
                "at_ms": h.at_ms,
            })),
            "link": status_text(&link.status),
        });
        sink.out(format!("{}\n", value).as_bytes());
    } else {
        let mut out = format!("目标: {target}\n");
        out.push_str(&format!(
            "[nexus 决策] {} → 出口 {}\n",
            nexus.decision_reason,
            nexus.proxy_listener.as_deref().unwrap_or("非代理引擎出口")
        ));
        match &link.engine_hit {
            Some(h) => out.push_str(&format!(
                "[引擎命中] {} → {}（{}）\n",
                h.host,
                h.chain.join(" → "),
                h.rule_type
            )),
            None => out.push_str("[引擎命中] 未观测到\n"),
        }
        out.push_str(&format!("[一致性]   {}\n", status_text(&link.status)));
        out.push_str("说明：两段决策按「目标 + 时间窗口 5s」推断关联，非同一连接 ID；无法配对时显示未观测。\n");
        sink.out(out.as_bytes());
    }
    0
}

/// 供 main.rs 在拦截分支里调用的便捷入口，固定本 crate 的 JSON_SCHEMA。
pub async fn run_deep_explain_main<C: Ctl, K: Sink>(
    data_dir: &Path,
    ctl: &C,
    target: &str,
    json: bool,
    sink: &mut K,
) -> i32 {
    run_deep_explain(data_dir, ctl, target, json, sink, JSON_SCHEMA).await
}

