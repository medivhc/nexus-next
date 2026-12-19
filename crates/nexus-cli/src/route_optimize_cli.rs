//! CLI `route optimize`（R255 P1）：规则集等价优化的预览。
//! 读当前规则表与默认出站，调用 nets_core::route_optimizer，输出优化建议与等价性证据。
//! 只读——不应用改动（整表原子替换需新增 wire 请求，留作 P2）。

use crate::{call, Ctl, CtlRequest, CtlResponse, Sink, JSON_SCHEMA};
use nexus_net_core::route_optimizer;
use serde_json::{json, Value};
use std::time::Duration;

/// 执行规则优化预览。返回退出码。
pub async fn run_route_optimize<C: Ctl, K: Sink>(ctl: &C, json: bool, sink: &mut K) -> i32 {
    // 1. 当前规则表
    let rules = match tokio::time::timeout(Duration::from_secs(20), call(ctl, CtlRequest::RouteList)).await {
        Ok(Ok(CtlResponse::Routes(r))) => r,
        Ok(Ok(_)) => { sink.out("未取得规则表\n".as_bytes()); return 1; }
        Ok(Err(e)) => { sink.out(format!("读取规则表失败：{e}\n").as_bytes()); return 1; }
        Err(_) => { sink.out("读取规则表超时\n".as_bytes()); return 1; }
    };

    // 2. 默认出站
    let default = match tokio::time::timeout(Duration::from_secs(20), call(ctl, CtlRequest::RouteDefaultShow)).await {
        Ok(Ok(CtlResponse::DefaultOutbound(o))) => o,
        Ok(Ok(_)) => nexus_net_core::route::Outbound::Direct,
        Ok(Err(e)) => { sink.out(format!("读取默认出站失败：{e}\n").as_bytes()); return 1; }
        Err(_) => { sink.out("读取默认出站超时\n".as_bytes()); return 1; }
    };

    // 3. 优化
    let result = route_optimizer::optimize(&rules, &default);

    if json {
        let v = json!({
            "schema": JSON_SCHEMA,
            "original_count": result.original_count,
            "optimized_count": result.optimized_count,
            "saved": result.original_count.saturating_sub(result.optimized_count),
            "equivalent": result.equivalent,
            "changes": result.changes,
            "optimized": result.optimized,
        });
        sink.out(format!("{}\n", v).as_bytes());
    } else {
        let saved = result.original_count.saturating_sub(result.optimized_count);
        let mut out = format!("规则优化预览：{} → {} 条（可精简 {} 条）\n", result.original_count, result.optimized_count, saved);
        if result.changes.is_empty() {
            out.push_str("  无需优化：规则表已是最简形式。\n");
        } else {
            for c in &result.changes {
                out.push_str(&format!("  [{}] {}\n", c.kind, c.message));
            }
        }
        out.push_str(&format!("  等价性：{}\n", if result.equivalent { "通过（对样本目标出口一致）" } else { "未通过——已放弃优化，不要应用" }));
        out.push_str("  这是预览，不会改动规则表。应用整表优化需后续版本（P2，配套原子替换协议）。\n");
        sink.out(out.as_bytes());
    }
    0
}

#[allow(dead_code)]
fn _schema_marker() -> Value { json!(JSON_SCHEMA) }
