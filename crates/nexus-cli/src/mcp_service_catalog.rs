//! nexus_services 的最小目录视图。仅查询指定设备；不列设备、不查端口组、不探活。
use crate::{call, exit_for, with_reason, Ctl, JSON_SCHEMA};
use nexus_core_proto::{path::valid_segment, NodeId};
use nexus_wire::{CtlRequest, CtlResponse, ErrorCode};
use serde_json::{json, Value};

fn error(code: &str) -> (Value, bool) {
    (json!({"error": code, "code": code}), true)
}

pub(super) async fn lookup<C: Ctl>(ctl: &C, node: &str, reason: Option<&str>) -> (Value, bool) {
    let Ok(id) = node.parse::<NodeId>() else {
        return error("invalid_input");
    };
    let key = id.to_string();
    // 显式标识不走设备名解析。旧常驻程序不认识此选择器时直接失败，不用裸 ID 重试。
    let selector = format!("id:{key}");
    let request = CtlRequest::Services { node: selector.clone() };
    // 沿用 agent 控制通道、目标端 node.info 审批/审计和逐项 svc.connect 过滤。
    // 不透传网络错误原文（可能含连接地址）；保留本人明确写给 agent 的拒绝说明。
    let (node, services) = match call(ctl, with_reason(request, reason)).await {
        Ok(CtlResponse::Services { node, services }) => (node, services),
        Ok(CtlResponse::Error(e)) => {
            let (_, code) = exit_for(e.code);
            let (mut result, failed) = error(code);
            if e.code == ErrorCode::ApprovalDenied {
                result["note"] = json!(e.message);
            }
            return (result, failed);
        }
        Err(_) => return error("daemon_unreachable"),
        _ => return error("internal"),
    };
    if !valid_segment(&node) {
        return error("unknown_node");
    }
    let mut items = Vec::with_capacity(services.len());
    for service in services {
        let name = service.name;
        if !valid_segment(&name) {
            return error("invalid_input");
        }
        // nexus connect 只接受 TCP 流。服务可见与有可用的 CLI 连接路径是两件事。
        let (proto, path) = match service.proto.as_str() {
            p @ ("tcp" | "http" | "vnc" | "rdp" | "ssh") => (p, Some(format!("{selector}/{name}"))),
            "udp" => ("udp", None),
            _ => ("unknown", None),
        };
        items.push(json!({
            "id": format!("svc:{key}/{name}"),
            "path": path,
            "name": name,
            "proto": proto,
        }));
    }
    (json!({"schema": JSON_SCHEMA, "node": node, "node_id": key, "services": items}), false)
}
