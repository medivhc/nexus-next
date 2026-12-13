//! 自建锚点的远程 MCP 只读契约原型。只从测试引入，不注册 HTTP 路由。
//!
//! 每次请求内省一次，不缓存。内省只能接锚点受信的授权服务器，不能用请求中的地址或 JSON。
//! 此处不实现 OAuth 签发、PKCE、传输、密钥保管或跨端审计编号；测试用进程内假授权服务器。
//! 适配器只接入显式开启的自建锚点；禁用或无预签绑定时传 None。
//! 接线时应以独立系统账号使用 agent.sock：UnixCtl::at_socket(固定路径, Some(agent.clone()))，
//! 在进程内复用 MCP 分发和目标授权/审批/审计；不能把私钥写入 argv 或共享环境变量。
//! 一次调用独占响应通道。JSON-RPC id 只匹配本次响应，不用作身份、授权或跨端审计关联键。

use hyper::{header::AUTHORIZATION, HeaderMap};
use nexus_core_proto::{path::valid_segment, NodeId, PublicKey, Timestamp};
use nexus_wire::AgentCredential;
use serde::Deserialize;
use serde_json::{json, Value};
use std::future::Future;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Client<'a> {
    pub vendor: &'a str,
    pub issuer: &'a str,
    pub resource: &'a str,
    pub client_id: &'a str,
    pub subject: &'a str,
}

/// 由锚点本地配置提供，不能接受来自远端的凭据、凭据路径或本机套接字。
#[derive(Clone, Copy)]
pub(super) struct Binding<'a> {
    pub client: Client<'a>,
    pub agent: &'a AgentCredential,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Error {
    Unauthenticated,
    Forbidden,
    InvalidRequest,
    TargetDenied,
    TargetFailure,
}

/// 只记录已绑定身份和结果；不记令牌、请求 ID、目标、参数、响应或原始错误。
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Audit<'a> {
    pub client_id: Option<&'a str>,
    pub agent_id: Option<PublicKey>,
    pub outcome: Result<(), Error>,
}

/// RFC 6750 §2.1。只取一个 Authorization 头；不从 URL、正文或额外客户端头找身份。
fn bearer(headers: &HeaderMap) -> Option<&str> {
    let mut values = headers.get_all(AUTHORIZATION).iter();
    let header = values.next()?.to_str().ok()?;
    if values.next().is_some() || header.len() > 4096 {
        return None;
    }
    let (scheme, value) = header.split_once(' ')?;
    let token = value.trim_start_matches(' ');
    let raw = token.trim_end_matches('=');
    if !scheme.eq_ignore_ascii_case("Bearer") || raw.is_empty()
        || !raw.bytes().all(|b| b.is_ascii_alphanumeric() || b"-._~+/".contains(&b))
    {
        return None;
    }
    Some(token)
}

/// RFC 7662 §2.2 的锚点专用子集：单一受众，拒绝未知约束（如 cnf）。
/// token_use 必须区分访问令牌和刷新令牌；nexus_* 来自同意时固定的接入记录，
/// 不能从客户端自报的厂商名、当前默认凭据或新轮换的公钥补齐。
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Introspection<'a> {
    active: bool,
    token_type: &'a str,
    token_use: &'a str,
    iss: &'a str,
    aud: &'a str,
    sub: &'a str,
    client_id: &'a str,
    nexus_vendor: &'a str,
    nexus_agent: &'a str,
    scope: &'a str,
    iat: u64,
    nbf: u64,
    exp: u64,
}

fn authenticate<'a>(bound: Binding<'a>, response: &[u8], now: Timestamp) -> Result<Binding<'a>, Error> {
    // 限制响应体；避免 serde 把数组当作位置字段，直接从原始字节解析以拒绝重复键。
    if response.len() > 16 * 1024 || response.trim_ascii_start().first() != Some(&b'{') {
        return Err(Error::Unauthenticated);
    }
    let v: Introspection<'_> = serde_json::from_slice(response).map_err(|_| Error::Unauthenticated)?;
    let client = Client { vendor: v.nexus_vendor, issuer: v.iss, resource: v.aud, client_id: v.client_id, subject: v.sub };
    let seconds = now.0 / 1000; // RFC 7662 用秒，Nexus 证书用毫秒。
    if !v.active || !v.token_type.eq_ignore_ascii_case("Bearer") || v.token_use != "access_token"
        || v.iat > seconds || v.nbf > seconds || seconds >= v.exp || v.exp.saturating_sub(v.iat) > 3600
        || [v.nexus_vendor, v.iss, v.aud, v.client_id, v.sub].iter().any(|s| s.trim().is_empty())
    {
        return Err(Error::Unauthenticated);
    }
    let cert = &bound.agent.cert.cert;
    if client != bound.client
        || v.nexus_agent != NodeId(cert.agent.0).to_string()
        || now < cert.not_before
        || now >= cert.not_after
        || v.scope != "nexus.services.read"
    {
        return Err(Error::Forbidden);
    }
    Ok(bound)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    jsonrpc: String,
    id: Value,
    method: String,
    params: Params,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Params {
    name: String,
    arguments: Arguments,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Arguments {
    node: String,
}

fn parse(body: &[u8]) -> Result<(Value, String), Error> {
    if body.len() > 16 * 1024 {
        return Err(Error::InvalidRequest);
    }
    // serde 的结构体同时接受位置数组；显式要求 JSON 对象。再从原始字节读结构体拒绝重复键。
    let shape: Value = serde_json::from_slice(body).map_err(|_| Error::InvalidRequest)?;
    if !shape["params"]["arguments"].is_object() {
        return Err(Error::InvalidRequest);
    }
    let req: Request = serde_json::from_slice(body).map_err(|_| Error::InvalidRequest)?;
    let node = req.params.arguments.node;
    if req.jsonrpc != "2.0"
        || !(req.id.is_string() || req.id.is_i64() || req.id.is_u64())
        || req.method != "tools/call"
        || req.params.name != "nexus_services"
        || !valid_segment(&node)
    {
        return Err(Error::InvalidRequest);
    }
    Ok((req.id, node))
}

/// 本机服务列表还含 env、地址等信息；不透传原文，包括 MCP 的 text 副本。
fn project(id: Value, node: &str, reply: Value) -> Result<Value, Error> {
    if reply["jsonrpc"] != "2.0" || reply["id"] != id || reply.get("error").is_some() {
        return Err(Error::TargetFailure);
    }
    let result = &reply["result"];
    let data = &result["structuredContent"];
    if result["isError"] == true && matches!(data["code"].as_str(), Some("denied" | "denied_by_user" | "approval_timeout")) {
        return Err(Error::TargetDenied);
    }
    if result["isError"] != false || data["node"] != node {
        return Err(Error::TargetFailure);
    }
    let mut services = Vec::new();
    for svc in data["services"].as_array().ok_or(Error::TargetFailure)? {
        let name = svc["name"].as_str().filter(|s| valid_segment(s)).ok_or(Error::TargetFailure)?;
        services.push(json!({ "name": name }));
    }
    let safe = json!({ "node": node, "services": services });
    Ok(json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": {
            "isError": false,
            "content": [{ "type": "text", "text": safe.to_string() }],
            "structuredContent": safe,
        }
    }))
}

/// 先鉴权，再校验并重建唯一允许的只读调用。一次性分发，无本人身份或重试分支。
/// introspect 只返回经过认证、成功且限长的内省响应；超时、不可用或校验失败返回 None。
/// 不把令牌传给 MCP、日志或目标设备。内省完成后再读时钟，不沿用入站时刻。
pub(super) async fn call<'a, 'h, I: Future<Output = Option<Vec<u8>>>, F: Future<Output = Option<Value>>>(
    binding: Option<Binding<'a>>,
    headers: &'h HeaderMap,
    introspect: impl FnOnce(&'h str) -> I,
    now: impl FnOnce() -> Timestamp,
    body: &[u8],
    record: impl FnOnce(Audit<'a>),
    dispatch: impl FnOnce(&'a AgentCredential, Value) -> F,
) -> Result<Value, Error> {
    let auth = async {
        let token = bearer(headers).ok_or(Error::Unauthenticated)?;
        let bound = binding.ok_or(Error::Forbidden)?;
        let response = introspect(token).await.ok_or(Error::Unauthenticated)?;
        authenticate(bound, &response, now())
    }
    .await;
    let result = async {
        let bound = auth?;
        let (id, node) = parse(body)?;
        let rpc = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/call",
            "params": { "name": "nexus_services", "arguments": { "node": node } },
        });
        let reply = dispatch(bound.agent, rpc).await.ok_or(Error::TargetFailure)?;
        project(id, &node, reply)
    }
    .await;
    record(Audit {
        client_id: auth.ok().map(|b| b.client.client_id),
        agent_id: auth.ok().map(|b| b.agent.cert.cert.agent),
        outcome: result.as_ref().map(|_| ()).map_err(|e| *e),
    });
    result
}
