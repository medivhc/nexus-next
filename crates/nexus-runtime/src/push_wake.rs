//! 审批与询问的推送唤醒（R136，协议 19.25）。
//!
//! 推送通道是可替换的一层：现在用 UnifiedPush（开放标准，推送中继可以自建，例如 ntfy），以后可以接 FCM。
//! 两侧都在这里：
//!
//! - **手机一侧**（审批设备）：`nexus push enable <推送地址>`（Android 上由 App 拿到 UnifiedPush 地址后调用）给名册里的
//!   每台设备生成一个随机唤醒句柄，经 Nexus 端到端通道（`PushWakeRegister`）登记“推送地址 + 句柄”。推送到达时
//!   （`PushWake`）只核对句柄是不是本机发出且仍有效的，认得就让 App 经 Nexus 通道取回待办；不认得（旧句柄、伪造）就忽略。
//!   关闭推送时向各设备取消登记，并作废本机的全部句柄。
//! - **目标设备一侧**：只接受自己的审批设备以设备身份登记；有命中 `ask` 的审批单或给本人的问题时，向登记的推送地址
//!   POST 句柄本身。推送里没有 agent、命令、资源、理由、网络或设备名。发送前再核对一次审批资格：资格被撤销、设备不在名册里
//!   就删掉登记，不再发；推送中继回应 404/410（推送地址已失效）也删掉。推送失败只记下来给 `nexus doctor` 看，
//!   不影响审批单本身：没人裁决仍按超时拒绝。
//!
//! 推送中继（UnifiedPush 服务器）不可信，只做唤醒：它只看到一个推送地址收到了一段随机内容。

use crate::{err, internal, load, save, Node, Task, REQUEST_TIMEOUT};
use futures_util::stream::{FuturesUnordered, StreamExt};
use nexus_core_proto::authz::{AuditEvent, DenyReason, Outcome, Principal, PrincipalRef};
use nexus_core_proto::roster::{DeviceRole, Roster};
use nexus_core_proto::{NodeId, Timestamp};
use nexus_fabric::Transport;
use nexus_sys::System;
use nexus_wire::{
    hex_encode, CtlResponse, ErrorCode, PushDelivery, PushNodeState, PushStatus, PushTargetInfo, Request, Response, WireError,
    PUSH_HANDLE_LEN, PUSH_MAX_ENDPOINT,
};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::time::Duration;
use tokio::sync::mpsc;

/// 本机作为目标设备收到的推送登记。
pub(crate) const KEY_PUSH_TARGETS: &str = "push-wake-targets-v1";
/// 本机作为手机的推送设置（推送地址与发给各设备的句柄）。
pub(crate) const KEY_PUSH_CLIENT: &str = "push-wake-client-v1";
/// 一次推送的等待上限：推送只是加速，不等太久。
pub(crate) const PUSH_TIMEOUT: Duration = Duration::from_secs(10);
/// 官方推送中继：没有部署。
pub(crate) const OFFICIAL_RELAY_DEPLOYED: bool = false;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct PushRecord {
    pub device: NodeId,
    pub endpoint: String,
    pub handle: String,
    pub registered_at: Timestamp,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub(crate) struct PushTargets {
    pub records: Vec<PushRecord>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub(crate) struct PushClient {
    /// 推送地址；`None` 为没有打开推送唤醒。
    pub endpoint: Option<String>,
    /// 发给各设备的唤醒句柄。
    pub handles: Vec<(NodeId, String)>,
}

pub(crate) struct PushState {
    targets: PushTargets,
    /// 最近一次向各审批设备发推送的结果（只在内存里）。
    last: HashMap<NodeId, PushDelivery>,
    client: PushClient,
    /// 本机在各设备上的登记结果（只在内存里）。
    client_results: HashMap<NodeId, Result<(), String>>,
    last_wake: Option<Timestamp>,
    tx: mpsc::UnboundedSender<Option<NodeId>>,
    rx: Option<mpsc::UnboundedReceiver<Option<NodeId>>>,
    /// 网页推送（R173）的登记与最近一次结果（按通行密钥凭据与推送地址；结果只在内存里）。
    pub(crate) web: crate::web_push::WebPushTargets,
    pub(crate) web_last: HashMap<(Vec<u8>, String), PushDelivery>,
}

impl PushState {
    pub fn load<S: System>(sys: &S) -> std::io::Result<Self> {
        let (tx, rx) = mpsc::unbounded_channel();
        Ok(Self {
            targets: load(sys, KEY_PUSH_TARGETS)?.unwrap_or_default(),
            last: HashMap::new(),
            client: load(sys, KEY_PUSH_CLIENT)?.unwrap_or_default(),
            client_results: HashMap::new(),
            last_wake: None,
            tx,
            rx: Some(rx),
            web: load(sys, crate::web_push::KEY_WEB_PUSH)?.unwrap_or_default(),
            web_last: HashMap::new(),
        })
    }
}

/// 推送地址是否可以接受：https（或回环地址上的 http：只用于测试，真正发送时传输层还要求测试开关），
/// 不带账号，长度有限，没有空白和控制字符。
pub(crate) fn valid_endpoint(endpoint: &str) -> Result<(), &'static str> {
    if endpoint.is_empty() || endpoint.len() > PUSH_MAX_ENDPOINT {
        return Err("推送地址为空或太长");
    }
    if endpoint.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err("推送地址里不能有空白或控制字符");
    }
    let (https, rest) = if let Some(rest) = endpoint.strip_prefix("https://") {
        (true, rest)
    } else if let Some(rest) = endpoint.strip_prefix("http://") {
        (false, rest)
    } else {
        return Err("推送地址必须是 https://（UnifiedPush 推送地址）");
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    if authority.contains('@') {
        return Err("推送地址里不能带账号");
    }
    let host = endpoint_host_of(authority);
    if host.is_empty() {
        return Err("推送地址缺少主机名");
    }
    if !https && !matches!(host, "127.0.0.1" | "localhost" | "[::1]") {
        return Err("推送地址必须是 https://（明文 http 只接受本机回环地址）");
    }
    Ok(())
}

fn endpoint_host_of(authority: &str) -> &str {
    if authority.starts_with('[') {
        return authority.split_inclusive(']').next().unwrap_or_default();
    }
    authority.split(':').next().unwrap_or_default()
}

/// 推送地址的主机名，给人看（不显示路径：UnifiedPush 地址的路径本身就是投递凭据）。
pub(crate) fn endpoint_host(endpoint: &str) -> String {
    let rest = endpoint.split_once("://").map(|(_, r)| r).unwrap_or(endpoint);
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    endpoint_host_of(authority).to_string()
}

pub(crate) fn valid_handle(handle: &str) -> bool {
    handle.len() == PUSH_HANDLE_LEN && handle.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// `device` 现在是不是 `me` 的审批设备（R96）：管理设备，或在本机被显式打开审批资格。不含本机自己。
fn is_approver(roster: &Roster, me: NodeId, approvers: &[NodeId], device: NodeId) -> bool {
    if device == me {
        return false;
    }
    match roster.device(device) {
        Some(d) => d.role == DeviceRole::Admin || approvers.contains(&d.node_id),
        None => false,
    }
}

impl<T: Transport, S: System> Node<T, S> {
    fn push_audit(&self, roster: &Roster, device: NodeId, what: &str, outcome: Outcome) {
        let me = roster.device(self.me()).map(|d| d.name.clone()).unwrap_or_default();
        let name = roster.device(device).map(|d| d.name.clone()).unwrap_or_else(|| device.short());
        let event = AuditEvent {
            at: self.system.now(),
            peer: device,
            principal: PrincipalRef::Device(device),
            capability: what.to_string(),
            resource: format!("{me}/push/{name}"),
            outcome,
        };
        self.audit(roster, &event);
    }

    fn save_push_targets(&self) -> Result<(), WireError> {
        let st = self.push_wake.borrow();
        save(&self.system, KEY_PUSH_TARGETS, &st.targets).map_err(internal)
    }

    /// 删掉一台设备的推送登记（资格被撤销、不在名册、推送地址失效或它自己取消）。返回是否删掉了。
    pub(crate) fn push_forget(&self, device: NodeId) -> bool {
        let removed = {
            let mut st = self.push_wake.borrow_mut();
            let before = st.targets.records.len();
            st.targets.records.retain(|r| r.device != device);
            st.last.remove(&device);
            st.targets.records.len() != before
        };
        if removed {
            let _ = self.save_push_targets();
        }
        removed
    }

    /// 节点间的推送登记请求（19.25）。只接受设备身份，且须是本机的审批设备。
    pub(crate) fn handle_push_rpc(&self, roster: &Roster, peer: NodeId, principal: &Principal, body: &Request) -> Option<Response> {
        if let Some(resp) = self.handle_web_push_rpc(roster, peer, principal, body) {
            return Some(resp);
        }
        let register = match body {
            Request::PushWakeRegister { endpoint, handle } => Some((endpoint, handle)),
            Request::PushWakeUnregister => None,
            _ => return None,
        };
        if !matches!(principal, Principal::Device) {
            let what = if register.is_some() { "approval.push.register" } else { "approval.push.unregister" };
            if let Err(e) = self.approval_gate(roster, peer, principal, what) {
                return Some(Response::Error(e));
            }
            return Some(Response::Error(err(ErrorCode::Denied, "访问被拒绝：只有设备本身能登记推送唤醒（网页登录不行）")));
        }
        let Some((endpoint, handle)) = register else {
            if self.push_forget(peer) {
                self.push_audit(roster, peer, "approval.push.unregister", Outcome::Allow);
            }
            return Some(Response::Ok);
        };
        if let Err(e) = self.approval_gate(roster, peer, principal, "approval.push.register") {
            // 不再是审批设备：顺手删掉它以前的登记。
            self.push_forget(peer);
            return Some(Response::Error(e));
        }
        if peer == self.me() {
            return Some(Response::Error(err(ErrorCode::InvalidInput, "本机不需要给自己发推送")));
        }
        if let Err(why) = valid_endpoint(endpoint) {
            return Some(Response::Error(err(ErrorCode::InvalidInput, why)));
        }
        if !valid_handle(handle) {
            return Some(Response::Error(err(ErrorCode::InvalidInput, "唤醒句柄格式不对")));
        }
        {
            let mut st = self.push_wake.borrow_mut();
            st.targets.records.retain(|r| r.device != peer);
            st.targets.records.push(PushRecord {
                device: peer,
                endpoint: endpoint.clone(),
                handle: handle.clone(),
                registered_at: self.system.now(),
            });
            st.last.remove(&peer);
        }
        if let Err(e) = self.save_push_targets() {
            return Some(Response::Error(e));
        }
        self.push_audit(roster, peer, "approval.push.register", Outcome::Allow);
        Some(Response::Ok)
    }

    /// 有新的审批单或问题：唤醒登记了推送的审批设备（`only` 有值时只唤醒那一台）。不等结果。
    pub(crate) fn push_wake_notify(&self, only: Option<NodeId>) {
        let st = self.push_wake.borrow();
        // 网页推送（R173）没有“只推给某台设备”：`--to` 某台设备的问题不推给网页。
        if !st.targets.records.is_empty() || (only.is_none() && !st.web.records.is_empty()) {
            let _ = st.tx.send(only);
        }
    }

    /// `nexus device set-approver <设备> off` 之后：它的推送登记随审批资格一起失效。
    pub(crate) fn push_approver_revoked(&self, device: NodeId) {
        if self.push_forget(device) {
            if let Some(roster) = self.roster() {
                self.push_audit(&roster, device, "approval.push.unregister", Outcome::Deny(DenyReason::NotApprover));
            }
        }
    }

    /// 要唤醒的登记。发送前再核对审批资格：已经不是审批设备的登记就地删掉（旧句柄不再使用）。
    fn push_due(&self, only: Option<NodeId>) -> Vec<PushRecord> {
        let Some(roster) = self.roster() else { return Vec::new() };
        let approvers = self.approvals.borrow().config.approvers.clone();
        let records = self.push_wake.borrow().targets.records.clone();
        let mut due = Vec::new();
        for r in records {
            if !is_approver(&roster, self.me(), &approvers, r.device) {
                if self.push_forget(r.device) {
                    self.push_audit(&roster, r.device, "approval.push.unregister", Outcome::Deny(DenyReason::NotApprover));
                }
                continue;
            }
            if only.is_none_or(|d| d == r.device) {
                due.push(r);
            }
        }
        due
    }

    async fn push_deliver(&self, record: PushRecord) {
        let sent = tokio::time::timeout(self.transport.egress_timeout(PUSH_TIMEOUT), self.transport.push_post(&record.endpoint, Vec::new(), record.handle.clone().into_bytes())).await;
        let host = endpoint_host(&record.endpoint);
        let (ok, detail, gone) = match sent {
            Ok(Ok(status)) if (200..300).contains(&status) => (true, format!("推送中继 {host} 已接收（HTTP {status}）"), false),
            Ok(Ok(status @ (404 | 410))) => {
                (false, format!("推送中继 {host} 说这个推送地址已失效（HTTP {status}），已删除登记"), true)
            }
            Ok(Ok(status)) => (false, format!("推送中继 {host} 拒绝了推送（HTTP {status}）"), false),
            Ok(Err(e)) => (false, format!("连不上推送中继 {host}：{e}"), false),
            Err(_) => (false, format!("推送中继 {host} 超时"), false),
        };
        let Some(roster) = self.roster() else { return };
        // 发送期间登记可能已被替换或删除：只记录仍是这一条登记的结果。
        let current = self.push_wake.borrow().targets.records.iter().any(|r| r.device == record.device && r.handle == record.handle);
        if !current {
            return;
        }
        if gone {
            self.push_forget(record.device);
            self.push_audit(&roster, record.device, "approval.push", Outcome::Deny(DenyReason::NotApprover));
            return;
        }
        self.push_wake.borrow_mut().last.insert(record.device, PushDelivery { at: self.system.now(), ok, detail });
        if ok {
            // 审计“已发推送”：只记发给了哪台审批设备，内容本来就只有句柄。
            self.push_audit(&roster, record.device, "approval.push", Outcome::Allow);
        }
    }

    /// 常驻任务：把唤醒请求变成推送（并发，互不等待）。
    pub(crate) async fn follow_push_wakes(&self) {
        let Some(mut rx) = self.push_wake.borrow_mut().rx.take() else { return };
        let mut epoch = self.roster_epoch.subscribe();
        let mut running: FuturesUnordered<Task<'_>> = FuturesUnordered::new();
        loop {
            tokio::select! {
                Some(()) = running.next(), if !running.is_empty() => {}
                // 名册变化（通行密钥吊销、授权变化）：网页推送的登记随之删除（R173）。
                Ok(()) = epoch.changed() => self.web_push_prune(),
                job = rx.recv() => match job {
                    Some(only) => {
                        for record in self.push_due(only) {
                            running.push(Box::pin(self.push_deliver(record)));
                        }
                        if only.is_none() {
                            for record in self.web_push_due() {
                                running.push(Box::pin(self.web_push_deliver(record)));
                            }
                        }
                    }
                    None => return,
                },
            }
        }
    }

    /// 常驻任务（手机一侧）：打开了推送唤醒时，启动后和名册变化后向还没登记上的设备补登记。
    pub(crate) async fn follow_push_client(&self) {
        let mut epoch = self.roster_epoch.subscribe();
        loop {
            let enabled = self.push_wake.borrow().client.endpoint.clone();
            if let (Some(endpoint), Some(_)) = (enabled, self.roster()) {
                let _ = Box::pin(self.push_register_all(&endpoint, true)).await;
            }
            if epoch.changed().await.is_err() {
                return;
            }
        }
    }

    /// 向名册里的其他设备登记推送（`missing_only` 时只补还没登记上的）。
    async fn push_register_all(&self, endpoint: &str, missing_only: bool) -> Result<(), WireError> {
        let roster = self.roster().ok_or_else(|| err(ErrorCode::InvalidState, "本机还没有加入任何网络"))?;
        let devices: Vec<_> = roster
            .devices
            .iter()
            .filter(|d| d.node_id != self.me())
            // 补登记只找还没有结果或上次连不上的设备：明确拒绝的（不是审批设备、版本较旧）等用户再次打开时重试，免得刷审计。
            .filter(|d| {
                !missing_only
                    || match self.push_wake.borrow().client_results.get(&d.node_id) {
                        None => true,
                        Some(Ok(())) => false,
                        Some(Err(e)) => e.starts_with("连不上"),
                    }
            })
            .cloned()
            .collect();
        // 每台设备一个句柄：已有的沿用，新设备生成新的。
        let mut jobs = Vec::new();
        for d in &devices {
            let existing = self.push_wake.borrow().client.handles.iter().find(|(n, _)| *n == d.node_id).map(|(_, h)| h.clone());
            let handle = existing.unwrap_or_else(|| {
                let mut raw = [0u8; 32];
                self.system.random(&mut raw);
                hex_encode(&raw)
            });
            jobs.push((d, handle));
        }
        let asks = jobs.iter().map(|(d, handle)| async move {
            let body = Request::PushWakeRegister { endpoint: endpoint.to_string(), handle: handle.clone() };
            let r = match tokio::time::timeout(REQUEST_TIMEOUT, self.request(d, body, None)).await {
                Ok(Ok((Response::Ok, _))) => Ok(()),
                Ok(Ok((Response::Error(e), _))) if e.code == ErrorCode::UnsupportedVersion => {
                    Err(format!("{} 的版本较旧，不支持推送唤醒", d.name))
                }
                Ok(Ok((Response::Error(e), _))) => Err(e.message),
                Ok(Ok((other, _))) => Err(format!("{} 的回应无法理解：{other:?}", d.name)),
                _ => Err(format!("连不上 {}", d.name)),
            };
            (d.node_id, handle.clone(), r)
        });
        let results = futures_util::future::join_all(asks).await;
        let mut st = self.push_wake.borrow_mut();
        // 登记期间推送被关掉或换了地址：结果作废。
        if st.client.endpoint.as_deref() != Some(endpoint) {
            return Ok(());
        }
        for (node, handle, r) in results {
            st.client.handles.retain(|(n, _)| *n != node);
            if r.is_ok() {
                st.client.handles.push((node, handle));
            }
            st.client_results.insert(node, r);
        }
        save(&self.system, KEY_PUSH_CLIENT, &st.client).map_err(internal)
    }

    /// `nexus push enable <推送地址>` / `nexus push disable`：打开或关闭本机的推送唤醒。
    pub(crate) async fn ctl_push_set(&self, endpoint: Option<String>) -> Result<CtlResponse, WireError> {
        let roster = self.roster().ok_or_else(|| err(ErrorCode::InvalidState, "本机还没有加入任何网络"))?;
        match endpoint {
            Some(endpoint) => {
                let endpoint = endpoint.trim().to_string();
                valid_endpoint(&endpoint).map_err(|why| err(ErrorCode::InvalidInput, why))?;
                {
                    let mut st = self.push_wake.borrow_mut();
                    if st.client.endpoint.as_deref() != Some(endpoint.as_str()) {
                        st.client_results.clear();
                    }
                    st.client.endpoint = Some(endpoint.clone());
                    save(&self.system, KEY_PUSH_CLIENT, &st.client).map_err(internal)?;
                }
                Box::pin(self.push_register_all(&endpoint, false)).await?;
            }
            None => {
                // 先作废本机的句柄（之后到达的旧推送一律不认），再尽力通知各设备删除登记。
                {
                    let mut st = self.push_wake.borrow_mut();
                    st.client = PushClient::default();
                    st.client_results.clear();
                    save(&self.system, KEY_PUSH_CLIENT, &st.client).map_err(internal)?;
                }
                let others: Vec<_> = roster.devices.iter().filter(|d| d.node_id != self.me()).cloned().collect();
                let asks = others.iter().map(|d| async move {
                    let _ = tokio::time::timeout(REQUEST_TIMEOUT, self.request(d, Request::PushWakeUnregister, None)).await;
                });
                futures_util::future::join_all(asks).await;
            }
        }
        Ok(CtlResponse::PushStatus(self.push_status()))
    }

    /// 推送到达（Android App 收到 UnifiedPush 消息）：认得这个句柄就说明是哪台设备发来的唤醒。
    pub(crate) fn ctl_push_wake(&self, message: &str) -> CtlResponse {
        let message = message.trim();
        let roster = self.roster();
        let mut st = self.push_wake.borrow_mut();
        let found = st.client.endpoint.is_some() && valid_handle(message);
        let node = found.then(|| st.client.handles.iter().find(|(_, h)| h == message).map(|(n, _)| *n)).flatten();
        match node {
            Some(n) => {
                st.last_wake = Some(self.system.now());
                let name = roster.as_ref().and_then(|r| r.device(n).map(|d| d.name.clone())).unwrap_or_else(|| n.short());
                CtlResponse::PushWoken { known: true, node: Some(name) }
            }
            None => CtlResponse::PushWoken { known: false, node: None },
        }
    }

    /// `nexus push status`。
    pub(crate) fn push_status(&self) -> PushStatus {
        let roster = self.roster();
        let name = |n: NodeId| roster.as_ref().and_then(|r| r.device(n).map(|d| d.name.clone())).unwrap_or_else(|| n.short());
        let st = self.push_wake.borrow();
        let mut nodes: Vec<PushNodeState> = st
            .client_results
            .iter()
            .map(|(n, r)| PushNodeState { node: name(*n), registered: r.is_ok(), error: r.clone().err() })
            .collect();
        nodes.sort_by(|a, b| a.node.cmp(&b.node));
        let mut targets: Vec<PushTargetInfo> = st
            .targets
            .records
            .iter()
            .map(|r| PushTargetInfo {
                device: name(r.device),
                endpoint_host: endpoint_host(&r.endpoint),
                registered_at: r.registered_at,
                last: st.last.get(&r.device).cloned(),
            })
            .collect();
        drop(st);
        targets.extend(self.web_push_targets());
        targets.sort_by(|a, b| a.device.cmp(&b.device));
        let st = self.push_wake.borrow();
        let mut approvers_without_push = Vec::new();
        if let Some(roster) = &roster {
            let approvers = self.approvals.borrow().config.approvers.clone();
            // 只列显式打开了审批资格的设备（通常是手机）：管理设备总是审批设备，多半是电脑，不当成缺了推送。
            for d in &roster.devices {
                if d.role != DeviceRole::Admin
                    && is_approver(roster, self.me(), &approvers, d.node_id)
                    && !st.targets.records.iter().any(|r| r.device == d.node_id)
                {
                    approvers_without_push.push(d.name.clone());
                }
            }
        }
        approvers_without_push.sort();
        PushStatus {
            enabled: st.client.endpoint.is_some(),
            endpoint_host: st.client.endpoint.as_deref().map(endpoint_host),
            nodes,
            last_wake: st.last_wake,
            targets,
            approvers_without_push,
            official_relay_deployed: OFFICIAL_RELAY_DEPLOYED,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endpoints_must_be_https_or_loopback_http() {
        assert!(valid_endpoint("https://ntfy.example.org/upAbC?up=1").is_ok());
        assert!(valid_endpoint("http://127.0.0.1:8080/up").is_ok());
        assert!(valid_endpoint("http://[::1]:8080/up").is_ok());
        assert!(valid_endpoint("http://192.168.1.2/up").is_err());
        assert!(valid_endpoint("https://user:pw@ntfy.example.org/up").is_err());
        assert!(valid_endpoint("ftp://x/").is_err());
        assert!(valid_endpoint("https:///up").is_err());
        assert!(valid_endpoint("https://a b/").is_err());
        assert!(valid_endpoint(&format!("https://x/{}", "a".repeat(600))).is_err());
        assert_eq!(endpoint_host("https://ntfy.example.org:443/upAbC"), "ntfy.example.org");
        assert_eq!(endpoint_host("http://[::1]:8080/up"), "[::1]");
    }

    #[test]
    fn handles_are_64_lowercase_hex() {
        assert!(valid_handle(&"ab".repeat(32)));
        assert!(!valid_handle(&"AB".repeat(32)));
        assert!(!valid_handle("abc"));
    }
}
