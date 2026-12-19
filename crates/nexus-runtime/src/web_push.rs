//! 网页推送通知（R173，协议 19.28）：目标设备一侧。
//!
//! 有审批授权的网页登录（通行密钥）把浏览器的 Web Push 订阅登记到这台设备，登记与这把通行密钥绑定。
//! 之后有命中 `ask` 的审批单或给本人的问题时，按 RFC 8291（aes128gcm）加密、RFC 8292（VAPID，ES256）签名，
//! 向订阅的推送地址发出**只含不透明句柄**的推送。推送服务（浏览器厂商的）不可信：它只看到一段密文和
//! 这个订阅自己的 VAPID 公钥，没有 agent、命令、资源、理由、设备名或网络 ID。
//!
//! **VAPID 密钥放在哪里**：由浏览器为每个订阅生成一对（WebCrypto，ECDSA P-256），公钥作为订阅的
//! applicationServerKey，私钥随订阅经 Nexus 端到端通道交给各设备。这样不需要网络级或设备级的共享密钥，
//! 也不需要先问某台设备要公钥：一个订阅只能绑定一个 applicationServerKey，而它要登记到多台设备。
//! 拿到这把私钥的只有登记了这个订阅的设备，它们本来就能向这个订阅推送；推送服务凭它确认推送来自订阅时的那一方。
//!
//! 登记失效：网页关闭推送（`WebPushUnregister`）；通行密钥被吊销、它的授权里不再有审批授权（名册变化时与发送前都核对）；
//! 推送服务回应 404/410。推送失败只记下来给 `nexus doctor` 看，不影响审批单本身：没人裁决仍按超时拒绝。

use crate::approval::approval_action;
use crate::push_wake::{endpoint_host, valid_endpoint, valid_handle, PUSH_TIMEOUT};
use crate::web_push_crypto::{b64url_decode, encrypt, parse_ua_public, parse_vapid_key, vapid_authorization};
use crate::{denied, err, internal, save, Node};
use nexus_core_proto::authz::{AuditEvent, DenyReason, Outcome, Principal, PrincipalRef};
use nexus_core_proto::roster::Roster;
use nexus_core_proto::Timestamp;
use nexus_fabric::Transport;
use nexus_sys::System;
use nexus_wire::{ErrorCode, PushDelivery, PushTargetInfo, Request, Response, WireError};
use serde::{Deserialize, Serialize};

/// 本机收到的网页推送登记。
pub(crate) const KEY_WEB_PUSH: &str = "web-push-targets-v1";
/// 一把通行密钥最多登记几个推送地址（几个浏览器）：多了替换最早的。
const MAX_PER_PASSKEY: usize = 8;
/// 本机最多保存的登记。
const MAX_TOTAL: usize = 64;
/// VAPID JWT 的有效期（RFC 8292 要求不超过 24 小时）。
const VAPID_TTL_SECS: u64 = 12 * 3600;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct WebPushRecord {
    /// 通行密钥的名字与凭据 ID：名字可以在吊销后被重新登记，所以两样都要对上。
    pub label: String,
    pub credential_id: Vec<u8>,
    pub endpoint: String,
    /// 订阅的 P-256 公钥（65 字节未压缩点）。
    pub p256dh: Vec<u8>,
    /// 订阅的认证密钥（16 字节）。
    pub auth: Vec<u8>,
    /// 这个订阅的 VAPID 私钥（32 字节，浏览器生成）。
    pub vapid_key: Vec<u8>,
    pub handle: String,
    pub registered_at: Timestamp,
}

impl WebPushRecord {
    fn same(&self, other: &WebPushRecord) -> bool {
        self.credential_id == other.credential_id && self.endpoint == other.endpoint
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub(crate) struct WebPushTargets {
    pub records: Vec<WebPushRecord>,
}

/// 这把通行密钥现在还有没有本机的审批授权（名册里仍是同一把，且授权覆盖 `approval.list@<本机>`）。
pub(crate) fn still_allowed(roster: &Roster, me: &str, label: &str, credential_id: &[u8]) -> bool {
    let action = approval_action(me, "approval.list");
    roster
        .web_key(label)
        .filter(|k| k.credential_id == credential_id)
        .is_some_and(|k| k.grants.iter().any(|g| g.allows(&action)))
}

/// 解出的订阅密钥：(p256dh, auth, VAPID 私钥)。
type SubscriptionKeys = (Vec<u8>, Vec<u8>, Vec<u8>);
/// 另加的请求头与消息体。
type PushMessage = (Vec<(String, String)>, Vec<u8>);

/// 校验并解出浏览器交来的订阅。
fn parse_subscription(endpoint: &str, p256dh: &str, auth: &str, vapid_key: &str, handle: &str) -> Result<SubscriptionKeys, &'static str> {
    valid_endpoint(endpoint)?;
    let p256dh = b64url_decode(p256dh).filter(|k| parse_ua_public(k).is_some()).ok_or("订阅的公钥（p256dh）不是有效的 P-256 点")?;
    let auth = b64url_decode(auth).filter(|a| a.len() == 16).ok_or("订阅的认证密钥（auth）应当是 16 字节")?;
    let vapid = b64url_decode(vapid_key).filter(|k| parse_vapid_key(k).is_some()).ok_or("VAPID 私钥应当是 32 字节的 P-256 私钥")?;
    if !valid_handle(handle) {
        return Err("唤醒句柄格式不对");
    }
    Ok((p256dh, auth, vapid))
}

impl<T: Transport, S: System> Node<T, S> {
    fn web_push_me(&self, roster: &Roster) -> String {
        roster.device(self.me()).map(|d| d.name.clone()).unwrap_or_default()
    }

    fn web_push_audit(&self, roster: &Roster, label: &str, what: &str, outcome: Outcome) {
        let me = self.web_push_me(roster);
        let event = AuditEvent {
            at: self.system.now(),
            peer: self.me(),
            principal: PrincipalRef::Web { label: label.to_string() },
            capability: what.to_string(),
            resource: format!("{me}/push/web/{label}"),
            outcome,
        };
        self.audit(roster, &event);
    }

    fn save_web_push(&self) -> Result<(), WireError> {
        let st = self.push_wake.borrow();
        save(&self.system, KEY_WEB_PUSH, &st.web).map_err(internal)
    }

    /// 删掉满足条件的登记，返回删掉的（通行密钥名）。
    fn web_push_remove(&self, pred: impl Fn(&WebPushRecord) -> bool) -> Vec<String> {
        let removed: Vec<WebPushRecord> = {
            let mut st = self.push_wake.borrow_mut();
            let (gone, keep): (Vec<_>, Vec<_>) = std::mem::take(&mut st.web.records).into_iter().partition(|r| pred(r));
            st.web.records = keep;
            for r in &gone {
                st.web_last.remove(&(r.credential_id.clone(), r.endpoint.clone()));
            }
            gone
        };
        if !removed.is_empty() {
            let _ = self.save_web_push();
        }
        removed.into_iter().map(|r| r.label).collect()
    }

    /// 节点间的网页推送登记（19.28）。只接受有审批授权的网页登录。
    pub(crate) fn handle_web_push_rpc(&self, roster: &Roster, peer: nexus_core_proto::NodeId, principal: &Principal, body: &Request) -> Option<Response> {
        let what = match body {
            Request::WebPushRegister { .. } => "approval.push.register",
            Request::WebPushUnregister { .. } => "approval.push.unregister",
            _ => return None,
        };
        let Principal::Web { session } = principal else {
            if let Err(e) = self.approval_gate(roster, peer, principal, what) {
                return Some(Response::Error(e));
            }
            return Some(Response::Error(err(ErrorCode::Denied, "访问被拒绝：网页推送只接受网页登录（设备用推送唤醒 nexus push enable）")));
        };
        let (label, credential_id) = (session.session.label.clone(), session.session.credential_id.clone());
        if let Request::WebPushUnregister { endpoint } = body {
            // 关闭推送不要求仍有审批授权（授权没了的登记本来就会被删掉），但会话本身要有效。
            if let Err(reason) = self.web_session_valid(roster, peer, principal) {
                return Some(Response::Error(denied(&reason)));
            }
            if !self.web_push_remove(|r| r.credential_id == credential_id && r.endpoint == *endpoint).is_empty() {
                self.web_push_audit(roster, &label, what, Outcome::Allow);
            }
            return Some(Response::Ok);
        }
        let Request::WebPushRegister { endpoint, p256dh, auth, vapid_key, handle } = body else { return None };
        if let Err(e) = self.approval_gate(roster, peer, principal, what) {
            return Some(Response::Error(e));
        }
        let (p256dh, auth, vapid_key) = match parse_subscription(endpoint, p256dh, auth, vapid_key, handle) {
            Ok(v) => v,
            Err(why) => return Some(Response::Error(err(ErrorCode::InvalidInput, why))),
        };
        let record = WebPushRecord {
            label: label.clone(),
            credential_id: credential_id.clone(),
            endpoint: endpoint.clone(),
            p256dh,
            auth,
            vapid_key,
            handle: handle.clone(),
            registered_at: self.system.now(),
        };
        {
            let mut st = self.push_wake.borrow_mut();
            st.web.records.retain(|r| !r.same(&record));
            st.web_last.remove(&(record.credential_id.clone(), record.endpoint.clone()));
            let mine: Vec<usize> = st.web.records.iter().enumerate().filter(|(_, r)| r.credential_id == credential_id).map(|(i, _)| i).collect();
            if mine.len() >= MAX_PER_PASSKEY {
                st.web.records.remove(mine[0]);
            }
            if st.web.records.len() >= MAX_TOTAL {
                return Some(Response::Error(err(ErrorCode::InvalidState, "这台设备上的网页推送登记太多了")));
            }
            st.web.records.push(record);
        }
        if let Err(e) = self.save_web_push() {
            return Some(Response::Error(e));
        }
        self.web_push_audit(roster, &label, what, Outcome::Allow);
        Some(Response::Ok)
    }

    /// 网页会话本身是否有效（不看授权）：用来允许没有审批授权的会话关闭自己的推送。
    fn web_session_valid(&self, roster: &Roster, peer: nexus_core_proto::NodeId, principal: &Principal) -> Result<(), DenyReason> {
        let ctx = nexus_core_proto::authz::Context { roster, me: self.me(), now: self.system.now() };
        let action = approval_action(&self.web_push_me(roster), "approval.push.unregister");
        match nexus_core_proto::authz::decide(&ctx, peer, principal, &action).outcome {
            Outcome::Deny(DenyReason::NoMatchingGrant) | Outcome::Allow => Ok(()),
            Outcome::Deny(other) => Err(other),
            _ => Ok(()),
        }
    }

    /// 名册变化（通行密钥吊销、授权变化）后：删掉不再有审批授权的通行密钥的登记。
    pub(crate) fn web_push_prune(&self) {
        let Some(roster) = self.roster() else { return };
        let me = self.web_push_me(&roster);
        for label in self.web_push_remove(|r| !still_allowed(&roster, &me, &r.label, &r.credential_id)) {
            self.web_push_audit(&roster, &label, "approval.push.unregister", Outcome::Deny(DenyReason::WebKeyRevoked));
        }
    }

    /// 要推送的网页登记（发送前先按名册再核对一次）。
    pub(crate) fn web_push_due(&self) -> Vec<WebPushRecord> {
        self.web_push_prune();
        self.push_wake.borrow().web.records.clone()
    }

    /// 加密并发出一条网页推送。
    pub(crate) async fn web_push_deliver(&self, record: WebPushRecord) {
        let key = (record.credential_id.clone(), record.endpoint.clone());
        let host = endpoint_host(&record.endpoint);
        let sent = match self.web_push_message(&record) {
            Some((headers, body)) => {
                tokio::time::timeout(self.transport.egress_timeout(PUSH_TIMEOUT), self.transport.push_post(&record.endpoint, headers, body)).await
            }
            None => Ok(Err(std::io::Error::other("登记里的密钥无效"))),
        };
        let (ok, detail, gone) = match sent {
            Ok(Ok(status)) if (200..300).contains(&status) => (true, format!("推送服务 {host} 已接收（HTTP {status}）"), false),
            Ok(Ok(status @ (404 | 410))) => (false, format!("推送服务 {host} 说这个订阅已失效（HTTP {status}），已删除登记"), true),
            Ok(Ok(status)) => (false, format!("推送服务 {host} 拒绝了推送（HTTP {status}）"), false),
            Ok(Err(e)) => (false, format!("连不上推送服务 {host}：{e}"), false),
            Err(_) => (false, format!("推送服务 {host} 超时"), false),
        };
        let Some(roster) = self.roster() else { return };
        // 发送期间登记可能已被替换或删除：只记录仍是这一条登记的结果。
        let current = self.push_wake.borrow().web.records.iter().any(|r| r.same(&record) && r.handle == record.handle);
        if !current {
            return;
        }
        if gone {
            self.web_push_remove(|r| r.same(&record));
            self.web_push_audit(&roster, &record.label, "approval.push", Outcome::Deny(DenyReason::WebKeyRevoked));
            return;
        }
        self.push_wake.borrow_mut().web_last.insert(key, PushDelivery { at: self.system.now(), ok, detail });
        if ok {
            self.web_push_audit(&roster, &record.label, "approval.push", Outcome::Allow);
        }
    }

    /// RFC 8291 的消息体（明文只有句柄）与 RFC 8292 的请求头。每次用新的临时密钥与盐。
    fn web_push_message(&self, record: &WebPushRecord) -> Option<PushMessage> {
        let ua = parse_ua_public(&record.p256dh)?;
        let vapid = parse_vapid_key(&record.vapid_key)?;
        let mut body = None;
        for _ in 0..4 {
            let (mut secret, mut salt) = ([0u8; 32], [0u8; 16]);
            self.system.random(&mut secret);
            self.system.random(&mut salt);
            body = encrypt(&ua, &record.auth, &secret, &salt, record.handle.as_bytes());
            if body.is_some() {
                break;
            }
        }
        let exp = self.system.now().0 / 1000 + VAPID_TTL_SECS;
        let authorization = vapid_authorization(&vapid, &record.endpoint, exp)?;
        let headers = vec![("content-encoding".to_string(), "aes128gcm".to_string()), ("authorization".to_string(), authorization)];
        Some((headers, body?))
    }

    /// `nexus push status` 里的网页推送登记（设备名写作 `web:<通行密钥>`）。
    pub(crate) fn web_push_targets(&self) -> Vec<PushTargetInfo> {
        let st = self.push_wake.borrow();
        st.web
            .records
            .iter()
            .map(|r| PushTargetInfo {
                device: format!("web:{}", r.label),
                endpoint_host: endpoint_host(&r.endpoint),
                registered_at: r.registered_at,
                last: st.web_last.get(&(r.credential_id.clone(), r.endpoint.clone())).cloned(),
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nexus_core_proto::crypto::SecretKey;
    use nexus_core_proto::webauthn::P256Key;
    use nexus_core_proto::roster::{Device, DeviceRole, WebKey};

    fn roster(grants: &[&str]) -> Roster {
        let root = SecretKey::from_seed([1; 32]).public();
        Roster {
            root,
            version: 1,
            devices: vec![Device {
                node_id: nexus_core_proto::NodeId(SecretKey::from_seed([2; 32]).public().0),
                name: "home".into(),
                role: DeviceRole::Member,
                added_at: Timestamp(0),
            }],
            revoked_agents: vec![],
            web_keys: vec![WebKey {
                label: "phone".into(),
                credential_id: vec![7; 16],
                public_key: P256Key(vec![4; 65]),
                rp_id: "bewith.link".into(),
                grants: grants.iter().map(|g| crate::parse_grant(g).unwrap()).collect(),
                added_at: Timestamp(0),
            }],
            anchor: None,
        }
    }

    #[test]
    fn registrations_need_the_same_passkey_with_an_approval_grant() {
        // covers: R173
        assert!(still_allowed(&roster(&["approval.*@**"]), "home", "phone", &[7; 16]));
        assert!(still_allowed(&roster(&["approval.list@home/approval"]), "home", "phone", &[7; 16]));
        // 撤销审批授权（只剩别的授权）、吊销后同名重新登记（凭据不同）、吊销：都不再推送。
        assert!(!still_allowed(&roster(&["node.info@**"]), "home", "phone", &[7; 16]));
        assert!(!still_allowed(&roster(&["approval.*@**"]), "home", "phone", &[8; 16]));
        assert!(!still_allowed(&roster(&["approval.*@**"]), "home", "tablet", &[7; 16]));
    }

    #[test]
    fn subscriptions_are_checked_before_they_are_stored() {
        use crate::web_push_crypto::b64url_encode;
        let ua = p256_webpush::SecretKey::from_slice(&[3; 32]).unwrap().public_key().to_sec1_bytes().into_vec();
        let (p, a, v, h) = (b64url_encode(&ua), b64url_encode(&[1; 16]), b64url_encode(&[5; 32]), "ab".repeat(32));
        assert!(parse_subscription("https://fcm.googleapis.com/wp/x", &p, &a, &v, &h).is_ok());
        assert!(parse_subscription("http://push.example.org/x", &p, &a, &v, &h).is_err());
        assert!(parse_subscription("https://x/y", &b64url_encode(&[4; 65]), &a, &v, &h).is_err());
        assert!(parse_subscription("https://x/y", &p, &b64url_encode(&[1; 15]), &v, &h).is_err());
        assert!(parse_subscription("https://x/y", &p, &a, &b64url_encode(&[0; 32]), &h).is_err());
        assert!(parse_subscription("https://x/y", &p, &a, &v, "AB").is_err());
    }
}
