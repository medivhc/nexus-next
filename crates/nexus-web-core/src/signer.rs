//! 网页通行密钥作为签名审批设备（R172）：登记、查看、移除，以及用通行密钥签名裁决。
//!
//! 网页节点只传字节：挑战由目标设备按自己的审批单与时钟给出（`WebSignPrepare`），浏览器用
//! `navigator.credentials.get` 对它做带用户验证的断言，原样交回目标设备验签。验签全在常驻程序一侧，
//! 这里不做任何密码学计算（WebAssembly 体积预算）。

use crate::node::WebNode;
use nexus_core_proto::approval::{Decision, Resolution};
use nexus_core_proto::webauthn::WebAuthnAssertion;
use nexus_core_proto::Timestamp;
use nexus_fabric::Transport;
use nexus_wire::{ErrorCode, Request, Response, WebSignPurpose, WireError};

/// 一个签名挑战：签名时间、失效时间和要交给 `navigator.credentials.get` 的挑战字节。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WebSignChallenge {
    pub signed_at: Timestamp,
    pub not_after: Timestamp,
    pub challenge: Vec<u8>,
}

/// 旧版本目标设备（19.26 及更早）不认识网页签名审批的请求：说明哪台设备要升级。
pub(crate) fn outdated(device: &str, e: WireError) -> WireError {
    if e.code == ErrorCode::UnsupportedVersion {
        WireError::new(ErrorCode::UnsupportedVersion, format!("{device} 的版本较旧，不支持网页签名审批：需升级该设备"))
    } else {
        e
    }
}

impl<T: Transport> WebNode<T> {
    async fn signer_rpc(&self, device: &str, body: Request) -> Result<Response, WireError> {
        self.rpc(device, body).await.map_err(|e| outdated(device, e))
    }

    /// 这把通行密钥是否已登记为 `device` 的签名审批设备。
    pub async fn signer_status(&self, device: &str) -> Result<bool, WireError> {
        match self.signer_rpc(device, Request::WebSignerStatus).await? {
            Response::WebSigner { enrolled } => Ok(enrolled),
            other => Err(crate::unexpected("", &other)),
        }
    }

    /// 向 `device` 取一个签名挑战。
    pub async fn sign_prepare(&self, device: &str, purpose: WebSignPurpose) -> Result<WebSignChallenge, WireError> {
        match self.signer_rpc(device, Request::WebSignPrepare(purpose)).await? {
            Response::WebSignChallenge { signed_at, not_after, challenge } => Ok(WebSignChallenge { signed_at, not_after, challenge }),
            other => Err(crate::unexpected("", &other)),
        }
    }

    /// 交回对登记挑战的断言，把这把通行密钥登记为 `device` 的签名审批设备。
    pub async fn signer_enroll(&self, device: &str, c: &WebSignChallenge, assertion: WebAuthnAssertion) -> Result<(), WireError> {
        let body = Request::WebSignerEnroll { signed_at: c.signed_at, not_after: c.not_after, assertion };
        match self.signer_rpc(device, body).await? {
            Response::Ok => Ok(()),
            other => Err(crate::unexpected("", &other)),
        }
    }

    /// 取消这把通行密钥在 `device` 上的签名审批登记。
    pub async fn signer_remove(&self, device: &str) -> Result<(), WireError> {
        match self.signer_rpc(device, Request::WebSignerRemove).await? {
            Response::Ok => Ok(()),
            other => Err(crate::unexpected("", &other)),
        }
    }

    /// 交回对裁决挑战的断言。`decision` 必须与取挑战时的一致，否则目标设备算出的挑战对不上。
    pub async fn approval_decide_web_signed(
        &self,
        device: &str,
        id: &str,
        decision: Decision,
        c: &WebSignChallenge,
        assertion: WebAuthnAssertion,
    ) -> Result<Resolution, WireError> {
        let body = Request::ApprovalDecideWebSigned { id: id.to_string(), decision, signed_at: c.signed_at, not_after: c.not_after, assertion };
        match self.signer_rpc(device, body).await? {
            Response::ApprovalDecided { outcome, .. } => Ok(outcome),
            other => Err(crate::unexpected("", &other)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn old_targets_say_which_device_to_upgrade() {
        // covers: R172
        let old = WireError::new(ErrorCode::UnsupportedVersion, "home 的版本较旧（协议 19.26），不认识这个请求");
        let e = outdated("home", old);
        assert_eq!(e.code, ErrorCode::UnsupportedVersion);
        assert!(e.message.contains("home") && e.message.contains("需升级该设备"), "{}", e.message);
        // 别的错误原样交回。
        let denied = WireError::new(ErrorCode::Denied, "访问被拒绝");
        assert_eq!(outdated("home", denied.clone()), denied);
    }
}
