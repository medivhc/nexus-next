//! 网页推送（R173）：把浏览器的 Web Push 订阅登记到各设备（与这把通行密钥绑定），或取消登记。
//!
//! 订阅由页面向浏览器要（`PushManager.subscribe`），这里只把它原样交给设备；加密与 VAPID 签名都在设备一侧做，
//! 网页节点核心不带任何密码学代码。

use crate::node::WebNode;
use nexus_fabric::Transport;
use nexus_wire::{ErrorCode, Request, Response, WireError};

/// 一台设备的登记结果。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WebPushResult {
    /// 已登记。
    Registered,
    /// 连不上这台设备。
    Unreachable,
    /// 版本较旧（协议早于 19.28），不支持网页推送。
    Outdated,
    /// 被拒绝（通常是这把通行密钥没有这台设备的审批授权）或别的错误，附说明。
    Refused(String),
}

impl WebPushResult {
    pub fn kind(&self) -> &'static str {
        match self {
            WebPushResult::Registered => "registered",
            WebPushResult::Unreachable => "unreachable",
            WebPushResult::Outdated => "outdated",
            WebPushResult::Refused(_) => "refused",
        }
    }
}

pub(crate) fn classify(reply: Result<Response, WireError>) -> WebPushResult {
    match reply {
        Ok(Response::Ok) => WebPushResult::Registered,
        Ok(Response::Error(e)) | Err(e) => match e.code {
            ErrorCode::Unreachable => WebPushResult::Unreachable,
            ErrorCode::UnsupportedVersion => WebPushResult::Outdated,
            _ => WebPushResult::Refused(e.message),
        },
        Ok(_) => WebPushResult::Refused("回应无法理解".into()),
    }
}

impl<T: Transport> WebNode<T> {
    /// 把订阅登记到一台设备。参数都是浏览器给出的文本（base64url 的密钥、十六进制的句柄），由设备校验。
    pub async fn web_push_register(&self, device: &str, endpoint: &str, p256dh: &str, auth: &str, vapid_key: &str, handle: &str) -> WebPushResult {
        self.web_push(device, web_push_body(endpoint, Some([p256dh, auth, vapid_key, handle]))).await
    }

    /// 取消这把通行密钥在一台设备上、这个推送地址的登记。
    pub async fn web_push_unregister(&self, device: &str, endpoint: &str) -> WebPushResult {
        self.web_push(device, web_push_body(endpoint, None)).await
    }

    /// 发一个 [`web_push_body`] 给出的登记或取消请求。网页节点的绑定只用这一个（少一份异步状态机，WebAssembly 体积预算）。
    pub async fn web_push(&self, device: &str, body: Request) -> WebPushResult {
        classify(self.rpc_minor(device, body).await.map(|(r, _)| r))
    }
}

/// 登记请求：`keys` 是 `[p256dh, auth, vapid_key, handle]`；没有时是取消登记。
pub fn web_push_body(endpoint: &str, keys: Option<[&str; 4]>) -> Request {
    let endpoint = endpoint.into();
    match keys {
        Some([p256dh, auth, vapid_key, handle]) => {
            Request::WebPushRegister { endpoint, p256dh: p256dh.into(), auth: auth.into(), vapid_key: vapid_key.into(), handle: handle.into() }
        }
        None => Request::WebPushUnregister { endpoint },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn results_say_registered_unreachable_outdated_or_why_refused() {
        // covers: R173
        let e = |c, m: &str| WireError::new(c, m);
        assert_eq!(classify(Ok(Response::Ok)), WebPushResult::Registered);
        assert_eq!(classify(Err(e(ErrorCode::Unreachable, "连不上"))), WebPushResult::Unreachable);
        assert_eq!(classify(Ok(Response::Error(e(ErrorCode::UnsupportedVersion, "旧")))), WebPushResult::Outdated);
        let r = classify(Ok(Response::Error(e(ErrorCode::Denied, "没有审批授权"))));
        assert_eq!((r.kind(), r), ("refused", WebPushResult::Refused("没有审批授权".into())));
    }
}
