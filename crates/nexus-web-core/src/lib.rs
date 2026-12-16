//! 网页节点的客户端逻辑。
//!
//! 浏览器里编译成 WebAssembly 运行，传输是 iroh 的浏览器版；测试和仿真里用同一份代码，
//! 通行密钥由软件认证器扮演。这里只做协议，不碰浏览器 API：通行密钥的创建和签名由调用方完成。
#![forbid(unsafe_code)]

mod approval;
mod desktop;
mod drive;
mod handle;
mod hardware;
mod http;
mod inbox;
mod node;
mod push;
mod share;
mod signer;
mod terminal;
mod upload;
mod websocket;
pub use desktop::{is_web_desktop, DesktopInput, DesktopUi};
pub use drive::{DriveEntry, DriveFile, DriveWorkspace};
pub use inbox::{WebInbox, WebInboxDevice};
pub use http::{encode_request, parse_response, BodyDecoder, HttpHead, HttpResponse, WebHttpRequest, WebHttpStream, MAX_RESPONSE};
pub use handle::{EntryHandle, MAX_USER_HANDLE};
pub use hardware::{HardwareProvider, HardwareState, HardwareUsageEvent};
pub use node::{challenge, WebNode, WebTerminal};
pub use push::{web_push_body, WebPushResult};
pub use nexus_net_core::rfb;
pub use nexus_wire::{HardwareCapture, HardwareKind};
pub use share::{GuestShare, ShareLink};
pub use signer::WebSignChallenge;
pub use terminal::{Notice, TerminalEnd, TerminalUi, UiEvent};
pub use upload::{DriveUpload, UploadOutcome, UploadSource, UploadTarget, MAX_STREAM_UPLOAD, MAX_UPLOAD, WINDOW as UPLOAD_WINDOW};
pub use websocket::{check_upgrade, encode_upgrade, WebSocketConn, WebSocketUi, WsClosed, WsInput, WsMessage};

use nexus_core_proto::authz::Principal;
use nexus_core_proto::{NodeId, PathKind};
use nexus_fabric::{read_msg, write_msg, Connection, Proto, Transport};
use nexus_wire::{hex_decode, ErrorCode, NewCredential, Request, RequestHeader, Response, ResponseEnvelope, WireError};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// 登记链接里的信息：`…#enroll=<登记码>&node=<管理设备>&hint=<地址提示>`。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnrollLink {
    pub token: [u8; 16],
    pub node: NodeId,
    pub hint: String,
}

impl EnrollLink {
    /// 从完整链接或只从 `#` 之后的部分解析。
    pub fn parse(link: &str) -> Result<Self, String> {
        let fragment = link.rsplit_once('#').map_or(link, |(_, f)| f);
        let field = |key: &str| {
            fragment
                .split('&')
                .find_map(|kv| kv.strip_prefix(key).and_then(|v| v.strip_prefix('=')))
                .ok_or_else(|| format!("登记链接里缺少 {key}"))
        };
        let token: [u8; 16] = hex_decode(field("enroll")?)
            .and_then(|b| b.try_into().ok())
            .ok_or("登记码格式不对")?;
        let node: NodeId = field("node")?.parse().map_err(|_| "设备标识格式不对")?;
        Ok(Self { token, node, hint: field("hint")?.to_string() })
    }
}

pub(crate) fn unreachable(e: std::io::Error) -> WireError {
    WireError::new(ErrorCode::Unreachable, format!("连不上设备：{e}"))
}

/// 意外的回应（不是这个请求该有的那种）：说明里只给回应的种类序号。
///
/// 不用 `{:?}`：那会把所有回应类型的 `Debug` 实现带进 WebAssembly，gzip 后多出约 10 KB，
/// 超出 FP-2.5-04 的体积预算。序号对应 `nexus_wire::Response` 的变体顺序（从 0 起）。
pub(crate) fn unexpected(who: &str, r: &Response) -> WireError {
    // 帧 = 4 字节长度 + postcard 编码；postcard 的枚举先写变体序号（LEB128 变长整数）。
    let mut kind = 0u32;
    if let Ok(frame) = nexus_wire::encode(r) {
        for (i, b) in frame.iter().skip(4).take(5).enumerate() {
            kind |= u32::from(b & 0x7f) << (7 * i);
            if b & 0x80 == 0 {
                break;
            }
        }
    }
    WireError::new(ErrorCode::Internal, format!("{who}回应无法理解：第 {kind} 种回应"))
}

/// 发一个请求、收一个回应，然后像常驻程序之间那样有序关闭这条流。
pub(crate) async fn call<T: Transport>(
    transport: &T,
    to: NodeId,
    proto: Proto,
    principal: Principal,
    body: Request,
) -> Result<Response, WireError> {
    let conn = transport.connect(to, proto).await.map_err(unreachable)?;
    call_on_connection(&conn, principal, body).await
}

async fn call_with_path<T: Transport>(
    transport: &T,
    to: NodeId,
    proto: Proto,
    principal: Principal,
    body: Request,
) -> Result<(Response, Option<PathKind>), WireError> {
    let conn = transport.connect(to, proto).await.map_err(unreachable)?;
    let response = call_on_connection(&conn, principal, body).await?;
    Ok((response, conn.path_kind()))
}

async fn call_on_connection<C: Connection>(conn: &C, principal: Principal, body: Request) -> Result<Response, WireError> {
    Ok(call_on_connection_minor(conn, principal, body).await?.0)
}

/// 同 [`call`]，另带回应方的协议次版本（R171：据此分辨“旧版本不接受网页登录”与“新版本拒绝”）。
pub(crate) async fn call_minor<T: Transport>(
    transport: &T,
    to: NodeId,
    proto: Proto,
    principal: Principal,
    body: Request,
) -> Result<(Response, u16), WireError> {
    let conn = transport.connect(to, proto).await.map_err(unreachable)?;
    call_on_connection_minor(&conn, principal, body).await
}

async fn call_on_connection_minor<C: Connection>(conn: &C, principal: Principal, body: Request) -> Result<(Response, u16), WireError> {
    let mut stream = conn.open_bi().await.map_err(unreachable)?;
    let header = RequestHeader::new(0, principal, &body);
    write_msg(&mut stream, &header).await.map_err(unreachable)?;
    let envelope: ResponseEnvelope = read_msg(&mut stream).await.map_err(unreachable)?;
    let minor = envelope.minor;
    let resp = envelope.open();
    let _ = stream.shutdown().await;
    // 读到对方关闭为止，再丢弃这条流。
    let mut sink = [0u8; 256];
    while matches!(stream.read(&mut sink).await, Ok(n) if n > 0) {}
    Ok((resp, minor))
}

/// 把新建的通行密钥交给管理设备登记，返回它在网络里的名字。
pub async fn enroll<T: Transport>(transport: &T, link: &EnrollLink, credential: NewCredential) -> Result<String, WireError> {
    transport.add_hint(link.node, &link.hint);
    let body = Request::WebEnroll { token: link.token, credential };
    match call(transport, link.node, Proto::Web, Principal::Device, body).await? {
        Response::WebEnrolled { label } => Ok(label),
        Response::Error(e) => Err(e),
        other => Err(crate::unexpected("管理设备的", &other)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unexpected_names_the_response_kind() {
        let e = unexpected("", &Response::Ok);
        assert_eq!((e.code, e.message.as_str()), (ErrorCode::Internal, "回应无法理解：第 2 种回应"));
        let e = unexpected("管理设备的", &Response::Roster { roster: None, addrs: Default::default() });
        assert_eq!(e.message, "管理设备的回应无法理解：第 1 种回应");
    }

    #[test]
    fn enroll_links_parse() {
        let node = NodeId([7; 32]);
        let link = format!("https://bewith.link/#enroll={}&node={node}&hint=abcd", "0f".repeat(16));
        let parsed = EnrollLink::parse(&link).unwrap();
        assert_eq!(parsed, EnrollLink { token: [0x0f; 16], node, hint: "abcd".into() });
        assert_eq!(EnrollLink::parse(&link[link.find('#').unwrap() + 1..]).unwrap(), parsed);
        assert!(EnrollLink::parse("https://bewith.link/").is_err());
        assert!(EnrollLink::parse(&link.replace("enroll=0f", "enroll=0")).is_err());
        assert!(EnrollLink::parse(&link.replace("node=07", "node=zz")).is_err());
    }
}
