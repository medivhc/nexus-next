//! 接缝：运行时接触网络的唯一入口。
//!
//! 对上层只暴露三样东西：互不阻塞的双向流、（以后的）数据报、已验证的对端身份。
//! 真实实现在 M1.2 的 `nexus-fabric-iroh`，仿真实现在 `nexus-fabric-sim`。
#![forbid(unsafe_code)]

use nexus_core_proto::{NodeId, PathKind};
use serde::de::DeserializeOwned;
use serde::Serialize;
use std::future::Future;
use std::io;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// 连接上承载的协议。真实传输里对应不同的 ALPN。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Proto {
    /// 名册内设备之间的调用。
    Rpc,
    /// 加入流程：管理设备向等待加入的设备发出邀请。
    Join,
    /// 网页节点：登记通行密钥、网页登录。对端是浏览器，不在名册里。
    Web,
}

impl Proto {
    pub const ALL: [Proto; 3] = [Proto::Rpc, Proto::Join, Proto::Web];

    pub fn alpn(self) -> &'static [u8] {
        match self {
            Proto::Rpc => b"nexus/rpc/5",
            Proto::Join => b"nexus/join/5",
            Proto::Web => b"nexus/web/4",
        }
    }

    pub fn from_alpn(alpn: &[u8]) -> Option<Self> {
        Self::ALL.into_iter().find(|p| p.alpn() == alpn)
    }
}

/// A transport-owned path sample for management diagnostics. Generation identifiers
/// are only for local rate computation; they do not enter the remote wire response.
#[derive(Clone, Debug)]
pub struct ManagedTransportPath {
    pub path: nexus_wire::PathInfo,
    pub generation: Option<(u64, String)>,
    /// Only the transport may tell us that this path is selected for application data.
    pub selected: Option<bool>,
}

pub trait Transport {
    type Conn: Connection;

    fn node_id(&self) -> NodeId;
    /// 本节点当前的地址提示，别的节点拿到后可以用来拨号。内容只有同类传输能解释。
    fn local_hint(&self) -> String;
    /// 记住某个节点的地址提示。无法解释的提示被忽略。
    fn add_hint(&self, node: NodeId, hint: &str);
    /// 按节点标识拨号。
    fn connect(&self, to: NodeId, proto: Proto) -> impl Future<Output = io::Result<Self::Conn>>;
    /// 等待下一个进入的连接。
    fn accept(&self) -> impl Future<Output = io::Result<(Self::Conn, Proto)>>;
    /// 改用 `url` 这个中继（网络的锚点）：之后经它可达，地址提示里也带上它。
    /// 不使用中继的传输（仿真）忽略。
    fn use_relay(&self, url: &str) -> impl Future<Output = io::Result<()>> {
        let _ = url;
        std::future::ready(Ok(()))
    }
    /// 对方在这条（它连过来的）连接上推来了名册：它多半刚启动（M7.2）。之后到它的请求都走这条连接，
    /// 本机原来缓存的、到它的连接关掉：那条连着对方已经不在的旧进程，上面的流要尽快报错、重新连。
    fn peer_announced(&self, conn: &Self::Conn) {
        let _ = conn;
    }
    /// 到 `node` 的连接现在的路径（M5.1）。没有连接时为空；不区分路径的传输（仿真）给出一条。
    fn paths(&self, node: NodeId) -> Vec<nexus_wire::PathInfo> {
        let _ = node;
        Vec::new()
    }
    fn managed_paths(&self, node: NodeId) -> Vec<ManagedTransportPath> {
        self.paths(node)
            .into_iter()
            .map(|path| ManagedTransportPath { path, generation: None, selected: None })
            .collect()
    }
    /// The only advertised addresses use relays whose exact URLs have a recorded failure.
    /// With incomplete observations, return false and let the caller report a generic connection failure.
    fn known_relay_unavailable(&self, _node: NodeId) -> bool {
        false
    }
    /// 是否知道本机的网络接口（M5.2）。仿真不知道。
    fn has_interfaces(&self) -> bool {
        false
    }
    /// 重新查看本机的网络接口，按 `overrides`（接口名 → 是否计费）和自动识别决定哪些计费，并让传输按此调度。
    fn interfaces(&self, overrides: &std::collections::BTreeMap<String, bool>) -> Vec<nexus_wire::IfaceInfo> {
        let _ = overrides;
        Vec::new()
    }
    /// 碰头服务（短加入码，M6.1）：把 `data` 放在 `seed` 对应的位置（用它派生的签名密钥签名）。
    /// 空的 `data` 让之前放的失效。没有碰头服务时返回 `Unsupported`，原因在错误信息里。
    fn rendezvous_put(&self, seed: [u8; 32], data: Vec<u8>) -> impl Future<Output = io::Result<()>> {
        let _ = (seed, data);
        std::future::ready(Err(io::Error::new(io::ErrorKind::Unsupported, "这个传输没有碰头服务")))
    }
    /// 取回 `seed` 对应位置上的数据；没有或已失效时为 None。
    fn rendezvous_get(&self, seed: [u8; 32]) -> impl Future<Output = io::Result<Option<Vec<u8>>>> {
        let _ = seed;
        std::future::ready(Err(io::Error::new(io::ErrorKind::Unsupported, "这个传输没有碰头服务")))
    }
    /// 发现服务（R122/R123）：发布已签名的私有网络碰头记录。
    fn discovery_publish_record(
        &self,
        provider_url: &str,
        record: &nexus_core_proto::enrollment::SignedNetworkRendezvousRecord,
        auth: &nexus_core_proto::enrollment::SignedDiscoveryAuth,
    ) -> impl Future<Output = io::Result<()>> {
        let _ = (provider_url, record, auth);
        std::future::ready(Err(io::Error::new(io::ErrorKind::Unsupported, "这个传输没有发现服务客户端")))
    }
    /// 发现服务（R122/R123）：按 network_id 解析私有网络碰头记录。
    fn discovery_resolve_record(
        &self,
        provider_url: &str,
        network_id: nexus_core_proto::PublicKey,
    ) -> impl Future<Output = io::Result<Option<nexus_core_proto::enrollment::SignedNetworkRendezvousRecord>>> {
        let _ = (provider_url, network_id);
        std::future::ready(Err(io::Error::new(io::ErrorKind::Unsupported, "这个传输没有发现服务客户端")))
    }
    /// 发现服务（R122/R123）：设备提交已签名的入网申请（返回 true 表示新建，false 表示幂等重复）。
    fn discovery_submit_request(
        &self,
        provider_url: &str,
        request: &nexus_core_proto::enrollment::SignedEnrollmentRequest,
    ) -> impl Future<Output = io::Result<bool>> {
        let _ = (provider_url, request);
        std::future::ready(Err(io::Error::new(io::ErrorKind::Unsupported, "这个传输没有发现服务客户端")))
    }
    /// 发现服务（R122/R123）：管理员拉取待审批入网申请。
    fn discovery_poll_requests(
        &self,
        provider_url: &str,
        network_id: nexus_core_proto::PublicKey,
        auth: &nexus_core_proto::enrollment::SignedDiscoveryAuth,
    ) -> impl Future<Output = io::Result<Vec<nexus_core_proto::enrollment::SignedEnrollmentRequest>>> {
        let _ = (provider_url, network_id, auth);
        std::future::ready(Err(io::Error::new(io::ErrorKind::Unsupported, "这个传输没有发现服务客户端")))
    }
    /// 发现服务（R122/R123）：管理员投递已签名的审批/拒绝裁决。
    fn discovery_deliver_decision(
        &self,
        provider_url: &str,
        decision: &nexus_core_proto::enrollment::SignedEnrollmentDecision,
        auth: &nexus_core_proto::enrollment::SignedDiscoveryAuth,
    ) -> impl Future<Output = io::Result<()>> {
        let _ = (provider_url, decision, auth);
        std::future::ready(Err(io::Error::new(io::ErrorKind::Unsupported, "这个传输没有发现服务客户端")))
    }
    /// 发现服务（R122/R123）：申请设备轮询自己的入网裁决。
    /// 已登记但未裁决返回 `Ok(None)`，服务丢失申请时返回 `io::ErrorKind::NotFound`，
    /// 申请设备可以重投同一份签名请求。
    fn discovery_poll_decision(
        &self,
        provider_url: &str,
        network_id: nexus_core_proto::PublicKey,
        request_id: nexus_core_proto::enrollment::RequestId,
        auth: &nexus_core_proto::enrollment::SignedDiscoveryAuth,
    ) -> impl Future<Output = io::Result<Option<nexus_core_proto::enrollment::SignedEnrollmentDecision>>> {
        let _ = (provider_url, network_id, request_id, auth);
        std::future::ready(Err(io::Error::new(io::ErrorKind::Unsupported, "这个传输没有发现服务客户端")))
    }
}

pub trait Connection {
    type Stream: AsyncRead + AsyncWrite + Unpin;

    /// 对端的节点标识。实现必须保证它已经过传输层验证。
    fn remote(&self) -> NodeId;
    /// 这条连接当前使用的路径类型，未知时为 `None`。
    fn path_kind(&self) -> Option<PathKind>;
    /// Snapshot of the path selected by this connection. The ID is scoped to this
    /// connection and may be absent where the transport cannot attribute it.
    fn selected_path(&self) -> (Option<PathKind>, Option<String>) {
        (self.path_kind(), None)
    }
    fn open_bi(&self) -> impl Future<Output = io::Result<Self::Stream>>;
    /// 对端关闭连接后返回 `Ok(None)`。
    fn accept_bi(&self) -> impl Future<Output = io::Result<Option<Self::Stream>>>;
    /// 设置流在这一端的发送优先级，越大越先发（同一条连接上）。不支持的传输忽略。
    fn set_priority(&self, stream: &mut Self::Stream, priority: i32) {
        let _ = (stream, priority);
    }
}

/// 在流上写一帧。
pub async fn write_msg<W: AsyncWrite + Unpin, T: Serialize>(w: &mut W, msg: &T) -> io::Result<()> {
    let frame = nexus_wire::encode(msg).map_err(invalid)?;
    w.write_all(&frame).await?;
    w.flush().await
}

/// 从流上读一帧。
pub async fn read_msg<R: AsyncRead + Unpin, T: DeserializeOwned>(r: &mut R) -> io::Result<T> {
    let mut header = [0u8; 4];
    r.read_exact(&mut header).await?;
    let n = nexus_wire::body_len(header).map_err(invalid)?;
    let mut body = vec![0u8; n];
    r.read_exact(&mut body).await?;
    nexus_wire::decode_body(&body).map_err(invalid)
}

/// 写一个回应（装进信封，M7.1）。
pub async fn write_response<W: AsyncWrite + Unpin>(w: &mut W, response: &nexus_wire::Response) -> io::Result<()> {
    write_msg(w, &nexus_wire::ResponseEnvelope::new(response)).await
}

/// 读一个回应：对方版本较新、本机不认识它的回应时，得到说明版本的错误回应。
pub async fn read_response<R: AsyncRead + Unpin>(r: &mut R) -> io::Result<nexus_wire::Response> {
    Ok(read_msg::<_, nexus_wire::ResponseEnvelope>(r).await?.open())
}

fn invalid(e: nexus_wire::FrameError) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, e)
}

/// 可以安全地放进 `select!` 的帧读取器：被取消时不会丢掉已经读到一半的帧。
pub struct FrameReader<R> {
    inner: R,
    decoder: nexus_wire::FrameDecoder,
    buf: Vec<u8>,
    eof: bool,
}

impl<R: AsyncRead + Unpin> FrameReader<R> {
    pub fn new(inner: R) -> Self {
        Self { inner, decoder: nexus_wire::FrameDecoder::default(), buf: vec![0; 64 * 1024], eof: false }
    }

    /// 下一帧。对方正常结束且没有残留数据时返回 `Ok(None)`。
    pub async fn next<T: DeserializeOwned>(&mut self) -> io::Result<Option<T>> {
        loop {
            if let Some(msg) = self.decoder.next_frame().map_err(invalid)? {
                return Ok(Some(msg));
            }
            if self.eof {
                return Ok(None);
            }
            let n = self.inner.read(&mut self.buf).await?;
            if n == 0 {
                self.eof = true;
            } else {
                self.decoder.push(&self.buf[..n]);
            }
        }
    }

    /// 读到对方的结束标记为止，最多等两秒。
    pub async fn drain(&mut self) {
        let _ = tokio::time::timeout(std::time::Duration::from_secs(2), async {
            while !self.eof {
                match self.inner.read(&mut self.buf).await {
                    Ok(0) | Err(_) => self.eof = true,
                    Ok(_) => {}
                }
            }
        })
        .await;
    }
}
