//! 登录之后的网页节点：带着网页会话凭证直接访问各设备。

use crate::{call, call_with_path, unreachable};
use n0_future::time::{timeout, Duration};
use nexus_core_proto::authz::{Principal, SignedWebSession};
use nexus_core_proto::webauthn::WebAuthnAssertion;
use nexus_core_proto::{NodeId, NodeInfo, PathKind, Timestamp};
use nexus_fabric::{read_response, write_msg, Connection, FrameReader, Proto, Transport};
use nexus_wire::{
    ErrorCode, Input, Request, RequestHeader, Response, ServiceHealth, ServiceInfo, SessionFrame, SessionInfo, Size, WebDevice, WireError,
};
use tokio::io::{ReadHalf, WriteHalf};

const DIAGNOSTIC_TIMEOUT: Duration = Duration::from_secs(5);

/// 浏览器这次要签名的挑战。
pub fn challenge<T: Transport>(transport: &T, issued_at: Timestamp) -> [u8; 32] {
    nexus_core_proto::webauthn::login_challenge(issued_at, transport.node_id())
}

pub struct WebNode<T> {
    transport: T,
    session: SignedWebSession,
    devices: Vec<WebDevice>,
    /// 工作区的对象（提交、目录、文件清单）：按哈希寻址，取过的不用再取（M8.1）。
    drive_cache: std::cell::RefCell<std::collections::HashMap<nexus_drive_core::Hash, Vec<u8>>>,
    /// 服务的协议，按（设备，服务）（M8.2）。
    svc_protos: std::cell::RefCell<std::collections::HashMap<(String, String), String>>,
}

impl<T: Transport> WebNode<T> {
    /// 向入口设备登录。调用前应当已经给 `transport` 加上入口设备的地址提示。
    pub async fn login(transport: T, entry: NodeId, issued_at: Timestamp, assertion: WebAuthnAssertion) -> Result<Self, WireError> {
        let body = Request::WebLogin { issued_at, assertion };
        match call(&transport, entry, Proto::Web, Principal::Device, body).await? {
            Response::WebLoggedIn { session, devices } => {
                for d in &devices {
                    transport.add_hint(d.node_id, &d.hint);
                }
                Ok(Self { transport, session, devices, drive_cache: Default::default(), svc_protos: Default::default() })
            }
            Response::Error(e) => Err(e),
            other => Err(WireError::new(ErrorCode::Internal, format!("入口设备的回应无法理解：{other:?}"))),
        }
    }

    pub(crate) fn principal(&self) -> Principal {
        Principal::Web { session: self.session.clone() }
    }

    pub(crate) fn transport(&self) -> &T {
        &self.transport
    }

    pub(crate) fn svc_protos(&self) -> &std::cell::RefCell<std::collections::HashMap<(String, String), String>> {
        &self.svc_protos
    }

    pub(crate) fn drive_cache(&self) -> &std::cell::RefCell<std::collections::HashMap<nexus_drive_core::Hash, Vec<u8>>> {
        &self.drive_cache
    }

    pub(crate) fn device(&self, name: &str) -> Result<NodeId, WireError> {
        self.devices
            .iter()
            .find(|d| d.name == name)
            .map(|d| d.node_id)
            .ok_or_else(|| WireError::new(ErrorCode::UnknownNode, format!("不认识设备 {name}")))
    }

    /// 同 [`Self::rpc`]，另带回应方的协议次版本；对方拒绝时也原样交回（不转成 `Err`）。
    pub(crate) async fn rpc_minor(&self, device: &str, body: Request) -> Result<(Response, u16), WireError> {
        let to = self.device(device)?;
        crate::call_minor(&self.transport, to, Proto::Rpc, self.principal(), body).await
    }

    pub(crate) async fn rpc(&self, device: &str, body: Request) -> Result<Response, WireError> {
        let to = self.device(device)?;
        match call(&self.transport, to, Proto::Rpc, self.principal(), body).await? {
            Response::Error(e) => Err(e),
            r => Ok(r),
        }
    }

    /// 网页节点自身的临时标识（M8.3）。
    pub fn node_id(&self) -> NodeId {
        self.transport.node_id()
    }

    /// 网页节点自身的地址提示（M8.3）。
    pub fn hint(&self) -> String {
        self.transport.local_hint()
    }

    /// 设备上取用这个网页节点硬件能力的命令（M8.3），页面原样显示给用户复制：
    /// `None` 列出开放了哪几项，`Some(kind)` 采集一项。
    pub fn hardware_command(&self, kind: Option<nexus_wire::HardwareKind>) -> String {
        let (id, hint) = (self.node_id(), self.hint());
        match kind {
            None => format!("nexus hw ls {id} --hint {hint}"),
            Some(k) => format!("nexus hw capture {id} {} --hint {hint}", k.as_str()),
        }
    }

    /// 通行密钥在网络里的名字。
    pub fn label(&self) -> &str {
        &self.session.session.label
    }

    /// 这次登录的有效期截止时间。
    pub fn expires_at(&self) -> Timestamp {
        self.session.session.not_after
    }

    /// 能看到的设备。
    pub fn devices(&self) -> &[WebDevice] {
        &self.devices
    }

    pub async fn status(&self, device: &str) -> Result<NodeInfo, WireError> {
        match self.rpc(device, Request::NodeInfo).await? {
            Response::NodeInfo(info) => Ok(info),
            other => Err(WireError::new(ErrorCode::Internal, format!("回应无法理解：{other:?}"))),
        }
    }

    /// 观察网页节点到设备的授权连接。返回本次连接的路径类型，不代表设备的原生链路。
    pub async fn diagnostic_path(&self, device: &str) -> Result<Option<PathKind>, WireError> {
        let to = self.device(device)?;
        let (reply, path) = timeout(
            DIAGNOSTIC_TIMEOUT,
            call_with_path(&self.transport, to, Proto::Rpc, self.principal(), Request::NodeInfo),
        )
        .await
        .map_err(|_| WireError::new(ErrorCode::Unreachable, "设备状态查询超时"))??;
        match reply {
            Response::NodeInfo(info) if info.node_id == to => Ok(path),
            Response::Error(e) => Err(e),
            _ => Err(WireError::new(ErrorCode::Internal, "设备状态回应无法验证")),
        }
    }

    /// 列出设备授权给当前网页登录的服务，并给详情查询设截止时间。
    pub async fn diagnostic_services(&self, device: &str) -> Result<Vec<ServiceInfo>, WireError> {
        timeout(DIAGNOSTIC_TIMEOUT, self.services(device))
            .await
            .map_err(|_| WireError::new(ErrorCode::Unreachable, "服务列表查询超时"))?
    }

    /// 读取发布节点已有的授权服务观测。浏览器不会触发探测，也不指定探测路径。
    pub async fn service_health(&self, device: &str, service: &str) -> Result<ServiceHealth, WireError> {
        let req = Request::SvcHealth { name: service.to_string(), probe: false };
        match timeout(DIAGNOSTIC_TIMEOUT, self.rpc(device, req))
            .await
            .map_err(|_| WireError::new(ErrorCode::Unreachable, "服务健康查询超时"))??
        {
            Response::ServiceHealth(report) if report.device == device && report.service == service && report.source == device => Ok(report),
            _ => Err(WireError::new(ErrorCode::Internal, "服务健康回应无法验证")),
        }
    }

    pub async fn session_list(&self, device: &str) -> Result<Vec<SessionInfo>, WireError> {
        match self.rpc(device, Request::SessionList).await? {
            Response::Sessions(list) => Ok(list),
            other => Err(WireError::new(ErrorCode::Internal, format!("回应无法理解：{other:?}"))),
        }
    }

    /// 结束一台设备上的终端会话（R171 收件箱的“结束”）。由目标设备按 `term.session.kill` 判定并记审计。
    pub async fn session_kill(&self, device: &str, session: &str) -> Result<(), WireError> {
        match self.rpc(device, Request::SessionKill { name: session.to_string() }).await? {
            Response::Ok => Ok(()),
            other => Err(WireError::new(ErrorCode::Internal, format!("回应无法理解：{other:?}"))),
        }
    }

    /// 连上（必要时创建）一台设备上的终端会话。
    pub async fn attach(&self, device: &str, session: &str, size: Size) -> Result<WebTerminal<<T::Conn as Connection>::Stream>, WireError> {
        self.attach_with(device, session, size, true).await
    }

    /// 连上一台设备上的终端会话；`create` 为假时会话不存在就失败（只读查看不新建，R171）。
    pub async fn attach_with(
        &self,
        device: &str,
        session: &str,
        size: Size,
        create: bool,
    ) -> Result<WebTerminal<<T::Conn as Connection>::Stream>, WireError> {
        let to = self.device(device)?;
        let conn = self.transport.connect(to, Proto::Rpc).await.map_err(unreachable)?;
        let mut stream = conn.open_bi().await.map_err(unreachable)?;
        let header = RequestHeader::new(0, self.principal(), &Request::SessionAttach { name: session.to_string(), create, size });
        write_msg(&mut stream, &header).await.map_err(unreachable)?;
        match read_response(&mut stream).await.map_err(unreachable)? {
            Response::Ok => {
                let (rd, writer) = tokio::io::split(stream);
                Ok(WebTerminal { reader: FrameReader::new(rd), writer })
            }
            Response::Error(e) => Err(e),
            other => Err(WireError::new(ErrorCode::Internal, format!("回应无法理解：{other:?}"))),
        }
    }
}

/// 一个连着的终端会话。调用方负责：处理完输出后发送确认，每 5 秒发送一次心跳（`Input::Ping`）。
pub struct WebTerminal<S> {
    reader: FrameReader<ReadHalf<S>>,
    writer: WriteHalf<S>,
}

impl<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin> WebTerminal<S> {
    /// 会话发来的下一帧；连接断开时为 `None`。可以安全地放进 `select!`。
    pub async fn next(&mut self) -> Option<SessionFrame> {
        self.reader.next::<SessionFrame>().await.ok().flatten()
    }

    pub async fn send(&mut self, input: Input) -> Result<(), WireError> {
        write_msg(&mut self.writer, &input).await.map_err(unreachable)
    }

    /// 有序关闭发送方向：已经发出的消息都会送到。
    pub async fn close(&mut self) {
        use tokio::io::AsyncWriteExt;
        let _ = self.writer.shutdown().await;
    }
}
