//! 网页里看远程桌面（M11.6，R78）：登录的页面本身就是一个 Nexus 节点，直接经 Nexus 接到设备上发布的 VNC 服务，
//! 在这里说 RFB（`nexus_net_core::rfb`），页面只负责把画面事件画到画布上、把键盘鼠标交过来。
//! 不经过 WebSocket，也不需要 websockify：授权、审计和撤销和别的服务连接一样由设备判定（`svc.connect`）。
//! 功能点见 docs/feature-points/M11.6.md。

use crate::node::WebNode;
use crate::terminal::Notice;
use n0_future::time::{sleep_until, timeout, Duration, Instant};
use nexus_fabric::Transport;
use nexus_net_core::rfb::{self, RfbClient, RfbError, RfbEvent};
use nexus_wire::{ErrorCode, WireError};
use std::future::Future;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// 多久确认一次连接还活着：请求画面左上角一个点（非增量，服务端必须回应）。
const KEEPALIVE: Duration = Duration::from_secs(5);
/// 这么久没收到服务端的任何东西，就认为连接已死。
const PEER_SILENT: Duration = Duration::from_secs(15);
/// 重连的间隔从 1 秒开始逐次加倍，最长这么久。
const MAX_BACKOFF: Duration = Duration::from_secs(5);

/// 页面一侧：显示画面、收集输入。
pub trait DesktopUi {
    /// 画面事件（不含要发出的字节）。
    fn frame(&mut self, ev: RfbEvent);
    fn notice(&mut self, notice: Notice);
    /// 等待下一个输入事件。必须可以安全地取消（放进 `select!`）。
    fn event(&mut self) -> impl Future<Output = DesktopInput>;
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DesktopInput {
    /// X11 键码（见 `web/app.js` 的换算），按下或松开。
    Key { keysym: u32, down: bool },
    /// 鼠标位置（画面坐标）和按下的键（第 0 位左键，1 中键，2 右键，3、4 滚轮）。
    Pointer { buttons: u8, x: u16, y: u16 },
    /// 页面的剪贴板文字。
    CutText(String),
    Leave,
}

/// 服务说明里的协议是网页能看的远程桌面。
pub fn is_web_desktop(proto: &str) -> bool {
    proto == "vnc"
}

fn rfb_error(label: &str, e: RfbError) -> WireError {
    let code = match e {
        RfbError::NeedPassword => ErrorCode::InvalidInput,
        RfbError::AuthFailed(_) => ErrorCode::Denied,
        RfbError::Unsupported(_) | RfbError::Protocol(_) => ErrorCode::InvalidState,
    };
    WireError::new(code, format!("{label}：{e}"))
}

enum Pumped {
    Left,
    Lost,
}

impl<T: Transport> WebNode<T> {
    /// 打开设备上的 VNC 远程桌面并运行，直到用户离开。
    ///
    /// 连接中断时自动重连（画面重新完整发一次）；设备拒绝（授权、通行密钥被撤销）或远程桌面拒绝认证时结束并返回原因。
    /// 第一次就连不上时直接返回错误。
    pub async fn run_desktop(&self, device: &str, service: &str, password: Option<&str>, ui: &mut impl DesktopUi) -> Result<(), WireError> {
        if let Some(p) = self.svc_proto(device, service).await.filter(|p| !is_web_desktop(p)) {
            let hint = if p == "rdp" { "网页里只能看 VNC；RDP 用 nexus desktop open" } else { "它不是远程桌面" };
            return Err(WireError::new(ErrorCode::InvalidInput, format!("{device}/{service} 的协议是 {p}：{hint}")));
        }
        let label = format!("{device}/{service}");
        run_rfb(|| self.svc_stream(device, service), &label, password, ui).await
    }
}

/// 在 `open` 打开的字节流上运行 VNC 查看器，直到用户离开（登录后的设备服务与临时分享共用，R78、R160）。
/// `open` 成功时返回保持连接存活的句柄和字节流；中断后再次调用它重连。
pub(crate) async fn run_rfb<C, S, F, Fut>(mut open: F, label: &str, password: Option<&str>, ui: &mut impl DesktopUi) -> Result<(), WireError>
where
    S: AsyncRead + AsyncWrite + Unpin,
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<(C, S), WireError>>,
{
    {
        let mut connected_once = false;
        let mut outage = false;
        let mut backoff = Duration::from_secs(1);
        loop {
            match open().await {
                Ok((_conn, mut stream)) => {
                    let mut client = RfbClient::new(password.map(str::to_string));
                    match pump(&mut stream, &mut client, ui, &mut outage).await {
                        Ok(Pumped::Left) => return Ok(()),
                        Ok(Pumped::Lost) if client.ready() => {
                            connected_once = true;
                            backoff = Duration::from_secs(1);
                        }
                        // 握手没完成就断了：第一次就是错误，之后按中断重试。
                        Ok(Pumped::Lost) if !connected_once => {
                            return Err(WireError::new(ErrorCode::Unreachable, format!("{label} 的远程桌面没有回应")));
                        }
                        Ok(Pumped::Lost) => {}
                        Err(e) => return Err(rfb_error(label, e)),
                    }
                }
                // 被设备拒绝（例如分享已撤销、过期）时结束，不再重连。
                Err(e) if e.code == ErrorCode::Unreachable && connected_once => {}
                Err(e) => return Err(e),
            }
            if !outage {
                outage = true;
                ui.notice(Notice::Reconnecting);
            }
            let until = Instant::now() + backoff;
            backoff = (backoff * 2).min(MAX_BACKOFF);
            loop {
                tokio::select! {
                    _ = sleep_until(until) => break,
                    ev = ui.event() => if ev == DesktopInput::Leave { return Ok(()) },
                }
            }
        }
    }
}

async fn send<S: AsyncWrite + Unpin>(stream: &mut S, bytes: &[u8]) -> bool {
    matches!(timeout(PEER_SILENT, stream.write_all(bytes)).await, Ok(Ok(())))
}

async fn pump<S>(stream: &mut S, client: &mut RfbClient, ui: &mut impl DesktopUi, outage: &mut bool) -> Result<Pumped, RfbError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut buf = vec![0u8; 256 * 1024];
    let mut last_heard = Instant::now();
    let mut beat = Instant::now() + KEEPALIVE;
    loop {
        tokio::select! {
            biased;
            n = stream.read(&mut buf) => {
                let n = match n {
                    Ok(0) | Err(_) => return Ok(Pumped::Lost),
                    Ok(n) => n,
                };
                last_heard = Instant::now();
                for ev in client.feed(&buf[..n])? {
                    match ev {
                        RfbEvent::Send(bytes) => {
                            if !send(stream, &bytes).await {
                                return Ok(Pumped::Lost);
                            }
                        }
                        other => {
                            if matches!(other, RfbEvent::Ready { .. }) && *outage {
                                *outage = false;
                                ui.notice(Notice::Reconnected);
                            }
                            ui.frame(other);
                        }
                    }
                }
            }
            _ = sleep_until(last_heard + PEER_SILENT) => return Ok(Pumped::Lost),
            _ = sleep_until(beat) => {
                beat = Instant::now() + KEEPALIVE;
                if client.ready() && !send(stream, &rfb::update_request(false, 0, 0, 1, 1)).await {
                    return Ok(Pumped::Lost);
                }
            }
            ev = ui.event() => {
                let (width, height) = client.size();
                let bytes = match ev {
                    DesktopInput::Leave => {
                        let _ = timeout(Duration::from_secs(1), stream.shutdown()).await;
                        return Ok(Pumped::Left);
                    }
                    // 握手完成以前的输入没有意义，丢掉。
                    _ if !client.ready() => continue,
                    DesktopInput::Key { keysym, down } => rfb::key_event(down, keysym),
                    DesktopInput::Pointer { buttons, x, y } => rfb::pointer_event(buttons, x.min(width.saturating_sub(1)), y.min(height.saturating_sub(1))),
                    DesktopInput::CutText(text) => rfb::client_cut_text(&text),
                };
                if !send(stream, &bytes).await {
                    return Ok(Pumped::Lost);
                }
            }
        }
    }
}
