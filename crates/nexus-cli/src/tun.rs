//! 完整节点的虚拟网卡（M3.4）：在网卡上运行用户态协议栈，TCP 连接、UDP 数据报（M11.5）和发给名字服务的查询交给节点。
//! 网卡的地址只覆盖完整节点的网段：只有发往本机临时地址（以及名字服务）的包会进来。

use nexus_net_core::fakeip::FakePool;
use nexus_runtime::TunInbound;
pub use nexus_runtime::TunRouting;
use nexus_wire::flow::FlowProtocol;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::{mpsc, oneshot, OwnedSemaphorePermit, Semaphore};

/// 建网卡、启动协议栈。网卡在常驻程序退出时随之消失。
#[cfg(target_os = "android")]
pub fn start(_: &str, _: &FakePool, _: mpsc::UnboundedSender<TunInbound>) -> io::Result<(String, ResolverGuard)> {
    Err(io::Error::other("Android 上由 Nexus 应用的 VPN 建网卡，不用 --tun"))
}

/// 建网卡、启动协议栈，让系统把 `.internal` 交给名字服务。返回网卡实际的名字（macOS 上可能由系统分配），
/// 和名字解析配置的守卫：常驻程序正常退出时撤掉配置。网卡在常驻程序退出时随之消失。
#[cfg(not(target_os = "android"))]
pub fn start(name: &str, pool: &FakePool, entry: mpsc::UnboundedSender<TunInbound>) -> io::Result<(String, ResolverGuard)> {
    let (_, prefix) = pool.network();
    let mut builder = tun_rs::DeviceBuilder::new();
    if let Some(n) = device_name(name) {
        builder = builder.name(n);
    }
    builder = builder.ipv4(pool.gateway(), prefix, None).mtu(1500);
    #[cfg(windows)]
    {
        builder = builder.wintun_file(wintun_path()?).description("Nexus");
    }
    let dev = builder.build_async()?;
    let actual = dev.name().unwrap_or_else(|_| name.to_string());
    run_stack(dev, pool, entry, None, None)?;
    let guard = configure_resolver(&actual, pool);
    Ok((actual, guard))
}

/// 给网卡的名字。macOS 的 utun 只能叫 `utunN`：给的不是这样时不指定，由系统分配（M11.3）。
#[cfg(not(target_os = "android"))]
fn device_name(name: &str) -> Option<&str> {
    if cfg!(target_os = "macos") && !name.starts_with("utun") {
        return None;
    }
    Some(name)
}

/// Windows：Wintun 的驱动库和 nexus.exe 放在同一目录（发布包里有，M11.3）。
#[cfg(windows)]
fn wintun_path() -> io::Result<String> {
    let exe = std::env::current_exe()?;
    let dll = exe.with_file_name("wintun.dll");
    if !dll.exists() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("找不到 {}：它要和 nexus.exe 放在同一目录（Windows 的发布包里有）", dll.display()),
        ));
    }
    Ok(dll.display().to_string())
}

/// 在别人建好的网卡上启动协议栈（Android：VpnService 建网卡、配地址和路由）。
pub type AppRouter = Arc<dyn Fn(u8, SocketAddr, SocketAddr) -> Option<TunRouting> + Send + Sync>;
/// TUN activity is sampled at most once every two seconds.
pub type TrafficObserver = Box<dyn Fn() + Send>;

// A flow flood must not enqueue an unbounded number of blocking JNI calls.
const MAX_APP_CLASSIFICATIONS: usize = 32;
fn try_attribution_slot(slots: &Arc<Semaphore>) -> Result<OwnedSemaphorePermit, &'static str> {
    slots.clone().try_acquire_owned().map_err(|_| "app_attribution_busy")
}

pub fn run_stack(
    dev: tun_rs::AsyncDevice,
    pool: &FakePool,
    entry: mpsc::UnboundedSender<TunInbound>,
    router: Option<AppRouter>,
    on_traffic: Option<TrafficObserver>,
) -> io::Result<()> {
    spawn_stack(dev, pool, entry, router, on_traffic)?;
    Ok(())
}

pub(crate) fn spawn_stack(
    dev: tun_rs::AsyncDevice,
    pool: &FakePool,
    entry: mpsc::UnboundedSender<TunInbound>,
    router: Option<AppRouter>,
    on_traffic: Option<TrafficObserver>,
) -> io::Result<tokio::task::JoinHandle<()>> {
    let mut config = ipstack::IpStackConfig::default();
    config.mtu(1500).map_err(io::Error::other)?;
    config.udp_timeout(Duration::from_secs(30));
    let (device, mut failed) = PacketPipe::new(dev, on_traffic);
    let mut stack = ipstack::IpStack::new(config, device);
    let dns = std::net::IpAddr::V4(pool.dns());
    let full_capture = router.is_some();
    let is_dns = move |dst: SocketAddr| dst.port() == 53 && (full_capture || dst.ip() == dns);
    let attribution_slots = Arc::new(Semaphore::new(MAX_APP_CLASSIFICATIONS));
    Ok(tokio::spawn(async move {
        loop {
            let next = tokio::select! {
                biased;
                _ = entry.closed() => return,
                _ = failed.recv() => {
                    eprintln!("nexus daemon: 虚拟网卡的收发已停止");
                    return;
                }
                next = stack.accept() => next,
            };
            match next {
                Ok(ipstack::IpStackStream::Tcp(tcp)) if is_dns(tcp.peer_addr()) => {
                    tokio::spawn(serve_tcp_dns(TunTcp::new(tcp), entry.clone(), full_capture));
                }
                Ok(ipstack::IpStackStream::Tcp(tcp)) => {
                    let dst = tcp.peer_addr();
                    let Some(router) = router.clone() else {
                        if entry.send(TunInbound::Tcp { stream: Box::new(TunTcp::new(tcp)), dst, routing: TunRouting::FakeIp }).is_err() {
                            return;
                        }
                        continue;
                    };
                    // Never queue for a permit: an overloaded attribution path
                    // rejects the new flow instead of consuming unbounded JNI work.
                    let permit = match try_attribution_slot(&attribution_slots) {
                        Ok(permit) => permit,
                        Err(reason) => {
                            if entry.send(TunInbound::Denied { dst, protocol: FlowProtocol::Tcp, reason }).is_err() {
                                return;
                            }
                            continue;
                        }
                    };
                    let entry = entry.clone();
                    tokio::spawn(async move {
                        if entry.is_closed() {
                            return;
                        }
                        let inbound = match classify_flow(router, 6, tcp.local_addr(), dst, permit, &entry).await {
                            Ok(routing) => TunInbound::Tcp {
                                stream: Box::new(TunTcp::new(tcp)),
                                dst,
                                routing,
                            },
                            Err(reason) => TunInbound::Denied { dst, protocol: FlowProtocol::Tcp, reason },
                        };
                        let _ = entry.send(inbound);
                    });
                }
                Ok(ipstack::IpStackStream::Udp(udp)) if is_dns(udp.peer_addr()) => {
                    tokio::spawn(serve_udp_dns(udp, entry.clone(), full_capture));
                }
                // 其余的 UDP：交给节点按目标转发到已发布服务或出口。
                Ok(ipstack::IpStackStream::Udp(udp)) => {
                    let dst = udp.peer_addr();
                    let Some(router) = router.clone() else {
                        if entry.send(TunInbound::Udp { stream: Box::new(udp), dst, routing: TunRouting::FakeIp }).is_err() {
                            return;
                        }
                        continue;
                    };
                    let permit = match try_attribution_slot(&attribution_slots) {
                        Ok(permit) => permit,
                        Err(reason) => {
                            if entry.send(TunInbound::Denied { dst, protocol: FlowProtocol::Udp, reason }).is_err() {
                                return;
                            }
                            continue;
                        }
                    };
                    let entry = entry.clone();
                    tokio::spawn(async move {
                        if entry.is_closed() {
                            return;
                        }
                        let inbound = match classify_flow(router, 17, udp.local_addr(), dst, permit, &entry).await {
                            Ok(routing) => TunInbound::Udp {
                                stream: Box::new(udp),
                                dst,
                                routing,
                            },
                            Err(reason) => TunInbound::Denied { dst, protocol: FlowProtocol::Udp, reason },
                        };
                        let _ = entry.send(inbound);
                    });
                }
                Ok(_) => {}
                Err(e) => {
                    eprintln!("nexus daemon: 虚拟网卡的协议栈停止了：{e}");
                    return;
                }
            }
        }
    }))
}

async fn classify_flow(
    router: AppRouter,
    protocol: u8,
    src: SocketAddr,
    dst: SocketAddr,
    permit: OwnedSemaphorePermit,
    entry: &mpsc::UnboundedSender<TunInbound>,
) -> Result<TunRouting, &'static str> {
    let transport = if protocol == 6 { "TCP" } else { "UDP" };
    if dst.port() == 853 {
        eprintln!("nexus daemon: {transport} {dst}：按应用接管时使用 VPN 的受控 DNS");
        return Err("controlled_dns_required");
    }
    let callback_entry = entry.clone();
    let routing = tokio::task::spawn_blocking(move || {
        // Hold admission until the actual blocking callback exits, even if
        // the async task awaiting it is cancelled.
        let _permit = permit;
        if callback_entry.is_closed() {
            return None;
        }
        router(protocol, src, dst)
    })
        .await
        .ok()
        .flatten();
    if routing.is_none() && !entry.is_closed() {
        eprintln!("nexus daemon: {transport} {dst}：无法确认应用归属或共享 UID 的策略冲突");
    }
    routing.ok_or("unattributed_application")
}

async fn dns_reply(
    entry: &mpsc::UnboundedSender<TunInbound>,
    query: Vec<u8>,
    full_capture: bool,
) -> Option<Vec<u8>> {
    let (reply, answer) = oneshot::channel();
    entry
        .send(TunInbound::Dns {
            query,
            full_capture,
            reply,
        })
        .ok()?;
    answer.await.ok()
}

/// 一个查询方（源端口）发来的查询：每个数据报是一个查询，逐个交给节点回答。
async fn serve_udp_dns(
    mut udp: ipstack::IpStackUdpStream,
    entry: mpsc::UnboundedSender<TunInbound>,
    full_capture: bool,
) {
    let mut buf = vec![0u8; 1500];
    loop {
        let n = match udp.read(&mut buf).await {
            Ok(0) | Err(_) => return,
            Ok(n) => n,
        };
        let Some(a) = dns_reply(&entry, buf[..n].to_vec(), full_capture).await else {
            return;
        };
        if !a.is_empty() && udp.write_all(&a).await.is_err() {
            return;
        }
    }
}

async fn serve_tcp_dns(
    mut tcp: TunTcp,
    entry: mpsc::UnboundedSender<TunInbound>,
    full_capture: bool,
) {
    while let Ok(size) = tcp.read_u16().await {
        let mut query = vec![0; usize::from(size)];
        if tcp.read_exact(&mut query).await.is_err() {
            return;
        }
        let Some(answer) = dns_reply(&entry, query, full_capture).await else {
            return;
        };
        if answer.is_empty()
            || tcp.write_u16(answer.len() as u16).await.is_err()
            || tcp.write_all(&answer).await.is_err()
        {
            return;
        }
    }
}

/// 名字解析配置的守卫：丢弃时撤掉 `configure_resolver` 加的配置（Linux 上配置随网卡消失，不用撤）。
pub struct ResolverGuard {
    #[cfg_attr(not(any(windows, target_os = "macos")), allow(dead_code))]
    undo: Option<Box<dyn FnOnce() + Send>>,
}

impl Drop for ResolverGuard {
    fn drop(&mut self) {
        if let Some(undo) = self.undo.take() {
            undo();
        }
    }
}

/// 让系统把 .internal 交给名字服务。Linux：有 systemd-resolved 时自动配置，否则在日志里说明。
#[cfg(all(target_os = "linux", not(target_os = "android")))]
fn configure_resolver(name: &str, pool: &FakePool) -> ResolverGuard {
    let dns = pool.dns().to_string();
    let ok = std::process::Command::new("resolvectl")
        .args(["dns", name, &dns])
        .status()
        .and_then(|s| if s.success() { std::process::Command::new("resolvectl").args(["domain", name, "~internal"]).status() } else { Ok(s) })
        .map(|s| s.success())
        .unwrap_or(false);
    if ok {
        eprintln!("nexus daemon: 完整节点 {name}：.internal 的名字交给 {dns}（systemd-resolved）");
    } else {
        eprintln!(
            "nexus daemon: 完整节点 {name}：名字服务在 {dns}。系统没有 systemd-resolved，请把 .internal 的查询交给它\
             （例如 dnsmasq 的 server=/internal/{dns}）"
        );
    }
    ResolverGuard { undo: None }
}

/// macOS：`/etc/resolver/internal` 让系统把 .internal 交给名字服务（M11.3）。退出时删掉（还是我们写的那份时）。
#[cfg(target_os = "macos")]
fn configure_resolver(name: &str, pool: &FakePool) -> ResolverGuard {
    let dns = pool.dns().to_string();
    let path = std::path::Path::new("/etc/resolver/internal");
    let content = format!("# nexus：完整节点 {name}，常驻程序退出时删掉\nnameserver {dns}\n");
    let written = std::fs::create_dir_all("/etc/resolver").and_then(|_| std::fs::write(path, &content));
    match written {
        Ok(()) => {
            eprintln!("nexus daemon: 完整节点 {name}：.internal 的名字交给 {dns}（/etc/resolver/internal）");
            ResolverGuard {
                undo: Some(Box::new(move || {
                    if std::fs::read_to_string(path).ok().as_deref() == Some(content.as_str()) {
                        let _ = std::fs::remove_file(path);
                    }
                })),
            }
        }
        Err(e) => {
            eprintln!("nexus daemon: 完整节点 {name}：写不了 /etc/resolver/internal（{e}）。名字服务在 {dns}");
            ResolverGuard { undo: None }
        }
    }
}

/// Windows：名称解析策略表（NRPT）里一条注释为 `nexus` 的规则把 .internal 交给名字服务（M11.3）。
/// 先删掉上次没正常退出留下的，退出时删掉。
#[cfg(windows)]
fn configure_resolver(name: &str, pool: &FakePool) -> ResolverGuard {
    let dns = pool.dns().to_string();
    let add = format!(
        "{REMOVE_NRPT}; Add-DnsClientNrptRule -Namespace '.internal' -NameServers '{dns}' -Comment '{NRPT_COMMENT}' | Out-Null; Clear-DnsClientCache"
    );
    match powershell(&add) {
        Ok(()) => {
            eprintln!("nexus daemon: 完整节点 {name}：.internal 的名字交给 {dns}（NRPT 规则，注释 {NRPT_COMMENT}）");
            ResolverGuard {
                undo: Some(Box::new(|| {
                    let _ = powershell(REMOVE_NRPT);
                })),
            }
        }
        Err(e) => {
            eprintln!("nexus daemon: 完整节点 {name}：加不了 NRPT 规则（{e}）。名字服务在 {dns}");
            ResolverGuard { undo: None }
        }
    }
}

#[cfg(windows)]
const NRPT_COMMENT: &str = "nexus";
#[cfg(windows)]
const REMOVE_NRPT: &str = "Get-DnsClientNrptRule | Where-Object { $_.Comment -eq 'nexus' } | Remove-DnsClientNrptRule -Force";

#[cfg(windows)]
fn powershell(script: &str) -> io::Result<()> {
    let out = std::process::Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", script])
        .stdin(std::process::Stdio::null())
        .output()?;
    if out.status.success() {
        Ok(())
    } else {
        Err(io::Error::other(String::from_utf8_lossy(&out.stderr).trim().to_string()))
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows, target_os = "android")))]
fn configure_resolver(name: &str, pool: &FakePool) -> ResolverGuard {
    eprintln!("nexus daemon: 完整节点 {name}：名字服务在 {}，请把 .internal 的查询交给它", pool.dns());
    ResolverGuard { undo: None }
}

/// 协议栈上的一条 TCP 连接。关闭写方向时，协议栈要等发出的数据都被确认才发 FIN，
/// 但确认到达时不一定唤醒等待关闭的一方；这里定时再试，最多等 `SHUTDOWN_LIMIT`，之后当作已关闭。
pub(crate) struct TunTcp {
    inner: ipstack::IpStackTcpStream,
    tick: Pin<Box<tokio::time::Sleep>>,
    deadline: Option<tokio::time::Instant>,
}

const SHUTDOWN_RETRY: Duration = Duration::from_millis(20);
const SHUTDOWN_LIMIT: Duration = Duration::from_secs(5);

impl TunTcp {
    pub(crate) fn new(inner: ipstack::IpStackTcpStream) -> Self {
        Self { inner, tick: Box::pin(tokio::time::sleep(SHUTDOWN_RETRY)), deadline: None }
    }
}

impl AsyncRead for TunTcp {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for TunTcp {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if let Poll::Ready(r) = Pin::new(&mut this.inner).poll_shutdown(cx) {
            return Poll::Ready(r);
        }
        let now = tokio::time::Instant::now();
        let deadline = *this.deadline.get_or_insert(now + SHUTDOWN_LIMIT);
        if now >= deadline {
            return Poll::Ready(Ok(()));
        }
        if this.tick.as_mut().poll(cx).is_ready() {
            this.tick.as_mut().reset(now + SHUTDOWN_RETRY);
            cx.waker().wake_by_ref();
        }
        Poll::Pending
    }
}

/// 一个包一次读写的适配：协议栈每次读到的就是一个 IP 包。
struct PacketPipe {
    rx: mpsc::Receiver<Vec<u8>>,
    tx: mpsc::UnboundedSender<Vec<u8>>,
    reader: tokio::task::JoinHandle<()>,
    writer: tokio::task::JoinHandle<()>,
}

impl PacketPipe {
    fn new(
        dev: tun_rs::AsyncDevice,
        on_traffic: Option<TrafficObserver>,
    ) -> (Self, mpsc::Receiver<()>) {
        let dev = Arc::new(dev);
        let (in_tx, rx) = mpsc::channel(1024);
        let (tx, mut out_rx) = mpsc::unbounded_channel::<Vec<u8>>();
        let (fail_tx, failed) = mpsc::channel(1);
        let read_failed = fail_tx.clone();
        let d = dev.clone();
        let reader = tokio::spawn(async move {
            let mut buf = vec![0u8; 65536];
            let mut last_report = None;
            while let Ok(n) = d.recv(&mut buf).await {
                if let Some(report) = &on_traffic {
                    let now = tokio::time::Instant::now();
                    if n != 0
                        && last_report
                            .is_none_or(|last| now.duration_since(last) >= Duration::from_secs(2))
                    {
                        last_report = Some(now);
                        report();
                    }
                }
                if in_tx.send(buf[..n].to_vec()).await.is_err() {
                    return;
                }
            }
            let _ = read_failed.try_send(());
        });
        let writer = tokio::spawn(async move {
            while let Some(p) = out_rx.recv().await {
                if dev.send(&p).await.is_err() {
                    let _ = fail_tx.try_send(());
                    break;
                }
            }
        });
        (Self { rx, tx, reader, writer }, failed)
    }
}

impl Drop for PacketPipe {
    fn drop(&mut self) {
        self.reader.abort();
        self.writer.abort();
    }
}

impl AsyncRead for PacketPipe {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        match self.rx.poll_recv(cx) {
            Poll::Ready(Some(p)) => {
                // 一次读一个包；缓冲区装不下（比 MTU 还大的包）就只放得下的部分，不 panic。
                let n = p.len().min(buf.remaining());
                buf.put_slice(&p[..n]);
                Poll::Ready(Ok(()))
            }
            Poll::Ready(None) => Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl AsyncWrite for PacketPipe {
    fn poll_write(self: Pin<&mut Self>, _: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let _ = self.tx.send(buf.to_vec());
        Poll::Ready(Ok(buf.len()))
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

#[cfg(test)]
mod attribution_tests {
    use super::*;

    #[test]
    fn attribution_slots_are_shared_and_fail_closed_without_waiting() {
        let slots = Arc::new(Semaphore::new(MAX_APP_CLASSIFICATIONS));
        let mut held = (0..MAX_APP_CLASSIFICATIONS).map(|_| try_attribution_slot(&slots).unwrap()).collect::<Vec<_>>();
        assert!(matches!(try_attribution_slot(&slots), Err("app_attribution_busy")));
        drop(held.pop());
        assert!(try_attribution_slot(&slots).is_ok());
    }

    #[tokio::test]
    async fn cancelled_waiter_holds_slot_until_blocking_callback_exits() {
        let slots = Arc::new(Semaphore::new(1));
        let permit = try_attribution_slot(&slots).unwrap();
        let (started_tx, started_rx) = oneshot::channel();
        let started_tx = std::sync::Mutex::new(Some(started_tx));
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let release_rx = std::sync::Mutex::new(release_rx);
        let router: AppRouter = Arc::new(move |_, _, _| {
            let _ = started_tx.lock().unwrap().take().unwrap().send(());
            let _ = release_rx.lock().unwrap().recv();
            None
        });
        let (entry, _receiver) = mpsc::unbounded_channel();
        let src = "198.18.0.1:1234".parse().unwrap();
        let dst = "192.0.2.1:443".parse().unwrap();
        let task = tokio::spawn(async move { classify_flow(router, 6, src, dst, permit, &entry).await });
        started_rx.await.unwrap();
        task.abort();
        assert!(matches!(task.await, Err(e) if e.is_cancelled()));
        // Dropping the async waiter must NOT make another JNI slot available.
        assert!(matches!(try_attribution_slot(&slots), Err("app_attribution_busy")));
        release_tx.send(()).unwrap();
        let _released = tokio::time::timeout(Duration::from_secs(2), slots.clone().acquire_owned()).await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn attribution_normal_and_closed_entry_release_slot() {
        let slots = Arc::new(Semaphore::new(1));
        let src = "198.18.0.1:1234".parse().unwrap();
        let dst = "192.0.2.1:443".parse().unwrap();
        let (entry, receiver) = mpsc::unbounded_channel();
        let router: AppRouter = Arc::new(|_, _, _| Some(TunRouting::FakeIp));
        assert!(matches!(classify_flow(router, 6, src, dst, try_attribution_slot(&slots).unwrap(), &entry).await, Ok(TunRouting::FakeIp)));
        assert_eq!(slots.available_permits(), 1);
        drop(receiver);
        let never: AppRouter = Arc::new(|_, _, _| panic!("closed entry must not call JNI"));
        assert!(matches!(classify_flow(never, 17, src, dst, try_attribution_slot(&slots).unwrap(), &entry).await, Err("unattributed_application")));
        assert_eq!(slots.available_permits(), 1);
    }
}
