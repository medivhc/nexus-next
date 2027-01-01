//! 真实 OS L3 TUN 网卡（`tun-rs`）与无特权虚拟 L3 通道抽象（R405）。
//!
//! - 在 Linux / macOS / Windows 上通过 `tun_rs::DeviceBuilder` 打开真实 L3 TUN 设备，
//!   自动配置节点的确定性虚拟 IPv4（`100.64.0.0/10`）与安全 MTU（`1380`，为 Noise 24B+16B 与 RS-FEC 留出裕度）；
//! - 在无特权容器/单测中支持 `VirtualChannel` 注入原始 IPv4/IPv6 包，共享同一条 `MeshDaemon` 转发热路径。

use std::io;
#[cfg(not(target_os = "android"))]
use std::net::Ipv4Addr;
use std::sync::Arc;

use nexus_mesh_core::ipam::VirtualIpv4;
use tokio::sync::{mpsc, Mutex};

/// L3 虚拟网卡安全 MTU（避免外层 UDP/Noise/FEC 触发 IP 分片）。
pub const DEFAULT_MESH_MTU: u16 = 1380;

/// 统一的 L3 数据面读写接口（真实 OS TUN 或内存虚拟通道）。
pub enum L3TunInterface {
    RealTun {
        name: String,
        dev: Arc<tun_rs::AsyncDevice>,
    },
    Virtual {
        tx_to_app: mpsc::Sender<Vec<u8>>,
        rx_from_app: Mutex<mpsc::Receiver<Vec<u8>>>,
    },
    /// 纯路由中转节点（`--no-tun`）：不打开本机虚拟网卡，仅承担 OSPF 多跳与中继转发。
    NoTun,
}

impl L3TunInterface {
    /// Android 的 TUN 文件描述符由 `VpnService` 提供，`tun-rs` 的 `DeviceBuilder` 在该目标不可用。
    #[cfg(target_os = "android")]
    pub fn open_real(_name: &str, _ipv4: VirtualIpv4, _prefix: u8, _mtu: u16) -> io::Result<Self> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "real TUN via tun-rs is not available on Android; use VpnService",
        ))
    }

    /// 打开真实操作系统 L3 TUN 网卡并配置虚拟 IPv4（`100.64.0.0/10`）。
    #[cfg(not(target_os = "android"))]
    pub fn open_real(name: &str, ipv4: VirtualIpv4, prefix: u8, mtu: u16) -> io::Result<Self> {
        let mut builder = tun_rs::DeviceBuilder::new();
        #[cfg(target_os = "macos")]
        {
            if name.starts_with("utun") {
                builder = builder.name(name);
            }
        }
        #[cfg(not(target_os = "macos"))]
        {
            if !name.is_empty() {
                builder = builder.name(name);
            }
        }
        let addr = Ipv4Addr::from(ipv4.0);
        builder = builder.ipv4(addr, prefix, None).mtu(mtu);
        let dev = builder.build_async()?;
        let actual = dev.name().unwrap_or_else(|_| name.to_string());
        Ok(Self::RealTun {
            name: actual,
            dev: Arc::new(dev),
        })
    }

    /// 创建一对用于无特权测试的虚拟 L3 网卡句柄：返回 `(daemon_side, app_tx, app_rx)`。
    pub fn open_virtual(capacity: usize) -> (Self, mpsc::Sender<Vec<u8>>, mpsc::Receiver<Vec<u8>>) {
        let (tx_from_app, rx_from_app) = mpsc::channel(capacity);
        let (tx_to_app, rx_to_app) = mpsc::channel(capacity);
        (
            Self::Virtual {
                tx_to_app,
                rx_from_app: Mutex::new(rx_from_app),
            },
            tx_from_app,
            rx_to_app,
        )
    }

    pub fn name(&self) -> &str {
        match self {
            Self::RealTun { name, .. } => name,
            Self::Virtual { .. } => "virtual-l3",
            Self::NoTun => "none",
        }
    }

    /// 从本地网卡读取一个原始 IPv4/IPv6 包。
    pub async fn read_packet(&self) -> io::Result<Option<Vec<u8>>> {
        match self {
            Self::RealTun { dev, .. } => {
                let mut buf = vec![0u8; 2048];
                let n = dev.recv(&mut buf).await?;
                buf.truncate(n);
                Ok(Some(buf))
            }
            Self::Virtual { rx_from_app, .. } => Ok(rx_from_app.lock().await.recv().await),
            Self::NoTun => {
                std::future::pending::<()>().await;
                Ok(None)
            }
        }
    }

    /// 将解码后的原始 IPv4/IPv6 包写回本地网卡。
    pub async fn write_packet(&self, pkt: &[u8]) -> io::Result<()> {
        match self {
            Self::RealTun { dev, .. } => {
                let _ = dev.send(pkt).await?;
                Ok(())
            }
            Self::Virtual { tx_to_app, .. } => tx_to_app
                .send(pkt.to_vec())
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "virtual tun closed")),
            Self::NoTun => Ok(()),
        }
    }
}
