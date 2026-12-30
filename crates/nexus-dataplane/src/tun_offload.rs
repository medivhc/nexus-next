//! Linux TUN `IFF_VNET_HDR` 卸载封装（R412 / F412-1，纯安全 Rust `#![forbid(unsafe_code)]`）。
//!
//! - Linux 平台基于已锁定 `tun-rs`（`.offload(true)` + `recv_multiple` / `send_multiple` + `GROTable`），
//!   预分配 64 KiB 聚合槽位，保证稳态收发 **0 heap allocs/pkt**；
//! - 如实上报 [`TunOffloadCaps`]（`vnet_hdr_enabled` / `tcp_gso` / `udp_gso`），
//!   内核不支持卸载且 `fallback_without_offload = true` 时干净回退为普通 `IFF_NO_PI` TUN 并如实上报 `false`；
//! - 非 Linux 平台（macOS / Windows / Android）提供安全的编译期占位实现，返回 `ErrorKind::Unsupported`。

use std::io;
use std::net::Ipv4Addr;

/// Linux `virtio_net_hdr` 头部长度（12 字节）。
pub const TUN_VIRTIO_HDR_LEN: usize = 12;

/// TUN 设备实际生效的内核卸载能力（如实反映内核与设备状态，绝不伪造）。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TunOffloadCaps {
    /// 是否实际启用了 `IFF_VNET_HDR`（virtio_net_hdr 批量 offload）。
    pub vnet_hdr_enabled: bool,
    /// 内核是否启用了 TCP GSO/TSO（`TUN_F_CSUM | TUN_F_TSO4 | TUN_F_TSO6`）。
    pub tcp_gso: bool,
    /// 内核是否启用了 UDP GSO/USO（`TUN_F_USO4 | TUN_F_USO6`，Linux >= 6.2）。
    pub udp_gso: bool,
}

/// [`TunOffloadDevice`] 创建配置。
#[derive(Debug, Clone)]
pub struct TunOffloadConfig {
    pub name: Option<String>,
    pub ipv4: Ipv4Addr,
    pub prefix: u8,
    pub mtu: u16,
    /// 请求启用 `IFF_VNET_HDR` + `TUNSETOFFLOAD`（默认 `true`）。
    pub enable_offload: bool,
    /// 若内核不支持 `IFF_VNET_HDR`（非权限错误），是否干净回退为普通 TUN 并如实上报 `vnet_hdr_enabled = false`。
    pub fallback_without_offload: bool,
    /// `recv_multiple` / `send_multiple` 批处理槽位数（默认 `32`，夹紧至 `1..=128`）。
    pub batch_size: usize,
}

impl TunOffloadConfig {
    pub fn default_with_ipv4(ipv4: Ipv4Addr, prefix: u8, mtu: u16) -> Self {
        Self {
            name: None,
            ipv4,
            prefix,
            mtu,
            enable_offload: true,
            fallback_without_offload: true,
            batch_size: 32,
        }
    }
}

#[cfg(target_os = "linux")]
mod platform {
    use super::*;

    const MAX_GRO_PACKET_BYTES: usize = 65_536;

    fn is_offload_unsupported(err: &io::Error) -> bool {
        if err.kind() == io::ErrorKind::Unsupported {
            return true;
        }
        matches!(
            err.raw_os_error(),
            Some(code) if code == nix::errno::Errno::EINVAL as i32
                || code == nix::errno::Errno::ENOTTY as i32
                || code == nix::errno::Errno::EOPNOTSUPP as i32
                || code == nix::errno::Errno::ENOSYS as i32
        )
    }

    fn build_sync_device(
        config: &TunOffloadConfig,
        offload: bool,
    ) -> io::Result<tun_rs::SyncDevice> {
        let mut builder = tun_rs::DeviceBuilder::new()
            .ipv4(config.ipv4, config.prefix, None)
            .mtu(config.mtu)
            .offload(offload);
        if let Some(ref name) = config.name {
            builder = builder.name(name);
        }
        builder.build_sync()
    }

    /// Linux `IFF_VNET_HDR` 批量卸载 TUN 设备封装（纯安全 Rust，稳态 0 堆分配）。
    pub struct TunOffloadDevice {
        dev: tun_rs::SyncDevice,
        name: String,
        caps: TunOffloadCaps,
        gro_table: tun_rs::GROTable,
        rx_raw_buf: Box<[u8]>,
        rx_bufs: Vec<Vec<u8>>,
        rx_sizes: Vec<usize>,
        tx_bufs: Vec<Vec<u8>>,
    }

    impl TunOffloadDevice {
        pub fn open(config: TunOffloadConfig) -> io::Result<Self> {
            let dev = if config.enable_offload {
                match build_sync_device(&config, true) {
                    Ok(d) => d,
                    Err(e) if config.fallback_without_offload && is_offload_unsupported(&e) => {
                        build_sync_device(&config, false)?
                    }
                    Err(e) => return Err(e),
                }
            } else {
                build_sync_device(&config, false)?
            };

            let name = dev.name()?;
            let caps = TunOffloadCaps {
                vnet_hdr_enabled: dev.tcp_gso(),
                tcp_gso: dev.tcp_gso(),
                udp_gso: dev.udp_gso(),
            };
            let batch_size = config.batch_size.clamp(1, tun_rs::IDEAL_BATCH_SIZE);
            let rx_slot_len = tun_rs::VIRTIO_NET_HDR_LEN + (config.mtu as usize + 64).max(2048);
            let rx_raw_buf =
                vec![0u8; tun_rs::VIRTIO_NET_HDR_LEN + MAX_GRO_PACKET_BYTES].into_boxed_slice();
            let rx_bufs = (0..batch_size).map(|_| vec![0u8; rx_slot_len]).collect();
            let rx_sizes = vec![0usize; batch_size];
            // 每个 TX 缓冲预分配 64 KiB + VIRTIO_NET_HDR_LEN 容量，
            // 确保 `tun_rs::GROTable` 合并报文时 `ExpandBuffer::buf_extend_from_slice` 零扩容、零堆分配。
            let tx_cap = tun_rs::VIRTIO_NET_HDR_LEN + MAX_GRO_PACKET_BYTES;
            let tx_bufs = (0..batch_size)
                .map(|_| Vec::with_capacity(tx_cap))
                .collect();

            Ok(Self {
                dev,
                name,
                caps,
                gro_table: tun_rs::GROTable::default(),
                rx_raw_buf,
                rx_bufs,
                rx_sizes,
                tx_bufs,
            })
        }

        pub fn name(&self) -> &str {
            &self.name
        }

        pub fn caps(&self) -> TunOffloadCaps {
            self.caps
        }

        pub fn mtu(&self) -> io::Result<u16> {
            self.dev.mtu()
        }

        pub fn set_nonblocking(&self, nonblocking: bool) -> io::Result<()> {
            self.dev.set_nonblocking(nonblocking)
        }

        /// 批量接收并拆分内核 `IFF_VNET_HDR` GSO 超级报文（稳态 0 堆分配）。
        ///
        /// 返回拆出的报文个数 `count`，调用方通过 [`Self::rx_packet`] 读取 `0..count`。
        pub fn recv_batch(&mut self) -> io::Result<usize> {
            self.dev.recv_multiple(
                &mut self.rx_raw_buf,
                &mut self.rx_bufs,
                &mut self.rx_sizes,
                tun_rs::VIRTIO_NET_HDR_LEN,
            )
        }

        /// 读取最近一次 [`Self::recv_batch`] 中下标 `idx` 的 L3 IP 报文切片。
        #[inline]
        pub fn rx_packet(&self, idx: usize) -> &[u8] {
            let start = tun_rs::VIRTIO_NET_HDR_LEN;
            let len = self.rx_sizes[idx];
            &self.rx_bufs[idx][start..start + len]
        }

        /// 批量发送 L3 IP 报文并在启用 `IFF_VNET_HDR` 时自动进行 GRO 合并（稳态 0 堆分配）。
        pub fn send_batch(&mut self, packets: &[&[u8]]) -> io::Result<usize> {
            let mut total_written = 0usize;
            let chunk_cap = self.tx_bufs.len();
            let offset = tun_rs::VIRTIO_NET_HDR_LEN;

            for chunk in packets.chunks(chunk_cap) {
                for (i, pkt) in chunk.iter().enumerate() {
                    if pkt.len() > MAX_GRO_PACKET_BYTES {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            format!("TUN packet length {} exceeds 64 KiB", pkt.len()),
                        ));
                    }
                    let buf = &mut self.tx_bufs[i];
                    buf.clear();
                    buf.resize(offset, 0);
                    buf.extend_from_slice(pkt);
                }
                total_written += self.dev.send_multiple(
                    &mut self.gro_table,
                    &mut self.tx_bufs[..chunk.len()],
                    offset,
                )?;
            }
            Ok(total_written)
        }
    }
}

#[cfg(not(target_os = "linux"))]
mod platform {
    use super::*;

    /// 非 Linux 平台占位实现：保证跨平台编译通过且诚实返回 `Unsupported`。
    pub struct TunOffloadDevice {
        _private: (),
    }

    impl TunOffloadDevice {
        pub fn open(_config: TunOffloadConfig) -> io::Result<Self> {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "TUN IFF_VNET_HDR offload is only supported on Linux",
            ))
        }

        pub fn name(&self) -> &str {
            ""
        }

        pub fn caps(&self) -> TunOffloadCaps {
            TunOffloadCaps::default()
        }

        pub fn mtu(&self) -> io::Result<u16> {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "TUN IFF_VNET_HDR offload is only supported on Linux",
            ))
        }

        pub fn set_nonblocking(&self, _nonblocking: bool) -> io::Result<()> {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "TUN IFF_VNET_HDR offload is only supported on Linux",
            ))
        }

        pub fn recv_batch(&mut self) -> io::Result<usize> {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "TUN IFF_VNET_HDR offload is only supported on Linux",
            ))
        }

        pub fn rx_packet(&self, _idx: usize) -> &[u8] {
            &[]
        }

        pub fn send_batch(&mut self, _packets: &[&[u8]]) -> io::Result<usize> {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "TUN IFF_VNET_HDR offload is only supported on Linux",
            ))
        }
    }
}

pub use platform::TunOffloadDevice;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_caps_are_all_false() {
        let caps = TunOffloadCaps::default();
        assert!(!caps.vnet_hdr_enabled);
        assert!(!caps.tcp_gso);
        assert!(!caps.udp_gso);
    }

    #[cfg(target_os = "linux")]
    fn build_minimal_ipv4_udp_packet(payload: &[u8]) -> Vec<u8> {
        let total_len = (20 + 8 + payload.len()) as u16;
        let udp_len = (8 + payload.len()) as u16;
        let mut pkt = vec![0u8; total_len as usize];
        // IPv4 header
        pkt[0] = 0x45; // v4, ihl=5
        pkt[2..4].copy_from_slice(&total_len.to_be_bytes());
        pkt[8] = 64; // ttl
        pkt[9] = 17; // UDP
        pkt[12..16].copy_from_slice(&[10, 200, 99, 2]); // src
        pkt[16..20].copy_from_slice(&[10, 200, 99, 1]); // dst
                                                        // IPv4 header checksum
        let mut sum = 0u32;
        for i in (0..20).step_by(2) {
            sum += u16::from_be_bytes([pkt[i], pkt[i + 1]]) as u32;
        }
        while (sum >> 16) != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        let csum = !(sum as u16);
        pkt[10..12].copy_from_slice(&csum.to_be_bytes());
        // UDP header (checksum 0 = optional in IPv4)
        pkt[20..22].copy_from_slice(&40000u16.to_be_bytes());
        pkt[22..24].copy_from_slice(&40001u16.to_be_bytes());
        pkt[24..26].copy_from_slice(&udp_len.to_be_bytes());
        pkt[28..].copy_from_slice(payload);
        pkt
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_tun_vnet_hdr_offload_create_and_send_batch_when_privileged() {
        let cfg = TunOffloadConfig::default_with_ipv4(Ipv4Addr::new(10, 200, 99, 1), 24, 1380);
        let mut dev = match TunOffloadDevice::open(cfg) {
            Ok(d) => d,
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
                eprintln!(
                    "SKIP(unprivileged): TunOffloadDevice::open requires CAP_NET_ADMIN / unshare -Urn: {e}"
                );
                return;
            }
            Err(e) => panic!("unexpected TunOffloadDevice::open failure: {e}"),
        };

        let caps = dev.caps();
        assert!(
            caps.vnet_hdr_enabled,
            "expected IFF_VNET_HDR active: {caps:?}"
        );
        assert!(caps.tcp_gso, "expected TCP GSO active: {caps:?}");
        assert_eq!(dev.mtu().unwrap(), 1380);

        let pkt1 = build_minimal_ipv4_udp_packet(b"nexus-vnet-hdr-1");
        let pkt2 = build_minimal_ipv4_udp_packet(b"nexus-vnet-hdr-2");
        let written = dev.send_batch(&[&pkt1, &pkt2]).unwrap();
        assert!(written > 0);
        drop(dev);

        // Negative control: offload disabled MUST honestly report all caps false.
        let mut no_offload_cfg =
            TunOffloadConfig::default_with_ipv4(Ipv4Addr::new(10, 200, 98, 1), 24, 1380);
        no_offload_cfg.enable_offload = false;
        let plain_dev = TunOffloadDevice::open(no_offload_cfg).unwrap();
        assert_eq!(plain_dev.caps(), TunOffloadCaps::default());
    }
}
