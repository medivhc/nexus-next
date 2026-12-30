//! Mesh v2 主守护进程 opt-in 双轨接入模块（R401 / R405 / R406 / R408 / R413）。
//!
//! 设计原则：
//! - 默认 `--transport-backend legacy` 零改动、零回归；
//! - 启用 `--transport-backend mesh-v2` 时，基于真实 `device_key`、已验签 `SignedRoster`、
//!   RFC 7748 Ed25519→X25519 静态密钥派生与 `PreIssuedMeshAuth` 启动 `MeshDaemon`；
//! - 非 Admin 的普通 Member 节点绝不持有 `root_key`，所有成员凭证在绑定任何套接字前 fail-closed 验签；
//! - 集成 `SplitDnsServer`（MagicDNS `.internal` + `DualStackFakeIpPool`）、`NativeProxyEngine`、
//!   `MeshTunnelBridge`、非空 `UnifiedPolicyEngine`（含 R107 出口硬约束与 fail-closed `Reject`）
//!   以及基于 `ipstack` 的统一 L3/FakeIP/DNS 分流环路，支持无特权虚拟 TUN 测试与 opt-in 真实 OS TUN。

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, RwLock as StdRwLock};
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use clap::Subcommand;
use nexus_core_proto::roster::SignedRoster;
use nexus_core_proto::{PublicKey, SecretKey};
use nexus_mesh::l3::{parse_l3_packet, L3PacketMeta};
use nexus_mesh::node::{FecMode, MeshDaemon, MeshDaemonConfig, PeerBootstrap, PreIssuedMeshAuth};
use nexus_mesh::tun_device::{L3TunInterface, DEFAULT_MESH_MTU};
use nexus_mesh_core::ipam::{MagicDnsTable, NodeAddress};
use nexus_mesh_core::noise::{
    network_id_from_root_pubkey, x25519_public_from_ed25519_pubkey, MembershipProof, StaticKeypair,
};
use nexus_mesh_core::types::{NodeId as MeshNodeId, NodeRole};
use nexus_proxy::dns_server::{MagicDnsResolver, SplitDnsServer};
use nexus_proxy::health::HealthCache;
use nexus_proxy::listener::{MeshBridge, NativeProxyEngine};
use nexus_proxy::mesh_bridge::{is_mesh_virtual_ip, MeshTunnelBridge};
use nexus_proxy::outbound::{dial_outbound, OutboundSpec, TargetAddr};
use nexus_proxy_core::dns::{DnsRecordType, DnsUpstream, DualStackFakeIpPool, SplitDnsConfig};
use nexus_proxy_core::pipeline::{ExitCandidate, R107HardPolicy, UnifiedPolicyEngine};
use nexus_proxy_core::rules::{parse_clash_rule_line, CompiledRuleEngine};
use nexus_sys::System;
use nexus_sys_real::RealSystem;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, watch, RwLock};
use tokio::task::JoinHandle;
use zeroize::Zeroize;

use crate::{Sink, EXIT_DENIED, EXIT_INTERNAL, EXIT_INVALID_INPUT, EXIT_NOT_FOUND};

/// 成员凭证默认有效期（30 天，单位：秒）。
pub const DEFAULT_PROOF_TTL_SECS: u64 = 30 * 24 * 60 * 60;
/// 成员节点数据目录下的默认凭证文件名。
pub const DEFAULT_PROOF_FILE: &str = "mesh_v2_proof.json";
/// 凭证文件格式版本。
pub const MEMBER_PROOF_FILE_VERSION: u32 = 1;

const KEY_DEVICE: &str = "device_key";
const KEY_ROOT_PUB: &str = "root_pub";
const KEY_ROOT_KEY: &str = "root_key";
const KEY_ROSTER: &str = "roster";

/// 主守护进程传输后端选择（R413：默认 `Legacy`，显式开启 `MeshV2`）。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum TransportBackend {
    #[default]
    Legacy,
    MeshV2,
}

impl TransportBackend {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Legacy => "legacy",
            Self::MeshV2 => "mesh-v2",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "legacy" => Ok(Self::Legacy),
            "mesh-v2" | "mesh_v2" | "meshv2" => Ok(Self::MeshV2),
            other => Err(format!(
                "不支持的传输后端 '{other}'：只能是 legacy 或 mesh-v2"
            )),
        }
    }
}

/// 解析最终传输后端：CLI 显式参数优先，其次环境变量 `NEXUS_TRANSPORT_BACKEND`，默认 `Legacy`。
pub fn resolve_transport_backend(
    cli: Option<&str>,
    env: Option<&str>,
) -> Result<TransportBackend, String> {
    if let Some(raw) = cli.map(str::trim).filter(|s| !s.is_empty()) {
        return TransportBackend::parse(raw);
    }
    if let Some(raw) = env.map(str::trim).filter(|s| !s.is_empty()) {
        return TransportBackend::parse(raw);
    }
    Ok(TransportBackend::Legacy)
}

/// 解析 `--mesh-v2-peer <节点名=地址:端口>` 参数。
pub fn parse_peer_spec(raw: &str) -> Result<(String, SocketAddr), String> {
    let Some((name, addr_str)) = raw.split_once('=') else {
        return Err(format!(
            "--mesh-v2-peer 格式应当为 <节点名=地址:端口>：{raw}"
        ));
    };
    let name = name.trim();
    if name.is_empty() {
        return Err(format!("--mesh-v2-peer 节点名不能为空：{raw}"));
    }
    let addr = addr_str
        .trim()
        .parse::<SocketAddr>()
        .map_err(|_| format!("--mesh-v2-peer 地址不是合法的 地址:端口：{addr_str}"))?;
    Ok((name.to_string(), addr))
}

/// `nexus mesh` 子命令集合（供管理节点离线/在线签发 Mesh v2 成员凭证）。
#[derive(Subcommand, Debug)]
pub enum MeshCmd {
    /// 由持有 root_key 的管理设备为已验签名册中的成员签发 MembershipProof（绝不暴露 root_key）
    IssueProof {
        /// 目标设备名、短节点标识或完整 64 位十六进制 NodeId（须在已验签 SignedRoster 中）
        #[arg(value_name = "设备")]
        target: String,
        /// 凭证有效期（秒，默认 30 天，必须 > 0）
        #[arg(long, default_value_t = DEFAULT_PROOF_TTL_SECS)]
        ttl_secs: u64,
        /// 凭证纪元号（单调递增，配合撤销与 --mesh-v2-min-epoch 使用，默认 1）
        #[arg(long, default_value_t = 1)]
        epoch: u64,
        /// 写入的 JSON 凭证文件路径（Unix 0600 原子写入；省略时输出到标准输出）
        #[arg(long, short = 'o', value_name = "文件")]
        out: Option<PathBuf>,
        /// 以 JSON 输出摘要
        #[arg(long)]
        json: bool,
    },
}

/// Mesh v2 策略与分流配置（用于构造非空 `UnifiedPolicyEngine` 与 `MeshTunnelBridge`）。
#[derive(Clone, Debug)]
pub struct MeshV2PolicyConfig {
    /// Layer 0 全局拒绝域名后缀（优先级高于 `.internal` 与 R107）。
    pub global_reject_suffixes: Vec<String>,
    /// R107 硬出口策略表（`fixed_exit` / `region` / `require_stable_egress`）。
    pub r107_policies: BTreeMap<String, R107HardPolicy>,
    /// Layer 0d 域名后缀 → R107 策略名映射。
    pub global_r107_domain_rules: Vec<(String, String)>,
    /// 可用出口候选列表（含健康与地域元数据）。
    pub exit_candidates: Vec<ExitCandidate>,
    /// 出口 ID → 网关出站规格（绝不允许 `OutboundSpec::Direct`）。
    pub exit_gateways: BTreeMap<String, OutboundSpec>,
    /// 命名代理出站规格表。
    pub outbounds: BTreeMap<String, OutboundSpec>,
    /// 可选 `.internal` 主机地址覆盖（用于无特权回环 E2E 测试将 `<peer>.internal` 指向本机测试服务）。
    pub internal_host_overrides: BTreeMap<String, IpAddr>,
    /// Clash 规则文本（Layer 3）。
    pub clash_rules_text: String,
    /// Layer 4 默认动作（例如 `"DIRECT"`、`"REJECT"` 或 `"POLICY:<name>"`）。
    pub default_action: String,
    /// FakeIP 跳过列表（`fake-ip-filter`）。
    pub fake_ip_filter: Vec<String>,
}

impl Default for MeshV2PolicyConfig {
    fn default() -> Self {
        Self {
            // 始终保留 RFC 2606 保留无效后缀作为非空 Layer 0 拒绝基线，避免空策略桩。
            global_reject_suffixes: vec!["invalid".to_string()],
            r107_policies: BTreeMap::new(),
            global_r107_domain_rules: Vec::new(),
            exit_candidates: Vec::new(),
            exit_gateways: BTreeMap::new(),
            outbounds: BTreeMap::new(),
            internal_host_overrides: BTreeMap::new(),
            clash_rules_text: "MATCH,DIRECT\n".to_string(),
            default_action: "DIRECT".to_string(),
            fake_ip_filter: Vec::new(),
        }
    }
}

fn compile_rules_text(text: &str) -> CompiledRuleEngine {
    let rules = text.lines().filter_map(parse_clash_rule_line).collect();
    CompiledRuleEngine::compile(rules)
}

impl MeshV2PolicyConfig {
    /// 构造完整的非空 `UnifiedPolicyEngine`（含 Layer 0 Reject/.internal/R107 与 Layer 3/4 规则）。
    pub fn build_unified_policy(&self) -> UnifiedPolicyEngine {
        UnifiedPolicyEngine {
            global_reject_suffixes: self.global_reject_suffixes.clone(),
            global_r107_domain_rules: self.global_r107_domain_rules.clone(),
            r107_policies: self.r107_policies.clone(),
            app_cross_rules: Vec::new(),
            app_whole_rules: BTreeMap::new(),
            proxy_groups: BTreeMap::new(),
            selected_overrides: BTreeMap::new(),
            clash_engine: compile_rules_text(&self.clash_rules_text),
            default_action: if self.default_action.trim().is_empty() {
                "DIRECT".to_string()
            } else {
                self.default_action.clone()
            },
        }
    }
}

/// 放入 `daemon::MeshOptions` 的 Mesh v2 接入选项（`Default` 为 `Legacy`，对现有调用方 100% 兼容）。
#[derive(Clone, Debug)]
pub struct MeshV2Options {
    pub backend: TransportBackend,
    pub listen_udp: Option<SocketAddr>,
    pub proof_file: Option<PathBuf>,
    pub proxy_listen: Option<SocketAddr>,
    pub dns_listen: Option<SocketAddr>,
    pub dns_upstreams: Vec<DnsUpstream>,
    pub peers: BTreeMap<String, SocketAddr>,
    pub introducers: Vec<String>,
    pub tun_name: Option<String>,
    pub min_epoch: u64,
    pub policy: MeshV2PolicyConfig,
}

impl Default for MeshV2Options {
    fn default() -> Self {
        Self {
            backend: TransportBackend::Legacy,
            listen_udp: None,
            proof_file: None,
            proxy_listen: None,
            dns_listen: None,
            dns_upstreams: Vec::new(),
            peers: BTreeMap::new(),
            introducers: Vec::new(),
            tun_name: None,
            min_epoch: 1,
            policy: MeshV2PolicyConfig::default(),
        }
    }
}

/// 磁盘持久化与分发用的 Mesh v2 成员凭证 JSON 文件结构（绝不含任何私钥）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemberProofFile {
    pub version: u32,
    pub device_name: String,
    pub node_id_hex: String,
    pub root_pub_hex: String,
    pub proof: MembershipProof,
}

fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(u64::MAX - 1, |d| {
            d.as_millis().min((u64::MAX - 1) as u128) as u64
        })
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// 以原子方式写入成员凭证 JSON 文件；在 Unix 上创建时即设置 `0o600` 权限，避免短暂全局可读窗口。
pub fn save_member_proof_file(path: &Path, file: &MemberProofFile) -> io::Result<()> {
    let bytes = serde_json::to_vec_pretty(file)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)?;
    }
    let mut nonce = [0u8; 8];
    getrandom::fill(&mut nonce)
        .map_err(|e| io::Error::other(format!("generate temp suffix: {e}")))?;
    let file_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("mesh_v2_proof.json");
    let tmp_path = path.with_file_name(format!(".{file_name}.{}.tmp", hex_encode(&nonce)));

    let mut open_opts = std::fs::OpenOptions::new();
    open_opts.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        open_opts.mode(0o600);
    }
    let write_res = (|| -> io::Result<()> {
        let mut f = open_opts.open(&tmp_path)?;
        io::Write::write_all(&mut f, &bytes)?;
        f.sync_all()?;
        Ok(())
    })();
    if let Err(e) = write_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(e);
    }
    if let Err(e) = std::fs::rename(&tmp_path, path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(e);
    }
    Ok(())
}

/// 读取成员凭证 JSON 文件并检查格式版本。
pub fn load_member_proof_file(path: &Path) -> io::Result<MemberProofFile> {
    let raw = std::fs::read(path)?;
    let parsed: MemberProofFile = serde_json::from_slice(&raw).map_err(|e| {
        io::Error::new(io::ErrorKind::InvalidData, format!("解析成员凭证失败：{e}"))
    })?;
    if parsed.version != MEMBER_PROOF_FILE_VERSION {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("不支持的成员凭证版本：{}", parsed.version),
        ));
    }
    Ok(parsed)
}

fn load_verified_roster(
    sys: &RealSystem,
) -> io::Result<(PublicKey, nexus_core_proto::roster::Roster)> {
    let root_bytes = sys.store_get(KEY_ROOT_PUB)?.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            "数据目录中缺少 root_pub：请先初始化或加入网络",
        )
    })?;
    let root_pub: PublicKey = postcard::from_bytes(&root_bytes)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("损坏的 root_pub：{e}")))?;

    let roster_bytes = sys.store_get(KEY_ROSTER)?.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            "数据目录中缺少 roster：请先初始化或加入网络",
        )
    })?;
    let signed = SignedRoster::decode_stored(&roster_bytes)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "损坏的 SignedRoster"))?;
    let roster = signed.verify(&root_pub).map_err(|e| {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("SignedRoster 验签失败（fail-closed）：{e:?}"),
        )
    })?;
    Ok((root_pub, roster.clone()))
}

/// 由持有 `root_key` 的管理节点为已验签名册中的目标设备签发 `MembershipProof`（R401 / R413）。
///
/// 安全约束：
/// - 若目标不在已验签 `SignedRoster` 中，立即以 `PermissionDenied` 拒绝；
/// - 若当前数据目录不含匹配 `root_pub` 的 `root_key`，立即以 `PermissionDenied` 拒绝；
/// - 签发完成后立即清零本地 `root_seed` 副本，输出绝不包含任何私钥。
pub fn issue_member_proof(
    admin_data_dir: &Path,
    target: &str,
    ttl_secs: u64,
    epoch: u64,
) -> io::Result<MemberProofFile> {
    if ttl_secs == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "ttl_secs 必须大于 0",
        ));
    }
    if epoch == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "epoch 必须 >= 1",
        ));
    }
    if !admin_data_dir.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("数据目录不存在：{}", admin_data_dir.display()),
        ));
    }

    let sys = RealSystem::new(admin_data_dir)?;
    let (root_pub, roster) = load_verified_roster(&sys)?;

    let root_key_bytes = sys.store_get(KEY_ROOT_KEY)?.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            "只有持有 root_key 的管理设备才能签发 Mesh v2 成员凭证",
        )
    })?;
    let mut root_seed: [u8; 32] = postcard::from_bytes(&root_key_bytes)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("损坏的 root_key：{e}")))?;
    let derived_root_pub = SecretKey::from_seed(root_seed).public();
    if derived_root_pub != root_pub {
        root_seed.zeroize();
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "本地 root_key 与已验签 SignedRoster::root 不匹配",
        ));
    }

    let target_trimmed = target.trim();
    let device = roster
        .device_by_name(target_trimmed)
        .or_else(|| {
            roster.devices.iter().find(|d| {
                d.node_id.short().eq_ignore_ascii_case(target_trimmed)
                    || hex_encode(&d.node_id.0).eq_ignore_ascii_case(target_trimmed)
            })
        })
        .ok_or_else(|| {
            root_seed.zeroize();
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("目标设备 '{target_trimmed}' 不在已验签名册中，拒绝签发"),
            )
        })?;

    let network_id = network_id_from_root_pubkey(&root_pub.0);
    let x25519_pub = x25519_public_from_ed25519_pubkey(&device.node_id.0).map_err(|e| {
        root_seed.zeroize();
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("目标设备公钥无法转换为 RFC 7748 X25519：{e:?}"),
        )
    })?;
    let expires_at_ms = unix_now_ms().saturating_add(ttl_secs.saturating_mul(1000));
    let proof = MembershipProof::issue(
        &root_seed,
        network_id,
        MeshNodeId(device.node_id.0),
        x25519_pub,
        epoch,
        expires_at_ms,
    );
    root_seed.zeroize();

    Ok(MemberProofFile {
        version: MEMBER_PROOF_FILE_VERSION,
        device_name: device.name.clone(),
        node_id_hex: hex_encode(&device.node_id.0),
        root_pub_hex: hex_encode(&root_pub.0),
        proof,
    })
}

/// 执行 `nexus mesh ...` CLI 子命令（不依赖运行中的常驻进程；拒绝 `--agent` 凭据）。
pub fn run_mesh_cmd(data_dir: &Path, is_agent: bool, cmd: &MeshCmd, sink: &mut dyn Sink) -> i32 {
    if is_agent {
        let msg = "agent 凭据不能签发 Mesh v2 成员凭证：请以管理设备本人身份运行";
        sink.err(
            format!(
                "{}\n",
                serde_json::json!({ "error": "denied", "message": msg })
            )
            .as_bytes(),
        );
        return EXIT_DENIED;
    }
    match cmd {
        MeshCmd::IssueProof {
            target,
            ttl_secs,
            epoch,
            out,
            json,
        } => match issue_member_proof(data_dir, target, *ttl_secs, *epoch) {
            Ok(proof_file) => {
                if let Some(out_path) = out {
                    if let Err(e) = save_member_proof_file(out_path, &proof_file) {
                        sink.err(
                            format!(
                                "{}\n",
                                serde_json::json!({ "error": "io", "message": format!("写入凭证文件失败：{e}") })
                            )
                            .as_bytes(),
                        );
                        return EXIT_INTERNAL;
                    }
                    if *json {
                        let summary = serde_json::json!({
                            "ok": true,
                            "device": proof_file.device_name,
                            "node_id": proof_file.node_id_hex,
                            "epoch": proof_file.proof.epoch,
                            "expires_at_ms": proof_file.proof.expires_at_ms,
                            "out": out_path.display().to_string(),
                        });
                        sink.out(format!("{summary}\n").as_bytes());
                    } else {
                        sink.out(
                            format!(
                                "已为设备 {} 签发 Mesh v2 成员凭证（epoch={}，写入 {}）\n",
                                proof_file.device_name,
                                proof_file.proof.epoch,
                                out_path.display()
                            )
                            .as_bytes(),
                        );
                    }
                } else {
                    match serde_json::to_string_pretty(&proof_file) {
                        Ok(text) => sink.out(format!("{text}\n").as_bytes()),
                        Err(e) => {
                            sink.err(format!("序列化凭证失败：{e}\n").as_bytes());
                            return EXIT_INTERNAL;
                        }
                    }
                }
                0
            }
            Err(e) => {
                let (code, kind) = match e.kind() {
                    io::ErrorKind::InvalidInput => (EXIT_INVALID_INPUT, "invalid_input"),
                    io::ErrorKind::PermissionDenied => (EXIT_DENIED, "denied"),
                    io::ErrorKind::NotFound => (EXIT_NOT_FOUND, "not_found"),
                    _ => (EXIT_INTERNAL, "internal"),
                };
                sink.err(
                    format!(
                        "{}\n",
                        serde_json::json!({ "error": kind, "message": e.to_string() })
                    )
                    .as_bytes(),
                );
                code
            }
        },
    }
}

/// 判断 IP 是否落在 Mesh v2 FakeIP 段（IPv4 `198.18.0.0/15` 或 IPv6 `fc00::/18`）。
pub fn is_fake_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, _, _] = v4.octets();
            a == 198 && (b == 18 || b == 19)
        }
        IpAddr::V6(v6) => {
            let segs = v6.segments();
            segs[0] == 0xfc00 && (segs[1] & 0xc000) == 0
        }
    }
}

/// L3 虚拟网卡报文的确定性分流目标。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TunPacketRoute {
    /// 目的端口 53 的 DNS 查询（含发往本机 TUN DNS 地址的查询）→ `ipstack` → `SplitDnsServer`。
    DnsViaIpStack,
    /// Mesh 虚拟网段（`100.64.0.0/10` 或 `fd00::/8`）→ `MeshDaemon` L3 加密数据面。
    MeshL3,
    /// FakeIP（`198.18.0.0/15` / `fc00::/18`）或公网 IP → `ipstack` → `NativeProxyEngine`。
    ProxyViaIpStack,
    /// 非法/截断报文 → 丢弃。
    Drop,
}

/// 根据 L3 报头与 L4 目的端口对原始 IPv4/IPv6 包做纯确定性分类。
pub fn classify_l3_packet(
    raw: &[u8],
    tun_dns_v4: Option<Ipv4Addr>,
    tun_dns_v6: Option<Ipv6Addr>,
) -> TunPacketRoute {
    let Some(meta) = parse_l3_packet(raw) else {
        return TunPacketRoute::Drop;
    };
    let (dst_ip, proto, transport_offset) = match meta {
        L3PacketMeta::Ipv4 { dst, .. } => {
            let ihl = ((raw[0] & 0x0f) as usize) * 4;
            if ihl < 20 || raw.len() < ihl {
                return TunPacketRoute::Drop;
            }
            (IpAddr::V4(Ipv4Addr::from(dst.0)), raw[9], ihl)
        }
        L3PacketMeta::Ipv6 { dst, .. } => {
            if raw.len() < 40 {
                return TunPacketRoute::Drop;
            }
            (IpAddr::V6(Ipv6Addr::from(dst.0)), raw[6], 40)
        }
    };

    if (proto == 17 || proto == 6) && raw.len() >= transport_offset + 4 {
        let dst_port = u16::from_be_bytes([raw[transport_offset + 2], raw[transport_offset + 3]]);
        if dst_port == 53
            && (!is_mesh_virtual_ip(dst_ip)
                || tun_dns_v4.is_some_and(|dns| dst_ip == IpAddr::V4(dns))
                || tun_dns_v6.is_some_and(|dns| dst_ip == IpAddr::V6(dns)))
        {
            return TunPacketRoute::DnsViaIpStack;
        }
    }

    if is_mesh_virtual_ip(dst_ip) {
        return TunPacketRoute::MeshL3;
    }

    TunPacketRoute::ProxyViaIpStack
}

/// 面向 `ipstack::IpStack` 的内存报文管道（无特权测试与真实 TUN 共用同一套分流环路）。
struct ChannelPacketPipe {
    rx: mpsc::Receiver<Vec<u8>>,
    tx: mpsc::UnboundedSender<Vec<u8>>,
}

impl AsyncRead for ChannelPacketPipe {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.rx.poll_recv(cx) {
            Poll::Ready(Some(pkt)) => {
                let n = pkt.len().min(buf.remaining());
                buf.put_slice(&pkt[..n]);
                Poll::Ready(Ok(()))
            }
            Poll::Ready(None) => Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl AsyncWrite for ChannelPacketPipe {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Poll::Ready(
            self.tx
                .send(buf.to_vec())
                .map(|()| buf.len())
                .map_err(|_| io::ErrorKind::BrokenPipe.into()),
        )
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// 无特权虚拟 TUN 注入/读取通道对（供集成测试验证完整 L3 / DNS / FakeIP / Proxy 环路）。
pub struct VirtualTunChannels {
    pub tx: mpsc::Sender<Vec<u8>>,
    pub rx: mpsc::Receiver<Vec<u8>>,
}

struct RealMeshV2Context {
    cfg: MeshDaemonConfig,
    auth: PreIssuedMeshAuth,
    introducers: BTreeSet<MeshNodeId>,
    roster_devices: Vec<(String, MeshNodeId)>,
    roster_version: u64,
}

fn load_real_mesh_v2_context(
    data_dir: &Path,
    opts: &MeshV2Options,
) -> io::Result<RealMeshV2Context> {
    if opts.min_epoch == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "mesh v2 min_epoch 必须 >= 1",
        ));
    }
    if !data_dir.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("数据目录不存在：{}", data_dir.display()),
        ));
    }
    let sys = RealSystem::new(data_dir)?;
    let device_bytes = sys.store_get(KEY_DEVICE)?.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            "数据目录中缺少 device_key：请先初始化或加入网络",
        )
    })?;
    let device_seed: [u8; 32] = device_bytes
        .try_into()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "device_key 长度不是 32 字节"))?;
    let local_pub = SecretKey::from_seed(device_seed).public();
    let local_kp = StaticKeypair::from_ed25519_seed_rfc7748(device_seed);
    let (root_pub, roster) = load_verified_roster(&sys)?;

    let local_device = roster
        .device(nexus_core_proto::NodeId(local_pub.0))
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                "本机 device_key 不在已验签 SignedRoster 中（fail-closed）",
            )
        })?
        .clone();

    let network_id = network_id_from_root_pubkey(&root_pub.0);
    let default_proof_path = data_dir.join(DEFAULT_PROOF_FILE);
    let explicit_proof_path = opts.proof_file.as_deref();

    let local_proof = if let Some(path) = explicit_proof_path {
        let pf = load_member_proof_file(path)?;
        if pf.root_pub_hex != hex_encode(&root_pub.0) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "成员凭证文件的 root_pub 与已验签名册根公钥不匹配",
            ));
        }
        pf.proof
    } else if default_proof_path.is_file() {
        let pf = load_member_proof_file(&default_proof_path)?;
        if pf.root_pub_hex != hex_encode(&root_pub.0) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "默认成员凭证文件的 root_pub 与已验签名册根公钥不匹配",
            ));
        }
        pf.proof
    } else if let Some(root_key_bytes) = sys.store_get(KEY_ROOT_KEY)? {
        let mut root_seed: [u8; 32] = postcard::from_bytes(&root_key_bytes).map_err(|e| {
            io::Error::new(io::ErrorKind::InvalidData, format!("损坏的 root_key：{e}"))
        })?;
        let derived = SecretKey::from_seed(root_seed).public();
        if derived != root_pub {
            root_seed.zeroize();
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "本地 root_key 与已验签名册根公钥不匹配",
            ));
        }
        let proof = MembershipProof::issue(
            &root_seed,
            network_id,
            local_kp.node_id(),
            local_kp.x25519_public(),
            opts.min_epoch.max(1),
            unix_now_ms().saturating_add(DEFAULT_PROOF_TTL_SECS.saturating_mul(1000)),
        );
        root_seed.zeroize();
        proof
    } else {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "非管理节点缺少 Mesh v2 成员凭证（{}）：请先在管理设备运行 `nexus mesh issue-proof {}` 签发",
                default_proof_path.display(),
                local_device.name
            ),
        ));
    };

    let mut peers = Vec::new();
    let mut all_member_ids = Vec::with_capacity(roster.devices.len());
    let mut roster_devices = Vec::with_capacity(roster.devices.len());
    let mut name_to_id: BTreeMap<String, MeshNodeId> = BTreeMap::new();

    for dev in &roster.devices {
        let mid = MeshNodeId(dev.node_id.0);
        all_member_ids.push(mid);
        roster_devices.push((dev.name.clone(), mid));
        name_to_id.insert(dev.name.clone(), mid);
        if mid == local_kp.node_id() {
            continue;
        }
        let peer_x25519 = x25519_public_from_ed25519_pubkey(&dev.node_id.0).map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("名册设备 {} 公钥转换 X25519 失败：{e:?}", dev.name),
            )
        })?;
        peers.push(PeerBootstrap {
            name: dev.name.clone(),
            node_id: mid,
            x25519_public: peer_x25519,
            direct_addr: opts.peers.get(&dev.name).copied(),
        });
    }

    let mut introducers = BTreeSet::new();
    for intro in &opts.introducers {
        let Some(&mid) = name_to_id.get(intro) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("--mesh-v2-introducer '{intro}' 不在已验签名册中"),
            ));
        };
        if mid == local_kp.node_id() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "--mesh-v2-introducer 不能指向本机",
            ));
        }
        introducers.insert(mid);
    }

    let listen_udp = opts
        .listen_udp
        .unwrap_or_else(|| SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0));

    let role = match local_device.role {
        nexus_core_proto::roster::DeviceRole::Admin => NodeRole::Router,
        nexus_core_proto::roster::DeviceRole::Member => NodeRole::Leaf,
    };

    let cfg = MeshDaemonConfig {
        node_name: local_device.name,
        node_seed: device_seed,
        // 绝不将 root_seed 传入 MeshDaemon；所有鉴权均通过 PreIssuedMeshAuth 完成。
        root_seed: [0u8; 32],
        network_id,
        role,
        public_backbone: false,
        listen_udp,
        relay_udp: None,
        relay_wss: None,
        peers,
        all_member_ids,
        proxy_subnets: Vec::new(),
        fec_mode: FecMode::Auto,
        status_file: None,
    };

    let auth = PreIssuedMeshAuth {
        root_pub: root_pub.0,
        local_proof,
        min_epoch: opts.min_epoch,
        use_rfc7748_x25519: true,
    };

    Ok(RealMeshV2Context {
        cfg,
        auth,
        introducers,
        roster_devices,
        roster_version: roster.version,
    })
}

fn build_reject_all_policy() -> UnifiedPolicyEngine {
    UnifiedPolicyEngine {
        global_reject_suffixes: Vec::new(),
        global_r107_domain_rules: Vec::new(),
        r107_policies: BTreeMap::new(),
        app_cross_rules: Vec::new(),
        app_whole_rules: BTreeMap::new(),
        proxy_groups: BTreeMap::new(),
        selected_overrides: BTreeMap::new(),
        clash_engine: compile_rules_text("MATCH,REJECT\n"),
        default_action: "REJECT".to_string(),
    }
}

#[cfg(target_os = "android")]
fn open_os_mesh_tun(
    _name: &str,
    _local_v4: Ipv4Addr,
) -> io::Result<(String, Arc<tun_rs::AsyncDevice>)> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "Android 平台由 VpnService 提供 TUN 文件描述符，不支持 --mesh-v2-tun",
    ))
}

#[cfg(not(target_os = "android"))]
fn open_os_mesh_tun(
    name: &str,
    local_v4: Ipv4Addr,
) -> io::Result<(String, Arc<tun_rs::AsyncDevice>)> {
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
    builder = builder.ipv4(local_v4, 10, None).mtu(DEFAULT_MESH_MTU);
    let dev = builder.build_async()?;
    let actual = dev.name().unwrap_or_else(|_| name.to_string());
    Ok((actual, Arc::new(dev)))
}

async fn forward_dns_datagram_loopback(dns_addr: SocketAddr, query: &[u8]) -> io::Result<Vec<u8>> {
    if query.len() < 12 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "DNS 查询报文短于 12 字节",
        ));
    }
    let bind_addr: SocketAddr = if dns_addr.is_ipv4() {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)
    } else {
        SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 0)
    };
    let sock = UdpSocket::bind(bind_addr).await?;
    sock.send_to(query, dns_addr).await?;
    let mut buf = vec![0u8; 4096];
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        let remain = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remain.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "SplitDnsServer 超时",
            ));
        }
        let (n, peer) = tokio::time::timeout(remain, sock.recv_from(&mut buf))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "SplitDnsServer 超时"))??;
        if peer == dns_addr && n >= 12 && buf[0..2] == query[0..2] {
            buf.truncate(n);
            return Ok(buf);
        }
    }
}

/// 正在运行的 Mesh v2 主守护进程集成句柄。
pub struct MeshV2Handle {
    mesh_daemon: MeshDaemon,
    proxy_engine: Option<NativeProxyEngine>,
    dns_server: Option<SplitDnsServer>,
    fake_ip_pool: Arc<RwLock<DualStackFakeIpPool>>,
    magic_dns: Arc<StdRwLock<MagicDnsTable>>,
    mesh_bridge: Arc<MeshTunnelBridge>,
    roster_version: u64,
    tun_name: Option<String>,
    shutdown_tx: Option<watch::Sender<bool>>,
    tasks: Vec<JoinHandle<()>>,
}

impl MeshV2Handle {
    /// 启动 Mesh v2 句柄（用于 `nexus daemon --transport-backend mesh-v2`）。
    ///
    /// 若 `opts.tun_name` 非空，则打开真实 OS TUN 并挂载统一 L3/FakeIP/DNS 分流环路；
    /// 否则不打开真实 TUN（无特权也能稳定运行 `MeshDaemon` + `SplitDnsServer` + `NativeProxyEngine`）。
    pub async fn start(data_dir: &Path, opts: &MeshV2Options) -> io::Result<Self> {
        let (handle, _unused) = Self::start_internal(data_dir, opts, false).await?;
        Ok(handle)
    }

    /// 以无特权虚拟 TUN 启动完整 Mesh v2 句柄，返回 `(MeshV2Handle, VirtualTunChannels)` 供 E2E 测试。
    pub async fn start_with_virtual_tun(
        data_dir: &Path,
        opts: &MeshV2Options,
    ) -> io::Result<(Self, VirtualTunChannels)> {
        let (handle, vtun) = Self::start_internal(data_dir, opts, true).await?;
        let channels = vtun.ok_or_else(|| io::Error::other("virtual tun channels missing"))?;
        Ok((handle, channels))
    }

    async fn start_internal(
        data_dir: &Path,
        opts: &MeshV2Options,
        use_virtual_tun: bool,
    ) -> io::Result<(Self, Option<VirtualTunChannels>)> {
        // 先校验本机回环地址约束（在任何网络绑定之前 fail-closed）。
        if let Some(proxy_addr) = opts.proxy_listen {
            if !proxy_addr.ip().is_loopback() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("--mesh-v2-proxy 只能监听本机回环地址：{proxy_addr}"),
                ));
            }
        }
        if let Some(dns_addr) = opts.dns_listen {
            if !dns_addr.ip().is_loopback() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("--mesh-v2-dns 只能监听本机回环地址：{dns_addr}"),
                ));
            }
        }

        let ctx = load_real_mesh_v2_context(data_dir, opts)?;
        let need_tun_loop = use_virtual_tun || opts.tun_name.is_some();

        let (mesh_tun, mesh_tx_opt, mesh_rx_opt) = if need_tun_loop {
            let (tun, tx, rx) = L3TunInterface::open_virtual(1024);
            (tun, Some(tx), Some(rx))
        } else {
            (L3TunInterface::NoTun, None, None)
        };

        // `MeshDaemon::start_with_auth` 在绑定 UDP 之前完成凭证验签与回环隔离校验。
        let mut mesh_daemon = MeshDaemon::start_with_auth(
            ctx.cfg,
            mesh_tun,
            Some(ctx.auth),
            None,
            None,
            ctx.introducers,
        )
        .await?;

        let ipam = mesh_daemon.ipam();
        let local_addr = mesh_daemon.virtual_address();

        // 填充 MagicDNS 表与 MeshTunnelBridge（覆盖所有已验签名册设备）。
        let magic_dns = Arc::new(StdRwLock::new(MagicDnsTable::new()));
        let mesh_bridge = Arc::new(MeshTunnelBridge::new());
        {
            let mut table = magic_dns.write().unwrap_or_else(|e| e.into_inner());
            for (name, mid) in &ctx.roster_devices {
                if let Some(addr) = ipam.get(mid) {
                    table.register_device(name, addr);
                }
            }
        }
        for (name, mid) in &ctx.roster_devices {
            if let Some(addr) = ipam.get(mid) {
                let fqdn = format!("{}.internal", name.to_ascii_lowercase());
                let target_ip = opts
                    .policy
                    .internal_host_overrides
                    .get(&fqdn)
                    .copied()
                    .unwrap_or_else(|| IpAddr::V4(Ipv4Addr::from(addr.ipv4.0)));
                mesh_bridge.register_internal_host(fqdn, target_ip).await;
            }
        }
        for (fqdn, ip) in &opts.policy.internal_host_overrides {
            mesh_bridge.register_internal_host(fqdn.clone(), *ip).await;
        }
        for (exit_id, gateway) in &opts.policy.exit_gateways {
            if let Err(e) = mesh_bridge
                .register_exit_gateway(exit_id.clone(), gateway.clone())
                .await
            {
                mesh_daemon.shutdown();
                return Err(e);
            }
        }

        let fake_ip_pool = Arc::new(RwLock::new(DualStackFakeIpPool::new(4096)));

        // 启动 SplitDnsServer（MagicDNS `.internal` + DualStackFakeIpPool）。
        let dns_bind_addr = opts.dns_listen.or_else(|| {
            need_tun_loop.then_some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        });
        let dns_server = if let Some(bind_addr) = dns_bind_addr {
            let split_cfg = SplitDnsConfig {
                nameservers: opts.dns_upstreams.clone(),
                fake_ip_filter: opts.policy.fake_ip_filter.clone(),
                ..Default::default()
            };
            let magic_ref = Arc::clone(&magic_dns);
            let resolver: MagicDnsResolver = Arc::new(move |qname: &str, _qtype: DnsRecordType| {
                let guard = magic_ref.read().ok()?;
                let v4 = guard.resolve_a(qname).map(|v| Ipv4Addr::from(v.0));
                let v6 = guard.resolve_aaaa(qname).map(|v| Ipv6Addr::from(v.0));
                if v4.is_none() && v6.is_none() {
                    None
                } else {
                    Some((v4, v6))
                }
            });
            match SplitDnsServer::bind(
                bind_addr,
                split_cfg,
                Arc::clone(&fake_ip_pool),
                Some(resolver),
            )
            .await
            {
                Ok(srv) => Some(srv),
                Err(e) => {
                    mesh_daemon.shutdown();
                    return Err(e);
                }
            }
        } else {
            None
        };

        // 启动 NativeProxyEngine（非空 UnifiedPolicyEngine + R107 出口约束 + MeshTunnelBridge）。
        let proxy_bind_addr = opts.proxy_listen.or_else(|| {
            need_tun_loop.then_some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        });
        let proxy_engine = if let Some(bind_addr) = proxy_bind_addr {
            let policy = opts.policy.build_unified_policy();
            match NativeProxyEngine::bind(
                bind_addr,
                policy,
                opts.policy.outbounds.clone(),
                opts.policy.exit_candidates.clone(),
                HealthCache::new(),
            )
            .await
            {
                Ok(engine) => {
                    engine
                        .set_mesh_bridge(Some(Arc::clone(&mesh_bridge) as Arc<dyn MeshBridge>))
                        .await;
                    Some(engine)
                }
                Err(e) => {
                    mesh_daemon.shutdown();
                    return Err(e);
                }
            }
        } else {
            None
        };

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let mut tasks: Vec<JoinHandle<()>> = Vec::new();
        let mut actual_tun_name: Option<String> = None;
        let mut virtual_tun_channels: Option<VirtualTunChannels> = None;

        if need_tun_loop {
            let mesh_tx = mesh_tx_opt.expect("virtual mesh tx");
            let mut mesh_rx = mesh_rx_opt.expect("virtual mesh rx");

            let (app_in_tx, mut app_in_rx) = mpsc::channel::<Vec<u8>>(1024);
            let (app_out_tx, app_out_rx) = mpsc::channel::<Vec<u8>>(1024);

            if use_virtual_tun {
                actual_tun_name = Some("virtual-mesh-v2".to_string());
                virtual_tun_channels = Some(VirtualTunChannels {
                    tx: app_in_tx,
                    rx: app_out_rx,
                });
            } else if let Some(ref requested_name) = opts.tun_name {
                let local_v4 = Ipv4Addr::from(local_addr.ipv4.0);
                let (actual, dev) = match open_os_mesh_tun(requested_name, local_v4) {
                    Ok(pair) => pair,
                    Err(e) => {
                        mesh_daemon.shutdown();
                        return Err(e);
                    }
                };
                actual_tun_name = Some(actual);

                // OS TUN -> splitter input
                let dev_rx = Arc::clone(&dev);
                let mut rx_stop = shutdown_rx.clone();
                tasks.push(tokio::spawn(async move {
                    let mut buf = vec![0u8; 65536];
                    loop {
                        tokio::select! {
                            _ = rx_stop.changed() => break,
                            res = dev_rx.recv(&mut buf) => {
                                let Ok(n) = res else { break };
                                if n == 0 {
                                    continue;
                                }
                                if app_in_tx.send(buf[..n].to_vec()).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                }));

                // splitter output -> OS TUN
                let mut app_out_rx = app_out_rx;
                let mut tx_stop = shutdown_rx.clone();
                tasks.push(tokio::spawn(async move {
                    loop {
                        tokio::select! {
                            _ = tx_stop.changed() => break,
                            pkt = app_out_rx.recv() => {
                                let Some(pkt) = pkt else { break };
                                if dev.send(&pkt).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                }));
            }

            // 创建 ipstack 管道
            let (ipstack_in_tx, ipstack_in_rx) = mpsc::channel::<Vec<u8>>(1024);
            let (ipstack_out_tx, mut ipstack_out_rx) = mpsc::unbounded_channel::<Vec<u8>>();
            let pipe = ChannelPacketPipe {
                rx: ipstack_in_rx,
                tx: ipstack_out_tx,
            };
            let mut stack_cfg = ipstack::IpStackConfig::default();
            stack_cfg.mtu = DEFAULT_MESH_MTU;
            let mut stack = ipstack::IpStack::new(stack_cfg, pipe);

            let tun_dns_v4 = Some(Ipv4Addr::new(100, 64, 0, 1));
            let tun_dns_v6 = None;

            // L3 报文分流任务：统一路由 Mesh L3 / DNS :53 / FakeIP+Public TCP
            let mut splitter_stop = shutdown_rx.clone();
            tasks.push(tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = splitter_stop.changed() => break,
                        maybe_in = app_in_rx.recv() => {
                            let Some(pkt) = maybe_in else { break };
                            match classify_l3_packet(&pkt, tun_dns_v4, tun_dns_v6) {
                                TunPacketRoute::MeshL3 => {
                                    let _ = mesh_tx.send(pkt).await;
                                }
                                TunPacketRoute::DnsViaIpStack | TunPacketRoute::ProxyViaIpStack => {
                                    let _ = ipstack_in_tx.send(pkt).await;
                                }
                                TunPacketRoute::Drop => {}
                            }
                        }
                        maybe_mesh = mesh_rx.recv() => {
                            let Some(pkt) = maybe_mesh else { break };
                            if app_out_tx.send(pkt).await.is_err() {
                                break;
                            }
                        }
                        maybe_stack = ipstack_out_rx.recv() => {
                            let Some(pkt) = maybe_stack else { break };
                            if app_out_tx.send(pkt).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            }));

            // ipstack accept 循环：DNS :53 -> SplitDnsServer；FakeIP/公网 TCP -> NativeProxyEngine
            let dns_addr = dns_server.as_ref().map(SplitDnsServer::listen_addr);
            let proxy_addr = proxy_engine.as_ref().map(NativeProxyEngine::listen_addr);
            let pool_ref = Arc::clone(&fake_ip_pool);
            let mut accept_stop = shutdown_rx.clone();
            tasks.push(tokio::spawn(async move {
                loop {
                    let stream = tokio::select! {
                        _ = accept_stop.changed() => break,
                        res = stack.accept() => match res {
                            Ok(s) => s,
                            Err(_) => break,
                        },
                    };
                    match stream {
                        ipstack::IpStackStream::Udp(mut udp) if udp.peer_addr().port() == 53 => {
                            let Some(target_dns) = dns_addr else { continue };
                            let mut child_stop = accept_stop.clone();
                            tokio::spawn(async move {
                                let mut buf = vec![0u8; 4096];
                                loop {
                                    let n = tokio::select! {
                                        _ = child_stop.changed() => break,
                                        r = udp.read(&mut buf) => match r {
                                            Ok(0) | Err(_) => break,
                                            Ok(n) => n,
                                        },
                                    };
                                    if let Ok(ans) =
                                        forward_dns_datagram_loopback(target_dns, &buf[..n]).await
                                    {
                                        if udp.write_all(&ans).await.is_err() {
                                            break;
                                        }
                                    }
                                }
                            });
                        }
                        ipstack::IpStackStream::Tcp(tcp) if tcp.peer_addr().port() == 53 => {
                            let Some(target_dns) = dns_addr else { continue };
                            tokio::spawn(async move {
                                let mut client = crate::tun::TunTcp::new(tcp);
                                let mut len_buf = [0u8; 2];
                                while client.read_exact(&mut len_buf).await.is_ok() {
                                    let qlen = u16::from_be_bytes(len_buf) as usize;
                                    if qlen == 0 || qlen > 4096 {
                                        break;
                                    }
                                    let mut q = vec![0u8; qlen];
                                    if client.read_exact(&mut q).await.is_err() {
                                        break;
                                    }
                                    if let Ok(ans) =
                                        forward_dns_datagram_loopback(target_dns, &q).await
                                    {
                                        if ans.len() <= u16::MAX as usize {
                                            let alen = (ans.len() as u16).to_be_bytes();
                                            if client.write_all(&alen).await.is_err()
                                                || client.write_all(&ans).await.is_err()
                                            {
                                                break;
                                            }
                                        }
                                    } else {
                                        break;
                                    }
                                }
                            });
                        }
                        ipstack::IpStackStream::Tcp(tcp) => {
                            let Some(p_addr) = proxy_addr else { continue };
                            let dst = tcp.peer_addr();
                            let pool = Arc::clone(&pool_ref);
                            tokio::spawn(async move {
                                let target = if is_fake_ip(dst.ip()) {
                                    let domain = {
                                        let guard = pool.read().await;
                                        match dst.ip() {
                                            IpAddr::V4(v4) => {
                                                guard.lookup_v4(v4.octets()).map(str::to_owned)
                                            }
                                            IpAddr::V6(v6) => {
                                                guard.lookup_v6(v6.octets()).map(str::to_owned)
                                            }
                                        }
                                    };
                                    // 未映射的 FakeIP 一律 fail-closed 立即关闭，绝不泄漏原始地址。
                                    let Some(host) = domain else {
                                        return;
                                    };
                                    TargetAddr::new(host, dst.port())
                                } else {
                                    TargetAddr::new(dst.ip().to_string(), dst.port())
                                };

                                let spec = OutboundSpec::Socks5 {
                                    addr: p_addr,
                                    username: None,
                                    password: None,
                                };
                                let Ok(mut upstream) = dial_outbound(&spec, &target).await else {
                                    return;
                                };
                                let mut client = crate::tun::TunTcp::new(tcp);
                                let _ =
                                    tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
                            });
                        }
                        // 非 DNS UDP 与未知传输层协议在 origin/main 上 fail-closed 丢弃。
                        ipstack::IpStackStream::Udp(_)
                        | ipstack::IpStackStream::UnknownTransport(_)
                        | ipstack::IpStackStream::UnknownNetwork(_) => {}
                    }
                }
                // `stack` 在此处 Drop，自动 abort ipstack 内部报文任务。
            }));
        }

        let handle = Self {
            mesh_daemon,
            proxy_engine,
            dns_server,
            fake_ip_pool,
            magic_dns,
            mesh_bridge,
            roster_version: ctx.roster_version,
            tun_name: actual_tun_name,
            shutdown_tx: Some(shutdown_tx),
            tasks,
        };
        Ok((handle, virtual_tun_channels))
    }

    pub fn mesh_daemon(&self) -> &MeshDaemon {
        &self.mesh_daemon
    }

    pub fn listen_addr(&self) -> SocketAddr {
        self.mesh_daemon.listen_addr()
    }

    pub fn virtual_address(&self) -> NodeAddress {
        self.mesh_daemon.virtual_address()
    }

    pub fn proxy_listen_addr(&self) -> Option<SocketAddr> {
        self.proxy_engine
            .as_ref()
            .map(NativeProxyEngine::listen_addr)
    }

    pub fn dns_listen_addr(&self) -> Option<SocketAddr> {
        self.dns_server.as_ref().map(SplitDnsServer::listen_addr)
    }

    pub fn fake_ip_pool(&self) -> &Arc<RwLock<DualStackFakeIpPool>> {
        &self.fake_ip_pool
    }

    pub fn mesh_bridge(&self) -> &Arc<MeshTunnelBridge> {
        &self.mesh_bridge
    }

    pub fn roster_version(&self) -> u64 {
        self.roster_version
    }

    pub fn tun_name(&self) -> Option<&str> {
        self.tun_name.as_deref()
    }

    /// 在线推进最低凭证纪元并立即吊销指定节点会话。
    pub async fn update_min_epoch_and_revoke(
        &self,
        new_min_epoch: u64,
        revoked_peers: &[MeshNodeId],
    ) -> usize {
        self.mesh_daemon
            .update_min_epoch_and_revoke(new_min_epoch, revoked_peers)
            .await
    }

    /// 干净停机：停止分流/协议栈/TUN 任务与 `MeshDaemon`，清空 MagicDNS 表，
    /// 并将 `NativeProxyEngine` 切换为全拒绝 fail-closed 状态。
    ///
    /// 注：在当前 `origin/main` 上，`nexus-proxy` 的 `SplitDnsServer`/`NativeProxyEngine`
    /// 尚未提供显式 `shutdown()` API（由并行 Track A2 新增），因此这里先通过清空
    /// `MagicDnsTable` 与全拒绝策略实现 fail-closed 停机，待 A2 合入后可直接调用其 `shutdown()`。
    pub async fn shutdown(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(true);
        }
        for handle in self.tasks.drain(..) {
            handle.abort();
            let _ = handle.await;
        }
        self.mesh_daemon.shutdown();
        if let Ok(mut table) = self.magic_dns.write() {
            *table = MagicDnsTable::new();
        }
        if let Some(proxy) = &self.proxy_engine {
            proxy.set_mesh_bridge(None).await;
            proxy.update_exits(Vec::new()).await;
            proxy.update_outbounds(BTreeMap::new()).await;
            proxy.update_policy(build_reject_all_policy()).await;
        }
    }
}

impl Drop for MeshV2Handle {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(true);
        }
        for handle in self.tasks.drain(..) {
            handle.abort();
        }
        self.mesh_daemon.shutdown();
        if let Ok(mut table) = self.magic_dns.write() {
            *table = MagicDnsTable::new();
        }
    }
}

#[cfg(test)]
mod tests {
    // covers: R406 F406-3, R413 F413-1
    use super::*;

    fn make_ipv4_udp(dst: [u8; 4], dst_port: u16) -> Vec<u8> {
        let mut pkt = vec![0u8; 28];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&28u16.to_be_bytes());
        pkt[8] = 64;
        pkt[9] = 17;
        pkt[12..16].copy_from_slice(&[100, 64, 0, 2]);
        pkt[16..20].copy_from_slice(&dst);
        pkt[20..22].copy_from_slice(&12345u16.to_be_bytes());
        pkt[22..24].copy_from_slice(&dst_port.to_be_bytes());
        pkt
    }

    #[test]
    fn transport_backend_precedence_and_validation() {
        assert_eq!(
            resolve_transport_backend(None, None).unwrap(),
            TransportBackend::Legacy
        );
        assert_eq!(
            resolve_transport_backend(None, Some("mesh-v2")).unwrap(),
            TransportBackend::MeshV2
        );
        assert_eq!(
            resolve_transport_backend(Some("legacy"), Some("mesh-v2")).unwrap(),
            TransportBackend::Legacy
        );
        assert!(resolve_transport_backend(Some("unknown"), None).is_err());
    }

    #[test]
    fn fake_ip_and_l3_packet_classification() {
        assert!(is_fake_ip(IpAddr::V4(Ipv4Addr::new(198, 18, 0, 10))));
        assert!(is_fake_ip(IpAddr::V4(Ipv4Addr::new(198, 19, 255, 200))));
        assert!(!is_fake_ip(IpAddr::V4(Ipv4Addr::new(100, 64, 0, 5))));
        assert!(is_fake_ip(IpAddr::V6("fc00::10".parse().unwrap())));
        assert!(!is_fake_ip(IpAddr::V6("fd00::10".parse().unwrap())));

        let dns_ip = Some(Ipv4Addr::new(100, 64, 0, 1));
        assert_eq!(
            classify_l3_packet(&make_ipv4_udp([100, 64, 0, 1], 53), dns_ip, None),
            TunPacketRoute::DnsViaIpStack
        );
        assert_eq!(
            classify_l3_packet(&make_ipv4_udp([1, 1, 1, 1], 53), dns_ip, None),
            TunPacketRoute::DnsViaIpStack
        );
        assert_eq!(
            classify_l3_packet(&make_ipv4_udp([100, 64, 0, 5], 8080), dns_ip, None),
            TunPacketRoute::MeshL3
        );
        assert_eq!(
            classify_l3_packet(&make_ipv4_udp([198, 18, 0, 12], 443), dns_ip, None),
            TunPacketRoute::ProxyViaIpStack
        );
        assert_eq!(
            classify_l3_packet(&[0x45, 0x00], dns_ip, None),
            TunPacketRoute::Drop
        );
    }

    #[test]
    fn parse_peer_spec_validates_format() {
        let (name, addr) = parse_peer_spec("peer-a=127.0.0.1:41000").unwrap();
        assert_eq!(name, "peer-a");
        assert_eq!(addr, "127.0.0.1:41000".parse::<SocketAddr>().unwrap());
        assert!(parse_peer_spec("missing-equals").is_err());
        assert!(parse_peer_spec("=127.0.0.1:41000").is_err());
        assert!(parse_peer_spec("peer-a=not-an-addr").is_err());
    }
}
