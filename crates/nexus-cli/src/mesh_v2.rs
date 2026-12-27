//! 主守护进程 `nexus daemon` 的可选双轨 Mesh v2 接入层（`R413` Stage 4 Step 1）。
//!
//! 设计原则（零破坏、fail-closed）：
//! - 默认保持 `--transport-backend legacy`，现有 SSH / Drive / Vault / Approval / Web / iroh 路径零改动；
//! - 显式传入 `--transport-backend mesh-v2`（或 `NEXUS_TRANSPORT_BACKEND=mesh-v2`）时，
//!   **直接读取 `<data_dir>` 中的真实设备密钥 `device_key` 与根签发名册 `SignedRoster`**，绝不使用测试派生种子；
//! - Admin 节点持有 `root_key` 时可自签并可为名册内其他已授权 Member 签发 `MembershipProof` 文件；
//! - Member 节点不持有 `root_key`，必须提供经根公钥签发且绑定本机真实 `NodeId` + RFC 7748 `x25519_public` 的
//!   `MembershipProof`（默认读取 `<data_dir>/mesh_v2_proof.json`），缺失、篡改、过期或越权一律在绑定套接字前 fail-closed；
//! - 在完成真实公网 VPS / Android 真机验收与独立安全审查前，严格维持 `nexus-mesh` 与 `nexus-proxy` 的默认回环隔离边界。

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use nexus_core_proto::crypto::{PublicKey, SecretKey};
use nexus_core_proto::roster::{Device, Roster, SignedRoster};
use nexus_mesh::node::{FecMode, MeshDaemon, MeshDaemonConfig, PeerBootstrap, PreIssuedMeshAuth};
use nexus_mesh::tun_device::L3TunInterface;
use nexus_mesh_core::ipam::VirtualIpAllocator;
use nexus_mesh_core::noise::{
    network_id_from_root_pubkey, x25519_public_from_ed25519_pubkey, MembershipProof, StaticKeypair,
};
use nexus_mesh_core::types::{NetworkId, NodeId as MeshNodeId, NodeRole};
use nexus_proxy::health::HealthCache;
use nexus_proxy::listener::{MeshBridge, NativeProxyEngine};
use nexus_proxy::mesh_bridge::MeshTunnelBridge;
use nexus_proxy_core::pipeline::UnifiedPolicyEngine;
use nexus_proxy_core::rules::CompiledRuleEngine;
use nexus_runtime::load_or_create_device_key;
use nexus_sys::System;
use nexus_sys_real::RealSystem;

const KEY_ROOT_PUB: &str = "root_pub";
const KEY_ROOT_KEY: &str = "root_key";
const KEY_ROSTER: &str = "roster";

/// Member 节点默认存放 Admin 预签发 `MembershipProof` 的文件名（位于 `<data_dir>/` 下）。
pub const DEFAULT_PROOF_FILE: &str = "mesh_v2_proof.json";
/// Admin 为成员签发的默认凭证有效期（30 天）。
pub const DEFAULT_PROOF_TTL_SECS: u64 = 30 * 24 * 3600;

/// 守护进程传输后端模式（`R413` 双轨演进开关，默认严格保持 `Legacy`）。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum TransportBackend {
    /// 现有稳定路径（默认，零改动）。
    #[default]
    Legacy,
    /// 显式开启双轨 Mesh v2 底座（与既有控制面/WebNode 边缘适配层共存）。
    MeshV2,
}

impl TransportBackend {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Legacy => "legacy",
            Self::MeshV2 => "mesh-v2",
        }
    }
}

/// 解析 CLI > 环境变量的 `--transport-backend` 开关；未给时默认 `legacy`，非法值启动前报错。
pub fn resolve_transport_backend(
    cli: Option<&str>,
    env_value: Option<&str>,
) -> Result<TransportBackend, String> {
    fn parse_one(raw: &str, source: &str) -> Result<TransportBackend, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "legacy" | "v1" => Ok(TransportBackend::Legacy),
            "mesh-v2" | "v2" => Ok(TransportBackend::MeshV2),
            other => Err(format!(
                "{source} 只接受 legacy 或 mesh-v2（收到：{other}）"
            )),
        }
    }
    match (cli, env_value) {
        (Some(v), _) => parse_one(v, "--transport-backend"),
        (None, Some(v)) if !v.trim().is_empty() => parse_one(v, "NEXUS_TRANSPORT_BACKEND"),
        _ => Ok(TransportBackend::Legacy),
    }
}

/// 解析 `--mesh-v2-peer <名称>=<地址:端口>` 参数。
pub fn parse_mesh_v2_peer(spec: &str) -> Result<(String, SocketAddr), String> {
    let (name, addr_s) = spec
        .split_once('=')
        .ok_or_else(|| format!("--mesh-v2-peer 应当是 节点名=地址:端口：{spec}"))?;
    let name = name.trim();
    if name.is_empty() {
        return Err(format!("--mesh-v2-peer 节点名不能为空：{spec}"));
    }
    let addr: SocketAddr = addr_s
        .trim()
        .parse()
        .map_err(|_| format!("--mesh-v2-peer 地址无效（应当是 IP:端口）：{spec}"))?;
    Ok((name.to_string(), addr))
}

/// `nexus daemon` 的可选 Mesh v2 挂载参数（默认 `backend = Legacy`，完全不启动任何 v2 组件）。
#[derive(Clone, Debug)]
pub struct MeshV2Options {
    pub backend: TransportBackend,
    /// Mesh v2 UDP 监听地址（默认回环 `127.0.0.1:0`，受 `nexus-mesh` 默认隔离护栏约束）。
    pub listen_udp: SocketAddr,
    /// Member 节点使用的预签发 `MembershipProof` JSON 路径（未指定时默认读 `<data_dir>/mesh_v2_proof.json`）。
    pub proof_path: Option<PathBuf>,
    /// 可选启动回环单进程原生代理 + 真实 [`MeshTunnelBridge`]（例如 `127.0.0.1:0`），自动映射名册中的 `<name>.internal`。
    pub proxy_listen: Option<SocketAddr>,
    /// 节点角色（桌面/服务器默认 `Router`，移动端省电默认 `Leaf`）。
    pub role: NodeRole,
    /// 可选初始对端直连地址映射（`节点名 -> SocketAddr`）。
    pub peer_endpoints: BTreeMap<String, SocketAddr>,
    /// 显式授权的端点介绍者节点名列表（来自 `SignedRoster`，绝不信任自声明标志）。
    pub trusted_introducers: Vec<String>,
    /// 可选 443 WSS 中继回退地址与自定义 SNI/路径。
    pub relay_wss: Option<SocketAddr>,
    pub relay_wss_sni: Option<String>,
    pub relay_wss_path: Option<String>,
}

impl Default for MeshV2Options {
    fn default() -> Self {
        Self {
            backend: TransportBackend::Legacy,
            listen_udp: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            proof_path: None,
            proxy_listen: None,
            role: NodeRole::Router,
            peer_endpoints: BTreeMap::new(),
            trusted_introducers: Vec::new(),
            relay_wss: None,
            relay_wss_sni: None,
            relay_wss_path: None,
        }
    }
}

/// 从真实 `<data_dir>` 解析出的已验签 Mesh v2 身份与名册上下文。
pub struct ResolvedMeshV2Context {
    pub local_device_name: String,
    pub local_node_id: MeshNodeId,
    pub root_pub: [u8; 32],
    pub network_id: NetworkId,
    pub daemon_config: MeshDaemonConfig,
    pub pre_issued_auth: PreIssuedMeshAuth,
    pub trusted_introducers: BTreeSet<MeshNodeId>,
    pub internal_hosts: BTreeMap<String, IpAddr>,
    pub roster_version: u64,
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

fn load_store_value<T: serde::de::DeserializeOwned>(
    sys: &RealSystem,
    key: &str,
) -> io::Result<Option<T>> {
    match sys.store_get(key)? {
        None => Ok(None),
        Some(bytes) => postcard::from_bytes(&bytes)
            .map(Some)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, format!("{key} 文件损坏"))),
    }
}

fn load_verified_roster(sys: &RealSystem) -> io::Result<(PublicKey, Roster)> {
    let root_pub: PublicKey = load_store_value(sys, KEY_ROOT_PUB)?.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            "mesh-v2 需要已初始化或已入网的数据目录（缺少 root_pub）",
        )
    })?;
    let raw_roster = sys.store_get(KEY_ROSTER)?.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            "mesh-v2 需要已签名的名册（缺少 roster）",
        )
    })?;
    let signed = SignedRoster::decode_stored(&raw_roster)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "roster 文件损坏，无法解码"))?;
    let roster = signed.verify(&root_pub).map_err(|e| {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("名册验签失败，拒绝启动 mesh-v2：{e}"),
        )
    })?;
    Ok((root_pub, roster.clone()))
}

fn find_roster_device<'a>(roster: &'a Roster, target: &str) -> Option<&'a Device> {
    if let Some(d) = roster.device_by_name(target) {
        return Some(d);
    }
    roster
        .devices
        .iter()
        .find(|d| d.node_id.short().eq_ignore_ascii_case(target))
}

/// 由持有 `root_key` 的 Admin 设备为名册中已授权成员签发真实 `MembershipProof`（R413）。
///
/// 严格校验：
/// - 本机必须持有与 `root_pub` 匹配的 `root_key`；
/// - 目标设备必须存在于已验签 `SignedRoster` 中（绝不为未知或已移除设备签发）。
pub fn issue_member_proof(
    admin_data_dir: &Path,
    target_name_or_short: &str,
    ttl_secs: u64,
) -> io::Result<MembershipProof> {
    if ttl_secs == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "membership proof ttl_secs must be positive",
        ));
    }
    let sys = RealSystem::new(admin_data_dir)?;
    let (root_pub, roster) = load_verified_roster(&sys)?;
    let root_seed: [u8; 32] = load_store_value(&sys, KEY_ROOT_KEY)?.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            "只有持有 root_key 的管理设备才能签发 mesh-v2 成员凭证",
        )
    })?;
    if SecretKey::from_seed(root_seed).public() != root_pub {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "本机 root_key 与可信 root_pub 不匹配，拒绝签发",
        ));
    }
    let target = find_roster_device(&roster, target_name_or_short).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("目标设备 {target_name_or_short:?} 不在已验签名册中，拒绝签发"),
        )
    })?;
    let network_id = network_id_from_root_pubkey(&root_pub.0);
    let x25519_pub = x25519_public_from_ed25519_pubkey(&target.node_id.0).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("目标设备公钥无法派生 RFC 7748 X25519 公钥：{e:?}"),
        )
    })?;
    let expires_at_ms = now_ms().saturating_add(ttl_secs.saturating_mul(1000));
    Ok(MembershipProof::issue(
        &root_seed,
        network_id,
        MeshNodeId(target.node_id.0),
        x25519_pub,
        1,
        expires_at_ms,
    ))
}

/// 将签发的 `MembershipProof` 写入 JSON 文件（Unix 下设置 `0600` 权限）。
pub fn save_member_proof_file(path: &Path, proof: &MembershipProof) -> io::Result<()> {
    let bytes = serde_json::to_vec_pretty(proof)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("serialize proof: {e}")))?;
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    std::fs::write(path, bytes)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

/// 读取 `<data_dir>` 的真实身份、`SignedRoster` 与成员凭证，构造 Mesh v2 运行上下文。
pub fn resolve_real_mesh_v2_context(
    data_dir: &Path,
    opts: &MeshV2Options,
) -> io::Result<ResolvedMeshV2Context> {
    let sys = RealSystem::new(data_dir)?;
    let device_key = load_or_create_device_key(&sys)?;
    let (root_pub, roster) = load_verified_roster(&sys)?;

    let local_seed = device_key.to_seed();
    let local_kp = StaticKeypair::from_ed25519_seed_rfc7748(local_seed);
    let local_proto_id = nexus_core_proto::NodeId(local_kp.node_id().0);
    let local_dev = roster.device(local_proto_id).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "本机设备 {} 不在当前已验签名册中，拒绝启动 mesh-v2（fail-closed）",
                local_proto_id.short()
            ),
        )
    })?;
    let network_id = network_id_from_root_pubkey(&root_pub.0);

    // 1. 获取成员凭证：Admin 可用本地 root_key 签发；Member 必须提供有效预签发 MembershipProof 文件。
    let local_proof = if let Some(root_seed) = load_store_value::<[u8; 32]>(&sys, KEY_ROOT_KEY)? {
        if SecretKey::from_seed(root_seed).public() != root_pub {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "本地 root_key 与 root_pub 不匹配，拒绝启动 mesh-v2",
            ));
        }
        MembershipProof::issue(
            &root_seed,
            network_id,
            local_kp.node_id(),
            local_kp.x25519_public(),
            1,
            now_ms().saturating_add(DEFAULT_PROOF_TTL_SECS * 1000),
        )
    } else {
        let proof_file = opts
            .proof_path
            .clone()
            .unwrap_or_else(|| data_dir.join(DEFAULT_PROOF_FILE));
        let raw = std::fs::read(&proof_file).map_err(|e| {
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "非管理节点启动 mesh-v2 需要根签发成员凭证 {}（{e}）",
                    proof_file.display()
                ),
            )
        })?;
        let proof: MembershipProof = serde_json::from_slice(&raw).map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("mesh-v2 成员凭证 JSON 无效：{e}"),
            )
        })?;
        if proof.node_id != local_kp.node_id() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "mesh-v2 成员凭证绑定节点与本机 device_key 不一致",
            ));
        }
        proof
            .verify(
                &root_pub.0,
                network_id,
                &local_kp.x25519_public(),
                now_ms(),
                1,
            )
            .map_err(|e| {
                io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("mesh-v2 成员凭证验签/有效期校验失败：{e:?}"),
                )
            })?;
        proof
    };

    // 2. 由已验签 SignedRoster 构造全部对端与确定性虚拟 IP / `.internal` 映射
    let mut all_member_ids = Vec::with_capacity(roster.devices.len());
    let mut peers = Vec::with_capacity(roster.devices.len().saturating_sub(1));
    let mut name_to_id: BTreeMap<String, MeshNodeId> = BTreeMap::new();
    for dev in &roster.devices {
        let mid = MeshNodeId(dev.node_id.0);
        all_member_ids.push(mid);
        name_to_id.insert(dev.name.clone(), mid);
        if mid == local_kp.node_id() {
            continue;
        }
        let x25519_public = x25519_public_from_ed25519_pubkey(&dev.node_id.0).map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("名册设备 {} 公钥无效：{e:?}", dev.name),
            )
        })?;
        peers.push(PeerBootstrap {
            name: dev.name.clone(),
            node_id: mid,
            x25519_public,
            direct_addr: opts.peer_endpoints.get(&dev.name).copied(),
        });
    }

    let mut trusted_introducers = BTreeSet::new();
    for intro_name in &opts.trusted_introducers {
        let Some(&mid) = name_to_id.get(intro_name) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("--mesh-v2-introducer 指定了不在名册中的设备：{intro_name}"),
            ));
        };
        if mid == local_kp.node_id() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "不能把本机自身设为端点介绍者",
            ));
        }
        trusted_introducers.insert(mid);
    }

    let ipam = VirtualIpAllocator::assign_all(network_id, &all_member_ids, &BTreeMap::new())
        .map_err(|e| io::Error::other(format!("mesh-v2 ipam assign failed: {e:?}")))?;
    let mut internal_hosts = BTreeMap::new();
    for dev in &roster.devices {
        let mid = MeshNodeId(dev.node_id.0);
        if let Some(vaddr) = ipam.get(&mid) {
            internal_hosts.insert(
                format!("{}.internal", dev.name.to_ascii_lowercase()),
                IpAddr::V4(Ipv4Addr::from(vaddr.ipv4.0)),
            );
        }
    }

    let daemon_config = MeshDaemonConfig {
        node_name: local_dev.name.clone(),
        node_seed: local_seed,
        // Member 节点绝不传入真实 root_seed；统一走 pre_issued_auth 验签路径。
        root_seed: [0u8; 32],
        network_id,
        role: opts.role,
        public_backbone: false,
        listen_udp: opts.listen_udp,
        relay_udp: None,
        relay_wss: opts.relay_wss,
        peers,
        all_member_ids,
        proxy_subnets: Vec::new(),
        fec_mode: FecMode::Auto,
        status_file: None,
    };

    Ok(ResolvedMeshV2Context {
        local_device_name: local_dev.name.clone(),
        local_node_id: local_kp.node_id(),
        root_pub: root_pub.0,
        network_id,
        daemon_config,
        pre_issued_auth: PreIssuedMeshAuth {
            root_pub: root_pub.0,
            local_proof,
            use_rfc7748_x25519: true,
        },
        trusted_introducers,
        internal_hosts,
        roster_version: roster.version,
    })
}

/// 挂载在主 `nexus daemon` 生命周期内的双轨 Mesh v2 运行句柄。
pub struct MeshV2Handle {
    mesh_daemon: MeshDaemon,
    mesh_bridge: Arc<MeshTunnelBridge>,
    proxy_engine: Option<NativeProxyEngine>,
    roster_version: u64,
}

impl MeshV2Handle {
    /// 启动双轨 Mesh v2（真实身份 + 验签名册 + 可选回环原生代理与 `.internal` 桥接）。
    pub async fn start(data_dir: &Path, opts: &MeshV2Options) -> io::Result<Self> {
        Self::start_with_tun(data_dir, opts, L3TunInterface::NoTun).await
    }

    /// 以显式 `L3TunInterface`（例如测试虚拟 TUN 或 `NoTun`）启动双轨 Mesh v2。
    pub async fn start_with_tun(
        data_dir: &Path,
        opts: &MeshV2Options,
        tun: L3TunInterface,
    ) -> io::Result<Self> {
        let ctx = resolve_real_mesh_v2_context(data_dir, opts)?;
        let mesh_daemon = MeshDaemon::start_with_auth(
            ctx.daemon_config,
            tun,
            Some(ctx.pre_issued_auth),
            opts.relay_wss_sni.clone(),
            opts.relay_wss_path.clone(),
            ctx.trusted_introducers,
        )
        .await?;

        let mesh_bridge = Arc::new(MeshTunnelBridge::new());
        for (host, ip) in &ctx.internal_hosts {
            mesh_bridge.register_internal_host(host.clone(), *ip).await;
        }

        let proxy_engine = match opts.proxy_listen {
            None => None,
            Some(addr) => {
                let policy = UnifiedPolicyEngine {
                    global_reject_suffixes: Vec::new(),
                    global_r107_domain_rules: Vec::new(),
                    r107_policies: BTreeMap::new(),
                    app_cross_rules: Vec::new(),
                    app_whole_rules: BTreeMap::new(),
                    proxy_groups: BTreeMap::new(),
                    selected_overrides: BTreeMap::new(),
                    clash_engine: CompiledRuleEngine::compile(Vec::new()),
                    default_action: "DIRECT".to_string(),
                };
                let engine = NativeProxyEngine::bind(
                    addr,
                    policy,
                    BTreeMap::new(),
                    Vec::new(),
                    HealthCache::new(),
                )
                .await?;
                let bridge_clone = Arc::clone(&mesh_bridge);
                let bridge_trait: Arc<dyn MeshBridge> = bridge_clone;
                engine.set_mesh_bridge(Some(bridge_trait)).await;
                Some(engine)
            }
        };

        Ok(Self {
            mesh_daemon,
            mesh_bridge,
            proxy_engine,
            roster_version: ctx.roster_version,
        })
    }

    pub fn mesh_listen_addr(&self) -> SocketAddr {
        self.mesh_daemon.listen_addr()
    }

    pub fn virtual_ipv4(&self) -> Ipv4Addr {
        Ipv4Addr::from(self.mesh_daemon.virtual_address().ipv4.0)
    }

    pub fn virtual_ipv6(&self) -> std::net::Ipv6Addr {
        std::net::Ipv6Addr::from(self.mesh_daemon.virtual_address().ipv6.0)
    }

    pub fn proxy_listen_addr(&self) -> Option<SocketAddr> {
        self.proxy_engine
            .as_ref()
            .map(NativeProxyEngine::listen_addr)
    }

    pub fn roster_version(&self) -> u64 {
        self.roster_version
    }

    pub fn mesh_daemon(&self) -> &MeshDaemon {
        &self.mesh_daemon
    }

    pub fn mesh_bridge(&self) -> &Arc<MeshTunnelBridge> {
        &self.mesh_bridge
    }

    pub fn shutdown(mut self) {
        self.mesh_daemon.shutdown();
    }
}
