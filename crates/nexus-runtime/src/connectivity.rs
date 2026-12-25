//! 连通性韧性（R126–R134）：根签名的连接配置、中继与碰头服务候选池、成员中继准入、Peer Transit、
//! 可达性通告和连通性诊断。设计见 docs/design-relay-mesh.md。

use super::*;
use nexus_core_proto::connectivity::{
    ipv4_in_prefix, parse_service_url, ConnectivityConfig, ReachabilityAdvertisement, ReachabilityEntry, RelayCandidate,
    RelayCapability, RelayScope, RendezvousCandidate, SignedConnectivityConfig, SignedReachability, TransitCapability,
    TransitLimits, TransitPolicy, TransitServers, REACHABILITY_MIN_PERIOD_MS, REACHABILITY_TTL_MS, TRANSIT_CAPABILITY_MAX_TTL_MS,
};
use nexus_wire::connectivity::{
    ConnectivityCtl, ConnectivityCtlResponse, ConnectivityDiagnostics, ConnectivityEvent, ConnectivityRequest,
    ConnectivityResponse, MemberRelayAdmission, PeerConnectivity, ProbeReport, ProbeStep, PublicRelayFallbackStatus,
    ReachabilityView, RelayAddSpec, RelayStatusInfo, RendezvousAddSpec, RendezvousStatusInfo, TransitReport, TransitSessionInfo,
};
use std::collections::{BTreeSet, HashSet, VecDeque};

pub(crate) const KEY_CONNECTIVITY: &str = "connectivity-v1";
const KEY_TRANSIT_LOCAL: &str = "transit-local-v1";
/// R188：管理设备已检查过「旧网络的转接策略要不要升级到新默认值」（只做一次，之后尊重管理员的显式设置）。
const KEY_TRANSIT_DEFAULT_MIGRATED: &str = "transit-default-any-v1";
const KEY_CONFIG_CONFLICT: &str = "connectivity-conflict-v1";
const MAX_EVENTS: usize = 256;
/// 探测端点在成员中继上的临时准入时长。
const PROBE_ADMIT_MS: u64 = 60_000;
/// 后台检查连通性状态的间隔。
const FOLLOW_EVERY: Duration = Duration::from_secs(2);

/// 定期对账弥补丢失的推送；每轮只探测一小批已知成员，切换批次覆盖整个名册。
const CONFIG_SYNC_EVERY: Duration = Duration::from_secs(10);
const CONFIG_SYNC_FANOUT: usize = 4;

/// R290：最近一次拒绝记录的来源（承担方服务端 or 发起方请求侧）。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum DenialScope {
    #[default]
    None,
    Server,
    Requester,
}

/// R290：发起方视角的最近一次自动转接失败原因。
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RequesterDenial {
    /// `transit_denied` / `no_transit_candidate` / `no_active_peer`。
    pub category: &'static str,
    pub detail: String,
    pub at_ms: u64,
}

/// R290：写入发起方请求侧拒绝原因（不递增承担方计数），返回是否应记录事件
/// （同一目标同类别/详情不重复刷事件）。
pub(crate) fn record_requester_denial_state(
    st: &mut ConnectivityState,
    target: NodeId,
    category: &'static str,
    detail: &str,
    now_ms: u64,
) -> bool {
    let duplicate = st
        .requester_denials
        .get(&target)
        .is_some_and(|d| d.category == category && d.detail == detail);
    st.last_denial = Some(format!("请求方：{detail}"));
    st.last_denial_scope = DenialScope::Requester;
    st.requester_denials.insert(
        target,
        RequesterDenial { category, detail: detail.to_string(), at_ms: now_ms },
    );
    !duplicate
}

/// R290：诊断中发起方拒绝原因的可读 verdict/evidence。
pub(crate) fn requester_denial_verdict(
    den: &RequesterDenial,
    now_ms: u64,
    backoff_until: Option<u64>,
) -> (String, String) {
    let ago_ms = now_ms.saturating_sub(den.at_ms);
    let backoff = backoff_until
        .filter(|until| *until > now_ms)
        .map(|until| format!("；退避剩余 {}s", (until - now_ms).div_ceil(1000)))
        .unwrap_or_else(|| "；等待下次评估/重试".into());
    (
        den.category.to_string(),
        format!("{}（最近尝试 {ago_ms}ms 前{}）", den.detail, backoff),
    )
}

/// 本机的转接服务设置（只在本机，不进签名配置）。
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct TransitLocal {
    pub enabled: bool,
    pub limits: TransitLimits,
}

#[derive(Default)]
pub(crate) struct ConnectivityState {
    pub config: Option<SignedConnectivityConfig>,
    config_conflict: Option<(PublicKey, u64)>,
    pub transit: TransitLocal,
    /// 本机的转接服务设置是用户显式保存过的（`nexus transit enable/disable`）；没保存过时用宿主给的默认值（R188）。
    transit_saved: bool,
    /// R188 的策略升级已检查过（本次运行内）。
    transit_migrated: bool,
    pub probes: HashMap<String, ProbeReport>,
    pub events: VecDeque<ConnectivityEvent>,
    /// 上次应用到传输层的 (中继（含优先级，R191）, 碰头服务, 转接服务开关)。
    applied: Option<(Vec<nexus_fabric::RelayChoice>, Vec<String>, bool)>,
    applied_members: Vec<NodeId>,
    home: BTreeSet<String>,
    unhealthy: BTreeSet<String>,
    rendezvous_down: BTreeSet<String>,
    peer_paths: HashMap<NodeId, &'static str>,
    transit_denied: u64,
    last_denial: Option<String>,
    /// R290：`last_denial` 最近一条来自承担方服务端还是发起方请求侧。
    last_denial_scope: DenialScope,
    /// R290：发起方按目标记录最近拒绝原因（不递增 transit_denied 计数）。
    requester_denials: HashMap<NodeId, RequesterDenial>,
    /// 已经记过事件的成员中继准入拒绝次数（R266）。
    relay_admission_seen: u64,
    /// 当前 home 落在公共后备中继上的集合（R268/F5）：只在状态变化时告警。
    unexpected_relay: BTreeSet<String>,
    reachability: Option<SignedReachability>,
    /// 本机经哪台设备转接到哪台设备（发起方）。
    pub routes: HashMap<NodeId, NodeId>,
    /// 本机是 LAN Gateway（`daemon --gateway`，R135）。
    pub gateway: bool,
    /// 自动转接与续期（R184）。
    pub(crate) auto: crate::transit_auto::TransitAuto,
    pub(crate) auto_settings: crate::transit_auto::TransitAutoSettings,
    /// 网关：经本机入网、还在等批准的新设备和过期时间。
    gateway_pending: HashMap<NodeId, Timestamp>,
    /// 管理设备：新设备的加入请求在哪个网关等着。
    join_via: HashMap<NodeId, (NodeId, Timestamp)>,
}

/// 网关票据（R135）：`nxgw1-<网关节点标识>@<网关的地址提示>`。
pub const GATEWAY_TICKET_PREFIX: &str = "nxgw1-";

pub fn gateway_ticket(node: NodeId, hint: &str) -> String {
    format!("{GATEWAY_TICKET_PREFIX}{node}@{hint}")
}

pub fn parse_gateway_ticket(text: &str) -> Option<(NodeId, String)> {
    let rest = text.trim().strip_prefix(GATEWAY_TICKET_PREFIX)?;
    let (node, hint) = rest.split_once('@')?;
    Some((node.parse().ok()?, hint.to_string()))
}

impl ConnectivityState {
    pub(crate) fn load<S: System>(system: &S) -> io::Result<Self> {
        let transit: Option<TransitLocal> = load(system, KEY_TRANSIT_LOCAL)?;
        Ok(Self {
            config: load(system, KEY_CONNECTIVITY)?,
            config_conflict: load(system, KEY_CONFIG_CONFLICT)?,
            transit_saved: transit.is_some(),
            transit: transit.unwrap_or_default(),
            auto_settings: crate::transit_auto::TransitAutoSettings::from_env(),
            ..Self::default()
        })
    }
}

fn candidate_id(url: &str) -> String {
    let host = parse_service_url(url).map(|(_, h)| h).unwrap_or(url);
    let mut id: String = host.chars().map(|c| if c.is_ascii_alphanumeric() || c == '-' { c } else { '-' }).collect();
    id.truncate(48);
    let id = id.trim_matches('-').to_string();
    if id.is_empty() {
        "relay".into()
    } else {
        id
    }
}

fn probe_report(kind: &str, target: &str, url: &str, probe: nexus_fabric::EndpointProbe, at: Timestamp) -> ProbeReport {
    ProbeReport { kind: kind.into(), target: target.into(), url: url.into(), ok: probe.ok, steps: probe.steps, rtt_ms: probe.rtt_ms, at }
}

fn probe_failure(report: &ProbeReport) -> String {
    let failed = report.steps.iter().find(|s| !s.ok);
    match failed {
        Some(s) => format!("探测 {} 失败于 {}：{}", report.url, s.name, s.detail),
        None => format!("探测 {} 失败", report.url),
    }
}

/// 只在同一信任根内比较修订。最高修订发生签名分叉时，保留现状并报警，
/// 不按回应先后任选一个分支。低修订的历史分叉不阻止采用更高的一致版本。
fn freshest_connectivity(
    current: Option<&SignedConnectivityConfig>,
    candidates: impl IntoIterator<Item = SignedConnectivityConfig>,
    root: &PublicKey,
) -> Result<Option<SignedConnectivityConfig>, u64> {
    let current = current.filter(|c| c.verify(root).is_ok());
    let mut best = current.cloned();
    let mut conflict = false;
    for candidate in candidates {
        if candidate.verify(root).is_err() {
            continue;
        }
        match &best {
            Some(old) if old.config.revision > candidate.config.revision => {}
            Some(old) if old.config.revision == candidate.config.revision => {
                conflict |= old.config != candidate.config;
            }
            _ => {
                best = Some(candidate);
                conflict = false;
            }
        }
    }
    if conflict {
        return Err(best.expect("检测到分叉时必有候选").config.revision);
    }
    Ok(best.filter(|b| current.is_none_or(|c| b.config.revision > c.config.revision)))
}

/// 根轮换时重签连接配置的纯逻辑：内容（候选池、转接策略含 deny 名单）原样保留，
/// 只换 network_root、递增 revision（不低于已记录的同根冲突修订下限）、
/// 更新 roster_version 与 issued_at，再以新根签名。
/// 无配置或旧配置不属于旧根/签名无效时返回 None，不中断轮换。
fn resign_connectivity(
    current: Option<&SignedConnectivityConfig>,
    old_root: &SecretKey,
    new_root: &SecretKey,
    roster_version: u64,
    issued_at: Timestamp,
    conflict_floor: Option<u64>,
) -> Result<Option<SignedConnectivityConfig>, WireError> {
    let Some(current) = current else { return Ok(None) };
    let Ok(old) = current.verify(&old_root.public()) else { return Ok(None) };
    let mut config = old.clone();
    config.revision = config
        .revision
        .max(conflict_floor.unwrap_or(0))
        .checked_add(1)
        .ok_or_else(|| err(ErrorCode::InvalidInput, "连接配置修订号已到上限"))?;
    config.network_root = new_root.public();
    config.roster_version = roster_version;
    config.issued_at = issued_at;
    config.validate().map_err(|e| err(ErrorCode::InvalidInput, e.to_string()))?;
    Ok(Some(config.sign(new_root)))
}

fn norm_relay_url(u: &str) -> String {
    u.trim_end_matches('/').to_string()
}

/// 把运行时状态合并进配置候选的显示列表（R191）：同一地址既是启动参数/锚点
/// 中继（实际 0 档）又在连接配置池里（如优先级 100）时只显示一条，优先级取
/// 两来源的最小值、来源标注 cli/anchor（实际档位的来源），其余字段仍用配置
/// 候选的。只在配置池里的候选运行时条目 `fixed` 为假，显示不变。运行时独有
/// 的条目（启动参数/锚点/公共 home）照旧补在后面。
fn merge_relay_status(
    mut out: Vec<RelayStatusInfo>,
    runtime: &[nexus_fabric::RelayRuntime],
    anchor: Option<&str>,
    probes: &HashMap<String, ProbeReport>,
) -> Vec<RelayStatusInfo> {
    for entry in &mut out {
        let Some(rt) = runtime.iter().find(|r| norm_relay_url(&r.url) == norm_relay_url(&entry.url)) else {
            continue;
        };
        if rt.fixed {
            entry.priority = entry.priority.min(rt.priority.unwrap_or(0));
            entry.source = if anchor == Some(norm_relay_url(&entry.url).as_str()) { "anchor".into() } else { "cli".into() };
        }
    }
    for r in runtime {
        if out.iter().any(|o: &RelayStatusInfo| norm_relay_url(&o.url) == norm_relay_url(&r.url)) {
            continue;
        }
        let source = if r.fallback {
            "public"
        } else if anchor == Some(norm_relay_url(&r.url).as_str()) {
            "anchor"
        } else {
            "cli"
        };
        out.push(RelayStatusInfo {
            id: candidate_id(&r.url),
            url: r.url.clone(),
            region: None,
            scope: RelayScope::Wan,
            insecure: r.url.starts_with("http://"),
            priority: 0,
            source: source.into(),
            served_by: None,
            dialable: true,
            excluded: None,
            home: r.home,
            connected: r.connected,
            last_error: r.last_error.clone(),
            last_probe: probes.get(&r.url).cloned(),
        });
    }
    // 签名配置里的候选按优先级排在前面，启动参数和锚点的在后面（双来源合并后
    // 按 cli/anchor 来源归组，与其实际档位一致）。
    out.sort_by(|a, b| (a.source != "config", a.priority, &a.id).cmp(&(b.source != "config", b.priority, &b.id)));
    out
}

impl<T: Transport, S: System> Node<T, S> {
    fn signed_connectivity(&self) -> Option<SignedConnectivityConfig> {
        self.connectivity.borrow().config.clone()
    }

    pub(crate) fn connectivity_revision(&self) -> Option<u64> {
        self.connectivity.borrow().config.as_ref().map(|c| c.config.revision)
    }

    /// 本机当前有效的连接配置：签名、网络归属都验证过（根轮换之后旧配置不再有效）。
    fn connectivity_config(&self) -> Option<ConnectivityConfig> {
        let root = self.trust.borrow().root?;
        let signed = self.signed_connectivity()?;
        signed.verify(&root).ok().cloned()
    }

    pub(crate) fn record_connectivity_event(
        &self,
        kind: &str,
        node: Option<NodeId>,
        path: Option<&str>,
        candidate: Option<String>,
        result: &str,
        detail: Option<String>,
    ) {
        let name = node.map(|n| self.roster().and_then(|r| r.device(n).map(|d| d.name.clone())).unwrap_or_else(|| n.short()));
        let event = ConnectivityEvent {
            at: self.system.now(),
            kind: kind.into(),
            node: name,
            path: path.map(str::to_string),
            candidate,
            result: result.into(),
            detail,
        };
        let level = match result {
            "ok" | "established" | "recovered" | "changed" => nexus_wire::management::EventLevel::Info,
            _ => nexus_wire::management::EventLevel::Warning,
        };
        let mut st = self.connectivity.borrow_mut();
        if st.events.len() >= MAX_EVENTS {
            st.events.pop_front();
        }
        st.events.push_back(event);
        drop(st);
        let kind: &'static str = match kind {
            "relay.candidate.unhealthy" => "relay.candidate.unhealthy",
            "relay.candidate.recovered" => "relay.candidate.recovered",
            "relay.home.changed" => "relay.home.changed",
            "rendezvous.unreachable" => "rendezvous.unreachable",
            "rendezvous.recovered" => "rendezvous.recovered",
            "transit.requested" => "transit.requested",
            "transit.established" => "transit.established",
            "transit.denied" => "transit.denied",
            "relay.admission.denied" => "relay.admission.denied",
            "relay.unexpected" => "relay.unexpected",
            "relay.unexpected.recovered" => "relay.unexpected.recovered",
            "path.changed" => "path.changed",
            "config.applied" => "config.applied",
            "config.revision.conflict" => "config.revision.conflict",
            _ => "connectivity",
        };
        self.record_managed_event(level, "connectivity", kind, None, self.connectivity_revision());
    }

    /// 应用连接配置：中继和碰头服务候选池、转接服务开关。内容没变时不动传输层。
    pub(crate) async fn apply_connectivity(&self) {
        let config = self.connectivity_config();
        let local_v4: Vec<[u8; 4]> = if self.transport.has_interfaces() {
            let overrides = self.metered.borrow().clone();
            self.transport
                .interfaces(&overrides)
                .iter()
                .flat_map(|i| i.addrs.iter().filter_map(|a| a.parse::<std::net::Ipv4Addr>().ok().map(|ip| ip.octets())))
                .collect()
        } else {
            Vec::new()
        };
        let (mut relays, mut rendezvous) = (Vec::new(), Vec::new());
        // 还没有签发过连接配置的网络按默认策略（R188：任何成员都可承担）。
        let mut serve = config.is_none() && self.transit_policy().server_authorized(self.me());
        if let Some(cfg) = &config {
            let mut cands: Vec<&RelayCandidate> = cfg.relay_candidates.iter().collect();
            cands.sort_by_key(|c| c.priority);
            for c in cands {
                if relay_dialable(c, &local_v4).is_none() {
                    // R191：优先级随候选一起下发传输层，决定 home relay 的档位，
                    // 不再只用来排序后丢弃。
                    relays.push(nexus_fabric::RelayChoice::new(c.url.clone(), c.priority));
                }
            }
            let mut rv: Vec<&RendezvousCandidate> = cfg.rendezvous_candidates.iter().collect();
            rv.sort_by_key(|c| c.priority);
            rendezvous = rv.into_iter().map(|c| c.url.clone()).collect();
            serve = cfg.transit_policy.server_authorized(self.me());
        }
        let local = self.connectivity.borrow().transit.clone();
        let serve = serve && local.enabled;
        let wanted = (relays.clone(), rendezvous.clone(), serve);
        if self.connectivity.borrow().applied.as_ref() == Some(&wanted) {
            return;
        }
        if self.transport.set_relays(&relays).await.is_err() {
            return;
        }
        let _ = self.transport.set_rendezvous(&rendezvous);
        self.transport.transit_serve(serve, local.limits);
        {
            let mut st = self.connectivity.borrow_mut();
            st.applied = Some(wanted);
            // R290：配置变更清理过期请求侧拒绝原因。
            st.requester_denials.clear();
            if st.last_denial_scope == DenialScope::Requester {
                st.last_denial = None;
                st.last_denial_scope = DenialScope::None;
            }
        }
        let revision = config.map(|c| c.revision);
        self.record_connectivity_event(
            "config.applied",
            None,
            None,
            None,
            "ok",
            Some(format!("revision {:?}：{} 个中继、{} 个碰头服务、转接服务{}", revision, relays.len(), rendezvous.len(), if serve { "开" } else { "关" })),
        );
    }

    fn apply_members(&self) {
        let members: Vec<NodeId> = self.roster().map(|r| r.devices.iter().map(|d| d.node_id).collect()).unwrap_or_default();
        if self.connectivity.borrow().applied_members != members {
            self.transport.set_members(&members);
            self.connectivity.borrow_mut().applied_members = members;
        }
    }

    /// 配置对账独立等待网络，不延迟本地健康检测、路径观察或配置应用。
    pub(crate) async fn follow_connectivity(&self) {
        tokio::join!(self.follow_connectivity_state(), self.follow_connectivity_sync(), self.follow_transit_auto());
    }

    /// 自动转接（R184）：与某台设备只有中继路径一段时间后，自动经共同邻居转接；授权到期前续期。
    /// 只以本机设备身份发起（不会代表 agent）。
    async fn follow_transit_auto(&self) {
        loop {
            let settings = self.connectivity.borrow().auto_settings;
            // R281：移动端按电源模式降频；桌面默认策略 5s，环境变量显式覆盖优先。
            let period = crate::transit_auto::effective_period_ms(&settings, self.power_policy().transit_auto_period_ms);
            tokio::time::sleep(Duration::from_millis(period)).await;
            self.transit_auto_tick().await;
        }
    }

    /// 生效的转接策略：还没有签发过连接配置的网络用默认策略（R188：任何成员设备可承担）。
    pub(crate) fn transit_policy(&self) -> TransitPolicy {
        self.connectivity_config().map(|c| c.transit_policy).unwrap_or_default()
    }

    /// 宿主给的本机转接服务默认值（R188）：电脑和服务器上的 daemon 默认承担转接，手机默认不承担（耗电和流量）。
    /// 用户显式 `nexus transit enable/disable` 过的设置优先。
    pub fn set_transit_default(&self, enabled: bool) {
        let mut c = self.connectivity.borrow_mut();
        if !c.transit_saved {
            c.transit.enabled = enabled;
        }
    }

    /// R188：持有根密钥的设备把旧网络的转接策略（R188 之前的默认值：没有设备被授权承担）升级成任何成员可承担，
    /// 并推送给全网。只检查一次；之后管理员显式设置的策略（包括再次关掉）不再被改动。
    pub(crate) async fn migrate_transit_default(&self) {
        if self.connectivity.borrow().transit_migrated || self.admin_key().is_err() || self.roster().is_none() {
            return;
        }
        let checked = load::<_, bool>(&self.system, KEY_TRANSIT_DEFAULT_MIGRATED).ok().flatten().is_some();
        let policy = self.connectivity_config().map(|c| c.transit_policy);
        if crate::transit_auto::needs_transit_default_migration(checked, true, policy.as_ref()) {
            let r = self
                .issue_connectivity(|c| {
                    c.transit_policy.servers = TransitServers::AnyMember;
                    Ok(())
                })
                .await;
            if let Err(e) = r {
                self.record_connectivity_event("config.applied", None, Some("transit"), None, "migrate_failed", Some(e.message));
                // 本次运行不再重试（避免每轮都签发和推送），下次启动再试。
                self.connectivity.borrow_mut().transit_migrated = true;
                return;
            }
            self.record_connectivity_event("config.applied", None, Some("transit"), None, "migrated", Some("转接策略升级为任何成员设备可承担（R188）".into()));
        }
        if save(&self.system, KEY_TRANSIT_DEFAULT_MIGRATED, &true).is_ok() {
            self.connectivity.borrow_mut().transit_migrated = true;
        }
    }

    pub(crate) async fn transit_auto_tick(&self) {
        // 浏览器里的网页节点没有转接传输。
        if cfg!(target_arch = "wasm32") {
            return;
        }
        let settings = self.connectivity.borrow().auto_settings;
        let Some(roster) = self.roster() else { return };
        let me = self.me();
        let members: HashSet<NodeId> = roster.devices.iter().map(|d| d.node_id).filter(|n| *n != me).collect();
        let requests_allowed = self.transit_policy().requests_allowed;
        let peers = self.transport.active_peers();
        let active_ids: HashSet<NodeId> = peers.iter().map(|(n, _, _)| *n).collect();
        let now = self.system.now().0;
        // R290：NEXUS_TRANSIT_AUTO=0 或策略关闭时不发任何 RPC、不改路由，只记录一次原因。
        if !settings.enabled || !requests_allowed {
            let missing = {
                let mut st = self.connectivity.borrow_mut();
                let routes = st.routes.clone();
                st.auto.plan_missing(now, &settings, me, &active_ids, &members, &routes, 0)
            };
            for target in missing {
                let detail = if !settings.enabled {
                    "自动转接已关闭（NEXUS_TRANSIT_AUTO=0）".to_string()
                } else {
                    "网络策略不允许成员发起转接（requests_allowed=false）".to_string()
                };
                self.note_request_denial(target, "transit_denied", detail);
                self.connectivity.borrow_mut().auto.clear_pending(target);
            }
            return;
        }
        let plan = {
            let mut st = self.connectivity.borrow_mut();
            let routes = st.routes.clone();
            st.auto.plan(now, &settings, me, &peers, &members, &routes)
        };
        for target in plan.drop {
            self.connectivity.borrow_mut().routes.remove(&target);
            // R296：路径质量恢复后主动回收 transit（撤下转接候选地址，后续连接不再选用）。
            self.transport.transit_release(target);
            self.record_connectivity_event("transit.released", Some(target), Some("transit"), None, "released", Some("路径质量恢复，主动回收转接".into()));
        }
        // R290-A5：没有任何活跃 peer 时不发 RPC/不空转，只记录原因并释放 pending。
        if peers.is_empty() {
            for target in plan.missing {
                self.note_request_denial(
                    target,
                    "no_active_peer",
                    "没有活跃连接，无法发起自动转接（等待共享中继/直连恢复）".into(),
                );
                self.connectivity.borrow_mut().auto.clear_pending(target);
            }
            return;
        }
        // R252/R290：活跃慢路径评估、续期与无路径恢复并行；各自不触碰现有连接。
        let evals = plan.evaluate.into_iter().map(|(t, rtt)| async move {
            (t, rtt, self.transit_auto_evaluate(t, rtt, false).await)
        });
        let renews = plan.renew.into_iter().map(|(t, via)| async move {
            (t, self.transit_to(t, Some(via)).await)
        });
        let recovers = plan.missing.into_iter().map(|t| async move {
            (t, self.transit_auto_evaluate(t, None, true).await)
        });
        let (eval_results, renew_results, recover_results) = tokio::join!(
            join_all(evals),
            join_all(renews),
            join_all(recovers)
        );
        let now = self.system.now().0;
        for (target, current_rtt, result) in eval_results {
            match result {
                Ok(true) => {}
                Ok(false) => {
                    let mut st = self.connectivity.borrow_mut();
                    let settings = st.auto_settings;
                    st.auto.evaluated_no_benefit(now, &settings, target, current_rtt);
                }
                Err(e) => {
                    let mut st = self.connectivity.borrow_mut();
                    let settings = st.auto_settings;
                    st.auto.dial_failed(now, &settings, target);
                    if e.code == ErrorCode::Denied || e.message.contains("拒绝") || e.message.contains("排队") || e.message.contains("软上限") {
                        st.auto.note_shared_denial(now, &settings);
                    }
                }
            }
        }
        for (target, result) in recover_results {
            match result {
                Ok(true) => {}
                Ok(false) => {
                    let mut st = self.connectivity.borrow_mut();
                    let settings = st.auto_settings;
                    st.auto.evaluated_no_benefit(now, &settings, target, None);
                }
                Err(e) => {
                    let mut st = self.connectivity.borrow_mut();
                    let settings = st.auto_settings;
                    st.auto.dial_failed(now, &settings, target);
                    if e.code == ErrorCode::Denied || e.message.contains("拒绝") || e.message.contains("排队") || e.message.contains("软上限") {
                        st.auto.note_shared_denial(now, &settings);
                    }
                }
            }
        }
        for (target, result) in renew_results {
            if let Err(e) = result {
                {
                    let mut st = self.connectivity.borrow_mut();
                    st.auto.renew_failed(target);
                    st.routes.remove(&target);
                }
                self.transport.transit_release(target);
                self.record_connectivity_event("transit.denied", Some(target), Some("transit"), None, "renew_failed", Some(e.message.clone()));
            }
        }
    }

    async fn follow_connectivity_state(&self) {
        loop {
            self.apply_members();
            self.migrate_transit_default().await;
            self.apply_connectivity().await;
            if self.observe_connectivity() {
                // home relay 换了：重新通告名册和当前地址提示（R127）。
                let _ = self.broadcast_roster(None).await;
            }
            tokio::time::sleep(FOLLOW_EVERY).await;
        }
    }

    async fn follow_connectivity_sync(&self) {
        let mut offset = 0;
        // 用设备标识稳定错峰，避免启动或断网恢复后同时发起对账。
        let cadence = CONFIG_SYNC_EVERY + Duration::from_millis(u64::from(self.me().0[0]) * 4);
        loop {
            let root = self.trust.borrow().root;
            if let (Some(roster), Some(root)) = (self.roster(), root) {
                let me = self.me();
                let peers: Vec<_> = roster.devices.iter().filter(|d| d.node_id != me).collect();
                if !peers.is_empty() {
                    let start = offset % peers.len();
                    let count = peers.len().min(CONFIG_SYNC_FANOUT);
                    offset = (start + count) % peers.len();
                    let results = join_all((0..count).map(|index| {
                        let peer = peers[(start + index) % peers.len()].node_id;
                        async move {
                            let body = Request::Connectivity(ConnectivityRequest::ConfigSync);
                            tokio::time::timeout(REQUEST_TIMEOUT, self.request_once(peer, Proto::Rpc, Principal::Device, body)).await
                        }
                    })).await;
                    let candidates = results.into_iter().filter_map(|reply| match reply {
                        Ok(Ok((Response::Connectivity(ConnectivityResponse::Config(Some(config))), _))) => Some(config),
                        _ => None,
                    });
                    match freshest_connectivity(self.signed_connectivity().as_ref(), candidates, &root) {
                        Ok(Some(config)) => { let _ = self.adopt_connectivity(&config); }
                        Ok(None) => {}
                        Err(revision) if self.trust.borrow().root == Some(root) => self.note_config_conflict(root, revision),
                        Err(_) => {}
                    }
                }
            }
            tokio::time::sleep(cadence).await;
        }
    }

    fn conflicting_config_revision(&self, root: PublicKey) -> Option<u64> {
        self.connectivity.borrow().config_conflict.filter(|(key, _)| *key == root).map(|(_, revision)| revision)
    }

    /// 只有已验证的根签名确认分叉时才进入冻结状态。已经观测到的分叉不会因为
    /// 下一批候选只返回其中一份配置，或节点重启，而被误认为已解决。
    fn note_config_conflict(&self, root: PublicKey, revision: u64) {
        if self.conflicting_config_revision(root).is_some_and(|known| known >= revision) {
            return;
        }
        let conflict = (root, revision);
        self.connectivity.borrow_mut().config_conflict = Some(conflict);
        let persisted = save(&self.system, KEY_CONFIG_CONFLICT, &conflict);
        let detail = match persisted {
            Ok(()) => format!("发现同一根签名的修订 {revision} 存在不同配置；保留现有版本"),
            Err(e) => format!("修订 {revision} 冲突记录持久化失败（本次运行仍拒绝该修订）：{e}"),
        };
        self.record_connectivity_event("config.revision.conflict", None, None, None, "failed", Some(detail));
    }

    /// 返回 home relay 是否换了。
    fn observe_connectivity(&self) -> bool {
        for e in self.transport.take_events() {
            self.record_connectivity_event(e.kind, e.node, e.path, e.candidate, e.result, e.detail);
        }
        let admission = self.transport.member_relay_admission();
        let admission_detail = {
            let mut st = self.connectivity.borrow_mut();
            new_relay_admission_detail(&mut st.relay_admission_seen, &admission)
        };
        if let Some(detail) = admission_detail {
            self.record_connectivity_event("relay.admission.denied", None, Some("relay"), None, "denied", Some(detail));
        }
        let runtime = self.transport.relay_runtime();
        let home: BTreeSet<String> = runtime.iter().filter(|r| r.home && r.connected).map(|r| r.url.clone()).collect();
        let unhealthy: BTreeSet<String> = runtime.iter().filter(|r| r.last_error.is_some() && !r.connected).map(|r| r.url.clone()).collect();
        let (old_home, old_unhealthy) = {
            let st = self.connectivity.borrow();
            (st.home.clone(), st.unhealthy.clone())
        };
        // R268 / F5: 存在自有中继池却用了公共后备中继（如 win 用上 EU 公共中继）→ 显式告警。
        let unexpected_relay = unexpected_home_relays(&runtime);
        let old_unexpected_relay = self.connectivity.borrow().unexpected_relay.clone();
        for url in unexpected_relay.difference(&old_unexpected_relay) {
            self.record_connectivity_event(
                "relay.unexpected",
                None,
                Some("relay"),
                Some(url.clone()),
                "unexpected",
                Some("自建中继全部不可用，公共后备接管（公共后备档低于自有候选；自有恢复后新路径回自有优先档）".into()),
            );
        }
        for url in old_unexpected_relay.difference(&unexpected_relay) {
            self.record_connectivity_event(
                "relay.unexpected.recovered",
                None,
                Some("relay"),
                Some(url.clone()),
                "recovered",
                None,
            );
        }
        self.connectivity.borrow_mut().unexpected_relay = unexpected_relay;
        let home_changed = home != old_home && !home.is_empty() && !old_home.is_empty();
        // R289：`relay.home.changed` 事件类型保留于 wire/JSON 兼容，但池/故障路径不再发出
        // （内部无用户可见 home 单点）；候选 unhealthy/recovered 只由传输层状态迁移各记一次，
        // 这里不再从运行时快照重复合成，避免同一迁移双事件。
        let _ = (&old_unhealthy, &unhealthy);
        let rv = self.transport.rendezvous_runtime();
        let down: BTreeSet<String> = rv
            .iter()
            .filter(|r| match (&r.error, r.ok_ago_ms) {
                (Some((err_ago, _)), Some(ok_ago)) => *err_ago < ok_ago,
                (Some(_), None) => true,
                _ => false,
            })
            .map(|r| r.url.clone())
            .collect();
        let old_down = self.connectivity.borrow().rendezvous_down.clone();
        for url in down.difference(&old_down) {
            let detail = rv.iter().find(|r| &r.url == url).and_then(|r| r.error.as_ref().map(|e| e.1.clone()));
            self.record_connectivity_event("rendezvous.unreachable", None, None, Some(url.clone()), "failed", detail);
        }
        for url in old_down.difference(&down) {
            self.record_connectivity_event("rendezvous.recovered", None, None, Some(url.clone()), "recovered", None);
        }
        let peers: HashMap<NodeId, &'static str> = self.transport.active_peers().into_iter().map(|(n, k, _)| (n, k)).collect();
        let old_peers = self.connectivity.borrow().peer_paths.clone();
        for (node, kind) in &peers {
            if let Some(old) = old_peers.get(node) {
                if old != kind {
                    self.record_connectivity_event("path.changed", Some(*node), Some(kind), None, "changed", Some(format!("{old} → {kind}")));
                }
            }
        }
        let mut st = self.connectivity.borrow_mut();
        st.home = home;
        st.unhealthy = unhealthy;
        st.rendezvous_down = down;
        st.peer_paths = peers;
        home_changed
    }

    /// 收到别的设备推来的连接配置：只靠根签名证明自己。
    pub(crate) fn adopt_connectivity(&self, candidate: &SignedConnectivityConfig) -> Result<(), WireError> {
        let root = self.trust.borrow().root.ok_or_else(|| err(ErrorCode::InvalidState, "本机还没有加入任何网络"))?;
        let current = self.signed_connectivity().filter(|c| c.verify(&root).is_ok());
        if current.as_ref().is_some_and(|c| c.config.revision == candidate.config.revision && c.config != candidate.config) {
            candidate.verify(&root).map_err(|e| err(ErrorCode::InvalidInput, e.to_string()))?;
            self.note_config_conflict(root, candidate.config.revision);
            let detail = format!("发现修订 {} 的根签名配置互相冲突，保留现有配置", candidate.config.revision);
            return Err(err(ErrorCode::InvalidInput, detail));
        }
        candidate.accept_update(current.as_ref(), &root).map_err(|e| err(ErrorCode::InvalidInput, e.to_string()))?;
        if self.conflicting_config_revision(root).is_some_and(|revision| candidate.config.revision <= revision) {
            return Err(err(ErrorCode::InvalidInput, "连接配置的修订尚未越过已记录的根签名冲突"));
        }
        save(&self.system, KEY_CONNECTIVITY, candidate).map_err(internal)?;
        self.connectivity.borrow_mut().config = Some(candidate.clone());
        Ok(())
    }

    /// 根轮换（R75）时把现有连接配置内容原样以新根重签（R126）：
    /// 配置由根签名，换根后旧签名失效；不重签的话全网会静默回落默认策略，
    /// 管理员显式设的 transit disabled/deny 名单会被默认策略翻转。
    /// 本机没有配置、或存的配置不属于旧根/签名无效时返回 None：
    /// 不凭空签发、不中断轮换，保持回落默认的现状。
    pub(crate) fn resign_connectivity_for_rotation(
        &self,
        old_root: &SecretKey,
        new_root: &SecretKey,
        roster_version: u64,
    ) -> Result<Option<SignedConnectivityConfig>, WireError> {
        resign_connectivity(
            self.signed_connectivity().as_ref(),
            old_root,
            new_root,
            roster_version,
            self.system.now(),
            self.conflicting_config_revision(old_root.public()),
        )
    }

    /// 管理设备：在当前配置上修改并签发新版本，推送给各设备。
    async fn issue_connectivity(
        &self,
        change: impl FnOnce(&mut ConnectivityConfig) -> Result<(), WireError>,
    ) -> Result<(u64, u32, Vec<String>), WireError> {
        let root = self.admin_key()?;
        let roster = self.roster().ok_or_else(|| err(ErrorCode::InvalidState, "本机没有名册"))?;
        let mut config = self
            .connectivity_config()
            .unwrap_or_else(|| ConnectivityConfig::empty(root.public(), roster.version, self.system.now()));
        change(&mut config)?;
        config.revision = config.revision.max(self.conflicting_config_revision(root.public()).unwrap_or(0))
            .checked_add(1).ok_or_else(|| err(ErrorCode::InvalidInput, "连接配置修订号已到上限"))?;
        config.roster_version = roster.version;
        config.issued_at = self.system.now();
        config.network_root = root.public();
        config.validate().map_err(|e| err(ErrorCode::InvalidInput, e.to_string()))?;
        let signed = config.sign(&root);
        save(&self.system, KEY_CONNECTIVITY, &signed).map_err(internal)?;
        self.connectivity.borrow_mut().config = Some(signed);
        self.apply_connectivity().await;
        let (pushed, unreachable) = self.broadcast_connectivity().await;
        Ok((self.connectivity_revision().unwrap_or(0), pushed, unreachable))
    }

    pub(crate) async fn push_connectivity(&self, to: NodeId) -> io::Result<()> {
        let Some(config) = self.signed_connectivity() else { return Ok(()) };
        let body = Request::Connectivity(ConnectivityRequest::ConfigPush { config });
        match self.request_once(to, Proto::Rpc, Principal::Device, body).await?.0 {
            Response::Ok => Ok(()),
            Response::Error(e) if e.code == ErrorCode::InvalidInput && e.message.contains("不比当前") => Ok(()),
            other => Err(io::Error::other(format!("推送连接配置失败：{other:?}"))),
        }
    }

    pub(crate) async fn broadcast_connectivity(&self) -> (u32, Vec<String>) {
        let Some(roster) = self.roster() else { return (0, vec![]) };
        let targets: Vec<Device> = roster.devices.into_iter().filter(|d| d.node_id != self.me()).collect();
        let results = join_all(targets.iter().map(|d| async move {
            matches!(tokio::time::timeout(REQUEST_TIMEOUT, self.push_connectivity(d.node_id)).await, Ok(Ok(())))
        }))
        .await;
        let mut pushed = 0;
        let mut unreachable = Vec::new();
        for (d, ok) in targets.iter().zip(results) {
            if ok {
                pushed += 1;
            } else {
                unreachable.push(d.name.clone());
            }
        }
        (pushed, unreachable)
    }

    fn is_admin_device(&self, node: NodeId) -> bool {
        self.roster().and_then(|r| r.device(node).map(|d| d.role == DeviceRole::Admin)).unwrap_or(false)
    }

    /// 管理诊断权限：管理设备，或被授予了 ReadDiagnostics 的设备（R124 的管理授权）。
    fn may_read_diagnostics(&self, peer: NodeId) -> bool {
        self.is_admin_device(peer)
            || self.require_management_scope(peer, nexus_wire::management::ManagementScope::ReadDiagnostics).is_ok()
    }

    /// 节点间的连通性请求。
    pub(crate) fn handle_connectivity_rpc(&self, peer: NodeId, principal: &Principal, req: ConnectivityRequest) -> Response {
        // 连接配置推送只靠根签名证明自己（和名册推送一样）。
        if let ConnectivityRequest::ConfigPush { config } = &req {
            return match self.adopt_connectivity(config) {
                Ok(()) => Response::Ok,
                Err(e) => Response::Error(e),
            };
        }
        let Some(roster) = self.roster() else {
            return Response::Error(err(ErrorCode::Denied, "本机还没有加入任何网络"));
        };
        if roster.device(peer).is_none() {
            return Response::Error(err(ErrorCode::Denied, "对方不在本机的名册里"));
        }
        // 转接、准入、诊断都是设备级权限：agent 凭据一律拒绝（设计 §6.3、§9.4）。
        if !matches!(principal, Principal::Device) {
            if let ConnectivityRequest::TransitDial { .. } = req {
                self.note_transit_denial(peer, "agent 凭据不能发起转接");
            }
            return Response::Error(err(ErrorCode::Denied, "连通性请求只接受设备身份，agent 凭据不能使用"));
        }
        match req {
            ConnectivityRequest::ConfigPush { .. } => Response::Error(internal("已处理")),
            ConnectivityRequest::ConfigSync => Response::Connectivity(ConnectivityResponse::Config(self.signed_connectivity())),
            ConnectivityRequest::RelayProbeAdmit { relay_id, keys, ttl_ms } => {
                if !self.is_admin_device(peer) {
                    return Response::Error(err(ErrorCode::Denied, "只有管理设备能请求探测准入"));
                }
                if keys.len() > 2 {
                    return Response::Error(err(ErrorCode::InvalidInput, "最多准入两个探测端点"));
                }
                let ttl_ms = ttl_ms.min(PROBE_ADMIT_MS);
                self.transport.admit_probe(&keys, ttl_ms);
                self.record_connectivity_event("relay.probe.admitted", Some(peer), Some("relay"), Some(relay_id), "ok", None);
                Response::Connectivity(ConnectivityResponse::ProbeAdmitted { until: Timestamp(self.system.now().0 + ttl_ms) })
            }
            ConnectivityRequest::TransitDial { target, ttl_ms } => self.serve_transit_dial(peer, target, ttl_ms),
            ConnectivityRequest::Reachability { target } => {
                if target.is_none() && !self.may_read_diagnostics(peer) {
                    return Response::Error(err(ErrorCode::Denied, "完整可达性矩阵只对管理诊断权限开放"));
                }
                let ad = self.reachability_advertisement();
                Response::Connectivity(ConnectivityResponse::Reachability(match (ad, target) {
                    (Some(ad), Some(t)) => {
                        // 普通成员只拿到与目标相关的最小候选集：重新签一份只含目标的。
                        self.device_key().ok().map(|key| ad.advertisement.only(t).sign(&key))
                    }
                    (ad, None) => ad,
                    (None, Some(_)) => None,
                }))
            }
            ConnectivityRequest::Diagnostics => {
                if !self.may_read_diagnostics(peer) {
                    return Response::Error(err(ErrorCode::Denied, "读取连通性诊断需要管理诊断权限"));
                }
                Response::Connectivity(ConnectivityResponse::Diagnostics(Box::new(self.local_diagnostics())))
            }
            ConnectivityRequest::JoinPending { node } => {
                if roster.device(node).is_some() {
                    return Response::Ok;
                }
                let expires = Timestamp(self.system.now().0 + JOIN_CODE_TTL_MS);
                self.connectivity.borrow_mut().join_via.insert(node, (peer, expires));
                self.record_connectivity_event("gateway.join.pending", Some(node), None, Some(peer.to_string()), "pending", None);
                Response::Ok
            }
            ConnectivityRequest::GatewayJoin { .. } => {
                Response::Error(err(ErrorCode::InvalidInput, "经网关入网的请求只走加入协议"))
            }
            ConnectivityRequest::JoinForward { .. } => Response::Error(internal("转交邀请在异步路径处理")),
        }
    }

    /// 要联网才能回答的连通性请求：网关收下新设备的加入请求、把管理设备的邀请转交给它（R135）。
    pub(crate) async fn handle_connectivity_async(&self, peer: NodeId, req: ConnectivityRequest) -> Response {
        let result = match req {
            ConnectivityRequest::GatewayJoin { code, short } => self.gateway_accept(peer, &code, short).await,
            ConnectivityRequest::JoinForward { target, nonce, roster, addrs } => {
                self.gateway_forward(peer, target, nonce, roster, addrs).await
            }
            _ => Err(err(ErrorCode::InvalidInput, "这个连通性请求不走异步路径")),
        };
        result.unwrap_or_else(Response::Error)
    }

    async fn gateway_accept(&self, peer: NodeId, code: &str, short: Option<([u8; 32], Vec<u8>)>) -> Result<Response, WireError> {
        if !self.connectivity.borrow().gateway {
            return Err(err(ErrorCode::Denied, "这台设备没有打开 LAN Gateway（daemon --gateway）"));
        }
        let roster = self.roster().ok_or_else(|| err(ErrorCode::InvalidState, "网关还没有加入任何网络"))?;
        let code = JoinCode::decode(code).ok_or_else(|| err(ErrorCode::InvalidInput, "加入码格式不对"))?;
        // 只转交新设备自己的加入码：不能借网关替别人发起加入。
        if code.node_id != peer {
            return Err(err(ErrorCode::Denied, "加入码不是发起连接的这台设备的"));
        }
        if roster.device(peer).is_some() {
            return Err(err(ErrorCode::InvalidState, "这台设备已经在网络里"));
        }
        let expires = Timestamp(self.system.now().0 + JOIN_CODE_TTL_MS);
        self.connectivity.borrow_mut().gateway_pending.insert(peer, expires);
        self.transport.add_hint(peer, &code.addr);
        let short_code_error = match short {
            None => None,
            Some((seed, sealed)) => match tokio::time::timeout(self.transport.egress_timeout(REQUEST_TIMEOUT), self.transport.rendezvous_put(seed, sealed)).await {
                Ok(Ok(())) => None,
                Ok(Err(e)) => Some(format!("网关连不上碰头服务：{e}")),
                Err(_) => Some("网关连接碰头服务超时".to_string()),
            },
        };
        // 告诉管理设备新设备在这里等着；管理设备就是本机时直接记下。
        let mut told = 0;
        for admin in roster.devices.iter().filter(|d| d.role == DeviceRole::Admin) {
            if admin.node_id == self.me() {
                self.connectivity.borrow_mut().join_via.insert(peer, (self.me(), expires));
                told += 1;
                continue;
            }
            let body = Request::Connectivity(ConnectivityRequest::JoinPending { node: peer });
            if let Ok(Ok((Response::Ok, _))) =
                tokio::time::timeout(REQUEST_TIMEOUT, self.request_once(admin.node_id, Proto::Rpc, Principal::Device, body)).await
            {
                told += 1;
            }
        }
        let detail = format!("名字 {}，已通知 {told} 台管理设备", code.name);
        self.record_connectivity_event("gateway.join.accepted", Some(peer), None, None, "ok", Some(detail));
        Ok(Response::Connectivity(ConnectivityResponse::GatewayAccepted { short_code_error }))
    }

    async fn gateway_forward(
        &self,
        peer: NodeId,
        target: NodeId,
        nonce: [u8; 16],
        roster: nexus_core_proto::roster::SignedRoster,
        addrs: AddrHints,
    ) -> Result<Response, WireError> {
        if !self.is_admin_device(peer) {
            return Err(err(ErrorCode::Denied, "只有管理设备能经网关转交邀请"));
        }
        let pending = self.connectivity.borrow().gateway_pending.get(&target).copied();
        if !pending.is_some_and(|exp| self.system.now() < exp) {
            return Err(err(ErrorCode::NotFound, "这台设备没有经本网关等待入网，或者已经过期"));
        }
        // 网关也验证一遍：邀请必须是本网络根签名的、包含新设备和网关自己的名册。
        let root = self.trust.borrow().root.ok_or_else(|| err(ErrorCode::InvalidState, "网关没有网络根"))?;
        let verified = roster.verify(&root).map_err(|e| err(ErrorCode::InvalidInput, e.to_string()))?;
        if verified.device(target).is_none() || verified.device(self.me()).is_none() {
            return Err(err(ErrorCode::InvalidInput, "邀请的名册里没有新设备或网关"));
        }
        let offer = Request::JoinOffer { nonce, roster, addrs };
        let reply = tokio::time::timeout(REQUEST_TIMEOUT * 2, self.request_once(target, Proto::Join, Principal::Device, offer)).await;
        let response = match reply {
            Ok(Ok((r, _))) => r,
            Ok(Err(e)) => return Err(err(ErrorCode::Unreachable, format!("网关连不上新设备：{e}"))),
            Err(_) => return Err(err(ErrorCode::Unreachable, "网关连接新设备超时")),
        };
        let ok = matches!(response, Response::Ok);
        if ok {
            self.connectivity.borrow_mut().gateway_pending.remove(&target);
        }
        self.record_connectivity_event("gateway.join.forwarded", Some(target), None, None, if ok { "ok" } else { "failed" }, None);
        Ok(response)
    }

    /// 管理设备：新设备在哪个网关等着（R135）。
    pub(crate) fn join_gateway_for(&self, node: NodeId) -> Option<NodeId> {
        let now = self.system.now();
        self.connectivity.borrow().join_via.get(&node).filter(|(_, exp)| now < *exp).map(|(gw, _)| *gw)
    }

    pub(crate) fn join_via_done(&self, node: NodeId) {
        self.connectivity.borrow_mut().join_via.remove(&node);
    }

    /// 本机打开 LAN Gateway（`daemon --gateway`，R135）。
    pub fn enable_gateway(&self) {
        self.connectivity.borrow_mut().gateway = true;
    }

    /// 本机的网关票据。
    pub fn gateway_ticket(&self) -> String {
        gateway_ticket(self.me(), &self.transport.local_hint())
    }

    /// 新设备经网关入网（R135）：加入码交给网关，短码由网关代发到碰头服务。
    /// 之后的批准、名册验证和直接加入完全一样，只是邀请由网关转交。
    async fn join_via(&self, via: &str) -> Result<CtlResponse, WireError> {
        let (gateway, hint) = parse_gateway_ticket(via)
            .ok_or_else(|| err(ErrorCode::InvalidInput, format!("网关票据格式不对（应以 {GATEWAY_TICKET_PREFIX} 开头）")))?;
        if gateway == self.me() {
            return Err(err(ErrorCode::InvalidInput, "不能经本机自己入网"));
        }
        self.transport.add_hint(gateway, &hint);
        let (code, short, keys, sealed, expires_at) = self.prepare_join(Some(gateway)).await?;
        let body = Request::Connectivity(ConnectivityRequest::GatewayJoin { code: code.encode(), short: Some((keys.seed, sealed)) });
        let reply = tokio::time::timeout(REQUEST_TIMEOUT * 2, self.request_once(gateway, Proto::Join, Principal::Device, body)).await;
        let short_code_error = match reply {
            Ok(Ok((Response::Connectivity(ConnectivityResponse::GatewayAccepted { short_code_error }), _))) => short_code_error,
            Ok(Ok((Response::Error(e), _))) => return Err(err(e.code, format!("网关拒绝：{}", e.message))),
            Ok(Ok((other, _))) => return Err(internal(format!("网关的回应无法理解：{other:?}"))),
            Ok(Err(e)) => return Err(err(ErrorCode::Unreachable, format!("连不上网关：{e}"))),
            Err(_) => return Err(err(ErrorCode::Unreachable, "连接网关超时")),
        };
        let short_code = match short_code_error {
            None => {
                if let Some(p) = self.pending_join.borrow_mut().as_mut().filter(|p| p.nonce == code.nonce) {
                    p.short_seed = Some(keys.seed);
                }
                Some(short.display())
            }
            Some(_) => None,
        };
        Ok(CtlResponse::JoinCode { code: code.encode(), short_code, short_code_error, expires_at })
    }

    fn device_key(&self) -> io::Result<SecretKey> {
        load_or_create_device_key(&self.system)
    }

    fn note_transit_denial(&self, peer: NodeId, why: &str) {
        self.audit_transit(peer, self.me(), false);
        {
            let mut st = self.connectivity.borrow_mut();
            st.transit_denied += 1;
            st.last_denial = Some(why.to_string());
            st.last_denial_scope = DenialScope::Server;
        }
        self.record_connectivity_event("transit.denied", Some(peer), Some("transit"), None, "denied", Some(why.to_string()));
    }

    /// R290：记录发起方请求侧拒绝原因。不递增承担方 `transit_denied` 计数；
    /// 同一目标同类别/详情不重复刷事件（同一退避/冷却窗口最多一条）。
    fn note_request_denial(&self, target: NodeId, category: &'static str, detail: String) {
        let now = self.system.now().0;
        let emit = {
            let mut st = self.connectivity.borrow_mut();
            record_requester_denial_state(&mut st, target, category, &detail, now)
        };
        if emit {
            self.record_connectivity_event("transit.denied", Some(target), Some("transit"), Some(target.short()), category, Some(detail));
        }
    }

    /// 转接节点：验证请求方、目标、网络归属、管理策略和本机设置，签发短期凭证。
    fn serve_transit_dial(&self, peer: NodeId, target: NodeId, ttl_ms: u64) -> Response {
        self.record_connectivity_event("transit.requested", Some(peer), Some("transit"), Some(target.short()), "requested", None);
        let Some(roster) = self.roster() else { return Response::Error(err(ErrorCode::Denied, "本机没有名册")) };
        let deny = |why: &str| {
            self.note_transit_denial(peer, why);
            Response::Error(err(ErrorCode::Denied, why.to_string()))
        };
        if roster.device(target).is_none() {
            return deny("目标不在本网络的名册里");
        }
        let policy = self.transit_policy();
        if !policy.requests_allowed {
            return deny("网络策略不允许成员发起转接");
        }
        if !policy.server_authorized(self.me()) {
            return deny("管理策略没有授权本机承担转接");
        }
        let local = self.connectivity.borrow().transit.clone();
        if !local.enabled {
            return deny("本机没有打开转接服务（nexus transit enable）");
        }
        let ttl_ms = ttl_ms.clamp(1_000, TRANSIT_CAPABILITY_MAX_TTL_MS);
        if let Err(e) = self.transport.transit_authorize(peer, target, ttl_ms) {
            if e.kind() == io::ErrorKind::WouldBlock || e.to_string().contains("排队") {
                // R296：软上限排队不是拒绝，不递增 denied、不发 transit.denied 风暴。
                self.record_connectivity_event(
                    "transit.queued",
                    Some(peer),
                    Some("transit"),
                    Some(target.short()),
                    "queued",
                    Some(e.to_string()),
                );
                return Response::Error(err(ErrorCode::Unreachable, e.to_string()));
            }
            return deny(&e.to_string());
        }
        let Ok(key) = self.device_key() else { return Response::Error(internal("读不到本机设备密钥")) };
        let Some(network_root) = self.trust.borrow().root else { return deny("本机没有根") };
        let mut nonce = [0u8; 16];
        self.system.random(&mut nonce);
        let now = self.system.now();
        let capability = TransitCapability {
            network_root,
            requester: peer,
            target,
            transit: self.me(),
            issued_at: now,
            not_after: Timestamp(now.0 + ttl_ms),
            nonce,
            limits: local.limits,
        }
        .sign(&key);
        self.audit_transit(peer, target, true);
        self.record_connectivity_event("transit.established", Some(peer), Some("transit"), Some(target.short()), "established", None);
        Response::Connectivity(ConnectivityResponse::TransitGranted { capability })
    }

    /// 转接审计：只记元数据（请求方、目标、转接节点、时间、结果），不含业务内容。
    fn audit_transit(&self, requester: NodeId, target: NodeId, allowed: bool) {
        let Some(roster) = self.roster() else { return };
        let me = roster.device(self.me()).map(|d| d.name.clone()).unwrap_or_default();
        let target_name = roster.device(target).map(|d| d.name.clone()).unwrap_or_else(|| target.short());
        let event = nexus_core_proto::authz::AuditEvent {
            at: self.system.now(),
            peer: requester,
            principal: nexus_core_proto::authz::PrincipalRef::Device(requester),
            capability: "net.transit".into(),
            resource: format!("{me}/transit/{target_name}"),
            outcome: if allowed {
                nexus_core_proto::authz::Outcome::Allow
            } else {
                nexus_core_proto::authz::Outcome::Deny(nexus_core_proto::authz::DenyReason::NoMatchingGrant)
            },
        };
        self.audit(&roster, &event);
    }

    /// 本机的可达性通告：只基于实际活跃连接，周期不短于 30 秒，过期即失效。
    fn reachability_advertisement(&self) -> Option<SignedReachability> {
        let root = self.trust.borrow().root?;
        let now = self.system.now();
        if let Some(cached) = &self.connectivity.borrow().reachability {
            if now.millis_since(cached.advertisement.observed_at) < REACHABILITY_MIN_PERIOD_MS && now < cached.advertisement.expires_at {
                return Some(cached.clone());
            }
        }
        let roster = self.roster()?;
        let entries = self
            .transport
            .active_peers()
            .into_iter()
            .filter(|(n, _, _)| roster.device(*n).is_some())
            .map(|(target, path, rtt_ms)| ReachabilityEntry { target, path: path.to_string(), rtt_ms })
            .collect();
        let transit_available = self.connectivity.borrow().applied.as_ref().is_some_and(|a| a.2);
        let ad = ReachabilityAdvertisement {
            network_root: root,
            publisher: self.me(),
            observed_at: now,
            expires_at: Timestamp(now.0 + REACHABILITY_TTL_MS),
            transit_available,
            entries,
        }
        .sign(&self.device_key().ok()?);
        self.connectivity.borrow_mut().reachability = Some(ad.clone());
        Some(ad)
    }

    /// 发起方：向 `via`（或自动选的共同邻居）请求转接，然后经它连到 `target`。
    pub(crate) async fn transit_to(&self, target: NodeId, via: Option<NodeId>) -> Result<NodeId, WireError> {
        let roster = self.roster().ok_or_else(|| err(ErrorCode::InvalidState, "本机还没有加入任何网络"))?;
        let root = self.trust.borrow().root.ok_or_else(|| err(ErrorCode::InvalidState, "本机没有根"))?;
        if let Some(cfg) = self.connectivity_config() {
            if !cfg.transit_policy.requests_allowed {
                let msg = "网络策略不允许成员发起转接";
                self.note_request_denial(target, "transit_denied", msg.to_string());
                return Err(err(ErrorCode::Denied, msg));
            }
        }
        let candidates: Vec<NodeId> = match via {
            Some(v) => vec![v],
            None => self
                .transit_candidates(target, &roster, &root)
                .await
                .into_iter()
                .map(|(n, _)| n)
                .collect(),
        };
        self.transit_dial_candidates(target, candidates, via.is_none(), &root).await.map(|(via, _)| via)
    }

    /// R252 自动选路评估：查候选预测往返，只对收益达标的候选拨号（按预测升序）。
    /// 返回 `Ok(true)` 已拨通、`Ok(false)` 无达标候选（不拨号、保持当前路径）。
    async fn transit_auto_evaluate(
        &self,
        target: NodeId,
        current_rtt: Option<u32>,
        recovery: bool,
    ) -> Result<bool, WireError> {
        let roster = self.roster().ok_or_else(|| err(ErrorCode::InvalidState, "本机还没有加入任何网络"))?;
        let root = self.trust.borrow().root.ok_or_else(|| err(ErrorCode::InvalidState, "本机没有根"))?;
        if let Some(cfg) = self.connectivity_config() {
            if !cfg.transit_policy.requests_allowed {
                return Ok(false);
            }
        }
        let settings = self.connectivity.borrow().auto_settings;
        let all_candidates = self.transit_candidates(target, &roster, &root).await;
        if all_candidates.is_empty() {
            let active_peers = self.transport.active_peers();
            if active_peers.is_empty() {
                self.note_request_denial(
                    target,
                    "no_active_peer",
                    "没有活跃连接，无法发起自动转接（等待共享中继/直连恢复）".into(),
                );
            } else {
                self.note_request_denial(
                    target,
                    "no_transit_candidate",
                    "没有可用的共同邻居通告目标（无转接候选）".into(),
                );
            }
            return Ok(false);
        }
        let ranked: Vec<(NodeId, Option<u32>)> = all_candidates
            .into_iter()
            .filter(|(_, predicted)| {
                crate::transit_auto::TransitAuto::auto_candidate_allowed(
                    recovery,
                    &settings,
                    current_rtt,
                    *predicted,
                )
            })
            .collect();
        if ranked.is_empty() {
            return Ok(false);
        }
        let predicted_of: std::collections::HashMap<NodeId, Option<u32>> =
            ranked.iter().copied().collect();
        let candidates: Vec<NodeId> = ranked.into_iter().map(|(n, _)| n).collect();
        let (via, udp) = self.transit_dial_candidates(target, candidates, true, &root).await?;
        // R252：活跃慢路径的收益门按 UDP 数据面预测；无路径恢复（R290）不套收益门，
        // 也不因只通可靠流而回收刚建立的路由。
        if !recovery && !udp {
            let predicted = predicted_of.get(&via).copied().flatten().map(|p| p.saturating_add(50));
            if !crate::transit_auto::predicted_benefit_ok(&settings, current_rtt, predicted) {
                {
                    let mut st = self.connectivity.borrow_mut();
                    st.routes.remove(&target);
                    st.auto.renew_failed(target);
                }
                self.transport.transit_release(target);
                return Ok(false);
            }
        }
        self.connectivity.borrow_mut().auto.mark_auto(target);
        Ok(true)
    }

    /// 按序向候选转接节点申请授权并把转接路径加入已有连接（make-before-break：
    /// 只加路径、从不先删旧路径；全部失败时现有连接不受影响）。
    async fn transit_dial_candidates(
        &self,
        target: NodeId,
        candidates: Vec<NodeId>,
        auto: bool,
        root: &PublicKey,
    ) -> Result<(NodeId, bool), WireError> {
        if candidates.is_empty() {
            let (category, detail) = if self.transport.active_peers().is_empty() {
                ("no_active_peer", "没有活跃连接，无法发起转接（等待共享中继/直连恢复）".to_string())
            } else {
                ("no_transit_candidate", "没有可以承担转接、且当前连着目标的共同邻居（可达性通告为空或已过期）".to_string())
            };
            self.note_request_denial(target, category, detail.clone());
            return Err(err(ErrorCode::Unreachable, detail));
        }
        let count = candidates.len();
        let mut last = None;
        // R188：自动选时，拿到授权但转接 UDP 没打通（例如转接节点在 NAT 后面）的先记下，继续试后面的候选；
        // 都不能走 UDP 时退回第一个可用的（经可靠流转接）。
        let mut fallback: Option<(NodeId, u64)> = None;
        for (i, b) in candidates.into_iter().enumerate() {
            let ttl_ms = self.connectivity.borrow().auto_settings.ttl_ms;
            let body = Request::Connectivity(ConnectivityRequest::TransitDial { target, ttl_ms });
            let resp = tokio::time::timeout(REQUEST_TIMEOUT, self.request_once(b, Proto::Rpc, Principal::Device, body)).await;
            match resp {
                Ok(Ok((Response::Connectivity(ConnectivityResponse::TransitGranted { capability }), _))) => {
                    let now = self.system.now();
                    let granted_ttl = match capability.verify(root, now) {
                        Ok(c) if c.transit == b && c.target == target && c.requester == self.me() => c.not_after.millis_since(c.issued_at),
                        Ok(_) => {
                            last = Some(err(ErrorCode::Denied, "转接凭证与请求不符"));
                            continue;
                        }
                        Err(e) => {
                            last = Some(err(ErrorCode::Denied, e.to_string()));
                            continue;
                        }
                    };
                    if let Err(e) = self.transport.transit_route(target, b).await {
                        last = Some(err(ErrorCode::Unreachable, format!("到转接节点的连接失败：{e}")));
                        continue;
                    }
                    let udp = self.transport.transit_udp_ready(target, b);
                    if crate::transit_auto::grant_choice(auto, udp, i + 1 < count) == crate::transit_auto::GrantChoice::KeepAsFallback {
                        fallback.get_or_insert((b, granted_ttl));
                        continue;
                    }
                    self.transit_established(target, b, granted_ttl, udp);
                    return Ok((b, udp));
                }
                Ok(Ok((Response::Error(e), _))) => last = Some(e),
                Ok(Ok((other, _))) => last = Some(internal(format!("转接节点的回应无法理解：{other:?}"))),
                Ok(Err(e)) => last = Some(err(ErrorCode::Unreachable, e.to_string())),
                Err(_) => last = Some(err(ErrorCode::Unreachable, "转接节点没有回应")),
            }
        }
        if let Some((b, granted_ttl)) = fallback {
            self.transit_established(target, b, granted_ttl, false);
            return Ok((b, false));
        }
        let e = last.unwrap_or_else(|| err(ErrorCode::Unreachable, "转接失败"));
        let detail = format!("转接请求被拒绝或不可达：{}", e.message);
        self.note_request_denial(target, "transit_denied", detail);
        Err(e)
    }

    fn transit_established(&self, target: NodeId, via: NodeId, granted_ttl: u64, udp: bool) {
        {
            let at = self.system.now().0;
            let mut st = self.connectivity.borrow_mut();
            let is_new = !st.routes.contains_key(&target);
            let settings = st.auto_settings;
            st.routes.insert(target, via);
            st.auto.granted(at, target, via, granted_ttl);
            if is_new {
                st.auto.note_new_establishment(at, &settings, target);
            }
            // R290：成功建立后清理该目标的过期拒绝原因。
            st.requester_denials.remove(&target);
            if st.requester_denials.is_empty() && st.last_denial_scope == DenialScope::Requester {
                st.last_denial = None;
                st.last_denial_scope = DenialScope::None;
            }
        }
        let detail = if udp { "UDP 数据面" } else { "可靠流" };
        self.record_connectivity_event("transit.established", Some(target), Some("transit"), Some(via.short()), "established", Some(detail.into()));
    }

    /// 自动选转接节点：向在线的其他设备查询与目标相关的可达性通告，验证签名和有效期。
    async fn transit_candidates(&self, target: NodeId, roster: &Roster, root: &PublicKey) -> Vec<(NodeId, Option<u32>)> {
        // R290：只向本机当前活跃连通的成员查询，离线成员不空等超时；单成员查询超时 3s。
        let local_rtt: HashMap<NodeId, Option<u32>> = self.transport.active_peers().into_iter().map(|(n, _, rtt)| (n, rtt)).collect();
        let others: Vec<NodeId> = roster
            .devices
            .iter()
            .map(|d| d.node_id)
            .filter(|n| *n != self.me() && *n != target && local_rtt.contains_key(n))
            .collect();
        let results = join_all(others.iter().map(|b| async move {
            let body = Request::Connectivity(ConnectivityRequest::Reachability { target: Some(target) });
            let r = tokio::time::timeout(Duration::from_secs(3), self.request_once(*b, Proto::Rpc, Principal::Device, body)).await;
            (*b, r)
        }))
        .await;
        let now = self.system.now();
        let mut out: Vec<(NodeId, Option<u32>, Option<u32>)> = Vec::new();
        for (b, r) in results {
            if let Ok(Ok((Response::Connectivity(ConnectivityResponse::Reachability(Some(ad))), _))) = r {
                if let Some(a) = ad.verify(root, now) {
                    if a.publisher == b && a.transit_available {
                        if let Some(e) = a.entries.iter().find(|e| e.target == target) {
                            out.push((b, local_rtt.get(&b).copied().flatten(), e.rtt_ms));
                        }
                    }
                }
            }
        }
        crate::transit_auto::rank_transit_candidates(out)
    }

    /// 本机的连通性诊断（R134）：配置、运行时状态、对端路径和有证据支持的归因。
    pub(crate) fn local_diagnostics(&self) -> ConnectivityDiagnostics {
        let now = self.system.now();
        let interfaces = if self.transport.has_interfaces() {
            let overrides = self.metered.borrow().clone();
            self.transport.interfaces(&overrides).into_iter().map(|i| format!("{} {}", i.name, i.addrs.join(","))).collect()
        } else {
            Vec::new()
        };
        let relays = self.relay_status_list();
        let rendezvous = self.rendezvous_status_list();
        let transit = self.transit_report();
        let active: HashMap<NodeId, (&'static str, Option<u32>)> =
            self.transport.active_peers().into_iter().map(|(n, k, r)| (n, (k, r))).collect();
        // R288：所有可拨号候选（含公共后备）都有真实连接状态。
        let relay_down = !relays.is_empty() && relays.iter().filter(|r| r.dialable).all(|r| !r.connected && r.last_error.is_some());
        let rendezvous_down = !rendezvous.is_empty() && rendezvous.iter().all(|r| r.last_error.is_some() && r.last_ok.is_none());
        let no_iface = self.transport.has_interfaces() && interfaces.iter().all(|i| i.trim_end().ends_with(' ') || !i.contains('.'));
        let (last_denial, last_denial_scope, routes_snapshot, requester_denials, backoff_until) = {
            let st = self.connectivity.borrow();
            let requester_denials = st.requester_denials.clone();
            let backoff_until: HashMap<NodeId, u64> = requester_denials
                .keys()
                .filter_map(|n| st.auto.backoff_until(*n).map(|until| (*n, until)))
                .collect();
            (st.last_denial.clone(), st.last_denial_scope, st.routes.clone(), requester_denials, backoff_until)
        };
        let peers = self
            .roster()
            .map(|r| r.devices)
            .unwrap_or_default()
            .into_iter()
            .filter(|d| d.node_id != self.me())
            .map(|d| {
                let paths = self.transport.paths(d.node_id);
                let a = active.get(&d.node_id);
                let (verdict, evidence) = if let Some((kind, rtt)) = a {
                    ("ok".to_string(), format!("当前活跃路径 {kind}，RTT {}", rtt.map_or("未知".into(), |r| format!("{r}ms"))))
                } else if no_iface {
                    ("local_network".into(), "本机没有可用的 IPv4 网络接口".into())
                } else if relay_down {
                    ("relay_unreachable".into(), "全部可拨号中继都连接失败（见中继状态）".into())
                } else if self.transport.known_relay_unavailable(d.node_id) {
                    ("relay_unreachable".into(), "对端公布的中继在本机都有失败记录".into())
                } else if rendezvous_down {
                    ("rendezvous_unreachable".into(), "碰头服务全部不可达：短加入码不可用，已有连接不受影响".into())
                } else if last_denial_scope == DenialScope::Server
                    && last_denial.is_some()
                    && routes_snapshot.contains_key(&d.node_id)
                {
                    (
                        "transit_unauthorized".into(),
                        format!("转接被拒绝（承担方记录）：{}", last_denial.as_deref().unwrap_or("")),
                    )
                } else if let Some(den) = requester_denials.get(&d.node_id) {
                    requester_denial_verdict(den, now.0, backoff_until.get(&d.node_id).copied())
                } else if active.is_empty() {
                    (
                        "no_active_peer".into(),
                        "本机没有任何活跃连接，无法自动转接（等待共享中继/直连恢复）".into(),
                    )
                } else {
                    ("unknown".into(), "证据不足：当前没有到它的活跃连接，单次失败不能断言对端宕机".into())
                };
                PeerConnectivity {
                    name: d.name,
                    online: a.is_some(),
                    active_path: a.map(|(k, _)| k.to_string()),
                    path_count: paths.len() as u32,
                    rtt_ms: a.and_then(|(_, r)| *r),
                    verdict,
                    evidence,
                }
            })
            .collect();
        let events = self.connectivity.borrow().events.iter().rev().take(50).cloned().collect();
        ConnectivityDiagnostics {
            node: self.name(),
            at: now,
            interfaces,
            relays,
            rendezvous,
            transit,
            peers,
            events,
            config_revision: self.connectivity_revision(),
        }
    }

    fn public_relay_fallback_status(&self) -> PublicRelayFallbackStatus {
        let enabled = self.transport.public_relay_fallback_enabled();
        let configured: Vec<String> = self.transport.public_relay_fallback_urls();
        let relays = self.relay_status_list();
        let own: Vec<&RelayStatusInfo> = relays
            .iter()
            .filter(|r| r.dialable && r.source != "public")
            .collect();
        let public: Vec<&RelayStatusInfo> = relays
            .iter()
            .filter(|r| r.dialable && r.source == "public")
            .collect();
        let own_all_failed = !own.is_empty() && own.iter().all(|r| !r.connected && r.last_error.is_some());
        let active_public: Vec<String> = public.iter().filter(|r| r.connected).map(|r| r.url.clone()).collect();
        let public_took_over = own_all_failed && !active_public.is_empty();
        let all_unavailable = !relays.is_empty()
            && relays
                .iter()
                .filter(|r| r.dialable)
                .all(|r| !r.connected && r.last_error.is_some());
        let public_count = if configured.is_empty() { public.len() } else { configured.len() };
        let notice = if !enabled && own.is_empty() && public.is_empty() {
            nexus_core_proto::connectivity::relay_fallback_notice(false, false, 0, "cli", false, false, false)
        } else if !enabled && own.is_empty() && !public.is_empty() {
            // 关闭开关只停自动注入，不抹掉显式 default / 显式公共 URL。
            format!(
                "公共后备中继已关闭：显式指定的公共中继仍生效（当前 {} 个公共中继候选）。",
                public.len()
            )
        } else if !enabled {
            nexus_core_proto::connectivity::relay_fallback_notice(
                false,
                !own.is_empty(),
                public_count,
                "cli",
                own_all_failed,
                public_took_over,
                all_unavailable,
            )
        } else {
            nexus_core_proto::connectivity::relay_fallback_notice(
                true,
                !own.is_empty(),
                public_count,
                "cli",
                own_all_failed,
                public_took_over,
                all_unavailable,
            )
        };
        PublicRelayFallbackStatus {
            enabled,
            public_urls: public_count,
            configured_public_urls: configured,
            active_public_urls: active_public,
            own_candidates: own.len(),
            own_all_failed,
            public_took_over,
            all_unavailable,
            notice,
        }
    }

    fn transit_report(&self) -> TransitReport {
        let cfg = self.connectivity_config();
        let st = self.connectivity.borrow();
        let name = |n: NodeId| self.roster().and_then(|r| r.device(n).map(|d| d.name.clone())).unwrap_or_else(|| n.short());
        let now = self.system.now();
        TransitReport {
            local_enabled: st.transit.enabled,
            limits: st.transit.limits,
            admin_authorized: cfg.as_ref().map(|c| c.transit_policy.clone()).unwrap_or_default().server_authorized(self.me()),
            requests_allowed: cfg.as_ref().is_none_or(|c| c.transit_policy.requests_allowed),
            active: self
                .transport
                .transit_sessions()
                .into_iter()
                .map(|s| TransitSessionInfo {
                    requester: name(s.requester),
                    target: name(s.target),
                    started_at: Timestamp(now.0.saturating_sub(s.age_ms)),
                    expires_at: Timestamp(now.0 + s.ttl_left_ms),
                    bytes: s.bytes,
                })
                .collect(),
            denied: st.transit_denied,
            last_denial: st.last_denial.clone(),
            queued: self.transport.transit_queued(),
        }
    }

    fn relay_status_list(&self) -> Vec<RelayStatusInfo> {
        let runtime = self.transport.relay_runtime();
        let cfg = self.connectivity_config();
        let local_v4: Vec<[u8; 4]> = if self.transport.has_interfaces() {
            let overrides = self.metered.borrow().clone();
            self.transport
                .interfaces(&overrides)
                .iter()
                .flat_map(|i| i.addrs.iter().filter_map(|a| a.parse::<std::net::Ipv4Addr>().ok().map(|ip| ip.octets())))
                .collect()
        } else {
            Vec::new()
        };
        let name = |n: NodeId| self.roster().and_then(|r| r.device(n).map(|d| d.name.clone())).unwrap_or_else(|| n.short());
        let st = self.connectivity.borrow();
        let norm = |u: &str| u.trim_end_matches('/').to_string();
        let mut out = Vec::new();
        if let Some(cfg) = &cfg {
            for c in &cfg.relay_candidates {
                let rt = runtime.iter().find(|r| norm(&r.url) == norm(&c.url));
                let excluded = relay_dialable(c, &local_v4);
                out.push(RelayStatusInfo {
                    id: c.id.clone(),
                    url: c.url.clone(),
                    region: c.region.clone(),
                    scope: c.scope,
                    insecure: c.insecure,
                    priority: c.priority,
                    source: if rt.is_some_and(|r| r.fallback) { "public".into() } else { "config".into() },
                    served_by: c.served_by.map(name),
                    dialable: excluded.is_none(),
                    excluded,
                    home: rt.is_some_and(|r| r.home),
                    connected: rt.is_some_and(|r| r.connected),
                    last_error: rt.and_then(|r| r.last_error.clone()),
                    last_probe: st.probes.get(&c.id).cloned(),
                });
            }
        }
        let anchor = self.roster().and_then(|r| r.anchor).map(|a| norm(&a));
        merge_relay_status(out, &runtime, anchor.as_deref(), &st.probes)
    }

    fn rendezvous_status_list(&self) -> Vec<RendezvousStatusInfo> {
        let now = self.system.now();
        let runtime = self.transport.rendezvous_runtime();
        let cfg = self.connectivity_config();
        let mut out: Vec<RendezvousStatusInfo> = Vec::new();
        let from_rt = |url: &str| runtime.iter().find(|r| r.url == url).cloned();
        if let Some(cfg) = &cfg {
            for c in &cfg.rendezvous_candidates {
                let rt = from_rt(&c.url);
                out.push(RendezvousStatusInfo {
                    id: c.id.clone(),
                    url: c.url.clone(),
                    region: c.region.clone(),
                    priority: c.priority,
                    insecure: c.insecure,
                    source: "config".into(),
                    last_ok: rt.as_ref().and_then(|r| r.ok_ago_ms).map(|ms| Timestamp(now.0.saturating_sub(ms))),
                    last_error: rt.as_ref().and_then(|r| r.error.as_ref().map(|e| e.1.clone())),
                    last_error_at: rt.as_ref().and_then(|r| r.error.as_ref().map(|e| Timestamp(now.0.saturating_sub(e.0)))),
                });
            }
        }
        for r in &runtime {
            if out.iter().any(|o| o.url == r.url) {
                continue;
            }
            out.push(RendezvousStatusInfo {
                id: candidate_id(&r.url),
                url: r.url.clone(),
                region: None,
                priority: 0,
                insecure: r.url.starts_with("http://"),
                source: "cli".into(),
                last_ok: r.ok_ago_ms.map(|ms| Timestamp(now.0.saturating_sub(ms))),
                last_error: r.error.as_ref().map(|e| e.1.clone()),
                last_error_at: r.error.as_ref().map(|e| Timestamp(now.0.saturating_sub(e.0))),
            });
        }
        out
    }

    fn random_seed(&self) -> [u8; 32] {
        let mut seed = [0u8; 32];
        self.system.random(&mut seed);
        seed
    }

    /// 探测一个中继；成员中继先请提供它的设备临时准入两个探测端点。
    async fn probe_relay_candidate(&self, target: &str, url: &str, served_by: Option<NodeId>) -> ProbeReport {
        let seeds = [self.random_seed(), self.random_seed()];
        let mut admit_step: Option<ProbeStep> = None;
        if let Some(server) = served_by.filter(|s| *s != self.me()) {
            let keys: Vec<NodeId> = seeds.iter().map(|s| NodeId(SecretKey::from_seed(*s).public().0)).collect();
            let started = self.system.now();
            let mut admit_err: Option<String> = None;
            for attempt in 0..2 {
                let body = Request::Connectivity(ConnectivityRequest::RelayProbeAdmit {
                    relay_id: target.into(),
                    keys: keys.clone(),
                    ttl_ms: PROBE_ADMIT_MS,
                });
                match tokio::time::timeout(
                    REQUEST_TIMEOUT,
                    self.request_once(server, Proto::Rpc, Principal::Device, body),
                )
                .await
                {
                    Ok(Ok((Response::Connectivity(ConnectivityResponse::ProbeAdmitted { .. }), _))) => {
                        admit_err = None;
                        break;
                    }
                    Ok(Ok((Response::Error(e), _))) => {
                        admit_err = Some(format!("对方拒绝准入：{}", e.message));
                        break;
                    }
                    Ok(Ok((other, _))) => {
                        admit_err = Some(format!("对方返回意外响应：{other:?}"));
                        break;
                    }
                    Ok(Err(e)) => {
                        admit_err = Some(format!("发送准入请求失败：{e}"));
                    }
                    Err(_) => {
                        admit_err = Some("等待准入响应超时".into());
                    }
                }
                if attempt == 0 {
                    tokio::time::sleep(Duration::from_millis(250)).await;
                }
            }
            let elapsed_ms = Some(self.system.now().0.saturating_sub(started.0).min(u32::MAX as u64) as u32);
            if let Some(reason) = admit_err {
                let step = ProbeStep {
                    name: "admit".into(),
                    ok: false,
                    elapsed_ms,
                    detail: format!("准入失败（{}）：{reason}", server.short()),
                };
                let report = ProbeReport {
                    kind: "relay".into(),
                    target: target.into(),
                    url: url.into(),
                    ok: false,
                    steps: vec![step],
                    rtt_ms: None,
                    at: self.system.now(),
                };
                self.connectivity.borrow_mut().probes.insert(target.to_string(), report.clone());
                self.record_connectivity_event(
                    "relay.candidate.unhealthy",
                    Some(server),
                    Some("relay"),
                    Some(target.into()),
                    "failed",
                    Some(probe_failure(&report)),
                );
                return report;
            }
            admit_step = Some(ProbeStep {
                name: "admit".into(),
                ok: true,
                elapsed_ms,
                detail: format!("已准入探测端点（{}）", server.short()),
            });
        } else if served_by == Some(self.me()) {
            let keys: Vec<NodeId> = seeds.iter().map(|s| NodeId(SecretKey::from_seed(*s).public().0)).collect();
            self.transport.admit_probe(&keys, PROBE_ADMIT_MS);
        }
        let probe = self.transport.probe_relay(url, seeds).await;
        let mut report = probe_report("relay", target, url, probe, self.system.now());
        if let Some(step) = admit_step {
            report.steps.insert(0, step);
        }
        self.connectivity.borrow_mut().probes.insert(target.to_string(), report.clone());
        if !report.ok {
            self.record_connectivity_event("relay.candidate.unhealthy", None, Some("relay"), Some(target.into()), "failed", Some(probe_failure(&report)));
        }
        report
    }

    async fn probe_rendezvous_candidate(&self, target: &str, url: &str) -> ProbeReport {
        let probe = self.transport.probe_rendezvous(url, self.random_seed()).await;
        let report = probe_report("rendezvous", target, url, probe, self.system.now());
        self.connectivity.borrow_mut().probes.insert(format!("rendezvous:{target}"), report.clone());
        report
    }

    /// 本机控制命令。
    pub(crate) async fn ctl_connectivity(&self, req: ConnectivityCtl) -> Result<CtlResponse, WireError> {
        let ok = |r: ConnectivityCtlResponse| Ok(CtlResponse::Connectivity(r));
        match req {
            ConnectivityCtl::JoinVia { via } => self.join_via(&via).await,
            ConnectivityCtl::GatewaySet { on } => {
                self.connectivity.borrow_mut().gateway = on;
                if !on {
                    self.connectivity.borrow_mut().gateway_pending.clear();
                }
                self.record_connectivity_event("gateway.changed", None, None, None, if on { "on" } else { "off" }, None);
                ok(ConnectivityCtlResponse::GatewayTicket {
                    ticket: self.gateway_ticket(),
                    enabled: on,
                    name: self.configured_name.clone(),
                })
            }
            ConnectivityCtl::GatewayTicket => ok(ConnectivityCtlResponse::GatewayTicket {
                ticket: self.gateway_ticket(),
                enabled: self.connectivity.borrow().gateway,
                name: self.configured_name.clone(),
            }),
            ConnectivityCtl::RelayAdd(spec) => self.ctl_relay_add(spec).await,
            ConnectivityCtl::RelayRm { id } => {
                self.admin_key()?;
                let (revision, pushed, unreachable) = self
                    .issue_connectivity(|c| {
                        let before = c.relay_candidates.len();
                        c.relay_candidates.retain(|r| r.id != id);
                        if c.relay_candidates.len() == before {
                            return Err(err(ErrorCode::NotFound, format!("没有标识为 {id} 的中继候选")));
                        }
                        Ok(())
                    })
                    .await?;
                ok(ConnectivityCtlResponse::Changed { revision, pushed, unreachable, probe: None })
            }
            ConnectivityCtl::RelayList => ok(ConnectivityCtlResponse::Relays(self.relay_status_list())),
            ConnectivityCtl::MemberRelayStatus => ok(ConnectivityCtlResponse::MemberRelay(self.transport.member_relay_admission())),
            ConnectivityCtl::PublicRelayFallbackStatus => ok(ConnectivityCtlResponse::PublicRelayFallback(self.public_relay_fallback_status())),
            ConnectivityCtl::RelayProbe { target } => {
                let cfg = self.connectivity_config();
                let cand = cfg.as_ref().and_then(|c| c.relay(&target).cloned());
                let report = match cand {
                    Some(c) => self.probe_relay_candidate(&c.id, &c.url, c.served_by).await,
                    None => {
                        let url = self
                            .relay_status_list()
                            .into_iter()
                            .find(|r| r.id == target)
                            .map(|r| r.url)
                            .unwrap_or_else(|| target.clone());
                        if parse_service_url(&url).is_none() {
                            return Err(err(ErrorCode::NotFound, format!("没有标识为 {target} 的中继候选，它也不是地址")));
                        }
                        self.probe_relay_candidate(&url, &url, None).await
                    }
                };
                ok(ConnectivityCtlResponse::Probe(report))
            }
            ConnectivityCtl::RendezvousAdd(spec) => self.ctl_rendezvous_add(spec).await,
            ConnectivityCtl::RendezvousRm { id } => {
                self.admin_key()?;
                let (revision, pushed, unreachable) = self
                    .issue_connectivity(|c| {
                        let before = c.rendezvous_candidates.len();
                        c.rendezvous_candidates.retain(|r| r.id != id);
                        if c.rendezvous_candidates.len() == before {
                            return Err(err(ErrorCode::NotFound, format!("没有标识为 {id} 的碰头服务候选")));
                        }
                        Ok(())
                    })
                    .await?;
                ok(ConnectivityCtlResponse::Changed { revision, pushed, unreachable, probe: None })
            }
            ConnectivityCtl::RendezvousList => ok(ConnectivityCtlResponse::Rendezvous(self.rendezvous_status_list())),
            ConnectivityCtl::RendezvousProbe { target } => {
                let cfg = self.connectivity_config();
                let url = cfg
                    .as_ref()
                    .and_then(|c| c.rendezvous(&target).map(|r| r.url.clone()))
                    .or_else(|| self.rendezvous_status_list().into_iter().find(|r| r.id == target).map(|r| r.url))
                    .unwrap_or_else(|| target.clone());
                if parse_service_url(&url).is_none() {
                    return Err(err(ErrorCode::NotFound, format!("没有标识为 {target} 的碰头服务，它也不是地址")));
                }
                ok(ConnectivityCtlResponse::Probe(self.probe_rendezvous_candidate(&target, &url).await))
            }
            ConnectivityCtl::TransitStatus => ok(ConnectivityCtlResponse::Transit(self.transit_report())),
            ConnectivityCtl::TransitEnable { limits } => {
                let local = TransitLocal { enabled: true, limits };
                save(&self.system, KEY_TRANSIT_LOCAL, &local).map_err(internal)?;
                {
                    let mut c = self.connectivity.borrow_mut();
                    c.transit = local;
                    c.transit_saved = true;
                }
                self.apply_connectivity().await;
                ok(ConnectivityCtlResponse::Transit(self.transit_report()))
            }
            ConnectivityCtl::TransitDisable => {
                let limits = self.connectivity.borrow().transit.limits;
                let local = TransitLocal { enabled: false, limits };
                save(&self.system, KEY_TRANSIT_LOCAL, &local).map_err(internal)?;
                {
                    let mut c = self.connectivity.borrow_mut();
                    c.transit = local;
                    c.transit_saved = true;
                }
                self.apply_connectivity().await;
                ok(ConnectivityCtlResponse::Transit(self.transit_report()))
            }
            ConnectivityCtl::TransitPolicy { requests_allowed, servers, deny, undeny } => {
                self.admin_key()?;
                // 管理员显式设置过策略：以后不再做 R188 的默认值升级。
                save(&self.system, KEY_TRANSIT_DEFAULT_MIGRATED, &true).map_err(internal)?;
                self.connectivity.borrow_mut().transit_migrated = true;
                let resolve = |names: &[String]| -> Result<Vec<NodeId>, WireError> {
                    names.iter().map(|n| self.resolve(n).map(|d| d.node_id)).collect()
                };
                let deny = resolve(&deny)?;
                let undeny = resolve(&undeny)?;
                let servers = match servers {
                    None => None,
                    Some(nexus_wire::connectivity::TransitServersSpec::Disabled) => Some(TransitServers::Disabled),
                    Some(nexus_wire::connectivity::TransitServersSpec::AnyMember) => Some(TransitServers::AnyMember),
                    Some(nexus_wire::connectivity::TransitServersSpec::Listed(names)) => Some(TransitServers::Listed(resolve(&names)?)),
                };
                let (revision, pushed, unreachable) = self
                    .issue_connectivity(|c| {
                        if let Some(r) = requests_allowed {
                            c.transit_policy.requests_allowed = r;
                        }
                        if let Some(s) = servers {
                            c.transit_policy.servers = s;
                        }
                        for d in deny {
                            if !c.transit_policy.denied_servers.contains(&d) {
                                c.transit_policy.denied_servers.push(d);
                            }
                        }
                        c.transit_policy.denied_servers.retain(|d| !undeny.contains(d));
                        Ok(())
                    })
                    .await?;
                ok(ConnectivityCtlResponse::Changed { revision, pushed, unreachable, probe: None })
            }
            ConnectivityCtl::TransitConnect { target, via } => {
                let target = self.resolve(&target)?;
                if target.node_id == self.me() {
                    return Err(err(ErrorCode::InvalidInput, "不能转接到本机"));
                }
                let via = via.map(|v| self.resolve(&v)).transpose()?;
                let b = self.transit_to(target.node_id, via.map(|d| d.node_id)).await?;
                // 经新路径拨一次，确认端到端连通（A–C 的握手在两端完成，B 只转发）。
                let reply = tokio::time::timeout(REQUEST_TIMEOUT * 2, self.request(&target, Request::NodeInfo, None)).await;
                match reply {
                    Ok(Ok(_)) => {}
                    Ok(Err(e)) => return Err(err(ErrorCode::Unreachable, e.to_string())),
                    Err(_) => return Err(err(ErrorCode::Unreachable, "经转接仍然连不上目标")),
                }
                let path = self
                    .transport
                    .active_peers()
                    .into_iter()
                    .find(|(n, _, _)| *n == target.node_id)
                    .map(|(_, k, _)| k.to_string())
                    .unwrap_or_else(|| "unknown".into());
                let via_name = self.roster().and_then(|r| r.device(b).map(|d| d.name.clone())).unwrap_or_else(|| b.short());
                ok(ConnectivityCtlResponse::TransitConnected { target: target.name, via: via_name, path })
            }
            ConnectivityCtl::Doctor { node: None } => ok(ConnectivityCtlResponse::Doctor(Box::new(self.local_diagnostics()))),
            ConnectivityCtl::Doctor { node: Some(node) } => {
                let device = self.resolve(&node)?;
                if device.node_id == self.me() {
                    return ok(ConnectivityCtlResponse::Doctor(Box::new(self.local_diagnostics())));
                }
                let body = Request::Connectivity(ConnectivityRequest::Diagnostics);
                match self.request(&device, body, None).await.map_err(|e| err(ErrorCode::Unreachable, e.to_string()))?.0 {
                    Response::Connectivity(ConnectivityResponse::Diagnostics(d)) => ok(ConnectivityCtlResponse::Doctor(d)),
                    Response::Error(e) => Err(e),
                    other => Err(internal(format!("对方的回应无法理解：{other:?}"))),
                }
            }
            ConnectivityCtl::Events { limit } => {
                let st = self.connectivity.borrow();
                let n = (limit as usize).min(MAX_EVENTS);
                let skip = st.events.len().saturating_sub(n);
                ok(ConnectivityCtlResponse::Events(st.events.iter().skip(skip).cloned().collect()))
            }
            ConnectivityCtl::Reachability => {
                self.admin_key().map_err(|_| err(ErrorCode::Denied, "完整可达性矩阵只有管理设备可以读取"))?;
                self.ctl_reachability().await.map(ConnectivityCtlResponse::Reachability).map(CtlResponse::Connectivity)
            }
        }
    }

    async fn ctl_reachability(&self) -> Result<Vec<ReachabilityView>, WireError> {
        let roster = self.roster().ok_or_else(|| err(ErrorCode::InvalidState, "本机还没有加入任何网络"))?;
        let root = self.trust.borrow().root.ok_or_else(|| err(ErrorCode::InvalidState, "本机没有根"))?;
        let others: Vec<NodeId> = roster.devices.iter().map(|d| d.node_id).filter(|n| *n != self.me()).collect();
        let mut ads: Vec<SignedReachability> = self.reachability_advertisement().into_iter().collect();
        let results = join_all(others.iter().map(|b| async move {
            let body = Request::Connectivity(ConnectivityRequest::Reachability { target: None });
            tokio::time::timeout(Duration::from_secs(5), self.request_once(*b, Proto::Rpc, Principal::Device, body)).await
        }))
        .await;
        for r in results {
            if let Ok(Ok((Response::Connectivity(ConnectivityResponse::Reachability(Some(ad))), _))) = r {
                ads.push(ad);
            }
        }
        let now = self.system.now();
        let name = |n: NodeId| roster.device(n).map(|d| d.name.clone()).unwrap_or_else(|| n.short());
        let mut out = Vec::new();
        for ad in ads {
            let Some(a) = ad.verify(&root, now) else { continue };
            for e in &a.entries {
                out.push(ReachabilityView {
                    publisher: name(a.publisher),
                    target: name(e.target),
                    path: e.path.clone(),
                    rtt_ms: e.rtt_ms,
                    transit_available: a.transit_available,
                    observed_at: a.observed_at,
                    expires_at: a.expires_at,
                });
            }
        }
        Ok(out)
    }

    async fn ctl_relay_add(&self, spec: RelayAddSpec) -> Result<CtlResponse, WireError> {
        self.admin_key()?;
        let url = spec.url.trim_end_matches('/').to_string();
        let id = spec.id.clone().unwrap_or_else(|| candidate_id(&url));
        let served_by = spec.served_by.as_deref().map(|n| self.resolve(n).map(|d| d.node_id)).transpose()?;
        let mut capabilities = vec![RelayCapability::Forward];
        if served_by.is_some() {
            capabilities.push(RelayCapability::MemberAdmission);
        }
        let candidate = RelayCandidate {
            id: id.clone(),
            url: url.clone(),
            region: spec.region,
            scope: spec.scope,
            insecure: spec.insecure,
            priority: spec.priority,
            capabilities,
            served_by,
            lan_prefix: spec.lan_prefix,
        };
        if candidate.scope == RelayScope::Lan && candidate.lan_prefix.is_none() {
            return Err(err(ErrorCode::InvalidInput, "局域网中继必须用 --lan-prefix 声明网段，否则不能限定它的可达范围"));
        }
        // 先校验格式（非 TLS 必须显式 insecure），再实测：探测失败的不进候选池。
        let mut check = ConnectivityConfig::empty(PublicKey([0; 32]), 0, Timestamp(0));
        check.relay_candidates.push(candidate.clone());
        check.validate().map_err(|e| err(ErrorCode::InvalidInput, e.to_string()))?;
        let report = self.probe_relay_candidate(&id, &url, served_by).await;
        if !report.ok {
            return Err(err(ErrorCode::Unreachable, format!("{}；没有加入候选池", probe_failure(&report))));
        }
        let (revision, pushed, unreachable) = self
            .issue_connectivity(|c| {
                c.relay_candidates.retain(|r| r.id != candidate.id);
                c.relay_candidates.push(candidate);
                Ok(())
            })
            .await?;
        Ok(CtlResponse::Connectivity(ConnectivityCtlResponse::Changed { revision, pushed, unreachable, probe: Some(report) }))
    }

    async fn ctl_rendezvous_add(&self, spec: RendezvousAddSpec) -> Result<CtlResponse, WireError> {
        self.admin_key()?;
        let url = spec.url.trim_end_matches('/').to_string();
        let id = spec.id.clone().unwrap_or_else(|| candidate_id(&url));
        let candidate = RendezvousCandidate { id: id.clone(), url: url.clone(), region: spec.region, priority: spec.priority, insecure: spec.insecure };
        let mut check = ConnectivityConfig::empty(PublicKey([0; 32]), 0, Timestamp(0));
        check.rendezvous_candidates.push(candidate.clone());
        check.validate().map_err(|e| err(ErrorCode::InvalidInput, e.to_string()))?;
        let report = self.probe_rendezvous_candidate(&id, &url).await;
        if !report.ok {
            return Err(err(ErrorCode::Unreachable, format!("{}；没有加入候选池", probe_failure(&report))));
        }
        let (revision, pushed, unreachable) = self
            .issue_connectivity(|c| {
                c.rendezvous_candidates.retain(|r| r.id != candidate.id);
                c.rendezvous_candidates.push(candidate);
                Ok(())
            })
            .await?;
        Ok(CtlResponse::Connectivity(ConnectivityCtlResponse::Changed { revision, pushed, unreachable, probe: Some(report) }))
    }
}

/// 中继候选在本机是否可拨号：LAN 范围的只在本机地址处于声明网段时可用。返回不可拨号的原因。
pub(crate) fn relay_dialable(c: &RelayCandidate, local_v4: &[[u8; 4]]) -> Option<String> {
    if c.scope == RelayScope::Lan {
        let Some(prefix) = &c.lan_prefix else { return Some("局域网中继没有声明网段".into()) };
        if !local_v4.iter().any(|ip| ipv4_in_prefix(*ip, prefix)) {
            return Some(format!("本机不在 {prefix} 网段"));
        }
    }
    None
}

/// 成员中继准入拒绝有新增时返回事件 detail（R266，F6③）。`seen` 记录上次的拒绝次数。
fn new_relay_admission_detail(seen: &mut u64, admission: &MemberRelayAdmission) -> Option<String> {
    if admission.denied <= *seen {
        return None;
    }
    let delta = admission.denied - *seen;
    *seen = admission.denied;
    Some(match &admission.last_denied {
        Some(last) => format!("本机成员中继拒绝 {delta} 次，最近：{last}"),
        None => format!("本机成员中继拒绝 {delta} 次"),
    })
}

#[allow(dead_code)]
fn _assert_servers(_: TransitServers) {}

#[cfg(test)]
mod tests {
    // covers: R131
    use super::*;

    #[test]
    fn lan_candidates_only_dial_inside_their_prefix() {
        let mut c = RelayCandidate {
            id: "gw".into(),
            url: "http://192.168.1.5:3340".into(),
            region: None,
            scope: RelayScope::Lan,
            insecure: true,
            priority: 0,
            capabilities: vec![],
            served_by: None,
            lan_prefix: Some("192.168.1.0/24".into()),
        };
        assert!(relay_dialable(&c, &[[192, 168, 1, 9]]).is_none());
        assert!(relay_dialable(&c, &[[10, 0, 0, 2]]).is_some(), "LAN 候选不能给不在网段里的成员当可用路径");
        c.lan_prefix = None;
        assert!(relay_dialable(&c, &[[192, 168, 1, 9]]).is_some());
        c.scope = RelayScope::Wan;
        assert!(relay_dialable(&c, &[]).is_none());
    }

    fn signed_config(root: &SecretKey, revision: u64, issued_at: u64) -> SignedConnectivityConfig {
        let mut config = ConnectivityConfig::empty(root.public(), 1, Timestamp(issued_at));
        config.revision = revision;
        config.sign(root)
    }

    // covers: R126
    #[test]
    fn sync_selects_highest_valid_revision_and_never_regresses() {
        let root = SecretKey::from_seed([31; 32]);
        let wrong_root = SecretKey::from_seed([32; 32]);
        let current = signed_config(&root, 2, 1);
        let stale = signed_config(&root, 1, 1);
        let newest = signed_config(&root, 4, 1);
        let mut forged = signed_config(&root, 3, 1);
        forged.config.revision = 100;
        let old_epoch = signed_config(&wrong_root, 99, 1);

        assert_eq!(
            freshest_connectivity(Some(&current), [stale.clone(), old_epoch.clone(), newest.clone(), forged], &root.public()),
            Ok(Some(newest.clone()))
        );
        assert_eq!(freshest_connectivity(Some(&current), [stale, current.clone()], &root.public()), Ok(None));
        assert_eq!(freshest_connectivity(Some(&old_epoch), [newest.clone()], &root.public()), Ok(Some(newest)));
    }

    // covers: R126
    #[test]
    fn sync_rejects_conflicting_highest_signed_revision() {
        let root = SecretKey::from_seed([31; 32]);
        let current = signed_config(&root, 2, 1);
        let a = signed_config(&root, 3, 1);
        let b = signed_config(&root, 3, 2);
        let resolved = signed_config(&root, 4, 3);

        assert_eq!(freshest_connectivity(Some(&current), [a.clone(), b.clone()], &root.public()), Err(3));
        assert_eq!(freshest_connectivity(Some(&current), [b.clone(), a.clone()], &root.public()), Err(3));
        assert_eq!(freshest_connectivity(Some(&a), [b.clone()], &root.public()), Err(3));
        assert_eq!(freshest_connectivity(Some(&current), [a, b, resolved.clone()], &root.public()), Ok(Some(resolved)));
    }

    // covers: R75, R126
    #[test]
    fn rotation_resigns_connectivity_content_under_new_root() {
        let old_root = SecretKey::from_seed([41; 32]);
        let new_root = SecretKey::from_seed([42; 32]);
        let denied = NodeId([7; 32]);
        let mut config = ConnectivityConfig::empty(old_root.public(), 3, Timestamp(10));
        config.revision = 4;
        config.relay_candidates.push(RelayCandidate {
            id: "keep-relay".into(),
            url: "https://relay-keep.example.net".into(),
            region: Some("sh".into()),
            scope: RelayScope::Wan,
            insecure: false,
            priority: 50,
            capabilities: vec![RelayCapability::Forward],
            served_by: None,
            lan_prefix: None,
        });
        config.rendezvous_candidates.push(RendezvousCandidate {
            id: "keep-pkarr".into(),
            url: "https://pkarr-keep.example.net".into(),
            region: None,
            priority: 0,
            insecure: false,
        });
        config.transit_policy = TransitPolicy { requests_allowed: true, servers: TransitServers::Disabled, denied_servers: vec![denied] };
        let signed = config.clone().sign(&old_root);

        let resigned = resign_connectivity(Some(&signed), &old_root, &new_root, 9, Timestamp(20), None)
            .expect("重签不应报错")
            .expect("有旧根验证通过的配置时应重签");
        let verified = resigned.verify(&new_root.public()).expect("重签后应属新根");
        assert_eq!(verified.revision, 5);
        assert_eq!(verified.network_root, new_root.public());
        assert_eq!(verified.roster_version, 9);
        assert_eq!(verified.issued_at, Timestamp(20));
        assert_eq!(verified.relay_candidates, config.relay_candidates);
        assert_eq!(verified.rendezvous_candidates, config.rendezvous_candidates);
        assert_eq!(verified.transit_policy, config.transit_policy);
        assert!(!verified.transit_policy.server_authorized(denied), "显式 disabled/deny 不得被默认策略翻转");
        assert!(resigned.verify(&old_root.public()).is_err(), "重签后不应再属旧根");

        // 已记录的同根冲突修订是下限：新修订必须越过它。
        let resigned = resign_connectivity(Some(&signed), &old_root, &new_root, 9, Timestamp(20), Some(7))
            .expect("重签不应报错")
            .expect("应重签");
        assert_eq!(resigned.config.revision, 8);
    }

    // covers: R75, R126
    #[test]
    fn rotation_without_valid_connectivity_issues_none() {
        let old_root = SecretKey::from_seed([41; 32]);
        let new_root = SecretKey::from_seed([42; 32]);
        // 没有配置：不凭空签发。
        assert_eq!(resign_connectivity(None, &old_root, &new_root, 9, Timestamp(20), None).expect("不应报错"), None);
        // 配置不属于旧根：不重签、不中断轮换。
        let foreign = signed_config(&new_root, 4, 10);
        assert_eq!(resign_connectivity(Some(&foreign), &old_root, &new_root, 9, Timestamp(20), None).expect("不应报错"), None);
        // 签名被篡改：同上。
        let mut forged = signed_config(&old_root, 4, 10);
        forged.config.revision = 100;
        assert_eq!(resign_connectivity(Some(&forged), &old_root, &new_root, 9, Timestamp(20), None).expect("不应报错"), None);
    }

    #[test]
    fn candidate_ids_derive_from_the_host() {
        assert_eq!(candidate_id("https://relay.example.com:8443"), "relay-example-com");
        assert_eq!(candidate_id("http://[::1]:3340"), "1");
    }

    // covers: R191
    #[test]
    fn relay_status_merges_dual_source_by_actual_tier() {
        fn config_status(url: &str, priority: u8) -> RelayStatusInfo {
            RelayStatusInfo {
                id: "signal".into(),
                url: url.into(),
                region: None,
                scope: RelayScope::Wan,
                insecure: false,
                priority,
                source: "config".into(),
                served_by: None,
                dialable: true,
                excluded: None,
                home: true,
                connected: true,
                last_error: None,
                last_probe: None,
            }
        }
        fn runtime(url: &str, fixed: bool, priority: Option<u8>) -> nexus_fabric::RelayRuntime {
            nexus_fabric::RelayRuntime { url: url.into(), home: true, connected: true, last_error: None, fixed, priority, fallback: false }
        }
        let probes = HashMap::new();
        // 双来源：配置池 100 + 启动参数 0，显示实际档 0、来源 cli，只一条且保留配置 id。
        let merged = merge_relay_status(
            vec![config_status("https://signal.example", 100)],
            &[runtime("https://signal.example/", true, Some(0))],
            None,
            &probes,
        );
        assert_eq!(merged.len(), 1);
        assert_eq!((merged[0].id.as_str(), merged[0].priority, merged[0].source.as_str()), ("signal", 0, "cli"));
        // 双来源且是名册锚点：来源标 anchor。
        let merged = merge_relay_status(
            vec![config_status("https://signal.example", 100)],
            &[runtime("https://signal.example/", true, Some(0))],
            Some("https://signal.example"),
            &probes,
        );
        assert_eq!((merged[0].priority, merged[0].source.as_str()), (0, "anchor"));
        // 只在配置池：运行时条目存在不等于 cli 来源，仍显示配置优先级与来源。
        let merged = merge_relay_status(
            vec![config_status("https://signal.example", 100)],
            &[runtime("https://signal.example/", false, Some(100))],
            None,
            &probes,
        );
        assert_eq!((merged[0].priority, merged[0].source.as_str()), (100, "config"));
        // 只有启动参数：照旧补一条 0 档 cli。
        let merged = merge_relay_status(Vec::new(), &[runtime("https://signal.example/", true, Some(0))], None, &probes);
        assert_eq!(merged.len(), 1);
        assert_eq!((merged[0].priority, merged[0].source.as_str()), (0, "cli"));
    }
}

/// R268 / F5: 找出"非预期中继 home" —— 存在自有中继候选（启动参数/锚点或配置池），
/// 但 home 却落在公共后备中继（iroh 官方 EU/NA/AP）上。纯公共模式（没有自有候选）
/// 不告警，避免把正常部署误判为异常。只依赖传输层上报的 `fallback` 标记，不解析 URL。
fn unexpected_home_relays(runtime: &[nexus_fabric::RelayRuntime]) -> BTreeSet<String> {
    let has_own = runtime.iter().any(|r| !r.fallback && (r.fixed || r.priority.is_some()));
    if !has_own {
        return BTreeSet::new();
    }
    runtime.iter().filter(|r| r.home && r.fallback).map(|r| r.url.clone()).collect()
}

#[cfg(test)]
mod relay_admission_tests {
    use super::*;

    // covers: R266
    #[test]
    fn admission_denials_emit_once_per_new_rejection() {
        let mut seen = 0;
        let first = MemberRelayAdmission {
            serving: true,
            denied: 2,
            last_denied: Some("abcd1234：不是本网络名册里的设备：成员中继不提供匿名转发".into()),
        };
        let detail = new_relay_admission_detail(&mut seen, &first).expect("新增拒绝应产生事件");
        assert!(detail.contains("拒绝 2 次") && detail.contains("不是本网络名册里的设备"), "{detail}");
        assert_eq!(seen, 2);
        assert!(new_relay_admission_detail(&mut seen, &first).is_none(), "没有新增不应重复记事件");
        let second = MemberRelayAdmission {
            serving: true,
            denied: 3,
            last_denied: Some("abcd1234：超过每台设备 8 条中继连接的上限".into()),
        };
        let detail = new_relay_admission_detail(&mut seen, &second).expect("第二次新增应产生事件");
        assert!(detail.contains("拒绝 1 次") && detail.contains("中继连接的上限"), "{detail}");
        assert_eq!(seen, 3);
    }
}

#[cfg(test)]
mod unexpected_relay_tests {
    // covers: R268
    use super::*;

    fn rt(url: &str, home: bool, fallback: bool, own: bool) -> nexus_fabric::RelayRuntime {
        nexus_fabric::RelayRuntime {
            url: url.into(),
            home,
            connected: true,
            fallback,
            fixed: own,
            priority: own.then_some(0),
            ..Default::default()
        }
    }

    #[test]
    fn unexpected_relay_detection() {
        let own = rt("https://own.example/", false, false, true);
        let public_home = rt("https://euw1.relay.iroh.network/", true, true, false);
        // home 在公共后备中继，且存在自有池 → 告警
        assert_eq!(
            unexpected_home_relays(&[own.clone(), public_home.clone()]),
            BTreeSet::from(["https://euw1.relay.iroh.network/".to_string()])
        );
        // home 在自有中继 → 无告警
        let own_home = rt("https://own.example/", true, false, true);
        assert!(unexpected_home_relays(&[own_home]).is_empty());
        // 纯公共模式（无自有池）→ 不误报
        assert!(unexpected_home_relays(&[public_home]).is_empty());
        // 公共中继非 home → 无告警
        let public_idle = rt("https://euw1.relay.iroh.network/", false, true, false);
        assert!(unexpected_home_relays(&[own, public_idle]).is_empty());
    }

    // covers: R290 F290-2
    #[test]
    fn requester_denial_is_visible_and_does_not_increment_server_counter() {
        let mut st = ConnectivityState::default();
        let target = NodeId([2; 32]);
        assert!(record_requester_denial_state(
            &mut st,
            target,
            "no_transit_candidate",
            "没有可用的共同邻居通告目标",
            100
        ));
        assert_eq!(st.transit_denied, 0, "发起方写入不递增承担方拒绝计数");
        assert_eq!(st.last_denial_scope, DenialScope::Requester);
        assert!(st.last_denial.as_deref().unwrap().starts_with("请求方："));
        assert_eq!(st.requester_denials.get(&target).unwrap().category, "no_transit_candidate");
        assert!(
            !record_requester_denial_state(&mut st, target, "no_transit_candidate", "没有可用的共同邻居通告目标", 200),
            "同一原因不重复刷事件"
        );
        assert!(record_requester_denial_state(&mut st, target, "no_active_peer", "没有活跃连接", 300));
        let (verdict, evidence) = requester_denial_verdict(st.requester_denials.get(&target).unwrap(), 1_300, Some(31_300));
        assert_eq!(verdict, "no_active_peer");
        assert!(evidence.contains("最近尝试 1000ms 前") && evidence.contains("退避剩余 30s"), "{evidence}");
        let (verdict, evidence) = requester_denial_verdict(st.requester_denials.get(&target).unwrap(), 1_300, None);
        assert_eq!(verdict, "no_active_peer");
        assert!(evidence.contains("等待下次评估/重试"), "{evidence}");
    }

}
