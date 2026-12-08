//! 恢复码门限分片（R162）：管理设备分发、持片设备保管与放片确认、请求设备收集还原后接管并轮换根。
//!
//! 分片用审过的 `blahaj`（GF(256) Shamir）生成与还原；这里不做有限域算术。
//! 硬约束：任何单台设备都不能独自重建管理身份——阈值至少 2、管理设备不给自己发片、
//! 每片都要持片设备主人在本机确认才放出；agent 与网页登录主体一律拒绝。

use crate::{err, internal, load, load_or_create_device_key, save, Node, REQUEST_TIMEOUT};
use nexus_core_proto::authz::{AuditEvent, DenyReason, Outcome, Principal, PrincipalRef};
use nexus_core_proto::recovery_share::{
    open_share, seal_share, SealedShare, ShareManifest, ShareSetId, SignedShareManifest,
};
use nexus_core_proto::roster::{DeviceRole, Roster};
use nexus_core_proto::{NodeId, SecretKey, Timestamp};
use nexus_fabric::Transport;
use nexus_sys::System;
use nexus_wire::recovery_shares::{
    HeldShare, RecoverFromSharesReport, RecoveryShareParcel, RecoveryShareReply, RecoverySharesCreated,
    RecoverySharesStatus, ShareCollection, ShareDistribution, ShareHolderStatus, ShareRecovered, ShareRequestInfo,
    ShareRequestState,
};
use nexus_wire::{ErrorCode, Request, Response, WireError};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// 持片设备上本机持有的一片（加密给本机，只在放片时解开）。
const KEY_HELD: &str = "recovery-share-v1";
/// 管理设备上的分发记录（不含分片）。
const KEY_DIST: &str = "recovery-shares-dist-v1";
/// 最多分给这么多台设备。
pub(crate) const MAX_HOLDERS: usize = 16;
/// 放片请求在持片设备上保留这么久；过期后请求设备再发会重新等确认。
const REQUEST_TTL_MS: u64 = 60 * 60 * 1000;

#[derive(Clone, Debug, Serialize, Deserialize)]
struct HeldRecord {
    manifest: SignedShareManifest,
    index: u8,
    share: SealedShare,
    received_at: Timestamp,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct DistRecord {
    manifest: SignedShareManifest,
    placed: Vec<bool>,
}

#[derive(Clone, Debug)]
struct ReleaseRequest {
    request_id: [u8; 16],
    at: Timestamp,
    state: ShareRequestState,
}

/// 请求设备上一次收集：每个集合收到的分片（编号 → 分片字节）。
#[derive(Default)]
struct Collection {
    request_id: [u8; 16],
    sets: BTreeMap<ShareSetId, (SignedShareManifest, BTreeMap<u8, Vec<u8>>)>,
}

/// 一台设备的回答：它的清单，以及（已放片时）编号与分片字节。
type Found = (NodeId, SignedShareManifest, Option<(u8, Vec<u8>)>);

/// 只在内存里的状态：持片设备上的放片请求、请求设备上的收集会话。
#[derive(Default)]
pub(crate) struct SharesState {
    requests: BTreeMap<NodeId, ReleaseRequest>,
    collection: Option<Collection>,
}

fn hex(b: &[u8]) -> String {
    nexus_wire::hex_encode(b)
}

fn request_code(id: &[u8; 16]) -> String {
    hex(&id[..4])
}

/// 用审过的库把 32 字节种子分成 `total` 片，任意 `threshold` 片可还原。`rng_seed` 必须是新的随机数。
pub(crate) fn split(secret: &[u8; 32], threshold: u8, total: u8, rng_seed: [u8; 32]) -> Vec<Vec<u8>> {
    use rand::SeedableRng;
    let mut rng = rand::rngs::StdRng::from_seed(rng_seed);
    blahaj::Sharks(threshold)
        .dealer_rng(secret, &mut rng)
        .take(usize::from(total))
        .map(|s| Vec::from(&s))
        .collect()
}

/// 从收到的分片里找出能还原成 `expect`（网络根公钥）的组合。坏片（持片设备给出错误的分片）按组合绕开。
pub(crate) fn combine(threshold: u8, shares: &BTreeMap<u8, Vec<u8>>, expect: &nexus_core_proto::PublicKey) -> Option<[u8; 32]> {
    let parsed: Vec<blahaj::Share> = shares
        .iter()
        .filter(|(index, bytes)| bytes.len() == 33 && bytes[0] == **index)
        .filter_map(|(_, bytes)| blahaj::Share::try_from(bytes.as_slice()).ok())
        .collect();
    let k = usize::from(threshold);
    if k == 0 || parsed.len() < k {
        return None;
    }
    let mut pick: Vec<usize> = (0..k).collect();
    loop {
        let chosen: Vec<&blahaj::Share> = pick.iter().map(|&i| &parsed[i]).collect();
        if let Ok(secret) = blahaj::Sharks(threshold).recover(chosen) {
            if let Ok(seed) = <[u8; 32]>::try_from(secret.as_slice()) {
                if SecretKey::from_seed(seed).public() == *expect {
                    return Some(seed);
                }
            }
        }
        // 下一个组合（字典序）。
        let n = parsed.len();
        let mut i = k;
        loop {
            if i == 0 {
                return None;
            }
            i -= 1;
            if pick[i] < n - k + i {
                break;
            }
        }
        pick[i] += 1;
        for j in i + 1..k {
            pick[j] = pick[j - 1] + 1;
        }
    }
}

impl<T: Transport, S: System> Node<T, S> {
    fn current_root(&self) -> Option<nexus_core_proto::PublicKey> {
        self.trust.borrow().root
    }

    fn device_name(roster: &Roster, id: NodeId) -> String {
        roster.device(id).map(|d| d.name.clone()).unwrap_or_else(|| id.short())
    }

    fn audit_recovery_share(&self, roster: &Roster, peer: NodeId, principal: PrincipalRef, outcome: Outcome) {
        let me = Self::device_name(roster, self.me());
        self.audit(
            roster,
            &AuditEvent {
                at: self.system.now(),
                peer,
                principal,
                capability: "recovery.share.release".into(),
                resource: format!("{me}/recovery-share"),
                outcome,
            },
        );
    }

    fn held(&self) -> Result<Option<HeldRecord>, WireError> {
        load(&self.system, KEY_HELD).map_err(internal)
    }

    fn random16(&self) -> [u8; 16] {
        let mut b = [0u8; 16];
        self.system.random(&mut b);
        b
    }

    fn random32(&self) -> [u8; 32] {
        let mut b = [0u8; 32];
        self.system.random(&mut b);
        b
    }

    // ---------- 管理设备：分发 ----------

    pub(crate) async fn recovery_shares_create(&self, threshold: u8, to: &[String]) -> Result<RecoverySharesCreated, WireError> {
        let root = self.admin_key()?;
        let roster = self.roster().ok_or_else(|| err(ErrorCode::InvalidState, "本机没有名册"))?;
        if to.len() < 2 {
            return Err(err(ErrorCode::InvalidInput, "至少要分给 2 台设备（--to a,b,c）"));
        }
        if to.len() > MAX_HOLDERS {
            return Err(err(ErrorCode::InvalidInput, format!("最多分给 {MAX_HOLDERS} 台设备")));
        }
        if threshold < 2 {
            return Err(err(ErrorCode::InvalidInput, "阈值至少是 2：否则任何一台持片设备都能独自重建管理身份"));
        }
        if usize::from(threshold) > to.len() {
            return Err(err(ErrorCode::InvalidInput, format!("阈值 {threshold} 大于持片设备数 {}", to.len())));
        }
        let mut holders = Vec::new();
        for name in to {
            let d = roster
                .device_by_name(name)
                .ok_or_else(|| err(ErrorCode::UnknownNode, format!("不认识设备 {name}")))?;
            if d.node_id == self.me() {
                return Err(err(ErrorCode::InvalidInput, "管理设备不能给自己发片：它失联时这一片也跟着丢，它在时根本用不上"));
            }
            if holders.contains(&d.node_id) {
                return Err(err(ErrorCode::InvalidInput, format!("设备 {name} 重复了")));
            }
            holders.push(d.node_id);
        }
        let manifest = ShareManifest {
            set_id: self.random16(),
            root: root.public(),
            threshold,
            holders: holders.clone(),
            created_at: self.system.now(),
        }
        .sign(&root);
        let pieces = split(&root.to_seed(), threshold, holders.len() as u8, self.random32());
        let mut placed = vec![false; holders.len()];
        let mut failed = Vec::new();
        for (i, (holder, piece)) in holders.iter().zip(&pieces).enumerate() {
            let index = i as u8 + 1;
            let name = Self::device_name(&roster, *holder);
            let share = seal_share(&manifest.manifest.set_id, index, *holder, piece, self.random32(), self.random16())
                .ok_or_else(|| internal("无法加密给这台设备"))?;
            let parcel = RecoveryShareParcel { manifest: manifest.clone(), index, share };
            let device = roster.device(*holder).cloned().expect("刚从名册里取出");
            let reply = tokio::time::timeout(
                REQUEST_TIMEOUT,
                self.request(&device, Request::RecoveryShareStore(Box::new(parcel)), None),
            )
            .await;
            match reply {
                Ok(Ok((Response::Ok, _))) => placed[i] = true,
                Ok(Ok((Response::Error(e), _))) if e.code == ErrorCode::UnsupportedVersion => {
                    failed.push((name, "版本较旧，不支持恢复分片：请升级这台设备".to_string()))
                }
                Ok(Ok((Response::Error(e), _))) => failed.push((name, e.message)),
                Ok(Ok(_)) => failed.push((name, "回应无法理解".into())),
                Ok(Err(e)) => failed.push((name, format!("连不上：{e}"))),
                Err(_) => failed.push((name, "连接超时（离线？）".into())),
            }
        }
        // 新集合替换旧集合：旧集合里不再持片的设备尽力删掉旧分片。
        let old: Option<DistRecord> = load(&self.system, KEY_DIST).map_err(internal)?;
        let mut old_not_dropped = Vec::new();
        if let Some(old) = old {
            for h in old.manifest.manifest.holders.iter().filter(|h| !holders.contains(h)) {
                let Some(device) = roster.device(*h).cloned() else { continue };
                let body = Request::RecoveryShareDrop { set_id: old.manifest.manifest.set_id };
                match tokio::time::timeout(REQUEST_TIMEOUT, self.request(&device, body, None)).await {
                    Ok(Ok((Response::Ok, _))) => {}
                    _ => old_not_dropped.push(device.name.clone()),
                }
            }
        }
        let record = DistRecord { manifest, placed };
        save(&self.system, KEY_DIST, &record).map_err(internal)?;
        Ok(RecoverySharesCreated { distribution: self.distribution_view(&roster, &record), failed, old_not_dropped })
    }

    fn distribution_view(&self, roster: &Roster, record: &DistRecord) -> ShareDistribution {
        let m = &record.manifest.manifest;
        ShareDistribution {
            set_id: hex(&m.set_id[..4]),
            threshold: m.threshold,
            holders: m
                .holders
                .iter()
                .zip(&record.placed)
                .map(|(h, p)| ShareHolderStatus { name: Self::device_name(roster, *h), placed: *p })
                .collect(),
            created_at: m.created_at,
            stale: Some(m.root) != self.current_root(),
        }
    }

    pub(crate) fn recovery_shares_status(&self) -> Result<RecoverySharesStatus, WireError> {
        let roster = self.roster().ok_or_else(|| err(ErrorCode::InvalidState, "本机还没有加入任何网络"))?;
        let admin = self.trust.borrow().root_key.is_some();
        let distribution = if admin {
            let record: Option<DistRecord> = load(&self.system, KEY_DIST).map_err(internal)?;
            record.map(|r| self.distribution_view(&roster, &r))
        } else {
            None
        };
        let held = self.held()?.map(|h| {
            let m = &h.manifest.manifest;
            HeldShare {
                set_id: hex(&m.set_id[..4]),
                index: h.index,
                threshold: m.threshold,
                total: m.holders.len() as u8,
                received_at: h.received_at,
                stale: Some(m.root) != self.current_root(),
            }
        });
        let now = self.system.now();
        let pending_requests = self
            .recovery_shares
            .borrow()
            .requests
            .values()
            .filter(|r| r.state == ShareRequestState::Pending && now.millis_since(r.at) < REQUEST_TTL_MS)
            .count() as u32;
        Ok(RecoverySharesStatus { admin, distribution, held, pending_requests })
    }

    // ---------- 持片设备 ----------

    /// 设备之间的分片请求。只接受名册里的设备身份；agent、网页登录主体拒绝并记审计。
    pub(crate) fn handle_recovery_share_rpc(&self, roster: &Roster, peer: NodeId, principal: &Principal, body: Request) -> Response {
        let Some(peer_dev) = roster.device(peer).cloned() else {
            return Response::Error(err(ErrorCode::Denied, "恢复分片只在名册里的设备之间传递"));
        };
        if !matches!(principal, Principal::Device) || peer == self.me() {
            let p = match principal {
                Principal::Agent { cert, .. } => PrincipalRef::Agent { id: cert.cert.agent, label: cert.cert.label.clone() },
                Principal::Web { session } => PrincipalRef::Web { label: session.session.label.clone() },
                Principal::Device => PrincipalRef::Device(peer),
            };
            self.audit_recovery_share(roster, peer, p, Outcome::Deny(DenyReason::NoMatchingGrant));
            return Response::Error(err(ErrorCode::Denied, "恢复分片只接受设备本身的请求：agent 与网页登录不能读取或放出分片"));
        }
        let result = match body {
            Request::RecoveryShareStore(parcel) => self.store_share(&peer_dev, *parcel).map(|()| Response::Ok),
            Request::RecoveryShareDrop { set_id } => self.drop_share(&peer_dev, set_id).map(|()| Response::Ok),
            Request::RecoveryShareRequest { request_id } => self.answer_share_request(roster, peer, request_id).map(Response::RecoveryShare),
            _ => Err(internal("不是恢复分片请求")),
        };
        result.unwrap_or_else(Response::Error)
    }

    fn store_share(&self, from: &nexus_core_proto::roster::Device, parcel: RecoveryShareParcel) -> Result<(), WireError> {
        if from.role != DeviceRole::Admin {
            return Err(err(ErrorCode::Denied, "只有管理设备能分发恢复分片"));
        }
        let m = &parcel.manifest.manifest;
        if !parcel.manifest.verify() || Some(m.root) != self.current_root() {
            return Err(err(ErrorCode::InvalidInput, "分片清单不是由本网络当前的根签发的"));
        }
        if m.index_of(self.me()) != Some(parcel.index) {
            return Err(err(ErrorCode::InvalidInput, "分片清单里没有本机，或编号不符"));
        }
        let key = load_or_create_device_key(&self.system).map_err(internal)?;
        let piece = open_share(&m.set_id, parcel.index, &key, &parcel.share)
            .ok_or_else(|| err(ErrorCode::InvalidInput, "分片不是加密给本机的，或已损坏"))?;
        if piece.len() != 33 || piece[0] != parcel.index {
            return Err(err(ErrorCode::InvalidInput, "分片格式不对"));
        }
        let record = HeldRecord { manifest: parcel.manifest, index: parcel.index, share: parcel.share, received_at: self.system.now() };
        save(&self.system, KEY_HELD, &record).map_err(internal)?;
        self.recovery_shares.borrow_mut().requests.clear();
        Ok(())
    }

    fn drop_share(&self, from: &nexus_core_proto::roster::Device, set_id: ShareSetId) -> Result<(), WireError> {
        if from.role != DeviceRole::Admin {
            return Err(err(ErrorCode::Denied, "只有管理设备能收回恢复分片"));
        }
        if self.held()?.is_some_and(|h| h.manifest.manifest.set_id == set_id) {
            self.system.store_delete(KEY_HELD).map_err(internal)?;
            self.recovery_shares.borrow_mut().requests.clear();
        }
        Ok(())
    }

    fn answer_share_request(&self, roster: &Roster, peer: NodeId, request_id: [u8; 16]) -> Result<RecoveryShareReply, WireError> {
        let Some(held) = self.held()? else { return Ok(RecoveryShareReply::None) };
        if Some(held.manifest.manifest.root) != self.current_root() {
            return Ok(RecoveryShareReply::Stale);
        }
        let now = self.system.now();
        let state = {
            let mut st = self.recovery_shares.borrow_mut();
            match st.requests.get(&peer) {
                Some(r) if r.request_id == request_id && now.millis_since(r.at) < REQUEST_TTL_MS => r.state,
                _ => {
                    st.requests.insert(peer, ReleaseRequest { request_id, at: now, state: ShareRequestState::Pending });
                    drop(st);
                    self.audit_recovery_share(roster, peer, PrincipalRef::Device(peer), Outcome::Ask);
                    ShareRequestState::Pending
                }
            }
        };
        let manifest = held.manifest.clone();
        Ok(match state {
            ShareRequestState::Pending => RecoveryShareReply::Pending { manifest },
            ShareRequestState::Denied => RecoveryShareReply::Denied { manifest },
            ShareRequestState::Released => {
                let key = load_or_create_device_key(&self.system).map_err(internal)?;
                let set_id = manifest.manifest.set_id;
                let piece = open_share(&set_id, held.index, &key, &held.share)
                    .ok_or_else(|| internal("本机保存的分片解不开"))?;
                let share = seal_share(&set_id, held.index, peer, &piece, self.random32(), self.random16())
                    .ok_or_else(|| internal("无法加密给请求设备"))?;
                RecoveryShareReply::Released { manifest, index: held.index, share }
            }
        })
    }

    pub(crate) fn recovery_share_requests(&self) -> Result<Vec<ShareRequestInfo>, WireError> {
        let roster = self.roster().ok_or_else(|| err(ErrorCode::InvalidState, "本机还没有加入任何网络"))?;
        let now = self.system.now();
        let mut st = self.recovery_shares.borrow_mut();
        st.requests.retain(|_, r| now.millis_since(r.at) < REQUEST_TTL_MS);
        Ok(st
            .requests
            .iter()
            .map(|(peer, r)| ShareRequestInfo {
                id: request_code(&r.request_id),
                requester: Self::device_name(&roster, *peer),
                requested_at: r.at,
                state: r.state,
            })
            .collect())
    }

    pub(crate) fn recovery_share_decide(&self, id: &str, release: bool) -> Result<Vec<ShareRequestInfo>, WireError> {
        let roster = self.roster().ok_or_else(|| err(ErrorCode::InvalidState, "本机还没有加入任何网络"))?;
        let held = self.held()?.ok_or_else(|| err(ErrorCode::InvalidState, "本机没有持有恢复分片"))?;
        if Some(held.manifest.manifest.root) != self.current_root() {
            return Err(err(ErrorCode::InvalidState, "本机的恢复分片已因根轮换失效"));
        }
        let id = id.trim().to_ascii_lowercase();
        let now = self.system.now();
        let peer = {
            let mut st = self.recovery_shares.borrow_mut();
            let found = st
                .requests
                .iter_mut()
                .find(|(_, r)| request_code(&r.request_id) == id && now.millis_since(r.at) < REQUEST_TTL_MS);
            let Some((peer, r)) = found else {
                return Err(err(ErrorCode::NotFound, format!("没有放片请求 {id}（`nexus recovery shares requests` 列出请求）")));
            };
            if r.state != ShareRequestState::Pending {
                return Err(err(ErrorCode::InvalidState, format!("请求 {id} 已经{}", if r.state == ShareRequestState::Released { "放片" } else { "拒绝" })));
            }
            r.state = if release { ShareRequestState::Released } else { ShareRequestState::Denied };
            *peer
        };
        let outcome = if release { Outcome::Allow } else { Outcome::Deny(DenyReason::DeniedByUser) };
        self.audit_recovery_share(&roster, peer, PrincipalRef::Device(self.me()), outcome);
        self.recovery_share_requests()
    }

    // ---------- 请求设备：收集、还原、接管并轮换 ----------

    pub(crate) async fn recover_from_shares(&self) -> Result<RecoverFromSharesReport, WireError> {
        let (root, is_admin) = {
            let t = self.trust.borrow();
            (t.root, t.root_key.is_some())
        };
        let root = root.ok_or_else(|| err(ErrorCode::InvalidState, "本机还不属于任何网络：分片恢复只能在网络里的设备上用"))?;
        if is_admin {
            return Err(err(ErrorCode::InvalidState, "本机已经是管理设备"));
        }
        let roster = self.roster().ok_or_else(|| err(ErrorCode::InvalidState, "本机没有名册"))?;
        let key = load_or_create_device_key(&self.system).map_err(internal)?;
        let request_id = {
            let mut st = self.recovery_shares.borrow_mut();
            let fresh = Collection { request_id: self.random16(), ..Default::default() };
            st.collection.get_or_insert(fresh).request_id
        };
        let me = self.me();
        let mut report = ShareCollection {
            threshold: None,
            collected: Vec::new(),
            waiting: Vec::new(),
            denied: Vec::new(),
            stale: Vec::new(),
            unreachable: Vec::new(),
        };
        let mut found: Vec<Found> = Vec::new();
        let mut unreachable_ids = Vec::new();
        // 本机持片：运行这条命令就是本机主人的确认。
        if let Some(held) = self.held()? {
            if Some(held.manifest.manifest.root) != Some(root) {
                report.stale.push(Self::device_name(&roster, me));
            } else if let Some(piece) = open_share(&held.manifest.manifest.set_id, held.index, &key, &held.share) {
                // 同一次收集里只记一次（多次运行或 --wait 轮询不重复写审计）。
                let set_id = held.manifest.manifest.set_id;
                let counted = self.recovery_shares.borrow().collection.as_ref().is_some_and(|c| {
                    c.request_id == request_id && c.sets.get(&set_id).is_some_and(|(_, p)| p.contains_key(&held.index))
                });
                if !counted {
                    self.audit_recovery_share(&roster, me, PrincipalRef::Device(me), Outcome::Allow);
                }
                found.push((me, held.manifest.clone(), Some((held.index, piece))));
            }
        }
        // 管理设备从不持片（它失联正是要恢复的原因）：只问其他成员。
        let others: Vec<_> = roster.devices.iter().filter(|d| d.node_id != me && d.role != DeviceRole::Admin).cloned().collect();
        let replies = futures_util::future::join_all(others.iter().map(|d| {
            tokio::time::timeout(REQUEST_TIMEOUT, self.request(d, Request::RecoveryShareRequest { request_id }, None))
        }))
        .await;
        for (d, reply) in others.iter().zip(replies) {
            match reply {
                Ok(Ok((Response::RecoveryShare(r), _))) => {
                    let valid = |m: &SignedShareManifest| m.verify() && m.manifest.root == root && m.manifest.index_of(d.node_id).is_some();
                    match r {
                        RecoveryShareReply::None => {}
                        RecoveryShareReply::Stale => report.stale.push(d.name.clone()),
                        RecoveryShareReply::Pending { manifest } if valid(&manifest) => {
                            report.waiting.push(d.name.clone());
                            found.push((d.node_id, manifest, None));
                        }
                        RecoveryShareReply::Denied { manifest } if valid(&manifest) => {
                            report.denied.push(d.name.clone());
                            found.push((d.node_id, manifest, None));
                        }
                        RecoveryShareReply::Released { manifest, index, share }
                            if valid(&manifest) && manifest.manifest.index_of(d.node_id) == Some(index) =>
                        {
                            match open_share(&manifest.manifest.set_id, index, &key, &share) {
                                Some(piece) => found.push((d.node_id, manifest, Some((index, piece)))),
                                None => report.unreachable.push(d.name.clone()),
                            }
                        }
                        // 清单不属于当前根（对方还没收到轮换）或签名不对：当作已失效。
                        _ => report.stale.push(d.name.clone()),
                    }
                }
                Ok(Ok((Response::Error(e), _))) if e.code == ErrorCode::UnsupportedVersion => {}
                _ => {
                    report.unreachable.push(d.name.clone());
                    unreachable_ids.push(d.node_id);
                }
            }
        }
        // 把收到的分片记进会话（跨多次运行累积），选收得最多的集合。
        let (manifest, pieces) = {
            let mut st = self.recovery_shares.borrow_mut();
            let col = st.collection.as_mut().expect("刚刚建立");
            for (_, manifest, piece) in &found {
                let entry = col.sets.entry(manifest.manifest.set_id).or_insert_with(|| (manifest.clone(), BTreeMap::new()));
                if let Some((index, bytes)) = piece {
                    entry.1.insert(*index, bytes.clone());
                }
            }
            match col.sets.iter().max_by_key(|(_, (_, p))| p.len()) {
                Some((_, (m, p))) => (Some(m.clone()), p.clone()),
                None => (None, BTreeMap::new()),
            }
        };
        let Some(manifest) = manifest else {
            if !report.unreachable.is_empty() {
                return Ok(RecoverFromSharesReport::Collecting(report));
            }
            if !report.stale.is_empty() {
                return Err(err(
                    ErrorCode::InvalidInput,
                    format!("持片设备（{}）上的分片已因根轮换失效：只能用恢复码 `nexus recover <恢复码>`", report.stale.join("、")),
                ));
            }
            return Err(err(ErrorCode::NotFound, "网络里没有设备持有当前的恢复分片（管理设备没有分发过？）"));
        };
        let m = &manifest.manifest;
        report.threshold = Some(m.threshold);
        report.collected = pieces.keys().filter_map(|i| m.holders.get(usize::from(*i) - 1)).map(|h| Self::device_name(&roster, *h)).collect();
        // 只统计这个集合里的设备。
        let in_set = |name: &String| m.holders.iter().any(|h| Self::device_name(&roster, *h) == *name);
        report.waiting.retain(|n| in_set(n) && !report.collected.contains(n));
        report.denied.retain(in_set);
        if pieces.len() >= usize::from(m.threshold) {
            let seed = combine(m.threshold, &pieces, &root).ok_or_else(|| {
                err(ErrorCode::InvalidInput, "收到的分片还原不出本网络的根密钥（有持片设备给出了坏的分片）：请联系持片设备主人核实")
            })?;
            let previous_holders: Vec<String> =
                m.holders.iter().filter(|h| **h != me).map(|h| Self::device_name(&roster, *h)).collect();
            let threshold = m.threshold;
            self.recovery_shares.borrow_mut().collection = None;
            let membership = self.recover_with_seed(seed).await?;
            // 同一步立即轮换根：旧根种子与全部旧分片随即作废，不留窗口。
            let rotated = self.rotate_root().await.map_err(|e| {
                err(
                    e.code,
                    format!("已用恢复分片接管，但轮换根密钥失败（{}）：旧分片仍然有效，请立即运行 `nexus rotate-root`", e.message),
                )
            })?;
            let _ = self.system.store_delete(KEY_HELD);
            return Ok(RecoverFromSharesReport::Recovered(Box::new(ShareRecovered { membership, rotated, threshold, previous_holders })));
        }
        let unreachable_holders = m.holders.iter().filter(|h| unreachable_ids.contains(h)).count();
        let possible = pieces.len() + report.waiting.len() + unreachable_holders;
        if possible < usize::from(m.threshold) {
            self.recovery_shares.borrow_mut().collection = None;
            if !report.denied.is_empty() {
                return Err(err(
                    ErrorCode::Denied,
                    format!(
                        "{} 拒绝放片，剩下的分片凑不够 {} 片（已收到 {} 片）：本机没有任何改动",
                        report.denied.join("、"),
                        m.threshold,
                        pieces.len()
                    ),
                ));
            }
            return Err(err(
                ErrorCode::NotFound,
                format!("可用的分片凑不够 {} 片（已收到 {} 片）：本机没有任何改动", m.threshold, pieces.len()),
            ));
        }
        Ok(RecoverFromSharesReport::Collecting(report))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seed() -> [u8; 32] {
        let mut s = [0u8; 32];
        for (i, b) in s.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(29).wrapping_add(3);
        }
        s
    }

    fn pieces(list: &[Vec<u8>], pick: &[usize]) -> BTreeMap<u8, Vec<u8>> {
        pick.iter().map(|&i| (list[i][0], list[i].clone())).collect()
    }

    #[test]
    fn any_two_of_three_restore_and_one_does_not() {
        let s = seed();
        let root = SecretKey::from_seed(s).public();
        let list = split(&s, 2, 3, [7; 32]);
        assert_eq!(list.len(), 3);
        assert!(list.iter().all(|p| p.len() == 33));
        assert_eq!(list.iter().map(|p| p[0]).collect::<Vec<_>>(), vec![1, 2, 3]);
        for pick in [[0, 1], [0, 2], [1, 2]] {
            assert_eq!(combine(2, &pieces(&list, &pick), &root), Some(s), "{pick:?}");
        }
        for one in 0..3 {
            assert_eq!(combine(2, &pieces(&list, &[one]), &root), None);
            // 单独一片不含种子的任何原样字节片段。
            assert!(!list[one][1..].windows(8).any(|w| s.windows(8).any(|x| x == w)));
        }
    }

    #[test]
    fn shares_of_another_split_do_not_mix_and_bad_share_is_skipped() {
        let s = seed();
        let root = SecretKey::from_seed(s).public();
        let a = split(&s, 2, 3, [7; 32]);
        let b = split(&s, 2, 3, [8; 32]);
        assert_ne!(a, b, "每次分发的分片都不同");
        let mixed: BTreeMap<u8, Vec<u8>> = [(1, a[0].clone()), (2, b[1].clone())].into();
        assert_eq!(combine(2, &mixed, &root), None);
        // 三片里有一片坏了：按组合绕开。
        let mut bad = a[1].clone();
        bad[5] ^= 0x55;
        let with_bad: BTreeMap<u8, Vec<u8>> = [(1, a[0].clone()), (2, bad), (3, a[2].clone())].into();
        assert_eq!(combine(2, &with_bad, &root), Some(s));
        // 还原出的不是这个根时不算。
        assert_eq!(combine(2, &pieces(&a, &[0, 1]), &SecretKey::from_seed([1; 32]).public()), None);
    }

    #[test]
    fn three_of_five() {
        let s = seed();
        let root = SecretKey::from_seed(s).public();
        let list = split(&s, 3, 5, [9; 32]);
        assert_eq!(combine(3, &pieces(&list, &[0, 2, 4]), &root), Some(s));
        assert_eq!(combine(3, &pieces(&list, &[1, 3]), &root), None);
    }
}
