//! Drive（M4.1、M4.2）：工作区、内容存储、提交，以及和存储设备之间的同步。
//!
//! 每个工作区有一个「头」（最近的提交）和一份「工作树」（尚未提交的状态）。两者都是按内容寻址的
//! 目录树的根；写入只是产生新的对象和新的根（写时复制），旧的根不受影响。

use crate::{err, internal, load, save, CtlServer, Node, Principal};
use nexus_core_proto::roster::Roster;
use nexus_drive_core::chunk::Chunker;
use nexus_drive_core::path::{valid_workspace, DrivePath};
use nexus_drive_core::tree::{self, ChangeKind, DriveError, Entry, Rebase, Store};
use nexus_drive_core::history::{self, Relation};
use nexus_drive_core::{ChunkRef, Commit, CommitAgent, FileManifest, Hash};
use nexus_fabric::{read_msg, read_response, write_msg, write_response, Proto, Transport};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use nexus_sys::System;
use nexus_wire::{
    AgentCredential, CtlResponse, DriveChange, DriveCommitInfo, DriveEntryInfo, DriveRequest, DriveResponse, DriveSyncReport, DriveWhere,
    DriveDiscoveryNode, DriveDiscoveryState, DriveDiscoveryWorkspace, ErrorCode, Input, Request, Response, WireError, WorkspaceInfo,    DriveAgentChanges,
    NetWorkspaceReport, NetWorkspaceInfo, NetWorkspaceHolder, NetWorkspacePeer, NetWorkspacePeerState, NetWorkspaceViewState,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io;

mod replicas;

pub(crate) const KEY_DRIVE: &str = "drive-v2";
/// 预读清单单独保存：工作区 → 名字 → 文件（按第一次读到的顺序）。
pub(crate) const KEY_PROFILES: &str = "drive-profiles-v1";
/// 每个 agent 自己的工作树（R199）单独保存：工作区 → agent 公钥（十六进制）→ 工作树。
pub(crate) const KEY_AGENT_WORK: &str = "drive-agent-work-v1";

type AgentWorkTrees = BTreeMap<String, BTreeMap<String, AgentWork>>;

/// 一个 agent 在本机一个工作区里还没提交的改动（R199）。
///
/// 同一台设备上的 agent 各有一份工作树：读写只看到自己的改动和设备共用的工作树，提交只交自己的改动，
/// 提交记下是哪个 agent。没有改动的 agent 没有这一项，直接看设备共用的工作树。
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct AgentWork {
    pub label: String,
    pub key: [u8; 32],
    /// 从哪个根开始改的（当时设备共用的工作树）。
    pub fork: Hash,
    /// 开始改时的头：提交时据此发现之后别人提交过的路径。
    pub base_head: Option<Hash>,
    pub work: Hash,
}

type Profiles = BTreeMap<String, BTreeMap<String, Vec<String>>>;

/// 正在记录的预读清单。
#[derive(Clone, Debug, Default)]
pub(crate) struct Recording {
    pub name: String,
    pub files: Vec<String>,
    pub seen: std::collections::BTreeSet<String>,
}

/// 一次取对象、查缺少的对象最多带这么多哈希（一帧之内）。
const BATCH: usize = 8192;
/// 问一台设备是不是存储设备的时限。
const PROBE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(3);
const NET_LIST_MAX_PEERS: usize = 64;
const NET_LIST_PEER_WORKSPACES: usize = 512;
const NET_LIST_MAX_HOLDERS: usize = 2048;

/// 提交号前缀至少这么长。
const MIN_PREFIX: usize = 8;

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub(crate) struct DriveState {
    pub workspaces: BTreeMap<String, WsState>,
    /// 本机是否作为存储设备（保存登记过的工作区的完整副本）。
    pub serving: bool,
    #[serde(skip)]
    pub profiles: Profiles,
    /// 工作区 → 正在记录的清单（不保存：重启后不再记录）。
    #[serde(skip)]
    pub recording: BTreeMap<String, Recording>,
    /// 每个 agent 自己的工作树（R199，单独保存）。
    #[serde(skip)]
    pub agent_work: AgentWorkTrees,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct WsState {
    pub head: Option<Hash>,
    pub work: Hash,
    /// 保存完整副本的设备（名字）。存储设备自己登记的工作区这里为空。
    pub replicas: Vec<String>,
    /// 最近一次知道的存储设备上的头。
    pub remote: Option<Hash>,
}

impl DriveState {
    pub fn load<S: System>(sys: &S) -> io::Result<Self> {
        let mut state: Self = load(sys, KEY_DRIVE)?.unwrap_or_default();
        state.profiles = load(sys, KEY_PROFILES)?.unwrap_or_default();
        state.agent_work = load(sys, KEY_AGENT_WORK)?.unwrap_or_default();
        Ok(state)
    }
}

/// 接缝上的对象存储。记录首次写入错误，调用方在推进工作区根之前必须通过 [`Cas::finish`] 检查。
pub(crate) struct Cas<'a, S> {
    sys: &'a S,
    err: Option<io::Error>,
}

impl<'a, S: System> Cas<'a, S> {
    pub(crate) fn new(sys: &'a S) -> Self {
        Self { sys, err: None }
    }

    pub(crate) fn finish(&mut self) -> Result<(), WireError> {
        match self.err.take() {
            Some(e) => Err(internal(format!("写入对象存储失败：{e}"))),
            None => Ok(()),
        }
    }
}

impl<S: System> Store for Cas<'_, S> {
    fn get(&self, hash: &Hash) -> Option<Vec<u8>> {
        self.sys.cas_get(&hash.0).ok().flatten()
    }
    fn put(&mut self, bytes: Vec<u8>) -> Hash {
        let h = Hash::of(&bytes);
        if self.err.is_none() {
            if let Err(e) = self.sys.cas_put(&h.0, &bytes) {
                self.err = Some(e);
            }
        }
        h
    }
}

fn tree_err(e: DriveError, path: &DrivePath) -> WireError {
    match e {
        DriveError::NotFound => err(ErrorCode::NotFound, format!("没有 {path}")),
        DriveError::NotADirectory => err(ErrorCode::InvalidInput, format!("{path} 的上级不是目录")),
        DriveError::IsADirectory => err(ErrorCode::InvalidInput, format!("{path} 是目录")),
        DriveError::Missing(h) => internal(format!("本机缺少对象 {}", h.short())),
    }
}

fn parse(path: &str) -> Result<DrivePath, WireError> {
    path.parse::<DrivePath>().map_err(|m| err(ErrorCode::InvalidInput, m))
}

fn agent_id(agent: &AgentCredential) -> String {
    Hash(agent.cert.cert.agent.0).to_string()
}

fn kind_name(k: ChangeKind) -> &'static str {
    match k {
        ChangeKind::Added => "added",
        ChangeKind::Modified => "modified",
        ChangeKind::Deleted => "deleted",
    }
}

fn entry_info(name: String, e: &Entry) -> DriveEntryInfo {
    match e {
        Entry::File { manifest, size, exec } => {
            DriveEntryInfo { name, kind: "file".into(), size: *size, exec: *exec, target: None, content: Some(manifest.0) }
        }
        Entry::Dir { .. } => DriveEntryInfo { name, kind: "dir".into(), size: 0, exec: false, target: None, content: None },
        Entry::Symlink { target } => DriveEntryInfo {
            name,
            kind: "symlink".into(),
            size: target.len() as u64,
            exec: false,
            target: Some(target.clone()),
            content: None,
        },
    }
}

impl<T: Transport, S: System> Node<T, S> {
    pub(crate) async fn drive(&self, req: DriveRequest, agent: Option<AgentCredential>, mut server: CtlServer) {
        if let Err(e) = self.drive_allowed(&req, agent.as_ref()).await {
            let _ = server.tx.send(CtlResponse::Error(e)).await;
            return;
        }
        let result = match req {
            DriveRequest::Cat { path, at, offset, length } => {
                return self.drive_cat(&path, at.as_deref(), offset, length, agent.as_ref(), server).await
            }
            DriveRequest::Put { path, exec } => self.drive_put(&path, exec, agent.as_ref(), &mut server).await,
            DriveRequest::Create { ws, replicas } => self.drive_create(&ws, replicas).await,
            DriveRequest::List => self.drive_list(agent.as_ref()),
            DriveRequest::ListNet => self.drive_list_net(agent.as_ref()).await,
            DriveRequest::Discover => self.drive_discover().await,
            DriveRequest::Serve { on } => self.drive_serve(on),
            DriveRequest::Sync { ws } => self.drive_sync(&ws).await.map(DriveResponse::Synced),
            DriveRequest::Merge { ws } => self.drive_merge(&ws, agent.as_ref()).await,
            DriveRequest::Where { path } => self.drive_where(&path, agent.as_ref()),
            DriveRequest::Ls { path, at } => self.drive_ls(&path, at.as_deref(), agent.as_ref()),
            DriveRequest::Symlink { path, target } => {
                self.drive_set(&path, Entry::Symlink { target }, agent.as_ref()).map(|_| DriveResponse::Written { path, size: 0 })
            }
            DriveRequest::Mkdir { path } => self.drive_mkdir(&path, agent.as_ref()),
            DriveRequest::Rename { from, to } => self.drive_rename(&from, &to, agent.as_ref()),
            DriveRequest::Copy { from, to } => self.drive_copy(&from, &to, agent.as_ref()),
            DriveRequest::Chmod { path, exec } => self.drive_chmod(&path, exec, agent.as_ref()),
            DriveRequest::Stamp { ws } => self.work_of(&ws, agent.as_ref()).map(|w| DriveResponse::Stamp { tree: w.0 }),
            DriveRequest::Record { ws, name } => self.drive_record(&ws, name).await,
            DriveRequest::Prefetch { ws, profile, all } => {
                self.drive_prefetch(&ws, profile, all, agent.as_ref()).await.map(DriveResponse::Prefetched)
            }
            DriveRequest::Rm { path, recursive } => self.drive_rm(&path, recursive, agent.as_ref()),
            DriveRequest::Status { ws } => self.drive_status(&ws, agent.as_ref()),
            DriveRequest::Commit { ws, message } => self.drive_commit(&ws, message, agent.as_ref()).await,
            DriveRequest::Log { ws } => self.drive_log(&ws),
            DriveRequest::Delete { ws, force } => self.drive_delete(&ws, force),
            DriveRequest::Replicas { ws } => self.drive_replicas(&ws).await.map(DriveResponse::Replicas),
            DriveRequest::ReplicaAdd { ws, device } => self.drive_replica_add(&ws, &device).await.map(DriveResponse::Replicas),
            DriveRequest::ReplicaRemove { ws, device, force } => {
                self.drive_replica_remove(&ws, &device, force).await.map(DriveResponse::Replicas)
            }
            DriveRequest::Reconcile => Ok(DriveResponse::Reconciled(self.drive_reconcile().await)),
        };
        let resp = match result {
            Ok(r) => CtlResponse::Drive(r),
            Err(e) => CtlResponse::Error(e),
        };
        let _ = server.tx.send(resp).await;
    }

    fn ws(&self, name: &str) -> Result<WsState, WireError> {
        self.drive_state
            .borrow()
            .workspaces
            .get(name)
            .cloned()
            .ok_or_else(|| err(ErrorCode::NotFound, format!("没有工作区 {name}")))
    }

    fn update_ws(&self, name: &str, f: impl FnOnce(&mut WsState)) -> Result<(), WireError> {
        let mut state = self.drive_state.borrow_mut();
        let ws = state.workspaces.get_mut(name).ok_or_else(|| err(ErrorCode::NotFound, format!("没有工作区 {name}")))?;
        f(ws);
        save(&self.system, KEY_DRIVE, &*state).map_err(internal)
    }

    /// 调用方看到的工作树（R199）：agent 有自己的改动时是它自己的那份，否则是设备共用的工作树。
    fn work_of(&self, name: &str, agent: Option<&AgentCredential>) -> Result<Hash, WireError> {
        let ws = self.ws(name)?;
        let own = agent.and_then(|a| self.drive_state.borrow().agent_work.get(name).and_then(|m| m.get(&agent_id(a))).map(|w| w.work));
        Ok(own.unwrap_or(ws.work))
    }

    fn agent_work(&self, name: &str, agent: &AgentCredential) -> Option<AgentWork> {
        self.drive_state.borrow().agent_work.get(name).and_then(|m| m.get(&agent_id(agent))).cloned()
    }

    /// 调用方的工作树从 `from` 改成 `new`。agent 第一次改动时从 `from`（当时设备共用的工作树）分出自己的一份；
    /// 改回和起点一样时不再单独保存。
    fn set_work(&self, name: &str, agent: Option<&AgentCredential>, from: Hash, new: Hash) -> Result<(), WireError> {
        let Some(a) = agent else { return self.update_ws(name, |w| w.work = new) };
        let head = self.ws(name)?.head;
        let id = agent_id(a);
        let mut state = self.drive_state.borrow_mut();
        let trees = state.agent_work.entry(name.to_string()).or_default();
        match trees.get_mut(&id) {
            Some(w) => {
                w.work = new;
                if w.work == w.fork {
                    trees.remove(&id);
                }
            }
            None if new != from => {
                let label = a.cert.cert.label.clone();
                trees.insert(id, AgentWork { label, key: a.cert.cert.agent.0, fork: from, base_head: head, work: new });
            }
            None => {}
        }
        if trees.is_empty() {
            state.agent_work.remove(name);
        }
        save(&self.system, KEY_AGENT_WORK, &state.agent_work).map_err(internal)
    }

    fn drop_agent_work(&self, name: &str, id: &str) -> Result<(), WireError> {
        let mut state = self.drive_state.borrow_mut();
        if let Some(trees) = state.agent_work.get_mut(name) {
            trees.remove(id);
            if trees.is_empty() {
                state.agent_work.remove(name);
            }
        }
        save(&self.system, KEY_AGENT_WORK, &state.agent_work).map_err(internal)
    }

    /// 调用方未提交的改动：agent 只看自己的（R199），人看设备共用的工作树。
    fn changes_of(&self, name: &str, agent: Option<&AgentCredential>) -> Result<Vec<DriveChange>, WireError> {
        let Some(a) = agent else { return self.changes(&self.ws(name)?) };
        self.ws(name)?;
        let Some(w) = self.agent_work(name, a) else { return Ok(Vec::new()) };
        let d = tree::diff(&Cas::new(&self.system), Some(w.fork), w.work).map_err(|e| internal(format!("{e:?}")))?;
        Ok(d.into_iter().map(|c| DriveChange { kind: kind_name(c.kind).into(), path: c.path }).collect())
    }

    async fn drive_create(&self, name: &str, replicas: Vec<String>) -> Result<DriveResponse, WireError> {
        if !valid_workspace(name) {
            return Err(err(ErrorCode::InvalidInput, format!("工作区名只能是小写字母、数字和连字符，1 到 32 个字符：{name}")));
        }
        if self.drive_state.borrow().workspaces.contains_key(name) {
            return Err(err(ErrorCode::InvalidInput, format!("已经有工作区 {name}")));
        }
        // 副本：指定的设备，或者网络里开了 serve 的设备。
        let replicas = if replicas.is_empty() {
            self.storage_devices().await
        } else {
            for r in &replicas {
                if self.resolve(r)?.node_id == self.me() {
                    return Err(err(ErrorCode::InvalidInput, format!("{r} 就是本机")));
                }
            }
            replicas
        };
        for r in &replicas {
            let device = self.resolve(r)?;
            match self.request(&device, Request::DriveRegister { ws: name.to_string() }, None).await {
                Ok((Response::Ok, _)) => {}
                Ok((Response::Error(e), _)) => return Err(e),
                Ok(_) => return Err(internal("存储设备的回应无法理解")),
                Err(e) => return Err(err(ErrorCode::Unreachable, format!("连不上存储设备 {r}：{e}"))),
            }
        }
        self.insert_ws(name, replicas)?;
        Ok(DriveResponse::Created { ws: name.to_string() })
    }

    fn insert_ws(&self, name: &str, replicas: Vec<String>) -> Result<(), WireError> {
        let mut state = self.drive_state.borrow_mut();
        if !state.workspaces.contains_key(name) {
            let mut cas = Cas::new(&self.system);
            let work = tree::empty(&mut cas);
            cas.finish()?;
            state.workspaces.insert(name.to_string(), WsState { head: None, work, replicas, remote: None });
        }
        save(&self.system, KEY_DRIVE, &*state).map_err(internal)
    }

    /// 网络里开了 serve 的其他设备（名字）。连不上的设备不算。
    async fn storage_devices(&self) -> Vec<String> {
        let Some(roster) = self.roster() else { return Vec::new() };
        let others: Vec<_> = roster.devices.into_iter().filter(|d| d.node_id != self.me()).collect();
        let answers = futures_util::future::join_all(others.iter().map(|d| async move {
            match tokio::time::timeout(PROBE_TIMEOUT, self.request(d, Request::DriveInfo, None)).await {
                Ok(Ok((Response::DriveInfo { serving: true, .. }, _))) => Some(d.name.clone()),
                _ => None,
            }
        }))
        .await;
        answers.into_iter().flatten().collect()
    }

    fn drive_serve(&self, on: Option<bool>) -> Result<DriveResponse, WireError> {
        let mut state = self.drive_state.borrow_mut();
        if let Some(on) = on {
            state.serving = on;
            save(&self.system, KEY_DRIVE, &*state).map_err(internal)?;
        }
        Ok(DriveResponse::Serving { on: state.serving })
    }

    fn head_tree(&self, ws: &WsState) -> Result<Option<Hash>, WireError> {
        ws.head.map(|c| self.commit(c).map(|c| c.tree)).transpose()
    }

    fn commit(&self, hash: Hash) -> Result<Commit, WireError> {
        Cas::new(&self.system)
            .get(&hash)
            .and_then(|b| Commit::decode(&b))
            .ok_or_else(|| internal(format!("本机缺少提交 {}", hash.short())))
    }

    fn changes(&self, ws: &WsState) -> Result<Vec<DriveChange>, WireError> {
        let base = self.head_tree(ws)?;
        let d = tree::diff(&Cas::new(&self.system), base, ws.work).map_err(|e| internal(format!("{e:?}")))?;
        Ok(d.into_iter().map(|c| DriveChange { kind: kind_name(c.kind).into(), path: c.path }).collect())
    }

    fn drive_list(&self, agent: Option<&AgentCredential>) -> Result<DriveResponse, WireError> {
        let all: Vec<(String, WsState)> = self.drive_state.borrow().workspaces.clone().into_iter().collect();
        let mut out = Vec::new();
        for (name, ws) in all {
            if agent.is_some() && self.authorize_local(agent, &Request::DriveGet { ws: name.clone(), hashes: Vec::new() }).is_err() {
                continue;
            }
            let changes = self.changes_of(&name, agent)?.len() as u32;
            // 人能看到哪些 agent 在这个工作区里有还没提交的改动（agent 看不到别的 agent）。
            let mut agents = Vec::new();
            if agent.is_none() {
                let pending: Vec<AgentWork> =
                    self.drive_state.borrow().agent_work.get(&name).map(|m| m.values().cloned().collect()).unwrap_or_default();
                for w in pending {
                    let n = tree::diff(&Cas::new(&self.system), Some(w.fork), w.work).map_err(|e| internal(format!("{e:?}")))?.len() as u32;
                    agents.push(DriveAgentChanges { agent: w.label, agent_key: Hash(w.key).to_string(), changes: n });
                }
            }
            out.push(WorkspaceInfo { name, head: ws.head.map(|h| h.to_string()), changes, agents });
        }
        Ok(DriveResponse::Workspaces(out))
    }

    /// 显式发现其他存储设备：只取现有 DriveInfo 元数据，不创建登记、不触发同步。
    /// 该方法只允许本机所有者（drive_allowed），因此可以用本机设备身份查询。
    async fn drive_discover(&self) -> Result<DriveResponse, WireError> {
        let roster = self.roster().ok_or_else(|| err(ErrorCode::InvalidState, "尚未入网，无法发现远端工作区"))?;
        let mut others: Vec<_> = roster.devices.into_iter().filter(|d| d.node_id != self.me()).collect();
        others.sort_by(|a, b| a.name.cmp(&b.name));
        let mut nodes = Vec::with_capacity(others.len());
        for batch in others.chunks(8) {
            nodes.extend(futures_util::future::join_all(batch.iter().map(|d| async move {
                let (state, mut workspaces) = match tokio::time::timeout(PROBE_TIMEOUT, self.request(d, Request::DriveInfo, None)).await {
                    Ok(Ok((Response::DriveInfo { serving: true, workspaces }, _))) => {
                        let mut names = std::collections::BTreeSet::new();
                        if workspaces.iter().any(|(name, _)| !valid_workspace(name) || !names.insert(name.clone())) {
                            (DriveDiscoveryState::Error, Vec::new())
                        } else {
                            let list = workspaces.into_iter()
                                .map(|(name, head)| DriveDiscoveryWorkspace { name, head: head.map(|h| Hash(h).to_string()) }).collect::<Vec<_>>();
                            (DriveDiscoveryState::Serving, list)
                        }
                    }
                    Ok(Ok((Response::DriveInfo { serving: false, .. }, _))) => (DriveDiscoveryState::NotServing, Vec::new()),
                    Ok(Ok(_)) => (DriveDiscoveryState::Error, Vec::new()),
                    Ok(Err(_)) | Err(_) => (DriveDiscoveryState::Unreachable, Vec::new()),
                };
                workspaces.sort_by(|a, b| a.name.cmp(&b.name));
                DriveDiscoveryNode { device: d.name.clone(), state, workspaces }
            })).await);
        }
        Ok(DriveResponse::Discovered(nodes))
    }

    /// R414: owner network metadata. An Agent invoking the new request must
    /// receive precisely its old grant-filtered local List, never a Device
    /// principal fan-out (that would expose ungranted remote metadata).
    async fn drive_list_net(&self, agent: Option<&AgentCredential>) -> Result<DriveResponse, WireError> {
        if agent.is_some() { return self.drive_list(agent); }
        let local=match self.drive_list(None)? {
            DriveResponse::Workspaces(rows)=>rows,
            _=>return Err(internal("本机工作区列表回应异常")),
        };
        let mut me=self.my_name().unwrap_or_else(|_|self.configured_name.clone());
        let serving=self.drive_state.borrow().serving;
        let mut roster_epoch=self.roster_epoch.subscribe();
        let before=self.roster();
        let mut roster_changed=false;
        let mut answers=BTreeMap::new();
        let mut omitted_peers=0;
        if let Some(roster)=before.as_ref() {
            use futures_util::StreamExt;
            let mut others=roster.devices.iter().filter(|d|d.node_id!=self.me()).cloned().collect::<Vec<_>>();
            others.sort_by(|a,b|a.name.cmp(&b.name));
            omitted_peers=others.len().saturating_sub(NET_LIST_MAX_PEERS).min(u32::MAX as usize) as u32;
            others.truncate(NET_LIST_MAX_PEERS);
            for d in &others {answers.insert(d.name.clone(),NetObservation::unknown(NetWorkspacePeerState::BudgetExceeded));}
            // A single deadline covers the entire snapshot of peers, not N
            // sequential timeouts. At most 8 RPCs in flight. Unstarted or
            // unfinished observations remain explicitly unknown.
            let deadline=tokio::time::Instant::now()+PROBE_TIMEOUT;
            let pending=futures_util::stream::iter(others).map(|d|async move {
                // A read-only inventory probe must not use request(), whose
                // StaleRoster recovery pushes the current roster and hints to
                // the old peer even if it was removed during this fan-out.
                let result=if self.verify_cached_grant_if_present().is_err() {
                    NetObservation::unknown(NetWorkspacePeerState::Error)
                } else { match tokio::time::timeout(PROBE_TIMEOUT,self.request_once(d.node_id,Proto::Rpc,Principal::Device,Request::DriveInfo)).await {
                    Ok(Ok((Response::DriveInfo {serving,workspaces},_)))=>validate_net_observation(serving,workspaces),
                    Ok(Ok(_))=>NetObservation::unknown(NetWorkspacePeerState::Error),
                    Ok(Err(_))=>NetObservation::unknown(NetWorkspacePeerState::Unreachable),
                    Err(_)=>NetObservation::unknown(NetWorkspacePeerState::Unreachable),
                }};
                (d.name,result)
            }).buffer_unordered(8);
            tokio::pin!(pending);
            loop {
                // Stop polling new peer futures on any observed roster epoch
                // change. Drop pending RPCs before taking the final snapshot.
                tokio::select! {
                    biased;
                    _=roster_epoch.changed()=>{roster_changed=true;break;}
                    item=tokio::time::timeout_at(deadline,pending.next())=>match item {
                        Ok(Some((name,observation)))=>{answers.insert(name,observation);}
                        _=>break,
                    },
                }
            }
        }
        let after=self.roster();
        roster_changed|=roster_epoch.has_changed().unwrap_or(true)||before!=after;
        if roster_changed {me=self.my_name().unwrap_or_else(|_|self.configured_name.clone());}
        let current_peers=after.as_ref().map_or(0,|roster|roster.devices.iter().filter(|d|d.node_id!=self.me()).count().min(u32::MAX as usize) as u32);
        let mut report=finish_net_workspaces(me,serving,local,roster_changed,after.as_ref(),answers,NetPeerCounts {omitted:omitted_peers,current:current_peers});
        // Local List remains exact. If it plus metadata would exceed the
        // control frame, omit network inventory explicitly, rather than lose
        // the whole response or falsely call an incomplete view complete.
        if nexus_wire::encode(&CtlResponse::Drive(DriveResponse::NetWorkspaces(report.clone()))).is_err() {
            report.omitted_local=report.local.len().min(u32::MAX as usize) as u32;
            report.omitted_peers=current_peers;
            report.workspaces.clear();report.peers.clear();
            if report.state==NetWorkspaceViewState::Complete {report.state=NetWorkspaceViewState::Partial;}
            if nexus_wire::encode(&CtlResponse::Drive(DriveResponse::NetWorkspaces(report.clone()))).is_err() {
                return Err(err(ErrorCode::InvalidInput,"工作区列表超出控制通道帧上限"));
            }
        }
        Ok(DriveResponse::NetWorkspaces(report))
    }

    /// 在提交历史里按前缀找提交（从头沿父提交往回走）。
    fn find_commit(&self, ws: &WsState, prefix: &str) -> Result<Commit, WireError> {
        let prefix = prefix.to_ascii_lowercase();
        if prefix.len() < MIN_PREFIX || !prefix.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(err(ErrorCode::InvalidInput, format!("提交号至少写 {MIN_PREFIX} 个十六进制字符：{prefix}")));
        }
        let Some(head) = ws.head else { return Err(err(ErrorCode::NotFound, format!("没有提交 {prefix}"))) };
        let all = history::ancestors(&|h: &Hash| self.commit(*h).ok(), head)
            .map_err(|h| internal(format!("本机缺少提交 {}", h.short())))?;
        match all.into_iter().find(|h| h.to_string().starts_with(&prefix)) {
            Some(h) => self.commit(h),
            None => Err(err(ErrorCode::NotFound, format!("没有提交 {prefix}"))),
        }
    }

    /// 要看的根：`at` 为空时是调用方的工作树，否则是那次提交的树。
    fn root(&self, name: &str, at: Option<&str>, agent: Option<&AgentCredential>) -> Result<Hash, WireError> {
        match at {
            None => self.work_of(name, agent),
            Some(p) => Ok(self.find_commit(&self.ws(name)?, p)?.tree),
        }
    }

    fn drive_ls(&self, path: &str, at: Option<&str>, agent: Option<&AgentCredential>) -> Result<DriveResponse, WireError> {
        let p = parse(path)?;
        let root = self.root(&p.ws, at, agent)?;
        let cas = Cas::new(&self.system);
        let entry = tree::lookup(&cas, root, &p.parts).map_err(|e| tree_err(e, &p))?;
        let entries = match entry {
            None => return Err(err(ErrorCode::NotFound, format!("没有 {p}"))),
            Some(Entry::Dir { tree }) => {
                let t = tree::load(&cas, tree).map_err(|e| tree_err(e, &p))?;
                t.entries.iter().map(|(n, e)| entry_info(n.clone(), e)).collect()
            }
            Some(e) => vec![entry_info(p.parts.last().cloned().unwrap_or_default(), &e)],
        };
        Ok(DriveResponse::Entries { path: p.to_string(), entries })
    }

    async fn drive_cat(&self, path: &str, at: Option<&str>, offset: u64, length: Option<u64>, agent: Option<&AgentCredential>, server: CtlServer) {
        let prepared = (|| {
            let p = parse(path)?;
            let root = self.root(&p.ws, at, agent)?;
            let cas = Cas::new(&self.system);
            match tree::lookup(&cas, root, &p.parts).map_err(|e| tree_err(e, &p))? {
                None => Err(err(ErrorCode::NotFound, format!("没有 {p}"))),
                Some(Entry::Dir { .. }) => Err(err(ErrorCode::InvalidInput, format!("{p} 是目录"))),
                Some(Entry::Symlink { target }) => Err(err(ErrorCode::InvalidInput, format!("{p} 是指向 {target} 的符号链接"))),
                Some(Entry::File { manifest, .. }) => cas
                    .get(&manifest)
                    .and_then(|b| FileManifest::decode(&b))
                    .ok_or_else(|| internal(format!("本机缺少 {p} 的清单"))),
            }
        })();
        let manifest = match prepared {
            Ok(m) => m,
            Err(e) => {
                let _ = server.tx.send(CtlResponse::Error(e)).await;
                return;
            }
        };
        if at.is_none() {
            self.note_read(path);
        }
        // 本机没有的块从存储设备取（只取这个范围用到的）。
        let spans = manifest.spans(offset, length.unwrap_or(u64::MAX));
        let mut missing = Vec::new();
        for span in &spans {
            match self.system.cas_has(&span.hash.0) {
                Ok(true) => {}
                Ok(false) => missing.push(span.hash),
                Err(e) => {
                    let _ = server.tx.send(CtlResponse::Error(internal(format!("检查块 {} 失败：{e}", span.hash.short())))).await;
                    return;
                }
            }
        }
        if !missing.is_empty() {
            let ws = path.split_once(':').map(|(w, _)| w.to_string()).unwrap_or_default();
            if let Err(e) = self.fetch(&ws, &missing).await {
                let _ = server.tx.send(CtlResponse::Error(e)).await;
                return;
            }
        }
        if server.tx.send(CtlResponse::Ok).await.is_err() {
            return;
        }
        for span in spans {
            let chunk = match self.system.cas_get(&span.hash.0) {
                Ok(Some(chunk)) => chunk,
                Ok(None) => {
                    let _ = server.tx.send(CtlResponse::Error(internal(format!("本机缺少块 {}", span.hash.short())))).await;
                    return;
                }
                Err(e) => {
                    let _ = server.tx.send(CtlResponse::Error(internal(format!("读取块 {} 失败：{e}", span.hash.short())))).await;
                    return;
                }
            };
            // Verify the entire addressed chunk before emitting any bytes from it.
            // Corruption is not absence; preserve the local object for explicit repair.
            if Hash::of(&chunk) != span.hash {
                let _ = server.tx.send(CtlResponse::Error(internal(format!("本机块 {} 内容校验失败", span.hash.short())))).await;
                return;
            }
            let Some(part) = chunk.get(span.from as usize..span.to as usize) else {
                let _ = server.tx.send(CtlResponse::Error(internal(format!("本机块 {} 范围不合法", span.hash.short())))).await;
                return;
            };
            let part = part.to_vec();
            if server.tx.send(CtlResponse::PipeData(part)).await.is_err() {
                return;
            }
        }
        let _ = server.tx.send(CtlResponse::PipeEnd).await;
    }

    async fn drive_put(&self, path: &str, exec: bool, agent: Option<&AgentCredential>, server: &mut CtlServer) -> Result<DriveResponse, WireError> {
        let p = parse(path)?;
        if p.parts.is_empty() {
            return Err(err(ErrorCode::InvalidInput, "要写的是文件，不是工作区的根"));
        }
        self.ws(&p.ws)?;
        let mut cas = Cas::new(&self.system);
        let mut chunker = Chunker::default();
        // 块边读边存，内存里只留清单。
        let mut chunks: Vec<ChunkRef> = Vec::new();
        let store = |new: Vec<Vec<u8>>, chunks: &mut Vec<ChunkRef>, cas: &mut Cas<S>| {
            for c in new {
                let len = c.len() as u32;
                chunks.push(ChunkRef { hash: cas.put(c), len });
            }
        };
        loop {
            match server.rx.recv().await {
                Some(Input::Stdin(b)) => store(chunker.push(&b), &mut chunks, &mut cas),
                Some(Input::CloseStdin) => break,
                Some(Input::Cancel) | None => return Err(err(ErrorCode::InvalidInput, "写入被取消")),
                Some(_) => {}
            }
        }
        store(chunker.finish(), &mut chunks, &mut cas);
        let manifest = FileManifest { size: chunks.iter().map(|c| c.len as u64).sum(), chunks };
        let size = manifest.size;
        let mh = cas.put(manifest.encode());
        cas.finish()?;
        self.drive_set(path, Entry::File { manifest: mh, size, exec }, agent)?;
        Ok(DriveResponse::Written { path: p.to_string(), size })
    }

    /// 把调用方工作树里的一项设成 `entry`。
    fn drive_set(&self, path: &str, entry: Entry, agent: Option<&AgentCredential>) -> Result<Hash, WireError> {
        let p = parse(path)?;
        if p.parts.is_empty() {
            return Err(err(ErrorCode::InvalidInput, "不能替换工作区的根"));
        }
        let from = self.work_of(&p.ws, agent)?;
        let mut cas = Cas::new(&self.system);
        let work = tree::set(&mut cas, from, &p.parts, entry).map_err(|e| tree_err(e, &p))?;
        cas.finish()?;
        self.set_work(&p.ws, agent, from, work)?;
        Ok(work)
    }

    fn drive_rm(&self, path: &str, recursive: bool, agent: Option<&AgentCredential>) -> Result<DriveResponse, WireError> {
        let p = parse(path)?;
        let from = self.work_of(&p.ws, agent)?;
        let mut cas = Cas::new(&self.system);
        let work = tree::remove(&mut cas, from, &p.parts, recursive).map_err(|e| match e {
            DriveError::IsADirectory if !p.parts.is_empty() => err(ErrorCode::InvalidInput, format!("{p} 是目录：删除目录要加 -r")),
            DriveError::IsADirectory => err(ErrorCode::InvalidInput, "不能删除工作区的根"),
            e => tree_err(e, &p),
        })?;
        cas.finish()?;
        self.set_work(&p.ws, agent, from, work)?;
        Ok(DriveResponse::Removed { path: p.to_string() })
    }

    fn drive_mkdir(&self, path: &str, agent: Option<&AgentCredential>) -> Result<DriveResponse, WireError> {
        let p = parse(path)?;
        let work = self.work_of(&p.ws, agent)?;
        if tree::lookup(&Cas::new(&self.system), work, &p.parts).map_err(|e| tree_err(e, &p))?.is_some() {
            return Err(err(ErrorCode::InvalidInput, format!("{p} 已经存在")));
        }
        let mut cas = Cas::new(&self.system);
        let tree = tree::empty(&mut cas);
        cas.finish()?;
        self.drive_set(path, Entry::Dir { tree }, agent)?;
        Ok(DriveResponse::Done { path: p.to_string() })
    }

    fn drive_rename(&self, from: &str, to: &str, agent: Option<&AgentCredential>) -> Result<DriveResponse, WireError> {
        let (a, b) = (parse(from)?, parse(to)?);
        if a.ws != b.ws {
            return Err(err(ErrorCode::InvalidInput, "只能在同一个工作区里改名"));
        }
        if a.parts.is_empty() || b.parts.is_empty() {
            return Err(err(ErrorCode::InvalidInput, "不能移动工作区的根"));
        }
        if b.parts.len() > a.parts.len() && b.parts[..a.parts.len()] == a.parts[..] {
            return Err(err(ErrorCode::InvalidInput, format!("不能把 {a} 移到它自己里面")));
        }
        let start = self.work_of(&a.ws, agent)?;
        let mut cas = Cas::new(&self.system);
        let entry = tree::lookup(&cas, start, &a.parts).map_err(|e| tree_err(e, &a))?.ok_or_else(|| tree_err(DriveError::NotFound, &a))?;
        if a.parts == b.parts {
            return Ok(DriveResponse::Done { path: b.to_string() });
        }
        if let Some(Entry::Dir { tree }) = tree::lookup(&cas, start, &b.parts).map_err(|e| tree_err(e, &b))? {
            if !tree::load(&cas, tree).map_err(|e| tree_err(e, &b))?.entries.is_empty() {
                return Err(err(ErrorCode::InvalidInput, format!("{b} 是非空目录")));
            }
        }
        let work = tree::remove(&mut cas, start, &a.parts, true).map_err(|e| tree_err(e, &a))?;
        let work = tree::set(&mut cas, work, &b.parts, entry).map_err(|e| tree_err(e, &b))?;
        cas.finish()?;
        self.set_work(&a.ws, agent, start, work)?;
        Ok(DriveResponse::Done { path: b.to_string() })
    }

    /// 复制文件或目录（R258）。内容按对象共享，目录是整棵树的引用，复制不搬字节。源不变。
    /// 有 agent 自己的工作树时（R199）复制发生在调用方自己的工作树里。
    fn drive_copy(&self, from: &str, to: &str, agent: Option<&AgentCredential>) -> Result<DriveResponse, WireError> {
        let (a, b) = (parse(from)?, parse(to)?);
        if a.ws != b.ws {
            return Err(err(ErrorCode::InvalidInput, "只能在同一个工作区里复制"));
        }
        if a.parts.is_empty() || b.parts.is_empty() {
            return Err(err(ErrorCode::InvalidInput, "不能复制工作区的根"));
        }
        if a.parts == b.parts {
            return Err(err(ErrorCode::InvalidInput, format!("{a} 和目标 {b} 是同一个路径")));
        }
        if b.parts.len() > a.parts.len() && b.parts[..a.parts.len()] == a.parts[..] {
            return Err(err(ErrorCode::InvalidInput, format!("不能把 {a} 复制到它自己里面")));
        }
        let start = self.work_of(&a.ws, agent)?;
        let mut cas = Cas::new(&self.system);
        let entry = tree::lookup(&cas, start, &a.parts).map_err(|e| tree_err(e, &a))?.ok_or_else(|| tree_err(DriveError::NotFound, &a))?;
        if let Some(Entry::Dir { tree }) = tree::lookup(&cas, start, &b.parts).map_err(|e| tree_err(e, &b))? {
            if !tree::load(&cas, tree).map_err(|e| tree_err(e, &b))?.entries.is_empty() {
                return Err(err(ErrorCode::InvalidInput, format!("{b} 是非空目录")));
            }
        }
        let work = tree::set(&mut cas, start, &b.parts, entry).map_err(|e| tree_err(e, &b))?;
        cas.finish()?;
        self.set_work(&a.ws, agent, start, work)?;
        Ok(DriveResponse::Done { path: b.to_string() })
    }

    fn drive_chmod(&self, path: &str, exec: bool, agent: Option<&AgentCredential>) -> Result<DriveResponse, WireError> {
        let p = parse(path)?;
        let work = self.work_of(&p.ws, agent)?;
        match tree::lookup(&Cas::new(&self.system), work, &p.parts).map_err(|e| tree_err(e, &p))? {
            Some(Entry::File { manifest, size, .. }) => {
                self.drive_set(path, Entry::File { manifest, size, exec }, agent)?;
                Ok(DriveResponse::Done { path: p.to_string() })
            }
            Some(_) => Err(err(ErrorCode::InvalidInput, format!("{p} 不是文件"))),
            None => Err(tree_err(DriveError::NotFound, &p)),
        }
    }

    /// 删掉工作区的登记（R259）。有未提交的改动时要 `force` 才删。
    ///
    /// 只动本机的登记和预读清单：对象存储里的内容和已经推给存储设备的提交都不回收，
    /// 所以这一步不会让别的设备的副本失效，也不会删掉别人的未提交改动。
    fn drive_delete(&self, name: &str, force: bool) -> Result<DriveResponse, WireError> {
        let ws = self.ws(name)?;
        if !force {
            let changes = self.changes(&ws)?;
            if !changes.is_empty() {
                return Err(err(
                    ErrorCode::InvalidInput,
                    format!("工作区 {name} 有 {} 处未提交的改动：先提交，或者加 --force 一起丢掉", changes.len()),
                ));
            }
        }
        let mut state = self.drive_state.borrow_mut();
        state.workspaces.remove(name);
        state.recording.remove(name);
        if state.profiles.remove(name).is_some() {
            save(&self.system, KEY_PROFILES, &state.profiles).map_err(internal)?;
        }
        save(&self.system, KEY_DRIVE, &*state).map_err(internal)?;
        Ok(DriveResponse::Deleted { ws: name.to_string() })
    }

    fn drive_status(&self, name: &str, agent: Option<&AgentCredential>) -> Result<DriveResponse, WireError> {
        Ok(DriveResponse::Changes(self.changes_of(name, agent)?))
    }

    async fn drive_commit(&self, name: &str, message: String, agent: Option<&AgentCredential>) -> Result<DriveResponse, WireError> {
        if let Some(a) = agent {
            return self.drive_commit_agent(name, message, a).await;
        }
        let ws = self.ws(name)?;
        if self.changes(&ws)?.is_empty() {
            return Err(err(ErrorCode::InvalidInput, format!("工作区 {name} 没有可提交的改动")));
        }
        let commit = Commit {
            tree: ws.work,
            parents: ws.head.into_iter().collect(),
            device: self.my_name().unwrap_or_else(|_| self.configured_name.clone()),
            time_ms: self.system.now().0,
            message,
            agent: None,
        };
        let mut cas = Cas::new(&self.system);
        let h = cas.put(commit.encode());
        cas.finish()?;
        self.update_ws(name, |w| w.head = Some(h))?;
        let sync = self.push(name).await;
        Ok(DriveResponse::Committed { commit: h.to_string(), sync })
    }

    /// agent 提交（R199）：只把它自己的改动搬到现在的头上，提交记下 agent。
    /// 它开始改之后别人提交过它也改的路径时不提交：把它的工作树搬到现在的头上，对方的版本另存为
    /// `<路径>.conflict-<对方>`，让它看过、改好后再提交。
    async fn drive_commit_agent(&self, name: &str, message: String, agent: &AgentCredential) -> Result<DriveResponse, WireError> {
        let ws = self.ws(name)?;
        let id = agent_id(agent);
        let nothing = || err(ErrorCode::InvalidInput, format!("工作区 {name} 没有可提交的改动"));
        let Some(mine) = self.agent_work(name, agent) else { return Err(nothing()) };
        let seen = mine.base_head.map(|h| self.commit(h).map(|c| c.tree)).transpose()?;
        let onto = self.head_tree(&ws)?;
        let other = match ws.head {
            Some(h) if ws.head != mine.base_head => {
                let c = self.commit(h)?;
                c.agent.map(|a| a.label).unwrap_or(c.device)
            }
            _ => "head".to_string(),
        };
        let mut cas = Cas::new(&self.system);
        let r = Rebase { fork: Some(mine.fork), ours: mine.work, seen, onto, superseded: None };
        let (tree, conflicts) = tree::rebase(&mut cas, r, &other).map_err(|e| internal(format!("{e:?}")))?;
        if !conflicts.is_empty() {
            let fork = match onto {
                Some(t) => t,
                None => tree::empty(&mut cas),
            };
            cas.finish()?;
            let moved = AgentWork { fork, base_head: ws.head, work: tree, ..mine };
            {
                let mut state = self.drive_state.borrow_mut();
                state.agent_work.entry(name.to_string()).or_default().insert(id, moved);
                save(&self.system, KEY_AGENT_WORK, &state.agent_work).map_err(internal)?;
            }
            return Err(err(
                ErrorCode::InvalidState,
                format!(
                    "你的改动和之后 {other} 的提交改了同一些路径（{}）：对方的版本已另存为 <路径>.conflict-{other}，看过、改好后再提交",
                    conflicts.join("、")
                ),
            ));
        }
        if Some(tree) == onto || (onto.is_none() && tree::leaves(&cas, Some(tree)).map(|l| l.is_empty()).unwrap_or(false)) {
            cas.finish()?;
            self.drop_agent_work(name, &id)?;
            return Err(nothing());
        }
        let commit = Commit {
            tree,
            parents: ws.head.into_iter().collect(),
            device: self.my_name().unwrap_or_else(|_| self.configured_name.clone()),
            time_ms: self.system.now().0,
            message,
            agent: Some(CommitAgent { label: mine.label.clone(), key: mine.key }),
        };
        let h = cas.put(commit.encode());
        // 设备共用的工作树跟上新头：人（和没有改动的 agent）未提交的改动保留；它们和这次提交改了同一个路径时，
        // 保留未提交的版本，提交的版本另存。agent 是在人的草稿上接着改的（草稿之后没再动过）时直接采用提交的版本。
        let r = Rebase { fork: onto, ours: ws.work, seen: onto, onto: Some(tree), superseded: Some(mine.fork) };
        let (shared, _) = tree::rebase(&mut cas, r, &mine.label).map_err(|e| internal(format!("{e:?}")))?;
        cas.finish()?;
        self.update_ws(name, |w| {
            w.head = Some(h);
            w.work = shared;
        })?;
        self.drop_agent_work(name, &id)?;
        let sync = self.push(name).await;
        Ok(DriveResponse::Committed { commit: h.to_string(), sync })
    }

    fn drive_log(&self, name: &str) -> Result<DriveResponse, WireError> {
        let ws = self.ws(name)?;
        let Some(head) = ws.head else { return Ok(DriveResponse::Log(Vec::new())) };
        let commits = history::log(&|h| self.commit(*h).ok(), head).map_err(|error| match error {
            history::LogError::Missing(h) => internal(format!("本机缺少提交 {}", h.short())),
            history::LogError::TooLarge => err(ErrorCode::InvalidInput, "提交历史超过本次完整列表的容量上限"),
            history::LogError::InvalidGraph => internal("提交历史图无效"),
        })?;
        Ok(DriveResponse::Log(commits.into_iter().map(|(h, c)| DriveCommitInfo {
            commit: h.to_string(), message: c.message, device: c.device, time_ms: c.time_ms,
            agent: c.agent.as_ref().map(|a| a.label.clone()), agent_key: c.agent.as_ref().map(|a| Hash(a.key).to_string()),
        }).collect()))
    }
}

// ---------------------------------------------------------------- M4.2：同步、授权、可解释

impl<T: Transport, S: System> Node<T, S> {
    /// agent 的本机请求：读要 drive.read，写要 drive.write（资源 `<本机>/drive/<工作区>`）；建工作区和 serve 是管理操作。
    /// 命中 `ask` 时在本机挂起等待审批（M12.4，R116）。
    async fn drive_allowed(&self, req: &DriveRequest, agent: Option<&AgentCredential>) -> Result<(), WireError> {
        if agent.is_none() {
            return Ok(());
        }
        let ws_of = |p: &str| p.split_once(':').map_or(p.to_string(), |(w, _)| w.to_string());
        match req {
            DriveRequest::Create { .. } | DriveRequest::Serve { .. } | DriveRequest::Delete { .. } | DriveRequest::ReplicaAdd { .. }
            | DriveRequest::ReplicaRemove { .. } | DriveRequest::Reconcile | DriveRequest::Discover => {
                Err(err(ErrorCode::Denied, "agent 不能执行管理操作"))
            }
            DriveRequest::Replicas { ws } => self.drive_agent_may(agent, ws, false).await,
            DriveRequest::List | DriveRequest::ListNet => Ok(()),
            DriveRequest::Ls { path, .. } | DriveRequest::Cat { path, .. } | DriveRequest::Where { path } => {
                self.drive_agent_may(agent, &ws_of(path), false).await
            }
            DriveRequest::Status { ws } | DriveRequest::Log { ws } | DriveRequest::Stamp { ws } | DriveRequest::Prefetch { ws, .. } => {
                self.drive_agent_may(agent, ws, false).await
            }
            DriveRequest::Record { ws, .. } => self.drive_agent_may(agent, ws, true).await,
            DriveRequest::Put { path, .. }
            | DriveRequest::Symlink { path, .. }
            | DriveRequest::Rm { path, .. }
            | DriveRequest::Mkdir { path }
            | DriveRequest::Chmod { path, .. } => self.drive_agent_may(agent, &ws_of(path), true).await,
            DriveRequest::Rename { from, to } | DriveRequest::Copy { from, to } => {
                self.drive_agent_may(agent, &ws_of(from), true).await?;
                self.drive_agent_may(agent, &ws_of(to), true).await
            }
            DriveRequest::Commit { ws, .. } | DriveRequest::Merge { ws } | DriveRequest::Sync { ws } => self.drive_agent_may(agent, ws, true).await,
        }
    }

    async fn drive_agent_may(&self, agent: Option<&AgentCredential>, ws: &str, write: bool) -> Result<(), WireError> {
        let body = if write {
            Request::DrivePush { ws: ws.to_string(), head: [0; 32], count: 0 }
        } else {
            Request::DriveGet { ws: ws.to_string(), hashes: Vec::new() }
        };
        self.authorize_local_wait(agent, &body).await
    }

    /// 从 `head` 可以到达的对象（提交、树、清单，`chunks` 时还有块），以及其中本机没有的。
    fn closure(&self, head: Hash, chunks: bool) -> (Vec<Hash>, Vec<Hash>) {
        let cas = Cas::new(&self.system);
        let mut seen = std::collections::BTreeSet::new();
        let mut missing = Vec::new();
        let mut queue = vec![(head, 'c')];
        while let Some((h, kind)) = queue.pop() {
            if !seen.insert(h) {
                continue;
            }
            if kind == 'k' {
                if !self.system.cas_has(&h.0).unwrap_or(false) {
                    missing.push(h);
                }
                continue;
            }
            let Some(bytes) = cas.get(&h) else {
                missing.push(h);
                continue;
            };
            match kind {
                'c' => {
                    if let Some(c) = Commit::decode(&bytes) {
                        queue.extend(c.parents.iter().map(|p| (*p, 'c')));
                        queue.push((c.tree, 't'));
                    }
                }
                't' => {
                    if let Some(t) = tree::Tree::decode(&bytes) {
                        for e in t.entries.values() {
                            match e {
                                Entry::Dir { tree } => queue.push((*tree, 't')),
                                Entry::File { manifest, .. } => queue.push((*manifest, 'm')),
                                Entry::Symlink { .. } => {}
                            }
                        }
                    }
                }
                _ => {
                    if let (true, Some(m)) = (chunks, FileManifest::decode(&bytes)) {
                        queue.extend(m.chunks.iter().map(|c| (c.hash, 'k')));
                    }
                }
            }
        }
        (seen.into_iter().collect(), missing)
    }

    /// 从工作区的存储设备取对象，存到本机。按副本的顺序，第一个能给的就用它。
    async fn fetch(&self, ws: &str, hashes: &[Hash]) -> Result<(), WireError> {
        let replicas = self.ws(ws)?.replicas;
        if replicas.is_empty() {
            return Err(internal(format!("本机缺少 {} 个对象，工作区 {ws} 没有存储设备", hashes.len())));
        }
        let mut last = String::new();
        for r in &replicas {
            match self.fetch_from(r, ws, hashes).await {
                Ok(()) => return Ok(()),
                Err(e) => last = format!("{r}：{}", e.message),
            }
        }
        // 列出的副本都取不到：改用网络里其他保存着这个工作区的存储设备（R230）。
        for r in self.adopt_holders(ws).await {
            if self.fetch_from(&r, ws, hashes).await.is_ok() {
                return Ok(());
            }
        }
        Err(err(ErrorCode::Unreachable, format!("内容不在本机，存储设备也取不到（{last}）")))
    }

    async fn fetch_from(&self, replica: &str, ws: &str, hashes: &[Hash]) -> Result<(), WireError> {
        let device = self.resolve(replica)?;
        for batch in hashes.chunks(BATCH) {
            let body = Request::DriveGet { ws: ws.to_string(), hashes: batch.iter().map(|h| h.0).collect() };
            let mut stream = self.open_stream(&device, body, None).await.map_err(|e| match e {
                crate::OpenError::Remote(e) => e,
                crate::OpenError::StaleRoster => err(ErrorCode::Unreachable, "名册不一致"),
                crate::OpenError::Io(e) => err(ErrorCode::Unreachable, e.to_string()),
            })?;
            for h in batch {
                let obj: Option<Vec<u8>> = read_msg(&mut stream).await.map_err(|e| err(ErrorCode::Unreachable, e.to_string()))?;
                let bytes = obj.ok_or_else(|| err(ErrorCode::NotFound, format!("{replica} 也没有对象 {}", h.short())))?;
                if Hash::of(&bytes) != *h {
                    return Err(err(ErrorCode::Internal, format!("{replica} 给的对象 {} 内容不对", h.short())));
                }
                self.system.cas_put(&h.0, &bytes).map_err(internal)?;
            }
        }
        Ok(())
    }

    /// 取齐从 `head` 可以到达的目录结构（不含块）。
    async fn fetch_structure(&self, ws: &str, head: Hash) -> Result<(), WireError> {
        loop {
            let (_, missing) = self.closure(head, false);
            if missing.is_empty() {
                return Ok(());
            }
            self.fetch(ws, &missing).await?;
        }
    }

    /// 把本机的头推给每个存储设备。
    async fn push(&self, name: &str) -> DriveSyncReport {
        let Ok(ws) = self.ws(name) else { return report("local", None, None, "没有这个工作区") };
        let head = ws.head;
        if ws.replicas.is_empty() {
            return report("local", head, None, "没有存储设备：只在本机");
        }
        let Some(h) = head else { return report("same", None, ws.remote, "") };
        // 推给每个副本，一个出问题不影响其他的（R230）。
        let (mut pushed, mut offline, mut diverged) = (Vec::new(), Vec::new(), None);
        for r in &ws.replicas {
            match self.push_to(r, name, h).await {
                Ok(Response::DrivePushed { accepted: true, .. }) => pushed.push(r.clone()),
                Ok(Response::DrivePushed { accepted: false, head: theirs }) => {
                    if diverged.is_none() {
                        diverged = Some((r.clone(), theirs.map(Hash)));
                    }
                }
                Ok(other) => offline.push(format!("{r}（回应无法理解：{other:?}）")),
                Err(e) => offline.push(format!("{r}（{}）", e.message)),
            }
        }
        if let Some((r, theirs)) = diverged {
            let _ = self.update_ws(name, |w| w.remote = theirs);
            return report("diverged", head, theirs, &format!("{r} 上有本机没有的提交：先 nexus drive sync {name}，再 merge"));
        }
        if pushed.is_empty() {
            return report(
                "offline",
                head,
                ws.remote,
                &format!("连不上 {}：提交只在本机，之后 nexus drive sync {name}", offline.join("、")),
            );
        }
        let _ = self.update_ws(name, |w| w.remote = Some(h));
        let message = if offline.is_empty() { String::new() } else { format!("{} 这次没推到：之后 nexus drive sync {name}", offline.join("、")) };
        report("pushed", head, Some(h), &message)
    }

    async fn push_to(&self, replica: &str, ws: &str, head: Hash) -> Result<Response, WireError> {
        let device = self.resolve(replica)?;
        let (all, _) = self.closure(head, true);
        let mut missing = Vec::new();
        for batch in all.chunks(BATCH) {
            let body = Request::DriveHave { ws: ws.to_string(), hashes: batch.iter().map(|h| h.0).collect() };
            match self.request(&device, body, None).await.map_err(|e| err(ErrorCode::Unreachable, e.to_string()))? {
                (Response::DriveMissing(m), _) => missing.extend(m),
                (Response::Error(e), _) => return Err(e),
                _ => return Err(internal("存储设备的回应无法理解")),
            }
        }
        // 对方缺、本机也只有目录结构的内容（按需读的设备）：先从其他副本取来（R230）。
        let absent: Vec<Hash> = missing.iter().map(|h| Hash(*h)).filter(|h| !self.system.cas_has(&h.0).unwrap_or(false)).collect();
        if !absent.is_empty() {
            self.fetch(ws, &absent).await?;
        }
        let body = Request::DrivePush { ws: ws.to_string(), head: head.0, count: missing.len() as u32 };
        let mut stream = self.open_stream(&device, body, None).await.map_err(|e| match e {
            crate::OpenError::Remote(e) => e,
            crate::OpenError::StaleRoster => err(ErrorCode::Unreachable, "名册不一致"),
            crate::OpenError::Io(e) => err(ErrorCode::Unreachable, e.to_string()),
        })?;
        for h in &missing {
            let bytes = self.system.cas_get(h).ok().flatten().ok_or_else(|| internal("本机缺少要推送的对象"))?;
            write_msg(&mut stream, &bytes).await.map_err(|e| err(ErrorCode::Unreachable, e.to_string()))?;
        }
        read_response(&mut stream).await.map_err(|e| err(ErrorCode::Unreachable, e.to_string()))
    }

    /// 存储设备那边的情况：连不上、在线但没有这个工作区，或者它的头。
    ///
    /// 「没有这个工作区」和「连不上」要分开：前者是对方真的没有（比如在存储设备上删掉了），
    /// 不能报成离线，否则用户会以为等网络恢复就好。
    /// 几个副本的头不一样时，用有本机没有的提交的那个（其余的同步后补齐，R230）。
    async fn remote_head(&self, ws: &str, replicas: &[String]) -> Result<RemoteHead, WireError> {
        let mine = self.ws(ws).ok().and_then(|w| w.head);
        let mut missing = false;
        let mut found: Option<Option<Hash>> = None;
        for r in replicas {
            match self.seen_on(r, ws).await {
                replicas::Seen::Head(h) => {
                    if h.is_some() && h != mine && !matches!(self.compare(mine, h), "behind" | "same" | "empty") {
                        return Ok(RemoteHead::Head(h));
                    }
                    found.get_or_insert(h);
                }
                replicas::Seen::Missing => missing = true,
                replicas::Seen::Offline | replicas::Seen::NotServing => {}
            }
        }
        Ok(match found {
            Some(h) => RemoteHead::Head(h),
            None if missing => RemoteHead::Missing,
            None => RemoteHead::Unreachable,
        })
    }

    async fn drive_sync(&self, name: &str) -> Result<DriveSyncReport, WireError> {
        if !valid_workspace(name) {
            return Err(err(ErrorCode::InvalidInput, format!("工作区名不合法：{name}")));
        }
        // 本机还没有这个工作区：问存储设备。
        if self.ws(name).is_err() {
            let mut found = Vec::new();
            for r in self.storage_devices().await {
                if let Ok(RemoteHead::Head(_)) = self.remote_head(name, std::slice::from_ref(&r)).await {
                    found.push(r);
                }
            }
            if found.is_empty() {
                return Err(err(ErrorCode::NotFound, format!("本机和存储设备上都没有工作区 {name}")));
            }
            self.insert_ws(name, found)?;
        }
        let ws = self.ws(name)?;
        if ws.replicas.is_empty() {
            return Ok(report("local", ws.head, None, "没有存储设备：只在本机"));
        }
        let mut adopted = String::new();
        let remote = match self.remote_head(name, &ws.replicas).await? {
            RemoteHead::Head(h) => h,
            RemoteHead::Missing => {
                let _ = self.update_ws(name, |w| w.remote = None);
                return Ok(report(
                    "missing",
                    ws.head,
                    None,
                    &format!("存储设备上已经没有工作区 {name}：本机的副本还在，可以 nexus drive delete {name} 删掉本机登记"),
                ));
            }
            RemoteHead::Unreachable => {
                // 副本都连不上：改用网络里其他保存着这个工作区的存储设备（R230）。
                let found = self.adopt_holders(name).await;
                match self.remote_head(name, &found).await? {
                    RemoteHead::Head(h) => {
                        adopted = format!("{} 都连不上，改用 {}", ws.replicas.join("、"), found.join("、"));
                        h
                    }
                    _ => return Ok(report("offline", ws.head, ws.remote, "存储设备都连不上")),
                }
            }
        };
        let out = self.sync_with(name, &ws, remote).await?;
        let out = if adopted.is_empty() {
            out
        } else {
            let message = if out.message.is_empty() { adopted } else { format!("{adopted}；{}", out.message) };
            DriveSyncReport { message, ..out }
        };
        Ok(match out.state.as_str() {
            "same" | "pulled" => self.top_up(name, out).await,
            _ => out,
        })
    }

    async fn sync_with(&self, name: &str, ws: &WsState, remote: Option<Hash>) -> Result<DriveSyncReport, WireError> {
        let Some(remote) = remote else {
            // 存储设备上还没有提交。
            return Ok(if ws.head.is_some() { self.push(name).await } else { report("same", None, None, "") });
        };
        self.fetch_structure(name, remote).await?;
        self.update_ws(name, |w| w.remote = Some(remote))?;
        let Some(local) = ws.head else {
            self.fast_forward(name, remote)?;
            return Ok(report("pulled", Some(remote), Some(remote), ""));
        };
        let get = |h: &Hash| self.commit(*h).ok();
        match history::relation(&get, local, remote).map_err(|h| internal(format!("本机缺少提交 {}", h.short())))? {
            Relation::Same => Ok(report("same", Some(local), Some(remote), "")),
            Relation::Ahead => Ok(self.push(name).await),
            Relation::Behind => {
                self.fast_forward(name, remote)?;
                Ok(report("pulled", Some(remote), Some(remote), ""))
            }
            Relation::Diverged { .. } => Ok(report(
                "diverged",
                Some(local),
                Some(remote),
                &format!("本机和存储设备各有对方没有的提交：nexus drive merge {name}"),
            )),
        }
    }

    /// 头快进到 `to`；本机有未提交的改动时把它们带到新的头上（冲突时拒绝）。
    fn fast_forward(&self, name: &str, to: Hash) -> Result<(), WireError> {
        let ws = self.ws(name)?;
        let new_tree = self.commit(to)?.tree;
        let old_tree = self.head_tree(&ws)?;
        let work = if Some(ws.work) == old_tree || (old_tree.is_none() && self.changes(&ws)?.is_empty()) {
            new_tree
        } else {
            let mut cas = Cas::new(&self.system);
            let (merged, conflicts) = tree::merge(&mut cas, old_tree, ws.work, new_tree, "remote")
                .map_err(|e| internal(format!("{e:?}")))?;
            if !conflicts.is_empty() {
                return Err(err(
                    ErrorCode::InvalidState,
                    format!("本机未提交的改动和同步来的修改冲突（{}）：先提交本机的改动再同步", conflicts.join("、")),
                ));
            }
            cas.finish()?;
            merged
        };
        self.update_ws(name, |w| {
            w.head = Some(to);
            w.work = work;
        })
    }

    async fn drive_merge(&self, name: &str, agent: Option<&AgentCredential>) -> Result<DriveResponse, WireError> {
        let ws = self.ws(name)?;
        let (Some(local), Some(remote)) = (ws.head, ws.remote) else {
            return Err(err(ErrorCode::InvalidState, format!("没有要合并的：先 nexus drive sync {name}")));
        };
        if !self.changes(&ws)?.is_empty() {
            return Err(err(ErrorCode::InvalidState, "本机有未提交的改动：先提交再合并"));
        }
        let get = |h: &Hash| self.commit(*h).ok();
        let base = match history::relation(&get, local, remote).map_err(|h| internal(format!("本机缺少提交 {}", h.short())))? {
            Relation::Diverged { base } => base,
            _ => return Err(err(ErrorCode::InvalidState, format!("没有分叉，不需要合并：nexus drive sync {name}"))),
        };
        let theirs = self.commit(remote)?;
        let base_tree = base.map(|b| self.commit(b).map(|c| c.tree)).transpose()?;
        let ours_tree = self.commit(local)?.tree;
        let mut cas = Cas::new(&self.system);
        let (merged, conflicts) = tree::merge(&mut cas, base_tree, ours_tree, theirs.tree, &theirs.device)
            .map_err(|e| match e {
                DriveError::Missing(_) => err(ErrorCode::Unreachable, "合并需要的目录结构不在本机：先同步"),
                e => internal(format!("{e:?}")),
            })?;
        let commit = Commit {
            tree: merged,
            parents: vec![local, remote],
            device: self.my_name().unwrap_or_else(|_| self.configured_name.clone()),
            time_ms: self.system.now().0,
            message: format!("合并 {} 的修改", theirs.device),
            agent: agent.map(|a| CommitAgent { label: a.cert.cert.label.clone(), key: a.cert.cert.agent.0 }),
        };
        let h = cas.put(commit.encode());
        cas.finish()?;
        self.update_ws(name, |w| {
            w.head = Some(h);
            w.work = merged;
        })?;
        let sync = self.push(name).await;
        Ok(DriveResponse::Merged { commit: h.to_string(), conflicts, sync })
    }

    /// 正在记录时记下读到的文件。
    fn note_read(&self, path: &str) {
        let Ok(p) = parse(path) else { return };
        let mut state = self.drive_state.borrow_mut();
        if let Some(r) = state.recording.get_mut(&p.ws) {
            let rel = p.parts.join("/");
            if r.seen.insert(rel.clone()) {
                r.files.push(rel);
            }
        }
    }

    async fn drive_record(&self, name: &str, profile: Option<String>) -> Result<DriveResponse, WireError> {
        let ws = self.ws(name)?;
        let Some(profile) = profile else {
            let r = self.drive_state.borrow_mut().recording.remove(name);
            let Some(r) = r else { return Err(err(ErrorCode::InvalidState, format!("工作区 {name} 没有在记录"))) };
            self.save_profile(name, &r.name, r.files.clone())?;
            // 交给存储设备，别的设备才能用；交不出去的设备不算。
            let mut saved_to = Vec::new();
            for replica in &ws.replicas {
                let Ok(device) = self.resolve(replica) else { continue };
                let body = Request::DriveProfilePut { ws: name.to_string(), name: r.name.clone(), files: r.files.clone() };
                if let Ok((Response::Ok, _)) = self.request(&device, body, None).await {
                    saved_to.push(replica.clone());
                }
            }
            return Ok(DriveResponse::Profile { name: r.name, files: r.files, saved_to });
        };
        if !nexus_drive_core::path::valid_part(&profile) {
            return Err(err(ErrorCode::InvalidInput, format!("清单名不合法：{profile}")));
        }
        let rec = Recording { name: profile.clone(), ..Default::default() };
        self.drive_state.borrow_mut().recording.insert(name.to_string(), rec);
        Ok(DriveResponse::Recording { name: profile })
    }

    fn save_profile(&self, ws: &str, name: &str, files: Vec<String>) -> Result<(), WireError> {
        let mut state = self.drive_state.borrow_mut();
        state.profiles.entry(ws.to_string()).or_default().insert(name.to_string(), files);
        save(&self.system, KEY_PROFILES, &state.profiles).map_err(internal)
    }

    /// 预读清单：先问存储设备（最新），取不到用本机的。
    async fn find_profile(&self, name: &str, ws: &WsState, profile: &str) -> Result<Vec<String>, WireError> {
        for replica in &ws.replicas {
            let Ok(device) = self.resolve(replica) else { continue };
            let body = Request::DriveProfileGet { ws: name.to_string(), name: profile.to_string() };
            if let Ok((Response::DriveProfile(Some(files)), _)) = self.request(&device, body, None).await {
                return Ok(files);
            }
        }
        let local = self.drive_state.borrow().profiles.get(name).and_then(|m| m.get(profile)).cloned();
        local.ok_or_else(|| err(ErrorCode::NotFound, format!("工作区 {name} 没有预读清单 {profile}")))
    }

    async fn drive_prefetch(
        &self,
        name: &str,
        profile: Option<String>,
        all: bool,
        agent: Option<&AgentCredential>,
    ) -> Result<nexus_wire::DrivePrefetch, WireError> {
        let ws = self.ws(name)?;
        let work = self.work_of(name, agent)?;
        let files: Vec<String> = if all {
            tree::files(&Cas::new(&self.system), work).map_err(|e| internal(format!("{e:?}")))?.into_keys().collect()
        } else {
            self.find_profile(name, &ws, profile.as_deref().unwrap_or("default")).await?
        };
        // 清单里的文件的清单对象（目录结构同步时已经取到；没有的先取）。
        let mut manifests = Vec::new();
        for f in &files {
            let parts: Vec<String> = f.split('/').map(str::to_string).collect();
            if let Ok(Some(Entry::File { manifest, .. })) = tree::lookup(&Cas::new(&self.system), work, &parts) {
                manifests.push(manifest);
            }
        }
        let absent: Vec<Hash> = manifests.iter().copied().filter(|m| !self.system.cas_has(&m.0).unwrap_or(false)).collect();
        if !absent.is_empty() {
            self.fetch(name, &absent).await?;
        }
        let (mut missing, mut seen, mut total, mut fetched) = (Vec::new(), std::collections::BTreeSet::new(), 0u64, 0u64);
        for m in &manifests {
            let Some(m) = Cas::new(&self.system).get(m).and_then(|b| FileManifest::decode(&b)) else { continue };
            for c in m.chunks {
                total += c.len as u64;
                if seen.insert(c.hash) && !self.system.cas_has(&c.hash.0).unwrap_or(false) {
                    missing.push(c.hash);
                    fetched += c.len as u64;
                }
            }
        }
        if !missing.is_empty() {
            self.fetch(name, &missing).await?;
        }
        Ok(nexus_wire::DrivePrefetch { files: manifests.len() as u64, fetched_bytes: fetched, total_bytes: total, local_bytes: total })
    }

    fn drive_where(&self, path: &str, agent: Option<&AgentCredential>) -> Result<DriveResponse, WireError> {
        let p = parse(path)?;
        let ws = self.ws(&p.ws)?;
        let work = self.work_of(&p.ws, agent)?;
        let cas = Cas::new(&self.system);
        let entry = tree::lookup(&cas, work, &p.parts).map_err(|e| tree_err(e, &p))?.ok_or_else(|| err(ErrorCode::NotFound, format!("没有 {p}")))?;
        let manifests: Vec<Hash> = match entry {
            Entry::File { manifest, .. } => vec![manifest],
            Entry::Symlink { .. } => vec![],
            Entry::Dir { tree } => tree::files(&cas, tree)
                .map_err(|e| tree_err(e, &p))?
                .into_values()
                .filter_map(|e| match e {
                    Entry::File { manifest, .. } => Some(manifest),
                    _ => None,
                })
                .collect(),
        };
        let (mut total, mut local) = (0u64, 0u64);
        for m in manifests {
            let Some(m) = cas.get(&m).and_then(|b| FileManifest::decode(&b)) else { continue };
            for c in m.chunks {
                total += c.len as u64;
                if self.system.cas_has(&c.hash.0).unwrap_or(false) {
                    local += c.len as u64;
                }
            }
        }
        let uncommitted = self.changes_of(&p.ws, agent)?.len() as u32;
        let synced = !ws.replicas.is_empty() && ws.head.is_some() && ws.remote == ws.head;
        Ok(DriveResponse::Where(DriveWhere { path: p.to_string(), replicas: ws.replicas, synced, uncommitted, total_bytes: total, local_bytes: local }))
    }

    // ------------------------------------------------------------ 存储设备一侧

    /// 对方问：是不是存储设备、有哪些工作区（只列出对方能读的）。
    pub(crate) fn drive_info(&self, may_read: impl Fn(&str) -> bool) -> Response {
        let state = self.drive_state.borrow();
        let workspaces = state
            .workspaces
            .iter()
            .filter(|(n, _)| may_read(n))
            .map(|(n, w)| (n.clone(), w.head.map(|h| h.0)))
            .collect();
        Response::DriveInfo { serving: state.serving, workspaces }
    }

    pub(crate) fn drive_register(&self, ws: &str) -> Response {
        if !self.drive_state.borrow().serving {
            return Response::Error(err(ErrorCode::InvalidState, "这台设备没有开 serve（nexus drive serve on）"));
        }
        match self.insert_ws(ws, Vec::new()) {
            Ok(()) => Response::Ok,
            Err(e) => Response::Error(e),
        }
    }

    pub(crate) fn drive_profile_put(&self, ws: &str, name: &str, files: Vec<String>) -> Response {
        if self.ws(ws).is_err() {
            return Response::Error(err(ErrorCode::NotFound, format!("没有工作区 {ws}")));
        }
        if !nexus_drive_core::path::valid_part(name) {
            return Response::Error(err(ErrorCode::InvalidInput, format!("清单名不合法：{name}")));
        }
        match self.save_profile(ws, name, files) {
            Ok(()) => Response::Ok,
            Err(e) => Response::Error(e),
        }
    }

    pub(crate) fn drive_profile_get(&self, ws: &str, name: &str) -> Response {
        Response::DriveProfile(self.drive_state.borrow().profiles.get(ws).and_then(|m| m.get(name)).cloned())
    }

    pub(crate) fn drive_have(&self, ws: &str, hashes: Vec<[u8; 32]>) -> Response {
        if self.ws(ws).is_err() {
            return Response::Error(err(ErrorCode::NotFound, format!("没有工作区 {ws}")));
        }
        Response::DriveMissing(hashes.into_iter().filter(|h| !self.system.cas_has(h).unwrap_or(false)).collect())
    }

    /// 给对象。哈希就是内容的身份：拿得到哈希，说明对方读到过引用它的目录结构。
    pub(crate) async fn serve_drive_get<St: AsyncRead + AsyncWrite + Unpin>(&self, mut stream: St, hashes: Vec<[u8; 32]>) {
        if write_response(&mut stream, &Response::Ok).await.is_err() {
            return;
        }
        for h in hashes {
            let obj = self.system.cas_get(&h).ok().flatten();
            if write_msg(&mut stream, &obj).await.is_err() {
                return;
            }
        }
        let _ = stream.shutdown().await;
    }

    /// 收推送：收下对象，检查新头的历史完整、是现在的头的后代，然后更新。
    pub(crate) async fn serve_drive_push<St: AsyncRead + AsyncWrite + Unpin>(&self, mut stream: St, ws: String, head: [u8; 32], count: u32) {
        if write_response(&mut stream, &Response::Ok).await.is_err() {
            return;
        }
        for _ in 0..count {
            let Ok(bytes) = read_msg::<_, Vec<u8>>(&mut stream).await else { return };
            let h = Hash::of(&bytes);
            if let Err(e) = self.system.cas_put(&h.0, &bytes) {
                let _ = write_response(&mut stream, &Response::Error(internal(format!("写入对象存储失败：{e}")))).await;
                let _ = stream.shutdown().await;
                return;
            }
        }
        let head = Hash(head);
        let resp = (|| {
            let (_, missing) = self.closure(head, true);
            if !missing.is_empty() {
                return Response::Error(err(ErrorCode::InvalidInput, format!("推送不完整：缺少 {} 个对象", missing.len())));
            }
            let w = match self.ws(&ws) {
                Ok(w) => w,
                Err(e) => return Response::Error(e),
            };
            let get = |h: &Hash| self.commit(*h).ok();
            let accept = match w.head {
                None => true,
                Some(cur) => matches!(history::relation(&get, head, cur), Ok(Relation::Ahead | Relation::Same)),
            };
            if !accept {
                return Response::DrivePushed { accepted: false, head: w.head.map(|h| h.0) };
            }
            // 存储设备上的工作树跟着头走，除非这台设备自己有未提交的改动。
            let follow = w.head.is_none() || self.head_tree(&w).ok().flatten() == Some(w.work);
            let tree = self.commit(head).map(|c| c.tree);
            let result = self.update_ws(&ws, |s| {
                s.head = Some(head);
                if let (true, Ok(t)) = (follow, tree) {
                    s.work = t;
                }
            });
            match result {
                Ok(()) => Response::DrivePushed { accepted: true, head: Some(head.0) },
                Err(e) => Response::Error(e),
            }
        })();
        let _ = write_response(&mut stream, &resp).await;
        let _ = stream.shutdown().await;
    }
}

/// 存储设备那边的情况。`Missing` 是对方在线、但名册里已经没有这个工作区。
enum RemoteHead {
    Unreachable,
    Missing,
    Head(Option<Hash>),
}

fn report(state: &str, head: Option<Hash>, remote: Option<Hash>, message: &str) -> DriveSyncReport {
    DriveSyncReport {
        state: state.into(),
        head: head.map(|h| h.to_string()),
        remote: remote.map(|h| h.to_string()),
        message: message.into(),
    }
}

#[derive(Debug)]
struct NetObservation {
    state: NetWorkspacePeerState,
    serving: Option<bool>,
    workspaces: Vec<(String,Option<[u8;32]>)>,
}
impl NetObservation {
    fn unknown(state:NetWorkspacePeerState)->Self {Self {state,serving:None,workspaces:vec![]}}
}

fn validate_net_observation(serving:bool,workspaces:Vec<(String,Option<[u8;32]>)>)->NetObservation {
    if workspaces.len()>NET_LIST_PEER_WORKSPACES {return NetObservation::unknown(NetWorkspacePeerState::InventoryLimit);}
    let mut names=std::collections::BTreeSet::new();
    // Reject the whole ambiguous response (the same rule as Discover).
    if workspaces.iter().any(|(name,_)|!valid_workspace(name)||!names.insert(name.clone())) {
        return NetObservation::unknown(NetWorkspacePeerState::Error);
    }
    NetObservation {state:NetWorkspacePeerState::Observed,serving:Some(serving),workspaces}
}

struct NetPeerCounts {
    omitted: u32,
    current: u32,
}

fn finish_net_workspaces(
    me:String,serving:bool,local:Vec<WorkspaceInfo>,roster_changed:bool,after:Option<&Roster>,
    mut answers:BTreeMap<String,NetObservation>,peer_counts:NetPeerCounts,
)->NetWorkspaceReport {
    let mut omitted_peers=peer_counts.omitted;
    let mut state=if roster_changed {
        // The authorization/identity snapshot changed while awaiting RPCs.
        // Do not expose names or heads learned under the old roster.
        answers.clear();omitted_peers=peer_counts.current;
        NetWorkspaceViewState::RosterChanged
    } else if after.is_none() {
        answers.clear();omitted_peers=0;
        NetWorkspaceViewState::NotJoined
    } else {NetWorkspaceViewState::Complete};
    let omitted_local=local.len().saturating_sub(NET_LIST_MAX_HOLDERS).min(u32::MAX as usize) as u32;
    let mut holders=0;
    let mut all:BTreeMap<String,Vec<NetWorkspaceHolder>>=BTreeMap::new();
    for w in local.iter().take(NET_LIST_MAX_HOLDERS) {
        all.entry(w.name.clone()).or_default().push(NetWorkspaceHolder {
            device:me.clone(),local:true,serving,head:w.head.clone(),
        });
        holders+=1;
    }
    let mut peers=Vec::new();
    for (device,mut observation) in answers {
        if holders+observation.workspaces.len()>NET_LIST_MAX_HOLDERS {
            observation=NetObservation::unknown(NetWorkspacePeerState::InventoryLimit);
        }
        if let Some(serving)=observation.serving {
            for (name,head) in observation.workspaces {
                all.entry(name).or_default().push(NetWorkspaceHolder {
                    device:device.clone(),local:false,serving,head:head.map(|h|Hash(h).to_string()),
                });
                holders+=1;
            }
        }
        peers.push(NetWorkspacePeer {device,state:observation.state,serving:observation.serving});
    }
    if state==NetWorkspaceViewState::Complete &&
        (omitted_peers>0||omitted_local>0||peers.iter().any(|p|p.state!=NetWorkspacePeerState::Observed)) {
        state=NetWorkspaceViewState::Partial;
    }
    NetWorkspaceReport {local,workspaces:all.into_iter().map(|(name,holders)|NetWorkspaceInfo {name,holders}).collect(),
        peers,roster_version:after.map(|r|r.version),state,omitted_peers,omitted_local}
}

#[cfg(test)]
mod r414_tests {
    use super::*;
    use nexus_core_proto::PublicKey;

    fn roster(root:u8,version:u64)->Roster {
        Roster {root:PublicKey([root;32]),version,devices:vec![],revoked_agents:vec![],web_keys:vec![],anchor:None}
    }
    fn local(name:&str,head:Option<String>)->WorkspaceInfo {WorkspaceInfo {name:name.into(),head,changes:3,agents:vec![]}}
    fn report(local:Vec<WorkspaceInfo>, answers:BTreeMap<String,NetObservation>)->NetWorkspaceReport {
        let r=roster(1,1);
        finish_net_workspaces("me".into(),false,local,false,Some(&r),answers,NetPeerCounts {omitted:0,current:2})
    }

    /// covers: R414
    #[test]
    fn r414_per_device_heads_and_storage_flags_without_latest_claim() {
        let local=vec![local("shared",Some("a".repeat(64)))];
        let answers=BTreeMap::from([
            ("z-device".into(),validate_net_observation(false,vec![("shared".into(),Some([2;32]))])),
            ("anchor".into(),validate_net_observation(true,vec![("shared".into(),Some([3;32])),("fresh".into(),None)])),
        ]);
        let out=report(local.clone(),answers);
        assert_eq!(out.local,local);
        assert_eq!(out.state,NetWorkspaceViewState::Complete);
        assert_eq!(out.workspaces.iter().map(|w|w.name.as_str()).collect::<Vec<_>>(),["fresh","shared"]);
        let h=&out.workspaces[1].holders;
        assert_eq!(h.iter().map(|h|h.device.as_str()).collect::<Vec<_>>(),["me","anchor","z-device"]);
        assert_eq!(h[0].head,Some("a".repeat(64)));assert!(h[0].local);
        assert_eq!(h[1].head,Some(Hash([3;32]).to_string()));assert!(h[1].serving);
        assert_eq!(h[2].head,Some(Hash([2;32]).to_string()));assert!(!h[2].serving);
    }

    /// covers: R414
    #[test]
    fn r414_rejects_duplicate_invalid_and_oversized_peer_inventory() {
        for list in [
            vec![("same".into(),None),("same".into(),Some([1;32]))],
            vec![("valid".into(),None),("bad/name".into(),None)],
        ] {
            let o=validate_net_observation(true,list);
            assert_eq!(o.state,NetWorkspacePeerState::Error);
            assert!(o.workspaces.is_empty()&&o.serving.is_none());
        }
        let list=(0..NET_LIST_PEER_WORKSPACES+1).map(|i|(format!("w{i}"),None)).collect();
        let o=validate_net_observation(true,list);
        assert_eq!(o.state,NetWorkspacePeerState::InventoryLimit);
        assert!(o.workspaces.is_empty()&&o.serving.is_none());
    }

    /// covers: R414
    #[test]
    fn r414_roster_change_discards_all_old_scope_remote_names_and_heads() {
        let before=roster(1,7);
        let changed=[Some(roster(1,8)),Some(roster(2,7)),None];
        for after in changed {
            let answers=BTreeMap::from([("old-peer".into(),validate_net_observation(true,vec![("old-secret".into(),Some([9;32]))]))]);
            let local=vec![local("local",None)];
            let out=finish_net_workspaces("me".into(),false,local.clone(),Some(&before)!=after.as_ref(),after.as_ref(),answers,NetPeerCounts {omitted:0,current:0});
            assert_eq!(out.state,NetWorkspaceViewState::RosterChanged);
            assert_eq!(out.local,local);
            assert_eq!(out.workspaces.len(),1);assert_eq!(out.workspaces[0].name,"local");
            assert!(out.peers.is_empty());
            assert_eq!(out.roster_version,after.as_ref().map(|r|r.version));
        }
    }

    /// covers: R414
    #[test]
    fn r414_offline_and_budget_never_become_empty_observed_inventory() {
        let answers=BTreeMap::from([
            ("offline".into(),NetObservation::unknown(NetWorkspacePeerState::Unreachable)),
            ("budget".into(),NetObservation::unknown(NetWorkspacePeerState::BudgetExceeded)),
        ]);
        let out=report(vec![],answers);
        assert_eq!(out.state,NetWorkspaceViewState::Partial);
        assert!(out.workspaces.is_empty());
        assert!(out.peers.iter().all(|p|p.serving.is_none()));
        let out=finish_net_workspaces("me".into(),false,vec![local("local",None)],false,None,BTreeMap::new(),NetPeerCounts {omitted:0,current:0});
        assert_eq!(out.state,NetWorkspaceViewState::NotJoined);
        assert_eq!(out.workspaces[0].name,"local");
        let rows=(0..NET_LIST_MAX_HOLDERS).map(|i|local(&format!("w{i}"),None)).collect();
        let out=report(rows,BTreeMap::from([("peer".into(),validate_net_observation(true,vec![("extra".into(),None)]))]));
        assert_eq!(out.state,NetWorkspaceViewState::Partial);
        assert_eq!(out.peers[0].state,NetWorkspacePeerState::InventoryLimit);
        assert!(out.peers[0].serving.is_none());
        assert!(!out.workspaces.iter().any(|w|w.name=="extra"));
    }
}
