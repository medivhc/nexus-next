//! Drive 的副本（R230）和存储设备之间的对齐（R232）。
//!
//! 不加新的设备间请求：副本的状态用 `DriveInfo` 问，补内容用 `DriveHave`/`DrivePush`/`DriveGet`。
//! 存储设备只接受快进，对齐时也只快进；两边各有对方没有的提交时报告分叉，不覆盖。

use super::PROBE_TIMEOUT;
use crate::{err, internal, Node};
use nexus_drive_core::history::{self, Relation};
use nexus_drive_core::Hash;
use nexus_fabric::Transport;
use nexus_sys::System;
use nexus_wire::{DriveReconcile, DriveReplica, DriveReplicas, DriveSyncReport, ErrorCode, Request, Response, WireError};
use std::time::Duration;

/// 存储设备之间多久对齐一次（R232）。
const RECONCILE_EVERY: Duration = Duration::from_secs(5 * 60);

/// 从一台设备上看到的一个工作区。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Seen {
    Offline,
    NotServing,
    /// 这台设备没有登记这个工作区。
    Missing,
    Head(Option<Hash>),
}

impl<T: Transport, S: System> Node<T, S> {
    /// 一台设备上这个工作区的头。
    pub(super) async fn seen_on(&self, device: &str, ws: &str) -> Seen {
        let Ok(d) = self.resolve(device) else { return Seen::Offline };
        match tokio::time::timeout(PROBE_TIMEOUT, self.request(&d, Request::DriveInfo, None)).await {
            Ok(Ok((Response::DriveInfo { serving, workspaces }, _))) => {
                if !serving {
                    return Seen::NotServing;
                }
                workspaces.into_iter().find(|(n, _)| n == ws).map_or(Seen::Missing, |(_, h)| Seen::Head(h.map(Hash)))
            }
            _ => Seen::Offline,
        }
    }

    /// 网络里开了 serve、登记了这个工作区的其他设备（`except` 里的不算）。
    pub(super) async fn holders(&self, ws: &str, except: &[String]) -> Vec<String> {
        let mut out = Vec::new();
        for d in self.storage_devices().await {
            if except.contains(&d) {
                continue;
            }
            if let Seen::Head(_) = self.seen_on(&d, ws).await {
                out.push(d);
            }
        }
        out
    }

    /// 对方的头相对本机的头：same、behind、ahead、diverged、empty。
    pub(super) fn compare(&self, mine: Option<Hash>, theirs: Option<Hash>) -> &'static str {
        match (mine, theirs) {
            (_, None) => "empty",
            (None, Some(_)) => "ahead",
            (Some(a), Some(b)) if a == b => "same",
            (Some(a), Some(b)) => {
                let get = |h: &Hash| self.commit(*h).ok();
                match history::relation(&get, a, b) {
                    Ok(Relation::Same) => "same",
                    Ok(Relation::Ahead) => "behind",
                    Ok(Relation::Behind) => "ahead",
                    Ok(Relation::Diverged { .. }) => "diverged",
                    // 本机没有对方的提交：对方至少有本机没有的提交。
                    Err(_) => "ahead",
                }
            }
        }
    }

    /// 本机作为存储设备保存着这个工作区（副本列表为空、开着 serve）。
    fn stores(&self, ws: &str) -> bool {
        let state = self.drive_state.borrow();
        state.serving && state.workspaces.get(ws).is_some_and(|w| w.replicas.is_empty())
    }

    pub(super) async fn drive_replicas(&self, name: &str) -> Result<DriveReplicas, WireError> {
        let ws = self.ws(name)?;
        let stores = self.stores(name);
        // 存储设备自己登记的工作区：别的存储设备上的同名工作区就是它的其他副本。
        let devices = if stores { self.holders(name, &[]).await } else { ws.replicas.clone() };
        let mut replicas = Vec::new();
        for d in &devices {
            let (state, head) = match self.seen_on(d, name).await {
                Seen::Offline => ("offline", None),
                Seen::NotServing => ("not_serving", None),
                Seen::Missing => ("missing", None),
                Seen::Head(h) => (self.compare(ws.head, h), h),
            };
            replicas.push(DriveReplica { device: d.clone(), state: state.into(), head: head.map(|h| h.to_string()) });
        }
        let candidates = if stores {
            Vec::new()
        } else {
            self.storage_devices().await.into_iter().filter(|d| !devices.contains(d)).collect()
        };
        let warning = replica_warning(name, stores, &devices);
        Ok(DriveReplicas { ws: name.to_string(), head: ws.head.map(|h| h.to_string()), replicas, candidates, warning })
    }

    /// 让本机有从 `head` 出发的全部内容（含块），缺的从现有副本取。
    async fn complete_locally(&self, ws: &str, head: Hash) -> Result<(), WireError> {
        for _ in 0..64 {
            let (_, missing) = self.closure(head, true);
            if missing.is_empty() {
                return Ok(());
            }
            self.fetch(ws, &missing).await?;
        }
        Err(internal("取完整内容的轮数太多"))
    }

    pub(super) async fn drive_replica_add(&self, name: &str, device: &str) -> Result<DriveReplicas, WireError> {
        let ws = self.ws(name)?;
        if self.resolve(device)?.node_id == self.me() {
            return Err(err(ErrorCode::InvalidInput, format!("{device} 就是本机")));
        }
        if ws.replicas.iter().any(|r| r == device) {
            return Err(err(ErrorCode::InvalidInput, format!("{device} 已经是 {name} 的副本")));
        }
        self.register_on(device, name).await?;
        if let Some(head) = ws.head {
            // 内容经过本机交给新副本：本机只有部分内容时先从现有副本取齐。
            self.complete_locally(name, head).await.map_err(|e| {
                err(e.code, format!("本机没有 {name} 的完整内容，现有副本也取不到（{}），先让现有副本在线再加", e.message))
            })?;
            match self.push_to(device, name, head).await? {
                Response::DrivePushed { accepted: true, .. } => {}
                Response::DrivePushed { accepted: false, .. } => {
                    return Err(err(ErrorCode::InvalidState, format!("{device} 上的 {name} 有本机没有的提交，没有加为副本")))
                }
                other => return Err(internal(format!("{device} 的回应无法理解：{other:?}"))),
            }
        }
        self.update_ws(name, |w| {
            if !w.replicas.iter().any(|r| r == device) {
                w.replicas.push(device.to_string());
            }
        })?;
        self.drive_replicas(name).await
    }

    async fn register_on(&self, device: &str, ws: &str) -> Result<(), WireError> {
        let d = self.resolve(device)?;
        match self.request(&d, Request::DriveRegister { ws: ws.to_string() }, None).await {
            Ok((Response::Ok, _)) => Ok(()),
            Ok((Response::Error(e), _)) => Err(e),
            Ok(_) => Err(internal("存储设备的回应无法理解")),
            Err(e) => Err(err(ErrorCode::Unreachable, format!("连不上存储设备 {device}：{e}"))),
        }
    }

    pub(super) async fn drive_replica_remove(&self, name: &str, device: &str, force: bool) -> Result<DriveReplicas, WireError> {
        let ws = self.ws(name)?;
        if !ws.replicas.iter().any(|r| r == device) {
            return Err(err(ErrorCode::NotFound, format!("{device} 不是 {name} 的副本")));
        }
        if ws.replicas.len() == 1 && !force {
            return Err(err(
                ErrorCode::InvalidState,
                format!("去掉 {device} 后 {name} 只在本机，这台设备坏了数据就没了；确实要这样，加 --force"),
            ));
        }
        // 只是不再同步到它；它上面已有的内容不删。
        self.update_ws(name, |w| w.replicas.retain(|r| r != device))?;
        self.drive_replicas(name).await
    }

    /// 列出的副本都连不上时，改用网络里其他保存着这个工作区的存储设备（R230 故障顶替）。
    /// 返回顶替上来的设备。
    pub(super) async fn adopt_holders(&self, name: &str) -> Vec<String> {
        let Ok(ws) = self.ws(name) else { return Vec::new() };
        if ws.replicas.is_empty() {
            return Vec::new();
        }
        let found = self.holders(name, &ws.replicas).await;
        if !found.is_empty() {
            let _ = self.update_ws(name, |w| w.replicas.extend(found.iter().cloned()));
        }
        found
    }

    /// 推给落后的副本（同步后调用）。本机内容不全推不出去时留给存储设备之间对齐。
    pub(super) async fn top_up(&self, name: &str, out: DriveSyncReport) -> DriveSyncReport {
        let Ok(ws) = self.ws(name) else { return out };
        let Some(head) = ws.head else { return out };
        let mut lagging = Vec::new();
        for r in &ws.replicas {
            if let Seen::Head(h) = self.seen_on(r, name).await {
                if h != Some(head) && matches!(self.compare(Some(head), h), "behind" | "empty") {
                    lagging.push(r.clone());
                }
            }
        }
        let mut done = Vec::new();
        for r in lagging {
            if let Ok(Response::DrivePushed { accepted: true, .. }) = self.push_to(&r, name, head).await {
                done.push(r);
            }
        }
        if done.is_empty() {
            return out;
        }
        let note = format!("已补齐落后的副本 {}", done.join("、"));
        let message = if out.message.is_empty() { note } else { format!("{}；{note}", out.message) };
        DriveSyncReport { message, ..out }
    }

    // ------------------------------------------------------------ 存储设备之间（R232）

    /// 定时对齐。
    pub(crate) async fn follow_drive_reconcile(&self) {
        loop {
            tokio::time::sleep(RECONCILE_EVERY).await;
            let _ = self.drive_reconcile().await;
        }
    }

    /// 本机作为存储设备时，和其他存储设备对齐两边都登记了的工作区：落后的一方快进到领先的一方。
    pub(super) async fn drive_reconcile(&self) -> Vec<DriveReconcile> {
        let (serving, mine): (bool, Vec<String>) = {
            let s = self.drive_state.borrow();
            (s.serving, s.workspaces.iter().filter(|(_, w)| w.replicas.is_empty()).map(|(n, _)| n.clone()).collect())
        };
        if !serving || mine.is_empty() {
            return Vec::new();
        }
        let mut out = Vec::new();
        for peer in self.storage_devices().await {
            for name in &mine {
                if let Seen::Head(theirs) = self.seen_on(&peer, name).await {
                    let (state, message) = self.reconcile_one(&peer, name, theirs).await;
                    out.push(DriveReconcile { ws: name.clone(), device: peer.clone(), state: state.into(), message });
                }
            }
        }
        out
    }

    async fn reconcile_one(&self, peer: &str, name: &str, theirs: Option<Hash>) -> (&'static str, String) {
        let Ok(ws) = self.ws(name) else { return ("offline", "本机没有这个工作区".into()) };
        let mine = ws.head;
        if mine == theirs {
            return ("same", String::new());
        }
        let Some(theirs) = theirs else { return self.reconcile_push(peer, name, mine).await };
        // 先取对方历史的结构，才能判断谁领先。
        if let Err(e) = self.fetch_closure_from(peer, name, theirs, false).await {
            return ("offline", format!("取不到 {peer} 上的提交：{}", e.message));
        }
        match self.compare(mine, Some(theirs)) {
            "same" => ("same", String::new()),
            "behind" => self.reconcile_push(peer, name, mine).await,
            "ahead" => {
                if let Err(e) = self.fetch_closure_from(peer, name, theirs, true).await {
                    return ("offline", format!("取不全 {peer} 上的内容：{}", e.message));
                }
                match self.storage_advance(name, theirs) {
                    Ok(()) => ("pulled", format!("已取到 {peer} 上更新的提交")),
                    Err(e) => ("offline", e.message),
                }
            }
            _ => ("diverged", format!("本机和 {peer} 上的 {name} 各有对方没有的提交：在任意一台设备上 sync 后 merge")),
        }
    }

    /// 对方落后：把本机的头和对方缺的对象推过去（对方只接受快进）。
    async fn reconcile_push(&self, peer: &str, name: &str, mine: Option<Hash>) -> (&'static str, String) {
        let Some(head) = mine else { return ("same", String::new()) };
        match self.push_to(peer, name, head).await {
            Ok(Response::DrivePushed { accepted: true, .. }) => ("pushed", format!("已把更新的提交补给 {peer}")),
            Ok(Response::DrivePushed { accepted: false, .. }) => {
                ("diverged", format!("{peer} 上的 {name} 有本机没有的提交，没有覆盖"))
            }
            Ok(other) => ("offline", format!("{peer} 的回应无法理解：{other:?}")),
            Err(e) => ("offline", format!("推给 {peer} 失败：{}", e.message)),
        }
    }

    /// 从 `peer` 取齐从 `head` 出发的对象（`chunks` 时含块）。
    async fn fetch_closure_from(&self, peer: &str, ws: &str, head: Hash, chunks: bool) -> Result<(), WireError> {
        for _ in 0..64 {
            let (_, missing) = self.closure(head, chunks);
            if missing.is_empty() {
                return Ok(());
            }
            self.fetch_from(peer, ws, &missing).await?;
        }
        Err(internal("取完整内容的轮数太多"))
    }

    /// 存储设备上的头快进到 `to`；工作树跟着头走，除非这台设备自己有未提交的改动（和收推送时一样）。
    fn storage_advance(&self, name: &str, to: Hash) -> Result<(), WireError> {
        let w = self.ws(name)?;
        let follow = w.head.is_none() || self.head_tree(&w).ok().flatten() == Some(w.work);
        let tree = self.commit(to)?.tree;
        self.update_ws(name, |s| {
            s.head = Some(to);
            if follow {
                s.work = tree;
            }
        })
    }
}

/// 副本不够时的提醒；没有问题时为空。
pub(super) fn replica_warning(ws: &str, stores: bool, others: &[String]) -> String {
    match (stores, others.len()) {
        (false, 0) => format!(
            "{ws} 只在本机：没有别的设备保存副本，这台设备坏了或丢了数据就没了。可以 nexus drive replica add {ws} <设备>"
        ),
        (false, 1) => format!(
            "{ws} 只有 {} 一个副本：它坏了就只剩本机（本机可能只有部分内容）。可以再加一个：nexus drive replica add {ws} <设备>",
            others[0]
        ),
        (true, 0) => format!("{ws} 只有本机这一份完整副本：可以在另一台开着 serve 的设备上也登记它"),
        _ => String::new(),
    }
}
