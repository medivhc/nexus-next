//! 工作区的发现与管理（R220–R223）：列出存储设备上的工作区，删除、改名、归档。
//!
//! 管理操作先问一遍每台要改的存储设备（`DriveCatalog`：连得上、版本够新、名字对得上），都没问题才逐台改，
//! 最后改本机。内容对象不在这里回收（对象存储目前没有回收，归副本与存储可靠性那一组）。

use super::{KEY_ARCHIVED, KEY_DRIVE, KEY_PROFILES, PROBE_TIMEOUT};
use crate::{err, internal, save, Node};
use nexus_drive_core::path::valid_workspace;
use nexus_drive_core::Hash;
use nexus_fabric::Transport;
use nexus_sys::System;
use nexus_wire::{
    AgentCredential, DriveCatalogCopy, DriveCatalogEntry, DriveCatalogItem, DriveManageOp, DriveRequest, DriveResponse, ErrorCode, Request,
    Response, WireError,
};
use std::collections::BTreeMap;

/// 一台设备对目录请求的回答。
enum Answer {
    /// 开着 serve：它上面对本机可读的工作区。
    Serving(Vec<DriveCatalogEntry>),
    /// 没开 serve。
    NotServing,
    /// 没回应（离线、超时），或者回应了错误。
    Unreachable(String),
}

impl<T: Transport, S: System> Node<T, S> {
    /// 写入类请求遇到已归档的工作区时拒绝（R223）。
    pub(super) fn drive_writable(&self, req: &DriveRequest) -> Result<(), WireError> {
        let ws_of = |p: &str| p.split_once(':').map_or(p.to_string(), |(w, _)| w.to_string());
        let targets: Vec<String> = match req {
            DriveRequest::Put { path, .. }
            | DriveRequest::Symlink { path, .. }
            | DriveRequest::Rm { path, .. }
            | DriveRequest::Mkdir { path }
            | DriveRequest::Chmod { path, .. } => vec![ws_of(path)],
            DriveRequest::Rename { from, to } => vec![ws_of(from), ws_of(to)],
            DriveRequest::Commit { ws, .. } | DriveRequest::Merge { ws } => vec![ws.clone()],
            _ => Vec::new(),
        };
        let state = self.drive_state.borrow();
        match targets.into_iter().find(|w| state.archived.contains(w)) {
            Some(w) => Err(err(
                ErrorCode::InvalidState,
                format!("工作区 {w} 已归档，只能读和同步：要修改先 nexus drive archive {w} --off"),
            )),
            None => Ok(()),
        }
    }

    pub(super) fn is_archived(&self, ws: &str) -> bool {
        self.drive_state.borrow().archived.contains(ws)
    }

    fn save_drive_all(&self) -> Result<(), WireError> {
        let state = self.drive_state.borrow();
        save(&self.system, KEY_DRIVE, &*state).map_err(internal)?;
        save(&self.system, KEY_PROFILES, &state.profiles).map_err(internal)?;
        save(&self.system, KEY_ARCHIVED, &state.archived).map_err(internal)
    }

    /// 问网络里其他每台设备：开没开 serve、上面有哪些工作区。旧版本的设备退回 `DriveInfo`（没有归档信息）。
    async fn catalogs(&self) -> Vec<(String, Answer)> {
        let Some(roster) = self.roster() else { return Vec::new() };
        let others: Vec<_> = roster.devices.into_iter().filter(|d| d.node_id != self.me()).collect();
        futures_util::future::join_all(others.iter().map(|d| async move { (d.name.clone(), self.catalog_of(d).await) })).await
    }

    async fn catalog_of(&self, device: &nexus_core_proto::roster::Device) -> Answer {
        let ask = |body| async move { tokio::time::timeout(PROBE_TIMEOUT, self.request(device, body, None)).await };
        match ask(Request::DriveCatalog).await {
            Ok(Ok((Response::DriveCatalog { serving: false, .. }, _))) => Answer::NotServing,
            Ok(Ok((Response::DriveCatalog { serving: true, workspaces }, _))) => Answer::Serving(workspaces),
            Ok(Ok((Response::Error(e), _))) if e.code == ErrorCode::UnsupportedVersion => match ask(Request::DriveInfo).await {
                Ok(Ok((Response::DriveInfo { serving: false, .. }, _))) => Answer::NotServing,
                Ok(Ok((Response::DriveInfo { serving: true, workspaces }, _))) => Answer::Serving(
                    workspaces.into_iter().map(|(name, head)| DriveCatalogEntry { name, head, archived: false }).collect(),
                ),
                Ok(Ok((Response::Error(e), _))) => Answer::Unreachable(e.message),
                Ok(Ok(_)) => Answer::Unreachable("回应无法理解".into()),
                Ok(Err(e)) => Answer::Unreachable(e.to_string()),
                Err(_) => Answer::Unreachable("超时".into()),
            },
            Ok(Ok((Response::Error(e), _))) => Answer::Unreachable(e.message),
            Ok(Ok(_)) => Answer::Unreachable("回应无法理解".into()),
            Ok(Err(e)) => Answer::Unreachable(e.to_string()),
            Err(_) => Answer::Unreachable("超时".into()),
        }
    }

    /// 存储设备一侧：回应 `DriveCatalog`（只列出对方能读的）。
    pub(crate) fn drive_catalog_reply(&self, may_read: impl Fn(&str) -> bool) -> Response {
        let state = self.drive_state.borrow();
        let workspaces = state
            .workspaces
            .iter()
            .filter(|(n, _)| may_read(n))
            .map(|(n, w)| DriveCatalogEntry { name: n.clone(), head: w.head.map(|h| h.0), archived: state.archived.contains(n) })
            .collect();
        Response::DriveCatalog { serving: state.serving, workspaces }
    }

    /// 工作区目录（R220）：本机的，`remote` 时加上存储设备上的。agent 只看到它能读的。
    pub(super) async fn drive_catalog(&self, remote: bool, agent: Option<&AgentCredential>) -> Result<DriveResponse, WireError> {
        let local: Vec<(String, super::WsState)> = self.drive_state.borrow().workspaces.clone().into_iter().collect();
        let mut items: BTreeMap<String, DriveCatalogItem> = BTreeMap::new();
        for (name, ws) in local {
            let changes = self.changes(&ws)?.len() as u32;
            let archived = self.is_archived(&name);
            let item = DriveCatalogItem { name: name.clone(), local: true, head: ws.head.map(|h| h.to_string()), changes, archived, copies: Vec::new() };
            items.insert(name, item);
        }
        let mut unreachable = Vec::new();
        if remote {
            for (device, answer) in self.catalogs().await {
                match answer {
                    Answer::Serving(list) => {
                        for e in list {
                            let item = items.entry(e.name.clone()).or_insert_with(|| DriveCatalogItem {
                                name: e.name.clone(),
                                local: false,
                                head: None,
                                changes: 0,
                                archived: false,
                                copies: Vec::new(),
                            });
                            if !item.local {
                                item.archived |= e.archived;
                            }
                            item.copies.push(DriveCatalogCopy { device: device.clone(), head: e.head.map(|h| Hash(h).to_string()), archived: e.archived });
                        }
                    }
                    Answer::NotServing => {}
                    Answer::Unreachable(why) => unreachable.push(format!("{device}（{why}）")),
                }
            }
        }
        let mut out = Vec::new();
        for (name, item) in items {
            if agent.is_some() && self.authorize_local(agent, &Request::DriveGet { ws: name, hashes: Vec::new() }).is_err() {
                continue;
            }
            out.push(item);
        }
        Ok(DriveResponse::Catalog { workspaces: out, unreachable })
    }

    /// 要一起改的存储设备：本机登记的副本；本机没有这个工作区（或没有副本）时，网络里有它的存储设备。
    /// 每台都要连得上、版本够新；`check` 再看它上面的工作区（例如改名的目标名字是否已被占用）。
    async fn manage_targets(
        &self,
        name: &str,
        local: Option<&super::WsState>,
        check: impl Fn(&str, &[DriveCatalogEntry]) -> Result<(), WireError>,
    ) -> Result<Vec<String>, WireError> {
        let replicas: Vec<String> = local.map(|w| w.replicas.clone()).unwrap_or_default();
        let mut targets = Vec::new();
        if replicas.is_empty() {
            for (device, answer) in self.catalogs().await {
                if let Answer::Serving(list) = answer {
                    if list.iter().any(|e| e.name == name) {
                        check(&device, &list)?;
                        targets.push(device);
                    }
                }
            }
            return Ok(targets);
        }
        for r in replicas {
            let device = self.resolve(&r)?;
            match self.catalog_of(&device).await {
                Answer::Serving(list) => {
                    // 存储设备上已经没有它（例如在别的设备上删过）：不用再改这台。
                    if list.iter().any(|e| e.name == name) {
                        check(&r, &list)?;
                        targets.push(r);
                    }
                }
                Answer::NotServing => {
                    return Err(err(ErrorCode::InvalidState, format!("存储设备 {r} 没有开 serve：在 {r} 上 nexus drive serve on 之后再试")))
                }
                Answer::Unreachable(why) if why.contains("版本较旧") => {
                    return Err(err(ErrorCode::UnsupportedVersion, format!("存储设备 {r} 的版本较旧，不支持管理工作区：请先升级 {r}")))
                }
                Answer::Unreachable(why) => {
                    return Err(err(ErrorCode::Unreachable, format!("连不上存储设备 {r}（{why}）：什么都没改，之后再试")))
                }
            }
        }
        Ok(targets)
    }

    /// 逐台存储设备执行。中途失败时说明哪些已经改了。
    async fn manage_on(&self, name: &str, targets: &[String], op: DriveManageOp) -> Result<Vec<String>, WireError> {
        let mut done = Vec::new();
        for t in targets {
            let device = self.resolve(t)?;
            let body = Request::DriveManage { ws: name.to_string(), op: op.clone() };
            let result = match self.request(&device, body, None).await {
                Ok((Response::Ok, _)) => Ok(()),
                // 删除：对方已经没有了，等于删好了。
                Ok((Response::Error(e), _)) if e.code == ErrorCode::NotFound && matches!(op, DriveManageOp::Delete { .. }) => Ok(()),
                Ok((Response::Error(e), _)) => Err(e),
                Ok(_) => Err(internal(format!("{t} 的回应无法理解"))),
                Err(e) => Err(err(ErrorCode::Unreachable, format!("连不上 {t}：{e}"))),
            };
            if let Err(mut e) = result {
                if !done.is_empty() {
                    e.message = format!("{}（{} 上已经改好，其余没有改）", e.message, done.join("、"));
                }
                return Err(e);
            }
            done.push(t.clone());
        }
        Ok(done)
    }

    /// 删除工作区（R221）。
    pub(super) async fn drive_delete(&self, name: &str, confirm: &str, local_only: bool, force: bool) -> Result<DriveResponse, WireError> {
        if !valid_workspace(name) {
            return Err(err(ErrorCode::InvalidInput, format!("工作区名不合法：{name}")));
        }
        if confirm != name {
            return Err(err(ErrorCode::InvalidInput, format!("删除工作区要确认：写 --confirm {name}")));
        }
        let local = self.ws(name).ok();
        match &local {
            None if local_only => return Err(err(ErrorCode::NotFound, format!("本机没有工作区 {name}"))),
            None => {}
            Some(ws) if !force => {
                let n = self.changes(ws)?.len();
                if n > 0 {
                    return Err(err(
                        ErrorCode::InvalidState,
                        format!("{name} 有 {n} 个未提交的改动：先提交，或者加 --force 连这些改动一起删"),
                    ));
                }
                if local_only && ws.head.is_some() && ws.replicas.is_empty() {
                    return Err(err(
                        ErrorCode::InvalidState,
                        format!("{name} 没有存储设备，只在本机：只删本机的就全没了。确实要删去掉 --local，或者加 --force"),
                    ));
                }
                if local_only && ws.head.is_some() && ws.remote != ws.head {
                    return Err(err(
                        ErrorCode::InvalidState,
                        format!("本机有还没推送到存储设备的提交：先 nexus drive sync {name}，或者加 --force"),
                    ));
                }
            }
            Some(_) => {}
        }
        let mut devices = Vec::new();
        if !local_only {
            let targets = self.manage_targets(name, local.as_ref(), |_, _| Ok(())).await?;
            if targets.is_empty() && local.is_none() {
                return Err(err(ErrorCode::NotFound, format!("本机和存储设备上都没有工作区 {name}")));
            }
            devices = self.manage_on(name, &targets, DriveManageOp::Delete { force }).await?;
        }
        if local.is_some() {
            self.forget_ws(name)?;
        }
        let mut message = String::from("内容对象还留在各设备的对象存储里（目前没有回收）");
        if !local_only {
            message.push_str(&format!("；别的设备上同步过的 {name} 还在，在那些设备上 nexus drive delete {name} --local --force 清掉"));
        }
        Ok(DriveResponse::Managed { ws: name.to_string(), action: "deleted".into(), devices, message })
    }

    /// 本机忘掉一个工作区。
    pub(crate) fn forget_ws(&self, name: &str) -> Result<(), WireError> {
        {
            let mut state = self.drive_state.borrow_mut();
            state.workspaces.remove(name);
            state.profiles.remove(name);
            state.archived.remove(name);
            state.recording.remove(name);
        }
        self.save_drive_all()
    }

    fn rename_local(&self, from: &str, to: &str) -> Result<(), WireError> {
        {
            let mut state = self.drive_state.borrow_mut();
            if state.workspaces.contains_key(to) {
                return Err(err(ErrorCode::InvalidInput, format!("已经有工作区 {to}")));
            }
            let ws = state.workspaces.remove(from).ok_or_else(|| err(ErrorCode::NotFound, format!("没有工作区 {from}")))?;
            state.workspaces.insert(to.to_string(), ws);
            if let Some(p) = state.profiles.remove(from) {
                state.profiles.insert(to.to_string(), p);
            }
            if state.archived.remove(from) {
                state.archived.insert(to.to_string());
            }
            if let Some(r) = state.recording.remove(from) {
                state.recording.insert(to.to_string(), r);
            }
        }
        self.save_drive_all()
    }

    /// 工作区改名（R222）。
    pub(super) async fn drive_rename_ws(&self, from: &str, to: &str, local_only: bool) -> Result<DriveResponse, WireError> {
        for n in [from, to] {
            if !valid_workspace(n) {
                return Err(err(ErrorCode::InvalidInput, format!("工作区名只能是小写字母、数字和连字符，1 到 32 个字符：{n}")));
            }
        }
        if from == to {
            return Err(err(ErrorCode::InvalidInput, "新名字和旧名字一样"));
        }
        if self.ws(to).is_ok() {
            return Err(err(ErrorCode::InvalidInput, format!("本机已经有工作区 {to}")));
        }
        let local = self.ws(from).ok();
        if local_only {
            if local.is_none() {
                return Err(err(ErrorCode::NotFound, format!("本机没有工作区 {from}")));
            }
            self.rename_local(from, to)?;
            return Ok(DriveResponse::Managed { ws: to.to_string(), action: "renamed".into(), devices: Vec::new(), message: format!("只改了本机：{from} → {to}") });
        }
        let taken = |device: &str, list: &[DriveCatalogEntry]| {
            if list.iter().any(|e| e.name == to) {
                Err(err(ErrorCode::InvalidInput, format!("{device} 上已经有工作区 {to}：什么都没改")))
            } else {
                Ok(())
            }
        };
        let targets = self.manage_targets(from, local.as_ref(), taken).await?;
        if targets.is_empty() && local.is_none() {
            return Err(err(ErrorCode::NotFound, format!("本机和存储设备上都没有工作区 {from}")));
        }
        let devices = self.manage_on(from, &targets, DriveManageOp::Rename { to: to.to_string() }).await?;
        if local.is_some() {
            self.rename_local(from, to)?;
        }
        let message = format!(
            "分享链接和授权里写的 {from} 不会跟着改；别的同步过 {from} 的设备上执行 nexus drive rename {from} {to} --local"
        );
        Ok(DriveResponse::Managed { ws: to.to_string(), action: "renamed".into(), devices, message })
    }

    /// 归档或取消归档（R223）。
    pub(super) async fn drive_archive(&self, name: &str, on: bool) -> Result<DriveResponse, WireError> {
        if !valid_workspace(name) {
            return Err(err(ErrorCode::InvalidInput, format!("工作区名不合法：{name}")));
        }
        let local = self.ws(name).ok();
        if let (true, Some(ws)) = (on, &local) {
            let n = self.changes(ws)?.len();
            if n > 0 {
                return Err(err(ErrorCode::InvalidState, format!("{name} 有 {n} 个未提交的改动：先提交再归档")));
            }
            if !ws.replicas.is_empty() && ws.head.is_some() && ws.remote != ws.head {
                return Err(err(ErrorCode::InvalidState, format!("本机有还没推送到存储设备的提交：先 nexus drive sync {name} 再归档")));
            }
        }
        let targets = self.manage_targets(name, local.as_ref(), |_, _| Ok(())).await?;
        if targets.is_empty() && local.is_none() {
            return Err(err(ErrorCode::NotFound, format!("本机和存储设备上都没有工作区 {name}")));
        }
        let devices = self.manage_on(name, &targets, DriveManageOp::Archive { on }).await?;
        if local.is_some() {
            {
                let mut state = self.drive_state.borrow_mut();
                if on {
                    state.archived.insert(name.to_string());
                } else {
                    state.archived.remove(name);
                }
            }
            self.save_drive_all()?;
        }
        let (action, message) = if on {
            ("archived", format!("只能读和同步；要修改先 nexus drive archive {name} --off"))
        } else {
            ("unarchived", String::new())
        };
        Ok(DriveResponse::Managed { ws: name.to_string(), action: action.into(), devices, message })
    }

    /// 存储设备一侧：执行 `DriveManage`（调用方已确认是名册里的设备身份）。
    pub(crate) fn drive_manage(&self, name: &str, op: DriveManageOp) -> Response {
        let me = self.my_name().unwrap_or_else(|_| self.configured_name.clone());
        let ws = match self.ws(name) {
            Ok(w) => w,
            Err(_) => return Response::Error(err(ErrorCode::NotFound, format!("{me} 上没有工作区 {name}"))),
        };
        let uncommitted = || self.changes(&ws).map(|c| c.len()).unwrap_or(0);
        let result = match op {
            DriveManageOp::Delete { force } => {
                let n = uncommitted();
                if n > 0 && !force {
                    Err(err(
                        ErrorCode::InvalidState,
                        format!("{me} 上的 {name} 有 {n} 个未提交的改动（例如直接写在 {me} 上的）：先在 {me} 上提交，或者加 --force"),
                    ))
                } else {
                    self.forget_ws(name)
                }
            }
            DriveManageOp::Rename { to } => {
                if !valid_workspace(&to) {
                    Err(err(ErrorCode::InvalidInput, format!("工作区名不合法：{to}")))
                } else {
                    self.rename_local(name, &to).map_err(|mut e| {
                        e.message = format!("{me}：{}", e.message);
                        e
                    })
                }
            }
            DriveManageOp::Archive { on } => {
                let n = uncommitted();
                if on && n > 0 {
                    Err(err(ErrorCode::InvalidState, format!("{me} 上的 {name} 有 {n} 个未提交的改动：先在 {me} 上提交再归档")))
                } else {
                    {
                        let mut state = self.drive_state.borrow_mut();
                        if on {
                            state.archived.insert(name.to_string());
                        } else {
                            state.archived.remove(name);
                        }
                    }
                    self.save_drive_all()
                }
            }
        };
        match result {
            Ok(()) => Response::Ok,
            Err(e) => Response::Error(e),
        }
    }
}
