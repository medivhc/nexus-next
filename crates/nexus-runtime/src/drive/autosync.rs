//! 自动同步（R210）：节点在后台定时同步每个有存储设备的工作区。
//!
//! 存储设备上有新提交就拉下来（本机未提交的改动带到新的头上，两边都改的文件另存冲突副本）；
//! 本机有没推上去的提交就推上去；两边分叉、本机又没有未提交的改动时自动合并。挂载跟着工作树走，
//! 所以挂载也随之更新。用的是轮询：节点之间不新增通知消息。

use super::{internal, save, KEY_AUTOSYNC_OFF};
use crate::Node;
use nexus_fabric::Transport;
use nexus_sys::System;
use nexus_wire::{DriveAutoSync, DriveAutoSyncState, DriveResponse, WireError};
use std::time::Duration;

/// 多久同步一次。
pub(crate) const AUTOSYNC_EVERY: Duration = Duration::from_secs(10);
/// 一个工作区一次同步（含合并）最多等多久。
const SYNC_TIMEOUT: Duration = Duration::from_secs(60);

impl<T: Transport, S: System> Node<T, S> {
    pub(crate) async fn follow_drive_autosync(&self) {
        loop {
            tokio::time::sleep(AUTOSYNC_EVERY).await;
            if self.drive_state.borrow().autosync_off {
                continue;
            }
            let names: Vec<String> = self
                .drive_state
                .borrow()
                .workspaces
                .iter()
                .filter(|(_, w)| !w.replicas.is_empty())
                .map(|(n, _)| n.clone())
                .collect();
            for name in names {
                if self.drive_state.borrow().autosync_off {
                    break;
                }
                let state = self.autosync_one(&name).await;
                self.drive_state.borrow_mut().autosync_last.insert(name, state);
            }
        }
    }

    async fn autosync_one(&self, name: &str) -> DriveAutoSyncState {
        let mut out = DriveAutoSyncState {
            ws: name.to_string(),
            state: String::new(),
            message: String::new(),
            conflicts: 0,
            at_ms: 0,
        };
        match tokio::time::timeout(SYNC_TIMEOUT, self.drive_sync(name)).await {
            Err(_) => {
                out.state = "offline".into();
                out.message = "同步超时".into();
            }
            Ok(Err(e)) => {
                out.state = "error".into();
                out.message = e.message;
            }
            Ok(Ok(r)) if r.state == "diverged" => {
                let dirty = self.ws(name).and_then(|ws| self.changes(&ws)).map(|c| !c.is_empty()).unwrap_or(true);
                if dirty {
                    out.state = "diverged".into();
                    out.message = format!("本机和存储设备各有对方没有的提交，本机还有未提交的改动：提交后会自动合并（或 nexus drive merge {name}）");
                } else {
                    match tokio::time::timeout(SYNC_TIMEOUT, self.drive_merge(name)).await {
                        Ok(Ok(DriveResponse::Merged { conflicts, sync, .. })) => {
                            out.state = "merged".into();
                            out.message = if conflicts.is_empty() {
                                format!("自动合并了两边的修改（之后 {}）", sync.state)
                            } else {
                                format!("自动合并了两边的修改，{} 个文件两边都改了：nexus drive conflicts {name}", conflicts.len())
                            };
                        }
                        Ok(Ok(_)) => {
                            out.state = "error".into();
                            out.message = "合并的回应无法理解".into();
                        }
                        Ok(Err(e)) => {
                            out.state = "error".into();
                            out.message = format!("自动合并失败：{}", e.message);
                        }
                        Err(_) => {
                            out.state = "offline".into();
                            out.message = "合并超时".into();
                        }
                    }
                }
            }
            Ok(Ok(r)) => {
                out.state = r.state;
                out.message = r.message;
            }
        }
        out.conflicts = self.drive_conflicts(name).map(|c| c.len() as u32).unwrap_or(0);
        out.at_ms = self.system.now().0;
        out
    }

    /// 打开、关掉自动同步，或看它现在的状态。
    pub(super) fn drive_autosync(&self, on: Option<bool>) -> Result<DriveAutoSync, WireError> {
        let mut state = self.drive_state.borrow_mut();
        if let Some(on) = on {
            state.autosync_off = !on;
            save(&self.system, KEY_AUTOSYNC_OFF, &state.autosync_off).map_err(internal)?;
        }
        Ok(DriveAutoSync {
            on: !state.autosync_off,
            every_secs: AUTOSYNC_EVERY.as_secs() as u32,
            workspaces: state.autosync_last.values().cloned().collect(),
        })
    }
}
