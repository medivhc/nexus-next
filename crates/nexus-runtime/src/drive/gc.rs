//! Drive 的空间回收和清除误提交的内容（R231）。
//!
//! 回收：删掉任何工作区的历史、工作树、存储设备上的头都用不到的对象；刚写入、还没被引用的对象（一小时内）不动。
//! 清除：把一个路径在全部历史里的内容删掉（目录结构和提交保留），记在「已清除」里，读到时说明已清除；
//! 同时告诉每个副本删掉。只删内容不改历史，所以提交号不变、其他设备不需要合并。

use super::{parse, Cas};
use crate::{err, internal, load, save, Node};
use nexus_drive_core::history;
use nexus_drive_core::tree::{self, Entry, Store};
use nexus_drive_core::{Commit, FileManifest, Hash};
use nexus_fabric::Transport;
use nexus_sys::System;
use nexus_wire::{DriveGc, DrivePurge, ErrorCode, Request, Response, WireError};
use std::collections::{BTreeMap, BTreeSet};

/// 已清除的对象：工作区 → 哈希。
pub(crate) const KEY_PURGED: &str = "drive-purged-v1";
/// 这么新的对象回收时不动：可能是正在写入、还没被引用的文件或推送。
const GC_GRACE_MS: u64 = 60 * 60 * 1000;

pub(crate) type Purged = BTreeMap<String, BTreeSet<[u8; 32]>>;

/// 从这些起点出发能到达的对象（`'c'` 提交、`'t'` 树、`'m'` 清单、`'k'` 块；`chunks` 为假时不含块）。
/// 返回到达的全部对象，和本机缺的非块对象（目录结构不全时回收会误删，要先补齐）。
fn reach<S: System>(sys: &S, starts: Vec<(Hash, char)>, chunks: bool, skip: &BTreeSet<[u8; 32]>) -> (BTreeSet<Hash>, Vec<Hash>) {
    let cas = Cas::new(sys);
    let mut seen = BTreeSet::new();
    let mut missing = Vec::new();
    let mut queue = starts;
    while let Some((h, kind)) = queue.pop() {
        if skip.contains(&h.0) || !seen.insert(h) {
            continue;
        }
        if kind == 'k' {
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
    (seen, missing)
}

impl<T: Transport, S: System> Node<T, S> {
    pub(crate) fn purged(&self) -> Purged {
        load(&self.system, KEY_PURGED).ok().flatten().unwrap_or_default()
    }

    /// 所有工作区已清除的对象。
    pub(super) fn purged_all(&self) -> BTreeSet<[u8; 32]> {
        self.purged().into_values().flatten().collect()
    }

    fn add_purged(&self, ws: &str, hashes: &BTreeSet<[u8; 32]>) -> Result<(), WireError> {
        let mut all = self.purged();
        all.entry(ws.to_string()).or_default().extend(hashes.iter().copied());
        save(&self.system, KEY_PURGED, &all).map_err(internal)
    }

    /// 记下并删掉已清除的对象（本机和存储设备收到清除时都用它）。
    pub(super) fn apply_purge(&self, ws: &str, hashes: &BTreeSet<[u8; 32]>) -> Result<(), WireError> {
        self.add_purged(ws, hashes)?;
        for h in hashes {
            let _ = self.system.cas_delete(h);
        }
        Ok(())
    }

    /// 每个工作区的起点：头、存储设备上的头（提交）、工作树（树）。
    fn roots(&self) -> Vec<(Hash, char)> {
        let state = self.drive_state.borrow();
        let mut out = Vec::new();
        for w in state.workspaces.values() {
            out.extend(w.head.map(|h| (h, 'c')));
            out.extend(w.remote.map(|h| (h, 'c')));
            out.push((w.work, 't'));
        }
        out
    }

    /// 要留下的对象：全部历史的目录结构；内容方面，本机已经同步到存储设备的工作区只留当前的
    /// （头和工作树），其余工作区（存储设备自己登记的、还没推上去的）留全部历史。
    /// 返回要留下的、全部历史能到达的（含块），和本机缺的目录结构。
    fn live(&self, skip: &BTreeSet<[u8; 32]>) -> (BTreeSet<Hash>, BTreeSet<Hash>, Vec<Hash>) {
        let (mut content, mut full_roots) = (Vec::new(), Vec::new());
        let workspaces: Vec<_> = self.drive_state.borrow().workspaces.values().cloned().collect();
        for w in workspaces {
            let synced = !w.replicas.is_empty() && w.head.is_some() && w.remote == w.head;
            if synced {
                content.push((w.work, 't'));
                if let Some(t) = w.head.and_then(|h| self.commit(h).ok()).map(|c| c.tree) {
                    content.push((t, 't'));
                }
            } else {
                content.extend(w.head.map(|h| (h, 'c')));
                content.extend(w.remote.map(|h| (h, 'c')));
                content.push((w.work, 't'));
            }
            full_roots.extend(w.head.map(|h| (h, 'c')));
            full_roots.extend(w.remote.map(|h| (h, 'c')));
            full_roots.push((w.work, 't'));
        }
        let (mut live, missing) = reach(&self.system, full_roots.clone(), false, skip);
        live.extend(reach(&self.system, content, true, skip).0);
        let (full, _) = reach(&self.system, full_roots, true, skip);
        // 空目录总留着：只有两个字节，别处默认它在。
        live.insert(tree::empty(&mut Cas::new(&self.system)));
        (live, full, missing)
    }

    pub(super) fn drive_gc(&self, apply: bool) -> Result<DriveGc, WireError> {
        let skip = self.purged_all();
        let (live, full, missing) = self.live(&skip);
        if apply && !missing.is_empty() {
            return Err(err(
                ErrorCode::InvalidState,
                format!("本机缺 {} 个提交、目录或清单，回收可能误删还在用的内容：先 nexus drive sync 各个工作区", missing.len()),
            ));
        }
        let objects = self.system.cas_list().map_err(|e| internal(format!("列不出本机的对象：{e}")))?;
        let now = self.system.now().0;
        let (mut count, mut bytes, mut cached, mut recent) = (0u64, 0u64, 0u64, 0u64);
        let mut garbage = Vec::new();
        for o in &objects {
            let h = Hash(o.hash);
            if live.contains(&h) {
                continue;
            }
            if now.saturating_sub(o.modified.0) < GC_GRACE_MS {
                recent += 1;
                continue;
            }
            count += 1;
            bytes += o.size;
            if full.contains(&h) {
                cached += 1;
            }
            garbage.push(o.hash);
        }
        if apply {
            for h in &garbage {
                self.system.cas_delete(h).map_err(|e| internal(format!("删除对象失败：{e}")))?;
            }
        }
        Ok(DriveGc { objects: count, bytes, cached, recent, total: objects.len() as u64, applied: apply })
    }

    /// 一个路径（文件或目录）在工作区全部历史里的内容：清单，和只被它们用到的块。
    fn purge_set(&self, ws: &str, parts: &[String]) -> Result<(BTreeSet<[u8; 32]>, u64), WireError> {
        let w = self.ws(ws)?;
        let skip = self.purged_all();
        let cas = Cas::new(&self.system);
        // 历史里的每一棵树。
        let mut trees = vec![w.work];
        for head in [w.head, w.remote].into_iter().flatten() {
            let all = history::ancestors(&|h: &Hash| self.commit(*h).ok(), head)
                .map_err(|h| err(ErrorCode::InvalidState, format!("本机缺少提交 {}：先 nexus drive sync {ws}", h.short())))?;
            trees.extend(all.into_iter().filter_map(|c| self.commit(c).ok().map(|c| c.tree)));
        }
        let mut manifests = BTreeSet::new();
        for root in trees {
            match tree::lookup(&cas, root, parts) {
                Ok(Some(e)) => collect_manifests(&cas, &e, &mut manifests),
                Ok(None) => {}
                Err(tree::DriveError::Missing(h)) => {
                    return Err(err(ErrorCode::InvalidState, format!("本机缺少目录 {}：先 nexus drive sync {ws}", h.short())))
                }
                Err(_) => {}
            }
        }
        manifests.retain(|m| !skip.contains(&m.0));
        if manifests.is_empty() {
            return Err(err(ErrorCode::NotFound, format!("{ws}:/{} 在历史里没有内容（或已经清除过）", parts.join("/"))));
        }
        // 这些清单的块，减去别的文件还在用的。
        let mut chunks = BTreeSet::new();
        for m in &manifests {
            let bytes = cas
                .get(m)
                .ok_or_else(|| err(ErrorCode::InvalidState, format!("本机缺少清单 {}：先 nexus drive sync {ws}", m.short())))?;
            if let Some(fm) = FileManifest::decode(&bytes) {
                chunks.extend(fm.chunks.iter().map(|c| c.hash));
            }
        }
        let mut without: BTreeSet<[u8; 32]> = skip.clone();
        without.extend(manifests.iter().map(|m| m.0));
        let (still, missing) = reach(&self.system, self.roots(), true, &without);
        if !missing.is_empty() {
            return Err(err(ErrorCode::InvalidState, format!("本机缺 {} 个提交、目录或清单：先 nexus drive sync", missing.len())));
        }
        let versions = manifests.len() as u64;
        let mut out: BTreeSet<[u8; 32]> = manifests.into_iter().map(|m| m.0).collect();
        out.extend(chunks.into_iter().filter(|c| !still.contains(c)).map(|c| c.0));
        Ok((out, versions))
    }

    pub(super) async fn drive_purge(&self, path: &str, apply: bool) -> Result<DrivePurge, WireError> {
        let p = parse(path)?;
        if p.parts.is_empty() {
            return Err(err(ErrorCode::InvalidInput, "不能清除整个工作区：写要清除的文件或目录"));
        }
        let w = self.ws(&p.ws)?;
        // 先从当前的目录里删掉并提交，避免清除还在用的文件。
        let cas = Cas::new(&self.system);
        let in_work = tree::lookup(&cas, w.work, &p.parts).ok().flatten().is_some();
        let head_tree = self.head_tree(&w)?;
        let in_head = head_tree.is_some_and(|t| tree::lookup(&cas, t, &p.parts).ok().flatten().is_some());
        if in_work || in_head {
            return Err(err(
                ErrorCode::InvalidState,
                format!("{p} 还在当前的内容里：先 nexus drive rm 并提交，再清除它在历史里的内容"),
            ));
        }
        let (set, versions) = self.purge_set(&p.ws, &p.parts)?;
        let bytes: u64 = set.iter().filter_map(|h| self.system.cas_get(h).ok().flatten()).map(|b| b.len() as u64).sum();
        let mut done = Vec::new();
        let mut failed = Vec::new();
        if apply {
            self.apply_purge(&p.ws, &set)?;
            let hashes: Vec<[u8; 32]> = set.iter().copied().collect();
            for r in self.purge_targets(&p.ws).await {
                match self.purge_on(&r, &p.ws, &hashes).await {
                    Ok(()) => done.push(r),
                    Err(e) => failed.push(format!("{r}（{}）", e.message)),
                }
            }
        }
        Ok(DrivePurge {
            path: p.to_string(),
            versions,
            objects: set.len() as u64,
            bytes,
            replicas: done,
            failed,
            applied: apply,
        })
    }

    /// 要一起清除的设备：工作区的副本；本机是存储设备时，网络里所有存储设备。
    async fn purge_targets(&self, ws: &str) -> Vec<String> {
        let w = match self.ws(ws) {
            Ok(w) => w,
            Err(_) => return Vec::new(),
        };
        if !w.replicas.is_empty() {
            return w.replicas;
        }
        if self.drive_state.borrow().serving {
            return self.storage_devices().await;
        }
        Vec::new()
    }

    async fn purge_on(&self, device: &str, ws: &str, hashes: &[[u8; 32]]) -> Result<(), WireError> {
        let d = self.resolve(device)?;
        for batch in hashes.chunks(super::BATCH) {
            let body = Request::DrivePurge { ws: ws.to_string(), hashes: batch.to_vec() };
            match self.request(&d, body, None).await {
                Ok((Response::Ok, _)) => {}
                Ok((Response::Error(e), _)) => return Err(e),
                Ok(_) => return Err(internal("回应无法理解")),
                Err(e) => return Err(err(ErrorCode::Unreachable, e.to_string())),
            }
        }
        Ok(())
    }

    /// 同步时和副本对一下已清除的内容：副本上清除过的，本机也删掉；本机清除过、副本还没删的
    /// （当时连不上），补发给它。
    pub(super) async fn follow_purged(&self, ws: &str, replica: &str) {
        let Ok(d) = self.resolve(replica) else { return };
        let body = Request::DrivePurgedList { ws: ws.to_string() };
        let Ok(Ok((Response::DriveMissing(list), _))) = tokio::time::timeout(super::PROBE_TIMEOUT, self.request(&d, body, None)).await
        else {
            return;
        };
        let mine = self.purged().remove(ws).unwrap_or_default();
        let theirs: BTreeSet<[u8; 32]> = list.into_iter().collect();
        let new: BTreeSet<[u8; 32]> = theirs.difference(&mine).copied().collect();
        if !new.is_empty() {
            let _ = self.apply_purge(ws, &new);
        }
        let lacking: Vec<[u8; 32]> = mine.difference(&theirs).copied().collect();
        if !lacking.is_empty() {
            let _ = self.purge_on(replica, ws, &lacking).await;
        }
    }

    // ------------------------------------------------------------ 存储设备一侧

    pub(crate) fn serve_drive_purge(&self, ws: &str, hashes: Vec<[u8; 32]>) -> Response {
        if self.ws(ws).is_err() {
            return Response::Error(err(ErrorCode::NotFound, format!("没有工作区 {ws}")));
        }
        match self.apply_purge(ws, &hashes.into_iter().collect()) {
            Ok(()) => Response::Ok,
            Err(e) => Response::Error(e),
        }
    }

    pub(crate) fn serve_drive_purged_list(&self, ws: &str) -> Response {
        Response::DriveMissing(self.purged().remove(ws).unwrap_or_default().into_iter().collect())
    }
}

fn collect_manifests<St: Store>(cas: &St, e: &Entry, out: &mut BTreeSet<Hash>) {
    match e {
        Entry::File { manifest, .. } => {
            out.insert(*manifest);
        }
        Entry::Dir { tree } => {
            if let Ok(t) = tree::load(cas, *tree) {
                for e in t.entries.values() {
                    collect_manifests(cas, e, out);
                }
            }
        }
        Entry::Symlink { .. } => {}
    }
}

