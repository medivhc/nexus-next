//! 冲突列表和处理（R213）、改动对比（R211）、回到旧版本（R212）。
//!
//! 冲突记录单独保存（`drive-conflicts-v1`），不改工作区状态的格式。冲突副本会随提交同步到别的设备，
//! 那些设备上没有记录：列冲突时也按名字认出工作树里的 `<文件>.conflict-<设备>`。

use super::{internal, kind_name, parse, save, tree_err, Cas, KEY_CONFLICTS};
use crate::{err, Node};
use nexus_drive_core::textdiff::{self, TextDiff};
use nexus_drive_core::tree::{self, Conflict, DriveError, Entry, Store};
use nexus_drive_core::{FileManifest, Hash};
use nexus_fabric::Transport;
use nexus_sys::System;
use nexus_wire::{DriveConflict, DriveDiff, DriveFileDiff, DriveHunk, DriveResponse, ErrorCode, WireError};
use serde::{Deserialize, Serialize};

/// 对比时逐行比较的文件最大多少字节（每一边）。
const MAX_DIFF_BYTES: u64 = 1024 * 1024;
/// 一次对比最多逐行比较多少个文件；其余只列出改动类型。
const MAX_DIFF_FILES: usize = 100;
/// 一个文件的编辑距离超过这么多行时不逐行列出。
const MAX_DIFF_EDITS: usize = 20_000;
const CONTEXT: usize = 3;

/// 本机记下的一处冲突。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ConflictRecord {
    pub path: String,
    pub copy: Option<String>,
    pub from: String,
    pub commit: Hash,
    pub kind: String,
    pub time_ms: u64,
}

fn parts_of(rel: &str) -> Vec<String> {
    rel.split('/').filter(|p| !p.is_empty()).map(str::to_string).collect()
}

/// `a/b.txt.conflict-laptop` → (`a/b.txt`, `laptop`)。
fn split_copy_name(rel: &str) -> Option<(&str, &str)> {
    let i = rel.rfind(".conflict-")?;
    let (orig, label) = (&rel[..i], &rel[i + ".conflict-".len()..]);
    let base = orig.rsplit('/').next().unwrap_or(orig);
    (!base.is_empty() && !label.is_empty() && !label.contains('/')).then_some((orig, label))
}

impl<T: Transport, S: System> Node<T, S> {
    /// 记下合并或同步产生的冲突。
    pub(super) fn record_conflicts(&self, ws: &str, found: &[Conflict], from: &str, commit: Hash, kind: &str) -> Result<(), WireError> {
        if found.is_empty() {
            return Ok(());
        }
        let now = self.system.now().0;
        let mut state = self.drive_state.borrow_mut();
        let list = state.conflicts.entry(ws.to_string()).or_default();
        for c in found {
            list.retain(|r| !(r.path == c.path && r.copy == c.copy));
            list.push(ConflictRecord {
                path: c.path.clone(),
                copy: c.copy.clone(),
                from: from.to_string(),
                commit,
                kind: kind.to_string(),
                time_ms: now,
            });
        }
        save(&self.system, KEY_CONFLICTS, &state.conflicts).map_err(internal)
    }

    fn exists(&self, root: Hash, rel: &str) -> bool {
        matches!(tree::lookup(&Cas::new(&self.system), root, &parts_of(rel)), Ok(Some(_)))
    }

    /// 现在还没处理的冲突：记录里副本还在的（对方删除的那种看原文件还在不在），加上工作树里认得出的冲突副本。
    /// 已经不成立的记录顺手删掉。
    pub(super) fn drive_conflicts(&self, name: &str) -> Result<Vec<DriveConflict>, WireError> {
        let ws = self.ws(name)?;
        let records = self.drive_state.borrow().conflicts.get(name).cloned().unwrap_or_default();
        let live: Vec<ConflictRecord> = records
            .iter()
            .filter(|r| match &r.copy {
                Some(copy) => self.exists(ws.work, copy),
                None => self.exists(ws.work, &r.path),
            })
            .cloned()
            .collect();
        if live.len() != records.len() {
            let mut state = self.drive_state.borrow_mut();
            if live.is_empty() {
                state.conflicts.remove(name);
            } else {
                state.conflicts.insert(name.to_string(), live.clone());
            }
            save(&self.system, KEY_CONFLICTS, &state.conflicts).map_err(internal)?;
        }
        let mut out: Vec<DriveConflict> = live
            .iter()
            .map(|r| DriveConflict {
                path: r.path.clone(),
                copy: r.copy.clone(),
                from: r.from.clone(),
                commit: Some(r.commit.to_string()),
                kind: r.kind.clone(),
                time_ms: r.time_ms,
            })
            .collect();
        let files = tree::files(&Cas::new(&self.system), ws.work).map_err(|e| internal(format!("{e:?}")))?;
        for rel in files.keys() {
            if live.iter().any(|r| r.copy.as_deref() == Some(rel.as_str())) {
                continue;
            }
            if let Some((orig, label)) = split_copy_name(rel) {
                out.push(DriveConflict {
                    path: orig.to_string(),
                    copy: Some(rel.clone()),
                    from: label.to_string(),
                    commit: None,
                    kind: "found".into(),
                    time_ms: 0,
                });
            }
        }
        out.sort_by(|a, b| (&a.path, &a.copy).cmp(&(&b.path, &b.copy)));
        Ok(out)
    }

    /// 处理一处冲突：留本机的版本（删掉副本），或用对方的版本（副本移回原处；对方删除的就删除）。
    pub(super) fn drive_resolve(&self, path: &str, keep: &str) -> Result<DriveResponse, WireError> {
        let p = parse(path)?;
        if keep != "mine" && keep != "theirs" {
            return Err(err(ErrorCode::InvalidInput, format!("keep 只能是 mine 或 theirs：{keep}")));
        }
        let rel = p.parts.join("/");
        let conflicts = self.drive_conflicts(&p.ws)?;
        let matching: Vec<&DriveConflict> = conflicts.iter().filter(|c| c.path == rel || c.copy.as_deref() == Some(rel.as_str())).collect();
        let c = match matching.as_slice() {
            [] => return Err(err(ErrorCode::NotFound, format!("{p} 没有未处理的冲突（nexus drive conflicts {}）", p.ws))),
            [one] => (*one).clone(),
            _ => {
                let copies: Vec<&str> = matching.iter().filter_map(|c| c.copy.as_deref()).collect();
                return Err(err(
                    ErrorCode::InvalidInput,
                    format!("{p} 有 {} 处冲突，请写明是哪个副本：{}", matching.len(), copies.join("、")),
                ));
            }
        };
        let ws = self.ws(&p.ws)?;
        let mut cas = Cas::new(&self.system);
        let orig = parts_of(&c.path);
        let display = |rel: &str| format!("{}:/{rel}", p.ws);
        let work = match (keep, &c.copy) {
            ("mine", Some(copy)) => tree::remove(&mut cas, ws.work, &parts_of(copy), true),
            ("mine", None) => Ok(ws.work),
            (_, Some(copy)) => {
                let cp = parts_of(copy);
                let entry = tree::lookup(&cas, ws.work, &cp)
                    .map_err(|e| internal(format!("{e:?}")))?
                    .ok_or_else(|| err(ErrorCode::NotFound, format!("没有 {}", display(copy))))?;
                // 原处是目录（对方的版本是文件）时先整个删掉。
                let base = match tree::lookup(&cas, ws.work, &orig) {
                    Ok(Some(Entry::Dir { .. })) => tree::remove(&mut cas, ws.work, &orig, true).map_err(|e| internal(format!("{e:?}")))?,
                    _ => ws.work,
                };
                tree::remove(&mut cas, base, &cp, true).and_then(|w| tree::set(&mut cas, w, &orig, entry))
            }
            (_, None) => match tree::remove(&mut cas, ws.work, &orig, true) {
                Err(DriveError::NotFound) => Ok(ws.work),
                r => r,
            },
        }
        .map_err(|e| internal(format!("处理冲突失败：{e:?}")))?;
        cas.finish()?;
        self.update_ws(&p.ws, |w| w.work = work)?;
        {
            let mut state = self.drive_state.borrow_mut();
            if let Some(list) = state.conflicts.get_mut(&p.ws) {
                list.retain(|r| !(r.path == c.path && r.copy == c.copy));
                if list.is_empty() {
                    state.conflicts.remove(&p.ws);
                }
            }
            save(&self.system, KEY_CONFLICTS, &state.conflicts).map_err(internal)?;
        }
        Ok(DriveResponse::Resolved { path: display(&c.path), kept: keep.to_string() })
    }

    /// 把工作树里的一项恢复成某次提交里的样子；那次提交里没有它就删掉。
    pub(super) fn drive_restore(&self, path: &str, at: &str) -> Result<DriveResponse, WireError> {
        let p = parse(path)?;
        let ws = self.ws(&p.ws)?;
        let (commit_hash, commit) = self.find_commit_hash(&ws, at)?;
        let mut cas = Cas::new(&self.system);
        let work = if p.parts.is_empty() {
            commit.tree
        } else {
            let then = tree::lookup(&cas, commit.tree, &p.parts).map_err(|e| tree_err(e, &p))?;
            match then {
                Some(entry) => tree::set(&mut cas, ws.work, &p.parts, entry).map_err(|e| tree_err(e, &p))?,
                None => match tree::remove(&mut cas, ws.work, &p.parts, true) {
                    Ok(w) => w,
                    Err(DriveError::NotFound) => {
                        return Err(err(ErrorCode::NotFound, format!("提交 {} 里和工作树里都没有 {p}", commit_hash.short())))
                    }
                    Err(e) => return Err(tree_err(e, &p)),
                },
            }
        };
        cas.finish()?;
        self.update_ws(&p.ws, |w| w.work = work)?;
        let changes = self.changes(&self.ws(&p.ws)?)?.len() as u32;
        Ok(DriveResponse::Restored { path: p.to_string(), commit: commit_hash.to_string(), changes })
    }

    /// 文件（或符号链接的目标）的全部内容；超过 `MAX_DIFF_BYTES` 时为空。缺的块从存储设备取。
    async fn entry_bytes(&self, ws: &str, e: Option<&Entry>) -> Result<Option<Vec<u8>>, WireError> {
        let manifest = match e {
            None => return Ok(Some(Vec::new())),
            Some(Entry::Symlink { target }) => return Ok(Some(target.as_bytes().to_vec())),
            Some(Entry::Dir { .. }) => return Ok(Some(Vec::new())),
            Some(Entry::File { size, .. }) if *size > MAX_DIFF_BYTES => return Ok(None),
            Some(Entry::File { manifest, .. }) => *manifest,
        };
        let m = match Cas::new(&self.system).get(&manifest).and_then(|b| FileManifest::decode(&b)) {
            Some(m) => m,
            None => {
                self.fetch(ws, &[manifest]).await?;
                Cas::new(&self.system)
                    .get(&manifest)
                    .and_then(|b| FileManifest::decode(&b))
                    .ok_or_else(|| internal(format!("本机缺少清单 {}", manifest.short())))?
            }
        };
        let missing: Vec<Hash> = m.chunks.iter().map(|c| c.hash).filter(|h| !self.system.cas_has(&h.0).unwrap_or(false)).collect();
        if !missing.is_empty() {
            self.fetch(ws, &missing).await?;
        }
        let mut out = Vec::with_capacity(m.size as usize);
        for c in &m.chunks {
            let bytes = self.system.cas_get(&c.hash.0).ok().flatten().ok_or_else(|| internal(format!("本机缺少块 {}", c.hash.short())))?;
            out.extend_from_slice(&bytes);
        }
        Ok(Some(out))
    }

    async fn file_diff(&self, ws: &str, path: String, kind: &str, old: Option<&Entry>, new: Option<&Entry>, detail: bool) -> Result<DriveFileDiff, WireError> {
        let mut out = DriveFileDiff { path, kind: kind.to_string(), note: None, hunks: Vec::new() };
        if !detail {
            out.note = Some("too_many_files".into());
            return Ok(out);
        }
        let (Some(a), Some(b)) = (self.entry_bytes(ws, old).await?, self.entry_bytes(ws, new).await?) else {
            out.note = Some("too_large".into());
            return Ok(out);
        };
        if !textdiff::is_text(&a) || !textdiff::is_text(&b) {
            out.note = Some("binary".into());
            return Ok(out);
        }
        let (a, b) = (String::from_utf8_lossy(&a), String::from_utf8_lossy(&b));
        match textdiff::diff(&a, &b, CONTEXT, MAX_DIFF_EDITS) {
            TextDiff::Same => {}
            TextDiff::TooManyChanges => out.note = Some("too_many_changes".into()),
            TextDiff::Hunks(hunks) => {
                out.hunks = hunks
                    .into_iter()
                    .map(|h| DriveHunk {
                        old_start: h.old_start,
                        old_lines: h.old_lines,
                        new_start: h.new_start,
                        new_lines: h.new_lines,
                        lines: h.lines.into_iter().map(|l| format!("{}{}", l.tag, l.text)).collect(),
                    })
                    .collect()
            }
        }
        Ok(out)
    }

    pub(super) async fn drive_diff(&self, path: &str, from: Option<&str>, to: Option<&str>, with: Option<&str>) -> Result<DriveDiff, WireError> {
        let p = parse(path)?;
        let ws = self.ws(&p.ws)?;
        let to_root = self.root(&ws, to)?;
        let to_label = match to {
            Some(c) => self.find_commit_hash(&ws, c)?.0.to_string(),
            None => "工作树".to_string(),
        };
        let cas = Cas::new(&self.system);
        if let Some(with) = with {
            if from.is_some() {
                return Err(err(ErrorCode::InvalidInput, "比较两个文件时不能同时给 from"));
            }
            let q = parse(with)?;
            if q.ws != p.ws {
                return Err(err(ErrorCode::InvalidInput, "只能比较同一个工作区里的两个文件"));
            }
            let a = tree::lookup(&cas, to_root, &p.parts).map_err(|e| tree_err(e, &p))?.ok_or_else(|| tree_err(DriveError::NotFound, &p))?;
            let b = tree::lookup(&cas, to_root, &q.parts).map_err(|e| tree_err(e, &q))?.ok_or_else(|| tree_err(DriveError::NotFound, &q))?;
            if matches!(a, Entry::Dir { .. }) || matches!(b, Entry::Dir { .. }) {
                return Err(err(ErrorCode::InvalidInput, "比较两个路径时两边都要是文件"));
            }
            let kind = if a == b { "same" } else { "modified" };
            let files = if a == b {
                Vec::new()
            } else {
                vec![self.file_diff(&p.ws, format!("{} → {}", p.parts.join("/"), q.parts.join("/")), kind, Some(&a), Some(&b), true).await?]
            };
            return Ok(DriveDiff { from: p.to_string(), to: q.to_string(), files });
        }
        let (from_root, from_label) = match from {
            Some(c) => {
                let (h, commit) = self.find_commit_hash(&ws, c)?;
                (Some(commit.tree), h.to_string())
            }
            None => match ws.head {
                Some(h) => (Some(self.commit(h)?.tree), h.to_string()),
                None => (None, "（还没有提交）".to_string()),
            },
        };
        let old_e = match from_root {
            Some(r) => tree::lookup(&cas, r, &p.parts).map_err(|e| tree_err(e, &p))?,
            None => None,
        };
        let new_e = tree::lookup(&cas, to_root, &p.parts).map_err(|e| tree_err(e, &p))?;
        if old_e.is_none() && new_e.is_none() {
            return Err(tree_err(DriveError::NotFound, &p));
        }
        let dir = |e: &Option<Entry>| match e {
            Some(Entry::Dir { tree }) => Some(*tree),
            _ => None,
        };
        let prefix = p.parts.join("/");
        let full = |rel: &str| if prefix.is_empty() { rel.to_string() } else if rel.is_empty() { prefix.clone() } else { format!("{prefix}/{rel}") };
        // 要比较的文件：（路径，改动类型）。
        let mut changed: Vec<(String, &'static str)> = Vec::new();
        if dir(&old_e).is_some() || dir(&new_e).is_some() {
            let mut c2 = Cas::new(&self.system);
            let empty = tree::empty(&mut c2);
            c2.finish()?;
            let d = tree::diff(&cas, dir(&old_e), dir(&new_e).unwrap_or(empty)).map_err(|e| internal(format!("{e:?}")))?;
            changed.extend(d.into_iter().map(|c| (full(&c.path), kind_name(c.kind))));
            // 一边是目录、另一边是文件：那个文件也算一处改动。
            if old_e.is_some() && dir(&old_e).is_none() {
                changed.push((prefix.clone(), "deleted"));
            }
            if new_e.is_some() && dir(&new_e).is_none() {
                changed.push((prefix.clone(), "added"));
            }
        } else if old_e != new_e {
            let kind = match (&old_e, &new_e) {
                (None, _) => "added",
                (_, None) => "deleted",
                _ => "modified",
            };
            changed.push((prefix.clone(), kind));
        }
        let mut files = Vec::with_capacity(changed.len());
        for (i, (rel, kind)) in changed.into_iter().enumerate() {
            let parts = parts_of(&rel);
            let side = |root: Option<Hash>| -> Option<Entry> {
                let e = root.and_then(|r| tree::lookup(&cas, r, &parts).ok().flatten());
                e.filter(|e| !matches!(e, Entry::Dir { .. }))
            };
            let (a, b) = match kind {
                "added" => (None, side(Some(to_root))),
                "deleted" => (side(from_root), None),
                _ => (side(from_root), side(Some(to_root))),
            };
            files.push(self.file_diff(&p.ws, rel, kind, a.as_ref(), b.as_ref(), i < MAX_DIFF_FILES).await?);
        }
        Ok(DriveDiff { from: from_label, to: to_label, files })
    }
}

#[cfg(test)]
mod tests {
    use super::split_copy_name;

    // covers: R213
    #[test]
    fn conflict_copy_names_are_recognised() {
        assert_eq!(split_copy_name("a.txt.conflict-laptop"), Some(("a.txt", "laptop")));
        assert_eq!(split_copy_name("dir/a.txt.conflict-pc-2-1"), Some(("dir/a.txt", "pc-2-1")));
        assert_eq!(split_copy_name("dir/.conflict-x"), None, "没有原文件名");
        assert_eq!(split_copy_name("a.txt"), None);
        assert_eq!(split_copy_name("a.conflict-x/b"), None, "副本是文件，不是目录");
    }
}
