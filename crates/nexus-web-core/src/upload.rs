//! 从网页往工作区上传文件（R178）：在浏览器里切块、生成文件清单、目录和提交，
//! 用已有的 `DriveHave` + `DrivePush` 推到存储设备（与 `nexus drive commit` 推送相同的路径，协议不变）。
//!
//! - 存储设备按 `drive.write@<存储设备>/drive/<工作区>` 判定网页登录并记审计（`DriveHave`、`DrivePush` 都要写授权）。
//! - 推送时存储设备上已有更新的提交：取回新的头，在它上面重新生成提交，重试一次；仍不行就失败，不覆盖。
//! - 推送中途断开：存储设备只在收齐对象、历史完整并且是现在的头的后代时才移动头，所以不留半个提交。
//!
//! 功能点见 docs/feature-points/web-node-iteration.md（F178-1…5）。

use crate::node::WebNode;
use crate::unreachable;
use nexus_drive_core::tree::{self, DriveError, Entry, Store, Tree};
use nexus_drive_core::{chunk, Commit, FileManifest, Hash};
use nexus_fabric::{read_response, write_msg, Connection, Proto, Transport};
use nexus_wire::{ErrorCode, Request, RequestHeader, Response, WireError};
use std::future::Future;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// 单个文件的上限：100 MB。超出时在本地拒绝，不发任何请求。
pub const MAX_UPLOAD: u64 = 100 * 1024 * 1024;

/// 一次问存储设备缺哪些对象时最多带多少个。
const HAVE_BATCH: usize = 256;

/// 上传的结果。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UploadOutcome {
    /// 已提交：提交号（64 位十六进制）；`retried` 表示因为别处的新提交取回重试过一次。
    Committed { commit: String, retried: bool },
    /// 目录里已经有同名文件，没有要求覆盖：什么也没有提交，由页面问“覆盖 / 取消”。
    Exists,
}

/// 一次上传：传到工作区 `ws` 的目录 `dir`（空为根目录）里，名字 `name`。
#[derive(Clone, Copy, Debug)]
pub struct DriveUpload<'a> {
    pub ws: &'a str,
    pub dir: &'a str,
    pub name: &'a str,
    pub bytes: &'a [u8],
    /// 同名文件已经存在时覆盖（页面上用户选了“覆盖”）。
    pub overwrite: bool,
    /// 提交时间（毫秒）。
    pub now_ms: u64,
}

fn invalid(msg: String) -> WireError {
    WireError::new(ErrorCode::InvalidInput, msg)
}

fn garbled(what: &str) -> WireError {
    WireError::new(ErrorCode::Internal, format!("存储设备给的{what}无法理解"))
}

/// 只装着这次要用到的目录和新生成的对象；文件内容的块另外按切片引用，不复制。
///
/// 用列表而不是有序表：对象只有路径上的几层目录、文件清单和提交，按哈希的有序表和排序会让
/// 网页节点的 WebAssembly 多出几十 KB（FP-2.5-04 的体积预算）。
#[derive(Default)]
struct Overlay(Vec<(Hash, Vec<u8>)>);

impl Overlay {
    fn bytes(&self, hash: &Hash) -> Option<&[u8]> {
        self.0.iter().find(|(h, _)| h == hash).map(|(_, b)| b.as_slice())
    }
}

impl Store for Overlay {
    fn get(&self, hash: &Hash) -> Option<Vec<u8>> {
        self.bytes(hash).map(<[u8]>::to_vec)
    }
    fn put(&mut self, bytes: Vec<u8>) -> Hash {
        let h = Hash::of(&bytes);
        if self.bytes(&h).is_none() {
            self.0.push((h, bytes));
        }
        h
    }
}

/// 在某个头上生成好的提交：要推的对象（块按切片引用）。
struct Prepared<'a> {
    device: String,
    commit: Hash,
    objects: Overlay,
    chunks: &'a [(Hash, &'a [u8])],
}

impl Prepared<'_> {
    fn bytes_of(&self, h: &Hash) -> Option<&[u8]> {
        self.objects.bytes(h).or_else(|| self.chunks.iter().find(|(c, _)| c == h).map(|(_, b)| *b))
    }

    /// 这次提交涉及的全部对象（去重）。块最多约 1600 个（100 MB ÷ 平均 64 KB），线性去重足够快。
    fn all(&self) -> Vec<Hash> {
        let mut all: Vec<Hash> = Vec::with_capacity(self.objects.0.len() + self.chunks.len());
        for h in self.objects.0.iter().map(|(h, _)| h).chain(self.chunks.iter().map(|(h, _)| h)) {
            if !all.contains(h) {
                all.push(*h);
            }
        }
        all
    }
}

enum Pushed {
    Accepted,
    /// 存储设备上的头不是这次提交的祖先：别处刚改过。
    Rejected,
}

fn tree_error(e: DriveError, ws: &str, dir: &[String]) -> WireError {
    match e {
        DriveError::NotADirectory => invalid(format!("{ws}:/{} 不是目录", dir.join("/"))),
        DriveError::IsADirectory => invalid("不能替换根目录".into()),
        DriveError::NotFound => WireError::new(ErrorCode::NotFound, format!("{ws}:/{} 不存在", dir.join("/"))),
        DriveError::Missing(h) => garbled(&format!("目录（缺少 {}）", h.short())),
    }
}

/// 检查名字和目录，拆成路径段。
fn target(up: &DriveUpload<'_>) -> Result<(Vec<String>, Vec<String>), WireError> {
    if !nexus_drive_core::path::valid_workspace(up.ws) {
        return Err(invalid(format!("工作区名不合法：{}", up.ws)));
    }
    let dir: Vec<String> = up.dir.split('/').filter(|p| !p.is_empty()).map(str::to_string).collect();
    if let Some(bad) = dir.iter().find(|p| !nexus_drive_core::path::valid_part(p)) {
        return Err(invalid(format!("路径里不能有 {bad}")));
    }
    if !nexus_drive_core::path::valid_part(up.name) {
        return Err(invalid(format!("文件名不合法：{}", up.name)));
    }
    let mut full = dir.clone();
    full.push(up.name.to_string());
    Ok((dir, full))
}

impl<T: Transport> WebNode<T> {
    /// 这把通行密钥能不能往工作区里写（页面据此显示或隐藏上传入口）。
    ///
    /// 做法：向存储设备问一次空的 `DriveHave`。它和推送要同一项授权（`drive.write`），不传任何内容；
    /// 存储设备按授权判定并记审计（没有授权时记一条拒绝）。
    pub async fn drive_can_write(&self, ws: &str) -> Result<bool, WireError> {
        let (device, _) = self.drive_head(ws).await?;
        match self.rpc(&device, Request::DriveHave { ws: ws.to_string(), hashes: Vec::new() }).await {
            Ok(Response::DriveMissing(_)) => Ok(true),
            Ok(other) => Err(crate::unexpected("", &other)),
            Err(e) if e.code == ErrorCode::Denied => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// 上传一个文件。`progress(已发送, 总共)` 按字节报告要发给存储设备的部分（对方已有的块不算）。
    pub async fn drive_upload(&self, up: &DriveUpload<'_>, progress: impl FnMut(u64, u64)) -> Result<UploadOutcome, WireError> {
        self.drive_upload_with(up, progress, |_| std::future::ready(())).await
    }

    /// 同 [`Self::drive_upload`]；每次推送之前（第 `attempt` 次，从 0 起）先等 `before_push`。
    /// 测试用它在“读到头之后、推送之前”制造别处的提交。
    pub async fn drive_upload_with<F, Fut>(
        &self,
        up: &DriveUpload<'_>,
        mut progress: impl FnMut(u64, u64),
        mut before_push: F,
    ) -> Result<UploadOutcome, WireError>
    where
        F: FnMut(u32) -> Fut,
        Fut: Future<Output = ()>,
    {
        if up.bytes.len() as u64 > MAX_UPLOAD {
            return Err(invalid(format!(
                "{} 有 {:.1} MB，超过单个文件 100 MB 的上限",
                up.name,
                up.bytes.len() as f64 / 1024.0 / 1024.0
            )));
        }
        let (dir, full) = target(up)?;
        // 块只算一次：重试时内容不变。
        let chunks: Vec<(Hash, &[u8])> = chunk::chunk_all(up.bytes).into_iter().map(|c| (Hash::of(c), c)).collect();
        for attempt in 0..2u32 {
            let Some(prepared) = self.prepare_upload(up, &dir, &full, &chunks).await? else {
                return Ok(UploadOutcome::Exists);
            };
            before_push(attempt).await;
            match self.push_upload(up.ws, &prepared, &mut progress).await? {
                Pushed::Accepted => {
                    return Ok(UploadOutcome::Committed { commit: prepared.commit.to_string(), retried: attempt > 0 });
                }
                Pushed::Rejected => continue,
            }
        }
        Err(WireError::new(
            ErrorCode::InvalidState,
            format!("工作区 {} 刚被别处修改，取回重试后仍有更新的提交：这次上传没有生效，也没有覆盖别处的修改，请刷新后重试", up.ws),
        ))
    }

    /// 读存储设备现在的头，在它上面生成这次的提交。同名文件已存在且不覆盖时为 `None`。
    async fn prepare_upload<'a>(
        &self,
        up: &DriveUpload<'_>,
        dir: &[String],
        full: &[String],
        chunks: &'a [(Hash, &'a [u8])],
    ) -> Result<Option<Prepared<'a>>, WireError> {
        let (device, head) = self.drive_head(up.ws).await?;
        let mut objects = Overlay::default();
        let root = match head {
            None => tree::empty(&mut objects),
            Some(head) => {
                let commit = Commit::decode(&self.drive_object(&device, up.ws, head).await?).ok_or_else(|| garbled("提交"))?;
                // 只取路径上的目录：tree::set 只读这些。
                let mut cur = commit.tree;
                let mut depth = 0;
                loop {
                    let bytes = self.drive_object(&device, up.ws, cur).await?;
                    let t = Tree::decode(&bytes).ok_or_else(|| garbled("目录"))?;
                    objects.0.push((cur, bytes));
                    let Some(part) = dir.get(depth) else { break };
                    match t.entries.get(part) {
                        Some(Entry::Dir { tree }) => cur = *tree,
                        Some(_) => return Err(tree_error(DriveError::NotADirectory, up.ws, &dir[..=depth])),
                        None => break,
                    }
                    depth += 1;
                }
                commit.tree
            }
        };
        match tree::lookup(&objects, root, full) {
            Ok(Some(Entry::Dir { .. })) => {
                return Err(invalid(format!("{}:/{} 是目录，不能用文件覆盖", up.ws, full.join("/"))));
            }
            Ok(Some(_)) if !up.overwrite => return Ok(None),
            // 路径上的目录还没取过（不存在）时 lookup 会说缺对象：那就是没有同名文件。
            Ok(_) | Err(DriveError::Missing(_)) => {}
            Err(e) => return Err(tree_error(e, up.ws, dir)),
        }
        let manifest = FileManifest::from_chunks(&chunks.iter().map(|(_, c)| *c).collect::<Vec<_>>());
        let size = manifest.size;
        let manifest = objects.put(manifest.encode());
        let root = tree::set(&mut objects, root, full, Entry::File { manifest, size, exec: false })
            .map_err(|e| tree_error(e, up.ws, dir))?;
        let commit = Commit {
            tree: root,
            parents: head.into_iter().collect(),
            device: self.label().to_string(),
            time_ms: up.now_ms,
            message: format!("网页上传：{}", up.name),
            agent: None,
        };
        let commit = objects.put(commit.encode());
        Ok(Some(Prepared { device, commit, objects, chunks }))
    }

    /// 问存储设备缺哪些对象，再推送新头和缺的对象。
    async fn push_upload(&self, ws: &str, p: &Prepared<'_>, progress: &mut impl FnMut(u64, u64)) -> Result<Pushed, WireError> {
        let all = p.all();
        let mut missing: Vec<Hash> = Vec::new();
        for batch in all.chunks(HAVE_BATCH) {
            let body = Request::DriveHave { ws: ws.to_string(), hashes: batch.iter().map(|h| h.0).collect() };
            match self.rpc(&p.device, body).await {
                Ok(Response::DriveMissing(m)) => {
                    // 只要这次的对象，重复的只推一次。
                    for h in m.into_iter().map(Hash) {
                        if all.contains(&h) && !missing.contains(&h) {
                            missing.push(h);
                        }
                    }
                }
                Ok(other) => return Err(crate::unexpected("", &other)),
                Err(e) if e.code == ErrorCode::Denied => {
                    return Err(WireError::new(ErrorCode::Denied, format!("没有写入工作区 {ws} 的授权（{}）", e.message)));
                }
                Err(e) => return Err(e),
            }
        }
        let total: u64 = missing.iter().filter_map(|h| p.bytes_of(h)).map(|b| b.len() as u64).sum();
        let to = self.device(&p.device)?;
        let conn = self.transport().connect(to, Proto::Rpc).await.map_err(unreachable)?;
        let mut stream = conn.open_bi().await.map_err(unreachable)?;
        let body = Request::DrivePush { ws: ws.to_string(), head: p.commit.0, count: missing.len() as u32 };
        let header = RequestHeader::new(0, self.principal(), &body);
        write_msg(&mut stream, &header).await.map_err(unreachable)?;
        match read_response(&mut stream).await.map_err(unreachable)? {
            Response::Ok => {}
            Response::Error(e) if e.code == ErrorCode::Denied => {
                return Err(WireError::new(ErrorCode::Denied, format!("没有写入工作区 {ws} 的授权（{}）", e.message)));
            }
            Response::Error(e) => return Err(e),
            other => return Err(crate::unexpected("", &other)),
        }
        let mut sent = 0u64;
        progress(0, total);
        for h in &missing {
            let bytes = p.bytes_of(h).ok_or_else(|| WireError::new(ErrorCode::Internal, "存储设备要了不属于这次上传的对象"))?;
            write_msg(&mut stream, &bytes).await.map_err(unreachable)?;
            sent += bytes.len() as u64;
            progress(sent, total);
        }
        let resp = read_response(&mut stream).await.map_err(unreachable)?;
        let _ = stream.shutdown().await;
        let mut sink = [0u8; 256];
        while matches!(stream.read(&mut sink).await, Ok(n) if n > 0) {}
        match resp {
            Response::DrivePushed { accepted: true, .. } => Ok(Pushed::Accepted),
            Response::DrivePushed { accepted: false, .. } => Ok(Pushed::Rejected),
            Response::Error(e) => Err(e),
            other => Err(crate::unexpected("", &other)),
        }
    }
}
