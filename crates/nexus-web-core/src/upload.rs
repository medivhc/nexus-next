//! 从网页往工作区上传文件（R178）：在浏览器里切块、生成文件清单、目录和提交，
//! 用已有的 `DriveHave` + `DrivePush` 推到存储设备（与 `nexus drive commit` 推送相同的路径，协议不变）。
//!
//! - 存储设备按 `drive.write@<存储设备>/drive/<工作区>` 判定网页登录并记审计（`DriveHave`、`DrivePush` 都要写授权）。
//! - 推送时存储设备上已有更新的提交：取回新的头，在它上面重新生成提交，重试一次；仍不行就失败，不覆盖。
//! - 推送中途断开：存储设备只在收齐对象、历史完整并且是现在的头的后代时才移动头，所以不留半个提交。
//!
//! - 分段上传（R242）：内容分段读两遍（切块；推送缺的块），浏览器内存里只放一段，单个文件最大 1 GiB。
//!
//! 功能点见 docs/feature-points/web-node-iteration.md（F178-1…5）和 docs/feature-points/drive-cross-platform.md（R242）。

use crate::node::WebNode;
use crate::unreachable;
use nexus_drive_core::tree::{self, DriveError, Entry, Store, Tree};
use nexus_drive_core::{chunk, ChunkRef, Commit, FileManifest, Hash};
use nexus_fabric::{read_response, write_msg, Connection, Proto, Transport};
use nexus_wire::{ErrorCode, Request, RequestHeader, Response, WireError};
use std::future::Future;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// 整个文件读进内存再上传（[`WebNode::drive_upload`]）时单个文件的上限：100 MB。超出时在本地拒绝，不发任何请求。
pub const MAX_UPLOAD: u64 = 100 * 1024 * 1024;

/// 分段读文件上传（[`WebNode::drive_upload_from`]，R242）时单个文件的上限：1 GiB。
///
/// 内容分段从来源读，浏览器内存里只放一段（[`WINDOW`]）和块的列表，所以不受内存限制；
/// 真正的上限是文件清单要装进一帧（`nexus_wire::MAX_FRAME`，1 MiB，大约三万块，按平均块长约 1.9 GB），
/// 留出余量取 1 GiB。块偏小时清单仍可能超出一帧：那时在推送之前拒绝。
pub const MAX_STREAM_UPLOAD: u64 = 1024 * 1024 * 1024;

/// 分段上传时一次从来源读多少。
pub const WINDOW: u64 = 4 * 1024 * 1024;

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

/// 分段上传的目标（内容另由 [`UploadSource`] 给）。
#[derive(Clone, Copy, Debug)]
pub struct UploadTarget<'a> {
    pub ws: &'a str,
    pub dir: &'a str,
    pub name: &'a str,
    pub overwrite: bool,
    pub now_ms: u64,
}

/// 上传内容从哪里读（R242）：浏览器里是 `File.slice()`，测试里是内存。
///
/// 内容读两遍：第一遍切块、算哈希，第二遍只读存储设备缺的块。两遍之间文件被改了，
/// 第二遍读到的块哈希对不上，这次上传失败，不会提交拼凑出来的内容。
pub trait UploadSource {
    /// 文件的总长度。
    fn size(&self) -> u64;
    /// 读 `[offset, offset + len)`；调用方保证不越过末尾。失败时给说明。
    fn read(&self, offset: u64, len: u64) -> impl Future<Output = Result<Vec<u8>, String>>;
}

impl UploadSource for [u8] {
    fn size(&self) -> u64 {
        self.len() as u64
    }
    fn read(&self, offset: u64, len: u64) -> impl Future<Output = Result<Vec<u8>, String>> {
        let r = self
            .get(offset as usize..(offset + len) as usize)
            .map(<[u8]>::to_vec)
            .ok_or_else(|| "读取范围越过了文件末尾".to_string());
        std::future::ready(r)
    }
}

/// 文件里的一块：哈希、位置和长度。
#[derive(Clone, Copy, Debug)]
struct ChunkPos {
    hash: Hash,
    offset: u64,
    len: u32,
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

/// 在某个头上生成好的提交：要推的对象（块只记位置，推送时再从来源读）。
struct Prepared<'a> {
    device: String,
    commit: Hash,
    objects: Overlay,
    chunks: &'a [ChunkPos],
}

impl Prepared<'_> {
    /// 这次提交涉及的全部对象，排好序、去重（块可能重复，比如文件里有重复的内容）。
    fn all(&self) -> Vec<Hash> {
        let mut all: Vec<Hash> = self.objects.0.iter().map(|(h, _)| *h).chain(self.chunks.iter().map(|c| c.hash)).collect();
        all.sort_unstable();
        all.dedup();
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
fn target(up: &UploadTarget<'_>) -> Result<(Vec<String>, Vec<String>), WireError> {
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

fn too_big(name: &str, size: u64, limit: u64) -> WireError {
    let mb = |n: u64| n as f64 / 1024.0 / 1024.0;
    let cap = if limit >= 1024 * 1024 * 1024 { format!("{} GB", limit / (1024 * 1024 * 1024)) } else { format!("{:.0} MB", mb(limit)) };
    invalid(format!("{name} 有 {:.1} MB，超过单个文件 {cap} 的上限", mb(size)))
}

fn unreadable(name: &str, e: String) -> WireError {
    invalid(format!("读不了 {name}：{e}"))
}

fn changed(name: &str) -> WireError {
    WireError::new(ErrorCode::InvalidState, format!("{name} 在上传过程中被改动了：这次上传没有生效，请重新选择文件"))
}

/// 第一遍：分段读完整个文件，切块、算哈希，只留块的位置（不留内容）。
async fn scan<S: UploadSource + ?Sized>(
    name: &str,
    source: &S,
    mut on_read: impl FnMut(u64, u64),
) -> Result<(FileManifest, Vec<ChunkPos>), WireError> {
    let size = source.size();
    let mut chunker = chunk::Chunker::default();
    let mut positions = Vec::new();
    let mut at = 0u64;
    let mut record = |c: Vec<u8>, positions: &mut Vec<ChunkPos>| {
        positions.push(ChunkPos { hash: Hash::of(&c), offset: at, len: c.len() as u32 });
        at += c.len() as u64;
    };
    let mut offset = 0u64;
    on_read(0, size);
    while offset < size {
        let len = WINDOW.min(size - offset);
        let bytes = source.read(offset, len).await.map_err(|e| unreadable(name, e))?;
        if bytes.len() as u64 != len {
            return Err(changed(name));
        }
        for c in chunker.push(&bytes) {
            record(c, &mut positions);
        }
        offset += len;
        on_read(offset, size);
    }
    for c in chunker.finish() {
        record(c, &mut positions);
    }
    let manifest = FileManifest { size, chunks: positions.iter().map(|c| ChunkRef { hash: c.hash, len: c.len }).collect() };
    Ok((manifest, positions))
}

/// 第二遍推送时读块：按文件顺序读，一次读一段，缓存最近读的一段。
struct Reader<'s, S: ?Sized> {
    source: &'s S,
    start: u64,
    buf: Vec<u8>,
}

impl<S: UploadSource + ?Sized> Reader<'_, S> {
    async fn chunk(&mut self, name: &str, c: &ChunkPos) -> Result<Vec<u8>, WireError> {
        let end = c.offset + c.len as u64;
        if c.offset < self.start || end > self.start + self.buf.len() as u64 {
            let size = self.source.size();
            if end > size {
                return Err(changed(name));
            }
            let len = WINDOW.max(c.len as u64).min(size - c.offset);
            self.buf = self.source.read(c.offset, len).await.map_err(|e| unreadable(name, e))?;
            self.start = c.offset;
            if (self.buf.len() as u64) < end - c.offset {
                return Err(changed(name));
            }
        }
        let from = (c.offset - self.start) as usize;
        let bytes = self.buf[from..from + c.len as usize].to_vec();
        if Hash::of(&bytes) != c.hash {
            return Err(changed(name));
        }
        Ok(bytes)
    }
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
        progress: impl FnMut(u64, u64),
        before_push: F,
    ) -> Result<UploadOutcome, WireError>
    where
        F: FnMut(u32) -> Fut,
        Fut: Future<Output = ()>,
    {
        if up.bytes.len() as u64 > MAX_UPLOAD {
            return Err(too_big(up.name, up.bytes.len() as u64, MAX_UPLOAD));
        }
        let to = UploadTarget { ws: up.ws, dir: up.dir, name: up.name, overwrite: up.overwrite, now_ms: up.now_ms };
        self.upload_source(&to, up.bytes, |_, _| {}, progress, before_push).await
    }

    /// 分段读文件上传（R242）：内容从 `source` 分段读，浏览器不用把整个文件读进内存，单个文件最大
    /// [`MAX_STREAM_UPLOAD`]。`on_read(已读, 总共)` 报告第一遍（切块）的进度，`progress(已发送, 总共)`
    /// 报告推送的进度。提交、授权、重试和中途断开的行为与 [`Self::drive_upload`] 相同。
    pub async fn drive_upload_from<S: UploadSource + ?Sized>(
        &self,
        to: &UploadTarget<'_>,
        source: &S,
        on_read: impl FnMut(u64, u64),
        progress: impl FnMut(u64, u64),
    ) -> Result<UploadOutcome, WireError> {
        if source.size() > MAX_STREAM_UPLOAD {
            return Err(too_big(to.name, source.size(), MAX_STREAM_UPLOAD));
        }
        self.upload_source(to, source, on_read, progress, |_| std::future::ready(())).await
    }

    async fn upload_source<S, F, Fut>(
        &self,
        to: &UploadTarget<'_>,
        source: &S,
        on_read: impl FnMut(u64, u64),
        mut progress: impl FnMut(u64, u64),
        mut before_push: F,
    ) -> Result<UploadOutcome, WireError>
    where
        S: UploadSource + ?Sized,
        F: FnMut(u32) -> Fut,
        Fut: Future<Output = ()>,
    {
        let (dir, full) = target(to)?;
        // 块只算一次：重试时内容不变。
        let (manifest, chunks) = scan(to.name, source, on_read).await?;
        let manifest = manifest.encode();
        // 文件清单作为一个对象推送，要装进一帧。
        if manifest.len() + 16 > nexus_wire::MAX_FRAME {
            return Err(invalid(format!("{} 切出的块太多（{} 块），文件清单超过一帧的上限，没有上传", to.name, chunks.len())));
        }
        for attempt in 0..2u32 {
            let Some(prepared) = self.prepare_upload(to, &dir, &full, &manifest, &chunks).await? else {
                return Ok(UploadOutcome::Exists);
            };
            before_push(attempt).await;
            match self.push_upload(to, source, &prepared, &mut progress).await? {
                Pushed::Accepted => {
                    return Ok(UploadOutcome::Committed { commit: prepared.commit.to_string(), retried: attempt > 0 });
                }
                Pushed::Rejected => continue,
            }
        }
        Err(WireError::new(
            ErrorCode::InvalidState,
            format!("工作区 {} 刚被别处修改，取回重试后仍有更新的提交：这次上传没有生效，也没有覆盖别处的修改，请刷新后重试", to.ws),
        ))
    }

    /// 读存储设备现在的头，在它上面生成这次的提交。同名文件已存在且不覆盖时为 `None`。
    async fn prepare_upload<'a>(
        &self,
        up: &UploadTarget<'_>,
        dir: &[String],
        full: &[String],
        manifest: &[u8],
        chunks: &'a [ChunkPos],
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
        let size = chunks.iter().map(|c| c.len as u64).sum();
        let manifest = objects.put(manifest.to_vec());
        let root = tree::set(&mut objects, root, full, Entry::File { manifest, size, exec: false })
            .map_err(|e| tree_error(e, up.ws, dir))?;
        let commit = Commit {
            tree: root,
            parents: head.into_iter().collect(),
            device: self.label().to_string(),
            time_ms: up.now_ms,
            message: format!("网页上传：{}", up.name),
        };
        let commit = objects.put(commit.encode());
        Ok(Some(Prepared { device, commit, objects, chunks }))
    }

    /// 问存储设备缺哪些对象，再推送新头和缺的对象：先推目录、清单和提交，再按文件顺序推缺的块。
    async fn push_upload<S: UploadSource + ?Sized>(
        &self,
        up: &UploadTarget<'_>,
        source: &S,
        p: &Prepared<'_>,
        progress: &mut impl FnMut(u64, u64),
    ) -> Result<Pushed, WireError> {
        let ws = up.ws;
        let all = p.all();
        let mut missing: Vec<Hash> = Vec::new();
        for batch in all.chunks(HAVE_BATCH) {
            let body = Request::DriveHave { ws: ws.to_string(), hashes: batch.iter().map(|h| h.0).collect() };
            match self.rpc(&p.device, body).await {
                // 只要这次的对象。
                Ok(Response::DriveMissing(m)) => missing.extend(m.into_iter().map(Hash).filter(|h| all.binary_search(h).is_ok())),
                Ok(other) => return Err(crate::unexpected("", &other)),
                Err(e) if e.code == ErrorCode::Denied => {
                    return Err(WireError::new(ErrorCode::Denied, format!("没有写入工作区 {ws} 的授权（{}）", e.message)));
                }
                Err(e) => return Err(e),
            }
        }
        missing.sort_unstable();
        missing.dedup();
        // 要发的：目录、清单、提交（在内存里），和缺的块（每个只发一次，记文件里第一次出现的位置）。
        let objects: Vec<&(Hash, Vec<u8>)> = p.objects.0.iter().filter(|(h, _)| missing.binary_search(h).is_ok()).collect();
        let mut sent_flag = vec![false; missing.len()];
        for (h, _) in &objects {
            if let Ok(i) = missing.binary_search(h) {
                sent_flag[i] = true;
            }
        }
        let mut chunks: Vec<&ChunkPos> = Vec::new();
        for c in p.chunks {
            if let Ok(i) = missing.binary_search(&c.hash) {
                if !sent_flag[i] {
                    sent_flag[i] = true;
                    chunks.push(c);
                }
            }
        }
        let count = objects.len() + chunks.len();
        let total: u64 = objects.iter().map(|(_, b)| b.len() as u64).sum::<u64>() + chunks.iter().map(|c| c.len as u64).sum::<u64>();
        let to = self.device(&p.device)?;
        let conn = self.transport().connect(to, Proto::Rpc).await.map_err(unreachable)?;
        let mut stream = conn.open_bi().await.map_err(unreachable)?;
        let body = Request::DrivePush { ws: ws.to_string(), head: p.commit.0, count: count as u32 };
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
        for (_, bytes) in objects {
            write_msg(&mut stream, bytes).await.map_err(unreachable)?;
            sent += bytes.len() as u64;
            progress(sent, total);
        }
        // 读失败或内容变了：直接返回，丢掉流；存储设备没收齐对象，不会移动头。
        let mut reader = Reader { source, start: 0, buf: Vec::new() };
        for c in chunks {
            let bytes = reader.chunk(up.name, c).await?;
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
