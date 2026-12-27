//! Drive 的内容模型（纯逻辑）。
//!
//! 文件按内容切成块（FastCDC），块、文件清单、目录树和提交都按内容寻址（BLAKE3）。
//! 这里不碰系统：存储由调用方通过 [`tree::Store`] 提供。
#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use std::fmt;

/// 内容的身份：BLAKE3 哈希。
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Hash(pub [u8; 32]);

impl Hash {
    pub fn of(bytes: &[u8]) -> Self {
        Self(*blake3::hash(bytes).as_bytes())
    }

    /// 显示用的前 12 个十六进制字符。
    pub fn short(&self) -> String {
        self.to_string()[..12].to_string()
    }
}

impl fmt::Display for Hash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for b in self.0 {
            write!(f, "{b:02x}")?;
        }
        Ok(())
    }
}

impl fmt::Debug for Hash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Hash({})", self.short())
    }
}

impl std::str::FromStr for Hash {
    type Err = ();
    fn from_str(s: &str) -> Result<Self, ()> {
        if s.len() != 64 {
            return Err(());
        }
        let mut out = [0u8; 32];
        for (i, b) in out.iter_mut().enumerate() {
            *b = u8::from_str_radix(s.get(2 * i..2 * i + 2).ok_or(())?, 16).map_err(|_| ())?;
        }
        Ok(Self(out))
    }
}

/// 编码后的对象带一个类型字节，免得把一种对象当成另一种解码。
fn encode_tagged<T: Serialize>(tag: u8, v: &T) -> Vec<u8> {
    let mut out = vec![tag];
    out.extend(postcard::to_allocvec(v).expect("内存里的结构总能编码"));
    out
}

fn decode_tagged<'a, T: Deserialize<'a>>(tag: u8, bytes: &'a [u8]) -> Option<T> {
    match bytes.split_first() {
        Some((&t, rest)) if t == tag => postcard::from_bytes(rest).ok(),
        _ => None,
    }
}

const TAG_MANIFEST: u8 = b'M';
const TAG_TREE: u8 = b'T';
const TAG_COMMIT: u8 = b'C';

pub mod exclude;

/// 分块。
pub mod chunk {
    /// 块的最小、平均、最大长度（FastCDC）。小于最小长度的文件就是一块。
    pub const MIN: usize = 16 * 1024;
    pub const AVG: usize = 64 * 1024;
    pub const MAX: usize = 256 * 1024;

    /// 一次性切分。
    pub fn chunk_all(data: &[u8]) -> Vec<&[u8]> {
        if data.is_empty() {
            return Vec::new();
        }
        // 与 `fastcdc::v2020::FastCDC::new(data, MIN, AVG, MAX)`（归一化 1 级、种子 0）逐块相同，
        // 只是直接调用切点函数：不在运行时算对数、不复制两张齿轮表，网页节点的 WebAssembly 小一些。
        let mut out = Vec::new();
        let mut rest = data;
        while !rest.is_empty() {
            let (_, n) = fastcdc::v2020::cut(rest, MIN, AVG, MAX, MASK_S, MASK_L, MASK_S << 1, MASK_L << 1);
            // 切点总在 (0, rest.len()]；万一为 0 也不会原地打转。
            let (chunk, tail) = rest.split_at(if n == 0 { rest.len() } else { n });
            out.push(chunk);
            rest = tail;
        }
        out
    }

    /// 平均 64 KB 是 2^16：归一化 1 级时小于平均长度用 17 位掩码，之后用 15 位。
    const MASK_S: u64 = fastcdc::v2020::MASKS[AVG.trailing_zeros() as usize + 1];
    const MASK_L: u64 = fastcdc::v2020::MASKS[AVG.trailing_zeros() as usize - 1];

    /// 流式切分：数据分几次到达，结果和一次性切分相同。
    /// 缓冲里的最后一块可能只是因为数据还没到齐才断开，所以留到下次或 `finish`。
    #[derive(Default)]
    pub struct Chunker {
        buf: Vec<u8>,
    }

    impl Chunker {
        pub fn push(&mut self, data: &[u8]) -> Vec<Vec<u8>> {
            self.buf.extend_from_slice(data);
            if self.buf.len() < 2 * MAX {
                return Vec::new();
            }
            let chunks = chunk_all(&self.buf);
            let keep = chunks.last().map_or(0, |c| c.len());
            let done = self.buf.len() - keep;
            let out = chunks[..chunks.len() - 1].iter().map(|c| c.to_vec()).collect();
            self.buf.drain(..done);
            out
        }

        pub fn finish(self) -> Vec<Vec<u8>> {
            chunk_all(&self.buf).into_iter().map(<[u8]>::to_vec).collect()
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        /// 与 fastcdc 自带的迭代器逐块相同（换实现不能改变已有文件的切法，否则去重失效）。
        #[test]
        fn chunk_all_matches_fastcdc() {
            let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
            let random: Vec<u8> = (0..3 * 1024 * 1024 + 17)
                .map(|_| {
                    x ^= x << 13;
                    x ^= x >> 7;
                    x ^= x << 17;
                    x as u8
                })
                .collect();
            let repetitive: Vec<u8> = (0..1024 * 1024).map(|i| (i % 251) as u8).collect();
            for data in [&random[..], &random[..MIN], &random[..MIN + 1], &random[..300_000], &repetitive[..], &[7u8][..]] {
                let want: Vec<&[u8]> = fastcdc::v2020::FastCDC::new(data, MIN as u32, AVG as u32, MAX as u32)
                    .map(|c| &data[c.offset..c.offset + c.length])
                    .collect();
                assert_eq!(chunk_all(data), want, "长度 {}", data.len());
            }
            assert!(chunk_all(&random).len() > 10);
            assert!(chunk_all(&[]).is_empty());
        }
    }
}

/// 可交付内容的来源。来源只描述“从哪里取”，不改变 Workspace 的内容身份。
pub mod delivery {
    use super::Hash;
    use serde::{Deserialize, Serialize};
    use std::collections::BTreeMap;

    #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
    pub enum SourceKind {
        Http,
        Workspace,
    }

    #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
    pub struct Source {
        pub kind: SourceKind,
        pub locator: String,
        /// 只有声明的内容哈希一致时，来源才允许进入竞速池。
        pub content: Hash,
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct FilePlan {
        pub path: String,
        pub content: Hash,
        pub sources: Vec<Source>,
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct DirectoryPlan {
        pub files: Vec<FilePlan>,
        pub already_present: Vec<String>,
    }

    /// 为一个快照文件筛选可竞速的来源，并拒绝内容身份不一致的来源。
    pub fn plan_file(path: impl Into<String>, content: Hash, sources: impl IntoIterator<Item = Source>) -> FilePlan {
        let sources = sources.into_iter().filter(|s| s.content == content).collect();
        FilePlan { path: path.into(), content, sources }
    }

    /// 按目标快照清单生成增量交付计划；目标已有同哈希文件时不再传输。
    pub fn plan_directory<I, J>(desired: I, present: &BTreeMap<String, Hash>, sources: J) -> DirectoryPlan
    where
        I: IntoIterator<Item = (String, Hash)>,
        J: IntoIterator<Item = (String, Vec<Source>)>,
    {
        let source_map: BTreeMap<_, _> = sources.into_iter().collect();
        let mut files = Vec::new();
        let mut already_present = Vec::new();
        for (path, content) in desired {
            if present.get(&path) == Some(&content) {
                already_present.push(path);
            } else {
                files.push(plan_file(path.clone(), content, source_map.get(&path).cloned().unwrap_or_default()));
            }
        }
        DirectoryPlan { files, already_present }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn only_same_content_enters_race_pool() {
            let wanted = Hash::of(b"wanted");
            let other = Hash::of(b"other");
            let plan = plan_file(
                "bin/app",
                wanted,
                [
                    Source { kind: SourceKind::Http, locator: "https://a/app".into(), content: wanted },
                    Source { kind: SourceKind::Workspace, locator: "ws:/bin/app".into(), content: wanted },
                    Source { kind: SourceKind::Http, locator: "https://bad/app".into(), content: other },
                ],
            );
            assert_eq!(plan.sources.len(), 2);
            assert!(plan.sources.iter().any(|s| s.kind == SourceKind::Http));
            assert!(plan.sources.iter().any(|s| s.kind == SourceKind::Workspace));
        }

        #[test]
        fn directory_plan_only_transfers_missing_or_changed_files() {
            let old = Hash::of(b"old");
            let new = Hash::of(b"new");
            let mut present = BTreeMap::new();
            present.insert("keep.txt".into(), old);
            let plan = plan_directory(
                vec![("keep.txt".into(), old), ("change.txt".into(), new)],
                &present,
                vec![("change.txt".into(), vec![Source { kind: SourceKind::Http, locator: "https://a/change".into(), content: new }])],
            );
            assert_eq!(plan.already_present, vec!["keep.txt"]);
            assert_eq!(plan.files.len(), 1);
            assert_eq!(plan.files[0].path, "change.txt");
        }
    }
}

/// 文件清单里的一块。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChunkRef {
    pub hash: Hash,
    pub len: u32,
}

/// 一个文件：按顺序的块。
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileManifest {
    pub size: u64,
    pub chunks: Vec<ChunkRef>,
}

/// 读一个范围要用到的一块的一部分：第 `index` 块的 `[from, to)`。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Span {
    pub index: usize,
    pub hash: Hash,
    pub from: u32,
    pub to: u32,
}

impl FileManifest {
    pub fn from_chunks<C: AsRef<[u8]>>(chunks: &[C]) -> Self {
        let chunks: Vec<ChunkRef> =
            chunks.iter().map(|c| ChunkRef { hash: Hash::of(c.as_ref()), len: c.as_ref().len() as u32 }).collect();
        Self { size: chunks.iter().map(|c| c.len as u64).sum(), chunks }
    }

    pub fn encode(&self) -> Vec<u8> {
        encode_tagged(TAG_MANIFEST, self)
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        decode_tagged(TAG_MANIFEST, bytes)
    }

    /// 读 `[offset, offset + len)` 要用到哪些块的哪些部分；越过末尾的部分忽略。
    pub fn spans(&self, offset: u64, len: u64) -> Vec<Span> {
        let end = offset.saturating_add(len).min(self.size);
        let mut out = Vec::new();
        let mut start = 0u64;
        for (index, c) in self.chunks.iter().enumerate() {
            let stop = start + c.len as u64;
            if stop > offset && start < end {
                let from = offset.saturating_sub(start) as u32;
                let to = (end.min(stop) - start) as u32;
                out.push(Span { index, hash: c.hash, from, to });
            }
            if stop >= end {
                break;
            }
            start = stop;
        }
        out
    }
}

/// 一次提交：不可变的快照。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Commit {
    pub tree: Hash,
    pub parents: Vec<Hash>,
    /// 在哪台设备上提交的。
    pub device: String,
    pub time_ms: u64,
    pub message: String,
    /// 由哪个 agent 提交（R199）。人在设备上直接提交时为空。
    pub agent: Option<CommitAgent>,
}

/// 提交的 agent：证书上的名字和 agent 公钥（名字可能重复，公钥不会）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommitAgent {
    pub label: String,
    pub key: [u8; 32],
}

/// 提交的原有编码（R199 之前）。`agent` 为空的提交仍按它编码，哈希不变；有 agent 时在它后面追加，
/// 旧版本按它解码时忽略末尾，照样读得懂（看不到 agent）。
#[derive(Serialize, Deserialize)]
struct CommitV1 {
    tree: Hash,
    parents: Vec<Hash>,
    device: String,
    time_ms: u64,
    message: String,
}

impl Commit {
    pub fn encode(&self) -> Vec<u8> {
        let v1 = CommitV1 {
            tree: self.tree,
            parents: self.parents.clone(),
            device: self.device.clone(),
            time_ms: self.time_ms,
            message: self.message.clone(),
        };
        let mut out = encode_tagged(TAG_COMMIT, &v1);
        if let Some(agent) = &self.agent {
            out.extend(postcard::to_allocvec(agent).expect("内存里的结构总能编码"));
        }
        out
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let (&tag, rest) = bytes.split_first()?;
        if tag != TAG_COMMIT {
            return None;
        }
        let (v1, tail): (CommitV1, &[u8]) = postcard::take_from_bytes(rest).ok()?;
        let agent = if tail.is_empty() {
            None
        } else {
            let (agent, tail): (CommitAgent, &[u8]) = postcard::take_from_bytes(tail).ok()?;
            if !tail.is_empty() {
                return None;
            }
            Some(agent)
        };
        Some(Self { tree: v1.tree, parents: v1.parents, device: v1.device, time_ms: v1.time_ms, message: v1.message, agent })
    }
}

/// 提交历史。
pub mod history {
    use super::{Commit, Hash};
    use std::collections::{BTreeSet, VecDeque};

    /// `a` 相对 `b` 的位置。
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub enum Relation {
        Same,
        /// `a` 是 `b` 的后代（`b` 可以快进到 `a`）。
        Ahead,
        /// `a` 是 `b` 的祖先。
        Behind,
        /// 两边各有对方没有的提交；`base` 是最近的共同祖先（没有共同历史时为空）。
        Diverged { base: Option<Hash> },
    }

    /// `head` 和它的全部祖先。缺少某个提交时返回它的哈希。
    pub fn ancestors(get: &impl Fn(&Hash) -> Option<Commit>, head: Hash) -> Result<BTreeSet<Hash>, Hash> {
        let mut seen = BTreeSet::new();
        let mut queue = VecDeque::from([head]);
        while let Some(h) = queue.pop_front() {
            if !seen.insert(h) {
                continue;
            }
            let c = get(&h).ok_or(h)?;
            queue.extend(c.parents);
        }
        Ok(seen)
    }

    pub fn relation(get: &impl Fn(&Hash) -> Option<Commit>, a: Hash, b: Hash) -> Result<Relation, Hash> {
        if a == b {
            return Ok(Relation::Same);
        }
        let of_a = ancestors(get, a)?;
        if of_a.contains(&b) {
            return Ok(Relation::Ahead);
        }
        let of_b = ancestors(get, b)?;
        if of_b.contains(&a) {
            return Ok(Relation::Behind);
        }
        // 最近的共同祖先：从 a 出发按广度优先找到的第一个 b 的祖先。
        let mut queue = VecDeque::from([a]);
        let mut seen = BTreeSet::new();
        while let Some(h) = queue.pop_front() {
            if !seen.insert(h) {
                continue;
            }
            if of_b.contains(&h) {
                return Ok(Relation::Diverged { base: Some(h) });
            }
            queue.extend(get(&h).ok_or(h)?.parents);
        }
        Ok(Relation::Diverged { base: None })
    }

    /// A complete, read-only ancestry walk has bounded metadata and graph work.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub enum LogError {
        Missing(Hash),
        TooLarge,
        InvalidGraph,
    }

    pub const MAX_LOG_COMMITS: usize = 4096;
    const MAX_LOG_EDGES: usize = 16384;
    const MAX_LOG_TEXT_BYTES: usize = 512 * 1024;

    /// All reachable ancestors, with each child before every parent.
    /// Ties among eligible commits use timestamp then hash, independent of
    /// traversal order. Return an explicit error rather than an incomplete log.
    pub fn log(get: &impl Fn(&Hash) -> Option<Commit>, head: Hash) -> Result<Vec<(Hash, Commit)>, LogError> {
        use std::collections::BTreeMap;
        let mut commits = BTreeMap::new();
        let mut pending = BTreeMap::<Hash, usize>::new();
        let mut queue = VecDeque::from([head]);
        let mut edges = 0usize;
        let mut text_bytes = 0usize;
        while let Some(h) = queue.pop_front() {
            if commits.contains_key(&h) {
                continue;
            }
            if commits.len() >= MAX_LOG_COMMITS {
                return Err(LogError::TooLarge);
            }
            let c = get(&h).ok_or(LogError::Missing(h))?;
            edges = edges.saturating_add(c.parents.len());
            text_bytes = text_bytes.saturating_add(c.message.len()).saturating_add(c.device.len());
            if edges > MAX_LOG_EDGES || text_bytes > MAX_LOG_TEXT_BYTES {
                return Err(LogError::TooLarge);
            }
            pending.entry(h).or_default();
            for p in &c.parents {
                *pending.entry(*p).or_default() += 1;
                queue.push_back(*p);
            }
            commits.insert(h, c);
        }

        let mut ready = BTreeSet::new();
        for (h, c) in &commits {
            if pending[h] == 0 {
                ready.insert((c.time_ms, *h));
            }
        }
        let total = commits.len();
        let mut out = Vec::with_capacity(total);
        while let Some((_, h)) = ready.pop_last() {
            let c = commits.remove(&h).ok_or(LogError::InvalidGraph)?;
            for p in &c.parents {
                let n = pending.get_mut(p).ok_or(LogError::InvalidGraph)?;
                *n = n.checked_sub(1).ok_or(LogError::InvalidGraph)?;
                if *n == 0 {
                    let parent = commits.get(p).ok_or(LogError::InvalidGraph)?;
                    ready.insert((parent.time_ms, *p));
                }
            }
            out.push((h, c));
        }
        if out.len() != total {
            return Err(LogError::InvalidGraph);
        }
        Ok(out)
    }
}

/// 路径：`<工作区>:/<路径>`。
pub mod path {
    use std::fmt;

    /// 工作区名：小写字母、数字、连字符，1 到 32 个字符，不以连字符开头。
    pub fn valid_workspace(name: &str) -> bool {
        (1..=32).contains(&name.len())
            && !name.starts_with('-')
            && name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    }

    /// 路径里的一段：非空，不是 `.` 或 `..`，不含 `/` 和 NUL，至多 255 字节。
    pub fn valid_part(part: &str) -> bool {
        !part.is_empty() && part != "." && part != ".." && part.len() <= 255 && !part.contains(['/', '\0'])
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct DrivePath {
        pub ws: String,
        pub parts: Vec<String>,
    }

    impl std::str::FromStr for DrivePath {
        type Err = String;
        fn from_str(s: &str) -> Result<Self, String> {
            let (ws, rest) = s.split_once(':').ok_or_else(|| format!("路径应当写成 <工作区>:/<路径>：{s}"))?;
            if !valid_workspace(ws) {
                return Err(format!("工作区名只能是小写字母、数字和连字符，1 到 32 个字符：{ws}"));
            }
            let parts: Vec<String> = rest.split('/').filter(|p| !p.is_empty()).map(str::to_string).collect();
            if let Some(bad) = parts.iter().find(|p| !valid_part(p)) {
                return Err(format!("路径里不能有 {bad}"));
            }
            Ok(Self { ws: ws.to_string(), parts })
        }
    }

    impl fmt::Display for DrivePath {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(f, "{}:/{}", self.ws, self.parts.join("/"))
        }
    }
}

/// 目录树的编辑和比较。
pub mod tree {
    use super::{decode_tagged, encode_tagged, Hash, TAG_TREE};
    use serde::{Deserialize, Serialize};
    use std::collections::BTreeMap;

    /// 目录里的一项。
    #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
    pub enum Entry {
        File { manifest: Hash, size: u64, exec: bool },
        Dir { tree: Hash },
        Symlink { target: String },
    }

    /// 一个目录。
    #[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
    pub struct Tree {
        pub entries: BTreeMap<String, Entry>,
    }

    impl Tree {
        pub fn encode(&self) -> Vec<u8> {
            encode_tagged(TAG_TREE, self)
        }

        pub fn decode(bytes: &[u8]) -> Option<Self> {
            decode_tagged(TAG_TREE, bytes)
        }
    }

    /// 按内容寻址的对象存储。
    pub trait Store {
        fn get(&self, hash: &Hash) -> Option<Vec<u8>>;
        /// 存入并返回它的哈希；已有时什么也不做。
        fn put(&mut self, bytes: Vec<u8>) -> Hash;
    }

    /// 内存里的存储（测试用）。
    #[derive(Default)]
    pub struct MemStore(pub BTreeMap<Hash, Vec<u8>>);

    impl MemStore {
        pub fn bytes(&self) -> usize {
            self.0.values().map(Vec::len).sum()
        }
    }

    impl Store for MemStore {
        fn get(&self, hash: &Hash) -> Option<Vec<u8>> {
            self.0.get(hash).cloned()
        }
        fn put(&mut self, bytes: Vec<u8>) -> Hash {
            let h = Hash::of(&bytes);
            self.0.entry(h).or_insert(bytes);
            h
        }
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    pub enum DriveError {
        NotFound,
        NotADirectory,
        IsADirectory,
        /// 本机没有这个对象（还没取到，或存储损坏）。
        Missing(Hash),
    }

    pub fn empty(store: &mut impl Store) -> Hash {
        store.put(Tree::default().encode())
    }

    pub fn load(store: &(impl Store + ?Sized), hash: Hash) -> Result<Tree, DriveError> {
        store.get(&hash).and_then(|b| Tree::decode(&b)).ok_or(DriveError::Missing(hash))
    }

    /// 找到路径上的那一项；根目录本身用空路径表示，返回 `Dir`。
    pub fn lookup(store: &(impl Store + ?Sized), root: Hash, parts: &[String]) -> Result<Option<Entry>, DriveError> {
        let mut cur = Entry::Dir { tree: root };
        for p in parts {
            let Entry::Dir { tree } = cur else { return Ok(None) };
            match load(store, tree)?.entries.get(p) {
                Some(e) => cur = e.clone(),
                None => return Ok(None),
            }
        }
        Ok(Some(cur))
    }

    /// 把路径上的项设成 `entry`，中间的目录自动建立，返回新的根。
    pub fn set(store: &mut impl Store, root: Hash, parts: &[String], entry: Entry) -> Result<Hash, DriveError> {
        let Some((first, rest)) = parts.split_first() else {
            return match entry {
                Entry::Dir { tree } => Ok(tree),
                _ => Err(DriveError::IsADirectory),
            };
        };
        let mut t = load(store, root)?;
        let child = if rest.is_empty() {
            entry
        } else {
            let sub = match t.entries.get(first) {
                Some(Entry::Dir { tree }) => *tree,
                Some(_) => return Err(DriveError::NotADirectory),
                None => empty(store),
            };
            Entry::Dir { tree: set(store, sub, rest, entry)? }
        };
        t.entries.insert(first.clone(), child);
        Ok(store.put(t.encode()))
    }

    /// 删除路径上的项，返回新的根。目录要 `recursive`。
    pub fn remove(store: &mut impl Store, root: Hash, parts: &[String], recursive: bool) -> Result<Hash, DriveError> {
        let Some((first, rest)) = parts.split_first() else { return Err(DriveError::IsADirectory) };
        let mut t = load(store, root)?;
        match (t.entries.get(first).cloned(), rest.is_empty()) {
            (None, _) => return Err(DriveError::NotFound),
            (Some(Entry::Dir { .. }), true) if !recursive => return Err(DriveError::IsADirectory),
            (Some(_), true) => {
                t.entries.remove(first);
            }
            (Some(Entry::Dir { tree }), false) => {
                let sub = remove(store, tree, rest, recursive)?;
                t.entries.insert(first.clone(), Entry::Dir { tree: sub });
            }
            (Some(_), false) => return Err(DriveError::NotFound),
        }
        Ok(store.put(t.encode()))
    }

    /// 全部文件和符号链接（不含目录），路径用 `/` 连接。
    pub fn files(store: &(impl Store + ?Sized), root: Hash) -> Result<BTreeMap<String, Entry>, DriveError> {
        let mut out = BTreeMap::new();
        collect(store, root, "", &mut out)?;
        Ok(out)
    }

    fn collect(store: &(impl Store + ?Sized), root: Hash, prefix: &str, out: &mut BTreeMap<String, Entry>) -> Result<(), DriveError> {
        for (name, e) in load(store, root)?.entries {
            let path = if prefix.is_empty() { name } else { format!("{prefix}/{name}") };
            match e {
                Entry::Dir { tree } => collect(store, tree, &path, out)?,
                e => {
                    out.insert(path, e);
                }
            }
        }
        Ok(())
    }

    /// 按文件三方合并：只有一边改的取那一边；两边改得不同时保留 `ours`，`theirs` 的版本另存为
    /// `<路径>.conflict-<label>`（一边删除、另一边修改时同样）。返回合并后的根和冲突的路径。
    /// 空目录（M11.5）和文件一样参与三方合并：一边新建或删掉的空目录照办；放进了文件的目录随文件存在。
    pub fn merge(store: &mut impl Store, base: Option<Hash>, ours: Hash, theirs: Hash, label: &str) -> Result<(Hash, Vec<String>), DriveError> {
        let leaves = |store: &mut _, h| -> Result<BTreeMap<String, Entry>, DriveError> {
            let mut out = BTreeMap::new();
            collect_leaves(store, h, "", &mut out)?;
            Ok(out)
        };
        let b = base.map(|h| leaves(store, h)).transpose()?.unwrap_or_default();
        let o = leaves(store, ours)?;
        let t = leaves(store, theirs)?;
        let paths: std::collections::BTreeSet<&String> = b.keys().chain(o.keys()).chain(t.keys()).collect();
        // Reserve all input leaf names (and their implied directories) before
        // generating conflict copies, regardless of their iteration order.
        let mut occupied: std::collections::BTreeSet<String> =
            paths.iter().map(|p| (*p).clone()).collect();
        let mut merged: BTreeMap<String, Entry> = BTreeMap::new();
        let mut conflicts = Vec::new();
        for p in paths {
            let (eb, eo, et) = (b.get(p), o.get(p), t.get(p));
            let pick = if eo == et || et == eb {
                eo
            } else if eo == eb {
                et
            } else {
                conflicts.push(p.clone());
                if let Some(e) = et {
                    let stem = format!("{p}.conflict-{label}");
                    let mut candidate = stem.clone();
                    let mut suffix = 0u64;
                    loop {
                        let prefix = format!("{candidate}/");
                        let is_directory = occupied.range(prefix.clone()..).next()
                            .is_some_and(|name| name.starts_with(&prefix));
                        if !occupied.contains(&candidate) && !is_directory {
                            break;
                        }
                        suffix += 1;
                        candidate = format!("{stem}-{suffix}");
                    }
                    occupied.insert(candidate.clone());
                    merged.insert(candidate, e.clone());
                }
                // 本机删除、对方修改：保留对方的修改（另存），本机这边没有文件。
                eo
            };
            if let Some(e) = pick {
                merged.insert(p.clone(), e.clone());
            }
        }
        let mut root = empty(store);
        for (p, e) in merged {
            let parts: Vec<String> = p.split('/').map(str::to_string).collect();
            root = set(store, root, &parts, e)?;
        }
        Ok((root, conflicts))
    }

    /// 文件、符号链接和空目录（见 [`merge`]）；`None` 是空树。
    pub fn leaves(store: &impl Store, root: Option<Hash>) -> Result<BTreeMap<String, Entry>, DriveError> {
        let mut out = BTreeMap::new();
        if let Some(root) = root {
            collect_leaves(store, root, "", &mut out)?;
        }
        Ok(out)
    }

    /// 一份工作树相对它的起点（`fork`）的改动，搬到另一个根（`onto`）上（R199）。
    ///
    /// 同一台设备上每个 agent 有自己的工作树，提交时只把自己的改动放到当前的头上，别人写了一半的文件不会一起交上去；
    /// 设备共用的工作树在头前进后也用它跟上。
    #[derive(Clone, Copy, Debug)]
    pub struct Rebase {
        /// 这份工作树从哪个根开始改的。
        pub fork: Option<Hash>,
        /// 现在的工作树。
        pub ours: Hash,
        /// 开始改时的头的树：`onto` 上一个路径和它不同，说明之后有人提交过这个路径。
        pub seen: Option<Hash>,
        /// 搬到哪个根上（通常是现在的头的树）。
        pub onto: Option<Hash>,
        /// 可选：`ours` 上一个路径和它相同时，`onto` 在这个路径上的版本就是在它之上改出来的，直接采用、不算冲突。
        pub superseded: Option<Hash>,
    }

    /// 把 `ours` 相对 `fork` 改过的路径（新增、修改、删除，含空目录）照搬到 `onto` 上，其余路径都取 `onto` 的。
    /// 本方改过的路径在 `onto` 上也被别人改过（与 `seen` 不同）且结果不同，算冲突：保留本方的，`onto` 的版本另存为
    /// `<路径>.conflict-<label>`（`onto` 上已经没有它时不另存）。返回新的根和冲突的路径。
    pub fn rebase(store: &mut impl Store, r: Rebase, label: &str) -> Result<(Hash, Vec<String>), DriveError> {
        let fork = leaves(store, r.fork)?;
        let ours = leaves(store, Some(r.ours))?;
        let seen = leaves(store, r.seen)?;
        let onto = leaves(store, r.onto)?;
        let superseded = r.superseded.map(|h| leaves(store, Some(h))).transpose()?;
        let changed: std::collections::BTreeSet<&String> =
            fork.keys().chain(ours.keys()).filter(|p| fork.get(*p) != ours.get(*p)).collect();

        let mut out = onto.clone();
        let mut conflicts = Vec::new();
        // 冲突时另存的对方版本。
        let mut saved: Vec<(String, Entry)> = Vec::new();
        let is_dir_leaf = |e: &Entry| matches!(e, Entry::Dir { .. });
        // 先删后加：本方把目录换成文件（或反过来）时，删掉的那些路径不和加的冲突。
        // 对方（`seen` 之后）也改了这个路径，且结果和本方不同。
        let theirs_differ = |p: &str| seen.get(p) != onto.get(p) && onto.get(p) != ours.get(p);
        for p in changed.iter().filter(|p| !ours.contains_key(**p)) {
            if theirs_differ(p) {
                if superseded_by(&superseded, &ours, p) {
                    continue;
                }
                conflicts.push((*p).clone());
                saved.push((format!("{p}.conflict-{label}"), onto[*p].clone()));
            }
            out.remove(*p);
        }
        for p in changed.iter().filter(|p| ours.contains_key(**p)) {
            let mine = &ours[*p];
            let theirs = onto.get(*p);
            if theirs_differ(p) {
                if superseded_by(&superseded, &ours, p) {
                    continue;
                }
                conflicts.push((*p).clone());
                if let Some(e) = theirs {
                    saved.push((format!("{p}.conflict-{label}"), e.clone()));
                }
            }
            // 路径上的上级如果是空目录，放进东西后就不再是叶子；是文件时那是对方新建的，另存。
            let parts: Vec<&str> = p.split('/').collect();
            for i in 1..parts.len() {
                let up = parts[..i].join("/");
                if let Some(e) = out.get(&up).cloned() {
                    out.remove(&up);
                    if !is_dir_leaf(&e) {
                        conflicts.push(up.clone());
                        saved.push((format!("{up}.conflict-{label}"), e));
                    }
                }
            }
            // 本方放的是文件、符号链接或空目录，而对方在它下面还有东西。
            let prefix = format!("{p}/");
            let below: Vec<String> = out.range(prefix.clone()..).take_while(|(k, _)| k.starts_with(&prefix)).map(|(k, _)| k.clone()).collect();
            if is_dir_leaf(mine) && !below.is_empty() {
                // 空目录：对方在里面放了东西，目录本来就在。
                continue;
            }
            for k in below {
                let e = out.remove(&k).expect("刚列出的路径");
                conflicts.push(k.clone());
                // 放到 `<路径>.conflict-<label>/` 下面：原来的上级现在是本方的文件。
                saved.push((format!("{p}.conflict-{label}/{}", &k[prefix.len()..]), e));
            }
            out.insert((*p).clone(), mine.clone());
        }
        conflicts.sort();
        conflicts.dedup();
        for (stem, e) in saved {
            let mut candidate = stem.clone();
            let mut suffix = 0u64;
            while occupied(&out, &candidate) {
                suffix += 1;
                candidate = format!("{stem}-{suffix}");
            }
            out.insert(candidate, e);
        }
        let mut root = empty(store);
        for (p, e) in out {
            let parts: Vec<String> = p.split('/').map(str::to_string).collect();
            root = set(store, root, &parts, e)?;
        }
        Ok((root, conflicts))
    }

    /// 这个路径已经有东西，或者它下面、上面（上级是文件或空目录）有东西。
    fn occupied(out: &BTreeMap<String, Entry>, path: &str) -> bool {
        let below = format!("{path}/");
        out.contains_key(path)
            || out.range(below.clone()..).next().is_some_and(|(k, _)| k.starts_with(&below))
            || path.match_indices('/').any(|(i, _)| out.contains_key(&path[..i]))
    }

    fn superseded_by(superseded: &Option<BTreeMap<String, Entry>>, ours: &BTreeMap<String, Entry>, p: &str) -> bool {
        superseded.as_ref().is_some_and(|s| s.get(p) == ours.get(p))
    }

    /// 文件、符号链接和空目录（空目录是一个没有项的 `Entry::Dir`）。合并用。
    fn collect_leaves(store: &impl Store, root: Hash, prefix: &str, out: &mut BTreeMap<String, Entry>) -> Result<(), DriveError> {
        let t = load(store, root)?;
        if t.entries.is_empty() && !prefix.is_empty() {
            out.insert(prefix.to_string(), Entry::Dir { tree: root });
            return Ok(());
        }
        for (name, e) in t.entries {
            let path = if prefix.is_empty() { name } else { format!("{prefix}/{name}") };
            match e {
                Entry::Dir { tree } => collect_leaves(store, tree, &path, out)?,
                e => {
                    out.insert(path, e);
                }
            }
        }
        Ok(())
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
    pub enum ChangeKind {
        Added,
        Modified,
        Deleted,
    }

    /// 文件或符号链接的一处改动（目录本身不单独列出）。
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct Change {
        pub kind: ChangeKind,
        pub path: String,
    }

    /// 从 `old` 到 `new` 的改动，按路径排序。
    pub fn diff(store: &(impl Store + ?Sized), old: Option<Hash>, new: Hash) -> Result<Vec<Change>, DriveError> {
        let mut out = Vec::new();
        diff_dir(store, old, Some(new), "", &mut out)?;
        out.sort_by(|a, b| a.path.cmp(&b.path));
        Ok(out)
    }

    fn diff_dir(store: &(impl Store + ?Sized), old: Option<Hash>, new: Option<Hash>, prefix: &str, out: &mut Vec<Change>) -> Result<(), DriveError> {
        if old == new {
            return Ok(());
        }
        let a = old.map(|h| load(store, h)).transpose()?.unwrap_or_default();
        let b = new.map(|h| load(store, h)).transpose()?.unwrap_or_default();
        let names: std::collections::BTreeSet<&String> = a.entries.keys().chain(b.entries.keys()).collect();
        for name in names {
            let path = if prefix.is_empty() { name.clone() } else { format!("{prefix}/{name}") };
            let (x, y) = (a.entries.get(name), b.entries.get(name));
            let dir = |e: Option<&Entry>| match e {
                Some(Entry::Dir { tree }) => Some(*tree),
                _ => None,
            };
            fn leaf(e: Option<&Entry>) -> Option<&Entry> {
                e.filter(|e| !matches!(e, Entry::Dir { .. }))
            }
            // 目录里的变化递归比较；文件和符号链接直接比较。
            diff_dir(store, dir(x), dir(y), &path, out)?;
            match (leaf(x), leaf(y)) {
                (None, Some(_)) => out.push(Change { kind: ChangeKind::Added, path }),
                (Some(_), None) => out.push(Change { kind: ChangeKind::Deleted, path }),
                (Some(p), Some(q)) if p != q => out.push(Change { kind: ChangeKind::Modified, path }),
                _ => {}
            }
        }
        Ok(())
    }
}
