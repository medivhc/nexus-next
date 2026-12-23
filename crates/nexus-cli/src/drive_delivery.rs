//! Deliver an immutable Drive snapshot into a dedicated Linux directory, without changing Drive state.

use super::{ask, Failure};
use crate::{Ctl, EXIT_INTERNAL, EXIT_INVALID_INPUT};
use nexus_drive_core::{
    chunk,
    delivery::{plan_directory, Source, SourceKind},
    path::{valid_part, DrivePath},
    FileManifest, Hash,
};
use nexus_wire::{CtlRequest, CtlResponse, DriveRequest, DriveResponse};
use serde::Deserialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{self, Read},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Component, Path, PathBuf},
    sync::Arc,
    time::Duration,
};

const MAX_FILE: u64 = 128 * 1024 * 1024;

// Allow 30s for connection/setup, plus one second for every partial 64 KiB.
// At the 128 MiB maximum this is bounded at 34m38s per source.
fn source_deadline(size: u64) -> Duration {
    Duration::from_secs(30 + size.min(MAX_FILE).div_ceil(64 * 1024))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AttemptFailure {
    Timeout,
    Transport,
    Integrity,
}

impl AttemptFailure {
    fn label(self) -> &'static str {
        match self {
            Self::Timeout => "timeout",
            Self::Transport => "transport",
            Self::Integrity => "integrity",
        }
    }
}

// A Workspace Cat may fetch all missing CAS chunks before sending its first
// response. Do not use a 30s idle timeout while that fetch is in progress.
async fn checked_attempt(
    file: &File,
    deadline: Duration,
    attempt: impl std::future::Future<Output = Result<Vec<u8>, AttemptFailure>>,
) -> Result<Vec<u8>, AttemptFailure> {
    match tokio::time::timeout(deadline, attempt).await {
        Err(_) => Err(AttemptFailure::Timeout),
        Ok(Err(failure)) => Err(failure),
        Ok(Ok(bytes)) if matches(&bytes, file) => Ok(bytes),
        Ok(Ok(_)) => Err(AttemptFailure::Integrity),
    }
}

#[derive(Clone)]
struct File {
    content: Hash,
    size: u64,
    exec: bool,
}

#[derive(Default)]
struct Snapshot {
    dirs: BTreeSet<String>,
    files: BTreeMap<String, File>,
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum Kind {
    Http,
    Workspace,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Alternate {
    kind: Kind,
    locator: String,
    content: String,
}

#[derive(serde::Serialize)]
pub(super) struct Report {
    snapshot: String,
    transferred: Vec<String>,
    reused: Vec<String>,
    transferred_bytes: u64,
}

impl Report {
    pub(super) fn summary(&self) -> String {
        format!("已交付 {}：传输 {} 个文件（{} 字节），复用 {} 个文件\n",
            self.snapshot, self.transferred.len(), self.transferred_bytes, self.reused.len())
    }
}

fn invalid(message: impl Into<String>) -> Failure {
    Failure::Other(EXIT_INVALID_INPUT, "invalid_input", message.into())
}

fn local(error: io::Error) -> Failure {
    Failure::Other(EXIT_INTERNAL, "delivery_io", error.to_string())
}

fn pinned(commit: &str) -> Result<(), Failure> {
    commit.parse::<Hash>().map(|_| ()).map_err(|_| invalid("快照须使用完整的 64 位十六进制提交号"))
}

async fn entries<C: Ctl>(ctl: &C, path: String, commit: &str) -> Result<Vec<nexus_wire::DriveEntryInfo>, Failure> {
    match ask(ctl, DriveRequest::Ls { path, at: Some(commit.to_owned()) }).await? {
        DriveResponse::Entries { entries, .. } => Ok(entries),
        _ => Err(invalid("无法读取工作区快照目录")),
    }
}

async fn snapshot<C: Ctl>(ctl: &C, base: &DrivePath, commit: &str) -> Result<Snapshot, Failure> {
    pinned(commit)?;
    let mut base_parent = base.clone();
    if let Some(name) = base_parent.parts.pop() {
        if !entries(ctl, base_parent.to_string(), commit)
            .await?
            .iter()
            .any(|e| e.name == name && e.kind == "dir")
        {
            return Err(invalid("交付的工作区路径必须是目录"));
        }
    }
    let mut out = Snapshot::default();
    let mut pending = vec![String::new()];
    while let Some(prefix) = pending.pop() {
        for e in entries(ctl, remote_path(base, &prefix), commit).await? {
            if !valid_part(&e.name) {
                return Err(invalid("工作区快照包含不安全的路径"));
            }
            let rel = if prefix.is_empty() { e.name } else { format!("{prefix}/{}", e.name) };
            if out.dirs.contains(&rel) || out.files.contains_key(&rel) {
                return Err(invalid(format!("快照有重复的路径：{rel}")));
            }
            match e.kind.as_str() {
                "dir" => {
                    out.dirs.insert(rel.clone());
                    pending.push(rel);
                }
                "file" => {
                    let content = Hash(e.content.ok_or_else(|| invalid("文件缺少内容标识"))?);
                    out.files.insert(rel, File { content, size: e.size, exec: e.exec });
                }
                _ => return Err(invalid(format!("交付暂不支持符号链接或特殊文件：{rel}"))),
            }
        }
    }
    Ok(out)
}

fn remote_path(base: &DrivePath, rel: &str) -> String {
    let dir = base.to_string();
    if rel.is_empty() || dir.ends_with('/') { format!("{dir}{rel}") } else { format!("{dir}/{rel}") }
}

fn identity(bytes: &[u8]) -> Hash {
    Hash::of(&FileManifest::from_chunks(&chunk::chunk_all(bytes)).encode())
}

fn matches(bytes: &[u8], file: &File) -> bool {
    bytes.len() as u64 == file.size && identity(bytes) == file.content
}

fn read_local(path: &Path, file: &File) -> Result<Vec<u8>, Failure> {
    let handle = fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(path).map_err(local)?;
    let meta = handle.metadata().map_err(local)?;
    if !meta.is_file() || meta.len() != file.size || (meta.permissions().mode() & 0o111 != 0) != file.exec {
        return Err(invalid(format!("目标目录包含本地改动：{}", path.display())));
    }
    let mut bytes = Vec::new();
    handle.take(file.size + 1).read_to_end(&mut bytes).map_err(local)?;
    if !matches(&bytes, file) {
        return Err(invalid(format!("目标目录包含本地改动：{}", path.display())));
    }
    Ok(bytes)
}

fn mount_id(path: &Path) -> Result<u64, Failure> {
    use rustix::fs::{statx, AtFlags, StatxFlags, CWD};
    let stat = statx(CWD, path, AtFlags::NO_AUTOMOUNT | AtFlags::SYMLINK_NOFOLLOW, StatxFlags::MNT_ID)
        .map_err(|e| local(e.into()))?;
    if stat.stx_mask & StatxFlags::MNT_ID.bits() == 0 {
        return Err(invalid("系统无法验证目标目录内是否有挂载点"));
    }
    Ok(stat.stx_mnt_id)
}

fn validate_old(dest: &Path, old: &Snapshot) -> Result<BTreeMap<String, Hash>, Failure> {
    let parent = dest.parent().expect("目标有上级目录");
    let mount = mount_id(parent)?;
    if mount_id(dest)? != mount {
        return Err(invalid("交付目标不能是挂载点"));
    }
    let mut present = BTreeMap::new();
    let mut visited_dirs = 0;
    let mut pending = vec![String::new()];
    while let Some(prefix) = pending.pop() {
        for item in fs::read_dir(dest.join(&prefix)).map_err(local)? {
            let item = item.map_err(local)?;
            let name = item.file_name().into_string().map_err(|_| invalid("目标目录包含非 UTF-8 文件名"))?;
            let rel = if prefix.is_empty() { name } else { format!("{prefix}/{name}") };
            let kind = item.file_type().map_err(local)?;
            if mount_id(&item.path())? != mount {
                return Err(invalid(format!("目标目录包含挂载点：{rel}")));
            }
            if kind.is_dir() && old.dirs.contains(&rel) {
                visited_dirs += 1;
                pending.push(rel);
            } else if let Some(file) = old.files.get(&rel).filter(|_| kind.is_file()) {
                read_local(&item.path(), file)?;
                present.insert(rel, file.content);
            } else {
                return Err(invalid(format!("目标目录有不同于基线的条目：{rel}")));
            }
        }
    }
    if visited_dirs != old.dirs.len() || present.len() != old.files.len() {
        return Err(invalid("目标目录缺少基线快照里的文件或目录"));
    }
    Ok(present)
}

fn destination(path: &Path) -> Result<PathBuf, Failure> {
    let name = path.file_name().ok_or_else(|| invalid("请指定一个专用的交付目录"))?;
    if path.components().any(|part| matches!(part, Component::ParentDir)) {
        return Err(invalid("目标路径不能包含 .."));
    }
    let path = std::env::current_dir().map_err(local)?.join(path);
    let mut partial = PathBuf::new();
    for part in path.parent().expect("绝对路径且有目录名").components() {
        partial.push(part);
        if !fs::symlink_metadata(&partial).map_err(local)?.is_dir() {
            return Err(invalid("目标的上级目录必须存在且不能是符号链接"));
        }
    }
    Ok(partial.join(name))
}

fn dir_identity(dest: &Path) -> Result<Option<(u64, u64)>, Failure> {
    match fs::symlink_metadata(dest) {
        Ok(m) if m.is_dir() => Ok(Some((m.dev(), m.ino()))),
        Ok(_) => Err(invalid("交付目标不能是文件或符号链接")),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(local(e)),
    }
}

async fn workspace<C: Ctl>(ctl: &C, locator: &str, size: u64) -> Result<Vec<u8>, AttemptFailure> {
    let (path, at) = locator.rsplit_once('@').ok_or(AttemptFailure::Transport)?;
    let _: DrivePath = path.parse().map_err(|_| AttemptFailure::Transport)?;
    at.parse::<Hash>().map_err(|_| AttemptFailure::Transport)?;
    let mut s = ctl.open(CtlRequest::Drive(DriveRequest::Cat {
        path: path.to_owned(),
        at: Some(at.to_owned()),
        offset: 0,
        length: Some(size + 1),
    })).await.map_err(|_| AttemptFailure::Transport)?;
    match s.rx.recv().await {
        Some(CtlResponse::Ok) => {}
        Some(CtlResponse::Error(_)) => return Err(AttemptFailure::Transport),
        _ => return Err(AttemptFailure::Transport),
    }
    let mut bytes = Vec::new();
    loop {
        match s.rx.recv().await {
            Some(CtlResponse::PipeData(b)) if bytes.len() as u64 + b.len() as u64 <= size => bytes.extend(b),
            Some(CtlResponse::PipeEnd) => return Ok(bytes),
            Some(CtlResponse::PipeData(_)) => return Err(AttemptFailure::Integrity),
            Some(CtlResponse::Error(_)) => return Err(AttemptFailure::Transport),
            _ => return Err(AttemptFailure::Transport),
        }
    }
}

async fn http(locator: &str, size: u64) -> Result<Vec<u8>, String> {
    use http_body_util::Full;
    use hyper::{body::Bytes, header, Request};
    use crate::proxy_engine::{exchange_http1, webpki_tls_config};
    let url = url::Url::parse(locator).map_err(|e| e.to_string())?;
    let scheme = url.scheme();
    if !matches!(scheme, "https" | "http") || !url.username().is_empty() || url.password().is_some() || url.fragment().is_some() {
        return Err("HTTP 来源须是无凭据及片段的 HTTP(S) URL".into());
    }
    let host = url.host_str().ok_or("HTTP 来源没有主机")?;
    let port = url.port_or_known_default().ok_or("HTTP 来源没有端口")?;
    let mut target = url.path().to_owned();
    if let Some(q) = url.query() {
        target.push('?');
        target.push_str(q);
    }
    let authority = match url.port() {
        Some(p) => format!("{host}:{p}"),
        None => host.to_owned(),
    };
    let request = Request::get(target).header(header::HOST, authority).body(Full::new(Bytes::new())).map_err(|e| e.to_string())?;
    let host = host.trim_matches(['[', ']']);
    let stream = tokio::net::TcpStream::connect((host, port)).await.map_err(|e| e.to_string())?;
    let (status, _, bytes) = if scheme == "https" {
        let name = rustls_pki_types::ServerName::try_from(host.to_owned()).map_err(|e| e.to_string())?;
        let tls = tokio_rustls::TlsConnector::from(Arc::new(webpki_tls_config()?))
            .connect(name, stream).await.map_err(|e| e.to_string())?;
        exchange_http1(tls, request, size as usize).await?
    } else {
        exchange_http1(stream, request, size as usize).await?
    };
    if status == 200 { Ok(bytes) } else { Err(format!("HTTP {status}")) }
}

pub(super) async fn deliver<C: Ctl>(
    ctl: &C, path: &str, dest: &Path, at: &str, from: Option<&str>, sources: Option<&Path>,
) -> Result<Report, Failure> {
    let base: DrivePath = path.parse().map_err(invalid)?;
    let dest = destination(dest)?;
    let original = dir_identity(&dest)?;
    let mut alternates: BTreeMap<String, Vec<Alternate>> = match sources {
        Some(path) => serde_json::from_reader(fs::File::open(path).map_err(local)?)
            .map_err(|e| invalid(format!("来源清单无效：{e}")))?,
        None => BTreeMap::new(),
    };
    let desired = snapshot(ctl, &base, at).await?;
    let baseline = match from {
        Some(commit) if original.is_some() => snapshot(ctl, &base, commit).await?,
        Some(_) => return Err(invalid("--from 需要已有的交付目录")),
        None => Snapshot::default(),
    };
    if desired.files.values().chain(baseline.files.values()).any(|f| f.size > MAX_FILE) {
        return Err(invalid("本版交付的单文件上限为 128 MiB"));
    }
    let present = if original.is_some() { validate_old(&dest, &baseline)? } else { BTreeMap::new() };
    let mut source_map = BTreeMap::new();
    for (rel, file) in &desired.files {
        let mut list = Vec::new();
        for src in alternates.remove(rel).unwrap_or_default() {
            list.push(Source {
                kind: match src.kind { Kind::Http => SourceKind::Http, Kind::Workspace => SourceKind::Workspace },
                locator: src.locator,
                content: src.content.parse().map_err(|_| invalid(format!("来源内容标识无效：{rel}")))?,
            });
        }
        list.push(Source {
            kind: SourceKind::Workspace,
            locator: format!("{}@{at}", remote_path(&base, rel)),
            content: file.content,
        });
        source_map.insert(rel.clone(), list);
    }
    if let Some(path) = alternates.keys().next() {
        return Err(invalid(format!("来源清单路径不在目标快照里：{path}")));
    }
    let plan = plan_directory(desired.files.iter().map(|(p, f)| (p.clone(), f.content)), &present, source_map);
    let parent = dest.parent().expect("目标有上级目录");
    let stage = tempfile::Builder::new().prefix(".nexus-deliver-").tempdir_in(parent).map_err(local)?;
    let target = stage.path().join("tree");
    fs::DirBuilder::new().mode(0o700).create(&target).map_err(local)?;
    for rel in &desired.dirs {
        fs::create_dir(target.join(rel)).map_err(local)?;
    }
    let write_file = |rel: &str, bytes: &[u8]| -> Result<(), Failure> {
        use std::io::Write;
        let permissions = if desired.files[rel].exec { 0o755 } else { 0o644 };
        let mut f = fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(target.join(rel)).map_err(local)?;
        f.write_all(bytes).map_err(local)?;
        f.set_permissions(fs::Permissions::from_mode(permissions)).map_err(local)
    };
    for rel in &plan.already_present {
        let bytes = read_local(&dest.join(rel), &baseline.files[rel])?;
        write_file(rel, &bytes)?;
    }
    let mut transferred_bytes = 0;
    let mut transferred = Vec::new();
    for file_plan in plan.files {
        let file = &desired.files[&file_plan.path];
        let mut accepted = None;
        let mut failures = Vec::new();
        for (index, source) in file_plan.sources.into_iter().enumerate() {
            let kind = match &source.kind { SourceKind::Http => "HTTP", SourceKind::Workspace => "Workspace" };
            let attempt = async {
                match source.kind {
                    SourceKind::Http => http(&source.locator, file.size).await.map_err(|_| AttemptFailure::Transport),
                    SourceKind::Workspace => workspace(ctl, &source.locator, file.size).await,
                }
            };
            match checked_attempt(file, source_deadline(file.size), attempt).await {
                Ok(bytes) => {
                    accepted = Some(bytes);
                    break;
                }
                Err(failure) => {
                    // Never expose the locator or underlying error, which may contain
                    // a signed URL or private query parameters.
                    failures.push(format!("#{} {kind}: {}", index + 1, failure.label()));
                }
            }
        }
        let bytes = accepted.ok_or_else(|| invalid(format!(
            "无法从任何来源取得经过验证的文件：{}（{}）",
            file_plan.path, failures.join(", ")
        )))?;
        write_file(&file_plan.path, &bytes)?;
        transferred_bytes += file.size;
        transferred.push(file_plan.path);
    }

    // The destination and its parent are dedicated to this command; do not run concurrent writers.
    // Revalidate after all downloads and atomically install the complete tree.
    if original != dir_identity(&dest)? {
        return Err(invalid("交付期间目标目录被替换"));
    }
    if original.is_some() {
        validate_old(&dest, &baseline)?;
    }
    use rustix::fs::{renameat_with, RenameFlags, CWD};
    let flags = if original.is_some() { RenameFlags::EXCHANGE } else { RenameFlags::NOREPLACE };
    renameat_with(CWD, &target, CWD, &dest, flags).map_err(|e| local(e.into()))?;
    Ok(Report { snapshot: at.to_owned(), transferred, reused: plan.already_present, transferred_bytes })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn source_budget_scales_but_is_bounded() {
        assert_eq!(source_deadline(0).as_secs(), 30);
        assert_eq!(source_deadline(1).as_secs(), 31);
        assert_eq!(source_deadline(8 * 1024 * 1024).as_secs(), 158);
        assert_eq!(source_deadline(MAX_FILE).as_secs(), 2078);
        assert_eq!(source_deadline(u64::MAX), source_deadline(MAX_FILE));
    }

    #[tokio::test]
    async fn checked_attempt_classifies_timeout_transport_and_integrity() {
        let bytes = b"expected";
        let file = File { size: bytes.len() as u64, content: identity(bytes), exec: false };
        let budget = Duration::from_millis(5);
        assert_eq!(checked_attempt(&file, budget, std::future::pending()).await,
            Err(AttemptFailure::Timeout));
        assert_eq!(checked_attempt(&file, budget, async { Err(AttemptFailure::Transport) }).await,
            Err(AttemptFailure::Transport));
        assert_eq!(checked_attempt(&file, budget, async { Ok(b"mismatch".to_vec()) }).await,
            Err(AttemptFailure::Integrity));
        assert_eq!(checked_attempt(&file, budget, async { Ok(bytes.to_vec()) }).await,
            Ok(bytes.to_vec()));
    }
}
