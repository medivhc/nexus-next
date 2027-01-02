//! Deliver an immutable Drive snapshot without changing Drive state.

use super::{ask, Failure};
use crate::{Ctl, EXIT_INTERNAL, EXIT_INVALID_INPUT};
use nexus_drive_core::{
    chunk,
    path::{valid_part, DrivePath},
    FileManifest, Hash,
};
use nexus_wire::{CtlRequest, CtlResponse, DriveRequest, DriveResponse};
#[cfg(target_os = "linux")]
use nexus_drive_core::delivery::{plan_directory, FilePlan, Source, SourceKind};
#[cfg(target_os = "linux")]
use serde::Deserialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{self, Read},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
    path::Path,
    time::{Duration, Instant},
};

#[cfg(target_os = "linux")]
use std::{os::unix::fs::MetadataExt, path::{Component, PathBuf}, sync::Arc};

const MAX_FILE: u64 = 128 * 1024 * 1024;
// Racing keeps two complete bodies in flight; leave larger files sequential.
#[cfg(target_os = "linux")]
const MAX_RACE_FILE: u64 = 16 * 1024 * 1024;
// A second HTTP source is a hedge for a stalled first source, not a duplicate
// stream while the first body is making progress. Bound both startup and idle.
#[cfg(target_os = "linux")]
const HTTP_HEDGE_IDLE: Duration = Duration::from_secs(3);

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
    Rejected,
}

impl AttemptFailure {
    fn label(self) -> &'static str {
        match self {
            Self::Timeout => "timeout",
            Self::Transport => "transport",
            Self::Integrity => "integrity",
            Self::Rejected => "rejected",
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

// Retry transient source failures while the current private job is alive.
// Integrity failures are terminal; do not hide corruption behind retries.
// All attempts share one size-derived budget (the JNI caller may have a
// shorter whole-job deadline). The file is still published only after full
// verification and the complete directory rename.
async fn retry_private_file<F, Fut>(
    file: &File, budget: Duration, delays: &[Duration], mut fetch: F,
) -> Result<Vec<u8>, AttemptFailure>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<Vec<u8>, AttemptFailure>>,
{
    let deadline = tokio::time::Instant::now() + budget;
    let mut delays = delays.iter();
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return Err(AttemptFailure::Timeout);
        }
        match checked_attempt(file, remaining, fetch()).await {
            Err(AttemptFailure::Transport) => {
                let Some(delay) = delays.next() else { return Err(AttemptFailure::Transport) };
                if *delay >= deadline.saturating_duration_since(tokio::time::Instant::now()) {
                    return Err(AttemptFailure::Timeout);
                }
                tokio::time::sleep(*delay).await;
            }
            result => return result,
        }
    }
}

#[derive(Clone)]
struct File {
    content: Hash,
    size: u64,
    #[cfg_attr(target_os = "android", allow(dead_code))]
    exec: bool,
}

#[derive(Default)]
struct Snapshot {
    dirs: BTreeSet<String>,
    files: BTreeMap<String, File>,
}

#[cfg(target_os = "linux")]
#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum Kind {
    Http,
    Workspace,
}

#[cfg(target_os = "linux")]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Alternate {
    kind: Kind,
    locator: String,
    content: String,
}

#[cfg(target_os = "linux")]
#[derive(serde::Serialize)]
pub(super) struct Report {
    snapshot: String,
    transferred: Vec<String>,
    reused: Vec<String>,
    transferred_bytes: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    bound_egress_receipts: Option<Vec<BoundReceipt>>,
}
#[cfg(target_os = "linux")]
#[derive(serde::Serialize)]
struct BoundReceipt {
    path: String,
    route_id: String,
    interface: String,
    local: std::net::SocketAddr,
    peer: std::net::SocketAddr,
    verified_bytes: u64,
    elapsed_ms: u64,
}
#[cfg(target_os = "linux")]
struct VerifiedFile {
    bytes: Vec<u8>,
    receipt: Option<BoundReceipt>,
}
#[cfg(target_os = "linux")]
impl VerifiedFile {
    fn plain(bytes: Vec<u8>) -> Self { Self { bytes, receipt: None } }
}

#[cfg(target_os = "linux")]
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
            #[cfg(target_os = "android")]
            if out.files.len().saturating_add(out.dirs.len()) >= 10000 {
                return Err(invalid("本版任务上限为 10000 条目"));
            }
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

#[cfg(target_os = "linux")]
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

#[cfg(target_os = "linux")]
fn mount_id(path: &Path) -> Result<u64, Failure> {
    use rustix::fs::{statx, AtFlags, StatxFlags, CWD};
    let stat = statx(CWD, path, AtFlags::NO_AUTOMOUNT | AtFlags::SYMLINK_NOFOLLOW, StatxFlags::MNT_ID)
        .map_err(|e| local(e.into()))?;
    if stat.stx_mask & StatxFlags::MNT_ID.bits() == 0 {
        return Err(invalid("系统无法验证目标目录内是否有挂载点"));
    }
    Ok(stat.stx_mnt_id)
}

#[cfg(target_os = "linux")]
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

#[cfg(target_os = "linux")]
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

#[cfg(target_os = "linux")]
fn dir_identity(dest: &Path) -> Result<Option<(u64, u64)>, Failure> {
    match fs::symlink_metadata(dest) {
        Ok(m) if m.is_dir() => Ok(Some((m.dev(), m.ino()))),
        Ok(_) => Err(invalid("交付目标不能是文件或符号链接")),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(local(e)),
    }
}

fn workspace_error(error: nexus_wire::WireError) -> AttemptFailure {
    match error.code {
        nexus_wire::ErrorCode::Unreachable | nexus_wire::ErrorCode::ConnectTimeout => AttemptFailure::Transport,
        _ => AttemptFailure::Rejected,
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
    })).await.map_err(|error| if error.kind() == io::ErrorKind::PermissionDenied {
        AttemptFailure::Rejected
    } else {
        AttemptFailure::Transport
    })?;
    match s.rx.recv().await {
        Some(CtlResponse::Ok) => {}
        Some(CtlResponse::Error(error)) => return Err(workspace_error(error)),
        _ => return Err(AttemptFailure::Transport),
    }
    let mut bytes = Vec::new();
    loop {
        match s.rx.recv().await {
            Some(CtlResponse::PipeData(b)) if bytes.len() as u64 + b.len() as u64 <= size => bytes.extend(b),
            Some(CtlResponse::PipeEnd) => return Ok(bytes),
            Some(CtlResponse::PipeData(_)) => return Err(AttemptFailure::Integrity),
            Some(CtlResponse::Error(error)) => return Err(workspace_error(error)),
            _ => return Err(AttemptFailure::Transport),
        }
    }
}

// Only the delivery HTTP client uses this cancellation guard. A losing race
// must also shut down the Hyper connection driver (not just drop its body).
#[cfg(target_os = "linux")]
struct AbortDriver(tokio::task::AbortHandle);
#[cfg(target_os = "linux")]
impl Drop for AbortDriver {
    fn drop(&mut self) {
        self.0.abort();
    }
}

#[cfg(target_os = "linux")]
async fn delivery_http1<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static>(
    stream: S,
    request: hyper::Request<http_body_util::Full<hyper::body::Bytes>>,
    max: usize,
    progress: Option<&tokio::sync::watch::Sender<usize>>,
) -> Result<Vec<u8>, String> {
    use http_body_util::{BodyExt, Limited};
    use hyper_util::rt::TokioIo;
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await.map_err(|e| e.to_string())?;
    let driver = tokio::spawn(conn);
    let _abort = AbortDriver(driver.abort_handle());
    let resp = sender.send_request(request).await.map_err(|e| e.to_string())?;
    let status = resp.status().as_u16();
    if progress.is_none() {
        // Preserve the default sequential and alternate HTTP collector.
        let collected = Limited::new(resp.into_body(), max).collect().await.map_err(|e| e.to_string())?;
        return if status == 200 { Ok(collected.to_bytes().to_vec()) } else { Err(format!("HTTP {status}")) };
    }
    if status != 200 { return Err(format!("HTTP {status}")); }
    // Limited still rejects overlong bodies. Only nonempty actual DATA frames
    // count as progress (headers, trailers and empty frames do not reset idle).
    let mut body = Limited::new(resp.into_body(), max);
    let mut bytes = Vec::new();
    while let Some(frame) = body.frame().await {
        if let Ok(data) = frame.map_err(|e| e.to_string())?.into_data() {
            if !data.is_empty() {
                bytes.extend_from_slice(&data);
                if let Some(progress) = progress {
                    progress.send_replace(bytes.len());
                }
            }
        }
    }
    Ok(bytes)
}

#[cfg(target_os = "linux")]
async fn http(locator: &str, size: u64, progress: Option<&tokio::sync::watch::Sender<usize>>) -> Result<Vec<u8>, String> {
    http_with_connector(locator, size, progress, |host, port| async move {
        tokio::net::TcpStream::connect((host.as_str(), port)).await.map_err(|e| e.to_string())
    }).await
}

// Keep request construction, TLS name and body handling identical. The
// injectable connector is private; owner policy is validated before it is used.
#[cfg(target_os = "linux")]
async fn http_with_connector<F, Fut>(
    locator: &str, size: u64, progress: Option<&tokio::sync::watch::Sender<usize>>, connect: F,
) -> Result<Vec<u8>, String>
where
    F: FnOnce(String, u16) -> Fut,
    Fut: std::future::Future<Output = Result<tokio::net::TcpStream, String>>,
{
    use http_body_util::Full;
    use hyper::{body::Bytes, header, Request};
    use crate::proxy_engine::webpki_tls_config;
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
    let stream = connect(host.to_owned(), port).await?;
    if scheme == "https" {
        let name = rustls_pki_types::ServerName::try_from(host.to_owned()).map_err(|e| e.to_string())?;
        let tls = tokio_rustls::TlsConnector::from(Arc::new(webpki_tls_config()?))
            .connect(name, stream).await.map_err(|e| e.to_string())?;
        delivery_http1(tls, request, size as usize, progress).await
    } else {
        delivery_http1(stream, request, size as usize, progress).await
    }
}

// An exact duplicate of the same kind and locator must not be attempted twice.
// Keep the original order and avoid logging locators (they may be signed URLs).
#[cfg(target_os = "linux")]
fn unique_sources(sources: Vec<Source>) -> Vec<Source> {
    let mut seen = BTreeSet::new();
    sources.into_iter().filter(|source| {
        let kind = if source.kind == SourceKind::Http { 0u8 } else { 1u8 };
        seen.insert((kind, source.locator.clone()))
    }).collect()
}

#[cfg(target_os = "linux")]
fn can_race(race: bool, size: u64, first: &Source, second: &Source) -> bool {
    race && size <= MAX_RACE_FILE && first.kind == SourceKind::Http && second.kind == SourceKind::Http
}

#[cfg(target_os = "linux")]
async fn race_two<T>(
    first: impl std::future::Future<Output = Result<T, AttemptFailure>>,
    second: impl std::future::Future<Output = Result<T, AttemptFailure>>,
) -> Result<T, (AttemptFailure, AttemptFailure)> {
    tokio::pin!(first, second);
    tokio::select! {
        a = &mut first => match a {
            Ok(bytes) => Ok(bytes),
            Err(a) => second.await.map_err(|b| (a, b)),
        },
        b = &mut second => match b {
            Ok(bytes) => Ok(bytes),
            Err(b) => first.await.map_err(|a| (a, b)),
        },
    }
}

#[cfg(target_os = "linux")]
async fn hedge_two<T>(
    first: impl std::future::Future<Output = Result<T, AttemptFailure>>,
    second: impl std::future::Future<Output = Result<T, AttemptFailure>>,
    mut progress: tokio::sync::watch::Receiver<usize>,
    idle: Duration,
) -> Result<T, (AttemptFailure, AttemptFailure)> {
    tokio::pin!(first, second);
    let timer = tokio::time::sleep(idle);
    tokio::pin!(timer);
    loop {
        // At an exact deadline boundary prefer a verified completion or a
        // just-arrived data frame over starting another full transfer.
        tokio::select! {
            biased;
            a = &mut first => return match a {
                Ok(bytes) => Ok(bytes),
                Err(a) => second.await.map_err(|b| (a, b)),
            },
            change = progress.changed() => {
                if change.is_err() { break; }
                timer.as_mut().reset(tokio::time::Instant::now() + idle);
            },
            _ = &mut timer => break,
        }
    }
    // At most one alternate starts. Both individual source deadlines and
    // verification remain intact; the verified winner cancels the loser.
    race_two(first, second).await
}

// Staged Linux egress primitives. Only the owner entry or private fixture can construct the policy; source manifests are NOT grants.
#[cfg(target_os = "linux")]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BoundPolicySpec {
    version: u8,
    workspace: String,
    snapshot: String,
    routes: Vec<BoundRouteSpec>,
}

#[cfg(target_os = "linux")]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BoundRouteSpec {
    id: String,
    file: String,
    content: String,
    url: String,
    interface: String,
    endpoint: std::net::SocketAddr,
}

#[cfg(target_os = "linux")]
struct BoundPolicy {
    routes: Vec<BoundRouteSpec>,
}

#[cfg(target_os = "linux")]
fn bound_interface_name(iface: &str) -> bool {
    !iface.is_empty() && iface.len() < libc::IFNAMSIZ &&
        iface.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

#[cfg(target_os = "linux")]
fn bound_peer_allowed(endpoint: std::net::SocketAddr) -> bool {
    use std::net::{IpAddr, SocketAddr};
    if endpoint.port() == 0 {
        return false;
    }
    if let SocketAddr::V6(addr) = endpoint {
        if addr.scope_id() != 0 || addr.flowinfo() != 0 {
            return false;
        }
    }
    match endpoint.ip() {
        IpAddr::V4(ip) => {
            let first = ip.octets()[0];
            first != 0 && first < 224 && !ip.is_loopback() && !ip.is_link_local()
        }
        IpAddr::V6(ip) => !ip.is_unspecified() && !ip.is_loopback() &&
            !ip.is_multicast() && !ip.is_unicast_link_local() &&
            ip.to_ipv4().is_none(),
    }
}

// No DNS, credentials, redirects, signed URLs or alternate ports. A private
// LAN endpoint can be explicitly approved, but loopback/link-local and
// special peers cannot be used by the bound policy.
#[cfg(target_os = "linux")]
fn bound_url_matches(locator: &str, endpoint: std::net::SocketAddr) -> bool {
    use std::net::IpAddr;
    if locator.len() > 2048 || locator.contains('@') || locator.contains('\\') ||
        locator.contains(char::is_control) || !bound_peer_allowed(endpoint) {
        return false;
    }
    let Ok(url) = url::Url::parse(locator) else { return false; };
    let ip = match url.host() {
        Some(url::Host::Ipv4(ip)) => IpAddr::V4(ip),
        Some(url::Host::Ipv6(ip)) => IpAddr::V6(ip),
        _ => return false,
    };
    matches!(url.scheme(), "http" | "https") &&
        url.username().is_empty() && url.password().is_none() &&
        url.query().is_none() && url.fragment().is_none() &&
        url.as_str() == locator && ip == endpoint.ip() &&
        url.port_or_known_default() == Some(endpoint.port())
}

#[cfg(target_os = "linux")]
impl BoundPolicy {
    // Caller must already have obtained the explicit owner grant. This
    // validates app-local bytes against a frozen *eligible* directory plan,
    // after content filtering and verified local reuse. It grants nothing
    // by itself and does not perform network or filesystem operations.
    fn parse_for_plan(raw: &[u8], workspace: &str, at: &str, files: &[FilePlan])
        -> Result<Self, &'static str>
    {
        const DENIED: &str = "bound egress policy rejected";
        if raw.len() > 64 * 1024 { return Err(DENIED); }
        let spec: BoundPolicySpec = serde_json::from_slice(raw).map_err(|_| DENIED)?;
        let commit: Hash = at.parse().map_err(|_| DENIED)?;
        let base: DrivePath = workspace.parse().map_err(|_| DENIED)?;
        if spec.version != 1 || spec.workspace != workspace || base.to_string() != workspace ||
            spec.snapshot != at || commit.to_string() != at || spec.routes.len() > 256 {
            return Err(DENIED);
        }
        let mut expected = BTreeSet::new();
        for file in files {
            if !file.sources.iter().any(|source| source.kind == SourceKind::Http) {
                return Err(DENIED);
            }
            for source in &file.sources {
                if source.kind == SourceKind::Http {
                    if source.content != file.content || !expected.insert(
                        (file.path.clone(), source.locator.clone(), source.content)) {
                        return Err(DENIED);
                    }
                    if expected.len() > 256 { return Err(DENIED); }
                }
            }
        }
        let mut ids = BTreeSet::new();
        for route in &spec.routes {
            let content: Hash = route.content.parse().map_err(|_| DENIED)?;
            if route.id.is_empty() || route.id.len() > 64 ||
                !route.id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') ||
                !ids.insert(route.id.as_str()) || route.file.len() > 1024 ||
                route.file.split('/').any(|part| !valid_part(part)) ||
                !bound_interface_name(&route.interface) || !bound_url_matches(&route.url, route.endpoint) ||
                content.to_string() != route.content ||
                !expected.remove(&(route.file.clone(), route.url.clone(), content)) {
                return Err(DENIED);
            }
        }
        if !expected.is_empty() { return Err(DENIED); }
        Ok(Self { routes: spec.routes })
    }
}

#[cfg(target_os = "linux")]
struct BoundObservation {
    interface: String,
    local: std::net::SocketAddr,
    peer: std::net::SocketAddr,
}

// Shared connector core for the owner path and the existing namespace
// fixture. The caller provides an exact approved route; no ambient DNS,
// route modifications, arbitrary fallback, or independent egress claim.
#[cfg(target_os = "linux")]
async fn bound_http_connect(
    host: String, port: u16, iface: &str, endpoint: std::net::SocketAddr,
) -> Result<(tokio::net::TcpStream, BoundObservation), String> {
    if host.parse::<std::net::IpAddr>().ok() != Some(endpoint.ip()) ||
        port != endpoint.port() || !bound_peer_allowed(endpoint) {
        return Err("bound endpoint rejected".into());
    }
    if !bound_interface_name(iface) {
        return Err("invalid bound interface name".into());
    }
    let sock = if endpoint.is_ipv4() { tokio::net::TcpSocket::new_v4() }
               else { tokio::net::TcpSocket::new_v6() }.map_err(|e| e.to_string())?;
    // Read back the actual kernel binding before connect, then independently
    // record the connected socket addresses. This is not wire-path telemetry.
    sock.bind_device(Some(iface.as_bytes())).map_err(|e| format!("bind failed: {e}"))?;
    let actual = sock.device().map_err(|e| format!("bind readback failed: {e}"))?;
    if actual.as_deref() != Some(iface.as_bytes()) {
        return Err("bound interface readback differs".into());
    }
    let interface = String::from_utf8(actual.ok_or("missing bound interface")?)
        .map_err(|_| "invalid bound interface readback")?;
    let stream = sock.connect(endpoint).await.map_err(|e| e.to_string())?;
    let local = stream.local_addr().map_err(|e| e.to_string())?;
    let peer = stream.peer_addr().map_err(|e| e.to_string())?;
    if peer != endpoint || local.port() == 0 {
        return Err("bound socket address readback differs".into());
    }
    Ok((stream, BoundObservation { interface, local, peer }))
}

// Test-owned allowlist wrapper retains the previous fixture timeout and
// deny behavior. Production source selection is intentionally unchanged.
#[cfg(all(test, target_os = "linux"))]
async fn bound_http_test_connect(
    host: String, port: u16, iface: &str, endpoint: std::net::SocketAddr,
    allowed: &[(&str, std::net::SocketAddr)],
) -> Result<tokio::net::TcpStream, String> {
    if !allowed.contains(&(iface, endpoint)) ||
        host.parse::<std::net::IpAddr>().ok() != Some(endpoint.ip()) || port != endpoint.port() {
        return Err("test path not allowed".into());
    }
    let (stream, observed) = tokio::time::timeout(Duration::from_secs(4),
        bound_http_connect(host, port, iface, endpoint)).await
        .map_err(|e| e.to_string())??;
    // Use the observation in every existing real namespace fixture.
    if observed.interface != iface || observed.peer != endpoint || observed.local.port() == 0 {
        return Err("bound observation differs".into());
    }
    Ok(stream)
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn bound_policy_is_exact_and_does_not_expand_eligible_sources() {
    let wanted = identity(b"expected");
    let pin = Hash::of(b"commit").to_string();
    let a = "http://192.0.2.2:18881/content";
    let b = "http://198.51.100.2:18881/content";
    let files = vec![
        FilePlan { path: "a".into(), content: wanted,
            sources: vec![Source { kind: SourceKind::Http, locator: a.into(), content: wanted }] },
        FilePlan { path: "nested/b".into(), content: wanted,
            sources: vec![Source { kind: SourceKind::Http, locator: b.into(), content: wanted },
                Source { kind: SourceKind::Workspace, locator: "work:/nested/b".into(), content: wanted }] },
    ];
    let spec = serde_json::json!({"version":1,"workspace":"work:/","snapshot":pin,
        "routes":[
            {"id":"lan-a","file":"a","content":wanted.to_string(),
             "url":a,"interface":"nx-a","endpoint":"192.0.2.2:18881"},
            {"id":"lan-b","file":"nested/b","content":wanted.to_string(),
             "url":b,"interface":"nx-b","endpoint":"198.51.100.2:18881"}
        ]});
    let parse = |v: &serde_json::Value| BoundPolicy::parse_for_plan(
        &serde_json::to_vec(v).unwrap(), "work:/", &pin, &files);
    let policy = parse(&spec).ok().unwrap();
    assert_eq!(policy.routes.len(), 2);
    assert_eq!(policy.routes[1].interface, "nx-b");
    assert_eq!(policy.routes[0].endpoint, "192.0.2.2:18881".parse::<std::net::SocketAddr>().unwrap());
    for (field, value) in [
        ("id", serde_json::json!("lan-b")),
        ("file", serde_json::json!("../a")),
        ("content", serde_json::json!(Hash::of(b"wrong").to_string())),
        ("url", serde_json::json!("http://192.0.2.2:18881/content?token=x")),
        ("url", serde_json::json!("http://user@192.0.2.2:18881/content")),
        ("url", serde_json::json!("http://example.com:18881/content")),
        ("url", serde_json::json!("http://192.0.2.2:18881/content#fragment")),
        ("interface", serde_json::json!("nx/a")),
        ("interface", serde_json::json!("0123456789012345")),
        ("endpoint", serde_json::json!("192.0.2.2:18882")),
        ("endpoint", serde_json::json!("198.51.100.2:18881")),
        ("unexpected", serde_json::json!(true)),
    ] {
        let mut denied = spec.clone();
        denied["routes"][0][field] = value;
        assert!(parse(&denied).is_err(), "{field}");
    }
    for (field, value) in [
        ("version", serde_json::json!(2)),
        ("workspace", serde_json::json!("other:/")),
        ("snapshot", serde_json::json!(Hash::of(b"other").to_string())),
    ] {
        let mut denied = spec.clone();
        denied[field] = value;
        assert!(parse(&denied).is_err(), "{field}");
    }
    let mut missing = spec.clone();
    missing["routes"].as_array_mut().unwrap().pop();
    assert!(parse(&missing).is_err());
    let mut duplicate = spec.clone();
    duplicate["routes"].as_array_mut().unwrap().push(spec["routes"][0].clone());
    assert!(parse(&duplicate).is_err());
    assert!(BoundPolicy::parse_for_plan(&vec![b' '; 65537], "work:/", &pin, &files).is_err());
    for endpoint in ["127.0.0.1:80", "169.254.169.254:80", "0.0.0.0:80",
        "224.0.0.1:80", "255.255.255.255:80", "[::]:80", "[::1]:80",
        "[fe80::1]:80", "[ff02::1]:80", "[::ffff:192.0.2.2]:80", "192.0.2.2:0"] {
        assert!(!bound_peer_allowed(endpoint.parse().unwrap()), "{endpoint}");
    }
    assert!(bound_url_matches("https://192.0.2.2/content", "192.0.2.2:443".parse().unwrap()));
    assert!(bound_url_matches("http://[2001:db8::2]:18881/content", "[2001:db8::2]:18881".parse().unwrap()));
}

#[cfg(target_os = "linux")]
#[derive(Clone, Copy)]
enum BoundAuthority<'a> {
    Owner(&'a crate::source_authority::PinnedSourceAuthority),
    #[cfg(test)]
    Fixture,
}

#[cfg(target_os = "linux")]
enum DeliveryHttp<'a> {
    Default,
    BoundPolicyBytes(Vec<u8>, BoundAuthority<'a>),
    BoundPolicy(BoundPolicy, BoundAuthority<'a>),
}

#[cfg(target_os = "linux")]
impl DeliveryHttp<'_> {
    fn strict(&self) -> bool { !matches!(self, Self::Default) }

    async fn owner_current(&self) -> Result<(), AttemptFailure> {
        match self {
            Self::BoundPolicyBytes(_, BoundAuthority::Owner(ctx)) |
            Self::BoundPolicy(_, BoundAuthority::Owner(ctx)) => {
                ctx.owner_current().await.map_err(|_| AttemptFailure::Rejected)
            }
            _ => Ok(()),
        }
    }

    async fn get(&self, _path: &str, source: &Source, file: &File,
                 progress: Option<&tokio::sync::watch::Sender<usize>>) -> Result<VerifiedFile, AttemptFailure> {
        match self {
            Self::Default => http(&source.locator, file.size, progress).await.map(VerifiedFile::plain).map_err(|_| AttemptFailure::Transport),
            Self::BoundPolicyBytes(_, _) => Err(AttemptFailure::Rejected),
            Self::BoundPolicy(policy, _) => {
                self.owner_current().await?;
                let route = policy.routes.iter().find(|route| route.file == _path &&
                    route.url == source.locator && route.content == file.content.to_string())
                    .ok_or(AttemptFailure::Rejected)?;
                let started = std::time::Instant::now();
                let mut observed = None;
                let slot = &mut observed;
                let bytes = http_with_connector(&source.locator, file.size, progress, |host, port| async move {
                    let (stream, observation) = bound_http_connect(host, port, &route.interface, route.endpoint).await?;
                    *slot = Some(observation);
                    Ok(stream)
                }).await.map_err(|_| AttemptFailure::Transport)?;
                let observed = observed.ok_or(AttemptFailure::Rejected)?;
                Ok(VerifiedFile { bytes, receipt: Some(BoundReceipt {
                    path: _path.to_owned(), route_id: route.id.clone(),
                    interface: observed.interface, local: observed.local, peer: observed.peer,
                    verified_bytes: file.size,
                    elapsed_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                }) })
            }
        }
    }
}
#[cfg(target_os = "linux")]
async fn attempt_source<C: Ctl>(
    ctl: &C, path: &str, file: &File, source: &Source,
    progress: Option<&tokio::sync::watch::Sender<usize>>, http_mode: &DeliveryHttp<'_>,
) -> Result<VerifiedFile, AttemptFailure> {
    let attempt = async {
        match source.kind {
            SourceKind::Http => http_mode.get(path, source, file, progress).await,
            SourceKind::Workspace => {
                // Strict mode must not mask a failed bound HTTP path by falling
                // back to local CAS or an unbound network.
                if http_mode.strict() {
                    return Err(AttemptFailure::Rejected);
                }
                workspace(ctl, &source.locator, file.size).await.map(VerifiedFile::plain)
            }
        }
    };
    match tokio::time::timeout(source_deadline(file.size), attempt).await {
        Err(_) => Err(AttemptFailure::Timeout),
        Ok(Err(failure)) => Err(failure),
        Ok(Ok(result)) if matches(&result.bytes, file) => Ok(result),
        Ok(Ok(_)) => Err(AttemptFailure::Integrity),
    }
}

#[cfg(target_os = "linux")]
fn source_failure(index: usize, source: &Source, failure: AttemptFailure) -> String {
    let kind = if source.kind == SourceKind::Http { "HTTP" } else { "Workspace" };
    format!("#{} {kind}: {}", index + 1, failure.label())
}

// The opt-in bound covers the sum of declared HTTP response body sizes in a
// batch. It is not a process RSS bound, transport/wire quota, or path speed
// claim. Workspace Cat and the existing two-source hedge remain serial.
#[cfg(target_os = "linux")]
#[derive(Clone, Copy)]
struct ParallelLimits {
    jobs: usize,
    body_bytes: u64,
}

#[cfg(target_os = "linux")]
impl ParallelLimits {
    fn serial() -> Self { Self { jobs: 1, body_bytes: MAX_FILE } }

    fn configured(jobs: u8, budget_mib: Option<u16>, race: bool) -> Result<Self, Failure> {
        if !(1..=8).contains(&jobs) {
            return Err(invalid("--jobs 必须为 1 到 8"));
        }
        if jobs == 1 {
            if budget_mib.is_some() {
                return Err(invalid("--parallel-body-budget-mib 仅用于 --jobs 大于 1"));
            }
            return Ok(Self::serial());
        }
        if race {
            return Err(invalid("--jobs 大于 1 暂不支持与 --race 同时使用"));
        }
        let budget = budget_mib.ok_or_else(|| invalid("--jobs 大于 1 必须明确指定 --parallel-body-budget-mib"))?;
        if !(1..=128).contains(&budget) {
            return Err(invalid("--parallel-body-budget-mib 必须为 1 到 128"));
        }
        Ok(Self { jobs: usize::from(jobs), body_bytes: u64::from(budget) * 1024 * 1024 })
    }

    fn batch_len(self, files: &[FilePlan], desired: &Snapshot) -> usize {
        if self.jobs == 1 { return 0; }
        let mut count = 0;
        let mut reserved = 0u64;
        for p in files.iter().take(self.jobs) {
            // A Workspace-first file is a barrier; never reorder its sources
            // or overlap CAS prefetch with an HTTP batch.
            if !p.sources.first().is_some_and(|s| s.kind == SourceKind::Http) { break; }
            let size = desired.files[&p.path].size;
            let Some(next) = reserved.checked_add(size) else { break; };
            if next > self.body_bytes { break; }
            reserved = next;
            count += 1;
        }
        count
    }

    fn check_plan(self, files: &[FilePlan], desired: &Snapshot) -> Result<(), Failure> {
        if self.jobs > 1 && files.iter().any(|p| {
            p.sources.first().is_some_and(|s| s.kind == SourceKind::Http)
                && desired.files[&p.path].size > self.body_bytes
        }) {
            return Err(invalid("HTTP 文件超过并行响应体预算；请增加预算或使用 --jobs 1"));
        }
        Ok(())
    }
}

// No detached scheduler tasks: all first-source HTTP attempts in the bounded
// batch are awaited, even on a failed attempt, before any serial fallback.
#[cfg(target_os = "linux")]
async fn drain_first_attempts<'a, F, Fut, T>(files: &'a [FilePlan], fetch: F)
    -> Vec<Result<T, AttemptFailure>>
where
    F: FnMut(&'a FilePlan) -> Fut,
    Fut: std::future::Future<Output = Result<T, AttemptFailure>>,
{
    futures_util::future::join_all(files.iter().map(fetch)).await
}

#[cfg(target_os = "linux")]
async fn fetch_file<C: Ctl>(
    ctl: &C, file_plan: &FilePlan, file: &File, race: bool, http_mode: &DeliveryHttp<'_>,
    start: usize, mut failures: Vec<String>,
) -> Result<VerifiedFile, Failure> {
    let sources = if race { unique_sources(file_plan.sources.clone()) } else { file_plan.sources.clone() };
    let mut index = start;
    while let Some(source) = sources.get(index) {
        // Only race adjacent HTTP sources. Workspace Cat can prefetch all CAS
        // chunks, so dropping its client future cannot prove transfer cancel.
        if let Some(second) = sources.get(index + 1).filter(|s| can_race(race, file.size, source, s)) {
            let (progress_tx, progress_rx) = tokio::sync::watch::channel(0);
            match hedge_two(
                attempt_source(ctl, &file_plan.path, file, source, Some(&progress_tx), http_mode),
                attempt_source(ctl, &file_plan.path, file, second, None, http_mode),
                progress_rx, HTTP_HEDGE_IDLE,
            ).await {
                Ok(bytes) => return Ok(bytes),
                Err((a, b)) => {
                    failures.push(source_failure(index, source, a));
                    failures.push(source_failure(index + 1, second, b));
                }
            }
            index += 2;
        } else {
            match attempt_source(ctl, &file_plan.path, file, source, None, http_mode).await {
                Ok(bytes) => return Ok(bytes),
                Err(failure) => failures.push(source_failure(index, source, failure)),
            }
            index += 1;
        }
    }
    Err(invalid(format!(
        "无法从任何来源取得经过验证的文件：{}（{}）",
        file_plan.path, failures.join(", ")
    )))
}

#[cfg(target_os = "linux")]
pub(super) async fn deliver<C: Ctl>(
    ctl: &C, path: &str, dest: &Path, at: &str, from: Option<&str>, sources: Option<&Path>, race: bool,
) -> Result<Report, Failure> {
    deliver_with_http(ctl, path, dest, at, from, sources, (race, &DeliveryHttp::Default)).await
}

#[cfg(target_os = "linux")]
pub(super) async fn deliver_configured<C: Ctl>(
    ctl: &C, path: &str, dest: &Path, at: &str, from: Option<&str>, sources: Option<&Path>,
    options: (bool, u8, Option<u16>),
) -> Result<Report, Failure> {
    let (race, jobs, budget_mib) = options;
    let limits = ParallelLimits::configured(jobs, budget_mib, race)?;
    if limits.jobs == 1 {
        return deliver(ctl, path, dest, at, from, sources, race).await;
    }
    deliver_impl(ctl, path, dest, at, from, sources, (false, &DeliveryHttp::Default, limits)).await
}

#[cfg(target_os = "linux")]
pub(super) async fn deliver_bound_owner(
    authority: (&crate::source_authority::PinnedSourceAuthority, Vec<u8>),
    path: &str, dest: &Path, at: &str, from: Option<&str>, sources: &Path,
    options: (bool, u8, Option<u16>),
) -> Result<Report, Failure> {
    let (ctx, raw) = authority;
    let (race, jobs, budget) = options;
    let limits = ParallelLimits::configured(jobs, budget, race)?;
    let mode = DeliveryHttp::BoundPolicyBytes(raw, BoundAuthority::Owner(ctx));
    deliver_impl(ctx.control(), path, dest, at, from, Some(sources), (race, &mode, limits)).await
}

#[cfg(target_os = "linux")]
async fn deliver_with_http<C: Ctl>(
    ctl: &C, path: &str, dest: &Path, at: &str, from: Option<&str>, sources: Option<&Path>,
    mode: (bool, &DeliveryHttp<'_>),
) -> Result<Report, Failure> {
    deliver_impl(ctl, path, dest, at, from, sources, (mode.0, mode.1, ParallelLimits::serial())).await
}

#[cfg(target_os = "linux")]
async fn deliver_impl<C: Ctl>(
    ctl: &C, path: &str, dest: &Path, at: &str, from: Option<&str>, sources: Option<&Path>,
    mode: (bool, &DeliveryHttp<'_>, ParallelLimits),
) -> Result<Report, Failure> {
    let (race, http_mode, limits) = mode;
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
    // Baseline files were all verified above. Index content independently of
    // its old path, so renames and copies do not require a remote fetch.
    // Prefer the same path; otherwise choose a deterministic verified donor.
    let mut donors = BTreeMap::new();
    for (old_path, hash) in &present {
        donors.entry((*hash, baseline.files[old_path].size)).or_insert(old_path);
    }
    let mut reuse_from = BTreeMap::new();
    let mut present_for_plan = BTreeMap::new();
    for (rel, file) in &desired.files {
        let same = present.get(rel) == Some(&file.content)
            && baseline.files.get(rel).is_some_and(|old| old.size == file.size);
        let donor = if same { Some(rel) } else { donors.get(&(file.content, file.size)).copied() };
        if let Some(donor) = donor {
            reuse_from.insert(rel.clone(), donor.to_owned());
            present_for_plan.insert(rel.clone(), file.content);
        }
    }
    let plan = plan_directory(desired.files.iter().map(|(p, f)| (p.clone(), f.content)), &present_for_plan, source_map);
    limits.check_plan(&plan.files, &desired)?;
    let validated_mode = match http_mode {
        DeliveryHttp::BoundPolicyBytes(raw, authority) => Some(DeliveryHttp::BoundPolicy(
            BoundPolicy::parse_for_plan(raw, path, at, &plan.files).map_err(invalid)?, *authority)),
        DeliveryHttp::BoundPolicy(_, _) => return Err(invalid("bound egress policy must be validated for this plan")),
        _ => None,
    };
    let http_mode = validated_mode.as_ref().unwrap_or(http_mode);
    http_mode.owner_current().await.map_err(|_| invalid("bound egress owner not current"))?;
    let mut receipts: Option<Vec<BoundReceipt>> = if http_mode.strict() { Some(Vec::new()) } else { None };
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
        let donor = &reuse_from[rel];
        let bytes = read_local(&dest.join(donor), &baseline.files[donor])?;
        if !matches(&bytes, &desired.files[rel]) {
            return Err(invalid(format!("复用的文件与目标快照不一致：{rel}")));
        }
        // Apply the desired executable bit, not the donor's mode.
        write_file(rel, &bytes)?;
    }
    let mut install_verified = |rel: &str, result: VerifiedFile| -> Result<(), Failure> {
        write_file(rel, &result.bytes)?;
        match (receipts.as_mut(), result.receipt) {
            (Some(items), Some(receipt)) => items.push(receipt),
            (None, None) => (),
            _ => return Err(invalid("bound egress receipt missing or unexpected")),
        }
        Ok(())
    };
    let mut cursor = 0;
    while cursor < plan.files.len() {
        let count = limits.batch_len(&plan.files[cursor..], &desired);
        if count == 0 {
            // Default serial execution, Workspace-first, or an isolated
            // fallback. No unresolved CAS work is deliberately overlapped.
            let p = &plan.files[cursor];
            let bytes = fetch_file(ctl, p, &desired.files[&p.path], race, http_mode, 0, Vec::new()).await?;
            install_verified(&p.path, bytes)?;
            cursor += 1;
            continue;
        }
        let batch = &plan.files[cursor..cursor + count];
        let results = drain_first_attempts(batch, |p| {
            attempt_source(ctl, &p.path, &desired.files[&p.path], &p.sources[0], None, http_mode)
        }).await;
        let mut fallback = Vec::new();
        // Drop *all* successful response bodies before a serial fallback may
        // allocate its own body (including a Workspace Cat prefetch).
        for (p, result) in batch.iter().zip(results) {
            match result {
                Ok(bytes) => install_verified(&p.path, bytes)?,
                Err(failure) => fallback.push((p, failure)),
            }
        }
        for (p, failure) in fallback {
            let bytes = fetch_file(ctl, p, &desired.files[&p.path], false, http_mode, 1,
                vec![source_failure(0, &p.sources[0], failure)]).await?;
            install_verified(&p.path, bytes)?;
        }
        cursor += count;
    }
    if let Some(items) = receipts.as_mut() { items.sort_by(|a, b| a.path.cmp(&b.path)); }
    // Original deterministic plan order, never the order of HTTP completion.
    let transferred: Vec<_> = plan.files.iter().map(|p| p.path.clone()).collect();
    let transferred_bytes = plan.files.iter().try_fold(0u64, |total, p| {
        total.checked_add(desired.files[&p.path].size).ok_or_else(|| invalid("交付字节计数溢出"))
    })?;

    // Recheck the enrolled local node after all body verification and before publication.
    // This one-shot grant is not a continuous owner-revocation monitor.
    http_mode.owner_current().await.map_err(|_| invalid("bound egress owner not current"))?;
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
    Ok(Report { snapshot: at.to_owned(), transferred, reused: plan.already_present, transferred_bytes, bound_egress_receipts: receipts })
}

// The caller controls this app-private storage root. Reject symlinks and
// unexpected entries rather than repairing or deleting anything outside a job.
fn private_dir(path: &Path) -> Result<(), Failure> {
    match fs::DirBuilder::new().mode(0o700).create(path) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(local(e)),
    }
    let meta = fs::symlink_metadata(path).map_err(local)?;
    if !meta.is_dir() || meta.permissions().mode() & 0o777 != 0o700 {
        return Err(invalid("私有下载目录无效"));
    }
    Ok(())
}

fn private_regular(path: &Path) -> Result<fs::File, Failure> {
    let f = fs::OpenOptions::new().read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(path).map_err(local)?;
    let meta = f.metadata().map_err(local)?;
    if !meta.is_file() || meta.permissions().mode() & 0o777 != 0o600 {
        return Err(invalid("私有下载文件无效"));
    }
    Ok(f)
}

fn private_job_lock(owner: &Path) -> Result<nix::fcntl::Flock<fs::File>, Failure> {
    use nix::fcntl::{Flock, FlockArg};
    let lock = fs::OpenOptions::new().read(true).write(true).create(true).truncate(false)
        .mode(0o600).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(owner.join(".lock")).map_err(local)?;
    let meta = lock.metadata().map_err(local)?;
    if !meta.is_file() || meta.permissions().mode() & 0o777 != 0o600 {
        return Err(invalid("私有下载任务锁无效"));
    }
    // The open descriptor owns this nonblocking exclusive lock. Dropping it
    // (including process death) releases the lock; never unlink the lock file.
    Flock::lock(lock, FlockArg::LockExclusiveNonblock)
        .map_err(|(_, errno)| local(io::Error::from_raw_os_error(errno as i32)))
}

fn private_job_request(owner: &Path, path: &str, at: &str, source: Option<&PrivateSourceIdentity>) -> Result<(), Failure> {
    use std::io::Write;
    let marker = owner.join(".request");
    let tmp = owner.join(".request.tmp");
    // Preserve byte-for-byte legacy Workspace markers. Explicit source jobs
    // have a distinct versioned identity and cannot be resumed via Cat.
    let value = match source {
        None => serde_json::json!({"path": path, "snapshot": at}),
        Some(source) => serde_json::json!({"version": 2, "mode": "registered-source",
            "path": path, "snapshot": at, "source_id": source.id, "source_revision": source.revision}),
    };
    let request = serde_json::to_vec(&value).map_err(|e| invalid(e.to_string()))?;
    if request.len() > 65536 { return Err(invalid("下载请求过大")); }
    match fs::symlink_metadata(&marker) {
        Ok(_) => {
            let mut old = Vec::new();
            private_regular(&marker)?.take(request.len() as u64 + 1).read_to_end(&mut old).map_err(local)?;
            if old != request { return Err(invalid("下载任务已绑定其他路径、快照或来源")); }
            return Ok(());
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(local(e)),
    }
    // A process can die before the initial marker rename. No data is admitted
    // until the marker exists. Legacy or otherwise unknown jobs are not reused.
    for entry in fs::read_dir(owner).map_err(local)? {
        let entry = entry.map_err(local)?;
        if entry.file_name() == ".request.tmp" {
            private_regular(&entry.path())?;
            fs::remove_file(entry.path()).map_err(local)?;
        } else if entry.file_name() != ".lock" {
            return Err(invalid("无匹配请求记录的旧下载任务不能恢复"));
        }
    }
    let mut f = fs::OpenOptions::new().write(true).create_new(true).mode(0o600)
        .open(&tmp).map_err(local)?;
    f.write_all(&request).map_err(local)?;
    f.sync_all().map_err(local)?;
    fs::rename(&tmp, &marker).map_err(local)?;
    fs::File::open(owner).and_then(|f| f.sync_all()).map_err(local)
}

fn private_tree_state(root: &Path, desired: &Snapshot, published: bool) -> Result<BTreeSet<String>, Failure> {
    let root_meta = fs::symlink_metadata(root).map_err(local)?;
    if !root_meta.is_dir() || root_meta.permissions().mode() & 0o777 != 0o700 {
        return Err(invalid("私有下载树无效"));
    }
    let mut complete = BTreeSet::new();
    let mut dirs = 0;
    let mut pending = vec![String::new()];
    while let Some(prefix) = pending.pop() {
        for entry in fs::read_dir(root.join(&prefix)).map_err(local)? {
            let entry = entry.map_err(local)?;
            let name = entry.file_name().into_string().map_err(|_| invalid("无效的下载文件名"))?;
            let rel = if prefix.is_empty() { name } else { format!("{prefix}/{name}") };
            let meta = fs::symlink_metadata(entry.path()).map_err(local)?;
            if meta.is_dir() && desired.dirs.contains(&rel) && meta.permissions().mode() & 0o777 == 0o700 {
                dirs += 1;
                pending.push(rel);
            } else if let Some(file) = desired.files.get(&rel).filter(|_| meta.is_file()) {
                let mut bytes = Vec::new();
                let handle = private_regular(&entry.path())?;
                handle.take(file.size + 1).read_to_end(&mut bytes).map_err(local)?;
                if matches(&bytes, file) {
                    complete.insert(rel);
                } else if published {
                    return Err(invalid("已发布下载内容校验失败"));
                } else {
                    // Interrupted writes may leave an exact expected filename
                    // with arbitrary bytes. Never treat this as a checkpoint.
                    fs::remove_file(entry.path()).map_err(local)?;
                }
            } else {
                return Err(invalid("下载树包含未授权的条目"));
            }
        }
    }
    if published && (complete.len() != desired.files.len() || dirs != desired.dirs.len()) {
        return Err(invalid("已发布下载内容不完整"));
    }
    Ok(complete)
}

/// Durable identity of an explicitly selected registered source. The actual
/// adapter separately proves that this ID/revision is owner-authorized.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PrivateSourceIdentity {
    id: String,
    revision: u64,
}
impl PrivateSourceIdentity {
    pub fn new(id: &str, revision: u64) -> io::Result<Self> {
        if id.is_empty() || id.len() > 64 || revision != 1
            || !id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid registered source identity"));
        }
        Ok(Self { id: id.into(), revision })
    }
    pub fn id(&self) -> &str { &self.id }
    pub fn revision(&self) -> u64 { self.revision }
}

/// A request derived from authenticated pinned Workspace metadata, never a caller URL.
/// The in-process platform adapter must separately authorize the exact source and path.
#[derive(Clone, Debug)]
pub struct PrivateSourceRequest<'a> {
    pub job: &'a str,
    pub path: &'a str,
    pub commit: &'a str,
    pub content: Hash,
    pub size: u64,
}

/// A trusted local adapter's explicit network/source admission contract.
/// No external descriptor is accepted here. No default network or Cat fallback.
/// Drop must cancel transport and close the scoped socket. The adapter must enforce
/// its own network generation, TLS identity and resource policy throughout the read.
/// This is an integration seam, not exposed to JNI, CLI, or remote task input.
pub trait PrivateStreamSource {
    /// Must describe the locally authorized descriptor selected by this adapter.
    fn identity(&self) -> &PrivateSourceIdentity;
    /// Absolute monotonic job deadline, fixed at local task admission.
    /// The native publisher checks it again after acquiring all revocation
    /// guards, since an async timeout cannot interrupt synchronous rename.
    fn publication_deadline(&self) -> Instant;
    type Reader: tokio::io::AsyncRead + Unpin;
    /// Holds the same synchronization boundary as the adapter's revocation
    /// callbacks until dropped. No permissive default: all implementations
    /// must make the generation check and native publication mutually exclusive.
    type PublicationGuard<'a> where Self: 'a;
    fn current(&self, request: &PrivateSourceRequest<'_>) -> bool;
    fn open(&self, request: &PrivateSourceRequest<'_>)
        -> impl std::future::Future<Output = io::Result<Self::Reader>>;
    /// Recheck live enrolled owner and exact authority asynchronously, including
    /// fully staged recovery. No registry/task/network lock may cross this await.
    /// This is not a publication permit: final synchronous guard still rechecks
    /// the descriptor and all generation/budget constraints.
    fn verify_before_publication(&self, requests: &[PrivateSourceRequest<'_>])
        -> impl std::future::Future<Output = io::Result<()>>;
    /// Acquire the revocation lock, validate every staged request under
    /// that lock and return the live guard. Err must deny before publication.
    /// The publisher performs its own rename, never calls platform file code.
    fn publication_guard<'a>(&'a self, requests: &[PrivateSourceRequest<'_>])
        -> io::Result<Self::PublicationGuard<'a>>;
}

struct NoSource;
impl PrivateStreamSource for NoSource {
    fn identity(&self) -> &PrivateSourceIdentity { unreachable!("no source adapter") }
    fn publication_deadline(&self) -> Instant { unreachable!("no source adapter") }
    type Reader = tokio::io::Empty;
    type PublicationGuard<'a> = () where Self: 'a;
    async fn verify_before_publication(&self, _: &[PrivateSourceRequest<'_>]) -> io::Result<()> {
        Err(io::Error::new(io::ErrorKind::PermissionDenied, "no external source"))
    }
    fn publication_guard<'a>(&'a self, _: &[PrivateSourceRequest<'_>]) -> io::Result<Self::PublicationGuard<'a>> {
        Err(io::Error::new(io::ErrorKind::PermissionDenied, "no external source"))
    }
    fn current(&self, _: &PrivateSourceRequest<'_>) -> bool { false }
    async fn open(&self, _: &PrivateSourceRequest<'_>) -> io::Result<Self::Reader> {
        Err(io::Error::new(io::ErrorKind::PermissionDenied, "no external source"))
    }
}

async fn scoped_private_file<S: PrivateStreamSource>(
    source: &S, req: &PrivateSourceRequest<'_>, file: &File,
) -> Result<Vec<u8>, AttemptFailure> {
    use tokio::io::AsyncReadExt;
    let attempt = async {
        if !source.current(req) { return Err(AttemptFailure::Rejected); }
        let mut reader = source.open(req).await.map_err(|_| AttemptFailure::Rejected)?;
        let mut bytes = Vec::new();
        let mut buffer = [0u8; 16 * 1024];
        loop {
            if !source.current(req) { return Err(AttemptFailure::Rejected); }
            // At most one extra byte to detect an overlong source.
            let limit = (file.size + 1 - bytes.len() as u64).min(buffer.len() as u64) as usize;
            let n = reader.read(&mut buffer[..limit]).await.map_err(|_| AttemptFailure::Rejected)?;
            if !source.current(req) { return Err(AttemptFailure::Rejected); }
            if n == 0 { break; }
            if bytes.len() as u64 + n as u64 > file.size { return Err(AttemptFailure::Integrity); }
            bytes.extend_from_slice(&buffer[..n]);
        }
        Ok(bytes)
    };
    // Independent native chunk-manifest identity verification; no trusting a provider's digest.
    checked_attempt(file, source_deadline(file.size), attempt).await
}

/// Native-only publication capability. It is minted only after the complete
/// private stage has passed manifest verification. It owns the live job lock,
/// contains no caller-controlled destination, and is consumed synchronously.
/// No network calls or awaits occur between guard acquisition and rename.
struct VerifiedPrivatePublication<'a> {
    _lock: nix::fcntl::Flock<fs::File>,
    owner: &'a Path,
    stage: &'a Path,
    result: &'a Path,
    identity: Option<PrivateSourceIdentity>,
    deadline: Option<Instant>,
    requests: Vec<PrivateSourceRequest<'a>>,
}

struct PrivatePublicationPaths<'a> {
    owner: &'a Path,
    stage: &'a Path,
    result: &'a Path,
}

impl<'a> VerifiedPrivatePublication<'a> {
    fn prepare(
        lock: nix::fcntl::Flock<fs::File>, paths: PrivatePublicationPaths<'a>,
        desired: &Snapshot,
        identity: Option<PrivateSourceIdentity>, deadline: Option<Instant>,
        requests: Vec<PrivateSourceRequest<'a>>,
    ) -> Result<Self, Failure> {
        let PrivatePublicationPaths { owner, stage, result } = paths;
        // All potentially lengthy file reads happen before platform monitor.
        private_tree_state(stage, desired, true)?;
        Ok(Self { _lock: lock, owner, stage, result, identity, deadline, requests })
    }

    fn publish<S: PrivateStreamSource>(
        self, source: Option<&S>, mut now: impl FnMut() -> Instant,
    ) -> Result<(), Failure> {
        use rustix::fs::{renameat_with, RenameFlags, CWD};
        let rename = || renameat_with(CWD, self.stage, CWD, self.result, RenameFlags::NOREPLACE)
            .map_err(|e| local(e.into()));
        match (self.identity.as_ref(), self.deadline, source) {
            (Some(expected), Some(deadline), Some(source)) => {
                if source.identity() != expected || self.requests.is_empty() || now() >= deadline {
                    return Err(invalid("文件下载授权已失效"));
                }
                // Adapter holds source registry, cancellation/budget and
                // platform generation locks across the native rename.
                let guard = source.publication_guard(&self.requests)
                    .map_err(|_| invalid("文件下载授权已失效"))?;
                if now() >= deadline {
                    return Err(invalid("文件下载授权已失效"));
                }
                rename()?;
                drop(guard);
            }
            (None, None, None) => rename()?,
            _ => return Err(invalid("下载来源身份不匹配")),
        }
        // Durability barrier is outside the platform monitor, but still under
        // the exclusive native job lock.
        fs::File::open(self.owner).and_then(|f| f.sync_all()).map_err(local)
    }
}

/** Download a fixed snapshot into an exclusive app-owned job directory.
 * Only the existing Workspace control channel is used (never direct HTTP).
 * The caller must supply its own canonical app-private root, not a remote path.
 */
pub(super) async fn private_download<C: Ctl>(
    ctl: &C, root: &Path, job: &str, path: &str, at: &str,
) -> Result<serde_json::Value, Failure> {
    private_download_with_source::<C, NoSource>(ctl, root, job, path, at, None).await
}

// The explicit adapter applies only to missing content; metadata always comes
// from the pinned Workspace. Existing verified local bytes require no network.
pub(super) async fn private_download_with_source<C: Ctl, S: PrivateStreamSource>(
    ctl: &C, root: &Path, job: &str, path: &str, at: &str, source: Option<&S>,
) -> Result<serde_json::Value, Failure> {
    use std::io::Write;
    if job.is_empty() || job.len() > 64 || !job.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
        return Err(invalid("下载任务号无效"));
    }
    let identity = source.map(|s| s.identity().clone());
    let deadline = source.map(PrivateStreamSource::publication_deadline);
    pinned(at)?;
    let mut base: DrivePath = path.parse().map_err(invalid)?;
    let mut one = None;
    if let Some(name) = base.parts.last().cloned() {
        let mut parent = base.clone();
        parent.parts.pop();
        let entry = entries(ctl, parent.to_string(), at).await?
            .into_iter().find(|e| e.name == name).ok_or_else(|| invalid("快照路径不存在"))?;
        match entry.kind.as_str() {
            "dir" => {}
            "file" => {
                if !valid_part(&name) { return Err(invalid("快照文件名无效")); }
                let content = Hash(entry.content.ok_or_else(|| invalid("文件缺少内容标识"))?);
                one = Some((name, File { content, size: entry.size, exec: entry.exec }));
                base = parent;
            }
            _ => return Err(invalid("暂不支持符号链接及特殊文件")),
        }
    }
    let desired = if let Some((name, file)) = one {
        Snapshot { dirs: BTreeSet::new(), files: BTreeMap::from([(name, file)]) }
    } else { snapshot(ctl, &base, at).await? };
    // Registered descriptors authorize concrete pinned files, not an empty
    // batch. Never let a vacuous adapter guard authorize an empty tree.
    // Ordinary Workspace downloads still support empty directories.
    if source.is_some() && desired.files.is_empty() {
        return Err(invalid("注册来源任务没有可授权的文件"));
    }
    let mut total = 0u64;
    for file in desired.files.values() {
        if file.size > MAX_FILE { return Err(invalid("本版单文件上限为 128 MiB")); }
        total = total.checked_add(file.size).ok_or_else(|| invalid("大小溢出"))?;
    }
    if total > 512 * 1024 * 1024 || desired.files.len().saturating_add(desired.dirs.len()) > 10000 {
        return Err(invalid("本版任务上限为 512 MiB / 10000 条目"));
    }
    let root = fs::canonicalize(root).map_err(local)?.join("downloads");
    private_dir(&root)?;
    let owner = root.join(job);
    private_dir(&owner)?;
    let lock = private_job_lock(&owner)?;
    private_job_request(&owner, path, at, identity.as_ref())?;
    let stage = owner.join(".partial");
    let result = owner.join("content");
    let published = match fs::symlink_metadata(&result) {
        Ok(_) => true,
        Err(e) if e.kind() == io::ErrorKind::NotFound => false,
        Err(e) => return Err(local(e)),
    };
    if published {
        match fs::symlink_metadata(&stage) {
            Ok(_) => return Err(invalid("已发布下载仍存在临时目录")),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(local(e)),
        }
        private_tree_state(&result, &desired, true)?;
        // A lost registered-source receipt is recovered with a fresh admission.
        // The existing verified content is not deleted or transferred again, but
        // do not return a successful receipt under stale authority or scope.
        if let (Some(source), Some(deadline)) = (source, deadline) {
            let fresh: Vec<_> = desired.files.iter()
                .map(|(rel, file)| (remote_path(&base, rel), file)).collect();
            let requests: Vec<_> = fresh.iter().map(|(path, file)| PrivateSourceRequest {
                job, path, commit: at, content: file.content, size: file.size,
            }).collect();
            if Instant::now() >= deadline {
                return Err(invalid("文件下载授权已失效"));
            }
            tokio::time::timeout_at(deadline.into(), source.verify_before_publication(&requests))
                .await.map_err(|_| invalid("文件下载授权已失效"))?
                .map_err(|_| invalid("文件下载授权已失效"))?;
            let _guard = source.publication_guard(&requests)
                .map_err(|_| invalid("文件下载授权已失效"))?;
            if Instant::now() >= deadline {
                return Err(invalid("文件下载授权已失效"));
            }
            return Ok(serde_json::json!({"ok": true, "snapshot": at, "job": job,
                "files": desired.files.len(), "bytes": total, "path": result,
                "reused_files": desired.files.len(), "reused_payload_bytes": total,
                "materialized_payload_bytes": 0u64}));
        }
        return Ok(serde_json::json!({"ok": true, "snapshot": at, "job": job,
            "files": desired.files.len(), "bytes": total, "path": result,
            "reused_files": desired.files.len(), "reused_payload_bytes": total,
            "materialized_payload_bytes": 0u64}));
    }
    if deadline.is_some_and(|d| Instant::now() >= d) {
        return Err(invalid("文件下载授权已失效"));
    }
    private_dir(&stage)?;
    let complete = private_tree_state(&stage, &desired, false)?;
    // Verified worktree payload reused on this invocation; not bytes on a NIC.
    // total was checked and complete is a subset of desired.files.
    let reused_payload_bytes: u64 = complete.iter().map(|rel| desired.files[rel].size).sum();
    for rel in &desired.dirs {
        private_dir(&stage.join(rel))?;
    }
    for (rel, file) in &desired.files {
        if complete.contains(rel) { continue; }
        if deadline.is_some_and(|d| Instant::now() >= d) {
            return Err(invalid("文件下载授权已失效"));
        }
        let absolute = remote_path(&base, rel);
        let request = PrivateSourceRequest { job, path: &absolute, commit: at, content: file.content, size: file.size };
        let bytes = match source {
            Some(source) => scoped_private_file(source, &request, file).await,
            None => {
                let locator = format!("{absolute}@{at}");
                retry_private_file(file, source_deadline(file.size),
                    &[Duration::from_millis(250), Duration::from_secs(1)], || workspace(ctl, &locator, file.size)).await
            }
        }.map_err(|failure| invalid(format!("文件下载失败：{} ({})", rel, failure.label())))?;
        if source.is_some_and(|s| !s.current(&request)) {
            return Err(invalid("文件下载授权已失效"));
        }
        let mut f = fs::OpenOptions::new().write(true).create_new(true).mode(0o600)
            .open(stage.join(rel)).map_err(local)?;
        f.write_all(&bytes).map_err(local)?;
        f.sync_all().map_err(local)?;
    }
    // Fresh authority covers every staged file, including recovered bytes.
    // Freeze the path/manifest binding before entering the sync publisher.
    let fresh: Vec<_> = if source.is_some() {
        desired.files.iter().map(|(rel, file)| (remote_path(&base, rel), file)).collect()
    } else { Vec::new() };
    let requests: Vec<_> = fresh.iter().map(|(path, file)| PrivateSourceRequest {
        job, path, commit: at, content: file.content, size: file.size,
    }).collect();
    let prepared = VerifiedPrivatePublication::prepare(lock,
        PrivatePublicationPaths { owner: &owner, stage: &stage, result: &result }, &desired,
        identity, deadline, requests)?;
    // A fully staged source still needs fresh owner/authority verification.
    // Do it after tree verification and before acquiring native publication guards.
    if let (Some(source), Some(deadline)) = (source, deadline) {
        tokio::time::timeout_at(deadline.into(), source.verify_before_publication(&prepared.requests))
            .await.map_err(|_| invalid("文件下载授权已失效"))?
            .map_err(|_| invalid("文件下载授权已失效"))?;
    }
    prepared.publish(source, Instant::now)?;
    Ok(serde_json::json!({"ok": true, "snapshot": at, "job": job,
        "files": desired.files.len(), "bytes": total, "path": result,
        "reused_files": complete.len(), "reused_payload_bytes": reused_payload_bytes,
        "materialized_payload_bytes": total - reused_payload_bytes}))

}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verified_private_publication_is_single_use_and_fail_closed() {
        use std::{cell::Cell, io::Write};
        struct Source {
            id: PrivateSourceIdentity,
            deadline: Instant,
            deny: bool,
            guarded: Cell<usize>,
        }
        impl PrivateStreamSource for Source {
            fn identity(&self) -> &PrivateSourceIdentity { &self.id }
            fn publication_deadline(&self) -> Instant { self.deadline }
            type Reader = tokio::io::Empty;
            type PublicationGuard<'a> = () where Self: 'a;
            async fn verify_before_publication(&self, _: &[PrivateSourceRequest<'_>]) -> io::Result<()> { Ok(()) }
            fn publication_guard<'a>(&'a self, requests: &[PrivateSourceRequest<'_>])
                -> io::Result<Self::PublicationGuard<'a>> {
                assert_eq!(requests.len(), 1);
                assert_eq!(requests[0].job, "fixture");
                assert_eq!(requests[0].path, "work:/a");
                self.guarded.set(self.guarded.get() + 1);
                if self.deny { return Err(io::Error::new(io::ErrorKind::PermissionDenied, "revoked")); }
                Ok(())
            }
            fn current(&self, _: &PrivateSourceRequest<'_>) -> bool { panic!("publication must not dial") }
            async fn open(&self, _: &PrivateSourceRequest<'_>) -> io::Result<Self::Reader> {
                panic!("publication must not dial")
            }
        }
        let contents = b"verified";
        let file = File { content: Hash::of(&FileManifest::from_chunks(&chunk::chunk_all(contents)).encode()),
            size: contents.len() as u64, exec: false };
        let desired = Snapshot { dirs: BTreeSet::new(), files: BTreeMap::from([("a".into(), file.clone())]) };
        let t = Instant::now();
        let expiry = t + Duration::from_secs(1);
        for (case, expected_success, expected_guards) in [
            ("good", true, 1), ("denied", false, 1), ("expired-before", false, 0),
            ("expired-in-guard", false, 1), ("identity", false, 0), ("occupied", false, 1),
            ("corrupt", false, 0),
        ] {
            let temp = tempfile::tempdir().unwrap();
            let owner = temp.path().join("job");
            private_dir(&owner).ok().unwrap();
            let stage = owner.join(".partial");
            let result = owner.join("content");
            private_dir(&stage).ok().unwrap();
            let mut f = fs::OpenOptions::new().write(true).create_new(true).mode(0o600)
                .open(stage.join("a")).unwrap();
            f.write_all(if case == "corrupt" { b"corrupt!" } else { contents }).unwrap();
            drop(f);
            let lock = private_job_lock(&owner).ok().unwrap();
            let source = Source {
                id: PrivateSourceIdentity::new(if case == "identity" { "other" } else { "fixture" }, 1).unwrap(),
                deadline: expiry, deny: case == "denied", guarded: Cell::new(0),
            };
            let request = PrivateSourceRequest { job: "fixture", path: "work:/a", commit: "pinned",
                content: file.content, size: file.size };
            let prepared = VerifiedPrivatePublication::prepare(lock,
                PrivatePublicationPaths { owner: &owner, stage: &stage, result: &result }, &desired,
                Some(PrivateSourceIdentity::new("fixture", 1).unwrap()), Some(expiry), vec![request]);
            if case == "corrupt" {
                assert!(prepared.is_err());
                assert_eq!(source.guarded.get(), 0);
                assert!(!result.exists());
                continue;
            }
            let prepared = prepared.ok().unwrap();
            // The native prepare capability keeps the exclusive lock live.
            assert!(private_job_lock(&owner).is_err());
            if case == "occupied" { private_dir(&result).ok().unwrap(); }
            let mut calls = 0;
            let outcome = prepared.publish(Some(&source), || {
                calls += 1;
                if case == "expired-before" || (case == "expired-in-guard" && calls == 2) {
                    expiry
                } else { t }
            });
            assert_eq!(outcome.is_ok(), expected_success, "{case}");
            assert_eq!(source.guarded.get(), expected_guards, "{case}");
            assert!(private_job_lock(&owner).is_ok(), "{case}");
            if expected_success {
                assert!(!stage.exists());
                assert_eq!(fs::read(result.join("a")).unwrap(), contents);
            } else {
                assert_eq!(fs::read(stage.join("a")).unwrap(), contents);
                assert!(!result.join("a").exists(), "{case}");
            }
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    #[ignore = "requires the isolated root-owned two-veth namespace fixture"]
    async fn bound_http_namespace_fixture() {
        let mode = std::env::var("NEXUS_HTTP_BOUND_CASE").unwrap();
        let expected = std::fs::read(std::env::var_os("NEXUS_HTTP_BOUND_EXPECTED").unwrap()).unwrap();
        assert_eq!(expected.len(), 256 * 1024);
        let file = File { content: identity(&expected), size: expected.len() as u64, exec: false };
        let a = ("nx-a", "192.0.2.2:18881".parse::<std::net::SocketAddr>().unwrap());
        let b = ("nx-b", "198.51.100.2:18881".parse::<std::net::SocketAddr>().unwrap());
        let both = [a, b];
        let size = file.size;
        let run = |(iface, endpoint): (&'static str, std::net::SocketAddr)| {
            async move {
                let locator = format!("http://{endpoint}/content");
                http_with_connector(&locator, size, None, |host, port| async move {
                    bound_http_test_connect(host, port, iface, endpoint, &both).await
                }).await
            }
        };
        match mode.as_str() {
            "a" => {
                let result = run(a).await.unwrap();
                assert!(matches(&result, &file) && result == expected);
            }
            "b" => {
                let result = run(b).await.unwrap();
                assert!(matches(&result, &file) && result == expected);
            }
            "parallel" => {
                let (left, right) = tokio::join!(run(a), run(b));
                assert!(matches(&left.unwrap(), &file));
                assert!(matches(&right.unwrap(), &file));
            }
            "deny" => {
                let locator = format!("http://{}/content", b.1);
                let denied = http_with_connector(&locator, file.size, None, |host, port| async move {
                    bound_http_test_connect(host, port, b.0, b.1, &[a]).await
                }).await.unwrap_err();
                assert_eq!(denied, "test path not allowed");
                let absent = ("nx-missing", a.1);
                let locator = format!("http://{}/content", a.1);
                let allowed = [absent];
                let err = http_with_connector(&locator, file.size, None, |host, port|
                    bound_http_test_connect(host, port, absent.0, absent.1, &allowed)).await.unwrap_err();
                assert!(err.starts_with("bind failed: "), "{err}");
                println!("Expected missing interface: {err}");
            }
            _ => panic!("unknown test mode"),
        }
        println!("PASS Rust HTTP bound connector {mode}");
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    #[ignore = "requires isolated two-veth fixture and local Nexus daemon"]
    async fn bound_directory_delivery_fixture() {
        let mode = std::env::var("NEXUS_DIRECTORY_BOUND_CASE").unwrap();
        let data = std::path::PathBuf::from(std::env::var_os("NEXUS_DIRECTORY_DATA").unwrap());
        let dest = std::path::PathBuf::from(std::env::var_os("NEXUS_DIRECTORY_DEST").unwrap());
        let pin1 = std::env::var("NEXUS_DIRECTORY_PIN1").unwrap();
        let pin2 = std::env::var("NEXUS_DIRECTORY_PIN2").unwrap();
        let content = std::env::var("NEXUS_DIRECTORY_CONTENT").unwrap();
        let expected = fs::read(std::env::var_os("NEXUS_HTTP_BOUND_EXPECTED").unwrap()).unwrap();
        let ctl = crate::UnixCtl::new(&data, None);
        let baseline = deliver(&ctl, "bound-dir:/", &dest, &pin1, None, None, false).await
            .unwrap_or_else(|_| panic!("baseline delivery failed"));
        assert_eq!(baseline.transferred_bytes, 7);
        let a = ("nx-a", "192.0.2.2:18881".parse::<std::net::SocketAddr>().unwrap());
        let b = ("nx-b", "198.51.100.2:18881".parse::<std::net::SocketAddr>().unwrap());
        let sources = dest.parent().unwrap().join("sources.json");
        let route = if matches!(mode.as_str(), "healthy" | "shared_healthy_serial" | "shared_healthy_hedge") { "content" } else { "stalled" };
        let manifest = serde_json::json!({"change": [
            {"kind":"http", "locator":format!("http://{}/{route}", a.1), "content":content},
            {"kind":"http", "locator":format!("http://{}/content", b.1), "content":content}
        ]});
        fs::write(&sources, serde_json::to_vec(&manifest).unwrap()).unwrap();
        let routes = if mode == "deny" { vec![] } else {
            vec![
                serde_json::json!({"id":"a","file":"change","content":content,
                    "url":format!("http://{}/{route}", a.1),"interface":a.0,"endpoint":a.1}),
                serde_json::json!({"id":"b","file":"change","content":content,
                    "url":format!("http://{}/content", b.1),"interface":b.0,"endpoint":b.1})
            ]
        };
        let policy = DeliveryHttp::BoundPolicyBytes(serde_json::to_vec(&serde_json::json!({
            "version":1,"workspace":"bound-dir:/","snapshot":pin2,"routes":routes
        })).unwrap(), BoundAuthority::Fixture);
        let start = std::time::Instant::now();
        let result = deliver_with_http(&ctl, "bound-dir:/", &dest, &pin2, Some(&pin1), Some(&sources),
            (!matches!(mode.as_str(), "serial" | "shared_serial" | "shared_healthy_serial"), &policy)).await;
        let elapsed = start.elapsed().as_secs_f64();
        if mode == "deny" {
            assert!(result.is_err());
            assert_eq!(fs::read(dest.join("change")).unwrap(), b"old");
        } else {
            let report = result.unwrap_or_else(|_| panic!("bound directory delivery failed"));
            assert_eq!(report.snapshot, pin2);
            assert_eq!(report.transferred, ["change"]);
            assert_eq!(report.reused, ["nested/keep"]);
            assert_eq!(report.transferred_bytes, expected.len() as u64);
            let receipts = report.bound_egress_receipts.as_ref().unwrap();
            assert_eq!(receipts.len(), 1);
            let receipt = &receipts[0];
            assert_eq!(receipt.path, "change");
            assert_eq!(receipt.verified_bytes, expected.len() as u64);
            let winner = if receipt.route_id == "a" { a } else {
                assert_eq!(receipt.route_id, "b");
                b
            };
            assert_eq!(receipt.interface, winner.0);
            assert_eq!(receipt.peer, winner.1);
            assert_ne!(receipt.local.port(), 0);
            assert_eq!(fs::read(dest.join("change")).unwrap(), expected);
        }
        assert_eq!(fs::read(dest.join("nested/keep")).unwrap(), b"keep");
        assert!(dest.join("empty").is_dir());
        println!("PASS Rust pinned directory {mode} elapsed={elapsed:.6}");
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn parallel_first_http_batches_bound_jobs_bytes_and_drain() {
        use std::cell::Cell;
        let wanted = identity(b"x");
        let mut desired = Snapshot::default();
        let make = |name: &str, kind| FilePlan { path: name.into(), content: wanted,
            sources: vec![Source { kind, locator: "unused".into(), content: wanted }] };
        let files = vec![make("a", SourceKind::Http), make("b", SourceKind::Http),
            make("c", SourceKind::Http), make("d", SourceKind::Workspace), make("e", SourceKind::Http)];
        for p in &files {
            desired.files.insert(p.path.clone(), File { content: wanted, size: 512 * 1024, exec: false });
        }
        assert!(ParallelLimits::configured(0, Some(1), false).is_err());
        assert!(ParallelLimits::configured(9, Some(1), false).is_err());
        assert!(ParallelLimits::configured(3, None, false).is_err());
        assert!(ParallelLimits::configured(1, Some(1), false).is_err());
        assert!(ParallelLimits::configured(3, Some(0), false).is_err());
        assert!(ParallelLimits::configured(3, Some(129), false).is_err());
        assert!(ParallelLimits::configured(3, Some(1), true).is_err());
        let limits = ParallelLimits::configured(3, Some(1), false).ok().unwrap();
        assert_eq!(ParallelLimits::serial().batch_len(&files, &desired), 0);
        assert_eq!(limits.batch_len(&files, &desired), 2);
        assert_eq!(limits.batch_len(&files[2..], &desired), 1);
        assert_eq!(limits.batch_len(&files[3..], &desired), 0, "Workspace-first is a barrier");
        desired.files.get_mut("e").unwrap().size = 1024 * 1024 + 1;
        assert!(limits.check_plan(&files, &desired).is_err());
        desired.files.get_mut("e").unwrap().size = 512 * 1024;
        assert!(limits.check_plan(&files, &desired).is_ok());

        let active = Cell::new(0);
        let peak = Cell::new(0);
        let bytes = Cell::new(0u64);
        let peak_bytes = Cell::new(0u64);
        let results = drain_first_attempts(&files[..limits.batch_len(&files, &desired)], |p| {
            let (active, peak, bytes, peak_bytes) = (&active, &peak, &bytes, &peak_bytes);
            let size = desired.files[&p.path].size;
            async move {
                active.set(active.get() + 1);
                peak.set(peak.get().max(active.get()));
                bytes.set(bytes.get() + size);
                peak_bytes.set(peak_bytes.get().max(bytes.get()));
                tokio::task::yield_now().await;
                active.set(active.get() - 1);
                bytes.set(bytes.get() - size);
                if p.path == "a" { Err(AttemptFailure::Integrity) } else { Ok(b"b".to_vec()) }
            }
        }).await;
        assert_eq!(results, vec![Err(AttemptFailure::Integrity), Ok(b"b".to_vec())]);
        assert_eq!(active.get(), 0);
        assert_eq!(bytes.get(), 0);
        assert_eq!(peak.get(), 2);
        assert_eq!(peak_bytes.get(), 1024 * 1024);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn racing_is_opt_in_small_http_only_and_deduplicated() {
        let source = Source { kind: SourceKind::Http, locator: "http://test/a".into(), content: identity(b"x") };
        let other = Source { locator: "http://test/b".into(), ..source.clone() };
        let workspace = Source { kind: SourceKind::Workspace, ..source.clone() };
        assert_eq!(unique_sources(vec![source.clone(), source.clone(), other.clone(), workspace.clone()]),
            vec![source.clone(), other.clone(), workspace.clone()]);
        assert!(can_race(true, MAX_RACE_FILE, &source, &other));
        assert!(!can_race(false, 1, &source, &other));
        assert!(!can_race(true, MAX_RACE_FILE + 1, &source, &other));
        assert!(!can_race(true, 1, &source, &workspace));
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn race_requires_verified_success_and_drops_loser() {
        use std::sync::atomic::{AtomicBool, Ordering};
        struct OnDrop<'a>(&'a AtomicBool);
        impl Drop for OnDrop<'_> { fn drop(&mut self) { self.0.store(true, Ordering::SeqCst); } }
        let expected = b"expected";
        let file = File { content: identity(expected), size: expected.len() as u64, exec: false };
        let budget = Duration::from_secs(1);
        let answer = race_two(
            checked_attempt(&file, budget, async { Ok(b"mismatch".to_vec()) }),
            checked_attempt(&file, budget, async { Ok(expected.to_vec()) }),
        ).await.unwrap();
        assert_eq!(answer, expected.to_vec());
        let dropped = AtomicBool::new(false);
        let (tx, rx) = tokio::sync::oneshot::channel();
        let slow = async {
            let _drop = OnDrop(&dropped);
            tx.send(()).unwrap();
            std::future::pending::<Result<Vec<u8>, AttemptFailure>>().await
        };
        let fast = async { rx.await.unwrap(); Ok(expected.to_vec()) };
        assert_eq!(race_two(slow, fast).await.unwrap(), expected.to_vec());
        assert!(dropped.load(Ordering::SeqCst));
        assert_eq!(race_two::<Vec<u8>>(async { Err(AttemptFailure::Transport) }, async { Err(AttemptFailure::Integrity) }).await,
            Err((AttemptFailure::Transport, AttemptFailure::Integrity)));
    }

    #[cfg(target_os = "linux")]
    #[tokio::test(start_paused = true)]
    async fn steady_progress_avoids_duplicate_body() {
        let (tx, rx) = tokio::sync::watch::channel(0);
        let expected = b"verified";
        let file = File { size: expected.len() as u64, content: identity(expected), exec: false };
        let idle = Duration::from_secs(3);
        let first = checked_attempt(&file, Duration::from_secs(20), async {
            for offset in 1..=4 {
                tokio::time::sleep(Duration::from_secs(2)).await;
                tx.send_replace(offset);
            }
            Ok(expected.to_vec())
        });
        let started = std::sync::atomic::AtomicBool::new(false);
        let alternate = async {
            started.store(true, std::sync::atomic::Ordering::SeqCst);
            Ok(expected.to_vec())
        };
        let before = tokio::time::Instant::now();
        assert_eq!(hedge_two(first, alternate, rx, idle).await.unwrap(), expected.to_vec());
        assert_eq!(before.elapsed(), Duration::from_secs(8));
        assert!(!started.load(std::sync::atomic::Ordering::SeqCst));

    }

    #[cfg(target_os = "linux")]
    #[tokio::test(start_paused = true)]
    async fn blocked_or_stalled_source_starts_one_bounded_hedge() {
        let expected = b"verified";
        let file = File { size: expected.len() as u64, content: identity(expected), exec: false };
        let idle = Duration::from_secs(3);
        for progress_before_stall in [false, true] {
            let (tx, rx) = tokio::sync::watch::channel(0);
            let before = tokio::time::Instant::now();
            let first = checked_attempt(&file, Duration::from_secs(20), async {
                if progress_before_stall {
                    tokio::time::sleep(Duration::from_secs(2)).await;
                    tx.send_replace(1);
                }
                std::future::pending().await
            });
            let second = checked_attempt(&file, Duration::from_secs(20), async {
                assert_eq!(before.elapsed(), Duration::from_secs(if progress_before_stall { 5 } else { 3 }));
                Ok(expected.to_vec())
            });
            assert_eq!(hedge_two(first, second, rx, idle).await.unwrap(), expected.to_vec());
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test(start_paused = true)]
    async fn first_failure_does_not_wait_for_hedge_timer() {
        let (_tx, rx) = tokio::sync::watch::channel(0);
        let before = tokio::time::Instant::now();
        let result = hedge_two::<Vec<u8>>(
            async { Err(AttemptFailure::Integrity) },
            async { Err(AttemptFailure::Transport) },
            rx, Duration::from_secs(3),
        ).await;
        assert_eq!(result, Err((AttemptFailure::Integrity, AttemptFailure::Transport)));
        assert_eq!(before.elapsed(), Duration::ZERO);
    }

    #[test]
    fn source_budget_scales_but_is_bounded() {
        assert_eq!(source_deadline(0).as_secs(), 30);
        assert_eq!(source_deadline(1).as_secs(), 31);
        assert_eq!(source_deadline(8 * 1024 * 1024).as_secs(), 158);
        assert_eq!(source_deadline(MAX_FILE).as_secs(), 2078);
        assert_eq!(source_deadline(u64::MAX), source_deadline(MAX_FILE));
    }


    #[cfg(target_os = "linux")]
    #[test]
    fn private_job_lock_is_exclusive_and_released() {
        let dir = tempfile::tempdir().unwrap();
        let first = private_job_lock(dir.path()).ok().expect("job lock should be available");
        assert!(private_job_lock(dir.path()).is_err());
        drop(first);
        let next = private_job_lock(dir.path()).ok().expect("job lock should be available");
        drop(next);
        fs::remove_file(dir.path().join(".lock")).unwrap();
        std::os::unix::fs::symlink(dir.path().join("other"), dir.path().join(".lock")).unwrap();
        assert!(private_job_lock(dir.path()).is_err());
        assert!(!dir.path().join("other").exists());
    }

    #[test]
    fn private_wire_retry_classification_is_fail_closed() {
        use nexus_wire::{ErrorCode, WireError};
        assert_eq!(workspace_error(WireError::new(ErrorCode::Unreachable, "")), AttemptFailure::Transport);
        assert_eq!(workspace_error(WireError::new(ErrorCode::ConnectTimeout, "")), AttemptFailure::Transport);
        for code in [ErrorCode::Denied, ErrorCode::ApprovalDenied, ErrorCode::ApprovalTimeout,
            ErrorCode::InvalidState, ErrorCode::Internal, ErrorCode::Unknown] {
            assert_eq!(workspace_error(WireError::new(code, "")), AttemptFailure::Rejected);
        }
    }

    #[tokio::test]
    async fn private_retries_transport_but_not_integrity_and_respects_budget() {
        let bytes = b"expected";
        let file = File { size: bytes.len() as u64, content: identity(bytes), exec: false };
        let mut attempts = 0;
        let result = retry_private_file(&file, Duration::from_secs(1), &[Duration::ZERO, Duration::ZERO], || {
            attempts += 1;
            std::future::ready(if attempts == 1 { Err(AttemptFailure::Transport) } else { Ok(bytes.to_vec()) })
        }).await;
        assert_eq!(result, Ok(bytes.to_vec()));
        assert_eq!(attempts, 2);

        let mut attempts = 0;
        let result = retry_private_file(&file, Duration::from_secs(1), &[Duration::ZERO], || {
            attempts += 1;
            std::future::ready(Ok(b"corrupt".to_vec()))
        }).await;
        assert_eq!(result, Err(AttemptFailure::Integrity));
        assert_eq!(attempts, 1);

        let mut attempts = 0;
        let result = retry_private_file(&file, Duration::from_secs(1), &[Duration::ZERO], || {
            attempts += 1;
            std::future::ready(Err(AttemptFailure::Rejected))
        }).await;
        assert_eq!(result, Err(AttemptFailure::Rejected));
        assert_eq!(attempts, 1);

        let mut attempts = 0;
        let result = retry_private_file(&file, Duration::from_secs(1), &[Duration::ZERO, Duration::ZERO], || {
            attempts += 1;
            std::future::ready(Err(AttemptFailure::Transport))
        }).await;
        assert_eq!(result, Err(AttemptFailure::Transport));
        assert_eq!(attempts, 3);

        let result = retry_private_file(&file, Duration::from_millis(10), &[Duration::from_secs(1)], ||
            std::future::ready(Err(AttemptFailure::Transport))).await;
        assert_eq!(result, Err(AttemptFailure::Timeout));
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
