//! Local owner authority for immutable Workspace HTTPS sources. Registration
//! does not resolve or contact a URL. Not a network service or transfer API.
use crate::{Ctl, Sink, UnixCtl, fail, EXIT_DENIED, EXIT_INVALID_INPUT, JSON_SCHEMA};
use clap::Subcommand;
use nexus_core_proto::NodeId;
use nexus_drive_core::{Hash, path::{DrivePath, valid_part}};
use nexus_wire::{CtlRequest, CtlResponse, DriveRequest, DriveResponse};
use serde::{Deserialize, Serialize};
use std::{fs, io::{self, Read, Write}, os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt}, path::{Path, PathBuf}};
use nix::fcntl::{Flock, FlockArg};

const MAX_RECORD: usize = 8192;
const MAX_RECORDS: usize = 1024;

#[derive(Debug, Subcommand)]
pub enum SourceCmd {
    /// Approve one exact HTTPS source for a pinned file; never fetch the URL.
    Register {
        id: String,
        path: String,
        #[arg(long)]
        at: String,
        #[arg(long)]
        https: String,
        /// SHA-256 fingerprint of the expected TLS leaf, in addition to normal hostname/CA verification.
        #[arg(long)]
        cert_sha256: String,
        /// Explicit local owner approval; JSON/remote configuration is not a grant.
        #[arg(long)]
        approve: bool,
    },
    /// Read the registered descriptor (including revoked tombstones).
    Inspect { id: String },
    /// Permanently revoke this identifier, with optimistic revision check.
    Revoke {
        id: String,
        #[arg(long)]
        revision: u64,
        #[arg(long)]
        approve: bool,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Descriptor {
    pub owner: NodeId,
    pub id: String,
    pub revision: u64,
    pub revoked: bool,
    pub path: String,
    pub commit: String,
    pub manifest: String,
    pub size: u64,
    pub https: String,
    pub tls_dns_name: String,
    pub cert_sha256: String,
}

fn denied() -> io::Error { io::Error::new(io::ErrorKind::PermissionDenied, "source authority rejected") }
fn valid_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 64 && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}
fn full_hash(s: &str) -> io::Result<String> {
    if s.len() != 64 || !s.bytes().all(|b| b.is_ascii_hexdigit()) { return Err(denied()); }
    s.parse::<Hash>().map(|h| h.to_string()).map_err(|_| denied())
}
fn https_identity(input: &str) -> io::Result<(String, String)> {
    if input.len() > 2048 || input.contains('@') || input.contains('\\') || input.contains(char::is_control) {
        return Err(denied());
    }
    let u = url::Url::parse(input).map_err(|_| denied())?;
    let Some(url::Host::Domain(host)) = u.host() else { return Err(denied()); };
    if u.scheme() != "https" || !u.username().is_empty() || u.password().is_some()
        || u.query().is_some() || u.fragment().is_some() || host.ends_with('.')
        || !host.contains('.') || !host.is_ascii() || u.port_or_known_default().is_none_or(|p| p == 0) {
        return Err(denied());
    }
    Ok((u.as_str().to_string(), host.to_string()))
}
fn file_path(path: &str) -> io::Result<DrivePath> {
    let p: DrivePath = path.parse().map_err(|_| denied())?;
    if path.len() > 1024 || p.parts.is_empty() || p.parts.iter().any(|s| !valid_part(s))
        || p.to_string() != path { return Err(denied()); }
    Ok(p)
}
impl Descriptor {
    fn validate(&self, owner: NodeId, id: &str) -> io::Result<()> {
        if self.owner != owner || self.id != id || !valid_id(id)
            || self.revision != if self.revoked { 2 } else { 1 }
            || self.commit != full_hash(&self.commit)? || self.manifest != full_hash(&self.manifest)?
            || self.cert_sha256 != full_hash(&self.cert_sha256)? || self.size > 128 * 1024 * 1024 {
            return Err(denied());
        }
        file_path(&self.path)?;
        let (url, host) = https_identity(&self.https)?;
        if url != self.https || host != self.tls_dns_name { return Err(denied()); }
        Ok(())
    }
}

/// Guard shared by lookup/publication and owner mutations across processes.
/// Future in-process adapter must ALSO hold its network revocation monitor.
/// The registry assumes trusted local profile owner UID; it is not a signature
/// or protection against malicious code running as that same UID.
pub struct SourceGuard {
    _lock: Flock<fs::File>,
    record: Descriptor,
}
impl SourceGuard {
    pub fn descriptor(&self) -> &Descriptor { &self.record }
}

struct Store { dir: PathBuf, uid: u32 }
impl Store {
    fn open(profile: &Path, create: bool) -> io::Result<Self> {
        let profile = fs::canonicalize(profile)?;
        let uid = fs::metadata(&profile)?.uid();
        let dir = profile.join("workspace-source-authority-v1");
        if create {
            match fs::DirBuilder::new().mode(0o700).create(&dir) {
                Ok(()) => fs::File::open(&profile)?.sync_all()?,
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {},
                Err(e) => return Err(e),
            }
        }
        let m = fs::symlink_metadata(&dir)?;
        if !m.is_dir() || m.uid() != uid || m.permissions().mode() & 0o777 != 0o700 {
            return Err(denied());
        }
        Ok(Self { dir, uid })
    }
    fn check_file(&self, f: &fs::File) -> io::Result<()> {
        let m = f.metadata()?;
        if !m.is_file() || m.uid() != self.uid || m.nlink() != 1 || m.permissions().mode() & 0o777 != 0o600 {
            return Err(denied());
        }
        Ok(())
    }
    fn lock(&self) -> io::Result<Flock<fs::File>> {
        let f = fs::OpenOptions::new().read(true).write(true).create(true).truncate(false).mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(self.dir.join(".lock"))?;
        self.check_file(&f)?;
        Flock::lock(f, FlockArg::LockExclusiveNonblock)
            .map_err(|(_, e)| io::Error::from_raw_os_error(e as i32))
    }
    fn path(&self, id: &str) -> io::Result<PathBuf> {
        if !valid_id(id) { return Err(denied()); }
        Ok(self.dir.join(format!("{id}.json")))
    }
    fn read(&self, owner: NodeId, id: &str) -> io::Result<Descriptor> {
        let f = fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(self.path(id)?)?;
        self.check_file(&f)?;
        let mut bytes = Vec::new();
        f.take(MAX_RECORD as u64 + 1).read_to_end(&mut bytes)?;
        if bytes.len() > MAX_RECORD { return Err(denied()); }
        let record: Descriptor = serde_json::from_slice(&bytes).map_err(|_| denied())?;
        record.validate(owner, id)?;
        Ok(record)
    }
    fn replace(&self, record: &Descriptor, create: bool) -> io::Result<()> {
        let dest = self.path(&record.id)?;
        let bytes = serde_json::to_vec(record).map_err(|_| denied())?;
        if bytes.len() > MAX_RECORD { return Err(denied()); }
        let temp = self.dir.join(".pending");
        match fs::symlink_metadata(&temp) {
            Ok(_) => {
                let old = fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(&temp)?;
                self.check_file(&old)?;
                fs::remove_file(&temp)?;
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {},
            Err(e) => return Err(e),
        }
        if create {
            match fs::symlink_metadata(&dest) {
                Ok(_) => return Err(denied()),
                Err(e) if e.kind() == io::ErrorKind::NotFound => {},
                Err(e) => return Err(e),
            }
            // Tombstones count toward the bound. Never silently reuse an ID.
            if fs::read_dir(&self.dir)?.take(MAX_RECORDS + 1).count() >= MAX_RECORDS { return Err(denied()); }
        }
        let mut f = fs::OpenOptions::new().write(true).create_new(true).mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(&temp)?;
        self.check_file(&f)?;
        f.write_all(&bytes)?;
        f.sync_all()?;
        fs::rename(&temp, &dest)?;
        fs::File::open(&self.dir)?.sync_all()
    }
}

/// Revalidate exact registered descriptor and pinned native metadata, then
/// retain the registry lock across publication. This function never dials.
pub fn hold_current(profile: &Path, owner: NodeId, expected: &Descriptor,
    request: &crate::drive::PrivateSourceRequest<'_>) -> io::Result<SourceGuard> {
    let store = Store::open(profile, false)?;
    let lock = store.lock()?;
    let record = store.read(owner, &expected.id)?;
    if record.revoked || &record != expected || record.path != request.path
        || record.commit != request.commit || record.manifest != request.content.to_string()
        || record.size != request.size { return Err(denied()); }
    Ok(SourceGuard { _lock: lock, record })
}

async fn enrolled_owner(ctl: &UnixCtl) -> io::Result<NodeId> {
    let mut s = ctl.open(CtlRequest::Status).await?;
    match s.rx.recv().await {
        Some(CtlResponse::Status(status)) if status.online && status.role.is_some() => Ok(status.node_id),
        _ => Err(denied()),
    }
}
async fn pinned_file(ctl: &UnixCtl, path: &str, commit: &str) -> io::Result<(String, u64)> {
    let mut p = file_path(path)?;
    let name = p.parts.pop().ok_or_else(denied)?;
    let mut s = ctl.open(CtlRequest::Drive(DriveRequest::Ls { path: p.to_string(), at: Some(commit.into()) })).await?;
    let Some(CtlResponse::Drive(DriveResponse::Entries { entries, .. })) = s.rx.recv().await else { return Err(denied()); };
    let entry = entries.into_iter().find(|e| e.name == name && e.kind == "file").ok_or_else(denied)?;
    let manifest = Hash(entry.content.ok_or_else(denied)?).to_string();
    if entry.size > 128 * 1024 * 1024 { return Err(denied()); }
    Ok((manifest, entry.size))
}

// This local binary-only entry uses the owner control socket; never expose
// mutation to generic run_client, MCP, web, remote RPC or source JSON.
pub async fn run_owner(profile: &Path, cmd: &SourceCmd, as_agent: bool, sink: &mut impl Sink) -> i32 {
    if as_agent { return fail(sink, EXIT_DENIED, "denied", "来源授权只允许本机所有者"); }
    let ctl = UnixCtl::new(profile, None);
    let run = async {
        let owner = enrolled_owner(&ctl).await?;
        match cmd {
            SourceCmd::Register { id, path, at, https, cert_sha256, approve } => {
                if !approve || !valid_id(id) { return Err(denied()); }
                let commit = full_hash(at)?;
                let (https, tls_dns_name) = https_identity(https)?;
                let cert_sha256 = full_hash(cert_sha256)?;
                let (manifest, size) = pinned_file(&ctl, path, &commit).await?;
                let store = Store::open(profile, true)?;
                let _guard = store.lock()?;
                let record = Descriptor { owner, id: id.clone(), revision: 1, revoked: false, path: path.clone(),
                    commit, manifest, size, https, tls_dns_name, cert_sha256 };
                record.validate(owner, id)?;
                store.replace(&record, true)?;
                Ok(record)
            }
            SourceCmd::Inspect { id } => {
                let store = Store::open(profile, false)?;
                let _guard = store.lock()?;
                store.read(owner, id)
            }
            SourceCmd::Revoke { id, revision, approve } => {
                if !approve { return Err(denied()); }
                let store = Store::open(profile, false)?;
                let _guard = store.lock()?;
                let mut record = store.read(owner, id)?;
                if record.revoked || record.revision != *revision { return Err(denied()); }
                record.revoked = true;
                record.revision = 2;
                store.replace(&record, false)?;
                Ok(record)
            }
        }
    };
    match run.await {
        Ok(record) => {
            let value = serde_json::json!({"schema": JSON_SCHEMA, "source": record});
            sink.out(format!("{value}\n").as_bytes());
            0
        }
        Err(_) => fail(sink, EXIT_INVALID_INPUT, "source_authority_rejected", "来源授权未确认；检查本机身份、固定提交、来源或版本"),
    }
}
