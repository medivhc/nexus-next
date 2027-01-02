//! Local owner authority for immutable Workspace HTTPS sources. Registration
//! does not resolve or contact a URL. Not a network service or transfer API.
use crate::{Ctl, Sink, UnixCtl, fail, EXIT_DENIED, EXIT_INVALID_INPUT, JSON_SCHEMA};
use clap::Subcommand;
use nexus_core_proto::NodeId;
use nexus_drive_core::{Hash, path::{DrivePath, valid_part}};
use nexus_wire::{CtlRequest, CtlResponse, DriveRequest, DriveResponse};
use serde::{Deserialize, Serialize};
use std::{fs, io::{self, Read, Write}, os::{fd::AsRawFd, unix::fs::{MetadataExt, PermissionsExt}}, path::{Component, Path, PathBuf}};
use nix::fcntl::{Flock, FlockArg};
use rustix::fs::{self as at, OFlags, Mode, AtFlags, RenameFlags};
use rustix::io::Errno;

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
    /// Local profile inode identity; copies to another profile cannot grant access.
    pub profile_device: u64,
    pub profile_inode: u64,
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
    _profile: fs::File,
    _registry: fs::File,
    records: Vec<Descriptor>,
}
impl SourceGuard {
    pub fn descriptors(&self) -> &[Descriptor] { &self.records }
}

// Walk from the real root, never canonicalize through a symlink. A root-owned
// sticky parent (e.g. /tmp) may contain an owner-controlled directory; all
// other ancestors must be owned by root or this euid and unwritable by others.
fn trusted_profile(path: &Path) -> io::Result<fs::File> {
    if !path.is_absolute() { return Err(denied()); }
    let uid = rustix::process::geteuid().as_raw();
    let mut dir = fs::File::from(at::open("/", OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC, Mode::empty())?);
    let mut components = path.components();
    if components.next() != Some(Component::RootDir) { return Err(denied()); }
    let mut last = false;
    for part in components {
        let Component::Normal(name) = part else { return Err(denied()); };
        let m = dir.metadata()?;
        let mode = m.permissions().mode();
        let trusted_owner = m.uid() == 0 || m.uid() == uid;
        let sticky_root = m.uid() == 0 && mode & 0o1000 != 0;
        if !m.is_dir() || !trusted_owner || (mode & 0o022 != 0 && !sticky_root) { return Err(denied()); }
        dir = fs::File::from(at::openat(&dir, name, OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC, Mode::empty())?);
        last = true;
    }
    let m = dir.metadata()?;
    if !last || !m.is_dir() || m.uid() != uid || m.permissions().mode() & 0o7777 != 0o700 {
        return Err(denied());
    }
    Ok(dir)
}

struct Store { dir: fs::File, uid: u32, profile_device: u64, profile_inode: u64 }
impl Store {
    fn open(profile: &fs::File, create: bool) -> io::Result<Self> {
        let uid = rustix::process::geteuid().as_raw();
        let m = profile.metadata()?;
        if !m.is_dir() || m.uid() != uid || m.permissions().mode() & 0o7777 != 0o700 { return Err(denied()); }
        let profile_device = m.dev();
        let profile_inode = m.ino();
        let name = "workspace-source-authority-v1";
        if create {
            match at::mkdirat(profile, name, Mode::from_raw_mode(0o700)) {
                Ok(()) => profile.sync_all()?,
                Err(Errno::EXIST) => {},
                Err(e) => return Err(e.into()),
            }
        }
        let dir = fs::File::from(at::openat(profile, name, OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC, Mode::empty())?);
        let m = dir.metadata()?;
        if !m.is_dir() || m.uid() != uid || m.permissions().mode() & 0o7777 != 0o700 { return Err(denied()); }
        Ok(Self { dir, uid, profile_device, profile_inode })
    }
    fn check_file(&self, f: &fs::File) -> io::Result<()> {
        let m = f.metadata()?;
        if !m.is_file() || m.uid() != self.uid || m.nlink() != 1 || m.permissions().mode() & 0o7777 != 0o600 {
            return Err(denied());
        }
        Ok(())
    }
    fn open_file(&self, name: &str, flags: OFlags) -> io::Result<fs::File> {
        let f = fs::File::from(at::openat(&self.dir, name, flags | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC, Mode::from_raw_mode(0o600))?);
        self.check_file(&f)?;
        Ok(f)
    }
    fn lock(&self) -> io::Result<Flock<fs::File>> {
        let f = self.open_file(".lock", OFlags::RDWR | OFlags::CREATE)?;
        Flock::lock(f, FlockArg::LockExclusiveNonblock)
            .map_err(|(_, e)| io::Error::from_raw_os_error(e as i32))
    }
    fn filename(id: &str) -> io::Result<String> {
        if !valid_id(id) { return Err(denied()); }
        Ok(format!("{id}.json"))
    }
    fn read(&self, owner: NodeId, id: &str) -> io::Result<Descriptor> {
        let f = self.open_file(&Self::filename(id)?, OFlags::RDONLY)?;
        let mut bytes = Vec::new();
        f.take(MAX_RECORD as u64 + 1).read_to_end(&mut bytes)?;
        if bytes.len() > MAX_RECORD { return Err(denied()); }
        let record: Descriptor = serde_json::from_slice(&bytes).map_err(|_| denied())?;
        record.validate(owner, id)?;
        if record.profile_device != self.profile_device || record.profile_inode != self.profile_inode { return Err(denied()); }
        Ok(record)
    }
    fn replace(&self, record: &Descriptor, create: bool) -> io::Result<()> {
        let dest = Self::filename(&record.id)?;
        let bytes = serde_json::to_vec(record).map_err(|_| denied())?;
        if bytes.len() > MAX_RECORD { return Err(denied()); }
        let temp = ".pending";
        match self.open_file(temp, OFlags::RDONLY) {
            Ok(_) => at::unlinkat(&self.dir, temp, AtFlags::empty())?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {},
            Err(e) => return Err(e),
        }
        if create {
            match at::statat(&self.dir, dest.as_str(), AtFlags::SYMLINK_NOFOLLOW) {
                Ok(_) => return Err(denied()),
                Err(Errno::NOENT) => {},
                Err(e) => return Err(e.into()),
            }
            // Bounded enumeration of the pinned descriptor, never a reopened path.
            let mut count = 0;
            for entry in at::Dir::read_from(&self.dir)? {
                let entry = entry?;
                let name = entry.file_name().to_bytes();
                if name == b"." || name == b".." || name == b".lock" { continue; }
                count += 1;
                if count >= MAX_RECORDS { return Err(denied()); }
            }
        }
        let mut f = self.open_file(temp, OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL)?;
        f.write_all(&bytes)?;
        f.sync_all()?;
        if create {
            // Even an unexpected competing writer cannot overwrite registration.
            at::renameat_with(&self.dir, temp, &self.dir, dest.as_str(), RenameFlags::NOREPLACE)?;
        } else {
            at::renameat(&self.dir, temp, &self.dir, dest.as_str())?;
        }
        self.dir.sync_all()
    }
}

/// Revalidate exact registered descriptor and pinned native metadata, then
/// retain the registry lock across publication. This function never dials.
pub fn hold_current(profile: &Path, owner: NodeId, expected: &Descriptor,
    request: &crate::drive::PrivateSourceRequest<'_>) -> io::Result<SourceGuard> {
    hold_current_batch(profile, owner, &[(expected, request)])
}

/// Validate all staged files under a single registry lock. Acquiring
/// one lock per file would conflict with this process's own earlier lock.
pub fn hold_current_batch(profile: &Path, owner: NodeId,
    requests: &[(&Descriptor, &crate::drive::PrivateSourceRequest<'_>)]) -> io::Result<SourceGuard> {
    let pinned = trusted_profile(profile)?;
    hold_current_batch_pinned(pinned, owner, requests)
}

fn hold_current_batch_pinned(pinned: fs::File, owner: NodeId,
    requests: &[(&Descriptor, &crate::drive::PrivateSourceRequest<'_>)]) -> io::Result<SourceGuard> {
    if requests.is_empty() || requests.len() > MAX_RECORDS { return Err(denied()); }
    let store = Store::open(&pinned, false)?;
    let lock = store.lock()?;
    let mut records = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for &(expected, request) in requests {
        if !seen.insert(&expected.id) { return Err(denied()); }
        let record = store.read(owner, &expected.id)?;
        if record.revoked || &record != expected || record.path != request.path
            || record.commit != request.commit || record.manifest != request.content.to_string()
            || record.size != request.size { return Err(denied()); }
        records.push(record);
    }
    Ok(SourceGuard { _lock: lock, _profile: pinned, _registry: store.dir, records })
}

/// Local app adapter context. A live owner is derived from the already-pinned
/// private profile control socket, never from a caller ID or descriptor JSON.
/// The context retains the directory FD for all descriptor reads and locking.
pub struct PinnedSourceAuthority {
    profile: fs::File,
    ctl: UnixCtl,
    owner: NodeId,
}
impl PinnedSourceAuthority {
    pub async fn open(profile: fs::File) -> io::Result<Self> {
        let m = profile.metadata()?;
        if !m.is_dir() || m.uid() != rustix::process::geteuid().as_raw()
            || m.permissions().mode() & 0o7777 != 0o700 { return Err(denied()); }
        let socket = PathBuf::from(format!("/proc/self/fd/{}/ctl.sock", profile.as_raw_fd()));
        let ctl = UnixCtl::at_socket(socket, None);
        let owner = enrolled_owner(&ctl).await?;
        Ok(Self { profile, ctl, owner })
    }

    pub fn control(&self) -> &UnixCtl { &self.ctl }

    /// Open a one-shot egress grant only by identifier in the pinned owner profile.
    /// This is local owner trust, not an authorization granted by a source manifest.
    #[cfg(target_os = "linux")]
    pub(crate) async fn open_bound_egress(profile: &Path, id: &str) -> io::Result<(Self, Vec<u8>)> {
        let profile = trusted_profile(profile)?;
        let bytes = read_bound_egress_policy(&profile, id)?;
        let ctx = Self::open(profile).await?;
        Ok((ctx, bytes))
    }

    /// Resolve the explicitly selected ID/revision against live pinned Workspace
    /// metadata before any external network operation. Registration URL and
    /// certificate identity come exclusively from the trusted local registry.
    pub async fn resolve(&self, identity: &crate::drive::PrivateSourceIdentity, path: &str, commit: &str)
        -> io::Result<Descriptor> {
        let commit = full_hash(commit)?;
        let (manifest, size) = pinned_file(&self.ctl, path, &commit).await?;
        if enrolled_owner(&self.ctl).await? != self.owner { return Err(denied()); }
        let store = Store::open(&self.profile, false)?;
        let _guard = store.lock()?;
        let record = store.read(self.owner, identity.id())?;
        if record.revoked || record.revision != identity.revision() || record.path != path
            || record.commit != commit || record.manifest != manifest || record.size != size {
            return Err(denied());
        }
        Ok(record)
    }

    /// Exact descriptor recheck under the pinned registry's mutation lock.
    /// Caller must additionally hold its network/service generation guard
    /// across final publication and revalidate the live owner before acquiring it.
    pub fn hold_current(&self, expected: &Descriptor,
        request: &crate::drive::PrivateSourceRequest<'_>) -> io::Result<SourceGuard> {
        hold_current_batch_pinned(self.profile.try_clone()?, self.owner, &[(expected, request)])
    }

    /// Recheck live enrolled owner and exactly one registered immutable file
    /// before synchronous publication, even when every byte was recovered.
    /// Does not retain a lock; the adapter must acquire hold_current again
    /// with its task and Network generation guards immediately before rename.
    pub async fn verify_before_publication(&self, expected: &Descriptor,
        requests: &[crate::drive::PrivateSourceRequest<'_>]) -> io::Result<()> {
        let [request] = requests else { return Err(denied()); };
        self.owner_current().await?;
        drop(self.hold_current(expected, request)?);
        Ok(())
    }

    pub async fn owner_current(&self) -> io::Result<()> {
        if enrolled_owner(&self.ctl).await? != self.owner { return Err(denied()); }
        Ok(())
    }
}

// No arbitrary path or inherited environment lookup. Inspect an O_PATH,
// no-follow descriptor before opening any body; never open a FIFO/device.
#[cfg(target_os = "linux")]
fn read_bound_egress_policy(profile: &fs::File, id: &str) -> io::Result<Vec<u8>> {
    const CAP: u64 = 64 * 1024;
    if !valid_id(id) { return Err(denied()); }
    let name = format!("bound-egress-{id}.json");
    let pinned = fs::File::from(at::openat(profile, name.as_str(),
        OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC, Mode::empty())?);
    let allowed = |meta: &fs::Metadata| meta.is_file() &&
        meta.uid() == rustix::process::geteuid().as_raw() &&
        meta.permissions().mode() & 0o7777 == 0o600 && meta.nlink() == 1 && meta.len() <= CAP;
    let meta = pinned.metadata()?;
    if !allowed(&meta) { return Err(denied()); }
    // The kernel procfd points to this exact inspected inode, not the name
    // in the profile; it cannot be substituted by a directory entry rename.
    let fd_path = format!("/proc/self/fd/{}", pinned.as_raw_fd());
    let file = fs::File::from(at::open(fd_path.as_str(),
        OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC, Mode::empty())?);
    let opened = file.metadata()?;
    if !allowed(&opened) || opened.dev() != meta.dev() || opened.ino() != meta.ino() {
        return Err(denied());
    }
    let mut bytes = Vec::new();
    file.take(CAP + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > CAP { return Err(denied()); }
    Ok(bytes)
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
    let pinned = match trusted_profile(profile) {
        Ok(pinned) => pinned,
        Err(_) => return fail(sink, EXIT_INVALID_INPUT, "source_authority_rejected", "来源授权未确认；检查本机身份、固定提交、来源或版本"),
    };
    run_owner_pinned(pinned, cmd, sink).await
}

/// App-private Android entry. Caller is the trusted local Activity, not an RPC.
/// The passed directory descriptor is already opened inside the app sandbox.
/// Recheck its UID/mode before even contacting its owner control socket.
pub async fn run_owner_pinned(pinned: fs::File, cmd: &SourceCmd, sink: &mut impl Sink) -> i32 {
    let run = async {
        let context = PinnedSourceAuthority::open(pinned).await?;
        let ctl = context.control();
        let owner = context.owner;
        let pinned = &context.profile;
        match cmd {
            SourceCmd::Register { id, path, at, https, cert_sha256, approve } => {
                if !approve || !valid_id(id) { return Err(denied()); }
                let commit = full_hash(at)?;
                let (https, tls_dns_name) = https_identity(https)?;
                let cert_sha256 = full_hash(cert_sha256)?;
                let (manifest, size) = pinned_file(ctl, path, &commit).await?;
                if enrolled_owner(ctl).await? != owner { return Err(denied()); }
                let store = Store::open(pinned, true)?;
                let _guard = store.lock()?;
                let record = Descriptor { owner, profile_device: store.profile_device, profile_inode: store.profile_inode,
                    id: id.clone(), revision: 1, revoked: false, path: path.clone(),
                    commit, manifest, size, https, tls_dns_name, cert_sha256 };
                record.validate(owner, id)?;
                store.replace(&record, true)?;
                Ok(record)
            }
            SourceCmd::Inspect { id } => {
                let store = Store::open(pinned, false)?;
                let _guard = store.lock()?;
                store.read(owner, id)
            }
            SourceCmd::Revoke { id, revision, approve } => {
                if !approve { return Err(denied()); }
                let store = Store::open(pinned, false)?;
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

#[cfg(all(test, target_os = "linux"))]
#[test]
fn bound_egress_policy_reader_rejects_non_owner_shape() {
    use std::os::unix::fs::symlink;
    let temp = tempfile::tempdir().unwrap();
    let profile = temp.path().join("profile");
    fs::create_dir(&profile).unwrap();
    fs::set_permissions(&profile, fs::Permissions::from_mode(0o700)).unwrap();
    let pinned = trusted_profile(&profile).unwrap();
    let file = profile.join("bound-egress-good.json");
    fs::write(&file, b"{}").unwrap();
    fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(read_bound_egress_policy(&pinned, "good").unwrap(), b"{}");
    assert!(read_bound_egress_policy(&pinned, "../good").is_err());
    assert!(read_bound_egress_policy(&pinned, "missing").is_err());
    fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(read_bound_egress_policy(&pinned, "good").is_err());
    fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
    let alias = profile.join("bound-egress-alias.json");
    symlink(&file, &alias).unwrap();
    assert!(read_bound_egress_policy(&pinned, "alias").is_err());
    let link = profile.join("bound-egress-link.json");
    fs::hard_link(&file, &link).unwrap();
    assert!(read_bound_egress_policy(&pinned, "link").is_err());
    assert!(read_bound_egress_policy(&pinned, "good").is_err());
    fs::remove_file(link).unwrap();
    fs::write(&file, vec![0; 64 * 1024 + 1]).unwrap();
    assert!(read_bound_egress_policy(&pinned, "good").is_err());
    fs::create_dir(profile.join("bound-egress-dir.json")).unwrap();
    assert!(read_bound_egress_policy(&pinned, "dir").is_err());
}

#[cfg(test)]
mod path_tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn nofollow_private_profile_and_pinned_registry() {
        let parent = tempfile::tempdir().unwrap();
        let profile = parent.path().join("profile");
        fs::create_dir(&profile).unwrap();
        fs::set_permissions(&profile, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(parent.path(), fs::Permissions::from_mode(0o777)).unwrap();
        assert!(trusted_profile(&profile).is_err());
        fs::set_permissions(parent.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let alias = parent.path().join("alias");
        symlink(&profile, &alias).unwrap();
        assert!(trusted_profile(&alias).is_err());
        let pinned = trusted_profile(&profile).unwrap();
        let store = Store::open(&pinned, true).unwrap();
        let old = profile.join("workspace-source-authority-v1");
        let displaced = profile.join("displaced");
        fs::rename(&old, &displaced).unwrap();
        fs::create_dir(&old).unwrap();
        fs::set_permissions(&old, fs::Permissions::from_mode(0o700)).unwrap();
        let _lock = store.lock().unwrap();
        let mut payload = store.open_file("marker", OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL).unwrap();
        payload.write_all(b"pinned").unwrap();
        assert_eq!(fs::read(displaced.join("marker")).unwrap(), b"pinned");
        assert!(!old.join("marker").exists());
        assert!(!old.join(".lock").exists());
    }
}
