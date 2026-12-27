//! Internal prerequisite for own-Device Task Authority activation. No dispatch,
//! UI, Agent or Web entry. Trusted owner code must call reserve/deactivate at
//! actual application lifecycle transitions, not when a worker callback arrives.
use crate::task_owner_context::PinnedOwnerContext;
use nexus_core_proto::task_authority_client::{Profile, Session};
use nix::fcntl::{Flock, FlockArg};
use rustix::fs::{self as at, Mode, OFlags, RenameFlags};
use std::{fs, io::{self, Read, Write}, os::unix::fs::{MetadataExt, PermissionsExt},
    sync::{Mutex, OnceLock, Arc}};

const ID: &str = "task-authority-profile-id-v1";
const STAGE: &str = ".task-authority-profile-id-v1.pending";
const LOCK: &str = ".task-authority-profile-id-v1.lock";
fn denied() -> io::Error { io::Error::new(io::ErrorKind::PermissionDenied, "task profile activation denied") }

fn private(profile: &fs::File) -> io::Result<(u64,u64)> {
    let m=profile.metadata()?;
    if !m.is_dir() || m.uid()!=rustix::process::geteuid().as_raw()
        || m.permissions().mode() & 0o7777 != 0o700 { return Err(denied()); }
    Ok((m.dev(),m.ino()))
}
fn record(profile: &fs::File, name: &str, flags: OFlags) -> io::Result<fs::File> {
    let f=fs::File::from(at::openat(profile,name,flags|OFlags::NOFOLLOW|OFlags::NONBLOCK|OFlags::CLOEXEC,Mode::from_raw_mode(0o600))?);
    let m=f.metadata()?;
    if !m.is_file() || m.uid()!=rustix::process::geteuid().as_raw() || m.nlink()!=1
        || m.permissions().mode() & 0o7777 != 0o600 { return Err(denied()); }
    Ok(f)
}
fn read_id(profile: &fs::File, device:u64,inode:u64)->io::Result<[u8;32]> {
    let file=record(profile,ID,OFlags::RDONLY)?;
    let mut v=Vec::new(); (&file).take(57).read_to_end(&mut v)?;
    if v.len()!=56 || &v[..8]!=b"NXTAPID1" || v[8..16]!=device.to_le_bytes() || v[16..24]!=inode.to_le_bytes() { return Err(denied()); }
    let mut id=[0;32]; id.copy_from_slice(&v[24..]);
    if id==[0;32] {return Err(denied());}
    file.sync_all()?; profile.sync_all()?; Ok(id)
}
/// Persist identity before use; a copied record at a new directory inode is
/// never adopted. A leftover staging file fails closed pending owner repair.
fn stable_id(profile:&fs::File)->io::Result<[u8;32]> {
    let (device,inode)=private(profile)?;
    let _guard=Flock::lock(record(profile,LOCK,OFlags::RDWR|OFlags::CREATE)?,FlockArg::LockExclusiveNonblock)
        .map_err(|(_,e)|io::Error::from_raw_os_error(e as i32))?;
    match read_id(profile,device,inode) {
        Ok(id)=>return Ok(id),
        Err(e) if e.kind()==io::ErrorKind::NotFound=>{},
        Err(e)=>return Err(e),
    }
    let mut id=[0;32]; getrandom::fill(&mut id).map_err(|_|denied())?;
    if id==[0;32] {return Err(denied());}
    let mut f=record(profile,STAGE,OFlags::WRONLY|OFlags::CREATE|OFlags::EXCL)?;
    f.write_all(b"NXTAPID1")?; f.write_all(&device.to_le_bytes())?; f.write_all(&inode.to_le_bytes())?;
    f.write_all(&id)?; f.sync_all()?;
    at::renameat_with(profile,STAGE,profile,ID,RenameFlags::NOREPLACE)?;
    profile.sync_all()?;
    read_id(profile,device,inode)
}

// The opaque epoch is process-local and cannot be reconstructed from a request.
// Numeric generation is only passed to the inner intent codec after this check.
struct Epoch { generation:u64 }
struct Gate { next:u64, active:Option<Arc<Epoch>> }
impl Gate {
    fn reserve(&mut self)->io::Result<Arc<Epoch>> {
        self.active=None;
        self.next=self.next.checked_add(1).ok_or_else(denied)?;
        let e=Arc::new(Epoch{generation:self.next}); self.active=Some(e.clone()); Ok(e)
    }
    fn valid(&self,e:&Arc<Epoch>)->bool { self.active.as_ref().is_some_and(|a|Arc::ptr_eq(a,e)) }
}
struct Manager { gate:Gate, bound:Option<Bound> }
struct Bound { _profile:fs::File, session:Session, context:PinnedOwnerContext }
static MANAGER:OnceLock<Mutex<Manager>>=OnceLock::new();
fn manager()-> &'static Mutex<Manager> {
    MANAGER.get_or_init(||Mutex::new(Manager{gate:Gate{next:0,active:None},bound:None}))
}
/// Opaque pending ticket; dropped or stale ticket cannot publish a binding.
pub(crate) struct Activation { epoch:Arc<Epoch>, profile:fs::File }
pub(crate) struct Lease { epoch:Arc<Epoch> }

/// Call synchronously under actual owner lifecycle. A late async result must
/// finish this already-reserved ticket, never reserve one on callback.
pub(crate) fn reserve(profile:fs::File)->io::Result<Activation> {
    let mut m=manager().lock().map_err(|_|denied())?;
    m.bound=None; let epoch=m.gate.reserve()?;
    if private(&profile).is_err() {m.gate.active=None;return Err(denied());}
    Ok(Activation{epoch,profile})
}
pub(crate) fn deactivate()->io::Result<()> {
    let mut m=manager().lock().map_err(|_|denied())?;
    m.gate.active=None; m.bound=None; Ok(())
}
impl Activation {
    /// Read the exact owner/root/boot/roster context from this private pinned
    /// profile, not from a task, label, or network response.
    pub(crate) async fn finish(self)->io::Result<Lease> {
        let id=stable_id(&self.profile)?;
        let context=PinnedOwnerContext::open(self.profile.try_clone()?).await?;
        let initial=context.initial();
        context.current().await?;
        let mut m=manager().lock().map_err(|_|denied())?;
        if !m.gate.valid(&self.epoch) || m.bound.is_some() {return Err(denied());}
        let session=Session{profile:Profile{id,root:initial.root(),owner:initial.owner()},generation:self.epoch.generation};
        m.bound=Some(Bound{_profile:self.profile,session,context});
        Ok(Lease{epoch:self.epoch})
    }
}
impl Lease {
    /// Internal synchronous critical section for future prepare/receipt adapter.
    /// No await or network I/O inside closure. Transport must independently
    /// pin/recheck the daemon and bind actual send initiation under this gate;
    /// an opaque Lease alone is NOT authorization for later network dispatch.
    pub(crate) fn with_current<T>(&self, f:impl FnOnce(&fs::File,Session,&PinnedOwnerContext)->io::Result<T>)->io::Result<T> {
        let m=manager().lock().map_err(|_|denied())?;
        if !m.gate.valid(&self.epoch) {return Err(denied());}
        let b=m.bound.as_ref().ok_or_else(denied)?;
        f(&b._profile,b.session,&b.context)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn activation_aba_and_revoke_never_accept_retired_epoch() {
        let mut g=Gate{next:0,active:None};
        let a=g.reserve().unwrap(); let b=g.reserve().unwrap(); let again=g.reserve().unwrap();
        assert!(!g.valid(&a) && !g.valid(&b) && g.valid(&again));
        assert_ne!(a.generation,again.generation);
        g.active=None; assert!(!g.valid(&again));
        g.next=u64::MAX; assert!(g.reserve().is_err() && g.active.is_none());
    }
    fn dir(p:&std::path::Path)->fs::File {
        fs::set_permissions(p,fs::Permissions::from_mode(0o700)).unwrap();
        fs::File::open(p).unwrap()
    }
    #[test]
    fn stable_identity_reopens_but_rejects_copied_profile() {
        let a=tempfile::tempdir().unwrap(); let b=tempfile::tempdir().unwrap();
        let af=dir(a.path()); let bf=dir(b.path());
        let id=stable_id(&af).unwrap();
        assert_eq!(id,stable_id(&dir(a.path())).unwrap());
        fs::copy(a.path().join(ID),b.path().join(ID)).unwrap();
        fs::set_permissions(b.path().join(ID),fs::Permissions::from_mode(0o600)).unwrap();
        assert!(stable_id(&bf).is_err());
    }
    #[test]
    fn owner_profile_id_refuses_symlink_hardlink_and_partial_record() {
        use std::os::unix::fs::symlink;
        let a=tempfile::tempdir().unwrap();let f=dir(a.path());
        fs::write(a.path().join("foreign"),b"x").unwrap();
        symlink("foreign",a.path().join(ID)).unwrap();
        assert!(stable_id(&f).is_err());fs::remove_file(a.path().join(ID)).unwrap();
        fs::hard_link(a.path().join("foreign"),a.path().join(ID)).unwrap();
        assert!(stable_id(&f).is_err());fs::remove_file(a.path().join(ID)).unwrap();
        fs::write(a.path().join(ID),b"partial").unwrap();
        fs::set_permissions(a.path().join(ID),fs::Permissions::from_mode(0o600)).unwrap();
        assert!(stable_id(&f).is_err());
    }
}
