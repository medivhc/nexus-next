//! Private, opt-in own-Device intent persistence. No transport or UI dispatch.
//! Linux/Android only; caller supplies a trusted pinned owner profile descriptor.
//! A returned PreparedSubmit means Unconfirmed was synced before exposing bytes.
//! Future transport MUST implement independently root-pinned Owner V2.

use nexus_core_proto::{NodeId, PublicKey, task_authority::{OwnerReply, OwnerRequest},
    task_authority_client::{Attempt, Intent, Profile, Session, MAX_INTENT_BYTES}};
use nix::fcntl::{Flock, FlockArg};
use rustix::fs::{self as at, AtFlags, Mode, OFlags, RenameFlags};
use rustix::io::Errno;
use std::{fs, io::{self, Read, Write}, os::unix::fs::{MetadataExt, PermissionsExt}};

const STORE: &str = "task-authority-intents-v1";
const MAGIC: &[u8; 8] = b"NXTASKI1";
const HEADER: usize = 88;
const MAX_RECORDS: usize = 64;

fn denied() -> io::Error { io::Error::new(io::ErrorKind::PermissionDenied, "task intent rejected") }
fn valid_id(id: &str) -> bool {
    id.len() == 64 && id.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

pub struct IntentStore {
    dir: fs::File,
    uid: u32,
    profile_device: u64,
    profile_inode: u64,
}

pub struct PreparedSubmit {
    id: String,
    attempt: Attempt,
    profile_device: u64,
    profile_inode: u64,
}

impl PreparedSubmit {
    pub fn authority(&self) -> NodeId { self.attempt.authority() }
    pub fn root(&self) -> PublicKey { self.attempt.root() }
    pub fn request(&self) -> OwnerRequest { self.attempt.request() }
}

impl IntentStore {
    /// The caller obtains this descriptor from a trusted local profile manager;
    /// do not reopen names from a request or pass caller-chosen file descriptors.
    /// Assumes same-euid local code is trusted (not an OS sandbox).
    pub fn open(profile: &fs::File) -> io::Result<Self> {
        let uid = rustix::process::geteuid().as_raw();
        let m = profile.metadata()?;
        if !m.is_dir() || m.uid() != uid || m.permissions().mode() & 0o7777 != 0o700 {
            return Err(denied());
        }
        let profile_device = m.dev();
        let profile_inode = m.ino();
        match at::mkdirat(profile, STORE, Mode::from_raw_mode(0o700)) {
            Ok(()) => {},
            Err(Errno::EXIST) => {},
            Err(e) => return Err(e.into()),
        }
        profile.sync_all()?;
        let dir = fs::File::from(at::openat(profile, STORE,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC, Mode::empty())?);
        let m = dir.metadata()?;
        if !m.is_dir() || m.uid() != uid || m.permissions().mode() & 0o7777 != 0o700 {
            return Err(denied());
        }
        Ok(Self { dir, uid, profile_device, profile_inode })
    }

    fn file(&self, name: &str, flags: OFlags) -> io::Result<fs::File> {
        let f = fs::File::from(at::openat(&self.dir, name,
            flags | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC, Mode::from_raw_mode(0o600))?);
        let m = f.metadata()?;
        if !m.is_file() || m.uid() != self.uid || m.nlink() != 1 || m.permissions().mode() & 0o7777 != 0o600 {
            return Err(denied());
        }
        Ok(f)
    }

    fn lock(&self) -> io::Result<Flock<fs::File>> {
        Flock::lock(self.file(".lock", OFlags::RDWR | OFlags::CREATE)?, FlockArg::LockExclusiveNonblock)
            .map_err(|(_, e)| io::Error::from_raw_os_error(e as i32))
    }

    fn filename(id: &str) -> io::Result<String> {
        if !valid_id(id) { return Err(denied()); }
        Ok(format!("{id}.json"))
    }

    fn load_locked(&self, id: &str, expected: Profile) -> io::Result<Intent> {
        let name = Self::filename(id)?;
        let mut bytes = Vec::new();
        self.file(&name, OFlags::RDONLY)?.take((HEADER + MAX_INTENT_BYTES + 1) as u64)
            .read_to_end(&mut bytes)?;
        if bytes.len() < HEADER || bytes.len() > HEADER + MAX_INTENT_BYTES
            || &bytes[..8] != MAGIC || bytes[8..16] != self.profile_device.to_le_bytes()
            || bytes[16..24] != self.profile_inode.to_le_bytes()
            || &bytes[24..88] != id.as_bytes() {
            return Err(denied());
        }
        let intent = Intent::decode(&bytes[HEADER..]).map_err(|_| denied())?;
        if intent.pins().0 != expected { return Err(denied()); }
        Ok(intent)
    }

    fn persist_locked(&self, id: &str, intent: &Intent, create: bool) -> io::Result<()> {
        let name = Self::filename(id)?;
        let payload = intent.encode().map_err(|_| denied())?;
        // Fixed staging name, serialized by owner-private flock. Fail closed
        // on symlinks, malformed file permissions, or untrusted leftovers.
        match self.file(".pending", OFlags::RDONLY) {
            Ok(_) => at::unlinkat(&self.dir, ".pending", AtFlags::empty())?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {},
            Err(e) => return Err(e),
        }
        if create {
            let mut count = 0;
            for entry in at::Dir::read_from(&self.dir)? {
                let entry = entry?;
                let n = entry.file_name().to_bytes();
                if n == b"." || n == b".." || n == b".lock" { continue; }
                count += 1;
                if count >= MAX_RECORDS { return Err(denied()); }
            }
        } else {
            // Check existing target has not become an unsafe file.
            self.file(&name, OFlags::RDONLY)?;
        }
        let mut f = self.file(".pending", OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL)?;
        f.write_all(MAGIC)?;
        f.write_all(&self.profile_device.to_le_bytes())?;
        f.write_all(&self.profile_inode.to_le_bytes())?;
        f.write_all(id.as_bytes())?;
        f.write_all(&payload)?;
        f.sync_all()?;
        if create {
            at::renameat_with(&self.dir, ".pending", &self.dir, name.as_str(), RenameFlags::NOREPLACE)?;
        } else {
            at::renameat(&self.dir, ".pending", &self.dir, name.as_str())?;
        }
        self.dir.sync_all()
    }

    /// Caller supplies a fresh intent-ID and stable authority idempotency key.
    /// No overwrite of an existing draft or receipt, even on duplicate clicks.
    pub fn create(&self, id: &str, expected: Profile, intent: &Intent) -> io::Result<()> {
        if intent.pins().0 != expected || intent.is_unconfirmed() || intent.confirmed_id().is_some() {
            return Err(denied());
        }
        let _guard = self.lock()?;
        self.persist_locked(id, intent, true)
    }

    pub fn load(&self, id: &str, expected: Profile) -> io::Result<Intent> {
        let _guard = self.lock()?;
        self.load_locked(id, expected)
    }

    /// Bounded owner-private list; corrupted records fail closed instead of being
    /// silently reported as missing. All entries are loaded against the same pinned profile.
    pub fn list(&self, expected: Profile) -> io::Result<Vec<(String, Intent)>> {
        let _guard = self.lock()?;
        let mut out = Vec::new();
        for entry in at::Dir::read_from(&self.dir)? {
            let entry = entry?;
            let n = entry.file_name().to_bytes();
            if n == b"." || n == b".." || n == b".lock" || n == b".pending" { continue; }
            if out.len() >= MAX_RECORDS { return Err(denied()); }
            let n = std::str::from_utf8(n).map_err(|_| denied())?;
            let id = n.strip_suffix(".json").ok_or_else(denied)?;
            out.push((id.to_owned(), self.load_locked(id, expected)?));
        }
        out.sort_by(|a,b| a.0.cmp(&b.0));
        Ok(out)
    }

    /// Atomically publish and sync Unconfirmed before the request can escape.
    /// A failed or ambiguous sync returns no dispatch; an explicit same-key
    /// retry is safe after loading persisted state.
    pub fn prepare(&self, id: &str, current: Session, confirmed: bool) -> io::Result<PreparedSubmit> {
        let _guard = self.lock()?;
        let mut intent = self.load_locked(id, current.profile)?;
        let attempt = intent.begin(current, confirmed).map_err(|_| denied())?;
        self.persist_locked(id, &intent, false)?;
        Ok(PreparedSubmit { id: id.into(), attempt, profile_device: self.profile_device, profile_inode: self.profile_inode })
    }

    /// Accept only a future root-pinned authenticated Owner V2 response.
    /// No lock crosses network waits; after reacquisition the core rejects
    /// mismatched attempts/profile. Failure to persist never exposes success.
    pub fn accept(&self, prepared: PreparedSubmit, current: Session,
        authenticated_root: PublicKey, authenticated_authority: NodeId,
        reply: Option<OwnerReply>) -> io::Result<String> {
        let _guard = self.lock()?;
        if prepared.profile_device != self.profile_device || prepared.profile_inode != self.profile_inode {
            return Err(denied());
        }
        let mut intent = self.load_locked(&prepared.id, current.profile)?;
        let id = intent.accept_reply(prepared.attempt, current, authenticated_root, authenticated_authority, reply)
            .map_err(|_| denied())?.to_string();
        self.persist_locked(&prepared.id, &intent, false)?;
        Ok(id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nexus_core_proto::{Timestamp, job::{Job, DEFAULT_TTL_MS}, task_authority::Receipt};
    use std::os::unix::fs::symlink;

    fn profile() -> Profile {
        Profile { id: [1;32], root: PublicKey([2;32]), owner: NodeId([3;32]) }
    }
    fn session(generation: u64) -> Session { Session { profile: profile(), generation } }
    fn intent() -> Intent {
        Intent::new(profile(), NodeId([4;32]), NodeId([5;32]), "stable".into(), b"echo".to_vec(), DEFAULT_TTL_MS).unwrap()
    }
    fn id() -> String { "a".repeat(64) }
    #[test]
    fn owner_list_reopens_drafts_and_rejects_corruption() {
        use std::os::unix::fs::PermissionsExt;
        let tmp=tempfile::tempdir().unwrap();
        std::fs::set_permissions(tmp.path(),std::fs::Permissions::from_mode(0o700)).unwrap();
        let fd=std::fs::File::open(tmp.path()).unwrap();
        let store=IntentStore::open(&fd).unwrap();
        store.create(&id(),profile(),&intent()).unwrap();
        let rows=store.list(profile()).unwrap();
        assert_eq!(rows.len(),1);
        assert_eq!(rows[0].0,id());
        assert!(!rows[0].1.is_unconfirmed());
        drop(store);
        let reopened=IntentStore::open(&fd).unwrap();
        assert_eq!(reopened.list(profile()).unwrap().len(),1);
        std::fs::write(tmp.path().join(STORE).join(format!("{}.json",id())),b"corrupt").unwrap();
        assert!(reopened.list(profile()).is_err());
    }
    fn receipt() -> Option<OwnerReply> {
        Some(OwnerReply::Receipt(Box::new(Receipt { authority: NodeId([4;32]), target: NodeId([5;32]),
            job: Job::new("b".repeat(64), "echo".into(), profile().owner.to_string(), b"echo".to_vec(),
                Some("stable".into()), Timestamp(1), DEFAULT_TTL_MS).unwrap() })))
    }
    fn fixture() -> (tempfile::TempDir, fs::File, IntentStore) {
        let tmp = tempfile::tempdir().unwrap();
        fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let profile = fs::File::open(tmp.path()).unwrap();
        let store = IntentStore::open(&profile).unwrap();
        (tmp, profile, store)
    }

    #[test]
    fn persisted_before_dispatch_and_restart_retries_same_key() {
        let (_tmp, dir, store) = fixture();
        let id = id();
        store.create(&id, profile(), &intent()).unwrap();
        let first = store.prepare(&id, session(1), true).unwrap();
        let req = first.request();
        let reopened = IntentStore::open(&dir).unwrap();
        assert!(reopened.load(&id, profile()).unwrap().is_unconfirmed());
        assert!(store.accept(first, session(1), profile().root, NodeId([4;32]), None).is_err());
        let retry = reopened.prepare(&id, session(2), true).unwrap();
        assert_eq!(retry.request(), req);
        assert_eq!(reopened.accept(retry, session(2), profile().root, NodeId([4;32]), receipt()).unwrap(), "b".repeat(64));
        assert_eq!(store.load(&id, profile()).unwrap().confirmed_id(), Some("b".repeat(64).as_str()));
        assert!(store.prepare(&id, session(2), true).is_err());
    }

    #[test]
    fn profile_switch_cannot_accept_or_rebind_late_response() {
        let (_tmp, _dir, store) = fixture();
        let id = id();
        store.create(&id, profile(), &intent()).unwrap();
        let attempt = store.prepare(&id, session(1), true).unwrap();
        let mut changed = session(2);
        changed.profile.root = PublicKey([9;32]);
        assert!(store.accept(attempt, changed, profile().root, NodeId([4;32]), receipt()).is_err());
        assert!(store.prepare(&id, changed, true).is_err());
        assert!(store.load(&id, profile()).unwrap().is_unconfirmed());
    }

    #[test]
    fn dispatch_not_exposed_when_staging_or_lock_fails() {
        let (tmp, _dir, store) = fixture();
        let id = id();
        store.create(&id, profile(), &intent()).unwrap();
        let guard = store.lock().unwrap();
        assert!(store.prepare(&id, session(1), true).is_err());
        drop(guard);
        let pending = tmp.path().join(STORE).join(".pending");
        symlink("/dev/null", &pending).unwrap();
        assert!(store.prepare(&id, session(1), true).is_err());
        assert!(!store.load(&id, profile()).unwrap().is_unconfirmed());
        fs::remove_file(pending).unwrap();
        assert!(store.prepare(&id, session(1), false).is_err());
        assert!(store.prepare(&id, session(1), true).is_ok());
    }

    #[test]
    fn no_overwrite_symlink_hardlink_or_copied_profile() {
        let (tmp, _dir, store) = fixture();
        let id = id();
        store.create(&id, profile(), &intent()).unwrap();
        assert!(store.create(&id, profile(), &intent()).is_err());
        assert!(store.load("../escape", profile()).is_err());
        let original = tmp.path().join(STORE).join(format!("{id}.json"));
        let (another, _other_dir, other) = fixture();
        let copy = another.path().join(STORE).join(format!("{id}.json"));
        fs::copy(&original, &copy).unwrap();
        fs::set_permissions(&copy, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(other.load(&id, profile()).is_err());
        let link = tmp.path().join(STORE).join(format!("{}.json", "c".repeat(64)));
        fs::hard_link(&original, &link).unwrap();
        assert!(store.load(&id, profile()).is_err());
        fs::remove_file(&link).unwrap();
        fs::copy(&original, &link).unwrap();
        fs::set_permissions(&link, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(store.load(&"c".repeat(64), profile()).is_err());
        fs::remove_file(&link).unwrap();
        symlink(&original, &link).unwrap();
        assert!(store.load(&"c".repeat(64), profile()).is_err());
        assert!(store.load(&id, profile()).is_ok());
    }
}
