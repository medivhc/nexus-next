//! Internal prerequisite for own-Device Task Authority activation. No dispatch,
//! UI, Agent or Web entry. Trusted owner code must call reserve/deactivate at
//! actual application lifecycle transitions, not when a worker callback arrives.
use crate::task_owner_context::PinnedOwnerContext;
use crate::task_intent_store::{IntentStore, PreparedSubmit};
use nexus_core_proto::{NodeId, PublicKey, task_authority::{OwnerRequest, OwnerReply}};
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
struct Bound { _profile:fs::File, session:Session, context:Arc<PinnedOwnerContext> }
static MANAGER:OnceLock<Mutex<Manager>>=OnceLock::new();
fn manager()-> &'static Mutex<Manager> {
    MANAGER.get_or_init(||Mutex::new(Manager{gate:Gate{next:0,active:None},bound:None}))
}
/// Opaque pending ticket; dropped or stale ticket cannot publish a binding.
pub(crate) struct Activation { epoch:Arc<Epoch>, profile:fs::File }
pub(crate) struct Lease { epoch:Arc<Epoch> }

/// An unexported durable reservation bound to the exact process-local activation.
/// Request bytes cannot be obtained through this wrapper without checking the
/// activation again. This is not an actual transport or authorization grant.
pub(crate) struct ReservedSubmit {
    epoch: Arc<Epoch>,
    prepared: PreparedSubmit,
}
pub(crate) struct InFlightSubmit { reserved: ReservedSubmit }
impl ReservedSubmit {
    fn verify_epoch(&self, epoch: &Arc<Epoch>) -> io::Result<()> {
        if !Arc::ptr_eq(&self.epoch, epoch) { return Err(denied()); }
        Ok(())
    }
}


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
    fn publish(self,id:[u8;32],context:PinnedOwnerContext)->io::Result<Lease> {
        let initial=context.initial();
        let mut m=manager().lock().map_err(|_|denied())?;
        if !m.gate.valid(&self.epoch) || m.bound.is_some() {return Err(denied());}
        let session=Session{profile:Profile{id,root:initial.root(),owner:initial.owner()},generation:self.epoch.generation};
        m.bound=Some(Bound{_profile:self.profile,session,context:Arc::new(context)});
        Ok(Lease{epoch:self.epoch})
    }
}

// Narrow trusted app-runtime bridge. It cannot mint a new ticket from an async
// callback, expose a request, or claim the active profile from a task input.
// The caller supplies an already opened private directory descriptor taken
// from the actual application lifecycle; same-UID native code is trusted.
#[doc(hidden)]
pub struct AndroidOwnerActivation(Activation);

#[doc(hidden)]
pub fn begin_android_owner_runtime(profile:fs::File)->io::Result<AndroidOwnerActivation> {
    reserve(profile).map(AndroidOwnerActivation)
}
#[doc(hidden)]
pub fn retire_android_owner_runtime()->io::Result<()> {
    deactivate()
}
impl AndroidOwnerActivation {
    /// The daemon socket appears asynchronously after runtime startup. Keep
    /// only the original opaque ticket, retry reads (never a mutation), and
    /// stop on retirement or deadline. An unenrolled runtime fails closed.
    pub async fn ready(self)->io::Result<()> {
        let ticket=self.0;
        let id={
            let m=manager().lock().map_err(|_|denied())?;
            if !m.gate.valid(&ticket.epoch) {return Err(denied());}
            stable_id(&ticket.profile)?
        };
        let deadline=tokio::time::Instant::now()+std::time::Duration::from_secs(20);
        loop {
            {
                let m=manager().lock().map_err(|_|denied())?;
                if !m.gate.valid(&ticket.epoch) { return Err(denied()); }
            }
            let attempt=async {
                let ctx=PinnedOwnerContext::open(ticket.profile.try_clone()?).await?;
                ctx.current().await?;
                Ok::<_,io::Error>(ctx)
            };
            if let Ok(Ok(ctx))=tokio::time::timeout(std::time::Duration::from_secs(1),attempt).await {
                return ticket.publish(id,ctx).map(|_| ());
            }
            if tokio::time::Instant::now()>=deadline {return Err(denied());}
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
    }
}

// The trusted Android UI may use this owner-only seam after displaying all
// fields verbatim (escaped, no truncation). It is not an exported IPC, and
// same-UID app code is trusted. A preview never starts a dispatch.
#[derive(Clone, PartialEq, Eq)]
pub struct AndroidTaskView {
    pub intent_id: String,
    pub root: PublicKey,
    pub owner: NodeId,
    pub authority: NodeId,
    pub target: NodeId,
    pub input: Vec<u8>,
    pub ttl_ms: u64,
    pub state: AndroidTaskState,
}
#[derive(Clone, PartialEq, Eq)]
pub enum AndroidTaskState { Draft, Unconfirmed, AuthorityConfirmed(String) }

/// Opaque one-shot handle for the exact preview and activation. JNI must never
/// form this from a supplied generation, target, or bare confirmed boolean.
pub struct AndroidTaskConfirmation { lease: Lease, view: AndroidTaskView }

fn active_lease()->io::Result<Lease> {
    let m=manager().lock().map_err(|_|denied())?;
    if m.bound.is_none() { return Err(denied()); }
    Ok(Lease {epoch:m.gate.active.clone().ok_or_else(denied)?})
}
fn task_view(id:&str, intent:&nexus_core_proto::task_authority_client::Intent)->AndroidTaskView {
    let (profile,authority,target)=intent.pins();
    let state=match intent.confirmed_id() {
        Some(job)=>AndroidTaskState::AuthorityConfirmed(job.to_owned()),
        None if intent.is_unconfirmed()=>AndroidTaskState::Unconfirmed,
        None=>AndroidTaskState::Draft,
    };
    AndroidTaskView { intent_id:id.into(),root:profile.root,owner:profile.owner,
        authority,target,input:intent.input().to_vec(),ttl_ms:intent.ttl_ms(),state }
}
fn fresh_id()->io::Result<String> {
    let mut bytes=[0;32]; getrandom::fill(&mut bytes).map_err(|_|denied())?;
    if bytes==[0;32] {return Err(denied());}
    Ok(bytes.iter().map(|b|format!("{b:02x}")).collect::<Vec<_>>().join(""))
}

/// Persists a new local draft. No authority request occurs until the trusted
/// UI deliberately consumes its preview after a positive confirmation.
#[doc(hidden)]
pub async fn android_task_draft(authority:NodeId,target:NodeId,input:Vec<u8>,ttl_ms:u64)
    ->io::Result<AndroidTaskConfirmation> {
    let lease=active_lease()?;
    lease.check_daemon().await?;
    let id=fresh_id()?;
    let key=fresh_id()?;
    let view=lease.with_current(|profile,session,_|{
        let intent=nexus_core_proto::task_authority_client::Intent::new(
            session.profile,authority,target,key,input,ttl_ms).map_err(|_|denied())?;
        IntentStore::open(profile)?.create(&id,session.profile,&intent)?;
        Ok(task_view(&id,&intent))
    })?;
    Ok(AndroidTaskConfirmation{lease,view})
}

/// Reopen the exact persisted intent after restart, never create a new key.
#[doc(hidden)]
pub async fn android_task_preview(intent_id:&str)->io::Result<AndroidTaskConfirmation> {
    let lease=active_lease()?;
    lease.check_daemon().await?;
    let view=lease.with_current(|profile,session,_|{
        let intent=IntentStore::open(profile)?.load(intent_id,session.profile)?;
        Ok(task_view(intent_id,&intent))
    })?;
    Ok(AndroidTaskConfirmation{lease,view})
}
impl AndroidTaskConfirmation {
    pub fn view(&self)->&AndroidTaskView { &self.view }
    /// Only trusted foreground positive action may call this. Dismissal drops
    /// the object, leaving a draft/Unconfirmed intact. Confirmed means durable
    /// authority receipt, not that the target executed or the task completed.
    pub async fn submit(self)->io::Result<String> {
        if matches!(&self.view.state,AndroidTaskState::AuthorityConfirmed(_)) {return Err(denied());}
        let lease=self.lease;
        let view=self.view;
        let current=lease.with_current(|profile,session,_|{
            let intent=IntentStore::open(profile)?.load(&view.intent_id,session.profile)?;
            Ok(task_view(&view.intent_id,&intent))
        })?;
        if current!=view {return Err(denied());}
        let reserved=lease.reserve_submit(&view.intent_id,true).await?;
        lease.dispatch_reserved(reserved).await
    }
}

// A foreground screen owns one session, created on resume and permanently
// retired on pause/destroy/profile switch. No JNI registry yet: this seam is
// deliberately not callable from Web, MCP, daemon RPC or an Android Intent.
#[derive(Clone,Copy,PartialEq,Eq)]
enum ForegroundPhase { Pending, Ready, Presented }
struct ForegroundState {
    retired: bool,
    slot: Option<(Arc<()>, ForegroundPhase)>,
}
impl ForegroundState {
    fn begin(&mut self) -> io::Result<Arc<()>> {
        if self.retired { return Err(denied()); }
        let ticket = Arc::new(());
        self.slot = Some((ticket.clone(), ForegroundPhase::Pending));
        Ok(ticket)
    }
    fn matches(&self, ticket: &Arc<()>, phase: ForegroundPhase) -> bool {
        !self.retired && self.slot.as_ref().is_some_and(|(t,r)| Arc::ptr_eq(t,ticket) && *r==phase)
    }
    fn publish(&mut self, ticket: &Arc<()>) -> io::Result<()> {
        if !self.matches(ticket,ForegroundPhase::Pending) { return Err(denied()); }
        self.slot = Some((ticket.clone(), ForegroundPhase::Ready));
        Ok(())
    }
    fn present(&mut self, ticket: &Arc<()>) -> io::Result<()> {
        if !self.matches(ticket,ForegroundPhase::Ready) && !self.matches(ticket,ForegroundPhase::Presented) { return Err(denied()); }
        self.slot=Some((ticket.clone(),ForegroundPhase::Presented)); Ok(())
    }
    fn consume(&mut self, ticket: &Arc<()>) -> io::Result<()> {
        if !self.matches(ticket,ForegroundPhase::Presented) { return Err(denied()); }
        self.slot = None;
        Ok(())
    }
    fn dismiss(&mut self) { self.slot=None; }
    fn retire(&mut self) { self.dismiss(); self.retired=true; }
}

/// Trusted foreground screen lifetime. A new screen always needs a new object.
/// The eventual JNI bridge must keep this object private and never accept
/// arbitrary owner, generation, confirmed bool or profile path from WebView.
#[doc(hidden)]
pub struct AndroidForegroundTasks { state: Arc<Mutex<ForegroundState>> }
impl Default for AndroidForegroundTasks {
    fn default() -> Self { Self::new() }
}
impl AndroidForegroundTasks {
    pub fn new() -> Self {
        Self { state:Arc::new(Mutex::new(ForegroundState { retired:false, slot:None })) }
    }
    /// Reserve synchronously on foreground UI before starting async I/O.
    pub fn begin(&self) -> io::Result<AndroidPendingTask> {
        let ticket=self.state.lock().map_err(|_|denied())?.begin()?;
        Ok(AndroidPendingTask{ state:self.state.clone(),ticket })
    }
    /// Show only local durable status entries; no network submission or new keys.
    pub async fn list(&self) -> io::Result<String> {
        if self.state.lock().map_err(|_|denied())?.retired { return Err(denied()); }
        let lease=active_lease()?;
        lease.check_daemon().await?;
        let result=lease.with_current(|profile,session,_|{
            let rows=IntentStore::open(profile)?.list(session.profile)?;
            Ok(serde_json::Value::Array(rows.into_iter().map(|(id,intent)| {
                let view=task_view(&id,&intent);
                let (state,receipt)=match view.state {
                    AndroidTaskState::Draft=>("local_draft",None),
                    AndroidTaskState::Unconfirmed=>("unconfirmed_same_key_retry",None),
                    AndroidTaskState::AuthorityConfirmed(job)=>("authority_confirmed_not_executed",Some(job)),
                };
                serde_json::json!({"intent_id":id,"state":state,"authority_receipt_job_id":receipt})
            }).collect()).to_string())
        })?;
        if self.state.lock().map_err(|_|denied())?.retired { return Err(denied()); }
        Ok(result)
    }
    /// Cancel the currently shown/pending preview; no authority request.
    pub fn dismiss(&self) -> io::Result<()> {
        self.state.lock().map_err(|_|denied())?.dismiss(); Ok(())
    }
    /// Permanently invalidate this screen, including stale async completions.
    pub fn retire(&self) -> io::Result<()> {
        self.state.lock().map_err(|_|denied())?.retire(); Ok(())
    }
}
impl Drop for AndroidForegroundTasks {
    fn drop(&mut self) { let _=self.retire(); }
}

#[doc(hidden)]
pub struct AndroidPendingTask { state: Arc<Mutex<ForegroundState>>, ticket:Arc<()> }
impl AndroidPendingTask {
    fn pending(&self)->io::Result<()> {
        if !self.state.lock().map_err(|_|denied())?.matches(&self.ticket,ForegroundPhase::Pending) { return Err(denied()); }
        Ok(())
    }
    /// Persists a local draft only. If the screen retires during I/O, it may
    /// leave a local draft; the completion is rejected, never sent to authority.
    pub async fn draft(self,authority:NodeId,target:NodeId,input:Vec<u8>,ttl_ms:u64)
        ->io::Result<AndroidForegroundPreview> {
        self.pending()?;
        let confirmation=android_task_draft(authority,target,input,ttl_ms).await?;
        self.finish(confirmation)
    }
    pub async fn preview(self,intent_id:&str)->io::Result<AndroidForegroundPreview> {
        self.pending()?;
        let confirmation=android_task_preview(intent_id).await?;
        self.finish(confirmation)
    }
    fn finish(self, confirmation:AndroidTaskConfirmation)->io::Result<AndroidForegroundPreview> {
        self.state.lock().map_err(|_|denied())?.publish(&self.ticket)?;
        Ok(AndroidForegroundPreview { state:self.state,ticket:self.ticket,confirmation })
    }
}

fn task_display(view:&AndroidTaskView)->String {
    // ASCII-only exact reversible representation avoids rendering hidden,
    // bidi, NUL or control text as instructions. UI must display ALL fields;
    // hex input is the verbatim bytes, not a decoded/truncated approximation.
    let hex=|v:&[u8]|v.iter().map(|b|format!("{b:02x}")).collect::<Vec<_>>().join("");
    let (state,receipt)=match &view.state {
        AndroidTaskState::Draft=>("local_draft",None),
        AndroidTaskState::Unconfirmed=>("unconfirmed_same_key_retry",None),
        AndroidTaskState::AuthorityConfirmed(job)=>("authority_confirmed_not_executed",Some(job.as_str())),
    };
    serde_json::json!({"intent_id":view.intent_id,"root_hex":hex(&view.root.0),
        "owner_hex":hex(&view.owner.0),"authority_hex":hex(&view.authority.0),
        "target_hex":hex(&view.target.0),"capability":"echo",
        "input_hex":hex(&view.input),"input_length":view.input.len(),"ttl_ms":view.ttl_ms,
        "state":state,"authority_receipt_job_id":receipt}).to_string()
}

/// Exact preview bound to the current foreground lifetime and native owner
/// lease. The future Activity must display this full presentation and save
/// the intent ID before enabling the positive button. Not an IPC entry point.
#[doc(hidden)]
pub struct AndroidForegroundPreview {
    state: Arc<Mutex<ForegroundState>>, ticket:Arc<()>, confirmation:AndroidTaskConfirmation
}
impl AndroidForegroundPreview {
    pub fn presentation(&self)->io::Result<String> {
        let display=task_display(self.confirmation.view());
        self.state.lock().map_err(|_|denied())?.present(&self.ticket)?;
        Ok(display)
    }
    /// Call synchronously only on the trusted positive UI action, not from
    /// an async callback. Consumes the exact preview before handing the
    /// already-authorized action to a background worker. Native owner lease
    /// still rejects a changed activation before any authority mutation/send.
    pub fn approve(self)->io::Result<AndroidConfirmedTask> {
        if matches!(&self.confirmation.view().state,AndroidTaskState::AuthorityConfirmed(_)) { return Err(denied()); }
        self.state.lock().map_err(|_|denied())?.consume(&self.ticket)?;
        Ok(AndroidConfirmedTask(self.confirmation))
    }
}
#[doc(hidden)]
pub struct AndroidConfirmedTask(AndroidTaskConfirmation);
impl AndroidConfirmedTask {
    pub async fn dispatch(self)->io::Result<String> { self.0.submit().await }
}

#[cfg(test)]
mod foreground_task_tests {
    use super::*;
    fn state()->ForegroundState { ForegroundState { retired:false,slot:None } }
    #[test]
    fn replacement_and_dismissal_reject_stale_pending_and_ready_handles() {
        let mut s=state();
        let a=s.begin().unwrap(); let b=s.begin().unwrap();
        assert!(s.publish(&a).is_err());
        assert!(s.consume(&b).is_err());
        s.publish(&b).unwrap(); assert!(s.consume(&b).is_err()); s.present(&b).unwrap();
        assert!(s.publish(&b).is_err());
        s.dismiss();
        assert!(s.consume(&b).is_err());
        let c=s.begin().unwrap(); s.publish(&c).unwrap(); s.present(&c).unwrap();
        s.consume(&c).unwrap(); assert!(s.consume(&c).is_err());
    }
    #[test]
    fn retired_screen_cannot_reopen_or_publish_and_new_screen_has_distinct_ticket() {
        let mut s=state(); let old=s.begin().unwrap(); s.retire();
        assert!(s.begin().is_err()); assert!(s.publish(&old).is_err());
        let mut new=state(); let fresh=new.begin().unwrap();
        assert!(new.publish(&old).is_err()); new.publish(&fresh).unwrap(); new.present(&fresh).unwrap();
        new.retire(); assert!(new.consume(&fresh).is_err());
    }
    #[test]
    fn full_presentation_has_exact_escaped_bytes_and_distinct_receipt_state() {
        let mut v=AndroidTaskView {intent_id:"a".repeat(64),root:PublicKey([1;32]),owner:NodeId([2;32]),
            authority:NodeId([3;32]),target:NodeId([4;32]),input:vec![0,255,10,226,128,174],ttl_ms:1234,
            state:AndroidTaskState::Draft};
        let display=task_display(&v); let j:serde_json::Value=serde_json::from_str(&display).unwrap();
        assert!(display.is_ascii()); assert_eq!(j["input_hex"],"00ff0ae280ae");
        assert_eq!(j["input_length"],6);assert_eq!(j["target_hex"],"04".repeat(32));
        assert_eq!(j["ttl_ms"],1234);assert_eq!(j["capability"],"echo");assert_eq!(j["state"],"local_draft");
        v.state=AndroidTaskState::Unconfirmed;
        let j:serde_json::Value=serde_json::from_str(&task_display(&v)).unwrap();
        assert_eq!(j["state"],"unconfirmed_same_key_retry");assert!(j["authority_receipt_job_id"].is_null());
        v.state=AndroidTaskState::AuthorityConfirmed("b".repeat(64));
        let j:serde_json::Value=serde_json::from_str(&task_display(&v)).unwrap();
        assert_eq!(j["state"],"authority_confirmed_not_executed");
        assert_eq!(j["authority_receipt_job_id"],"b".repeat(64));
    }
}

impl Lease {

    // Snapshot the pinned context under the gate, release it for I/O, then
    // reacquire the gate before any durable mutation or request handoff.
    // Daemon boot/roster checks are a prerequisite, NOT atomic authorization
    // of a later RPC; the eventual Owner V2 must enforce these itself.
    async fn check_daemon(&self) -> io::Result<()> {
        let context = {
            let m = manager().lock().map_err(|_| denied())?;
            if !m.gate.valid(&self.epoch) { return Err(denied()); }
            m.bound.as_ref().ok_or_else(denied)?.context.clone()
        };
        context.current().await
    }

    /// Reconciliation uses only the original persisted intent ID. The caller
    /// cannot substitute a new authority, target, input, or idempotency key.
    pub(crate) async fn reserve_submit(&self, intent_id: &str, confirmed: bool) -> io::Result<ReservedSubmit> {
        self.check_daemon().await?;
        self.with_current(|profile, session, _| {
            let prepared = IntentStore::open(profile)?.prepare(intent_id, session, confirmed)?;
            Ok(ReservedSubmit { epoch: self.epoch.clone(), prepared })
        })
    }

    /// Only for the local authenticated transport adapter. The callback
    /// must initiate the actual send synchronously, not queue or return a request
    /// for later use. No network await, lifecycle reentry, or user callback here.
    /// A successful handoff is NOT a remote receipt. Never connect this
    /// method to Owner V1 or expose the callback to UI/API callers.
    pub(crate) async fn with_reserved_request(&self, reserved: ReservedSubmit,
        initiate: impl FnOnce(PublicKey, NodeId, OwnerRequest) -> io::Result<()>) -> io::Result<InFlightSubmit> {
        reserved.verify_epoch(&self.epoch)?;
        self.check_daemon().await?;
        self.with_current(|_, _, _| {
            reserved.verify_epoch(&self.epoch)?;
            initiate(reserved.prepared.root(), reserved.prepared.authority(), reserved.prepared.request())?;
            Ok(InFlightSubmit { reserved })
        })
    }

    /// Dedicated native transport. The connection itself carries no request.
    /// Write a bounded frame synchronously inside the activation gate; if the
    /// socket cannot absorb it, close it, keep Unconfirmed, and require explicit
    /// same-key reconciliation. Never spawn a delayed request writer.
    pub(crate) async fn dispatch_reserved(&self, reserved: ReservedSubmit) -> io::Result<String> {
        reserved.verify_epoch(&self.epoch)?;
        let context = {
            let m=manager().lock().map_err(|_|denied())?;
            if !m.gate.valid(&self.epoch) { return Err(denied()); }
            m.bound.as_ref().ok_or_else(denied)?.context.clone()
        };
        context.current().await?;
        let mut stream=tokio::time::timeout(std::time::Duration::from_secs(10),context.connect_bound()).await
            .map_err(|_|io::Error::new(io::ErrorKind::TimedOut,"Task Authority control connect uncertain"))??;
        tokio::time::timeout(std::time::Duration::from_secs(10),stream.writable()).await
            .map_err(|_|io::Error::new(io::ErrorKind::TimedOut,"Task Authority control write uncertain"))??;
        let initial=context.initial();
        let in_flight=self.with_reserved_request(reserved, |root,authority,request| {
            if root!=initial.root() { return Err(denied()); }
            let hello=nexus_wire::CtlHello { agent:None, request:initial.bound_request(authority,request) };
            let bytes=nexus_wire::encode(&hello).map_err(|_|denied())?;
            write_bound_frame(&stream,&bytes)
        }).await?;
        let response=tokio::time::timeout(std::time::Duration::from_secs(60),
            nexus_fabric::read_msg::<_,nexus_wire::CtlResponse>(&mut stream)).await
            .map_err(|_|io::Error::new(io::ErrorKind::TimedOut,"Task Authority receipt uncertain"))??;
        if let nexus_wire::CtlResponse::TaskAuthorityOwnerV2 { root,authority,reply }=response {
            return self.accept_submit(in_flight,root,authority,Some(reply)).await;
        }
        Err(denied())
    }

    /// Only the root-pinned native Owner V2 adapter can supply these
    /// authenticated values. Receipt persistence is inside the same activation
    /// gate; no successful return if the task stayed Unconfirmed. A changed
    /// daemon or retired activation conservatively leaves Unconfirmed.
    pub(crate) async fn accept_submit(&self, in_flight: InFlightSubmit,
        authenticated_root: PublicKey, authenticated_authority: NodeId,
        reply: Option<OwnerReply>) -> io::Result<String> {
        let reserved = in_flight.reserved;
        reserved.verify_epoch(&self.epoch)?;
        self.check_daemon().await?;
        self.with_current(|profile, session, _| {
            reserved.verify_epoch(&self.epoch)?;
            IntentStore::open(profile)?.accept(reserved.prepared, session,
                authenticated_root, authenticated_authority, reply)
        })
    }
    /// Internal synchronous critical section for future prepare/receipt adapter.
    /// No await or blocking network I/O inside closure. Transport must independently
    /// pin/recheck the daemon and bind actual send initiation under this gate;
    /// an opaque Lease alone is NOT authorization for later network dispatch.
    fn with_current<T>(&self, f:impl FnOnce(&fs::File,Session,&PinnedOwnerContext)->io::Result<T>)->io::Result<T> {
        let m=manager().lock().map_err(|_|denied())?;
        if !m.gate.valid(&self.epoch) {return Err(denied());}
        let b=m.bound.as_ref().ok_or_else(denied)?;
        f(&b._profile,b.session,&b.context)
    }
}
// The nonblocking write makes all actual write attempts while the gate is held.
// A partial frame on WouldBlock is abandoned; the daemon needs a complete
// framed hello to admit it. Even a completed frame is only Unconfirmed.
fn write_bound_frame(stream:&tokio::net::UnixStream,mut bytes:&[u8])->io::Result<()> {
    while !bytes.is_empty() {
        let n=stream.try_write(bytes)?;
        if n==0 {return Err(io::Error::new(io::ErrorKind::WriteZero,"Task Authority frame incomplete"));}
        bytes=&bytes[n..];
    }
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn android_owner_runtime_retires_pending_and_same_profile_restart() {
        use nexus_wire::{CtlHello,CtlRequest,CtlResponse};
        let tmp=tempfile::tempdir().unwrap();
        let profile=dir(tmp.path());
        let listener=tokio::net::UnixListener::bind(tmp.path().join("ctl.sock")).unwrap();
        let old=begin_android_owner_runtime(profile.try_clone().unwrap()).unwrap();
        retire_android_owner_runtime().unwrap();
        let pending=begin_android_owner_runtime(profile.try_clone().unwrap()).unwrap();
        assert!(old.ready().await.is_err()); // no old request can bind
        // Retire after the first real context response but before the pending
        // activation publishes. A same-directory replacement gets new ticket.
        let switched=async {
            let (mut stream,_)=listener.accept().await.unwrap();
            let _:CtlHello=nexus_fabric::read_msg(&mut stream).await.unwrap();
            let response=CtlResponse::TaskAuthorityOwnerContext {
                root:PublicKey([1;32]),owner:NodeId([2;32]),boot:[3;16],roster_generation:4 };
            nexus_fabric::write_msg(&mut stream,&response).await.unwrap();
            let (mut stream,_)=listener.accept().await.unwrap();
            let _:CtlHello=nexus_fabric::read_msg(&mut stream).await.unwrap();
            retire_android_owner_runtime().unwrap();
            let next=begin_android_owner_runtime(profile.try_clone().unwrap()).unwrap();
            nexus_fabric::write_msg(&mut stream,&response).await.unwrap();
            next
        };
        let (stale,current)=tokio::join!(pending.ready(),switched);
        assert!(stale.is_err());
        assert!(manager().lock().unwrap().bound.is_none());
        let server=|| async {
            for _ in 0..2 {
                let (mut stream,_)=listener.accept().await.unwrap();
                let hello=nexus_fabric::read_msg::<_,CtlHello>(&mut stream).await.unwrap();
                assert!(hello.agent.is_none() && matches!(hello.request,CtlRequest::TaskAuthorityOwnerContext));
                nexus_fabric::write_msg(&mut stream,&CtlResponse::TaskAuthorityOwnerContext {
                    root:PublicKey([1;32]),owner:NodeId([2;32]),boot:[3;16],roster_generation:4 }).await.unwrap();
            }
        };
        let (result,())=tokio::join!(current.ready(),server());
        result.unwrap();
        let (epoch,session)={
            let m=manager().lock().unwrap();
            (m.gate.active.clone().unwrap(),m.bound.as_ref().unwrap().session)
        };
        retire_android_owner_runtime().unwrap();
        let next=begin_android_owner_runtime(profile).unwrap();
        let (result,())=tokio::join!(next.ready(),server());
        result.unwrap();
        let m=manager().lock().unwrap();
        assert!(!m.gate.valid(&epoch));
        assert_eq!(m.bound.as_ref().unwrap().session.profile.id,session.profile.id);
        assert_ne!(m.bound.as_ref().unwrap().session.generation,session.generation);
        drop(m);
        retire_android_owner_runtime().unwrap();
    }
    // Only launched by the isolated real scenario with freshly enrolled peers.
    // Never registered as a CLI or Android endpoint.
    #[tokio::test]
    #[ignore = "requires disposable real owner/authority/target daemons"]
    async fn native_owner_dispatch_real_fixture() {
        use nexus_core_proto::job::DEFAULT_TTL_MS;
        let path=std::path::PathBuf::from(std::env::var_os("NEXUS_FIXTURE_OWNER_DIR").unwrap());
        let authority=std::env::var("NEXUS_FIXTURE_AUTHORITY").unwrap().parse::<NodeId>().unwrap();
        let target=std::env::var("NEXUS_FIXTURE_TARGET").unwrap().parse::<NodeId>().unwrap();
        let owner=std::env::var("NEXUS_FIXTURE_OWNER").unwrap().parse::<NodeId>().unwrap();
        let root=PublicKey(std::env::var("NEXUS_FIXTURE_ROOT").unwrap().parse::<NodeId>().unwrap().0);
        let pinned=fs::File::open(&path).unwrap();
        retire_android_owner_runtime().unwrap();
        begin_android_owner_runtime(pinned.try_clone().unwrap()).unwrap().ready().await.unwrap();
        let (old, identity)={
            let m=manager().lock().unwrap();
            (Lease {epoch:m.gate.active.clone().unwrap()},m.bound.as_ref().unwrap().session.profile)
        };
        assert_eq!(identity.owner,owner);
        assert_eq!(identity.root,root);
        let screen=AndroidForegroundTasks::new();
        let draft=screen.begin().unwrap().draft(authority,target,b"bound-owner-echo".to_vec(),DEFAULT_TTL_MS).await.unwrap();
        let id=draft.confirmation.view().intent_id.clone();
        let rows:serde_json::Value=serde_json::from_str(&screen.list().await.unwrap()).unwrap();
        assert_eq!(rows,serde_json::json!([{"intent_id":id,"state":"local_draft","authority_receipt_job_id":null}]));
        assert_eq!(draft.confirmation.view().owner,owner);
        assert_eq!(draft.confirmation.view().root,root);
        assert_eq!(draft.confirmation.view().authority,authority);
        assert_eq!(draft.confirmation.view().target,target);
        assert_eq!(draft.confirmation.view().input.as_slice(),b"bound-owner-echo");
        assert!(matches!(&draft.confirmation.view().state,AndroidTaskState::Draft));
        let shown:serde_json::Value=serde_json::from_str(&draft.presentation().unwrap()).unwrap();
        assert_eq!(shown["intent_id"],id);
        assert_eq!(shown["input_hex"],"626f756e642d6f776e65722d6563686f");
        screen.dismiss().unwrap(); assert!(draft.approve().is_err());
        let paused=screen.begin().unwrap().preview(&id).await.unwrap();
        paused.presentation().unwrap(); screen.retire().unwrap(); assert!(paused.approve().is_err());
        let screen=AndroidForegroundTasks::new();
        let before_switch=screen.begin().unwrap().preview(&id).await.unwrap();
        before_switch.presentation().unwrap();
        let stale_positive=before_switch.approve().unwrap();
        let store=IntentStore::open(&pinned).unwrap();
        assert!(old.reserve_submit(&id,false).await.is_err());
        assert!(!store.load(&id,identity).unwrap().is_unconfirmed());
        let stale=old.reserve_submit(&id,true).await.unwrap();
        assert!(store.load(&id,identity).unwrap().is_unconfirmed());
        retire_android_owner_runtime().unwrap();
        begin_android_owner_runtime(pinned.try_clone().unwrap()).unwrap().ready().await.unwrap();
        let (current, replacement)={
            let m=manager().lock().unwrap();
            (Lease {epoch:m.gate.active.clone().unwrap()},m.bound.as_ref().unwrap().session.profile)
        };
        assert_eq!(identity.id,replacement.id);
        assert!(!Arc::ptr_eq(&old.epoch,&current.epoch));
        assert!(current.dispatch_reserved(stale).await.is_err());
        assert!(store.load(&id,identity).unwrap().is_unconfirmed());
        assert!(stale_positive.dispatch().await.is_err());
        screen.retire().unwrap();
        let screen=AndroidForegroundTasks::new();
        let approved=screen.begin().unwrap().preview(&id).await.unwrap();
        let shown:serde_json::Value=serde_json::from_str(&approved.presentation().unwrap()).unwrap();
        assert_eq!(shown["state"],"unconfirmed_same_key_retry");
        assert_eq!(shown["intent_id"],id);
        let job=approved.approve().unwrap().dispatch().await.unwrap();
        assert_eq!(store.load(&id,identity).unwrap().confirmed_id(),Some(job.as_str()));
        retire_android_owner_runtime().unwrap();
        begin_android_owner_runtime(pinned).unwrap().ready().await.unwrap();
        let reopened={
            let m=manager().lock().unwrap();
            assert_eq!(m.bound.as_ref().unwrap().session.profile.id,identity.id);
            Lease {epoch:m.gate.active.clone().unwrap()}
        };
        assert_eq!(store.load(&id,identity).unwrap().confirmed_id(),Some(job.as_str()));
        assert!(reopened.reserve_submit(&id,true).await.is_err());
        screen.retire().unwrap();
        let screen=AndroidForegroundTasks::new();
        let rows:serde_json::Value=serde_json::from_str(&screen.list().await.unwrap()).unwrap();
        assert_eq!(rows,serde_json::json!([{"intent_id":id,"state":"authority_confirmed_not_executed","authority_receipt_job_id":job}]));
        let receipt=screen.begin().unwrap().preview(&id).await.unwrap();
        let shown:serde_json::Value=serde_json::from_str(&receipt.presentation().unwrap()).unwrap();
        assert_eq!(shown["state"],"authority_confirmed_not_executed");
        assert_eq!(shown["authority_receipt_job_id"],job);
        assert!(receipt.approve().is_err());
        retire_android_owner_runtime().unwrap();
        println!("BOUND_OWNER_FIXTURE_JOB {}",job);
    }

    #[tokio::test]
    async fn bound_frame_is_exact_native_hello() {
        use tokio::io::AsyncReadExt;
        let (tx,mut rx)=tokio::net::UnixStream::pair().unwrap();
        tx.writable().await.unwrap();
        let hello=nexus_wire::CtlHello { agent:None,request:nexus_wire::CtlRequest::TaskAuthorityOwnerBoundV2 {
            root:PublicKey([1;32]),owner:NodeId([2;32]),boot:[3;16],roster_generation:4,authority:NodeId([5;32]),
            request:OwnerRequest::Cancel { id:"fixture".into() } } };
        let expected=nexus_wire::encode(&hello).unwrap();
        write_bound_frame(&tx,&expected).unwrap();
        let mut actual=vec![0;expected.len()];
        rx.read_exact(&mut actual).await.unwrap();
        assert_eq!(actual,expected);
    }
    #[test]
    fn activation_aba_and_revoke_never_accept_retired_epoch() {
        let mut g=Gate{next:0,active:None};
        let a=g.reserve().unwrap(); let b=g.reserve().unwrap(); let again=g.reserve().unwrap();
        assert!(!g.valid(&a) && !g.valid(&b) && g.valid(&again));
        assert_ne!(a.generation,again.generation);
        g.active=None; assert!(!g.valid(&again));
        g.next=u64::MAX; assert!(g.reserve().is_err() && g.active.is_none());
    }

    #[test]
    fn durable_reservation_cannot_be_rebound_to_new_opaque_epoch() {
        use nexus_core_proto::{job::DEFAULT_TTL_MS, task_authority_client::Intent};
        let a = tempfile::tempdir().unwrap();
        let profile = dir(a.path());
        let store = IntentStore::open(&profile).unwrap();
        let identity = Profile { id: [1;32], root: PublicKey([2;32]), owner: NodeId([3;32]) };
        let intent = Intent::new(identity, NodeId([4;32]), NodeId([5;32]),
            "fixed-key".into(), b"echo".to_vec(), DEFAULT_TTL_MS).unwrap();
        let id = "a".repeat(64);
        store.create(&id, identity, &intent).unwrap();
        let mut gate = Gate { next:0, active:None };
        let old = gate.reserve().unwrap();
        let prepared = store.prepare(&id, Session { profile:identity, generation:old.generation }, true).unwrap();
        let reserved = ReservedSubmit { epoch:old.clone(), prepared };
        assert!(reserved.verify_epoch(&old).is_ok());
        assert!(store.load(&id, identity).unwrap().is_unconfirmed());
        let request = reserved.prepared.request();
        let new = gate.reserve().unwrap();
        assert!(!gate.valid(&old));
        assert!(reserved.verify_epoch(&new).is_err());
        // Same numeric generation is not sufficient (e.g. process restart).
        assert!(reserved.verify_epoch(&Arc::new(Epoch { generation:old.generation })).is_err());
        let retry = store.prepare(&id, Session { profile:identity, generation:new.generation }, true).unwrap();
        assert_eq!(retry.request(), request);
        assert!(store.accept(retry, Session { profile:identity, generation:new.generation },
            identity.root, NodeId([4;32]), None).is_err());
        assert!(store.load(&id, identity).unwrap().is_unconfirmed());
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
