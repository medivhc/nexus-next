//! Trusted native-only task screen adapter. No exported Activity, Web/MCP bridge,
//! caller-provided profile path, or raw confirmation boolean.
use super::*;
use nexus_cli::{AndroidForegroundTasks, AndroidPendingTask, AndroidForegroundPreview};
use nexus_core_proto::NodeId;
use std::sync::atomic::{AtomicBool, Ordering};

struct Screen {
    id: i64,
    gate: Arc<AndroidForegroundTasks>,
    op: i64,
    pending: Option<AndroidPendingTask>,
    preview: Option<AndroidForegroundPreview>,
}
struct Registry { next: i64, screen: Option<Screen> }
static REGISTRY: Mutex<Registry> = Mutex::new(Registry { next: 0, screen: None });
static DISPATCHING: AtomicBool = AtomicBool::new(false);
fn invalid() -> String { "{\"error\":\"task unavailable or stale\"}".to_owned() }
fn reply(env: &mut JNIEnv, s: String) -> jstring {
    env.new_string(s).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut())
}
fn rt() -> Option<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_current_thread().enable_all().build().ok()
}
fn node(s:&str) -> Option<NodeId> {
    if s.len()!=64 || !s.bytes().all(|b| b.is_ascii_hexdigit()) { return None; }
    let mut out=[0u8;32];
    for (i, byte) in out.iter_mut().enumerate() { *byte=u8::from_str_radix(&s[i*2..i*2+2],16).ok()?; }
    Some(NodeId(out))
}
fn screen_open() -> Option<i64> {
    let mut r=REGISTRY.lock().ok()?;
    if let Some(old)=r.screen.take() { old.gate.retire().ok()?; }
    r.next=r.next.checked_add(1)?;
    let id=r.next;
    r.screen=Some(Screen{id,gate:Arc::new(AndroidForegroundTasks::new()),op:0,pending:None,preview:None});
    Some(id)
}
#[unsafe(no_mangle)]
pub extern "system" fn Java_link_bewith_nexus_TaskAuthorityActivity_openScreen(
    _:JNIEnv,_:JClass)->jlong { screen_open().unwrap_or(0) }
#[unsafe(no_mangle)]
pub extern "system" fn Java_link_bewith_nexus_TaskAuthorityActivity_retireScreen(
    _:JNIEnv,_:JClass,id:jlong) {
    if let Ok(mut r)=REGISTRY.lock() {
        if r.screen.as_ref().is_some_and(|s|s.id==id) {
            if let Some(s)=r.screen.take() { let _=s.gate.retire(); }
        }
    }
}
#[unsafe(no_mangle)]
pub extern "system" fn Java_link_bewith_nexus_TaskAuthorityActivity_beginPreview(
    _:JNIEnv,_:JClass,id:jlong)->jlong {
    let operation=||->Option<i64>{
        let mut r=REGISTRY.lock().ok()?;
        r.next=r.next.checked_add(1)?;
        let op=r.next;
        let s=r.screen.as_mut().filter(|s|s.id==id)?;
        s.pending=None; s.preview=None; s.op=op;
        s.pending=Some(s.gate.begin().ok()?);
        Some(op)
    };
    operation().unwrap_or(0)
}
fn take_pending(id:i64,op:i64)->Option<AndroidPendingTask> {
    REGISTRY.lock().ok()?.screen.as_mut().filter(|s|s.id==id && s.op==op)?.pending.take()
}
fn save_preview(id:i64,op:i64, p:AndroidForegroundPreview)->Option<String> {
    let mut r=REGISTRY.lock().ok()?;
    let s=r.screen.as_mut().filter(|s|s.id==id && s.op==op)?;
    let text=p.presentation().ok()?;
    s.preview=Some(p);
    Some(text)
}
#[unsafe(no_mangle)]
pub extern "system" fn Java_link_bewith_nexus_TaskAuthorityActivity_loadPreview(
    mut env:JNIEnv,_:JClass,id:jlong,op:jlong,intent:JString,authority:JString,target:JString,
    input:JString,ttl:jlong)->jstring {
    let (intent,authority,target,input)=(string(&mut env,&intent),string(&mut env,&authority),string(&mut env,&target),string(&mut env,&input));
    let run=||->Option<String>{
        let pending=take_pending(id,op)?;
        let rt=rt()?;
        let preview=if intent.is_empty(){
            let ttl=u64::try_from(ttl).ok()?;
            rt.block_on(pending.draft(node(&authority)?,node(&target)?,input.into_bytes(),ttl)).ok()?
        } else {
            if !authority.is_empty() || !target.is_empty() || !input.is_empty() || ttl!=0 {return None;}
            rt.block_on(pending.preview(&intent)).ok()?
        };
        save_preview(id,op,preview)
    };
    let result=run().unwrap_or_else(invalid);
    reply(&mut env,result)
}
#[unsafe(no_mangle)]
pub extern "system" fn Java_link_bewith_nexus_TaskAuthorityActivity_listTasks(
    mut env:JNIEnv,_:JClass,id:jlong)->jstring {
    let run=||->Option<String>{
        let gate=REGISTRY.lock().ok()?.screen.as_ref().filter(|s|s.id==id)?.gate.clone();
        let result=rt()?.block_on(gate.list()).ok()?;
        if !REGISTRY.lock().ok()?.screen.as_ref().is_some_and(|s|s.id==id) { return None; }
        Some(result)
    };
    let result=run().unwrap_or_else(invalid);
    reply(&mut env,result)
}
#[unsafe(no_mangle)]
pub extern "system" fn Java_link_bewith_nexus_TaskAuthorityActivity_dismissPreview(
    _:JNIEnv,_:JClass,id:jlong,op:jlong) {
    if let Ok(mut r)=REGISTRY.lock() {
        if let Some(s)=r.screen.as_mut().filter(|s|s.id==id && s.op==op) {
            s.pending=None; s.preview=None; let _=s.gate.dismiss();
        }
    }
}
struct DispatchGuard;
impl Drop for DispatchGuard {
    fn drop(&mut self) { DISPATCHING.store(false,Ordering::Release); }
}
#[unsafe(no_mangle)]
pub extern "system" fn Java_link_bewith_nexus_TaskAuthorityActivity_approvePreview(
    _:JNIEnv,_:JClass,id:jlong,op:jlong)->jboolean {
    // Positive click consumes only a previously presented exact native handle,
    // synchronously. One worker at a time; never auto-retry ambiguous results.
    if DISPATCHING.compare_exchange(false,true,Ordering::AcqRel,Ordering::Acquire).is_err(){return 0;}
    let guard=DispatchGuard;
    let run=||->Option<()>{
        let approved=REGISTRY.lock().ok()?.screen.as_mut().filter(|s|s.id==id && s.op==op)?
            .preview.take()?.approve().ok()?;
        std::thread::Builder::new().name("task-authority-submit".into()).spawn(move || {
            let _guard=guard;
            if let Some(rt)=rt() { let _=rt.block_on(approved.dispatch()); }
        }).ok()?;
        Some(())
    };
    run().is_some() as jboolean
}
