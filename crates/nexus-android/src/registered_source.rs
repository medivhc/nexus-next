//! Trusted local registered-source bridge. Not routed from public task/UI entry.
//! Java worker owns blocking TLS/socket reads; native reader is bounded and cancellable.
use std::{io, path::Path, pin::Pin, sync::Arc, task::{Context, Poll}, time::{Duration, Instant}};
use jni::{JNIEnv, JavaVM, objects::{GlobalRef, JObject, JValue, JByteArray}, sys::jint};
use nexus_cli::{drive::{PrivateSourceIdentity, PrivateSourceRequest, PrivateStreamSource},
    source_authority::{Descriptor, PinnedSourceAuthority, SourceGuard}};
use tokio::{io::{AsyncRead, ReadBuf}, sync::mpsc};

fn denied() -> io::Error { io::Error::new(io::ErrorKind::PermissionDenied, "registered source denied") }
fn jni_error(_: jni::errors::Error) -> io::Error { denied() }
fn clear(env: &mut JNIEnv<'_>) { if env.exception_check().unwrap_or(false) { let _ = env.exception_clear(); } }

/// jni 0.21 lock_obj ignores MonitorEnter's return value. Check it ourselves;
/// the caller's attached JNI env remains on this thread through sync publish.
struct HeldMonitor<'a> {
    env: *mut jni::sys::JNIEnv,
    object: &'a GlobalRef,
}
impl<'a> HeldMonitor<'a> {
    fn acquire(env: &JNIEnv<'_>, object: &'a GlobalRef) -> io::Result<Self> {
        let raw = env.get_native_interface();
        // SAFETY: attached caller env and live global ref; no await or thread migration while held.
        let enter = unsafe { (**raw).MonitorEnter }.ok_or_else(denied)?;
        let rc = unsafe { enter(raw, object.as_obj().as_raw()) };
        if rc != 0 { return Err(denied()); }
        Ok(Self { env: raw, object })
    }
}
impl Drop for HeldMonitor<'_> {
    fn drop(&mut self) {
        // SAFETY: same attached thread, monitor entered successfully above.
        unsafe { if let Some(exit) = (**self.env).MonitorExit { let _ = exit(self.env, self.object.as_obj().as_raw()); } }
    }
}

/// Fields drop in order: scope monitor, task monitor, registry.
struct PublicationGuard<'a> {
    _scope: HeldMonitor<'a>,
    _task: HeldMonitor<'a>,
    _registry: SourceGuard,
}

struct Transfer {
    vm: Arc<JavaVM>,
    java: GlobalRef,
}
impl Transfer {
    fn cancel(&self) {
        if let Ok(mut env) = self.vm.attach_current_thread() {
            let _ = env.call_method(self.java.as_obj(), "cancel", "()V", &[]);
            clear(&mut env);
        }
    }
    fn current(&self, job: &str, size: u64, publishing: bool) -> bool {
        let Ok(mut env) = self.vm.get_env() else { return false; };
        let result: jni::errors::Result<bool> = env.with_local_frame(8, |env| {
            let job = env.new_string(job)?;
            let job_obj = JObject::from(job);
            env.call_method(self.java.as_obj(), "current", "(Ljava/lang/String;JZ)Z",
                &[JValue::Object(&job_obj), JValue::Long(size as i64), JValue::Bool(u8::from(publishing))])?.z()
        });
        clear(&mut env);
        result.unwrap_or(false)
    }

    fn spawn(self: Arc<Self>, descriptor: Descriptor, deadline: Instant) -> io::Result<Reader> {
        let (tx, rx) = mpsc::channel(2);
        let owner = self.clone();
        std::thread::Builder::new().name("registered-https".into()).spawn(move || {
            let result = owner.worker(&descriptor, deadline, &tx);
            if result.is_err() {
                owner.cancel();
                let _ = tx.blocking_send(Err(denied()));
            }
        })?;
        Ok(Reader { transfer: self, rx, pending: Vec::new(), offset: 0, eof: false })
    }

    fn worker(&self, d: &Descriptor, deadline: Instant, tx: &mpsc::Sender<io::Result<Vec<u8>>>) -> io::Result<()> {
        let mut env = self.vm.attach_current_thread().map_err(jni_error)?;
        let remaining = deadline.saturating_duration_since(Instant::now()).as_millis().min(300_000) as i64;
        if remaining <= 0 { return Err(denied()); }
        let result: jni::errors::Result<()> = env.with_local_frame(16, |env| {
            let url = JObject::from(env.new_string(&d.https)?);
            let host = JObject::from(env.new_string(&d.tls_dns_name)?);
            let pin = JObject::from(env.new_string(&d.cert_sha256)?);
            env.call_method(self.java.as_obj(), "open", "(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;JJ)V",
                &[JValue::Object(&url), JValue::Object(&host), JValue::Object(&pin),
                  JValue::Long(d.size as i64), JValue::Long(remaining)])?;
            Ok(())
        });
        clear(&mut env);
        let run = (|| -> io::Result<()> {
            result.map_err(jni_error)?;
            loop {
                if Instant::now() >= deadline || tx.is_closed() { return Err(denied()); }
                let chunk: jni::errors::Result<Vec<u8>> = env.with_local_frame(8, |env| {
                    let bytes = env.call_method(self.java.as_obj(), "read", "(I)[B", &[JValue::Int(16384)])?.l()?;
                    env.convert_byte_array(JByteArray::from(bytes))
                });
                clear(&mut env);
                let chunk = chunk.map_err(jni_error)?;
                if chunk.len() > 16384 { return Err(denied()); }
                let eof = chunk.is_empty();
                tx.blocking_send(Ok(chunk)).map_err(|_| denied())?;
                if eof { return Ok(()); }
            }
        })();
        let _ = env.call_method(self.java.as_obj(), "closeConnection", "()V", &[]);
        clear(&mut env);
        run
    }
}

struct Reader {
    transfer: Arc<Transfer>,
    rx: mpsc::Receiver<io::Result<Vec<u8>>>,
    pending: Vec<u8>,
    offset: usize,
    eof: bool,
}
impl AsyncRead for Reader {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        if self.eof || buf.remaining() == 0 { return Poll::Ready(Ok(())); }
        if self.offset == self.pending.len() {
            match self.rx.poll_recv(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Some(Ok(bytes))) if bytes.is_empty() => {
                    self.eof = true;
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Some(Ok(bytes))) => { self.pending = bytes; self.offset = 0; }
                Poll::Ready(Some(Err(e))) => return Poll::Ready(Err(e)),
                Poll::Ready(None) => return Poll::Ready(Err(denied())),
            }
        }
        let n = buf.remaining().min(self.pending.len() - self.offset);
        buf.put_slice(&self.pending[self.offset..self.offset + n]);
        self.offset += n;
        Poll::Ready(Ok(()))
    }
}
impl Drop for Reader {
    fn drop(&mut self) {
        // Release bounded producer even if blocked sending. Close tracked socket
        // before dropping the unfinished stream; normal EOF preserves the grant.
        self.rx.close();
        if !self.eof { self.transfer.cancel(); }
    }
}

struct Adapter {
    transfer: Arc<Transfer>,
    scope: GlobalRef,
    authority: PinnedSourceAuthority,
    descriptor: Descriptor,
    identity: PrivateSourceIdentity,
    job: String,
    deadline: Instant,
}
impl Adapter {
    fn matches(&self, request: &PrivateSourceRequest<'_>) -> bool {
        request.job == self.job && request.path == self.descriptor.path &&
            request.commit == self.descriptor.commit && request.size == self.descriptor.size &&
            request.content.to_string() == self.descriptor.manifest
    }
}
impl PrivateStreamSource for Adapter {
    type Reader = Reader;
    type PublicationGuard<'a> = PublicationGuard<'a> where Self: 'a;
    fn identity(&self) -> &PrivateSourceIdentity { &self.identity }
    fn publication_deadline(&self) -> Instant { self.deadline }
    fn current(&self, request: &PrivateSourceRequest<'_>) -> bool {
        self.matches(request) && Instant::now() < self.deadline &&
            self.transfer.current(&self.job, self.descriptor.size, false) &&
            self.authority.hold_current(&self.descriptor, request).is_ok()
    }
    async fn open(&self, request: &PrivateSourceRequest<'_>) -> io::Result<Reader> {
        if !self.current(request) { return Err(denied()); }
        self.authority.verify_before_publication(&self.descriptor, std::slice::from_ref(request)).await?;
        self.transfer.clone().spawn(self.descriptor.clone(), self.deadline)
    }
    async fn verify_before_publication(&self, requests: &[PrivateSourceRequest<'_>]) -> io::Result<()> {
        let [request] = requests else { return Err(denied()); };
        if !self.current(request) { return Err(denied()); }
        self.authority.verify_before_publication(&self.descriptor, requests).await
    }
    fn publication_guard<'a>(&'a self, requests: &[PrivateSourceRequest<'_>]) -> io::Result<PublicationGuard<'a>> {
        let [request] = requests else { return Err(denied()); };
        if !self.matches(request) { return Err(denied()); }
        // Registry first, then transfer task/budget monitor, then network generation.
        let registry = self.authority.hold_current(&self.descriptor, request)?;
        let mut env = self.transfer.vm.get_env().map_err(jni_error)?;
        let task = HeldMonitor::acquire(&env, &self.transfer.java).inspect_err(|_| clear(&mut env))?;
        let scope = HeldMonitor::acquire(&env, &self.scope).inspect_err(|_| clear(&mut env))?;
        if Instant::now() >= self.deadline || !self.transfer.current(&self.job, self.descriptor.size, true) {
            return Err(denied());
        }
        Ok(PublicationGuard { _scope: scope, _task: task, _registry: registry })
    }
}

pub fn run(env: &mut JNIEnv<'_>, transfer: JObject<'_>, fd: jint,
    job: String, path: String, commit: String, id: String, revision: u64, timeout_ms: u64) -> serde_json::Value {
    let failure = || serde_json::json!({"ok": false, "error":"registered source denied"});
    if timeout_ms == 0 || timeout_ms > 300_000 { return failure(); }
    let deadline = Instant::now() + Duration::from_millis(timeout_ms);
    let Ok(pinned) = super::duplicate_source_profile(fd) else { return failure(); };
    let file = std::fs::File::from(pinned);
    let Ok(root_pin) = file.try_clone() else { return failure(); };
    use std::os::fd::AsRawFd;
    let root = format!("/proc/self/fd/{}", root_pin.as_raw_fd());
    if transfer.is_null() { return failure(); }
    let (vm, java, scope) = match (|| -> jni::errors::Result<_> {
        let scope = env.get_field(&transfer, "scope", "Llink/bewith/nexus/WorkspaceNetworkScope;")?.l()?;
        if scope.is_null() { return Err(jni::errors::Error::NullPtr("scope")); }
        Ok((Arc::new(env.get_java_vm()?), env.new_global_ref(&transfer)?, env.new_global_ref(scope)?))
    })() {
        Ok(value) => value,
        Err(_) => { clear(env); return failure(); }
    };
    let transfer = Arc::new(Transfer { vm, java });
    let Ok(identity) = PrivateSourceIdentity::new(&id, revision) else { return failure(); };
    let Ok(rt) = tokio::runtime::Builder::new_current_thread().enable_all().build() else { return failure(); };
    let result = rt.block_on(async { tokio::time::timeout_at(deadline.into(), async {
        let authority = PinnedSourceAuthority::open(file).await?;
        let descriptor = authority.resolve(&identity, &path, &commit).await?;
        let adapter = Adapter { transfer: transfer.clone(), scope, authority, descriptor, identity, job: job.clone(), deadline };
        if !adapter.transfer.current(&job, adapter.descriptor.size, false) { return Err(denied()); }
        Ok::<_, io::Error>(nexus_cli::drive::download_private_from_source(
            adapter.authority.control(), Path::new(&root), &job, &path, &commit, &adapter).await)
    }).await });
    // One task owns the scope; all terminal outcomes release its pending IO.
    transfer.cancel();
    match result { Ok(Ok(value)) => value, _ => failure() }
}
