//! 本机管理界面的终端桥（R156）：界面（Android WebView、桌面 Tauri）用请求-回应的方式附着远端设备的常驻会话。
//!
//! 附着连接由一个后台运行时持有，界面拿到不可猜的句柄，之后经 `read`（长轮询）、`input`、`resize`、`close` 操作它。
//! 输出读出之后才确认（`Ack`），所以界面处理不过来时，会话一侧会把这个客户端标记为落后（R08），而不是越积越多。
//! 只有 `CtlRequest::Attach` 这一种请求经这里发出；授权由目标设备按终端能力判定（R04/R30）。
// covers: R156

use crate::management::{identifier, Error};
use crate::{exit_for, Ctl, UnixCtl};
use nexus_runtime::CtlClient;
use nexus_wire::{ClientMsg, CtlRequest, CtlResponse, ErrorCode, Input, Size};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, Notify};

/// 同时附着的句柄上限。
pub const MAX_TERMINALS: usize = 4;
/// 这么久没有读取的句柄自动断开（会话照常运行）。
pub const IDLE: Duration = Duration::from_secs(60);
/// 未读输出的上限；超过时断开并说明。
pub const MAX_BUFFER: usize = 1 << 20;
/// 一次输入的上限。
pub const MAX_INPUT: usize = 64 * 1024;
/// 一次读取最多等待。
pub const MAX_WAIT: Duration = Duration::from_secs(15);
const ATTACH_TIMEOUT: Duration = Duration::from_secs(20);

/// 能发起附着的本机控制通道（返回可以跨线程的 future）。
pub trait TermCtl: Send + Sync + 'static {
    fn open_attach(&self, req: CtlRequest) -> Pin<Box<dyn Future<Output = io::Result<CtlClient>> + Send + '_>>;
}

impl TermCtl for UnixCtl {
    fn open_attach(&self, req: CtlRequest) -> Pin<Box<dyn Future<Output = io::Result<CtlClient>> + Send + '_>> {
        Box::pin(Ctl::open(self, req))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct End {
    reason: &'static str,
    code: Option<i32>,
    message: String,
}

struct Shared {
    out: Vec<u8>,
    end: Option<End>,
    last_read: Instant,
}

struct Term {
    tx: mpsc::Sender<Input>,
    /// 只读查看（R140）：这个句柄不接受输入和尺寸变化，只读输出。
    read_only: bool,
    shared: Mutex<Shared>,
    notify: Notify,
}

impl Term {
    fn finish(&self, end: End) {
        if let Ok(mut shared) = self.shared.lock() {
            shared.end.get_or_insert(end);
        }
        self.notify.notify_one();
    }
}

pub struct Hub {
    runtime: tokio::runtime::Handle,
    terms: Mutex<HashMap<String, Arc<Term>>>,
    idle: Duration,
}

/// 进程里唯一的终端桥。
pub fn hub() -> &'static Hub {
    static HUB: OnceLock<Hub> = OnceLock::new();
    HUB.get_or_init(|| Hub::new(IDLE))
}

fn wire_error(error: &nexus_wire::WireError) -> Error {
    let code = match error.code {
        ErrorCode::NotFound => "session_ended",
        other => exit_for(other).1,
    };
    Error::new(code, error.message.clone())
}

fn base64(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let n = (u32::from(chunk[0]) << 16) | (u32::from(*chunk.get(1).unwrap_or(&0)) << 8) | u32::from(*chunk.get(2).unwrap_or(&0));
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(TABLE[(n >> (18 - 6 * i)) as usize & 63] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

fn size(cols: u32, rows: u32) -> Result<Size, Error> {
    if !(2..=500).contains(&cols) || !(2..=300).contains(&rows) {
        return Err(Error::new("invalid_input", "终端尺寸超出范围"));
    }
    Ok(Size { cols: cols as u16, rows: rows as u16 })
}

fn handle_id(value: &str) -> Result<&str, Error> {
    if value.len() != 32 || !value.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(Error::new("invalid_input", "终端句柄不合法"));
    }
    Ok(value)
}

fn new_handle() -> String {
    let mut bytes = [0u8; 16];
    if getrandom::fill(&mut bytes).is_err() {
        // 没有系统随机数时退化为时间与地址，仍只在本进程内有效。
        let seed = format!("{:?}{:p}", Instant::now(), &bytes);
        for (i, b) in seed.bytes().enumerate() {
            bytes[i % 16] ^= b;
        }
    }
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

impl Hub {
    /// 自己带一个后台线程上的运行时：附着连接要比单次 JNI 调用活得久。
    pub fn new(idle: Duration) -> Self {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::Builder::new()
            .name("nexus-terminal".into())
            .spawn(move || {
                let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("无法启动终端桥运行时");
                let _ = tx.send(runtime.handle().clone());
                runtime.block_on(std::future::pending::<()>());
            })
            .expect("无法启动终端桥线程");
        Self { runtime: rx.recv().expect("终端桥运行时没有启动"), terms: Mutex::new(HashMap::new()), idle }
    }

    fn reap(&self) {
        let Ok(mut terms) = self.terms.lock() else { return };
        let idle = self.idle;
        terms.retain(|_, term| {
            let stale = term.shared.lock().map(|s| s.last_read.elapsed() >= idle).unwrap_or(true);
            if stale {
                let _ = term.tx.try_send(Input::Detach);
            }
            !stale
        });
    }

    fn get(&self, handle: &str) -> Result<Arc<Term>, Error> {
        self.reap();
        let handle = handle_id(handle)?;
        self.terms
            .lock()
            .map_err(|_| Error::new("internal", "终端桥状态损坏"))?
            .get(handle)
            .cloned()
            .ok_or_else(|| Error::new("not_found", "终端已经断开，请重新附着"))
    }

    /// 附着 `device` 上的会话 `session`；`create` 为真时会话不存在就新建。附着被拒绝、设备不可达、会话不存在时直接返回错误，不留句柄。
    pub async fn open<C: TermCtl>(&self, ctl: C, device: String, session: String, cols: u32, rows: u32, create: bool) -> Result<Value, Error> {
        self.open_with(ctl, device, session, cols, rows, create, false).await
    }

    /// 只读查看已有的会话（R140）：按会话当前的尺寸附着（不改变它的尺寸），不新建；之后这个句柄上的输入和
    /// 尺寸调整一律拒绝。附着本身仍由目标设备按终端能力判定并记审计（R04/R30）。
    pub async fn watch<C: TermCtl>(&self, ctl: C, device: String, session: String, cols: u32, rows: u32) -> Result<Value, Error> {
        self.open_with(ctl, device, session, cols, rows, false, true).await
    }

    #[allow(clippy::too_many_arguments)]
    async fn open_with<C: TermCtl>(
        &self,
        ctl: C,
        device: String,
        session: String,
        cols: u32,
        rows: u32,
        create: bool,
        read_only: bool,
    ) -> Result<Value, Error> {
        let device = identifier(device)?;
        let session = identifier(session)?;
        let size = size(cols, rows)?;
        self.reap();
        if self.terms.lock().map_err(|_| Error::new("internal", "终端桥状态损坏"))?.len() >= MAX_TERMINALS {
            return Err(Error::new("too_many_terminals", "同时打开的终端太多，请先断开一个"));
        }
        let request = CtlRequest::Attach { node: device.clone(), session: session.clone(), size, create };
        let attached = self
            .runtime
            .spawn(async move {
                let mut client = ctl.open_attach(request).await.map_err(|_| {
                    Error::new("daemon_unreachable", "连不上本机常驻程序，请确认 Nexus 已启动")
                })?;
                match tokio::time::timeout(ATTACH_TIMEOUT, client.rx.recv()).await {
                    Err(_) => Err(Error::new("timeout", "设备没有及时回应附着请求")),
                    Ok(Some(CtlResponse::Session(first))) => Ok((client, first)),
                    Ok(Some(CtlResponse::Error(error))) => Err(wire_error(&error)),
                    Ok(_) => Err(Error::new("unsupported_response", "本机常驻程序的回应无法理解")),
                }
            })
            .await
            .map_err(|_| Error::new("internal", "终端桥已停止"))??;
        let (client, first) = attached;
        let term = Arc::new(Term {
            tx: client.tx,
            read_only,
            shared: Mutex::new(Shared { out: Vec::new(), end: None, last_read: Instant::now() }),
            notify: Notify::new(),
        });
        deliver(&term, first);
        let handle = new_handle();
        self.runtime.spawn(pump(term.clone(), client.rx));
        self.terms.lock().map_err(|_| Error::new("internal", "终端桥状态损坏"))?.insert(handle.clone(), term);
        Ok(json!({ "handle": handle, "device": device, "session": session, "readOnly": read_only }))
    }

    /// 取出已有的输出（最多等 `wait_ms`），并确认读出的字节数。会话结束时带结束原因，句柄随之失效。
    pub async fn read(&self, handle: &str, wait_ms: u32) -> Result<Value, Error> {
        let term = self.get(handle)?;
        let wait = Duration::from_millis(u64::from(wait_ms)).min(MAX_WAIT);
        let ready = |term: &Term| term.shared.lock().map(|s| !s.out.is_empty() || s.end.is_some()).unwrap_or(true);
        // 通知可能是之前已经读走的输出留下的：醒来后再看一次，没有新东西就接着等到期限。
        let deadline = tokio::time::Instant::now() + wait;
        while !ready(&term) && tokio::time::Instant::now() < deadline {
            let _ = tokio::time::timeout_at(deadline, term.notify.notified()).await;
        }
        let (data, end) = {
            let mut shared = term.shared.lock().map_err(|_| Error::new("internal", "终端桥状态损坏"))?;
            shared.last_read = Instant::now();
            (std::mem::take(&mut shared.out), shared.end.clone())
        };
        if !data.is_empty() && end.is_none() {
            let _ = tokio::time::timeout(Duration::from_secs(2), term.tx.send(Input::Ack(data.len() as u64))).await;
        }
        if end.is_some() {
            if let Ok(mut terms) = self.terms.lock() {
                terms.remove(handle);
            }
        }
        Ok(json!({
            "data": base64(&data),
            "end": end.map(|end| json!({ "reason": end.reason, "code": end.code, "message": end.message })),
        }))
    }

    pub async fn input(&self, handle: &str, data: String) -> Result<Value, Error> {
        if data.is_empty() || data.len() > MAX_INPUT {
            return Err(Error::new("invalid_input", "输入为空或过长（一次最多 64 KiB）"));
        }
        let term = self.get(handle)?;
        if term.read_only {
            return Err(Error::new("read_only", "这是只读查看，不能输入；要操作请“进入终端”"));
        }
        self.send(&term, Input::Stdin(data.into_bytes())).await
    }

    pub async fn resize(&self, handle: &str, cols: u32, rows: u32) -> Result<Value, Error> {
        let size = size(cols, rows)?;
        let term = self.get(handle)?;
        if term.read_only {
            return Err(Error::new("read_only", "只读查看不改变会话的尺寸"));
        }
        self.send(&term, Input::Resize(size)).await
    }

    /// 断开：会话在远端继续运行（R05）。
    pub async fn close(&self, handle: &str) -> Result<Value, Error> {
        let handle = handle_id(handle)?;
        let term = self.terms.lock().map_err(|_| Error::new("internal", "终端桥状态损坏"))?.remove(handle);
        if let Some(term) = term {
            let _ = tokio::time::timeout(Duration::from_secs(2), term.tx.send(Input::Detach)).await;
        }
        Ok(json!({ "ok": true }))
    }

    async fn send(&self, term: &Term, input: Input) -> Result<Value, Error> {
        match tokio::time::timeout(Duration::from_secs(5), term.tx.send(input)).await {
            Ok(Ok(())) => Ok(json!({ "ok": true })),
            Ok(Err(_)) => Err(Error::new("not_found", "终端已经断开，请重新附着")),
            Err(_) => Err(Error::new("timeout", "终端暂时没有接收输入，请稍后再试")),
        }
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.terms.lock().unwrap().len()
    }
}

/// 把一条会话消息放进缓冲；返回 false 表示已经结束。
fn deliver(term: &Term, msg: ClientMsg) -> bool {
    let bytes = match msg {
        ClientMsg::Exit(code) => {
            term.finish(End { reason: "exited", code, message: "会话已结束（远端的程序退出了）".into() });
            return false;
        }
        ClientMsg::Restore(bytes) | ClientMsg::Output(bytes) => bytes,
    };
    let overflow = {
        let Ok(mut shared) = term.shared.lock() else { return false };
        if shared.out.len() + bytes.len() > MAX_BUFFER {
            true
        } else {
            shared.out.extend_from_slice(&bytes);
            false
        }
    };
    if overflow {
        // 先记下结束原因再断开：界面看到断开时一定能读到原因。
        term.finish(End { reason: "overflow", code: None, message: "界面跟不上输出，已断开；会话仍在运行，可以重新附着".into() });
        let _ = term.tx.try_send(Input::Detach);
        return false;
    }
    term.notify.notify_one();
    true
}

async fn pump(term: Arc<Term>, mut rx: mpsc::Receiver<CtlResponse>) {
    loop {
        let end = match rx.recv().await {
            Some(CtlResponse::Session(msg)) => {
                if deliver(&term, msg) {
                    continue;
                }
                return;
            }
            Some(CtlResponse::Error(error)) => match error.code {
                ErrorCode::NotFound => End { reason: "session_ended", code: None, message: "会话已经结束".into() },
                ErrorCode::Unreachable => End {
                    reason: "unreachable",
                    code: None,
                    message: "与设备的连接中断了；会话仍在远端运行，可以重新附着".into(),
                },
                _ => End { reason: "error", code: None, message: error.message },
            },
            Some(_) => End { reason: "error", code: None, message: "本机常驻程序的回应无法理解".into() },
            None => End { reason: "closed", code: None, message: "与本机常驻程序的连接断开了".into() },
        };
        term.finish(end);
        return;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nexus_wire::WireError;

    type Opened = (CtlRequest, mpsc::Receiver<Input>, mpsc::Sender<CtlResponse>);

    /// 假的控制通道：每次附着把请求和通道的另一端交给测试。
    #[derive(Clone)]
    struct FakeCtl(Arc<Mutex<std::sync::mpsc::Sender<Opened>>>, Option<CtlResponse>);

    impl TermCtl for FakeCtl {
        fn open_attach(&self, req: CtlRequest) -> Pin<Box<dyn Future<Output = io::Result<CtlClient>> + Send + '_>> {
            let (in_tx, in_rx) = mpsc::channel(16);
            let (resp_tx, resp_rx) = mpsc::channel(16);
            if let Some(first) = self.1.clone() {
                resp_tx.try_send(first).unwrap();
            }
            self.0.lock().unwrap().send((req, in_rx, resp_tx)).unwrap();
            Box::pin(async move { Ok(CtlClient { tx: in_tx, rx: resp_rx }) })
        }
    }

    fn fake(first: Option<CtlResponse>) -> (FakeCtl, std::sync::mpsc::Receiver<Opened>) {
        let (tx, rx) = std::sync::mpsc::channel();
        (FakeCtl(Arc::new(Mutex::new(tx)), first), rx)
    }

    fn decode(text: &str) -> Vec<u8> {
        let table = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let values: Vec<u32> = text.bytes().filter(|&b| b != b'=').map(|b| table.iter().position(|&t| t == b).unwrap() as u32).collect();
        let mut out = Vec::new();
        for chunk in values.chunks(4) {
            let n = chunk.iter().enumerate().fold(0, |n, (i, v)| n | (v << (18 - 6 * i)));
            for i in 0..chunk.len() - 1 {
                out.push((n >> (16 - 8 * i)) as u8);
            }
        }
        out
    }

    #[test]
    fn base64_matches_the_standard_alphabet() {
        assert_eq!(base64(b""), "");
        assert_eq!(base64(b"f"), "Zg==");
        assert_eq!(base64(b"fo"), "Zm8=");
        assert_eq!(base64(b"foo"), "Zm9v");
        assert_eq!(base64(&[0xff, 0xfe, 0x00, 0x7f]), "//4Afw==");
        assert_eq!(decode(&base64("终端\x1b[0m".as_bytes())), "终端\x1b[0m".as_bytes());
    }

    #[tokio::test]
    async fn attach_read_ack_input_resize_and_detach() {
        let hub = Hub::new(IDLE);
        let (ctl, opened) = fake(Some(CtlResponse::Session(ClientMsg::Restore(b"$ ".to_vec()))));
        let value = hub.open(ctl, "home".into(), "main".into(), 80, 24, true).await.unwrap();
        let handle = value["handle"].as_str().unwrap().to_string();
        assert_eq!(handle.len(), 32);
        let (req, mut inputs, responses) = opened.recv().unwrap();
        assert_eq!(req, CtlRequest::Attach { node: "home".into(), session: "main".into(), size: Size { cols: 80, rows: 24 }, create: true });

        let read = hub.read(&handle, 0).await.unwrap();
        assert_eq!(decode(read["data"].as_str().unwrap()), b"$ ");
        assert!(read["end"].is_null());
        assert_eq!(inputs.recv().await, Some(Input::Ack(2)), "读出多少确认多少");

        hub.input(&handle, "ls\r".into()).await.unwrap();
        assert_eq!(inputs.recv().await, Some(Input::Stdin(b"ls\r".to_vec())));
        hub.resize(&handle, 100, 30).await.unwrap();
        assert_eq!(inputs.recv().await, Some(Input::Resize(Size { cols: 100, rows: 30 })));

        // 长轮询：输出到达时立即返回。
        let later = responses.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(50)).await;
            later.send(CtlResponse::Session(ClientMsg::Output(b"a.txt\r\n".to_vec()))).await.unwrap();
        });
        let started = Instant::now();
        let read = hub.read(&handle, 5_000).await.unwrap();
        assert!(started.elapsed() < Duration::from_secs(2));
        assert_eq!(decode(read["data"].as_str().unwrap()), b"a.txt\r\n");
        assert_eq!(inputs.recv().await, Some(Input::Ack(7)));

        hub.close(&handle).await.unwrap();
        assert_eq!(inputs.recv().await, Some(Input::Detach));
        assert_eq!(hub.read(&handle, 0).await.unwrap_err().code, "not_found");
        assert_eq!(hub.len(), 0);
    }

    #[tokio::test]
    async fn watch_is_read_only_and_never_creates() {
        // covers: R140
        let hub = Hub::new(IDLE);
        let (ctl, opened) = fake(Some(CtlResponse::Session(ClientMsg::Restore(b"build ok".to_vec()))));
        let value = hub.watch(ctl, "home".into(), "deploy".into(), 120, 40).await.unwrap();
        assert_eq!(value["readOnly"], true);
        let handle = value["handle"].as_str().unwrap().to_string();
        let (req, mut inputs, _responses) = opened.recv().unwrap();
        assert_eq!(
            req,
            CtlRequest::Attach { node: "home".into(), session: "deploy".into(), size: Size { cols: 120, rows: 40 }, create: false },
            "只读查看按会话当前的尺寸附着，不新建"
        );
        let read = hub.read(&handle, 0).await.unwrap();
        assert_eq!(decode(read["data"].as_str().unwrap()), b"build ok");
        assert_eq!(inputs.recv().await, Some(Input::Ack(8)));
        assert_eq!(hub.input(&handle, "rm -rf /\r".into()).await.unwrap_err().code, "read_only");
        assert_eq!(hub.resize(&handle, 80, 24).await.unwrap_err().code, "read_only");
        hub.close(&handle).await.unwrap();
        assert_eq!(inputs.recv().await, Some(Input::Detach), "只读查看从不发出按键或尺寸，只有确认和离开");
    }

    #[tokio::test]
    async fn session_endings_are_reported_once() {
        let hub = Hub::new(IDLE);
        for (response, reason) in [
            (CtlResponse::Session(ClientMsg::Exit(Some(3))), "exited"),
            (CtlResponse::Error(WireError::new(ErrorCode::NotFound, "没有这个会话")), "session_ended"),
            (CtlResponse::Error(WireError::new(ErrorCode::Unreachable, "断了")), "unreachable"),
        ] {
            let (ctl, opened) = fake(Some(CtlResponse::Session(ClientMsg::Restore(Vec::new()))));
            let handle = hub.open(ctl, "home".into(), "main".into(), 80, 24, false).await.unwrap()["handle"].as_str().unwrap().to_string();
            let (_, _inputs, responses) = opened.recv().unwrap();
            responses.send(response).await.unwrap();
            let read = hub.read(&handle, 2_000).await.unwrap();
            assert_eq!(read["end"]["reason"], reason);
            if reason == "exited" {
                assert_eq!(read["end"]["code"], 3);
            }
            assert_eq!(hub.read(&handle, 0).await.unwrap_err().code, "not_found", "结束后句柄失效");
        }
    }

    #[tokio::test]
    async fn refused_attaches_leave_no_handle() {
        let hub = Hub::new(IDLE);
        for (error, code) in [
            (ErrorCode::Denied, "denied"),
            (ErrorCode::Unreachable, "unreachable"),
            (ErrorCode::NotFound, "session_ended"),
            (ErrorCode::UnknownNode, "unknown_node"),
        ] {
            let (ctl, _opened) = fake(Some(CtlResponse::Error(WireError::new(error, "不行"))));
            let failure = hub.open(ctl, "home".into(), "main".into(), 80, 24, false).await.unwrap_err();
            assert_eq!(failure.code, code);
        }
        assert_eq!(hub.len(), 0);
        let (ctl, _opened) = fake(None);
        for (device, session, cols) in [("home/x", "main", 80), ("home", "a b", 80), ("home", "main", 0), ("home", "main", 9999)] {
            assert_eq!(hub.open(ctl.clone(), device.into(), session.into(), cols, 24, true).await.unwrap_err().code, "invalid_input");
        }
        assert_eq!(hub.input(&"0".repeat(32), "x".into()).await.unwrap_err().code, "not_found");
        assert_eq!(hub.input("../etc", "x".into()).await.unwrap_err().code, "invalid_input");
        assert_eq!(hub.input(&"0".repeat(32), "x".repeat(MAX_INPUT + 1)).await.unwrap_err().code, "invalid_input");
    }

    #[tokio::test]
    async fn handles_are_bounded_and_idle_ones_are_detached() {
        let hub = Hub::new(Duration::from_millis(200));
        let mut opened = Vec::new();
        for _ in 0..MAX_TERMINALS {
            let (ctl, rx) = fake(Some(CtlResponse::Session(ClientMsg::Restore(Vec::new()))));
            hub.open(ctl, "home".into(), "main".into(), 80, 24, true).await.unwrap();
            opened.push(rx.recv().unwrap());
        }
        let (ctl, _rx) = fake(Some(CtlResponse::Session(ClientMsg::Restore(Vec::new()))));
        assert_eq!(hub.open(ctl.clone(), "home".into(), "main".into(), 80, 24, true).await.unwrap_err().code, "too_many_terminals");
        tokio::time::sleep(Duration::from_millis(300)).await;
        hub.open(ctl, "home".into(), "main".into(), 80, 24, true).await.unwrap();
        assert_eq!(hub.len(), 1, "闲置的句柄被回收");
        for (_, inputs, _) in &mut opened {
            assert_eq!(inputs.try_recv(), Ok(Input::Detach), "回收时断开，会话继续运行");
        }
    }

    #[tokio::test]
    async fn a_reader_that_cannot_keep_up_is_cut_off() {
        let hub = Hub::new(IDLE);
        let (ctl, opened) = fake(Some(CtlResponse::Session(ClientMsg::Restore(Vec::new()))));
        let handle = hub.open(ctl, "home".into(), "main".into(), 80, 24, true).await.unwrap()["handle"].as_str().unwrap().to_string();
        let (_, mut inputs, responses) = opened.recv().unwrap();
        for _ in 0..3 {
            responses.send(CtlResponse::Session(ClientMsg::Output(vec![b'x'; MAX_BUFFER / 2]))).await.unwrap();
        }
        assert_eq!(inputs.recv().await, Some(Input::Detach));
        let read = hub.read(&handle, 1_000).await.unwrap();
        assert_eq!(read["end"]["reason"], "overflow");
        assert_eq!(decode(read["data"].as_str().unwrap()).len(), MAX_BUFFER, "已缓冲的输出仍交给界面");
    }
}
