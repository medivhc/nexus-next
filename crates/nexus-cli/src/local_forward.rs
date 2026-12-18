//! 手机把已发布的 HTTP 服务映射到本机回环端口（R209，`docs/feature-points/android-localhost-forward.md`）。
//!
//! 浏览器只把 `https://` 与 `localhost` / `127.0.0.1` / `::1` 当作安全上下文，`http://<服务>.<设备>.internal`
//! 不是。这里的做法是复用桌面 `open_desktop_service` 已经用的那套回环转发：在本机 `127.0.0.1` 上起一个端口，
//! 每个进来的 TCP 连接各开一条到服务的连接。每次连接仍然走常驻程序的 `svc.connect@<设备>/svc/<服务>`
//! 授权与审计，**不放宽任何授权，也不改线上协议**。
//!
//! 表里只管本机端口：去重键 `(设备, 服务)`、并发上限、固定有效期、可停止。

use crate::management::{authorized_service, identifier, Error};
use crate::{pipe, UnixCtl};
use serde::Serialize;
use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::net::TcpListener;
use tokio::sync::oneshot;

/// 手机端同时开着的映射上限（内存与耗电）：与桌面共用同一错误码 `too_many_services`。
pub const DEFAULT_LIMIT: usize = 4;
/// 一个映射的固定有效期（与桌面 `open_desktop_service` 一致）。
pub const DEFAULT_TTL: Duration = Duration::from_secs(30 * 60);

/// 界面上显示的一条映射。
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ForwardState {
    pub device: String,
    pub service: String,
    pub port: u16,
    pub address: String,
    /// 到期时间（Unix 毫秒）。
    pub expires_at_ms: u64,
    /// 还剩多少秒（向上取整，已到期为 0）。
    pub remaining_secs: u64,
    /// 最近一次连接被拒的原因；成功连上后清空。
    pub last_error: Option<String>,
}

/// 最近一次成功打开（或复用）映射的结果。
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Opened {
    pub port: u16,
    pub address: String,
    pub expires_at_ms: u64,
}

type Key = (String, String);

struct Entry {
    port: u16,
    /// Unix 毫秒；重复打开同一服务时刷新。任务睡到点后重读，因此刷新立即生效。
    deadline_ms: Arc<AtomicU64>,
    stop: Option<oneshot::Sender<()>>,
    last_error: Arc<Mutex<Option<String>>>,
}

/// 本机回环转发的表。`open` 需要运行在 tokio 上下文里（转发任务是它的子任务）。
pub struct LocalForwards {
    entries: Mutex<HashMap<Key, Entry>>,
    limit: usize,
    ttl: Duration,
}

fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

impl LocalForwards {
    pub fn new(limit: usize, ttl: Duration) -> Self {
        Self { entries: Mutex::new(HashMap::new()), limit, ttl }
    }

    /// 打开一个 `http` 服务的本机映射：先自己预检（服务存在、有授权、发布方在线），再交给 [`Self::open_checked`]。
    pub async fn open(self: &Arc<Self>, ctl: &UnixCtl, device: &str, service: &str) -> Result<Opened, Error> {
        let info = authorized_service(ctl, device, service).await?;
        self.open_checked(ctl, device, service, &info.proto).await
    }

    /// 同 [`Self::open`]，但调用方已经预检过这个服务（拿得到它的协议）时用这个，省掉一次最长 20 秒的服务列表查询。
    ///
    /// 顺序：**先预检**（服务存在、有授权、发布方在线）——复用已有端口时也一样预检，服务被取消发布或授权被撤销后
    /// 再点一次立即报错，不会拿到一个刷新的有效期；预检通过后同键已开着就复用端口并把到期时间刷新为
    /// 「现在 + 有效期」，否则再探活、绑 `127.0.0.1:0` 并在当前运行时里起转发任务。预检失败时不会绑任何端口。
    pub async fn open_checked(
        self: &Arc<Self>,
        ctl: &UnixCtl,
        device: &str,
        service: &str,
        proto: &str,
    ) -> Result<Opened, Error> {
        let device = identifier(device.to_string())?;
        let service = identifier(service.to_string())?;
        if proto != "http" {
            return Err(Error::new("unsupported_protocol", "只有 HTTP 服务能映射到本机回环端口"));
        }
        let key = (device.clone(), service.clone());
        if let Some(opened) = self.reuse(&key, now_ms()) {
            return Ok(opened);
        }
        // 先确认能连上（授权、发布端在线、对方程序在运行），再开端口；连不上就立即报错，不留半开的端口。
        let probe = tokio::time::timeout(Duration::from_secs(20), crate::open_connect(ctl, &device, &service, None))
            .await
            .map_err(|_| Error::new("timeout", "服务连接超时"))?
            .map_err(|(_, code, message)| Error::new(code, message))?;
        let _ = probe.tx.try_send(nexus_wire::Input::CloseStdin);
        drop(probe);
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .map_err(|_| Error::new("local_listener", "无法建立本机服务转发"))?;
        let port = listener
            .local_addr()
            .map_err(|_| Error::new("local_listener", "无法读取本机服务地址"))?
            .port();
        let address = format!("http://127.0.0.1:{port}");
        let deadline = Arc::new(AtomicU64::new(now_ms() + self.ttl_ms()));
        let last_error = Arc::new(Mutex::new(None));
        let (stop_tx, mut stop_rx) = oneshot::channel();
        {
            let mut entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
            let now = now_ms();
            // 预检期间可能有人先开了同一个键：那一份胜出，这里刚绑的端口直接丢掉。
            if entries.get(&key).is_some_and(|entry| entry.deadline_ms.load(Ordering::Relaxed) > now) {
                drop(entries);
                drop(listener);
                return self.reuse(&key, now_ms()).ok_or_else(|| Error::new("internal", "本机转发状态已变化，请重试"));
            }
            // 已到期但任务还没收尾的条目会被下面这次插入替换掉（旧任务按端口判断，不会误删新条目）。
            if entries.len() >= self.limit && !entries.contains_key(&key) {
                return Err(Error::new("too_many_services", "已打开的服务太多，请稍后重试"));
            }
            entries.insert(
                key.clone(),
                Entry {
                    port,
                    deadline_ms: Arc::clone(&deadline),
                    stop: Some(stop_tx),
                    last_error: Arc::clone(&last_error),
                },
            );
        }
        let this = Arc::clone(self);
        let task_key = key;
        let task_ctl = ctl.clone();
        let task_device = device;
        let task_service = service;
        let task_deadline = Arc::clone(&deadline);
        let task_error = Arc::clone(&last_error);
        tokio::spawn(async move {
            tokio::select! {
                _ = serve(task_ctl, listener, task_device, task_service, task_error) => {}
                _ = &mut stop_rx => {}
                _ = wait_until_expired(task_deadline) => {}
            }
            this.remove(&task_key, port);
        });
        Ok(Opened { port, address, expires_at_ms: deadline.load(Ordering::Relaxed) })
    }

    /// 现在开着的映射（按设备、服务排序）。已经到期但任务还没收尾的不列出。
    pub fn state(&self) -> Vec<ForwardState> {
        let now = now_ms();
        let entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        let mut rows: Vec<ForwardState> = entries
            .iter()
            .filter_map(|((device, service), entry)| {
                let expires_at_ms = entry.deadline_ms.load(Ordering::Relaxed);
                if expires_at_ms <= now {
                    return None;
                }
                Some(ForwardState {
                    device: device.clone(),
                    service: service.clone(),
                    port: entry.port,
                    address: format!("http://127.0.0.1:{}", entry.port),
                    expires_at_ms,
                    remaining_secs: (expires_at_ms - now).div_ceil(1000),
                    last_error: entry.last_error.lock().unwrap_or_else(|e| e.into_inner()).clone(),
                })
            })
            .collect();
        rows.sort_by(|a, b| (&a.device, &a.service).cmp(&(&b.device, &b.service)));
        rows
    }

    /// 停掉匹配的映射：`device` / `service` 为 `None` 表示不限。返回停掉的条数。
    pub fn stop(&self, device: Option<&str>, service: Option<&str>) -> usize {
        let mut entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        let keys: Vec<Key> = entries
            .keys()
            .filter(|(d, s)| device.is_none_or(|want| want == d) && service.is_none_or(|want| want == s))
            .cloned()
            .collect();
        for key in &keys {
            if let Some(mut entry) = entries.remove(key) {
                if let Some(stop) = entry.stop.take() {
                    let _ = stop.send(());
                }
            }
        }
        keys.len()
    }

    fn ttl_ms(&self) -> u64 {
        self.ttl.as_millis() as u64
    }

    /// 复用已有条目并把到期时间刷新为「现在 + 有效期」。
    fn reuse(&self, key: &Key, now: u64) -> Option<Opened> {
        let entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        let entry = entries.get(key)?;
        let current = entry.deadline_ms.load(Ordering::Relaxed);
        if current <= now {
            return None;
        }
        let deadline = now + self.ttl_ms();
        entry.deadline_ms.store(deadline, Ordering::Relaxed);
        Some(Opened { port: entry.port, address: format!("http://127.0.0.1:{}", entry.port), expires_at_ms: deadline })
    }

    fn remove(&self, key: &Key, port: u16) {
        let mut entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        if entries.get(key).is_some_and(|entry| entry.port == port) {
            entries.remove(key);
        }
    }
}

/// 睡到 `deadline_ms`；期间被刷新就继续睡到新的到期时间。到期返回。
async fn wait_until_expired(deadline: Arc<AtomicU64>) {
    loop {
        let target = deadline.load(Ordering::Relaxed);
        let now = now_ms();
        if now >= target {
            return;
        }
        tokio::time::sleep(Duration::from_millis(target - now)).await;
    }
}

/// 回环端口上的每个连接各走一次授权并搬到服务；连不上时记下原因、直接关掉这个 TCP 连接。
async fn serve(
    ctl: UnixCtl,
    listener: TcpListener,
    device: String,
    service: String,
    last_error: Arc<Mutex<Option<String>>>,
) {
    let conns = futures_util::stream::FuturesUnordered::new();
    tokio::pin!(conns);
    loop {
        tokio::select! {
            accepted = listener.accept() => {
                let Ok((socket, _)) = accepted else { continue };
                let ctl = &ctl;
                let (device, service) = (&device, &service);
                let last_error = Arc::clone(&last_error);
                conns.push(async move {
                    let mut session = match crate::open_connect(ctl, device, service, None).await {
                        Ok(session) => session,
                        Err((_, _, message)) => {
                            *last_error.lock().unwrap_or_else(|e| e.into_inner()) = Some(message);
                            return;
                        }
                    };
                    *last_error.lock().unwrap_or_else(|e| e.into_inner()) = None;
                    let (mut rd, mut wr) = socket.into_split();
                    pipe(&mut session, &mut rd, &mut wr).await;
                });
            }
            Some(()) = futures_util::StreamExt::next(&mut conns), if !conns.is_empty() => {}
        }
    }
}
