//! Opt-in Linux owner control for runtimes without Unix domain sockets.
use nix::errno::Errno;
use nix::fcntl::{Flock, FlockArg};
use ring::hmac;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::net::Ipv4Addr;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const TIMEOUT: Duration = Duration::from_secs(2);
/// marker 刚被创建时内容可能还没写完；修改时间在此窗口内视为「正在启动」。
const STARTING_GRACE: Duration = Duration::from_secs(2);

pub struct Listener {
    listener: TcpListener,
    port: u16,
    key: [u8; 32],
    endpoint: PathBuf,
    /// marker 当前的 (dev, ino)：自愈重写后会变化，Drop 只删除属于自己的那份。
    identity: Mutex<(u64, u64)>,
    /// daemon 生命周期内独占的实例锁（flock），防止 marker 被删后第二个实例双开。
    _instance_lock: Flock<File>,
}

pub fn enabled() -> bool {
    std::env::var_os("NEXUS_LOCAL_CONTROL_TCP").is_some_and(|v| v == "1")
}

fn marker(path: &Path) -> PathBuf {
    path.with_extension("sock.tcp")
}

fn lock_path(path: &Path) -> PathBuf {
    path.with_extension("sock.lock")
}

/// 同一数据目录只允许一个 daemon：锁文件由进程整个生命周期持有，进程退出/崩溃自动释放。
/// 不依赖 marker 是否存在——marker 被外部删除或覆盖时，第二实例仍会被拒绝。
fn acquire_instance_lock(path: &Path) -> io::Result<Flock<File>> {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(lock_path(path))?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.mode() & 0o777 != 0o600 {
        return Err(format_error());
    }
    Flock::lock(file, FlockArg::LockExclusiveNonblock).map_err(|(_, errno)| {
        if errno == Errno::EAGAIN || errno == Errno::EACCES {
            io::Error::new(
                io::ErrorKind::AddrInUse,
                "同一数据目录已有常驻程序在运行（控制入口被占用）；先停掉它再启动",
            )
        } else {
            io::Error::from_raw_os_error(errno as i32)
        }
    })
}

fn create_marker(endpoint: &Path, port: u16, key: &[u8; 32]) -> io::Result<(u64, u64)> {
    let mut file = OpenOptions::new()
        .write(true)
        .mode(0o600)
        .create_new(true)
        .open(endpoint)?;
    let meta = match file.metadata() {
        Ok(meta) => meta,
        Err(error) => {
            let _ = std::fs::remove_file(endpoint);
            return Err(error);
        }
    };
    if let Err(error) = file
        .write_all(&port.to_be_bytes())
        .and_then(|_| file.write_all(key))
    {
        let _ = std::fs::remove_file(endpoint);
        return Err(error);
    }
    Ok((meta.dev(), meta.ino()))
}

fn random() -> io::Result<[u8; 32]> {
    let mut bytes = [0; 32];
    getrandom::fill(&mut bytes).map_err(|e| io::Error::other(e.to_string()))?;
    Ok(bytes)
}

fn auth_error() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "Nexus loopback control authentication failed",
    )
}

/// marker 内容不合规（长度/权限/类型不对）。与真实 IO 错误区分：
/// 只有它能证明文件是半截或损坏的，其余 IO 错误不能当残留处理。
fn format_error() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "Nexus loopback control endpoint file is malformed",
    )
}

fn auth_data(role: u8, server: &[u8; 32], client: &[u8; 32]) -> [u8; 65] {
    let mut msg = [0; 65];
    msg[0] = role;
    msg[1..33].copy_from_slice(server);
    msg[33..].copy_from_slice(client);
    msg
}

/// 残留端点文件的探测结论。
enum Probe {
    /// 旧 daemon 真的在跑且认证通过：占用，拒绝双开。
    Live,
    /// 连不上或认证不符：旧 daemon 已死（强杀残留、端口被无关进程复用等），可清理。
    Stale,
    /// 文件刚被创建、内容还没写完：另一个 daemon 可能正在启动，稍等再探。
    Starting,
    /// 端口有人监听但不完成认证握手：无法确认是死是活，保守拒绝并说明。
    Unknown,
}

/// 客户端一侧的认证握手（connect 与残留探测共用）。
/// proof 校验失败返回 InvalidData，与连接层 IO 错误区分：
/// 它证明对方不是持有 marker 密钥的 daemon。
async fn authenticate_client(stream: &mut TcpStream, secret: &[u8; 32]) -> io::Result<()> {
    let key = hmac::Key::new(hmac::HMAC_SHA256, secret);
    let client = random()?;
    let mut server = [0; 32];
    let mut proof = [0; 32];
    stream.read_exact(&mut server).await?;
    stream.write_all(&client).await?;
    stream
        .write_all(hmac::sign(&key, &auth_data(b'C', &server, &client)).as_ref())
        .await?;
    stream.read_exact(&mut proof).await?;
    hmac::verify(&key, &auth_data(b'S', &server, &client), &proof).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "control endpoint proof mismatch",
        )
    })
}

/// 探测 marker 指向的旧 daemon 是否还活着。用 marker 里的密钥做完整认证握手，
/// 只有认证通过才算占用；单纯 TCP 连得上不算（端口可能已被无关进程复用）。
async fn probe(path: &Path) -> Probe {
    let (port, secret) = match endpoint_config(path) {
        Ok(config) => config,
        // 文件不存在：没有残留，按 Stale 处理让调用方直接重试创建。
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Probe::Stale,
        // 内容不完整/不合规：可能是另一个 daemon 刚 create_new 还没写完，
        // 也可能是强杀留下的半截文件。看修改时间区分。
        Err(e) if e.kind() == io::ErrorKind::InvalidData => {
            let fresh = std::fs::symlink_metadata(marker(path))
                .and_then(|m| m.modified())
                .is_ok_and(|t| t.elapsed().is_ok_and(|age| age < STARTING_GRACE));
            return if fresh { Probe::Starting } else { Probe::Stale };
        }
        // 其余 IO 错误（权限、fd 耗尽等）证明不了旧 daemon 已死，保守拒绝。
        Err(_) => return Probe::Unknown,
    };
    let handshake = async {
        let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).await?;
        let _ = stream.set_nodelay(true);
        authenticate_client(&mut stream, &secret).await
    };
    match tokio::time::timeout(TIMEOUT, handshake).await {
        Ok(Ok(())) => Probe::Live,
        // 以下都证明端口上不是持密钥的活 daemon：无人监听（已死）、
        // 认证不符（端口被无关进程复用）、对方中途断开/重置。
        Ok(Err(e))
            if matches!(
                e.kind(),
                io::ErrorKind::ConnectionRefused
                    | io::ErrorKind::InvalidData
                    | io::ErrorKind::UnexpectedEof
                    | io::ErrorKind::ConnectionReset
                    | io::ErrorKind::ConnectionAborted
                    | io::ErrorKind::BrokenPipe
            ) =>
        {
            Probe::Stale
        }
        // 超时或其它错误：有人监听却不完成握手，可能是正在启动/正忙的 daemon，
        // 保守按占用处理，避免误删活 daemon 的端点。
        _ => Probe::Unknown,
    }
}

pub async fn bind(path: &Path) -> io::Result<Listener> {
    let endpoint = marker(path);
    let instance_lock = acquire_instance_lock(path)?;
    // 强杀（SIGKILL）后 marker 文件残留：先探测旧 daemon，活着才拒绝双开，
    // 死了就清理残留后正常启动，不再要求用户手动删文件。
    // 总预算覆盖 Starting grace 期：半写残留能在同一次启动内自愈。
    let deadline = tokio::time::Instant::now() + STARTING_GRACE + TIMEOUT * 3;
    let mut unknown_retried = false;
    loop {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let port = listener.local_addr()?.port();
        let key = random()?;
        // Exclusive creation avoids replacing another daemon's endpoint/key.
        match create_marker(&endpoint, port, &key) {
            Ok((dev, ino)) => {
                return Ok(Listener {
                    listener,
                    port,
                    key,
                    endpoint,
                    identity: Mutex::new((dev, ino)),
                    _instance_lock: instance_lock,
                });
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                drop(listener);
                // 记下文件身份与内容：清理前核对没被换过（内容含随机密钥，
                // 防 inode 复用误判），避免删掉刚启动的 daemon 的端点。
                let identity = std::fs::symlink_metadata(&endpoint)
                    .ok()
                    .map(|m| (m.dev(), m.ino()));
                let snapshot = std::fs::read(&endpoint).ok();
                match probe(path).await {
                    Probe::Live => {
                        return Err(io::Error::new(
                            io::ErrorKind::AddrInUse,
                            "同一数据目录已有常驻程序在运行（控制入口被占用）；先停掉它再启动",
                        ));
                    }
                    Probe::Unknown
                        if !unknown_retried && tokio::time::Instant::now() < deadline =>
                    {
                        // accept 循环串行认证，活 daemon 正忙时探测会超时误判；
                        // 重试一次吸收瞬时误判。
                        unknown_retried = true;
                        tokio::time::sleep(Duration::from_millis(200)).await;
                    }
                    Probe::Unknown => {
                        return Err(io::Error::new(
                            io::ErrorKind::AddrInUse,
                            format!(
                                "控制入口文件 {} 残留且无法确认旧常驻程序已退出；确认无常驻程序运行后删除它再启动",
                                endpoint.display()
                            ),
                        ));
                    }
                    Probe::Starting if tokio::time::Instant::now() < deadline => {
                        tokio::time::sleep(Duration::from_millis(200)).await;
                    }
                    Probe::Starting => {
                        return Err(io::Error::new(
                            io::ErrorKind::AddrInUse,
                            format!(
                                "另一个常驻程序似乎正在启动（{} 刚被创建）；稍等片刻再试，不要手动删文件",
                                endpoint.display()
                            ),
                        ));
                    }
                    Probe::Stale => {
                        let unchanged = std::fs::symlink_metadata(&endpoint)
                            .is_ok_and(|m| Some((m.dev(), m.ino())) == identity)
                            && std::fs::read(&endpoint).ok() == snapshot;
                        if unchanged {
                            let _ = std::fs::remove_file(&endpoint);
                        }
                        if tokio::time::Instant::now() >= deadline {
                            return Err(io::Error::new(
                                io::ErrorKind::AddrInUse,
                                format!(
                                    "控制入口文件 {} 反复被占用，无法启动；确认无常驻程序运行后删除它再试",
                                    endpoint.display()
                                ),
                            ));
                        }
                    }
                }
            }
            Err(e) => return Err(e),
        }
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        let identity = *self.identity.lock().unwrap_or_else(|e| e.into_inner());
        if std::fs::symlink_metadata(&self.endpoint).is_ok_and(|m| (m.dev(), m.ino()) == identity) {
            let _ = std::fs::remove_file(&self.endpoint);
        }
    }
}

async fn authenticate_server(stream: &mut TcpStream, secret: &[u8; 32]) -> io::Result<()> {
    let server = random()?;
    let key = hmac::Key::new(hmac::HMAC_SHA256, secret);
    stream.write_all(&server).await?;
    let mut client = [0; 32];
    let mut proof = [0; 32];
    stream.read_exact(&mut client).await?;
    stream.read_exact(&mut proof).await?;
    hmac::verify(&key, &auth_data(b'C', &server, &client), &proof).map_err(|_| auth_error())?;
    stream
        .write_all(hmac::sign(&key, &auth_data(b'S', &server, &client)).as_ref())
        .await
}

impl Listener {
    /// marker 被外部删除（如启动脚本无条件 rm 清理遗留文件）或被其他残留覆盖时重新写回。
    /// 实例锁保证同一数据目录只有一个活 daemon，因此内容不是我们这份就是损坏/残留；
    /// 用临时文件原子替换，避免出现半截 marker 或删掉并发连接正在读的路径。
    fn repair_marker_if_needed(&self) {
        let existing = std::fs::symlink_metadata(&self.endpoint);
        match &existing {
            Ok(meta)
                if meta.file_type().is_file()
                    && read_marker_file(&self.endpoint)
                        .is_ok_and(|(port, key)| port == self.port && key == self.key) =>
            {
                return;
            }
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(_) => return,
        }
        // Temporary filenames must never include authentication material.
        let Ok(nonce) = random() else {
            return;
        };
        let suffix: String = nonce[..8].iter().map(|b| format!("{b:02x}")).collect();
        let tmp = self
            .endpoint
            .with_extension(format!("sock.tcp.tmp.{}.{suffix}", std::process::id()));
        match create_marker(&tmp, self.port, &self.key) {
            Ok((dev, ino)) => {
                if let Err(error) = std::fs::rename(&tmp, &self.endpoint) {
                    let _ = std::fs::remove_file(&tmp);
                    eprintln!("nexus daemon: 控制入口文件修复失败：{error}");
                    return;
                }
                *self.identity.lock().unwrap_or_else(|e| e.into_inner()) = (dev, ino);
                if existing.is_ok() {
                    eprintln!(
                        "nexus daemon: 控制入口文件内容异常，已重新写入 {}",
                        self.endpoint.display()
                    );
                } else {
                    eprintln!(
                        "nexus daemon: 控制入口文件已被删除，已重新写入 {}",
                        self.endpoint.display()
                    );
                }
            }
            Err(error) => eprintln!("nexus daemon: 控制入口文件修复失败：{error}"),
        }
    }

    pub async fn accept(&self) -> io::Result<TcpStream> {
        let mut heal = tokio::time::interval(Duration::from_millis(500));
        heal.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        heal.tick().await;
        loop {
            tokio::select! {
                biased;
                _ = heal.tick() => self.repair_marker_if_needed(),
                result = self.listener.accept() => {
                    let (mut stream, _) = result?;
                    let _ = stream.set_nodelay(true);
                    if matches!(tokio::time::timeout(TIMEOUT, authenticate_server(&mut stream, &self.key)).await, Ok(Ok(()))) {
                        return Ok(stream);
                    }
                }
            }
        }
    }
}

fn endpoint_config(path: &Path) -> io::Result<(u16, [u8; 32])> {
    read_marker_file(&marker(path))
}

fn read_marker_file(endpoint: &Path) -> io::Result<(u16, [u8; 32])> {
    let mut file: File = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(endpoint)?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.mode() & 0o777 != 0o600 || meta.len() != 34 {
        return Err(format_error());
    }
    let mut port = [0; 2];
    let mut key = [0; 32];
    file.read_exact(&mut port)?;
    file.read_exact(&mut key)?;
    Ok((u16::from_be_bytes(port), key))
}

pub async fn connect(path: &Path) -> io::Result<TcpStream> {
    let (port, secret) = endpoint_config(path)?;
    tokio::time::timeout(TIMEOUT, async move {
        let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).await?;
        let _ = stream.set_nodelay(true);
        authenticate_client(&mut stream, &secret)
            .await
            .map_err(|e| {
                if e.kind() == io::ErrorKind::InvalidData {
                    auth_error()
                } else {
                    e
                }
            })?;
        Ok(stream)
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "Nexus loopback control timed out"))?
}

#[cfg(test)]
// covers: R279
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[tokio::test]
    // covers: R279 F279-1, F279-5
    async fn rejects_wrong_credential_then_accepts_owner() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ctl.sock");
        let listener = bind(&path).await.unwrap();
        let address = listener.listener.local_addr().unwrap();
        assert!(address.ip().is_loopback());
        assert_eq!(
            std::fs::metadata(marker(&path))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        assert!(
            bind(&path).await.is_err(),
            "must not replace an active endpoint"
        );
        let server = tokio::spawn(async move {
            let mut client = listener.accept().await.unwrap();
            client.write_all(b"ok").await.unwrap();
        });
        let mut wrong = TcpStream::connect(address).await.unwrap();
        wrong.read_exact(&mut [0; 32]).await.unwrap();
        wrong.write_all(&[0; 64]).await.unwrap();
        assert_eq!(wrong.read(&mut [0; 1]).await.unwrap(), 0);
        let mut owner = connect(&path).await.unwrap();
        let mut result = [0; 2];
        owner.read_exact(&mut result).await.unwrap();
        assert_eq!(&result, b"ok");
        server.await.unwrap();
        assert!(!marker(&path).exists());
    }

    fn write_marker(path: &Path, contents: &[u8]) {
        std::fs::write(marker(path), contents).unwrap();
        std::fs::set_permissions(marker(path), std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    #[tokio::test]
    // covers: R279 F279-2
    async fn stale_marker_with_dead_port_is_reclaimed() {
        // 强杀残留：marker 格式完好，但端口上已无人监听。
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ctl.sock");
        let dead_port = {
            let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            listener.local_addr().unwrap().port()
        };
        let mut contents = dead_port.to_be_bytes().to_vec();
        contents.extend_from_slice(&[7; 32]);
        write_marker(&path, &contents);
        let listener = bind(&path).await.unwrap();
        let server = tokio::spawn(async move {
            let mut client = listener.accept().await.unwrap();
            client.write_all(b"ok").await.unwrap();
        });
        let mut owner = connect(&path).await.unwrap();
        let mut result = [0; 2];
        owner.read_exact(&mut result).await.unwrap();
        assert_eq!(&result, b"ok");
        server.await.unwrap();
    }

    #[tokio::test]
    // covers: R279 F279-2
    async fn stale_garbage_marker_is_reclaimed() {
        // 强杀留下的半截/损坏文件：等过 grace 期确认无人写完后清理启动。
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ctl.sock");
        write_marker(&path, b"half-written");
        let listener = bind(&path).await.unwrap();
        drop(listener);
        assert!(!marker(&path).exists());
    }

    #[tokio::test]
    // covers: R279 F279-1
    async fn live_daemon_marker_refuses_second_bind() {
        // 双开保护：旧 daemon 活着且能完成认证时，第二次 bind 必须被拒绝，
        // 且不能动它的 marker。
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ctl.sock");
        let listener = bind(&path).await.unwrap();
        let before = std::fs::read(marker(&path)).unwrap();
        let server = tokio::spawn(async move {
            while let Ok(mut client) = listener.accept().await {
                let _ = client.write_all(b"ok").await;
            }
        });
        let err = bind(&path)
            .await
            .err()
            .expect("second bind must be refused");
        assert_eq!(err.kind(), io::ErrorKind::AddrInUse);
        assert_eq!(std::fs::read(marker(&path)).unwrap(), before);
        server.abort();
    }

    #[tokio::test]
    // covers: R279 F279-2
    async fn fresh_half_written_marker_self_heals_after_grace() {
        // daemon 在 create_new 后、写完前被强杀：文件新鲜且半截。
        // bind 应等过 grace 期确认无人写完，再清理启动，而不是报错要手动删。
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ctl.sock");
        write_marker(&path, b"half");
        let started = std::time::Instant::now();
        let listener = bind(&path).await.unwrap();
        // 必须等过 grace 期才清理，不能一见半截文件就删（对方可能正在写）。
        assert!(started.elapsed() >= STARTING_GRACE);
        drop(listener);
        assert!(!marker(&path).exists());
    }

    #[tokio::test]
    // covers: R279 F279-2
    async fn silent_listener_marker_is_refused_and_kept() {
        // 端口有人监听但不完成握手：无法确认旧 daemon 已死，
        // 必须拒绝启动且不动 marker。
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ctl.sock");
        let silent = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port = silent.local_addr().unwrap().port();
        let mut contents = port.to_be_bytes().to_vec();
        contents.extend_from_slice(&[9; 32]);
        write_marker(&path, &contents);
        let err = bind(&path).await.err().expect("bind must be refused");
        assert_eq!(err.kind(), io::ErrorKind::AddrInUse);
        assert_eq!(std::fs::read(marker(&path)).unwrap(), contents);
        drop(silent);
    }
    #[tokio::test]
    // covers: R279 F279-1, F279-5
    async fn second_bind_refused_by_instance_lock_even_without_marker() {
        // R279：marker 被外部 rm 后，第二个 daemon 仍必须被实例锁拒绝，且不得写入自己的 marker。
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ctl.sock");
        let listener = bind(&path).await.unwrap();
        std::fs::remove_file(marker(&path)).unwrap();
        let err = bind(&path)
            .await
            .err()
            .expect("second bind must be refused by instance lock");
        assert_eq!(err.kind(), io::ErrorKind::AddrInUse);
        assert!(
            !marker(&path).exists(),
            "refused bind must not write a marker"
        );
        drop(listener);
        // 第一个实例退出后锁释放，可正常重新 bind。
        let again = bind(&path).await.unwrap();
        drop(again);
    }

    #[tokio::test]
    // covers: R279 F279-4
    async fn overwritten_marker_is_repaired_while_accepting() {
        // R279：marker 被其他残留覆盖（端口/key 与活 daemon 不一致）时，
        // accept 循环会原子替换回自己的 marker，CLI 仍能连上。
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ctl.sock");
        let listener = bind(&path).await.unwrap();
        let server = tokio::spawn(async move {
            let mut client = listener.accept().await.unwrap();
            client.write_all(b"ok").await.unwrap();
        });
        let mut wrong = 0u16.to_be_bytes().to_vec();
        wrong.extend_from_slice(&[0x5a; 32]);
        write_marker(&path, &wrong);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        loop {
            if std::fs::read(marker(&path)).ok().as_deref() != Some(wrong.as_slice()) {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "accept loop must replace overwritten marker"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let mut owner = connect(&path).await.unwrap();
        let mut result = [0; 2];
        owner.read_exact(&mut result).await.unwrap();
        assert_eq!(&result, b"ok");
        server.await.unwrap();
    }

    #[tokio::test]
    // covers: R279 F279-4, F279-5
    async fn marker_mode_is_checked_during_repair() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ctl.sock");
        let listener = bind(&path).await.unwrap();
        std::fs::set_permissions(marker(&path), std::fs::Permissions::from_mode(0o644))
            .unwrap();
        assert!(endpoint_config(&path).is_err());
        listener.repair_marker_if_needed();
        assert!(endpoint_config(&path).is_ok());
        assert_eq!(
            std::fs::metadata(marker(&path)).unwrap().mode() & 0o777,
            0o600
        );
    }

    #[tokio::test]
    // covers: R279 F279-1, F279-5
    async fn instance_lock_rejects_symlink() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ctl.sock");
        let other = dir.path().join("other");
        std::fs::write(&other, b"untouched").unwrap();
        std::os::unix::fs::symlink(&other, lock_path(&path)).unwrap();
        assert!(bind(&path).await.is_err());
        assert!(!marker(&path).exists());
        assert_eq!(std::fs::read(&other).unwrap(), b"untouched");
    }

    #[tokio::test]
    // covers: R279 F279-3
    async fn deleted_marker_is_recreated_while_accepting() {
        // R279：活 daemon 的 marker 被删除后，accept 循环会重新写回，CLI 仍能连上。
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ctl.sock");
        let listener = bind(&path).await.unwrap();
        let server = tokio::spawn(async move {
            let mut client = listener.accept().await.unwrap();
            client.write_all(b"ok").await.unwrap();
        });
        std::fs::remove_file(marker(&path)).unwrap();
        assert!(!marker(&path).exists());
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while !marker(&path).exists() && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(
            marker(&path).exists(),
            "accept loop must recreate deleted marker"
        );
        let mut owner = connect(&path).await.unwrap();
        let mut result = [0; 2];
        owner.read_exact(&mut result).await.unwrap();
        assert_eq!(&result, b"ok");
        server.await.unwrap();
    }
}
