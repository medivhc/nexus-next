//! SSH 客户端核心（R164）：浏览器里和原生测试里运行的是同一份代码。
//!
//! 流程：[`Ssh::connect`] 发起握手，服务端亮出主机密钥后先把指纹交给调用方（页面让访客核对），
//! 调用方决定是否继续；之后用密码或私钥登录，再开一个带伪终端的 shell。
//! 密码和私钥只作为参数经过这里，不保存、不外传（R164 红线）。

use nexus_net_core::ssh_hostkey::{fingerprint, HOST_KEY_ALGORITHMS};
use russh::client::{self, Handle, Handler};
use russh::keys::{decode_secret_key, Algorithm, EcdsaCurve, HashAlg, PrivateKeyWithHashAlg, PublicKeyOrCertificate};
use russh::{ChannelMsg, ChannelReadHalf, ChannelWriteHalf, Disconnect};
use std::borrow::Cow;
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::oneshot;

/// 服务端的主机密钥。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostKey {
    pub algorithm: String,
    pub fingerprint: String,
}

/// 出错的原因（给页面显示的中文说明）。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SshError(pub String);

impl std::fmt::Display for SshError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

fn describe(e: &russh::Error) -> String {
    match e {
        russh::Error::UnknownKey => "访客没有确认主机密钥，连接已取消".into(),
        russh::Error::NoCommonAlgo { kind, .. } => format!("与 SSH 服务没有共同支持的算法（{kind:?}）"),
        russh::Error::Disconnect | russh::Error::HUP => "SSH 连接已断开".into(),
        russh::Error::IO(io) if io.kind() == std::io::ErrorKind::UnexpectedEof => "SSH 连接已断开".into(),
        other => format!("SSH 出错：{other}"),
    }
}

/// 浏览器里的主机密钥算法顺序：与分享设备读指纹时的顺序（[`HOST_KEY_ALGORITHMS`]）一致，
/// 服务端因此选同一把密钥，访客看到的指纹与分享者看到的一致。
pub fn host_key_algorithms() -> Vec<Algorithm> {
    HOST_KEY_ALGORITHMS
        .iter()
        .filter_map(|name| match *name {
            "ssh-ed25519" => Some(Algorithm::Ed25519),
            "ecdsa-sha2-nistp256" => Some(Algorithm::Ecdsa { curve: EcdsaCurve::NistP256 }),
            "ecdsa-sha2-nistp384" => Some(Algorithm::Ecdsa { curve: EcdsaCurve::NistP384 }),
            "ecdsa-sha2-nistp521" => Some(Algorithm::Ecdsa { curve: EcdsaCurve::NistP521 }),
            "rsa-sha2-512" => Some(Algorithm::Rsa { hash: Some(HashAlg::Sha512) }),
            "rsa-sha2-256" => Some(Algorithm::Rsa { hash: Some(HashAlg::Sha256) }),
            _ => None,
        })
        .collect()
}

struct Guard {
    shown: Option<oneshot::Sender<HostKey>>,
    decision: Option<oneshot::Receiver<bool>>,
    /// 访客接受过的主机密钥（编码后的公钥）：服务端重新协商密钥时必须还是这一把。
    accepted: Option<Vec<u8>>,
}

impl Handler for Guard {
    type Error = russh::Error;

    async fn check_server_key(&mut self, key: &PublicKeyOrCertificate) -> Result<bool, Self::Error> {
        // 只认裸主机密钥：证书要先知道信任哪个签发机构，访客页面没有这份信息（也没有请求证书算法）。
        let PublicKeyOrCertificate::PublicKey { key, .. } = key else { return Ok(false) };
        let blob = key.to_bytes().map_err(|_| russh::Error::UnknownKey)?;
        let host = HostKey { algorithm: key.algorithm().as_str().to_string(), fingerprint: fingerprint(&blob) };
        let (Some(shown), Some(decision)) = (self.shown.take(), self.decision.take()) else {
            // 重新协商密钥（服务端发起）：不再问访客，主机密钥必须与访客接受过的那把相同，否则断开。
            return Ok(self.accepted.as_deref() == Some(blob.as_slice()));
        };
        if shown.send(host).is_err() {
            return Ok(false);
        }
        let accept = decision.await.unwrap_or(false);
        if accept {
            self.accepted = Some(blob);
        }
        Ok(accept)
    }
}

/// 握手进行中：主机密钥已经亮出，等访客决定。
pub struct Pending {
    pub host_key: HostKey,
    decide: oneshot::Sender<bool>,
    handshake: oneshot::Receiver<Result<Handle<Guard>, russh::Error>>,
}

/// 已通过主机密钥核对的 SSH 连接。
pub struct Ssh {
    handle: Handle<Guard>,
}

/// 登录结果。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Login {
    Ok,
    /// 用户名或密码/私钥不对，可以再试。
    Rejected,
}

/// 运行中的 shell：输出从 [`Shell::output`] 读，输入写进 [`ShellInput`]。
pub struct Shell {
    read: ChannelReadHalf,
}

pub struct ShellInput {
    write: ChannelWriteHalf<client::Msg>,
}

/// shell 的一段输出或结束。
#[derive(Debug, PartialEq, Eq)]
pub enum Output {
    Data(Vec<u8>),
    /// 远端程序退出（带退出码）后通道关闭。
    Exited(Option<u32>),
    /// 连接没有正常收尾就断了（例如分享被撤销后分享设备断开了连接）。
    Lost,
}

impl Ssh {
    /// 在 `stream` 上开始握手。`spawn` 用来在后台运行握手（浏览器里是 `spawn_local`，原生是 tokio）。
    /// 服务端亮出主机密钥时返回 [`Pending`]。
    pub async fn connect<S>(stream: S, spawn: impl FnOnce(std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>)) -> Result<Pending, SshError>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (shown_tx, shown_rx) = oneshot::channel();
        let (decide_tx, decide_rx) = oneshot::channel();
        let (done_tx, mut done_rx) = oneshot::channel();
        let preferred = russh::Preferred { key: Cow::Owned(host_key_algorithms()), ..Default::default() };
        let config = Arc::new(client::Config {
            client_id: russh::SshId::Standard(Cow::Borrowed("SSH-2.0-nexus_web_ssh")),
            preferred,
            // 原生环境（场景测试）用心跳及时发现连接已断。浏览器里没有 tokio 计时器（`std::time` 在
            // wasm32-unknown-unknown 上直接 panic），不开心跳：撤销、过期时分享设备会关闭连接，页面照样能察觉。
            keepalive_interval: if cfg!(target_arch = "wasm32") { None } else { Some(std::time::Duration::from_secs(30)) },
            ..Default::default()
        });
        let guard = Guard { shown: Some(shown_tx), decision: Some(decide_rx), accepted: None };
        spawn(Box::pin(async move {
            let _ = done_tx.send(client::connect_stream(config, stream, guard).await);
        }));
        tokio::select! {
            key = shown_rx => match key {
                Ok(host_key) => Ok(Pending { host_key, decide: decide_tx, handshake: done_rx }),
                Err(_) => Err(SshError(match done_rx.try_recv() {
                    Ok(Err(e)) => describe(&e),
                    _ => "SSH 握手没有完成".into(),
                })),
            },
            done = &mut done_rx => Err(SshError(match done {
                Ok(Err(e)) => describe(&e),
                _ => "SSH 服务没有亮出主机密钥".into(),
            })),
        }
    }
}

impl Pending {
    /// 访客核对过指纹：`accept` 为假时取消连接。
    pub async fn decide(self, accept: bool) -> Result<Ssh, SshError> {
        let _ = self.decide.send(accept);
        match self.handshake.await {
            Ok(Ok(handle)) if accept => Ok(Ssh { handle }),
            Ok(Ok(_)) => Err(SshError("访客没有确认主机密钥，连接已取消".into())),
            Ok(Err(e)) => Err(SshError(describe(&e))),
            Err(_) => Err(SshError("SSH 握手没有完成".into())),
        }
    }
}

impl Ssh {
    pub async fn login_password(&mut self, user: &str, password: &str) -> Result<Login, SshError> {
        match self.handle.authenticate_password(user, password).await {
            Ok(r) if r.success() => Ok(Login::Ok),
            Ok(_) => Ok(Login::Rejected),
            Err(e) => Err(SshError(describe(&e))),
        }
    }

    /// 私钥登录：`pem` 是 OpenSSH / PEM / PuTTY 格式的私钥文本，带口令时给出 `passphrase`。
    pub async fn login_key(&mut self, user: &str, pem: &str, passphrase: Option<&str>) -> Result<Login, SshError> {
        let key = decode_secret_key(pem, passphrase).map_err(|e| match e {
            russh::keys::Error::KeyIsEncrypted => SshError("私钥有口令保护，请填写口令".into()),
            other => SshError(format!("读不了这把私钥（{other}）：支持 OpenSSH 格式的 ed25519、ECDSA 私钥")),
        })?;
        let hash = if key.algorithm().is_rsa() {
            self.handle.best_supported_rsa_hash().await.map_err(|e| SshError(describe(&e)))?.flatten()
        } else {
            None
        };
        let key = PrivateKeyWithHashAlg::new(Arc::new(key), hash);
        match self.handle.authenticate_publickey(user, key).await {
            Ok(r) if r.success() => Ok(Login::Ok),
            Ok(_) => Ok(Login::Rejected),
            Err(e) => Err(SshError(describe(&e))),
        }
    }

    /// 开一个带伪终端（xterm-256color）的交互 shell。
    pub async fn shell(&self, cols: u32, rows: u32) -> Result<(Shell, ShellInput), SshError> {
        let channel = self.handle.channel_open_session().await.map_err(|e| SshError(describe(&e)))?;
        channel
            .request_pty(false, "xterm-256color", cols, rows, 0, 0, &[])
            .await
            .map_err(|e| SshError(describe(&e)))?;
        channel.request_shell(false).await.map_err(|e| SshError(describe(&e)))?;
        let (read, write) = channel.split();
        Ok((Shell { read }, ShellInput { write }))
    }

    /// 主动结束连接。
    pub async fn close(&self) {
        let _ = self.handle.disconnect(Disconnect::ByApplication, "", "").await;
    }
}

impl Shell {
    /// 下一段输出。
    pub async fn output(&mut self) -> Output {
        let mut exit = None;
        loop {
            match self.read.wait().await {
                Some(ChannelMsg::Data { data }) | Some(ChannelMsg::ExtendedData { data, .. }) => {
                    return Output::Data(data.to_vec());
                }
                Some(ChannelMsg::ExitStatus { exit_status }) => exit = Some(exit_status),
                Some(ChannelMsg::Close) => return Output::Exited(exit),
                Some(ChannelMsg::Eof) if exit.is_some() => return Output::Exited(exit),
                Some(_) => {}
                // 通道没有收到关闭就没了：连接断了。
                None => return if exit.is_some() { Output::Exited(exit) } else { Output::Lost },
            }
        }
    }
}

impl ShellInput {
    pub async fn write(&self, bytes: &[u8]) -> Result<(), SshError> {
        self.write.data_bytes(bytes.to_vec()).await.map_err(|e| SshError(describe(&e)))
    }

    pub async fn resize(&self, cols: u32, rows: u32) -> Result<(), SshError> {
        self.write.window_change(cols, rows, 0, 0).await.map_err(|e| SshError(describe(&e)))
    }
}
