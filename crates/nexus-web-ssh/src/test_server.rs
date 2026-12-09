//! 测试用的最小 SSH 服务端（R164 的场景测试与 tools/web-e2e）：固定种子的 ed25519 主机密钥，
//! 密码或指定公钥登录，一个只会回显的“shell”。不是产品功能，只在 `test-server` 特性下编译。
//!
//! shell 的行为：先输出 `nexus test shell` 和提示符 `$ `；回显键入的字符；回车后
//! `whoami` 输出登录用户名，`size` 输出终端尺寸（列x行），`exit` 以退出码 0 结束，其他输出 `echo:<行>`。

use nexus_net_core::ssh_hostkey::fingerprint;
use russh::keys::ssh_key::private::Ed25519Keypair;
use russh::keys::{PrivateKey, PublicKey};
use russh::server::{Auth, ChannelOpenHandle, Msg, Session, VerifiedPublicKey};
use russh::{Channel, ChannelId};
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncWrite};

/// 测试服务端的配置。
#[derive(Clone)]
pub struct TestSshd {
    pub host_seed: [u8; 32],
    pub user: String,
    pub password: String,
    /// 允许登录的公钥（可选）。
    pub authorized_key: Option<PublicKey>,
}

impl TestSshd {
    pub fn host_key(&self) -> PrivateKey {
        PrivateKey::from(Ed25519Keypair::from_seed(&self.host_seed))
    }

    /// 主机密钥指纹（与 `ssh-keygen -lf` 相同的 `SHA256:…`）。
    pub fn fingerprint(&self) -> String {
        fingerprint(&self.host_key().public_key().to_bytes().expect("公钥能编码"))
    }

    /// 在一条连接上运行服务端，直到对方断开。
    pub async fn serve<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(&self, stream: S) {
        let config = Arc::new(russh::server::Config {
            keys: vec![self.host_key()],
            auth_rejection_time: std::time::Duration::from_millis(10),
            auth_rejection_time_initial: Some(std::time::Duration::ZERO),
            inactivity_timeout: None,
            ..Default::default()
        });
        let handler = Shell { cfg: self.clone(), user: String::new(), line: Vec::new(), size: (80, 24) };
        if let Ok(session) = russh::server::run_stream(config, stream, handler).await {
            let _ = session.await;
        }
    }
}

struct Shell {
    cfg: TestSshd,
    user: String,
    line: Vec<u8>,
    size: (u32, u32),
}

impl russh::server::Handler for Shell {
    type Error = russh::Error;

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        if user == self.cfg.user && password == self.cfg.password {
            self.user = user.to_string();
            return Ok(Auth::Accept);
        }
        Ok(Auth::reject())
    }

    async fn auth_publickey(&mut self, user: &str, key: VerifiedPublicKey<'_>) -> Result<Auth, Self::Error> {
        if user == self.cfg.user && self.cfg.authorized_key.as_ref().is_some_and(|k| k.key_data() == key.public_key.key_data()) {
            self.user = user.to_string();
            return Ok(Auth::Accept);
        }
        Ok(Auth::reject())
    }

    async fn channel_open_session(&mut self, _c: Channel<Msg>, reply: ChannelOpenHandle, _s: &mut Session) -> Result<(), Self::Error> {
        reply.accept().await;
        Ok(())
    }

    async fn pty_request(
        &mut self,
        channel: ChannelId,
        _term: &str,
        cols: u32,
        rows: u32,
        _pw: u32,
        _ph: u32,
        _modes: &[(russh::Pty, u32)],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.size = (cols, rows);
        session.channel_success(channel)
    }

    async fn window_change_request(&mut self, _c: ChannelId, cols: u32, rows: u32, _pw: u32, _ph: u32, _s: &mut Session) -> Result<(), Self::Error> {
        self.size = (cols, rows);
        Ok(())
    }

    async fn shell_request(&mut self, channel: ChannelId, session: &mut Session) -> Result<(), Self::Error> {
        session.channel_success(channel)?;
        session.data(channel, b"nexus test shell\r\n$ ".to_vec())
    }

    async fn data(&mut self, channel: ChannelId, data: &[u8], session: &mut Session) -> Result<(), Self::Error> {
        for &b in data {
            if b != b'\r' && b != b'\n' {
                self.line.push(b);
                session.data(channel, vec![b])?;
                continue;
            }
            let line = String::from_utf8_lossy(&std::mem::take(&mut self.line)).into_owned();
            let reply = match line.trim() {
                "exit" => {
                    session.data(channel, b"\r\nbye\r\n".to_vec())?;
                    session.exit_status_request(channel, 0)?;
                    session.eof(channel)?;
                    return session.close(channel);
                }
                "whoami" => self.user.clone(),
                "size" => format!("{}x{}", self.size.0, self.size.1),
                other => format!("echo:{other}"),
            };
            session.data(channel, format!("\r\n{reply}\r\n$ ").into_bytes())?;
        }
        Ok(())
    }
}
