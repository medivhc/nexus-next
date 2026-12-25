//! 访客在桌面上经临时分享连原始 TCP 服务（R161）：`nexus connect --share '<分享链接>' [--listen 地址:端口]`。
//!
//! 不需要加入网络，也不经本机常驻程序：命令自己用一个只在内存里的临时身份连到分享设备（端到端加密的 iroh QUIC），
//! 分享链接本身就是凭据——只授权到那一个服务，有效期、次数、撤销都由分享设备按 R73/R93 判定。
//! 打开时扣一次次数；之后每个本机连接各自经同一令牌连到服务（只认打开过的这个临时身份）。
//! 分享被撤销或过期后，已有连接由分享设备断开，新连接被拒绝，命令以对应的退出码结束。
//! 本机监听地址只能是回环地址（127.0.0.1、::1），命令不做任何无鉴权的本机探活。

use crate::{exit_for, fail, Sink, EXIT_INVALID_INPUT, EXIT_UNREACHABLE};
use nexus_fabric_iroh::{Config, IrohTransport, Relay};
use nexus_web_core::{GuestShare, ShareLink};
use nexus_wire::{ShareInfo, ShareTarget, WireError};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// 访客看到的客户端类型：SSH 服务一般发布成 `tcp`，名字是 ssh（或以 ssh 开头）时按 SSH 给建议。
pub fn client_kind<'a>(proto: &'a str, name: &str) -> &'a str {
    if proto == "tcp" && name.to_ascii_lowercase().starts_with("ssh") { "ssh" } else { proto }
}

/// 分享的服务在访客这边用什么连：给人看的一行建议。
pub fn client_hint(proto: &str, local: &str) -> String {
    let port = local.rsplit_once(':').map_or(local, |(_, p)| p);
    match proto {
        "ssh" => format!("用 ssh -p {port} <用户>@127.0.0.1 登录"),
        "vnc" => format!("用本机的 VNC 查看器连接 {local}"),
        "rdp" => format!("用远程桌面客户端连接 {local}"),
        "http" => format!("在浏览器里打开 http://{local}/"),
        _ => format!("用对应的客户端连接 {local}"),
    }
}

fn describe(info: &ShareInfo) -> Result<(String, String, bool), String> {
    match &info.target {
        ShareTarget::Tcp { name, proto, view_only } => Ok((name.clone(), proto.clone(), *view_only)),
        ShareTarget::Service { name } => Ok((name.clone(), "http".into(), false)),
        ShareTarget::Drive { .. } => Err("这项分享是文件或目录：在浏览器里打开分享链接查看".into()),
        ShareTarget::Terminal { .. } => Err("这项分享是只读终端：在浏览器里打开分享链接观看".into()),
    }
}

fn fail_share<K: Sink>(sink: &mut K, e: &WireError) -> i32 {
    let (code, kind) = exit_for(e.code);
    fail(sink, code, kind, &e.message)
}

async fn guest_transport(link: &ShareLink) -> std::io::Result<IrohTransport> {
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).map_err(|e| std::io::Error::other(e.to_string()))?;
    // 只用链接里给出的中继；没有中继时只直连，不去联系任何公共服务。
    let relay = nexus_fabric_iroh::hint_relay(&link.hint).map_or(Relay::Disabled, Relay::Custom);
    let config = Config { relay, discovery: false, bind: None, direct: true, scheduling: true, rendezvous: None, allow_virtual_direct: false, keepalive: None, public_relay_fallback: false, public_relay_urls: None, allow_loopback_relays: false,  egress_proxy: nexus_fabric_iroh::EgressProxy::Direct };
    IrohTransport::bind(seed, config).await
}

async fn copy_both<A, B>(a: &mut A, b: &mut B)
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    let _ = tokio::io::copy_bidirectional(a, b).await;
}

/// 标准输入输出接到服务上（例如作为 `ssh -o ProxyCommand=...`）。
async fn stdio<S: AsyncRead + AsyncWrite + Unpin>(stream: &mut S) {
    let (mut rd, mut wr) = tokio::io::split(stream);
    let mut stdin = tokio::io::stdin();
    let mut stdout = tokio::io::stdout();
    let up = async {
        let _ = tokio::io::copy(&mut stdin, &mut wr).await;
        let _ = wr.shutdown().await;
    };
    let down = async {
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            match rd.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if stdout.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                    let _ = stdout.flush().await;
                }
            }
        }
    };
    tokio::join!(up, down);
}

/// `nexus connect --share <链接> [--listen <地址>]`。
pub async fn run<K: Sink>(link: &str, listen: Option<&str>, sink: &mut K) -> i32 {
    let parsed = match ShareLink::parse(link) {
        Ok(p) => p,
        Err(m) => return fail(sink, EXIT_INVALID_INPUT, "invalid_input", &format!("分享链接不对：{m}")),
    };
    let addr: Option<std::net::SocketAddr> = match listen.map(str::parse::<std::net::SocketAddr>) {
        None => None,
        // 只在本机监听：别的机器连得上这个端口，就等于把这项分享转借给了它（扩大授权面）。
        Some(Ok(a)) if a.ip().is_loopback() => Some(a),
        Some(Ok(_)) => {
            return fail(sink, EXIT_INVALID_INPUT, "invalid_input", &format!("--listen 只能是本机地址，例如 127.0.0.1:2222：{}", listen.unwrap_or_default()))
        }
        Some(Err(_)) => return fail(sink, EXIT_INVALID_INPUT, "invalid_input", &format!("--listen 应当是 地址:端口：{}", listen.unwrap_or_default())),
    };
    let transport = match guest_transport(&parsed).await {
        Ok(t) => t,
        Err(e) => return fail(sink, EXIT_UNREACHABLE, "unreachable", &format!("无法启动连接（{e}）")),
    };
    let guest = match GuestShare::open(transport, &parsed).await {
        Ok(g) => g,
        Err(e) => return fail_share(sink, &e),
    };
    let (name, proto, view_only) = match describe(guest.info()) {
        Ok(d) => d,
        Err(m) => return fail(sink, EXIT_INVALID_INPUT, "invalid_input", &m),
    };
    // 先确认服务能用，再开始监听。
    let first = match guest.service_stream().await {
        Ok(s) => s,
        Err(e) => return fail_share(sink, &e),
    };
    let device = guest.info().device.clone();
    let Some(addr) = addr else {
        let (_conn, mut stream) = first;
        stdio(&mut stream).await;
        return 0;
    };
    drop(first);
    let listener = match tokio::net::TcpListener::bind(addr).await {
        Ok(l) => l,
        Err(e) => return fail(sink, EXIT_INVALID_INPUT, "invalid_input", &format!("无法监听 {addr}：{e}")),
    };
    let local = listener.local_addr().map(|a| a.to_string()).unwrap_or_else(|_| addr.to_string());
    let mode = if view_only { "，只读观看" } else { "" };
    sink.out(
        format!(
            "分享 {}：{device}/{name}（{proto}{mode}）→ {local}（按 Ctrl-C 停止）\n{}\n",
            guest.info().id,
            client_hint(client_kind(&proto, &name), &local)
        )
        .as_bytes(),
    );
    let conns = futures_util::stream::FuturesUnordered::new();
    tokio::pin!(conns);
    let (stop_tx, mut stop_rx) = tokio::sync::mpsc::unbounded_channel::<WireError>();
    loop {
        tokio::select! {
            accepted = listener.accept() => {
                let Ok((mut socket, _)) = accepted else { continue };
                let (g, stop) = (&guest, stop_tx.clone());
                conns.push(async move {
                    match g.service_stream().await {
                        Ok((_conn, mut stream)) => copy_both(&mut socket, &mut stream).await,
                        Err(e) => {
                            let _ = stop.send(e);
                        }
                    }
                });
            }
            Some(e) = stop_rx.recv() => {
                // 分享失效（撤销、过期）或服务不在了：不再接受新连接。
                if e.code != nexus_wire::ErrorCode::Unreachable {
                    return fail_share(sink, &e);
                }
                sink.err(format!("这次连接失败：{}\n", e.message).as_bytes());
            }
            Some(()) = futures_util::StreamExt::next(&mut conns), if !conns.is_empty() => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hints_by_protocol() {
        assert_eq!(client_hint("ssh", "127.0.0.1:2222"), "用 ssh -p 2222 <用户>@127.0.0.1 登录");
        assert!(client_hint("vnc", "127.0.0.1:5901").contains("VNC 查看器连接 127.0.0.1:5901"));
        assert!(client_hint("postgres", "127.0.0.1:5432").contains("127.0.0.1:5432"));
        assert_eq!(client_kind("tcp", "ssh-home"), "ssh");
        assert_eq!(client_kind("tcp", "db"), "tcp");
        assert_eq!(client_kind("vnc", "ssh"), "vnc");
    }

    #[test]
    fn only_service_shares_can_be_connected() {
        let info = |target| ShareInfo { id: "01".into(), device: "home".into(), target, expires_at: nexus_core_proto::Timestamp(1), remaining_uses: None };
        assert_eq!(
            describe(&info(ShareTarget::Tcp { name: "ssh".into(), proto: "ssh".into(), view_only: false })),
            Ok(("ssh".into(), "ssh".into(), false))
        );
        assert!(describe(&info(ShareTarget::Drive { ws: "w".into(), path: "/".into() })).is_err());
        assert!(describe(&info(ShareTarget::Terminal { session: "main".into() })).is_err());
    }
}
