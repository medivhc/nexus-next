//! 网页 SSH 客户端核心（R164）对着测试服务端：主机密钥核对、登录、shell、断开。
//! 浏览器里运行的是同一份代码（WebAssembly），这里在原生环境下验证。
//!
//! covers: R164

use nexus_net_core::ssh_hostkey::{Probe, Step};
use nexus_web_ssh::client::{Login, Output, Ssh};
use nexus_web_ssh::test_server::TestSshd;
use russh::keys::ssh_key::private::Ed25519Keypair;
use russh::keys::ssh_key::LineEnding;
use russh::keys::PrivateKey;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};

fn sshd() -> TestSshd {
    TestSshd { host_seed: [7; 32], user: "guest".into(), password: "pa55".into(), authorized_key: None }
}

fn pair(server: &TestSshd) -> DuplexStream {
    let (a, b) = tokio::io::duplex(64 * 1024);
    let s = server.clone();
    tokio::spawn(async move { s.serve(b).await });
    a
}

fn spawn(f: std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>) {
    tokio::spawn(f);
}

async fn read_until(shell: &mut nexus_web_ssh::client::Shell, want: &str) -> String {
    let mut all = String::new();
    while !all.contains(want) {
        match tokio::time::timeout(std::time::Duration::from_secs(10), shell.output()).await.expect("等输出超时") {
            Output::Data(d) => all.push_str(&String::from_utf8_lossy(&d)),
            other => panic!("还没等到 {want:?} 就结束了：{other:?}，已有输出 {all:?}"),
        }
    }
    all
}

#[tokio::test]
async fn probe_reads_the_same_fingerprint_the_browser_client_sees() {
    let server = sshd();
    let mut s = pair(&server);
    let (mut probe, hello) = Probe::start([1; 16], [9; 32]);
    s.write_all(&hello).await.unwrap();
    let mut buf = vec![0u8; 4096];
    let found = loop {
        let n = s.read(&mut buf).await.unwrap();
        assert!(n > 0, "服务端提前断开");
        match probe.feed(&buf[..n]).unwrap() {
            Step::More => {}
            Step::Send(b) => s.write_all(&b).await.unwrap(),
            Step::Found(k) => break k,
        }
    };
    assert_eq!(found.algorithm, "ssh-ed25519");
    assert_eq!(found.fingerprint, server.fingerprint());

    let pending = Ssh::connect(pair(&server), spawn).await.unwrap();
    assert_eq!(pending.host_key.fingerprint, server.fingerprint());
}

#[tokio::test]
async fn refusing_the_host_key_cancels_before_any_credential_is_sent() {
    let server = sshd();
    let pending = Ssh::connect(pair(&server), spawn).await.unwrap();
    let e = pending.decide(false).await.err().expect("拒绝主机密钥应当取消连接");
    assert!(e.0.contains("没有确认主机密钥"), "{e}");
}

#[tokio::test]
async fn password_login_shell_resize_and_exit() {
    let server = sshd();
    let mut ssh = Ssh::connect(pair(&server), spawn).await.unwrap().decide(true).await.unwrap();
    assert_eq!(ssh.login_password("guest", "wrong").await.unwrap(), Login::Rejected);
    assert_eq!(ssh.login_password("guest", "pa55").await.unwrap(), Login::Ok);
    let (mut shell, input) = ssh.shell(100, 30).await.unwrap();
    read_until(&mut shell, "$ ").await;
    input.write(b"whoami\r").await.unwrap();
    read_until(&mut shell, "guest").await;
    input.write(b"size\r").await.unwrap();
    read_until(&mut shell, "100x30").await;
    input.resize(120, 40).await.unwrap();
    input.write(b"size\r").await.unwrap();
    read_until(&mut shell, "120x40").await;
    input.write(b"exit\r").await.unwrap();
    read_until(&mut shell, "bye").await;
    let end = loop {
        match shell.output().await {
            Output::Data(_) => {}
            other => break other,
        }
    };
    assert_eq!(end, Output::Exited(Some(0)));
}

#[tokio::test]
async fn private_key_login_and_bad_keys() {
    let key = PrivateKey::from(Ed25519Keypair::from_seed(&[5; 32]));
    let pem = key.to_openssh(LineEnding::LF).unwrap().to_string();
    let mut server = sshd();
    server.authorized_key = Some(key.public_key().clone());
    let mut ssh = Ssh::connect(pair(&server), spawn).await.unwrap().decide(true).await.unwrap();
    let e = ssh.login_key("guest", "not a key", None).await.expect_err("不是私钥");
    assert!(e.0.contains("读不了这把私钥"), "{e}");
    let other = PrivateKey::from(Ed25519Keypair::from_seed(&[6; 32])).to_openssh(LineEnding::LF).unwrap().to_string();
    assert_eq!(ssh.login_key("guest", &other, None).await.unwrap(), Login::Rejected);
    assert_eq!(ssh.login_key("guest", &pem, None).await.unwrap(), Login::Ok);
}

#[tokio::test]
async fn a_cut_connection_is_reported_as_lost() {
    let server = sshd();
    let (a, b) = tokio::io::duplex(64 * 1024);
    // 中间人只是转发字节，可以随时把连接掐断（就像分享被撤销后分享设备断开）。
    let (c, d) = tokio::io::duplex(64 * 1024);
    let s = server.clone();
    tokio::spawn(async move { s.serve(d).await });
    let (cut_tx, cut_rx) = tokio::sync::oneshot::channel::<()>();
    tokio::spawn(async move {
        let (mut b, mut c) = (b, c);
        tokio::select! {
            _ = tokio::io::copy_bidirectional(&mut b, &mut c) => {}
            _ = cut_rx => {}
        }
    });
    let mut ssh = Ssh::connect(a, spawn).await.unwrap().decide(true).await.unwrap();
    assert_eq!(ssh.login_password("guest", "pa55").await.unwrap(), Login::Ok);
    let (mut shell, _input) = ssh.shell(80, 24).await.unwrap();
    read_until(&mut shell, "$ ").await;
    let _ = cut_tx.send(());
    let end = tokio::time::timeout(std::time::Duration::from_secs(10), async {
        loop {
            match shell.output().await {
                Output::Data(_) => {}
                other => break other,
            }
        }
    })
    .await
    .expect("连接断了应当很快发现");
    assert_eq!(end, Output::Lost);
}
