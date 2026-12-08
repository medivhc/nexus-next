//! 临时分享 SSH 服务：浏览器内终端（R164）。访客页面里的 SSH 客户端（`nexus-web-ssh`，浏览器里是同一份代码的
//! WebAssembly）经网页节点核心的端到端加密连接直连分享设备上的 SSH 服务；分享者创建时看到的主机密钥指纹写进链接，
//! 访客看到的指纹必须一致。分享只到那一个服务；撤销、过期断开正在进行的会话；次数用尽拒绝新访客。
//! 功能点见 docs/feature-points/share-ssh-terminal.md。仿真里没有 SSH 服务端，场景只在真实后端运行。

use nexus_testkit::{scenario, Service, World};
use nexus_web_ssh::client::{Login, Output, Shell, ShellInput, Ssh};
use nexus_web_ssh::test_server::TestSshd;
use nexus_wire::{ErrorCode, ShareTarget};
use std::time::Duration;

fn sshd() -> TestSshd {
    TestSshd { host_seed: [11; 32], user: "guest".into(), password: "pa55".into(), authorized_key: None }
}

fn spawn(f: std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>) {
    tokio::spawn(f);
}

async fn publish_ssh(w: &World) -> TestSshd {
    let server = sshd();
    let port = w.serve_ssh("home", server.clone()).await.to_string();
    w.cli_ok("home", &["publish", "ssh", "--port", &port, "--proto", "ssh"]).await;
    server
}

async fn read_until(shell: &mut Shell, want: &str) {
    let mut all = String::new();
    while !all.contains(want) {
        match tokio::time::timeout(Duration::from_secs(20), shell.output()).await.expect("等 SSH 输出超时") {
            Output::Data(d) => all.push_str(&String::from_utf8_lossy(&d)),
            other => panic!("还没等到 {want:?} 就结束了：{other:?}，已有输出 {all:?}"),
        }
    }
}

async fn wait_end(shell: &mut Shell) -> Output {
    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            match shell.output().await {
                Output::Data(_) => {}
                other => break other,
            }
        }
    })
    .await
    .expect("会话应当结束")
}

/// 访客在“浏览器”里登录并打开 shell（返回的 `Ssh` 要留着，丢掉就断开）。
async fn login(guest: &nexus_testkit::Browser, expected: &str) -> (Ssh, Shell, ShellInput) {
    let pending = Ssh::connect(guest.share_stream().await.expect("访客应当能连到服务"), spawn).await.expect("SSH 握手");
    assert_eq!(pending.host_key.fingerprint, expected, "访客看到的主机密钥指纹应当与分享者看到的一致");
    let mut ssh = pending.decide(true).await.unwrap();
    assert_eq!(ssh.login_password("guest", "nope").await.unwrap(), Login::Rejected);
    assert_eq!(ssh.login_password("guest", "pa55").await.unwrap(), Login::Ok);
    let (mut shell, input) = ssh.shell(80, 24).await.unwrap();
    read_until(&mut shell, "$ ").await;
    (ssh, shell, input)
}

scenario! {
    name: guest_runs_ssh_in_the_browser_and_sees_the_sharers_host_key,
    covers: "R164, R73",
    nodes: ["laptop", "home"],
    sim: (pending "仿真里没有 SSH 服务端"),
    real: yes,
    run: |w: World| async move {
        w.network("laptop", &["home"]).await;
        let server = publish_ssh(&w).await;

        let created = w.cli_ok("home", &["share", "create", "--service", "ssh", "--ttl", "1h", "--max-uses", "3"]).await;
        assert_eq!((created["kind"].as_str(), created["proto"].as_str(), created["view_only"].as_bool()), (Some("tcp"), Some("ssh"), Some(false)), "{created}");
        // 分享者看到的指纹 = 测试服务端的主机密钥指纹，且写进了链接。
        assert_eq!(created["host_key_fingerprint"].as_str(), Some(server.fingerprint().as_str()), "{created}");
        let url = created["url"].as_str().unwrap().to_string();
        assert!(url.contains(&format!("&hk={}", server.fingerprint())), "{url}");
        // 文字输出里也给分享者看指纹。
        let text = w.cli("home", &["share", "create", "--service", "ssh", "--ttl", "1h"]).await;
        assert!(text.stdout.contains(&server.fingerprint()) && text.stdout.contains("浏览器里打开 SSH 终端"), "{}", text.stdout);

        let guest = w.browser().await;
        let info = guest.share_open(&url).await.unwrap();
        assert_eq!(info.target, ShareTarget::Tcp { name: "ssh".into(), proto: "ssh".into(), view_only: false });
        let (_ssh, mut shell, input) = login(&guest, &server.fingerprint()).await;
        input.write(b"whoami\r").await.unwrap();
        read_until(&mut shell, "guest").await;
        input.resize(132, 40).await.unwrap();
        input.write(b"size\r").await.unwrap();
        read_until(&mut shell, "132x40").await;
        input.write(b"exit\r").await.unwrap();
        assert_eq!(wait_end(&mut shell).await, Output::Exited(Some(0)));
        // 正常退出后分享仍然有效。
        guest.share_check().await.expect("正常退出不影响分享");

        // 同一个访客再开一个会话不再扣次数（只在打开分享时扣）。
        let (_ssh2, mut shell2, input2) = login(&guest, &server.fingerprint()).await;
        input2.write(b"exit\r").await.unwrap();
        assert_eq!(wait_end(&mut shell2).await, Output::Exited(Some(0)));
        let list = w.cli_ok("home", &["share", "ls"]).await;
        let id = created["id"].as_str().unwrap();
        let row = list["shares"].as_array().unwrap().iter().find(|s| s["id"] == id).cloned().unwrap();
        assert_eq!(row["uses"], 1, "{row}");

        // 拒绝主机密钥：不发任何凭据，连接取消。
        let pending = Ssh::connect(guest.share_stream().await.unwrap(), spawn).await.unwrap();
        assert!(pending.decide(false).await.is_err());
    },
}

scenario! {
    name: ssh_share_reaches_only_its_service,
    covers: "R164, R73",
    nodes: ["laptop", "home"],
    sim: (pending "仿真里没有 SSH 服务端"),
    real: yes,
    run: |w: World| async move {
        w.network("laptop", &["home"]).await;
        let server = publish_ssh(&w).await;
        let echo = w.serve("home", Service::Echo).await.to_string();
        w.cli_ok("home", &["publish", "other", "--port", &echo, "--proto", "tcp"]).await;

        // SSH 天然是交互的：没有只读模式，--allow-input 不适用（只用于 VNC）。
        let out = w.cli("home", &["share", "create", "--service", "ssh", "--allow-input", "--ttl", "1h", "--json"]).await;
        assert_ne!(out.code, 0);
        assert!(out.stderr.contains("VNC"), "{}", out.stderr);

        let created = w.cli_ok("home", &["share", "create", "--service", "ssh", "--ttl", "1h"]).await;
        let guest = w.browser().await;
        guest.share_open(created["url"].as_str().unwrap()).await.unwrap();
        // 令牌只对应这一个服务：读文件、看终端、当远程桌面都不行，连上的也只能是 SSH 服务。
        assert_eq!(guest.share_drive_ls("").await.unwrap_err().code, ErrorCode::InvalidInput);
        assert_eq!(guest.share_desktop(None).await.err().expect("不是远程桌面").code, ErrorCode::InvalidInput);
        let pending = Ssh::connect(guest.share_stream().await.unwrap(), spawn).await.unwrap();
        assert_eq!(pending.host_key.fingerprint, server.fingerprint());
        drop(pending);

        // 服务改成别的协议后分享失效。
        w.cli_ok("home", &["unpublish", "ssh"]).await;
        w.cli_ok("home", &["publish", "ssh", "--port", &echo, "--proto", "tcp"]).await;
        let e = guest.share_stream().await.unwrap_err();
        assert_eq!(e.code, ErrorCode::Denied, "{e:?}");

        // SSH 服务没在运行时照常创建，但链接里没有指纹（访客页面提示先核对）。
        let dead = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port().to_string();
        w.cli_ok("home", &["publish", "sshdown", "--port", &dead, "--proto", "ssh"]).await;
        let created = w.cli_ok("home", &["share", "create", "--service", "sshdown", "--ttl", "1h"]).await;
        assert!(created["host_key_fingerprint"].is_null(), "{created}");
        assert!(!created["url"].as_str().unwrap().contains("&hk="), "{created}");
    },
}

scenario! {
    name: ssh_session_is_cut_off_when_revoked_expired_or_used_up,
    covers: "R164, R73, R93",
    nodes: ["laptop", "home"],
    sim: (pending "仿真里没有 SSH 服务端"),
    real: yes,
    run: |w: World| async move {
        w.network("laptop", &["home"]).await;
        let server = publish_ssh(&w).await;

        // 撤销：正在进行的会话被分享设备断开；访客问得到“已被撤销”，重连被拒。
        let created = w.cli_ok("home", &["share", "create", "--service", "ssh", "--ttl", "1h"]).await;
        let guest = w.browser().await;
        guest.share_open(created["url"].as_str().unwrap()).await.unwrap();
        let (_ssh, mut shell, _input) = login(&guest, &server.fingerprint()).await;
        w.cli_ok("home", &["share", "revoke", created["id"].as_str().unwrap()]).await;
        assert_eq!(wait_end(&mut shell).await, Output::Lost);
        let e = guest.share_check().await.unwrap_err();
        assert_eq!(e.code, ErrorCode::Denied);
        assert!(e.message.contains("撤销"), "{e:?}");
        assert_eq!(guest.share_stream().await.unwrap_err().code, ErrorCode::Denied);

        // 过期：到期时断开，之后打不开。
        let created = w.cli_ok("home", &["share", "create", "--service", "ssh", "--ttl", "4s"]).await;
        let url = created["url"].as_str().unwrap().to_string();
        let guest = w.browser().await;
        guest.share_open(&url).await.unwrap();
        let (_ssh, mut shell, _input) = login(&guest, &server.fingerprint()).await;
        w.run_for(Duration::from_secs(5)).await;
        assert_eq!(wait_end(&mut shell).await, Output::Lost);
        assert!(guest.share_check().await.unwrap_err().message.contains("过期"));
        assert_eq!(w.browser().await.share_open(&url).await.unwrap_err().code, ErrorCode::Denied);

        // 次数用尽：第二个访客打不开；没打开过的访客拿着令牌也连不上服务。
        let created = w.cli_ok("home", &["share", "create", "--service", "ssh", "--ttl", "1h", "--max-uses", "1"]).await;
        let url = created["url"].as_str().unwrap().to_string();
        w.browser().await.share_open(&url).await.expect("第一次可以打开");
        let e = w.browser().await.share_open(&url).await.unwrap_err();
        assert_eq!(e.code, ErrorCode::Denied);
        assert!(e.message.contains("次数"), "{e:?}");
    },
}
