//! 临时分享原始 TCP 服务（R160、R161）：浏览器里看 VNC（默认只读观看，由分享设备拦下输入）、
//! 桌面访客用 `nexus connect --share` 连 SSH 等服务；分享只授权到那一个服务，过期、次数用尽、撤销后访客被拒。
//! 功能点见 docs/feature-points/share-tcp-services.md。

use nexus_net_core::rfb::TestServer;
use nexus_testkit::{scenario, Service, World};
use nexus_wire::{ErrorCode, ShareTarget};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const BLUE: [u8; 3] = [0, 0, 255];
const WHITE: [u8; 3] = [255, 255, 255];

async fn publish(w: &World, name: &str, service: Service, proto: &str) {
    let port = w.serve("home", service).await.to_string();
    w.cli_ok("home", &["publish", name, "--port", &port, "--proto", proto]).await;
}

async fn share(w: &World, args: &[&str]) -> (String, String) {
    let mut all = vec!["share", "create"];
    all.extend(args);
    let v = w.cli_ok("home", &all).await;
    (v["id"].as_str().expect("分享编号").to_string(), v["url"].as_str().expect("分享链接").to_string())
}

scenario! {
    name: shared_vnc_is_view_only_in_the_browser_by_default,
    covers: "R160, R73",
    nodes: ["laptop", "home"],
    real: yes,
    run: |w: World| async move {
        w.network("laptop", &["home"]).await;
        publish(&w, "desktop", Service::Vnc(None), "vnc").await;
        let created = w.cli_ok("home", &["share", "create", "--service", "desktop", "--ttl", "1h"]).await;
        assert_eq!((created["kind"].as_str(), created["proto"].as_str(), created["view_only"].as_bool()), (Some("tcp"), Some("vnc"), Some(true)), "{created}");
        let url = created["url"].as_str().unwrap().to_string();

        let guest = w.browser().await;
        let info = guest.share_open(&url).await.expect("访客应当能打开分享");
        assert_eq!(info.target, ShareTarget::Tcp { name: "desktop".into(), proto: "vnc".into(), view_only: true });
        let d = guest.share_desktop(None).await.expect("访客应当能看远程桌面");
        assert_eq!(d.info(), (64, 48, "nexus-test".to_string()));
        assert_eq!(d.pixel(0, 0), Some(BLUE));

        // 只读：即使访客的页面发了按键和点击，分享设备也把它们拦下，画面不变。
        d.press('a' as u32);
        d.click(10, 20);
        w.run_for(Duration::from_millis(1500)).await;
        assert_eq!(d.pixel(0, 0), Some(BLUE), "只读分享不能改变画面");
        assert_eq!(d.pixel(10, 20), Some(BLUE), "只读分享不能点击");
        d.leave();
        assert_eq!(d.wait_end(Duration::from_secs(10)).await, Ok(()));

        // 明确允许操作的分享：按键和点击到达远程桌面。
        let (_, url) = share(&w, &["--service", "desktop", "--allow-input", "--ttl", "1h"]).await;
        let guest = w.browser().await;
        let info = guest.share_open(&url).await.unwrap();
        assert_eq!(info.target, ShareTarget::Tcp { name: "desktop".into(), proto: "vnc".into(), view_only: false });
        let d = guest.share_desktop(None).await.unwrap();
        d.press('a' as u32);
        let [r, g, b] = TestServer::color_for('a' as u32);
        d.wait_until("按键改变画面", Duration::from_secs(10), |d| d.pixel(0, 0) == Some([r, g, b])).await;
        d.click(10, 20);
        d.wait_until("点击画出白点", Duration::from_secs(10), |d| d.pixel(10, 20) == Some(WHITE)).await;
        d.leave();
    },
}

scenario! {
    name: shared_tcp_service_is_cut_off_when_revoked_expired_or_used_up,
    covers: "R160, R161, R73, R93",
    nodes: ["laptop", "home"],
    real: yes,
    run: |w: World| async move {
        w.network("laptop", &["home"]).await;
        publish(&w, "desktop", Service::Vnc(None), "vnc").await;

        // 撤销：正在看的访客被断开，重连被拒绝，结束时带上原因。
        let (id, url) = share(&w, &["--service", "desktop", "--ttl", "1h"]).await;
        let guest = w.browser().await;
        guest.share_open(&url).await.unwrap();
        let d = guest.share_desktop(None).await.unwrap();
        w.cli_ok("home", &["share", "revoke", &id]).await;
        let end = d.wait_end(Duration::from_secs(30)).await.expect_err("撤销后应当结束");
        assert_eq!(end.code, ErrorCode::Denied, "{end:?}");
        assert!(end.message.contains("撤销"), "{end:?}");

        // 次数用尽：第二个访客打不开。
        let (_, url) = share(&w, &["--service", "desktop", "--ttl", "1h", "--max-uses", "1"]).await;
        w.browser().await.share_open(&url).await.expect("第一次可以打开");
        assert_eq!(w.browser().await.share_open(&url).await.unwrap_err().code, ErrorCode::Denied);

        // 过期：打开过的访客在到期时被断开，之后打不开。
        let (_, url) = share(&w, &["--service", "desktop", "--ttl", "3s"]).await;
        let guest = w.browser().await;
        guest.share_open(&url).await.unwrap();
        let d = guest.share_desktop(None).await.unwrap();
        w.run_for(Duration::from_secs(4)).await;
        let end = d.wait_end(Duration::from_secs(30)).await.expect_err("到期后应当结束");
        assert_eq!(end.code, ErrorCode::Denied, "{end:?}");
        assert_eq!(w.browser().await.share_open(&url).await.unwrap_err().code, ErrorCode::Denied);

        // 审计里有访客的允许与拒绝。
        let audit = w.cli_ok("home", &["audit"]).await;
        let tag = format!("share:{id}");
        let events = audit["events"].as_array().unwrap();
        assert!(events.iter().any(|e| e["principal"]["passkey"] == tag && e["capability"] == "share.service" && e["outcome"] == "deny"), "{audit}");
    },
}

scenario! {
    name: shared_service_scope_and_unsupported_cases,
    covers: "R160, R161, R73",
    nodes: ["laptop", "home"],
    real: yes,
    run: |w: World| async move {
        w.network("laptop", &["home"]).await;
        publish(&w, "ssh", Service::Echo, "tcp").await;
        publish(&w, "game", Service::Echo, "udp").await;
        publish(&w, "secret", Service::Echo, "tcp").await;

        // SSH（发布为 tcp）分享：协议照实记录，不是只读；在浏览器里看不了（网页 SSH 终端是后续需求）。
        let created = w.cli_ok("home", &["share", "create", "--service", "ssh", "--ttl", "1h"]).await;
        assert_eq!((created["proto"].as_str(), created["view_only"].as_bool()), (Some("tcp"), Some(false)), "{created}");
        let guest = w.browser().await;
        let info = guest.share_open(created["url"].as_str().unwrap()).await.unwrap();
        assert_eq!(info.target, ShareTarget::Tcp { name: "ssh".into(), proto: "tcp".into(), view_only: false });
        let e = guest.share_desktop(None).await.err().expect("SSH 不能当远程桌面看");
        assert_eq!(e.code, ErrorCode::InvalidInput, "{e:?}");

        // UDP 暂不能分享；--allow-input 只用于 VNC。
        let out = w.cli("home", &["share", "create", "--service", "game", "--ttl", "1h", "--json"]).await;
        assert_ne!(out.code, 0);
        assert!(out.stderr.contains("UDP"), "{}", out.stderr);
        let out = w.cli("home", &["share", "create", "--service", "ssh", "--allow-input", "--ttl", "1h", "--json"]).await;
        assert_ne!(out.code, 0);
        assert!(out.stderr.contains("VNC"), "{}", out.stderr);

        // 分享只授权到创建时的那个服务和协议：服务改成别的协议后，分享不再可用。
        let (_, url) = share(&w, &["--service", "secret", "--ttl", "1h"]).await;
        let guest = w.browser().await;
        guest.share_open(&url).await.unwrap();
        let port = w.serve("home", Service::Echo).await.to_string();
        w.cli_ok("home", &["unpublish", "secret"]).await;
        w.cli_ok("home", &["publish", "secret", "--port", &port, "--proto", "http"]).await;
        let e = guest
            .share_http_fetch(&nexus_testkit::nexus_web_core::WebHttpRequest { method: "GET".into(), path: "/".into(), headers: vec![], body: vec![] })
            .await
            .unwrap_err();
        assert_eq!(e.code, ErrorCode::Denied, "{e:?}");

        let list = w.cli_ok("home", &["share", "ls"]).await;
        assert!(list["shares"].as_array().unwrap().iter().any(|s| s["proto"] == "tcp" && s["view_only"] == false), "{list}");
    },
}

scenario! {
    name: desktop_guest_connects_with_the_share_link_only,
    covers: "R161, R73",
    nodes: ["laptop", "home", "guest"],
    sim: (pending "访客命令自己建立真实的 iroh 端点并在本机开端口"),
    real: yes,
    run: |w: World| async move {
        w.network("laptop", &["home"]).await;
        publish(&w, "ssh", Service::Echo, "tcp").await;
        let (id, url) = share(&w, &["--service", "ssh", "--ttl", "1h", "--max-uses", "1"]).await;

        // guest 没有加入任何网络：只凭分享链接。
        let port = w.unused_port();
        let listen = format!("127.0.0.1:{port}");
        let mut cmd = w.spawn_cli("guest", &["connect", "--share", &url, "--listen", &listen]);
        let mut sock = None;
        for _ in 0..200 {
            if let Ok(s) = tokio::net::TcpStream::connect(&listen).await {
                sock = Some(s);
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let mut sock = sock.unwrap_or_else(|| panic!("访客命令没有开始监听：{}", cmd.stderr()));
        assert!(cmd.stdout().contains("home/ssh（tcp）"), "{}", cmd.stdout());
        assert!(cmd.stdout().contains("ssh -p"), "{}", cmd.stdout());
        sock.write_all(b"hello over share\n").await.unwrap();
        let mut buf = [0u8; 17];
        tokio::time::timeout(Duration::from_secs(10), sock.read_exact(&mut buf)).await.expect("回声超时").unwrap();
        assert_eq!(&buf, b"hello over share\n");

        // 只扣一次次数：第二个本机连接照样能用；另一个访客打不开。
        let mut second = tokio::net::TcpStream::connect(&listen).await.unwrap();
        second.write_all(b"x").await.unwrap();
        let mut one = [0u8; 1];
        tokio::time::timeout(Duration::from_secs(10), second.read_exact(&mut one)).await.expect("第二个连接超时").unwrap();
        let other = w.cli("guest", &["connect", "--share", &url, "--listen", "127.0.0.1:0"]).await;
        assert_eq!(other.code, 105, "次数用尽应当被拒：{}", other.stderr);

        // 撤销：已有连接被分享设备断开；新连接被拒，命令以拒绝的退出码结束。
        w.cli_ok("home", &["share", "revoke", &id]).await;
        let n = tokio::time::timeout(Duration::from_secs(10), sock.read(&mut buf)).await.expect("撤销后连接应当关闭");
        assert!(matches!(n, Ok(0) | Err(_)), "{n:?}");
        let _ = tokio::net::TcpStream::connect(&listen).await;
        assert_eq!(cmd.wait_within(Duration::from_secs(20)), Some(105), "{}", cmd.stderr());
        assert!(cmd.stderr().contains("撤销"), "{}", cmd.stderr());

        // 不是服务的分享、格式不对的链接：说明原因。
        let bad = w.cli("guest", &["connect", "--share", "https://example.invalid/#share=zz"]).await;
        assert_eq!(bad.code, 107, "{}", bad.stderr);
        // 只在本机监听：对外地址会把分享转借给局域网里的其他机器，拒绝。
        let wide = w.cli("guest", &["connect", "--share", &url, "--listen", "0.0.0.0:0"]).await;
        assert_eq!(wide.code, 107, "{}", wide.stderr);
        assert!(wide.stderr.contains("只能是本机地址"), "{}", wide.stderr);
    },
}

scenario! {
    name: management_creates_a_service_share_with_scope_and_states,
    covers: "R160, R161, R93",
    nodes: ["laptop", "home"],
    sim: (pending "the native adapter opens an operating-system control endpoint"),
    real: yes,
    run: |w: World| async move {
        use nexus_cli::management::{query, Request};
        w.network("laptop", &["home"]).await;
        publish(&w, "desktop", Service::Vnc(None), "vnc").await;
        publish(&w, "game", Service::Echo, "udp").await;
        let owner = nexus_cli::UnixCtl::new(&w.data_dir("home"), None);
        let create = |service: &str, allow_input, confirmed, ttl_minutes| {
            serde_json::from_value::<Request>(serde_json::json!({
                "operation": "local_share_create", "service": service, "ttl_minutes": ttl_minutes,
                "max_uses": 2, "allow_input": allow_input, "confirmed": confirmed
            })).unwrap()
        };
        let services = query(&owner, serde_json::from_value::<Request>(serde_json::json!({"operation": "local_share_services"})).unwrap()).await.unwrap();
        assert!(services["services"].as_array().unwrap().iter().any(|s| s["name"] == "desktop" && s["protocol"] == "vnc"), "{services}");
        assert!(query(&owner, create("desktop", false, false, 60)).await.is_err(), "须确认");
        assert!(query(&owner, create("desktop", false, true, 0)).await.is_err(), "有效期须大于 0");
        assert!(query(&owner, create("game", false, true, 60)).await.is_err(), "UDP 不能分享");
        assert!(query(&owner, create("../x", false, true, 60)).await.is_err(), "服务名须是标识");
        let made = query(&owner, create("desktop", false, true, 60)).await.unwrap();
        assert_eq!((made["kind"].as_str(), made["proto"].as_str(), made["view_only"].as_bool()), (Some("tcp"), Some("vnc"), Some(true)), "{made}");
        assert!(made["url"].as_str().unwrap().contains("#share="), "{made}");
        let control = query(&owner, create("desktop", true, true, 60)).await.unwrap();
        assert_eq!(control["view_only"], false);

        let list = query(&owner, Request::LocalShares {}).await.unwrap();
        let rows = list["shares"].as_array().unwrap();
        assert_eq!(rows.len(), 2);
        assert!(rows.iter().all(|r| r["kind"] == "tcp" && r["proto"] == "vnc" && r["state"] == "active" && r.get("url").is_none()), "{list}");
        assert!(rows.iter().any(|r| r["view_only"] == true) && rows.iter().any(|r| r["view_only"] == false), "{list}");

        // 撤销后访客被拒。
        let guest = w.browser().await;
        let url = made["url"].as_str().unwrap();
        guest.share_open(url).await.unwrap();
        let revoke = serde_json::from_value::<Request>(serde_json::json!({"operation": "local_share_revoke", "id": made["id"], "confirmed": true})).unwrap();
        query(&owner, revoke).await.unwrap();
        assert_eq!(guest.share_desktop(None).await.err().map(|e| e.code), Some(ErrorCode::Denied));
    },
}
