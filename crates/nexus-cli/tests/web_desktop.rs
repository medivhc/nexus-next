//! 网页里看远程桌面（M11.6，R78）。功能点见 docs/feature-points/M11.6.md。
//! 测试工具里的浏览器跑的是页面用的同一份网页节点核心；VNC 服务端是 `nexus_net_core::rfb::TestServer`。

use nexus_core_proto::webauthn::soft::SoftAuthenticator;
use nexus_net_core::rfb::TestServer;
use nexus_testkit::{scenario, Browser, Service, World};
use nexus_wire::ErrorCode;
use std::time::Duration;

const BLUE: [u8; 3] = [0, 0, 255];
const WHITE: [u8; 3] = [255, 255, 255];

fn passkey(seed: u8) -> SoftAuthenticator {
    SoftAuthenticator::new([seed; 32], "bewith.link", "https://bewith.link")
}

async fn login(w: &World, label: &str, grants: &[&str], seed: u8) -> Browser {
    let mut auth = passkey(seed);
    let mut args = vec!["web", "enroll", "--label", label];
    for g in grants {
        args.extend(["--grant", g]);
    }
    let v = w.cli_ok("laptop", &args).await;
    let link = v["url"].as_str().expect("应当输出登记链接").to_string();
    w.browser().await.enroll(&link, &auth).await.expect("登记应当成功");
    let browser = w.browser().await;
    browser.login(w, &link, &mut auth).await.expect("登录应当成功");
    browser
}

async fn publish_vnc(w: &World, name: &str, service: Service, proto: &str) {
    let port = w.serve("home", service).await.to_string();
    w.cli_ok("home", &["publish", name, "--port", &port, "--proto", proto]).await;
}

const ALL: &[&str] = &["node.info@**", "svc.connect@**"];

scenario! {
    name: web_desktop_shows_the_screen_and_takes_input,
    covers: "R78",
    nodes: ["laptop", "home"],
    real: yes,
    run: |w: World| async move {
        w.network("laptop", &["home"]).await;
        publish_vnc(&w, "desktop", Service::Vnc(None), "vnc").await;
        let browser = login(&w, "phone", ALL, 61).await;

        let d = browser.desktop("home", "desktop", None).await.expect("应当打开远程桌面");
        assert_eq!(d.info(), (64, 48, "nexus-test".to_string()));
        assert_eq!(d.pixel(0, 0), Some(BLUE));

        d.press('a' as u32);
        let [r, g, b] = TestServer::color_for('a' as u32);
        d.wait_until("按键改变画面", Duration::from_secs(10), |d| d.pixel(0, 0) == Some([r, g, b])).await;
        d.click(10, 20);
        d.wait_until("点击画出白点", Duration::from_secs(10), |d| d.pixel(10, 20) == Some(WHITE)).await;
        assert_eq!(d.pixel(11, 20), Some([r, g, b]));

        d.leave();
        assert_eq!(d.wait_end(Duration::from_secs(10)).await, Ok(()));
    },
}

scenario! {
    name: web_desktop_checks_password_protocol_and_grants,
    covers: "R78",
    nodes: ["laptop", "home"],
    real: yes,
    run: |w: World| async move {
        w.network("laptop", &["home"]).await;
        publish_vnc(&w, "locked", Service::Vnc(Some("secret".into())), "vnc").await;
        publish_vnc(&w, "win", Service::Echo, "rdp").await;
        publish_vnc(&w, "mute", Service::Echo, "vnc").await;
        let browser = login(&w, "phone", ALL, 62).await;

        let e = browser.desktop("home", "locked", None).await.err().expect("没给密码");
        assert_eq!(e.code, ErrorCode::InvalidInput, "{e:?}");
        assert!(e.message.contains("密码"), "{e:?}");
        let e = browser.desktop("home", "locked", Some("wrong")).await.err().expect("密码不对");
        assert_eq!(e.code, ErrorCode::Denied, "{e:?}");
        assert!(e.message.contains("bad password"), "服务端给的原因要带上：{e:?}");
        let d = browser.desktop("home", "locked", Some("secret")).await.expect("密码对了能看");
        assert_eq!(d.pixel(5, 5), Some(BLUE));
        d.leave();

        let e = browser.desktop("home", "win", None).await.err().expect("RDP 在网页里看不了");
        assert_eq!(e.code, ErrorCode::InvalidInput);
        assert!(e.message.contains("nexus desktop open"), "{e:?}");
        assert_eq!(browser.desktop("home", "nope", None).await.err().map(|e| e.code), Some(ErrorCode::NotFound));
        assert_eq!(browser.desktop("home", "mute", None).await.err().map(|e| e.code), Some(ErrorCode::Unreachable));

        // 只有默认授权：设备拒绝，并记入审计。
        let plain = login(&w, "plain", &[], 63).await;
        assert_eq!(plain.desktop("home", "locked", Some("secret")).await.err().map(|e| e.code), Some(ErrorCode::Denied));
        let audit = w.cli_ok("home", &["audit"]).await;
        assert!(
            audit["events"].as_array().unwrap().iter().any(|e| e["principal"]["passkey"] == "plain" && e["capability"] == "svc.connect" && e["outcome"] == "deny"),
            "{audit}"
        );
    },
}

scenario! {
    name: web_desktop_reconnects_after_an_outage,
    covers: "R78",
    nodes: ["laptop", "home"],
    real: yes,
    run: |w: World| async move {
        w.network("laptop", &["home"]).await;
        publish_vnc(&w, "desktop", Service::Vnc(None), "vnc").await;
        let browser = login(&w, "phone", ALL, 64).await;
        let d = browser.desktop("home", "desktop", None).await.unwrap();

        let notice = async {
            d.wait_until("提示正在重连", Duration::from_secs(25), |d| d.reconnect_notices().contains(&nexus_testkit::nexus_web_core::Notice::Reconnecting)).await;
        };
        tokio::join!(w.cut_browser("home", Duration::from_secs(25)), notice);
        d.wait_until("连回", Duration::from_secs(30), |d| d.reconnect_notices().contains(&nexus_testkit::nexus_web_core::Notice::Reconnected)).await;
        d.press('z' as u32);
        let [r, g, b] = TestServer::color_for('z' as u32);
        d.wait_until("连回后按键照样生效", Duration::from_secs(10), |d| d.pixel(0, 0) == Some([r, g, b])).await;
        d.leave();
    },
}

scenario! {
    name: web_desktop_stops_when_it_may_not_reconnect,
    covers: "R78, R31",
    nodes: ["laptop", "home"],
    real: (pending "真实后端的断网是暂停 home 的进程，撤销推送不到 home"),
    run: |w: World| async move {
        w.network("laptop", &["home"]).await;
        publish_vnc(&w, "desktop", Service::Vnc(None), "vnc").await;
        let browser = login(&w, "phone", ALL, 65).await;
        let d = browser.desktop("home", "desktop", None).await.unwrap();

        let revoke = async {
            d.wait_until("提示正在重连", Duration::from_secs(25), |d| d.reconnect_notices().contains(&nexus_testkit::nexus_web_core::Notice::Reconnecting)).await;
            w.cli_ok("laptop", &["web", "revoke", "phone"]).await;
        };
        tokio::join!(w.cut_browser("home", Duration::from_secs(25)), revoke);
        let e = d.wait_end(Duration::from_secs(30)).await.expect_err("重连被拒绝后应当结束");
        assert_eq!(e.code, ErrorCode::Denied, "{e:?}");
    },
}
