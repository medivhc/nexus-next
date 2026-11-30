//! 网页服务里的 WebSocket 和流式回应（M13.1，R114、R115）。功能点见 docs/feature-points/M13.1.md。
//! 测试工具里的浏览器跑的是页面用的同一份网页节点核心；页面本身（转发程序、服务页面里的 WebSocket）在 tools/web-e2e。

use nexus_core_proto::webauthn::soft::SoftAuthenticator;
use nexus_testkit::{scenario, Service, World};
use nexus_testkit::{WsClosed, WsMessage};
use nexus_wire::ErrorCode;

fn passkey(seed: u8) -> SoftAuthenticator {
    SoftAuthenticator::new([seed; 32], "bewith.link", "https://bewith.link")
}

async fn login(w: &World, label: &str, grants: &[&str], seed: u8) -> nexus_testkit::Browser {
    let mut auth = passkey(seed);
    let mut args = vec!["web", "enroll", "--label", label];
    for g in grants {
        args.extend(["--grant", g]);
    }
    let v = w.cli_ok("laptop", &args).await;
    let link = v["url"].as_str().expect("应当输出登记链接").to_string();
    let browser = w.browser().await;
    browser.enroll(&link, &auth).await.expect("登记应当成功");
    browser.login(w, &link, &mut auth).await.expect("登录应当成功");
    browser
}

async fn setup(w: &World) {
    w.network("laptop", &["home"]).await;
    for (name, service) in [("ws", Service::WsEcho), ("events", Service::Events), ("web", Service::HttpEcho)] {
        let port = w.serve("home", service).await.to_string();
        w.cli_ok("home", &["publish", name, "--port", &port, "--proto", "http"]).await;
    }
    let echo = w.serve("home", Service::Echo).await.to_string();
    w.cli_ok("home", &["publish", "echo", "--port", &echo]).await;
    let dead = w.unused_port().to_string();
    w.cli_ok("home", &["publish", "dead", "--port", &dead, "--proto", "http"]).await;
}

fn header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
}

fn text(s: &str) -> Option<WsMessage> {
    Some(WsMessage::Text(s.to_string()))
}

scenario! {
    name: web_service_websocket_round_trips,
    covers: "R114",
    nodes: ["laptop", "home"],
    real: yes,
    run: |w: World| async move {
        setup(&w).await;
        let browser = login(&w, "phone", &["node.info@**", "svc.connect@**"], 61).await;

        // FP-13.1-01
        let headers = [("Cookie".to_string(), "visited=yes".to_string()), ("Origin".to_string(), "https://bewith.link".to_string())];
        let mut ws = browser.websocket("home", "ws", "/chat?room=1", &headers, &["chat", "superchat"]).await.expect("应当打开");
        assert_eq!(ws.protocol, "chat");
        assert_eq!(ws.recv().await, text("hello /chat?room=1 cookie=visited=yes origin=-"));
        ws.send_text("你好");
        ws.send_binary(&[1, 2, 3]);
        let big: Vec<u8> = (0..200 * 1024).map(|i| (i % 251) as u8).collect();
        ws.send_binary(&big);
        assert_eq!(ws.recv().await, text("你好"));
        assert_eq!(ws.recv().await, Some(WsMessage::Binary(vec![1, 2, 3])));
        assert_eq!(ws.recv().await, Some(WsMessage::Binary(big)));
        ws.send_text("ping-me");
        assert_eq!(ws.recv().await, text("pong ok"));
        ws.send_text("close-me");
        assert_eq!(ws.closed().await, WsClosed { code: 4000, reason: "bye".into(), clean: true });

        let mut ws = browser.websocket("home", "ws", "/", &[], &[]).await.expect("应当打开");
        assert_eq!(ws.protocol, "");
        assert_eq!(ws.recv().await, text("hello / cookie=- origin=-"));
        ws.close(1000, "done");
        assert_eq!(ws.closed().await, WsClosed { code: 1000, reason: "done".into(), clean: true });

        // FP-13.1-02
        let err = |r: Result<nexus_testkit::WebWs, nexus_wire::WireError>| r.err().expect("应当打不开");
        assert_eq!(err(browser.websocket("home", "echo", "/", &[], &[]).await).code, ErrorCode::InvalidInput);
        assert_eq!(err(browser.websocket("home", "nope", "/", &[], &[]).await).code, ErrorCode::NotFound);
        assert_eq!(err(browser.websocket("home", "dead", "/", &[], &[]).await).code, ErrorCode::Unreachable);
        let e = err(browser.websocket("home", "web", "/", &[], &[]).await);
        assert_eq!(e.code, ErrorCode::InvalidState, "{e:?}");
        assert!(e.message.contains("200"), "{e:?}");
    },
}

scenario! {
    name: web_service_streams_responses,
    covers: "R115",
    nodes: ["laptop", "home"],
    real: yes,
    run: |w: World| async move {
        setup(&w).await;
        let browser = login(&w, "phone", &["node.info@**", "svc.connect@**"], 62).await;

        // FP-13.1-03：不结束的事件流，头和前几个事件先到。
        let mut events = browser.http_stream("home", "events", "GET", "/events", &[], b"").await.expect("应当有回应");
        assert_eq!(events.head().status, 200);
        assert_eq!(header(&events.head().headers, "content-type"), Some("text/event-stream"));
        assert_eq!(header(&events.head().headers, "transfer-encoding"), None);
        let mut got = String::new();
        while !got.contains("data: 3\n\n") {
            let part = events.next().await.expect("应当继续收到").expect("事件流不会结束");
            got.push_str(&String::from_utf8(part).unwrap());
        }
        assert!(got.starts_with("data: 1\n\ndata: 2\n\ndata: 3\n\n"), "{got:?}");
        drop(events);

        // 之后照常；流式取到的正文和一次读完的一样。
        let whole = browser.http("home", "web", "GET", "/hello?x=1", &[], b"").await.unwrap();
        let streamed = browser.http_stream("home", "web", "GET", "/hello?x=1", &[], b"").await.unwrap();
        assert_eq!((streamed.head().status, streamed.head().headers.clone()), (whole.status, whole.headers.clone()));
        assert_eq!(streamed.collect().await.unwrap(), whole.body);
        assert_eq!(browser.http_stream("home", "echo", "GET", "/", &[], b"").await.err().unwrap().code, ErrorCode::InvalidInput);
    },
}

scenario! {
    name: web_service_websocket_needs_a_grant,
    covers: "R114, R115",
    nodes: ["laptop", "home"],
    real: yes,
    run: |w: World| async move {
        setup(&w).await;
        let browser = login(&w, "plain", &[], 63).await;
        assert_eq!(browser.websocket("home", "ws", "/", &[], &[]).await.err().unwrap().code, ErrorCode::Denied);
        assert_eq!(browser.http_stream("home", "events", "GET", "/", &[], b"").await.err().unwrap().code, ErrorCode::Denied);
        let audit = w.cli_ok("home", &["audit"]).await;
        assert!(
            audit["events"].as_array().unwrap().iter().any(|e| e["principal"]["passkey"] == "plain" && e["capability"] == "svc.connect"),
            "{audit}"
        );
    },
}
