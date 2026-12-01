//! 探测发布服务自身，不把设备在线或路径 RTT 当作服务健康。详见 Product V1 P1。

use nexus_testkit::{scenario, Service, World};

scenario! {
    name: service_health_measures_only_an_explicit_authorized_probe,
    covers: "R119",
    nodes: ["laptop", "home"],
    real: yes,
    run: |w: World| async move {
        w.network("laptop", &["home"]).await;
        let port = w.serve("home", Service::Http("response body must stay private".into())).await.to_string();
        w.cli_ok("home", &["publish", "web", "--port", &port, "--proto", "http"]).await;
        w.cli_ok("home", &["service", "health-check", "web", "--http-path", "/health"]).await;

        let read = w.cli_ok("laptop", &["service", "health", "home/web"]).await;
        assert_eq!(read["state"], "unknown", "{read}");
        assert!(read["reachable"].is_null() && read["connect_ms"].is_null(), "{read}");

        let viewer = w.cli_ok("laptop", &["agent", "issue", "--label", "viewer", "--ttl", "4h", "--grant", "node.info@**"]).await;
        let cred = viewer["credential"].as_str().unwrap();
        for opts in [vec!["--json"], vec!["--probe", "--json"]] {
            let mut args = vec!["--agent", cred, "service", "health", "home/web"];
            args.extend(opts);
            let denied = w.cli("laptop", &args).await;
            assert_eq!(denied.code, 105, "{}", denied.stderr);
        }

        let p = w.cli_ok("laptop", &["service", "health", "home/web", "--probe"]).await;
        assert_eq!(p["state"], "observed", "{p}");
        assert_eq!(p["source"], "laptop", "{p}");
        assert_eq!(p["probe_type"], "http_head", "{p}");
        assert_eq!(p["reachable"], true, "{p}");
        assert!(p["connect_ms"].is_number() && p["ttfb_ms"].is_number() && p["total_ms"].is_number(), "{p}");
        assert!(p["observed_at"].is_number(), "{p}");
        assert!(!p.to_string().contains("response body"));
        let repeat = w.cli_ok("laptop", &["service", "health", "home/web", "--probe"]).await;
        assert_eq!(repeat["error"], "rate_limited", "{repeat}");
        let read = w.cli_ok("laptop", &["service", "health", "home/web"]).await;
        assert_eq!(read, p);
        let publisher = w.cli_ok("home", &["service", "health", "home/web"]).await;
        assert_eq!(publisher["source"], "home", "{publisher}");
        assert_eq!(publisher["reachable"], true, "{publisher}");
        let denied = w.cli("laptop", &["--agent", cred, "service", "health", "home/web", "--json"]).await;
        assert_eq!(denied.code, 105, "{}", denied.stderr);

        w.cli_ok("home", &["service", "health-check", "web", "--http-path", "/ready"]).await;
        let changed = w.cli_ok("laptop", &["service", "health", "home/web"]).await;
        assert_eq!(changed["state"], "unknown", "{changed}");
        assert!(changed["ttfb_ms"].is_null(), "{changed}");

        let dead = w.unused_port().to_string();
        w.cli_ok("home", &["publish", "closed", "--port", &dead]).await;
        let closed = w.cli_ok("laptop", &["service", "health", "home/closed", "--probe"]).await;
        assert_eq!(closed["reachable"], false, "{closed}");
        assert_eq!(closed["error"], "service_refused", "{closed}");
        let status = w.cli_ok("laptop", &["status", "home"]).await;
        assert_eq!(status["online"], true, "{status}");
    },
}

scenario! {
    name: a_service_without_a_configured_udp_check_is_unknown,
    covers: "R119",
    nodes: ["laptop", "home"],
    real: yes,
    run: |w: World| async move {
        w.network("laptop", &["home"]).await;
        let port = w.unused_port().to_string();
        w.cli_ok("home", &["publish", "dns", "--port", &port, "--proto", "udp"]).await;
        let p = w.cli_ok("laptop", &["service", "health", "home/dns", "--probe"]).await;
        assert_eq!(p["state"], "unknown", "{p}");
        assert_eq!(p["protocol"], "udp", "{p}");
        assert_eq!(p["error"], "check_unconfigured", "{p}");
        assert!(p["observed_at"].is_null() && p["reachable"].is_null(), "{p}");
    },
}

scenario! {
    name: an_opted_in_udp_service_requires_the_configured_reply,
    covers: "R119",
    nodes: ["laptop", "home"],
    sim: (pending "UDP 回应的验证由真实本机套接字场景测试"),
    real: yes,
    run: |w: World| async move {
        w.network("laptop", &["home"]).await;
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = socket.local_addr().unwrap().port().to_string();
        let responder = tokio::spawn(async move {
            let mut request = [0; 16];
            for _ in 0..2 {
                let (count, source) = socket.recv_from(&mut request).await.unwrap();
                assert_eq!(&request[..count], b"ping");
                socket.send_to(b"pong", source).await.unwrap();
            }
        });
        for (service, response, expected) in [("matching", "706f6e67", true), ("mismatch", "6e6f", false)] {
            w.cli_ok("home", &["publish", service, "--port", &port, "--proto", "udp"]).await;
            w.cli_ok("home", &["service", "health-check", service, "--udp-request-hex", "70696e67", "--udp-response-hex", response]).await;
            let target = format!("home/{service}");
            let result = w.cli_ok("laptop", &["service", "health", &target, "--probe"]).await;
            assert_eq!(result["probe_type"], "udp_exchange", "{result}");
            assert_eq!(result["reachable"], expected, "{result}");
            assert!(result["connect_ms"].is_null() && result["ttfb_ms"].is_null(), "{result}");
            if expected {
                assert!(result["total_ms"].is_number(), "{result}");
            } else {
                assert_eq!(result["error"], "reply_mismatch", "{result}");
            }
        }
        responder.await.unwrap();
    },
}
