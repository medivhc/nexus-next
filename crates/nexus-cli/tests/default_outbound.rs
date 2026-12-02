//! 默认公网出站与本地代理引擎路由优先级、fail-closed 边界测试（R142）。

use nexus_testkit::{scenario, ProxyError, Service, World};

scenario! {
    name: default_outbound_routes_unmatched_traffic_while_preserving_internal_and_explicit_rules,
    covers: "R142",
    nodes: ["laptop", "home"],
    real: yes,
    run: |w: World| async move {
        w.network("laptop", &["home"]).await;
        // 1. 在 home 上发布一个私有 HTTP 服务。
        let web_port = w.serve("home", Service::Http("private-home-web".into())).await;
        w.cli_ok("home", &["publish", "web", "--port", &web_port.to_string(), "--proto", "http"]).await;

        // 2. 在 laptop 上起一个模拟本地代理引擎的 SOCKS5 上游，再起一个本地直连目标验证 fail-closed。
        let up = w.serve("laptop", Service::Socks5Upstream).await;
        let upstream = format!("127.0.0.1:{up}");
        let direct_local = w.serve("laptop", Service::Http("should-not-leak-direct".into())).await;

        // 初始默认出站是直连。
        let cur = w.cli_ok("laptop", &["route", "default"]).await;
        assert_eq!(cur["outbound"], "direct", "{cur}");

        // 添加显式拒绝规则与 R107 固定地域策略（无候选，必须阻断）。
        w.cli_ok("laptop", &["route", "add", "--domain", "blocked.test", "--reject"]).await;
        w.cli_ok("laptop", &["exit", "policy", "set", "jp-only", "--region", "JP"]).await;
        w.cli_ok("laptop", &["route", "add", "--domain", "jp-locked.test", "--policy", "jp-only"]).await;

        // 设置默认公网出站指向本地代理引擎 SOCKS5。
        let set = w.cli_ok("laptop", &["route", "default", "--socks5", &upstream]).await;
        assert_eq!(set["outbound"], "socks5", "{set}");
        assert_eq!(set["upstream"], upstream, "{set}");

        // route explain 与实际转发语义一致。
        let ex_pub = w.cli_ok("laptop", &["route", "explain", "unmatched.example.com:80"]).await;
        assert_eq!(ex_pub["outbound"], "socks5", "{ex_pub}");
        assert_eq!(ex_pub["upstream"], upstream, "{ex_pub}");
        let ex_int = w.cli_ok("laptop", &["route", "explain", "web.home.internal:80"]).await;
        assert_eq!(ex_int["outbound"], "nexus", "{ex_int}");
        assert_eq!(ex_int["service"], "web", "{ex_int}");
        let ex_rej = w.cli_ok("laptop", &["route", "explain", "api.blocked.test:443"]).await;
        assert_eq!(ex_rej["outbound"], "reject", "{ex_rej}");
        let ex_pol = w.cli_ok("laptop", &["route", "explain", "app.jp-locked.test:443"]).await;
        assert_eq!(ex_pol["outbound"], "policy", "{ex_pol}");

        let proxy = w.proxy("laptop");
        // 未命中显式规则的公网域名原样交给默认 SOCKS5 上游。
        assert_eq!(
            proxy.socks5_http_get("unmatched.example.com", 80, "/").await.as_deref(),
            Ok("via upstream to unmatched.example.com:80")
        );
        // .internal 私有服务始终直达 Nexus，不被默认出站劫持。
        assert_eq!(
            proxy.socks5_http_get("web.home.internal", 80, "/").await.as_deref(),
            Ok("private-home-web")
        );
        // 显式 Reject 与 R107 固定地域策略始终优先生效，绝不落入默认出站。
        assert_eq!(
            proxy.socks5_http_get("api.blocked.test", 80, "/").await,
            Err(ProxyError::Socks5(2))
        );
        assert_eq!(
            proxy.socks5_http_get("app.jp-locked.test", 80, "/").await,
            Err(ProxyError::Socks5(4))
        );

        // 负向安全验证：默认出站指向已关闭/不可达的端口时必须严格 fail-closed，
        // 即便目标是本机直连可达的 127.0.0.1:<direct_local>，也绝不能静默降级直连。
        let dead = format!("127.0.0.1:{}", w.unused_port());
        w.cli_ok("laptop", &["route", "default", "--socks5", &dead]).await;
        assert_eq!(
            proxy.socks5_http_get("127.0.0.1", direct_local, "/").await,
            Err(ProxyError::Socks5(4))
        );
        assert_eq!(
            proxy.http_get(&format!("http://127.0.0.1:{direct_local}/")).await.map(|r| r.0),
            Ok(502)
        );
        // .internal 私有服务在默认代理引擎挂掉时依然正常可用！
        assert_eq!(
            proxy.socks5_http_get("web.home.internal", 80, "/").await.as_deref(),
            Ok("private-home-web")
        );

        // 负向权限验证：agent 凭据不能修改默认公网出站。
        let agent = w.cli_ok("laptop", &["agent", "issue", "--label", "bot", "--ttl", "1h", "--grant", "svc.connect@*/*"]).await;
        let cred = agent["credential"].as_str().unwrap();
        let denied = w.cli("laptop", &["--agent", cred, "route", "default", "--direct"]).await;
        assert_eq!(denied.code, 105, "agent must not alter default outbound: stdout={} stderr={}", denied.stdout, denied.stderr);

        // 恢复默认直连后可正常直连。
        let back = w.cli_ok("laptop", &["route", "default", "--direct"]).await;
        assert_eq!(back["outbound"], "direct", "{back}");
        assert_eq!(
            proxy.socks5_http_get("127.0.0.1", direct_local, "/").await.as_deref(),
            Ok("should-not-leak-direct")
        );
    },
}
