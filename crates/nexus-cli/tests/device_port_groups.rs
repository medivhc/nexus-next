//! 设备级地址与多端口服务组（R159）。功能点见 docs/feature-points/device-port-groups.md。
//! 经完整节点（虚拟网卡）的 TCP/UDP 在 fullnode.rs（只在真实后端）；运行时 TUN 内存传输见 nexus-runtime 的 tests/port_groups.rs。

use nexus_testkit::{scenario, ProxyError, Service, World};

async fn issue(w: &World, label: &str, grants: &[&str]) -> String {
    let mut args = vec!["agent", "issue", "--label", label, "--ttl", "4h"];
    for g in grants {
        args.extend(["--grant", g]);
    }
    w.cli_ok("laptop", &args).await["credential"].as_str().expect("应当输出凭据").to_string()
}

scenario! {
    name: port_groups_are_published_validated_and_listed,
    covers: "R159",
    nodes: ["laptop", "home"],
    real: yes,
    run: |w: World| async move {
        w.network("laptop", &["home"]).await;
        let v = w.cli_ok("home", &["publish", "moonlight", "--ports", "47984/tcp,47989/tcp,48010/tcp", "--ports", "47998-48000/udp"]).await;
        assert_eq!(v["path"], "home/moonlight", "{v}");
        let out = w.cli("home", &["publish", "moonlight2", "--ports", "9100/tcp"]).await;
        assert!(out.stdout.contains("home.internal") && out.stdout.contains("--port"), "端口组的提示要说明按设备地址和端口访问：{}", out.stdout);
        w.cli_ok("home", &["unpublish", "moonlight2"]).await;

        let ls = w.cli_ok("laptop", &["ls", "home"]).await;
        let groups = ls["groups"].as_array().expect("应当有 groups 数组");
        assert_eq!(groups.len(), 1, "{ls}");
        assert_eq!(groups[0]["name"], "moonlight");
        assert_eq!(groups[0]["dns"], "home.internal");
        assert_eq!(groups[0]["ports"], serde_json::json!(["47984/tcp", "47989/tcp", "48010/tcp", "47998-48000/udp"]));
        assert!(!ls.to_string().contains("127.0.0.1"), "不能暴露发布方的本机地址：{ls}");
        let text = w.cli("laptop", &["ls", "home"]).await;
        assert!(text.stdout.contains("moonlight") && text.stdout.contains("47998-48000/udp") && text.stdout.contains("home.internal"), "{}", text.stdout);

        for args in [
            &["publish", "moonlight", "--ports", "9000/tcp"][..],      // 重名
            &["publish", "other", "--ports", "48000/udp"],              // 同协议端口属于两个组
            &["publish", "bad", "--ports", "0/tcp"],
            &["publish", "bad", "--ports", "48000-47998/udp"],
            &["publish", "bad", "--ports", "80/icmp"],
            &["publish", "bad", "--ports", "1-200/tcp"],                // 超过 128 个端口
            &["publish", "bad", "--ports", "80/tcp", "--proto", "http"],
            &["publish", "bad", "--ports", "80/tcp", "--port", "80"],
            &["publish", "bad"],
        ] {
            let out = w.cli("home", args).await;
            assert_ne!(out.code, 0, "{args:?} 应当失败：{}", out.stdout);
            assert!(out.code == 107 || out.code == 102, "{args:?}: {} {}", out.code, out.stderr);
        }

        w.cli_ok("home", &["unpublish", "moonlight"]).await;
        let ls = w.cli_ok("laptop", &["ls", "home"]).await;
        assert_eq!(ls["groups"], serde_json::json!([]), "{ls}");
    },
}

scenario! {
    name: device_address_reaches_only_group_ports_through_the_local_entry,
    covers: "R159, R40",
    nodes: ["laptop", "home"],
    real: yes,
    run: |w: World| async move {
        w.network("laptop", &["home"]).await;
        let game = w.serve("home", Service::Echo).await;
        let web = w.serve("home", Service::Http("hello from home".into())).await;
        // 另一个程序也在 home 上监听，但不在组里：不能经设备地址连到。
        let private = w.serve("home", Service::Http("must stay private".into())).await;
        let spec = format!("{game}/tcp,{web}/tcp,47998-48000/udp");
        w.cli_ok("home", &["publish", "moonlight", "--ports", &spec]).await;
        let echo = w.serve("home", Service::Echo).await.to_string();
        w.cli_ok("home", &["publish", "echo", "--port", &echo]).await;
        let proxy = w.proxy("laptop");

        // 组内端口：目标端口原样保留。
        assert_eq!(proxy.socks5_http_get("home.internal", web, "/").await.as_deref(), Ok("hello from home"));
        let target = format!("home.internal:{game}");
        assert_eq!(proxy.connect_tunnel(&target, b"through the group").await.as_deref(), Ok(&b"through the group"[..]));
        // 组外端口：拒绝（SOCKS5 not allowed、HTTP 403），不会落到 home 上的其他程序。
        assert_eq!(proxy.socks5_http_get("home.internal", private, "/").await, Err(ProxyError::Socks5(2)));
        assert_eq!(proxy.http_get(&format!("http://home.internal:{private}/")).await.map(|r| r.0), Ok(403));
        // 三段式不受影响；三段式写组名不按端口转发。
        assert_eq!(proxy.connect_tunnel("echo.home.internal:443", b"svc").await.as_deref(), Ok(&b"svc"[..]));
        assert!(proxy.socks5_http_get("moonlight.home.internal", web, "/").await.is_err());
        // 不在名册里的设备。
        assert!(proxy.socks5_http_get("nowhere.internal", web, "/").await.is_err());

        // 诊断：说清端口属于哪个组，或为何被拒。
        let e = w.cli_ok("laptop", &["route", "explain", &format!("home.internal:{web}")]).await;
        assert_eq!((e["outbound"].as_str(), e["device"].as_str(), e["tcp_group"].as_str()), (Some("nexus"), Some("home"), Some("moonlight")), "{e}");
        assert!(e["udp_group"].is_null(), "{e}");
        let e = w.cli_ok("laptop", &["route", "explain", "home.internal:47999"]).await;
        assert_eq!((e["tcp_group"].is_null(), e["udp_group"].as_str()), (true, Some("moonlight")), "{e}");
        let e = w.cli_ok("laptop", &["route", "explain", &format!("home.internal:{private}")]).await;
        assert_eq!(e["outbound"].as_str(), Some("reject"), "{e}");
        assert_eq!(e["groups"][0]["name"], "moonlight", "{e}");
        let text = w.cli("laptop", &["route", "explain", &format!("home.internal:{private}")]).await;
        assert!(text.stdout.contains("拒绝") && text.stdout.contains("moonlight") && text.stdout.contains(&private.to_string()), "{}", text.stdout);
        let e = w.cli_ok("laptop", &["route", "explain", "nowhere.internal:80"]).await;
        assert_eq!(e["outbound"].as_str(), Some("unknown"), "{e}");
        let e = w.cli_ok("laptop", &["route", "explain", "echo.home.internal:80"]).await;
        assert_eq!((e["outbound"].as_str(), e["service"].as_str()), (Some("nexus"), Some("echo")), "{e}");

        // 连接记录：组外端口的原因可见。
        let flows = w.cli_ok("laptop", &["flow", "decisions", "--limit", "50"]).await;
        assert!(flows.to_string().contains("device_port_not_published"), "{flows}");
        // 发布方审计每条连接（按组）。
        let audit = w.cli_ok("home", &["audit"]).await;
        assert!(audit["events"].as_array().unwrap().iter().any(|e| e["capability"] == "svc.connect" && e["resource"] == "home/svc/moonlight" && e["outcome"] == "allow"), "{audit}");
    },
}

scenario! {
    name: port_groups_need_a_grant_for_agents_and_only_open_group_ports,
    covers: "R159",
    nodes: ["laptop", "home"],
    real: yes,
    run: |w: World| async move {
        w.network("laptop", &["home"]).await;
        let game = w.serve("home", Service::Echo).await;
        let other = w.serve("home", Service::Echo).await;
        w.cli_ok("home", &["publish", "moonlight", "--ports", &format!("{game}/tcp")]).await;
        w.cli_ok("home", &["publish", "other", "--port", &other.to_string()]).await;
        let port = game.to_string();

        // 本人的设备：组内端口可连，组外端口被拒（109），组名不能当服务直接连。
        let out = w.cli_with_stdin("laptop", &["connect", "home/moonlight", "--port", &port], b"own device").await;
        assert_eq!((out.code, out.stdout.as_str()), (0, "own device"), "{}", out.stderr);
        let out = w.cli_with_stdin("laptop", &["connect", "home/moonlight", "--port", &other.to_string()], b"x").await;
        assert_eq!(out.code, 109, "{}", out.stderr);
        let out = w.cli_with_stdin("laptop", &["connect", "home/moonlight"], b"x").await;
        assert_ne!(out.code, 0);
        assert!(out.stderr.contains("home.internal"), "{}", out.stderr);
        // 普通服务不能借端口组的写法连到别的端口。
        let out = w.cli_with_stdin("laptop", &["connect", "home/other", "--port", &port], b"x").await;
        assert_ne!(out.code, 0, "{}", out.stdout);

        // 只有别的服务授权的 agent：拒绝（105），也看不到这个组。
        let wrong = issue(&w, "wrong", &["node.info@**", "svc.connect@home/svc/other"]).await;
        let out = w.cli_with_stdin("laptop", &["--agent", &wrong, "connect", "home/moonlight", "--port", &port], b"x").await;
        assert_eq!(out.code, 105, "{}", out.stderr);
        let v = w.cli("laptop", &["--agent", &wrong, "ls", "home", "--json"]).await;
        let v: serde_json::Value = serde_json::from_str(&v.stdout).expect("JSON");
        assert_eq!(v["groups"], serde_json::json!([]), "{v}");

        // 有这个组授权的 agent：组内放行，组外仍拒绝。
        let user = issue(&w, "user", &["node.info@**", "svc.connect@home/svc/moonlight"]).await;
        let out = w.cli_with_stdin("laptop", &["--agent", &user, "connect", "home/moonlight", "--port", &port], b"granted").await;
        assert_eq!((out.code, out.stdout.as_str()), (0, "granted"), "{}", out.stderr);
        let out = w.cli_with_stdin("laptop", &["--agent", &user, "connect", "home/moonlight", "--port", &other.to_string()], b"x").await;
        assert_eq!(out.code, 109, "{}", out.stderr);

        let audit = w.cli_ok("home", &["audit"]).await;
        let events = audit["events"].as_array().unwrap();
        assert!(events.iter().any(|e| e["resource"] == "home/svc/moonlight" && e["outcome"] == "allow" && e["principal"]["label"] == "user"), "{audit}");
        assert!(events.iter().any(|e| e["resource"] == "home/svc/moonlight" && e["outcome"] != "allow" && e["principal"]["label"] == "wrong"), "{audit}");
    },
}
