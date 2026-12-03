//! 应用 × 域名交叉规则（R150）与交叉规则审计（R151）的命令行入口：add/ls/rm、route explain --app、route audit。
//! 实际按应用的连接在运行时测试里（crates/nexus-runtime/src/tests/app_domain.rs）验证：这里的统一入口没有应用归属。

use nexus_testkit::{scenario, ProxyError, World};

scenario! {
    name: app_domain_rules_from_the_command_line,
    covers: "R150, R151",
    nodes: ["laptop", "home"],
    real: yes,
    run: |w: World| async move {
        w.network("laptop", &["home"]).await;
        w.cli_ok("home", &["exit", "on"]).await;
        w.cli_ok("laptop", &["route", "add", "--domain", "blocked.example.com", "--reject"]).await;

        // 加一条：浏览器访问 example.com 经 home。本机没有接管 browser.service，提示暂不生效；
        // 一部分目标被全局拒绝先处理（R151）。
        let added = w.cli_ok("laptop", &["route", "app", "add", "browser.service", "--domain", "example.com", "--via", "home"]).await;
        assert_eq!(added["index"], 1, "{added}");
        let warnings = added["warnings"].to_string();
        assert!(warnings.contains("暂不生效"), "{added}");
        assert!(warnings.contains("全局第 1 条"), "{added}");
        assert!(warnings.contains("DoH"), "{added}");
        let text = w.cli("laptop", &["route", "app", "add", "browser.service", "--cidr", "203.0.113.0/24", "--direct"]).await;
        assert_eq!(text.code, 0, "{}", text.stderr);
        assert!(text.stdout.contains("已加为第 2 条应用规则"), "{}", text.stdout);
        assert!(text.stdout.contains("注意："), "{}", text.stdout);

        let ls = w.cli_ok("laptop", &["route", "app", "ls"]).await;
        let rules = ls["rules"].as_array().unwrap();
        assert_eq!(rules.len(), 2, "{ls}");
        assert_eq!(rules[0]["app"], "browser.service");
        assert_eq!(rules[0]["app_kind"], "linux_service");
        assert_eq!(rules[0]["match"], "example.com");
        assert_eq!(rules[0]["outbound"], "exit");
        assert_eq!(rules[0]["via"], "home");
        assert_eq!(rules[0]["captured"], false);
        let text = w.cli("laptop", &["route", "app", "ls"]).await;
        assert!(text.stdout.contains("暂不生效"), "{}", text.stdout);

        // explain --app：命中应用规则（第 2 层）；全局拒绝仍是第 1 层；其他应用、不带 --app 是第 4 层。
        let hit = w.cli_ok("laptop", &["route", "explain", "www.example.com:443", "--app", "browser.service"]).await;
        assert_eq!(hit["layer"], 2, "{hit}");
        assert_eq!(hit["layer_name"], "app_domain", "{hit}");
        assert_eq!(hit["app_rule"], 1, "{hit}");
        assert_eq!(hit["outbound"], "exit", "{hit}");
        assert_eq!(hit["via"], "home", "{hit}");
        assert_eq!(hit["captured"], false, "{hit}");
        let blocked = w.cli_ok("laptop", &["route", "explain", "a.blocked.example.com:443", "--app", "browser.service"]).await;
        assert_eq!(blocked["layer"], 1, "{blocked}");
        assert_eq!(blocked["outbound"], "reject", "{blocked}");
        let other = w.cli_ok("laptop", &["route", "explain", "www.example.com:443", "--app", "other.service"]).await;
        assert_eq!(other["layer"], 4, "{other}");
        assert_eq!(other["outbound"], "direct", "{other}");
        let plain = w.cli_ok("laptop", &["route", "explain", "www.example.com:443"]).await;
        assert_eq!(plain["layer"], 4, "{plain}");
        let text = w.cli("laptop", &["route", "explain", "a.blocked.example.com:443", "--app", "browser.service"]).await;
        assert!(text.stdout.contains("第 1 层"), "{}", text.stdout);
        assert!(text.stdout.contains("不能绕过"), "{}", text.stdout);
        let text = w.cli("laptop", &["route", "explain", "www.example.com:443", "--app", "browser.service"]).await;
        assert!(text.stdout.contains("browser.service 的应用规则第 1 条"), "{}", text.stdout);
        assert!(text.stdout.contains("本机此刻没有接管 browser.service"), "{}", text.stdout);

        // 统一入口（没有应用归属）访问 example.com 不经 home：交叉规则不影响其他流量；全局拒绝照旧。
        let proxy = w.proxy("laptop");
        assert_eq!(proxy.socks5_http_get("a.blocked.example.com", 80, "/").await, Err(ProxyError::Socks5(2)));

        // route audit 接上交叉规则的审计（R151）。
        w.cli_ok("laptop", &["route", "app", "add", "browser.service", "--domain", "cdn.blocked.example.com", "--direct"]).await;
        let audit = w.cli_ok("laptop", &["route", "audit"]).await;
        let kinds: Vec<_> = audit["issues"].as_array().unwrap().iter().map(|i| (i["rule_index"].clone(), i["kind"].clone())).collect();
        assert!(kinds.contains(&(3.into(), "app_masked_by_global".into())), "{audit}");
        assert!(kinds.contains(&(1.into(), "app_partially_masked".into())), "{audit}");
        assert_eq!(audit["clean"], false);

        // 错误：非本平台的选择器、不合法的应用名、不存在的策略、越界编号。
        let android = w.cli("laptop", &["route", "app", "add", "com.android.chrome", "--domain", "example.com", "--direct", "--json"]).await;
        assert_ne!(android.code, 0);
        let error: serde_json::Value = serde_json::from_str(android.stderr.trim()).expect("--json 时错误保持结构化");
        assert_eq!(error["error"], "invalid_input", "{error}");
        assert!(error["message"].as_str().unwrap().contains("nexus manage policy"), "{error}");
        let bad = w.cli("laptop", &["route", "app", "add", "chrome", "--domain", "example.com", "--direct"]).await;
        assert_ne!(bad.code, 0);
        assert!(bad.stderr.starts_with("错误："), "没有 --json 时错误是人看的一行：{}", bad.stderr);
        assert!(!bad.stderr.contains('{'), "{}", bad.stderr);
        assert!(bad.stderr.contains("browser.service"), "{}", bad.stderr);
        let missing = w.cli("laptop", &["route", "app", "add", "browser.service", "--domain", "example.com", "--policy", "nope"]).await;
        assert_ne!(missing.code, 0);
        assert!(missing.stderr.starts_with("错误：没有出口策略 nope"), "{}", missing.stderr);
        let none = w.cli("laptop", &["route", "app", "add", "browser.service", "--direct"]).await;
        assert_ne!(none.code, 0);

        // 删除。
        w.cli_ok("laptop", &["route", "app", "rm", "1"]).await;
        let ls = w.cli_ok("laptop", &["route", "app", "ls"]).await;
        assert_eq!(ls["rules"].as_array().unwrap().len(), 2, "{ls}");
        let gone = w.cli_ok("laptop", &["route", "explain", "www.example.com:443", "--app", "browser.service"]).await;
        assert_eq!(gone["layer"], 4, "{gone}");
        let rm = w.cli("laptop", &["route", "app", "rm", "9"]).await;
        assert_ne!(rm.code, 0);
        assert!(rm.stderr.starts_with("错误：") && rm.stderr.contains("nexus route app ls"), "{}", rm.stderr);

        // 删错了：route rollback 连同应用规则一起恢复（LKG 含交叉规则）。
        w.cli_ok("laptop", &["route", "rollback"]).await;
        let ls = w.cli_ok("laptop", &["route", "app", "ls"]).await;
        assert_eq!(ls["rules"].as_array().unwrap().len(), 3, "{ls}");
        let back = w.cli_ok("laptop", &["route", "explain", "www.example.com:443", "--app", "browser.service"]).await;
        assert_eq!(back["layer"], 2, "{back}");
    },
}
