//! 出口的地域与固定约束接入运行时（N3.1）。功能点见 docs/feature-points/N3.1.md。

use nexus_testkit::{scenario, ProxyError, Service, World};
use serde_json::Value;

/// jp、us 都开放出口，laptop 上标好地域。返回目标（地址，端口）。
async fn two_exits(w: &World) -> (String, u16) {
    w.network("laptop", &["jp", "us"]).await;
    w.cli_ok("jp", &["exit", "on"]).await;
    w.cli_ok("us", &["exit", "on"]).await;
    w.cli_ok("laptop", &["exit", "tag", "jp", "--region", "JP"]).await;
    w.cli_ok("laptop", &["exit", "tag", "us", "--region", "us"]).await;
    // 目标在两台出口那边都连得到。
    w.serve_public_on(&["jp", "us"], Service::Http("hello".into())).await
}

fn exit_allows(audit: &Value) -> usize {
    audit["events"].as_array().unwrap().iter().filter(|e| e["capability"] == "net.exit" && e["outcome"] == "allow").count()
}

scenario! {
    name: policy_picks_an_exit_in_the_region_and_never_drifts,
    covers: "R107",
    nodes: ["laptop", "jp", "us"],
    real: yes,
    run: |w: World| async move {
        let (ip, port) = two_exits(&w).await;
        let tags = w.cli_ok("laptop", &["exit", "tags"]).await;
        assert_eq!(tags["exits"][0]["device"], "jp", "{tags}");
        assert_eq!(tags["exits"][0]["source"], "manual", "手工声明要如实标出：{tags}");
        assert_eq!(tags["exits"][1]["region"], "US", "地域码统一成大写：{tags}");

        w.cli_ok("laptop", &["exit", "policy", "set", "jpo", "--region", "JP"]).await;
        w.cli_ok("laptop", &["route", "add", "--cidr", &format!("{ip}/32"), "--policy", "jpo"]).await;
        let proxy = w.proxy("laptop");
        assert_eq!(proxy.socks5_http_get(&ip, port, "/").await.as_deref(), Ok("hello"));
        assert_eq!(proxy.http_get(&format!("http://{ip}:{port}/")).await, Ok((200, "hello".to_string())));
        assert!(exit_allows(&w.cli_ok("jp", &["audit"]).await) >= 2, "经 jp 出去");
        assert_eq!(exit_allows(&w.cli_ok("us", &["audit"]).await), 0, "us 不该被用到");

        let e = w.cli_ok("laptop", &["exit", "policy", "explain", "jpo"]).await;
        assert_eq!((e["decision"]["outcome"].as_str(), e["decision"]["device"].as_str()), (Some("selected"), Some("jp")), "{e}");
        let rejected = e["decision"]["rejected"].as_array().unwrap();
        assert!(rejected.iter().any(|r| r["device"] == "us" && r["reason"].as_str().unwrap().contains("地域不匹配")), "{e}");
        let r = w.cli_ok("laptop", &["route", "explain", &format!("{ip}:{port}")]).await;
        assert_eq!((r["outbound"].as_str(), r["policy"].as_str()), (Some("policy"), Some("jpo")), "{r}");

        // jp 离线：阻断，us 不接管，也不直连。
        w.take_offline("jp");
        assert_eq!(proxy.socks5_http_get(&ip, port, "/").await, Err(ProxyError::Socks5(4)));
        let (code, body) = proxy.http_get(&format!("http://{ip}:{port}/")).await.unwrap();
        assert_eq!(code, 502, "{body}");
        assert_eq!(exit_allows(&w.cli_ok("us", &["audit"]).await), 0, "jp 失联时 us 也不能接管");
        let e = w.cli_ok("laptop", &["exit", "policy", "explain", "jpo"]).await;
        assert_eq!(e["decision"]["outcome"], "blocked", "{e}");
        assert!(e["decision"]["reason"].as_str().unwrap().contains("阻断"), "{e}");

        // jp 恢复：再次经 jp 出去（失败标记 30 秒后过期）。
        w.bring_online("jp");
        w.advance(std::time::Duration::from_secs(31)).await;
        assert_eq!(proxy.socks5_http_get(&ip, port, "/").await.as_deref(), Ok("hello"));
    },
}

scenario! {
    name: fixed_exit_requires_a_stable_identity,
    covers: "R107",
    nodes: ["laptop", "jp", "us"],
    real: yes,
    run: |w: World| async move {
        let (ip, port) = two_exits(&w).await;
        w.cli_ok("laptop", &["exit", "policy", "set", "pin", "--fixed", "jp", "--stable"]).await;
        w.cli_ok("laptop", &["route", "add", "--cidr", &format!("{ip}/32"), "--policy", "pin"]).await;
        let e = w.cli_ok("laptop", &["exit", "policy", "explain", "pin"]).await;
        assert_eq!(e["decision"]["outcome"], "blocked", "{e}");
        let rejected = e["decision"]["rejected"].as_array().unwrap();
        assert!(rejected.iter().any(|r| r["device"] == "jp" && r["reason"].as_str().unwrap().contains("stable_egress")), "{e}");
        assert!(rejected.iter().any(|r| r["device"] == "us" && r["reason"].as_str().unwrap().contains("固定出口")), "{e}");
        let proxy = w.proxy("laptop");
        assert_eq!(proxy.socks5_http_get(&ip, port, "/").await, Err(ProxyError::Socks5(4)));

        w.cli_ok("laptop", &["exit", "tag", "jp", "--region", "JP", "--stable"]).await;
        let e = w.cli_ok("laptop", &["exit", "policy", "explain", "pin"]).await;
        assert_eq!(e["decision"]["device"], "jp", "{e}");
        assert_eq!(proxy.socks5_http_get(&ip, port, "/").await.as_deref(), Ok("hello"));
    },
}

scenario! {
    name: exit_policies_are_validated,
    covers: "R107",
    nodes: ["laptop", "jp"],
    real: yes,
    run: |w: World| async move {
        w.network("laptop", &["jp"]).await;
        assert_eq!(w.cli("laptop", &["exit", "policy", "set", "empty"]).await.code, 107, "至少一项约束");
        assert_eq!(w.cli("laptop", &["exit", "policy", "set", "bad", "--region", "JPN"]).await.code, 107, "地域是两个字母");
        assert_eq!(w.cli("laptop", &["exit", "tag", "jp", "--region", "J1"]).await.code, 107);
        assert_eq!(w.cli("laptop", &["exit", "policy", "set", "p", "--fixed", "nowhere"]).await.code, 103, "没有这台设备");
        assert_eq!(w.cli("laptop", &["route", "add", "--domain", "x.test", "--policy", "missing"]).await.code, 107, "没有这条策略");

        w.cli_ok("laptop", &["exit", "policy", "set", "jpo", "--region", "JP"]).await;
        w.cli_ok("laptop", &["route", "add", "--domain", "x.test", "--policy", "jpo"]).await;
        assert_eq!(w.cli("laptop", &["exit", "policy", "rm", "jpo"]).await.code, 107, "还有规则在用");
        let ls = w.cli_ok("laptop", &["exit", "policy", "ls"]).await;
        assert_eq!(ls["policies"], serde_json::json!([{ "name": "jpo", "region": "JP", "fixed": null, "stable": false }]), "{ls}");
        let rules = w.cli_ok("laptop", &["route", "ls"]).await;
        assert_eq!(rules["rules"][0]["outbound"], "policy", "{rules}");
        assert_eq!(rules["rules"][0]["policy"], "jpo", "{rules}");
        w.cli_ok("laptop", &["route", "rm", "1"]).await;
        w.cli_ok("laptop", &["exit", "policy", "rm", "jpo"]).await;
        assert_eq!(w.cli_ok("laptop", &["exit", "policy", "ls"]).await["policies"], serde_json::json!([]));
        // 删掉资料
        w.cli_ok("laptop", &["exit", "tag", "jp", "--region", "JP"]).await;
        w.cli_ok("laptop", &["exit", "tag", "jp", "--clear"]).await;
        assert_eq!(w.cli_ok("laptop", &["exit", "tags"]).await["exits"], serde_json::json!([]));
    },
}
