//! 按实测自适应选路接入运行时（N5.1）。功能点见 docs/feature-points/N5.1.md。

use nexus_testkit::{scenario, Service, World};
use serde_json::Value;
use std::time::Duration;

/// laptop 直连和经 vps 都能到同一个目标；两边的回应不同，看得出实际走的路径。
async fn setup(w: &World) -> (String, u16) {
    w.network("laptop", &["vps"]).await;
    w.cli_ok("vps", &["exit", "on"]).await;
    let target = w.serve_public_each(&[("laptop", Service::Http("direct".into())), ("vps", Service::Http("via vps".into()))]);
    w.cli_ok("laptop", &["route", "add", "--cidr", &format!("{}/32", target.0), "--adaptive", "--via", "vps"]).await;
    target
}

/// 隔 `gap` 连一次，共 `n` 次，返回每次的回应。
async fn requests(w: &World, (ip, port): &(String, u16), n: usize, gap: Duration) -> Vec<String> {
    let proxy = w.proxy("laptop");
    let mut out = Vec::new();
    for _ in 0..n {
        out.push(proxy.socks5_http_get(ip, *port, "/").await.unwrap_or_else(|e| format!("失败：{e:?}")));
        w.run_for(gap).await;
    }
    out
}

async fn paths(w: &World) -> Value {
    let v = w.cli_ok("laptop", &["route", "paths"]).await;
    v["targets"][0].clone()
}

scenario! {
    name: adaptive_route_keeps_direct_without_a_clear_win,
    covers: "R108",
    nodes: ["laptop", "vps"],
    real: (pending "真实后端里没法在一台机器上可靠注入直连延迟（N5.1 实现边界）"),
    run: |w: World| async move {
        let target = setup(&w).await;
        let got = requests(&w, &target, 12, Duration::from_secs(6)).await;
        assert!(got.iter().all(|r| r == "direct"), "两边一样快时一直直连：{got:?}");
        let p = paths(&w).await;
        assert_eq!(p["current"], "direct", "{p}");
        assert_eq!(p["switches"], 0, "{p}");
        let cands = p["candidates"].as_array().unwrap();
        assert!(cands.iter().any(|c| c["path"] == "via:vps" && c["samples"].as_u64().unwrap() >= 5), "vps 有探测样本：{p}");
    },
}

scenario! {
    name: adaptive_route_switches_only_on_a_clear_win_and_back,
    covers: "R108",
    nodes: ["laptop", "vps"],
    real: (pending "真实后端里没法在一台机器上可靠注入直连延迟（N5.1 实现边界）"),
    run: |w: World| async move {
        let target = setup(&w).await;
        requests(&w, &target, 3, Duration::from_secs(6)).await;
        // 直连变慢：每次建立连接多 400 毫秒。
        w.slow_connect("laptop", &target.0, target.1, Some(Duration::from_millis(400)));
        let got = requests(&w, &target, 10, Duration::from_secs(6)).await;
        assert_eq!(got.last().map(String::as_str), Some("via vps"), "直连明显变慢后改走 vps：{got:?}");
        let p = paths(&w).await;
        assert_eq!((p["current"].as_str(), p["switches"].as_u64()), (Some("via:vps"), Some(1)), "{p}");
        let direct = p["candidates"].as_array().unwrap().iter().find(|c| c["path"] == "direct").cloned().unwrap();
        assert!(direct["p95_rtt_ms"].as_u64().unwrap() >= 400, "实测反映出直连变慢：{p}");

        // 直连恢复：驻留满 30 秒、直连明显更好后切回；整个过程中每次切换之间至少 30 秒。
        w.slow_connect("laptop", &target.0, target.1, None);
        let got = requests(&w, &target, 14, Duration::from_secs(6)).await;
        assert_eq!(got.last().map(String::as_str), Some("direct"), "{got:?}");
        let p = paths(&w).await;
        assert_eq!((p["current"].as_str(), p["switches"].as_u64()), (Some("direct"), Some(2)), "没有来回震荡：{p}");
    },
}

scenario! {
    name: adaptive_route_falls_back_when_the_current_path_fails,
    covers: "R108",
    nodes: ["laptop", "vps"],
    real: (pending "真实后端里没法在一台机器上可靠注入直连延迟（N5.1 实现边界）"),
    run: |w: World| async move {
        let target = setup(&w).await;
        w.slow_connect("laptop", &target.0, target.1, Some(Duration::from_millis(400)));
        let got = requests(&w, &target, 10, Duration::from_secs(6)).await;
        assert_eq!(got.last().map(String::as_str), Some("via vps"), "{got:?}");
        w.take_offline("vps");
        let got = requests(&w, &target, 1, Duration::from_secs(1)).await;
        assert_eq!(got, ["direct"], "vps 离线时本次连接改走直连");
        let p = paths(&w).await;
        assert_eq!(p["current"], "direct", "{p}");
        let vps = p["candidates"].as_array().unwrap().iter().find(|c| c["path"] == "via:vps").cloned().unwrap();
        assert!(vps["loss_bps"].as_u64().unwrap() > 0, "记下了失败：{p}");
    },
}

scenario! {
    name: adaptive_routes_are_validated,
    covers: "R108",
    nodes: ["laptop", "vps"],
    real: yes,
    run: |w: World| async move {
        w.network("laptop", &["vps"]).await;
        assert_eq!(w.cli("laptop", &["route", "add", "--domain", "x.test", "--adaptive"]).await.code, 102, "要有 --via（命令行用法错误）");
        assert_eq!(w.cli("laptop", &["route", "add", "--domain", "x.test", "--adaptive", "--via", "laptop"]).await.code, 107);
        assert_eq!(w.cli("laptop", &["route", "add", "--domain", "x.test", "--adaptive", "--via", "nowhere"]).await.code, 103);
        assert_eq!(w.cli("laptop", &["route", "add", "--domain", "x.test", "--via", "vps", "--via", "vps"]).await.code, 107, "多个 --via 要 --adaptive");
        w.cli_ok("laptop", &["route", "add", "--domain", "x.test", "--adaptive", "--via", "vps"]).await;
        let rules = w.cli_ok("laptop", &["route", "ls"]).await;
        assert_eq!(rules["rules"][0]["outbound"], "adaptive", "{rules}");
        assert_eq!(rules["rules"][0]["via"], serde_json::json!(["vps"]), "{rules}");
        assert_eq!(w.cli_ok("laptop", &["route", "paths"]).await["targets"], serde_json::json!([]));
    },
}
