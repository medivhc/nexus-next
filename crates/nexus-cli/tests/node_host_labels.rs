//! 节点同机归属、运行时能力标签（R148）与本机网段自检（R149）。
//! 功能点见 docs/feature-points/node-host-labels.md。

use nexus_testkit::{scenario, World};
use serde_json::Value;

fn device<'a>(ls: &'a Value, name: &str) -> &'a Value {
    ls["devices"]
        .as_array()
        .and_then(|d| d.iter().find(|e| e["name"] == name))
        .unwrap_or_else(|| panic!("ls 里没有 {name}：{ls}"))
}

fn strings(v: &Value) -> Vec<String> {
    v.as_array().map(|a| a.iter().filter_map(|x| x.as_str().map(str::to_string)).collect()).unwrap_or_default()
}

/// 以凭据的身份在 `node` 上执行一条命令。
async fn as_agent(w: &World, node: &str, cred: &str, args: &[&str]) -> nexus_testkit::Output {
    let mut full = vec!["--agent", cred];
    full.extend_from_slice(args);
    w.cli(node, &full).await
}

scenario! {
    name: ls_shows_same_host_hint_and_capability_badges,
    covers: "R148, R03",
    nodes: ["laptop", "home", "office"],
    real: yes,
    run: |w: World| async move {
        w.network("laptop", &["home", "office"]).await;
        let before = w.cli_ok("laptop", &["ls"]).await;
        let roster_before = device(&before, "laptop")["roster_version"].clone();
        assert!(roster_before.is_u64(), "{before}");

        // FP-R148-01：手工同机标签。
        let set = w.cli_ok("laptop", &["host-group", "rack1"]).await;
        assert_eq!(set["host"]["source"], "manual", "{set}");
        assert_eq!(set["host"]["id"], "rack1", "{set}");
        w.cli_ok("home", &["host-group", "rack1"]).await;

        // FP-R148-04：能力标签按实际开启的功能推导。
        w.cli_ok("home", &["exit", "on"]).await;
        w.cli_ok("office", &["gateway", "on"]).await;
        w.cli_ok("office", &["drive", "serve", "on"]).await;

        let ls = w.cli_ok("laptop", &["ls"]).await;
        let (laptop, home, office) = (device(&ls, "laptop"), device(&ls, "home"), device(&ls, "office"));
        assert_eq!(laptop["host"]["source"], "manual", "{ls}");
        assert_eq!(laptop["host"]["id"], "rack1", "{ls}");
        assert_eq!(strings(&laptop["same_host_as"]), vec!["home".to_string()], "{ls}");
        assert_eq!(home["host"]["source"], "manual", "{ls}");
        assert_eq!(strings(&home["same_host_as"]), vec!["laptop".to_string()], "{ls}");
        let office_same = strings(&office["same_host_as"]);
        assert!(!office_same.contains(&"laptop".to_string()) && !office_same.contains(&"home".to_string()), "{ls}");
        if w.is_sim() {
            // FP-R148-03：取不到 machine-id 就标未知，并说明原因。
            assert_eq!(office["host"]["source"], "unknown", "{ls}");
            assert!(!office["host"]["reason"].as_str().unwrap_or("").is_empty(), "{ls}");
            assert!(office["host"]["id"].is_null(), "{ls}");
        } else {
            let source = office["host"]["source"].as_str().unwrap_or("");
            assert!(source == "machine" || source == "unknown", "{ls}");
        }

        // 信任角色与能力标签分开。
        assert_eq!(laptop["role"], "admin", "{ls}");
        assert_eq!(home["role"], "member", "{ls}");
        let caps = |d: &Value| strings(&d["capabilities"]);
        assert!(caps(home).contains(&"exit".to_string()), "{ls}");
        assert!(caps(office).contains(&"gateway".to_string()), "{ls}");
        assert!(caps(office).contains(&"storage".to_string()), "{ls}");
        assert!(laptop["capabilities"].is_array(), "{ls}");
        for d in [laptop, home, office] {
            for c in caps(d) {
                assert!(["anchor", "relay", "gateway", "storage", "exit"].contains(&c.as_str()), "{ls}");
            }
            assert!(!caps(d).iter().any(|c| c == "admin" || c == "member"), "{ls}");
        }
        assert!(!caps(laptop).contains(&"exit".to_string()), "{ls}");

        // 文本输出：同机提示与能力徽章。
        let text = w.cli("laptop", &["ls"]).await;
        assert_eq!(text.code, 0, "{}", text.stderr);
        assert!(text.stdout.contains("同机：home（标签 rack1）"), "{}", text.stdout);
        assert!(text.stdout.contains("同机：laptop"), "{}", text.stdout);
        assert!(text.stdout.contains("[exit]"), "{}", text.stdout);
        assert!(text.stdout.contains("[gateway]"), "{}", text.stdout);
        assert!(text.stdout.contains("管理设备"), "{}", text.stdout);

        // 关掉功能，标签随之消失；清除手工标签后不再同机。
        w.cli_ok("home", &["exit", "off"]).await;
        let cleared = w.cli_ok("home", &["host-group", "--clear"]).await;
        assert_ne!(cleared["host"]["source"], "manual", "{cleared}");
        let ls = w.cli_ok("laptop", &["ls"]).await;
        assert!(!strings(&device(&ls, "home")["capabilities"]).contains(&"exit".to_string()), "{ls}");
        assert!(strings(&device(&ls, "laptop")["same_host_as"]).is_empty(), "{ls}");

        // FP-R148-05：不进名册。
        for d in ["laptop", "home", "office"] {
            assert_eq!(device(&ls, d)["roster_version"], roster_before, "{ls}");
        }

        // FP-R148-01 Negative：不合法的标签被拒绝，原来的标签不变。
        let bad = w.cli("laptop", &["host-group", "bad label!", "--json"]).await;
        assert_eq!(bad.code, 107, "{}", bad.stderr);
        let me = w.cli_ok("laptop", &["host-group"]).await;
        assert_eq!(me["host"]["id"], "rack1", "{me}");
    },
}

scenario! {
    name: agent_cannot_change_host_group,
    covers: "R148",
    nodes: ["laptop", "home"],
    real: yes,
    run: |w: World| async move {
        w.network("laptop", &["home"]).await;
        let v = w.cli_ok("laptop", &["agent", "issue", "--label", "bot", "--grant", "node.info@home", "--ttl", "1h"]).await;
        let cred = v["credential"].as_str().unwrap().to_string();
        let out = as_agent(&w, "laptop", &cred, &["host-group", "rack1", "--json"]).await;
        assert_eq!(out.code, 105, "{}", out.stderr);
        let me = w.cli_ok("laptop", &["host-group"]).await;
        assert_ne!(me["host"]["source"], "manual", "{me}");
    },
}

scenario! {
    name: status_explains_local_network_and_listeners,
    covers: "R149",
    nodes: ["laptop", "home"],
    real: yes,
    run: |w: World| async move {
        w.network("laptop", &["home"]).await;

        // FP-R149-01：结构化自检。
        let v = w.cli_ok("laptop", &["status"]).await;
        let local = &v["local_network"];
        assert!(local.is_object(), "{v}");
        assert_eq!(local["tun"]["enabled"], false, "{v}");
        let notes = strings(&local["notes"]);
        assert!(!notes.is_empty(), "{v}");
        // FP-R149-02：未启用 TUN 时也给出网段说明：198.18.x.x 是 Nexus 的 TUN 网段，不是 Clash fake-ip。
        assert!(notes.iter().any(|n| n.contains("198.18.0.0/16") && n.contains("不是 Clash fake-ip")), "{v}");
        assert!(local["conflicts"].is_array(), "{v}");
        let listeners = local["listeners"].as_array().expect("listeners 应当是数组");
        for l in listeners {
            assert!(l["kind"].is_string() && l["addr"].is_string() && l["protocols"].is_array(), "{l}");
        }
        if w.is_real() {
            // 测试夹具以 --proxy 127.0.0.1:<端口> 启动常驻程序。
            let entry = listeners.iter().find(|l| l["kind"] == "unified_entry").unwrap_or_else(|| panic!("没有统一入口：{v}"));
            assert!(entry["addr"].as_str().unwrap().starts_with("127.0.0.1:"), "{entry}");
            let protos = strings(&entry["protocols"]);
            assert!(protos.contains(&"socks5".to_string()) && protos.contains(&"http".to_string()), "{entry}");
            assert!(listeners.iter().any(|l| l["kind"] == "control"), "{v}");
            assert!(listeners.iter().any(|l| l["kind"] == "agent"), "{v}");
        }

        let text = w.cli("laptop", &["status"]).await;
        assert_eq!(text.code, 0, "{}", text.stderr);
        assert!(text.stdout.contains("本机网络自检"), "{}", text.stdout);
        assert!(text.stdout.contains("198.18"), "{}", text.stdout);

        // FP-R149-03：其他设备的状态不含本机自检。
        let remote = w.cli_ok("laptop", &["status", "home"]).await;
        assert!(remote["local_network"].is_null(), "{remote}");
        // 其他设备的状态带它的节点自述补充（R148）。
        assert!(remote["host"].is_object(), "{remote}");
        assert!(remote["capabilities"].is_array(), "{remote}");
    },
}
