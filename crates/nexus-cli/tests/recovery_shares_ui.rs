//! 管理界面「安全与凭据 · 恢复分片」页经白名单 IPC 的验收（R165）。功能点见 docs/feature-points/recovery-shares-ui.md。
//!
//! 真实常驻程序上，用与桌面版、`nexus ui`、Android 内嵌页同一个 `management::query`：
//! 管理设备读就位状态并确认分发；持片设备主人在界面上看到放片请求，核对请求设备后放片或拒绝。

use nexus_cli::management::{query, Request};
use nexus_cli::UnixCtl;
use nexus_testkit::{scenario, World};
use serde_json::{json, Value};

fn op(v: Value) -> Request {
    serde_json::from_value(v).expect("management operation")
}

async fn ui(w: &World, node: &str, v: Value) -> Result<Value, (String, String)> {
    let ctl = UnixCtl::new(&w.data_dir(node), None);
    query(&ctl, op(v)).await.map_err(|e| (e.code.to_string(), e.message))
}

async fn overview(w: &World, node: &str) -> Value {
    let v = ui(w, node, json!({"operation": "recovery_shares_overview"})).await.unwrap_or_else(|e| panic!("{node}：{e:?}"));
    let text = v.to_string();
    // 分片本身（密文或明文）从不出现在界面数据里。
    assert!(!text.contains("sealed") && !text.contains("\"share\""), "{text}");
    v
}

fn pending_id(v: &Value, requester: &str) -> String {
    v["requests"].as_array().unwrap().iter()
        .find(|r| r["requester"] == requester && r["state"] == "pending")
        .unwrap_or_else(|| panic!("没有 {requester} 的待确认请求：{v}"))["id"]
        .as_str().unwrap().to_string()
}

scenario! {
    name: management_page_distributes_and_decides_recovery_shares,
    covers: "R165, R162",
    nodes: ["laptop", "home", "office", "nas"],
    sim: (pending "the native adapter opens an operating-system control endpoint"),
    real: yes,
    run: |w: World| async move {
        w.network("laptop", &["home", "office", "nas"]).await;

        // 管理设备：未分发，候选持片设备是除本机外的三台。
        let v = overview(&w, "laptop").await;
        assert_eq!((v["admin"].as_bool(), v["distribution"].is_null(), v["held"].is_null()), (Some(true), true, true), "{v}");
        let mut names: Vec<&str> = v["candidates"].as_array().unwrap().iter().map(|c| c["name"].as_str().unwrap()).collect();
        names.sort();
        assert_eq!(names, vec!["home", "nas", "office"], "{v}");

        // 没确认、阈值不合法、画面过期（以为已有一组）都在发请求前被拒，不改记录。
        let create = |threshold: u8, replaces: Value, confirmed: bool| json!({
            "operation": "recovery_shares_create", "threshold": threshold,
            "to": ["home", "office", "nas"], "replaces": replaces, "confirmed": confirmed,
        });
        assert_eq!(ui(&w, "laptop", create(2, Value::Null, false)).await.unwrap_err().0, "invalid_input");
        assert_eq!(ui(&w, "laptop", create(1, Value::Null, true)).await.unwrap_err().0, "invalid_input");
        assert_eq!(ui(&w, "laptop", create(2, json!("deadbeef"), true)).await.unwrap_err().0, "stale");
        assert!(overview(&w, "laptop").await["distribution"].is_null(), "失败不改记录");
        // 成员设备不能分发。
        let member = ui(&w, "home", json!({"operation": "recovery_shares_create", "threshold": 2, "to": ["office", "nas"], "replaces": null, "confirmed": true})).await;
        assert_eq!(member.unwrap_err().0, "invalid_state");

        // 确认后分发：三台都放置，状态里有在线情况。
        let made = ui(&w, "laptop", create(2, Value::Null, true)).await.expect("create");
        assert_eq!((made["placed"].as_u64(), made["total"].as_u64(), made["threshold"].as_u64()), (Some(3), Some(3), Some(2)), "{made}");
        let v = overview(&w, "laptop").await;
        let d = &v["distribution"];
        assert_eq!((d["placed"].as_u64(), d["stale"].as_bool()), (Some(3), Some(false)), "{v}");
        assert!(d["holders"].as_array().unwrap().iter().all(|h| h["placed"] == true && h["online"] == true), "{v}");
        let set_id = d["setId"].as_str().unwrap().to_string();
        // 再按“未分发”的旧画面确认会被拒；带上当前编号才能重新分发。
        assert_eq!(ui(&w, "laptop", create(2, Value::Null, true)).await.unwrap_err().0, "stale");
        let again = ui(&w, "laptop", create(2, json!(set_id), true)).await.expect("re-create");
        assert_ne!(again["setId"], json!(set_id), "{again}");

        // 持片设备：本机持有一片，没有请求。
        let h = overview(&w, "home").await;
        assert_eq!((h["admin"].as_bool(), h["held"]["threshold"].as_u64(), h["held"]["stale"].as_bool()), (Some(false), Some(2), Some(false)), "{h}");
        assert!(h["requests"].as_array().unwrap().is_empty(), "{h}");

        // 管理设备失联，office 发起收集：home、nas 的页面看到 office 的请求。
        w.take_offline("laptop");
        let first = w.cli("office", &["recover", "--from-shares", "--skip-recovery-check", "--json"]).await;
        assert_eq!(first.code, 124, "{}", first.stderr);
        let h = overview(&w, "home").await;
        assert_eq!(h["pendingRequests"], 1, "{h}");
        let id = pending_id(&h, "office");

        let decide = |id: &str, requester: &str, release: bool, confirmed: bool| json!({
            "operation": "recovery_shares_decide", "id": id, "requester": requester, "release": release, "confirmed": confirmed,
        });
        // 没确认、请求设备与界面不符、编号不存在、编号不合法都被拒，请求仍待确认。
        assert_eq!(ui(&w, "home", decide(&id, "office", true, false)).await.unwrap_err().0, "invalid_input");
        assert_eq!(ui(&w, "home", decide(&id, "nas", true, true)).await.unwrap_err().0, "stale");
        assert_eq!(ui(&w, "home", decide("00000000", "office", true, true)).await.unwrap_err().0, "not_found");
        assert_eq!(ui(&w, "home", decide("../x", "office", true, true)).await.unwrap_err().0, "invalid_input");
        assert_eq!(pending_id(&overview(&w, "home").await, "office"), id);

        // nas 的主人拒绝，home 的主人放片。
        let nas_id = pending_id(&overview(&w, "nas").await, "office");
        let denied = ui(&w, "nas", decide(&nas_id, "office", false, true)).await.expect("deny");
        assert!(denied["requests"].as_array().unwrap().iter().any(|r| r["id"] == json!(nas_id) && r["state"] == "denied"), "{denied}");
        let released = ui(&w, "home", decide(&id, "office", true, true)).await.expect("release");
        assert!(released["requests"].as_array().unwrap().iter().any(|r| r["id"] == json!(id) && r["state"] == "released"), "{released}");
        // 同一请求不能再决定一次。
        assert_eq!(ui(&w, "home", decide(&id, "office", false, true)).await.unwrap_err().0, "invalid_state");

        // 审计里有界面上做的放片与拒绝（与命令行同一条审计）。
        let audit = w.cli_ok("home", &["audit"]).await;
        assert!(audit["events"].as_array().unwrap().iter()
            .any(|e| e["capability"] == "recovery.share.release" && e["outcome"] == "allow" && e["peer"] == "office"), "{audit}");
        let audit = w.cli_ok("nas", &["audit"]).await;
        assert!(audit["events"].as_array().unwrap().iter()
            .any(|e| e["capability"] == "recovery.share.release" && e["outcome"] == "deny" && e["peer"] == "office"), "{audit}");

        // 接管仍只在命令行完成：office 收齐（自己 + home）后成为管理设备，旧分片在页面上显示失效。
        let done = w.cli("office", &["recover", "--from-shares", "--skip-recovery-check", "--json"]).await;
        assert_eq!(done.code, 0, "{}", done.stderr);
        let h = overview(&w, "home").await;
        assert_eq!(h["held"]["stale"], true, "{h}");
        let o = overview(&w, "office").await;
        assert_eq!((o["admin"].as_bool(), o["distribution"].is_null()), (Some(true), true), "{o}");
    },
}
