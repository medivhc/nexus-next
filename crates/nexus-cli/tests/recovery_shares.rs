//! 恢复码门限分片的验收场景（R162）。功能点见 docs/feature-points/recovery-shares.md。

use nexus_testkit::{scenario, World};
use serde_json::Value;

fn json(text: &str) -> Value {
    serde_json::from_str(text).unwrap_or_else(|e| panic!("输出不是合法的 JSON（{e}）：{text:?}"))
}

fn role(ls: &Value, name: &str) -> String {
    ls["devices"].as_array().unwrap().iter().find(|d| d["name"] == name).unwrap_or_else(|| panic!("没有 {name}：{ls}"))["role"]
        .as_str()
        .unwrap()
        .to_string()
}

/// 建网：laptop 是管理设备，返回恢复码；members 依次加入。
async fn network(w: &World, members: &[&str]) -> String {
    let init = w.cli_ok("laptop", &["init", "--skip-recovery-check", "--name", "laptop"]).await;
    let code = init["recovery_code"].as_str().unwrap().to_string();
    for m in members {
        let join = w.cli_ok(m, &["join"]).await;
        w.cli_ok("laptop", &["device", "approve", join["code"].as_str().unwrap(), "--name", m]).await;
    }
    code
}

/// 在持片设备上找到 `requester` 发来的待确认请求编号。
async fn pending_request(w: &World, holder: &str, requester: &str) -> String {
    let list = w.cli_ok(holder, &["recovery", "shares", "requests"]).await;
    list["requests"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["requester"] == requester && r["state"] == "pending")
        .unwrap_or_else(|| panic!("{holder} 上没有 {requester} 的待确认请求：{list}"))["id"]
        .as_str()
        .unwrap()
        .to_string()
}

async fn recover_from_shares(w: &World, node: &str) -> nexus_testkit::Output {
    w.cli(node, &["recover", "--from-shares", "--skip-recovery-check", "--json"]).await
}

async fn as_agent(w: &World, node: &str, cred: &str, args: &[&str]) -> nexus_testkit::Output {
    let mut full = vec!["--agent", cred];
    full.extend_from_slice(args);
    w.cli(node, &full).await
}

fn recovery_events(audit: &Value) -> Vec<&Value> {
    audit["events"].as_array().unwrap().iter().filter(|e| e["capability"] == "recovery.share.release").collect()
}

scenario! {
    name: recovery_shares_distribute_and_report_placement,
    covers: "R162, R145",
    nodes: ["laptop", "home", "office", "nas"],
    real: yes,
    run: |w: World| async move {
        network(&w, &["home", "office", "nas"]).await;

        // 未分发时，管理设备的状态如实显示，并给出可选命令；成员没有这一项。
        let st = w.cli_ok("laptop", &["status"]).await;
        assert_eq!(st["recovery_shares"]["distributed"], false, "{st}");
        assert!(w.cli_ok("home", &["status"]).await.get("recovery_shares").is_none());

        // 参数非法：阈值 1、阈值大于设备数、包含自己、重复、不认识的设备、在成员上运行。
        for (node, args, code) in [
            ("laptop", vec!["--threshold", "1", "--to", "home,office,nas"], 107),
            ("laptop", vec!["--threshold", "4", "--to", "home,office,nas"], 107),
            ("laptop", vec!["--to", "laptop,home,office"], 107),
            ("laptop", vec!["--to", "home,home,office"], 107),
            ("laptop", vec!["--to", "home,ghost"], 103),
            ("home", vec!["--to", "office,nas,laptop"], 106),
        ] {
            let mut full = vec!["recovery", "shares", "create"];
            full.extend(args.iter().copied());
            full.push("--json");
            let out = w.cli(node, &full).await;
            assert_eq!(out.code, code, "{node} {full:?}: {}", out.stderr);
        }
        assert_eq!(w.cli_ok("laptop", &["status"]).await["recovery_shares"]["distributed"], false, "失败不改记录");
        assert!(w.cli_ok("home", &["status"]).await.get("recovery_share").is_none());

        // 2-of-3 分发：三台都确认放置。
        let made = w.cli_ok("laptop", &["recovery", "shares", "create", "--to", "home,office,nas"]).await;
        assert_eq!((made["placed"].as_u64(), made["total"].as_u64(), made["threshold"].as_u64()), (Some(3), Some(3), Some(2)), "{made}");
        assert_eq!(made["failed"], serde_json::json!([]), "{made}");

        let st = w.cli_ok("laptop", &["status"]).await;
        let rs = &st["recovery_shares"];
        assert_eq!((rs["placed"].as_u64(), rs["total"].as_u64(), rs["threshold"].as_u64(), rs["stale"].as_bool()), (Some(3), Some(3), Some(2), Some(false)), "{st}");
        let text = w.cli("laptop", &["status"]).await;
        assert!(text.stdout.contains("已确认放置 3/3 片（还原需要 2 片）"), "{}", text.stdout);

        let held = w.cli_ok("office", &["status"]).await;
        assert_eq!((held["recovery_share"]["index"].as_u64(), held["recovery_share"]["threshold"].as_u64()), (Some(2), Some(2)), "{held}");
        assert_eq!(held["recovery_share"]["stale"], false);
        // 分片本身不出现在任何输出里。
        for node in ["laptop", "home"] {
            let s = w.cli(node, &["recovery", "shares", "status", "--json"]).await;
            assert_eq!(s.code, 0, "{}", s.stderr);
            assert!(!s.stdout.contains("share\":\"") && !s.stdout.contains("sealed"), "{}", s.stdout);
        }

        // doctor：已就位为 ok。
        let doc = w.cli("laptop", &["doctor", "--json"]).await;
        let doc = json(&doc.stdout);
        let check = doc["checks"].as_array().unwrap().iter().find(|c| c["name"] == "recovery_shares").unwrap_or_else(|| panic!("{doc}"));
        assert_eq!(check["status"], "ok", "{check}");

        // nas 离线时重新分发：只放置 2 片，nas 显示未放置。
        w.take_offline("nas");
        let made = w.cli_ok("laptop", &["recovery", "shares", "create", "--threshold", "2", "--to", "home,office,nas"]).await;
        assert_eq!(made["placed"], 2, "{made}");
        assert_eq!(made["failed"].as_array().unwrap().len(), 1, "{made}");
        assert_eq!(made["failed"][0]["device"], "nas", "{made}");
        let st = w.cli_ok("laptop", &["status"]).await;
        let nas = st["recovery_shares"]["holders"].as_array().unwrap().iter().find(|h| h["name"] == "nas").unwrap().clone();
        assert_eq!(nas["placed"], false, "{st}");
        let text = w.cli("laptop", &["status"]).await;
        assert!(text.stdout.contains("已确认放置 2/3 片") && text.stdout.contains("未放置：nas"), "{}", text.stdout);
    },
}

scenario! {
    name: recovery_shares_two_of_three_take_over_and_rotate,
    covers: "R162, R64, R75, R144",
    nodes: ["laptop", "home", "office", "nas", "phone"],
    real: yes,
    run: |w: World| async move {
        let old_code = network(&w, &["home", "office", "nas"]).await;
        w.cli_ok("laptop", &["recovery", "shares", "create", "--to", "home,office,nas"]).await;
        w.take_offline("laptop");

        // 非交互必须显式跳过抄写校验，否则在发任何请求之前就拒绝。
        let refused = w.cli("office", &["recover", "--from-shares", "--json"]).await;
        assert_eq!(refused.code, 102, "{}", refused.stderr);
        assert!(w.cli_ok("home", &["recovery", "shares", "requests"]).await["requests"].as_array().unwrap().is_empty());

        // 第一次：office 自己的一片计入，还在等 home、nas 的主人确认。
        let first = recover_from_shares(&w, "office").await;
        assert_eq!(first.code, 124, "{}", first.stderr);
        let e = json(&first.stderr);
        assert_eq!(e["error"], "recovery_shares_pending", "{e}");
        assert_eq!(e["threshold"], 2, "{e}");
        assert_eq!(e["collected"], serde_json::json!(["office"]), "{e}");
        let mut waiting: Vec<&str> = e["waiting"].as_array().unwrap().iter().map(|v| v.as_str().unwrap()).collect();
        waiting.sort();
        assert_eq!(waiting, vec!["home", "nas"], "{e}");
        assert_eq!(role(&w.cli_ok("office", &["ls"]).await, "laptop"), "admin", "没收齐之前本机不变");

        // home 的状态提示有请求待确认；主人确认放片。
        let hs = w.cli("home", &["status"]).await;
        assert!(hs.stdout.contains("nexus recovery shares requests"), "{}", hs.stdout);
        let id = pending_request(&w, "home", "office").await;
        let after = w.cli_ok("home", &["recovery", "shares", "release", &id]).await;
        assert!(after["requests"].as_array().unwrap().iter().any(|r| r["id"] == id && r["state"] == "released"), "{after}");
        // 同一请求不能再决定一次。
        assert_eq!(w.cli("home", &["recovery", "shares", "deny", &id, "--json"]).await.code, 106);

        let done = recover_from_shares(&w, "office").await;
        assert_eq!(done.code, 0, "{}", done.stderr);
        let r = json(&done.stdout);
        assert_eq!(r["recovered_from_shares"], true, "{r}");
        let new_code = r["recovery_code"].as_str().unwrap().to_string();
        assert_ne!(new_code, old_code);
        assert!(r["reshare"].as_str().unwrap().contains("nexus recovery shares create --threshold 2 --to home,nas"), "{r}");

        // office 成为管理设备，能批准新设备。
        let ls = w.cli_ok("office", &["ls"]).await;
        assert_eq!(role(&ls, "office"), "admin");
        assert_eq!(role(&ls, "laptop"), "member");
        assert_eq!(role(&w.cli_ok("home", &["ls"]).await, "office"), "admin");
        let join = w.cli_ok("phone", &["join"]).await;
        w.cli_ok("office", &["device", "approve", join["code"].as_str().unwrap(), "--name", "phone"]).await;

        // home 的审计里有请求（ask）与放片（allow）。
        let audit = w.cli_ok("home", &["audit"]).await;
        let ev = recovery_events(&audit);
        assert!(ev.iter().any(|e| e["outcome"] == "ask" && e["peer"] == "office"), "{audit}");
        assert!(ev.iter().any(|e| e["outcome"] == "allow" && e["peer"] == "office"), "{audit}");

        // 接管同时轮换了根：旧恢复码被拒，旧分片失效（home、nas 都显示失效）。
        let bad = w.cli("home", &["recover", &old_code, "--json"]).await;
        assert_eq!(bad.code, 107, "{}", bad.stderr);
        assert_eq!(w.cli_ok("home", &["status"]).await["recovery_share"]["stale"], true);
        // 新管理设备的状态提示还没有分发；按提示重新分发后就位。
        assert_eq!(w.cli_ok("office", &["status"]).await["recovery_shares"]["distributed"], false);
        let made = w.cli_ok("office", &["recovery", "shares", "create", "--threshold", "2", "--to", "home,nas"]).await;
        assert_eq!(made["placed"], 2, "{made}");
        assert_eq!(w.cli_ok("home", &["status"]).await["recovery_share"]["stale"], false);
    },
}

scenario! {
    name: recovery_shares_one_share_is_not_enough,
    covers: "R162",
    nodes: ["laptop", "home", "office", "nas", "phone"],
    real: yes,
    run: |w: World| async move {
        network(&w, &["home", "office", "nas", "phone"]).await;
        w.cli_ok("laptop", &["recovery", "shares", "create", "--to", "home,office,nas"]).await;
        w.take_offline("laptop");
        let version = w.cli_ok("phone", &["status"]).await["roster_version"].clone();

        // phone 自己不持片：三台都要等主人确认。
        let first = recover_from_shares(&w, "phone").await;
        assert_eq!(first.code, 124, "{}", first.stderr);
        assert_eq!(json(&first.stderr)["collected"], serde_json::json!([]));

        // FP-R162-04：office 的主人拒绝；phone 看到 office 在拒绝列表里，仍在等。
        let id = pending_request(&w, "office", "phone").await;
        w.cli_ok("office", &["recovery", "shares", "deny", &id]).await;
        let again = recover_from_shares(&w, "phone").await;
        assert_eq!(again.code, 124, "{}", again.stderr);
        assert_eq!(json(&again.stderr)["denied"], serde_json::json!(["office"]), "{}", again.stderr);
        let audit = w.cli_ok("office", &["audit"]).await;
        assert!(recovery_events(&audit).iter().any(|e| e["outcome"] == "deny" && e["peer"] == "phone"), "{audit}");

        // home 放片、nas 也拒绝：只有 1 片，凑不齐 2 片，105，本机不变。
        let id = pending_request(&w, "home", "phone").await;
        w.cli_ok("home", &["recovery", "shares", "release", &id]).await;
        let id = pending_request(&w, "nas", "phone").await;
        w.cli_ok("nas", &["recovery", "shares", "deny", &id]).await;
        let out = recover_from_shares(&w, "phone").await;
        assert_eq!(out.code, 105, "{}", out.stderr);
        assert!(json(&out.stderr)["message"].as_str().unwrap().contains("拒绝放片"), "{}", out.stderr);
        let st = w.cli_ok("phone", &["status"]).await;
        assert_eq!(st["roster_version"], version, "名册不变");
        assert_eq!(role(&w.cli_ok("phone", &["ls"]).await, "laptop"), "admin");
        assert_ne!(w.cli("phone", &["agent", "ls", "--json"]).await.code, 0, "失败后本机不是管理设备");
    },
}

scenario! {
    name: recovery_shares_only_one_share_online_keeps_waiting,
    covers: "R162",
    nodes: ["laptop", "home", "office", "nas", "phone"],
    real: yes,
    run: |w: World| async move {
        network(&w, &["home", "office", "nas", "phone"]).await;
        w.cli_ok("laptop", &["recovery", "shares", "create", "--to", "home,office,nas"]).await;
        w.take_offline("laptop");
        w.take_offline("office");
        w.take_offline("nas");
        recover_from_shares(&w, "phone").await;
        let id = pending_request(&w, "home", "phone").await;
        w.cli_ok("home", &["recovery", "shares", "release", &id]).await;
        let out = recover_from_shares(&w, "phone").await;
        assert_eq!(out.code, 124, "{}", out.stderr);
        let e = json(&out.stderr);
        assert_eq!(e["collected"], serde_json::json!(["home"]), "{e}");
        let mut off: Vec<&str> = e["unreachable"].as_array().unwrap().iter().map(|v| v.as_str().unwrap()).collect();
        off.sort();
        assert_eq!(off, vec!["nas", "office"], "{e}");
        assert_eq!(role(&w.cli_ok("phone", &["ls"]).await, "phone"), "member", "1 片不能接管");
    },
}

scenario! {
    name: recovery_shares_refuse_agent_credentials,
    covers: "R162, R12",
    nodes: ["laptop", "home", "office"],
    real: yes,
    run: |w: World| async move {
        network(&w, &["home", "office"]).await;
        let cred = w
            .cli_ok("laptop", &["agent", "issue", "--label", "bot", "--ttl", "1h", "--grant", "term.exec@**", "--grant", "node.info@**"])
            .await["credential"]
            .as_str()
            .unwrap()
            .to_string();
        let out = as_agent(&w, "laptop", &cred, &["recovery", "shares", "create", "--to", "home,office", "--json"]).await;
        assert_eq!(out.code, 105, "{}", out.stderr);
        assert_eq!(w.cli_ok("laptop", &["status"]).await["recovery_shares"]["distributed"], false);

        w.cli_ok("laptop", &["recovery", "shares", "create", "--to", "home,office"]).await;
        // 让 home 有一条待确认的请求，agent 不能列出、放出或拒绝。
        w.take_offline("laptop");
        assert_eq!(recover_from_shares(&w, "office").await.code, 124);
        let id = pending_request(&w, "home", "office").await;
        for args in [
            &["recovery", "shares", "status", "--json"][..],
            &["recovery", "shares", "requests", "--json"][..],
        ] {
            let out = as_agent(&w, "home", &cred, args).await;
            assert_eq!(out.code, 105, "{args:?}: {}", out.stderr);
        }
        let mut full = vec!["--agent", cred.as_str(), "recovery", "shares", "release", id.as_str(), "--json"];
        assert_eq!(w.cli("home", &full).await.code, 105);
        full[4] = "deny";
        assert_eq!(w.cli("home", &full).await.code, 105);
        let out = as_agent(&w, "office", &cred, &["recover", "--from-shares", "--skip-recovery-check", "--json"]).await;
        assert_eq!(out.code, 105, "{}", out.stderr);
        // agent 看 status 时不显示分片。
        let st = as_agent(&w, "home", &cred, &["status", "--json"]).await;
        if st.code == 0 {
            let v = json(&st.stdout);
            assert!(v.get("recovery_share").is_none() && v.get("recovery_shares").is_none(), "{v}");
        }
        // 请求仍待主人确认，没有被 agent 改动。
        assert_eq!(pending_request(&w, "home", "office").await, id);
    },
}

scenario! {
    name: recovery_shares_are_invalidated_by_rotate_root,
    covers: "R162, R75",
    nodes: ["laptop", "home", "office", "nas"],
    real: yes,
    run: |w: World| async move {
        network(&w, &["home", "office", "nas"]).await;
        w.cli_ok("laptop", &["recovery", "shares", "create", "--to", "home,office,nas"]).await;

        let rot = w.cli_ok("laptop", &["rotate-root", "--skip-recovery-check"]).await;
        assert_eq!(rot["recovery_shares"]["stale"], true, "{rot}");
        assert!(rot["recovery_shares"]["next_step"].as_str().unwrap().contains("nexus recovery shares create --threshold 2 --to home,office,nas"), "{rot}");

        let st = w.cli_ok("laptop", &["status"]).await;
        assert_eq!(st["recovery_shares"]["stale"], true, "{st}");
        assert!(st["recovery_shares"]["next_step"].as_str().unwrap().contains("nexus recovery shares create"), "{st}");
        let text = w.cli("laptop", &["status"]).await;
        assert!(text.stdout.contains("根已轮换，已全部失效"), "{}", text.stdout);
        assert_eq!(w.cli_ok("home", &["status"]).await["recovery_share"]["stale"], true);

        // 旧分片不能再用来接管：持片设备回答已失效，107。
        w.take_offline("laptop");
        let out = recover_from_shares(&w, "office").await;
        assert_eq!(out.code, 107, "{}", out.stderr);
        assert!(json(&out.stderr)["message"].as_str().unwrap().contains("失效"), "{}", out.stderr);
        assert!(w.cli_ok("home", &["recovery", "shares", "requests"]).await["requests"].as_array().unwrap().is_empty(), "失效的分片不产生放片请求");
        assert_eq!(role(&w.cli_ok("office", &["ls"]).await, "laptop"), "admin");
    },
}

scenario! {
    name: recovery_shares_never_store_the_recovery_code,
    covers: "R162",
    nodes: ["laptop", "home", "office"],
    real: yes,
    run: |w: World| async move {
        let code = network(&w, &["home", "office"]).await;
        w.cli_ok("laptop", &["recovery", "shares", "create", "--to", "home,office"]).await;
        assert_eq!(w.cli_ok("home", &["status"]).await["recovery_share"]["index"], 1);
        if w.is_sim() {
            return;
        }
        // FP-R162-07：持片设备的数据目录里找不到恢复码文本或 32 字节根种子。
        let hex = code.to_lowercase();
        let seed: Vec<u8> = (0..32).map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap()).collect();
        for node in ["home", "office"] {
            let mut stack = vec![w.data_dir(node)];
            let mut files = 0;
            while let Some(dir) = stack.pop() {
                for entry in std::fs::read_dir(&dir).unwrap().flatten() {
                    let path = entry.path();
                    if path.is_dir() {
                        stack.push(path);
                    } else if let Ok(bytes) = std::fs::read(&path) {
                        files += 1;
                        let lower = String::from_utf8_lossy(&bytes).to_lowercase();
                        assert!(!lower.contains(&hex), "{path:?} 含恢复码");
                        assert!(!bytes.windows(32).any(|win| win == seed.as_slice()), "{path:?} 含根种子");
                    }
                }
            }
            assert!(files > 0, "{node} 的数据目录是空的");
        }
    },
}

scenario! {
    name: recovery_shares_interactive_takeover_confirms_new_code,
    covers: "R162, R144",
    nodes: ["laptop", "home", "office"],
    real: (pending "testkit 的命令行子进程没有伪终端；非交互路径由上面的 real 场景覆盖"),
    run: |w: World| async move {
        network(&w, &["home", "office"]).await;
        w.cli_ok("laptop", &["recovery", "shares", "create", "--to", "home,office"]).await;
        w.take_offline("laptop");
        assert_eq!(recover_from_shares(&w, "office").await.code, 124);
        let id = pending_request(&w, "home", "office").await;
        w.cli_ok("home", &["recovery", "shares", "release", &id]).await;
        // 终端里运行：收齐后显示新恢复码，回车后要求回填。
        let asked = std::cell::Cell::new(0);
        let out = w.cli_interactive("office", &["recover", "--from-shares"], |shown: &str| {
            asked.set(asked.get() + 1);
            if asked.get() == 1 {
                Some(String::new())
            } else {
                shown.split(|c: char| !c.is_ascii_hexdigit()).find(|s| s.len() == 64).map(str::to_string)
            }
        }).await;
        assert_eq!(out.code, 0, "stdout: {}\nstderr: {}", out.stdout, out.stderr);
        assert!(out.stdout.contains("已用恢复分片接管") && out.stdout.contains("已确认"), "{}", out.stdout);
        assert_eq!(w.cli_ok("office", &["status"]).await["recovery"]["state"], "confirmed");
        assert_eq!(role(&w.cli_ok("office", &["ls"]).await, "office"), "admin");
    },
}

scenario! {
    name: recovery_shares_takeover_keeps_connectivity_config,
    covers: "R162, R75, R126, R132",
    nodes: ["laptop", "home", "office", "nas"],
    real: (pending "真实后端的 relay add 要探测真实中继"),
    run: |w: World| async move {
        network(&w, &["home", "office", "nas"]).await;

        // 非默认连接配置：中继候选 + 显式 disabled 且带 deny 名单的转接策略。
        w.cli_ok("laptop", &["relay", "add", "https://relay-keep.example.net", "--id", "keep-relay"]).await;
        w.cli_ok("laptop", &["transit", "policy", "--servers", "disabled"]).await;
        w.cli_ok("laptop", &["transit", "policy", "--deny", "home"]).await;
        let before = w.cli_ok("home", &["doctor", "--node", "home"]).await["Doctor"]["config_revision"].as_u64().expect("接管前应有连接配置修订号");
        assert_eq!(w.cli_ok("home", &["transit", "status"]).await["Transit"]["admin_authorized"], false);

        w.cli_ok("laptop", &["recovery", "shares", "create", "--to", "home,office,nas"]).await;
        w.take_offline("laptop");

        // office 分片接管并在同一步轮换根。
        let first = recover_from_shares(&w, "office").await;
        assert_eq!(first.code, 124, "{}", first.stderr);
        let id = pending_request(&w, "home", "office").await;
        w.cli_ok("home", &["recovery", "shares", "release", &id]).await;
        let done = recover_from_shares(&w, "office").await;
        assert_eq!(done.code, 0, "{}", done.stderr);
        assert_eq!(role(&w.cli_ok("office", &["ls"]).await, "office"), "admin");

        // 接管轮换后，连接配置内容保留并以新根重签：修订号递增、候选在、显式策略不翻转。
        for node in ["office", "home"] {
            let d = w.cli_ok(node, &["doctor", "--node", node]).await;
            assert_eq!(d["Doctor"]["config_revision"].as_u64(), Some(before + 1), "{node} 接管后配置修订号应递增：{d}");
            let relays = w.cli_ok(node, &["relay", "ls"]).await;
            assert!(
                relays["Relays"].as_array().unwrap().iter().any(|r| r["id"] == "keep-relay" && r["source"] == "config"),
                "{node} 接管后中继候选应保留：{relays}"
            );
        }
        assert_eq!(w.cli_ok("home", &["transit", "status"]).await["Transit"]["admin_authorized"], false);
    },
}
