//! 连通性韧性的验收场景（R126–R135）。功能点见 docs/feature-points/relay-mesh.md，设计见 docs/design-relay-mesh.md。
//!
//! 传输层的真实行为（中继探测、故障切换、成员中继准入、Peer Transit 端到端）在
//! crates/nexus-fabric-iroh/tests/connectivity.rs 里用真实 iroh 验证；这里验证签名配置、权限和流程。

use nexus_testkit::{scenario, World};
use serde_json::Value;
use std::time::Duration;

fn json(text: &str) -> Value {
    serde_json::from_str(text).unwrap_or_else(|e| panic!("输出不是合法的 JSON（{e}）：{text:?}"))
}

fn error_kind(stderr: &str) -> String {
    json(stderr.lines().last().unwrap_or_default())["error"].as_str().unwrap_or_default().to_string()
}

async fn issue_agent(w: &World, admin: &str) -> String {
    let v = w.cli_ok(admin, &["agent", "issue", "--label", "bot", "--grant", "term.exec@home", "--ttl", "1h"]).await;
    v["credential"].as_str().expect("应当输出凭据").to_string()
}

scenario! {
    name: relay_pool_is_managed_by_the_admin_and_synced_to_members,
    covers: "R126, R127, R128",
    nodes: ["laptop", "home"],
    real: (pending "真实后端的 relay add 要探测真实中继"),
    run: |w: World| async move {
        w.network("laptop", &["home"]).await;

        // 管理设备：探测通过才入池，签发新版本并下发。
        let v = w.cli_ok("laptop", &["relay", "add", "https://relay-a.example.net", "--id", "a", "--region", "sh"]).await;
        assert_eq!(v["Changed"]["revision"], 1, "{v}");
        assert_eq!(v["Changed"]["pushed"], 1, "{v}");
        assert_eq!(v["Changed"]["probe"]["ok"], true, "{v}");
        w.cli_ok("laptop", &["relay", "add", "https://relay-b.example.net", "--id", "b", "--priority", "50"]).await;

        // 成员收到的是根签名的同一份配置。
        let list = w.cli_ok("home", &["relay", "ls"]).await;
        let relays = list["Relays"].as_array().expect("Relays 应当是数组");
        let ids: Vec<&str> = relays.iter().filter(|r| r["source"] == "config").filter_map(|r| r["id"].as_str()).collect();
        assert_eq!(ids, ["b", "a"], "按优先级排列：{list}");

        // 探测失败的中继不会入池，也不会增加配置修订号或下发给成员。
        for node in ["laptop", "home"] {
            let d = w.cli_ok(node, &["doctor", "--node", node]).await;
            assert_eq!(d["Doctor"]["config_revision"], 2, "{d}");
        }
        nexus_fabric_sim::sim_discovery_set_offline("https://relay-down.example.net", true);
        let out = w.cli("laptop", &["relay", "add", "https://relay-down.example.net", "--id", "down", "--json"]).await;
        assert_ne!(out.code, 0, "{}", out.stdout);
        for node in ["laptop", "home"] {
            let list = w.cli_ok(node, &["relay", "ls"]).await;
            assert!(!list.to_string().contains("relay-down"), "{list}");
            let d = w.cli_ok(node, &["doctor", "--node", node]).await;
            assert_eq!(d["Doctor"]["config_revision"], 2, "{d}");
        }

        // 只有管理设备能改连接配置。
        let out = w.cli("home", &["relay", "rm", "a", "--json"]).await;
        assert_eq!(out.code, 106, "{}", out.stderr);

        let v = w.cli_ok("laptop", &["relay", "rm", "a"]).await;
        assert_eq!(v["Changed"]["revision"], 3, "{v}");
        let list = w.cli_ok("home", &["relay", "ls"]).await;
        assert!(!list.to_string().contains("relay-a"), "{list}");

        // http 中继要明确 --insecure。
        let out = w.cli("laptop", &["relay", "add", "http://10.0.0.9:3340", "--id", "plain", "--json"]).await;
        assert_eq!(out.code, 107, "{}", out.stderr);
        w.cli_ok("laptop", &["relay", "add", "http://10.0.0.9:3340", "--id", "plain", "--insecure"]).await;

        // LAN 候选必须给出网段。
        let v = w.cli_ok("laptop", &["relay", "add", "http://192.168.7.2:3340", "--id", "lan", "--insecure", "--lan", "192.168.7.0/24"]).await;
        assert_eq!(v["Changed"]["revision"], 5, "{v}");
        let list = w.cli_ok("home", &["relay", "ls"]).await;
        let lan = list["Relays"].as_array().unwrap().iter().find(|r| r["id"] == "lan").cloned().expect("lan 候选");
        assert_eq!(lan["scope"], "Lan", "{lan}");
        assert_eq!(lan["dialable"], false, "不在该网段的设备不应拨 LAN 候选：{lan}");
    },
}

scenario! {
    name: member_recovers_relay_config_when_the_admin_is_offline,
    covers: "R126",
    nodes: ["laptop", "home", "cold"],
    real: (pending "真实后端需要可达的中继与独立设备断网夹具"),
    run: |w: World| async move {
        w.network("laptop", &["home", "cold"]).await;
        w.cli_ok("laptop", &["relay", "add", "https://relay-initial.example.net", "--id", "initial"]).await;
        // 此成员已经应用旧配置；不能把初次同步误当成错过更新后的恢复。
        let d = w.cli_ok("cold", &["doctor", "--node", "cold"]).await;
        assert_eq!(d["Doctor"]["config_revision"], 1, "{d}");
        w.run_for(Duration::from_secs(12)).await;

        w.take_offline("cold");
        let changed = w.cli_ok("laptop", &["relay", "add", "https://relay-new.example.net", "--id", "new"]).await;
        assert_eq!(changed["Changed"]["revision"], 2, "{changed}");
        assert_eq!(changed["Changed"]["pushed"], 1, "{changed}");
        let d = w.cli_ok("home", &["doctor", "--node", "home"]).await;
        assert_eq!(d["Doctor"]["config_revision"], 2, "{d}");
        let d = w.cli_ok("cold", &["doctor", "--node", "cold"]).await;
        assert_eq!(d["Doctor"]["config_revision"], 1, "{d}");

        // bring_online repairs all of cold's links; re-partition the admin
        // synchronously before the simulation can deliver a packet from it.
        w.bring_online("cold");
        w.take_offline("laptop");
        let mut recovered = false;
        for _ in 0..30 {
            let d = w.cli_ok("cold", &["doctor", "--node", "cold"]).await;
            if d["Doctor"]["config_revision"] == 2 {
                recovered = true;
                break;
            }
            w.run_for(Duration::from_secs(1)).await;
        }
        assert!(recovered, "管理员离线时，应从在线成员补拉到修订 2");
        let list = w.cli_ok("cold", &["relay", "ls"]).await;
        assert!(list["Relays"].as_array().unwrap().iter().any(|r| r["id"] == "new"), "{list}");
    },
}

scenario! {
    name: rendezvous_pool_is_managed_by_the_admin,
    covers: "R130",
    nodes: ["laptop", "home"],
    real: (pending "真实后端的 rendezvous add 要探测真实碰头服务"),
    run: |w: World| async move {
        w.network("laptop", &["home"]).await;
        let v = w.cli_ok("laptop", &["rendezvous", "add", "https://pkarr-a.example.net", "--id", "a"]).await;
        assert_eq!(v["Changed"]["probe"]["ok"], true, "{v}");
        w.cli_ok("laptop", &["rendezvous", "add", "https://pkarr-b.example.net", "--id", "b"]).await;
        let list = w.cli_ok("home", &["rendezvous", "ls"]).await;
        let ids: Vec<&str> = list["Rendezvous"].as_array().unwrap().iter().filter(|r| r["source"] == "config").filter_map(|r| r["id"].as_str()).collect();
        assert_eq!(ids.len(), 2, "{list}");

        nexus_fabric_sim::sim_discovery_set_offline("https://pkarr-c.example.net", true);
        let out = w.cli("laptop", &["rendezvous", "probe", "https://pkarr-c.example.net", "--json"]).await;
        assert_eq!(out.code, 108, "{}", out.stdout);
        assert_eq!(json(&out.stdout)["Probe"]["ok"], false, "{}", out.stdout);

        w.cli_ok("laptop", &["rendezvous", "rm", "b"]).await;
        let list = w.cli_ok("home", &["rendezvous", "ls"]).await;
        assert!(!list.to_string().contains("pkarr-b"), "{list}");
    },
}

scenario! {
    name: transit_service_is_on_by_default_and_admin_or_device_can_turn_it_off,
    covers: "R132, R188",
    nodes: ["laptop", "home", "nas"],
    real: yes,
    run: |w: World| async move {
        w.network("laptop", &["home", "nas"]).await;

        // R188 默认：daemon 本机打开转接服务，管理策略默认任何成员设备都可承担。
        let st = w.cli_ok("home", &["transit", "status"]).await;
        assert_eq!(st["Transit"]["local_enabled"], true, "{st}");
        assert_eq!(st["Transit"]["admin_authorized"], true, "{st}");
        assert_eq!(st["Transit"]["requests_allowed"], true, "{st}");

        // 管理员显式关掉：本机打开也不能承担。
        w.cli_ok("laptop", &["transit", "policy", "--servers", "disabled"]).await;
        let st = w.cli_ok("home", &["transit", "enable", "--max-connections", "4", "--max-bandwidth", "10MB/s"]).await;
        assert_eq!(st["Transit"]["local_enabled"], true, "{st}");
        assert_eq!(st["Transit"]["limits"]["max_connections"], 4, "{st}");
        assert_eq!(st["Transit"]["limits"]["max_bandwidth"], 10_000_000, "{st}");
        assert_eq!(st["Transit"]["admin_authorized"], false, "{st}");
        let out = w.cli("nas", &["transit", "connect", "laptop", "--via", "home", "--json"]).await;
        assert_ne!(out.code, 0, "{}", out.stdout);

        // 管理设备授权 home；成员不能改策略。
        let out = w.cli("nas", &["transit", "policy", "--servers", "any", "--json"]).await;
        assert_eq!(out.code, 106, "{}", out.stderr);
        w.cli_ok("laptop", &["transit", "policy", "--servers", "home"]).await;
        let st = w.cli_ok("home", &["transit", "status"]).await;
        assert_eq!(st["Transit"]["admin_authorized"], true, "{st}");

        // 管理员撤销 home 的转接服务权限。
        w.cli_ok("laptop", &["transit", "policy", "--deny", "home"]).await;
        let st = w.cli_ok("home", &["transit", "status"]).await;
        assert_eq!(st["Transit"]["admin_authorized"], false, "{st}");
        w.cli_ok("laptop", &["transit", "policy", "--undeny", "home"]).await;

        // 本机随时可以关闭。
        let st = w.cli_ok("home", &["transit", "disable"]).await;
        assert_eq!(st["Transit"]["local_enabled"], false, "{st}");

        // agent 凭据不能使用任何连通性命令。
        let cred = issue_agent(&w, "laptop").await;
        for args in [&["transit", "connect", "nas", "--json"][..], &["transit", "enable", "--json"], &["relay", "ls", "--json"], &["doctor", "--node", "home", "--json"]] {
            let mut full = vec!["--agent", cred.as_str()];
            full.extend_from_slice(args);
            let out = w.cli("laptop", &full).await;
            assert_eq!(out.code, 105, "{args:?}: {}", out.stderr);
            assert_eq!(error_kind(&out.stderr), "denied", "{args:?}");
        }
    },
}

scenario! {
    name: reachability_matrix_and_remote_diagnostics_need_admin,
    covers: "R133, R134",
    nodes: ["laptop", "home", "nas"],
    real: yes,
    run: |w: World| async move {
        w.network("laptop", &["home", "nas"]).await;
        // 产生一些真实的活跃连接。
        w.cli_ok("home", &["ls"]).await;
        w.cli_ok("nas", &["ls"]).await;

        // 完整可达性矩阵只对管理设备开放。
        let out = w.cli("home", &["transit", "reachability", "--json"]).await;
        assert_eq!(out.code, 105, "{}", out.stderr);
        let v = w.cli_ok("laptop", &["transit", "reachability"]).await;
        let rows = v["Reachability"].as_array().expect("Reachability 应当是数组");
        assert!(rows.iter().all(|r| r["path"].is_string() && r["expires_at"].as_u64() > r["observed_at"].as_u64()), "{v}");
        assert!(rows.iter().any(|r| r["publisher"] == "laptop"), "管理设备自己的通告也在矩阵里：{v}");

        // 远端连通性诊断需要管理诊断权限。
        let out = w.cli("home", &["doctor", "--node", "nas", "--json"]).await;
        assert_eq!(out.code, 105, "{}", out.stderr);
        let d = w.cli_ok("laptop", &["doctor", "--node", "home"]).await;
        assert_eq!(d["Doctor"]["node"], "home", "{d}");
        let peers = d["Doctor"]["peers"].as_array().expect("peers");
        for p in peers {
            let verdict = p["verdict"].as_str().unwrap_or_default();
            assert!(
                ["ok", "local_network", "rendezvous_unreachable", "relay_unreachable", "direct_failed", "transit_unauthorized", "peer_unresponsive", "unknown"].contains(&verdict),
                "{p}"
            );
            assert!(!p["evidence"].as_str().unwrap_or_default().is_empty(), "每个判断都要有证据：{p}");
        }

        // 本机诊断和事件。
        let d = w.cli_ok("home", &["doctor", "--node", "home"]).await;
        assert_eq!(d["Doctor"]["node"], "home", "{d}");
        let e = w.cli_ok("home", &["doctor", "--events", "20"]).await;
        assert!(e["Events"].is_array(), "{e}");
    },
}

scenario! {
    name: new_device_joins_through_a_lan_gateway_with_admin_approval,
    covers: "R135",
    nodes: ["laptop", "gw", "kiosk"],
    real: yes,
    run: |w: World| async move {
        w.network("laptop", &["gw"]).await;

        // 网关没打开时拒绝。
        let ticket = w.cli_ok("gw", &["gateway"]).await;
        assert_eq!(ticket["GatewayTicket"]["enabled"], false, "{ticket}");
        let ticket = ticket["GatewayTicket"]["ticket"].as_str().unwrap().to_string();
        assert!(ticket.starts_with("nxgw1-"), "{ticket}");
        let out = w.cli("kiosk", &["join", "--via", &ticket, "--json"]).await;
        assert_eq!(out.code, 105, "{}", out.stderr);

        let on = w.cli_ok("gw", &["gateway", "on"]).await;
        assert_eq!(on["GatewayTicket"]["enabled"], true, "{on}");

        // 新设备连不上管理设备，只连得上网关。管理设备知道它在网关那里等着，邀请经网关转交。
        let isolated = async {
            let code = w.cli_ok("kiosk", &["join", "--via", &ticket]).await;
            assert_eq!(code["via_gateway"], true, "{code}");
            let short = code["short_code"].as_str().map(str::to_string);
            let long = code["code"].as_str().unwrap().to_string();
            // 短码由网关代发到碰头服务；管理员照常批准。
            let approve_with = short.unwrap_or(long);
            let m = w.cli_ok("laptop", &["device", "approve", &approve_with, "--name", "kiosk"]).await;
            assert_eq!(m["name"], "kiosk", "{m}");
            // 新设备拿到了名册。
            let st = w.cli_ok("kiosk", &["status"]).await;
            assert!(st.to_string().contains("roster_version"), "{st}");
        };
        // 仿真里真的隔开；真实后端的断网是暂停进程，只验证邀请经网关转交的流程。
        if w.is_sim() {
            tokio::join!(w.cut("laptop", "kiosk", Duration::from_secs(40)), isolated);
        } else {
            isolated.await;
        }

        // 邀请确实经网关转交，网关留下了结构化事件。
        let e = w.cli_ok("gw", &["doctor", "--events", "50"]).await;
        let kinds: Vec<&str> = e["Events"].as_array().unwrap().iter().filter_map(|x| x["kind"].as_str()).collect();
        assert!(kinds.contains(&"gateway.join.accepted") && kinds.contains(&"gateway.join.forwarded"), "{e}");

        // 已经入网的设备不能再经网关入网。
        let out = w.cli("kiosk", &["join", "--via", &ticket, "--json"]).await;
        assert_eq!(out.code, 106, "{}", out.stderr);
    },
}

/// 在 `dir` 下找名为 `file` 的文件（存储目录的层级不固定）。
fn find_file(dir: &std::path::Path, file: &str) -> Option<std::path::PathBuf> {
    for entry in std::fs::read_dir(dir).ok()?.flatten() {
        let path = entry.path();
        if path.is_dir() {
            if let Some(p) = find_file(&path, file) {
                return Some(p);
            }
        } else if path.file_name().is_some_and(|n| n == file) {
            return Some(path);
        }
    }
    None
}

scenario! {
    name: admin_upgrades_an_old_networks_transit_policy_once,
    covers: "R188",
    nodes: ["laptop", "home"],
    sim: (pending "deleting a stored marker and restarting the daemon needs the real backend"),
    real: yes,
    run: |w: World| async move {
        w.network("laptop", &["home"]).await;
        // 造一个 R188 之前的网络：连接配置里的策略是「没有设备被授权承担」。
        w.cli_ok("laptop", &["transit", "policy", "--servers", "disabled"]).await;
        let st = w.cli_ok("home", &["transit", "status"]).await;
        assert_eq!(st["Transit"]["admin_authorized"], false, "{st}");
        // 显式设置会记下「已检查」；删掉它、重启管理设备，模拟旧版本留下的网络升级到新版本。
        let marker = find_file(&w.data_dir("laptop"), "transit-default-any-v1.bin").expect("显式设置策略后应当记下已检查");
        // 正在运行的进程已在内存里记下，不会再写回。
        std::fs::remove_file(&marker).unwrap();
        w.restart("laptop", &["--local-only"]).await;
        // 管理设备把旧默认策略升级成任何成员设备可承担，并推送给全网。
        let mut ok = false;
        for _ in 0..50 {
            let st = w.cli_ok("home", &["transit", "status"]).await;
            if st["Transit"]["admin_authorized"] == true {
                ok = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        assert!(ok, "home 应当收到升级后的策略");
        // 只升级一次：管理员再次显式关掉后保持关闭，重启也不再改。
        w.cli_ok("laptop", &["transit", "policy", "--servers", "disabled"]).await;
        w.restart("laptop", &["--local-only"]).await;
        tokio::time::sleep(Duration::from_secs(3)).await;
        let st = w.cli_ok("home", &["transit", "status"]).await;
        assert_eq!(st["Transit"]["admin_authorized"], false, "{st}");
    },
}

scenario! {
    name: lan_relay_candidates_are_listed_but_not_dialed_outside_their_subnet,
    covers: "R131",
    nodes: ["laptop", "home"],
    real: (pending "真实后端的 relay add 要探测真实中继"),
    run: |w: World| async move {
        w.network("laptop", &["home"]).await;
        w.cli_ok("laptop", &["relay", "add", "https://relay-wan.example.net", "--id", "wan"]).await;
        let v = w.cli_ok("laptop", &["relay", "add", "http://192.168.7.2:3340", "--id", "lan", "--insecure", "--lan", "192.168.7.0/24"]).await;
        assert_eq!(v["Changed"]["pushed"], 1, "LAN 候选和其他候选一样下发给成员：{v}");

        // 管理设备和成员都不在 192.168.7.0/24：列出来，但标为不可拨号并说明原因；广域网候选不受影响。
        for node in ["laptop", "home"] {
            let list = w.cli_ok(node, &["relay", "ls"]).await;
            let relays = list["Relays"].as_array().expect("Relays 应当是数组");
            let find = |id: &str| relays.iter().find(|r| r["id"] == id).cloned().unwrap_or_else(|| panic!("{node} 上应当有候选 {id}：{list}"));
            let lan = find("lan");
            assert_eq!(lan["scope"], "Lan", "{lan}");
            assert_eq!(lan["source"], "config", "{lan}");
            assert_eq!(lan["dialable"], false, "{node} 不在网段里，不应拨 LAN 候选：{lan}");
            let why = lan["excluded"].as_str().unwrap_or_else(|| panic!("不可拨号要说明原因：{lan}"));
            assert!(why.contains("192.168.7.0/24"), "原因要写出网段：{why}");
            assert_ne!(lan["connected"], true, "{lan}");
            let wan = find("wan");
            assert_eq!(wan["dialable"], true, "{wan}");
            assert!(wan["excluded"].is_null(), "{wan}");
        }
    },
}


/// 只准入指定节点 ID 的回环中继，用来模拟 A/C 没有共同可拨号中继：即使对端通告了
/// 自己的中继 URL，另一方也无法使用它建立路径，只能由同时准入的 B 承担转接。
#[derive(Debug)]
struct RelayAllowlist(Vec<[u8; 32]>);

impl iroh_relay::server::AccessControl for RelayAllowlist {
    async fn on_connect(&self, request: &iroh_relay::server::ClientRequest) -> iroh_relay::server::Access {
        let id = request.endpoint_id();
        if self.0.iter().any(|allowed| allowed == id.as_bytes()) {
            iroh_relay::server::Access::Allow
        } else {
            iroh_relay::server::Access::Deny { reason: Some("not in test relay allowlist".into()) }
        }
    }
}

async fn restricted_local_relay(allowed: Vec<[u8; 32]>) -> (iroh_relay::server::Server, String) {
    let mut relay = iroh_relay::server::RelayConfig::new(([127, 0, 0, 1], 0));
    relay.access = std::sync::Arc::new(RelayAllowlist(allowed));
    let mut config = iroh_relay::server::ServerConfig::default();
    config.relay = Some(relay);
    let server = iroh_relay::server::Server::spawn(config).await.expect("本机测试中继启动失败");
    let url = format!("http://{}", server.http_addr().expect("测试中继应有 HTTP 地址"));
    (server, url)
}

async fn node_identity(w: &World, name: &str) -> [u8; 32] {
    let status = w.cli_ok(name, &["status"]).await;
    status["node_id"]
        .as_str()
        .expect("status 应有 node_id")
        .parse::<nexus_core_proto::NodeId>()
        .expect("合法节点标识")
        .0
}

scenario! {
    name: r290_missing_path_auto_transit_uses_shared_member,
    covers: "R290",
    nodes: ["a", "b", "c", "d"],
    sim: (pending "该场景用真实本机 iroh 中继与受限准入验证无共同中继自动转接"),
    real: yes,
    run: |w: World| async move {
        // 节点标识在首次 local-only 启动时已经生成；先取回，再启动带准入表的回环中继。
        let id_a = node_identity(&w, "a").await;
        let id_b = node_identity(&w, "b").await;
        let id_c = node_identity(&w, "c").await;
        let id_d = node_identity(&w, "d").await;
        // R1 只准入 A/B/D（C 不可拨号）；R2 只准入 B/C（A/D 不可拨号）。
        let (r1, r1_url) = restricted_local_relay(vec![id_a, id_b, id_d]).await;
        let (r2, r2_url) = restricted_local_relay(vec![id_b, id_c]).await;

        // A 只配置 R1；C 只配置 R2；B 两者都有；D 只配置 R1。--relay-only 阻断 UDP 直连。
        let base = ["--relay-only", "--public-relay-fallback", "off", "--no-discovery"];
        let a_args = vec!["--relay", r1_url.as_str(), base[0], base[1], base[2], base[3]];
        let b_args = vec!["--relay", r1_url.as_str(), "--relay", r2_url.as_str(), base[0], base[1], base[2], base[3]];
        let c_args = vec!["--relay", r2_url.as_str(), base[0], base[1], base[2], base[3]];
        let d_args = vec!["--relay", r1_url.as_str(), base[0], base[1], base[2], base[3]];
        w.restart("a", &a_args).await;
        w.restart("b", &b_args).await;
        w.restart("c", &c_args).await;
        w.restart("d", &d_args).await;

        // B（同时连 R1/R2）作为管理设备建网；成员加入并确认该版本名册。
        w.network("b", &["a", "c", "d"]).await;

        // 先建立 A–B（经 R1）与 B–C（经 R2）两条活跃路径；A–C 没有共同可拨号中继。
        w.wait_for_peer_status("a", "b", Duration::from_secs(30)).await;
        w.wait_for_peer_status("b", "c", Duration::from_secs(30)).await;

        // 等待 A 在 missing grace（默认 15s）后自动经 B 建立到 C 的转接（不手动 transit connect）。
        let deadline = tokio::time::Instant::now() + Duration::from_secs(55);
        loop {
            let d = w.cli_ok("a", &["doctor", "--node", "a"]).await;
            let doc = &d["Doctor"];
            let established = doc["events"].as_array().is_some_and(|events| events.iter().any(|e|
                e["kind"] == "transit.established"
                    && e["node"] == "c"
                    && e["path"] == "transit"
            ));
            if established {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "A 应在 missing grace 后自动经 B 转接到 C；当前诊断：{d}"
            );
            w.run_for(Duration::from_millis(500)).await;
        }

        // A–C 真实 echo 经转接成功（A 只配置 R1，C 只配置 R2，没有共同可拨号中继）。
        let exec_deadline = tokio::time::Instant::now() + Duration::from_secs(20);
        loop {
            let out = w.cli("a", &["exec", "c", "--", "echo", "via-transit"]).await;
            if out.code == 0 && out.stdout.trim() == "via-transit" {
                break;
            }
            assert!(
                tokio::time::Instant::now() < exec_deadline,
                "A→C 自动转接 echo 未成功：{:?}；a_doc={}",
                out,
                w.cli_ok("a", &["doctor", "--node", "a"]).await
            );
            w.run_for(Duration::from_millis(500)).await;
        }

        // 诊断应显示 A–C 活跃路径为 transit，且 B 承担方记到转发字节。
        let d = w.cli_ok("a", &["doctor", "--node", "a"]).await;
        let peers = d["Doctor"]["peers"].as_array().expect("Doctor.peers 为数组");
        let c_peer = peers.iter().find(|p| p["name"] == "c").expect("诊断应包含 C");
        assert_eq!(c_peer["active_path"], "transit", "A–C 应为 transit 路径：{d}");
        assert_eq!(c_peer["online"], true, "{d}");
        let b_transit = w.cli_ok("b", &["transit", "status"]).await;
        assert!(
            b_transit["Transit"]["active"]
                .as_array()
                .is_some_and(|a| a.iter().any(|s| s["requester"] == "a" && s["target"] == "c" && s["bytes"].as_u64().unwrap_or(0) > 0)),
            "B 应记录 A→C 转接转发字节：{b_transit}"
        );

        let _ = r1.shutdown().await;
        let _ = r2.shutdown().await;
    },
}
