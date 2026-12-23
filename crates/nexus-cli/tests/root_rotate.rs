//! 根密钥轮换的验收场景（M10.1，R75）。功能点见 docs/feature-points/M10.1.md。

use nexus_testkit::{scenario, World};
use std::time::Duration;

/// 建网：laptop 是管理设备，返回初始恢复码；members 依次加入。
async fn network(w: &World, members: &[&str]) -> String {
    let init = w.cli_ok("laptop", &["init", "--skip-recovery-check", "--name", "laptop"]).await;
    let code = init["recovery_code"].as_str().unwrap().to_string();
    for m in members {
        let join = w.cli_ok(m, &["join"]).await;
        w.cli_ok("laptop", &["device", "approve", join["code"].as_str().unwrap(), "--name", m]).await;
    }
    code
}

scenario! {
    name: rotate_root_updates_network_and_invalidates_old_recovery_code,
    covers: "R75, R64",
    nodes: ["laptop", "home", "office"],
    real: yes,
    run: |w: World| async move {
        let old_code = network(&w, &["home", "office"]).await;

        // 非管理设备不能轮换根密钥
        assert_eq!(w.cli("home", &["rotate-root", "--skip-recovery-check", "--json"]).await.code, 106);

        // 在管理设备 laptop 上轮换根密钥
        let rot = w.cli_ok("laptop", &["rotate-root", "--skip-recovery-check"]).await;
        let new_code = rot["recovery_code"].as_str().expect("应当输出新恢复码").to_string();
        assert_ne!(new_code, old_code, "新旧恢复码不能相同");
        assert_ne!(rot["old_root"], rot["new_root"], "{rot}");
        assert_eq!(rot["roster_version"], 4, "{rot}");
        assert_eq!(rot["pushed"], 2, "{rot}");

        // 轮换后网络无需重建：各设备照常互访与执行命令
        let out = w.cli("laptop", &["exec", "home", "--", "echo", "after-rotate"]).await;
        assert_eq!((out.code, out.stdout.trim()), (0, "after-rotate"), "{}", out.stderr);

        // 旧恢复码立即失效：当 laptop 离线后，home 用旧恢复码 recover 被拒绝（107）
        w.take_offline("laptop");
        let bad = w.cli("home", &["recover", &old_code, "--json"]).await;
        assert_eq!(bad.code, 107, "旧恢复码必须被拒绝：{}", bad.stderr);

        // 新恢复码在 home 上恢复管理设备成功
        let rec = w.cli_ok("home", &["recover", &new_code]).await;
        assert_eq!(rec["roster_version"], 5, "{rec}");
    },
}

scenario! {
    name: rotate_root_invalidates_old_agents_and_catches_up_offline_nodes,
    covers: "R75, R12",
    nodes: ["laptop", "home", "office"],
    real: yes,
    run: |w: World| async move {
        let _old_code = network(&w, &["home", "office"]).await;

        // 轮换前签发一份旧根 agent 凭据
        let old_agent = w.cli_ok("laptop", &["agent", "issue", "--label", "old-bot", "--grant", "term.exec@home", "--grant", "term.exec@office", "--ttl", "4h"]).await["credential"]
            .as_str()
            .unwrap()
            .to_string();
        assert_eq!(w.cli("laptop", &["--agent", &old_agent, "exec", "home", "--", "true"]).await.code, 0);

        // 让 office 暂时离线，在 laptop 上执行根密钥轮换
        w.take_offline("office");
        let rot = w.cli_ok("laptop", &["rotate-root", "--skip-recovery-check"]).await;
        assert_eq!(rot["pushed"], 1, "{rot}");
        assert_eq!(rot["unreachable"], serde_json::json!(["office"]), "{rot}");

        // 已更新的 home 立即拒绝旧根签发的 agent 凭据（退出码 105）
        let denied = w.cli("laptop", &["--agent", &old_agent, "exec", "home", "--", "true"]).await;
        assert_eq!(denied.code, 105, "旧根签发的 agent 应当失效：{}", denied.stderr);

        // 用新根签发的 agent 凭据正常访问 home
        let new_agent = w.cli_ok("laptop", &["agent", "issue", "--label", "new-bot", "--grant", "term.exec@home", "--grant", "term.exec@office", "--ttl", "4h"]).await["credential"]
            .as_str()
            .unwrap()
            .to_string();
        assert_eq!(w.cli("laptop", &["--agent", &new_agent, "exec", "home", "--", "true"]).await.code, 0);

        // office 恢复上线后，laptop 访问它时自动把根密钥轮换链和新名册推过去，无需重建或重新加入
        w.bring_online("office");
        let out = w.cli("laptop", &["--agent", &new_agent, "exec", "office", "--", "echo", "caught-up"]).await;
        assert_eq!((out.code, out.stdout.trim()), (0, "caught-up"), "{}", out.stderr);
        assert_eq!(w.cli("laptop", &["--agent", &old_agent, "exec", "office", "--", "true"]).await.code, 105);
    },
}

scenario! {
    name: rotate_root_keeps_vault_entries_readable,
    covers: "R75, R74",
    nodes: ["laptop", "home", "office"],
    real: yes,
    run: |w: World| async move {
        network(&w, &["home", "office"]).await;
        w.cli_ok("laptop", &["vault", "put", "api_key", "--value", "sk-before", "--device", "home", "--device", "office"]).await;

        // office 离线时轮换：Vault 条目按「根密钥 × 设备密钥」加密，轮换后要重新加密，不能丢
        w.take_offline("office");
        w.cli_ok("laptop", &["rotate-root", "--skip-recovery-check"]).await;
        assert_eq!(w.cli_ok("laptop", &["vault", "get", "api_key"]).await["value"], "sk-before");
        // 在线的 home 收到按新根重新加密的条目
        assert_eq!(w.cli_ok("home", &["vault", "get", "api_key"]).await["value"], "sk-before");

        // 错过轮换的 office 上线后，同步一次即可重新读到
        w.bring_online("office");
        if !w.is_sim() {
            w.wait_for_peer_status("laptop", "office", Duration::from_secs(15)).await;
        }
        let reach = w.cli("laptop", &["exec", "office", "--", "true"]).await;
        assert_eq!(reach.code, 0, "office must accept exec before Vault sync: {}", reach.stderr);
        w.cli_ok("office", &["vault", "sync"]).await;
        assert_eq!(w.cli_ok("office", &["vault", "get", "api_key"]).await["value"], "sk-before");

        // 轮换之后新写入、改写的条目按新根加密，管理设备和成员都能读（Issue #27 第二段）
        w.cli_ok("laptop", &["vault", "put", "db_pass", "--value", "pw-after", "--device", "home"]).await;
        w.cli_ok("laptop", &["vault", "put", "api_key", "--value", "sk-after", "--device", "home", "--device", "office"]).await;
        assert_eq!(w.cli_ok("laptop", &["vault", "get", "db_pass"]).await["value"], "pw-after");
        assert_eq!(w.cli_ok("home", &["vault", "get", "db_pass"]).await["value"], "pw-after");
        assert_eq!(w.cli_ok("office", &["vault", "get", "api_key"]).await["value"], "sk-after");
        // 再轮换一次，旧条目与轮换后写入的条目都仍可读
        w.cli_ok("laptop", &["rotate-root", "--skip-recovery-check"]).await;
        assert_eq!(w.cli_ok("home", &["vault", "get", "db_pass"]).await["value"], "pw-after");
        assert_eq!(w.cli_ok("home", &["vault", "get", "api_key"]).await["value"], "sk-after");
    },
}

scenario! {
    name: rotate_root_keeps_connectivity_config,
    covers: "R75, R126, R132",
    nodes: ["laptop", "home", "office"],
    real: (pending "真实后端的 relay/rendezvous add 要探测真实服务"),
    run: |w: World| async move {
        network(&w, &["home", "office"]).await;

        // 非默认连接配置：中继候选 + 碰头候选 + 显式 disabled 且带 deny 名单的转接策略。
        w.cli_ok("laptop", &["relay", "add", "https://relay-keep.example.net", "--id", "keep-relay"]).await;
        w.cli_ok("laptop", &["rendezvous", "add", "https://pkarr-keep.example.net", "--id", "keep-pkarr"]).await;
        w.cli_ok("laptop", &["transit", "policy", "--servers", "disabled"]).await;
        w.cli_ok("laptop", &["transit", "policy", "--deny", "home"]).await;
        let before = w.cli_ok("home", &["doctor", "--node", "home"]).await["Doctor"]["config_revision"].as_u64().expect("轮换前应有连接配置修订号");
        assert_eq!(w.cli_ok("home", &["transit", "status"]).await["Transit"]["admin_authorized"], false);

        // office 离线时轮换根：在线设备立即拿到新根重签的同一份配置，修订号严格递增。
        w.take_offline("office");
        let rot = w.cli_ok("laptop", &["rotate-root", "--skip-recovery-check"]).await;
        assert_eq!(rot["pushed"], 1, "{rot}");
        for node in ["laptop", "home"] {
            let d = w.cli_ok(node, &["doctor", "--node", node]).await;
            assert_eq!(d["Doctor"]["config_revision"].as_u64(), Some(before + 1), "{node} 轮换后配置修订号应递增：{d}");
            let relays = w.cli_ok(node, &["relay", "ls"]).await;
            assert!(
                relays["Relays"].as_array().unwrap().iter().any(|r| r["id"] == "keep-relay" && r["source"] == "config"),
                "{node} 轮换后中继候选应保留：{relays}"
            );
            let rendezvous = w.cli_ok(node, &["rendezvous", "ls"]).await;
            assert!(
                rendezvous["Rendezvous"].as_array().unwrap().iter().any(|r| r["id"] == "keep-pkarr" && r["source"] == "config"),
                "{node} 轮换后碰头候选应保留：{rendezvous}"
            );
        }
        // 显式 disabled/deny 不得被默认策略翻成允许。
        assert_eq!(w.cli_ok("home", &["transit", "status"]).await["Transit"]["admin_authorized"], false);

        // 错过轮换的 office 上线后补拉到新根签发的配置。
        w.bring_online("office");
        let out = w.cli("laptop", &["exec", "office", "--", "true"]).await;
        assert_eq!(out.code, 0, "{}", out.stderr);
        let mut caught_up = false;
        for _ in 0..30 {
            let d = w.cli_ok("office", &["doctor", "--node", "office"]).await;
            if d["Doctor"]["config_revision"].as_u64() == Some(before + 1) {
                caught_up = true;
                break;
            }
            w.run_for(Duration::from_secs(1)).await;
        }
        assert!(caught_up, "office 上线后应补拉到轮换后重签的连接配置");
        let relays = w.cli_ok("office", &["relay", "ls"]).await;
        assert!(
            relays["Relays"].as_array().unwrap().iter().any(|r| r["id"] == "keep-relay" && r["source"] == "config"),
            "office 补拉后中继候选应保留：{relays}"
        );
        assert_eq!(w.cli_ok("office", &["transit", "status"]).await["Transit"]["admin_authorized"], false);
    },
}

scenario! {
    name: rotate_root_without_connectivity_config_issues_none,
    covers: "R75, R126",
    nodes: ["laptop", "home"],
    real: yes,
    run: |w: World| async move {
        network(&w, &["home"]).await;
        for node in ["laptop", "home"] {
            let d = w.cli_ok(node, &["doctor", "--node", node]).await;
            assert!(d["Doctor"]["config_revision"].is_null(), "{node} 轮换前不应有连接配置：{d}");
        }
        w.cli_ok("laptop", &["rotate-root", "--skip-recovery-check"]).await;
        // 没有配置时轮换不凭空签发一份空配置。
        for node in ["laptop", "home"] {
            let d = w.cli_ok(node, &["doctor", "--node", node]).await;
            assert!(d["Doctor"]["config_revision"].is_null(), "{node} 轮换后不应凭空产生连接配置：{d}");
        }
    },
}
