//! 远程 MCP 原型没有线上入口。仅在此测试编译；绝不把真实凭据传给子进程。
#[path = "../src/anchor_mcp.rs"]
mod gateway;

#[path = "anchor_mcp/contract.rs"]
mod contract;

#[cfg(unix)]
mod target {
    use super::contract::{grant, headers, CLIENT, REQUEST};
    use super::gateway::{call, Binding, Error};
    use nexus_core_proto::NodeId;
    use nexus_testkit::{default_seeds, run_sim, World};
    use nexus_wire::AgentCredential;
    use serde_json::{json, Value};
    use std::{collections::HashMap, future::ready};

    async fn issue(w: &World, label: &str, grants: &[&str]) -> AgentCredential {
        let mut args = vec!["agent", "issue", "--label", label, "--ttl", "1h"];
        for grant in grants {
            args.extend(["--grant", grant]);
        }
        let issued = w.cli_ok("admin", &args).await;
        AgentCredential::decode(issued["credential"].as_str().unwrap()).unwrap()
    }

    async fn read(w: &World, agent: &AgentCredential, marker: &str, grants: &HashMap<&str, Vec<u8>>) -> Result<Value, Error> {
        assert!(w.is_sim());
        let mut events = Vec::new();
        let result = call(
            Some(Binding { client: CLIENT, agent }),
            &headers(marker),
            |token| ready(grants.get(token).cloned()),
            || w.now(),
            REQUEST,
            |e| events.push(e),
            |bound, request| async move {
                // 仿真只经过进程内 CLI 解析、MCP 分发和控制通道；不启动进程或 HTTP 服务。
                let out = w.cli_with_stdin("anchor", &["--agent", &bound.encode(), "mcp"], format!("{request}\n").as_bytes()).await;
                assert_eq!(out.code, 0);
                serde_json::from_str(&out.stdout).ok()
            },
        )
        .await;
        assert_eq!(events.len(), 1);
        if matches!(&result, Err(Error::Unauthenticated | Error::Forbidden)) {
            assert_eq!(events[0].agent_id, None);
        } else {
            assert_eq!(events[0].agent_id, Some(agent.cert.cert.agent));
        }
        assert_eq!(events[0].outcome, result.as_ref().map(|_| ()).map_err(|e| *e));
        result
    }

    // covers: R12, R14, R15, R17, R76
    #[test]
    fn sim() {
        run_sim(&["admin", "anchor", "home"], default_seeds(), |w| async move {
            w.network("admin", &["anchor", "home"]).await;
            w.cli_ok("home", &["publish", "web", "--port", "8080", "--env", "NOTE=env-marker"]).await;
            w.cli_ok("home", &["publish", "other", "--port", "8081"]).await;

            let reader = issue(&w, "reader", &["node.info@home", "svc.connect@home/svc/web"]).await;
            let limited = issue(&w, "limited", &["svc.connect@home/svc/web"]).await;
            // 两个独立接入。假授权服务器在签发时固定公钥，不能按请求的本地绑定动态补齐。
            let grants = HashMap::from([
                ("sim-reader", grant(&reader).to_string().into_bytes()),
                ("sim-limited", grant(&limited).to_string().into_bytes()),
            ]);
            assert_eq!(read(&w, &reader, "sim-unknown", &grants).await, Err(Error::Unauthenticated));
            assert_eq!(read(&w, &reader, "sim-limited", &grants).await, Err(Error::Forbidden));
            let allowed = read(&w, &reader, "sim-reader", &grants).await.unwrap();
            assert_eq!(allowed["result"]["structuredContent"], json!({"node":"home","services":[{"name":"web"}]}));
            assert!(!allowed.to_string().contains("env-marker"));

            // 可见 home 路径但没有 node.info；须由 home 拒绝并留下 agent 审计，不能降级成本机身份。
            assert_eq!(read(&w, &limited, "sim-limited", &grants).await, Err(Error::TargetDenied));
            // 即使假授权服务器仍回 active，Nexus 撤销也必须独立生效。
            let revoked = w.cli_ok("admin", &["agent", "revoke", "reader"]).await;
            assert_eq!(revoked["pushed"], 2);
            assert_eq!(read(&w, &reader, "sim-reader", &grants).await, Err(Error::TargetDenied));
            let audit = w.cli_ok("home", &["audit"]).await;
            for (agent, expected) in [(&reader, "allow"), (&limited, "deny")] {
                let id = NodeId(agent.cert.cert.agent.0).to_string();
                assert!(audit["events"].as_array().unwrap().iter().any(|e| {
                    e["peer"] == "anchor" && e["principal"]["agent_id"] == id
                        && e["capability"] == "node.info" && e["resource"] == "home" && e["outcome"] == expected
                }));
            }
        });
    }
}
