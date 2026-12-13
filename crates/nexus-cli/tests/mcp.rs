//! M10.2：完整能力 MCP 服务（R76）。
//!
//! 仿真和真实后端共用同一组场景。

use nexus_testkit::{scenario, World};
use serde_json::Value;

fn json(text: &str) -> Value {
    serde_json::from_str(text).unwrap_or_else(|e| panic!("输出不是合法的 JSON（{e}）：{text:?}"))
}

/// 向 `nexus mcp` 发送一组 JSON-RPC 请求，返回按顺序收到的回应。
async fn mcp(w: &World, node: &str, extra: &[&str], requests: &[Value]) -> Vec<Value> {
    let input: String = requests.iter().map(|r| format!("{r}\n")).collect();
    let mut args = extra.to_vec();
    args.push("mcp");
    let out = w.cli_with_stdin(node, &args, input.as_bytes()).await;
    assert_eq!(out.code, 0, "{}", out.stderr);
    out.stdout.lines().map(json).collect()
}

fn req_init(id: u64) -> Value {
    serde_json::json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-06-18",
            "capabilities": {},
            "clientInfo": { "name": "mcp-test", "version": "1.0" }
        }
    })
}

fn req_call(id: u64, name: &str, arguments: Value) -> Value {
    serde_json::json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": "tools/call",
        "params": { "name": name, "arguments": arguments }
    })
}

scenario! {
    name: mcp_lists_all_full_tools,
    covers: "R76",
    nodes: ["laptop", "home"],
    real: yes,
    run: |w: World| async move {
        w.network("laptop", &["home"]).await;
        let replies = mcp(
            &w,
            "laptop",
            &[],
            &[
                req_init(1),
                serde_json::json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list" }),
            ],
        )
        .await;
        assert_eq!(replies.len(), 2);
        let tools = replies[1]["result"]["tools"].as_array().expect("tools 应当是数组");
        let names: Vec<&str> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();
        for expected in [
            "nexus_ls",
            "nexus_status",
            "nexus_services",
            "nexus_exec",
            "nexus_session_ls",
            "nexus_session_kill",
            "nexus_drive_ls",
            "nexus_drive_read",
            "nexus_drive_write",
            "nexus_drive_rm",
            "nexus_drive_status",
            "nexus_drive_commit",
            "nexus_drive_where",
            "nexus_path",
            "nexus_route_explain",
            "nexus_audit",
        ] {
            assert!(names.contains(&expected), "缺少工具 {expected}，实际：{names:?}");
        }
        for t in tools {
            assert_eq!(t["inputSchema"]["type"], "object", "{t}");
            assert!(t["description"].as_str().is_some_and(|d| !d.is_empty()), "{t}");
        }
    },
}

scenario! {
    name: mcp_drive_read_write_commit_and_binary,
    covers: "R76",
    nodes: ["laptop", "home"],
    real: yes,
    run: |w: World| async move {
        w.network("laptop", &["home"]).await;
        w.cli_ok("home", &["drive", "serve", "on"]).await;
        w.cli_ok("laptop", &["drive", "create", "work", "--replica", "home"]).await;

        let replies = mcp(
            &w,
            "laptop",
            &[],
            &[
                req_init(1),
                req_call(2, "nexus_drive_write", serde_json::json!({
                    "path": "work:/notes/hello.txt",
                    "content": "hello from mcp\n"
                })),
                // 二进制内容（包含 NUL 字节：0x00, 0x01, 0xfe, 0xff -> "AAH+/w=="）
                req_call(3, "nexus_drive_write", serde_json::json!({
                    "path": "work:/bin/blob.dat",
                    "content_base64": "AAH+/w=="
                })),
                req_call(4, "nexus_drive_ls", serde_json::json!({})),
                req_call(5, "nexus_drive_ls", serde_json::json!({ "path": "work:/notes" })),
                req_call(6, "nexus_drive_read", serde_json::json!({ "path": "work:/notes/hello.txt" })),
                req_call(7, "nexus_drive_read", serde_json::json!({
                    "path": "work:/notes/hello.txt",
                    "offset": 6,
                    "length": 4
                })),
                req_call(8, "nexus_drive_read", serde_json::json!({ "path": "work:/bin/blob.dat" })),
                req_call(9, "nexus_drive_status", serde_json::json!({ "ws": "work" })),
                req_call(10, "nexus_drive_commit", serde_json::json!({
                    "ws": "work",
                    "message": "mcp initial commit"
                })),
                req_call(11, "nexus_drive_where", serde_json::json!({ "path": "work:/notes/hello.txt" })),
                req_call(12, "nexus_drive_rm", serde_json::json!({ "path": "work:/bin/blob.dat" })),
            ],
        )
        .await;

        assert_eq!(replies.len(), 12);
        // 写文本
        assert_eq!(replies[1]["result"]["isError"], false, "{}", replies[1]);
        assert_eq!(replies[1]["result"]["structuredContent"]["size"], 15);
        // 写二进制
        assert_eq!(replies[2]["result"]["isError"], false, "{}", replies[2]);
        assert_eq!(replies[2]["result"]["structuredContent"]["size"], 4);
        // 列工作区
        let wss = replies[3]["result"]["structuredContent"]["workspaces"].as_array().unwrap();
        assert!(wss.iter().any(|x| x["name"] == "work"), "{}", replies[3]);
        // 列目录
        let entries = replies[4]["result"]["structuredContent"]["entries"].as_array().unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0]["name"], "hello.txt");
        // 读全文文本
        let read_txt = &replies[5]["result"]["structuredContent"];
        assert_eq!(replies[5]["result"]["isError"], false, "{}", replies[5]);
        assert_eq!(read_txt["encoding"], "utf-8");
        assert_eq!(read_txt["content"], "hello from mcp\n");
        assert_eq!(read_txt["size"], 15);
        // 分段读
        let read_slice = &replies[6]["result"]["structuredContent"];
        assert_eq!(read_slice["encoding"], "utf-8");
        assert_eq!(read_slice["content"], "from");
        assert_eq!(read_slice["size"], 4);
        // 读二进制
        let read_bin = &replies[7]["result"]["structuredContent"];
        assert_eq!(replies[7]["result"]["isError"], false, "{}", replies[7]);
        assert_eq!(read_bin["encoding"], "base64");
        assert_eq!(read_bin["content_base64"], "AAH+/w==");
        assert_eq!(read_bin["size"], 4);
        // status
        let changes = replies[8]["result"]["structuredContent"]["changes"].as_array().unwrap();
        assert_eq!(changes.len(), 2, "{}", replies[8]);
        // commit
        assert_eq!(replies[9]["result"]["isError"], false, "{}", replies[9]);
        assert!(replies[9]["result"]["structuredContent"]["commit"].is_string());
        // where
        assert_eq!(replies[10]["result"]["isError"], false, "{}", replies[10]);
        // rm
        assert_eq!(replies[11]["result"]["isError"], false, "{}", replies[11]);
    },
}

scenario! {
    name: mcp_agent_discovers_only_readable_workspaces,
    covers: "R14, R15, R47, R51, R76",
    nodes: ["laptop"],
    real: yes,
    run: |w: World| async move {
        w.cli_ok("laptop", &["init", "--skip-recovery-check", "--name", "laptop"]).await;
        for ws in ["work", "work-private", "pending"] {
            w.cli_ok("laptop", &["drive", "create", ws]).await;
        }
        for (path, data) in [("work:/intro.txt", "hello"), ("work-private:/intro.txt", "private contents")] {
            let put = w.cli_with_stdin("laptop", &["drive", "put", path], data.as_bytes()).await;
            assert_eq!(put.code, 0, "{}", put.stderr);
        }
        let issued = w.cli_ok("laptop", &[
            "agent", "issue", "--label", "reader", "--ttl", "1h",
            "--grant", "drive.read@laptop/drive/work", "--ask", "drive.read@laptop/drive/pending",
        ]).await;
        let agent = ["--agent", issued["credential"].as_str().unwrap()];

        // 目录不枚举未授权或仍需审批的工作区，也不因发现而触发审批。
        let list = req_call(2, "nexus_drive_ls", serde_json::json!({}));
        let first = mcp(&w, "laptop", &agent, &[req_init(1), list.clone()]).await;
        let catalog = &first[1]["result"];
        assert_eq!(catalog["isError"], false, "{catalog}");
        assert_eq!(json(catalog["content"][0]["text"].as_str().unwrap()), catalog["structuredContent"]);
        let spaces = catalog["structuredContent"]["workspaces"].as_array().unwrap();
        assert_eq!(spaces.len(), 1, "{catalog}");
        assert_eq!(spaces[0]["name"], "work");
        assert!(!catalog.to_string().contains("work-private") && !catalog.to_string().contains("pending"), "{catalog}");
        assert_eq!(w.cli_ok("laptop", &["approval", "ls"]).await["approvals"], serde_json::json!([]));

        // 不预先告诉客户端工作区名或文件名：用返回的根路径列目录，再按条目读取。
        let root = spaces[0]["path"].as_str().expect("目录应给出可直接使用的工作区根路径");
        assert_eq!(root, "work:/");
        let dirs = mcp(&w, "laptop", &agent, &[
            req_init(1), req_call(2, "nexus_drive_ls", serde_json::json!({"path": root})),
        ]).await;
        let entry = &dirs[1]["result"]["structuredContent"]["entries"][0];
        assert_eq!(entry["kind"], "file", "{entry}");
        let path = format!("{root}{}", entry["name"].as_str().unwrap());
        let results = mcp(&w, "laptop", &agent, &[
            req_init(1),
            req_call(2, "nexus_drive_read", serde_json::json!({"path": path})),
            req_call(3, "nexus_drive_ls", serde_json::json!({"path": "work-private:/"})),
            req_call(4, "nexus_drive_read", serde_json::json!({"path": "work-private:/intro.txt"})),
            req_call(5, "nexus_drive_write", serde_json::json!({"path": path, "content": "changed"})),
            req_call(6, "nexus_drive_read", serde_json::json!({"path": "work:/../work-private/intro.txt"})),
        ]).await;
        assert_eq!(results.len(), 6);
        assert_eq!(results[1]["result"]["isError"], false, "{}", results[1]);
        assert_eq!(results[1]["result"]["structuredContent"]["content"], "hello");
        for denied in &results[2..5] {
            assert_eq!(denied["result"]["isError"], true, "{denied}");
            assert_eq!(denied["result"]["structuredContent"]["error"], "denied", "{denied}");
            assert!(!denied.to_string().contains("private contents"), "{denied}");
        }
        assert_eq!(results[5]["result"]["isError"], true);
        assert_eq!(results[5]["result"]["structuredContent"]["error"], "invalid_input");
        assert_eq!(w.cli("laptop", &["drive", "cat", &path]).await.stdout, "hello");
        let audit = w.cli_ok("laptop", &["audit"]).await;
        let events = audit["events"].as_array().unwrap();
        for (resource, outcome) in [("laptop/drive/work", "allow"), ("laptop/drive/work-private", "deny")] {
            assert!(events.iter().any(|e| e["principal"]["agent_id"] == issued["agent_id"]
                && e["capability"] == "drive.read" && e["resource"] == resource && e["outcome"] == outcome), "{audit}");
        }

        // 已返回的路径不是访问凭证，撤销后既不能再发现，也不能读旧路径。
        w.cli_ok("laptop", &["agent", "revoke", "reader"]).await;
        let revoked = mcp(&w, "laptop", &agent, &[
            req_init(1), list, req_call(3, "nexus_drive_read", serde_json::json!({"path": path})),
        ]).await;
        assert_eq!(revoked.len(), 3);
        for response in &revoked[1..] {
            assert_eq!(response["result"]["isError"], true, "{response}");
            assert_eq!(response["result"]["structuredContent"]["error"], "denied", "{response}");
        }
    },
}

scenario! {
    name: mcp_service_catalog_is_scoped_per_device,
    covers: "R15, R17, R38, R39, R76",
    nodes: ["laptop", "home", "office"],
    real: yes,
    run: |w: World| async move {
        w.network("laptop", &["home"]).await;
        // 合法设备名也可以是另一设备的完整 ID。故意让 office 遮蔽 home 的裸 ID。
        let home_status = w.cli_ok("laptop", &["status", "home"]).await;
        let office_name = home_status["node_id"].as_str().unwrap();
        let join = w.cli_ok("office", &["join"]).await;
        w.cli_ok("laptop", &["device", "approve", join["code"].as_str().unwrap(), "--name", office_name]).await;
        for node in ["home", "office"] {
            let port = w.serve(node, nexus_testkit::Service::Http(node.into())).await.to_string();
            w.cli_ok(node, &["publish", "web", "--port", &port, "--proto", "http", "--env", "NOTE=private-template"]).await;
            w.cli_ok(node, &["publish", "hidden-web", "--port", &port]).await;
            // 仅发布目录元数据，不启动 UDP 服务。两端同名，仅授权 home 这一个。
            w.cli_ok(node, &["publish", "zone", "--port", &port, "--proto", "udp", "--env", "NOTE=private-udp"]).await;
        }
        let issued = w.cli_ok("laptop", &[
            "agent", "issue", "--label", "reader", "--ttl", "1h",
            "--grant", "node.info@home", "--grant", "svc.connect@home/svc/web",
            "--grant", "svc.connect@home/svc/zone",
            "--grant", &format!("node.info@{office_name}"), "--grant", &format!("svc.connect@{office_name}/svc/web"),
        ]).await;
        let agent = ["--agent", issued["credential"].as_str().unwrap()];
        let discovery = mcp(&w, "laptop", &agent, &[
            req_init(1), serde_json::json!({"jsonrpc":"2.0", "id":2, "method":"tools/list"}),
            req_call(3, "nexus_ls", serde_json::json!({})),
        ]).await;
        let tools = discovery[1]["result"]["tools"].as_array().unwrap();
        let schema = &tools.iter().find(|t| t["name"] == "nexus_services").unwrap()["inputSchema"];
        assert_eq!(schema["required"], serde_json::json!(["node"]));
        assert_eq!(schema["properties"]["catalog"]["type"], "boolean");
        assert_eq!(schema["properties"]["reason"]["type"], "string");
        let devices = discovery[2]["result"]["structuredContent"]["devices"].as_array().unwrap();
        assert_eq!(devices.len(), 2);
        let id = |node: &str| devices.iter().find(|d| d["name"] == node).unwrap()["node_id"].as_str().unwrap();
        let (home, office) = (id("home"), id(office_name));
        assert_eq!(home, office_name);
        assert_ne!(home, office);
        let catalog = |n, node: &str| req_call(n, "nexus_services", serde_json::json!({"node":node, "catalog":true}));
        // 两次单独查询。只有 TCP 类服务有连接路径；UDP 可发现不代表能用 nexus connect。
        for (fixture, node, key) in [("home", "home", home), ("office", office_name, office)] {
            let replies = mcp(&w, "laptop", &agent, &[req_init(1), catalog(2, key)]).await;
            let result = &replies[1]["result"];
            assert_eq!(result["isError"], false, "{result}");
            let data = &result["structuredContent"];
            assert_eq!(json(result["content"][0]["text"].as_str().unwrap()), *data);
            let mut expected = vec![serde_json::json!({
                "id":format!("svc:{key}/web"), "name":"web", "proto":"http", "path":format!("id:{key}/web"),
            })];
            if fixture == "home" {
                expected.push(serde_json::json!({
                    "id":format!("svc:{key}/zone"), "name":"zone", "proto":"udp", "path":null,
                }));
            }
            assert_eq!(*data, serde_json::json!({
                "schema": nexus_cli::JSON_SCHEMA, "node": node, "node_id": key,
                "services": expected,
            }));
            let path = data["services"][0]["path"].as_str().unwrap();
            let response = w.cli_with_stdin("laptop", &[agent[0], agent[1], "connect", path], b"GET / HTTP/1.0\r\n\r\n").await;
            assert_eq!(response.code, 0, "{}", response.stderr);
            assert_eq!(response.stdout.split_once("\r\n\r\n").unwrap().1, fixture);
            if fixture == "home" {
                let unsupported = w.cli_with_stdin("laptop", &[agent[0], agent[1], "connect", &format!("id:{key}/zone")], b"").await;
                assert_eq!(unsupported.code, nexus_cli::EXIT_INVALID_INPUT, "UDP 不可按 TCP 连接");
                let wrong = w.cli_ok("office", &["audit"]).await;
                assert!(wrong["events"].as_array().unwrap().iter().all(|e| e["principal"]["agent_id"] != issued["agent_id"]),
                    "目录及随后的连接都不能先请求同名设备再回退");
            }
            let audit = w.cli_ok(fixture, &["audit"]).await;
            let lookups = audit["events"].as_array().unwrap().iter().filter(|e| {
                e["principal"]["agent_id"] == issued["agent_id"] && e["capability"] == "node.info" && e["outcome"] == "allow"
            }).count();
            assert_eq!(lookups, 1, "每台仅发起一次授权查询");
        }

        // 旧接口的裸字符串仍按设备名优先。
        let legacy = w.cli_ok("laptop", &["ls", home]).await;
        assert_eq!(legacy["node"], office_name);

        // 看得见 home 但无 node.info；office 有 node.info 但无服务授权；laptop 完全不可见。
        let limited = w.cli_ok("laptop", &[
            "agent", "issue", "--label", "limited", "--ttl", "1h", "--grant", "svc.connect@home/svc/web", "--grant", &format!("node.info@{office_name}"),
        ]).await;
        let hidden = w.cli_ok("laptop", &["status", "laptop"]).await;
        let checks = mcp(&w, "laptop", &["--agent", limited["credential"].as_str().unwrap()], &[
            req_init(1), catalog(2, home), catalog(3, office), catalog(4, hidden["node_id"].as_str().unwrap()),
            catalog(5, &"0".repeat(64)), catalog(6, "home"),
            req_call(7, "nexus_services", serde_json::json!({"node":office, "catalog":"true"})),
        ]).await;
        assert_eq!(checks[1]["result"]["structuredContent"]["code"], "denied");
        assert_eq!(checks[2]["result"]["isError"], false);
        assert_eq!(checks[2]["result"]["structuredContent"]["services"], serde_json::json!([]));
        assert_eq!(checks[3]["result"], checks[4]["result"]);
        assert_eq!(checks[3]["result"]["structuredContent"]["code"], "unknown_node");
        for denied in [&checks[1], &checks[3], &checks[4], &checks[5], &checks[6]] {
            assert_eq!(denied["result"]["isError"], true);
            assert!(denied["result"]["structuredContent"].get("services").is_none());
        }
        assert!(!serde_json::to_string(&checks).unwrap().contains("web"));
        w.take_offline("home");
        let after = mcp(&w, "laptop", &agent, &[req_init(1), catalog(2, home), catalog(3, office)]).await;
        assert_eq!(after[1]["result"]["isError"], true);
        assert_eq!(after[1]["result"]["structuredContent"]["code"], "unreachable");
        assert!(after[1]["result"]["structuredContent"].get("services").is_none());
        assert_eq!(after[2]["result"]["structuredContent"]["services"][0]["id"], format!("svc:{office}/web"));
    },
}

scenario! {
    name: mcp_services_diagnostics_and_agent_least_privilege,
    covers: "R76, R150",
    nodes: ["laptop", "home"],
    real: yes,
    run: |w: World| async move {
        w.network("laptop", &["home"]).await;
        w.cli_ok("home", &["publish", "web", "--port", "8080", "--proto", "http"]).await;
        w.cli_ok("home", &["exit", "on"]).await;
        w.cli_ok("laptop", &["route", "app", "add", "browser.service", "--domain", "example.com", "--via", "home"]).await;
        w.cli_ok("laptop", &["drive", "create", "work"]).await;
        let put = w.cli_with_stdin("laptop", &["drive", "put", "work:/readme.md"], b"docs").await;
        assert_eq!(put.code, 0, "{}", put.stderr);

        // 本人身份调用服务发现、路径、路由解释、审计
        let replies = mcp(
            &w,
            "laptop",
            &[],
            &[
                req_init(1),
                req_call(2, "nexus_services", serde_json::json!({ "node": "home" })),
                req_call(3, "nexus_path", serde_json::json!({ "device": "home" })),
                req_call(4, "nexus_route_explain", serde_json::json!({ "target": "web.home.internal:80" })),
                req_call(5, "nexus_audit", serde_json::json!({ "limit": 10 })),
                // R150：按应用解释，给出第几层。
                req_call(6, "nexus_route_explain", serde_json::json!({ "target": "www.example.com:443", "app": "browser.service" })),
            ],
        )
        .await;
        let app = &replies[5]["result"]["structuredContent"];
        assert_eq!(app["layer"], 2, "{}", replies[5]);
        assert_eq!(app["app_rule"], 1, "{}", replies[5]);
        assert_eq!(replies[3]["result"]["structuredContent"]["layer"], 1, "{}", replies[3]);
        assert_eq!(replies[1]["result"]["isError"], false, "{}", replies[1]);
        let svcs = replies[1]["result"]["structuredContent"]["services"].as_array().unwrap();
        assert!(svcs.iter().any(|s| s["name"] == "web"), "{}", replies[1]);
        assert_eq!(replies[2]["result"]["isError"], false, "{}", replies[2]);
        assert_eq!(replies[3]["result"]["isError"], false, "{}", replies[3]);
        assert_eq!(replies[4]["result"]["isError"], false, "{}", replies[4]);

        // 只授权 drive.read@laptop/drive/work 的 agent：能读不能写、不能查审计
        let cred = w
            .cli_ok(
                "laptop",
                &[
                    "agent",
                    "issue",
                    "--label",
                    "doc-reader",
                    "--grant",
                    "drive.read@laptop/drive/work",
                    "--ttl",
                    "1h",
                ],
            )
            .await["credential"]
            .as_str()
            .unwrap()
            .to_string();

        let agent_replies = mcp(
            &w,
            "laptop",
            &["--agent", &cred],
            &[
                req_init(1),
                req_call(2, "nexus_drive_ls", serde_json::json!({ "path": "work:/" })),
                req_call(3, "nexus_drive_read", serde_json::json!({ "path": "work:/readme.md" })),
                req_call(4, "nexus_drive_write", serde_json::json!({
                    "path": "work:/hack.txt",
                    "content": "nope"
                })),
                req_call(5, "nexus_audit", serde_json::json!({})),
            ],
        )
        .await;

        assert_eq!(agent_replies[1]["result"]["isError"], false, "{}", agent_replies[1]);
        assert_eq!(agent_replies[2]["result"]["isError"], false, "{}", agent_replies[2]);
        assert_eq!(agent_replies[2]["result"]["structuredContent"]["content"], "docs");
        assert_eq!(agent_replies[3]["result"]["isError"], true, "{}", agent_replies[3]);
        assert_eq!(agent_replies[3]["result"]["structuredContent"]["error"], "denied");
        assert_eq!(agent_replies[4]["result"]["isError"], true, "{}", agent_replies[4]);
        assert_eq!(agent_replies[4]["result"]["structuredContent"]["error"], "denied");
    },
}

// N3、N6：agent 只读的网络诊断与策略模拟（R110）。
scenario! {
    name: mcp_network_diagnostics_are_read_only,
    covers: "R110",
    nodes: ["laptop"],
    real: yes,
    run: |w: World| async move {
        w.cli_ok("laptop", &["init", "--skip-recovery-check", "--name", "laptop"]).await;
        w.cli_ok("laptop", &["route", "add", "--domain", "old.test", "--reject"]).await;
        w.cli_ok("laptop", &["dns", "add", "--id", "ads", "--domain", "ads.example.com", "--block"]).await;
        let replies = mcp(
            &w,
            "laptop",
            &[],
            &[
                req_init(1),
                serde_json::json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list" }),
                req_call(3, "nexus_policy_simulate", serde_json::json!({
                    "rules_yaml": "rules:\n  - DOMAIN-SUFFIX,new.test,DIRECT\n  - DOMAIN-SUFFIX,new.test,REJECT\n  - SCRIPT,bad,DIRECT\n",
                    "targets": ["a.new.test:443", "old.test:80"]
                })),
                req_call(4, "nexus_dns_explain", serde_json::json!({ "domain": "track.ads.example.com" })),
                req_call(5, "nexus_route_audit", serde_json::json!({})),
                req_call(6, "nexus_flow_summary", serde_json::json!({ "limit": 5 })),
            ],
        )
        .await;
        assert_eq!(replies.len(), 6);
        let names: Vec<&str> =
            replies[1]["result"]["tools"].as_array().unwrap().iter().map(|t| t["name"].as_str().unwrap()).collect();
        for expected in ["nexus_route_audit", "nexus_dns_explain", "nexus_flow_summary", "nexus_policy_simulate"] {
            assert!(names.contains(&expected), "缺少工具 {expected}：{names:?}");
        }
        // 策略模拟：报告导入、跳过和冲突，给出每个目标的去向
        let sim = &replies[2]["result"];
        assert_eq!(sim["isError"], false, "{sim}");
        let sim = &sim["structuredContent"];
        assert_eq!(sim["simulated"], true, "{sim}");
        assert_eq!(sim["imported"], 2, "{sim}");
        assert_eq!(sim["skipped"].as_array().unwrap().len(), 1, "{sim}");
        assert!(!sim["audit"]["issues"].as_array().unwrap().is_empty(), "重复规则应当被审计出来：{sim}");
        assert_eq!(sim["simulations"].as_array().unwrap().len(), 2, "{sim}");
        // 其余三个工具都能用
        for reply in &replies[3..6] {
            assert_eq!(reply["result"]["isError"], false, "{reply}");
        }
        // 只读：生效的路由规则没变
        let routes = w.cli_ok("laptop", &["route", "ls"]).await;
        let rules = routes["rules"].as_array().unwrap();
        assert_eq!(rules.len(), 1, "{routes}");
        assert_eq!(rules[0]["match"], "old.test", "{routes}");
    },
}
