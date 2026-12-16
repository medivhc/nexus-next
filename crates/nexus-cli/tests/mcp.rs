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
            "nexus_drive_log",
            "nexus_drive_diff",
            "nexus_drive_sync",
            "nexus_drive_merge",
            "nexus_drive_mkdir",
            "nexus_drive_mv",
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

fn ok(r: &Value) -> &Value {
    assert_eq!(r["result"]["isError"], false, "{r}");
    &r["result"]["structuredContent"]
}

fn err_kind(r: &Value) -> String {
    assert_eq!(r["result"]["isError"], true, "{r}");
    r["result"]["structuredContent"]["error"].as_str().unwrap_or_default().to_string()
}

// R198：MCP 补齐提交历史、改动对比、同步、建目录、移动。
scenario! {
    name: mcp_drive_history_diff_mkdir_mv_and_sync,
    covers: "R198",
    nodes: ["laptop", "home"],
    real: yes,
    run: |w: World| async move {
        w.network("laptop", &["home"]).await;
        w.cli_ok("home", &["drive", "serve", "on"]).await;
        w.cli_ok("laptop", &["drive", "create", "work", "--replica", "home"]).await;

        let r = mcp(
            &w,
            "laptop",
            &[],
            &[
                req_init(1),
                req_call(2, "nexus_drive_write", serde_json::json!({ "path": "work:/a.txt", "content": "one\ntwo\nthree\n" })),
                // 还没有提交：整个文件算新增。
                req_call(3, "nexus_drive_diff", serde_json::json!({ "path": "work:/a.txt" })),
                req_call(4, "nexus_drive_commit", serde_json::json!({ "ws": "work", "message": "first" })),
                req_call(5, "nexus_drive_write", serde_json::json!({ "path": "work:/a.txt", "content": "one\nTWO\nthree\n" })),
                // 默认：当前提交和工作树比，也就是还没提交的改动。
                req_call(6, "nexus_drive_diff", serde_json::json!({ "path": "work:/a.txt", "context": 0 })),
                req_call(7, "nexus_drive_commit", serde_json::json!({ "ws": "work", "message": "second" })),
                req_call(8, "nexus_drive_log", serde_json::json!({ "ws": "work" })),
                req_call(9, "nexus_drive_diff", serde_json::json!({ "path": "work:/a.txt" })),
                req_call(10, "nexus_drive_mkdir", serde_json::json!({ "path": "work:/docs/drafts" })),
                req_call(11, "nexus_drive_mkdir", serde_json::json!({ "path": "work:/docs/drafts" })),
                req_call(12, "nexus_drive_write", serde_json::json!({ "path": "work:/b.txt", "content": "bee" })),
                req_call(13, "nexus_drive_mv", serde_json::json!({ "from": "work:/a.txt", "to": "work:/docs/a.txt" })),
                // 目标已经存在：不加 overwrite 时拒绝，文件不动。
                req_call(14, "nexus_drive_mv", serde_json::json!({ "from": "work:/b.txt", "to": "work:/docs/a.txt" })),
                req_call(15, "nexus_drive_read", serde_json::json!({ "path": "work:/docs/a.txt" })),
                req_call(16, "nexus_drive_mv", serde_json::json!({ "from": "work:/b.txt", "to": "work:/docs/a.txt", "overwrite": true })),
                req_call(17, "nexus_drive_ls", serde_json::json!({ "path": "work:/docs" })),
                req_call(18, "nexus_drive_read", serde_json::json!({ "path": "work:/docs/a.txt" })),
                req_call(19, "nexus_drive_mv", serde_json::json!({ "from": "work:/docs", "to": "other:/docs" })),
                req_call(20, "nexus_drive_diff", serde_json::json!({ "path": "work:/nope.txt" })),
                req_call(21, "nexus_drive_sync", serde_json::json!({ "ws": "work" })),
                req_call(22, "nexus_drive_diff", serde_json::json!({ "path": "work:/docs/a.txt", "base": "deadbeefdeadbeef" })),
            ],
        )
        .await;
        assert_eq!(r.len(), 22);

        let added = ok(&r[2]);
        assert_eq!((added["status"].as_str(), added["added_lines"].as_u64(), added["removed_lines"].as_u64()), (Some("added"), Some(3), Some(0)), "{added}");
        assert_eq!(added["base"]["at"], Value::Null, "{added}");

        let first = ok(&r[3])["commit"].as_str().unwrap().to_string();
        let d = ok(&r[5]);
        assert_eq!(d["status"], "modified", "{d}");
        assert_eq!((d["added_lines"].as_u64(), d["removed_lines"].as_u64()), (Some(1), Some(1)), "{d}");
        assert_eq!(d["base"]["at"], first.as_str(), "默认的旧版本是当前提交：{d}");
        assert_eq!(d["at"], Value::Null, "新的一边是工作树：{d}");
        let text = d["diff"].as_str().unwrap();
        assert!(text.contains("@@ -2 +2 @@\n-two\n+TWO\n"), "{text}");
        assert_eq!(d["binary"], false);

        let second = ok(&r[6])["commit"].as_str().unwrap().to_string();
        let log = ok(&r[7])["commits"].as_array().unwrap().clone();
        let msgs: Vec<&str> = log.iter().map(|c| c["message"].as_str().unwrap()).collect();
        assert_eq!(msgs, vec!["second", "first"], "新的在前：{log:?}");
        assert_eq!(log[0]["commit"], second.as_str());
        assert_eq!(log[0]["device"], "laptop");
        assert_eq!(ok(&r[8])["status"], "same", "提交以后没有改动：{}", r[8]);

        assert_eq!(ok(&r[9])["path"], "work:/docs/drafts");
        assert_eq!(err_kind(&r[10]), "invalid_input", "目录已经存在");
        assert_eq!(ok(&r[12])["path"], "work:/docs/a.txt");
        assert_eq!(err_kind(&r[13]), "invalid_input", "目标已经存在时不替换");
        assert_eq!(ok(&r[14])["content"], "one\nTWO\nthree\n", "被拒绝的移动不改动任何文件");
        ok(&r[15]);
        let names: Vec<&str> = ok(&r[16])["entries"].as_array().unwrap().iter().map(|e| e["name"].as_str().unwrap()).collect();
        assert_eq!(names, vec!["a.txt", "drafts"]);
        assert_eq!(ok(&r[17])["content"], "bee");
        assert_eq!(err_kind(&r[18]), "invalid_input", "不能跨工作区移动");
        assert_eq!(err_kind(&r[19]), "not_found", "两边都没有");
        // 已经推送过，没有新提交：一致。未提交的改动不影响。
        assert_eq!(ok(&r[20])["state"], "same", "{}", r[20]);
        assert_eq!(err_kind(&r[21]), "not_found", "没有这次提交");

        // 两次提交之间比较，以及换成另一个文件比较。
        let r = mcp(
            &w,
            "laptop",
            &[],
            &[
                req_init(1),
                req_call(2, "nexus_drive_diff", serde_json::json!({ "path": "work:/a.txt", "base": first, "at": second })),
                req_call(3, "nexus_drive_diff", serde_json::json!({ "path": "work:/a.txt", "at": &first[..12] })),
                req_call(4, "nexus_drive_write", serde_json::json!({ "path": "work:/bin.dat", "content_base64": "AAH+/w==" })),
                req_call(5, "nexus_drive_diff", serde_json::json!({ "path": "work:/bin.dat" })),
                req_call(6, "nexus_drive_diff", serde_json::json!({ "path": "work:/docs/a.txt", "base_path": "work:/docs/a.txt" })),
                req_call(7, "nexus_drive_diff", serde_json::json!({ "path": "work:/docs/a.txt", "base": second, "base_path": "work:/a.txt" })),
            ],
        )
        .await;
        let d = ok(&r[1]);
        assert_eq!((d["status"].as_str(), d["base"]["at"].as_str(), d["at"].as_str()), (Some("modified"), Some(first.as_str()), Some(second.as_str())), "{d}");
        assert!(d["diff"].as_str().unwrap().contains("-two\n+TWO\n"), "{d}");
        // 新的一边看旧提交、旧的一边是当前提交：方向反过来。
        assert!(ok(&r[2])["diff"].as_str().unwrap().contains("-TWO\n+two\n"), "{}", r[2]);
        let b = ok(&r[4]);
        assert_eq!((b["status"].as_str(), b["binary"].as_bool()), (Some("added"), Some(true)), "{b}");
        assert!(b.get("diff").is_none(), "二进制不给逐行比较：{b}");
        assert_eq!(ok(&r[5])["status"], "same", "同一个文件和自己比");
        // 现在的 docs/a.txt（bee）和第二次提交里的 a.txt 比。
        let x = ok(&r[6]);
        assert_eq!((x["base"]["path"].as_str(), x["base"]["at"].as_str()), (Some("work:/a.txt"), Some(second.as_str())), "{x}");
        assert!(x["diff"].as_str().unwrap().contains("+bee\n\\ No newline at end of file\n"), "{x}");
    },
}

// R198：分叉时经 MCP 同步、合并，再用 base_path 对比冲突副本。
scenario! {
    name: mcp_drive_sync_merge_and_compare_conflict_copy,
    covers: "R198",
    nodes: ["laptop", "anchor", "desktop"],
    real: yes,
    run: |w: World| async move {
        w.network("laptop", &["anchor", "desktop"]).await;
        w.cli_ok("anchor", &["drive", "serve", "on"]).await;
        w.cli_ok("laptop", &["drive", "create", "work"]).await;
        w.cli_with_stdin("laptop", &["drive", "put", "work:/shared.txt", "--json"], b"base\n").await;
        w.cli_ok("laptop", &["drive", "commit", "work", "-m", "base"]).await;

        // 新设备第一次打开工作区：经 MCP 同步。
        let r = mcp(&w, "desktop", &[], &[req_init(1), req_call(2, "nexus_drive_sync", serde_json::json!({ "ws": "work" }))]).await;
        assert_eq!(ok(&r[1])["state"], "pulled", "{}", r[1]);

        w.cli_with_stdin("laptop", &["drive", "put", "work:/shared.txt", "--json"], b"from laptop\n").await;
        assert_eq!(w.cli_ok("laptop", &["drive", "commit", "work", "-m", "laptop edit"]).await["sync"]["state"], "pushed");
        w.cli_with_stdin("desktop", &["drive", "put", "work:/shared.txt", "--json"], b"from desktop\n").await;
        assert_eq!(w.cli_ok("desktop", &["drive", "commit", "work", "-m", "desktop edit"]).await["sync"]["state"], "diverged");

        let r = mcp(
            &w,
            "desktop",
            &[],
            &[
                req_init(1),
                req_call(2, "nexus_drive_sync", serde_json::json!({ "ws": "work" })),
                req_call(3, "nexus_drive_merge", serde_json::json!({ "ws": "work" })),
                req_call(4, "nexus_drive_diff", serde_json::json!({
                    "path": "work:/shared.txt",
                    "base_path": "work:/shared.txt.conflict-laptop"
                })),
                req_call(5, "nexus_drive_log", serde_json::json!({ "ws": "work" })),
                req_call(6, "nexus_drive_merge", serde_json::json!({ "ws": "work" })),
            ],
        )
        .await;
        assert_eq!(ok(&r[1])["state"], "diverged", "{}", r[1]);
        let m = ok(&r[2]);
        assert_eq!(m["conflicts"], serde_json::json!(["shared.txt"]), "{m}");
        assert_eq!(m["sync"]["state"], "pushed", "{m}");
        let d = ok(&r[3]);
        assert_eq!((d["status"].as_str(), d["base"]["at"].as_str()), (Some("modified"), None), "冲突副本在工作树里：{d}");
        assert!(d["diff"].as_str().unwrap().contains("-from laptop\n+from desktop\n"), "{d}");
        assert!(ok(&r[4])["commits"][0]["message"].as_str().unwrap().contains("合并"), "{}", r[4]);
        assert_eq!(err_kind(&r[5]), "invalid_state", "没有分叉时合并报错");
    },
}

// R198：只读的 agent 能看历史和对比，不能建目录、移动、同步或合并。
scenario! {
    name: mcp_drive_new_tools_follow_agent_grants,
    covers: "R198",
    nodes: ["laptop", "home"],
    real: yes,
    run: |w: World| async move {
        w.network("laptop", &["home"]).await;
        w.cli_ok("laptop", &["drive", "create", "work"]).await;
        w.cli_with_stdin("laptop", &["drive", "put", "work:/readme.md", "--json"], b"v1\n").await;
        w.cli_ok("laptop", &["drive", "commit", "work", "-m", "first"]).await;
        w.cli_with_stdin("laptop", &["drive", "put", "work:/readme.md", "--json"], b"v2\n").await;
        let cred = w
            .cli_ok("laptop", &["agent", "issue", "--label", "reader", "--grant", "drive.read@laptop/drive/work", "--ttl", "1h"])
            .await["credential"]
            .as_str()
            .unwrap()
            .to_string();
        let r = mcp(
            &w,
            "laptop",
            &["--agent", &cred],
            &[
                req_init(1),
                req_call(2, "nexus_drive_log", serde_json::json!({ "ws": "work" })),
                req_call(3, "nexus_drive_diff", serde_json::json!({ "path": "work:/readme.md" })),
                req_call(4, "nexus_drive_mkdir", serde_json::json!({ "path": "work:/new" })),
                req_call(5, "nexus_drive_mv", serde_json::json!({ "from": "work:/readme.md", "to": "work:/moved.md" })),
                req_call(6, "nexus_drive_sync", serde_json::json!({ "ws": "work" })),
                req_call(7, "nexus_drive_merge", serde_json::json!({ "ws": "work" })),
            ],
        )
        .await;
        assert_eq!(ok(&r[1])["commits"].as_array().unwrap().len(), 1);
        assert!(ok(&r[2])["diff"].as_str().unwrap().contains("-v1\n+v2\n"), "{}", r[2]);
        for (i, tool) in [(3, "mkdir"), (4, "mv"), (5, "sync"), (6, "merge")] {
            assert_eq!(err_kind(&r[i]), "denied", "只读 agent 不能 {tool}：{}", r[i]);
        }
        // 什么都没被改动。
        let ls = w.cli_ok("laptop", &["drive", "ls", "work:/"]).await;
        let names: Vec<&str> = ls["entries"].as_array().unwrap().iter().map(|e| e["name"].as_str().unwrap()).collect();
        assert_eq!(names, vec!["readme.md"], "{ls}");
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
