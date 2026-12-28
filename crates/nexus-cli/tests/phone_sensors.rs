//! 手机传感器（R141）：手机逐项向指定 agent 开放拍照、短录音和单次定位，agent 按次调用，每次本人在手机上放行。
//! 功能点见 docs/feature-points/agent-phone.md 的「R141 实现」。
//!
//! phone 是被借用传感器的手机（普通成员设备），laptop 是管理设备，agent `cam` 在 laptop 上运行。
//! 手机 App 这个采集方由命令行 `nexus sensor host poll/fulfil` 扮演（假传感器），与 Android 外壳走同一条本机控制通道。

use nexus_testkit::{scenario, World};
use serde_json::{json, Value};
use std::time::Duration;

fn json(text: &str) -> Value {
    serde_json::from_str(text).unwrap_or_else(|e| panic!("输出不是合法的 JSON（{e}）：{text:?}"))
}

fn error_line(stderr: &str) -> Value {
    serde_json::from_str(stderr.lines().last().unwrap_or_default()).unwrap_or(Value::Null)
}

async fn issue(w: &World, label: &str, grants: &[&str]) -> String {
    let mut args = vec!["agent", "issue", "--label", label, "--ttl", "4h"];
    for g in grants {
        args.extend(["--grant", g]);
    }
    w.cli_ok("laptop", &args).await["credential"].as_str().expect("应当输出凭据").to_string()
}

/// agent 在 laptop 上请 phone 采集，返回 (退出码, 标准输出 JSON, 标准错误最后一行)。
async fn capture(w: &World, cred: &str, kind: &str, extra: &[&str]) -> (i32, Value, Value) {
    let mut args = vec!["--agent", cred, "sensor", "capture", "phone", kind, "--json"];
    args.extend_from_slice(extra);
    let out = w.cli("laptop", &args).await;
    let v = if out.stdout.trim().is_empty() { Value::Null } else { json(out.stdout.trim()) };
    (out.code, v, error_line(&out.stderr))
}

/// 假传感器报到一次。
async fn host_poll(w: &World, available: &str) -> Vec<Value> {
    let v = w.cli_ok("phone", &["sensor", "host", "poll", "--available", available]).await;
    v["jobs"].as_array().cloned().unwrap_or_default()
}

/// 假传感器一直报到，直到取到一个任务。
async fn host_take(w: &World, available: &str) -> Value {
    for _ in 0..150 {
        if let Some(job) = host_poll(w, available).await.into_iter().next() {
            return job;
        }
        w.run_for(Duration::from_millis(200)).await;
    }
    panic!("一直没有取到采集任务");
}

/// 在 phone 上等到出现一张审批单（期间假传感器保持在线）。
async fn phone_ticket(w: &World, available: &str) -> Value {
    for _ in 0..150 {
        host_poll(w, available).await;
        let v = w.cli_ok("phone", &["approval", "ls"]).await;
        if let Some(first) = v["approvals"].as_array().and_then(|a| a.first()) {
            return first.clone();
        }
        w.run_for(Duration::from_millis(200)).await;
    }
    panic!("phone 上一直没有出现审批单");
}

fn temp_file(dir: &std::path::Path, name: &str, bytes: &[u8]) -> String {
    let path = dir.join(name);
    std::fs::write(&path, bytes).unwrap();
    path.display().to_string()
}

async fn sensor_audit(w: &World, label: &str) -> Vec<(String, String, Option<String>)> {
    let v = w.cli_ok("phone", &["audit"]).await;
    v["events"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|e| e["principal"]["label"] == label && e["capability"].as_str().is_some_and(|c| c.starts_with("sensor.")))
        .map(|e| {
            (e["capability"].as_str().unwrap().to_string(), e["outcome"].as_str().unwrap().to_string(), e["reason"].as_str().map(str::to_string))
        })
        .collect()
}

scenario! {
    name: sensors_are_off_by_default_and_fail_at_once,
    covers: "R141",
    nodes: ["laptop", "phone"],
    real: yes,
    run: |w: World| async move {
        w.network("laptop", &["phone"]).await;
        let cred = issue(&w, "cam", &["sensor.*@phone"]).await;
        // 采集方在线、三项都能采集：默认关闭时仍然立即失败，手机上不出现审批单。
        host_poll(&w, "photo,audio,location").await;
        let v = w.cli_ok("phone", &["sensor", "status"]).await;
        assert_eq!(v["kinds"].as_array().unwrap().iter().filter(|k| k["enabled"] == true).count(), 0, "{v}");
        for kind in ["photo", "audio", "location"] {
            let (code, out, err) = capture(&w, &cred, kind, &[]).await;
            assert_eq!(code, 105, "{kind}: {out} {err}");
            assert_eq!(err["error"], "denied", "{err}");
            assert!(err["message"].as_str().unwrap().contains("没有开放"), "{err}");
        }
        let v = w.cli_ok("phone", &["approval", "ls"]).await;
        assert!(v["approvals"].as_array().unwrap().is_empty(), "{v}");

        // 打开了但没对这个 agent 开放：同样立即失败并说明。
        w.cli_ok("phone", &["sensor", "set", "location", "on", "--allow", "other"]).await;
        let (code, _, err) = capture(&w, &cred, "location", &[]).await;
        assert_eq!(code, 105);
        assert!(err["message"].as_str().unwrap().contains("没有对 agent cam 开放"), "{err}");

        // 证书没有 sensor 授权的 agent：即使手机开放给它也拒绝。
        let plain = issue(&w, "plain", &["node.info@phone"]).await;
        w.cli_ok("phone", &["sensor", "set", "location", "--allow", "plain"]).await;
        let (code, _, err) = capture(&w, &plain, "location", &[]).await;
        assert_eq!(code, 105, "{err}");
        // 本人（不带 agent 凭据）也不能借用：传感器只按次借给 agent。
        let out = w.cli("laptop", &["sensor", "capture", "phone", "location", "--json"]).await;
        assert_eq!(out.code, 107, "{}", out.stderr);
        // agent 不能改手机的设置，也不能扮演采集方。
        let out = w.cli("phone", &["--agent", &cred, "sensor", "set", "photo", "on"]).await;
        assert_eq!(out.code, 105, "{}", out.stderr);
        let out = w.cli("phone", &["--agent", &cred, "sensor", "host", "poll"]).await;
        assert_eq!(out.code, 105, "{}", out.stderr);

        let events = sensor_audit(&w, "cam").await;
        assert!(events.iter().any(|e| e.0 == "sensor.location" && e.1 == "deny"), "{events:?}");
    },
}

scenario! {
    name: location_is_captured_once_after_approval_on_the_phone,
    covers: "R141",
    nodes: ["laptop", "phone"],
    real: yes,
    run: |w: World| async move {
        w.network("laptop", &["phone"]).await;
        let cred = issue(&w, "cam", &["sensor.*@phone"]).await;
        w.cli_ok("phone", &["sensor", "set", "location", "on", "--allow", "cam"]).await;
        host_poll(&w, "location").await;

        let agent = capture(&w, &cred, "location", &[]);
        let phone = async {
            let t = phone_ticket(&w, "location").await;
            assert_eq!((t["agent"].as_str(), t["capability"].as_str()), (Some("cam"), Some("sensor.location")), "{t}");
            assert!(t["detail"].as_str().unwrap().contains("定位（一次）"), "{t}");
            let id = t["id"].as_str().unwrap().to_string();
            // 只在手机上：管理设备看不到也裁决不了。
            let v = w.cli_ok("laptop", &["approval", "ls"]).await;
            assert!(v["approvals"].as_array().unwrap().is_empty(), "管理设备不应看到手机传感器的审批单：{v}");
            let out = w.cli("laptop", &["approval", "approve", &id, "--node", "phone"]).await;
            assert_eq!(out.code, 109, "{}", out.stderr);
            // 不能限时放行，也不能记住拒绝。
            let out = w.cli("phone", &["approval", "approve", &id, "--ttl", "10m"]).await;
            assert_eq!(out.code, 107, "{}", out.stderr);
            w.cli_ok("phone", &["approval", "approve", &id]).await;
            let job = host_take(&w, "location").await;
            assert_eq!((job["kind"].as_str(), job["agent"].as_str()), (Some("location"), Some("cam")), "{job}");
            w.cli_ok("phone", &["sensor", "host", "fulfil", job["id"].as_str().unwrap(), "--location", "31.2304,121.4737,12.5"]).await;
            // 结果只交一次：再交是 NotFound。
            let again = w.cli("phone", &["sensor", "host", "fulfil", job["id"].as_str().unwrap(), "--location", "1,1,1"]).await;
            assert_eq!(again.code, 109, "{}", again.stderr);
        };
        let ((code, v, err), ()) = tokio::join!(agent, phone);
        assert_eq!(code, 0, "{err}");
        assert_eq!((v["kind"].as_str(), v["node"].as_str(), v["lat_e7"].as_i64()), (Some("location"), Some("phone"), Some(312_304_000)), "{v}");
        assert_eq!(v["accuracy_m"], 12.5, "{v}");

        // 没有记住：下一次照样要放行；这次本人拒绝。
        let agent = capture(&w, &cred, "location", &[]);
        let phone = async {
            let t = phone_ticket(&w, "location").await;
            w.cli_ok("phone", &["approval", "deny", t["id"].as_str().unwrap(), "--note", "现在不行"]).await;
        };
        let ((code, _, err), ()) = tokio::join!(agent, phone);
        assert_eq!(code, 105, "{err}");
        assert_eq!(err["error"], "denied_by_user", "{err}");
        assert!(w.cli_ok("phone", &["approval", "rules"]).await["rules"].as_array().unwrap().is_empty());

        let events = sensor_audit(&w, "cam").await;
        assert!(events.contains(&("sensor.location".into(), "approved".into(), None)), "{events:?}");
        assert!(events.iter().any(|e| e.2.as_deref() == Some("denied_by_user")), "{events:?}");
    },
}

scenario! {
    name: photo_and_audio_over_mcp_and_failures_do_not_queue,
    covers: "R141",
    nodes: ["laptop", "phone"],
    real: yes,
    run: |w: World| async move {
        w.network("laptop", &["phone"]).await;
        let cred = issue(&w, "cam", &["sensor.*@phone"]).await;
        w.cli_ok("phone", &["sensor", "set", "photo", "on", "--allow", "cam"]).await;
        w.cli_ok("phone", &["sensor", "set", "audio", "on", "--allow", "cam"]).await;

        // App 不在可采集状态（没有摄像头/不在运行）：立即失败，不开审批单。
        host_poll(&w, "location").await;
        let (code, _, err) = capture(&w, &cred, "photo", &[]).await;
        assert_eq!(code, 106, "{err}");
        assert!(err["message"].as_str().unwrap().contains("不能拍照"), "{err}");
        assert!(w.cli_ok("phone", &["approval", "ls"]).await["approvals"].as_array().unwrap().is_empty());

        // MCP 拍照：照片作为 image 内容交回。
        // 仿真与真实用例可在同一进程并行运行，每次场景都需要独立文件目录。
        let fixture_dir = tempfile::Builder::new().prefix("nexus-r141-").tempdir().unwrap();
        let jpeg = [0xff, 0xd8, 0xff, 0xe0, 1, 2, 3];
        let photo = temp_file(fixture_dir.path(), "photo.jpg", &jpeg);
        let input = format!(
            "{}\n{}\n",
            json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}}}),
            json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "phone_capture_photo", "arguments": {"node": "phone", "reason": "看看白板"}}})
        );
        host_poll(&w, "photo,audio").await;
        let mcp_args = ["--agent", cred.as_str(), "mcp"];
        let agent = w.cli_with_stdin("laptop", &mcp_args, input.as_bytes());
        let phone = async {
            let t = phone_ticket(&w, "photo,audio").await;
            assert!(t["detail"].as_str().unwrap().contains("拍照（一张）"), "{t}");
            assert_eq!(t["reason"], "看看白板", "{t}");
            w.cli_ok("phone", &["approval", "approve", t["id"].as_str().unwrap()]).await;
            let job = host_take(&w, "photo,audio").await;
            w.cli_ok("phone", &["sensor", "host", "fulfil", job["id"].as_str().unwrap(), "--file", &photo, "--mime", "image/jpeg"]).await;
        };
        let (out, ()) = tokio::join!(agent, phone);
        assert_eq!(out.code, 0, "{}", out.stderr);
        let reply = json(out.stdout.lines().nth(1).unwrap());
        let result = &reply["result"];
        assert_eq!(result["isError"], false, "{reply}");
        let image = result["content"].as_array().unwrap().iter().find(|c| c["type"] == "image").expect("应当有 image 内容").clone();
        assert_eq!((image["mimeType"].as_str(), image["data"].as_str()), (Some("image/jpeg"), Some("/9j/4AECAw==")), "{image}");
        assert_eq!(result["structuredContent"]["bytes"], 7, "{result}");
        assert!(result["structuredContent"].get("data_base64").is_none(), "{result}");

        // 录音时长有上限。
        let (code, _, err) = capture(&w, &cred, "audio", &["--seconds", "31"]).await;
        assert_eq!(code, 107, "{err}");

        // 采集方交回超长的录音：agent 得到失败，不拿到数据。
        let agent = capture(&w, &cred, "audio", &["--seconds", "2"]);
        let phone = async {
            let t = phone_ticket(&w, "photo,audio").await;
            assert!(t["detail"].as_str().unwrap().contains("最长 2 秒"), "{t}");
            w.cli_ok("phone", &["approval", "approve", t["id"].as_str().unwrap()]).await;
            let job = host_take(&w, "photo,audio").await;
            assert_eq!(job["maxMs"], 2000, "{job}");
            let clip = temp_file(fixture_dir.path(), "clip.m4a", &[0, 0, 0, 24]);
            let out = w.cli("phone", &["sensor", "host", "fulfil", job["id"].as_str().unwrap(), "--file", &clip, "--mime", "audio/mp4", "--duration-ms", "9000"]).await;
            assert_eq!(out.code, 107, "{}", out.stderr);
        };
        let ((code, _, err), ()) = tokio::join!(agent, phone);
        assert_eq!(code, 106, "{err}");

        // 一次调用在等待中时，另一次立即失败（不排队）；等待期间本人关掉这一项，放行后也不采集。
        let first = capture(&w, &cred, "photo", &[]);
        let phone = async {
            let t = phone_ticket(&w, "photo,audio").await;
            let (code, _, err) = capture(&w, &cred, "audio", &[]).await;
            assert_eq!(code, 106, "{err}");
            assert!(err["message"].as_str().unwrap().contains("不排队"), "{err}");
            w.cli_ok("phone", &["sensor", "set", "photo", "off"]).await;
            w.cli_ok("phone", &["approval", "approve", t["id"].as_str().unwrap()]).await;
        };
        let ((code, _, err), ()) = tokio::join!(first, phone);
        assert_eq!(code, 105, "{err}");
        assert!(err["message"].as_str().unwrap().contains("没有开放拍照"), "{err}");

        // 撤销 agent 后立即失败。
        w.cli_ok("laptop", &["agent", "revoke", "cam"]).await;
        w.run_for(Duration::from_secs(1)).await;
        host_poll(&w, "photo,audio").await;
        let (code, _, err) = capture(&w, &cred, "audio", &[]).await;
        assert_eq!(code, 105, "{err}");
        assert!(w.cli_ok("phone", &["approval", "ls"]).await["approvals"].as_array().unwrap().is_empty());
    },
}

scenario! {
    name: management_page_sets_sensors_and_inbox_marks_per_call_tickets,
    covers: "R141",
    nodes: ["laptop", "phone"],
    sim: (pending "the native adapter opens an operating-system control endpoint"),
    real: yes,
    run: |w: World| async move {
        use nexus_cli::management::{query, Request};
        use nexus_cli::UnixCtl;
        w.network("laptop", &["phone"]).await;
        let cred = issue(&w, "cam", &["sensor.*@phone"]).await;
        let op = |v: Value| -> Request { serde_json::from_value(v).expect("management operation") };
        let phone = UnixCtl::new(&w.data_dir("phone"), None);

        // 默认全部关闭。
        let v = query(&phone, op(json!({"operation": "sensor_status"}))).await.expect("sensor_status");
        assert!(v["kinds"].as_array().unwrap().iter().all(|k| k["enabled"] == false && k["agents"] == json!([])), "{v}");
        // 打开定位并对 cam 开放；不合法的 agent 名被拒绝。
        let v = query(&phone, op(json!({"operation": "sensor_set", "kind": "location", "enabled": true, "agents": ["cam"]})))
            .await
            .expect("sensor_set");
        let loc = v["kinds"].as_array().unwrap().iter().find(|k| k["kind"] == "location").unwrap().clone();
        assert_eq!((loc["enabled"].as_bool(), loc["agents"].clone()), (Some(true), json!(["cam"])), "{v}");
        let bad = query(&phone, op(json!({"operation": "sensor_set", "kind": "location", "enabled": true, "agents": ["a b"]}))).await;
        assert!(bad.is_err());
        // 页面不能扮演采集方，也不能发起采集：白名单里没有这些操作。
        for bad in [json!({"operation": "sensor_host_poll"}), json!({"operation": "sensor_capture", "node": "phone"})] {
            assert!(serde_json::from_value::<Request>(bad).is_err());
        }

        // 收件箱里手机传感器的审批单标为按次（界面只给放行一次和拒绝），选限时放行被拒。
        host_poll(&w, "location").await;
        let agent = capture(&w, &cred, "location", &[]);
        let page = async {
            let t = phone_ticket(&w, "location").await;
            let v = query(&phone, op(json!({"operation": "inbox_list"}))).await.expect("inbox_list");
            let a = v["approvals"].as_array().unwrap().iter().find(|a| a["id"] == t["id"]).expect("收件箱里有这张单子").clone();
            assert_eq!(a["perCall"], true, "{a}");
            let ttl = query(&phone, op(json!({"operation": "inbox_decide", "node": "phone", "id": t["id"], "decision": {"kind": "ttl"}}))).await;
            assert!(ttl.is_err());
            query(&phone, op(json!({"operation": "inbox_decide", "node": "phone", "id": t["id"], "decision": {"kind": "deny", "note": ""}})))
                .await
                .expect("拒绝");
        };
        let ((code, _, err), ()) = tokio::join!(agent, page);
        assert_eq!(code, 105, "{err}");
    },
}
