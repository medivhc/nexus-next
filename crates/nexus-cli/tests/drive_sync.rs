//! Drive：跨设备同步与授权（M4.2）。功能点见 docs/feature-points/M4.2.md。

use nexus_testkit::{local_tree, pseudo_random, scenario, World};

async fn setup(w: &World) {
    w.network("laptop", &["anchor", "desktop"]).await;
    let v = w.cli_ok("anchor", &["drive", "serve", "on"]).await;
    assert_eq!(v["serving"], true, "{v}");
}

async fn head(w: &World, node: &str, ws: &str) -> Option<String> {
    let v = w.cli_ok(node, &["drive", "ls"]).await;
    v["workspaces"].as_array().unwrap().iter().find(|x| x["name"] == ws).and_then(|x| x["head"].as_str().map(str::to_string))
}

scenario! {
    name: commits_are_replicated_to_the_storage_device,
    covers: "R50, R52",
    nodes: ["laptop", "anchor", "desktop"],
    real: yes,
    run: |w: World| async move {
        setup(&w).await;
        w.cli_ok("laptop", &["drive", "create", "work"]).await;
        assert!(head(&w, "anchor", "work").await.is_none());
        assert!(w.cli_ok("anchor", &["drive", "ls"]).await["workspaces"].as_array().unwrap().iter().any(|x| x["name"] == "work"), "anchor 知道 work");

        let dir = local_tree(&[("a.txt", b"alpha"), ("src/b.rs", b"fn b() {}")]);
        w.cli_ok("laptop", &["drive", "import", dir.path().to_str().unwrap(), "work:/"]).await;
        let wh = w.cli_ok("laptop", &["drive", "where", "work:/"]).await;
        assert_eq!((wh["synced"].as_bool(), wh["uncommitted"].as_u64()), (Some(false), Some(2)), "{wh}");

        let c = w.cli_ok("laptop", &["drive", "commit", "work", "-m", "first"]).await;
        assert_eq!(c["sync"]["state"], "pushed", "{c}");
        let commit = c["commit"].as_str().unwrap().to_string();
        assert_eq!(head(&w, "anchor", "work").await.as_deref(), Some(commit.as_str()));
        assert_eq!(w.cli("anchor", &["drive", "cat", "work:/src/b.rs"]).await.stdout, "fn b() {}");

        let wh = w.cli_ok("laptop", &["drive", "where", "work:/"]).await;
        assert_eq!(wh["replicas"], serde_json::json!(["anchor"]));
        assert_eq!((wh["synced"].as_bool(), wh["uncommitted"].as_u64()), (Some(true), Some(0)), "{wh}");
        assert_eq!((wh["total_bytes"].as_u64(), wh["local_bytes"].as_u64()), (Some(14), Some(14)));

        // 没有存储设备时：只在本机。
        w.cli_ok("anchor", &["drive", "serve", "off"]).await;
        w.cli_ok("laptop", &["drive", "create", "solo"]).await;
        w.cli_with_stdin("laptop", &["drive", "put", "solo:/x", "--json"], b"x").await;
        let c = w.cli_ok("laptop", &["drive", "commit", "solo", "-m", "x"]).await;
        assert_eq!(c["sync"]["state"], "local", "{c}");
        let wh = w.cli_ok("laptop", &["drive", "where", "solo:/x"]).await;
        assert_eq!((wh["replicas"].as_array().map(Vec::len), wh["synced"].as_bool()), (Some(0), Some(false)));
        let text = w.cli("laptop", &["drive", "where", "solo:/x"]).await;
        assert!(text.stdout.contains("只在本机"), "{}", text.stdout);
        // 指定的副本必须开着 serve。
        assert_eq!(w.cli("laptop", &["drive", "create", "other", "--replica", "anchor"]).await.code, 106);
        assert_eq!(w.cli("laptop", &["drive", "create", "other", "--replica", "nobody"]).await.code, 103);
    },
}

scenario! {
    name: other_devices_read_on_demand,
    covers: "R48, R50, R52",
    nodes: ["laptop", "anchor", "desktop"],
    real: yes,
    run: |w: World| async move {
        setup(&w).await;
        let big = pseudo_random(4 * 1024 * 1024, 11);
        let dir = local_tree(&[("big.bin", &big), ("readme.md", b"# hello\n")]);
        w.cli_ok("laptop", &["drive", "create", "data"]).await;
        w.cli_ok("laptop", &["drive", "import", dir.path().to_str().unwrap(), "data:/"]).await;
        let commit = w.cli_ok("laptop", &["drive", "commit", "data", "-m", "data"]).await["commit"].as_str().unwrap().to_string();

        // desktop 还没有 data：sync 时从存储设备找到它，取回历史和目录结构，不取内容。
        assert_eq!(w.cli("desktop", &["drive", "ls", "data:/"]).await.code, 109);
        let s = w.cli_ok("desktop", &["drive", "sync", "data"]).await;
        assert_eq!(s["state"], "pulled", "{s}");
        assert_eq!(head(&w, "desktop", "data").await.as_deref(), Some(commit.as_str()));
        assert_eq!(w.cli_ok("desktop", &["drive", "ls", "data:/"]).await["entries"].as_array().unwrap().len(), 2);
        let wh = w.cli_ok("desktop", &["drive", "where", "data:/"]).await;
        assert_eq!((wh["total_bytes"].as_u64(), wh["local_bytes"].as_u64()), (Some(big.len() as u64 + 8), Some(0)), "{wh}");
        assert_eq!(wh["synced"], true);

        // laptop 关机：desktop 从 anchor 取。只取覆盖这一段的块。
        w.take_offline("laptop");
        let out = w.cli("desktop", &["drive", "cat", "data:/big.bin", "--offset", "2000000", "--length", "1000"]).await;
        assert_eq!(out.code, 0, "{}", out.stderr);
        assert!(out.stdout_raw == big[2_000_000..2_001_000]);
        let local = w.cli_ok("desktop", &["drive", "where", "data:/big.bin"]).await["local_bytes"].as_u64().unwrap();
        assert!(local > 0 && local <= 2 * 256 * 1024, "只应取到一两块：{local}");
        assert_eq!(w.cli("desktop", &["drive", "cat", "data:/readme.md"]).await.stdout, "# hello\n");
        // 存储设备也停了：本机已有的照样能读，没有的报告取不到。
        w.take_offline("anchor");
        assert_eq!(w.cli("desktop", &["drive", "cat", "data:/readme.md"]).await.stdout, "# hello\n");
        assert_eq!(w.cli("desktop", &["drive", "cat", "data:/big.bin", "--offset", "0", "--length", "10"]).await.code, 108);
    },
}

scenario! {
    name: diverged_heads_are_reported_and_merged,
    covers: "R50, R286",
    nodes: ["laptop", "anchor", "desktop"],
    real: yes,
    run: |w: World| async move {
        setup(&w).await;
        w.cli_ok("laptop", &["drive", "create", "work"]).await;
        let dir = local_tree(&[("shared.txt", b"base"), ("lap.txt", b"l0"), ("desk.txt", b"d0")]);
        w.cli_ok("laptop", &["drive", "import", dir.path().to_str().unwrap(), "work:/"]).await;
        w.cli_ok("laptop", &["drive", "commit", "work", "-m", "base"]).await;
        assert_eq!(w.cli_ok("desktop", &["drive", "sync", "work"]).await["state"], "pulled");

        // 两边各改各的，也都改了 shared.txt。
        w.cli_with_stdin("laptop", &["drive", "put", "work:/lap.txt", "--json"], b"l1").await;
        w.cli_with_stdin("laptop", &["drive", "put", "work:/shared.txt", "--json"], b"from laptop").await;
        let lap = w.cli_ok("laptop", &["drive", "commit", "work", "-m", "laptop edit"]).await;
        assert_eq!(lap["sync"]["state"], "pushed");
        let lap_commit = lap["commit"].as_str().unwrap().to_string();

        w.cli_with_stdin("desktop", &["drive", "put", "work:/desk.txt", "--json"], b"d1").await;
        w.cli_with_stdin("desktop", &["drive", "put", "work:/shared.txt", "--json"], b"from desktop").await;
        let desk = w.cli_ok("desktop", &["drive", "commit", "work", "-m", "desktop edit"]).await;
        assert_eq!(desk["sync"]["state"], "diverged", "{desk}");
        let desk_commit = desk["commit"].as_str().unwrap().to_string();
        assert_eq!(head(&w, "anchor", "work").await.as_deref(), Some(lap_commit.as_str()), "存储设备的头不被覆盖");
        let s = w.cli_ok("desktop", &["drive", "sync", "work"]).await;
        assert_eq!((s["state"].as_str(), s["head"].as_str(), s["remote"].as_str()), (Some("diverged"), Some(desk_commit.as_str()), Some(lap_commit.as_str())), "{s}");
        assert_eq!(head(&w, "desktop", "work").await.as_deref(), Some(desk_commit.as_str()), "本机的头不变");

        let m = w.cli_ok("desktop", &["drive", "merge", "work"]).await;
        assert_eq!(m["conflicts"], serde_json::json!(["shared.txt"]), "{m}");
        assert_eq!(m["sync"]["state"], "pushed", "{m}");
        let merged = m["commit"].as_str().unwrap().to_string();
        assert_eq!(head(&w, "anchor", "work").await.as_deref(), Some(merged.as_str()));
        let cat = |p: &'static str| {
            let w = &w;
            async move { w.cli("desktop", &["drive", "cat", p]).await.stdout }
        };
        assert_eq!(cat("work:/lap.txt").await, "l1");
        assert_eq!(cat("work:/desk.txt").await, "d1");
        assert_eq!(cat("work:/shared.txt").await, "from desktop");
        assert_eq!(cat("work:/shared.txt.conflict-laptop").await, "from laptop");
        let log = w.cli_ok("desktop", &["drive", "log", "work"]).await;
        assert!(log["commits"][0]["message"].as_str().unwrap().contains("合并"), "{log}");
        let entries = log["commits"].as_array().unwrap();
        assert_eq!(entries.len(), 4, "{log}");
        assert_eq!(entries[0]["commit"], merged);
        assert!(entries[1..3].iter().any(|e| e["commit"] == lap_commit), "{log}");
        assert!(entries[1..3].iter().any(|e| e["commit"] == desk_commit), "{log}");
        assert_eq!(entries[3]["message"], "base", "{log}");
        assert_eq!(w.cli("desktop", &["drive", "status", "work", "--json"]).await.code, 0);

        // laptop 同步后快进到合并提交。
        let s = w.cli_ok("laptop", &["drive", "sync", "work"]).await;
        assert_eq!((s["state"].as_str(), s["head"].as_str()), (Some("pulled"), Some(merged.as_str())), "{s}");
        assert_eq!(w.cli("laptop", &["drive", "cat", "work:/desk.txt"]).await.stdout, "d1");
        assert_eq!(w.cli("laptop", &["drive", "merge", "work"]).await.code, 106, "没有分叉");
    },
}

scenario! {
    name: agents_need_grants_for_workspaces,
    covers: "R51",
    nodes: ["laptop", "anchor", "desktop"],
    real: yes,
    run: |w: World| async move {
        setup(&w).await;
        w.cli_ok("laptop", &["drive", "create", "work"]).await;
        w.cli_with_stdin("laptop", &["drive", "put", "work:/secret.txt", "--json"], b"s3cr3t").await;
        w.cli_ok("laptop", &["drive", "commit", "work", "-m", "s"]).await;
        w.cli_ok("laptop", &["drive", "create", "other"]).await;

        let issue = |label: &'static str, grants: &'static [&'static str]| {
            let w = &w;
            async move {
                let mut args = vec!["agent", "issue", "--label", label, "--ttl", "4h"];
                for g in grants {
                    args.extend(["--grant", g]);
                }
                w.cli_ok("laptop", &args).await["credential"].as_str().unwrap().to_string()
            }
        };
        let none = issue("nobody", &["drive.read@*/drive/other"]).await;
        let reader = issue("reader", &["drive.read@*/drive/work"]).await;

        assert_eq!(w.cli("laptop", &["--agent", &none, "drive", "cat", "work:/secret.txt"]).await.code, 105);
        let out = w.cli("laptop", &["--agent", &reader, "drive", "cat", "work:/secret.txt"]).await;
        assert_eq!((out.code, out.stdout.as_str()), (0, "s3cr3t"), "{}", out.stderr);
        let ls = w.cli("laptop", &["--agent", &reader, "drive", "ls", "--json"]).await;
        let names: Vec<String> = serde_json::from_str::<serde_json::Value>(&ls.stdout).unwrap()["workspaces"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| x["name"].as_str().unwrap().to_string())
            .collect();
        assert_eq!(names, vec!["work".to_string()], "只看到能读的工作区");
        assert_eq!(w.cli_with_stdin("laptop", &["--agent", &reader, "drive", "put", "work:/x"], b"x").await.code, 105, "只读");
        assert_eq!(w.cli("laptop", &["--agent", &reader, "drive", "commit", "work", "-m", "x"]).await.code, 105);
        assert_eq!(w.cli("laptop", &["--agent", &reader, "drive", "create", "mine"]).await.code, 105);

        let audit = w.cli_ok("laptop", &["audit"]).await;
        let events = audit["events"].as_array().unwrap();
        assert!(events.iter().any(|e| e["capability"] == "drive.read" && e["outcome"] == "allow"), "{audit}");
        assert!(events.iter().any(|e| e["capability"] == "drive.write" && e["outcome"] != "allow"), "{audit}");
        // 存储设备上也有设备推送时的审计。
        let audit = w.cli_ok("anchor", &["audit"]).await;
        assert!(audit["events"].as_array().unwrap().iter().any(|e| e["capability"] == "drive.write" && e["resource"] == "anchor/drive/work"), "{audit}");
    },
}

/// 工作区某个目录下的条目：(名字, 类型)，按名字排序。
async fn entries(w: &World, node: &str, path: &str) -> Vec<(String, String)> {
    let v = w.cli_ok(node, &["drive", "ls", path]).await;
    let mut out: Vec<(String, String)> = v["entries"]
        .as_array()
        .unwrap_or_else(|| panic!("ls {path} 应当返回 entries：{v}"))
        .iter()
        .map(|e| (e["name"].as_str().unwrap().to_string(), e["kind"].as_str().unwrap().to_string()))
        .collect();
    out.sort();
    out
}

/// 在工作区里留下一个空目录：命令行没有 mkdir，放一个文件再删掉，目录留下。
async fn empty_dir(w: &World, node: &str, ws: &str, dir: &str) {
    let file = format!("{ws}:/{dir}/.placeholder");
    w.cli_with_stdin(node, &["drive", "put", &file, "--json"], b"x").await;
    w.cli_ok(node, &["drive", "rm", &file]).await;
}

scenario! {
    name: merging_diverged_heads_keeps_empty_directories,
    covers: "R92",
    nodes: ["laptop", "anchor", "desktop"],
    real: yes,
    run: |w: World| async move {
        setup(&w).await;
        w.cli_ok("laptop", &["drive", "create", "work"]).await;
        for d in ["keep", "gone", "fill"] {
            empty_dir(&w, "laptop", "work", d).await;
        }
        w.cli_with_stdin("laptop", &["drive", "put", "work:/readme.txt", "--json"], b"base").await;
        w.cli_ok("laptop", &["drive", "commit", "work", "-m", "base"]).await;
        assert_eq!(w.cli_ok("desktop", &["drive", "sync", "work"]).await["state"], "pulled");
        let dir = |n: &str| (n.to_string(), "dir".to_string());
        let file = |n: &str| (n.to_string(), "file".to_string());
        assert_eq!(entries(&w, "desktop", "work:/").await, vec![dir("fill"), dir("gone"), dir("keep"), file("readme.txt")], "空目录随提交同步");

        // laptop：新建空目录 mine，删掉空目录 gone，往空目录 fill 里放文件。
        empty_dir(&w, "laptop", "work", "mine").await;
        w.cli_ok("laptop", &["drive", "rm", "-r", "work:/gone"]).await;
        w.cli_with_stdin("laptop", &["drive", "put", "work:/fill/new.txt", "--json"], b"o").await;
        assert_eq!(w.cli_ok("laptop", &["drive", "commit", "work", "-m", "laptop"]).await["sync"]["state"], "pushed");

        // desktop：同时新建空目录 theirs，也改一个文件。
        // （只新建空目录时 commit 报「没有可提交的改动」，所以带上一个文件改动。）
        empty_dir(&w, "desktop", "work", "theirs").await;
        w.cli_with_stdin("desktop", &["drive", "put", "work:/desk.txt", "--json"], b"d").await;
        let desk = w.cli_ok("desktop", &["drive", "commit", "work", "-m", "desktop"]).await;
        assert_eq!(desk["sync"]["state"], "diverged", "{desk}");
        assert_eq!(w.cli_ok("desktop", &["drive", "sync", "work"]).await["state"], "diverged");

        let m = w.cli_ok("desktop", &["drive", "merge", "work"]).await;
        assert_eq!(m["conflicts"], serde_json::json!([]), "只有目录变化，不应有冲突：{m}");
        assert_eq!(m["sync"]["state"], "pushed", "{m}");
        let want = vec![file("desk.txt"), dir("fill"), dir("keep"), dir("mine"), file("readme.txt"), dir("theirs")];
        assert_eq!(entries(&w, "desktop", "work:/").await, want, "一边新建的空目录在、一边删掉的不在、没人动的还在");
        assert_eq!(entries(&w, "desktop", "work:/fill").await, vec![file("new.txt")], "放进了文件的目录随文件存在");
        for d in ["keep", "mine", "theirs"] {
            assert_eq!(entries(&w, "desktop", &format!("work:/{d}")).await, Vec::<(String, String)>::new(), "{d} 仍是空目录");
        }

        // 另一台设备同步到合并结果，看到同样的目录。
        assert_eq!(w.cli_ok("laptop", &["drive", "sync", "work"]).await["state"], "pulled");
        assert_eq!(entries(&w, "laptop", "work:/").await, want);
    },
}


scenario! {
    name: workspace_discovery_is_read_only_and_distinguishes_unknown,
    covers: "R284 FP-R284-01",
    nodes: ["laptop", "anchor", "desktop"],
    real: yes,
    run: |w: World| async move {
        setup(&w).await;
        // New device has never synced any workspace. Online empty and non-serving are distinct.
        let v = w.cli_ok("desktop", &["drive", "discover"]).await;
        assert_eq!(v["nodes"][0], serde_json::json!({"device":"anchor","state":"serving","workspaces":[]}));
        assert_eq!(v["nodes"][1], serde_json::json!({"device":"laptop","state":"not_serving","workspaces":[]}));
        w.cli_ok("laptop", &["drive", "create", "shared"]).await;
        w.cli_with_stdin("laptop", &["drive", "put", "shared:/a", "--json"], b"hello").await;
        let c = w.cli_ok("laptop", &["drive", "commit", "shared", "-m", "fixed"]).await;
        let v = w.cli_ok("desktop", &["drive", "discover"]).await;
        assert_eq!(v["nodes"][0], serde_json::json!({"device":"anchor","state":"serving","workspaces":[{"name":"shared","head":c["commit"]}]}));
        assert_eq!(v["nodes"][1]["workspaces"], serde_json::json!([]));
        assert_eq!(w.cli_ok("desktop", &["drive", "ls"]).await["workspaces"], serde_json::json!([]));
        assert_eq!(w.cli("desktop", &["drive", "cat", "shared:/a"]).await.code, 109);

        // A valid agent that can do normal local reads may not elevate to the device identity.
        let cred = w.cli_ok("laptop", &["agent", "issue", "--label", "reader", "--ttl", "4h",
            "--grant", "drive.read@*/drive/shared"]).await["credential"].as_str().unwrap().to_string();
        assert_eq!(w.cli("desktop", &["--agent", &cred, "drive", "ls"]).await.code, 0);
        let denied = w.cli("desktop", &["--agent", &cred, "drive", "discover", "--json"]).await;
        assert_eq!(denied.code, 105, "{}", denied.stderr);
        assert!(denied.stdout.is_empty(), "{}", denied.stdout);

        // Device went offline: never replace this with "serving, no workspaces".
        w.take_offline("anchor");
        let v = w.cli_ok("desktop", &["drive", "discover"]).await;
        assert_eq!(v["nodes"][0]["state"], "unreachable");
        assert_eq!(v["nodes"][0]["workspaces"], serde_json::json!([]));
        assert_eq!(w.cli_ok("desktop", &["drive", "ls"]).await["workspaces"], serde_json::json!([]));
    },
}

scenario! {
    name: network_workspace_list_owner_partial_and_agent_local_only,
    covers: "R414",
    nodes: ["laptop", "anchor", "desktop"],
    real: yes,
    run: |w: World| async move {
        setup(&w).await;
        w.cli_ok("laptop", &["drive","create","remote-secret"]).await;
        w.cli_with_stdin("laptop", &["drive","put","remote-secret:/file","--json"],b"secret").await;
        let commit=w.cli_ok("laptop",&["drive","commit","remote-secret","-m","fixed"]).await["commit"].as_str().unwrap().to_string();
        w.cli_ok("desktop", &["drive","create","allowed"]).await;
        let owner=w.cli_ok("desktop",&["drive","ls"]).await;
        assert_eq!(owner["workspaces"].as_array().unwrap().iter().map(|w|w["name"].as_str().unwrap()).collect::<Vec<_>>(),["allowed"]);
        let remote=owner["network_workspaces"].as_array().unwrap().iter().find(|w|w["name"]=="remote-secret").unwrap();
        let holders=remote["holders"].as_array().unwrap();
        assert!(holders.iter().any(|h|h["device"]=="anchor"&&h["serving"]==true&&h["head"]==commit));
        assert!(holders.iter().any(|h|h["device"]=="laptop"&&h["serving"]==false&&h["head"]==commit));
        assert_eq!(owner["network_view"]["state"],"complete");
        let cred=w.cli_ok("laptop",&["agent","issue","--label","reader","--ttl","4h","--grant","drive.read@*/drive/allowed"]).await["credential"].as_str().unwrap().to_string();
        let agent=w.cli_ok("desktop",&["--agent",&cred,"drive","ls"]).await;
        assert_eq!(agent["workspaces"].as_array().unwrap().iter().map(|w|w["name"].as_str().unwrap()).collect::<Vec<_>>(),["allowed"]);
        assert!(agent.get("network_workspaces").is_none()&&agent.get("network_view").is_none());
        let serialized=agent.to_string();
        assert!(!serialized.contains("remote-secret")&&!serialized.contains(&commit)&&!serialized.contains("anchor")&&!serialized.contains("laptop"));
        assert_eq!(w.cli("desktop",&["--agent",&cred,"drive","discover"]).await.code,105);
        // Listing never registers or syncs the remote-only workspace.
        assert_eq!(w.cli("desktop",&["drive","cat","remote-secret:/file"]).await.code,109);
        w.take_offline("anchor");
        let partial=w.cli_ok("desktop",&["drive","ls"]).await;
        assert_eq!(partial["network_view"]["state"],"partial");
        let peer=partial["network_view"]["peers"].as_array().unwrap().iter().find(|p|p["device"]=="anchor").unwrap();
        assert_ne!(peer["state"],"observed");assert!(peer["serving"].is_null());
        assert!(!partial["network_workspaces"].as_array().unwrap().iter().flat_map(|w|w["holders"].as_array().unwrap()).any(|h|h["device"]=="anchor"));
        assert_eq!(partial["workspaces"].as_array().unwrap().iter().map(|w|w["name"].as_str().unwrap()).collect::<Vec<_>>(),["allowed"]);
    },
}

/// 签发一个能读写工作区 work 的 agent，返回它的凭据。
async fn drive_agent(w: &World, label: &str) -> String {
    let args = ["agent", "issue", "--label", label, "--ttl", "4h", "--grant", "drive.read@*/drive/work", "--grant", "drive.write@*/drive/work"];
    w.cli_ok("laptop", &args).await["credential"].as_str().unwrap().to_string()
}

/// 某个调用方（`None` 是人）看到的未提交改动：路径，排好序。
async fn pending(w: &World, agent: Option<&str>) -> Vec<String> {
    let mut args = Vec::new();
    if let Some(a) = agent {
        args.extend(["--agent", a]);
    }
    args.extend(["drive", "status", "work"]);
    let v = w.cli_ok("laptop", &args).await;
    let mut out: Vec<String> = v["changes"].as_array().unwrap().iter().map(|c| c["path"].as_str().unwrap().to_string()).collect();
    out.sort();
    out
}

scenario! {
    name: agents_on_one_device_keep_their_changes_apart,
    covers: "R199 FP-R199-01 FP-R199-02 FP-R199-03 FP-R199-08 FP-R199-09",
    nodes: ["laptop"],
    real: yes,
    run: |w: World| async move {
        w.network("laptop", &[]).await;
        w.cli_ok("laptop", &["drive", "create", "work"]).await;
        w.cli_with_stdin("laptop", &["drive", "put", "work:/base.txt"], b"base").await;
        w.cli_ok("laptop", &["drive", "commit", "work", "-m", "base"]).await;
        let a = drive_agent(&w, "writer-a").await;
        let b = drive_agent(&w, "writer-b").await;

        // 人还没提交的草稿：agent 能读到，但不会被 agent 提交。
        w.cli_with_stdin("laptop", &["drive", "put", "work:/draft.txt"], b"draft").await;
        let out = w.cli("laptop", &["--agent", &a, "drive", "cat", "work:/draft.txt"]).await;
        assert_eq!((out.code, out.stdout.as_str()), (0, "draft"), "{}", out.stderr);

        assert_eq!(w.cli_with_stdin("laptop", &["--agent", &a, "drive", "put", "work:/a.txt"], b"from a").await.code, 0);
        assert_eq!(w.cli_with_stdin("laptop", &["--agent", &b, "drive", "put", "work:/b.txt"], b"from b").await.code, 0);

        // 每个 agent 只看到自己的改动；人看不到 agent 还没提交的改动，但知道谁有。
        assert_eq!(pending(&w, Some(&a)).await, ["a.txt"]);
        assert_eq!(pending(&w, Some(&b)).await, ["b.txt"]);
        assert_eq!(pending(&w, None).await, ["draft.txt"]);
        assert_eq!(w.cli("laptop", &["--agent", &b, "drive", "cat", "work:/a.txt"]).await.code, 109, "看不到别的 agent 没提交的文件");
        assert_eq!(w.cli("laptop", &["drive", "cat", "work:/a.txt"]).await.code, 109);
        let ls = w.cli_ok("laptop", &["drive", "ls"]).await;
        let mut agents: Vec<(String, u64)> = ls["workspaces"][0]["agents"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| (x["agent"].as_str().unwrap().to_string(), x["changes"].as_u64().unwrap()))
            .collect();
        agents.sort();
        assert_eq!(agents, [("writer-a".to_string(), 1), ("writer-b".to_string(), 1)], "{ls}");
        let ls = w.cli_ok("laptop", &["--agent", &a, "drive", "ls"]).await;
        assert_eq!(ls["workspaces"][0]["agents"], serde_json::json!([]), "agent 看不到别的 agent：{ls}");

        // a 提交：只交 a.txt，提交记下是 a。
        let first = w.cli_ok("laptop", &["--agent", &a, "drive", "commit", "work", "-m", "a"]).await["commit"].as_str().unwrap().to_string();
        assert_eq!(w.cli("laptop", &["drive", "cat", "work:/a.txt", "--at", &first]).await.stdout, "from a");
        assert_eq!(w.cli("laptop", &["drive", "cat", "work:/b.txt", "--at", &first]).await.code, 109, "不带上 b 的半成品");
        assert_eq!(w.cli("laptop", &["drive", "cat", "work:/draft.txt", "--at", &first]).await.code, 109, "不带上人的草稿");
        assert_eq!(pending(&w, Some(&a)).await, Vec::<String>::new());
        assert_eq!(pending(&w, Some(&b)).await, ["b.txt"]);
        assert_eq!(pending(&w, None).await, ["draft.txt"], "人的草稿还在");
        assert_eq!(w.cli("laptop", &["drive", "cat", "work:/a.txt"]).await.stdout, "from a", "设备的工作树跟上新提交");

        let second = w.cli_ok("laptop", &["--agent", &b, "drive", "commit", "work", "-m", "b"]).await["commit"].as_str().unwrap().to_string();
        assert_eq!(w.cli("laptop", &["drive", "cat", "work:/a.txt", "--at", &second]).await.stdout, "from a");
        assert_eq!(w.cli("laptop", &["drive", "cat", "work:/b.txt", "--at", &second]).await.stdout, "from b");

        let log = w.cli_ok("laptop", &["drive", "log", "work"]).await;
        let who: Vec<(String, serde_json::Value)> = log["commits"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| (c["device"].as_str().unwrap().to_string(), c["agent"].clone()))
            .collect();
        assert_eq!(
            who,
            [
                ("laptop".to_string(), serde_json::json!("writer-b")),
                ("laptop".to_string(), serde_json::json!("writer-a")),
                ("laptop".to_string(), serde_json::Value::Null),
            ],
            "{log}"
        );
        let text = w.cli("laptop", &["drive", "log", "work"]).await.stdout;
        assert!(text.contains("laptop/writer-a"), "{text}");
    },
}

scenario! {
    name: two_agents_changing_one_file_get_a_conflict_not_a_lost_update,
    covers: "R199 FP-R199-04",
    nodes: ["laptop"],
    real: yes,
    run: |w: World| async move {
        w.network("laptop", &[]).await;
        w.cli_ok("laptop", &["drive", "create", "work"]).await;
        w.cli_with_stdin("laptop", &["drive", "put", "work:/plan.txt"], b"v0").await;
        w.cli_ok("laptop", &["drive", "commit", "work", "-m", "v0"]).await;
        let a = drive_agent(&w, "writer-a").await;
        let b = drive_agent(&w, "writer-b").await;
        w.cli_with_stdin("laptop", &["--agent", &a, "drive", "put", "work:/plan.txt"], b"a's plan").await;
        w.cli_with_stdin("laptop", &["--agent", &b, "drive", "put", "work:/plan.txt"], b"b's plan").await;
        w.cli_ok("laptop", &["--agent", &a, "drive", "commit", "work", "-m", "a"]).await;

        // b 提交时 plan.txt 已被 a 改过：不覆盖，b 的工作树搬到新头上，a 的版本另存。
        let out = w.cli("laptop", &["--agent", &b, "drive", "commit", "work", "-m", "b"]).await;
        assert_eq!(out.code, 106, "{}", out.stderr);
        assert!(out.stderr.contains("plan.txt"), "{}", out.stderr);
        assert_eq!(w.cli("laptop", &["drive", "cat", "work:/plan.txt"]).await.stdout, "a's plan");
        assert_eq!(w.cli("laptop", &["--agent", &b, "drive", "cat", "work:/plan.txt"]).await.stdout, "b's plan");
        assert_eq!(w.cli("laptop", &["--agent", &b, "drive", "cat", "work:/plan.txt.conflict-writer-a"]).await.stdout, "a's plan");

        // b 看过后合好再提交。
        w.cli_with_stdin("laptop", &["--agent", &b, "drive", "put", "work:/plan.txt"], b"merged plan").await;
        w.cli_ok("laptop", &["--agent", &b, "drive", "rm", "work:/plan.txt.conflict-writer-a"]).await;
        w.cli_ok("laptop", &["--agent", &b, "drive", "commit", "work", "-m", "b"]).await;
        assert_eq!(w.cli("laptop", &["drive", "cat", "work:/plan.txt"]).await.stdout, "merged plan");
        assert_eq!(w.cli("laptop", &["drive", "cat", "work:/plan.txt.conflict-writer-a"]).await.code, 109);
    },
}
