//! Drive：删除工作区的登记（R259）。功能点见 docs/feature-points/drive-delete.md。

use nexus_testkit::{local_tree, scenario, World};

fn names(v: &serde_json::Value) -> Vec<String> {
    v["workspaces"].as_array().unwrap().iter().map(|x| x["name"].as_str().unwrap().to_string()).collect()
}

scenario! {
    name: deleting_a_workspace_drops_the_local_registration,
    covers: "R259",
    nodes: ["laptop"],
    real: yes,
    run: |w: World| async move {
        w.cli_ok("laptop", &["drive", "create", "work"]).await;
        let dir = local_tree(&[("a.txt", b"alpha"), ("src/b.rs", b"fn b() {}")]);
        w.cli_ok("laptop", &["drive", "import", dir.path().to_str().unwrap(), "work:/"]).await;

        // 有未提交的改动：拒绝，而且什么都没删。
        let out = w.cli("laptop", &["drive", "delete", "work"]).await;
        assert_eq!(out.code, 107, "{}", out.stderr);
        assert!(out.stderr.contains("未提交"), "{}", out.stderr);
        assert_eq!(w.cli("laptop", &["drive", "cat", "work:/a.txt"]).await.stdout, "alpha");

        // 提交之后可以删。
        w.cli_ok("laptop", &["drive", "commit", "work", "-m", "first"]).await;
        let v = w.cli_ok("laptop", &["drive", "delete", "work"]).await;
        assert_eq!(v["deleted"], "work");
        assert!(names(&w.cli_ok("laptop", &["drive", "ls"]).await).is_empty());
        assert_eq!(w.cli("laptop", &["drive", "ls", "work:/"]).await.code, 109, "工作区不存在");
        assert_eq!(w.cli("laptop", &["drive", "cat", "work:/a.txt"]).await.code, 109);
        assert_eq!(w.cli("laptop", &["drive", "status", "work"]).await.code, 109);
        // 再删一次：没有这个工作区。
        assert_eq!(w.cli("laptop", &["drive", "delete", "work"]).await.code, 109);
        // 名字可以重新用。
        w.cli_ok("laptop", &["drive", "create", "work"]).await;

        // --force：未提交的改动一起丢掉。
        w.cli_with_stdin("laptop", &["drive", "put", "work:/x", "--json"], b"x").await;
        assert_eq!(w.cli("laptop", &["drive", "delete", "work"]).await.code, 107);
        let v = w.cli_ok("laptop", &["drive", "delete", "work", "--force"]).await;
        assert_eq!(v["deleted"], "work");
        assert!(names(&w.cli_ok("laptop", &["drive", "ls"]).await).is_empty());

        // 命令行的说法和 JSON 一致。
        w.cli_ok("laptop", &["drive", "create", "bench"]).await;
        let text = w.cli("laptop", &["drive", "delete", "bench"]).await;
        assert_eq!(text.code, 0);
        assert!(text.stdout.contains("已删除工作区 bench"), "{}", text.stdout);
    },
}

scenario! {
    name: deleting_on_the_storage_device_is_visible_to_everyone,
    covers: "R259",
    nodes: ["laptop", "anchor"],
    real: yes,
    run: |w: World| async move {
        w.network("laptop", &["anchor"]).await;
        w.cli_ok("anchor", &["drive", "serve", "on"]).await;
        w.cli_ok("laptop", &["drive", "create", "shared"]).await;
        let dir = local_tree(&[("a.txt", b"alpha")]);
        w.cli_ok("laptop", &["drive", "import", dir.path().to_str().unwrap(), "shared:/"]).await;
        let c = w.cli_ok("laptop", &["drive", "commit", "shared", "-m", "first"]).await;
        assert_eq!(c["sync"]["state"], "pushed", "{c}");
        assert_eq!(w.cli("anchor", &["drive", "cat", "shared:/a.txt"]).await.stdout, "alpha");

        // 在线但关闭存储服务并不是删除，保留上次确认的远端提交。
        w.cli_ok("anchor", &["drive", "serve", "off"]).await;
        let unavailable = w.cli_ok("laptop", &["drive", "sync", "shared"]).await;
        assert_eq!(unavailable["state"], "offline", "{unavailable}");
        assert_eq!(unavailable["remote"], c["commit"], "{unavailable}");
        w.cli_ok("anchor", &["drive", "serve", "on"]).await;
        let same = w.cli_ok("laptop", &["drive", "sync", "shared"]).await;
        assert_eq!(same["state"], "same", "{same}");

        // 在存储设备上删掉：名册里没有了，内容读不到。
        let v = w.cli_ok("anchor", &["drive", "delete", "shared"]).await;
        assert_eq!(v["deleted"], "shared");
        assert_eq!(w.cli("anchor", &["drive", "ls", "shared:/"]).await.code, 109);
        assert!(!names(&w.cli_ok("laptop", &["drive", "ls"]).await).is_empty(), "laptop 的登记还在");

        // laptop 再同步：存储设备在线但没有这个工作区，报「没有了」而不是「连不上」。
        let s = w.cli_ok("laptop", &["drive", "sync", "shared"]).await;
        assert_eq!(s["state"], "missing", "{s}");
        assert!(s["message"].as_str().unwrap().contains("已经没有工作区"), "{s}");
        assert_eq!(s["head"], c["commit"], "{s}");
        assert!(s["remote"].is_null(), "{s}");
        let location = w.cli_ok("laptop", &["drive", "where", "shared:/a.txt"]).await;
        assert_eq!(location["synced"], false, "{location}");
        let text = w.cli("laptop", &["drive", "sync", "shared"]).await;
        assert!(text.stdout.contains("存储设备上已经没有这个工作区"), "{}", text.stdout);
        // 本机副本照旧可读。
        assert_eq!(w.cli("laptop", &["drive", "cat", "shared:/a.txt"]).await.stdout, "alpha");

        // 本机也可以把登记删掉；之后存储设备上再查还是空的。
        let v = w.cli_ok("laptop", &["drive", "delete", "shared"]).await;
        assert_eq!(v["deleted"], "shared");
        assert!(names(&w.cli_ok("laptop", &["drive", "ls"]).await).is_empty());
        assert_eq!(w.cli("laptop", &["drive", "cat", "shared:/a.txt"]).await.code, 109);
    },
}

scenario! {
    name: missing_replica_does_not_hide_known_heads_or_confuse_unavailable_storage,
    covers: "R259, R230",
    nodes: ["laptop", "anchor", "desktop", "nas"],
    real: yes,
    run: |w: World| async move {
        w.network("laptop", &["anchor", "desktop", "nas"]).await;
        for device in ["anchor", "desktop", "nas"] {
            w.cli_ok(device, &["drive", "serve", "on"]).await;
        }
        let created = w.cli_ok("laptop", &["drive", "create", "mixed"]).await;
        assert_eq!(created["replicas"].as_array().map(Vec::len), Some(3), "{created}");
        let dir = local_tree(&[("a.txt", b"alpha")]);
        w.cli_ok("laptop", &["drive", "import", dir.path().to_str().unwrap(), "mixed:/"]).await;
        let c = w.cli_ok("laptop", &["drive", "commit", "mixed", "-m", "first"]).await;
        assert_eq!(c["sync"]["state"], "pushed", "{c}");
        for device in ["anchor", "desktop", "nas"] {
            assert_eq!(w.cli(device, &["drive", "cat", "mixed:/a.txt"]).await.stdout, "alpha");
        }

        // No confirmed head or missing registration: unavailable, not deleted.
        w.take_offline("nas");
        for device in ["anchor", "desktop"] {
            w.cli_ok(device, &["drive", "serve", "off"]).await;
        }
        let unavailable = w.cli_ok("laptop", &["drive", "sync", "mixed"]).await;
        assert_eq!(unavailable["state"], "offline", "{unavailable}");
        assert_eq!(unavailable["remote"], c["commit"], "{unavailable}");

        // One known head must take precedence over another reachable missing replica.
        for device in ["anchor", "desktop"] {
            w.cli_ok(device, &["drive", "serve", "on"]).await;
        }
        w.cli_ok("anchor", &["drive", "delete", "mixed"]).await;
        let known = w.cli_ok("laptop", &["drive", "sync", "mixed"]).await;
        assert_eq!(known["state"], "same", "{known}");
        assert_eq!(known["remote"], c["commit"], "{known}");
        assert_eq!(w.cli("anchor", &["drive", "ls", "mixed:/"]).await.code, 109);

        // With no remaining known head, explicitly missing is distinct from
        // the offline and non-serving observations. This says nothing about
        // the inaccessible devices and never deletes the local copy.
        w.cli_ok("desktop", &["drive", "serve", "off"]).await;
        let v = w.cli_ok("laptop", &["drive", "replica", "ls", "mixed"]).await;
        let states: std::collections::BTreeMap<_, _> = v["replicas"].as_array().unwrap().iter()
            .map(|r| (r["device"].as_str().unwrap(), r["state"].as_str().unwrap())).collect();
        assert_eq!(states, std::collections::BTreeMap::from([
            ("anchor", "missing"), ("desktop", "not_serving"), ("nas", "offline")
        ]), "{v}");
        let missing = w.cli_ok("laptop", &["drive", "sync", "mixed"]).await;
        assert_eq!(missing["state"], "missing", "{missing}");
        assert_eq!(missing["head"], c["commit"], "{missing}");
        assert!(missing["remote"].is_null(), "{missing}");
        assert_eq!(w.cli("laptop", &["drive", "cat", "mixed:/a.txt"]).await.stdout, "alpha");
    },
}
