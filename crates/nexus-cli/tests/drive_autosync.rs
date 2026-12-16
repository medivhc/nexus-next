//! Drive：自动同步（R210）、改动对比（R211）、回到旧版本（R212）、冲突列表和处理（R213）、历史显示合并的两边（R214）。

use nexus_testkit::{scenario, World};
use serde_json::{json, Value};
use std::time::Duration;

async fn setup(w: &World) {
    w.network("laptop", &["anchor", "desktop"]).await;
    let v = w.cli_ok("anchor", &["drive", "serve", "on"]).await;
    assert_eq!(v["serving"], true, "{v}");
}

/// 手动同步的场景：关掉两台设备的自动同步，免得它在测试中途同步。
async fn manual(w: &World) {
    for n in ["laptop", "desktop"] {
        assert_eq!(w.cli_ok(n, &["drive", "autosync", "off"]).await["on"], false);
    }
}

async fn put(w: &World, node: &str, path: &str, body: &str) {
    let out = w.cli_with_stdin(node, &["drive", "put", path, "--json"], body.as_bytes()).await;
    assert_eq!(out.code, 0, "{}", out.stderr);
}

async fn cat(w: &World, node: &str, path: &str) -> Option<String> {
    let out = w.cli(node, &["drive", "cat", path]).await;
    (out.code == 0).then_some(out.stdout)
}

async fn commit(w: &World, node: &str, ws: &str, msg: &str) -> Value {
    w.cli_ok(node, &["drive", "commit", ws, "-m", msg]).await
}

async fn head(w: &World, node: &str, ws: &str) -> Option<String> {
    let v = w.cli_ok(node, &["drive", "ls"]).await;
    v["workspaces"].as_array().unwrap().iter().find(|x| x["name"] == ws).and_then(|x| x["head"].as_str().map(str::to_string))
}

/// 等到条件成立；自动同步每 10 秒一次，最多等 40 秒。
async fn eventually(w: &World, what: &str, mut f: impl AsyncFnMut() -> bool) {
    for _ in 0..20 {
        if f().await {
            return;
        }
        w.run_for(Duration::from_secs(2)).await;
    }
    panic!("等不到：{what}");
}

scenario! {
    name: other_devices_follow_automatically,
    covers: "R210",
    nodes: ["laptop", "anchor", "desktop"],
    real: yes,
    run: |w: World| async move {
        setup(&w).await;
        let st = w.cli_ok("desktop", &["drive", "autosync"]).await;
        assert_eq!((st["on"].as_bool(), st["every_secs"].as_u64()), (Some(true), Some(10)), "默认开着：{st}");

        w.cli_ok("laptop", &["drive", "create", "work"]).await;
        put(&w, "laptop", "work:/a.txt", "v1").await;
        commit(&w, "laptop", "work", "v1").await;
        // 第一次在新设备上打开工作区仍用 sync；之后自动跟上。
        assert_eq!(w.cli_ok("desktop", &["drive", "sync", "work"]).await["state"], "pulled");

        put(&w, "laptop", "work:/a.txt", "v2").await;
        let lap = commit(&w, "laptop", "work", "v2").await;
        let v2 = lap["commit"].as_str().unwrap().to_string();
        // desktop 上未提交的改动（别的文件）带到新的头上。
        put(&w, "desktop", "work:/notes.txt", "draft").await;
        eventually(&w, "desktop 自动取回 v2", async || head(&w, "desktop", "work").await.as_deref() == Some(v2.as_str())).await;
        assert_eq!(cat(&w, "desktop", "work:/a.txt").await.as_deref(), Some("v2"));
        assert_eq!(cat(&w, "desktop", "work:/notes.txt").await.as_deref(), Some("draft"), "未提交的改动还在");
        let st = w.cli_ok("desktop", &["drive", "autosync"]).await;
        let ws = st["workspaces"].as_array().unwrap().iter().find(|x| x["ws"] == "work").cloned().unwrap_or_default();
        assert!(["pulled", "same"].contains(&ws["state"].as_str().unwrap_or("")), "{st}");
        let text = w.cli("desktop", &["drive", "autosync"]).await.stdout;
        assert!(text.contains("自动同步开着") && text.contains("work"), "{text}");

        // 两边分叉：本机没有未提交的改动时自动合并，再推上去；另一边也跟上。
        w.cli_ok("laptop", &["drive", "autosync", "off"]).await;
        w.cli_ok("desktop", &["drive", "rm", "work:/notes.txt"]).await;
        put(&w, "desktop", "work:/desk.txt", "d").await;
        let desk = commit(&w, "desktop", "work", "desk").await;
        assert_eq!(desk["sync"]["state"], "pushed", "{desk}");
        put(&w, "laptop", "work:/lap.txt", "l").await;
        let lap = commit(&w, "laptop", "work", "lap").await;
        assert_eq!(lap["sync"]["state"], "diverged", "{lap}");
        let lap_commit = lap["commit"].as_str().unwrap().to_string();
        assert_eq!(w.cli_ok("laptop", &["drive", "autosync", "on"]).await["on"], true);
        eventually(&w, "laptop 自动合并", async || {
            let log = w.cli_ok("laptop", &["drive", "log", "work"]).await;
            log["commits"][0]["parents"].as_array().map(Vec::len) == Some(2)
        })
        .await;
        let merged = head(&w, "laptop", "work").await.unwrap();
        assert_ne!(merged, lap_commit);
        assert_eq!(cat(&w, "laptop", "work:/desk.txt").await.as_deref(), Some("d"));
        assert_eq!(head(&w, "anchor", "work").await.as_deref(), Some(merged.as_str()), "合并提交推上去了");
        eventually(&w, "desktop 跟上合并", async || head(&w, "desktop", "work").await.as_deref() == Some(merged.as_str())).await;
        assert_eq!(cat(&w, "desktop", "work:/lap.txt").await.as_deref(), Some("l"));

        // 关掉以后不再自动同步，重启后也一样。
        assert_eq!(w.cli_ok("desktop", &["drive", "autosync", "off"]).await["on"], false);
        put(&w, "laptop", "work:/a.txt", "v3").await;
        let v3 = commit(&w, "laptop", "work", "v3").await["commit"].as_str().unwrap().to_string();
        w.run_for(Duration::from_secs(25)).await;
        assert_eq!(head(&w, "desktop", "work").await.as_deref(), Some(merged.as_str()), "关掉后不同步");
        let text = w.cli("desktop", &["drive", "autosync", "status"]).await.stdout;
        assert!(text.contains("自动同步关着"), "{text}");
        assert_eq!(w.cli_ok("desktop", &["drive", "sync", "work"]).await["head"].as_str(), Some(v3.as_str()), "手动同步照常");
    },
}

scenario! {
    name: sync_keeps_uncommitted_edits_and_lists_conflicts,
    covers: "R213, R211",
    nodes: ["laptop", "anchor", "desktop"],
    real: yes,
    run: |w: World| async move {
        setup(&w).await;
        manual(&w).await;
        w.cli_ok("laptop", &["drive", "create", "work"]).await;
        put(&w, "laptop", "work:/s.txt", "line1\nline2\nline3\n").await;
        commit(&w, "laptop", "work", "base").await;
        w.cli_ok("desktop", &["drive", "sync", "work"]).await;

        put(&w, "laptop", "work:/s.txt", "line1\nLAPTOP\nline3\n").await;
        commit(&w, "laptop", "work", "laptop edit").await;
        // desktop 还没提交就改了同一个文件：同步不再拒绝，本机的版本保留，取回的另存一份。
        put(&w, "desktop", "work:/s.txt", "line1\nDESK\nline3\n").await;
        let s = w.cli_ok("desktop", &["drive", "sync", "work"]).await;
        assert_eq!(s["state"], "pulled", "{s}");
        assert!(s["message"].as_str().unwrap().contains("conflicts"), "{s}");
        assert_eq!(cat(&w, "desktop", "work:/s.txt").await.as_deref(), Some("line1\nDESK\nline3\n"));
        assert_eq!(cat(&w, "desktop", "work:/s.txt.conflict-laptop").await.as_deref(), Some("line1\nLAPTOP\nline3\n"));

        let c = w.cli_ok("desktop", &["drive", "conflicts", "work"]).await;
        let list = c["conflicts"].as_array().unwrap();
        assert_eq!(list.len(), 1, "{c}");
        assert_eq!(
            (list[0]["path"].as_str(), list[0]["copy"].as_str(), list[0]["from"].as_str(), list[0]["kind"].as_str()),
            (Some("s.txt"), Some("s.txt.conflict-laptop"), Some("laptop"), Some("sync")),
            "{c}"
        );
        let text = w.cli("desktop", &["drive", "conflicts", "work"]).await.stdout;
        assert!(text.contains("s.txt  laptop 的版本在 s.txt.conflict-laptop"), "{text}");

        // 改动对比：两个版本之间。
        let d = w.cli_ok("desktop", &["drive", "diff", "work:/s.txt", "--with", "work:/s.txt.conflict-laptop"]).await;
        assert_eq!(d["files"][0]["hunks"][0]["lines"], json!([" line1", "-DESK", "+LAPTOP", " line3"]), "{d}");
        let text = w.cli("desktop", &["drive", "diff", "work:/s.txt", "--with", "work:/s.txt.conflict-laptop"]).await.stdout;
        assert!(text.contains("@@ -1,3 +1,3 @@\n line1\n-DESK\n+LAPTOP\n line3\n"), "{text}");
        // 默认：最近一次提交（取回的 laptop 版本）对工作树。
        let d = w.cli_ok("desktop", &["drive", "diff", "work:/"]).await;
        let files: Vec<(&str, &str)> = d["files"].as_array().unwrap().iter().map(|f| (f["path"].as_str().unwrap(), f["kind"].as_str().unwrap())).collect();
        assert_eq!(files, vec![("s.txt", "modified"), ("s.txt.conflict-laptop", "added")], "{d}");
        assert_eq!(d["files"][0]["hunks"][0]["lines"], json!([" line1", "-LAPTOP", "+DESK", " line3"]), "{d}");

        // 用对方的版本：副本移回原处。
        let r = w.cli_ok("desktop", &["drive", "resolve", "work:/s.txt", "--keep", "theirs"]).await;
        assert_eq!((r["path"].as_str(), r["kept"].as_str()), (Some("work:/s.txt"), Some("theirs")), "{r}");
        assert_eq!(cat(&w, "desktop", "work:/s.txt").await.as_deref(), Some("line1\nLAPTOP\nline3\n"));
        assert_eq!(cat(&w, "desktop", "work:/s.txt.conflict-laptop").await, None);
        assert_eq!(w.cli_ok("desktop", &["drive", "conflicts", "work"]).await["conflicts"], json!([]));
        assert_eq!(w.cli_ok("desktop", &["drive", "status", "work"]).await["changes"], json!([]), "和头一样了");
        assert_eq!(w.cli("desktop", &["drive", "resolve", "work:/s.txt", "--keep", "mine"]).await.code, 109, "没有冲突了");

        // 再来一次，这回留本机的版本：只删掉副本。
        put(&w, "laptop", "work:/s.txt", "L2\n").await;
        commit(&w, "laptop", "work", "laptop again").await;
        put(&w, "desktop", "work:/s.txt", "D2\n").await;
        w.cli_ok("desktop", &["drive", "sync", "work"]).await;
        w.cli_ok("desktop", &["drive", "resolve", "work:/s.txt.conflict-laptop", "--keep", "mine"]).await;
        assert_eq!(cat(&w, "desktop", "work:/s.txt").await.as_deref(), Some("D2\n"));
        assert_eq!(cat(&w, "desktop", "work:/s.txt.conflict-laptop").await, None);
        assert_eq!(w.cli_ok("desktop", &["drive", "conflicts", "work"]).await["conflicts"], json!([]));
        assert_eq!(w.cli("desktop", &["drive", "resolve", "work:/s.txt", "--keep", "both"]).await.code, nexus_cli::EXIT_USAGE, "参数不对");
    },
}

scenario! {
    name: merges_show_both_sides_and_old_versions_come_back,
    covers: "R214, R213, R212, R211",
    nodes: ["laptop", "anchor", "desktop"],
    real: yes,
    run: |w: World| async move {
        setup(&w).await;
        manual(&w).await;
        w.cli_ok("laptop", &["drive", "create", "work"]).await;
        put(&w, "laptop", "work:/shared.txt", "base\n").await;
        put(&w, "laptop", "work:/doc/keep.txt", "keep\n").await;
        let base = commit(&w, "laptop", "work", "base").await["commit"].as_str().unwrap().to_string();
        w.cli_ok("desktop", &["drive", "sync", "work"]).await;

        put(&w, "laptop", "work:/shared.txt", "from laptop\n").await;
        let lap = commit(&w, "laptop", "work", "laptop edit").await["commit"].as_str().unwrap().to_string();
        put(&w, "desktop", "work:/shared.txt", "from desktop\n").await;
        let desk = commit(&w, "desktop", "work", "desktop edit").await["commit"].as_str().unwrap().to_string();
        w.cli_ok("desktop", &["drive", "sync", "work"]).await;
        let m = w.cli_ok("desktop", &["drive", "merge", "work"]).await;
        let merged = m["commit"].as_str().unwrap().to_string();

        // 历史：合并的两边都在，合并提交标出两个父提交。
        let log = w.cli_ok("desktop", &["drive", "log", "work"]).await;
        let order: Vec<&str> = log["commits"].as_array().unwrap().iter().map(|c| c["commit"].as_str().unwrap()).collect();
        assert_eq!(order[0], merged);
        assert_eq!(order.len(), 4, "合并、两边各一次、base：{log}");
        assert!(order.contains(&lap.as_str()) && order.contains(&desk.as_str()), "{log}");
        assert_eq!(order[3], base);
        assert_eq!(log["commits"][0]["parents"], json!([desk, lap]), "{log}");
        let text = w.cli("desktop", &["drive", "log", "work"]).await.stdout;
        assert!(text.contains(&format!("（合并 {} + {}）", &desk[..12], &lap[..12])), "{text}");

        // 合并记下的冲突；另一台设备上从冲突副本的名字认出来。
        let c = w.cli_ok("desktop", &["drive", "conflicts", "work"]).await;
        assert_eq!((c["conflicts"][0]["path"].as_str(), c["conflicts"][0]["kind"].as_str()), (Some("shared.txt"), Some("merge")), "{c}");
        w.cli_ok("laptop", &["drive", "sync", "work"]).await;
        let c = w.cli_ok("laptop", &["drive", "conflicts", "work"]).await;
        assert_eq!(
            (c["conflicts"][0]["path"].as_str(), c["conflicts"][0]["copy"].as_str(), c["conflicts"][0]["kind"].as_str()),
            (Some("shared.txt"), Some("shared.txt.conflict-laptop"), Some("found")),
            "{c}"
        );

        // 两次提交之间的改动对比。
        let d = w.cli_ok("desktop", &["drive", "diff", "work:/", "--from", &base[..8], "--to", &merged[..8]]).await;
        assert_eq!((d["from"].as_str(), d["to"].as_str()), (Some(base.as_str()), Some(merged.as_str())), "{d}");
        let files: Vec<&str> = d["files"].as_array().unwrap().iter().map(|f| f["path"].as_str().unwrap()).collect();
        assert_eq!(files, vec!["shared.txt", "shared.txt.conflict-laptop"], "{d}");
        assert_eq!(d["files"][0]["hunks"][0]["lines"], json!(["-base", "+from desktop"]), "{d}");

        // 回到旧版本：一个文件、一个目录被删后恢复、整个工作区。
        let r = w.cli_ok("desktop", &["drive", "restore", "work:/shared.txt", "--at", &base[..8]]).await;
        assert_eq!((r["commit"].as_str(), r["changes"].as_u64()), (Some(base.as_str()), Some(1)), "{r}");
        assert_eq!(cat(&w, "desktop", "work:/shared.txt").await.as_deref(), Some("base\n"));
        w.cli_ok("desktop", &["drive", "rm", "work:/doc", "--recursive"]).await;
        w.cli_ok("desktop", &["drive", "restore", "work:/doc", "--at", &lap[..8]]).await;
        assert_eq!(cat(&w, "desktop", "work:/doc/keep.txt").await.as_deref(), Some("keep\n"));
        // base 里没有冲突副本：恢复整个工作区会删掉它。
        w.cli_ok("desktop", &["drive", "restore", "work:/", "--at", &base[..8]]).await;
        assert_eq!(cat(&w, "desktop", "work:/shared.txt.conflict-laptop").await, None);
        let st = w.cli_ok("desktop", &["drive", "status", "work"]).await;
        assert_eq!(st["changes"].as_array().unwrap().len(), 2, "{st}");
        assert_eq!(w.cli_ok("desktop", &["drive", "conflicts", "work"]).await["conflicts"], json!([]), "副本没了，冲突也就没了");
        let text = w.cli("desktop", &["drive", "restore", "work:/nothing.txt", "--at", &base[..8]]).await;
        assert_eq!(text.code, 109, "{}", text.stderr);
        assert_eq!(w.cli("desktop", &["drive", "restore", "work:/shared.txt", "--at", "zzzz"]).await.code, 107);
    },
}
