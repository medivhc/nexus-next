//! Drive：发现存储设备上的工作区，删除、改名、归档（R220–R223）。
//! 功能点见 docs/feature-points/drive-workspace-manage.md。

use nexus_testkit::{scenario, World};

async fn setup(w: &World) {
    w.network("laptop", &["anchor", "desktop"]).await;
    let v = w.cli_ok("anchor", &["drive", "serve", "on"]).await;
    assert_eq!(v["serving"], true, "{v}");
}

/// 在 laptop 上建一个提交过、复制到 anchor 的工作区。
async fn committed(w: &World, ws: &str) -> String {
    w.cli_ok("laptop", &["drive", "create", ws]).await;
    let p = format!("{ws}:/a.txt");
    w.cli_with_stdin("laptop", &["drive", "put", &p, "--json"], b"alpha").await;
    let c = w.cli_ok("laptop", &["drive", "commit", ws, "-m", "first"]).await;
    assert_eq!(c["sync"]["state"], "pushed", "{c}");
    c["commit"].as_str().unwrap().to_string()
}

fn entry<'a>(v: &'a serde_json::Value, ws: &str) -> Option<&'a serde_json::Value> {
    v["workspaces"].as_array().unwrap().iter().find(|x| x["name"] == ws)
}

async fn names(w: &World, node: &str) -> Vec<String> {
    let v = w.cli_ok(node, &["drive", "ls"]).await;
    v["workspaces"].as_array().unwrap().iter().map(|x| x["name"].as_str().unwrap().to_string()).collect()
}

scenario! {
    name: new_device_discovers_workspaces_on_storage,
    covers: "R220",
    nodes: ["laptop", "anchor", "desktop"],
    real: yes,
    run: |w: World| async move {
        setup(&w).await;
        let commit = committed(&w, "work").await;

        // desktop 本机还没有 work：普通 ls 看不到，ls --remote 能看到存储设备上的。
        assert!(!names(&w, "desktop").await.contains(&"work".to_string()));
        let v = w.cli_ok("desktop", &["drive", "ls", "--remote"]).await;
        let e = entry(&v, "work").expect("ls --remote 列出存储设备上的 work");
        assert_eq!(e["local"], false, "{v}");
        assert_eq!(e["copies"][0]["device"], "anchor", "{v}");
        assert_eq!(e["copies"][0]["head"].as_str(), Some(commit.as_str()), "{v}");
        assert_eq!(v["unreachable"].as_array().map(Vec::len), Some(0), "{v}");
        let text = w.cli("desktop", &["drive", "ls", "--remote"]).await;
        assert!(text.stdout.contains("nexus drive sync work"), "{}", text.stdout);

        // 拿到名字之后就能 sync。
        assert_eq!(w.cli_ok("desktop", &["drive", "sync", "work"]).await["state"], "pulled");
        let v = w.cli_ok("desktop", &["drive", "ls", "--remote"]).await;
        assert_eq!(entry(&v, "work").unwrap()["local"], true, "{v}");

        // 存储设备离线：本机的照常列出，离线的设备写进 unreachable。
        w.take_offline("anchor");
        let v = w.cli_ok("laptop", &["drive", "ls", "--remote"]).await;
        assert!(entry(&v, "work").is_some(), "{v}");
        assert!(v["unreachable"].as_array().unwrap().iter().any(|x| x.as_str().unwrap().starts_with("anchor")), "{v}");
        // 不带 --remote 的 ls 不问别的设备，和以前一样。
        assert!(names(&w, "laptop").await.contains(&"work".to_string()));
    },
}

scenario! {
    name: delete_needs_confirmation_and_removes_everywhere,
    covers: "R221",
    nodes: ["laptop", "anchor", "desktop"],
    real: yes,
    run: |w: World| async move {
        setup(&w).await;
        committed(&w, "old").await;

        // 不带 --confirm 是用法错误，名字对不上是输入错误：都什么都不删。
        assert_eq!(w.cli("laptop", &["drive", "delete", "old"]).await.code, 102);
        assert_eq!(w.cli("laptop", &["drive", "delete", "old", "--confirm", "olde"]).await.code, 107);
        assert!(names(&w, "laptop").await.contains(&"old".to_string()));

        // 有没提交的改动：拒绝，除非 --force。
        w.cli_with_stdin("laptop", &["drive", "put", "old:/b.txt", "--json"], b"beta").await;
        assert_eq!(w.cli("laptop", &["drive", "delete", "old", "--confirm", "old"]).await.code, 106);
        let v = w.cli_ok("laptop", &["drive", "delete", "old", "--confirm", "old", "--force"]).await;
        assert_eq!(v["action"], "deleted", "{v}");
        assert_eq!(v["devices"], serde_json::json!(["anchor"]), "{v}");

        // 本机和存储设备上都没了；新设备也发现不到。
        assert!(!names(&w, "laptop").await.contains(&"old".to_string()));
        assert!(!names(&w, "anchor").await.contains(&"old".to_string()));
        let v = w.cli_ok("desktop", &["drive", "ls", "--remote"]).await;
        assert!(entry(&v, "old").is_none(), "{v}");
        // 再删一次：找不到。
        assert_eq!(w.cli("laptop", &["drive", "delete", "old", "--confirm", "old"]).await.code, 109);

        // 存储设备离线时不删：什么都没改。
        committed(&w, "keep").await;
        w.take_offline("anchor");
        assert_eq!(w.cli("laptop", &["drive", "delete", "keep", "--confirm", "keep"]).await.code, 108);
        assert!(names(&w, "laptop").await.contains(&"keep".to_string()));
    },
}

scenario! {
    name: delete_local_copy_only,
    covers: "R221",
    nodes: ["laptop", "anchor", "desktop"],
    real: yes,
    run: |w: World| async move {
        setup(&w).await;
        committed(&w, "work").await;
        w.cli_ok("desktop", &["drive", "sync", "work"]).await;

        // desktop 只删自己的副本，存储设备和 laptop 上的不动。
        let v = w.cli_ok("desktop", &["drive", "delete", "work", "--confirm", "work", "--local"]).await;
        assert_eq!((v["action"].as_str(), v["devices"].as_array().map(Vec::len)), (Some("deleted"), Some(0)), "{v}");
        assert!(!names(&w, "desktop").await.contains(&"work".to_string()));
        assert!(names(&w, "anchor").await.contains(&"work".to_string()));
        assert!(names(&w, "laptop").await.contains(&"work".to_string()));

        // 只在本机、没有别的副本：--local 会丢数据，拒绝。
        w.cli_ok("anchor", &["drive", "serve", "off"]).await;
        w.cli_ok("laptop", &["drive", "create", "solo"]).await;
        w.cli_with_stdin("laptop", &["drive", "put", "solo:/x", "--json"], b"x").await;
        w.cli_ok("laptop", &["drive", "commit", "solo", "-m", "x"]).await;
        assert_eq!(w.cli("laptop", &["drive", "delete", "solo", "--confirm", "solo", "--local"]).await.code, 106);
        assert!(names(&w, "laptop").await.contains(&"solo".to_string()));
    },
}

scenario! {
    name: rename_on_this_device_and_storage,
    covers: "R222",
    nodes: ["laptop", "anchor", "desktop"],
    real: yes,
    run: |w: World| async move {
        setup(&w).await;
        let commit = committed(&w, "draft").await;
        committed(&w, "taken").await;

        // 新名字已被占用：拒绝（和 create 一样是输入错误），两边都不动。
        assert_eq!(w.cli("laptop", &["drive", "rename", "draft", "taken"]).await.code, 107);
        assert!(names(&w, "anchor").await.contains(&"draft".to_string()));

        let v = w.cli_ok("laptop", &["drive", "rename", "draft", "final"]).await;
        assert_eq!(v["action"], "renamed", "{v}");
        assert_eq!(v["devices"], serde_json::json!(["anchor"]), "{v}");
        for node in ["laptop", "anchor"] {
            let n = names(&w, node).await;
            assert!(n.contains(&"final".to_string()) && !n.contains(&"draft".to_string()), "{node}: {n:?}");
        }
        // 内容和历史跟着走：新设备用新名字取回。
        assert_eq!(w.cli("laptop", &["drive", "cat", "final:/a.txt"]).await.stdout, "alpha");
        assert_eq!(w.cli_ok("desktop", &["drive", "sync", "final"]).await["state"], "pulled");
        let v = w.cli_ok("desktop", &["drive", "ls"]).await;
        assert_eq!(entry(&v, "final").unwrap()["head"].as_str(), Some(commit.as_str()), "{v}");
        // 改名后还能继续提交、推送。
        w.cli_with_stdin("laptop", &["drive", "put", "final:/b.txt", "--json"], b"beta").await;
        assert_eq!(w.cli_ok("laptop", &["drive", "commit", "final", "-m", "more"]).await["sync"]["state"], "pushed");

        // --local 只改本机的名字。
        let v = w.cli_ok("desktop", &["drive", "rename", "final", "mine", "--local"]).await;
        assert_eq!(v["devices"].as_array().map(Vec::len), Some(0), "{v}");
        assert!(names(&w, "desktop").await.contains(&"mine".to_string()));
        assert!(names(&w, "anchor").await.contains(&"final".to_string()));

        // 名字不合法、和原名相同：输入错误。
        assert_eq!(w.cli("laptop", &["drive", "rename", "final", "a:b"]).await.code, 107);
        assert_ne!(w.cli("laptop", &["drive", "rename", "final", "final"]).await.code, 0);
    },
}

scenario! {
    name: archived_workspace_is_read_only,
    covers: "R223",
    nodes: ["laptop", "anchor", "desktop"],
    real: yes,
    run: |w: World| async move {
        setup(&w).await;
        committed(&w, "2025").await;
        w.cli_ok("desktop", &["drive", "sync", "2025"]).await;

        let v = w.cli_ok("laptop", &["drive", "archive", "2025"]).await;
        assert_eq!((v["action"].as_str(), v["devices"].clone()), (Some("archived"), serde_json::json!(["anchor"])), "{v}");
        let v = w.cli_ok("laptop", &["drive", "ls", "--remote"]).await;
        let e = entry(&v, "2025").unwrap();
        assert_eq!((e["archived"].as_bool(), e["copies"][0]["archived"].as_bool()), (Some(true), Some(true)), "{v}");
        assert!(w.cli("laptop", &["drive", "ls"]).await.stdout.contains("已归档"));

        // 归档后还能读，不能改。
        assert_eq!(w.cli("laptop", &["drive", "cat", "2025:/a.txt"]).await.stdout, "alpha");
        assert_eq!(w.cli_with_stdin("laptop", &["drive", "put", "2025:/b.txt", "--json"], b"b").await.code, 106);
        // 别的设备上没归档的副本能改本地，但存储设备不再接收它的提交。
        w.cli_with_stdin("desktop", &["drive", "put", "2025:/c.txt", "--json"], b"c").await;
        let c = w.cli_ok("desktop", &["drive", "commit", "2025", "-m", "late"]).await;
        assert_ne!(c["sync"]["state"], "pushed", "{c}");

        // 取消归档后恢复。
        assert_eq!(w.cli_ok("laptop", &["drive", "archive", "2025", "--off"]).await["action"], "unarchived");
        w.cli_with_stdin("laptop", &["drive", "put", "2025:/b.txt", "--json"], b"b").await;
        assert_eq!(w.cli_ok("laptop", &["drive", "commit", "2025", "-m", "b"]).await["sync"]["state"], "pushed");
    },
}

scenario! {
    name: agents_cannot_manage_workspaces,
    covers: "R220, R221, R222, R223",
    nodes: ["laptop", "anchor", "desktop"],
    real: yes,
    run: |w: World| async move {
        setup(&w).await;
        committed(&w, "work").await;
        committed(&w, "secret").await;
        let reader = w.cli_ok("laptop", &["agent", "issue", "--label", "r", "--grant", "drive.read@*/drive/work", "--ttl", "4h"]).await["credential"]
            .as_str()
            .unwrap()
            .to_string();
        for args in [
            vec!["drive", "delete", "work", "--confirm", "work"],
            vec!["drive", "rename", "work", "w2"],
            vec!["drive", "archive", "work"],
        ] {
            let mut a = vec!["--agent", reader.as_str()];
            a.extend(args.iter());
            assert_eq!(w.cli("laptop", &a).await.code, 105, "{args:?}");
        }
        // agent 的 ls --remote 只看得到有授权的工作区。
        let v = w.cli_ok("laptop", &["--agent", &reader, "drive", "ls", "--remote"]).await;
        assert!(entry(&v, "work").is_some(), "{v}");
        assert!(entry(&v, "secret").is_none(), "{v}");
        assert!(names(&w, "anchor").await.contains(&"work".to_string()));
    },
}
