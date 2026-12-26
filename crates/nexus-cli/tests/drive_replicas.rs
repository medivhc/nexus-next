//! Drive：副本（R230）和存储设备之间的对齐（R232）。功能点见 docs/feature-points/drive-replicas.md。

use nexus_testkit::{pseudo_random, scenario, World};
use std::time::Duration;

async fn head(w: &World, node: &str, ws: &str) -> Option<String> {
    let v = w.cli_ok(node, &["drive", "ls"]).await;
    v["workspaces"].as_array().unwrap().iter().find(|x| x["name"] == ws).and_then(|x| x["head"].as_str().map(str::to_string))
}

async fn commit(w: &World, node: &str, ws: &str, file: &str, body: &[u8]) -> serde_json::Value {
    let path = format!("{ws}:/{file}");
    let out = w.cli_with_stdin(node, &["drive", "put", &path, "--json"], body).await;
    assert_eq!(out.code, 0, "{}", out.stderr);
    w.cli_ok(node, &["drive", "commit", ws, "-m", file]).await
}

fn states(v: &serde_json::Value) -> Vec<(String, String)> {
    v["replicas"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| (x["device"].as_str().unwrap().to_string(), x["state"].as_str().unwrap().to_string()))
        .collect()
}

fn pair(d: &str, s: &str) -> (String, String) {
    (d.to_string(), s.to_string())
}

scenario! {
    name: create_warns_when_replicas_are_few,
    covers: "R230 FP-R230-01 FP-R230-02",
    nodes: ["laptop", "anchor", "desktop"],
    real: yes,
    run: |w: World| async move {
        w.network("laptop", &["anchor", "desktop"]).await;
        // 没有存储设备：创建成功，但明确提醒只在本机。
        let v = w.cli_ok("laptop", &["drive", "create", "solo"]).await;
        assert_eq!(v["replicas"], serde_json::json!([]), "{v}");
        assert!(v["warning"].as_str().unwrap().contains("只在本机"), "{v}");
        let t = w.cli("laptop", &["drive", "create", "solo2"]).await;
        assert!(t.stdout.contains("提醒：solo2 只在本机"), "{}", t.stdout);

        // 一个存储设备：提醒只有一个副本，并说出可以加的设备。
        w.cli_ok("anchor", &["drive", "serve", "on"]).await;
        let v = w.cli_ok("laptop", &["drive", "create", "one"]).await;
        assert_eq!(v["replicas"], serde_json::json!(["anchor"]), "{v}");
        assert!(v["warning"].as_str().unwrap().contains("只有 anchor 一个副本"), "{v}");

        // 两个存储设备：不提醒。
        w.cli_ok("desktop", &["drive", "serve", "on"]).await;
        let v = w.cli_ok("laptop", &["drive", "create", "two"]).await;
        assert_eq!(v["replicas"].as_array().map(Vec::len), Some(2), "{v}");
        assert_eq!(v["warning"], "", "{v}");

        // 副本状态：都还没有提交；solo 可以加的设备列出来。
        let v = w.cli_ok("laptop", &["drive", "replica", "ls", "two"]).await;
        assert_eq!(states(&v).iter().map(|(_, s)| s.as_str()).collect::<Vec<_>>(), ["empty", "empty"], "{v}");
        let v = w.cli_ok("laptop", &["drive", "replica", "ls", "solo"]).await;
        assert_eq!(v["candidates"].as_array().map(Vec::len), Some(2), "{v}");
        let t = w.cli("laptop", &["drive", "replica", "ls", "solo"]).await;
        assert!(t.stdout.contains("可以加为副本的设备") && t.stdout.contains("提醒："), "{}", t.stdout);
    },
}

scenario! {
    name: replicas_can_be_added_and_removed,
    covers: "R230 FP-R230-03 FP-R230-04 FP-R230-05 FP-R230-06",
    nodes: ["laptop", "anchor", "desktop", "nas"],
    real: yes,
    run: |w: World| async move {
        w.network("laptop", &["anchor", "desktop", "nas"]).await;
        w.cli_ok("anchor", &["drive", "serve", "on"]).await;
        w.cli_ok("laptop", &["drive", "create", "work"]).await;
        // 用十六进制文本，cat 的输出可以直接比较。
        let big: Vec<u8> = pseudo_random(150 * 1024, 7).iter().flat_map(|b| format!("{b:02x}").into_bytes()).collect();
        let c = commit(&w, "laptop", "work", "big.bin", &big).await;
        assert_eq!(c["sync"]["state"], "pushed", "{c}");
        let c1 = c["commit"].as_str().unwrap().to_string();

        // desktop 只取了目录结构，没有内容；从它加副本：先从 anchor 取齐，再交给 nas。
        assert_eq!(w.cli_ok("desktop", &["drive", "sync", "work"]).await["state"], "pulled");
        assert_eq!(w.cli_ok("desktop", &["drive", "where", "work:/"]).await["local_bytes"], 0);
        w.cli_ok("nas", &["drive", "serve", "on"]).await;
        let v = w.cli_ok("desktop", &["drive", "replica", "ls", "work"]).await;
        assert_eq!(states(&v), [pair("anchor", "same")], "{v}");
        assert_eq!(v["candidates"], serde_json::json!(["nas"]), "{v}");
        let v = w.cli_ok("desktop", &["drive", "replica", "add", "work", "nas"]).await;
        assert_eq!(states(&v), [pair("anchor", "same"), pair("nas", "same")], "{v}");
        assert_eq!(v["warning"], "", "{v}");
        assert_eq!(head(&w, "nas", "work").await.as_deref(), Some(c1.as_str()));
        assert_eq!(w.cli("nas", &["drive", "cat", "work:/big.bin"]).await.stdout.as_bytes(), big.as_slice());
        // 已经是副本、本机、没开 serve 的设备都不能加。
        assert_ne!(w.cli("desktop", &["drive", "replica", "add", "work", "nas"]).await.code, 0);
        assert_ne!(w.cli("desktop", &["drive", "replica", "add", "work", "desktop"]).await.code, 0);
        assert_ne!(w.cli("laptop", &["drive", "replica", "add", "work", "desktop"]).await.code, 0);

        // 去掉副本：只剩本机时要 --force。
        let v = w.cli_ok("desktop", &["drive", "replica", "rm", "work", "anchor"]).await;
        assert_eq!(states(&v), [pair("nas", "same")], "{v}");
        assert!(v["warning"].as_str().unwrap().contains("只有 nas 一个副本"), "{v}");
        let r = w.cli("desktop", &["drive", "replica", "rm", "work", "nas"]).await;
        assert_ne!(r.code, 0);
        assert!(r.stderr.contains("--force"), "{}", r.stderr);
        let v = w.cli_ok("desktop", &["drive", "replica", "rm", "work", "nas", "--force"]).await;
        assert!(v["warning"].as_str().unwrap().contains("只在本机"), "{v}");
        // 去掉的副本上的内容还在。
        assert_eq!(head(&w, "anchor", "work").await.as_deref(), Some(c1.as_str()));
    },
}

scenario! {
    name: an_unreachable_replica_is_replaced_by_another_storage_device,
    covers: "R230 FP-R230-07",
    nodes: ["laptop", "anchor", "desktop"],
    real: yes,
    run: |w: World| async move {
        w.network("laptop", &["anchor", "desktop"]).await;
        w.cli_ok("anchor", &["drive", "serve", "on"]).await;
        w.cli_ok("desktop", &["drive", "serve", "on"]).await;
        w.cli_ok("laptop", &["drive", "create", "work"]).await;
        commit(&w, "laptop", "work", "a.txt", b"one").await;
        // laptop 不再把 desktop 当副本，desktop 上的内容还在。
        w.cli_ok("laptop", &["drive", "replica", "rm", "work", "desktop"]).await;
        let c = commit(&w, "laptop", "work", "b.txt", b"two").await;
        assert_eq!(c["sync"]["state"], "pushed", "{c}");

        // anchor 坏了：同步时改用 desktop，补上 desktop 缺的提交，desktop 成为副本。
        w.take_offline("anchor");
        let c = commit(&w, "laptop", "work", "c.txt", b"three").await;
        assert_eq!(c["sync"]["state"], "offline", "{c}");
        let s = w.cli_ok("laptop", &["drive", "sync", "work"]).await;
        assert_eq!(s["state"], "pushed", "{s}");
        assert!(s["message"].as_str().unwrap().contains("改用 desktop"), "{s}");
        let commit3 = c["commit"].as_str().unwrap().to_string();
        assert_eq!(head(&w, "desktop", "work").await.as_deref(), Some(commit3.as_str()));
        let v = w.cli_ok("laptop", &["drive", "replica", "ls", "work"]).await;
        assert_eq!(states(&v), [pair("anchor", "offline"), pair("desktop", "same")], "{v}");
    },
}

/// 网络：laptop 管理，anchor、desktop 是存储设备，phone 是另一台用工作区的设备。
/// 手动对齐，直到有结果。真实后端里刚重启的设备要过一会儿才连得上别的设备。
async fn reconcile(w: &World, node: &str) -> serde_json::Value {
    for _ in 0..15 {
        let r = w.cli_ok(node, &["drive", "replica", "sync"]).await;
        if r["results"].as_array().is_some_and(|a| !a.is_empty()) {
            return r;
        }
        w.run_for(Duration::from_secs(2)).await;
    }
    w.cli_ok(node, &["drive", "replica", "sync"]).await
}

async fn two_stores(w: &World) -> String {
    w.network("laptop", &["anchor", "desktop", "phone"]).await;
    w.cli_ok("anchor", &["drive", "serve", "on"]).await;
    w.cli_ok("desktop", &["drive", "serve", "on"]).await;
    w.cli_ok("laptop", &["drive", "create", "work"]).await;
    let c = commit(w, "laptop", "work", "a.txt", b"one").await;
    assert_eq!(c["sync"]["state"], "pushed", "{c}");
    c["commit"].as_str().unwrap().to_string()
}

scenario! {
    name: storage_devices_catch_up_with_each_other,
    covers: "R232 FP-R232-01",
    nodes: ["laptop", "anchor", "desktop", "phone"],
    real: yes,
    run: |w: World| async move {
        let c1 = two_stores(&w).await;
        assert_eq!(head(&w, "desktop", "work").await.as_deref(), Some(c1.as_str()));

        // desktop 离线时 laptop 提交：只推到 anchor，说明 desktop 没推到。
        w.take_offline("desktop");
        let c = commit(&w, "laptop", "work", "b.txt", b"two").await;
        assert_eq!(c["sync"]["state"], "pushed", "{c}");
        assert!(c["sync"]["message"].as_str().unwrap().contains("desktop"), "{c}");
        let c2 = c["commit"].as_str().unwrap().to_string();
        w.bring_online("desktop");

        // 手动对齐：desktop 从 anchor 取到更新的提交和内容。
        let r = reconcile(&w, "desktop").await;
        assert_eq!(r["results"], serde_json::json!([{ "ws": "work", "device": "anchor", "state": "pulled", "message": "已取到 anchor 上更新的提交" }]), "{r}");
        assert_eq!(head(&w, "desktop", "work").await.as_deref(), Some(c2.as_str()));
        assert_eq!(w.cli("desktop", &["drive", "cat", "work:/b.txt"]).await.stdout, "two");
        let r = w.cli_ok("anchor", &["drive", "replica", "sync"]).await;
        assert_eq!(r["results"][0]["state"], "same", "{r}");
        // 不是存储设备：没有要对齐的。
        assert_eq!(w.cli_ok("laptop", &["drive", "replica", "sync"]).await["results"], serde_json::json!([]));
    },
}

scenario! {
    name: storage_devices_catch_up_on_a_timer,
    covers: "R232 FP-R232-02",
    nodes: ["laptop", "anchor", "desktop", "phone"],
    real: (pending "要等 5 分钟的定时对齐"),
    run: |w: World| async move {
        two_stores(&w).await;
        // anchor 离线时提交，之后不用手动：定时对齐把 anchor 补齐。
        w.take_offline("anchor");
        let c = commit(&w, "laptop", "work", "c.txt", b"three").await;
        let c3 = c["commit"].as_str().unwrap().to_string();
        w.bring_online("anchor");
        w.run_for(Duration::from_secs(6 * 60)).await;
        assert_eq!(head(&w, "anchor", "work").await.as_deref(), Some(c3.as_str()));
        assert_eq!(w.cli("anchor", &["drive", "cat", "work:/c.txt"]).await.stdout, "three");
    },
}

scenario! {
    name: diverged_storage_devices_are_reported_not_overwritten,
    covers: "R232, R230 FP-R232-03",
    nodes: ["laptop", "anchor", "desktop", "phone"],
    real: yes,
    run: |w: World| async move {
        two_stores(&w).await;
        assert_eq!(w.cli_ok("phone", &["drive", "sync", "work"]).await["state"], "pulled");
        // phone 只把 desktop 当副本。desktop 离线时 laptop 提交，只到了 anchor；
        // desktop 回来后 phone 提交，只到了 desktop：两个存储设备分叉。
        let v = w.cli_ok("phone", &["drive", "replica", "rm", "work", "anchor"]).await;
        assert_eq!(states(&v), [pair("desktop", "same")], "{v}");
        w.take_offline("desktop");
        let ours = commit(&w, "laptop", "work", "b.txt", b"laptop").await["commit"].as_str().unwrap().to_string();
        w.bring_online("desktop");
        let c = commit(&w, "phone", "work", "b.txt", b"phone").await;
        assert_eq!(c["sync"]["state"], "pushed", "{c}");
        let theirs = c["commit"].as_str().unwrap().to_string();

        // 对齐时报告分叉，两边的头都不动。
        let r = reconcile(&w, "anchor").await;
        assert_eq!(r["results"][0]["state"], "diverged", "{r}");
        assert_eq!(head(&w, "anchor", "work").await.as_deref(), Some(ours.as_str()));
        assert_eq!(head(&w, "desktop", "work").await.as_deref(), Some(theirs.as_str()));

        // laptop 看得到：desktop 有本机没有的提交；同步时报告分叉，合并后两个副本都补齐。
        let v = w.cli_ok("laptop", &["drive", "replica", "ls", "work"]).await;
        assert_eq!(states(&v), [pair("anchor", "same"), pair("desktop", "ahead")], "{v}");
        assert_eq!(w.cli_ok("laptop", &["drive", "sync", "work"]).await["state"], "diverged");
        let m = w.cli_ok("laptop", &["drive", "merge", "work"]).await;
        assert_eq!(m["sync"]["state"], "pushed", "{m}");
        let merged = m["commit"].as_str().unwrap().to_string();
        assert_eq!(head(&w, "anchor", "work").await.as_deref(), Some(merged.as_str()));
        assert_eq!(head(&w, "desktop", "work").await.as_deref(), Some(merged.as_str()));
    },
}
