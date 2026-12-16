//! Drive：回收空间与清除误提交的内容（R231）。功能点见 docs/feature-points/drive-gc-purge.md。

use nexus_testkit::{pseudo_random, scenario, World};
use std::path::Path;
use std::time::{Duration, SystemTime};

async fn put(w: &World, node: &str, path: &str, body: &[u8]) {
    let out = w.cli_with_stdin(node, &["drive", "put", path, "--json"], body).await;
    assert_eq!(out.code, 0, "{}", out.stderr);
}

async fn commit(w: &World, node: &str, ws: &str, message: &str) -> String {
    let c = w.cli_ok(node, &["drive", "commit", ws, "-m", message]).await;
    assert_eq!(c["sync"]["state"], "pushed", "{c}");
    c["commit"].as_str().unwrap().to_string()
}

/// 十六进制文本：cat 的输出可以直接比较。
fn text(len: usize, seed: u64) -> Vec<u8> {
    pseudo_random(len / 2, seed).iter().flat_map(|b| format!("{b:02x}").into_bytes()).collect()
}

/// 让本机已有的对象都变成两小时前写入的。仿真里拨时钟；真实后端里改对象文件的修改时间。
async fn age(w: &World, node: &str) {
    if w.is_sim() {
        w.advance(Duration::from_secs(2 * 3600)).await;
        return;
    }
    let old = SystemTime::now() - Duration::from_secs(2 * 3600);
    for b in std::fs::read_dir(w.data_dir(node).join("cas")).unwrap().flatten() {
        for f in std::fs::read_dir(b.path()).unwrap().flatten() {
            std::fs::File::options().write(true).open(f.path()).unwrap().set_modified(old).unwrap();
        }
    }
}

/// 数据目录里有没有内容包含 `needle` 的对象文件。
fn stored(dir: &Path, needle: &[u8]) -> bool {
    let Ok(buckets) = std::fs::read_dir(dir.join("cas")) else { return false };
    buckets.flatten().any(|b| {
        std::fs::read_dir(b.path())
            .into_iter()
            .flatten()
            .flatten()
            .any(|f| std::fs::read(f.path()).is_ok_and(|c| c.windows(needle.len()).any(|x| x == needle)))
    })
}

scenario! {
    name: gc_reclaims_unused_content,
    covers: "R231",
    nodes: ["laptop", "anchor"],
    real: yes,
    run: |w: World| async move {
        w.network("laptop", &["anchor"]).await;
        w.cli_ok("anchor", &["drive", "serve", "on"]).await;
        w.cli_ok("laptop", &["drive", "create", "work"]).await;
        let v1 = text(200 * 1024, 1);
        let v2 = text(200 * 1024, 2);
        put(&w, "laptop", "work:/a.txt", &v1).await;
        let c1 = commit(&w, "laptop", "work", "v1").await;
        put(&w, "laptop", "work:/a.txt", &v2).await;
        commit(&w, "laptop", "work", "v2").await;
        // 写了又删、从没提交过的文件：任何地方都用不到。
        put(&w, "laptop", "work:/scratch.txt", &text(64 * 1024, 3)).await;
        w.cli_ok("laptop", &["drive", "rm", "work:/scratch.txt"]).await;

        // 刚写入的不动。
        let g = w.cli_ok("laptop", &["drive", "gc"]).await;
        assert_eq!(g["objects"], 0, "{g}");
        assert!(g["recent"].as_u64().unwrap() > 0, "{g}");

        // 一小时以后：旧版本的缓存和没用的内容可以回收；不加 --yes 只报告。
        age(&w, "laptop").await;
        let g = w.cli_ok("laptop", &["drive", "gc"]).await;
        assert_eq!(g["applied"], false, "{g}");
        assert!(g["cached"].as_u64().unwrap() > 0, "旧版本 a.txt 的块：{g}");
        assert!(g["objects"].as_u64().unwrap() > g["cached"].as_u64().unwrap(), "还有 scratch.txt：{g}");
        let again = w.cli_ok("laptop", &["drive", "gc"]).await;
        assert_eq!(again["objects"], g["objects"], "只报告时什么都没删：{again}");
        let t = w.cli("laptop", &["drive", "gc"]).await;
        assert!(t.stdout.contains("nexus drive gc --yes"), "{}", t.stdout);

        let g = w.cli_ok("laptop", &["drive", "gc", "--yes"]).await;
        assert_eq!(g["applied"], true, "{g}");
        assert_eq!(w.cli_ok("laptop", &["drive", "gc"]).await["objects"], 0);
        // 当前内容还在本机；旧版本要看时从存储设备取回。
        assert_eq!(w.cli("laptop", &["drive", "cat", "work:/a.txt"]).await.stdout.as_bytes(), v2.as_slice());
        assert_eq!(w.cli("laptop", &["drive", "cat", "work:/a.txt", "--at", &c1]).await.stdout.as_bytes(), v1.as_slice());

        // 存储设备上登记的工作区保留全部历史：没有可以回收的。
        age(&w, "anchor").await;
        let g = w.cli_ok("anchor", &["drive", "gc", "--yes"]).await;
        assert_eq!((g["objects"].as_u64(), g["cached"].as_u64()), (Some(0), Some(0)), "{g}");
        assert_eq!(w.cli("anchor", &["drive", "cat", "work:/a.txt", "--at", &c1]).await.stdout.as_bytes(), v1.as_slice());
    },
}

scenario! {
    name: purge_removes_a_file_from_history_everywhere,
    covers: "R231",
    nodes: ["laptop", "anchor", "desktop"],
    real: yes,
    run: |w: World| async move {
        w.network("laptop", &["anchor", "desktop"]).await;
        w.cli_ok("anchor", &["drive", "serve", "on"]).await;
        w.cli_ok("laptop", &["drive", "create", "work"]).await;
        let secret = b"TOKEN=purge-me-0123456789";
        put(&w, "laptop", "work:/secret.env", secret).await;
        put(&w, "laptop", "work:/keep.txt", b"keep").await;
        let c1 = commit(&w, "laptop", "work", "oops").await;
        assert_eq!(w.cli_ok("desktop", &["drive", "sync", "work"]).await["state"], "pulled");
        assert_eq!(w.cli("desktop", &["drive", "cat", "work:/secret.env"]).await.stdout.as_bytes(), secret);

        // 还在当前内容里：先删掉并提交。
        let r = w.cli("laptop", &["drive", "purge", "work:/secret.env", "--yes"]).await;
        assert_ne!(r.code, 0);
        assert!(r.stderr.contains("nexus drive rm"), "{}", r.stderr);
        w.cli_ok("laptop", &["drive", "rm", "work:/secret.env"]).await;
        commit(&w, "laptop", "work", "remove secret").await;

        // 不加 --yes 只报告。
        let p = w.cli_ok("laptop", &["drive", "purge", "work:/secret.env"]).await;
        assert_eq!((p["applied"].as_bool(), p["versions"].as_u64()), (Some(false), Some(1)), "{p}");
        assert_eq!(w.cli("laptop", &["drive", "cat", "work:/secret.env", "--at", &c1]).await.stdout.as_bytes(), secret);
        let t = w.cli("laptop", &["drive", "purge", "work:/secret.env"]).await;
        assert!(t.stdout.contains("--yes") && t.stdout.contains("不能恢复"), "{}", t.stdout);

        let p = w.cli_ok("laptop", &["drive", "purge", "work:/secret.env", "--yes"]).await;
        assert_eq!(p["applied"], true, "{p}");
        assert_eq!(p["replicas"], serde_json::json!(["anchor"]), "{p}");
        assert_eq!(p["failed"], serde_json::json!([]), "{p}");
        for node in ["laptop", "anchor"] {
            let r = w.cli(node, &["drive", "cat", "work:/secret.env", "--at", &c1]).await;
            assert_ne!(r.code, 0, "{node}");
            assert!(r.stderr.contains("已经清除"), "{node}: {}", r.stderr);
        }
        // 同一次提交里的其他文件、提交历史都还在。
        assert_eq!(w.cli("laptop", &["drive", "cat", "work:/keep.txt", "--at", &c1]).await.stdout, "keep");
        assert_eq!(w.cli_ok("laptop", &["drive", "log", "work"]).await["commits"].as_array().map(Vec::len), Some(2));
        assert_eq!(w.cli_ok("anchor", &["drive", "verify"]).await["incomplete"], serde_json::json!([]));

        // desktop 同步时跟着删掉；之后两边照常提交、同步。
        assert_eq!(w.cli_ok("desktop", &["drive", "sync", "work"]).await["state"], "pulled");
        let r = w.cli("desktop", &["drive", "cat", "work:/secret.env", "--at", &c1]).await;
        assert!(r.stderr.contains("已经清除"), "{}", r.stderr);
        put(&w, "desktop", "work:/b.txt", b"from desktop").await;
        commit(&w, "desktop", "work", "b").await;
        assert_eq!(w.cli_ok("laptop", &["drive", "sync", "work"]).await["state"], "pulled");
        put(&w, "laptop", "work:/c.txt", b"from laptop").await;
        commit(&w, "laptop", "work", "c").await;
        // 内容确实不在任何一台设备的数据目录里了。
        if !w.is_sim() {
            for node in ["laptop", "anchor", "desktop"] {
                assert!(!stored(&w.data_dir(node), secret), "{node} 上还有");
            }
        }
    },
}

scenario! {
    name: purge_reaches_a_replica_that_was_offline,
    covers: "R231",
    nodes: ["laptop", "anchor"],
    real: yes,
    run: |w: World| async move {
        w.network("laptop", &["anchor"]).await;
        w.cli_ok("anchor", &["drive", "serve", "on"]).await;
        w.cli_ok("laptop", &["drive", "create", "work"]).await;
        put(&w, "laptop", "work:/big.log", &text(32 * 1024, 9)).await;
        let c1 = commit(&w, "laptop", "work", "log").await;
        w.cli_ok("laptop", &["drive", "rm", "work:/big.log"]).await;
        commit(&w, "laptop", "work", "rm log").await;

        w.take_offline("anchor");
        let p = w.cli_ok("laptop", &["drive", "purge", "work:/big.log", "--yes"]).await;
        assert_eq!(p["replicas"], serde_json::json!([]), "{p}");
        assert!(p["failed"][0].as_str().unwrap().starts_with("anchor"), "{p}");
        let t = w.cli("laptop", &["drive", "purge", "work:/big.log"]).await;
        assert_ne!(t.code, 0, "已经清除过了");
        w.bring_online("anchor");
        assert_eq!(w.cli("anchor", &["drive", "cat", "work:/big.log", "--at", &c1]).await.code, 0, "anchor 还没收到");

        // 下次同步时补发给 anchor。
        let mut state = serde_json::Value::Null;
        for _ in 0..15 {
            state = w.cli_ok("laptop", &["drive", "sync", "work"]).await["state"].clone();
            if state == "same" {
                break;
            }
            w.run_for(Duration::from_secs(2)).await;
        }
        assert_eq!(state, "same");
        let r = w.cli("anchor", &["drive", "cat", "work:/big.log", "--at", &c1]).await;
        assert!(r.stderr.contains("已经清除"), "{}", r.stderr);
    },
}
