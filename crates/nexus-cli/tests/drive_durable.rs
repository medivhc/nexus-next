//! Drive：落盘与损坏检测（R233）。功能点见 docs/feature-points/drive-durable-store.md。

use nexus_testkit::{scenario, World};
use std::path::{Path, PathBuf};

async fn setup(w: &World) {
    w.network("laptop", &["anchor", "desktop"]).await;
    let v = w.cli_ok("anchor", &["drive", "serve", "on"]).await;
    assert_eq!(v["serving"], true, "{v}");
    w.cli_ok("laptop", &["drive", "create", "work"]).await;
    w.cli_with_stdin("laptop", &["drive", "put", "work:/note.txt", "--json"], b"hello durable store").await;
    let c = w.cli_ok("laptop", &["drive", "commit", "work", "-m", "note"]).await;
    assert_eq!(c["sync"]["state"], "pushed", "{c}");
}

/// 数据目录里内容正好是 `content` 的对象文件。
fn objects_with(dir: &Path, content: &[u8]) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let Ok(buckets) = std::fs::read_dir(dir.join("cas")) else { return found };
    for b in buckets.flatten() {
        for f in std::fs::read_dir(b.path()).into_iter().flatten().flatten() {
            if std::fs::read(f.path()).ok().as_deref() == Some(content) {
                found.push(f.path());
            }
        }
    }
    found
}

scenario! {
    name: verify_reports_a_healthy_store,
    covers: "R233",
    nodes: ["laptop", "anchor", "desktop"],
    real: yes,
    run: |w: World| async move {
        setup(&w).await;
        for node in ["laptop", "anchor"] {
            let v = w.cli_ok(node, &["drive", "verify"]).await;
            assert!(v["objects"].as_u64().unwrap() >= 4, "提交、树、清单、块：{v}");
            assert_eq!(v["corrupt"], serde_json::json!([]), "{v}");
            assert_eq!(v["incomplete"], serde_json::json!([]), "{v}");
        }
        let t = w.cli("anchor", &["drive", "verify"]).await;
        assert!(t.stdout.contains("没有损坏的对象"), "{}", t.stdout);
        // 不是存储设备、什么都没取过的设备也能检查。
        assert_eq!(w.cli_ok("desktop", &["drive", "verify"]).await["corrupt"], serde_json::json!([]));
    },
}

scenario! {
    name: corrupt_objects_are_detected_and_fetched_again,
    covers: "R233",
    nodes: ["laptop", "anchor", "desktop"],
    sim: (pending "要直接改坏数据目录里的文件，只在真实后端"),
    real: yes,
    run: |w: World| async move {
        setup(&w).await;
        let content: &[u8] = b"hello durable store";
        assert_eq!(w.cli_ok("desktop", &["drive", "sync", "work"]).await["state"], "pulled");
        assert_eq!(w.cli("desktop", &["drive", "cat", "work:/note.txt"]).await.stdout.as_bytes(), content);
        let local = objects_with(&w.data_dir("desktop"), content);
        assert_eq!(local.len(), 1, "desktop 取回的块落在本机");

        // 断电留下的坏文件：读的时候发现、丢掉、从存储设备重新取。
        std::fs::write(&local[0], b"hello durable stor\0").unwrap();
        assert_eq!(w.cli("desktop", &["drive", "cat", "work:/note.txt"]).await.stdout.as_bytes(), content);
        assert_eq!(std::fs::read(&local[0]).unwrap(), content, "坏的块已被换成好的");

        // verify：逐个核对，删掉坏的。
        std::fs::write(&local[0], b"garbage").unwrap();
        let v = w.cli_ok("desktop", &["drive", "verify"]).await;
        assert_eq!(v["corrupt"].as_array().map(Vec::len), Some(1), "{v}");
        assert!(!local[0].exists(), "坏的对象已删除");
        assert_eq!(w.cli("desktop", &["drive", "cat", "work:/note.txt"]).await.stdout.as_bytes(), content);

        // 存储设备上缺了对象：verify 报告这个工作区不完整。
        let on_anchor = objects_with(&w.data_dir("anchor"), content);
        assert_eq!(on_anchor.len(), 1);
        std::fs::write(&on_anchor[0], b"x").unwrap();
        let v = w.cli_ok("anchor", &["drive", "verify"]).await;
        assert_eq!(v["corrupt"].as_array().map(Vec::len), Some(1), "{v}");
        assert_eq!(v["incomplete"], serde_json::json!([{ "ws": "work", "missing": 1 }]), "{v}");
        let t = w.cli("anchor", &["drive", "verify"]).await;
        assert!(t.stdout.contains("工作区 work 在本机缺 1 个对象"), "{}", t.stdout);
    },
}
