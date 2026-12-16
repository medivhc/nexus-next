//! `nexus drive` 的文件操作补齐（R240）：chmod、ln、cp、export，import 导入单个文件。
//! 功能点见 docs/feature-points/drive-cross-platform.md（F240-1…6）。这些命令不依赖挂载，Windows、macOS 上同样可用。

use nexus_testkit::{local_dir, local_tree, pseudo_random, scenario, World};
use serde_json::Value;

fn entry(v: &Value, name: &str) -> Value {
    v["entries"].as_array().unwrap().iter().find(|e| e["name"] == name).cloned().unwrap_or(Value::Null)
}

async fn ls(w: &World, path: &str) -> Value {
    w.cli_ok("laptop", &["drive", "ls", path]).await
}

async fn cat(w: &World, path: &str) -> String {
    let out = w.cli("laptop", &["drive", "cat", path]).await;
    assert_eq!(out.code, 0, "cat {path}：{}", out.stderr);
    out.stdout
}

/// work 里有 src/main.rs、src/run.sh（可执行）、src/lib/a.txt、link -> src/main.rs，已提交一次。
async fn setup(w: &World) -> String {
    w.cli_ok("laptop", &["drive", "create", "work"]).await;
    let dir = local_tree(&[
        ("src/main.rs", b"fn main() {}\n"),
        ("src/run.sh", b"#!/bin/sh\necho run\n"),
        ("src/lib/a.txt", b"a\n"),
    ]);
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(dir.path().join("src/run.sh"), std::fs::Permissions::from_mode(0o755)).unwrap();
    std::os::unix::fs::symlink("src/main.rs", dir.path().join("link")).unwrap();
    w.cli_ok("laptop", &["drive", "import", dir.path().to_str().unwrap(), "work:/"]).await;
    let c = w.cli_ok("laptop", &["drive", "commit", "work", "-m", "first"]).await;
    c["commit"].as_str().unwrap().to_string()
}

scenario! {
    name: chmod_and_ln_change_the_work_tree,
    covers: "R240",
    nodes: ["laptop"],
    real: yes,
    run: |w: World| async move {
        setup(&w).await;
        // F240-1：chmod +x / -x 改可执行位，提交后留在历史里。
        let v = w.cli_ok("laptop", &["drive", "chmod", "+x", "work:/src/main.rs"]).await;
        assert_eq!((v["path"].as_str(), v["exec"].as_bool()), (Some("work:/src/main.rs"), Some(true)), "{v}");
        assert_eq!(entry(&ls(&w, "work:/src").await, "main.rs")["exec"], true);
        w.cli_ok("laptop", &["drive", "chmod", "-x", "work:/src/run.sh"]).await;
        assert_eq!(entry(&ls(&w, "work:/src").await, "run.sh")["exec"], false);
        assert_eq!(w.cli("laptop", &["drive", "chmod", "+x", "work:/src"]).await.code, 107, "目录没有可执行位");
        assert_eq!(w.cli("laptop", &["drive", "chmod", "+x", "work:/nope"]).await.code, 109);
        assert_eq!(w.cli("laptop", &["drive", "chmod", "755", "work:/src/main.rs"]).await.code, 102, "只接受 +x、-x");
        let st = w.cli_ok("laptop", &["drive", "status", "work"]).await;
        assert!(st.to_string().contains("main.rs") && st.to_string().contains("run.sh"), "改动出现在 status 里：{st}");

        // F240-2：ln 建符号链接（参数顺序同 ln -s）；已存在时要 --force，目录不能被替换。
        let v = w.cli_ok("laptop", &["drive", "ln", "../src/lib/a.txt", "work:/docs/a-link"]).await;
        assert_eq!(v["target"], "../src/lib/a.txt");
        let docs = ls(&w, "work:/docs").await;
        assert_eq!((entry(&docs, "a-link")["kind"].as_str(), entry(&docs, "a-link")["target"].as_str()), (Some("symlink"), Some("../src/lib/a.txt")), "{docs}");
        assert_eq!(w.cli("laptop", &["drive", "ln", "x", "work:/link"]).await.code, 106, "已存在");
        w.cli_ok("laptop", &["drive", "ln", "src/run.sh", "work:/link", "--force"]).await;
        assert_eq!(entry(&ls(&w, "work:/").await, "link")["target"], "src/run.sh");
        assert_eq!(w.cli("laptop", &["drive", "ln", "x", "work:/src", "--force"]).await.code, 106, "目录不能被链接替换");
        assert_eq!(w.cli("laptop", &["drive", "ln", "x", "work:/"]).await.code, 107);

        // 人看的输出说明还没提交。
        let out = w.cli("laptop", &["drive", "chmod", "+x", "work:/src/lib/a.txt"]).await;
        assert!(out.stdout.contains("还没提交"), "{}", out.stdout);
        let c = w.cli_ok("laptop", &["drive", "commit", "work", "-m", "modes"]).await;
        assert!(c["commit"].is_string(), "{c}");
    },
}

scenario! {
    name: cp_copies_files_dirs_and_old_versions,
    covers: "R240",
    nodes: ["laptop"],
    real: yes,
    run: |w: World| async move {
        let first = setup(&w).await;
        // F240-3：复制文件；可执行位跟着走；内容相同。
        let v = w.cli_ok("laptop", &["drive", "cp", "work:/src/run.sh", "work:/bin/run.sh"]).await;
        assert_eq!((v["files"].as_u64(), v["bytes"].as_u64()), (Some(1), Some(19)), "{v}");
        assert_eq!(cat(&w, "work:/bin/run.sh").await, "#!/bin/sh\necho run\n");
        assert_eq!(entry(&ls(&w, "work:/bin").await, "run.sh")["exec"], true);

        // 目录要 -r；链接按链接复制。
        assert_eq!(w.cli("laptop", &["drive", "cp", "work:/src", "work:/copy"]).await.code, 107);
        let v = w.cli_ok("laptop", &["drive", "cp", "-r", "work:/src", "work:/copy"]).await;
        assert_eq!(v["files"], 3, "{v}");
        assert_eq!(cat(&w, "work:/copy/lib/a.txt").await, "a\n");
        w.cli_ok("laptop", &["drive", "cp", "work:/link", "work:/link2"]).await;
        assert_eq!(entry(&ls(&w, "work:/").await, "link2")["target"], "src/main.rs");

        // 目标已存在：拒绝；--force 才覆盖，且种类要相同。不能复制到自己里面。
        assert_eq!(w.cli("laptop", &["drive", "cp", "work:/src/main.rs", "work:/bin/run.sh"]).await.code, 106);
        w.cli_ok("laptop", &["drive", "cp", "work:/src/main.rs", "work:/bin/run.sh", "--force"]).await;
        assert_eq!(cat(&w, "work:/bin/run.sh").await, "fn main() {}\n");
        assert_eq!(w.cli("laptop", &["drive", "cp", "-r", "work:/src", "work:/bin/run.sh", "--force"]).await.code, 106, "文件不能被目录覆盖");
        assert_eq!(w.cli("laptop", &["drive", "cp", "-r", "work:/src", "work:/src/inner"]).await.code, 107);
        assert_eq!(w.cli("laptop", &["drive", "cp", "work:/nope", "work:/x"]).await.code, 109);

        // --at：把旧版本复制出来另存一份。
        w.cli_with_stdin("laptop", &["drive", "put", "work:/src/main.rs", "--json"], b"fn main() { v2(); }\n").await;
        w.cli_ok("laptop", &["drive", "commit", "work", "-m", "v2"]).await;
        w.cli_ok("laptop", &["drive", "cp", "work:/src/main.rs", "work:/src/main.v1.rs", "--at", &first[..8]]).await;
        assert_eq!(cat(&w, "work:/src/main.v1.rs").await, "fn main() {}\n");
        assert_eq!(cat(&w, "work:/src/main.rs").await, "fn main() { v2(); }\n");

        // 跨工作区复制；大文件内容一致。
        w.cli_ok("laptop", &["drive", "create", "other"]).await;
        let big = pseudo_random(2 * 1024 * 1024 + 5, 9);
        w.cli_with_stdin("laptop", &["drive", "put", "work:/big.bin", "--json"], &big).await;
        let v = w.cli_ok("laptop", &["drive", "cp", "work:/big.bin", "other:/in/big.bin"]).await;
        assert_eq!(v["bytes"].as_u64(), Some(big.len() as u64));
        let out = w.cli("laptop", &["drive", "cat", "other:/in/big.bin"]).await;
        assert_eq!(out.stdout_raw, big);
        assert!(w.cli_ok("laptop", &["drive", "status", "other"]).await.to_string().contains("big.bin"));
    },
}

scenario! {
    name: export_writes_local_files_and_import_takes_one_file,
    covers: "R240",
    nodes: ["laptop"],
    real: yes,
    run: |w: World| async move {
        let first = setup(&w).await;
        // 目录名在两次仿真运行之间相同（仿真要求事件轨迹一致）。
        let out = local_dir("export");
        use std::os::unix::fs::PermissionsExt;

        // F240-4：导出目录：内容、可执行位、符号链接都保留。
        let dest = out.path().join("tree");
        let v = w.cli_ok("laptop", &["drive", "export", "work:/", dest.to_str().unwrap()]).await;
        assert_eq!(v["files"], 4, "{v}");
        assert_eq!(std::fs::read(dest.join("src/main.rs")).unwrap(), b"fn main() {}\n");
        assert_eq!(std::fs::read(dest.join("src/lib/a.txt")).unwrap(), b"a\n");
        assert_ne!(std::fs::metadata(dest.join("src/run.sh")).unwrap().permissions().mode() & 0o111, 0);
        assert_eq!(std::fs::metadata(dest.join("src/main.rs")).unwrap().permissions().mode() & 0o111, 0);
        assert_eq!(std::fs::read_link(dest.join("link")).unwrap().to_str(), Some("src/main.rs"));
        // 不空的目录要 --force；没有留下临时文件。
        assert_eq!(w.cli("laptop", &["drive", "export", "work:/", dest.to_str().unwrap()]).await.code, 106);
        w.cli_ok("laptop", &["drive", "export", "work:/", dest.to_str().unwrap(), "--force"]).await;
        let leftovers: Vec<_> = walk(&dest).into_iter().filter(|p| p.contains(".nexus-export")).collect();
        assert!(leftovers.is_empty(), "{leftovers:?}");

        // F240-5：导出单个文件：给目录时放进去、名字不变；已存在要 --force；--at 导出旧版本。
        w.cli_with_stdin("laptop", &["drive", "put", "work:/src/main.rs", "--json"], b"v2\n").await;
        w.cli_ok("laptop", &["drive", "export", "work:/src/main.rs", out.path().to_str().unwrap()]).await;
        assert_eq!(std::fs::read(out.path().join("main.rs")).unwrap(), b"v2\n");
        let named = out.path().join("old.rs");
        w.cli_ok("laptop", &["drive", "export", "work:/src/main.rs", named.to_str().unwrap(), "--at", &first[..8]]).await;
        assert_eq!(std::fs::read(&named).unwrap(), b"fn main() {}\n");
        assert_eq!(w.cli("laptop", &["drive", "export", "work:/src/main.rs", named.to_str().unwrap()]).await.code, 106);
        assert_eq!(w.cli("laptop", &["drive", "export", "work:/nope", named.to_str().unwrap()]).await.code, 109);
        // 二进制内容原样写出（不经过 shell 重定向）。
        let big = pseudo_random(1024 * 1024 + 3, 5);
        w.cli_with_stdin("laptop", &["drive", "put", "work:/big.bin", "--json"], &big).await;
        w.cli_ok("laptop", &["drive", "export", "work:/big.bin", out.path().to_str().unwrap()]).await;
        assert_eq!(std::fs::read(out.path().join("big.bin")).unwrap(), big);

        // F240-6：import 给单个文件：放进已有目录（名字不变），或写成给定的新路径；可执行位跟着走。
        let local = local_tree(&[("photo.jpg", b"jpeg"), ("tool.sh", b"#!/bin/sh\n")]);
        std::fs::set_permissions(local.path().join("tool.sh"), std::fs::Permissions::from_mode(0o755)).unwrap();
        let v = w.cli_ok("laptop", &["drive", "import", local.path().join("photo.jpg").to_str().unwrap(), "work:/src"]).await;
        assert_eq!(v["files"], 1, "{v}");
        assert_eq!(cat(&w, "work:/src/photo.jpg").await, "jpeg");
        w.cli_ok("laptop", &["drive", "import", local.path().join("tool.sh").to_str().unwrap(), "work:/bin/t.sh"]).await;
        assert_eq!(entry(&ls(&w, "work:/bin").await, "t.sh")["exec"], true);
        w.cli_ok("laptop", &["drive", "import", local.path().join("photo.jpg").to_str().unwrap(), "work:/"]).await;
        assert_eq!(cat(&w, "work:/photo.jpg").await, "jpeg");
    },
}

fn walk(dir: &std::path::Path) -> Vec<String> {
    let mut out = Vec::new();
    for e in std::fs::read_dir(dir).unwrap() {
        let e = e.unwrap();
        let p = e.path();
        out.push(p.display().to_string());
        if e.file_type().unwrap().is_dir() {
            out.extend(walk(&p));
        }
    }
    out
}
