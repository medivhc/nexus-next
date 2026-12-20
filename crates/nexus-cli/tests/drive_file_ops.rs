//! Drive：改名、复制、建目录与可执行位（R258）。功能点见 docs/feature-points/drive-file-ops.md。

use nexus_testkit::{local_tree, scenario, World};

scenario! {
    name: moving_and_copying_stays_inside_one_workspace,
    covers: "R258",
    nodes: ["laptop"],
    real: yes,
    run: |w: World| async move {
        w.cli_ok("laptop", &["drive", "create", "work"]).await;
        let dir = local_tree(&[("a.txt", b"alpha"), ("src/b.rs", b"fn b() {}")]);
        w.cli_ok("laptop", &["drive", "import", dir.path().to_str().unwrap(), "work:/"]).await;

        // mv：文件改名，内容不变。
        let v = w.cli_ok("laptop", &["drive", "mv", "work:/a.txt", "work:/b.txt"]).await;
        assert_eq!(v["path"], "work:/b.txt");
        assert_eq!(w.cli("laptop", &["drive", "cat", "work:/b.txt"]).await.stdout, "alpha");
        assert_eq!(w.cli("laptop", &["drive", "cat", "work:/a.txt"]).await.code, 109);

        // mv：整个目录搬走，子文件跟着走。
        w.cli_ok("laptop", &["drive", "mv", "work:/src", "work:/code"]).await;
        assert_eq!(w.cli("laptop", &["drive", "cat", "work:/code/b.rs"]).await.stdout, "fn b() {}");
        assert_eq!(w.cli("laptop", &["drive", "ls", "work:/src"]).await.code, 109);

        // cp：文件复制出两份，改一份不影响另一份；目录复制是整棵树的引用。
        w.cli_ok("laptop", &["drive", "cp", "work:/b.txt", "work:/b2.txt"]).await;
        assert_eq!(w.cli("laptop", &["drive", "cat", "work:/b2.txt"]).await.stdout, "alpha");
        w.cli_ok("laptop", &["drive", "cp", "work:/code", "work:/code-2"]).await;
        assert_eq!(w.cli("laptop", &["drive", "cat", "work:/code-2/b.rs"]).await.stdout, "fn b() {}");
        w.cli_with_stdin("laptop", &["drive", "put", "work:/b2.txt"], b"changed").await;
        assert_eq!(w.cli("laptop", &["drive", "cat", "work:/b.txt"]).await.stdout, "alpha");

        // 目标是非空目录、复制到自己里面、跨工作区：都拒绝。
        assert_eq!(w.cli("laptop", &["drive", "cp", "work:/b.txt", "work:/code"]).await.code, 107);
        assert_eq!(w.cli("laptop", &["drive", "cp", "work:/code", "work:/code/x"]).await.code, 107);
        w.cli_ok("laptop", &["drive", "commit", "work", "-m", "first"]).await;
        w.cli_ok("laptop", &["drive", "create", "other"]).await;
        assert_eq!(w.cli("laptop", &["drive", "cp", "work:/b.txt", "other:/b.txt"]).await.code, 107);
        assert_eq!(w.cli("laptop", &["drive", "mv", "work:/b.txt", "other:/b.txt"]).await.code, 107);
        // 不存在的东西：找不到。
        assert_eq!(w.cli("laptop", &["drive", "cp", "work:/nope", "work:/x"]).await.code, 109);
        assert_eq!(w.cli("laptop", &["drive", "mv", "work:/nope", "work:/x"]).await.code, 109);

        // mkdir / chmod 也有命令行入口。
        let v = w.cli_ok("laptop", &["drive", "mkdir", "work:/notes/2026"]).await;
        assert_eq!(v["path"], "work:/notes/2026");
        w.cli_ok("laptop", &["drive", "chmod", "work:/b.txt", "--exec"]).await;
        let ls = w.cli_ok("laptop", &["drive", "ls", "work:/"]).await;
        let b = ls["entries"].as_array().unwrap().iter().find(|e| e["name"] == "b.txt").unwrap();
        assert_eq!(b["exec"], true);
        w.cli_ok("laptop", &["drive", "chmod", "work:/b.txt", "--off"]).await;
        let ls = w.cli_ok("laptop", &["drive", "ls", "work:/"]).await;
        let b = ls["entries"].as_array().unwrap().iter().find(|e| e["name"] == "b.txt").unwrap();
        assert_eq!(b["exec"], false);
    },
}

scenario! {
    name: a_copy_commits_and_reaches_the_other_device,
    covers: "R258",
    nodes: ["laptop", "anchor", "desktop"],
    real: yes,
    run: |w: World| async move {
        w.network("laptop", &["anchor", "desktop"]).await;
        w.cli_ok("anchor", &["drive", "serve", "on"]).await;
        w.cli_ok("laptop", &["drive", "create", "work"]).await;
        let dir = local_tree(&[("README.md", b"# work"), ("src/lib.rs", b"pub fn a() {}")]);
        w.cli_ok("laptop", &["drive", "import", dir.path().to_str().unwrap(), "work:/"]).await;

        // 工作区的根不能复制。
        assert_eq!(w.cli("laptop", &["drive", "cp", "work:/", "work:/v2"]).await.code, 107);

        // 建目录、把树复制进去、改副本里的一份文件：两份内容互不牵连。
        w.cli_ok("laptop", &["drive", "mkdir", "work:/v2"]).await;
        w.cli_ok("laptop", &["drive", "cp", "work:/src", "work:/v2/src"]).await;
        w.cli_ok("laptop", &["drive", "cp", "work:/README.md", "work:/v2/README.md"]).await;
        w.cli_with_stdin("laptop", &["drive", "put", "work:/v2/README.md"], b"# work v2").await;
        assert_eq!(w.cli("laptop", &["drive", "cat", "work:/README.md"]).await.stdout, "# work");
        assert_eq!(w.cli("laptop", &["drive", "cat", "work:/v2/README.md"]).await.stdout, "# work v2");
        w.cli_ok("laptop", &["drive", "commit", "work", "-m", "v2"]).await;

        // 存储设备与另一台设备都看得到副本和原件。
        assert_eq!(w.cli("anchor", &["drive", "cat", "work:/v2/README.md"]).await.stdout, "# work v2");
        w.cli_ok("desktop", &["drive", "sync", "work"]).await;
        assert_eq!(w.cli("desktop", &["drive", "cat", "work:/v2/README.md"]).await.stdout, "# work v2");
        assert_eq!(w.cli("desktop", &["drive", "cat", "work:/v2/src/lib.rs"]).await.stdout, "pub fn a() {}");
        assert_eq!(w.cli("desktop", &["drive", "cat", "work:/README.md"]).await.stdout, "# work");

        // 提交之后仍然能改名，历史不受影响。
        w.cli_ok("laptop", &["drive", "mv", "work:/v2", "work:/release"]).await;
        assert_eq!(w.cli("laptop", &["drive", "cat", "work:/release/README.md"]).await.stdout, "# work v2");
        w.cli_ok("laptop", &["drive", "commit", "work", "-m", "rename"]).await;
    },
}
