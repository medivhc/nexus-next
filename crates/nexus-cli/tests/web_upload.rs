//! 从网页往工作区上传文件（R174）。功能点见 docs/feature-points/web-node-iteration.md 的「R174」（F174-1…5）。
//!
//! 浏览器运行的是页面用的同一份网页节点核心（`WebNode::drive_upload`、`drive_can_write`）：在浏览器里生成
//! 块、文件清单、目录和提交，用已有的 `DriveHave` + `DrivePush` 推到存储设备，协议不变。
//! laptop 是管理设备（登记通行密钥），anchor 是存储设备，desktop 是另一台用 `drive sync` 读的设备。

use nexus_core_proto::webauthn::soft::SoftAuthenticator;
use nexus_testkit::{pseudo_random, scenario, Browser, UploadOutcome, World};
use nexus_wire::ErrorCode;
use serde_json::Value;

fn passkey(seed: u8) -> SoftAuthenticator {
    SoftAuthenticator::new([seed; 32], "bewith.link", "https://bewith.link")
}

/// 在 laptop 上登记一把通行密钥并用它登录一个浏览器。
async fn logged_in(w: &World, label: &str, seed: u8, grants: &[&str]) -> Browser {
    let mut args = vec!["web", "enroll", "--label", label];
    for g in grants {
        args.extend(["--grant", g]);
    }
    let v = w.cli_ok("laptop", &args).await;
    let link = v["url"].as_str().expect("应当输出登记链接").to_string();
    let mut auth = passkey(seed);
    w.browser().await.enroll(&link, &auth).await.expect("登记应当成功");
    let browser = w.browser().await;
    browser.login(w, &link, &mut auth).await.expect("登录应当成功");
    browser
}

/// anchor 是存储设备；notes 里有一个文件，已提交并推到 anchor。
async fn setup(w: &World, nodes: &[&str]) {
    w.network("laptop", nodes).await;
    w.cli_ok("anchor", &["drive", "serve", "on"]).await;
    w.cli_ok("laptop", &["drive", "create", "notes"]).await;
    w.cli_with_stdin("laptop", &["drive", "put", "notes:/readme.md", "--json"], b"# notes\n").await;
    let c = w.cli_ok("laptop", &["drive", "commit", "notes", "-m", "first"]).await;
    assert_eq!(c["sync"]["state"], "pushed", "{c}");
}

async fn anchor_head(w: &World) -> String {
    let v = w.cli_ok("anchor", &["drive", "ls"]).await;
    let ws = v["workspaces"].as_array().unwrap().iter().find(|x| x["name"] == "notes").cloned().expect("anchor 上有 notes");
    ws["head"].as_str().expect("notes 有提交").to_string()
}

async fn audit(w: &World, node: &str) -> Vec<Value> {
    w.cli_ok(node, &["audit"]).await["events"].as_array().unwrap().clone()
}

fn committed(r: Result<UploadOutcome, nexus_wire::WireError>) -> (String, bool) {
    match r {
        Ok(UploadOutcome::Committed { commit, retried }) => (commit, retried),
        other => panic!("应当提交成功：{other:?}"),
    }
}

const WRITER: &[&str] = &["node.info@**", "drive.read@**", "drive.write@anchor/drive/notes"];

scenario! {
    name: web_upload_commits_and_other_devices_sync,
    covers: "R174",
    nodes: ["laptop", "anchor", "desktop"],
    real: yes,
    run: |w: World| async move {
        setup(&w, &["anchor", "desktop"]).await;
        let browser = logged_in(&w, "phone", 42, WRITER).await;

        // F174-1：有写授权时显示上传入口；上传后另一台设备同步读到相同内容，历史里有“网页上传：a.txt”。
        assert_eq!(browser.drive_can_write("notes").await, Ok(true));
        let mut seen = Vec::new();
        let (c1, retried) = committed(browser.drive_upload_progress(&w, "notes", "a.txt", b"hello from web", false, |d, t| seen.push((d, t))).await);
        assert!(!retried);
        assert_eq!(c1.len(), 64, "{c1}");
        assert!(!seen.is_empty() && seen.last().map(|(d, t)| d == t) == Some(true), "进度应当走到 100%：{seen:?}");
        assert_eq!(anchor_head(&w).await, c1, "存储设备的头就是这次提交");
        let names: Vec<String> = browser.drive_ls("notes", "").await.unwrap().into_iter().map(|e| e.name).collect();
        assert_eq!(names, ["a.txt", "readme.md"]);

        let s = w.cli_ok("desktop", &["drive", "sync", "notes"]).await;
        assert_eq!(s["state"], "pulled", "{s}");
        assert_eq!(w.cli("desktop", &["drive", "cat", "notes:/a.txt"]).await.stdout, "hello from web");
        assert_eq!(w.cli("desktop", &["drive", "cat", "notes:/readme.md"]).await.stdout, "# notes\n");
        let log = w.cli_ok("desktop", &["drive", "log", "notes"]).await;
        let top = &log["commits"][0];
        assert_eq!((top["commit"].as_str(), top["message"].as_str(), top["device"].as_str()), (Some(c1.as_str()), Some("网页上传：a.txt"), Some("phone")), "{log}");
        assert_eq!(log["commits"][1]["message"], "first", "原来的历史在下面：{log}");
        // 上传到子目录：中间的目录照常存在。
        committed(browser.drive_upload(&w, "notes", "photos/cat.jpg", &pseudo_random(300 * 1024, 3), false).await);
        assert_eq!(browser.drive_read("notes", "photos/cat.jpg", u64::MAX).await.unwrap().bytes, pseudo_random(300 * 1024, 3));

        // 存储设备审计：drive.write 记在这把通行密钥名下。
        let events = audit(&w, "anchor").await;
        assert!(
            events.iter().any(|e| e["capability"] == "drive.write" && e["resource"] == "anchor/drive/notes"
                && e["outcome"] == "allow" && e["principal"]["passkey"] == "phone"),
            "{events:?}"
        );

        // F174-3：同名文件先问；不覆盖时什么也不提交。覆盖后旧版本留在历史里。
        let before = anchor_head(&w).await;
        assert_eq!(browser.drive_upload(&w, "notes", "a.txt", b"second version", false).await, Ok(UploadOutcome::Exists));
        assert_eq!(anchor_head(&w).await, before, "取消覆盖不应提交");
        let (c3, _) = committed(browser.drive_upload(&w, "notes", "a.txt", b"second version", true).await);
        assert_eq!(browser.drive_read("notes", "a.txt", 100).await.unwrap().bytes, b"second version");
        w.cli_ok("desktop", &["drive", "sync", "notes"]).await;
        assert_eq!(w.cli("desktop", &["drive", "cat", "notes:/a.txt"]).await.stdout, "second version");
        assert_eq!(w.cli("desktop", &["drive", "cat", "notes:/a.txt", "--at", &c1[..8]]).await.stdout, "hello from web", "旧版本在历史里");
        assert_eq!(w.cli_ok("desktop", &["drive", "log", "notes"]).await["commits"][0]["commit"], c3.as_str());
        // 目录不能被文件覆盖。
        assert_eq!(browser.drive_upload(&w, "notes", "photos", b"x", true).await.unwrap_err().code, ErrorCode::InvalidInput);
    },
}

scenario! {
    name: web_upload_needs_a_write_grant,
    covers: "R174",
    nodes: ["laptop", "anchor"],
    real: yes,
    run: |w: World| async move {
        setup(&w, &["anchor"]).await;
        let head = anchor_head(&w).await;
        // F174-2：只能读：不显示上传入口；直接调用被拒，存储设备审计有拒绝记录。
        let reader = logged_in(&w, "reader", 43, &["node.info@**", "drive.read@**"]).await;
        assert_eq!(reader.drive_can_write("notes").await, Ok(false));
        let e = reader.drive_upload(&w, "notes", "a.txt", b"nope", false).await.unwrap_err();
        assert_eq!(e.code, ErrorCode::Denied, "{e:?}");
        assert_eq!(anchor_head(&w).await, head, "被拒的上传不改变工作区");
        let events = audit(&w, "anchor").await;
        assert!(
            events.iter().any(|e| e["capability"] == "drive.write" && e["resource"] == "anchor/drive/notes"
                && e["outcome"] == "deny" && e["principal"]["passkey"] == "reader"),
            "{events:?}"
        );
        // 别的工作区的写授权不算。
        w.cli_ok("laptop", &["drive", "create", "other"]).await;
        let other = logged_in(&w, "other", 44, &["node.info@**", "drive.read@**", "drive.write@anchor/drive/other"]).await;
        assert_eq!(other.drive_can_write("notes").await, Ok(false));
        assert_eq!(other.drive_can_write("other").await, Ok(true));
        assert_eq!(other.drive_upload(&w, "notes", "a.txt", b"nope", false).await.unwrap_err().code, ErrorCode::Denied);
        // 空的工作区（还没有提交）也能上传，提交没有父提交。
        committed(other.drive_upload(&w, "other", "first.txt", b"1", false).await);
        assert_eq!(other.drive_read("other", "first.txt", 10).await.unwrap().bytes, b"1");
    },
}

scenario! {
    name: web_upload_retries_once_and_never_overwrites_newer_commits,
    covers: "R174",
    nodes: ["laptop", "anchor"],
    real: yes,
    run: |w: World| async move {
        setup(&w, &["anchor"]).await;
        let browser = logged_in(&w, "phone", 42, WRITER).await;

        // 别处在网页读到头之后、推送之前提交了。
        let edit = |n: u32| {
            let w = &w;
            async move {
                w.cli_ok("laptop", &["drive", "sync", "notes"]).await;
                let body = format!("edit {n}");
                w.cli_with_stdin("laptop", &["drive", "put", &format!("notes:/laptop-{n}.txt"), "--json"], body.as_bytes()).await;
                let c = w.cli_ok("laptop", &["drive", "commit", "notes", "-m", &format!("laptop {n}")]).await;
                assert_eq!(c["sync"]["state"], "pushed", "{c}");
            }
        };

        // F174-4：只冲突一次：取回新的头后重试一次成功，别处的修改都在。
        let mut n = 0;
        let r = browser
            .drive_upload_with(&w, "notes", "a.txt", b"web", false, |attempt| {
                n += 1;
                let go = attempt == 0;
                let e = edit(n);
                async move {
                    if go {
                        e.await;
                    }
                }
            })
            .await;
        let (c, retried) = committed(r);
        assert!(retried, "应当重试过一次");
        assert_eq!(anchor_head(&w).await, c);
        let names: Vec<String> = browser.drive_ls("notes", "").await.unwrap().into_iter().map(|e| e.name).collect();
        assert_eq!(names, ["a.txt", "laptop-1.txt", "readme.md"], "别处的修改和这次上传都在");

        // 持续冲突：重试一次后仍冲突就失败并说明，不覆盖别处的修改。
        let mut n = 10;
        let r = browser
            .drive_upload_with(&w, "notes", "b.txt", b"web", false, |_| {
                n += 1;
                edit(n)
            })
            .await;
        let e = r.unwrap_err();
        assert_eq!(e.code, ErrorCode::InvalidState, "{e:?}");
        assert!(e.message.contains("别处"), "{}", e.message);
        let names: Vec<String> = browser.drive_ls("notes", "").await.unwrap().into_iter().map(|e| e.name).collect();
        assert_eq!(names, ["a.txt", "laptop-1.txt", "laptop-11.txt", "laptop-12.txt", "readme.md"], "没有 b.txt，别处的修改都在");
        let log = w.cli_ok("laptop", &["drive", "log", "notes"]).await;
        assert_eq!(log["commits"][0]["message"], "laptop 12", "{log}");
    },
}

scenario! {
    name: web_upload_rejects_big_files_locally_and_leaves_no_partial_commit,
    covers: "R174",
    nodes: ["laptop", "anchor"],
    real: yes,
    run: |w: World| async move {
        setup(&w, &["anchor"]).await;
        let browser = logged_in(&w, "phone", 42, WRITER).await;
        let head = anchor_head(&w).await;

        // F174-5：超过 100 MB 在本地拒绝，不发任何请求（存储设备没有新的审计记录）。
        let before = audit(&w, "anchor").await.len();
        let huge = vec![0u8; 100 * 1024 * 1024 + 1];
        let e = browser.drive_upload(&w, "notes", "huge.bin", &huge, false).await.unwrap_err();
        assert_eq!(e.code, ErrorCode::InvalidInput, "{e:?}");
        assert!(e.message.contains("100 MB"), "{}", e.message);
        drop(huge);
        assert_eq!(audit(&w, "anchor").await.len(), before, "本地拒绝不应发出请求");

        // 中途离开页面（上传被丢弃）：这次提交不生效，工作区里没有半个文件。
        let big = pseudo_random(6 * 1024 * 1024, 9);
        assert!(browser.drive_upload_abandoned(&w, "notes", "big.bin", &big, 1024 * 1024).await, "应当在传完之前被丢弃");
        assert_eq!(anchor_head(&w).await, head, "中途离开不应提交");
        let names: Vec<String> = browser.drive_ls("notes", "").await.unwrap().into_iter().map(|e| e.name).collect();
        assert_eq!(names, ["readme.md"]);
        // 之后重新上传照常成功，内容逐字节相同。
        committed(browser.drive_upload(&w, "notes", "big.bin", &big, false).await);
        assert_eq!(browser.drive_read("notes", "big.bin", u64::MAX).await.unwrap().bytes, big);
    },
}
