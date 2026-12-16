//! 网页分段预览、分段下载（R241）和大文件分段上传（R242）。功能点见 docs/feature-points/drive-cross-platform.md。
//!
//! 浏览器运行的是页面用的同一份网页节点核心：`WebNode::drive_read_range` 按段读，`WebNode::drive_upload_from`
//! 按段读本地文件（页面里是 `File.slice()`），协议不变。laptop 是管理设备，anchor 是存储设备，desktop 用
//! `drive sync` 读。

use std::sync::atomic::{AtomicU64, Ordering};

use nexus_core_proto::webauthn::soft::SoftAuthenticator;
use nexus_testkit::{pseudo_random, scenario, Browser, UploadOutcome, UploadSource, World};
use nexus_wire::ErrorCode;

fn passkey(seed: u8) -> SoftAuthenticator {
    SoftAuthenticator::new([seed; 32], "bewith.link", "https://bewith.link")
}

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

const WRITER: &[&str] = &["node.info@**", "drive.read@**", "drive.write@anchor/drive/notes"];
const MIB: u64 = 1024 * 1024;

/// 按位置算出来的内容，不占内存：第 `i` 个字节只取决于 `seed` 和 `i`。
struct Generated {
    size: u64,
    seed: u64,
    /// 读满这么多字节以后，后面读到的内容变了（模拟两遍之间文件被改）。0 表示不变。
    change_after: u64,
    read: AtomicU64,
}

impl Generated {
    fn new(size: u64, seed: u64) -> Self {
        Generated { size, seed, change_after: 0, read: AtomicU64::new(0) }
    }
    fn byte(&self, i: u64) -> u8 {
        let mut x = (i / 8).wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ self.seed.wrapping_mul(0xD6E8_FEB8_6659_FD93);
        x ^= x >> 29;
        x = x.wrapping_mul(0xBF58_476D_1CE4_E5B9);
        x ^= x >> 32;
        (x >> ((i % 8) * 8)) as u8
    }
    fn range(&self, offset: u64, len: u64) -> Vec<u8> {
        (offset..offset + len).map(|i| self.byte(i)).collect()
    }
}

impl UploadSource for Generated {
    fn size(&self) -> u64 {
        self.size
    }
    fn read(&self, offset: u64, len: u64) -> impl std::future::Future<Output = Result<Vec<u8>, String>> {
        assert!(offset + len <= self.size, "读越过了末尾：{offset}+{len} > {}", self.size);
        let before = self.read.fetch_add(len, Ordering::SeqCst);
        let mut bytes = self.range(offset, len);
        if self.change_after > 0 && before >= self.change_after {
            for b in &mut bytes {
                *b ^= 0x5a;
            }
        }
        std::future::ready(Ok(bytes))
    }
}

scenario! {
    name: web_reads_a_file_in_segments,
    covers: "R241",
    nodes: ["laptop", "anchor"],
    real: yes,
    run: |w: World| async move {
        setup(&w, &["anchor"]).await;
        let big = pseudo_random(3 * MIB as usize + 12345, 7);
        w.cli_with_stdin("laptop", &["drive", "put", "notes:/big.bin", "--json"], &big).await;
        w.cli_ok("laptop", &["drive", "commit", "notes", "-m", "big"]).await;
        // 只读授权也能分段读。
        let browser = logged_in(&w, "reader", 51, &["node.info@**", "drive.read@**"]).await;

        // F241-1：预览先取开头 1 MiB，告诉页面还有没读完的部分和总长度。
        let head = browser.drive_read_range("notes", "big.bin", 0, MIB).await.unwrap();
        assert_eq!((head.size, head.bytes.len() as u64, head.truncated), (big.len() as u64, MIB, true));
        assert_eq!(head.bytes, big[..MIB as usize]);

        // F241-2：“显示更多”从已显示的位置接着读；块的边界不影响结果。
        let next = browser.drive_read_range("notes", "big.bin", MIB, MIB).await.unwrap();
        assert_eq!(next.bytes, big[MIB as usize..2 * MIB as usize]);
        let odd = browser.drive_read_range("notes", "big.bin", 70_001, 333).await.unwrap();
        assert_eq!(odd.bytes, big[70_001..70_334]);

        // F241-3：下载按段读完整个文件，拼起来和原文件一样；最后一段 truncated 为 false。
        let mut all = Vec::new();
        let mut last = None;
        while last.as_ref().map(|f: &nexus_testkit::nexus_web_core::DriveFile| f.truncated) != Some(false) {
            let part = browser.drive_read_range("notes", "big.bin", all.len() as u64, 1_000_000).await.unwrap();
            all.extend_from_slice(&part.bytes);
            last = Some(part);
        }
        assert_eq!(all, big, "分段下载拼起来就是原文件");

        // 越过末尾：没有内容，也不算没读完。
        let past = browser.drive_read_range("notes", "big.bin", big.len() as u64 + 10, MIB).await.unwrap();
        assert_eq!((past.bytes.len(), past.truncated), (0, false));
        // 目录不能按段读。
        assert_eq!(browser.drive_read_range("notes", "", 0, 10).await.unwrap_err().code, ErrorCode::InvalidInput);
        // 原来的 drive_read 行为不变：读开头。
        assert_eq!(browser.drive_read("notes", "readme.md", 100).await.unwrap().bytes, b"# notes\n");
    },
}

scenario! {
    name: web_uploads_a_large_file_in_segments,
    covers: "R242",
    nodes: ["laptop", "anchor", "desktop"],
    real: yes,
    run: |w: World| async move {
        setup(&w, &["anchor", "desktop"]).await;
        let browser = logged_in(&w, "phone", 52, WRITER).await;

        // F242-1：超过原来 100 MB 上限的文件，按段读、按段上传，提交成功；另一台设备同步后长度和内容一致。
        let size = 110 * MIB + 7;
        let source = Generated::new(size, 1);
        let (r, reads) = browser.drive_upload_from(&w, "notes", "video/big.bin", &source, false).await;
        let commit = match r {
            Ok(UploadOutcome::Committed { commit, .. }) => commit,
            other => panic!("应当提交成功：{other:?}"),
        };
        assert_eq!(anchor_head(&w).await, commit);
        assert_eq!(reads.last(), Some(&(size, size)), "读文件的进度应当走到 100%");
        // 读两遍：第一遍全读，第二遍只读缺的块（窗口边上的块会多读一点）。
        let total = source.read.load(Ordering::SeqCst);
        assert!(total >= size && total <= 2 * size + 8 * MIB, "两遍读：{total}");

        w.cli_ok("desktop", &["drive", "sync", "notes"]).await;
        let ls = w.cli_ok("desktop", &["drive", "ls", "notes:/video"]).await;
        assert_eq!(ls["entries"][0]["size"].as_u64(), Some(size), "{ls}");
        for off in [0, 64 * MIB - 3, size - 1000] {
            let part = browser.drive_read_range("notes", "video/big.bin", off, 1000).await.unwrap();
            assert_eq!(part.bytes, source.range(off, 1000.min(size - off)), "offset {off}");
        }
        let log = w.cli_ok("desktop", &["drive", "log", "notes"]).await;
        assert_eq!(log["commits"][0]["message"], "网页上传：big.bin", "{log}");

        // F242-2：超过 1 GiB 的文件在本地就被拒，不读文件、不联系存储设备、不提交。
        let head = anchor_head(&w).await;
        let huge = Generated::new(1024 * MIB + 1, 2);
        let (r, reads) = browser.drive_upload_from(&w, "notes", "huge.bin", &huge, false).await;
        let e = r.unwrap_err();
        assert_eq!(e.code, ErrorCode::InvalidInput, "{e:?}");
        assert!(e.message.contains("1 GB"), "{}", e.message);
        assert!(reads.is_empty() && huge.read.load(Ordering::SeqCst) == 0, "不应读文件");
        assert_eq!(anchor_head(&w).await, head);

        // F242-3：第一遍读完以后文件被改了：块的哈希对不上，这次上传不生效，工作区不变。
        let mut moving = Generated::new(5 * MIB, 3);
        moving.change_after = 5 * MIB;
        let (r, _) = browser.drive_upload_from(&w, "notes", "moving.bin", &moving, false).await;
        let e = r.unwrap_err();
        assert_eq!(e.code, ErrorCode::InvalidState, "{e:?}");
        assert!(e.message.contains("被改动"), "{}", e.message);
        assert_eq!(anchor_head(&w).await, head, "改动过的文件不应提交");

        // F242-4：同名先问；覆盖后新内容生效。小文件走同一条路。
        let small = Generated::new(1000, 4);
        let (r, _) = browser.drive_upload_from(&w, "notes", "video/big.bin", &small, false).await;
        assert_eq!(r, Ok(UploadOutcome::Exists));
        let (r, _) = browser.drive_upload_from(&w, "notes", "video/big.bin", &small, true).await;
        assert!(matches!(r, Ok(UploadOutcome::Committed { .. })), "{r:?}");
        assert_eq!(browser.drive_read("notes", "video/big.bin", u64::MAX).await.unwrap().bytes, small.range(0, 1000));

        // 内存里的上传接口仍是 100 MB 上限（页面不再用它传大文件）。
        let e = browser.drive_upload(&w, "notes", "mem.bin", &vec![0u8; 100 * MIB as usize + 1], false).await.unwrap_err();
        assert_eq!(e.code, ErrorCode::InvalidInput);
    },
}
