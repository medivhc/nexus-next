//! daemon 系统级保活安装（R146）。功能点见 docs/feature-points/daemon-autostart.md。
//! 全部用 NEXUS_SERVICE_MANAGER_DRY_RUN=1 + NEXUS_AUTOSTART_DIR=<临时目录>：不调用真实的
//! systemctl / launchctl / schtasks，不修改系统服务。
#![cfg(unix)]

use nexus_testkit::{scenario, World};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::process::Command;

struct Out {
    code: i32,
    stdout: String,
    stderr: String,
}

/// 运行真实的 nexus 二进制（dry-run，定义文件写到 `dir`）。
fn nexus(dir: &Path, platform: &str, args: &[&str]) -> Out {
    let out = Command::new(env!("CARGO_BIN_EXE_nexus"))
        .args(args)
        .env("NEXUS_SERVICE_MANAGER_DRY_RUN", "1")
        .env("NEXUS_AUTOSTART_DIR", dir.join("units"))
        .env("NEXUS_AUTOSTART_PLATFORM", platform)
        .env("HOME", dir)
        .env_remove("NEXUS_DATA_DIR")
        .env_remove("XDG_CONFIG_HOME")
        .output()
        .expect("无法运行 nexus");
    Out {
        code: out.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    }
}

fn ok(dir: &Path, platform: &str, args: &[&str]) -> Value {
    let o = nexus(dir, platform, args);
    assert_eq!(o.code, 0, "nexus {args:?} 失败：{} {}", o.stdout, o.stderr);
    serde_json::from_str(&o.stdout).unwrap_or_else(|e| panic!("输出不是 JSON（{e}）：{:?}", o.stdout))
}

fn exe() -> String {
    std::fs::canonicalize(env!("CARGO_BIN_EXE_nexus")).unwrap().display().to_string()
}

fn cmds(v: &Value) -> Vec<Vec<String>> {
    v["commands"]
        .as_array()
        .unwrap_or_else(|| panic!("没有 commands：{v}"))
        .iter()
        .map(|c| c.as_array().unwrap().iter().map(|s| s.as_str().unwrap().to_string()).collect())
        .collect()
}

fn argv(s: &[&str]) -> Vec<String> {
    s.iter().map(|x| x.to_string()).collect()
}

fn unit(dir: &Path, scope: &str) -> PathBuf {
    dir.join("units").join(scope).join("nexus.service")
}

// covers: R146
// FP-R146-01 / 02 / 03 / 04：Linux 用户级安装、幂等更新、状态、卸载。
#[test]
fn systemd_user_install_update_status_uninstall() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let data = dir.join("data");
    let data_s = data.to_str().unwrap();

    // 未安装
    let st = ok(dir, "linux", &["--data-dir", data_s, "daemon", "status", "--json"]);
    assert_eq!(st["manager"], "none", "{st}");
    assert_eq!(st["installed"], false, "{st}");

    // FP-R146-01
    let v = ok(dir, "linux", &["--data-dir", data_s, "daemon", "install", "--json", "--name", "home", "--relay-only"]);
    assert_eq!(v["manager"], "systemd-user", "{v}");
    assert_eq!(v["action"], "installed", "{v}");
    assert_eq!(v["dry_run"], true, "{v}");
    assert_eq!(v["exe"], exe(), "{v}");
    assert_eq!(v["daemon_args"], json!(["--name", "home", "--relay-only"]), "{v}");
    let path = unit(dir, "user");
    assert_eq!(v["definition_path"], path.display().to_string(), "{v}");
    let text = std::fs::read_to_string(&path).unwrap();
    let exec = format!("ExecStart=\"{}\" \"--data-dir\" \"{}\" \"daemon\" \"--name\" \"home\" \"--relay-only\"", exe(), data_s);
    assert!(text.contains(&exec), "{text}");
    for line in ["Restart=always", "KillMode=process", "WantedBy=default.target", "Environment=NEXUS_SUPERVISOR=systemd-user"] {
        assert!(text.lines().any(|l| l == line), "缺少 {line}：{text}");
    }
    assert_eq!(
        cmds(&v),
        vec![
            argv(&["systemctl", "--user", "daemon-reload"]),
            argv(&["systemctl", "--user", "enable", "nexus.service"]),
            argv(&["systemctl", "--user", "restart", "nexus.service"]),
        ]
    );
    let record: Value = serde_json::from_str(&std::fs::read_to_string(data.join("autostart.json")).unwrap()).unwrap();
    assert_eq!(record["manager"], "systemd-user", "{record}");
    assert_eq!(record["exe"], exe(), "{record}");
    assert_eq!(record["daemon_args"], json!(["--name", "home", "--relay-only"]), "{record}");

    // FP-R146-02：相同参数 → unchanged，不重启
    let v = ok(dir, "linux", &["--data-dir", data_s, "daemon", "install", "--json", "--name", "home", "--relay-only"]);
    assert_eq!(v["action"], "unchanged", "{v}");
    assert_eq!(std::fs::read_to_string(&path).unwrap(), text);
    assert_eq!(cmds(&v).last().unwrap(), &argv(&["systemctl", "--user", "start", "nexus.service"]));
    // 换参数 → updated，重启；也接受 `--` 分隔
    let v = ok(dir, "linux", &["--data-dir", data_s, "daemon", "install", "--user", "--json", "--", "--name", "office"]);
    assert_eq!(v["action"], "updated", "{v}");
    let text2 = std::fs::read_to_string(&path).unwrap();
    assert!(text2.contains("\"--name\" \"office\""), "{text2}");
    assert!(!text2.contains("\"home\""), "{text2}");
    assert_eq!(cmds(&v).last().unwrap(), &argv(&["systemctl", "--user", "restart", "nexus.service"]));
    assert_eq!(std::fs::read_dir(path.parent().unwrap()).unwrap().count(), 1, "只有一份定义文件");

    // FP-R146-04
    let st = ok(dir, "linux", &["--data-dir", data_s, "daemon", "status", "--json"]);
    assert_eq!(st["manager"], "systemd-user", "{st}");
    assert_eq!(st["installed"], true, "{st}");
    assert_eq!(st["definition_path"], path.display().to_string(), "{st}");
    assert_eq!(st["active"], "unknown", "{st}");
    assert_eq!(st["record"]["daemon_args"], json!(["--name", "office"]), "{st}");
    assert!(cmds(&st).is_empty(), "dry-run 下不执行查询：{st}");
    let text = nexus(dir, "linux", &["--data-dir", data_s, "daemon", "status"]);
    assert_eq!(text.code, 0);
    assert!(text.stdout.contains("systemd-user"), "{}", text.stdout);

    // FP-R146-03
    let v = ok(dir, "linux", &["--data-dir", data_s, "daemon", "uninstall", "--json"]);
    assert_eq!(v["action"], "removed", "{v}");
    assert_eq!(
        cmds(&v),
        vec![
            argv(&["systemctl", "--user", "disable", "--now", "nexus.service"]),
            argv(&["systemctl", "--user", "daemon-reload"]),
        ]
    );
    assert!(!path.exists());
    assert!(!data.join("autostart.json").exists());
    let v = ok(dir, "linux", &["--data-dir", data_s, "daemon", "uninstall", "--json"]);
    assert_eq!(v["action"], "not_installed", "{v}");
    assert!(cmds(&v).is_empty(), "{v}");
}

// covers: R146
// FP-R146-06：系统级需要 root；--user 与 --system 互斥。
#[test]
fn systemd_system_scope() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let data = dir.join("data");
    let data_s = data.to_str().unwrap();
    let both = nexus(dir, "linux", &["--data-dir", data_s, "daemon", "install", "--user", "--system", "--json"]);
    assert_eq!(both.code, nexus_cli::EXIT_USAGE, "{} {}", both.stdout, both.stderr);
    let root = unsafe_is_root();
    let o = nexus(dir, "linux", &["--data-dir", data_s, "daemon", "install", "--system", "--json", "--name", "vps"]);
    if !root {
        assert_eq!(o.code, nexus_cli::EXIT_USAGE, "{} {}", o.stdout, o.stderr);
        assert!(o.stderr.contains("root"), "{}", o.stderr);
        assert!(!unit(dir, "system").exists());
        return;
    }
    assert_eq!(o.code, 0, "{} {}", o.stdout, o.stderr);
    let v: Value = serde_json::from_str(&o.stdout).unwrap();
    assert_eq!(v["manager"], "systemd-system", "{v}");
    let text = std::fs::read_to_string(unit(dir, "system")).unwrap();
    assert!(text.lines().any(|l| l == "WantedBy=multi-user.target"), "{text}");
    assert_eq!(cmds(&v)[0], argv(&["systemctl", "daemon-reload"]));
    let st = ok(dir, "linux", &["--data-dir", data_s, "daemon", "status", "--json"]);
    assert_eq!(st["manager"], "systemd-system", "{st}");
    let v = ok(dir, "linux", &["--data-dir", data_s, "daemon", "uninstall", "--system", "--json"]);
    assert_eq!(v["action"], "removed", "{v}");
    assert_eq!(cmds(&v)[0], argv(&["systemctl", "disable", "--now", "nexus.service"]));
}

fn unsafe_is_root() -> bool {
    let out = Command::new("id").arg("-u").output().unwrap();
    String::from_utf8_lossy(&out.stdout).trim() == "0"
}

// covers: R146
// FP-R146-07 / 10：参数校验；前台运行的旧用法不受影响。
#[test]
fn rejects_bad_daemon_args_and_keeps_foreground_usage() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    for bad in [&["--no-such-flag"][..], &["--preflight"], &["install"]] {
        let mut args = vec!["daemon", "install", "--json"];
        args.extend_from_slice(bad);
        let o = nexus(dir, "linux", &args);
        assert_eq!(o.code, nexus_cli::EXIT_USAGE, "{bad:?}: {} {}", o.stdout, o.stderr);
    }
    assert!(!dir.join("units").exists(), "参数不对时不应写任何文件");
    let o = nexus(dir, "linux", &["daemon", "--name", "x", "install"]);
    assert_eq!(o.code, nexus_cli::EXIT_USAGE, "{} {}", o.stdout, o.stderr);
    let parsed = nexus_cli::parse(["daemon", "--name", "x", "--relay-only"], &mut Null).expect("旧用法仍可解析");
    match parsed.cmd {
        nexus_cli::Cmd::Daemon { name, relay_only, action, .. } => {
            assert_eq!(name.as_deref(), Some("x"));
            assert!(relay_only);
            assert!(action.is_none());
        }
        other => panic!("{other:?}"),
    }
}

struct Null;
impl nexus_cli::Sink for Null {
    fn out(&mut self, _: &[u8]) {}
    fn err(&mut self, _: &[u8]) {}
}

// covers: R146
// FP-R146-08：macOS launchd。
#[test]
fn launchd_plist_and_commands() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let data = dir.join("data");
    let data_s = data.to_str().unwrap();
    let v = ok(dir, "macos", &["--data-dir", data_s, "daemon", "install", "--json", "--name", "a&b"]);
    assert_eq!(v["manager"], "launchd", "{v}");
    let plist = dir.join("units/user/link.bewith.nexus.plist");
    assert_eq!(v["definition_path"], plist.display().to_string());
    let text = std::fs::read_to_string(&plist).unwrap();
    assert!(text.contains("<key>KeepAlive</key>"), "{text}");
    assert!(text.contains("<key>RunAtLoad</key>"), "{text}");
    assert!(text.contains(&format!("<string>{}</string>", exe())), "{text}");
    assert!(text.contains("<string>a&amp;b</string>"), "{text}");
    let uid = String::from_utf8_lossy(&Command::new("id").arg("-u").output().unwrap().stdout).trim().to_string();
    let domain = format!("gui/{uid}");
    assert_eq!(
        cmds(&v),
        vec![
            argv(&["launchctl", "bootout", &format!("{domain}/link.bewith.nexus")]),
            argv(&["launchctl", "bootstrap", &domain, plist.to_str().unwrap()]),
        ]
    );
    let v = ok(dir, "macos", &["--data-dir", data_s, "daemon", "uninstall", "--json"]);
    assert_eq!(v["action"], "removed", "{v}");
    assert_eq!(cmds(&v), vec![argv(&["launchctl", "bootout", &format!("{domain}/link.bewith.nexus")])]);
    assert!(!plist.exists());
}

// covers: R146
// FP-R146-09：Windows 计划任务。
#[test]
fn schtasks_xml_and_commands() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let data = dir.join("data");
    let data_s = data.to_str().unwrap();
    let v = ok(dir, "windows", &["--data-dir", data_s, "daemon", "install", "--json", "--name", "my pc"]);
    assert_eq!(v["manager"], "schtasks", "{v}");
    let xml = dir.join("units/user/nexus-task.xml");
    let bytes = std::fs::read(&xml).unwrap();
    assert_eq!(&bytes[..2], &[0xFF, 0xFE], "UTF-16LE BOM");
    let units: Vec<u16> = bytes[2..].chunks(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
    let text = String::from_utf16(&units).unwrap();
    for frag in ["<LogonTrigger>", "<RestartOnFailure>", "<ExecutionTimeLimit>PT0S</ExecutionTimeLimit>", "&quot;my pc&quot;"] {
        assert!(text.contains(frag), "缺少 {frag}：{text}");
    }
    let xml_s = xml.to_str().unwrap();
    assert_eq!(
        cmds(&v),
        vec![argv(&["schtasks", "/Create", "/TN", "Nexus", "/XML", xml_s, "/F"]), argv(&["schtasks", "/Run", "/TN", "Nexus"])]
    );
    let v = ok(dir, "windows", &["--data-dir", data_s, "daemon", "uninstall", "--json"]);
    assert_eq!(
        cmds(&v),
        vec![argv(&["schtasks", "/End", "/TN", "Nexus"]), argv(&["schtasks", "/Delete", "/TN", "Nexus", "/F"])]
    );
    assert!(!xml.exists());
}

async fn host_nexus(w: &World, units: &Path, extra: &[&str]) -> nexus_testkit::Output {
    let env_dir = format!("NEXUS_AUTOSTART_DIR={}", units.display());
    let mut a: Vec<&str> = vec!["env", "NEXUS_SERVICE_MANAGER_DRY_RUN=1", "NEXUS_AUTOSTART_PLATFORM=linux", &env_dir, "nexus"];
    a.extend_from_slice(extra);
    w.host("home", &a, b"").await
}

scenario! {
    name: status_shows_supervisor,
    covers: "R146, R94",
    nodes: ["home"],
    sim: (pending "守护方式由命令行读本机的服务定义文件，只在真实后端"),
    real: yes,
    run: |w: World| async move {
        // FP-R146-05
        let units = w.home_dir("home").join("units");
        let o = host_nexus(&w, &units, &["status", "--json"]).await;
        assert_eq!(o.code, 0, "{} {}", o.stdout, o.stderr);
        let v: Value = serde_json::from_str(&o.stdout).unwrap();
        assert_eq!(v["supervisor"], "none", "{v}");
        // FP-R146-11：前台的常驻程序还在运行，install 拒绝，不写文件
        let o = host_nexus(&w, &units, &["daemon", "install", "--json", "--name", "home"]).await;
        assert_eq!(o.code, nexus_cli::EXIT_INVALID_STATE, "{} {}", o.stdout, o.stderr);
        let err: Value = serde_json::from_str(o.stderr.trim()).unwrap();
        assert_eq!(err["error"], "daemon_running", "{err}");
        let msg = err["message"].as_str().unwrap();
        assert!(msg.contains("--replace") && msg.contains("Ctrl+C"), "{msg}");
        assert!(!units.join("user/nexus.service").exists());
        assert_eq!(w.cli_ok("home", &["status"]).await["name"], "home", "前台常驻程序不受影响");
        // --replace：请它退出（dry-run 只列出命令，不真的结束）
        let o = host_nexus(&w, &units, &["daemon", "install", "--json", "--replace", "--name", "home"]).await;
        assert_eq!(o.code, 0, "{} {}", o.stdout, o.stderr);
        let v: Value = serde_json::from_str(&o.stdout).unwrap();
        let pid = v["replaced_pid"].as_u64().unwrap_or_else(|| panic!("没有 replaced_pid：{v}"));
        assert_eq!(v["commands"][0], json!(["kill", "-TERM", pid.to_string()]), "{v}");
        // FP-R146-05 / 12：守护方式与 linger 下一步
        let step = v["next_steps"][0].as_str().unwrap_or_else(|| panic!("没有 linger 下一步：{v}")).to_string();
        assert!(step.starts_with("loginctl enable-linger "), "{step}");
        let o = host_nexus(&w, &units, &["status", "--json"]).await;
        let v: Value = serde_json::from_str(&o.stdout).unwrap();
        assert_eq!(v["supervisor"], "systemd-user", "{v}");
        assert_eq!(v["supervisor_linger"], false, "{v}");
        assert_eq!(v["supervisor_next_steps"], json!([step]), "{v}");
        let o = host_nexus(&w, &units, &["status"]).await;
        assert!(o.stdout.contains("守护方式：systemd-user"), "{}", o.stdout);
        assert!(o.stdout.contains(&step), "{}", o.stdout);
        let o = host_nexus(&w, &units, &["daemon", "status", "--json"]).await;
        let v: Value = serde_json::from_str(&o.stdout).unwrap();
        assert_eq!(v["next_steps"], json!([step]), "{v}");
        // doctor（R94）：守护方式检查是提示，不影响结论
        let o = host_nexus(&w, &units, &["doctor", "--json"]).await;
        let v: Value = serde_json::from_str(&o.stdout).unwrap();
        let sup = v["checks"].as_array().unwrap().iter().find(|c| c["name"] == "supervisor").cloned().unwrap_or_else(|| panic!("{v}"));
        assert_eq!(sup["status"], "info", "{sup}");
        assert_eq!(sup["suggestion"], step.as_str(), "{sup}");
        // 开了 linger 后不再提示
        let user = step.trim_start_matches("loginctl enable-linger ");
        std::fs::create_dir_all(units.join("linger")).unwrap();
        std::fs::write(units.join("linger").join(user), "").unwrap();
        let o = host_nexus(&w, &units, &["doctor", "--json"]).await;
        let v: Value = serde_json::from_str(&o.stdout).unwrap();
        let sup = v["checks"].as_array().unwrap().iter().find(|c| c["name"] == "supervisor").cloned().unwrap();
        assert_eq!(sup["status"], "ok", "{sup}");
    },
}
