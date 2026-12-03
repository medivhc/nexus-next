//! 恢复码抄写校验（R144）与恢复就绪、恢复码不进 Vault（R145）。
//! 功能点见 docs/feature-points/recovery-readiness.md。

use nexus_testkit::{scenario, World};
use serde_json::Value;
use std::cell::Cell;

fn json(text: &str) -> Value {
    serde_json::from_str(text).unwrap_or_else(|e| panic!("输出不是合法的 JSON（{e}）：{text:?}"))
}

/// 输出里第一个恰好 64 个十六进制字符的词：交互式输出里的恢复码。
fn code_in(transcript: &str) -> String {
    transcript
        .split(|c: char| !c.is_ascii_hexdigit())
        .find(|w| w.len() == 64)
        .unwrap_or_else(|| panic!("输出里没有恢复码：{transcript}"))
        .to_string()
}

/// 分组、大写：用户抄写时常见的写法。
fn grouped(code: &str) -> String {
    code.to_uppercase().as_bytes().chunks(8).map(|c| std::str::from_utf8(c).unwrap()).collect::<Vec<_>>().join("-")
}

async fn recovery(w: &World, node: &str) -> Value {
    w.cli_ok(node, &["status"]).await["recovery"].clone()
}

/// 建网（显式跳过校验），返回恢复码；members 依次加入。
async fn network(w: &World, members: &[&str]) -> String {
    let init = w.cli_ok("laptop", &["init", "--skip-recovery-check", "--name", "laptop"]).await;
    let code = init["recovery_code"].as_str().unwrap().to_string();
    for m in members {
        let join = w.cli_ok(m, &["join"]).await;
        w.cli_ok("laptop", &["device", "approve", join["code"].as_str().unwrap(), "--name", m]).await;
    }
    code
}

scenario! {
    name: init_without_terminal_needs_explicit_opt_out,
    covers: "R144",
    nodes: ["laptop"],
    real: yes,
    run: |w: World| async move {
        // FP-R144-01：非交互（测试里没有终端）、带或不带 --json，都在生成任何东西之前拒绝。
        for args in [&["init", "--name", "laptop", "--json"][..], &["init", "--name", "laptop"][..]] {
            let out = w.cli("laptop", args).await;
            assert_eq!(out.code, 102, "{args:?} stderr: {}", out.stderr);
            let e = json(&out.stderr);
            assert_eq!(e["error"], "recovery_check_required", "{e}");
            let fix = if args.contains(&"--json") {
                "nexus init --skip-recovery-check --name laptop --json"
            } else {
                "nexus init --skip-recovery-check --name laptop"
            };
            assert_eq!(e["fix"], fix, "{e}");
            assert!(e["message"].as_str().unwrap().contains(fix), "错误信息要直接写出可复制的修复命令：{e}");
            assert!(out.stdout.is_empty(), "拒绝时不应当输出恢复码：{}", out.stdout);
        }
        let st = w.cli_ok("laptop", &["status"]).await;
        assert!(st["roster_version"].is_null(), "拒绝后本机不应当已建网：{st}");
        assert!(st.get("recovery").is_none(), "未建网时不显示恢复就绪：{st}");

        let init = w.cli_ok("laptop", &["init", "--name", "laptop", "--skip-recovery-check"]).await;
        assert_eq!(init["recovery_code"].as_str().unwrap().len(), 64, "{init}");
        assert_eq!(init["recovery_check"], "skipped", "{init}");
        assert_eq!(recovery(&w, "laptop").await["state"], "skipped");
    },
}

scenario! {
    name: rotate_root_without_terminal_needs_explicit_opt_out,
    covers: "R144",
    nodes: ["laptop", "home"],
    real: yes,
    run: |w: World| async move {
        let old = network(&w, &["home"]).await;
        let before = w.cli_ok("laptop", &["status"]).await["roster_version"].clone();
        // FP-R144-02
        let out = w.cli("laptop", &["rotate-root", "--json"]).await;
        assert_eq!(out.code, 102, "stderr: {}", out.stderr);
        assert_eq!(json(&out.stderr)["error"], "recovery_check_required", "{}", out.stderr);
        assert_eq!(json(&out.stderr)["fix"], "nexus rotate-root --skip-recovery-check --json", "{}", out.stderr);
        assert_eq!(w.cli_ok("laptop", &["status"]).await["roster_version"], before, "拒绝时不应当轮换");
        // 旧恢复码仍是当前的：Vault 仍然拒绝它
        assert_eq!(w.cli("laptop", &["vault", "put", "k", "--value", &old, "--json"]).await.code, 107);

        let rot = w.cli_ok("laptop", &["rotate-root", "--skip-recovery-check"]).await;
        assert_ne!(rot["recovery_code"], Value::from(old.clone()), "{rot}");
        assert_eq!(rot["recovery_check"], "skipped", "{rot}");
        assert_ne!(w.cli_ok("laptop", &["status"]).await["roster_version"], before);
    },
}

scenario! {
    name: interactive_recovery_check,
    covers: "R144",
    nodes: ["laptop", "other"],
    real: (pending "testkit 的命令行子进程没有伪终端；真实伪终端由 tools/recovery_pty_check.py 覆盖"),
    run: |w: World| async move {
        // FP-R144-03：回车继续 → 抄错 → show 重新显示 → 回车 → 分组大写的正确恢复码。
        let asked = Cell::new(0);
        let out = w.cli_interactive("laptop", &["init", "--name", "laptop"], |shown: &str| {
            asked.set(asked.get() + 1);
            match asked.get() {
                1 | 4 => Some(String::new()),
                2 => Some("0".repeat(64)),
                3 => Some("show\n".into()),
                _ => Some(grouped(&code_in(shown))),
            }
        }).await;
        assert_eq!(out.code, 0, "stdout: {}\nstderr: {}", out.stdout, out.stderr);
        assert_eq!(asked.get(), 5, "{}", out.stdout);
        assert!(out.stdout.contains("离线"), "应当引导带外离线保存：{}", out.stdout);
        assert!(out.stdout.contains("不一致") && out.stdout.contains("show"), "抄错时应当说明并提示可以重新显示：{}", out.stdout);
        let code = code_in(&out.stdout);
        assert_eq!(out.stdout.matches(code.as_str()).count(), 2, "show 之后应当重新显示一次恢复码：{}", out.stdout);
        assert!(out.stdout.contains("已确认"), "{}", out.stdout);
        let r = recovery(&w, "laptop").await;
        assert_eq!(r["state"], "confirmed", "{r}");
        assert!(r["checked_at_ms"].as_u64().is_some() && r["generated_at_ms"].as_u64().is_some(), "{r}");
        let first_generated = r["generated_at_ms"].as_u64().unwrap();

        // 交互式 rotate-root：一次回填正确。
        w.advance(std::time::Duration::from_secs(60)).await;
        let asked = Cell::new(0);
        let out = w.cli_interactive("laptop", &["rotate-root"], |shown: &str| {
            asked.set(asked.get() + 1);
            if asked.get() == 1 { Some(String::new()) } else { Some(code_in(shown)) }
        }).await;
        assert_eq!(out.code, 0, "stdout: {}\nstderr: {}", out.stdout, out.stderr);
        let r = recovery(&w, "laptop").await;
        assert_eq!(r["state"], "confirmed", "{r}");
        assert!(r["generated_at_ms"].as_u64().unwrap() > first_generated, "{r}");

        // Negative：放弃（输入结束）。网络已建立，但恢复码未确认。
        let asked = Cell::new(0);
        let out = w.cli_interactive("other", &["init", "--name", "other"], |_: &str| {
            asked.set(asked.get() + 1);
            (asked.get() == 1).then(String::new)
        }).await;
        assert_eq!(out.code, 107, "stdout: {}\nstderr: {}", out.stdout, out.stderr);
        let e = json(&out.stderr);
        assert_eq!(e["error"], "recovery_unconfirmed", "{e}");
        let msg = e["message"].as_str().unwrap();
        assert!(msg.contains("nexus recovery confirm") && msg.contains("nexus rotate-root"), "放弃时要给出后路：{msg}");
        assert_eq!(w.cli_ok("other", &["status"]).await["roster_version"], 1);
        assert_eq!(recovery(&w, "other").await["state"], "unconfirmed");
    },
}

scenario! {
    name: recovery_confirm_later_from_stdin,
    covers: "R144",
    nodes: ["laptop", "home"],
    real: yes,
    run: |w: World| async move {
        let code = network(&w, &["home"]).await;
        // FP-R144-04
        let wrong = w.cli_with_stdin("laptop", &["recovery", "confirm", "--json"], "f".repeat(64).as_bytes()).await;
        assert_eq!(wrong.code, 107, "stderr: {}", wrong.stderr);
        assert!(!wrong.stderr.contains(&"f".repeat(64)), "错误信息里不应当回显输入：{}", wrong.stderr);
        assert_eq!(w.cli_with_stdin("laptop", &["recovery", "confirm", "--json"], b"1234").await.code, 107);
        assert_eq!(recovery(&w, "laptop").await["state"], "skipped");

        let ok = w.cli_with_stdin("laptop", &["recovery", "confirm", "--json"], format!("{}\n", grouped(&code)).as_bytes()).await;
        assert_eq!(ok.code, 0, "stderr: {}", ok.stderr);
        assert_eq!(json(&ok.stdout)["recovery"]["state"], "confirmed", "{}", ok.stdout);
        let r = recovery(&w, "laptop").await;
        assert_eq!(r["state"], "confirmed", "{r}");
        let generated = r["generated_at_ms"].as_u64().unwrap();

        let member = w.cli_with_stdin("home", &["recovery", "confirm", "--json"], code.as_bytes()).await;
        assert_eq!(member.code, 106, "stderr: {}", member.stderr);

        // 轮换后回到 skipped，旧恢复码不能再确认。
        w.advance(std::time::Duration::from_secs(5)).await;
        w.cli_ok("laptop", &["rotate-root", "--skip-recovery-check"]).await;
        let r = recovery(&w, "laptop").await;
        assert_eq!(r["state"], "skipped", "{r}");
        assert!(r["generated_at_ms"].as_u64().unwrap() > generated, "{r}");
        assert_eq!(w.cli_with_stdin("laptop", &["recovery", "confirm", "--json"], code.as_bytes()).await.code, 107);
    },
}

scenario! {
    name: vault_refuses_the_network_recovery_code,
    covers: "R145",
    nodes: ["laptop", "home", "other"],
    real: yes,
    run: |w: World| async move {
        let code = network(&w, &["home"]).await;
        // FP-R145-01
        for value in [code.clone(), grouped(&code), format!("root={code}\n"), format!("  {}  ", code.to_uppercase())] {
            let out = w.cli("laptop", &["vault", "put", "root", "--value", &value, "--device", "home", "--json"]).await;
            assert_eq!(out.code, 107, "{value:?} stderr: {}", out.stderr);
            let e = json(&out.stderr);
            assert!(e["message"].as_str().unwrap().contains("恢复码"), "{e}");
            assert!(!out.stderr.contains(&code), "错误信息里不应当回显恢复码：{}", out.stderr);
        }
        let piped = w.cli_with_stdin("laptop", &["vault", "put", "root", "--json"], code.as_bytes()).await;
        assert_eq!(piped.code, 107, "stderr: {}", piped.stderr);
        let ls = w.cli_ok("laptop", &["vault", "ls"]).await;
        assert!(ls["entries"].as_array().unwrap().is_empty(), "{ls}");

        // 别的网络的恢复码、普通秘密照常可以存。
        let foreign = w.cli_ok("other", &["init", "--skip-recovery-check", "--name", "other"]).await;
        let foreign = foreign["recovery_code"].as_str().unwrap().to_string();
        w.cli_ok("laptop", &["vault", "put", "foreign", "--value", &foreign]).await;
        w.cli_ok("laptop", &["vault", "put", "api", "--value", "sk-123"]).await;

        // 轮换后旧恢复码已经失效，可以存；新恢复码被拒。
        let rot = w.cli_ok("laptop", &["rotate-root", "--skip-recovery-check"]).await;
        let new = rot["recovery_code"].as_str().unwrap().to_string();
        w.cli_ok("laptop", &["vault", "put", "old", "--value", &code]).await;
        assert_eq!(w.cli("laptop", &["vault", "put", "new", "--value", &new, "--json"]).await.code, 107);
        let names: Vec<String> = w.cli_ok("laptop", &["vault", "ls"]).await["entries"]
            .as_array().unwrap().iter().map(|e| e["name"].as_str().unwrap().to_string()).collect();
        assert_eq!(names, ["api", "foreign", "old"], "{names:?}");
    },
}

scenario! {
    name: status_shows_recovery_readiness_on_the_admin,
    covers: "R145, R94",
    nodes: ["laptop", "home"],
    real: yes,
    run: |w: World| async move {
        let code = network(&w, &["home"]).await;
        // FP-R145-02
        let r = recovery(&w, "laptop").await;
        assert_eq!(r["state"], "skipped", "{r}");
        let generated = r["generated_at_ms"].as_u64().unwrap_or_else(|| panic!("应当有生成时间：{r}"));
        assert!(generated <= w.now().0, "{r}");
        let text = w.cli("laptop", &["status"]).await;
        assert_eq!(text.code, 0, "{}", text.stderr);
        assert!(text.stdout.contains("恢复码"), "{}", text.stdout);
        assert!(text.stdout.contains("下一步") && text.stdout.contains("nexus recovery confirm") && text.stdout.contains("nexus rotate-root"),
            "skipped 时要给出下一步命令：{}", text.stdout);
        assert!(r["next_step"].as_str().unwrap().contains("nexus recovery confirm"), "{r}");
        // nexus doctor（R94）在管理设备上也检查恢复就绪：skipped 记为警告，给出同样的下一步。
        let doctor = w.cli("laptop", &["doctor", "--json"]).await;
        let doctor = json(&doctor.stdout);
        let check = doctor["checks"].as_array().unwrap().iter().find(|c| c["name"] == "recovery")
            .unwrap_or_else(|| panic!("管理设备的 doctor 应当有恢复就绪检查：{doctor}"));
        assert_eq!(check["status"], "warn", "{check}");
        assert_eq!(check["suggestion"], r["next_step"], "{check}");
        let member = json(&w.cli("home", &["doctor", "--json"]).await.stdout);
        assert!(member["checks"].as_array().unwrap().iter().all(|c| c["name"] != "recovery"), "成员没有这一项：{member}");
        assert!(!text.stdout.contains(&code), "status 不应当显示恢复码：{}", text.stdout);

        assert!(w.cli_ok("home", &["status"]).await.get("recovery").is_none(), "成员不显示恢复就绪");
        assert!(w.cli_ok("laptop", &["status", "home"]).await.get("recovery").is_none(), "查看其他设备时不显示");
        let cred = w.cli_ok("laptop", &["agent", "issue", "--label", "ci", "--grant", "term.exec@home", "--ttl", "1h"]).await;
        let cred = cred["credential"].as_str().unwrap().to_string();
        let by_agent = w.cli("laptop", &["--agent", &cred, "status", "--json"]).await;
        assert_eq!(by_agent.code, 0, "{}", by_agent.stderr);
        assert!(json(&by_agent.stdout).get("recovery").is_none(), "agent 看不到恢复就绪：{}", by_agent.stdout);

        // 经 recover 成为管理设备：已证明持有恢复码，生成时间未知。
        w.take_offline("laptop");
        w.cli_ok("home", &["recover", &code]).await;
        let r = recovery(&w, "home").await;
        assert_eq!(r["state"], "confirmed", "{r}");
        assert!(r["generated_at_ms"].is_null(), "{r}");
        assert!(r["next_step"].is_null(), "已确认时没有下一步：{r}");
        let doctor = json(&w.cli("home", &["doctor", "--json"]).await.stdout);
        let check = doctor["checks"].as_array().unwrap().iter().find(|c| c["name"] == "recovery").cloned().unwrap();
        assert_eq!(check["status"], "ok", "{check}");
    },
}

scenario! {
    name: recovery_readiness_never_writes_the_code_to_disk,
    covers: "R145",
    nodes: ["laptop"],
    sim: (pending "仿真没有数据目录；落盘检查只在真实后端上做"),
    real: yes,
    run: |w: World| async move {
        let code = network(&w, &[]).await;
        let ok = w.cli_with_stdin("laptop", &["recovery", "confirm", "--json"], code.as_bytes()).await;
        assert_eq!(ok.code, 0, "{}", ok.stderr);
        assert_eq!(w.cli("laptop", &["vault", "put", "root", "--value", &code, "--json"]).await.code, 107);
        // FP-R145-03：根密钥文件之外，数据目录里找不到恢复码的文本。
        let needles = [code.clone(), code.to_uppercase()];
        let mut stack = vec![w.data_dir("laptop")];
        let mut scanned = 0;
        while let Some(dir) = stack.pop() {
            for entry in std::fs::read_dir(&dir).unwrap().flatten() {
                let path = entry.path();
                if path.is_dir() {
                    stack.push(path);
                    continue;
                }
                let Ok(bytes) = std::fs::read(&path) else { continue };
                scanned += 1;
                let text = String::from_utf8_lossy(&bytes);
                for n in &needles {
                    assert!(!text.contains(n.as_str()), "{} 里有恢复码", path.display());
                }
            }
        }
        assert!(scanned > 0, "数据目录是空的");
    },
}
