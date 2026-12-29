//! 终端会话在常驻程序重启后保留（M7.2，R66）。功能点见 docs/feature-points/M7.2.md。
//! 只在真实后端：要真的结束和启动常驻程序。

use nexus_testkit::{scenario, World};
use std::time::Duration;

/// 让 shell 输出 `text`，但回显的命令本身不含完整的 `text`。
fn say(text: &str) -> String {
    let (a, b) = text.split_at(text.len() / 2);
    format!("printf '%s%s\\n' {a} {b}\r")
}

fn sessions_dir_entries(w: &World, node: &str) -> Vec<String> {
    let dir = w.data_dir(node).join("sessions");
    let mut v: Vec<String> = std::fs::read_dir(&dir).map(|d| d.filter_map(|e| e.ok()).map(|e| e.file_name().to_string_lossy().into_owned()).filter(|n| !n.ends_with(".log")).collect()).unwrap_or_default();
    v.sort();
    v
}

scenario! {
    name: session_survives_daemon_restart,
    covers: "R66",
    nodes: ["laptop", "home"],
    sim: (pending "要真的结束和启动常驻程序"),
    real: yes,
    run: |w: World| async move {
        w.network("laptop", &["home"]).await;
        let t = w.term("laptop", &["ssh", "home"]).await;
        t.expect_prompt().await;
        t.send(&say("before")).await;
        t.expect_line("before").await;
        let created = w.cli_ok("laptop", &["session", "ls", "home"]).await["sessions"][0]["created_at_ms"].clone();
        // FP-7.2-02：常驻程序不在时的输出
        t.send(&format!("sleep 2; {}", say("during"))).await;
        t.expect_contains("sleep 2").await;
        // FP-7.2-01
        w.restart("home", &["--local-only"]).await;
        w.run_for(Duration::from_secs(3)).await;
        t.expect_line("during").await;
        assert!(t.screen().lines().any(|l| l.trim_end() == "before"), "{}", t.screen());
        t.send(&say("after")).await;
        t.expect_line("after").await;
        let ls = w.cli_ok("laptop", &["session", "ls", "home"]).await;
        assert_eq!(ls["sessions"][0]["name"], "main", "{ls}");
        assert_eq!(ls["sessions"][0]["created_at_ms"], created, "{ls}");
        // FP-7.2-03：重启后 exit 照常
        t.send("exit 3\r").await;
        assert_eq!(t.wait_exit().await, 3);
        w.run_for(Duration::from_secs(1)).await;
        assert_eq!(sessions_dir_entries(&w, "home"), Vec::<String>::new(), "持有进程应当退出并删掉套接字");
    },
}

scenario! {
    name: session_kill_and_exit_while_daemon_is_down,
    covers: "R66",
    nodes: ["laptop", "home"],
    sim: (pending "要真的结束和启动常驻程序"),
    real: yes,
    run: |w: World| async move {
        w.network("laptop", &["home"]).await;
        // 两个会话：build 之后被 kill，quick 在常驻程序不在时自己退出
        let build = w.term("laptop", &["ssh", "home", "--session", "build"]).await;
        build.expect_prompt().await;
        let quick = w.term("laptop", &["ssh", "home", "--session", "quick"]).await;
        quick.expect_prompt().await;
        quick.send("sleep 1; exit 5\r").await;
        quick.expect_contains("sleep 1").await;
        w.restart("home", &["--local-only"]).await;
        w.run_for(Duration::from_secs(2)).await;
        // FP-7.2-03：quick 在常驻程序不在时退出了：不在列表里
        let names: Vec<String> = w.cli_ok("laptop", &["session", "ls", "home"]).await["sessions"].as_array().unwrap().iter().map(|s| s["name"].as_str().unwrap().to_string()).collect();
        assert_eq!(names, ["build"]);
        w.cli_ok("laptop", &["session", "kill", "home", "build"]).await;
        build.wait_exit().await;
        w.run_for(Duration::from_secs(1)).await;
        assert_eq!(sessions_dir_entries(&w, "home"), Vec::<String>::new());
        drop(quick);
    },
}

scenario! {
    name: session_is_restored_after_device_reboot,
    covers: "R90",
    nodes: ["laptop", "home"],
    sim: (pending "要真的结束持有进程和常驻程序"),
    real: yes,
    run: |w: World| async move {
        w.network("laptop", &["home"]).await;
        let proj = w.home_dir("home").join("proj");
        std::fs::create_dir_all(&proj).unwrap();
        let proj = proj.canonicalize().unwrap().display().to_string();
        let t = w.term("laptop", &["ssh", "home"]).await;
        t.expect_prompt().await;
        t.send(&format!("cd {proj} && {}", say("before"))).await;
        t.expect_line("before").await;
        let created = w.cli_ok("laptop", &["session", "ls", "home"]).await["sessions"][0]["created_at_ms"].clone();
        // 持有进程定时把屏幕和工作目录记下来。
        w.run_for(Duration::from_secs(2)).await;

        // FP-11.5-02：设备重启（会话里的程序都没了）：会话恢复，客户端自动接回。
        w.reboot("home", &["--local-only"]).await;
        t.expect_contains_within("会话已恢复", Duration::from_secs(20)).await;
        assert!(t.screen().lines().any(|l| l.trim_end() == "before"), "重启前的屏幕应当还在：\n{}", t.screen());
        t.send("pwd\r").await;
        t.expect_line(&proj).await;
        let ls = w.cli_ok("laptop", &["session", "ls", "home"]).await;
        assert_eq!(ls["sessions"][0]["name"], "main", "{ls}");
        assert_eq!(ls["sessions"][0]["created_at_ms"], created, "{ls}");

        // FP-11.5-03：恢复的会话正常退出后就结束了，再重启也不会回来。
        t.send("exit 4\r").await;
        assert_eq!(t.wait_exit().await, 4);
        w.reboot("home", &["--local-only"]).await;
        let ls = w.cli_ok("laptop", &["session", "ls", "home"]).await;
        assert_eq!(ls["sessions"].as_array().map(Vec::len), Some(0), "{ls}");
        assert_eq!(sessions_dir_entries(&w, "home"), Vec::<String>::new());
    },
}

/* R261: actual daemon processes, actual loopback Iroh and native control IPC.
 * This is a pure echo test driver, NOT an autonomous worker or a durable execution ledger. */
#[cfg(unix)]
async fn authority_ctl(w: &World, node: &str, request: nexus_wire::CtlRequest) -> nexus_wire::CtlResponse {
    use nexus_cli::Ctl;
    let ctl = nexus_cli::UnixCtl::new(&w.data_dir(node), None);
    let mut client = tokio::time::timeout(Duration::from_secs(20), ctl.open(request))
        .await.expect("native control timeout").expect("native control open");
    tokio::time::timeout(Duration::from_secs(20), client.rx.recv())
        .await.expect("native control response timeout").expect("native control closed")
}

scenario! {
    name: authority_offline_target_native_rpc_restart,
    covers: "R261",
    nodes: ["authority", "owner", "target"],
    sim: (pending "requires actual native IPC and independent daemon restart"),
    real: yes,
    run: |w: World| async move {
        use nexus_core_proto::{NodeId, PublicKey};
        use nexus_core_proto::job::JobStatus;
        use nexus_core_proto::task_authority::{Grant, OwnerReply, OwnerRequest, TargetFence, TargetReply, TargetRequest};
        use nexus_wire::{CtlRequest, CtlResponse};
        // Local-only uses ephemeral loopback addresses and no discovery. Use a disposable
        // authenticated Iroh transport relay on loopback so independent daemon restarts
        // still have one stable rendezvous path; disable public discovery explicitly.
        let mut relay_config = iroh_relay::server::ServerConfig::default();
        relay_config.relay = Some(iroh_relay::server::RelayConfig::new(([127, 0, 0, 1], 0)));
        let relay = iroh_relay::server::Server::spawn(relay_config).await.expect("fixture relay");
        let relay_url = format!("http://{}", relay.http_addr().expect("fixture relay address"));
        let daemon_args = ["--no-discovery", "--relay", relay_url.as_str()];
        for node in ["authority", "owner", "target"] {
            w.restart(node, &daemon_args).await;
        }
        eprintln!("R261 phase: enroll three independent daemons using loopback relay");
        let init = w.cli_ok("authority", &["init", "--skip-recovery-check", "--name", "authority"]).await;
        let root = PublicKey(init["root"].as_str().unwrap().parse::<NodeId>().unwrap().0);
        let authority = init["node_id"].as_str().unwrap().parse::<NodeId>().unwrap();
        for name in ["owner", "target"] {
            let join = w.cli_ok(name, &["join"]).await;
            w.cli_ok("authority", &["device", "approve", join["code"].as_str().unwrap(), "--name", name]).await;
        }
        w.wait_for_peer_status("owner", "authority", Duration::from_secs(20)).await;
        w.wait_for_peer_status("target", "authority", Duration::from_secs(20)).await;
        let owner = w.cli_ok("owner", &["status"]).await["node_id"].as_str().unwrap().parse::<NodeId>().unwrap();
        let target = w.cli_ok("target", &["status"]).await["node_id"].as_str().unwrap().parse::<NodeId>().unwrap();
        let config = |mode| serde_json::json!({"mode":mode,"policy":{"root":root,"authority":authority,
            "revision":1,"grants":[Grant {submitter: owner,target,capability:"echo".into()}]}});
        let path = w.data_dir("authority").join("task-authority.json");
        std::fs::write(&path, serde_json::to_vec(&config("initialize")).unwrap()).unwrap();
        w.restart("authority", &daemon_args).await;
        w.wait_for_peer_status("owner", "authority", Duration::from_secs(20)).await;
        w.take_offline("target");
        eprintln!("R261 phase: target stopped, owner submitting");
        // Native IPC goes to the owner's daemon; there is no target daemon to receive it.
        let submit = |key: &str| CtlRequest::TaskAuthorityOwner {authority,request:OwnerRequest::Submit{
            target,capability:"echo".into(),input:b"isolated-echo".to_vec(),key:key.into(),ttl_ms:0}};
        let CtlResponse::TaskAuthorityOwner(OwnerReply::Receipt(queued)) =
            authority_ctl(&w,"owner",submit("fixture-offline")).await else {panic!("queued receipt")};
        assert_eq!(queued.job.status, JobStatus::Queued);
        assert_eq!(queued.job.attempts,0);
        std::fs::write(&path, serde_json::to_vec(&config("resume")).unwrap()).unwrap();
        // The fixture has deliberately killed this daemon three times (including
        // setup), triggering the real 30-second startup crash-loop backoff.
        // Wait for that guard; do not erase its history or skip a process restart.
        w.restart_with_ready_timeout("authority", &daemon_args, Duration::from_secs(45)).await;
        w.wait_for_peer_status("owner", "authority", Duration::from_secs(20)).await;
        eprintln!("R261 phase: authority restarted, checking same receipt");
        let CtlResponse::TaskAuthorityOwner(OwnerReply::Receipt(same)) =
            authority_ctl(&w,"owner",submit("fixture-offline")).await else {panic!("reopened receipt")};
        assert!(same == queued,"idempotent receipt changed across process restart");
        let request = |lease_ms| TargetRequest::ClaimNext{capability:"echo".into(),worker:"fixture-echo".into(),lease_ms};
        let target_ctl = |request| CtlRequest::TaskAuthorityTarget{root,authority,request};
        assert!(matches!(authority_ctl(&w,"owner",target_ctl(request(30_000))).await,CtlResponse::Error(_)));
        w.restart("target", &daemon_args).await;
        w.wait_for_peer_status("target", "authority", Duration::from_secs(20)).await;
        assert!(matches!(authority_ctl(&w,"target",CtlRequest::TaskAuthorityTarget{
            root: PublicKey([0;32]),authority,request:request(30_000)}).await,CtlResponse::Error(_)));
        eprintln!("R261 phase: target restarted, claiming with pinned authority");
        let CtlResponse::TaskAuthorityTarget(TargetReply::Claimed(Some(claim))) =
            authority_ctl(&w,"target",target_ctl(request(30_000))).await else {panic!("target claim")};
        assert_eq!(claim.receipt.job.id,queued.job.id);
        assert_eq!(claim.receipt.target,target);
        assert_eq!(claim.receipt.job.attempts,1);
        assert_eq!(claim.receipt.job.capability,"echo");
        let complete = || target_ctl(TargetRequest::Complete{fence:TargetFence{
            job_id:claim.receipt.job.id.clone(),worker:"fixture-echo".into(),attempt:1,token:claim.token},
            result:claim.receipt.job.input.clone()});
        assert!(matches!(authority_ctl(&w,"owner",complete()).await,CtlResponse::Error(_)));
        assert!(matches!(authority_ctl(&w,"target",complete()).await,CtlResponse::TaskAuthorityTarget(TargetReply::Accepted)));
        assert!(matches!(authority_ctl(&w,"target",complete()).await,CtlResponse::Error(_)));
        let status = |id: String| CtlRequest::TaskAuthorityOwner{authority,request:OwnerRequest::Status{id}};
        let CtlResponse::TaskAuthorityOwner(OwnerReply::Receipt(done)) =
            authority_ctl(&w,"owner",status(queued.job.id.clone())).await else {panic!("result receipt")};
        assert_eq!(done.job.result,Some(b"isolated-echo".to_vec()));
        assert_eq!(done.job.attempts,1);
        eprintln!("R261 phase: fenced completion verified");
        // Model a lost claim response / crashed client: never execute the claimed bytes.
        let CtlResponse::TaskAuthorityOwner(OwnerReply::Receipt(second)) =
            authority_ctl(&w,"owner",submit("fixture-uncertain")).await else {panic!("second receipt")};
        let CtlResponse::TaskAuthorityTarget(TargetReply::Claimed(Some(lost))) =
            authority_ctl(&w,"target",target_ctl(request(1000))).await else {panic!("second claim")};
        assert_eq!(lost.receipt.job.id,second.job.id);
        drop(lost);
        w.take_offline("target");
        w.run_for(Duration::from_secs(2)).await;
        let CtlResponse::TaskAuthorityOwner(OwnerReply::Receipt(unknown)) =
            authority_ctl(&w,"owner",status(second.job.id.clone())).await else {panic!("expiry receipt")};
        assert_eq!(unknown.job.status,JobStatus::Failed);
        assert_eq!(unknown.job.error.as_ref().unwrap().code,"outcome_unknown");
        // Submit a different job while the target is still truly offline.
        let authority_id = authority.to_string();
        let target_id = target.to_string();
        let owner_submit = |key| ["job", "authority", "submit", "--authority",
            authority_id.as_str(), "--target", target_id.as_str(), "--capability", "echo",
            "--idempotency-key", key, "--input", "isolated-echo"];
        let queued_out = w.cli("owner", &owner_submit("fixture-autonomous")).await;
        assert_eq!(queued_out.code, 0, "owner submit failed: {}", queued_out.stderr);
        let worker_job: serde_json::Value = serde_json::from_str(&queued_out.stdout).unwrap();
        assert_eq!(worker_job["job"]["status"], "queued");
        assert_eq!(worker_job["job"]["attempts"], 0);
        assert_eq!(worker_job["authority"], serde_json::to_value(authority).unwrap());
        assert_eq!(worker_job["target"], serde_json::to_value(target).unwrap());
        let worker_job_id = worker_job["job"]["id"].as_str().unwrap().to_owned();
        // Retransmit an identical submit: the authority returns the same task.
        let retry = w.cli("owner", &owner_submit("fixture-autonomous")).await;
        assert_eq!(retry.code, 0);
        assert_eq!(serde_json::from_str::<serde_json::Value>(&retry.stdout).unwrap(), worker_job);
        // Cancellation through the real owner CLI must survive target downtime.
        let cancel_submit = w.cli("owner", &owner_submit("fixture-canceled")).await;
        assert_eq!(cancel_submit.code, 0);
        let canceled: serde_json::Value = serde_json::from_str(&cancel_submit.stdout).unwrap();
        let canceled_id = canceled["job"]["id"].as_str().unwrap();
        let cancel_out = w.cli("owner", &["job","authority","cancel","--authority",&authority_id,canceled_id]).await;
        assert_eq!(cancel_out.code,0,"cancel failed: {}",cancel_out.stderr);
        let cancel_status = w.cli("owner", &["job","authority","status","--authority",&authority_id,canceled_id]).await;
        assert_eq!(cancel_status.code,0);
        assert_eq!(serde_json::from_str::<serde_json::Value>(&cancel_status.stdout).unwrap()["job"]["status"],"canceled");
        // Optional diagnostic harness: call the real private activation/receipt
        // adapter through a test-only process, never a production CLI command.
        #[cfg(unix)]
        let bound_job = if let Some(binary)=std::env::var_os("NEXUS_OWNER_DISPATCH_TEST_BIN") {
            let owner_dir=w.data_dir("owner");
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&owner_dir,std::fs::Permissions::from_mode(0o700)).unwrap();
            let root_id=NodeId(root.0).to_string();
            let out=tokio::task::spawn_blocking(move || {
                std::process::Command::new("timeout").arg("100s").arg(binary)
                    .args(["--ignored","--exact","task_profile_activation::tests::native_owner_dispatch_real_fixture","--nocapture","--test-threads=1"])
                    .env("NEXUS_FIXTURE_OWNER_DIR",owner_dir)
                    .env("NEXUS_FIXTURE_ROOT",root_id)
                    .env("NEXUS_FIXTURE_OWNER",owner.to_string())
                    .env("NEXUS_FIXTURE_AUTHORITY",authority.to_string())
                    .env("NEXUS_FIXTURE_TARGET",target.to_string())
                    .output().unwrap()
            }).await.unwrap();
            assert!(out.status.success(),"bound fixture test failed: {}",String::from_utf8_lossy(&out.stderr));
            let stdout=String::from_utf8(out.stdout).unwrap();
            let ids:Vec<_>=stdout.lines().filter_map(|l|l.split_once("BOUND_OWNER_FIXTURE_JOB ").map(|(_,id)|id.trim())).collect();
            assert_eq!(ids.len(),1,"missing exact fixture receipt marker");
            let id=ids[0].to_owned();
            assert_eq!(id.len(),64);
            assert!(id.bytes().all(|b|b.is_ascii_hexdigit() && !b.is_ascii_uppercase()));
            let status=w.cli("owner",&["job","authority","status","--authority",&authority_id,&id]).await;
            assert_eq!(status.code,0);
            let record:serde_json::Value=serde_json::from_str(&status.stdout).unwrap();
            assert_eq!(record["job"]["status"],"queued");
            assert_eq!(record["job"]["attempts"],0);
            assert_eq!(record["job"]["id"],id);
            assert_eq!(record["target"],serde_json::to_value(target).unwrap());
            Some(id)
        } else {None};
        #[cfg(not(unix))]
        let bound_job:Option<String>=None;
        // Third deliberate kill of target also activates the startup backoff.
        w.restart_with_ready_timeout("target", &daemon_args, Duration::from_secs(45)).await;
        w.wait_for_peer_status("target", "authority", Duration::from_secs(20)).await;
        // This time a real native CLI process, not the test driver, claims and completes.
        let root_id = NodeId(root.0).to_string();
        let worker_output = w.cli("target", &["job", "work-authority-echo", "--root", &root_id,
            "--authority", &authority_id, "--target", &target_id, "--once"]).await;
        assert_eq!(worker_output.code, 0, "worker failed: {}", worker_output.stderr);
        let worker_status = w.cli("owner", &["job","authority","status","--authority",&authority_id,&worker_job_id,"--result"]).await;
        assert_eq!(worker_status.code,0,"owner status failed: {}",worker_status.stderr);
        let worker_done: serde_json::Value = serde_json::from_str(&worker_status.stdout).unwrap();
        assert_eq!(worker_done["job"]["id"],worker_job_id);
        assert_eq!(worker_done["job"]["status"],"succeeded");
        assert_eq!(worker_done["job"]["attempts"],1);
        assert_eq!(worker_done["job"]["result_text"],"isolated-echo");
        if let Some(id)=bound_job {
            let second_worker=w.cli("target",&["job","work-authority-echo","--root",&root_id,
                "--authority",&authority_id,"--target",&target_id,"--once"]).await;
            assert_eq!(second_worker.code,0,"bound owner worker failed");
            let result=w.cli("owner",&["job","authority","status","--authority",&authority_id,&id,"--result"]).await;
            assert_eq!(result.code,0);
            let row:serde_json::Value=serde_json::from_str(&result.stdout).unwrap();
            assert_eq!(row["job"]["id"],id);
            assert_eq!(row["job"]["status"],"succeeded");
            assert_eq!(row["job"]["attempts"],1);
            assert_eq!(row["job"]["result_text"],"bound-owner-echo");
            eprintln!("TASK_OWNER_REAL_BOUND_DISPATCH_PASS");
        }
        let CtlResponse::TaskAuthorityOwner(OwnerReply::Receipt(still_unknown)) =
            authority_ctl(&w,"owner",status(second.job.id.clone())).await else {panic!("unknown result")};
        assert_eq!(still_unknown,unknown);
        assert!(matches!(authority_ctl(&w,"target",target_ctl(request(30_000))).await,
            CtlResponse::TaskAuthorityTarget(TargetReply::Claimed(None))));
        eprintln!("R261 native transport fixture: target absent, authority reopened, fenced echo, expiry and autonomous CLI worker passed");
    },
}
