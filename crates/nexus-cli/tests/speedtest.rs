//! 设备间测速（R196，协议 19.30）。功能点见 docs/feature-points/home-speedtest.md。

use nexus_testkit::{scenario, World};

scenario! {
    name: speedtest_measures_both_directions_to_the_lowest_rtt_peer,
    covers: "R196",
    nodes: ["laptop", "home"],
    real: yes,
    run: |w: World| async move {
        w.network("laptop", &["home"]).await;
        // FP-R196-03：不指定设备时自动选在线、往返最小的那台（这里只有 home）。
        let out = w.cli_ok("laptop", &["speedtest", "--seconds", "1"]).await;
        let r = &out["speedtest"];
        assert_eq!(r["device"], "home", "{out}");
        for key in ["down_bytes", "down_ms", "up_bytes", "up_ms"] {
            assert!(r[key].as_u64().unwrap_or(0) > 0, "{key} 应当大于 0：{out}");
        }
        // 时长限制在 1 秒左右（收发两端各自计时，允许传输收尾的余量）。
        assert!(r["down_ms"].as_u64().unwrap() <= 3_000, "{out}");
        assert!(r["up_ms"].as_u64().unwrap() <= 3_000, "{out}");
        assert!(r["down_mbps"].as_f64().unwrap() > 0.0, "{out}");
        assert!(r["up_mbps"].as_f64().unwrap() > 0.0, "{out}");
        assert!(r["rtt_ms"].is_u64(), "{out}");

        // 指名设备，人看的输出。
        let text = w.cli("home", &["speedtest", "laptop", "--seconds", "1"]).await;
        assert_eq!(text.code, 0, "{}", text.stderr);
        assert!(text.stdout.starts_with("到 laptop（"), "{}", text.stdout);
        assert!(text.stdout.contains("下载 ") && text.stdout.contains("上传 ") && text.stdout.contains("Mbit/s"), "{}", text.stdout);

        // FP-R196-07：秒数超出范围是用法错误。
        for bad in ["0", "11"] {
            let out = w.cli("laptop", &["speedtest", "--seconds", bad]).await;
            assert_ne!(out.code, 0, "--seconds {bad} 应当被拒绝");
            assert!(out.stderr.contains("1–10"), "{}", out.stderr);
        }

        // 不认识的设备。
        let out = w.cli("laptop", &["speedtest", "nobody", "--seconds", "1"]).await;
        assert_ne!(out.code, 0);
        assert!(out.stderr.contains("nobody") || out.stdout.contains("nobody"), "{} {}", out.stdout, out.stderr);
    },
}

scenario! {
    name: speedtest_serves_one_test_at_a_time,
    covers: "R196",
    nodes: ["laptop", "home", "phone"],
    real: yes,
    run: |w: World| async move {
        w.network("laptop", &["home", "phone"]).await;
        // FP-R196-04：两台设备同时对 home 测速，home 只接受一个。
        let (a, b) = tokio::join!(
            w.cli("laptop", &["speedtest", "home", "--seconds", "2"]),
            w.cli("phone", &["speedtest", "home", "--seconds", "2"]),
        );
        let ok = [&a, &b].iter().filter(|o| o.code == 0).count();
        assert_eq!(ok, 1, "应当恰好一个成功：\n{a:?}\n{b:?}");
        let failed = if a.code == 0 { &b } else { &a };
        let said = format!("{}{}", failed.stdout, failed.stderr);
        assert!(said.contains("正在进行另一次测速"), "{said}");

        // 前一个结束后可以再测。
        let again = w.cli_ok("phone", &["speedtest", "home", "--seconds", "1"]).await;
        assert!(again["speedtest"]["down_bytes"].as_u64().unwrap_or(0) > 0, "{again}");
    },
}
