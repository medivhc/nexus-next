//! 连接配置 revision 到位回执（R267/F18）的验收场景。

use nexus_testkit::{scenario, World};

scenario! {
    name: status_all_revisions_aggregates_config_revisions,
    covers: "R267",
    nodes: ["laptop", "home"],
    real: (pending "真实后端的 relay add 要探测真实中继"),
    run: |w: World| async move {
        w.network("laptop", &["home"]).await;
        let changed = w.cli_ok("laptop", &["relay", "add", "https://relay-a.example.net", "--id", "a"]).await;
        assert_eq!(changed["Changed"]["revision"], 1, "{changed}");

        let view = w.cli_ok("laptop", &["status", "--all", "--revisions"]).await;
        assert_eq!(view["baseline_revision"], 1, "{view}");
        let rows = view["rows"].as_array().expect("rows 应当是数组");
        assert_eq!(rows.len(), 2, "{view}");
        for row in rows {
            assert_eq!(row["revision"], 1, "{row}");
            let warnings = row["warnings"].as_array().unwrap();
            assert!(!warnings.iter().any(|w| w.as_str() == Some("revision")), "{row}");
        }

        // 不加 --revisions：旧输出不含 baseline_revision / revision 字段，行为不变。
        let plain = w.cli_ok("laptop", &["status", "--all"]).await;
        assert!(plain.get("baseline_revision").is_none(), "{plain}");
        assert!(plain["rows"][0].get("revision").is_none(), "{plain}");
    },
}
