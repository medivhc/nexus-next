use std::io::Write;
use std::process::{Command, Output};

fn preview(input: &str) -> Output {
    let mut file = tempfile::NamedTempFile::new().unwrap();
    file.write_all(input.as_bytes()).unwrap();
    Command::new(env!("CARGO_BIN_EXE_nexus"))
        .args(["route", "preview-unified"])
        .arg(file.path())
        .arg("--json")
        .output()
        .unwrap()
}

#[test]
fn preview_shows_two_distinct_outbounds_without_claiming_activation() {
    let out = preview(r#"{
        "rules":["DOMAIN,jp.test,Japan","DOMAIN,us.test,US","MATCH,REJECT"],
        "fixed_socks5":[
            {"group":"Japan","address":"127.0.0.1:18081"},
            {"group":"US","address":"127.0.0.1:18082"}
        ]
    }"#);
    assert!(out.status.success(), "{:?}", out);
    let json: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(json["dry_run"], true);
    assert_eq!(json["active"], false);
    assert_eq!(json["outbound_verified"], false);
    assert_eq!(json["rules"].as_array().unwrap().len(), 2);
    assert!(json["rules"][0].to_string().contains("127.0.0.1:18081"));
    assert!(json["rules"][1].to_string().contains("127.0.0.1:18082"));
}

#[test]
fn preview_does_not_emit_a_partial_plan_for_invalid_bindings_or_rules() {
    for input in [
        r#"{"rules":["DOMAIN,jp.test,DIRECT","GEOIP,CN,DIRECT","MATCH,REJECT"],"fixed_socks5":[]}"#,
        r#"{"rules":["MATCH,A"],"fixed_socks5":[{"group":"A","address":"127.0.0.1:18081"},{"group":"A","address":"127.0.0.1:18082"}]}"#,
        r#"{"rules":["MATCH,A"],"fixed_socks5":[{"group":"A","address":"192.0.2.1:18081"}]}"#,
    ] {
        let out = preview(input);
        assert_eq!(out.status.code(), Some(nexus_cli::EXIT_INVALID_INPUT));
        assert!(out.stdout.is_empty());
    }
}
