#[test]
fn standalone_proxy_refuses_all_startup_before_bind() {
    for args in [vec![], vec!["--listen", "127.0.0.1:0"], vec!["--dns-listen", "0.0.0.0:0"]] {
        let out = std::process::Command::new(env!("CARGO_BIN_EXE_nexus_proxy"))
            .args(args)
            .output()
            .unwrap();
        assert!(!out.status.success());
        assert!(String::from_utf8_lossy(&out.stderr).contains("quarantined"));
    }
}
