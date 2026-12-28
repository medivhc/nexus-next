//! Default build denies externally reachable mesh daemon before binding.
use std::process::Command;

#[test]
fn cli_requires_explicit_lab_acknowledgement() {
    let out = Command::new(env!("CARGO_BIN_EXE_nexus-mesh"))
        .args(["--listen", "0.0.0.0:0", "--no-tun"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("experimental mesh CLI quarantined"));
}

#[cfg(not(feature = "insecure-mesh-lab"))]
#[test]
fn release_build_cannot_enable_lab_with_flag() {
    let out = Command::new(env!("CARGO_BIN_EXE_nexus-mesh"))
        .args([
            "--insecure-isolated-lab",
            "--listen",
            "0.0.0.0:0",
            "--no-tun",
        ])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("experimental mesh CLI quarantined"));
}

#[cfg(not(feature = "insecure-mesh-lab"))]
#[tokio::test]
async fn default_daemon_rejects_non_loopback() {
    use nexus_mesh::node::{FecMode, MeshDaemon, MeshDaemonConfig};
    use nexus_mesh::tun_device::L3TunInterface;
    use nexus_mesh_core::types::{NetworkId, NodeRole};

    let config = |listen, relay_udp, relay_wss| MeshDaemonConfig {
        node_name: "test".into(),
        node_seed: [1; 32],
        root_seed: [2; 32],
        network_id: NetworkId([3; 32]),
        role: NodeRole::Router,
        public_backbone: false,
        listen_udp: listen,
        relay_udp,
        relay_wss,
        peers: vec![],
        all_member_ids: vec![],
        proxy_subnets: vec![],
        fec_mode: FecMode::Off,
        status_file: None,
    };
    let local = "127.0.0.1:0".parse().unwrap();
    let nonlocal = "0.0.0.0:0".parse().unwrap();
    for cfg in [
        config(nonlocal, None, None),
        config(local, Some(nonlocal), None),
        config(local, None, Some(nonlocal)),
    ] {
        match MeshDaemon::start(cfg, L3TunInterface::NoTun).await {
            Err(e) => assert_eq!(e.kind(), std::io::ErrorKind::PermissionDenied),
            Ok(_) => panic!("non-loopback experimental daemon started"),
        }
    }
}
