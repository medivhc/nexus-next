//! Experimental isolated mesh benchmark only; predictable lab identities are NOT credentials.
//! Normal builds refuse to start. No production or public network use.

use std::net::SocketAddr;
use std::path::PathBuf;

use nexus_mesh::node::{FecMode, MeshDaemon, MeshDaemonConfig, PeerBootstrap};
use nexus_mesh::tun_device::{L3TunInterface, DEFAULT_MESH_MTU};
use nexus_mesh_core::ipam::VirtualIpAllocator;
use nexus_mesh_core::noise::StaticKeypair;
use nexus_mesh_core::ospf::Ipv4Cidr;
use nexus_mesh_core::types::{NetworkId, NodeId, NodeRole};

fn derive_seed(domain: &str, name: &str) -> [u8; 32] {
    blake3::derive_key(domain, name.as_bytes())
}

#[tokio::main(flavor = "multi_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();
    if !cfg!(feature = "insecure-mesh-lab")
        || args.get(1).map(String::as_str) != Some("--insecure-isolated-lab")
    {
        return Err(
            "experimental mesh CLI quarantined: isolated lab build and explicit acknowledgement required".into(),
        );
    }
    eprintln!("INSECURE EXPERIMENTAL MESH: isolated lab only");
    let mut network_name = "nexus-mesh-v2".to_string();
    let mut node_name = "node-a".to_string();
    let mut listen_udp: SocketAddr = "0.0.0.0:34400".parse()?;
    let mut relay_udp: Option<SocketAddr> = None;
    let mut relay_wss: Option<SocketAddr> = None;
    let mut relay_wss_sni: Option<String> = None;
    let mut relay_wss_path: Option<String> = None;
    let mut role = NodeRole::Router;
    let mut public_backbone = false;
    let mut tun_name: Option<String> = Some("nm0".to_string());
    let mut fec_mode = FecMode::Auto;
    let mut status_file: Option<PathBuf> = None;
    let mut peer_specs: Vec<String> = Vec::new();
    let mut introducer_names: Vec<String> = Vec::new();
    let mut member_names: Vec<String> = Vec::new();
    let mut proxy_subnets: Vec<Ipv4Cidr> = Vec::new();

    let mut i = 2usize;
    while i < args.len() {
        match args[i].as_str() {
            "--network" => {
                i += 1;
                network_name = args[i].clone();
            }
            "--node" => {
                i += 1;
                node_name = args[i].clone();
            }
            "--listen" => {
                i += 1;
                listen_udp = args[i].parse()?;
            }
            "--relay" => {
                i += 1;
                relay_udp = Some(args[i].parse()?);
            }
            "--relay-wss" => {
                i += 1;
                relay_wss = Some(args[i].parse()?);
            }
            "--relay-wss-sni" => {
                i += 1;
                relay_wss_sni = Some(args[i].clone());
            }
            "--relay-wss-path" => {
                i += 1;
                relay_wss_path = Some(args[i].clone());
            }
            "--role" => {
                i += 1;
                role = match args[i].as_str() {
                    "leaf" => NodeRole::Leaf,
                    _ => NodeRole::Router,
                };
            }
            "--public-backbone" => {
                public_backbone = true;
            }
            "--tun" => {
                i += 1;
                tun_name = Some(args[i].clone());
            }
            "--no-tun" => {
                tun_name = None;
            }
            "--fec" => {
                i += 1;
                fec_mode = match args[i].as_str() {
                    "off" => FecMode::Off,
                    "force-15" | "force" => FecMode::ForceHigh,
                    _ => FecMode::Auto,
                };
            }
            "--peer" => {
                i += 1;
                peer_specs.push(args[i].clone());
            }
            "--trusted-endpoint-introducer" => {
                i += 1;
                introducer_names.push(
                    args.get(i)
                        .ok_or("missing endpoint introducer name")?
                        .clone(),
                );
            }
            "--members" => {
                i += 1;
                for m in args[i].split(',') {
                    if !m.trim().is_empty() {
                        member_names.push(m.trim().to_string());
                    }
                }
            }
            "--proxy-subnet" => {
                i += 1;
                let (ip_s, p_s) = args[i]
                    .split_once('/')
                    .ok_or("invalid --proxy-subnet CIDR")?;
                let ip: std::net::Ipv4Addr = ip_s.parse()?;
                let prefix: u8 = p_s.parse()?;
                proxy_subnets.push(
                    Ipv4Cidr::new(ip.octets(), prefix).ok_or("invalid --proxy-subnet prefix")?,
                );
            }
            "--status-file" => {
                i += 1;
                status_file = Some(PathBuf::from(&args[i]));
            }
            other => {
                return Err(format!("unknown argument: {other}").into());
            }
        }
        i += 1;
    }

    let root_seed = derive_seed("nexus/mesh-v2/cli-root", &network_name);
    let network_id = NetworkId(derive_seed("nexus/mesh-v2/cli-net", &network_name));
    let node_seed = derive_seed(
        &format!("nexus/mesh-v2/cli-node/{network_name}"),
        &node_name,
    );
    let local_kp = StaticKeypair::from_ed25519_seed(node_seed);

    let mut peers = Vec::new();
    let mut all_member_ids: Vec<NodeId> = vec![local_kp.node_id()];

    for name in &member_names {
        let kp = StaticKeypair::from_ed25519_seed(derive_seed(
            &format!("nexus/mesh-v2/cli-node/{network_name}"),
            name,
        ));
        all_member_ids.push(kp.node_id());
    }
    for spec in &peer_specs {
        let (pname, addr_s) = spec
            .split_once('=')
            .ok_or("peer spec must be <name>=<ip:port|relay>")?;
        let kp = StaticKeypair::from_ed25519_seed(derive_seed(
            &format!("nexus/mesh-v2/cli-node/{network_name}"),
            pname,
        ));
        let direct_addr = if addr_s == "relay" {
            None
        } else {
            Some(addr_s.parse()?)
        };
        all_member_ids.push(kp.node_id());
        peers.push(PeerBootstrap {
            name: pname.to_string(),
            node_id: kp.node_id(),
            x25519_public: kp.x25519_public(),
            direct_addr,
        });
    }
    let mut trusted_endpoint_introducers = std::collections::BTreeSet::new();
    for name in introducer_names {
        let mut matches = peers.iter().filter(|peer| peer.name == name);
        let peer = matches
            .next()
            .ok_or("endpoint introducer is not a configured peer")?;
        if matches.next().is_some() || peer.node_id == local_kp.node_id() {
            return Err("ambiguous or local endpoint introducer".into());
        }
        trusted_endpoint_introducers.insert(peer.node_id);
    }
    all_member_ids.sort();
    all_member_ids.dedup();

    let ipam = VirtualIpAllocator::assign_all(
        network_id,
        &all_member_ids,
        &std::collections::BTreeMap::new(),
    )
    .map_err(|e| format!("ipam: {e:?}"))?;
    let local_vaddr = ipam.get(&local_kp.node_id()).ok_or("no local virtual ip")?;

    let tun = match tun_name {
        Some(ifname) => L3TunInterface::open_real(&ifname, local_vaddr.ipv4, 10, DEFAULT_MESH_MTU)?,
        None => L3TunInterface::NoTun,
    };

    let cfg = MeshDaemonConfig {
        node_name: node_name.clone(),
        node_seed,
        root_seed,
        network_id,
        role,
        public_backbone,
        listen_udp,
        relay_udp,
        relay_wss,
        peers,
        all_member_ids,
        proxy_subnets,
        fec_mode,
        status_file,
    };

    let daemon = MeshDaemon::start_with_endpoint_introducers(
        cfg,
        tun,
        relay_wss_sni,
        relay_wss_path,
        trusted_endpoint_introducers,
    )
    .await?;
    let st = daemon.status().await;
    eprintln!(
        "nexus-mesh node={} vip4={} vip6={} udp={}",
        st.node_name, st.virtual_ipv4, st.virtual_ipv6, st.listen_udp
    );
    tokio::signal::ctrl_c().await?;
    Ok(())
}
