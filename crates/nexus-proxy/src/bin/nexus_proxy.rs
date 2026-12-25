//! 单进程原生代理 + 双栈分流 DNS 守护进程（R406–R408，零外部 `clash-rs` 子进程）。
//!
//! 用法：
//! ```bash
//! nexus_proxy --listen 127.0.0.1:7890 --dns-listen 127.0.0.1:1053 --upstream-dns 1.1.1.1:53
//! ```

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;

use nexus_proxy::dns_server::SplitDnsServer;
use nexus_proxy::health::HealthCache;
use nexus_proxy::listener::NativeProxyEngine;
use nexus_proxy::outbound::OutboundSpec;
use nexus_proxy_core::dns::{DnsUpstream, DualStackFakeIpPool, SplitDnsConfig};
use nexus_proxy_core::pipeline::UnifiedPolicyEngine;
use nexus_proxy_core::rules::CompiledRuleEngine;
use tokio::sync::RwLock;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut listen: SocketAddr = "127.0.0.1:7890".parse()?;
    let mut dns_listen: Option<SocketAddr> = None;
    let mut upstream_dns: Vec<DnsUpstream> = Vec::new();
    let mut fake_ip_max: usize = 16_384;

    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--listen" => {
                i += 1;
                listen = args.get(i).ok_or("--listen requires addr")?.parse()?;
            }
            "--dns-listen" => {
                i += 1;
                dns_listen = Some(args.get(i).ok_or("--dns-listen requires addr")?.parse()?);
            }
            "--upstream-dns" => {
                i += 1;
                let addr = args
                    .get(i)
                    .ok_or("--upstream-dns requires host:port")?
                    .to_string();
                upstream_dns.push(DnsUpstream::Udp(addr));
            }
            "--fake-ip-max" => {
                i += 1;
                fake_ip_max = args
                    .get(i)
                    .ok_or("--fake-ip-max requires integer")?
                    .parse()?;
            }
            "--help" | "-h" => {
                println!(
                    "nexus_proxy — single-process native proxy + split DNS (no clash-rs)\n\
                     Options:\n\
                       --listen <addr>        Mixed SOCKS5/HTTP CONNECT listen addr (default 127.0.0.1:7890)\n\
                       --dns-listen <addr>    Optional local UDP split DNS listen addr\n\
                       --upstream-dns <addr>  Upstream UDP DNS addr (repeatable)\n\
                       --fake-ip-max <n>      Dual-stack FakeIP LRU capacity (default 16384)"
                );
                return Ok(());
            }
            other => {
                return Err(format!("unknown argument: {other}").into());
            }
        }
        i += 1;
    }

    let rules = CompiledRuleEngine::compile(Vec::new());
    let policy = UnifiedPolicyEngine {
        global_reject_suffixes: Vec::new(),
        global_r107_domain_rules: Vec::new(),
        r107_policies: BTreeMap::new(),
        app_cross_rules: Vec::new(),
        app_whole_rules: BTreeMap::new(),
        proxy_groups: BTreeMap::new(),
        selected_overrides: BTreeMap::new(),
        clash_engine: rules,
        default_action: "DIRECT".to_string(),
    };
    let mut outbounds = BTreeMap::new();
    outbounds.insert("DIRECT".to_string(), OutboundSpec::Direct);
    let health = HealthCache::new();

    let engine = NativeProxyEngine::bind(listen, policy, outbounds, Vec::new(), health).await?;
    println!(
        "nexus_proxy listening on {} (native, no clash-rs)",
        engine.listen_addr()
    );

    let _dns_guard = if let Some(dns_addr) = dns_listen {
        let cfg = SplitDnsConfig {
            nameservers: upstream_dns,
            fallback: Vec::new(),
            nameserver_policy: BTreeMap::new(),
            fake_ip_filter: Vec::new(),
        };
        let pool = Arc::new(RwLock::new(DualStackFakeIpPool::new(fake_ip_max)));
        let dns = SplitDnsServer::bind(dns_addr, cfg, pool, None).await?;
        println!("nexus_proxy split DNS listening on {}", dns.listen_addr());
        Some(dns)
    } else {
        None
    };

    tokio::signal::ctrl_c().await?;
    Ok(())
}
