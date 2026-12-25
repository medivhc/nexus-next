//! R292 CR-1：验证中继真实拨号路径接入 socket protect/bind 与 DNS 来源修复。
//!
//! 用本机真实 iroh_relay 服务器 + 全局 fake provider/DNS 解析器，断言：
//! - 保护失败时拨号 TCP 连接数为 0（fail-closed）；
//! - 保护成功时 vendored iroh-relay 拨号钩子被调用且中继连接建立；
//! - endpoint 传入自定义 dns_resolver，中继主机名由注入解析器解析（不走系统/假 DNS）；
//! - 注入解析器拒绝 VPN 假 DNS 时拨号前失败且不发起 TCP 连接。

use nexus_fabric::Transport;
use nexus_fabric_iroh::egress_guard::{
    egress_protection_installed, set_global_dns_resolver, set_global_protector, DnsFacts, DnsResolution,
    EgressProtector, NetworkHandle, ProtectOutcome, RelayDnsResolver,
};
use nexus_fabric_iroh::{Config, EgressProxy, IrohTransport, Relay};
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

async fn local_relay() -> (iroh_relay::server::Server, SocketAddr) {
    let mut config = iroh_relay::server::ServerConfig::default();
    config.relay = Some(iroh_relay::server::RelayConfig::new(([127, 0, 0, 1], 0)));
    let server = iroh_relay::server::Server::spawn(config)
        .await
        .expect("本机测试中继应当启动");
    let addr = server.http_addr().expect("应当有 HTTP 地址");
    (server, addr)
}

fn relay_config(url: String) -> Config {
    Config {
        relay: Relay::Pool(vec![url]),
        discovery: false,
        bind: None,
        direct: false,
        scheduling: true,
        rendezvous: None,
        allow_virtual_direct: false,
        keepalive: None,
        public_relay_fallback: false,
        public_relay_urls: None,
        allow_loopback_relays: true,
        egress_proxy: EgressProxy::Off,
    }
}

#[derive(Debug)]
struct FakeProtector {
    outcome: ProtectOutcome,
    calls: AtomicUsize,
}

impl EgressProtector for FakeProtector {
    fn protect_socket(&self, _fd: i32) -> ProtectOutcome {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.outcome.clone()
    }
}

#[derive(Debug)]
struct FakeResolver {
    addrs: Vec<IpAddr>,
    calls: Mutex<Vec<String>>,
    error: Option<String>,
}

impl RelayDnsResolver for FakeResolver {
    fn resolve<'a>(
        &'a self,
        host: &'a str,
        _port: u16,
    ) -> Pin<Box<dyn Future<Output = Result<DnsResolution, String>> + Send + 'a>> {
        let host_owned = host.to_string();
        Box::pin(async move {
            self.calls.lock().unwrap().push(host_owned);
            if let Some(error) = &self.error {
                return Err(error.clone());
            }
            Ok(DnsResolution {
                addrs: self.addrs.clone(),
                resolver_source: "underlying-dns",
                dns_server: Some("10.1.1.1".parse().unwrap()),
            })
        })
    }

    fn physical_dns_servers(&self) -> Vec<IpAddr> {
        vec!["10.1.1.1".parse().unwrap()]
    }
}

struct GlobalReset;
impl Drop for GlobalReset {
    fn drop(&mut self) {
        set_global_protector(None);
        set_global_dns_resolver(None);
    }
}

async fn wait_connected(t: &IrohTransport, url: &str, limit: Duration) -> bool {
    let started = std::time::Instant::now();
    loop {
        if t.relay_runtime()
            .iter()
            .any(|r| r.url.trim_end_matches('/') == url.trim_end_matches('/') && r.connected)
        {
            return true;
        }
        if started.elapsed() >= limit {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

async fn wait_runtime_error(t: &IrohTransport, needle: &str, limit: Duration) -> Option<String> {
    let started = std::time::Instant::now();
    loop {
        if let Some(error) = t
            .relay_runtime()
            .into_iter()
            .filter_map(|r| r.last_error)
            .find(|e| e.contains(needle))
        {
            return Some(error);
        }
        if started.elapsed() >= limit {
            return None;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

// covers: R292 F292-1, F292-2
#[tokio::test(flavor = "current_thread")]
async fn relay_dial_uses_injected_protector_dns_and_fails_closed() {
    let _reset = GlobalReset;
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            // 1) 保护失败：真实中继拨号 socket 创建后、connect 前被钩子拦住，TCP 连接数保持 0。
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let accepted = Arc::new(AtomicUsize::new(0));
            let accepted_clone = accepted.clone();
            let stop = Arc::new(AtomicBool::new(false));
            let stop_clone = stop.clone();
            tokio::task::spawn_local(async move {
                loop {
                    tokio::select! {
                        _ = tokio::time::sleep(Duration::from_millis(20)) => {
                            if stop_clone.load(Ordering::SeqCst) { return; }
                        }
                        res = listener.accept() => {
                            if res.is_ok() { accepted_clone.fetch_add(1, Ordering::SeqCst); }
                        }
                    }
                }
            });
            let failing = Arc::new(FakeProtector {
                outcome: ProtectOutcome::ProtectFailed("VpnService.protect 返回 false".into()),
                calls: AtomicUsize::new(0),
            });
            set_global_protector(Some(failing.clone()));
            let url = format!("http://{addr}");
            let transport = IrohTransport::bind([71; 32], relay_config(url.clone()))
                .await
                .expect("绑定端点不应因中继保护失败而 panic");
            let err = wait_runtime_error(&transport, "relay_egress_blocked", Duration::from_secs(8))
                .await
                .expect("保护失败必须出现在中继运行时错误中");
            assert!(err.contains("relay_egress_blocked"), "{err}");
            assert!(failing.calls.load(Ordering::SeqCst) > 0, "vendored iroh-relay 拨号钩子必须被调用");
            assert_eq!(accepted.load(Ordering::SeqCst), 0, "保护失败时不得发起任何 TCP connect");
            assert!(!transport.relay_runtime().iter().any(|r| r.connected));
            drop(transport);
            stop.store(true, Ordering::SeqCst);
            set_global_protector(None);

            // 2) 保护成功：真实 iroh 中继完成握手，钩子确实收到 socket 句柄。
            let (server, relay_addr) = local_relay().await;
            let ok = Arc::new(FakeProtector {
                outcome: ProtectOutcome::Protected(NetworkHandle(42)),
                calls: AtomicUsize::new(0),
            });
            set_global_protector(Some(ok.clone()));
            let url = format!("http://{relay_addr}");
            let transport = IrohTransport::bind([72; 32], relay_config(url.clone()))
                .await
                .unwrap();
            assert!(wait_connected(&transport, &url, Duration::from_secs(10)).await,
                "保护成功时中继应连接：{:?}", transport.relay_runtime());
            assert!(ok.calls.load(Ordering::SeqCst) >= 1, "成功路径也必须调用拨号保护钩子");
            assert!(egress_protection_installed());
            drop(transport);
            set_global_protector(None);
            server.shutdown().await.unwrap();

            // 3) DNS 来源：中继主机名经注入解析器解析，不为字面量、不走系统 active-network DNS。
            let fake_dns = Arc::new(FakeResolver {
                addrs: vec!["127.0.0.1".parse().unwrap()],
                calls: Mutex::new(Vec::new()),
                error: None,
            });
            set_global_dns_resolver(Some(fake_dns.clone()));
            let (server, _) = local_relay().await;
            let port = server.http_addr().unwrap().port();
            let url = format!("http://relay.nexus.invalid:{port}");
            let transport = IrohTransport::bind([73; 32], relay_config(url.clone()))
                .await
                .unwrap();
            assert!(wait_connected(&transport, &url, Duration::from_secs(10)).await,
                "注入 DNS 解析到 127.0.0.1 后应能连上真实本机中继：{:?}", transport.relay_runtime());
            let calls = fake_dns.calls.lock().unwrap().clone();
            assert!(calls.iter().all(|h| h == "relay.nexus.invalid"), "解析记录只应包含中继主机名：{calls:?}");
            assert!(!calls.is_empty(), "endpoint 必须使用传入的自定义 dns_resolver 解析中继域名");
            drop(transport);
            server.shutdown().await.unwrap();

            // 4) DNS facts 拒绝 VPN 假 DNS：解析 fail-closed，拨号前失败且不发起 TCP 连接。
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let listen_port = listener.local_addr().unwrap().port();
            let accepted = Arc::new(AtomicUsize::new(0));
            let accepted_clone = accepted.clone();
            let stop = Arc::new(AtomicBool::new(false));
            let stop_clone = stop.clone();
            tokio::task::spawn_local(async move {
                loop {
                    tokio::select! {
                        _ = tokio::time::sleep(Duration::from_millis(20)) => {
                            if stop_clone.load(Ordering::SeqCst) { return; }
                        }
                        res = listener.accept() => {
                            if res.is_ok() { accepted_clone.fetch_add(1, Ordering::SeqCst); }
                        }
                    }
                }
            });
            let rejected = Arc::new(FakeResolver {
                addrs: Vec::new(),
                calls: Mutex::new(Vec::new()),
                error: Some("relay_egress_blocked: 拒绝查询 198.18.0.0/16 VPN 假 DNS".into()),
            });
            set_global_dns_resolver(Some(rejected.clone()));
            let url = format!("http://blocked.nexus.invalid:{listen_port}");
            let transport = IrohTransport::bind([74; 32], relay_config(url.clone()))
                .await
                .unwrap();
            let err = match wait_runtime_error(&transport, "relay_egress_blocked", Duration::from_secs(8)).await {
                Some(err) => err,
                None => panic!(
                    "假 DNS 拒绝错误必须出现在中继运行时错误中：runtime={:?} calls={:?} accepted={}",
                    transport.relay_runtime(),
                    rejected.calls.lock().unwrap(),
                    accepted.load(Ordering::SeqCst)
                ),
            };
            assert!(err.contains("relay_egress_blocked"), "{err}");
            assert!(!rejected.calls.lock().unwrap().is_empty(), "注入 DNS 解析器必须被实际调用");
            assert_eq!(accepted.load(Ordering::SeqCst), 0, "DNS fail-closed 时不得发起 TCP connect");
            drop(transport);
            stop.store(true, Ordering::SeqCst);

            // 5) DnsFacts 直接选择：物理 DNS 可用时选它并拒绝假 DNS，供 production resolver 复用。
            let facts = DnsFacts {
                active_dns: vec!["198.18.0.2".parse().unwrap()],
                physical_dns: vec!["10.1.1.1".parse().unwrap()],
                physical_dns_reachable: true,
                vpn_running: true,
                ..Default::default()
            };
            let plan = nexus_fabric_iroh::egress_guard::plan_relay_dns(&facts);
            assert_eq!(plan.resolver_source, "underlying-dns");
            assert_eq!(plan.dns_server, Some("10.1.1.1".parse().unwrap()));
            assert_ne!(plan.dns_server, Some("198.18.0.2".parse().unwrap()));
        })
        .await;
}
