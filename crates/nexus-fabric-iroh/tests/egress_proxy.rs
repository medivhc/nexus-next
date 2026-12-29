//! R197：出站代理参数三种形态（未给=直连、env、显式 URL）× rendezvous 路径。
//! discovery 路径的同类回归在 `discovery.rs` 单测里。
// covers: R197

use nexus_fabric::Transport;
use nexus_fabric_iroh::{rendezvous, Config, EgressProxy, IrohTransport, Relay};
use std::sync::{Arc, Mutex};

/// 改环境变量的用例串行跑，避免并行竞态。
static ENV_LOCK: Mutex<()> = Mutex::new(());
const PROXY_ENV: [&str; 9] = [
    "http_proxy", "HTTP_PROXY", "https_proxy", "HTTPS_PROXY",
    "all_proxy", "ALL_PROXY", "no_proxy", "NO_PROXY", "NEXUS_RELAY_PROXY_FROM_ENV",
];

/// Restore the original environment even when an assertion unwinds; the
/// caller holds ENV_LOCK for this guard's entire lifetime.
struct ProxyEnv(Vec<(&'static str, Option<std::ffi::OsString>)>);

impl ProxyEnv {
    fn clean() -> Self {
        let saved = Self(PROXY_ENV.iter().map(|&key| (key, std::env::var_os(key))).collect());
        for key in PROXY_ENV {
            std::env::remove_var(key);
        }
        saved
    }

    fn http_proxy(port: u16) {
        for key in ["http_proxy", "HTTP_PROXY", "https_proxy", "HTTPS_PROXY", "all_proxy", "ALL_PROXY"] {
            std::env::set_var(key, format!("http://127.0.0.1:{port}"));
        }
    }
}

impl Drop for ProxyEnv {
    fn drop(&mut self) {
        for (key, value) in &self.0 {
            match value {
                Some(value) => std::env::set_var(key, value),
                None => std::env::remove_var(key),
            }
        }
    }
}
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// 真隧道假代理：记录 CONNECT 目标，200 后双向转发。
async fn tunneling_proxy() -> (u16, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let targets = Arc::new(Mutex::new(Vec::new()));
    let seen = targets.clone();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let seen = seen.clone();
            tokio::spawn(async move {
                let mut head = Vec::new();
                let mut buf = [0u8; 512];
                while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                    match stream.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => head.extend_from_slice(&buf[..n]),
                    }
                }
                let text = String::from_utf8_lossy(&head).into_owned();
                let raw_target = text.split_whitespace().nth(1).unwrap_or("").to_string();
                // reqwest 对 http 目标发 absolute-form、对 https 目标发 CONNECT；真代理两种都处理。
                let (target, rewritten) = if let Some(rest) = raw_target.strip_prefix("http://") {
                    let (authority, path) = match rest.find('/') {
                        Some(i) => (&rest[..i], &rest[i..]),
                        None => (rest, "/"),
                    };
                    let method = text.split_whitespace().next().unwrap_or("GET").to_string();
                    let line_end = head
                        .windows(2)
                        .position(|w| w == b"\r\n")
                        .map(|p| p + 2)
                        .unwrap_or(head.len());
                    let mut rewritten = format!("{method} {path} HTTP/1.1\r\n").into_bytes();
                    rewritten.extend_from_slice(&head[line_end..]);
                    (authority.to_string(), Some(rewritten))
                } else {
                    (raw_target, None)
                };
                seen.lock().unwrap().push(target.clone());
                let Ok(mut upstream) = TcpStream::connect(&target).await else {
                    return;
                };
                if let Some(rewritten) = rewritten {
                    if upstream.write_all(&rewritten).await.is_err() {
                        return;
                    }
                } else {
                    if stream
                        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                        .await
                        .is_err()
                    {
                        return;
                    }
                    // CONNECT 头之后同段到达的隧道字节不能丢。
                    let end = head
                        .windows(4)
                        .position(|w| w == b"\r\n\r\n")
                        .map(|p| p + 4)
                        .unwrap_or(head.len());
                    if end < head.len() && upstream.write_all(&head[end..]).await.is_err() {
                        return;
                    }
                }
                let _ = tokio::io::copy_bidirectional(&mut stream, &mut upstream).await;
            });
        }
    });
    (port, targets)
}

async fn rendezvous_server() -> (String, std::net::SocketAddr) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(rendezvous::serve(listener, rendezvous::Store::default()));
    (format!("http://{addr}/pkarr"), addr)
}

fn config(rendezvous_url: String, egress_proxy: EgressProxy) -> Config {
    Config {
        relay: Relay::Disabled,
        discovery: false,
        bind: Some(([127, 0, 0, 1], 0).into()),
        direct: true,
        scheduling: true,
        rendezvous: Some(rendezvous_url),
        allow_virtual_direct: false,
        keepalive: None,
        public_relay_fallback: false,
        public_relay_urls: None,
        allow_loopback_relays: true,
        egress_proxy,
    }
}

#[tokio::test(flavor = "current_thread")]
#[allow(clippy::await_holding_lock)]
async fn rendezvous_explicit_url_goes_through_proxy() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _env = ProxyEnv::clean();
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let (url, addr) = rendezvous_server().await;
            let (proxy_port, targets) = tunneling_proxy().await;
            let t = IrohTransport::bind(
                [41; 32],
                config(
                    url,
                    EgressProxy::parse(&format!("http://127.0.0.1:{proxy_port}")).unwrap(),
                ),
            )
            .await
            .unwrap();
            t.rendezvous_put([7; 32], b"via-proxy".to_vec())
                .await
                .unwrap();
            assert_eq!(
                t.rendezvous_get([7; 32]).await.unwrap(),
                Some(b"via-proxy".to_vec())
            );
            assert!(
                targets
                    .lock()
                    .unwrap()
                    .iter()
                    .all(|target| target == &addr.to_string())
                    && !targets.lock().unwrap().is_empty(),
                "PKARR 必须经代理 CONNECT 到碰头服务：{:?}",
                targets.lock().unwrap()
            );
        })
        .await;
}

#[tokio::test(flavor = "current_thread")]
#[allow(clippy::await_holding_lock)] // 测试串行化环境变量，故意持锁跨 await
async fn rendezvous_env_and_compat_switch_go_through_proxy() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _env = ProxyEnv::clean();
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let (url, addr) = rendezvous_server().await;
            let (proxy_port, targets) = tunneling_proxy().await;
            ProxyEnv::http_proxy(proxy_port);

            let t = IrohTransport::bind([42; 32], config(url.clone(), EgressProxy::Env))
                .await
                .unwrap();
            t.rendezvous_put([8; 32], b"via-env".to_vec())
                .await
                .unwrap();
            assert_eq!(
                t.rendezvous_get([8; 32]).await.unwrap(),
                Some(b"via-env".to_vec())
            );

            // 兼容开关：未给参数 + NEXUS_RELAY_PROXY_FROM_ENV=1 等价于 env。
            std::env::set_var("NEXUS_RELAY_PROXY_FROM_ENV", "1");
            let t2 = IrohTransport::bind([43; 32], config(url, EgressProxy::Direct))
                .await
                .unwrap();
            t2.rendezvous_put([9; 32], b"via-compat".to_vec())
                .await
                .unwrap();
            assert_eq!(
                t2.rendezvous_get([9; 32]).await.unwrap(),
                Some(b"via-compat".to_vec())
            );
            std::env::remove_var("NEXUS_RELAY_PROXY_FROM_ENV");

            assert!(
                targets
                    .lock()
                    .unwrap()
                    .iter()
                    .all(|target| target == &addr.to_string())
                    && targets.lock().unwrap().len() >= 4,
                "env 与兼容开关都必须经代理：{:?}",
                targets.lock().unwrap()
            );
        })
        .await;
}

#[tokio::test(flavor = "current_thread")]
#[allow(clippy::await_holding_lock)]
async fn rendezvous_without_proxy_is_direct_and_bad_proxy_fails_at_bind() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _env = ProxyEnv::clean();
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let (url, _addr) = rendezvous_server().await;
            let (proxy_port, targets) = tunneling_proxy().await;
            // A live proxy makes accidental environment inheritance observable,
            // independent of test order or a previously closed listener.
            ProxyEnv::http_proxy(proxy_port);
            // PeerLookup publishes signed addresses under the endpoint's
            // device key. Short-code rendezvous uses a distinct derived key.
            // Reusing the device key races two publishers in the same PKARR store.
            for (seed, record_seed, mode) in [
                (44, 10, EgressProxy::Off),
                (46, 11, EgressProxy::Direct),
            ] {
                let t = IrohTransport::bind([seed; 32], config(url.clone(), mode))
                    .await
                    .unwrap();
                t.rendezvous_put([record_seed; 32], b"direct".to_vec())
                    .await
                    .unwrap_or_else(|e| panic!("direct fixture PUT for endpoint seed {seed}: {e}"));
                assert_eq!(
                    t.rendezvous_get([record_seed; 32]).await
                        .unwrap_or_else(|e| panic!("direct fixture GET for endpoint seed {seed}: {e}")),
                    Some(b"direct".to_vec())
                );
            }
            assert!(
                targets.lock().unwrap().is_empty(),
                "未给代理时不许偷偷走代理"
            );

            // env 形态但变量指向不可解析的代理：bind 时明确失败，不静默直连。
            std::env::set_var("HTTP_PROXY", "socks5://127.0.0.1:1080");
            std::env::set_var("http_proxy", "socks5://127.0.0.1:1080");
            let err = IrohTransport::bind([45; 32], config(url, EgressProxy::Env))
                .await
                .err()
                .expect("坏代理必须报错");
            assert!(err.to_string().contains("代理"), "{err}");
        })
        .await;
}
