//! 连通性韧性（R127–R132）的传输层验证：全部在本机回环地址上用真实的 iroh 和中继服务器运行。

use nexus_core_proto::connectivity::TransitLimits;
use nexus_core_proto::NodeId;
use nexus_fabric::{Connection, Proto, Transport};
use nexus_fabric_iroh::pool::{Admission, MemberRelay};
use nexus_fabric_iroh::{Config, IrohTransport, Relay};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

async fn local_relay() -> (iroh_relay::server::Server, String) {
    let mut config = iroh_relay::server::ServerConfig::default();
    config.relay = Some(iroh_relay::server::RelayConfig::new(([127, 0, 0, 1], 0)));
    let server = iroh_relay::server::Server::spawn(config).await.expect("中继启动失败");
    let url = format!("http://{}", server.http_addr().expect("应当有 HTTP 地址"));
    (server, url)
}

/// 只经中继的节点（没有 UDP 直连），中继池是 `relays`。
async fn relay_only(seed: u8, relays: Vec<String>) -> IrohTransport {
    IrohTransport::bind([seed; 32], Config { relay: Relay::Pool(relays), discovery: false, bind: None, direct: false, scheduling: true, rendezvous: None })
        .await
        .unwrap()
}

/// 对端：接受连接，每条流回显后关闭。
fn spawn_echo(t: std::rc::Rc<IrohTransport>) {
    tokio::task::spawn_local(async move {
        loop {
            let Ok((conn, _)) = t.accept().await else { return };
            tokio::task::spawn_local(async move {
                while let Ok(Some(mut s)) = conn.accept_bi().await {
                    tokio::task::spawn_local(async move {
                        let mut buf = [0u8; 5];
                        if s.read_exact(&mut buf).await.is_ok() {
                            let _ = s.write_all(&buf).await;
                            let _ = s.shutdown().await;
                        }
                        let mut rest = Vec::new();
                        let _ = s.read_to_end(&mut rest).await;
                    });
                }
            });
        }
    });
}

async fn echo_once(t: &IrohTransport, to: NodeId) -> std::io::Result<()> {
    let conn = t.connect(to, Proto::Rpc).await?;
    let mut s = conn.open_bi().await?;
    s.write_all(b"hello").await?;
    s.shutdown().await?;
    let mut buf = [0u8; 5];
    s.read_exact(&mut buf).await?;
    assert_eq!(&buf, b"hello");
    Ok(())
}

async fn echo_within(t: &IrohTransport, to: NodeId, limit: Duration) -> Duration {
    let started = Instant::now();
    loop {
        if let Ok(Ok(())) = tokio::time::timeout(Duration::from_secs(3), echo_once(t, to)).await {
            return started.elapsed();
        }
        assert!(started.elapsed() < limit, "{limit:?} 内没有恢复连通");
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

/// 中继前面的 TCP 转发，可以切成「黑洞」：连接不断，但不再转发任何字节（模拟网络黑洞）。
async fn blackholable(target: std::net::SocketAddr) -> (String, std::sync::Arc<std::sync::atomic::AtomicBool>) {
    use std::sync::atomic::{AtomicBool, Ordering};
    let hole = std::sync::Arc::new(AtomicBool::new(false));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let h = hole.clone();
    tokio::spawn(async move {
        loop {
            let Ok((inbound, _)) = listener.accept().await else { return };
            let h = h.clone();
            tokio::spawn(async move {
                if h.load(Ordering::SeqCst) {
                    // 黑洞：连接留着，什么也不回。
                    let _keep = inbound;
                    std::future::pending::<()>().await;
                    return;
                }
                let Ok(outbound) = tokio::net::TcpStream::connect(target).await else { return };
                let (ri, wi) = inbound.into_split();
                let (ro, wo) = outbound.into_split();
                let pump = |mut r: tokio::net::tcp::OwnedReadHalf, mut w: tokio::net::tcp::OwnedWriteHalf, h: std::sync::Arc<AtomicBool>| async move {
                    let mut buf = vec![0u8; 16 * 1024];
                    loop {
                        let Ok(n) = r.read(&mut buf).await else { return };
                        if n == 0 {
                            return;
                        }
                        if h.load(Ordering::SeqCst) {
                            continue;
                        }
                        if w.write_all(&buf[..n]).await.is_err() {
                            return;
                        }
                    }
                };
                tokio::join!(pump(ri, wo, h.clone()), pump(ro, wi, h));
            });
        }
    });
    (url, hole)
}

/// 两个中继，B 和 A 都以它们为候选；`fail` 让 B 当前的 home relay 失效，然后测恢复时间。
async fn failover_case(fail: &str) {
    let (r1, _) = local_relay().await;
    let (r2, _) = local_relay().await;
    let (url1, hole1) = blackholable(r1.http_addr().unwrap()).await;
    let (url2, hole2) = blackholable(r2.http_addr().unwrap()).await;
    let mut servers = vec![Some(r1), Some(r2)];
    let b = std::rc::Rc::new(relay_only(2, vec![url1.clone(), url2.clone()]).await);
    let a = relay_only(1, vec![url1.clone(), url2.clone()]).await;
    tokio::time::sleep(Duration::from_millis(1500)).await;
    a.add_hint(b.node_id(), &b.local_hint());
    spawn_echo(b.clone());
    echo_within(&a, b.node_id(), Duration::from_secs(20)).await;
    let home = b.relay_runtime().into_iter().find(|r| r.home && r.connected).expect("B 应当有 home relay").url;
    let index = if home.trim_end_matches('/') == url1 { 0 } else { 1 };
    let other = if index == 0 { &url2 } else { &url1 };
    match fail {
        // 主中继进程退出 / 端口不可达。
        "exit" => servers[index].take().unwrap().shutdown().await.unwrap(),
        // 网络黑洞：连接还在，但不再有任何字节通过。
        "blackhole" => [&hole1, &hole2][index].store(true, std::sync::atomic::Ordering::SeqCst),
        _ => unreachable!(),
    }
    let took = echo_within(&a, b.node_id(), Duration::from_secs(40)).await;
    eprintln!("{fail}：中继故障后恢复用了 {took:?}");
    let rt = b.relay_runtime();
    assert!(
        rt.iter().any(|r| r.url.trim_end_matches('/') == other.trim_end_matches('/') && r.home && r.connected),
        "B 的 home relay 应当切到备用中继：{rt:?}"
    );
    assert!(took < Duration::from_secs(10), "故障到备用路径可用不应超过 10 秒，实际 {took:?}");
}

// covers: R127
#[tokio::test(flavor = "current_thread")]
async fn relay_pool_fails_over_when_the_home_relay_exits() {
    tokio::task::LocalSet::new().run_until(failover_case("exit")).await;
}

// covers: R127
#[tokio::test(flavor = "current_thread")]
async fn relay_pool_fails_over_when_the_home_relay_is_blackholed() {
    tokio::task::LocalSet::new().run_until(failover_case("blackhole")).await;
}

// covers: R128
#[tokio::test(flavor = "current_thread")]
async fn relay_probe_reports_each_step() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let (_r, url) = local_relay().await;
            let a = relay_only(1, vec![url.clone()]).await;
            let ok = a.probe_relay(&url, [[7; 32], [8; 32]]).await;
            assert!(ok.ok, "{ok:?}");
            let names: Vec<&str> = ok.steps.iter().map(|s| s.name.as_str()).collect();
            assert_eq!(names, ["tcp", "relay_handshake", "relay_forward"]);
            assert!(ok.rtt_ms.is_some());
            // 端口不可达：停在 TCP 握手。
            let dead = a.probe_relay("http://127.0.0.1:9", [[7; 32], [8; 32]]).await;
            assert!(!dead.ok);
            assert_eq!(dead.steps.last().map(|s| s.name.as_str()), Some("tcp"));
        })
        .await;
}

// covers: R129
#[tokio::test(flavor = "current_thread")]
async fn member_relay_only_admits_roster_members_and_probe_keys() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let admission = Admission::default();
            let relay = MemberRelay::spawn(([127, 0, 0, 1], 0).into(), admission.clone()).await.unwrap();
            let url = format!("http://{}", relay.addr().unwrap());
            let member_a = nexus_fabric_iroh::node_id_from_seed(&[1; 32]);
            let member_b = nexus_fabric_iroh::node_id_from_seed(&[2; 32]);
            admission.set_members(&[member_a, member_b]);
            let b = std::rc::Rc::new(relay_only(2, vec![url.clone()]).await);
            let a = relay_only(1, vec![url.clone()]).await;
            tokio::time::sleep(Duration::from_millis(1000)).await;
            a.add_hint(b.node_id(), &b.local_hint());
            spawn_echo(b.clone());
            echo_within(&a, b.node_id(), Duration::from_secs(15)).await;
            // 名册外的设备：中继拒绝，探测停在中继握手。
            let probe = a.probe_relay(&url, [[7; 32], [8; 32]]).await;
            assert!(!probe.ok, "名册外的临时端点不应能使用成员中继：{probe:?}");
            assert_eq!(probe.steps.last().map(|s| s.name.as_str()), Some("relay_handshake"));
            let (denied, last) = admission.denials();
            assert!(denied > 0 && last.is_some());
            // 管理设备请求临时准入两个探测端点之后，探测通过。
            let keys = [nexus_fabric_iroh::node_id_from_seed(&[7; 32]), nexus_fabric_iroh::node_id_from_seed(&[8; 32])];
            admission.admit_probe(&keys, Duration::from_secs(60));
            let probe = a.probe_relay(&url, [[7; 32], [8; 32]]).await;
            assert!(probe.ok, "{probe:?}");
            relay.shutdown().await;
        })
        .await;
}

// covers: R132
#[tokio::test(flavor = "current_thread")]
async fn peer_transit_carries_an_end_to_end_connection_through_one_member() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            // A 和 C 各自只能经自己的中继，彼此没有共同中继也没有直连；B 两个中继都连得上。
            let (_ra, url_a) = local_relay().await;
            let (_rc, url_c) = local_relay().await;
            let a = relay_only(1, vec![url_a.clone()]).await;
            let c = std::rc::Rc::new(relay_only(3, vec![url_c.clone()]).await);
            let b = std::rc::Rc::new(relay_only(2, vec![url_a.clone(), url_c.clone()]).await);
            let ids = [a.node_id(), b.node_id(), c.node_id()];
            for t in [&a, &*b, &*c] {
                t.set_members(&ids);
            }
            tokio::time::sleep(Duration::from_millis(1500)).await;
            // B 知道 A、C 的地址；A 只知道 B 的。C 的地址提示里只有 C 的中继，A 不加。
            b.add_hint(a.node_id(), &a.local_hint());
            b.add_hint(c.node_id(), &c.local_hint());
            a.add_hint(b.node_id(), &b.local_hint());
            spawn_echo(b.clone());
            spawn_echo(c.clone());
            // 没有转接时 A 到 C 不通。
            assert!(tokio::time::timeout(Duration::from_secs(4), echo_once(&a, c.node_id())).await.map_or(true, |r| r.is_err()));
            // B 没打开转接服务：拒绝。
            assert!(b.transit_authorize(a.node_id(), c.node_id(), 60_000).is_err());
            b.transit_serve(true, TransitLimits::default());
            // 名册外的目标：拒绝。
            assert!(b.transit_authorize(a.node_id(), NodeId([9; 32]), 60_000).is_err());
            b.transit_authorize(a.node_id(), c.node_id(), 60_000).unwrap();
            a.transit_route(c.node_id(), b.node_id()).await.unwrap();
            let took = echo_within(&a, c.node_id(), Duration::from_secs(20)).await;
            eprintln!("经转接建立 A–C 用了 {took:?}");
            let peers = a.active_peers();
            assert!(peers.iter().any(|(n, kind, _)| *n == c.node_id() && *kind == "transit"), "A 到 C 的活跃路径应当是转接：{peers:?}");
            let sessions = b.transit_sessions();
            assert_eq!(sessions.len(), 1);
            assert!(sessions[0].bytes > 0, "B 记下转发的字节数");
            // 资源上限：连接数上限 1 时第二个目标被拒绝。
            b.transit_serve(true, TransitLimits { max_connections: 1, ..TransitLimits::default() });
            b.transit_authorize(a.node_id(), c.node_id(), 60_000).unwrap();
            assert!(b.transit_authorize(c.node_id(), a.node_id(), 60_000).is_err(), "超过连接数上限");
        })
        .await;
}
