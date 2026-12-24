//! 连通性韧性（R127–R132）的传输层验证：全部在本机回环地址上用真实的 iroh 和中继服务器运行。

use nexus_core_proto::connectivity::TransitLimits;
use nexus_core_proto::NodeId;
use nexus_fabric::{Connection, Proto, RelayChoice, Transport};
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
    IrohTransport::bind([seed; 32], Config { relay: Relay::Pool(relays), discovery: false, bind: None, direct: false, scheduling: true, rendezvous: None, allow_virtual_direct: false, keepalive: None, public_relay_fallback: false, public_relay_urls: None, allow_loopback_relays: true,  egress_proxy: nexus_fabric_iroh::EgressProxy::Off })
        .await
        .unwrap()
}

/// 对端：回显同一条流上的多个固定长度帧，直到发送端结束。
fn spawn_echo(t: std::rc::Rc<IrohTransport>) {
    tokio::task::spawn_local(async move {
        loop {
            let Ok((conn, _)) = t.accept().await else { return };
            tokio::task::spawn_local(async move {
                while let Ok(Some(mut s)) = conn.accept_bi().await {
                    tokio::task::spawn_local(async move {
                        let mut buf = [0u8; 5];
                        while s.read_exact(&mut buf).await.is_ok() {
                            if s.write_all(&buf).await.is_err() {
                                return;
                            }
                        }
                        let _ = s.shutdown().await;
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
    let mut servers = [Some(r1), Some(r2)];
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
    // An existing QUIC path can recover while home registration is still
    // switching. Both signals must pass independently within the same budget.
    let started = Instant::now();
    let (took, home_took) = tokio::join!(
        echo_within(&a, b.node_id(), Duration::from_secs(10)),
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                if b.relay_runtime().iter().any(|r|
                    r.url.trim_end_matches('/') == other.trim_end_matches('/') && r.home && r.connected
                ) {
                    break started.elapsed();
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
    );
    let home_took = home_took.unwrap_or_else(|_| panic!("B 的 home relay 未在 10 秒内切到备用中继：{:?}", b.relay_runtime()));
    eprintln!("{fail}：中继故障后新请求恢复用了 {took:?}，home 切换用了 {home_took:?}");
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

// covers: R127
#[tokio::test(flavor = "current_thread")]
async fn relay_pool_blackhole_of_peers_home_preserves_the_original_stream() {
    tokio::task::LocalSet::new().run_until(async {
        let (old_server, _) = local_relay().await;
        let (backup_server, backup) = local_relay().await;
        let (old, hole) = blackholable(old_server.http_addr().unwrap()).await;
        let a = relay_only(25, vec![backup.clone()]).await;
        let b = std::rc::Rc::new(relay_only(26, vec![old.clone()]).await);
        let peer = b.node_id();
        spawn_echo(b.clone());
        let same_url = |a: &str, b: &str| a.trim_end_matches('/') == b.trim_end_matches('/');
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                if a.relay_runtime().iter().any(|r| r.home && r.connected && same_url(&r.url, &backup))
                    && b.relay_runtime().iter().any(|r| r.home && r.connected && same_url(&r.url, &old))
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }).await.expect("夹具需要不同的 home 中继");
        a.add_hint(peer, &b.local_hint());
        let conn = a.connect(peer, Proto::Rpc).await.unwrap();
        let mut original = conn.open_bi().await.unwrap();
        tokio::time::timeout(Duration::from_secs(3), echo_number(&mut original, 0)).await.unwrap().unwrap();
        let generation = a.managed_paths(peer).iter()
            .find(|p| p.selected == Some(true) && same_url(&p.path.remote, &old))
            .and_then(|p| p.generation.as_ref().map(|(id, _)| *id))
            .expect("夹具：A 的原连接必须走 B 的 home，而不是 A 自己的 home");
        hole.store(true, std::sync::atomic::Ordering::SeqCst);
        let candidates = [RelayChoice::new(backup.clone(), 0), RelayChoice::new(old.clone(), 0)];
        a.set_relays(&candidates).await.unwrap();
        b.set_relays(&candidates).await.unwrap();
        tokio::time::timeout(Duration::from_secs(10), async {
            for sequence in 1.. {
                echo_number(&mut original, sequence).await.expect("原流关闭");
                if a.managed_paths(peer).iter().any(|p|
                    p.selected == Some(true) && same_url(&p.path.remote, &backup)
                        && p.generation.as_ref().is_some_and(|(id, _)| *id == generation)
                ) {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            unreachable!()
        }).await.expect("自己的 home 正常时，仍须感知承载此连接的对端 home 黑洞并保住原流");
        backup_server.shutdown().await.unwrap();
        old_server.shutdown().await.unwrap();
    }).await;
}

#[derive(Clone, Copy, Debug)]
enum StandbyMode {
    OnDemand,
    Prevalidated,
}

#[derive(Clone, Copy, Debug)]
enum RelayFault {
    Exit,
    Blackhole,
}

async fn echo_number<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
    stream: &mut S,
    sequence: u32,
) -> std::io::Result<()> {
    let frame = sequence.to_be_bytes();
    let frame = [frame[0], frame[1], frame[2], frame[3], 0xC1];
    stream.write_all(&frame).await?;
    let mut answer = [0; 5];
    stream.read_exact(&mut answer).await?;
    assert_eq!(answer, frame, "原流回包序号不符");
    Ok(())
}

async fn relay_stream_continuity(mode: StandbyMode, fault: RelayFault) {
    let (r1, _) = local_relay().await;
    let (r2, backup) = local_relay().await;
    let (primary, hole) = blackholable(r1.http_addr().unwrap()).await;

    let a = relay_only(21, vec![primary.clone()]).await;
    let b = std::rc::Rc::new(relay_only(22, vec![primary.clone()]).await);
    let target = b.node_id();
    spawn_echo(b.clone());

    tokio::time::timeout(Duration::from_secs(15), async {
        while !b.relay_runtime().iter().any(|r| r.home && r.connected) {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("夹具：主中继未就绪");
    a.add_hint(target, &b.local_hint());

    let conn = a.connect(target, Proto::Rpc).await.expect("夹具：原连接未建立");
    let mut original = conn.open_bi().await.expect("夹具：原流未建立");
    tokio::time::timeout(Duration::from_secs(10), echo_number(&mut original, 0))
        .await
        .expect("夹具：原流首帧超时")
        .expect("夹具：原流首帧失败");

    let same_relay = |remote: &str, url: &str| remote.trim_end_matches('/') == url.trim_end_matches('/');
    let paths = a.managed_paths(target);
    let generation = paths.iter()
        .find(|p| p.selected == Some(true) && same_relay(&p.path.remote, &primary))
        .and_then(|p| p.generation.as_ref().map(|(id, _)| *id))
        .expect("夹具：原流没有选中主中继");
    assert!(!paths.iter().any(|p| same_relay(&p.path.remote, &backup)),
            "夹具：备用路径不应在配置之前出现");

    let candidates = [RelayChoice::new(primary.clone(), 0), RelayChoice::new(backup.clone(), 0)];
    if matches!(mode, StandbyMode::Prevalidated) {
        a.set_relay_hot_standby(true);
        b.set_relay_hot_standby(true);
        a.set_relays(&candidates).await.unwrap();
        b.set_relays(&candidates).await.unwrap();
        tokio::time::timeout(Duration::from_secs(12), async {
            loop {
                let paths = a.managed_paths(target);
                if paths.iter().any(|p|
                    p.generation.as_ref().is_some_and(|(id, _)| *id == generation)
                        && same_relay(&p.path.remote, &backup)
                        && p.path.tx_bytes > 0
                        && p.path.rx_bytes > 0
                ) {
                    assert!(paths.iter().any(|p| p.selected == Some(true) && same_relay(&p.path.remote, &primary)),
                            "夹具：注入前必须仍在用主中继");
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("热备未就绪：备用中继没有在原连接上出现双向传输");
    }

    tokio::time::timeout(Duration::from_secs(3), echo_number(&mut original, 1))
        .await
        .expect("夹具：故障注入前原流已不响应")
        .expect("夹具：故障注入前原流已关闭");
    let mut last_ack = Instant::now();
    let mut longest_gap = Duration::ZERO;
    let injected_at = Instant::now();
    match fault {
        RelayFault::Exit => r1.shutdown().await.unwrap(),
        RelayFault::Blackhole => hole.store(true, std::sync::atomic::Ordering::SeqCst),
    }
    if matches!(mode, StandbyMode::OnDemand) {
        a.set_relays(&candidates).await.unwrap();
        b.set_relays(&candidates).await.unwrap();
    }

    // 新请求不能掩盖原流被关闭。它还会经过真实 RPC 连接缓存，
    // 复现故障期间调用 connect() 主动回收原连接的情况。
    let fresh = tokio::time::timeout(Duration::from_secs(14), async {
        loop {
            a.add_hint(target, &b.local_hint());
            if let Ok(Ok(())) =
                tokio::time::timeout(Duration::from_secs(2), echo_once(&a, target)).await
            {
                break injected_at.elapsed();
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    });
    let continuity = tokio::time::timeout(Duration::from_secs(14), async {
        let mut consecutive_backup_acks = 0;
        let mut first_backup_ack = None;
        for sequence in 2.. {
            echo_number(&mut original, sequence).await
                .expect("单个中继故障后原流关闭，重拨不能算通过");
            longest_gap = longest_gap.max(last_ack.elapsed());
            last_ack = Instant::now();
            let paths = a.managed_paths(target);
            assert!(paths.iter().any(|p| p.generation.as_ref().is_some_and(|(id, _)| *id == generation)),
                    "缓存已经换成新的 QUIC 连接");
            // The selected backup and the original generation must be the same
            // record. A fresh connection on the backup is not continuity.
            if paths.iter().any(|p|
                p.selected == Some(true)
                    && same_relay(&p.path.remote, &backup)
                    && p.generation.as_ref().is_some_and(|(id, _)| *id == generation)
            ) {
                consecutive_backup_acks += 1;
                let first = *first_backup_ack.get_or_insert_with(|| injected_at.elapsed());
                if consecutive_backup_acks >= 3 {
                    return (first, sequence);
                }
            } else {
                consecutive_backup_acks = 0;
                first_backup_ack = None;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        unreachable!()
    });
    let (original_result, fresh_result) = tokio::join!(continuity, fresh);
    let (original_recovery, last_sequence) =
        original_result.expect("原流未在时限内由备用中继稳定接管");
    let fresh_recovery = fresh_result.expect("新请求未恢复");
    assert!(a.managed_paths(target).iter().any(|p| p.generation.as_ref().is_some_and(|(id, _)| *id == generation)),
            "并发新 RPC 不得换掉原连接");
    assert!(fresh_recovery < Duration::from_secs(10), "新请求恢复超过 R127 门槛");
    eprintln!(
        "R127_EVIDENCE environment=iroh-loopback mode={mode:?} fault={fault:?} \
         same_connection=true same_stream=true consecutive_backup_acks=3 \
         last_sequence={last_sequence} original_recovery_ms={} longest_ack_gap_ms={} fresh_recovery_ms={}",
        original_recovery.as_millis(),
        longest_gap.as_millis(),
        fresh_recovery.as_millis()
    );
    r2.shutdown().await.unwrap();
}

// covers: R127 R293 F293-1, F293-2, F293-3
#[tokio::test(flavor = "current_thread")]
async fn relay_stream_continuity_on_demand_exit() {
    tokio::task::LocalSet::new()
        .run_until(relay_stream_continuity(StandbyMode::OnDemand, RelayFault::Exit)).await;
}

// covers: R127
#[tokio::test(flavor = "current_thread")]
async fn relay_stream_continuity_on_demand_blackhole() {
    tokio::task::LocalSet::new()
        .run_until(relay_stream_continuity(StandbyMode::OnDemand, RelayFault::Blackhole)).await;
}

// covers: R127
#[tokio::test(flavor = "current_thread")]
async fn relay_stream_continuity_prevalidated_exit() {
    tokio::task::LocalSet::new()
        .run_until(relay_stream_continuity(StandbyMode::Prevalidated, RelayFault::Exit)).await;
}

// covers: R127
#[tokio::test(flavor = "current_thread")]
async fn relay_stream_continuity_prevalidated_blackhole() {
    tokio::task::LocalSet::new()
        .run_until(relay_stream_continuity(StandbyMode::Prevalidated, RelayFault::Blackhole)).await;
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

// covers: R183
#[tokio::test(flavor = "current_thread")]
async fn peer_transit_uses_the_udp_data_plane_when_the_transit_node_opens_a_port() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            // 与上面的拓扑相同：A、C 没有共同中继也没有直连，B 两边都连得上。B 另外开一个 UDP 转接端口。
            let (_ra, url_a) = local_relay().await;
            let (_rc, url_c) = local_relay().await;
            let a = relay_only(1, vec![url_a.clone()]).await;
            let c = std::rc::Rc::new(relay_only(3, vec![url_c.clone()]).await);
            let b = std::rc::Rc::new(relay_only(2, vec![url_a.clone(), url_c.clone()]).await);
            let ids = [a.node_id(), b.node_id(), c.node_id()];
            for t in [&a, &*b, &*c] {
                t.set_members(&ids);
            }
            let udp = b.serve_transit_udp(([127, 0, 0, 1], 0).into(), Vec::new()).await.unwrap();
            b.serve_transit_udp(([127, 0, 0, 1], 0).into(), Vec::new()).await.expect_err("只能开一次");
            // 公布地址省略时用本机已知地址加端口；绑定在回环地址上时至少有它。
            tokio::time::sleep(Duration::from_millis(200)).await;
            assert!(b.transit_udp_public().contains(&udp), "{:?}", b.transit_udp_public());
            tokio::time::sleep(Duration::from_millis(1300)).await;
            b.add_hint(a.node_id(), &a.local_hint());
            b.add_hint(c.node_id(), &c.local_hint());
            a.add_hint(b.node_id(), &b.local_hint());
            spawn_echo(b.clone());
            spawn_echo(c.clone());
            b.transit_serve(true, TransitLimits::default());
            b.transit_authorize(a.node_id(), c.node_id(), 60_000).unwrap();
            a.transit_route(c.node_id(), b.node_id()).await.unwrap();
            echo_within(&a, c.node_id(), Duration::from_secs(20)).await;
            // UDP 会话就绪后，A 到 C 的连接上出现经 B 的 UDP 转接路径，并且被选用（比可靠流转接优先）。
            let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
            loop {
                let _ = echo_once(&a, c.node_id()).await;
                let paths = a.managed_paths(c.node_id());
                if paths.iter().any(|p| p.path.local == "transit-udp" && p.selected == Some(true)) {
                    let p = paths.iter().find(|p| p.path.local == "transit-udp").unwrap();
                    assert_eq!(p.path.remote, format!("via {}", b.node_id().short()));
                    break;
                }
                assert!(tokio::time::Instant::now() < deadline, "没有选用 UDP 转接路径：{:?}", paths.iter().map(|p| (&p.path.local, &p.path.remote, p.selected)).collect::<Vec<_>>());
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
            let before = b.transit_sessions()[0].bytes;
            for _ in 0..5 {
                echo_once(&a, c.node_id()).await.unwrap();
            }
            assert!(b.transit_sessions()[0].bytes > before, "经 UDP 转发的字节也按授权记账");
            // B 关掉转接服务：UDP 会话随授权一起删除，A–C 不再经 B 通。
            b.transit_serve(false, TransitLimits::default());
            assert!(tokio::time::timeout(Duration::from_secs(4), echo_once(&a, c.node_id())).await.map_or(true, |r| r.is_err()));
        })
        .await;
}
// covers: R253
#[tokio::test(flavor = "current_thread")]
async fn concurrent_connect_to_same_peer_dials_once() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let (_server, relay) = local_relay().await;
            let a = std::rc::Rc::new(relay_only(41, vec![relay.clone()]).await);
            let b = std::rc::Rc::new(relay_only(42, vec![relay]).await);
            a.add_hint(b.node_id(), &b.local_hint());
            spawn_echo(b.clone());
            let peer = b.node_id();
            let dials: Vec<_> = (0..8)
                .map(|_| {
                    let a = a.clone();
                    tokio::task::spawn_local(async move { a.connect(peer, Proto::Rpc).await })
                })
                .collect();
            let mut ids = Vec::new();
            for d in dials {
                ids.push(d.await.unwrap().unwrap().stable_id());
            }
            assert!(
                ids.iter().all(|id| *id == ids[0]),
                "并发 connect 应复用同一条连接，实际 {ids:?}"
            );
        })
        .await;
}

// covers: R253
#[tokio::test(flavor = "current_thread")]
async fn evicting_cached_connection_forces_a_fresh_dial() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let (_server, relay) = local_relay().await;
            let a = relay_only(43, vec![relay.clone()]).await;
            let b = std::rc::Rc::new(relay_only(44, vec![relay]).await);
            a.add_hint(b.node_id(), &b.local_hint());
            spawn_echo(b.clone());
            let first = a.connect(b.node_id(), Proto::Rpc).await.unwrap();
            let again = a.connect(b.node_id(), Proto::Rpc).await.unwrap();
            assert_eq!(first.stable_id(), again.stable_id(), "健康缓存应复用");
            assert!(
                a.evict_connection(b.node_id(), &first),
                "缓存仍是这条时应淘汰成功"
            );
            assert!(
                !a.evict_connection(b.node_id(), &first),
                "重复淘汰同一条应返回 false"
            );
            let fresh = a.connect(b.node_id(), Proto::Rpc).await.unwrap();
            assert_ne!(first.stable_id(), fresh.stable_id(), "淘汰后应重新拨号");
        })
        .await;
}

// covers: R288 F288-1, F288-3
#[tokio::test(flavor = "current_thread")]
async fn relay_pool_shared_keeps_all_relays_connected_and_survives_one_exit() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let (r1, u1) = local_relay().await;
            let (_r2, u2) = local_relay().await;
            let (_r3, u3) = local_relay().await;
            let pool = vec![u1.clone(), u2.clone(), u3.clone()];
            let mut nodes = Vec::new();
            for (seed, order) in [(1u8, 0usize), (2, 1), (3, 2), (4, 0)] {
                let t = std::rc::Rc::new(relay_only(seed, pool.clone()).await);
                // 每个节点的优先级偏好不同，但池内全部中继仍须保持连接。
                let urls = [u1.clone(), u2.clone(), u3.clone()];
                let choices: Vec<RelayChoice> = (0..3)
                    .map(|i| {
                        let idx = (i + order) % 3;
                        RelayChoice::new(urls[idx].clone(), idx as u8)
                    })
                    .collect();
                t.set_relays(&choices).await.unwrap();
                spawn_echo(t.clone());
                nodes.push(t);
            }
            let ids: Vec<NodeId> = nodes.iter().map(|t| t.node_id()).collect();
            for i in 0..nodes.len() {
                for j in 0..nodes.len() {
                    if i != j {
                        nodes[i].add_hint(ids[j], &nodes[j].local_hint());
                    }
                }
            }
            for t in &nodes {
                tokio::time::timeout(Duration::from_secs(12), async {
                    loop {
                        let runtime = t.relay_runtime();
                        if [&u1, &u2, &u3].iter().all(|u| {
                            runtime
                                .iter()
                                .find(|r| r.url.trim_end_matches('/') == u.trim_end_matches('/'))
                                .is_some_and(|r| r.connected)
                        }) {
                            break;
                        }
                        tokio::time::sleep(Duration::from_millis(100)).await;
                    }
                })
                .await
                .expect("R288：池内三个中继应全部保持已连接");
            }
            for (i, node) in nodes.iter().enumerate() {
                for (j, id) in ids.iter().enumerate() {
                    if i != j {
                        echo_within(node, *id, Duration::from_secs(8)).await;
                    }
                }
            }
            // 杀掉 R1：其余池内中继立即承载，10 秒内所有两两通信仍通且无节点报告零已连接中继。
            r1.shutdown().await.unwrap();
            for t in &nodes {
                tokio::time::timeout(Duration::from_secs(10), async {
                    loop {
                        let runtime = t.relay_runtime();
                        let r2_ok = runtime
                            .iter()
                            .find(|r| r.url.trim_end_matches('/') == u2.trim_end_matches('/'))
                            .is_some_and(|r| r.connected);
                        let any_connected = runtime.iter().any(|r| r.connected);
                        if r2_ok && any_connected {
                            break;
                        }
                        tokio::time::sleep(Duration::from_millis(100)).await;
                    }
                })
                .await
                .expect("R288：单中继失效后其余已连接中继应可用，不出现零已连接中继");
            }
            for (i, node) in nodes.iter().enumerate() {
                for (j, id) in ids.iter().enumerate() {
                    if i != j {
                        echo_within(node, *id, Duration::from_secs(10)).await;
                    }
                }
            }
        })
        .await;
}

// covers: R291 F291-1
#[tokio::test(flavor = "current_thread")]
async fn public_relay_fallback_takes_over_when_own_relay_exits() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let (own, own_url) = local_relay().await;
            let (_fb1, fb1_url) = local_relay().await;
            let (_fb2, fb2_url) = local_relay().await;
            let make = |seed: u8| {
                let own_url = own_url.clone();
                let fallback = vec![fb1_url.clone(), fb2_url.clone()];
                async move {
                    IrohTransport::bind(
                        [seed; 32],
                        Config {
                            relay: Relay::Pool(vec![own_url]),
                            discovery: false,
                            bind: None,
                            direct: false,
                            scheduling: true,
                            rendezvous: None,
                            allow_virtual_direct: false,
                            keepalive: None,
                            public_relay_fallback: true,
                            public_relay_urls: Some(fallback),
                            allow_loopback_relays: true,
                            egress_proxy: nexus_fabric_iroh::EgressProxy::Off,
                        },
                    )
                    .await
                    .unwrap()
                }
            };
            let nodes = [
                std::rc::Rc::new(make(31).await),
                std::rc::Rc::new(make(32).await),
                std::rc::Rc::new(make(33).await),
            ];
            let ids: Vec<NodeId> = nodes.iter().map(|t| t.node_id()).collect();
            for i in 0..nodes.len() {
                for j in 0..nodes.len() {
                    if i != j {
                        nodes[i].add_hint(ids[j], &nodes[j].local_hint());
                    }
                }
            }
            for t in &nodes {
                spawn_echo(t.clone());
            }
            for t in &nodes {
                tokio::time::timeout(Duration::from_secs(12), async {
                    loop {
                        let rt = t.relay_runtime();
                        let own_ok = rt.iter().any(|r| r.url.trim_end_matches('/') == own_url.trim_end_matches('/') && r.connected);
                        let fb_ok = [&fb1_url, &fb2_url].iter().all(|u| {
                            rt.iter().any(|r| r.url.trim_end_matches('/') == u.trim_end_matches('/') && r.connected)
                        });
                        if own_ok && fb_ok {
                            break;
                        }
                        tokio::time::sleep(Duration::from_millis(100)).await;
                    }
                })
                .await
                .expect("公共后备与自有中继均应保持连接");
            }
            for (i, node) in nodes.iter().enumerate() {
                for (j, id) in ids.iter().enumerate() {
                    if i != j {
                        echo_within(node, *id, Duration::from_secs(8)).await;
                    }
                }
            }
            // 自有中继退出：公共后备立即接管，不出现零已连接中继，10 秒内两两仍通。
            own.shutdown().await.unwrap();
            for t in &nodes {
                tokio::time::timeout(Duration::from_secs(10), async {
                    loop {
                        let rt = t.relay_runtime();
                        let fb_connected = [&fb1_url, &fb2_url].iter().filter(|u| {
                            rt.iter().any(|r| r.url.trim_end_matches('/') == u.trim_end_matches('/') && r.connected)
                        }).count();
                        if fb_connected == 2 && rt.iter().any(|r| r.connected) {
                            break;
                        }
                        tokio::time::sleep(Duration::from_millis(100)).await;
                    }
                })
                .await
                .expect("自有中继全部失效后公共后备应在 10 秒内接管且无零中继窗口");
            }
            for (i, node) in nodes.iter().enumerate() {
                for (j, id) in ids.iter().enumerate() {
                    if i != j {
                        echo_within(node, *id, Duration::from_secs(10)).await;
                    }
                }
            }
        })
        .await;
}

// covers: R289 F289-3
#[tokio::test(flavor = "current_thread")]
async fn relay_quarantine_then_recovery_rebuilds_peer_path() {
    tokio::task::LocalSet::new()
        .run_until(async {
            // CR-2：真实回环中继 + 黑洞夹具。R1 对 A/B 均不可用（黑洞），R2 仅 A 可用，
            // 所以 B 只能经 R1 与 A 通信：A 必须把 R1 隔离 → 解除黑洞 → 连续恢复成功 →
            // 重建到 B 的 peer 路径并恢复 echo，不能出现“recovered 事件但 peer 永久离线”。
            let (r1_server, _) = local_relay().await;
            let (r1_url, hole) = blackholable(r1_server.http_addr().unwrap()).await;
            hole.store(true, std::sync::atomic::Ordering::SeqCst);
            // A、B 各有自己的备选中继（互不相同，确保二者只有共同中继 R1）。
            let (a2_server, a2_url) = local_relay().await;
            let (b2_server, b2_url) = local_relay().await;
            let a = relay_only(31, vec![r1_url.clone(), a2_url.clone()]).await;
            let b = std::rc::Rc::new(relay_only(32, vec![r1_url.clone(), b2_url.clone()]).await);
            let same = |x: &str, y: &str| x.trim_end_matches('/') == y.trim_end_matches('/');
            spawn_echo(b.clone());
            // A 只拿到 B 的 R1 提示（不告知 B 的私有备选 B2），保证二者唯一共同中继是 R1。
            let b_id = b.node_id();
            let mut addrs = std::collections::BTreeSet::new();
            addrs.insert(iroh::TransportAddr::Relay(r1_url.parse::<iroh::RelayUrl>().unwrap()));
            let mut hint_bytes = vec![0xa2u8];
            hint_bytes.extend(postcard::to_allocvec(&addrs).unwrap());
            let b_hint = nexus_wire::hex_encode(&hint_bytes);
            a.add_hint(b_id, &b_hint);
            // 两端各自的备选中继保持连接（隔离需要 alternatives>0）。
            tokio::time::timeout(Duration::from_secs(12), async {
                loop {
                    let a_ok = a.relay_runtime()
                        .iter()
                        .any(|r| same(&r.url, &a2_url) && r.connected);
                    let b_ok = b.relay_runtime()
                        .iter()
                        .any(|r| same(&r.url, &b2_url) && r.connected);
                    if a_ok && b_ok {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            })
            .await
            .expect("夹具：A/B 各自备选中继应已连接");
            // 等待 A 隔离 R1 并产生唯一 unhealthy 事件。
            let mut events = Vec::new();
            tokio::time::timeout(Duration::from_secs(45), async {
                loop {
                    events.extend(a.take_events());
                    if events.iter().any(|e|
                        e.kind == "relay.candidate.unhealthy"
                            && e.candidate.as_deref().is_some_and(|u| same(u, &r1_url))
                    ) {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            })
            .await
            .expect("A 应在黑洞下隔离 R1 并记录 relay.candidate.unhealthy");
            assert!(
                a.relay_runtime()
                    .iter()
                    .find(|r| same(&r.url, &r1_url))
                    .and_then(|r| r.last_error.as_deref())
                    .is_some_and(|e| e.contains("已暂时移出候选")),
                "隔离中的 R1 应显示隔离退避原因：{:?}",
                a.relay_runtime()
            );
            assert!(a.active_peers().is_empty(), "隔离且共同中继 R1 不可用时 A–B 不应已有活跃路径");
            // 解除黑洞：R1 恢复连续两次成功检查，A 记录 recovered 并重新 insert_relay。
            hole.store(false, std::sync::atomic::Ordering::SeqCst);
            let mut b_events = Vec::new();
            tokio::time::timeout(Duration::from_secs(25), async {
                loop {
                    events.extend(a.take_events());
                    b_events.extend(b.take_events());
                    let a_recovered = events.iter().any(|e|
                        e.kind == "relay.candidate.recovered"
                            && e.candidate.as_deref().is_some_and(|u| same(u, &r1_url))
                    );
                    let b_recovered = b_events.iter().any(|e|
                        e.kind == "relay.candidate.recovered"
                            && e.candidate.as_deref().is_some_and(|u| same(u, &r1_url))
                    );
                    if a_recovered && b_recovered {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            })
            .await
            .expect("解除黑洞后 A/B 应在连续两次恢复成功后记录 relay.candidate.recovered");
            let recovered_at = std::time::Instant::now();
            // 等两端池内 R1 连接实际重建为 connected，再要求 recovered 后 10 秒内真实 echo 恢复。
            tokio::time::timeout(Duration::from_secs(5), async {
                loop {
                    let a_ok = a.relay_runtime()
                        .iter()
                        .any(|r| same(&r.url, &r1_url) && r.connected);
                    let b_ok = b.relay_runtime()
                        .iter()
                        .any(|r| same(&r.url, &r1_url) && r.connected);
                    if a_ok && b_ok {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            })
            .await
            .expect("恢复后 A/B 池内 R1 应重新 connected");
            // 让监控下一 tick 完成 recovered 后的池引脚刷新/actor 重启再拨号，避免连接刚建就被重建打断。
            tokio::time::sleep(Duration::from_millis(700)).await;
            // peer 路径重建：recovered 后 10 秒内 A–B 真实 echo 必须恢复（不走 transit）。
            let remaining = Duration::from_secs(10).saturating_sub(recovered_at.elapsed());
            assert!(remaining > Duration::from_millis(200), "恢复后 10 秒预算已耗尽");
            let took = echo_within(&a, b.node_id(), remaining).await;
            assert!(
                a.active_peers()
                    .iter()
                    .any(|(n, kind, _)| *n == b.node_id() && *kind != "transit"),
                "恢复后的 A–B 路径应为普通池内中继路径而非 transit：{:?}",
                a.active_peers()
            );
            assert!(
                events.iter().filter(|e|
                    e.kind == "relay.candidate.recovered"
                        && e.candidate.as_deref().is_some_and(|u| same(u, &r1_url))
                ).count() == 1,
                "一次隔离恢复迁移只应产生一条 recovered 事件"
            );
            eprintln!("CR-2 quarantine recovered and peer echo rebuilt in {took:?}");
            a2_server.shutdown().await.unwrap();
            b2_server.shutdown().await.unwrap();
            r1_server.shutdown().await.unwrap();
        })
        .await;
}

// covers: R292 F292-3, F292-4
#[tokio::test(flavor = "current_thread")]
async fn relay_probe_reports_segment_detail_and_loopback_budget() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let (_r, url) = local_relay().await;
            let a = relay_only(51, vec![url.clone()]).await;
            let mut handshakes = Vec::new();
            let mut echoes = Vec::new();
            let mut overheads = Vec::new();
            for i in 0..20u8 {
                let probe = a.probe_relay(&url, [[i.wrapping_add(1); 32], [i.wrapping_add(90); 32]]).await;
                assert!(probe.ok, "第 {i} 次回环探测失败：{probe:?}");
                let names: Vec<&str> = probe.steps.iter().map(|s| s.name.as_str()).collect();
                assert_eq!(names, ["tcp", "relay_handshake", "relay_forward"], "既有 wire 步骤名与顺序不得改变");
                let tcp = &probe.steps[0].detail;
                assert!(tcp.contains("dns_ms=") && tcp.contains("resolver_source=ip-literal") && tcp.contains("tcp_ms="), "{tcp}");
                assert!(tcp.contains("relay_scheme=http"), "{tcp}");
                let handshake = &probe.steps[1].detail;
                assert!(handshake.contains("tls_ms=") && handshake.contains("upgrade_ms=") && handshake.contains("register_ms="), "{handshake}");
                let forward = &probe.steps[2].detail;
                assert!(
                    forward.contains("forward_connect_ms=")
                        && forward.contains("path_rtt_ms=")
                        && forward.contains("overhead_ms="),
                    "{forward}"
                );
                handshakes.push(probe.steps[1].elapsed_ms.unwrap_or(u32::MAX) as u64);
                echoes.push(probe.rtt_ms.unwrap_or(u32::MAX) as u64);
                if let Some(v) = forward
                    .split_whitespace()
                    .find_map(|t| t.strip_prefix("overhead_ms="))
                    .and_then(|v| v.parse::<u64>().ok())
                {
                    overheads.push(v);
                }
            }
            let p95 = |mut v: Vec<u64>| {
                v.sort_unstable();
                let idx = ((v.len() as f64 * 0.95).ceil() as usize).saturating_sub(1).min(v.len() - 1);
                v[idx]
            };
            assert!(p95(handshakes.clone()) <= 1_000, "loopback 握手 p95 应 ≤1s: {handshakes:?}");
            assert!(p95(echoes.clone()) <= 100, "loopback echo p95 应 ≤100ms: {echoes:?}");
            assert_eq!(overheads.len(), 20, "20 个有效样本都应有 overhead_ms 数值");
            assert!(p95(overheads.clone()) <= 50, "loopback overhead p95 应 ≤50ms: {overheads:?}");
        })
        .await;
}

// covers: R292 F292-4
#[tokio::test(flavor = "current_thread")]
async fn relay_connection_is_reused_under_steady_pool() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let (_r, url) = local_relay().await;
            let a = relay_only(61, vec![url.clone()]).await;
            let b = std::rc::Rc::new(relay_only(62, vec![url]).await);
            spawn_echo(b.clone());
            tokio::time::sleep(Duration::from_millis(1200)).await;
            a.add_hint(b.node_id(), &b.local_hint());
            let first = a.connect(b.node_id(), Proto::Rpc).await.unwrap();
            let stable = first.stable_id();
            drop(first);
            for i in 0..10u32 {
                let conn = a.connect(b.node_id(), Proto::Rpc).await.unwrap();
                assert_eq!(conn.stable_id(), stable, "稳态复用同一条 QUIC 连接，不重复握手（第 {i} 次）");
                let mut s = conn.open_bi().await.unwrap();
                let frame = i.to_be_bytes();
                s.write_all(&frame).await.unwrap();
                s.write_all(&[0xC2]).await.unwrap();
                let mut back = [0u8; 5];
                s.read_exact(&mut back).await.unwrap();
                assert_eq!(back[4], 0xC2);
            }
        })
        .await;
}

// covers: R295 F295-1, F295-2
#[tokio::test(flavor = "current_thread")]
async fn r295_poison_hint_never_opens_loopback_or_virtual_path() {
    tokio::task::LocalSet::new().run_until(async {
        let (_relay, loopback_relay) = local_relay().await;
        let config = || Config {
            relay: Relay::Disabled,
            discovery: false,
            bind: Some(([127, 0, 0, 1], 0).into()),
            direct: true,
            scheduling: true,
            rendezvous: None,
            allow_virtual_direct: false,
            keepalive: None,
            public_relay_fallback: false,
            public_relay_urls: None,
            allow_loopback_relays: false,
            egress_proxy: nexus_fabric_iroh::EgressProxy::Off,
        };
        let a = IrohTransport::bind([41; 32], config()).await.unwrap();
        let b = std::rc::Rc::new(IrohTransport::bind([42; 32], config()).await.unwrap());
        spawn_echo(b.clone());
        let b_hint = b.local_hint();
        let raw = nexus_wire::hex_decode(&b_hint).expect("b hint hex");
        assert_eq!(raw.first(), Some(&0xa2));
        let mut addrs: std::collections::BTreeSet<iroh::TransportAddr> =
            postcard::from_bytes(&raw[1..]).expect("b hint addrs");
        addrs.insert(iroh::TransportAddr::Relay(loopback_relay.parse().unwrap()));
        addrs.insert(iroh::TransportAddr::Ip("10.144.144.11:4433".parse().unwrap()));
        let mut bytes = vec![0xa2];
        bytes.extend(postcard::to_allocvec(&addrs).unwrap());
        let poison = nexus_wire::hex_encode(&bytes);
        a.add_hint(b.node_id(), &poison);
        let before = nexus_fabric::diag::recent_in_memory().len();
        echo_once(&a, b.node_id()).await.expect("毒 hint 不应阻止经合法直连地址连上");
        // 等路径事件落盘（连接建立后 path.opened 已同步/异步发出）。
        tokio::time::sleep(Duration::from_millis(200)).await;
        let events = nexus_fabric::diag::recent_in_memory();
        let peer = b.node_id().short();
        let opened: Vec<_> = events[before.min(events.len())..]
            .iter()
            .filter(|e| e.kind == "path.opened" && e.str("peer") == Some(peer.as_str()))
            .collect();
        assert!(!opened.iter().any(|e| e.str("path") == Some("relay") && e.str("remote").is_some_and(|r| r.contains("127.0.0.1"))),
            "毒 hint 的 loopback relay 不得产生 path.opened：{opened:?}");
        assert!(!opened.iter().any(|e| e.str("remote").is_some_and(|r| r.contains("10.144.144"))),
            "虚拟网段 IP 不得产生 path.opened：{opened:?}");
        assert!(a.managed_paths(b.node_id()).iter().all(|p| p.path.kind == nexus_core_proto::PathKind::Direct),
            "毒 hint 后只应保留合法直连路径");
    }).await;
}

