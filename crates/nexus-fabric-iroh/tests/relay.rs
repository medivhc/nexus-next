//! 经本机中继通信（M2.0 技术验证）：网页节点在浏览器里只能经中继连接，
//! 这里用一个不开任何 UDP 套接字的节点扮演它。

use nexus_core_proto::PathKind;
use nexus_fabric::{Connection, Proto, Transport};
use nexus_fabric_iroh::{Config, IrohTransport, Relay};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

async fn local_relay() -> (iroh_relay::server::Server, String) {
    let mut config = iroh_relay::server::ServerConfig::default();
    config.relay = Some(iroh_relay::server::RelayConfig::new(([127, 0, 0, 1], 0)));
    let server = iroh_relay::server::Server::spawn(config).await.expect("中继启动失败");
    let url = format!("http://{}", server.http_addr().expect("应当有 HTTP 地址"));
    (server, url)
}

// covers: R120
#[tokio::test]
async fn relay_only_node_reaches_a_daemon_through_a_local_relay() {
    let (_relay, url) = local_relay().await;
    // 常驻程序：本机回环地址加中继。
    let daemon = IrohTransport::bind([1; 32], Config { relay: Relay::Custom(url.clone()), discovery: false, bind: Some(([127, 0, 0, 1], 0).into()), direct: true, scheduling: true, rendezvous: None, allow_virtual_direct: false, keepalive: None, public_relay_fallback: false, public_relay_urls: None, allow_loopback_relays: true,  egress_proxy: nexus_fabric_iroh::EgressProxy::Off })
        .await
        .unwrap();
    // 网页节点的替身：没有任何直连地址，只能经中继。
    let web = IrohTransport::bind([2; 32], Config { relay: Relay::Custom(url), discovery: false, bind: None, direct: false, scheduling: true, rendezvous: None, allow_virtual_direct: false, keepalive: None, public_relay_fallback: false, public_relay_urls: None, allow_loopback_relays: true,  egress_proxy: nexus_fabric_iroh::EgressProxy::Off })
        .await
        .unwrap();
    web.add_hint(daemon.node_id(), &daemon.local_hint());

    let server = async {
        let (conn, proto) = daemon.accept().await.unwrap();
        assert_eq!(proto, Proto::Rpc);
        let mut s = conn.accept_bi().await.unwrap().unwrap();
        let mut buf = [0u8; 5];
        s.read_exact(&mut buf).await.unwrap();
        s.write_all(&buf).await.unwrap();
        s.shutdown().await.unwrap();
        let mut rest = Vec::new();
        let _ = s.read_to_end(&mut rest).await;
    };
    let client = async {
        let started = std::time::Instant::now();
        let conn = tokio::time::timeout(std::time::Duration::from_secs(20), web.connect(daemon.node_id(), Proto::Rpc))
            .await
            .expect("20 秒内没有连上")
            .unwrap();
        let mut s = conn.open_bi().await.unwrap();
        s.write_all(b"hello").await.unwrap();
        let mut buf = [0u8; 5];
        s.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"hello");
        assert_eq!(conn.path_kind(), Some(PathKind::Relay), "只能经中继");
        let (observed_kind, observed_id) = conn.selected_path();
        assert_eq!(observed_kind, Some(PathKind::Relay));
        assert!(observed_id.is_some_and(|id| id.parse::<u32>().is_ok()), "实际经选中中继路径应当有标识");
        // 刚启动的设备也要马上经自建中继可达（FP-2.5-01）：自建中继不提供 QUIC 地址探测，
        // 不能等探测超时（3 秒）之后才连上它。
        let took = started.elapsed();
        assert!(took < std::time::Duration::from_millis(1500), "经中继连上刚启动的设备用了 {took:?}");
        s.shutdown().await.unwrap();
    };
    tokio::join!(server, client);
}

// covers: R291, R295
#[tokio::test]
async fn web_node_with_loopback_filter_reaches_daemon_on_its_own_relay() {
    // 真实浏览器 wasm 的配置是 allow_loopback_relays=false（nexus-web connect）。
    // hint 里的 loopback 中继与浏览器自己配置的中继是同一个时，它就是可达的：
    // R295 剥离针对的是「对端的 loopback 不是我的 loopback」，不能把入口
    // 中继本身也剥掉，否则拨号地址只剩空集、enroll 永久卡住（web e2e）。
    let (_relay, url) = local_relay().await;
    let daemon = IrohTransport::bind([3; 32], Config { relay: Relay::Custom(url.clone()), discovery: false, bind: Some(([127, 0, 0, 1], 0).into()), direct: true, scheduling: true, rendezvous: None, allow_virtual_direct: false, keepalive: None, public_relay_fallback: false, public_relay_urls: None, allow_loopback_relays: true,  egress_proxy: nexus_fabric_iroh::EgressProxy::Off })
        .await
        .unwrap();
    let web = IrohTransport::bind([4; 32], Config { relay: Relay::Custom(url), discovery: false, bind: None, direct: false, scheduling: true, rendezvous: None, allow_virtual_direct: false, keepalive: None, public_relay_fallback: false, public_relay_urls: None, allow_loopback_relays: false,  egress_proxy: nexus_fabric_iroh::EgressProxy::Off })
        .await
        .unwrap();
    web.add_hint(daemon.node_id(), &daemon.local_hint());
    let server = async {
        let (conn, proto) = daemon.accept().await.unwrap();
        assert_eq!(proto, Proto::Rpc);
        let mut s = conn.accept_bi().await.unwrap().unwrap();
        let mut buf = [0u8; 5];
        s.read_exact(&mut buf).await.unwrap();
        s.write_all(&buf).await.unwrap();
        s.shutdown().await.unwrap();
        let mut rest = Vec::new();
        let _ = s.read_to_end(&mut rest).await;
    };
    let client = async {
        let conn = tokio::time::timeout(std::time::Duration::from_secs(10), web.connect(daemon.node_id(), Proto::Rpc))
            .await
            .expect("10 秒内没有连上：hint 里的自有 loopback 中继被剥掉")
            .unwrap();
        let mut s = conn.open_bi().await.unwrap();
        s.write_all(b"hello").await.unwrap();
        let mut buf = [0u8; 5];
        s.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"hello");
        assert_eq!(conn.path_kind(), Some(PathKind::Relay));
        s.shutdown().await.unwrap();
    };
    tokio::join!(server, client);
}

// covers: R291, R295
#[tokio::test]
async fn web_node_dials_own_relay_when_hint_has_no_relay() {
    // anchor-dev 默认配置（无 NEXUS_ALLOW_LOOPBACK_RELAYS）下，通告侧
    // current_addr 把 localhost 中继从 hint 里剥掉；浏览器只经中继，
    // 拨号时必须补上自己配置的中继，否则地址为空集、登记卡死。
    let (_relay, url) = local_relay().await;
    let daemon = IrohTransport::bind([5; 32], Config { relay: Relay::Custom(url.clone()), discovery: false, bind: Some(([127, 0, 0, 1], 0).into()), direct: true, scheduling: true, rendezvous: None, allow_virtual_direct: false, keepalive: None, public_relay_fallback: false, public_relay_urls: None, allow_loopback_relays: false,  egress_proxy: nexus_fabric_iroh::EgressProxy::Off })
        .await
        .unwrap();
    let web = IrohTransport::bind([6; 32], Config { relay: Relay::Custom(url), discovery: false, bind: None, direct: false, scheduling: true, rendezvous: None, allow_virtual_direct: false, keepalive: None, public_relay_fallback: false, public_relay_urls: None, allow_loopback_relays: false,  egress_proxy: nexus_fabric_iroh::EgressProxy::Off })
        .await
        .unwrap();
    web.add_hint(daemon.node_id(), &daemon.local_hint());
    let server = async {
        let (conn, proto) = daemon.accept().await.unwrap();
        assert_eq!(proto, Proto::Rpc);
        let mut s = conn.accept_bi().await.unwrap().unwrap();
        let mut buf = [0u8; 5];
        s.read_exact(&mut buf).await.unwrap();
        s.write_all(&buf).await.unwrap();
        s.shutdown().await.unwrap();
        let mut rest = Vec::new();
        let _ = s.read_to_end(&mut rest).await;
    };
    let client = async {
        let conn = tokio::time::timeout(std::time::Duration::from_secs(10), web.connect(daemon.node_id(), Proto::Rpc))
            .await
            .expect("10 秒内没有连上：hint 无中继时没有补自有中继")
            .unwrap();
        let mut s = conn.open_bi().await.unwrap();
        s.write_all(b"hello").await.unwrap();
        let mut buf = [0u8; 5];
        s.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"hello");
        assert_eq!(conn.path_kind(), Some(PathKind::Relay));
        s.shutdown().await.unwrap();
    };
    tokio::join!(server, client);
}

// Explicit per-stream reset must close a real producer connection before its
// delayed body gate; ordinary FIN must retain TCP's half-close behavior.
#[tokio::test]
async fn workspace_http_abort_closes_gated_tcp_producer_but_fin_keeps_reply() {
    use tokio::sync::oneshot;
    use std::time::Duration;
    let (_relay,url)=local_relay().await;
    let cfg=|relay:String| Config { relay:Relay::Custom(relay), discovery:false, bind:None, direct:false, scheduling:true,
        rendezvous:None, allow_virtual_direct:false, keepalive:None, public_relay_fallback:false,
        public_relay_urls:None, allow_loopback_relays:true, egress_proxy:nexus_fabric_iroh::EgressProxy::Off };
    let receiving=IrohTransport::bind([17;32],cfg(url.clone())).await.unwrap();
    let downloading=IrohTransport::bind([18;32],cfg(url)).await.unwrap();
    downloading.add_hint(receiving.node_id(), &receiving.local_hint());
    assert!(<nexus_fabric_iroh::IrohConn as Connection>::supports_stream_abort());
    let exercise=async {
        let listener=tokio::net::TcpListener::bind(("127.0.0.1",0)).await.unwrap();
        let addr=listener.local_addr().unwrap();
        let (server_closed_tx,server_closed_rx)=oneshot::channel();
        let (producer_closed_tx,producer_closed_rx)=oneshot::channel();
        let (release_tx,release_rx)=oneshot::channel();
        let header=b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\n";
        let req=b"GET /stall HTTP/1.1\r\nHost: localhost\r\n\r\n";

        let serve=async {
            let (conn,proto)=receiving.accept().await.unwrap();
            assert_eq!(proto,Proto::Rpc);
            let mut stream=conn.accept_bi().await.unwrap().unwrap();
            let mut local=tokio::net::TcpStream::connect(addr).await.unwrap();
            let e=tokio::io::copy_bidirectional(&mut stream,&mut local).await.unwrap_err();
            assert_eq!(e.kind(),std::io::ErrorKind::ConnectionReset);
            drop(local);
            server_closed_tx.send(()).unwrap();
            // A second stream on the same connection verifies normal FIN and
            // guards against an implementation closing all peer streams.
            let mut ordinary=conn.accept_bi().await.unwrap().unwrap();
            let mut local=tokio::net::TcpStream::connect(addr).await.unwrap();
            tokio::io::copy_bidirectional(&mut ordinary,&mut local).await.unwrap();
        };
        let producer=async {
            let (mut local,_)=listener.accept().await.unwrap();
            let mut got=vec![0u8;req.len()];
            local.read_exact(&mut got).await.unwrap();
            assert_eq!(&got,req);
            local.write_all(header).await.unwrap();
            // The body is deliberately not emitted until a separate gate.
            // Observe connection closure before that gate; count no body write.
            let mut extra=[0u8;1];
            let mut release_rx=release_rx;
            let written=tokio::select! {
                read=local.read(&mut extra)=> {
                    assert!(matches!(read,Ok(0)|Err(_)));
                    producer_closed_tx.send(()).unwrap();
                    0usize
                }
                _=&mut release_rx=> {
                    local.write_all(b"body").await.unwrap();
                    4usize
                }
            };
            assert_eq!(written,0,"producer body gate opened before cancellation");
            release_rx.await.unwrap();
            drop(local);
            let (mut local,_)=listener.accept().await.unwrap();
            let mut got=vec![0u8;req.len()];
            local.read_exact(&mut got).await.unwrap();
            assert_eq!(&got,req);
            assert_eq!(local.read(&mut extra).await.unwrap(),0);
            // Graceful FIN is a half-close: a legitimate response still works.
            local.write_all(b"body").await.unwrap();
            local.shutdown().await.unwrap();
        };
        let client=async {
            let conn=downloading.connect(receiving.node_id(),Proto::Rpc).await.unwrap();
            let mut losing=conn.open_bi().await.unwrap();
            losing.write_all(req).await.unwrap();
            let mut got=vec![0u8;header.len()];
            losing.read_exact(&mut got).await.unwrap();
            assert_eq!(&got,header);
            <nexus_fabric_iroh::IrohConn as Connection>::abort_stream(&mut losing);
            drop(losing);
            server_closed_rx.await.unwrap();
            producer_closed_rx.await.unwrap();
            release_tx.send(()).unwrap();
            let mut ordinary=conn.open_bi().await.unwrap();
            ordinary.write_all(req).await.unwrap();
            ordinary.shutdown().await.unwrap();
            let mut reply=Vec::new();
            ordinary.read_to_end(&mut reply).await.unwrap();
            assert_eq!(&reply,b"body");
        };
        tokio::join!(serve,producer,client);
    };
    tokio::time::timeout(Duration::from_secs(25),exercise).await.unwrap();
    println!("WORKSPACE_HTTP_ABORT_LOCAL_RELAY_PASS");
}
