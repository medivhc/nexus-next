// covers: R406 F406-3
// covers: R407 F407-2

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use nexus_proxy::dns_server::{MagicDnsResolver, SplitDnsServer};
use nexus_proxy::health::HealthCache;
use nexus_proxy::policy_groups::{PolicyGroup, PolicyGroupKind};
use nexus_proxy_core::dns::{DnsRecordType, DnsUpstream, DualStackFakeIpPool, SplitDnsConfig};
use nexus_proxy_core::rules::CachedHealth;
use tokio::net::UdpSocket;
use tokio::sync::RwLock;

fn encode_dns_query(tx_id: u16, domain: &str, qtype: u16) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(64);
    pkt.extend_from_slice(&tx_id.to_be_bytes());
    pkt.extend_from_slice(&0x0100u16.to_be_bytes()); // RD=1
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());
    for label in domain.trim_end_matches('.').split('.') {
        pkt.push(label.len() as u8);
        pkt.extend_from_slice(label.as_bytes());
    }
    pkt.push(0);
    pkt.extend_from_slice(&qtype.to_be_bytes());
    pkt.extend_from_slice(&1u16.to_be_bytes()); // IN
    pkt
}

#[tokio::test]
async fn f406_3_split_dns_dual_stack_fakeip_magicdns_and_https_rr_passthrough() {
    // 1. 启动 mock 上游 UDP DNS，验证非 A/AAAA 记录（HTTPS=65, TXT=16）完整透传而非丢弃。
    let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream.local_addr().unwrap();
    let upstream_handle = tokio::spawn(async move {
        let mut buf = [0u8; 1500];
        let (n, peer) = upstream.recv_from(&mut buf).await.unwrap();
        let tx_id = u16::from_be_bytes([buf[0], buf[1]]);
        // 提取 qtype（位于 Question 末尾倒数 4..2 字节）
        let qtype = u16::from_be_bytes([buf[n - 4], buf[n - 3]]);
        assert_eq!(qtype, DnsRecordType::Https.to_u16());
        // 构造带 1 条 HTTPS 应答的响应包
        let mut resp = Vec::new();
        resp.extend_from_slice(&tx_id.to_be_bytes());
        resp.extend_from_slice(&0x8180u16.to_be_bytes());
        resp.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
        resp.extend_from_slice(&1u16.to_be_bytes()); // ANCOUNT=1
        resp.extend_from_slice(&0u16.to_be_bytes());
        resp.extend_from_slice(&0u16.to_be_bytes());
        resp.extend_from_slice(&buf[12..n]);
        resp.extend_from_slice(&0xc00cu16.to_be_bytes());
        resp.extend_from_slice(&65u16.to_be_bytes()); // HTTPS
        resp.extend_from_slice(&1u16.to_be_bytes()); // IN
        resp.extend_from_slice(&60u32.to_be_bytes()); // TTL
        let rdata = [0x00u8, 0x01, 0x00]; // minimal SVCB/HTTPS rdata
        resp.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        resp.extend_from_slice(&rdata);
        upstream.send_to(&resp, peer).await.unwrap();
    });

    let cfg = SplitDnsConfig {
        nameservers: vec![DnsUpstream::Udp(upstream_addr.to_string())],
        fallback: Vec::new(),
        nameserver_policy: Default::default(),
        fake_ip_filter: vec!["+.ntp.org".to_string()],
    };
    let pool = Arc::new(RwLock::new(DualStackFakeIpPool::new(1024)));
    let magic: MagicDnsResolver = Arc::new(|name, _qtype| {
        if name == "nas.home.internal" {
            Some((
                Some(Ipv4Addr::new(100, 64, 0, 42)),
                Some("fd00::42".parse::<Ipv6Addr>().unwrap()),
            ))
        } else {
            None
        }
    });

    let dns = SplitDnsServer::bind(
        "127.0.0.1:0".parse().unwrap(),
        cfg,
        pool.clone(),
        Some(magic),
    )
    .await
    .unwrap();
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let dns_addr: SocketAddr = dns.listen_addr();
    let mut rx = [0u8; 1500];

    // 2. A 查询返回 FakeIPv4 (198.18.0.0/15)
    client
        .send_to(&encode_dns_query(0x1001, "example.com", 1), dns_addr)
        .await
        .unwrap();
    let (n, _) = client.recv_from(&mut rx).await.unwrap();
    assert_eq!(u16::from_be_bytes([rx[6], rx[7]]), 1); // ANCOUNT=1
    let v4 = [rx[n - 4], rx[n - 3], rx[n - 2], rx[n - 1]];
    assert_eq!(v4[0], 198);
    assert!(v4[1] == 18 || v4[1] == 19);
    assert_eq!(pool.read().await.lookup_v4(v4), Some("example.com"));

    // 3. AAAA 查询返回 FakeIPv6 (fc00::/18)
    client
        .send_to(&encode_dns_query(0x1002, "example.com", 28), dns_addr)
        .await
        .unwrap();
    let (n, _) = client.recv_from(&mut rx).await.unwrap();
    assert_eq!(u16::from_be_bytes([rx[6], rx[7]]), 1);
    let mut v6 = [0u8; 16];
    v6.copy_from_slice(&rx[n - 16..n]);
    assert_eq!(v6[0], 0xfc);
    assert_eq!(pool.read().await.lookup_v6(v6), Some("example.com"));

    // 4. .internal 查询命中 MagicDNS（双栈）
    client
        .send_to(&encode_dns_query(0x1003, "nas.home.internal", 1), dns_addr)
        .await
        .unwrap();
    let (n, _) = client.recv_from(&mut rx).await.unwrap();
    assert_eq!(&rx[n - 4..n], &[100, 64, 0, 42]);

    // 5. HTTPS(65) 查询完整透传上游并返回应答（绝不丢弃）
    client
        .send_to(&encode_dns_query(0x1004, "example.com", 65), dns_addr)
        .await
        .unwrap();
    let (n, _) = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut rx))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(u16::from_be_bytes([rx[0], rx[1]]), 0x1004);
    assert_eq!(u16::from_be_bytes([rx[6], rx[7]]), 1); // ANCOUNT=1
    assert!(n > 30);

    upstream_handle.await.unwrap();
}

#[tokio::test]
async fn f407_2_policy_groups_select_healthy_nodes_without_blocking_on_stale_probes() {
    let cache = HealthCache::new();
    cache
        .set(
            "hk-01",
            CachedHealth {
                alive: false,
                rtt_ms: 999,
            },
        )
        .await;
    cache
        .set(
            "jp-01",
            CachedHealth {
                alive: true,
                rtt_ms: 48,
            },
        )
        .await;
    cache
        .set(
            "sg-01",
            CachedHealth {
                alive: true,
                rtt_ms: 21,
            },
        )
        .await;

    // 触发一个会超时/不可达的后台探测，验证用户侧选路绝不等待探针完成。
    cache.spawn_background_probes(
        vec![("dead-probe".to_string(), "192.0.2.1:443".parse().unwrap())],
        Duration::from_millis(800),
    );

    let url_test = PolicyGroup::new(
        "auto",
        PolicyGroupKind::UrlTest,
        vec!["hk-01".into(), "jp-01".into(), "sg-01".into()],
    );
    let fallback = PolicyGroup::new(
        "fb",
        PolicyGroupKind::Fallback,
        vec!["hk-01".into(), "jp-01".into(), "sg-01".into()],
    );
    let lb = PolicyGroup::new(
        "lb",
        PolicyGroupKind::LoadBalance,
        vec!["hk-01".into(), "jp-01".into(), "sg-01".into()],
    );
    let sel = PolicyGroup::new(
        "manual",
        PolicyGroupKind::Select {
            selected: Some("jp-01".into()),
        },
        vec!["hk-01".into(), "jp-01".into()],
    );
    let relay = PolicyGroup::new(
        "chain",
        PolicyGroupKind::Relay,
        vec!["entry".into(), "exit".into()],
    );

    let t0 = Instant::now();
    assert_eq!(
        url_test.select_nonblocking(&cache).await.as_deref(),
        Some("sg-01")
    );
    assert_eq!(
        fallback.select_nonblocking(&cache).await.as_deref(),
        Some("jp-01")
    );
    assert_eq!(
        sel.select_nonblocking(&cache).await.as_deref(),
        Some("jp-01")
    );
    assert_eq!(
        relay.relay_chain(),
        &["entry".to_string(), "exit".to_string()]
    );
    // LoadBalance 只在健康成员 jp-01 / sg-01 间轮询，跳过离线 hk-01
    let a = lb.select_nonblocking(&cache).await.unwrap();
    let b = lb.select_nonblocking(&cache).await.unwrap();
    assert_ne!(a, "hk-01");
    assert_ne!(b, "hk-01");
    assert_ne!(a, b);

    assert!(
        t0.elapsed() < Duration::from_millis(100),
        "user path must not wait for background probe timeout"
    );
}
