// covers: R406 F406-3

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use nexus_proxy::dns_server::{
    forward_doh_dns_with_tls, forward_dot_dns_with_tls, forward_tcp_dns, SplitDnsServer,
};
use nexus_proxy_core::dns::{DnsUpstream, DualStackFakeIpPool, SplitDnsConfig};
use rcgen::generate_simple_self_signed;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::RwLock;
use tokio_rustls::TlsAcceptor;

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

fn build_a_response(query: &[u8], ip: [u8; 4]) -> Vec<u8> {
    let mut resp = Vec::with_capacity(query.len() + 16);
    resp.extend_from_slice(&query[..2]);
    resp.extend_from_slice(&0x8180u16.to_be_bytes());
    resp.extend_from_slice(&1u16.to_be_bytes());
    resp.extend_from_slice(&1u16.to_be_bytes());
    resp.extend_from_slice(&0u16.to_be_bytes());
    resp.extend_from_slice(&0u16.to_be_bytes());
    resp.extend_from_slice(&query[12..]);
    resp.extend_from_slice(&0xc00cu16.to_be_bytes());
    resp.extend_from_slice(&1u16.to_be_bytes());
    resp.extend_from_slice(&1u16.to_be_bytes());
    resp.extend_from_slice(&60u32.to_be_bytes());
    resp.extend_from_slice(&4u16.to_be_bytes());
    resp.extend_from_slice(&ip);
    resp
}

fn make_loopback_tls_configs() -> (Arc<rustls::ServerConfig>, Arc<rustls::ClientConfig>) {
    let certified = generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let cert_der: CertificateDer<'static> = certified.cert.der().clone();
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        certified.signing_key.serialize_der(),
    ));

    let server_cfg = Arc::new(
        rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der.clone()], key_der)
            .unwrap(),
    );

    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert_der).unwrap();
    let client_cfg = Arc::new(
        rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    );
    (server_cfg, client_cfg)
}

#[tokio::test]
async fn tcp_dns_upstream_and_split_dns_fallback() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tcp_addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut len_b = [0u8; 2];
        stream.read_exact(&mut len_b).await.unwrap();
        let qlen = u16::from_be_bytes(len_b) as usize;
        let mut q = vec![0u8; qlen];
        stream.read_exact(&mut q).await.unwrap();
        let resp = build_a_response(&q, [203, 0, 113, 10]);
        stream
            .write_all(&(resp.len() as u16).to_be_bytes())
            .await
            .unwrap();
        stream.write_all(&resp).await.unwrap();
        stream.flush().await.unwrap();
    });

    // Direct TCP forward test
    let q = encode_dns_query(0x2222, "pool.ntp.org", 1);
    let resp = forward_tcp_dns(&q, 0x2222, tcp_addr, Duration::from_secs(2))
        .await
        .unwrap();
    assert_eq!(&resp[resp.len() - 4..], &[203, 0, 113, 10]);
    srv.await.unwrap();

    // Non-loopback TCP upstream rejected
    let err = forward_tcp_dns(
        &q,
        0x2222,
        "192.0.2.1:53".parse().unwrap(),
        Duration::from_secs(1),
    )
    .await
    .unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);

    // SplitDnsServer routes fake-ip-filter query via fallback TCP upstream when primary fails
    let listener2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tcp_addr2 = listener2.local_addr().unwrap();
    let srv2 = tokio::spawn(async move {
        let (mut stream, _) = listener2.accept().await.unwrap();
        let mut len_b = [0u8; 2];
        stream.read_exact(&mut len_b).await.unwrap();
        let qlen = u16::from_be_bytes(len_b) as usize;
        let mut q = vec![0u8; qlen];
        stream.read_exact(&mut q).await.unwrap();
        let resp = build_a_response(&q, [203, 0, 113, 20]);
        stream
            .write_all(&(resp.len() as u16).to_be_bytes())
            .await
            .unwrap();
        stream.write_all(&resp).await.unwrap();
        stream.flush().await.unwrap();
    });

    let cfg = SplitDnsConfig {
        nameservers: vec![DnsUpstream::DoQ("127.0.0.1:853".to_string())], // unsupported -> fallback
        fallback: vec![DnsUpstream::Tcp(tcp_addr2.to_string())],
        nameserver_policy: Default::default(),
        fake_ip_filter: vec!["+.ntp.org".to_string()],
    };
    let pool = Arc::new(RwLock::new(DualStackFakeIpPool::new(64)));
    let dns = SplitDnsServer::bind("127.0.0.1:0".parse().unwrap(), cfg, pool, None)
        .await
        .unwrap();
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let dns_addr: SocketAddr = dns.listen_addr();
    client
        .send_to(&encode_dns_query(0x3333, "time.ntp.org", 1), dns_addr)
        .await
        .unwrap();
    let mut rx = [0u8; 1500];
    let (n, _) = client.recv_from(&mut rx).await.unwrap();
    assert_eq!(u16::from_be_bytes([rx[0], rx[1]]), 0x3333);
    assert_eq!(&rx[n - 4..n], &[203, 0, 113, 20]);
    srv2.await.unwrap();
}

#[tokio::test]
async fn dot_and_doh_dns_upstreams_over_tls() {
    let (server_cfg, client_cfg) = make_loopback_tls_configs();
    let acceptor = TlsAcceptor::from(server_cfg);

    // 1. DoT mock server
    let dot_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dot_addr = dot_listener.local_addr().unwrap();
    let dot_acc = acceptor.clone();
    let dot_srv = tokio::spawn(async move {
        let (tcp, _) = dot_listener.accept().await.unwrap();
        let mut tls = dot_acc.accept(tcp).await.unwrap();
        let mut len_b = [0u8; 2];
        tls.read_exact(&mut len_b).await.unwrap();
        let qlen = u16::from_be_bytes(len_b) as usize;
        let mut q = vec![0u8; qlen];
        tls.read_exact(&mut q).await.unwrap();
        let resp = build_a_response(&q, [198, 51, 100, 1]);
        tls.write_all(&(resp.len() as u16).to_be_bytes())
            .await
            .unwrap();
        tls.write_all(&resp).await.unwrap();
        tls.flush().await.unwrap();
    });

    let q_dot = encode_dns_query(0x4444, "dot.example", 1);
    let r_dot = forward_dot_dns_with_tls(
        &q_dot,
        0x4444,
        &format!("tls://{dot_addr}#localhost"),
        Duration::from_secs(2),
        client_cfg.clone(),
    )
    .await
    .unwrap();
    assert_eq!(&r_dot[r_dot.len() - 4..], &[198, 51, 100, 1]);
    dot_srv.await.unwrap();

    // 2. DoH mock server (POST /dns-query)
    let doh_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let doh_addr = doh_listener.local_addr().unwrap();
    let doh_srv = tokio::spawn(async move {
        let (tcp, _) = doh_listener.accept().await.unwrap();
        let mut tls = acceptor.accept(tcp).await.unwrap();
        let mut buf = Vec::new();
        let mut tmp = [0u8; 2048];
        let header_end = loop {
            let n = tls.read(&mut tmp).await.unwrap();
            buf.extend_from_slice(&tmp[..n]);
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos;
            }
        };
        let head = std::str::from_utf8(&buf[..header_end]).unwrap();
        assert!(head.starts_with("POST /dns-query HTTP/1.1"));
        let cl: usize = head
            .lines()
            .find(|l| l.to_ascii_lowercase().starts_with("content-length:"))
            .unwrap()
            .split_once(':')
            .unwrap()
            .1
            .trim()
            .parse()
            .unwrap();
        while buf.len() < header_end + 4 + cl {
            let n = tls.read(&mut tmp).await.unwrap();
            buf.extend_from_slice(&tmp[..n]);
        }
        let query = &buf[header_end + 4..header_end + 4 + cl];
        let resp = build_a_response(query, [198, 51, 100, 2]);
        let http = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            resp.len()
        );
        tls.write_all(http.as_bytes()).await.unwrap();
        tls.write_all(&resp).await.unwrap();
        tls.flush().await.unwrap();
        tls.shutdown().await.unwrap();
    });

    let q_doh = encode_dns_query(0x5555, "doh.example", 1);
    let r_doh = forward_doh_dns_with_tls(
        &q_doh,
        0x5555,
        &format!("https://{doh_addr}/dns-query#localhost"),
        Duration::from_secs(2),
        client_cfg,
    )
    .await
    .unwrap();
    assert_eq!(&r_doh[r_doh.len() - 4..], &[198, 51, 100, 2]);
    doh_srv.await.unwrap();
}

#[tokio::test]
async fn doh_chunked_transfer_encoding_response_decoded_cleanly() {
    let (server_cfg, client_cfg) = make_loopback_tls_configs();
    let acceptor = TlsAcceptor::from(server_cfg);

    let doh_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let doh_addr = doh_listener.local_addr().unwrap();
    let doh_srv = tokio::spawn(async move {
        let (tcp, _) = doh_listener.accept().await.unwrap();
        let mut tls = acceptor.accept(tcp).await.unwrap();
        let mut buf = Vec::new();
        let mut tmp = [0u8; 2048];
        let header_end = loop {
            let n = tls.read(&mut tmp).await.unwrap();
            buf.extend_from_slice(&tmp[..n]);
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos;
            }
        };
        let head = std::str::from_utf8(&buf[..header_end]).unwrap();
        let cl: usize = head
            .lines()
            .find(|l| l.to_ascii_lowercase().starts_with("content-length:"))
            .unwrap()
            .split_once(':')
            .unwrap()
            .1
            .trim()
            .parse()
            .unwrap();
        while buf.len() < header_end + 4 + cl {
            let n = tls.read(&mut tmp).await.unwrap();
            buf.extend_from_slice(&tmp[..n]);
        }
        let query = &buf[header_end + 4..header_end + 4 + cl];
        let resp = build_a_response(query, [198, 51, 100, 99]);
        let (part1, part2) = resp.split_at(15);
        let http = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n",
            part1.len()
        );
        tls.write_all(http.as_bytes()).await.unwrap();
        tls.write_all(part1).await.unwrap();
        tls.write_all(format!("\r\n{:x}\r\n", part2.len()).as_bytes())
            .await
            .unwrap();
        tls.write_all(part2).await.unwrap();
        tls.write_all(b"\r\n0\r\n\r\n").await.unwrap();
        tls.flush().await.unwrap();
        tls.shutdown().await.unwrap();
    });

    let q_doh = encode_dns_query(0x6666, "chunked.example", 1);
    let r_doh = forward_doh_dns_with_tls(
        &q_doh,
        0x6666,
        &format!("https://{doh_addr}/dns-query#localhost"),
        Duration::from_secs(2),
        client_cfg,
    )
    .await
    .unwrap();
    assert_eq!(u16::from_be_bytes([r_doh[0], r_doh[1]]), 0x6666);
    assert_eq!(&r_doh[r_doh.len() - 4..], &[198, 51, 100, 99]);
    doh_srv.await.unwrap();
}
