// covers: R407 F407-1
// covers: R413

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use nexus_proxy::outbound::hysteria2::{
    decode_qpack_headers, encode_hy2_udp_message, Hysteria2Config, Hysteria2Session,
    HYSTERIA2_HANDSHAKE_TIMEOUT,
};
use nexus_proxy::outbound::{dial_outbound, OutboundSpec, TargetAddr};
use nexus_proxy::quic_transport::SalamanderUdpSocket;
use rcgen::generate_simple_self_signed;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

fn encode_varint(val: u64, out: &mut Vec<u8>) {
    if val < (1 << 6) {
        out.push(val as u8);
    } else if val < (1 << 14) {
        out.extend_from_slice(&((val as u16) | 0x4000).to_be_bytes());
    } else if val < (1 << 30) {
        out.extend_from_slice(&((val as u32) | 0x8000_0000).to_be_bytes());
    } else {
        out.extend_from_slice(&(val | 0xC000_0000_0000_0000).to_be_bytes());
    }
}

async fn read_varint<R: tokio::io::AsyncRead + Unpin>(r: &mut R) -> io::Result<u64> {
    let mut first = [0u8; 1];
    AsyncReadExt::read_exact(r, &mut first).await?;
    let len = 1usize << (first[0] >> 6);
    let mut val = (first[0] & 0x3F) as u64;
    if len > 1 {
        let mut rest = [0u8; 7];
        AsyncReadExt::read_exact(r, &mut rest[..len - 1]).await?;
        for &b in &rest[..len - 1] {
            val = (val << 8) | (b as u64);
        }
    }
    Ok(val)
}

fn qpack_encode_lit(name: &str, val: &str, out: &mut Vec<u8>) {
    // 001 N(0) H(0) 3-bit prefix
    if name.len() < 7 {
        out.push(0x20 | name.len() as u8);
    } else {
        out.push(0x27);
        let mut rem = name.len() - 7;
        while rem >= 128 {
            out.push(((rem & 0x7F) as u8) | 0x80);
            rem >>= 7;
        }
        out.push(rem as u8);
    }
    out.extend_from_slice(name.as_bytes());
    if val.len() < 127 {
        out.push(val.len() as u8);
    } else {
        out.push(0x7F);
        let mut rem = val.len() - 127;
        while rem >= 128 {
            out.push(((rem & 0x7F) as u8) | 0x80);
            rem >>= 7;
        }
        out.push(rem as u8);
    }
    out.extend_from_slice(val.as_bytes());
}

fn build_h3_response_frame(status: &str, udp_enabled: bool, cc_rx: &str) -> Vec<u8> {
    let mut blk = vec![0x00, 0x00]; // RIC=0, DeltaBase=0
    if status == "404" {
        blk.push(0xC0 | 27); // static index 27 = :status 404
    } else {
        // Static name ref idx 24 (:status): 0101_1111 + (24-15 = 9)
        blk.push(0x5F);
        blk.push(9);
        blk.push(status.len() as u8);
        blk.extend_from_slice(status.as_bytes());
    }
    if udp_enabled {
        qpack_encode_lit("hysteria-udp", "true", &mut blk);
    }
    qpack_encode_lit("hysteria-cc-rx", cc_rx, &mut blk);

    let mut frame = Vec::new();
    encode_varint(0x01, &mut frame);
    encode_varint(blk.len() as u64, &mut frame);
    frame.extend_from_slice(&blk);
    frame
}

async fn spawn_tcp_echo() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 8192];
                while let Ok(n) = s.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    if s.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    addr
}

async fn spawn_mock_hysteria2_server(
    san: &str,
    expected_pw: &'static str,
    salamander_psk: Option<&'static str>,
) -> (
    SocketAddr,
    CertificateDer<'static>,
    [u8; 32],
    tokio::task::JoinHandle<()>,
) {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let cert = generate_simple_self_signed(vec![san.to_string()]).unwrap();
    let cert_der = cert.cert.der().clone();
    let cert_pin: [u8; 32] = Sha256::digest(cert_der.as_ref()).into();
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()));
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut srv_tls = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der.clone()], key_der)
        .unwrap();
    srv_tls.alpn_protocols = vec![b"h3".to_vec()];
    let qs = noq::crypto::rustls::QuicServerConfig::try_from(srv_tls).unwrap();

    let mut transport = noq::TransportConfig::default();
    transport.datagram_receive_buffer_size(Some(2 * 1024 * 1024));
    transport.datagram_send_buffer_size(2 * 1024 * 1024);
    if salamander_psk.is_some() {
        transport.enable_segmentation_offload(false);
    }
    let mut sc = noq::ServerConfig::with_crypto(Arc::new(qs));
    sc.transport_config(Arc::new(transport));

    let ep = if let Some(psk) = salamander_psk {
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let sock = SalamanderUdpSocket::new(Arc::new(udp), psk.as_bytes()).unwrap();
        noq::Endpoint::new_with_abstract_socket(
            noq::EndpointConfig::default(),
            Some(sc),
            Box::new(sock),
            noq::default_runtime().unwrap(),
        )
        .unwrap()
    } else {
        noq::Endpoint::server(sc, "127.0.0.1:0".parse().unwrap()).unwrap()
    };
    let addr = ep.local_addr().unwrap();

    let handle = tokio::spawn(async move {
        while let Some(inc) = ep.accept().await {
            tokio::spawn(async move {
                let Ok(conn) = inc.await else { return };
                // Drain client control uni stream
                let c_uni = conn.clone();
                tokio::spawn(async move {
                    if let Ok(mut uni) = c_uni.accept_uni().await {
                        let mut b = [0u8; 256];
                        let _ = AsyncReadExt::read(&mut uni, &mut b).await;
                    }
                });

                // 1. Accept auth bidi stream
                let Ok((mut auth_send, mut auth_recv)) = conn.accept_bi().await else {
                    return;
                };
                let Ok(ftype) = read_varint(&mut auth_recv).await else {
                    return;
                };
                let Ok(flen) = read_varint(&mut auth_recv).await else {
                    return;
                };
                if ftype != 0x01 || flen > 16384 {
                    return;
                }
                let mut hbytes = vec![0u8; flen as usize];
                if AsyncReadExt::read_exact(&mut auth_recv, &mut hbytes)
                    .await
                    .is_err()
                {
                    return;
                }
                let Ok(headers) = decode_qpack_headers(&hbytes) else {
                    return;
                };
                let got_pw = headers
                    .iter()
                    .find(|(k, _)| k == "hysteria-auth")
                    .map(|(_, v)| v.as_str());
                if got_pw != Some(expected_pw) {
                    let resp = build_h3_response_frame("404", false, "0");
                    let _ = auth_send.write_all(&resp).await;
                    let _ = auth_send.finish();
                    let _ = conn.closed().await;
                    return;
                }
                let resp = build_h3_response_frame("233", true, "50000000");
                let _ = auth_send.write_all(&resp).await;
                let _ = auth_send.finish();

                // 2. Spawn UDP datagram echo loop (re-echoes datagrams, splitting large payloads out-of-order!)
                let conn_udp = conn.clone();
                tokio::spawn(async move {
                    while let Ok(dgram) = conn_udp.read_datagram().await {
                        if dgram.len() < 9 {
                            continue;
                        }
                        let sid = u32::from_be_bytes([dgram[0], dgram[1], dgram[2], dgram[3]]);
                        let pid = u16::from_be_bytes([dgram[4], dgram[5]]);
                        let frag_id = dgram[6];
                        let frag_count = dgram[7];
                        // Simply echo every datagram back; for special marker "SPLIT3", send 3 fragments out-of-order!
                        let addr_len = (dgram[8] & 0x3F) as usize;
                        if dgram.len() >= 9 + addr_len {
                            let addr_str =
                                std::str::from_utf8(&dgram[9..9 + addr_len]).unwrap_or("");
                            let payload = &dgram[9 + addr_len..];
                            if payload == b"SPLIT3" && frag_count == 1 {
                                let p0 = vec![b'A'; 1000];
                                let p1 = vec![b'B'; 1000];
                                let p2 = vec![b'C'; 1000];
                                // Send out-of-order: frag 2, then 0, then 1
                                for (fid, part) in [(2u8, &p2), (0u8, &p0), (1u8, &p1)] {
                                    let f = encode_hy2_udp_message(sid, 42, fid, 3, addr_str, part)
                                        .unwrap();
                                    let _ = conn_udp.send_datagram(Bytes::from(f));
                                }
                                // Also inject a corrupt fragment (frag_count = 0) which client must safely ignore
                                let mut corrupt = dgram.to_vec();
                                corrupt[7] = 0;
                                let _ = conn_udp.send_datagram(Bytes::from(corrupt));
                                continue;
                            }
                        }
                        let _ = (sid, pid, frag_id, frag_count);
                        let _ = conn_udp.send_datagram(dgram);
                    }
                });

                // 3. Accept TCP 0x401 bidi streams
                while let Ok((mut send, mut recv)) = conn.accept_bi().await {
                    tokio::spawn(async move {
                        let Ok(req_type) = read_varint(&mut recv).await else {
                            return;
                        };
                        if req_type != 0x401 {
                            return;
                        }
                        let Ok(alen) = read_varint(&mut recv).await else {
                            return;
                        };
                        let mut abuf = vec![0u8; alen as usize];
                        if AsyncReadExt::read_exact(&mut recv, &mut abuf)
                            .await
                            .is_err()
                        {
                            return;
                        }
                        let Ok(plen) = read_varint(&mut recv).await else {
                            return;
                        };
                        let mut pbuf = vec![0u8; plen as usize];
                        if plen > 0
                            && AsyncReadExt::read_exact(&mut recv, &mut pbuf)
                                .await
                                .is_err()
                        {
                            return;
                        }
                        let Ok(addr_str) = std::str::from_utf8(&abuf) else {
                            return;
                        };
                        let Ok(mut up) = TcpStream::connect(addr_str).await else {
                            let _ = send.write_all(&[0x01, 0x00, 0x00]).await;
                            return;
                        };
                        // Response OK: status=0, msg_len=0, pad_len=0
                        if send.write_all(&[0x00, 0x00, 0x00]).await.is_err() {
                            return;
                        }
                        let (mut ur, mut uw) = up.split();
                        let c2u = tokio::io::copy(&mut recv, &mut uw);
                        let u2c = tokio::io::copy(&mut ur, &mut send);
                        let _ = tokio::join!(c2u, u2c);
                    });
                }
            });
        }
    });

    (addr, cert_der, cert_pin, handle)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hysteria2_tcp_udp_pin_auth_rejection_and_fragment_reassembly() {
    let echo_addr = spawn_tcp_echo().await;
    let (hy2_addr, cert_der, cert_pin, srv) =
        spawn_mock_hysteria2_server("hy2.local", "hy2-top-secret", None).await;
    let target = TargetAddr::new(echo_addr.ip().to_string(), echo_addr.port());

    // 1. Valid auth + SHA-256 leaf pin + TCP 0x401 256 KiB streaming echo
    let spec = OutboundSpec::Hysteria2 {
        addr: hy2_addr,
        sni: "hy2.local".into(),
        password: "hy2-top-secret".into(),
        obfs_salamander_password: None,
        up_mbps: 100,
        down_mbps: 200,
        cert_sha256_pin: Some(cert_pin),
        allow_insecure_tls: false,
        extra_roots: vec![cert_der.clone()],
    };
    let stream = dial_outbound(&spec, &target).await.unwrap();
    let payload: Vec<u8> = (0..(256 * 1024)).map(|i| (i % 251) as u8).collect();
    let expected_hash = blake3::hash(&payload);
    let send_data = payload.clone();
    let (mut sr, mut sw) = tokio::io::split(stream);
    let writer = tokio::spawn(async move {
        sw.write_all(&send_data).await.unwrap();
        sw.shutdown().await.unwrap();
    });
    let mut received = vec![0u8; payload.len()];
    sr.read_exact(&mut received).await.unwrap();
    writer.await.unwrap();
    assert_eq!(blake3::hash(&received), expected_hash);

    // 2. Wrong password -> 404 -> PermissionDenied, zero secret leakage
    let bad_pw_spec = OutboundSpec::Hysteria2 {
        addr: hy2_addr,
        sni: "hy2.local".into(),
        password: "wrong-secret-password".into(),
        obfs_salamander_password: None,
        up_mbps: 0,
        down_mbps: 0,
        cert_sha256_pin: Some(cert_pin),
        allow_insecure_tls: false,
        extra_roots: vec![cert_der.clone()],
    };
    let err = dial_outbound(&bad_pw_spec, &target).await.err().unwrap();
    assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    assert!(!err.to_string().contains("wrong-secret-password"));

    // 3. Wrong SHA-256 cert pin -> rejected fail-closed
    let bad_pin_spec = OutboundSpec::Hysteria2 {
        addr: hy2_addr,
        sni: "hy2.local".into(),
        password: "hy2-top-secret".into(),
        obfs_salamander_password: None,
        up_mbps: 0,
        down_mbps: 0,
        cert_sha256_pin: Some([0xFF; 32]),
        allow_insecure_tls: false,
        extra_roots: vec![cert_der.clone()],
    };
    assert!(dial_outbound(&bad_pin_spec, &target).await.is_err());

    // 4. UDP RFC 9221: unfragmented roundtrip + 3-fragment out-of-order reassembly!
    let cfg = Hysteria2Config {
        addr: hy2_addr,
        sni: "hy2.local".into(),
        password: "hy2-top-secret".into(),
        obfs_salamander_password: None,
        up_mbps: 50,
        down_mbps: 50,
        cert_sha256_pin: Some(cert_pin),
        allow_insecure_tls: false,
        extra_roots: vec![cert_der],
    };
    let session = Hysteria2Session::connect(&cfg, HYSTERIA2_HANDSHAKE_TIMEOUT)
        .await
        .map_err(io::Error::from)
        .unwrap();
    assert!(session.udp_enabled());
    let udp = session.open_udp().unwrap();

    let udp_dst = TargetAddr::new("127.0.0.1", 5353);
    udp.send_to(b"hy2-udp-ping", &udp_dst).await.unwrap();
    let (echo_data, echo_src) = tokio::time::timeout(Duration::from_secs(2), udp.recv_from())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(echo_data, b"hy2-udp-ping");
    assert_eq!(echo_src, udp_dst);

    // Trigger 3-fragment out-of-order response + corrupt fragment injection
    udp.send_to(b"SPLIT3", &udp_dst).await.unwrap();
    let (reassembled, src) = tokio::time::timeout(Duration::from_secs(2), udp.recv_from())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(src, udp_dst);
    assert_eq!(reassembled.len(), 3000);
    assert!(reassembled[..1000].iter().all(|&b| b == b'A'));
    assert!(reassembled[1000..2000].iter().all(|&b| b == b'B'));
    assert!(reassembled[2000..3000].iter().all(|&b| b == b'C'));

    srv.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hysteria2_salamander_obfs_loopback_and_wrong_psk_rejection() {
    let echo_addr = spawn_tcp_echo().await;
    let (hy2_addr, cert_der, cert_pin, srv) = spawn_mock_hysteria2_server(
        "hy2-obfs.local",
        "hy2-obfs-pass",
        Some("salamander-secret-key"),
    )
    .await;
    let target = TargetAddr::new(echo_addr.ip().to_string(), echo_addr.port());

    // 1. Matching Salamander PSK succeeds end-to-end
    let spec = OutboundSpec::Hysteria2 {
        addr: hy2_addr,
        sni: "hy2-obfs.local".into(),
        password: "hy2-obfs-pass".into(),
        obfs_salamander_password: Some("salamander-secret-key".into()),
        up_mbps: 0,
        down_mbps: 0,
        cert_sha256_pin: Some(cert_pin),
        allow_insecure_tls: false,
        extra_roots: vec![cert_der.clone()],
    };
    let mut s = dial_outbound(&spec, &target).await.unwrap();
    s.write_all(b"salamander-ok").await.unwrap();
    let mut buf = [0u8; 32];
    let n = s.read(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], b"salamander-ok");

    // 2. Wrong Salamander PSK fails QUIC handshake within short timeout
    let bad_cfg = Hysteria2Config {
        addr: hy2_addr,
        sni: "hy2-obfs.local".into(),
        password: "hy2-obfs-pass".into(),
        obfs_salamander_password: Some("wrong-salamander-key".into()),
        up_mbps: 0,
        down_mbps: 0,
        cert_sha256_pin: Some(cert_pin),
        allow_insecure_tls: false,
        extra_roots: vec![cert_der],
    };
    assert!(
        Hysteria2Session::connect(&bad_cfg, Duration::from_millis(400))
            .await
            .is_err()
    );

    srv.abort();
}
