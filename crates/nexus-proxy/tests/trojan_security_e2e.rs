// covers: R407 F407-1
// covers: R413

//! Trojan 出站安全加固、严格证书校验、认证失败负向、背压流控与外部互操作验证套件。

use std::io;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use nexus_proxy::outbound::{
    dial_outbound, dial_outbound_chain, dial_trojan_with_roots, trojan_password_hex, OutboundSpec,
    TargetAddr, TROJAN_HANDSHAKE_TIMEOUT,
};
use rcgen::{date_time_ymd, CertificateParams, KeyPair};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::ServerConfig;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;

fn make_cert_and_server_cfg(
    san_dns: &str,
    expired: bool,
) -> (CertificateDer<'static>, TlsAcceptor) {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let mut params = CertificateParams::new(vec![san_dns.to_string()]).unwrap();
    if expired {
        params.not_before = date_time_ymd(2019, 1, 1);
        params.not_after = date_time_ymd(2020, 1, 1);
    }
    let key = KeyPair::generate().unwrap();
    let cert = params.self_signed(&key).unwrap();
    let cert_der = cert.der().clone();
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
    let srv_cfg = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der.clone()], key_der)
        .unwrap();
    (cert_der, TlsAcceptor::from(Arc::new(srv_cfg)))
}

async fn read_trojan_socks_addr<R: tokio::io::AsyncRead + Unpin>(
    r: &mut R,
) -> io::Result<(u8, String, u16)> {
    let mut atyp = [0u8; 1];
    r.read_exact(&mut atyp).await?;
    let host = match atyp[0] {
        0x01 => {
            let mut ip = [0u8; 4];
            r.read_exact(&mut ip).await?;
            std::net::Ipv4Addr::from(ip).to_string()
        }
        0x04 => {
            let mut ip = [0u8; 16];
            r.read_exact(&mut ip).await?;
            std::net::Ipv6Addr::from(ip).to_string()
        }
        0x03 => {
            let mut len = [0u8; 1];
            r.read_exact(&mut len).await?;
            let mut dom = vec![0u8; len[0] as usize];
            r.read_exact(&mut dom).await?;
            String::from_utf8_lossy(&dom).into_owned()
        }
        other => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("bad atyp {other}"),
            ));
        }
    };
    let mut port = [0u8; 2];
    r.read_exact(&mut port).await?;
    let mut crlf = [0u8; 2];
    r.read_exact(&mut crlf).await?;
    if &crlf != b"\r\n" {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "missing trailing CRLF",
        ));
    }
    Ok((atyp[0], host, u16::from_be_bytes(port)))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn trojan_pre_connect_validation_rejects_bad_inputs_before_socket() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let good_target = TargetAddr::new("example.com", 443);

    // 1. allow_insecure_tls=true 必须在打开任何套接字前被拒绝
    let err = dial_outbound(
        &OutboundSpec::Trojan {
            addr,
            sni: "trojan.local".into(),
            password: "secret-password".into(),
            allow_insecure_tls: true,
        },
        &good_target,
    )
    .await
    .err()
    .expect("insecure trojan must fail");
    assert_eq!(err.kind(), io::ErrorKind::Unsupported);

    // 2. 空口令、非法 SNI、端口 0、含控制字符/空白的目标域名、超长域名均在连接前失败
    let bad_cases: Vec<(&str, &str, TargetAddr)> = vec![
        ("trojan.local", "", good_target.clone()),
        ("", "pw", good_target.clone()),
        (" trojan.local ", "pw", good_target.clone()),
        ("bad\r\nsni", "pw", good_target.clone()),
        ("trojan.local", "pw", TargetAddr::new("example.com", 0)),
        ("trojan.local", "pw", TargetAddr::new("bad\r\nhost", 443)),
        ("trojan.local", "pw", TargetAddr::new("bad host", 443)),
        ("trojan.local", "pw", TargetAddr::new("bad\0host", 443)),
        ("trojan.local", "pw", TargetAddr::new("a".repeat(256), 443)),
    ];
    for (sni, pw, target) in bad_cases {
        let err = dial_outbound(
            &OutboundSpec::Trojan {
                addr,
                sni: sni.to_string(),
                password: pw.to_string(),
                allow_insecure_tls: false,
            },
            &target,
        )
        .await
        .err()
        .expect("invalid trojan request must fail closed");
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(!err.to_string().contains("secret-password"));
    }

    // 3. 多跳链内含不合法 Trojan 跳也在第 0 跳拨号前失败
    let err = dial_outbound_chain(
        &[
            OutboundSpec::Socks5 {
                addr,
                username: None,
                password: None,
            },
            OutboundSpec::Trojan {
                addr,
                sni: "trojan.local".into(),
                password: "".into(),
                allow_insecure_tls: false,
            },
        ],
        &good_target,
    )
    .await
    .err()
    .expect("empty password in inner trojan hop must fail before hop 0 connect");
    assert_eq!(err.kind(), io::ErrorKind::InvalidInput);

    // 断言监听器从未收到任何 TCP 连接
    assert!(
        tokio::time::timeout(Duration::from_millis(80), listener.accept())
            .await
            .is_err(),
        "server socket must never receive TCP connect on invalid/quarantined Trojan config"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn trojan_strict_tls_verifies_ca_and_rejects_untrusted_wrong_sni_and_expired() {
    let secret_pw = "ultra-secret-trojan-password-991";
    let secret_hash = trojan_password_hex(secret_pw);
    let (valid_cert, valid_acceptor) = make_cert_and_server_cfg("trojan.local", false);
    let (other_cert, _other_acceptor) = make_cert_and_server_cfg("other.local", false);
    let (expired_cert, expired_acceptor) = make_cert_and_server_cfg("trojan.local", true);

    // 1. 合法 CA + 匹配 SNI：支持 IPv4 / IPv6 / Domain 三类目标地址头
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let acceptor = valid_acceptor.clone();
        let expected_hash = secret_hash.clone();
        tokio::spawn(async move {
            for _ in 0..3 {
                let (tcp, _) = listener.accept().await.unwrap();
                let mut tls = acceptor.accept(tcp).await.unwrap();
                let mut hdr = [0u8; 58];
                tls.read_exact(&mut hdr).await.unwrap();
                assert_eq!(&hdr[..56], expected_hash.as_bytes());
                assert_eq!(&hdr[56..58], b"\r\n");
                let mut cmd = [0u8; 1];
                tls.read_exact(&mut cmd).await.unwrap();
                assert_eq!(cmd[0], 0x01);
                let (atyp, host, port) = read_trojan_socks_addr(&mut tls).await.unwrap();
                let reply = format!("ok:{atyp}:{host}:{port}");
                tls.write_all(reply.as_bytes()).await.unwrap();
                tls.shutdown().await.unwrap();
            }
        });

        for (target, expected) in [
            (TargetAddr::new("127.0.0.1", 8080), "ok:1:127.0.0.1:8080"),
            (TargetAddr::new("::1", 8443), "ok:4:::1:8443"),
            (
                TargetAddr::new("api.example.com", 443),
                "ok:3:api.example.com:443",
            ),
        ] {
            let mut s = dial_trojan_with_roots(
                addr,
                "trojan.local",
                secret_pw,
                &target,
                std::slice::from_ref(&valid_cert),
                TROJAN_HANDSHAKE_TIMEOUT,
            )
            .await
            .unwrap();
            let mut resp = String::new();
            s.read_to_string(&mut resp).await.unwrap();
            assert_eq!(resp, expected);
        }
    }

    // 2. 公开 dial_outbound（仅信任 webpki_roots）：遇到未受信任自签证书必须拒绝，
    //    且服务端绝不能收到任何字节的 Trojan 口令哈希！
    let app_bytes_received = Arc::new(AtomicUsize::new(0));
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let acceptor = valid_acceptor.clone();
        let counter = Arc::clone(&app_bytes_received);
        tokio::spawn(async move {
            if let Ok((tcp, _)) = listener.accept().await {
                if let Ok(mut tls) = acceptor.accept(tcp).await {
                    let mut buf = [0u8; 128];
                    if let Ok(n) = tls.read(&mut buf).await {
                        counter.fetch_add(n, Ordering::SeqCst);
                    }
                }
            }
        });
        let err = dial_outbound(
            &OutboundSpec::Trojan {
                addr,
                sni: "trojan.local".into(),
                password: secret_pw.into(),
                allow_insecure_tls: false,
            },
            &TargetAddr::new("example.com", 443),
        )
        .await
        .err()
        .expect("public dial_outbound must reject untrusted self-signed cert");
        let msg = err.to_string();
        assert!(!msg.contains(secret_pw));
        assert!(!msg.contains(&secret_hash));
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(
            app_bytes_received.load(Ordering::SeqCst),
            0,
            "password hash must never be sent over an unverified TLS session"
        );
    }

    // 3. 信任错误 CA + 错误 SNI + 过期证书：全部在 TLS 握手期 fail-closed，0 字节口令外泄
    for (label, srv_acceptor, trusted_root, dial_sni) in [
        (
            "wrong_ca",
            valid_acceptor.clone(),
            other_cert.clone(),
            "trojan.local",
        ),
        (
            "wrong_sni",
            valid_acceptor.clone(),
            valid_cert.clone(),
            "wrong.trojan.local",
        ),
        (
            "expired_cert",
            expired_acceptor,
            expired_cert,
            "trojan.local",
        ),
    ] {
        let leaked = Arc::new(AtomicUsize::new(0));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let leaked_srv = Arc::clone(&leaked);
        tokio::spawn(async move {
            if let Ok((tcp, _)) = listener.accept().await {
                if let Ok(mut tls) = srv_acceptor.accept(tcp).await {
                    let mut buf = [0u8; 128];
                    if let Ok(n) = tls.read(&mut buf).await {
                        leaked_srv.fetch_add(n, Ordering::SeqCst);
                    }
                }
            }
        });
        let err = dial_trojan_with_roots(
            addr,
            dial_sni,
            secret_pw,
            &TargetAddr::new("example.com", 443),
            &[trusted_root],
            TROJAN_HANDSHAKE_TIMEOUT,
        )
        .await
        .err()
        .unwrap_or_else(|| panic!("case {label} must fail TLS verification"));
        let msg = err.to_string();
        assert!(!msg.contains(secret_pw), "case {label} leaked raw password");
        assert!(
            !msg.contains(&secret_hash),
            "case {label} leaked sha224 hash"
        );
        tokio::time::sleep(Duration::from_millis(40)).await;
        assert_eq!(
            leaked.load(Ordering::SeqCst),
            0,
            "case {label} must not send Trojan header on failed TLS"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn trojan_auth_failure_server_close_and_decoy_fallback() {
    let (cert_der, acceptor) = make_cert_and_server_cfg("auth.trojan.local", false);
    let expected_hash = trojan_password_hex("correct-password");
    let backend_hits = Arc::new(AtomicUsize::new(0));

    let backend_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backend_addr = backend_listener.local_addr().unwrap();
    let backend_hits_srv = Arc::clone(&backend_hits);
    tokio::spawn(async move {
        while let Ok((_s, _)) = backend_listener.accept().await {
            backend_hits_srv.fetch_add(1, Ordering::SeqCst);
        }
    });

    // 场景 A：错误口令时服务端直接断开连接
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let acc = acceptor.clone();
        let exp = expected_hash.clone();
        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut tls = acc.accept(tcp).await.unwrap();
            let mut hdr = [0u8; 58];
            let _ = tls.read_exact(&mut hdr).await;
            if &hdr[..56] != exp.as_bytes() {
                let _ = tls.shutdown().await;
                return;
            }
            let _ = TcpStream::connect(backend_addr).await;
        });

        let mut s = dial_trojan_with_roots(
            addr,
            "auth.trojan.local",
            "wrong-password-1",
            &TargetAddr::new(backend_addr.ip().to_string(), backend_addr.port()),
            std::slice::from_ref(&cert_der),
            TROJAN_HANDSHAKE_TIMEOUT,
        )
        .await
        .unwrap();
        let mut buf = [0u8; 64];
        let res = tokio::time::timeout(Duration::from_secs(3), s.read(&mut buf))
            .await
            .expect("wrong-password close must not hang");
        match res {
            Ok(0) => {} // clean EOF on auth rejection
            Err(e) => {
                assert!(!e.to_string().contains("wrong-password-1"));
            }
            Ok(n) => panic!("unexpected data ({n}B) on closed auth rejection"),
        }
    }

    // 场景 B：错误口令时服务端按 Trojan 规范回落至伪装 HTTP 400 并关闭
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let acc = acceptor.clone();
        let exp = expected_hash.clone();
        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut tls = acc.accept(tcp).await.unwrap();
            let mut hdr = [0u8; 58];
            let _ = tls.read_exact(&mut hdr).await;
            if &hdr[..56] != exp.as_bytes() {
                let _ = tls
                    .write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
                    .await;
                let _ = tls.shutdown().await;
                return;
            }
            let _ = TcpStream::connect(backend_addr).await;
        });

        let mut s = dial_trojan_with_roots(
            addr,
            "auth.trojan.local",
            "wrong-password-2",
            &TargetAddr::new(backend_addr.ip().to_string(), backend_addr.port()),
            &[cert_der],
            TROJAN_HANDSHAKE_TIMEOUT,
        )
        .await
        .unwrap();
        let mut decoy = Vec::new();
        tokio::time::timeout(Duration::from_secs(3), s.read_to_end(&mut decoy))
            .await
            .expect("decoy fallback must terminate cleanly")
            .unwrap();
        assert!(decoy.starts_with(b"HTTP/1.1 400"));
    }

    assert_eq!(
        backend_hits.load(Ordering::SeqCst),
        0,
        "target backend must never be dialed when Trojan password fails"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn trojan_backpressure_large_streaming_and_half_close() {
    const TOTAL_BYTES: usize = 2 * 1024 * 1024; // 2 MiB bidirectional under slow-consumer pacing
    let (cert_der, acceptor) = make_cert_and_server_cfg("bp.trojan.local", false);
    let expected_hash = trojan_password_hex("backpressure-pw");

    // 慢速回显后端：故意以 4 KiB 小分片并间歇让出调度，迫使内核与 TLS 发送窗口产生真实背压
    let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut s, _) = echo_listener.accept().await.unwrap();
        let mut buf = [0u8; 4096];
        let mut chunk_idx = 0usize;
        while let Ok(n) = s.read(&mut buf).await {
            if n == 0 {
                break;
            }
            if chunk_idx.is_multiple_of(16) {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            chunk_idx += 1;
            if s.write_all(&buf[..n]).await.is_err() {
                break;
            }
        }
        let _ = s.shutdown().await;
    });

    let trojan_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let trojan_addr = trojan_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (tcp, _) = trojan_listener.accept().await.unwrap();
        let mut tls = acceptor.accept(tcp).await.unwrap();
        let mut hdr = [0u8; 58];
        tls.read_exact(&mut hdr).await.unwrap();
        assert_eq!(&hdr[..56], expected_hash.as_bytes());
        let mut cmd = [0u8; 1];
        tls.read_exact(&mut cmd).await.unwrap();
        assert_eq!(cmd[0], 0x01);
        let (_atyp, host, port) = read_trojan_socks_addr(&mut tls).await.unwrap();
        let mut up = TcpStream::connect(format!("{host}:{port}")).await.unwrap();
        let _ = tokio::io::copy_bidirectional(&mut tls, &mut up).await;
    });

    let stream = dial_trojan_with_roots(
        trojan_addr,
        "bp.trojan.local",
        "backpressure-pw",
        &TargetAddr::new(echo_addr.ip().to_string(), echo_addr.port()),
        &[cert_der],
        TROJAN_HANDSHAKE_TIMEOUT,
    )
    .await
    .unwrap();

    let payload: Vec<u8> = (0..TOTAL_BYTES)
        .map(|i| ((i.wrapping_mul(31) ^ (i >> 7)) & 0xff) as u8)
        .collect();
    let expected_digest = blake3::hash(&payload);

    let (mut reader, mut writer) = tokio::io::split(stream);
    let write_task = tokio::spawn(async move {
        for chunk in payload.chunks(32 * 1024) {
            writer.write_all(chunk).await.unwrap();
        }
        writer.flush().await.unwrap();
        // 显式半关闭写端，验证后端收到 EOF 后把剩余回显全部排空并干净结束
        writer.shutdown().await.unwrap();
    });

    let mut received = Vec::with_capacity(TOTAL_BYTES);
    let mut rbuf = [0u8; 8192];
    tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            let n = reader.read(&mut rbuf).await.unwrap();
            if n == 0 {
                break;
            }
            received.extend_from_slice(&rbuf[..n]);
        }
    })
    .await
    .expect("2 MiB backpressure stream must complete without deadlock");

    write_task.await.unwrap();
    assert_eq!(received.len(), TOTAL_BYTES);
    assert_eq!(blake3::hash(&received), expected_digest);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn trojan_handshake_timeout_fails_closed_on_stalled_server() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let _stalled = tokio::spawn(async move {
        let (_tcp, _) = listener.accept().await.unwrap();
        // 故意接受 TCP 后不回任何 TLS ServerHello
        tokio::time::sleep(Duration::from_secs(10)).await;
    });

    let t0 = Instant::now();
    let err = dial_trojan_with_roots(
        addr,
        "stall.trojan.local",
        "timeout-pw",
        &TargetAddr::new("example.com", 443),
        &[],
        Duration::from_millis(250),
    )
    .await
    .err()
    .expect("stalled TLS handshake must time out");
    assert_eq!(err.kind(), io::ErrorKind::TimedOut);
    assert!(
        t0.elapsed() < Duration::from_secs(3),
        "timeout took too long: {:?}",
        t0.elapsed()
    );
    assert!(!err.to_string().contains("timeout-pw"));
}

// An HTTP prefix (even HTTP 200) cannot prove the intended target was reached.
// The owned backend alone generates an unpredictable response; the wrong arm
// completes before the correct arm and must produce zero backend connections.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn trojan_intended_target_challenge_rejects_http_decoy() {
    let (cert_der, acceptor) = make_cert_and_server_cfg("proof.trojan.local", false);
    let correct = "fixture-only-auth";
    let expected_hash = trojan_password_hex(correct);
    let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backend_addr = backend.local_addr().unwrap();
    let request = b"GET /owned-proof HTTP/1.1\r\nHost: owned-fixture\r\nConnection: close\r\n\r\n";
    let decoy = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\ndecoy";

    // Wrong arm: the upstream deliberately returns a syntactically valid HTTP
    // 200 rather than going to the intended backend. Join the server first,
    // then independently confirm zero backend connections before starting good.
    let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server_addr = server.local_addr().unwrap();
    let wrong_acceptor = acceptor.clone();
    let wrong_expected = expected_hash.clone();
    let wrong_server = async move {
        let (tcp, _) = server.accept().await.unwrap();
        let mut tls = wrong_acceptor.accept(tcp).await.unwrap();
        let mut hdr = [0u8; 59];
        tls.read_exact(&mut hdr).await.unwrap();
        assert_eq!(&hdr[56..], b"\r\n\x01");
        assert_ne!(&hdr[..56], wrong_expected.as_bytes());
        let (atyp, host, port) = read_trojan_socks_addr(&mut tls).await.unwrap();
        assert_eq!((atyp, host, port), (1, backend_addr.ip().to_string(), backend_addr.port()));
        let mut data = vec![0; request.len()];
        tls.read_exact(&mut data).await.unwrap();
        assert_eq!(data.as_slice(), &request[..]);
        tls.write_all(decoy).await.unwrap();
        tls.shutdown().await.unwrap();
    };
    let wrong = async {
        let mut stream = dial_trojan_with_roots(server_addr, "proof.trojan.local", "fixture-wrong-auth",
            &TargetAddr::new(backend_addr.ip().to_string(), backend_addr.port()),
            std::slice::from_ref(&cert_der), TROJAN_HANDSHAKE_TIMEOUT).await.unwrap();
        stream.write_all(request).await.unwrap();
        stream.flush().await.unwrap();
        let mut reply = Vec::new();
        stream.read_to_end(&mut reply).await.unwrap();
        reply
    };
    let (wrong_reply, ()) = tokio::time::timeout(Duration::from_secs(3), async {
        tokio::join!(wrong, wrong_server)
    }).await.unwrap();
    assert_eq!(wrong_reply.as_slice(), &decoy[..]);
    assert!(tokio::time::timeout(Duration::from_millis(80), backend.accept()).await.is_err(),
        "wrong arm must have zero intended backend connections");

    // Correct arm: only this independently observed backend generates the
    // random body. No nonce is supplied by the client request or proxy.
    let backend_task = async move {
        let (mut s, _) = backend.accept().await.unwrap();
        let mut data = vec![0; request.len()];
        s.read_exact(&mut data).await.unwrap();
        assert_eq!(data.as_slice(), &request[..]);
        let mut nonce = [0u8; 32];
        getrandom::fill(&mut nonce).unwrap();
        let mut body = String::new();
        for byte in nonce {
            use std::fmt::Write;
            write!(&mut body, "{byte:02x}").unwrap();
        }
        let response = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).into_bytes();
        s.write_all(&response).await.unwrap();
        s.shutdown().await.unwrap();
        assert!(tokio::time::timeout(Duration::from_millis(80), backend.accept()).await.is_err(),
            "correct arm must have exactly one intended backend connection");
        response
    };
    let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server_addr = server.local_addr().unwrap();
    let good_server = async move {
        let (tcp, _) = server.accept().await.unwrap();
        let mut tls = acceptor.accept(tcp).await.unwrap();
        let mut hdr = [0u8; 59];
        tls.read_exact(&mut hdr).await.unwrap();
        assert_eq!(&hdr[56..], b"\r\n\x01");
        assert_eq!(&hdr[..56], expected_hash.as_bytes());
        let (atyp, host, port) = read_trojan_socks_addr(&mut tls).await.unwrap();
        assert_eq!((atyp, host, port), (1, backend_addr.ip().to_string(), backend_addr.port()));
        let mut data = vec![0; request.len()];
        tls.read_exact(&mut data).await.unwrap();
        let mut up = TcpStream::connect(backend_addr).await.unwrap();
        up.write_all(&data).await.unwrap();
        let mut bytes = Vec::new();
        up.read_to_end(&mut bytes).await.unwrap();
        tls.write_all(&bytes).await.unwrap();
        tls.shutdown().await.unwrap();
    };
    let good = async {
        let mut stream = dial_trojan_with_roots(server_addr, "proof.trojan.local", correct,
            &TargetAddr::new(backend_addr.ip().to_string(), backend_addr.port()),
            std::slice::from_ref(&cert_der), TROJAN_HANDSHAKE_TIMEOUT).await.unwrap();
        stream.write_all(request).await.unwrap();
        stream.flush().await.unwrap();
        let mut reply = Vec::new();
        stream.read_to_end(&mut reply).await.unwrap();
        reply
    };
    let (reply, (), expected) = tokio::time::timeout(Duration::from_secs(3), async {
        tokio::join!(good, good_server, backend_task)
    }).await.unwrap();
    assert_eq!(reply, expected);
    assert_ne!(wrong_reply, expected);
}
