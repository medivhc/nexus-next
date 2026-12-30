//! 共享严格 TLS 1.3 QUIC 传输助手（基于 workspace vendored `noq 1.4`）。
//!
//! 供 DoQ (RFC 9250) 与 Hysteria2 共用：
//! - 强制 `webpki_roots` + 可选受信任 `extra_roots` + 可选叶证书 SHA-256 指纹固定；
//! - `allow_insecure_tls = true` 永远在打开任何 UDP 套接字前 fail-closed 拒绝（`Unsupported`）；
//! - 可选 Hysteria2 Salamander UDP 混淆（`BLAKE2b-256(psk || salt8)`），自动禁用 GSO/GRO 聚合。

use std::fmt;
use std::io::{self, IoSliceMut};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::num::NonZeroUsize;
use std::pin::Pin;
use std::sync::{Arc, Once};
use std::task::{Context, Poll};
use std::time::Duration;

use noq::congestion::ControllerFactory;
use noq::crypto::rustls::QuicClientConfig;
use noq::udp::{RecvMeta, Transmit};
use noq::{
    AsyncUdpSocket, ClientConfig, Connection, Endpoint, EndpointConfig, TransportConfig, UdpSender,
};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::WebPkiServerVerifier;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, Error as RustlsError, RootCertStore, SignatureScheme};
use sha2::{Digest, Sha256};
use tokio::io::ReadBuf;
use tokio::net::UdpSocket;
use zeroize::Zeroizing;

static RING_PROVIDER_ONCE: Once = Once::new();

pub fn ensure_ring_crypto_provider() {
    RING_PROVIDER_ONCE.call_once(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

pub(crate) fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// 严格 TLS 1.3 QUIC 客户端配置选项。
#[derive(Clone, Default)]
pub struct QuicClientOptions {
    pub alpn_protocols: Vec<Vec<u8>>,
    pub extra_roots: Vec<CertificateDer<'static>>,
    pub cert_sha256_pin: Option<[u8; 32]>,
    pub allow_insecure_tls: bool,
    pub enable_datagrams: bool,
    pub congestion_factory: Option<Arc<dyn ControllerFactory + Send + Sync + 'static>>,
    pub keep_alive: Option<Duration>,
    pub disable_gso: bool,
}

/// 纵深防御 SHA-256 叶证书固定校验器：先执行完整 WebPKI X.509/SNI/有效期验证，
/// 再以常量时间比对叶证书 DER 的 SHA-256 指纹。
struct StrictPinningVerifier {
    inner: Arc<dyn ServerCertVerifier>,
    expected_sha256: [u8; 32],
}

impl fmt::Debug for StrictPinningVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StrictPinningVerifier")
            .field("expected_sha256", &"[sha256-pin]")
            .finish()
    }
}

impl ServerCertVerifier for StrictPinningVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        self.inner.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        )?;
        let digest = Sha256::digest(end_entity.as_ref());
        if !ct_eq(&digest, &self.expected_sha256) {
            return Err(RustlsError::General(
                "certificate sha256 pin mismatch".into(),
            ));
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

/// 校验 SNI 合法性并返回 `ServerName<'static>`（禁止空值、前后空白、控制字符）。
pub fn validate_quic_sni(sni: &str) -> io::Result<ServerName<'static>> {
    if sni.is_empty() || sni != sni.trim() || sni.bytes().any(|b| b.is_ascii_control()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid quic sni",
        ));
    }
    ServerName::try_from(sni.to_string())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid quic sni"))
}

/// 构建严格 TLS 1.3 `noq::ClientConfig`；`allow_insecure_tls=true` 立即 fail-closed 返回 `Unsupported`。
pub fn build_strict_quic_client_config(opts: &QuicClientOptions) -> io::Result<ClientConfig> {
    if opts.allow_insecure_tls {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "quic outbound with allow_insecure_tls=true is rejected fail-closed",
        ));
    }
    ensure_ring_crypto_provider();
    let provider = Arc::new(rustls::crypto::ring::default_provider());

    let mut roots = RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    for cert in &opts.extra_roots {
        roots.add(cert.clone()).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid extra root certificate for quic",
            )
        })?;
    }

    let mut rustls_cfg = if let Some(pin) = opts.cert_sha256_pin {
        let webpki: Arc<dyn ServerCertVerifier> =
            WebPkiServerVerifier::builder_with_provider(Arc::new(roots), Arc::clone(&provider))
                .build()
                .map_err(|_| io::Error::other("failed to build webpki verifier"))?;
        let pinned = Arc::new(StrictPinningVerifier {
            inner: webpki,
            expected_sha256: pin,
        });
        rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|_| io::Error::other("failed to configure tls13"))?
            .dangerous()
            .with_custom_certificate_verifier(pinned)
            .with_no_client_auth()
    } else {
        rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|_| io::Error::other("failed to configure tls13"))?
            .with_root_certificates(roots)
            .with_no_client_auth()
    };
    rustls_cfg.alpn_protocols = opts.alpn_protocols.clone();
    rustls_cfg.enable_early_data = false;

    let quic_crypto = QuicClientConfig::try_from(rustls_cfg)
        .map_err(|_| io::Error::other("failed to build quic client crypto config"))?;

    let mut transport = TransportConfig::default();
    if opts.enable_datagrams {
        transport.datagram_receive_buffer_size(Some(2 * 1024 * 1024));
        transport.datagram_send_buffer_size(2 * 1024 * 1024);
    } else {
        transport.datagram_receive_buffer_size(None);
    }
    if let Some(factory) = &opts.congestion_factory {
        transport.congestion_controller_factory(Arc::clone(factory));
    }
    if let Some(interval) = opts.keep_alive {
        transport.keep_alive_interval(Some(interval));
    }
    if opts.disable_gso {
        transport.enable_segmentation_offload(false);
    }

    let mut client_cfg = ClientConfig::new(Arc::new(quic_crypto));
    client_cfg.transport_config(Arc::new(transport));
    Ok(client_cfg)
}

/// 打开严格 TLS 1.3 QUIC 客户端连接（可选 Salamander UDP 混淆），参数/安全校验全在开套接字前完成。
pub async fn connect_strict_quic(
    addr: SocketAddr,
    sni: &str,
    opts: &QuicClientOptions,
    obfs_salamander: Option<&str>,
    timeout: Duration,
) -> io::Result<(Endpoint, Connection)> {
    if opts.allow_insecure_tls {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "quic outbound with allow_insecure_tls=true is rejected fail-closed",
        ));
    }
    if addr.port() == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid quic server port",
        ));
    }
    let _server_name = validate_quic_sni(sni)?;
    if let Some(psk) = obfs_salamander {
        if psk.len() < 4 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "salamander password must be at least 4 bytes",
            ));
        }
    }

    let mut effective_opts = opts.clone();
    if obfs_salamander.is_some() {
        effective_opts.disable_gso = true;
    }
    let client_cfg = build_strict_quic_client_config(&effective_opts)?;

    let bind_addr = ephemeral_bind_addr_for(addr);
    let endpoint = if let Some(psk) = obfs_salamander {
        let udp = UdpSocket::bind(bind_addr).await?;
        let sock = SalamanderUdpSocket::new(Arc::new(udp), psk.as_bytes())?;
        let runtime = noq::default_runtime()
            .ok_or_else(|| io::Error::other("no async runtime available for quic"))?;
        Endpoint::new_with_abstract_socket(
            EndpointConfig::default(),
            None,
            Box::new(sock),
            runtime,
        )?
    } else {
        Endpoint::client(bind_addr)?
    };
    endpoint.set_default_client_config(client_cfg);

    let connecting = endpoint
        .connect(addr, sni)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "quic connect setup failed"))?;
    let conn = tokio::time::timeout(timeout, connecting)
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "quic handshake timed out"))?
        .map_err(map_quic_connect_error)?;
    Ok((endpoint, conn))
}

fn ephemeral_bind_addr_for(remote: SocketAddr) -> SocketAddr {
    match remote.ip() {
        IpAddr::V4(v4) if v4.is_loopback() => SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        IpAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        IpAddr::V6(v6) if v6.is_loopback() => SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 0),
        IpAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
    }
}

fn map_quic_connect_error(err: noq::ConnectionError) -> io::Error {
    match err {
        noq::ConnectionError::TimedOut => {
            io::Error::new(io::ErrorKind::TimedOut, "quic handshake timed out")
        }
        noq::ConnectionError::ConnectionClosed(_) | noq::ConnectionError::ApplicationClosed(_) => {
            io::Error::new(io::ErrorKind::ConnectionAborted, "quic connection closed")
        }
        noq::ConnectionError::Reset => {
            io::Error::new(io::ErrorKind::ConnectionReset, "quic stateless reset")
        }
        noq::ConnectionError::TransportError(_) => io::Error::new(
            io::ErrorKind::InvalidData,
            "quic transport or tls verification failed",
        ),
        _ => io::Error::other("quic connection failed"),
    }
}

// ============================================================================
// Hysteria2 Salamander UDP Obfuscation (`BLAKE2b-256(psk || salt8)`)
// ============================================================================

mod salamander_hash {
    use blake2::{Blake2b256, Digest};

    pub(super) fn derive_key(psk: &[u8], salt: &[u8; 8]) -> [u8; 32] {
        let mut h = Blake2b256::new();
        h.update(psk);
        h.update(salt);
        let digest = h.finalize();
        let mut out = [0u8; 32];
        out.copy_from_slice(digest.as_slice());
        out
    }
}

/// Salamander 单包混淆：`[salt(8B) || payload ^ BLAKE2b-256(psk || salt)[i % 32]]`。
pub fn salamander_obfuscate(psk: &[u8], payload: &[u8], salt: [u8; 8]) -> Vec<u8> {
    let key = salamander_hash::derive_key(psk, &salt);
    let mut out = Vec::with_capacity(8 + payload.len());
    out.extend_from_slice(&salt);
    for (i, &b) in payload.iter().enumerate() {
        out.push(b ^ key[i % 32]);
    }
    out
}

/// Salamander 单包解混淆；输入不足 8 字节时返回 `None`。
pub fn salamander_deobfuscate(psk: &[u8], packet: &[u8]) -> Option<Vec<u8>> {
    if packet.len() < 8 {
        return None;
    }
    let mut salt = [0u8; 8];
    salt.copy_from_slice(&packet[..8]);
    let key = salamander_hash::derive_key(psk, &salt);
    let body = &packet[8..];
    let mut out = Vec::with_capacity(body.len());
    for (i, &b) in body.iter().enumerate() {
        out.push(b ^ key[i % 32]);
    }
    Some(out)
}

/// 实现 `noq::AsyncUdpSocket` 的 Salamander UDP 封装（100% safe Rust，禁用 GSO/GRO）。
pub struct SalamanderUdpSocket {
    io: Arc<UdpSocket>,
    psk: Arc<Zeroizing<Vec<u8>>>,
    recv_scratch: Vec<u8>,
}

impl SalamanderUdpSocket {
    pub fn new(io: Arc<UdpSocket>, psk: &[u8]) -> io::Result<Self> {
        if psk.len() < 4 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "salamander password must be at least 4 bytes",
            ));
        }
        Ok(Self {
            io,
            psk: Arc::new(Zeroizing::new(psk.to_vec())),
            recv_scratch: vec![0u8; 4096],
        })
    }
}

impl fmt::Debug for SalamanderUdpSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SalamanderUdpSocket")
            .field("local_addr", &self.io.local_addr().ok())
            .field("psk", &"[redacted]")
            .finish()
    }
}

struct SalamanderUdpSender {
    io: Arc<UdpSocket>,
    psk: Arc<Zeroizing<Vec<u8>>>,
}

impl fmt::Debug for SalamanderUdpSender {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SalamanderUdpSender")
            .field("psk", &"[redacted]")
            .finish()
    }
}

impl AsyncUdpSocket for SalamanderUdpSocket {
    fn create_sender(&self) -> Pin<Box<dyn UdpSender>> {
        Box::pin(SalamanderUdpSender {
            io: Arc::clone(&self.io),
            psk: Arc::clone(&self.psk),
        })
    }

    fn poll_recv(
        &mut self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        if bufs.is_empty() || meta.is_empty() {
            return Poll::Ready(Ok(0));
        }
        loop {
            let mut rbuf = ReadBuf::new(&mut self.recv_scratch);
            match self.io.poll_recv_from(cx, &mut rbuf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(peer)) => {
                    let filled = rbuf.filled();
                    if filled.len() < 8 {
                        // 短包/垃圾包静默丢弃，绝不拖垮 QUIC Endpoint 驱动循环。
                        continue;
                    }
                    let plain_len = filled.len() - 8;
                    if plain_len > bufs[0].len() {
                        continue;
                    }
                    let mut salt = [0u8; 8];
                    salt.copy_from_slice(&filled[..8]);
                    let key = salamander_hash::derive_key(self.psk.as_slice(), &salt);
                    let dst = &mut bufs[0][..plain_len];
                    for (i, (&src_b, dst_b)) in filled[8..].iter().zip(dst.iter_mut()).enumerate() {
                        *dst_b = src_b ^ key[i % 32];
                    }
                    meta[0].addr = peer;
                    meta[0].len = plain_len;
                    meta[0].stride = plain_len;
                    meta[0].ecn = None;
                    meta[0].dst_ip = None;
                    meta[0].interface_index = None;
                    meta[0].timestamp = None;
                    return Poll::Ready(Ok(1));
                }
            }
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.io.local_addr()
    }

    fn max_receive_segments(&self) -> NonZeroUsize {
        NonZeroUsize::MIN
    }

    fn may_fragment(&self) -> bool {
        true
    }
}

impl UdpSender for SalamanderUdpSender {
    fn poll_send(
        self: Pin<&mut Self>,
        transmit: &Transmit<'_>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        match self.io.poll_send_ready(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        let seg_size = transmit
            .segment_size
            .filter(|&s| s > 0 && s < transmit.contents.len());
        let chunks: Vec<&[u8]> = match seg_size {
            Some(s) => transmit.contents.chunks(s).collect(),
            None => vec![transmit.contents],
        };
        for chunk in chunks {
            let mut salt = [0u8; 8];
            if getrandom::fill(&mut salt).is_err() {
                return Poll::Ready(Err(io::Error::other("salamander salt rng failed")));
            }
            let obf = salamander_obfuscate(self.psk.as_slice(), chunk, salt);
            match self.io.try_send_to(&obf, transmit.destination) {
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    // 注册下次可写唤醒
                    let _ = self.io.poll_send_ready(cx);
                    return Poll::Pending;
                }
                Err(e) => return Poll::Ready(Err(e)),
            }
        }
        Poll::Ready(Ok(()))
    }

    fn max_transmit_segments(&self) -> NonZeroUsize {
        NonZeroUsize::MIN
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::pki_types::PrivateKeyDer;

    #[test]
    fn salamander_roundtrip_and_short_packet_rejected() {
        let psk = b"test-salamander-psk";
        let payload = b"hello-quic-initial-packet-payload-0123456789";
        let salt = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
        let obf = salamander_obfuscate(psk, payload, salt);
        assert_eq!(obf.len(), 8 + payload.len());
        assert_ne!(&obf[8..], payload);
        let decoded = salamander_deobfuscate(psk, &obf).unwrap();
        assert_eq!(decoded, payload);
        assert!(salamander_deobfuscate(psk, &[0u8; 7]).is_none());
        let wrong = salamander_deobfuscate(b"other-psk-value", &obf).unwrap();
        assert_ne!(wrong, payload);
    }

    #[tokio::test]
    async fn allow_insecure_tls_rejected_pre_socket() {
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();
        let opts = QuicClientOptions {
            alpn_protocols: vec![b"doq".to_vec()],
            allow_insecure_tls: true,
            ..Default::default()
        };
        let err = connect_strict_quic(addr, "localhost", &opts, None, Duration::from_secs(1))
            .await
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::Unsupported);
        let mut buf = [0u8; 64];
        assert!(
            tokio::time::timeout(Duration::from_millis(60), sock.recv_from(&mut buf))
                .await
                .is_err(),
            "zero UDP packets should be transmitted when allow_insecure_tls=true"
        );
    }

    #[tokio::test]
    async fn strict_quic_ca_sni_expiry_and_pin_verification() {
        ensure_ring_crypto_provider();
        let cert = rcgen::generate_simple_self_signed(vec!["quic.local".to_string()]).unwrap();
        let cert_der = cert.cert.der().clone();
        let cert_sha256: [u8; 32] = Sha256::digest(cert_der.as_ref()).into();
        let key_der = PrivateKeyDer::try_from(cert.signing_key.serialize_der()).unwrap();

        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut srv_tls = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der.clone()], key_der)
            .unwrap();
        srv_tls.alpn_protocols = vec![b"h3".to_vec()];
        let qs = noq::crypto::rustls::QuicServerConfig::try_from(srv_tls).unwrap();
        let sc = noq::ServerConfig::with_crypto(Arc::new(qs));
        let srv_ep = Endpoint::server(sc, "127.0.0.1:0".parse().unwrap()).unwrap();
        let srv_addr = srv_ep.local_addr().unwrap();

        let srv_task = tokio::spawn(async move {
            while let Some(inc) = srv_ep.accept().await {
                tokio::spawn(async move {
                    let _ = inc.await;
                });
            }
        });

        // 1. Untrusted self-signed cert without extra_roots -> fail
        let untrusted = QuicClientOptions {
            alpn_protocols: vec![b"h3".to_vec()],
            ..Default::default()
        };
        assert!(connect_strict_quic(
            srv_addr,
            "quic.local",
            &untrusted,
            None,
            Duration::from_secs(2)
        )
        .await
        .is_err());

        // 2. Trusted root + wrong SNI -> fail
        let trusted = QuicClientOptions {
            alpn_protocols: vec![b"h3".to_vec()],
            extra_roots: vec![cert_der.clone()],
            ..Default::default()
        };
        assert!(connect_strict_quic(
            srv_addr,
            "wrong.local",
            &trusted,
            None,
            Duration::from_secs(2)
        )
        .await
        .is_err());

        // 3. Trusted root + matching SNI + wrong pin -> fail
        let wrong_pin = QuicClientOptions {
            alpn_protocols: vec![b"h3".to_vec()],
            extra_roots: vec![cert_der.clone()],
            cert_sha256_pin: Some([0xAA; 32]),
            ..Default::default()
        };
        assert!(connect_strict_quic(
            srv_addr,
            "quic.local",
            &wrong_pin,
            None,
            Duration::from_secs(2)
        )
        .await
        .is_err());

        // 4. Trusted root + matching SNI + matching pin -> pass
        let right_pin = QuicClientOptions {
            alpn_protocols: vec![b"h3".to_vec()],
            extra_roots: vec![cert_der],
            cert_sha256_pin: Some(cert_sha256),
            ..Default::default()
        };
        let (ep, conn) = connect_strict_quic(
            srv_addr,
            "quic.local",
            &right_pin,
            None,
            Duration::from_secs(2),
        )
        .await
        .unwrap();
        conn.close(0u32.into(), b"ok");
        ep.close(0u32.into(), b"ok");

        // 5. Expired cert -> fail even if in extra_roots
        let mut exp_params =
            rcgen::CertificateParams::new(vec!["expired.local".to_string()]).unwrap();
        exp_params.not_before = rcgen::date_time_ymd(2019, 1, 1);
        exp_params.not_after = rcgen::date_time_ymd(2020, 1, 1);
        let exp_key = rcgen::KeyPair::generate().unwrap();
        let exp_cert = exp_params.self_signed(&exp_key).unwrap();
        let exp_der = exp_cert.der().clone();
        let exp_key_der = PrivateKeyDer::try_from(exp_key.serialize_der()).unwrap();
        let mut exp_srv_tls = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![exp_der.clone()], exp_key_der)
        .unwrap();
        exp_srv_tls.alpn_protocols = vec![b"h3".to_vec()];
        let exp_qs = noq::crypto::rustls::QuicServerConfig::try_from(exp_srv_tls).unwrap();
        let exp_ep = Endpoint::server(
            noq::ServerConfig::with_crypto(Arc::new(exp_qs)),
            "127.0.0.1:0".parse().unwrap(),
        )
        .unwrap();
        let exp_addr = exp_ep.local_addr().unwrap();
        let exp_task = tokio::spawn(async move {
            if let Some(inc) = exp_ep.accept().await {
                let _ = inc.await;
            }
        });
        let exp_opts = QuicClientOptions {
            alpn_protocols: vec![b"h3".to_vec()],
            extra_roots: vec![exp_der],
            ..Default::default()
        };
        assert!(connect_strict_quic(
            exp_addr,
            "expired.local",
            &exp_opts,
            None,
            Duration::from_secs(2)
        )
        .await
        .is_err());
        exp_task.abort();
        srv_task.abort();
    }
}
