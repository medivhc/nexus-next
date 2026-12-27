//! TLS 1.3 证书生成与零信任内层认证适配（R401、R403）。
//!
//! 端到端身份与机密性由内层 `Noise_IKpsk2`（绑定根签发 `MembershipProof`）保证；
//! 外层 TLS 1.3（TCP+TLS / WSS / QUIC）仅提供流量伪装与传输混淆，支持自签名临时证书与固定 ALPN 复用。

use std::sync::{Arc, Once};

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, Error as TlsError, SignatureScheme};

pub const ALPN_QUIC: &[u8] = b"nexus-mesh-v2/quic";
pub const ALPN_TLS: &[u8] = b"nexus-mesh-v2/tls";
pub const ALPN_HTTP11: &[u8] = b"http/1.1";

static CRYPTO_INIT: Once = Once::new();

pub fn ensure_crypto_provider() {
    CRYPTO_INIT.call_once(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

/// 生成用于外层传输伪装的自签名 TLS 证书与私钥（DER）。
pub fn generate_ephemeral_cert(
    san_names: &[&str],
) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>), String> {
    let names: Vec<String> = san_names.iter().map(|s| (*s).to_string()).collect();
    let certified =
        rcgen::generate_simple_self_signed(names).map_err(|e| format!("rcgen error: {e}"))?;
    let cert_der = certified.cert.der().clone();
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        certified.signing_key.serialize_der(),
    ));
    Ok((vec![cert_der], key_der))
}

/// 构造服务端 TLS 配置（支持多 ALPN，供 443 端口同时复用 `nexus-mesh-v2/tls` 与 `http/1.1` WSS）。
pub fn make_server_config(
    certs: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
    alpn_protocols: Vec<Vec<u8>>,
) -> Result<Arc<rustls::ServerConfig>, String> {
    ensure_crypto_provider();
    let mut cfg = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| format!("rustls server config: {e}"))?;
    cfg.alpn_protocols = alpn_protocols;
    Ok(Arc::new(cfg))
}

/// 构造客户端 TLS 配置（外层不依赖公网 CA，身份由内层 `Noise_IKpsk2` + `MembershipProof` 强制校验）。
pub fn make_client_config(alpn_protocols: Vec<Vec<u8>>) -> Arc<rustls::ClientConfig> {
    ensure_crypto_provider();
    let mut cfg = rustls::ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(OuterTransportCertVerifier))
        .with_no_client_auth();
    cfg.alpn_protocols = alpn_protocols;
    Arc::new(cfg)
}

#[derive(Debug)]
// 信任模型边界：外层 TLS 接受任意服务端证书（内层 Noise 认证兜底，外层仅加密传输）。
// 后果：主动 MITM 可透明中继内层握手字节但无法解密或使握手成功（Noise 认证会失败），
// 即「可中继不可解密」。如需隐藏元数据/防中继，后续可将 TLS exporter 绑定进 Noise 握手。
struct OuterTransportCertVerifier;

impl ServerCertVerifier for OuterTransportCertVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        // 内层 Noise_IKpsk2 强制校验根签名 MembershipProof，外层 TLS 仅作防探测封装。
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &rustls::crypto::ring::default_provider().signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &rustls::crypto::ring::default_provider().signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}
