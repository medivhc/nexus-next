//! 发现服务端点本地自检（R276）。
//!
//! Experimental probe implementation retained for isolated tests; not connected to CLI.
//! No user-facing status or check command may perform this direct egress until
//! daemon authorization and network policy enforcement have been validated.
//!
//! 行为边界：
//! - 只探测 `/v1/health`，不读取、不写入任何入网信令记录；
//! - 不携带 `X-Nexus-Auth`，不触发任何审批流；
//! - 超时取保守值（建连 5s、TLS 5s、读取响应 5s），避免状态命令长时间挂起。

use chrono::NaiveDate;
use hyper::body::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::client::conn::http1;
use hyper::{header, Request, Response};
use hyper_util::rt::TokioIo;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, ServerName};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use url::Url;

use nexus_core_proto::enrollment::split_discovery_pin;

/// 建连 / TLS / 响应读取超时。
const PROBE_TIMEOUT: Duration = Duration::from_secs(5);
/// 健康检查响应体上限（发现服务健康响应极小，16 KiB 足够）。
const MAX_HEALTH_BODY: usize = 16 * 1024;

/// 端点自检结果分类。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum CheckStatus {
    /// 未配置发现服务端点：跳过探测，保持原有文案。
    #[default]
    NotConfigured,
    /// 可达且健康检查 `ok: true`。
    Ok,
    /// TCP 连接失败 / 超时（网络不可达、拒绝连接、DNS 失败）。
    Unreachable,
    /// TLS 握手失败：证书链不受信任、过期、主机名不匹配等。
    TlsError,
    /// TLS 握手成功，但叶证书指纹与配置的固定 pin 不一致。
    PinMismatch,
    /// HTTP 响应状态码非 2xx。
    HttpError,
    /// 2xx 响应但健康检查体 `ok` 不为 true。
    Unhealthy,
    /// 地址本身无效（协议不支持、URL 解析失败等）。
    ConfigError,
}

impl CheckStatus {
    /// 机器可读的状态标识（`--json` 透出）。
    pub fn as_str(self) -> &'static str {
        match self {
            CheckStatus::NotConfigured => "not_configured",
            CheckStatus::Ok => "ok",
            CheckStatus::Unreachable => "unreachable",
            CheckStatus::TlsError => "tls_error",
            CheckStatus::PinMismatch => "pin_mismatch",
            CheckStatus::HttpError => "http_error",
            CheckStatus::Unhealthy => "unhealthy",
            CheckStatus::ConfigError => "config_error",
        }
    }

    /// 该状态对应的 CLI 退出码：未配置/正常为 0，其余按不可达处理。
    pub fn exit_code(self) -> Option<i32> {
        match self {
            CheckStatus::NotConfigured | CheckStatus::Ok => None,
            _ => Some(crate::EXIT_UNREACHABLE),
        }
    }
}

/// TLS 层信息（仅 HTTPS 端点有值）。
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct TlsInfo {
    /// 握手与链校验是否通过。
    pub valid: bool,
    /// 叶证书 SHA-256 指纹（小写十六进制）。
    pub peer_cert_sha256: Option<String>,
    /// 叶证书 notAfter 时间（毫秒纪元），解析失败为 None。
    pub not_after_ms: Option<i64>,
    /// 配置的固定 pin（小写十六进制）。
    pub configured_pin: Option<String>,
    /// 校验/TLS 错误描述。
    pub error: Option<String>,
}

/// 健康检查体解析结果。
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct HealthInfo {
    pub ok: Option<bool>,
    pub mode: Option<String>,
    pub version: Option<u64>,
}

/// 一次端点自检的完整结果。
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct EndpointCheck {
    pub status: CheckStatus,
    /// TCP 层是否曾建立连接。
    pub reachable: bool,
    /// 探测总耗时（毫秒）。
    pub latency_ms: Option<u64>,
    pub http_status: Option<u16>,
    pub tls: Option<TlsInfo>,
    pub health: Option<HealthInfo>,
    pub error: Option<String>,
    pub suggestions: Vec<String>,
}

impl EndpointCheck {
    fn not_configured() -> Self {
        Self {
            status: CheckStatus::NotConfigured,
            reachable: false,
            latency_ms: None,
            http_status: None,
            tls: None,
            health: None,
            error: None,
            suggestions: Vec::new(),
        }
    }

    fn fail(status: CheckStatus, reachable: bool, error: String, suggestions: Vec<String>) -> Self {
        Self {
            status,
            reachable,
            latency_ms: None,
            http_status: None,
            tls: None,
            health: None,
            error: Some(error),
            suggestions,
        }
    }
}

/// 对已配置的发现服务端点做一次只读健康探测。
///
/// `discovery_url` 为报告中的端点；`configured_pin` 为报告中保存的固定证书指纹。
/// 函数自身不会 panic：任何底层错误都被归到某个分类里。
pub async fn probe(discovery_url: Option<&str>, configured_pin: Option<&str>) -> EndpointCheck {
    let Some(raw) = discovery_url.map(str::trim).filter(|s| !s.is_empty()) else {
        return EndpointCheck::not_configured();
    };

    // URL 片段里的 pin 只作为兜底；报告中保存的 pin 优先。
    let (base, fragment_pin) = split_discovery_pin(raw);
    let configured_pin = configured_pin
        .or(fragment_pin)
        .map(|p| p.trim().to_ascii_lowercase());

    let url = match Url::parse(base) {
        Ok(u) => u,
        Err(e) => {
            return EndpointCheck::fail(
                CheckStatus::ConfigError,
                false,
                format!("发现服务地址无法解析：{e}"),
                vec!["检查地址写法应为 http://<主机>:<端口> 或 https://<域名>".into()],
            )
        }
    };
    let scheme = url.scheme();
    if !matches!(scheme, "http" | "https") {
        return EndpointCheck::fail(
            CheckStatus::ConfigError,
            false,
            format!("不支持的协议：{scheme}（仅 http/https）"),
            vec!["发现服务地址必须以 http:// 或 https:// 开头".into()],
        );
    }
    let Some(host) = url.host_str().map(str::to_owned) else {
        return EndpointCheck::fail(
            CheckStatus::ConfigError,
            false,
            "发现服务地址缺少主机名".into(),
            Vec::new(),
        );
    };
    let Some(port) = url.port_or_known_default() else {
        return EndpointCheck::fail(
            CheckStatus::ConfigError,
            false,
            "发现服务地址缺少端口".into(),
            Vec::new(),
        );
    };
    let target = health_target(&url);
    let authority = authority_for_url(&url);

    let start = Instant::now();
    let stream = match tokio::time::timeout(PROBE_TIMEOUT, TcpStream::connect((host.as_str(), port))).await {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            return unreachable_check(&format!("TCP 连接失败：{e}"), &host, port);
        }
        Err(_) => {
            return unreachable_check("TCP 连接超时（5 秒内未建立连接）", &host, port);
        }
    };
    let latency = start.elapsed();

    if scheme == "https" {
        probe_https(stream, &host, configured_pin, target, authority, latency).await
    } else {
        probe_http(stream, target, authority, latency).await
    }
}

fn health_target(url: &Url) -> String {
    let mut target = url.path().trim_end_matches('/').to_owned();
    target.push_str("/v1/health");
    if let Some(q) = url.query() {
        target.push('?');
        target.push_str(q);
    }
    target
}

fn unreachable_check(reason: &str, host: &str, port: u16) -> EndpointCheck {
    EndpointCheck::fail(
        CheckStatus::Unreachable,
        false,
        reason.to_owned(),
        vec![
            format!("核对主机/端口：{host}:{port}；检查防火墙或云安全组是否放行对应端口"),
            "本机可用 `curl -v <发现地址>/v1/health` 复核网络连通性".into(),
        ],
    )
}

async fn probe_https(
    stream: TcpStream,
    host: &str,
    configured_pin: Option<String>,
    target: String,
    authority: String,
    tcp_latency: Duration,
) -> EndpointCheck {
    let tls_config = match discovery_tls_config() {
        Ok(c) => c,
        Err(e) => {
            return EndpointCheck::fail(
                CheckStatus::ConfigError,
                true,
                format!("初始化 TLS 配置失败：{e}"),
                Vec::new(),
            )
        }
    };
    let server_name = match ServerName::try_from(host.to_owned()) {
        Ok(name) => name,
        Err(e) => {
            return EndpointCheck::fail(
                CheckStatus::ConfigError,
                true,
                format!("TLS 主机名无效：{e}"),
                Vec::new(),
            )
        }
    };
    let connector = TlsConnector::from(Arc::new(tls_config));
    let tls_start = Instant::now();
    let tls_stream = match tokio::time::timeout(PROBE_TIMEOUT, connector.connect(server_name, stream)).await {
        Ok(Ok(t)) => t,
        Ok(Err(e)) => {
            let error = format!("TLS 握手失败：{e}");
            return EndpointCheck {
                status: CheckStatus::TlsError,
                reachable: true,
                latency_ms: Some(tls_start.elapsed().as_millis() as u64),
                http_status: None,
                tls: Some(TlsInfo {
                    valid: false,
                    peer_cert_sha256: None,
                    not_after_ms: None,
                    configured_pin,
                    error: Some(e.to_string()),
                }),
                health: None,
                error: Some(error),
                suggestions: vec![
                    "检查证书链是否受信任、是否过期、主机名是否与域名一致（Caddy 自动签发/续期是否正常）".into(),
                    "使用私有 CA 时，在各端设置 SSL_CERT_FILE 指向信任的 PEM 证书包".into(),
                ],
            };
        }
        Err(_) => {
            return EndpointCheck::fail(
                CheckStatus::TlsError,
                true,
                "TLS 握手超时（5 秒内未完成握手）".into(),
                vec!["检查中间盒/代理是否拦截 TLS，或服务端是否在前面终止了 TLS".into()],
            );
        }
    };

    let (_, tls_conn) = tls_stream.get_ref();
    let certs = tls_conn.peer_certificates();
    let leaf = certs.as_ref().and_then(|chain| chain.first());
    let fingerprint = leaf.map(|cert| format!("{:x}", Sha256::digest(cert.as_ref())));
    let not_after_ms = leaf.and_then(|cert| parse_cert_not_after_ms(cert.as_ref()));

    // 固定指纹校验：握手成功但叶证书指纹不匹配，单独归类，不误报为正常。
    if let Some(pin) = &configured_pin {
        let matched = fingerprint
            .as_ref()
            .is_some_and(|fp| fp.eq_ignore_ascii_case(pin));
        if !matched {
            return EndpointCheck {
                status: CheckStatus::PinMismatch,
                reachable: true,
                latency_ms: Some(tls_start.elapsed().as_millis() as u64),
                http_status: None,
                tls: Some(TlsInfo {
                    valid: true,
                    peer_cert_sha256: fingerprint,
                    not_after_ms,
                    configured_pin: Some(pin.clone()),
                    error: Some("叶证书指纹与固定 pin 不一致".into()),
                }),
                health: None,
                error: Some("发现服务 TLS 证书指纹不匹配".into()),
                suggestions: vec![
                    "续签或更换证书后，用新指纹更新管理员配置：`nexus discovery migrate <新地址> --pin-sha256 <新指纹>`".into(),
                    "确认中间人/反代没有替换服务端证书".into(),
                ],
            };
        }
    }

    let tls = Some(TlsInfo {
        valid: true,
        peer_cert_sha256: fingerprint,
        not_after_ms,
        configured_pin,
        error: None,
    });

    let mut check = http_exchange(tls_stream, target, authority, tcp_latency).await;
    check.tls = tls;
    check
}

async fn probe_http(stream: TcpStream, target: String, authority: String, tcp_latency: Duration) -> EndpointCheck {
    http_exchange(stream, target, authority, tcp_latency).await
}

async fn http_exchange<S>(stream: S, target: String, authority: String, tcp_latency: Duration) -> EndpointCheck
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let request = Request::get(target)
        .header(header::HOST, authority)
        .header(header::CONNECTION, "close")
        .body(Full::new(Bytes::new()))
        .unwrap();

    let (mut sender, conn) = match http1::handshake(TokioIo::new(stream)).await {
        Ok(pair) => pair,
        Err(e) => {
            return EndpointCheck::fail(
                CheckStatus::HttpError,
                true,
                format!("HTTP 握手失败：{e}"),
                vec!["检查后端 discovery 进程是否在运行、反代是否转发到正确端口".into()],
            );
        }
    };
    tokio::spawn(conn);

    let resp: Response<hyper::body::Incoming> = match tokio::time::timeout(PROBE_TIMEOUT, sender.send_request(request)).await {
        Ok(Ok(r)) => r,
        Ok(Err(e)) => {
            return EndpointCheck::fail(
                CheckStatus::HttpError,
                true,
                format!("HTTP 请求发送失败：{e}"),
                Vec::new(),
            );
        }
        Err(_) => {
            return EndpointCheck::fail(
                CheckStatus::HttpError,
                true,
                "HTTP 响应读取超时（5 秒内未收到响应）".into(),
                Vec::new(),
            );
        }
    };

    let status = resp.status().as_u16();
    let collected = match tokio::time::timeout(
        PROBE_TIMEOUT,
        Limited::new(resp.into_body(), MAX_HEALTH_BODY + 16).collect(),
    )
    .await
    {
        Ok(Ok(body)) => Ok(body.to_bytes().to_vec()),
        Ok(Err(e)) => Err(e.to_string()),
        Err(_) => Err("读取健康检查响应体超时（5 秒内未读完）".into()),
    };
    let body = match collected {
        Ok(b) => b,
        Err(e) => {
            return EndpointCheck {
                status: CheckStatus::HttpError,
                reachable: true,
                latency_ms: Some(tcp_latency.as_millis() as u64),
                http_status: Some(status),
                tls: None,
                health: None,
                error: Some(format!("读取健康检查响应体失败：{e}")),
                suggestions: Vec::new(),
            };
        }
    };

    let health = parse_health(&body);
    let latency_ms = tcp_latency.as_millis() as u64;

    if !(200..300).contains(&status) {
        let snippet = String::from_utf8_lossy(&body).chars().take(120).collect::<String>();
        return EndpointCheck {
            status: CheckStatus::HttpError,
            reachable: true,
            latency_ms: Some(latency_ms),
            http_status: Some(status),
            tls: None,
            health,
            error: Some(format!("服务端返回 HTTP {status}：{snippet}")),
            suggestions: vec!["检查后端 discovery 进程是否正常、反代是否转发到 127.0.0.1 的后端端口".into()],
        };
    }

    match &health {
        Some(HealthInfo { ok: Some(true), .. }) => EndpointCheck {
            status: CheckStatus::Ok,
            reachable: true,
            latency_ms: Some(latency_ms),
            http_status: Some(status),
            tls: None,
            health,
            error: None,
            suggestions: Vec::new(),
        },
        _ => EndpointCheck {
            status: CheckStatus::Unhealthy,
            reachable: true,
            latency_ms: Some(latency_ms),
            http_status: Some(status),
            tls: None,
            health,
            error: Some("健康检查响应未返回 ok: true".into()),
            suggestions: vec!["查看 discovery 服务日志；确认运行的是兼容版本（/v1/health 返回 {\"ok\":true,...}）".into()],
        },
    }
}

fn authority_for_url(url: &Url) -> String {
    let host = url.host_str().unwrap_or("localhost");
    let host = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_owned()
    };
    match url.port() {
        Some(port) => format!("{host}:{port}"),
        None => host,
    }
}

/// 探测用 TLS 配置：WebPKI 公共根 + `SSL_CERT_FILE` 指定的私有 CA 根。
fn discovery_tls_config() -> Result<rustls::ClientConfig, String> {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    if let Some(path) = std::env::var_os("SSL_CERT_FILE").filter(|p| !p.is_empty()) {
        if let Ok(pem) = std::fs::read(&path) {
            for cert in CertificateDer::pem_slice_iter(&pem).filter_map(Result::ok) {
                let _ = roots.add(cert);
            }
        }
    }
    let mut cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|e| format!("初始化 TLS 配置失败：{e}"))?
    .with_root_certificates(roots)
    .with_no_client_auth();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(cfg)
}

fn parse_health(body: &[u8]) -> Option<HealthInfo> {
    let v: Value = serde_json::from_slice(body).ok()?;
    Some(HealthInfo {
        ok: v.get("ok").and_then(|o| o.as_bool()),
        mode: v.get("mode").and_then(|m| m.as_str()).map(str::to_owned),
        version: v.get("version").and_then(|x| x.as_u64()),
    })
}

/// 从叶证书 DER 中提取 notAfter（毫秒纪元）。
///
/// 证书结构固定：Certificate ::= SEQUENCE { tbsCertificate TBSCertificate, ... }，
/// 有效性是 TBSCertificate 的第 4 个字段。这里用一个最小 DER TLV 遍历收集前两个
/// UTCTime/GeneralizedTime（notBefore、notAfter），不引入额外 X.509 依赖。
fn parse_cert_not_after_ms(der: &[u8]) -> Option<i64> {
    let mut times: Vec<(u8, String)> = Vec::new();
    walk_der(der, &mut times);
    let (tag, value) = times.into_iter().nth(1)?;
    parse_asn1_time_ms(tag, value.trim())
}

fn walk_der(bytes: &[u8], out: &mut Vec<(u8, String)>) {
    let mut i = 0usize;
    while i + 2 <= bytes.len() {
        let tag = bytes[i];
        let (len, hdr) = match der_length(&bytes[i + 1..]) {
            Some(v) => v,
            None => break,
        };
        let start = i + 1 + hdr;
        if start + len > bytes.len() {
            break;
        }
        let content = &bytes[start..start + len];
        if tag == 0x17 || tag == 0x18 {
            out.push((tag, String::from_utf8_lossy(content).into_owned()));
        } else if tag == 0x30 || tag == 0x31 {
            walk_der(content, out);
        }
        i = start + len;
    }
}

/// 返回 (长度, 头部字节数)。
fn der_length(rest: &[u8]) -> Option<(usize, usize)> {
    let first = *rest.first()? as usize;
    if first < 0x80 {
        Some((first, 1))
    } else {
        let n = first & 0x7f;
        if n == 0 || n > 4 || rest.len() < 1 + n {
            return None;
        }
        let mut len = 0usize;
        for b in &rest[1..1 + n] {
            len = (len << 8) | *b as usize;
        }
        Some((len, 1 + n))
    }
}

fn parse_asn1_time_ms(tag: u8, value: &str) -> Option<i64> {
    if tag == 0x17 {
        // UTCTime: YYMMDDHHMMSSZ（允许省略秒）
        let digits: String = value.chars().filter(|c| c.is_ascii_digit()).collect();
        if digits.len() < 10 {
            return None;
        }
        let yy: u32 = digits[0..2].parse().ok()?;
        let year = if yy < 50 { 2000 + yy } else { 1900 + yy };
        let month = digits[2..4].parse().ok()?;
        let day = digits[4..6].parse().ok()?;
        let hour = digits[6..8].parse().ok()?;
        let minute = digits[8..10].parse().ok()?;
        let second = digits.get(10..12).and_then(|s| s.parse::<u32>().ok()).unwrap_or(0);
        let date = NaiveDate::from_ymd_opt(year as i32, month, day)?;
        let dt = date.and_hms_opt(hour, minute, second)?;
        Some(dt.and_utc().timestamp_millis())
    } else {
        // GeneralizedTime: YYYYMMDDHHMMSSZ
        let digits: String = value.chars().filter(|c| c.is_ascii_digit()).collect();
        if digits.len() < 12 {
            return None;
        }
        let year: i32 = digits[0..4].parse().ok()?;
        let month = digits[4..6].parse().ok()?;
        let day = digits[6..8].parse().ok()?;
        let hour = digits[8..10].parse().ok()?;
        let minute = digits[10..12].parse().ok()?;
        let second = digits.get(12..14).and_then(|s| s.parse::<u32>().ok()).unwrap_or(0);
        let date = NaiveDate::from_ymd_opt(year, month, day)?;
        let dt = date.and_hms_opt(hour, minute, second)?;
        Some(dt.and_utc().timestamp_millis())
    }
}

// ---------- 输出渲染 ----------

/// 合并进 `--json` 输出的端点自检对象。
pub fn check_json(check: &EndpointCheck) -> Value {
    let tls = check.tls.as_ref().map(|t| {
        json!({
            "valid": t.valid,
            "peer_cert_sha256": t.peer_cert_sha256,
            "not_after_ms": t.not_after_ms,
            "configured_pin": t.configured_pin,
            "error": t.error,
        })
    });
    let health = check.health.as_ref().map(|h| {
        json!({
            "ok": h.ok,
            "mode": h.mode,
            "version": h.version,
        })
    });
    json!({
        "status": check.status.as_str(),
        "reachable": check.reachable,
        "latency_ms": check.latency_ms,
        "http_status": check.http_status,
        "tls": tls,
        "health": health,
        "error": check.error,
        "suggestions": check.suggestions,
    })
}

/// 文本模式的自检行（追加在原有配置文案之后）。
pub fn check_text_lines(check: &EndpointCheck) -> Vec<String> {
    match check.status {
        CheckStatus::NotConfigured => Vec::new(),
        CheckStatus::Ok => {
            let latency = check.latency_ms.unwrap_or(0);
            let mode = check.health.as_ref().and_then(|h| h.mode.clone()).unwrap_or_else(|| "-".into());
            let version = check.health.as_ref().and_then(|h| h.version).map(|v| v.to_string()).unwrap_or_else(|| "-".into());
            let mut lines = vec![format!(
                "端点自检：可达，健康检查 ok（耗时 {latency}ms，模式 {mode}，协议版本 {version}）"
            )];
            if let Some(tls) = &check.tls {
                if let Some(fp) = &tls.peer_cert_sha256 {
                    lines.push(format!("  叶证书指纹：{fp}"));
                }
                if let Some(not_after) = tls.not_after_ms {
                    lines.push(format!("  证书到期：{}", crate::local_time(not_after as u64)));
                }
            }
            lines
        }
        _ => {
            let mut lines = vec![format!(
                "端点自检：{}（{}）",
                status_label(check.status),
                check.error.as_deref().unwrap_or("无细节")
            )];
            if let Some(tls) = &check.tls {
                if let Some(fp) = &tls.peer_cert_sha256 {
                    lines.push(format!("  叶证书指纹：{fp}"));
                }
                if let Some(pin) = &tls.configured_pin {
                    lines.push(format!("  配置固定 pin：{pin}"));
                }
                if let Some(not_after) = tls.not_after_ms {
                    lines.push(format!("  证书到期：{}", crate::local_time(not_after as u64)));
                }
            }
            for s in &check.suggestions {
                lines.push(format!("  建议：{s}"));
            }
            lines
        }
    }
}

fn status_label(status: CheckStatus) -> &'static str {
    match status {
        CheckStatus::NotConfigured => "未配置",
        CheckStatus::Ok => "正常",
        CheckStatus::Unreachable => "不可达",
        CheckStatus::TlsError => "TLS 证书错误",
        CheckStatus::PinMismatch => "指纹不匹配",
        CheckStatus::HttpError => "HTTP 错误",
        CheckStatus::Unhealthy => "健康检查异常",
        CheckStatus::ConfigError => "地址配置错误",
    }
}

#[cfg(test)]
mod tests {
    // covers: R276
    use super::*;

    #[test]
    fn utc_time_parse_roundtrip() {
        // 2035-01-02 03:04:05 UTC
        let ms = parse_asn1_time_ms(0x17, "350102030405Z").unwrap();
        let expected = NaiveDate::from_ymd_opt(2035, 1, 2)
            .unwrap()
            .and_hms_opt(3, 4, 5)
            .unwrap()
            .and_utc()
            .timestamp_millis();
        assert_eq!(ms, expected);
    }

    #[test]
    fn generalized_time_parse_roundtrip() {
        let ms = parse_asn1_time_ms(0x18, "20350102030405Z").unwrap();
        let expected = NaiveDate::from_ymd_opt(2035, 1, 2)
            .unwrap()
            .and_hms_opt(3, 4, 5)
            .unwrap()
            .and_utc()
            .timestamp_millis();
        assert_eq!(ms, expected);
    }

    #[test]
    fn broken_time_returns_none() {
        assert!(parse_asn1_time_ms(0x17, "not-a-time").is_none());
        assert!(parse_cert_not_after_ms(b"not-a-der").is_none());
    }

    #[test]
    fn certificate_der_not_after_is_second_validity_time() {
        // SEQUENCE { SEQUENCE { UTCTime notBefore, UTCTime notAfter } }
        let mut der = vec![0x30, 0x20, 0x30, 0x1e];
        for value in [b"261224113838Z".as_slice(), b"261224233838Z".as_slice()] {
            der.push(0x17);
            der.push(0x0d);
            der.extend_from_slice(value);
        }
        let expected = parse_asn1_time_ms(0x17, "261224233838Z").unwrap();
        assert_eq!(parse_cert_not_after_ms(&der), Some(expected));
    }

    #[test]
    fn http_health_body_parsed() {
        let h = parse_health(br#"{"ok":true,"mode":"self-hosted","version":1}"#).unwrap();
        assert_eq!(h.ok, Some(true));
        assert_eq!(h.mode.as_deref(), Some("self-hosted"));
        assert_eq!(h.version, Some(1));
    }

    #[test]
    fn invalid_scheme_is_config_error() {
        let check = probe_blocking(Some("ftp://example.com:8080"), None);
        assert_eq!(check.status, CheckStatus::ConfigError);
        assert!(check.status.exit_code().is_some());
    }

    #[test]
    fn missing_url_is_not_configured() {
        let check = probe_blocking(None, None);
        assert_eq!(check.status, CheckStatus::NotConfigured);
        assert!(check.status.exit_code().is_none());
    }

    #[tokio::test]
    async fn unreachable_closed_port_classified_as_unreachable() {
        let check = probe(Some("http://127.0.0.1:1"), None).await;
        assert_eq!(check.status, CheckStatus::Unreachable);
        assert!(!check.reachable);
        assert!(check.error.as_deref().unwrap().contains("TCP"));
        assert!(!check.suggestions.is_empty());
    }

    #[test]
    fn authority_for_url_preserves_host_and_nondefault_port() {
        let https = Url::parse("https://discovery.example.com/v1").unwrap();
        assert_eq!(authority_for_url(&https), "discovery.example.com");
        let http_port = Url::parse("http://127.0.0.1:18080").unwrap();
        assert_eq!(authority_for_url(&http_port), "127.0.0.1:18080");
        let ipv6 = Url::parse("https://[::1]:8443").unwrap();
        assert_eq!(authority_for_url(&ipv6), "[::1]:8443");
    }

    #[tokio::test]
    async fn stalled_health_body_times_out_as_http_error() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let _server = tokio::spawn(async move {
            if let Ok((mut stream, _)) = listener.accept().await {
                use tokio::io::AsyncWriteExt;
                let _ = stream
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 32\r\n\r\n{")
                    .await;
                tokio::time::sleep(Duration::from_secs(8)).await;
            }
        });
        let check = tokio::time::timeout(
            Duration::from_secs(7),
            probe(Some(&format!("http://127.0.0.1:{port}")), None),
        )
        .await
        .expect("探测应在 5 秒读取超时后返回");
        assert_eq!(check.status, CheckStatus::HttpError);
        assert!(check.reachable);
        assert!(check.error.as_deref().unwrap().contains("超时"));
    }

    #[tokio::test]
    async fn https_against_non_tls_listener_classified_as_tls_error() {
        // 起一个只接受连接、不说话的本地监听；TLS 握手拿不到合法证书，应归为 TLS 错误
        // （而不是不可达：TCP 层已经建立）。
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let _acceptor = tokio::spawn(async move {
            let _ = listener.accept().await;
        });
        let check = probe(Some(&format!("https://127.0.0.1:{port}")), None).await;
        assert_eq!(check.status, CheckStatus::TlsError);
        assert!(check.reachable);
        assert!(check.tls.as_ref().unwrap().error.is_some());
    }

    // 单元测试里不启 tokio 运行时的辅助入口。
    fn probe_blocking(url: Option<&str>, pin: Option<&str>) -> EndpointCheck {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(probe(url, pin))
    }
}
