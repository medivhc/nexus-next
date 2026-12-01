//! Native HTTP transport and standalone server for the shared enrollment provider contract.
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::{Bytes, Incoming};
use hyper::{header, Method, Request, Response, StatusCode};
use hyper_util::rt::{TokioIo, TokioTimer};
use nexus_fabric::enrollment::{
    EnrollmentError, EnrollmentOperation, EnrollmentReply, EnrollmentStore, ENROLLMENT_PATH, MAX_HTTP_REPLY_BYTES,
    MAX_HTTP_REQUEST_BYTES,
};
use std::collections::HashMap;
use std::convert::Infallible;
use std::io::{self, Read};
use rustls_pki_types::pem::PemObject;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::net::TcpListener;
use tokio::sync::Semaphore;

const MAX_CONNECTIONS: usize = 12;
const MAX_RATE_ENTRIES: usize = 1_024;
const MAX_REQUESTS_PER_IP: u32 = 240;
const REQUEST_WINDOW: Duration = Duration::from_secs(60);
const HTTP_TIMEOUT: Duration = Duration::from_secs(8);

type Exchange = Result<EnrollmentReply, EnrollmentError>;

/// Validate and normalize the exact destination. Credentials are sent in the POST body only.
/// Cleartext is restricted to literal loopback IPs used by embedded/local deployments.
pub fn endpoint_url(base: &str) -> Result<reqwest::Url, EnrollmentError> {
    let mut url = reqwest::Url::parse(base).map_err(|_| EnrollmentError::Invalid)?;
    let host = url.host_str().ok_or(EnrollmentError::Invalid)?;
    let loopback = host.trim_matches(['[', ']']).parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback());
    if !(url.scheme() == "https" || (url.scheme() == "http" && loopback))
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(EnrollmentError::Invalid);
    }
    let mut path = url.path_segments_mut().map_err(|_| EnrollmentError::Invalid)?;
    path.pop_if_empty().extend(ENROLLMENT_PATH.trim_start_matches('/').split('/'));
    drop(path);
    Ok(url)
}

pub(crate) fn client(endpoint: &iroh::Endpoint) -> Result<reqwest::Client, EnrollmentError> {
    let tls = match std::env::var_os("NEXUS_ENROLLMENT_CA_FILE") {
        Some(path) => private_tls_roots(path)?,
        None => endpoint.tls_config().clone(),
    };
    reqwest::Client::builder()
        .tls_backend_preconfigured(tls)
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .connect_timeout(Duration::from_secs(3))
        .timeout(HTTP_TIMEOUT)
        .build()
        .map_err(|_| EnrollmentError::Unavailable)
}

fn private_tls_roots(path: std::ffi::OsString) -> Result<rustls::ClientConfig, EnrollmentError> {
    let mut input = Vec::new();
    std::fs::File::open(path).and_then(|file| file.take(1_048_577).read_to_end(&mut input))
        .map_err(|_| EnrollmentError::Invalid)?;
    if input.len() > 1_048_576 {
        return Err(EnrollmentError::Invalid);
    }
    let mut roots = rustls::RootCertStore::empty();
    for certificate in rustls_pki_types::CertificateDer::pem_slice_iter(&input) {
        roots.add(certificate.map_err(|_| EnrollmentError::Invalid)?).map_err(|_| EnrollmentError::Invalid)?;
    }
    if roots.is_empty() {
        return Err(EnrollmentError::Invalid);
    }
    Ok(rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions().map_err(|_| EnrollmentError::Invalid)?
        .with_root_certificates(roots).with_no_client_auth())
}

pub(crate) async fn exchange(http: &reqwest::Client, base: &str, operation: EnrollmentOperation) -> Exchange {
    let url = endpoint_url(base)?;
    let request = serde_json::to_vec(&operation).map_err(|_| EnrollmentError::Invalid)?;
    if request.len() > MAX_HTTP_REQUEST_BYTES {
        return Err(EnrollmentError::Invalid);
    }
    let mut response = http.post(url).header(header::CONTENT_TYPE, "application/json").body(request).send().await
        .map_err(|_| EnrollmentError::Unavailable)?;
    let status = response.status();
    if status == StatusCode::PAYLOAD_TOO_LARGE {
        return Err(EnrollmentError::Invalid);
    }
    if response.content_length().is_some_and(|len| len > MAX_HTTP_REPLY_BYTES as u64) {
        return Err(EnrollmentError::Unavailable);
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| EnrollmentError::Unavailable)? {
        if chunk.len() > MAX_HTTP_REPLY_BYTES.saturating_sub(body.len()) {
            return Err(EnrollmentError::Unavailable);
        }
        body.extend_from_slice(&chunk);
    }
    let result: Exchange = serde_json::from_slice(&body).map_err(|_| EnrollmentError::Unavailable)?;
    if status != status_for(result.as_ref().err().copied()) {
        return Err(EnrollmentError::Unavailable);
    }
    let reply = result?;
    let valid = matches!(
        (operation, &reply),
        (EnrollmentOperation::Create { .. }, EnrollmentReply::Created)
            | (EnrollmentOperation::Submit { .. }, EnrollmentReply::Submitted)
            | (EnrollmentOperation::Pending { .. }, EnrollmentReply::Pending { .. })
            | (EnrollmentOperation::Decide { .. }, EnrollmentReply::Decided)
            | (EnrollmentOperation::Outcome { .. }, EnrollmentReply::Outcome { .. })
    );
    valid.then_some(reply).ok_or(EnrollmentError::Unavailable)
}

fn status_for(error: Option<EnrollmentError>) -> StatusCode {
    use EnrollmentError::*;
    match error {
        None => StatusCode::OK,
        Some(Invalid) => StatusCode::BAD_REQUEST,
        Some(Unauthorized) => StatusCode::FORBIDDEN,
        Some(NotFound) => StatusCode::NOT_FOUND,
        Some(Full) => StatusCode::TOO_MANY_REQUESTS,
        Some(Expired) => StatusCode::GONE,
        Some(Conflict) => StatusCode::CONFLICT,
        Some(Unavailable) => StatusCode::SERVICE_UNAVAILABLE,
        Some(Unsupported) => StatusCode::NOT_IMPLEMENTED,
    }
}

#[derive(Default)]
struct Server {
    store: Mutex<EnrollmentStore>,
    rates: Mutex<HashMap<IpAddr, (Instant, u32)>>,
}

impl Server {
    fn allow(&self, peer: IpAddr, now: Instant) -> bool {
        let Ok(mut rates) = self.rates.lock() else { return false };
        if let Some((start, count)) = rates.get_mut(&peer) {
            if now.duration_since(*start) >= REQUEST_WINDOW {
                *start = now;
                *count = 1;
                return true;
            }
            if *count >= MAX_REQUESTS_PER_IP {
                return false;
            }
            *count += 1;
            return true;
        }
        if rates.len() >= MAX_RATE_ENTRIES {
            rates.retain(|_, (start, _)| now.duration_since(*start) < REQUEST_WINDOW);
            if rates.len() >= MAX_RATE_ENTRIES {
                return false;
            }
        }
        rates.insert(peer, (now, 1));
        true
    }

    async fn request(&self, peer: SocketAddr, req: Request<Incoming>) -> Result<Response<Full<Bytes>>, Infallible> {
        if req.method() == Method::GET && req.uri().path() == "/healthz" && req.uri().query().is_none() {
            return Ok(response(StatusCode::OK, Bytes::from_static(b"{}")));
        }
        if req.uri().path() != ENROLLMENT_PATH || req.uri().query().is_some() {
            return Ok(exchange_response(Err(EnrollmentError::NotFound)));
        }
        if req.method() != Method::POST {
            return Ok(response(StatusCode::METHOD_NOT_ALLOWED, Bytes::from_static(b"{}")));
        }
        if !self.allow(peer.ip(), Instant::now()) {
            return Ok(exchange_response(Err(EnrollmentError::Full)));
        }
        let json = req.headers().get(header::CONTENT_TYPE).and_then(|value| value.to_str().ok())
            .and_then(|value| value.split(';').next()).is_some_and(|value| value.trim().eq_ignore_ascii_case("application/json"));
        if !json {
            return Ok(exchange_response(Err(EnrollmentError::Invalid)));
        }
        let request = match Limited::new(req.into_body(), MAX_HTTP_REQUEST_BYTES).collect().await {
            Ok(body) => body.to_bytes(),
            Err(_) => return Ok(response(StatusCode::PAYLOAD_TOO_LARGE, Bytes::from_static(b"{\"Err\":\"invalid\"}"))),
        };
        let operation = match serde_json::from_slice::<EnrollmentOperation>(&request) {
            Ok(op) => op,
            Err(_) => return Ok(exchange_response(Err(EnrollmentError::Invalid))),
        };
        let millis = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |elapsed| elapsed.as_millis() as u64);
        let result = self.store.lock().map_or(Err(EnrollmentError::Unavailable), |mut store| store.exchange(millis, operation));
        Ok(exchange_response(result))
    }
}

fn response(status: StatusCode, body: Bytes) -> Response<Full<Bytes>> {
    let mut response = Response::new(Full::new(body));
    *response.status_mut() = status;
    response.headers_mut().insert(header::CONTENT_TYPE, header::HeaderValue::from_static("application/json"));
    response.headers_mut().insert(header::CACHE_CONTROL, header::HeaderValue::from_static("no-store"));
    response
}

fn exchange_response(result: Exchange) -> Response<Full<Bytes>> {
    let status = status_for(result.as_ref().err().copied());
    match serde_json::to_vec(&result) {
        Ok(body) => response(status, Bytes::from(body)),
        Err(_) => response(StatusCode::SERVICE_UNAVAILABLE, Bytes::from_static(b"{\"Err\":\"unavailable\"}")),
    }
}

/// Serve one bounded in-memory provider. Expose public deployments behind HTTPS.
pub async fn serve(listener: TcpListener) -> io::Result<()> {
    let server = Arc::new(Server::default());
    let permits = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    loop {
        let (stream, peer) = listener.accept().await?;
        let Ok(permit) = permits.clone().try_acquire_owned() else { continue };
        let server = server.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let service = hyper::service::service_fn(|req| server.request(peer, req));
            let conn = hyper::server::conn::http1::Builder::new()
                .keep_alive(false)
                .timer(TokioTimer::new())
                .header_read_timeout(Duration::from_secs(4))
                .max_buf_size(8_192)
                .serve_connection(TokioIo::new(stream), service);
            let _ = tokio::time::timeout(HTTP_TIMEOUT, conn).await;
        });
    }
}
