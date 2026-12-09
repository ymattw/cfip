//! Shared custom-IP TLS/HTTP1 connector and Cloudflare header helpers.

use std::hint::black_box;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use futures_util::future::select_ok;
use http_body_util::Empty;
use hyper::body::Incoming;
use hyper::client::conn::http1::{self, SendRequest};
use hyper::header::{CONNECTION, HOST, USER_AGENT};
use hyper::{HeaderMap, Method, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use tokio::net::{lookup_host, TcpStream};
use tokio::task::JoinHandle;
use tokio::time::{timeout_at, Instant as TokioInstant};
use tokio_rustls::TlsConnector;

pub const CLIENT_USER_AGENT: &str = "cfip/0.1";
pub const MAX_REDIRECTS: usize = 5;
const MAX_CONNECT_ADDRS: usize = 4;
const MAX_ERR_LEN: usize = 160;

#[cfg(not(target_arch = "x86"))]
fn default_crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    // Use ring to keep static musl cross-compilation CMake-free.
    #[allow(deprecated)]
    Arc::new(rustls::crypto::ring::default_provider())
}

#[cfg(target_arch = "x86")]
fn default_crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    // Pure-Rust provider avoids iSH i686 x86-emulation bugs in ring's
    // hand-written assembly; prefer ChaCha20-Poly1305 (pure integer ops).
    let mut provider = rustls_rustcrypto::provider();
    provider.cipher_suites.sort_by_key(|cs| {
        cs.suite() != rustls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256
    });
    Arc::new(provider)
}

/// Builds a single shared `rustls::ClientConfig` with bundled Mozilla root CAs.
pub fn build_tls_config() -> Result<Arc<ClientConfig>, String> {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

    let mut cfg =
        ClientConfig::builder_with_provider(default_crypto_provider())
            .with_safe_default_protocol_versions()
            .map_err(|e| format!("failed to configure TLS versions: {e}"))?
            .with_root_certificates(roots)
            .with_no_client_auth();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(cfg))
}

/// Measures single-operation TLS key exchange time (X25519 via `ring`) using
/// 1 warm-up call followed by 3 timed calls, returning the minimum sample to
/// filter out transient OS scheduling spikes.
pub fn measure_kx_time(tls_config: &ClientConfig) -> Option<Duration> {
    let kx = tls_config.crypto_provider().kx_groups.first().copied()?;
    let _ = black_box(kx.start().ok()?);

    let mut best = Duration::MAX;
    for _ in 0..3 {
        let started = Instant::now();
        let _ = black_box(kx.start().ok()?);
        best = best.min(started.elapsed());
    }
    Some(best)
}

fn summarize_tls_error(err: &std::io::Error) -> String {
    let raw = err.to_string();
    if let Some((head, _)) = raw.split_once("; certificate is only valid for") {
        return head.to_string();
    }
    if raw.len() > MAX_ERR_LEN {
        let mut end = MAX_ERR_LEN;
        while !raw.is_char_boundary(end) {
            end -= 1;
        }
        format!("{}...", &raw[..end])
    } else {
        raw
    }
}

/// An established HTTP/1.1-over-TLS connection pinned to a specific IP.
pub struct HttpsConn {
    sender: SendRequest<Empty<Bytes>>,
    conn_task: JoinHandle<()>,
}

impl HttpsConn {
    pub async fn connect_ip(
        ip: IpAddr,
        port: u16,
        sni_host: &str,
        tls_config: Arc<ClientConfig>,
    ) -> Result<Self, String> {
        let addr = SocketAddr::new(ip, port);
        let tcp = TcpStream::connect(addr)
            .await
            .map_err(|e| format!("tcp connect {addr}: {e}"))?;
        let _ = tcp.set_nodelay(true);

        let server_name = ServerName::try_from(sni_host.to_string())
            .map_err(|_| format!("invalid SNI host: {sni_host}"))?;
        let tls = TlsConnector::from(tls_config)
            .connect(server_name, tcp)
            .await
            .map_err(|e| {
                format!("tls handshake {addr}: {}", summarize_tls_error(&e))
            })?;

        let io = TokioIo::new(tls);
        let (sender, conn) = http1::handshake(io)
            .await
            .map_err(|e| format!("http1 handshake {addr}: {e}"))?;

        let conn_task = tokio::spawn(async move {
            let _ = conn.await;
        });

        Ok(Self { sender, conn_task })
    }

    pub async fn send(
        &mut self,
        req: Request<Empty<Bytes>>,
    ) -> Result<Response<Incoming>, String> {
        self.sender
            .ready()
            .await
            .map_err(|e| format!("http1 connection not ready: {e}"))?;
        self.sender
            .send_request(req)
            .await
            .map_err(|e| format!("http1 request failed: {e}"))
    }
}

impl Drop for HttpsConn {
    fn drop(&mut self) {
        self.conn_task.abort();
    }
}

/// Builds an HTTP/1.1 request and returns `(request, wire_bytes)`.
pub fn build_request(
    method: Method,
    host: &str,
    path: &str,
    close: bool,
) -> Result<(Request<Empty<Bytes>>, u64), String> {
    let conn_val = if close { "close" } else { "keep-alive" };
    let wire_bytes =
        estimate_request_bytes(method.as_str(), path, host, conn_val);
    let req = Request::builder()
        .method(method)
        .uri(path)
        .header(HOST, host)
        .header(USER_AGENT, CLIENT_USER_AGENT)
        .header(CONNECTION, conn_val)
        .body(Empty::<Bytes>::new())
        .map_err(|e| format!("failed to build request: {e}"))?;
    Ok((req, wire_bytes))
}

fn estimate_request_bytes(
    method: &str,
    path: &str,
    host: &str,
    conn_val: &str,
) -> u64 {
    // "<METHOD> <PATH> HTTP/1.1\r\n"
    let request_line = method.len() + 1 + path.len() + 11;
    // "host: <host>\r\n" + "user-agent: <ua>\r\n"
    // + "connection: <val>\r\n" + "\r\n"
    let headers = (6 + host.len() + 2)
        + (12 + CLIENT_USER_AGENT.len() + 2)
        + (12 + conn_val.len() + 2)
        + 2;
    (request_line + headers) as u64
}

/// Estimates HTTP/1.1 response status line and headers size on the wire.
pub fn response_header_bytes(resp: &Response<Incoming>) -> u64 {
    let reason = resp.status().canonical_reason().unwrap_or("");
    // "HTTP/1.1 200 OK\r\n"
    let mut total = 13 + reason.len() + 2;
    for (name, value) in resp.headers() {
        // "<name>: <value>\r\n"
        total += name.as_str().len() + 2 + value.as_bytes().len() + 2;
    }
    // Trailing "\r\n"
    total += 2;
    total as u64
}

pub fn is_valid_probe_status(status: StatusCode) -> bool {
    matches!(status.as_u16(), 200 | 301 | 302)
}

pub fn is_redirect_status(status: StatusCode) -> bool {
    matches!(status.as_u16(), 301 | 302 | 303 | 307 | 308)
}

/// Extracts the 3-letter uppercase IATA datacenter code after the last `-` in
/// Cloudflare's `cf-ray` header (e.g. `a66ecab6dfbdaf0a-VIE` -> `Some("VIE")`).
pub fn parse_cf_ray_colo(header_value: &str) -> Option<String> {
    let trimmed = header_value.trim();
    let (_, suffix) = trimmed.rsplit_once('-')?;
    if suffix.len() == 3 && suffix.bytes().all(|b| b.is_ascii_alphabetic()) {
        Some(suffix.to_ascii_uppercase())
    } else {
        None
    }
}

pub fn extract_cf_colo(headers: &HeaderMap) -> Option<String> {
    headers
        .get("cf-ray")
        .and_then(|v| v.to_str().ok())
        .and_then(parse_cf_ray_colo)
}

/// Resolves a redirect `Location` header into `(host, path_and_query)`.
pub fn resolve_redirect(
    current_host: &str,
    location: &str,
) -> Option<(String, String)> {
    let loc = location.trim();
    if loc.is_empty() {
        return None;
    }
    if let Some(rest) = loc.strip_prefix("https://") {
        parse_authority_and_path(rest)
    } else if let Some(rest) = loc.strip_prefix("http://") {
        parse_authority_and_path(rest)
    } else if let Some(rest) = loc.strip_prefix("//") {
        parse_authority_and_path(rest)
    } else if loc.starts_with('/') {
        Some((current_host.to_string(), loc.to_string()))
    } else {
        Some((current_host.to_string(), format!("/{loc}")))
    }
}

fn parse_authority_and_path(rest: &str) -> Option<(String, String)> {
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    let host = strip_port(authority);
    if host.is_empty() {
        return None;
    }
    Some((host.to_string(), path.to_string()))
}

fn strip_port(authority: &str) -> &str {
    if let Some(rest) = authority.strip_prefix('[') {
        rest.split(']').next().unwrap_or("")
    } else {
        authority.split(':').next().unwrap_or("")
    }
}

fn select_addrs(addrs: Vec<SocketAddr>, prefer_ipv6: bool) -> Vec<SocketAddr> {
    let matching: Vec<SocketAddr> = addrs
        .iter()
        .copied()
        .filter(|a| a.is_ipv6() == prefer_ipv6)
        .take(MAX_CONNECT_ADDRS)
        .collect();
    if !matching.is_empty() {
        matching
    } else {
        addrs.into_iter().take(MAX_CONNECT_ADDRS).collect()
    }
}

async fn connect_by_host(
    host: &str,
    prefer_ipv6: bool,
    tls_config: Arc<ClientConfig>,
    deadline: TokioInstant,
) -> Result<HttpsConn, String> {
    let resolved: Vec<SocketAddr> =
        timeout_at(deadline, lookup_host((host, 443)))
            .await
            .map_err(|_| format!("DNS lookup timed out for {host}"))?
            .map_err(|e| format!("DNS lookup failed for {host}: {e}"))?
            .collect();

    let addrs = select_addrs(resolved, prefer_ipv6);
    if addrs.is_empty() {
        return Err(format!("no addresses for {host}"));
    }

    let attempts: Vec<_> = addrs
        .into_iter()
        .map(|addr| {
            let tls = Arc::clone(&tls_config);
            Box::pin(async move {
                HttpsConn::connect_ip(addr.ip(), addr.port(), host, tls).await
            })
        })
        .collect();

    timeout_at(deadline, select_ok(attempts))
        .await
        .map_err(|_| format!("connect timed out for {host}"))?
        .map(|(conn, _)| conn)
}

/// Sends a lightweight `HEAD` request over HTTPS and returns response headers
/// within a single overall `req_timeout` budget.
pub async fn head_https_headers(
    host: &str,
    path: &str,
    prefer_ipv6: bool,
    tls_config: Arc<ClientConfig>,
    req_timeout: Duration,
) -> Result<HeaderMap, String> {
    let deadline = TokioInstant::now() + req_timeout;
    let mut conn =
        connect_by_host(host, prefer_ipv6, tls_config, deadline).await?;
    let (req, _) = build_request(Method::HEAD, host, path, true)?;
    let resp = timeout_at(deadline, conn.send(req))
        .await
        .map_err(|_| format!("HEAD timed out for https://{host}{path}"))??;
    Ok(resp.headers().clone())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_cf_ray_extracts_valid_iata_codes() {
        assert_eq!(
            parse_cf_ray_colo("a66ecab6dfbdaf0a-VIE"),
            Some("VIE".to_string())
        );
        assert_eq!(
            parse_cf_ray_colo(" 8c1234567890abcd-hkg "),
            Some("HKG".to_string())
        );
        assert_eq!(
            parse_cf_ray_colo("no-dash-here-NRT"),
            Some("NRT".to_string())
        );
        assert_eq!(parse_cf_ray_colo("a66ecab6dfbdaf0a"), None);
        assert_eq!(parse_cf_ray_colo("a66ecab6-123"), None);
        assert_eq!(parse_cf_ray_colo("a66ecab6-HKGG"), None);
        assert_eq!(parse_cf_ray_colo("a66ecab6-HK"), None);
    }

    #[test]
    fn resolve_redirect_handles_absolute_and_relative_locations() {
        assert_eq!(
            resolve_redirect("speed.cloudflare.com", "/__down?bytes=10"),
            Some((
                "speed.cloudflare.com".to_string(),
                "/__down?bytes=10".to_string()
            ))
        );
        assert_eq!(
            resolve_redirect(
                "speed.cloudflare.com",
                "https://cdn.example.com:443/file.bin?x=1"
            ),
            Some(("cdn.example.com".to_string(), "/file.bin?x=1".to_string()))
        );
        assert_eq!(
            resolve_redirect("speed.cloudflare.com", "https://example.com"),
            Some(("example.com".to_string(), "/".to_string()))
        );
        assert_eq!(resolve_redirect("speed.cloudflare.com", ""), None);
    }

    #[test]
    fn select_addrs_filters_by_family_with_fallback_and_cap() {
        let v4_1: SocketAddr = "104.18.36.1:443".parse().unwrap();
        let v4_2: SocketAddr = "104.18.37.1:443".parse().unwrap();
        let v6_1: SocketAddr = "[2606:4700::1]:443".parse().unwrap();
        let mixed = vec![v6_1, v4_1, v4_2];

        assert_eq!(select_addrs(mixed.clone(), false), vec![v4_1, v4_2]);
        assert_eq!(select_addrs(mixed, true), vec![v6_1]);
        assert_eq!(select_addrs(vec![v4_1], true), vec![v4_1]);
        assert_eq!(
            select_addrs(vec![v4_1; 10], false).len(),
            MAX_CONNECT_ADDRS
        );
    }
}
