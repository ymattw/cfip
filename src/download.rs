//! Opt-in sequential streaming HTTPS download benchmark with traffic caps.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use http_body_util::BodyExt;
use hyper::header::LOCATION;
use hyper::{Method, StatusCode};
use rustls::ClientConfig;
use tokio::sync::watch;
use tokio::time::{timeout, timeout_at, Instant as TokioInstant};

use crate::http::{
    build_request, is_redirect_status, resolve_redirect, response_header_bytes,
    HttpsConn, MAX_REDIRECTS,
};
use crate::{
    Config, DownloadStats, ProbeResult, ScanRow, BYTES_PER_MIB, CF_SPEED_HOST,
};

/// Cloudflare `speed.cloudflare.com/__down` rejects single requests with
/// `bytes >= 100_000_000` (403 Forbidden). Keep each request at most 90 MiB
/// and chain chunks over keep-alive when `--download-size` exceeds this cap.
pub const MAX_DOWNLOAD_CHUNK_BYTES: u64 = 90 * BYTES_PER_MIB;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DownloadProgress {
    pub current: usize,
    pub total: usize,
    pub ip: IpAddr,
}

#[derive(Debug, Default)]
pub struct DownloadRunResult {
    pub rows: Vec<ScanRow>,
    pub attempted: usize,
    pub failed: usize,
    pub first_error: Option<String>,
}

/// Computes steady-state average speed in bytes/sec.
pub fn compute_speed_bps(body_bytes: u64, elapsed: Duration) -> f64 {
    let secs = elapsed.as_secs_f64();
    if body_bytes == 0 || secs <= 0.0 {
        0.0
    } else {
        body_bytes as f64 / secs
    }
}

/// Computes the next chunk size (<= `MAX_DOWNLOAD_CHUNK_BYTES`) for a remaining
/// download budget.
pub fn next_chunk_bytes(remaining: u64) -> u64 {
    remaining.min(MAX_DOWNLOAD_CHUNK_BYTES)
}

/// Streams up to `config.download_size_bytes` for up to
/// `config.download_duration` from `speed.cloudflare.com/__down` pinned to
/// `ip`, chaining <= 90 MiB requests over keep-alive for large payloads.
pub async fn download_ip(
    ip: IpAddr,
    config: &Config,
    tls_config: Arc<ClientConfig>,
    mut cancel: watch::Receiver<bool>,
) -> Result<DownloadStats, String> {
    let connect_timeout = config
        .warmup_timeout()
        .max(Duration::from_secs(3))
        .min(config.download_duration.max(Duration::from_secs(3)));

    let mut sent_bytes = 0u64;
    let mut recv_header_bytes = 0u64;
    let mut body_bytes = 0u64;
    let mut started: Option<Instant> = None;
    let mut deadline: Option<TokioInstant> = None;

    let mut conn: Option<HttpsConn> = None;
    let mut cur_host = CF_SPEED_HOST.to_string();

    while body_bytes < config.download_size_bytes {
        if *cancel.borrow() {
            break;
        }
        if let Some(dl) = deadline {
            if TokioInstant::now() >= dl {
                break;
            }
        }

        let remaining = config.download_size_bytes - body_bytes;
        let chunk_bytes = next_chunk_bytes(remaining);
        let is_last_chunk = remaining <= MAX_DOWNLOAD_CHUNK_BYTES;
        let mut cur_path = format!("/__down?bytes={chunk_bytes}");

        let resp = match send_download_request(
            ip,
            config.port,
            &mut conn,
            &mut cur_host,
            &mut cur_path,
            is_last_chunk,
            Arc::clone(&tls_config),
            connect_timeout,
            deadline,
            &mut sent_bytes,
            &mut recv_header_bytes,
            &cancel,
        )
        .await
        {
            Ok(resp) => resp,
            Err(err) => {
                if body_bytes > 0 {
                    break;
                }
                return Err(err);
            }
        };

        // Start transfer clock as soon as the first 200 OK headers arrive.
        if started.is_none() {
            started = Some(Instant::now());
            deadline = Some(TokioInstant::now() + config.download_duration);
        }
        let dl_deadline = deadline.unwrap();

        let mut body = resp.into_body();
        let mut hit_eof = false;
        let mut read_err = None;

        loop {
            if body_bytes >= config.download_size_bytes || *cancel.borrow() {
                break;
            }
            tokio::select! {
                biased;
                changed = cancel.changed() => {
                    if changed.is_ok() && *cancel.borrow() {
                        break;
                    }
                }
                frame_res = timeout_at(dl_deadline, body.frame()) => {
                    match frame_res {
                        Ok(Some(Ok(frame))) => {
                            if let Some(chunk) = frame.data_ref() {
                                body_bytes = body_bytes
                                    .saturating_add(chunk.len() as u64);
                            }
                        }
                        Ok(Some(Err(e))) => {
                            read_err = Some(format!("download read error: {e}"));
                            break;
                        }
                        Ok(None) => {
                            hit_eof = true;
                            break;
                        }
                        Err(_) => break,
                    }
                }
            }
        }

        if let Some(err) = read_err {
            if body_bytes == 0 {
                return Err(err);
            }
            break;
        }
        if !hit_eof {
            // Stopped early due to deadline, cancel, or cap.
            break;
        }
        if is_last_chunk {
            conn = None;
        }
    }

    let elapsed = started.map(|s| s.elapsed()).unwrap_or(Duration::ZERO);
    let speed_bps = compute_speed_bps(body_bytes, elapsed);
    Ok(DownloadStats {
        speed_bps,
        sent_bytes,
        recv_bytes: recv_header_bytes.saturating_add(body_bytes),
        elapsed,
    })
}

#[allow(clippy::too_many_arguments)]
async fn send_download_request(
    ip: IpAddr,
    port: u16,
    conn: &mut Option<HttpsConn>,
    cur_host: &mut String,
    cur_path: &mut String,
    close: bool,
    tls_config: Arc<ClientConfig>,
    connect_timeout: Duration,
    deadline: Option<TokioInstant>,
    sent_bytes: &mut u64,
    recv_header_bytes: &mut u64,
    cancel: &watch::Receiver<bool>,
) -> Result<hyper::Response<hyper::body::Incoming>, String> {
    let mut retried_reconnect = false;

    for _ in 0..=MAX_REDIRECTS {
        if *cancel.borrow() {
            return Err("cancelled".to_string());
        }

        let step_timeout = match deadline {
            Some(dl) => {
                let left = dl.saturating_duration_since(TokioInstant::now());
                if left.is_zero() {
                    return Err("download duration reached".to_string());
                }
                connect_timeout.min(left)
            }
            None => connect_timeout,
        };

        let was_reused = conn.is_some();
        if conn.is_none() {
            let fresh = timeout(
                step_timeout,
                HttpsConn::connect_ip(
                    ip,
                    port,
                    cur_host,
                    Arc::clone(&tls_config),
                ),
            )
            .await
            .map_err(|_| {
                format!(
                    "download connect timed out after {}ms",
                    step_timeout.as_millis()
                )
            })??;
            *conn = Some(fresh);
        }

        let (req, req_wire) =
            build_request(Method::GET, cur_host, cur_path, close)?;
        *sent_bytes = sent_bytes.saturating_add(req_wire);

        let send_res =
            timeout(step_timeout, conn.as_mut().unwrap().send(req)).await;
        let resp = match send_res {
            Ok(Ok(r)) => r,
            Ok(Err(_)) if was_reused && !retried_reconnect => {
                // Keep-alive socket closed by peer between chunks; reconnect.
                *conn = None;
                retried_reconnect = true;
                continue;
            }
            Ok(Err(e)) => {
                *conn = None;
                return Err(e);
            }
            Err(_) => {
                *conn = None;
                return Err(format!(
                    "download response headers timed out after {}ms",
                    step_timeout.as_millis()
                ));
            }
        };

        *recv_header_bytes =
            recv_header_bytes.saturating_add(response_header_bytes(&resp));

        let status = resp.status();
        if is_redirect_status(status) {
            let loc = resp
                .headers()
                .get(LOCATION)
                .and_then(|v| v.to_str().ok())
                .ok_or_else(|| {
                    "redirect missing Location header".to_string()
                })?;
            let (next_host, next_path) = resolve_redirect(cur_host, loc)
                .ok_or_else(|| format!("invalid redirect Location: {loc}"))?;
            if next_host != *cur_host {
                *conn = None;
            }
            *cur_host = next_host;
            *cur_path = next_path;
            continue;
        }

        if status != StatusCode::OK {
            *conn = None;
            return Err(format!("unexpected download HTTP status {status}"));
        }

        return Ok(resp);
    }

    Err("too many redirects during download test".to_string())
}

/// Runs sequential download tests against the top `config.download_top_n`
/// lowest-latency IPs, keeping all surviving rows in ascending latency order.
pub async fn run_downloads<F>(
    probes: Vec<ProbeResult>,
    config: &Config,
    tls_config: Arc<ClientConfig>,
    cancel: watch::Receiver<bool>,
    mut on_event: F,
) -> DownloadRunResult
where
    F: FnMut(DownloadProgress, Option<(u8, String)>),
{
    let test_total = probes.len().min(config.download_top_n);
    let mut rows: Vec<ScanRow> = probes
        .into_iter()
        .map(|probe| ScanRow {
            probe,
            download: None,
        })
        .collect();
    let mut attempted = 0usize;
    let mut failed = 0usize;
    let mut first_error = None;

    for (idx, row) in rows.iter_mut().take(test_total).enumerate() {
        if *cancel.borrow() {
            break;
        }
        attempted += 1;
        let ip = row.probe.ip;
        on_event(
            DownloadProgress {
                current: idx + 1,
                total: test_total,
                ip,
            },
            None,
        );

        match download_ip(ip, config, Arc::clone(&tls_config), cancel.clone())
            .await
        {
            Ok(stats) => {
                let log = if config.verbosity >= 3 {
                    Some((
                        3,
                        format!(
                            "DL   {ip} {:.2} MB/s recv={:.2} MB in {:.2}s",
                            stats.speed_bps / (1024.0 * 1024.0),
                            stats.recv_bytes as f64 / (1024.0 * 1024.0),
                            stats.elapsed.as_secs_f64()
                        ),
                    ))
                } else {
                    None
                };
                row.download = Some(stats);
                if log.is_some() {
                    on_event(
                        DownloadProgress {
                            current: idx + 1,
                            total: test_total,
                            ip,
                        },
                        log,
                    );
                }
            }
            Err(err) => {
                failed += 1;
                if first_error.is_none() {
                    first_error = Some(err.clone());
                }
                if config.verbosity >= 1 {
                    on_event(
                        DownloadProgress {
                            current: idx + 1,
                            total: test_total,
                            ip,
                        },
                        Some((1, format!("DL FAIL {ip}: {err}"))),
                    );
                }
            }
        }
    }

    DownloadRunResult {
        rows,
        attempted,
        failed,
        first_error,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compute_speed_bps_handles_normal_and_edge_cases() {
        assert_eq!(compute_speed_bps(0, Duration::from_secs(5)), 0.0);
        assert_eq!(compute_speed_bps(1024, Duration::ZERO), 0.0);

        let fifty_mib = 50 * BYTES_PER_MIB;
        let bps = compute_speed_bps(fifty_mib, Duration::from_secs(2));
        let mbps = bps / (BYTES_PER_MIB as f64);
        assert!((mbps - 25.0).abs() < 1e-6);

        // Early EOF (90 MiB completed in 500 ms -> 100 MiB/s)
        let fast_bps = compute_speed_bps(fifty_mib, Duration::from_millis(500));
        let fast_mbps = fast_bps / (BYTES_PER_MIB as f64);
        assert!((fast_mbps - 100.0).abs() < 1e-6);
    }

    #[test]
    fn next_chunk_bytes_stays_below_cloudflare_limit() {
        const {
            assert!(MAX_DOWNLOAD_CHUNK_BYTES < 100_000_000);
        }
        assert_eq!(next_chunk_bytes(10 * BYTES_PER_MIB), 10 * BYTES_PER_MIB);
        assert_eq!(
            next_chunk_bytes(200 * BYTES_PER_MIB),
            MAX_DOWNLOAD_CHUNK_BYTES
        );
    }
}
