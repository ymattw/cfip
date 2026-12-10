//! Strict zero-loss HTTPing prober, bounded concurrent runner, filter & sort.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use futures_util::stream::{self, StreamExt};
use http_body_util::BodyExt;
use hyper::Method;
use rustls::ClientConfig;
use tokio::sync::watch;
use tokio::time::timeout;

use crate::http::{
    build_request, extract_cf_colo, is_valid_probe_status, measure_kx_time,
    HttpsConn,
};
use crate::{
    Config, ProbeResult, CF_PROBE_PATH, CF_SPEED_HOST, DEFAULT_CONCURRENCY,
    EMULATED_DOWNLOAD_TOP_N, MAX_CONCURRENCY, MAX_WARMUP_CPU_HEADROOM_MS,
    PROBE_SAMPLES, TARGET_SAMPLES, TOP_N,
};

pub const SLOW_CONCURRENCY: usize = 25;
pub const EMULATED_CONCURRENCY: usize = 4;
pub const SLOW_SAMPLES: usize = 150;
pub const EMULATED_SAMPLES: usize = 80;
const KX_FAST_THRESHOLD: Duration = Duration::from_micros(1_500);
const KX_SLOW_THRESHOLD: Duration = Duration::from_millis(10);
const FD_HEADROOM: usize = 32;

/// Outcome of resolving probe concurrency, sample count, and warm-up CPU
/// headroom from local TLS key-exchange speed and open-file limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResolvedConcurrency {
    pub value: usize,
    pub samples: usize,
    pub download_top_n: usize,
    pub warmup_cpu_headroom: Duration,
    pub auto_tuned: bool,
    pub kx_time: Option<Duration>,
    pub clamped_from: Option<usize>,
}

/// Selects default probe concurrency from single X25519 keygen duration.
pub fn concurrency_for_kx_time(per_kx: Duration) -> usize {
    if per_kx <= KX_FAST_THRESHOLD {
        DEFAULT_CONCURRENCY
    } else if per_kx <= KX_SLOW_THRESHOLD {
        SLOW_CONCURRENCY
    } else {
        EMULATED_CONCURRENCY
    }
}

/// Selects candidate IP sample count from single X25519 keygen duration.
pub fn samples_for_kx_time(per_kx: Duration) -> usize {
    if per_kx <= KX_FAST_THRESHOLD {
        TARGET_SAMPLES
    } else if per_kx <= KX_SLOW_THRESHOLD {
        SLOW_SAMPLES
    } else {
        EMULATED_SAMPLES
    }
}

/// Selects how many lowest-latency IPs `-d` benchmarks (10 native, 5 emulated).
pub fn download_top_n_for_kx_time(per_kx: Duration) -> usize {
    if per_kx <= KX_SLOW_THRESHOLD {
        TOP_N
    } else {
        EMULATED_DOWNLOAD_TOP_N
    }
}

/// Computes extra warm-up timeout headroom for slow emulated CPUs
/// (`kx_time > 10ms`) so one-time TLS 1.3 CPU cost does not trip warm-up.
pub fn warmup_headroom_for_kx_time(per_kx: Duration) -> Duration {
    if per_kx <= KX_SLOW_THRESHOLD {
        Duration::ZERO
    } else {
        per_kx
            .saturating_mul(8)
            .min(Duration::from_millis(MAX_WARMUP_CPU_HEADROOM_MS))
    }
}

/// Clamps concurrency below the process soft open-file limit (`RLIMIT_NOFILE`)
/// minus `FD_HEADROOM` to avoid `EMFILE` errors on constrained environments.
pub fn apply_fd_cap(concurrency: usize, soft_nofile: Option<usize>) -> usize {
    let base = concurrency.clamp(1, MAX_CONCURRENCY);
    match soft_nofile {
        Some(limit) => base.min(limit.saturating_sub(FD_HEADROOM).max(1)),
        None => base,
    }
}

/// Queries the current process soft `RLIMIT_NOFILE` limit on Unix targets.
#[cfg(unix)]
pub fn soft_nofile_limit() -> Option<usize> {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `limit` is a valid mutable `libc::rlimit` struct.
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) } != 0 {
        return None;
    }
    if limit.rlim_cur == libc::RLIM_INFINITY {
        return None;
    }
    usize::try_from(limit.rlim_cur).ok()
}

#[cfg(not(unix))]
pub fn soft_nofile_limit() -> Option<usize> {
    None
}

/// Resolves effective probe concurrency, sample count, and warm-up CPU
/// headroom from local TLS key-exchange speed and `RLIMIT_NOFILE`.
pub fn resolve_concurrency(
    requested: Option<usize>,
    tls_config: &ClientConfig,
) -> ResolvedConcurrency {
    let nofile = soft_nofile_limit();
    let kx_time = measure_kx_time(tls_config);
    let samples = kx_time.map(samples_for_kx_time).unwrap_or(TARGET_SAMPLES);
    let download_top_n =
        kx_time.map(download_top_n_for_kx_time).unwrap_or(TOP_N);
    let warmup_cpu_headroom = kx_time
        .map(warmup_headroom_for_kx_time)
        .unwrap_or(Duration::ZERO);

    match requested {
        None => {
            let tuned = kx_time
                .map(concurrency_for_kx_time)
                .unwrap_or(DEFAULT_CONCURRENCY);
            let value = apply_fd_cap(tuned, nofile);
            ResolvedConcurrency {
                value,
                samples,
                download_top_n,
                warmup_cpu_headroom,
                auto_tuned: true,
                kx_time,
                clamped_from: (value < tuned).then_some(tuned),
            }
        }
        Some(req) => {
            let value = apply_fd_cap(req, nofile);
            ResolvedConcurrency {
                value,
                samples,
                download_top_n,
                warmup_cpu_headroom,
                auto_tuned: false,
                kx_time,
                clamped_from: (value < req).then_some(req),
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProbeProgress {
    pub done: usize,
    pub matched: usize,
    pub total: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProbeError {
    ColoFiltered(String),
    Failed(String),
}

impl ProbeError {
    pub fn message(&self) -> String {
        match self {
            Self::ColoFiltered(colo) => format!("colo {colo} filtered out"),
            Self::Failed(msg) => msg.clone(),
        }
    }
}

/// Counts of non-matching probe outcomes for zero-match diagnostics.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProbeStats {
    pub colo_filtered: usize,
    pub latency_exceeded: usize,
    pub failed: usize,
    pub filtered_colos: HashMap<String, usize>,
}

impl ProbeStats {
    /// Formats non-zero failure buckets (e.g.
    /// `"184 filtered by colo: FRA, AMS; 216 failed/timed out"`).
    pub fn format_breakdown(&self) -> Option<String> {
        let mut parts = Vec::new();
        if self.colo_filtered > 0 {
            let mut top: Vec<(&str, usize)> = self
                .filtered_colos
                .iter()
                .map(|(k, &v)| (k.as_str(), v))
                .collect();
            top.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(b.0)));
            let colos: Vec<&str> =
                top.into_iter().take(5).map(|(c, _)| c).collect();
            if colos.is_empty() {
                parts.push(format!("{} filtered by colo", self.colo_filtered));
            } else {
                parts.push(format!(
                    "{} filtered by colo: {}",
                    self.colo_filtered,
                    colos.join(", ")
                ));
            }
        }
        if self.latency_exceeded > 0 {
            parts.push(format!(
                "{} exceeded max latency",
                self.latency_exceeded
            ));
        }
        if self.failed > 0 {
            parts.push(format!("{} failed/timed out", self.failed));
        }
        if parts.is_empty() {
            None
        } else {
            Some(parts.join("; "))
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProbeRunResult {
    pub results: Vec<ProbeResult>,
    pub stats: ProbeStats,
}

/// Probes a single Cloudflare IP with 1 warm-up `HEAD` (TLS + status +
/// `cf-ray` colo check) followed by `PROBE_SAMPLES` (4) measured keep-alive
/// `HEAD` requests on the same connection. Any error excludes the IP.
pub async fn probe_ip(
    ip: IpAddr,
    config: &Config,
    tls_config: Arc<ClientConfig>,
) -> Result<ProbeResult, ProbeError> {
    let warmup_timeout = config.warmup_timeout();
    let probe_timeout = config.probe_timeout();

    let (mut conn, colo) = timeout(warmup_timeout, async {
        let mut conn =
            HttpsConn::connect_ip(ip, config.port, CF_SPEED_HOST, tls_config)
                .await
                .map_err(ProbeError::Failed)?;

        let (req, _) =
            build_request(Method::HEAD, CF_SPEED_HOST, CF_PROBE_PATH, false)
                .map_err(ProbeError::Failed)?;
        let resp = conn.send(req).await.map_err(ProbeError::Failed)?;
        let status = resp.status();
        if !is_valid_probe_status(status) {
            return Err(ProbeError::Failed(format!(
                "unexpected HTTP status {status}"
            )));
        }
        let colo = extract_cf_colo(resp.headers()).ok_or_else(|| {
            ProbeError::Failed("missing or invalid cf-ray header".to_string())
        })?;
        if !config.allows_colo(&colo) {
            return Err(ProbeError::ColoFiltered(colo));
        }

        // Drain empty HEAD body so hyper marks the keep-alive connection idle.
        let mut body = resp.into_body();
        while body.frame().await.is_some() {}

        Ok::<(HttpsConn, String), ProbeError>((conn, colo))
    })
    .await
    .map_err(|_| {
        ProbeError::Failed(format!(
            "warm-up timed out after {}ms",
            warmup_timeout.as_millis()
        ))
    })??;

    let mut samples = [Duration::ZERO; PROBE_SAMPLES];
    for (idx, slot) in samples.iter_mut().enumerate() {
        let close = idx + 1 == PROBE_SAMPLES;
        let (req, _) =
            build_request(Method::HEAD, CF_SPEED_HOST, CF_PROBE_PATH, close)
                .map_err(ProbeError::Failed)?;

        let started = Instant::now();
        let resp = timeout(probe_timeout, conn.send(req))
            .await
            .map_err(|_| {
                ProbeError::Failed(format!(
                    "probe {}/{PROBE_SAMPLES} timed out after {}ms",
                    idx + 1,
                    probe_timeout.as_millis()
                ))
            })?
            .map_err(|e| {
                ProbeError::Failed(format!(
                    "probe {}/{PROBE_SAMPLES}: {e}",
                    idx + 1
                ))
            })?;

        let elapsed = started.elapsed();
        let status = resp.status();
        if !is_valid_probe_status(status) {
            return Err(ProbeError::Failed(format!(
                "probe {}/{PROBE_SAMPLES}: unexpected status {status}",
                idx + 1
            )));
        }
        *slot = elapsed;

        if !close {
            let mut body = resp.into_body();
            while body.frame().await.is_some() {}
        }
    }

    let (avg_latency, stddev_latency) = summarize_latencies(&samples)
        .ok_or_else(|| {
            ProbeError::Failed("no probe latency samples collected".to_string())
        })?;

    Ok(ProbeResult {
        ip,
        avg_latency,
        stddev_latency,
        colo,
    })
}

/// Runs concurrent HTTPing probes across `ips` bounded by `config.concurrency`.
/// Cancels cleanly when `cancel` becomes `true`, returning results gathered so
/// far filtered by `config.max_latency` and sorted ascending by `avg_latency`.
pub async fn probe_all<F>(
    ips: Vec<IpAddr>,
    config: &Config,
    tls_config: Arc<ClientConfig>,
    mut cancel: watch::Receiver<bool>,
    mut on_event: F,
) -> ProbeRunResult
where
    F: FnMut(ProbeProgress, Option<(u8, String)>),
{
    let total = ips.len();
    if total == 0 {
        return ProbeRunResult::default();
    }

    let verbosity = config.verbosity;
    let max_latency = config.max_latency;

    let mut stream = stream::iter(ips)
        .map(|ip| {
            let tls = Arc::clone(&tls_config);
            async move { (ip, probe_ip(ip, config, tls).await) }
        })
        .buffer_unordered(config.effective_concurrency());

    let mut results = Vec::new();
    let mut stats = ProbeStats::default();
    let mut done = 0usize;
    let mut matched = 0usize;

    loop {
        if *cancel.borrow() {
            break;
        }
        tokio::select! {
            biased;
            changed = cancel.changed() => {
                if changed.is_ok() && *cancel.borrow() {
                    break;
                }
            }
            next = stream.next() => {
                let Some((ip, outcome)) = next else {
                    break;
                };
                done += 1;
                let log = match outcome {
                    Ok(res) if res.avg_latency <= max_latency => {
                        matched += 1;
                        let msg = if verbosity >= 3 {
                            Some((
                                3,
                                format!(
                                    "OK   {ip} avg={:.2}ms stddev={:.2}ms colo={}",
                                    res.avg_latency.as_secs_f64() * 1000.0,
                                    res.stddev_latency.as_secs_f64() * 1000.0,
                                    res.colo
                                ),
                            ))
                        } else {
                            None
                        };
                        results.push(res);
                        msg
                    }
                    Ok(res) => {
                        stats.latency_exceeded += 1;
                        if verbosity >= 2 {
                            Some((
                                2,
                                format!(
                                    "SKIP {ip} avg={:.2}ms > {}ms colo={}",
                                    res.avg_latency.as_secs_f64() * 1000.0,
                                    max_latency.as_millis(),
                                    res.colo
                                ),
                            ))
                        } else {
                            None
                        }
                    }
                    Err(err) => {
                        match &err {
                            ProbeError::ColoFiltered(colo) => {
                                stats.colo_filtered += 1;
                                *stats
                                    .filtered_colos
                                    .entry(colo.clone())
                                    .or_insert(0) += 1;
                            }
                            ProbeError::Failed(_) => {
                                stats.failed += 1;
                            }
                        }
                        if verbosity >= 2 {
                            Some((2, format!("FAIL {ip}: {}", err.message())))
                        } else {
                            None
                        }
                    }
                };
                on_event(ProbeProgress { done, matched, total }, log);
            }
        }
    }

    ProbeRunResult {
        results: filter_and_sort(results, max_latency),
        stats,
    }
}

/// Computes `(avg, stddev)` (population standard deviation, matching `ping`)
/// from a non-empty slice of latency durations.
pub fn summarize_latencies(
    samples: &[Duration],
) -> Option<(Duration, Duration)> {
    if samples.is_empty() {
        return None;
    }
    let mut sum = Duration::ZERO;
    for &d in samples {
        sum = sum.saturating_add(d);
    }
    let avg = sum / (samples.len() as u32);

    let n = samples.len() as f64;
    let mean_secs = samples.iter().map(Duration::as_secs_f64).sum::<f64>() / n;
    let variance = samples
        .iter()
        .map(|d| {
            let diff = d.as_secs_f64() - mean_secs;
            diff * diff
        })
        .sum::<f64>()
        / n;
    let stddev = Duration::from_secs_f64(variance.sqrt());
    Some((avg, stddev))
}

/// Filters results to `avg_latency <= max_latency` and sorts ascending by
/// `avg_latency`, breaking ties by `stddev_latency` and then `ip`.
pub fn filter_and_sort(
    mut results: Vec<ProbeResult>,
    max_latency: Duration,
) -> Vec<ProbeResult> {
    results.retain(|r| r.avg_latency <= max_latency);
    results.sort_by(|a, b| {
        a.avg_latency
            .cmp(&b.avg_latency)
            .then_with(|| a.stddev_latency.cmp(&b.stddev_latency))
            .then_with(|| a.ip.cmp(&b.ip))
    });
    results
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn summarize_latencies_computes_avg_and_stddev() {
        let exact = [
            Duration::from_millis(10),
            Duration::from_millis(30),
            Duration::from_millis(10),
            Duration::from_millis(30),
        ];
        let (avg, stddev) = summarize_latencies(&exact).unwrap();
        assert_eq!(avg, Duration::from_millis(20));
        assert_eq!(stddev, Duration::from_millis(10));

        let steady = [Duration::from_millis(25); 4];
        let (avg, stddev) = summarize_latencies(&steady).unwrap();
        assert_eq!(avg, Duration::from_millis(25));
        assert_eq!(stddev, Duration::ZERO);

        let spread = [
            Duration::from_millis(20),
            Duration::from_millis(40),
            Duration::from_millis(30),
            Duration::from_millis(50),
        ];
        let (avg, stddev) = summarize_latencies(&spread).unwrap();
        assert_eq!(avg, Duration::from_millis(35));
        let stddev_ms = stddev.as_secs_f64() * 1000.0;
        assert!((stddev_ms - 125.0_f64.sqrt()).abs() < 1e-6);

        assert!(summarize_latencies(&[]).is_none());
    }

    #[test]
    fn filter_and_sort_excludes_slow_and_orders_by_avg_latency() {
        let mk = |last, avg_ms, stddev_ms| ProbeResult {
            ip: IpAddr::V4(Ipv4Addr::new(104, 16, 0, last)),
            avg_latency: Duration::from_millis(avg_ms),
            stddev_latency: Duration::from_millis(stddev_ms),
            colo: "HKG".to_string(),
        };
        let input = vec![
            mk(1, 300, 2),
            mk(2, 80, 5),
            mk(3, 40, 8),
            mk(4, 40, 2),
            mk(5, 270, 10),
        ];
        let out = filter_and_sort(input, Duration::from_millis(270));
        let ips: Vec<IpAddr> = out.iter().map(|r| r.ip).collect();
        assert_eq!(
            ips,
            vec![
                IpAddr::V4(Ipv4Addr::new(104, 16, 0, 4)),
                IpAddr::V4(Ipv4Addr::new(104, 16, 0, 3)),
                IpAddr::V4(Ipv4Addr::new(104, 16, 0, 2)),
                IpAddr::V4(Ipv4Addr::new(104, 16, 0, 5)),
            ]
        );
    }

    #[test]
    fn concurrency_scales_with_kx_speed_and_fd_limit() {
        assert_eq!(
            concurrency_for_kx_time(Duration::from_micros(190)),
            DEFAULT_CONCURRENCY
        );
        assert_eq!(
            concurrency_for_kx_time(Duration::from_micros(690)),
            DEFAULT_CONCURRENCY
        );
        assert_eq!(
            concurrency_for_kx_time(Duration::from_micros(1_500)),
            DEFAULT_CONCURRENCY
        );
        assert_eq!(
            concurrency_for_kx_time(Duration::from_micros(1_700)),
            SLOW_CONCURRENCY
        );
        assert_eq!(
            concurrency_for_kx_time(Duration::from_millis(10)),
            SLOW_CONCURRENCY
        );
        assert_eq!(
            concurrency_for_kx_time(Duration::from_millis(79)),
            EMULATED_CONCURRENCY
        );

        assert_eq!(
            samples_for_kx_time(Duration::from_micros(1_500)),
            TARGET_SAMPLES
        );
        assert_eq!(samples_for_kx_time(Duration::from_millis(2)), SLOW_SAMPLES);
        assert_eq!(
            samples_for_kx_time(Duration::from_millis(79)),
            EMULATED_SAMPLES
        );

        assert_eq!(
            download_top_n_for_kx_time(Duration::from_millis(10)),
            TOP_N
        );
        assert_eq!(
            download_top_n_for_kx_time(Duration::from_millis(79)),
            EMULATED_DOWNLOAD_TOP_N
        );

        assert_eq!(
            warmup_headroom_for_kx_time(Duration::from_millis(10)),
            Duration::ZERO
        );
        assert_eq!(
            warmup_headroom_for_kx_time(Duration::from_millis(79)),
            Duration::from_millis(632)
        );
        assert_eq!(
            warmup_headroom_for_kx_time(Duration::from_millis(400)),
            Duration::from_millis(MAX_WARMUP_CPU_HEADROOM_MS)
        );

        assert_eq!(apply_fd_cap(100, None), 100);
        assert_eq!(apply_fd_cap(500, None), 100);
        assert_eq!(apply_fd_cap(100, Some(1024)), 100);
        assert_eq!(apply_fd_cap(100, Some(256)), 100);
        assert_eq!(apply_fd_cap(500, Some(256)), 100);
        assert_eq!(apply_fd_cap(100, Some(64)), 32);
        assert_eq!(apply_fd_cap(100, Some(16)), 1);
    }

    #[test]
    fn probe_stats_formats_nonzero_buckets_and_top_colos() {
        assert_eq!(ProbeStats::default().format_breakdown(), None);

        let mut stats = ProbeStats {
            colo_filtered: 120,
            latency_exceeded: 30,
            failed: 250,
            filtered_colos: HashMap::new(),
        };
        stats.filtered_colos.insert("FRA".to_string(), 80);
        stats.filtered_colos.insert("AMS".to_string(), 30);
        stats.filtered_colos.insert("LHR".to_string(), 10);

        assert_eq!(
            stats.format_breakdown().as_deref(),
            Some(
                "120 filtered by colo: FRA, AMS, LHR; \
                 30 exceeded max latency; 250 failed/timed out"
            )
        );
    }
}
