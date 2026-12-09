//! Core library for finding the fastest Cloudflare edge IPs.

pub mod download;
pub mod geo;
pub mod http;
pub mod ip;
pub mod output;
pub mod probe;

use std::collections::HashSet;
use std::net::IpAddr;
use std::path::PathBuf;
use std::time::Duration;

pub const CF_SPEED_HOST: &str = "speed.cloudflare.com";
pub const CF_PROBE_PATH: &str = "/__down?bytes=0";

pub const DEFAULT_COLOS: &str = "HKG,NRT,KIX,SIN,ICN,TPE,KHH,SJC,LAX,SEA";
pub const DEFAULT_CONCURRENCY: usize = 100;
pub const MAX_CONCURRENCY: usize = 100;
pub const DEFAULT_PORT: u16 = 443;
pub const DEFAULT_MAX_LATENCY_MS: u64 = 300;
pub const DEFAULT_DOWNLOAD_SIZE_MB: u64 = 50;
pub const DEFAULT_DOWNLOAD_DURATION_SECS: u64 = 10;
pub const DEFAULT_OUTPUT_PATH: &str = "results.txt";

pub const TARGET_SAMPLES: usize = 400;
pub const TOP_N: usize = 10;
pub const PROBE_SAMPLES: usize = 4;
pub const WARMUP_OVERHEAD_MS: u64 = 150;
pub const BYTES_PER_MIB: u64 = 1024 * 1024;

#[derive(Debug, Clone)]
pub struct Config {
    pub ipv6: bool,
    /// `None` auto-tunes concurrency from local TLS key-exchange speed and
    /// open-file limit; `Some(n)` uses an explicit override.
    pub concurrency: Option<usize>,
    pub port: u16,
    /// `None` auto-detects regional colos from client IP geolocation;
    /// `Some(empty)` allows all colos (`--colos all`).
    pub allowed_colos: Option<HashSet<String>>,
    pub max_latency: Duration,
    pub download_test: bool,
    pub download_size_bytes: u64,
    pub download_duration: Duration,
    pub output_path: PathBuf,
    pub verbosity: u8,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            ipv6: false,
            concurrency: None,
            port: DEFAULT_PORT,
            allowed_colos: None,
            max_latency: Duration::from_millis(DEFAULT_MAX_LATENCY_MS),
            download_test: false,
            download_size_bytes: DEFAULT_DOWNLOAD_SIZE_MB * BYTES_PER_MIB,
            download_duration: Duration::from_secs(
                DEFAULT_DOWNLOAD_DURATION_SECS,
            ),
            output_path: PathBuf::from(DEFAULT_OUTPUT_PATH),
            verbosity: 0,
        }
    }
}

impl Config {
    /// Warm-up timeout covers TCP + TLS 1.3 + first HEAD (~3 RTT) plus local
    /// TLS handshake overhead.
    pub fn warmup_timeout(&self) -> Duration {
        self.max_latency
            .saturating_mul(3)
            .saturating_add(Duration::from_millis(WARMUP_OVERHEAD_MS))
    }

    /// Per-probe keep-alive HEAD timeout.
    pub fn probe_timeout(&self) -> Duration {
        self.max_latency.saturating_mul(2)
    }

    pub fn allows_colo(&self, colo: &str) -> bool {
        match &self.allowed_colos {
            None => true,
            Some(set) => set.is_empty() || set.contains(colo),
        }
    }

    pub fn effective_concurrency(&self) -> usize {
        self.concurrency
            .unwrap_or(DEFAULT_CONCURRENCY)
            .clamp(1, MAX_CONCURRENCY)
    }

    pub fn validated(mut self) -> Result<Self, String> {
        if self.port == 0 {
            return Err("port must be between 1 and 65535".to_string());
        }
        if self.max_latency.is_zero() {
            return Err("max-latency must be greater than 0".to_string());
        }
        if self.download_test && self.download_size_bytes == 0 {
            return Err("download-size must be greater than 0".to_string());
        }
        if self.download_test && self.download_duration.is_zero() {
            return Err("download-duration must be greater than 0".to_string());
        }
        self.concurrency =
            self.concurrency.map(|c| c.clamp(1, MAX_CONCURRENCY));
        Ok(self)
    }
}

/// Parses a comma-separated list of IATA colo codes.
/// Returns an empty set (matching all colos) when `spec` is empty or `"all"`.
pub fn parse_colos(spec: &str) -> HashSet<String> {
    let trimmed = spec.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("all") {
        return HashSet::new();
    }
    trimmed
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_ascii_uppercase())
        .collect()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeResult {
    pub ip: IpAddr,
    pub avg_latency: Duration,
    pub stddev_latency: Duration,
    pub colo: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct DownloadStats {
    pub speed_bps: f64,
    pub sent_bytes: u64,
    pub recv_bytes: u64,
    pub elapsed: Duration,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ScanRow {
    pub probe: ProbeResult,
    pub download: Option<DownloadStats>,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct ScanOutput {
    pub summary: String,
    pub rows: Vec<ScanRow>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TrafficSummary {
    pub total_sent_bytes: u64,
    pub total_recv_bytes: u64,
    pub tested_ips: usize,
}

impl TrafficSummary {
    pub fn from_rows(rows: &[ScanRow]) -> Self {
        let mut summary = Self::default();
        for row in rows {
            if let Some(dl) = &row.download {
                summary.total_sent_bytes =
                    summary.total_sent_bytes.saturating_add(dl.sent_bytes);
                summary.total_recv_bytes =
                    summary.total_recv_bytes.saturating_add(dl.recv_bytes);
                summary.tested_ips += 1;
            }
        }
        summary
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_colos_handles_all_and_mixed_case() {
        assert!(parse_colos("all").is_empty());
        assert!(parse_colos(" ALL ").is_empty());
        assert!(parse_colos("").is_empty());

        let colos = parse_colos("hkg, nrt , , SIN");
        assert_eq!(colos.len(), 3);
        assert!(colos.contains("HKG"));
        assert!(colos.contains("NRT"));
        assert!(colos.contains("SIN"));
    }
}
