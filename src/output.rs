//! Throttled stderr progress, column-aligned tables, and timestamped file log.

use std::fmt::Write as FmtWrite;
use std::fs::OpenOptions;
use std::io::{self, IsTerminal, Write};
use std::path::Path;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::geo::{format_colos, ClientGeo};
use crate::probe::ResolvedConcurrency;
use crate::{Config, ScanRow, TrafficSummary, BYTES_PER_MIB};

const PROGRESS_INTERVAL: Duration = Duration::from_millis(200);

/// Single-line throttled progress printer on stderr (disabled when non-TTY).
pub struct ProgressPrinter {
    is_tty: bool,
    last_draw: Option<Instant>,
    line_active: bool,
}

impl Default for ProgressPrinter {
    fn default() -> Self {
        Self::new()
    }
}

impl ProgressPrinter {
    pub fn new() -> Self {
        Self {
            is_tty: io::stderr().is_terminal(),
            last_draw: None,
            line_active: false,
        }
    }

    /// Updates the progress line if `force` is true or at least 200ms (~5 Hz)
    /// have elapsed since the previous redraw.
    pub fn update(&mut self, msg: &str, force: bool) {
        if !self.is_tty {
            return;
        }
        let now = Instant::now();
        if !force {
            if let Some(prev) = self.last_draw {
                if now.duration_since(prev) < PROGRESS_INTERVAL {
                    return;
                }
            }
        }
        let mut stderr = io::stderr().lock();
        let _ = write!(stderr, "\r\x1b[2K{msg}");
        let _ = stderr.flush();
        self.last_draw = Some(now);
        self.line_active = true;
    }

    /// Writes a log line to stderr without garbling an active progress line.
    pub fn log(&mut self, msg: &str) {
        let mut stderr = io::stderr().lock();
        if self.line_active {
            let _ = write!(stderr, "\r\x1b[2K");
            self.line_active = false;
        }
        let _ = writeln!(stderr, "{msg}");
        self.last_draw = None;
    }

    /// Clears the active progress line cleanly.
    pub fn finish(&mut self) {
        if self.line_active {
            let mut stderr = io::stderr().lock();
            let _ = write!(stderr, "\r\x1b[2K");
            let _ = stderr.flush();
            self.line_active = false;
        }
    }
}

/// Formats a compact, aligned summary of effective scan settings.
pub fn format_scan_summary(
    config: &Config,
    concurrency: &ResolvedConcurrency,
    geo_detection: Option<&Result<ClientGeo, String>>,
) -> String {
    let mut out = String::new();
    let family = if config.ipv6 { "IPv6" } else { "IPv4" };
    let _ = writeln!(
        out,
        "{:<12}  {family}, port {} ({} IPs)",
        "Target:", config.port, concurrency.samples
    );
    let _ = writeln!(
        out,
        "{:<12}  {}",
        "Concurrency:",
        format_concurrency_value(concurrency)
    );

    let colos_str = config
        .allowed_colos
        .as_ref()
        .map(format_colos)
        .unwrap_or_else(|| "all".to_string());
    match geo_detection {
        Some(Ok(geo)) => {
            let _ = writeln!(out, "{:<12}  {}", "Location:", geo.describe());
            let _ = writeln!(out, "{:<12}  {colos_str} (auto)", "Colos:");
        }
        Some(Err(err)) => {
            let _ = writeln!(out, "{:<12}  unavailable ({err})", "Location:");
            let _ = writeln!(out, "{:<12}  {colos_str} (fallback)", "Colos:");
        }
        None => {
            let _ = writeln!(out, "{:<12}  {colos_str}", "Colos:");
        }
    }

    let _ = writeln!(
        out,
        "{:<12}  {}ms (timeouts: {}ms TCP+TLS warm-up, {}ms per probe)",
        "Max latency:",
        config.max_latency.as_millis(),
        config.warmup_timeout().as_millis(),
        config.probe_timeout().as_millis(),
    );

    if config.download_test {
        let size = if config.download_size_bytes.is_multiple_of(BYTES_PER_MIB) {
            format!("{} MB", config.download_size_bytes / BYTES_PER_MIB)
        } else {
            format_bytes(config.download_size_bytes)
        };
        let _ = writeln!(
            out,
            "{:<12}  on (top {}, {size}, {}s per IP)",
            "Download:",
            concurrency.download_top_n,
            config.download_duration.as_secs(),
        );
    } else {
        let _ = writeln!(out, "{:<12}  off", "Download:");
    }

    let _ = writeln!(
        out,
        "{:<12}  {} (append only)",
        "Output:",
        config.output_path.display()
    );

    out
}

fn format_concurrency_value(resolved: &ResolvedConcurrency) -> String {
    if resolved.auto_tuned {
        let mut details = Vec::new();
        if let Some(dt) = resolved.kx_time {
            details.push(format!(
                "auto-tuned based on TLS keygen {:.2}ms",
                dt.as_secs_f64() * 1_000.0
            ));
        } else {
            details.push("auto-tuned".to_string());
        }
        if let Some(tuned) = resolved.clamped_from {
            details.push(format!("clamped from {tuned} by open file limit"));
        }
        format!("{} ({})", resolved.value, details.join(", "))
    } else if let Some(req) = resolved.clamped_from {
        format!("{} (clamped from {req} by open file limit)", resolved.value)
    } else {
        resolved.value.to_string()
    }
}

/// Formats rows into a column-aligned text table auto-sized for IPv4/IPv6.
pub fn format_table(
    rows: &[ScanRow],
    show_download: bool,
    traffic: Option<TrafficSummary>,
) -> String {
    let ip_width = rows
        .iter()
        .map(|r| r.probe.ip.to_string().len())
        .max()
        .unwrap_or(15)
        .max(15);

    let mut out = String::new();
    if show_download {
        let _ = writeln!(
            out,
            "{:<ip_width$}  {:>7}  {:>10}  {:>11}  {:>8}  Colo",
            "IP", "Avg(ms)", "Stddev(ms)", "Speed(MB/s)", "Recv(MB)"
        );
    } else {
        let _ = writeln!(
            out,
            "{:<ip_width$}  {:>7}  {:>10}  Colo",
            "IP", "Avg(ms)", "Stddev(ms)"
        );
    }

    let mib = BYTES_PER_MIB as f64;
    for row in rows {
        let ip = row.probe.ip.to_string();
        let avg = row.probe.avg_latency.as_secs_f64() * 1000.0;
        let stddev = row.probe.stddev_latency.as_secs_f64() * 1000.0;

        if show_download {
            match &row.download {
                Some(dl) => {
                    let speed_mb = dl.speed_bps / mib;
                    let recv_mb = dl.recv_bytes as f64 / mib;
                    let _ = writeln!(
                        out,
                        "{:<ip_width$}  {:>7.2}  {:>10.2}  {:>11.2}  {:>8.2}  {}",
                        ip, avg, stddev, speed_mb, recv_mb, row.probe.colo
                    );
                }
                None => {
                    let _ = writeln!(
                        out,
                        "{:<ip_width$}  {:>7.2}  {:>10.2}  {:>11}  {:>8}  {}",
                        ip, avg, stddev, "-", "-", row.probe.colo
                    );
                }
            }
        } else {
            let _ = writeln!(
                out,
                "{:<ip_width$}  {:>7.2}  {:>10.2}  {}",
                ip, avg, stddev, row.probe.colo
            );
        }
    }

    if let Some(t) = traffic {
        if t.tested_ips > 0 {
            let unit = if t.tested_ips == 1 { "IP" } else { "IPs" };
            let _ = writeln!(
                out,
                "\nDownload traffic: received {} across {} {}",
                format_bytes(t.total_recv_bytes),
                t.tested_ips,
                unit
            );
        }
    }

    out
}

/// Formats byte counts into human-readable binary units (B, KB, MB, GB).
pub fn format_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;

    let b = bytes as f64;
    if bytes < 1024 {
        format!("{bytes} B")
    } else if b < MIB {
        format!("{:.1} KB", b / KIB)
    } else if b < GIB {
        format!("{:.1} MB", b / MIB)
    } else {
        format!("{:.2} GB", b / GIB)
    }
}

/// Formats a `SystemTime` as `YYYY-MM-DD HH:MM:SS UTC` without external crates.
pub fn format_utc_timestamp(time: SystemTime) -> String {
    let secs = time
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::ZERO)
        .as_secs();
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hour = rem / 3_600;
    let min = (rem % 3_600) / 60;
    let sec = rem % 60;

    let (year, month, day) = civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02} {hour:02}:{min:02}:{sec:02} UTC")
}

/// Howard Hinnant's algorithm converting days since 1970-01-01 to `(Y, M, D)`.
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    (y, m as u32, d as u32)
}

/// Appends the full timestamped report to `path`.
pub fn append_results(
    path: &Path,
    header: &str,
    rows: &[ScanRow],
    show_download: bool,
    traffic: Option<TrafficSummary>,
    now: SystemTime,
) -> io::Result<()> {
    if rows.is_empty() {
        return Ok(());
    }
    let mut file = OpenOptions::new().create(true).append(true).open(path)?;
    let ts = format_utc_timestamp(now);
    let table = format_table(rows, show_download, traffic);
    writeln!(file, "=== {ts} ===")?;
    if !header.is_empty() {
        write!(file, "{header}")?;
        if !header.ends_with('\n') {
            writeln!(file)?;
        }
        writeln!(file)?;
    }
    write!(file, "{table}")?;
    writeln!(file)?;
    Ok(())
}
