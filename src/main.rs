use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{Duration, SystemTime};

use clap::{ArgAction, Parser};
use tokio::runtime::Builder;
use tokio::sync::watch;

use cfip::output::{append_results, format_table, ProgressPrinter};
use cfip::{
    parse_colos, run_scan, Config, TrafficSummary, BYTES_PER_MIB,
    DEFAULT_DOWNLOAD_DURATION_SECS, DEFAULT_DOWNLOAD_SIZE_MB,
    DEFAULT_MAX_LATENCY_MS, DEFAULT_OUTPUT_PATH, DEFAULT_PORT, TOP_N,
};

#[derive(Debug, Parser)]
#[command(
    name = "cfip",
    version,
    about = "Find the fastest Cloudflare edge IPs for your network",
    disable_version_flag = true
)]
struct Cli {
    /// Test against IPv6 addresses instead of IPv4
    #[arg(short = '6', long = "ipv6")]
    ipv6: bool,

    /// Max concurrent jobs (auto 4-50, max 100)
    #[arg(short = 'j', long = "jobs", value_name = "N")]
    jobs: Option<usize>,

    /// Target port
    #[arg(
        short = 'p',
        long = "port",
        value_name = "PORT",
        default_value_t = DEFAULT_PORT
    )]
    port: u16,

    #[arg(
        short = 'c',
        long = "colos",
        value_name = "CODES",
        help = "Comma-separated IATA colos, or \"all\"\n[default: auto-selected based on client IP]"
    )]
    colos: Option<String>,

    /// Max avg HTTPing latency (ms)
    #[arg(
        short = 'm',
        long = "max-latency",
        value_name = "MS",
        default_value_t = DEFAULT_MAX_LATENCY_MS
    )]
    max_latency: u64,

    /// Run download test on top 5-10 lowest-latency IPs
    #[arg(short = 'd', long = "download-test")]
    download_test: bool,

    /// Max download payload per IP (MB)
    #[arg(
        short = 's',
        long = "download-size",
        value_name = "MB",
        default_value_t = DEFAULT_DOWNLOAD_SIZE_MB
    )]
    download_size: u64,

    /// Max download duration per IP (s)
    #[arg(
        short = 't',
        long = "download-duration",
        value_name = "SECS",
        default_value_t = DEFAULT_DOWNLOAD_DURATION_SECS
    )]
    download_duration: u64,

    /// File to append results
    #[arg(
        short = 'o',
        long = "output",
        value_name = "PATH",
        default_value = DEFAULT_OUTPUT_PATH
    )]
    output: PathBuf,

    /// Verbosity (-v info, -vv errors, -vvv debug)
    #[arg(short = 'v', long = "verbose", action = ArgAction::Count)]
    verbose: u8,

    /// Print version and exit
    #[arg(long = "version", action = ArgAction::Version)]
    version: Option<bool>,
}

impl Cli {
    fn into_config(self) -> Result<Config, String> {
        Config {
            ipv6: self.ipv6,
            concurrency: self.jobs,
            port: self.port,
            allowed_colos: self.colos.as_deref().map(parse_colos),
            max_latency: Duration::from_millis(self.max_latency),
            warmup_cpu_headroom: Duration::ZERO,
            download_test: self.download_test,
            download_top_n: TOP_N,
            download_size_bytes: self
                .download_size
                .saturating_mul(BYTES_PER_MIB),
            download_duration: Duration::from_secs(self.download_duration),
            output_path: self.output,
            verbosity: self.verbose,
        }
        .validated()
    }
}

fn build_runtime() -> Result<tokio::runtime::Runtime, String> {
    let workers = std::thread::available_parallelism()
        .map(|n| n.get().clamp(1, 4))
        .unwrap_or(2);
    Builder::new_multi_thread()
        .worker_threads(workers)
        .enable_all()
        .build()
        .map_err(|e| format!("failed to start async runtime: {e}"))
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let config = match cli.into_config() {
        Ok(cfg) => cfg,
        Err(err) => {
            eprintln!("error: {err}");
            return ExitCode::from(2);
        }
    };

    let rt = match build_runtime() {
        Ok(rt) => rt,
        Err(err) => {
            eprintln!("error: {err}");
            return ExitCode::FAILURE;
        }
    };

    rt.block_on(async move {
        let (cancel_tx, cancel_rx) = watch::channel(false);
        tokio::spawn(async move {
            if tokio::signal::ctrl_c().await.is_ok() {
                let _ = cancel_tx.send(true);
            }
        });

        let mut progress = ProgressPrinter::new();
        let scan =
            match run_scan(&config, cancel_rx.clone(), &mut progress).await {
                Ok(scan) => scan,
                Err(err) => {
                    progress.finish();
                    eprintln!("error: {err}");
                    return ExitCode::FAILURE;
                }
            };

        if *cancel_rx.borrow() {
            eprintln!("Interrupted; showing results collected so far.");
        }

        if scan.rows.is_empty() {
            if let Some(detail) = scan.probe_stats.format_breakdown() {
                eprintln!("No matching Cloudflare IPs found ({detail}).");
            } else {
                eprintln!("No matching Cloudflare IPs found.");
            }
            eprintln!("Hint: try -c/--colos all or a higher -m/--max-latency.");
            return ExitCode::SUCCESS;
        }

        let traffic = if config.download_test {
            Some(TrafficSummary::from_rows(&scan.rows))
        } else {
            None
        };

        let display_limit = if config.download_test {
            scan.download_top_n
        } else {
            TOP_N
        };
        let top_rows = &scan.rows[..scan.rows.len().min(display_limit)];
        print!("{}", format_table(top_rows, config.download_test, traffic));

        if let Err(err) = append_results(
            &config.output_path,
            &scan.summary,
            &scan.rows,
            config.download_test,
            traffic,
            SystemTime::now(),
        ) {
            eprintln!(
                "warning: failed to append results to {}: {err}",
                config.output_path.display()
            );
        }

        ExitCode::SUCCESS
    })
}
