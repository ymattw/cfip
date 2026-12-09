# cfip

Find the fastest Cloudflare edge IPs for your network.

## Features

- Stratified random sampling (400 candidate IPs, shuffled) across Cloudflare
  ranges to avoid hotspotting.
- Auto-detects regional default colos from client IP geolocation (via
  `speed.cloudflare.com` headers, always including your nearest Cloudflare edge)
  when `--colos` is not passed.
- Strict zero-loss HTTPing (`HEAD https://speed.cloudflare.com/__down?bytes=0`):
  1 warm-up request (TCP + TLS 1.3 + `cf-ray` colo check) followed by 4
  measured keep-alive requests on the same connection.
- Automatic timeout scaling from `-m/--max-latency` (default 300 ms -> 1050 ms
  warm-up, 600 ms per keep-alive probe) and automatic concurrency tuning
  (25–100) from local TLS crypto speed and process open-file limits.
- Opt-in sequential HTTPS download benchmark (`-d/--download-test`) on the top
  10 lowest-latency IPs with both payload size (`--download-size`, default
  50 MB per IP -> 500 MB max total; larger sizes automatically chain <= 90 MiB
  chunks over keep-alive) and duration (`--download-duration`, default 10 s)
  caps plus sent/received traffic accounting.
- Self-contained static binary with bundled Mozilla root certificates (no
  external IP files or system `ca-certificates` needed).
- Top-10 column-aligned table on stdout and full timestamped results appended
  to `results.txt`.

## Install

Download the prebuilt binary for the current OS and architecture from GitHub
Releases:

```sh
curl -fsSL \
  "https://github.com/ymattw/cfip/releases/latest/download/cfip-$(uname -s)-$(uname -m).gz" \
  | gzip -dc > cfip && chmod +x cfip
```

On iSH (iOS), this automatically selects `cfip-Linux-i686.gz` (App Store) or
`cfip-Linux-aarch64.gz` (TestFlight).

## Usage

```sh
# Quick latency scan (IPv4, auto-detected regional colos)
./cfip

# Quick scan across all Cloudflare colos with per-IP error logging
./cfip -c all -vv

# Download benchmark on the top 10 lowest-latency IPs (50 MB / 10s per IP)
./cfip -d

# Larger download benchmark (200 MB per IP, automatically chunked over keep-alive)
./cfip -c hkg,nrt -d -s 200

# IPv6 scan with explicit concurrency
./cfip -6 -j 50
```

## CLI Flags

| Flag                             | Default         | Description                                                 |
|----------------------------------|-----------------|-------------------------------------------------------------|
| `-6, --ipv6`                     | `false`         | Test against IPv6 addresses instead of IPv4                 |
| `-j, --jobs <N>`                 | auto (25-100)   | Max concurrent jobs (capped at 100)                         |
| `-p, --port <PORT>`              | `443`           | Target port                                                 |
| `-c, --colos <CODES>`            | auto (client IP)| Comma-separated IATA colos (`all` disables filter)          |
| `-m, --max-latency <MS>`         | `300`           | Max avg HTTPing latency in ms (derives timeouts)            |
| `-d, --download-test`            | `false`         | Run download test on top 10 lowest-latency IPs              |
| `-s, --download-size <MB>`       | `50`            | Max download payload per IP in MB (500 MB max for 10 IPs)   |
| `-t, --download-duration <SECS>` | `10`            | Max download duration per IP in seconds                     |
| `-o, --output <PATH>`            | `results.txt`   | File to append timestamped results                          |
| `-v, --verbose`                  | `0`             | Verbosity (`-v` info, `-vv` per-IP errors, `-vvv` debug)    |
| `--version`                      | -               | Print version and exit                                      |

## Building

```sh
# Run formatting check, unit tests, and clippy
make fmt test clippy

# Native release build for the current host
make build

# Static Linux musl binaries (via cargo-zigbuild)
make linux-x86_64
make linux-aarch64
make linux-i686
```
