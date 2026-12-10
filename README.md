# cfip

Find the fastest Cloudflare edge IPs for your network.

## Features

- Stratified random sampling (80–200 candidate IPs, auto-tuned and shuffled)
  across Cloudflare ranges to avoid hotspotting.
- Auto-detects regional default colos from client IP geolocation (via
  `speed.cloudflare.com` headers, always including your nearest Cloudflare edge)
  when `--colos` is not passed.
- Strict zero-loss HTTPing: 1 warm-up request (TCP + TLS 1.3 + `cf-ray` colo
  check) followed by 4 measured keep-alive requests on the same connection.
- Automatic timeout scaling from `-m/--max-latency` (default 300 ms -> 1500 ms
  warm-up, 600 ms per keep-alive probe) and automatic concurrency/sample tuning
  from local TLS keygen speed and open-file limits.
- Opt-in sequential HTTPS download benchmark (`-d/--download-test`) on the top
  10 lowest-latency IPs (top 5 on emulated CPUs) with payload size (`-s`,
  default 30 MB per IP; larger sizes automatically chain <= 90 MiB chunks over
  keep-alive) and duration (`-t`, default 8 s) caps plus received traffic
  accounting.

## Usage

Download the prebuilt binary for the current OS and architecture from GitHub
Releases:

```sh
url="https://github.com/ymattw/cfip/releases/latest/download/cfip-$(uname -s)-$(uname -m).gz"
wget -qO- "$url" | gzip -dc > cfip && chmod +x cfip
./cfip    # Quick latency scan (IPv4, auto-detected regional colos)
```

## CLI Flags

| Flag                             | Default          | Description                                              |
| -------------------------------- | ---------------- | -------------------------------------------------------- |
| `-6, --ipv6`                     | `false`          | Test against IPv6 addresses instead of IPv4              |
| `-j, --jobs <N>`                 | auto (4-50)      | Max concurrent jobs (capped at 100)                      |
| `-p, --port <PORT>`              | `443`            | Target port                                              |
| `-c, --colos <CODES>`            | auto (client IP) | Comma-separated IATA colos (`all` disables filter)       |
| `-m, --max-latency <MS>`         | `300`            | Max avg HTTPing latency in ms (derives timeouts)         |
| `-d, --download-test`            | `false`          | Run download test on top 5-10 lowest-latency IPs         |
| `-s, --download-size <MB>`       | `30`             | Max download payload per IP in MB                        |
| `-t, --download-duration <SECS>` | `8`              | Max download duration per IP in seconds                  |
| `-o, --output <PATH>`            | `results.txt`    | File to append timestamped results                       |
| `-v, --verbose`                  | `0`              | Verbosity (`-v` info, `-vv` per-IP errors, `-vvv` debug) |
| `--version`                      | -                | Print version and exit                                   |

## Auto-Tuning

Defaults are tuned for China WAN links (200–280 ms RTT, ~2.5 s TCP slow-start)
and scale automatically from measured X25519 keygen time (`kx_time`), clamped
below `RLIMIT_NOFILE - 32`:

| Tier (`kx_time`)     | China clients                         | Auto `-j` | Samples | Warm-up timeout          | Est. quick scan |
| -------------------- | ------------------------------------- | --------: | ------: | ------------------------ | --------------- |
| Fast (`<= 1.5 ms`)   | Desktop (macOS/Linux), VPS, iSH arm64 |        50 |     200 | 1500 ms                  | ~5–7 s          |
| Slow (`<= 10 ms`)    | Raspberry Pi, older ARM / SBC         |        25 |     150 | 1500 ms                  | ~9–12 s         |
| Emulated (`> 10 ms`) | iSH App Store i686 (~80–150 ms)       |         4 |      80 | 1500 ms + min(8\*kx, 2s) | ~25–35 s        |

Download test (`-d`) defaults to 30 MB / 8 s per IP across top 10 IPs on native
CPUs (300 MB / 80 s max) and top 5 on emulated CPUs (150 MB / 40 s max):

| China client         | Tested IPs | Typical CF speed   | Est. `-d` time | Est. data used |
| -------------------- | ---------: | ------------------ | -------------- | -------------- |
| Desktop (broadband)  |         10 | 5–40 MB/s          | ~30–60 s       | ~160–300 MB    |
| iSH arm64 (5G/Wi-Fi) |         10 | 2–25 MB/s          | ~40–60 s       | ~120–240 MB    |
| iSH i686 (emulated)  |          5 | 1–5 MB/s (CPU cap) | ~35–40 s       | ~40–100 MB     |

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
