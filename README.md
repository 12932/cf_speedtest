# cf_speedtestcf_speedtest has **zero dependencies**: argument parsing, HTTP, TLS, Ctrl-C handling, UDP and local time are all hand-written on top of the Rust standard library.

```bash
$ cargo build --release
```

TLS is a small hand-written TLS 1.3 client: X25519 key exchange with ChaCha20-Poly1305 or AES-128-GCM, using the CPU's AES instructions where present (AES-NI + PCLMULQDQ on x86, the ARMv8 crypto extensions on ARM). It does not check server certificates, by design: a speed test only pushes and discards bytes, so there is nothing to protect.

## What is this?
cf_speedtest is an unofficial, cross-platform, command-line internet speed test tool, powered by Cloudflare's Speedtest API. By reading raw encrypted bytes straight from the socket (skipping TLS decryption on downloads), cf_speedtest can reach much higher speeds than other tools.

Each test reports:
- Download and upload speeds (median, average, 90th percentile)
- Latency and jitter
- Your location and the Cloudflare server location (IATA code, city, country)
- With `--udp`: packet loss, split into upload and download

Here is an example of cf_speedtest running on an [AWS m5zn.6xlarge instance](https://aws.amazon.com/blogs/aws/new-ec2-m5zn-instances-fastest-intel-xeon-scalable-cpu-in-the-cloud/) (advertised as 50Gbit capable):

[![asciicast](https://asciinema.org/a/ujPEsr7KuGkNtcF7MGzemRO9z.svg)](https://asciinema.org/a/ujPEsr7KuGkNtcF7MGzemRO9z)

## Installation
```bash
$ cargo install cf_speedtest
```

## Usage
```bash
$ cf_speedtest          # TCP (HTTPS) speed test
$ cf_speedtest --udp    # UDP speed test
```

### Options
| Flag | Description | Default |
|------|-------------|---------|
| `--download-threads` | Number of download threads | 8 |
| `--upload-threads` | Number of upload threads | 8 |
| `-d`, `--download-only` | Only run the download test | |
| `-u`, `--upload-only` | Only run the upload test | |
| `--bytes-to-download` | Bytes per download request | 100MB |
| `--bytes-to-upload` | Bytes per upload request | 50MB |
| `--test-duration-seconds` | Duration of each upload/download test | 12 |
| `--format` | Output format: `json` or `csv` | human-readable |
| `--no-header` | Omit the header row from CSV output | |
| `--server` | Base URL of the speed test server | `https://speedtest.obscenegaming.net` |
| `--cipher` | TLS cipher: `auto`, `chacha20` or `aes128`. `auto` times both on this CPU at startup (8 ms, in the background) and uses the faster for the test | `auto` |
| `--udp` | Run the speed test over UDP instead of TCP | |
| `--udp-server` | `host:port` of the UDP test server | `speedtest-udp.obscenegaming.net:443` |
| `--udp-streams` | UDP flows to use, 1–64 | scales with the rate |
| `--udp-rate` | UDP target rate in Mbit/s, both directions | found automatically |

The default `--server` serves the same API as Cloudflare's own speed test. Use `--server https://speed.cloudflare.com` for the official endpoint, which may rate-limit aggressive clients with HTTP 429.

### UDP mode (beta)
`--udp` replaces the normal TCP test with a UDP one:

- **Latency, jitter and packet loss** come from UDP probes rather than HTTP requests, shown as `Latency (UDP)`, `Jitter (UDP)` and `Packet Loss (UDP)`, with loss split into upload and download.
- **Rate search:** UDP has no congestion control, so cf_speedtest finds the rate itself. It starts at 10 Mbit/s and doubles every second until more than 1.5% of packets are lost or less than 85% of the target arrives, then runs the full test at 90% of the highest clean rate. Pass `--udp-rate` to skip the search and use a fixed rate.
- **Flows:** the number of UDP flows grows with the rate (about one per 40 Mbit/s down and 8 Mbit/s up, at most 64). `--udp-streams` fixes the count.
- `-d`, `-u`, `--test-duration-seconds` and `--format` work as usual, and the results table is labelled `UDP` instead of `TCP`.

The UDP server is a Cloudflare Worker behind a [Spectrum](https://developers.cloudflare.com/spectrum/) UDP application. Its source and wire format live in [`server/`](server/PROTOCOL.md).

### Structured output
```bash
# JSON output
$ cf_speedtest --format json

# CSV output (first run with header, then append without)
$ cf_speedtest --format csv > results.csv
$ cf_speedtest --format csv --no-header >> results.csv
```

Output includes: version, protocol (`tcp` or `udp`), timestamp, server IATA/city/country, user country, latency (ms), jitter (ms), and download/upload speeds in both bytes/sec and Mbit/s (median, average, 90th percentile).

With `--udp`, five fields follow: `packet_loss_pct`, `packet_loss_up_pct`, `packet_loss_down_pct`, `download_loss_pct` and `upload_loss_pct`.

## Building
cf_speedtest has **zero dependencies**: argument parsing, HTTP, TLS, Ctrl-C handling, UDP and local time are all hand-written on top of the Rust standard library.

```bash
$ cargo build --release
```

TLS is a small hand-written TLS 1.3 client: X25519 key exchange with ChaCha20-Poly1305 or AES-128-GCM, using the CPU's AES instructions where present (AES-NI + PCLMULQDQ on x86, the ARMv8 crypto extensions on ARM). It does not check server certificates, by design: a speed test only pushes and discards bytes, so there is nothing to protect.

## Disclaimers
- This tool is completely unofficial, Cloudflare can block this tool at any time if they wanted to (I suspect they won't, because they chill like that)
