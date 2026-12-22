> **Language:** [Русский](cli-reference.md) · [English](cli-reference.en.md)

# CLI reference

## Syntax

```bash
python main.py [OPTIONS]
```

## Flags

### Execution modes

| Flag | Description |
|------|----------|
| `--dry-run` | Download and process configs locally, without uploading to GitHub |
| `--use-git` | Use git commands instead of the GitHub API (for GitHub Actions) |

### Output file management (feature flags)

These flags override the values from `config/settings.py` for one run (without changing the file):

| Flag | Description |
|------|----------|
| `--enable-default-files` | Generate default/ (1.txt, all.txt, all-secure.txt) |
| `--disable-default-files` | Skip default/ generation |
| `--enable-bypass-unsecure` | Generate bypass-unsecure/ |
| `--disable-bypass-unsecure` | Skip bypass-unsecure/ |
| `--enable-protocol-split` | Generate split-by-protocols/ |
| `--disable-protocol-split` | Skip split-by-protocols/ |
| `--enable-tg-proxy` | Generate tg-proxy/ |
| `--disable-tg-proxy` | Skip tg-proxy/ |
| `--publish-raw-files` | Upload /raw/ subfolders |
| `--no-publish-raw-files` | Don't upload /raw/ subfolders |
| `--enable-auto-remove-dead-urls` | Enable auto-removal of dead URLs from URLS.txt and servers.txt |
| `--disable-auto-remove-dead-urls` | Disable auto-removal (default) — never edit URLS.txt |
| `--dead-url-threshold=<N>` | Consecutive failure count before removal (default: 3) |

### Verification modes

| Flag | Description |
|------|----------|
| _(no flag)_ | Xray-core: launching a separate Xray process per config, HTTP test via SOCKS5. Maximum accuracy. |
| `--tcp-ping` | TCP ping: fast testing via a TCP connection to host:port. 10-20x faster than Xray. Implicitly enables `--skip-xray`. |
| `--skip-xray` | Skip verification — only raw files without testing |
| `--batch-mode` | Batch mode: one Xray per N configs (shared Xray, less RAM). Overrides XRAY_BATCH_MODE. |
| `--single-mode` | Single mode: one Xray per config (more isolation). Overrides XRAY_BATCH_MODE. |

**Comparison of verification modes:**

| Mode | Accuracy | Time (for ~700 configs) | Dependencies |
|-------|----------|--------------------------|-------------|
| Xray-core (default) | High | 60-120 s | Xray-core binary |
| `--tcp-ping` | Medium | ~5 s | None |
| `--skip-xray` | None | 0 s | None |

### Proxy

| Flag | Description |
|------|----------|
| `--proxy=<URL>` | A single proxy for the whole generator. Format: `vless://`, `socks5://`, etc. |
| `--proxy-chain=<URL1,URL2,URL3>` | Proxy chain (minimum 2). Comma-separated, without spaces. |
| `--no-proxy-check` | Disable proxy detection and verification. |

### Debugging

| Flag | Description |
|------|----------|
| `--verbose` | Verbose log: shows skipped configs, filtering details |

## Examples

```bash
# Local testing
python main.py --dry-run

# Quick check without Xray
python main.py --tcp-ping --dry-run

# Full run with upload
python main.py --use-git

# Through your own proxy
python main.py --proxy="vless://uuid@host:443?security=tls&..."

# Chain of two proxies
python main.py --proxy-chain="vless://hop1@a.com:443,vless://hop2@b.com:443"

# Without proxy, verbose log
python main.py --dry-run --no-proxy-check --verbose
```

## Environment variables

All variables can be set via the `.env` file in the project root (see `.env.example`).

| Variable | Default | Description |
|------------|-----------|----------|
| `GITHUB_TOKEN` | — | GitHub token with repo access (from `.env`) |
| `REPO_NAME` | whoahaow/rjsxrd | Repository for upload (from `.env`) |
| `TELEGRAM_BOT_TOKEN` | — | Bot token for notifications (from `.env`) |
| `MAX_WORKERS` | 50 | Number of threads for downloads |
| `FETCH_TIMEOUT` | 90 | HTTP request timeout (s) |
| `FETCH_CONNECT_TIMEOUT` | 10 | HTTP connect timeout (s) |
| `FETCH_LOW_SPEED_LIMIT` | 5120 | Minimum transfer speed before stall abort (bytes/s, 0 disables) |
| `FETCH_LOW_SPEED_TIME` | 15 | Seconds below `FETCH_LOW_SPEED_LIMIT` before aborting |
| `FETCH_MAX_ATTEMPTS` | 3 | Number of URL fetch attempts |
| `ALLOW_TLS_DOWNGRADE` | 0 | Restores the old downgrade ladder: attempt 2 without the certificate check, attempt 3 over plaintext HTTP. Off by default — every attempt sends the URL as it is spelled, with the certificate checked when it is https, and a source reachable only without verification is lost and ages out like any unreachable one |
| `FETCH_PRIVATE_ALLOWLIST` | — | Permitted private destinations, comma-separated: an IP literal, a CIDR, a bracketed v6 address (`[::1]`, `[::1]:1080`), `host` or `host:port`. An entry that covers a whole address family (`0.0.0.0/0`, `::/0`) is refused at load with the entry named — it does not extend the guard, it switches it off |
| `VALIDATION_TCP_CONCURRENCY` | 300 | TCP ping concurrency |
| `VALIDATION_HTTP_CONCURRENCY` | 20 | HTTP check concurrency |
| `VALIDATION_MAX_WORKERS` | 200 | Maximum verification threads |
| `ASYNC_CONCURRENCY_WIN32` | 50 | Xray concurrency on Windows |
| `ASYNC_CONCURRENCY_LINUX` | 300 | Xray concurrency on Linux |
| `VALIDATION_TCP_TIMEOUT` | 3 | TCP connection timeout (s) |
| `VALIDATION_HTTP_TIMEOUT` | 5 | HTTP request timeout (s) |
| `XRAY_BATCH_MODE` | single | Testing mode: single or batch |
| `XRAY_BATCH_SIZE` | 200 | Configs per one Xray in batch mode (50-2000) |
| `XRAY_BATCH_PROCESSES` | 1 | Parallel Xray processes in batch mode |
| `XRAY_BATCH_PING_CONCURRENCY` | 200 | Async ping requests inside one chunk (10-1000) |
| `XRAY_BATCH_STARTUP_DELAY_MS` | 1000 | Delay before ping after Xray starts (ms) |
| `XRAY_BATCH_PORT_RANGE_SIZE` | 2000 | Port range per chunk in batch mode |
