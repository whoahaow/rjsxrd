> **Language:** [Русский](performance.md) · [English](performance.en.md)

# Optimizations and performance

## Concurrency

| Operation | Mechanism | Threads |
|----------|----------|---------|
| URL download | ThreadPoolExecutor | **50** (configurable) |
| File writing | ThreadPoolExecutor | 8 |
| Config filtering | ProcessPoolExecutor | 8* |
| Xray verification | Shared Xray + async curl_cffi | **200** ping requests per chunk (`XRAY_BATCH_PING_CONCURRENCY`, 10-1000) |
| TCP ping | asyncio | up to 300 (`VALIDATION_TCP_CONCURRENCY`) |

\* Number of CPUs.

**Chunks** run sequentially by default (`XRAY_BATCH_PROCESSES=1`); one Xray serves up to `XRAY_BATCH_SIZE=200` configs.

### ExecutorCache — thread pool caching

All ThreadPoolExecutors go through `ExecutorCache` (`utils/executor_cache.py`):

- **lazy initialization** — pools are created on first use and reused in all subsequent calls
- **WSL detection** — automatic reduction of workers on WSL (to `default/2`) to prevent the vmmem memory leak
- **Memory adaptation:**
  - `< 2 GB`: 2 workers
  - `2-4 GB`: 4 workers
  - `> 4 GB`: full amount
- **atexit termination** — all pools are correctly closed on exit

Executor types:

| Name | Workers | Purpose |
|-----|---------|------------|
| `file_io` | 8 | Parallel chunk writing |
| `network_io` | 50 | URL download |
| `cpu_bound` | CPU count | Filtering via ProcessPoolExecutor |
| `regex` | 8 | `filter_secure_configs()`, SNI/CIDR |

**Processes vs Threads:**
- `filter_secure_configs()` uses ProcessPoolExecutor (CPU-bound — hash, base64, JSON checks)
- Other operations — ThreadPoolExecutor (I/O-bound — network, disks, regex under the GIL)

Environment variables for tuning:

```bash
VALIDATION_TCP_CONCURRENCY=200
FETCH_TIMEOUT=4               # HTTP request timeout (default 90)
FETCH_MAX_ATTEMPTS=1          # URL fetch attempts (default 3)
MAX_WORKERS=80                # Parallel URL downloads (default 50)
```

## Caching

- **DNS:** 60-second TTL, lock-free, aiodns resolver
- **Dedup key:** `lru_cache` on `_get_dedup_key()` — avoids re-parsing URLs
- **HTTP:** Connection pooling in curl_cffi sessions (keep-alive)

## Network optimizations

- **curl_cffi** instead of `requests` — 2-3x faster, TLS impersonation (Chrome 124), bypasses anti-bot systems
- **SOCKS5** format `socks5://` for curl_cffi
- **Remote DNS** via `socks5h://` — prevents DNS leaks
- **Chrome User-Agent** for compatibility with sources

## Resource management

- **Ports:** dynamic allocation, availability check, ranges 20000-24999
- **Processes:** signal handlers + atexit + psutil (guaranteed cleanup)
- **Logs:** aggressive spam filtering of Xray logs
- **Temporary files:** `tempfile.mkstemp()` + `chmod 0600` (owner only)
- **Timeouts:** `VALIDATION_TCP_TIMEOUT=3s`, `VALIDATION_HTTP_TIMEOUT=5s`, `XRAY_STARTUP_TIMEOUT=3s`
- **Circuit breaker:** 5 errors in a row → 60 s recovery (`CIRCUIT_BREAKER_FAILURE_THRESHOLD=5`, `CIRCUIT_BREAKER_RECOVERY_TIMEOUT=60`)
- **Retry:** 2 attempts per config (Xray), 5 attempts per GitHub upload (exponential delay from 0.5 s)

### DNS cache

`DNS_CACHE_TTL_SECONDS=60` — lock-free implementation via `aiodns`. No locks, 60-second TTL for dynamic IPs.

### Xray ports

| Range | Purpose |
|----------|------------|
| 20000-21999 | Batch testing (2000 ports) |
| 22000-23999 | Proxy chains (dialerProxy) |
| 24000-24999 | Persistent proxies |

Ports are allocated from the 20000-21999 range after one snapshot of busy TCP ports (`psutil`) with monotonic selection below the platform limit; bind-probe fallback is used when the snapshot is unavailable. `XRAY_PORT_MAX_ATTEMPTS=10` bounds the scan margin.

### Batch verification (Shared Xray)

Verification always runs through shared-Xray chunks: one Xray process serves up to `XRAY_BATCH_SIZE` configs through N SOCKS inbounds (v2rayN-style), so 1000 configs mean 5 processes at the default of 200 instead of 1000 per-config launches. With sequential chunks, peak memory is one process (~50MB).

**How it works:**
- Configs are chunked by `XRAY_BATCH_SIZE` (default 200; range 50-2000)
- With `XRAY_BATCH_PROCESSES=1` chunks run sequentially; a larger value uses a process pool
- Each chunk runs one Xray with N inbounds; readiness waits for the first and last inbound port
- Pings run asynchronously through `curl_cffi` and `socks5h://` (remote DNS); per-chunk concurrency is `XRAY_BATCH_PING_CONCURRENCY` (default 200, range 10-1000)
- A startup crash caused by a poison config no longer drops the chunk: `xray run -test` isolates the bad URL in O(log N), followed by recursive bisection and single-config isolation for small slices
- Xray stdout/stderr go to a temp file instead of pipes, so long output cannot block the process

**Configuration (environment variables):**

```bash
XRAY_BATCH_SIZE=200                 # Configs per one Xray (50-2000)
XRAY_BATCH_PROCESSES=1              # Parallel Xray processes (usually 1)
XRAY_BATCH_PING_CONCURRENCY=200     # Async ping requests inside one chunk (10-1000)
XRAY_BATCH_STARTUP_DELAY_MS=200     # Delay before ping (50-5000ms, default 200)
XRAY_BATCH_PORT_RANGE_SIZE=2000     # Port range per chunk (100-5000)
```

## SmartETA

A smart time estimator for batch testing.

**Problem:** fast configs finish first, the global average speed is overestimated, and the standard ETA constantly shows less than the real time.

**Solution:**
1. **Three-component estimate** — max of three: sliding window (fast reaction), global speed (stable), EMA of config durations (independent of the order)
2. **Duration EMA** — exponential moving average, updated on each config (not only per batch). Adapts to the current distribution of fast/slow
3. **Timeout floor** — a physical limit: `ceil(remaining / concurrency) * timeout` (without discount)
4. **Dynamic window** — size `max(500, min(total // 10, 5000))`, scales to 30k-100k configs

## Benchmarks

Typical times for ~10000 configs (Ubuntu):

| Phase | Time |
|------|-------|
| URL download (50 workers) | 10-30 s |
| Creating all.txt (deduplication) | 5-10 s |
| SNI/CIDR filtering (32 chunks) | 5-15 s |
| Xray verification (300 concurrent) | 60-120 s |
| Split by protocols | 5-10 s |
| Upload to GitHub | 20-40 s |
| **Total** | **2-5 min** |
