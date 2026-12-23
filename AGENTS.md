# AGENTS.md - AI Coding Agent Instructions for rjsxrd

## Project Overview

**rjsxrd** is an automatically updated collection of public VPN configurations (V2Ray/VLESS/Trojan/VMess/Reality/Shadowsocks/Hysteria2/TUIC). The project generates and maintains config files that update every hour via VPS cron (primary) and every 2 days via GitHub Actions (fallback).

**Key Features:**
- Automatic config verification via Xray-core (sorted by ping speed)
- Two-tier file system: Raw files (`/raw/`) + Verified files (tested & sorted)
- Security filtering (removes insecure configs with `allowInsecure`, weak ciphers, etc.)
- SNI/CIDR filtering for mobile whitelist bypass
- Telegram proxy scraping and verification (MTProto/SOCKS5)
- Protocol-specific file splitting
- Proxy chain support (--proxy-chain flag)
- Parallel processing with platform-aware concurrency

---

## Quality Gates (Mandatory Before Push)

All CI quality gates (`.github/workflows/ci.yml`) are blocking. Every AI coding agent **MUST run `./scripts/gates.sh` locally before committing or pushing**:

```bash
# Run all 5 gates matching CI (format, lint, types, tests+coverage, dependency audit):
./scripts/gates.sh

# Auto-format and apply lint fixes before validating:
./scripts/gates.sh --fix

# Fast mode during active development (format, lint, types, unit tests; skips slow coverage/audit):
./scripts/gates.sh --fast
```

> **Windows / Git Bash:** Always run via bash: `& "C:\Program Files\Git\bin\bash.exe" -c "./scripts/gates.sh"`.

### What `./scripts/gates.sh` checks:
1. **Format check:** `ruff format --check .` (auto-fixed with `--fix`)
2. **Lint check:** `ruff check .` (auto-fixed with `--fix`)
3. **Type check:** `cd source && python -m mypy .`
4. **Unit & integration test suite + coverage:** `cd source && pytest --cov=. --cov-report=term-missing -q --cov-config=../pyproject.toml` (in `--fast` mode: `pytest -m unit -q`)
5. **Dependency audit:** `pip-audit -r source/requirements-dev.txt`

**Rules:**
- Never commit or push without running `./scripts/gates.sh` (or `./scripts/gates.sh --fast` for quick checkpoints) first.
- If code touches tested components or counts, ensure `test_docs_figures.py` passes (sync doc figures).
- Do not bypass or disable gates. Fix defects at the source.

---

## Repository Structure

```
rjsxrd/
├── githubmirror/           # Generated config files (output)
│   ├── default/            # Main configs (1.txt, 2.txt, all.txt, all-secure.txt)
│   ├── bypass/             # SNI/CIDR filtered configs (secure only)
│   │   ├── raw/            # Untested configs
│   │   └── bypass-all.txt  # Verified, sorted by ping
│   ├── bypass-unsecure/    # SNI/CIDR filtered (includes insecure)
│   │   ├── raw/
│   │   └── bypass-unsecure-all.txt
│   ├── split-by-protocols/ # Protocol-specific files
│   │   ├── vless.txt, vless-secure.txt
│   │   ├── vmess.txt, vmess-secure.txt
│   │   └── ... (trojan, ss, ssr, tuic, hysteria, hy2)
│   └── tg-proxy/           # Telegram proxies
│       ├── all.txt, MTProto.txt, socks.txt
├── qr-codes/               # PNG QR codes for mobile import
├── source/                 # Python source code
│   ├── data/               # Persistent URL stats (gitignored, local only)
│   ├── main.py             # Entry point (orchestration, CLI args)
│   ├── config/
│   │   ├── settings.py     # Global settings, URLs, tokens (includes constants that were in constants.py pre-refactor)
│   │   ├── URLS.txt        # Source URLs (sections: default, extra_bypass, yaml, telegram)
│   │   ├── servers.txt     # Manual VPN servers to add
│   │   ├── tg_proxies.txt  # Manual Telegram proxies
│   │   ├── whitelist-all.txt      # SNI domains for bypass
│   │   └── cidrwhitelist.txt      # CIDR IPs for bypass
│   ├── fetchers/
│   │   ├── fetcher.py             # HTTP fetcher (curl_cffi)
│   │   ├── destination_guard.py   # Destination guard: public-address check, NAT64/6to4 unwrapping, the allowlist
│   │   ├── daily_repo_fetcher.py  # Daily-updated repo scraper
│   │   ├── yaml_converter.py      # Clash/Surge YAML → VPN URLs
│   │   ├── telegram_proxy_scraper.py  # MTProto/SOCKS5 extractor
│   │   ├── sstap_scraper.py       # sstap.org node real-time scrape
│   │   └── upstream_aggregator.py # yudou226.top + guidongone dynamic configs
│   ├── processors/
│   │   ├── config_processor.py        # Pipeline orchestration (ConfigPipeline class)
│   │   └── telegram_proxy_processor.py # Telegram proxy processing
│   ├── utils/
│   │   ├── config_helpers.py    # Helper utilities (extracted from config_processor)
│   │   ├── curl_import.py       # Shared curl_cffi import (single source of truth)
│   │   ├── file_utils.py          # File ops, SNI/CIDR, protocol helpers
│   │   ├── security_filter.py     # has_insecure_setting() + cipher sets (SS_XRAY_CIPHERS/SS_WEAK_CIPHERS)
│   │   ├── vpn_config.py          # VPNConfig typed dataclass hierarchy
│   │   ├── managed_process.py     # ManagedProcess for subprocess lifecycle
│   │   ├── process_registry.py    # Unified ProcessRegistry (replaces 3 old registries)
│   │   ├── config_tagger.py       # ConfigTagger for single-pass protocol/source tagging
│   │   ├── psutil_available.py    # Shared psutil import (single source of truth)
│   │   ├── telegram_notifier.py   # Telegram bot notifications (start/success/error)
│   │   ├── system_specs.py        # SystemSpecs — auto-detect RAM/CPU/cgroups at startup
│   │   ├── protocol_parsers.py    # Standalone protocol parsers (extracted from xray_tester)
│   │   ├── xray_tester.py         # Xray-core concurrent testing
│   │   ├── simple_tester.py       # TCP ping (asyncio, no Xray needed)
│   │   ├── smart_eta.py           # Smart ETA (sliding window, timeout floor, batch drain)
│   │   ├── logger.py              # Thread-safe logging
│   │   ├── progress.py            # Consolidated tqdm import (single try/except)
│   │   ├── executor_cache.py      # ThreadPoolExecutor pooling with WSL-aware sizing
│   │   ├── fetch_outcomes.py      # Shared fetch-outcome vocabulary (the refusal and run-condition markers)
│   │   ├── bypass_builder.py       # Bypass config verification pipeline
│   │   ├── file_writer.py          # Config file writing helpers
│   │   ├── url_payload.py          # One rule for where a base64 payload stops: the remark and query tail
│   │   ├── xray_batch.py           # BatchRunner for concurrent Xray testing
│   │   ├── xray_batch_ops.py       # Async batch ping engine and poison isolation
│   │   ├── xray_compat.py          # Configs xray cannot load, refused before verification (rules read at v26.12.22)
│   │   ├── xray_helpers.py         # Pure helper functions for Xray testing
│   │   ├── xray_stream_settings.py   # streamSettings section builders shared by the parsers and the verifier
│   │   ├── ip_verifier.py         # IP verify + proxy setup (single+chain), merged from ip_checker
│   │   ├── proxy_detector.py      # Auto-detect active proxies
│   │   ├── proxy_monitor.py       # Background proxy chain health monitoring
│   │   ├── resource_monitor.py    # CPU/RAM/network tracking
│   │   ├── download_xray.py       # Xray binary installer
│   │   ├── url_stats.py           # URL fetch & config yield statistics (typed @dataclass schema)
│   │   ├── url_payload.py          # Where a base64 payload stops: the remark/query tail cut shared by every decoder
│   │   ├── health_check.py        # Pre-run internet/Xray/GitHub API health check
│   │   ├── _sni_worker.py         # SNI/CIDR filter chunk worker (internal)
│   │   ├── github_handler.py      # GitHub API uploads
│   │   ├── git_updater.py         # Git commits (Actions mode)
│   │   └── git_auto_cleaner.py    # Auto squash auto commits at HEAD before new ones
│   ├── scripts/
│   │   ├── purge_dead_urls.py      # Remove dead URLs from URLS.txt
│   │   ├── purge_stale_urls.py     # Remove stale URLs (by git timestamp)
│   │   ├── analyze_url_stats.py    # URL statistics analysis
│   │   ├── benchmark_configs.py    # Xray/TCP ping benchmarking (--mode xray|tcp)
│   │   ├── test_telegram_proxies.py # Proxy testing
│   │   └── setup-vps.sh           # VPS setup script
│   ├── tests/
│   │   ├── conftest.py            # Pytest fixtures
│   │   ├── test_config_processor.py
│   │   ├── test_config_tagger.py
│   │   ├── test_content_sniffing.py
│   │   ├── test_content_sniffing.py
│   │   ├── test_docs_figures.py
│   │   ├── test_executor_cache.py
│   │   ├── test_extract_host_port.py
│   │   ├── test_fetch_guard_scope.py
│   │   ├── test_fetch_posture.py
│   │   ├── test_fetch_run_conditions.py
│   │   ├── test_fetcher.py
│   │   ├── test_fetcher_unit.py
│   │   ├── test_file_utils.py
│   │   ├── test_git_auto_cleaner.py
│   │   ├── test_git_updater.py
│   │   ├── test_github_handler.py
│   │   ├── test_health_check.py
│   │   ├── test_ip_checker.py
│   │   ├── test_ip_verifier.py
│   │   ├── test_logger.py
│   │   ├── test_main.py
│   │   ├── test_managed_process.py
│   │   ├── test_module_size.py
│   │   ├── test_pipeline_e2e.py
│   │   ├── test_process_registry.py
│   │   ├── test_progress.py
│   │   ├── test_protocol_parsers.py
│   │   ├── test_proxy_monitor.py
│   │   ├── test_purge_stale_urls.py
│   │   ├── test_remark_invariance.py
│   │   ├── test_remark_invariance.py
│   │   ├── test_scripts_import.py
│   │   ├── test_security_filter.py
│   │   ├── test_simple_tester.py
│   │   ├── test_smart_eta.py
│   │   ├── test_stream_settings_builders.py
│   │   ├── test_telegram_proxy_processor.py
│   │   ├── test_telegram_proxy_scraper.py
│   │   ├── test_telegram_proxy_verifier.py
│   │   ├── test_url_stats.py
│   │   ├── test_vpn_config.py
│   │   ├── test_xray_batch.py
│   │   ├── test_xray_compat_filter.py
│   │   ├── test_xray_tester.py
│   │   └── test_yaml_converter.py
│   └── requirements.txt
├── docs/                   # Documentation (user, operation, development — see docs/readme.md)
├── .github/workflows/
│   └── frequent_update.yml # GitHub Actions (every 2 days)
├── pyproject.toml          # Project config (ruff, mypy, pytest)
├── README.md
└── AGENTS.md              # This file
```

---

## Core Architecture

### Pipeline Flow

```
1. DOWNLOAD PHASE (parallel fetching)
   ├─ Fetch from URLS.txt (default section) → all_configs
   ├─ Fetch from URLS.txt (extra_bypass section) → extra_bypass_configs
   ├─ Fetch from URLS.txt (yaml section) → convert YAML → VPN URLs
   ├─ Fetch from daily-updated repo → daily_configs
   ├─ Load manual servers → manual_configs
   ├─ URLStats.record_fetch() per URL (persistent across runs)
   └─ Scan content for Telegram proxies → mtproto_proxies, socks5_proxies

2. DEFAULT FILES GENERATION
   ├─ create_numbered_default_files() → 1.txt, 2.txt, ... (by source)
   ├─ create_all_configs_file() → all.txt (deduplicated)
   └─ create_secure_configs_file() → all-secure.txt (security-filtered)

3. BYPASS FILES GENERATION
   ├─ apply_sni_cidr_filter() → sni_cidr_filtered
   ├─ Add extra bypass configs (no SNI/CIDR filter)
   ├─ Deduplicate + security filter
   ├─ URLStats.record_config_yield() per source (raw + secure counts)
   └─ Create raw files (bypass-all-raw.txt in /raw/)

4. PROTOCOL SPLITTING
   ├─ Classify by protocol (vless, vmess, trojan, ss, ssr, tuic, hysteria, hy2)
   ├─ Create secure variants (filter insecure)
   └─ Create unsecure variants (all configs)

5. TELEGRAM PROXY PROCESSING
   ├─ Merge scraped + manual proxies
   ├─ Verify and sort by latency
   └─ Create all.txt, MTProto.txt, socks.txt

6. PRE-VERIFY UPLOAD (API mode only)
   ├─ Upload all generated files immediately (default, raw, protocols, tg proxies)
   └─ Users see partial results within seconds, not minutes

7. VERIFICATION + PROGRESSIVE UPLOAD
   ├─ verify_config_file() → Xray-core verification (batches of 300)
   ├─ Every 300 working configs:
   │   ├─ Write bypass-N.txt (bypass-1.txt, bypass-2.txt, ...)
   │   ├─ Upload immediately to GitHub
   │   └─ Same for bypass-unsecure-N.txt
   ├─ URLStats.record_verified_yield() per source (via reverse mapping)
   └─ After all raw files: catch-up progressive write for accumulated results

8. FINAL UPLOAD (API mode only)
   ├─ Upload bypass-all.txt, bypass-unsecure-all.txt (full sorted list)
   ├─ Upload URLS.txt, servers.txt (auto-cleanup persistence)
   └─ Progressive files are overwritten with final sorted versions

9. GIT MODE (Actions, fallback)
   └─ Single commit + push of all file_pairs at the end
```

### Key Modules

#### `main.py` - Entry Point
- Parses CLI args: `--dry-run`, `--skip-xray`, `--tcp-ping`, `--use-git`, `--no-proxy-check`, `--proxy=<url>`, `--proxy-chain=<urls>`, `--verbose`
- Plus 10 feature-flag overrides: `--enable-default-files`, `--disable-default-files`, `--enable-bypass-unsecure`, `--disable-bypass-unsecure`, `--enable-protocol-split`, `--disable-protocol-split`, `--enable-tg-proxy`, `--disable-tg-proxy`, `--publish-raw-files`, `--no-publish-raw-files`
- Manages proxy setup (single, chain, auto-detect)
- Calls `process_all_configs()` via `ConfigPipeline` class from config_processor
- **Progressive upload**: In API mode, creates `upload_fn` that calls `GitHubHandler.upload_file()` and passes it into the pipeline for pre-verify + during-verify uploads
- Handles signal handlers for graceful shutdown (stop monitors → cleanup via ProcessRegistry → exit)
- Activates ResourceMonitor for CPU/RAM/network tracking with end-of-run report
- Runs health check (internet, Xray, GitHub API) before starting, and logs the xray binary's version against `RULES_VERIFIED_AGAINST` — the release the compat rules were read from

#### `processors/config_processor.py` - Pipeline Orchestrator
- `download_all_configs()` - Parallel fetching from all sources
- `create_numbered_default_files()` - Source-specific files
- `create_all_configs_file()` - Merged unique configs
- `create_secure_configs_file()` - Security-filtered configs
- `apply_sni_cidr_filter()` - SNI/CIDR whitelist filtering
- `create_working_config_files()` - Xray verification & sorting
- `create_protocol_split_files()` - Protocol-specific outputs
- `process_all_configs()` - Main orchestration function (accepts `upload_fn` for progressive upload)
- `ConfigPipeline.run()` - 11-stage pipeline (download → defaults → bypass raw → bypass-unsecure raw → protocol split → tg proxy → file pairs → config sources → pre-verify upload → verify → verified unsecure → report)

#### `utils/file_utils.py` - Core Utilities
- `apply_sni_cidr_filter()` - SNI/CIDR whitelist filtering
- `extract_host_port()` - Extract (host, port) from any protocol URL (vless, vmess, trojan, ss, ssr, hysteria, hysteria2, tuic). Both `ss://` encodings are read — including the SIP003 form whose `method:password@host:port` sits inside one base64 token with no `@` in the URL — and an IPv6 host comes back **unbracketed**, because `ipaddress.ip_address()` and the TCP ping both refuse `[2001:db8::1]`. A port the config does not state (`"443,8443"`, `0`, `99999`) answers `None` rather than raising: one escaping `ValueError` costs a whole file, because `verify_config_file` catches it around the entire pass
- `deduplicate_configs()` - Remove duplicates ignoring the name/remark and nothing else: `_get_dedup_key()` keys on address + credential + transport, because the userinfo is where the VLESS id and the Trojan password live and dropping it merged every user of one server into whichever line arrived first
- `prepare_config_content()` - Normalize & split glued configs
- `is_valid_vpn_config_url()` - Validate protocol format

#### `utils/security_filter.py` - Security Filtering
- `has_insecure_setting()` - Security check for all protocols (cached via lru_cache)
- `filter_secure_configs()` - Parallel security filtering via ProcessPoolExecutor
- `SS_XRAY_CIPHERS`/`SS_WEAK_CIPHERS`/`SS_PLAINTEXT_CIPHERS` + `is_xray_cipher()` + `extract_ss_credentials()` - the cipher allowlist xray's loader defines, the names flagged insecure, and the one decoder every consumer reads a Shadowsocks/SSR method through: all four encodings, including `ss://base64(method:password@host:port)`, whose address sits inside the token so the URL carries no `@` (`SS_SECURE_CIPHERS` is the allowlist minus the plaintext pair)

#### `utils/system_specs.py` - System Auto-Detection
- `SystemSpecs.detect()` - Detect total RAM, CPU cores, WSL, container cgroup limits
- `safe_url_workers()` / `safe_tcp_workers()` / `safe_http_workers()` - Per-workload concurrency
- Cached instance via `get_specs()` — import-safe lazy initialization

#### `utils/protocol_parsers.py` - Standalone Protocol Parsers
- Extracted from `utils/xray_tester.py` to reduce god-module size
- Parsers: `parse_vless_to_outbound()`, `parse_vmess_to_outbound()`, `parse_trojan_to_outbound()`, `parse_shadowsocks_to_outbound()`, `parse_hysteria2_to_outbound()`, `parse_ssr_to_outbound()` — no hysteria v1 or TUIC parser: xray cannot load v1 and has no TUIC implementation
- **URL helpers**: `_clean_url_part()`, `_split_fragment_query()`, `_parse_user_host_port()` — extracted to shorten parsers (VLESS 97→33, Trojan 103→32 lines)
- The `streamSettings` blocks it emits are built by `utils/xray_stream_settings.py`, which the typed path in `vpn_config.py` shares the same shapes with
- Imported by xray_tester.py (`_url_to_outbound()` dispatches to these)
- Uses `is_xray_cipher()` from `security_filter.py` (single source of truth), and emits the method lowercased because xray matches the 2022 names case-sensitively

#### `utils/xray_stream_settings.py` - streamSettings Section Builders
- Split out of `protocol_parsers.py` when that file crossed the module-size ceiling: pure builders, no URL parsing
- `_make_stream_settings()`, `_make_tls_settings()`, `_make_reality_settings()`, `_make_ws_settings()`, `_make_grpc_settings()`, `_make_httpupgrade_settings()`, `_make_xhttp_settings()` — every key is one xray's `StreamConfig` reads at v26.3.27 (`wsSettings{path,host}`, `httpupgradeSettings{path,host}`, `xhttpSettings{path,host,mode}`, `realitySettings{serverName,fingerprint,publicKey,shortId}`); a `host` inside a `headers` map is the deprecated shape and is not emitted
- `apply_tls_fragment()` — the one the verifier calls, not a URL parser: it attaches the `finalmask.tcp` stage that makes `ENABLE_FRAGMENT` real
- `_WS_NAMES` / `_XHTTP_NAMES` — the transport aliases `TransportProtocol.Build()` resolves to one protocol. Dispatching on the literal `"ws"` instead sent `type=websocket` out with no `wsSettings`, so the path and host never reached the handshake
- `vmess_security()` — a vmess object writes its transport as `"tls"`, `"none"`, a bare JSON `true`, or `"reality"`. `StreamConfig` matches `security` against a string, so the boolean arriving as `true` was `Unknown security "true"` — a load failure
- `xray_fingerprint()` (in `xray_helpers.py`) resolves the `fp=` value, because xray aborts the config load on a fingerprint it cannot resolve

#### `utils/smart_eta.py` - Smart ETA Estimator
- `SmartETA` class — 3-way estimate (window rate, global rate, EMA duration) + timeout floor
- Designed for 30k-100k configs at 150-300 concurrency
- `record_completion()` — call per config tested, tracks duration and updates EMA
- `eta` — remaining time in seconds, conservative (max of all 3 estimates)
- `description` — formatted ETA string (`"32s"` / `"2.1m"` / `"1.3h"`)
- Timeout floor: `ceil(remaining/concurrency) * timeout` prevents optimistic ETA early on
- EMA of per-config duration updates every completion (not just per batch)
- Window size scales with total: `max(500, min(total//10, 5000))`
- Injected into all testers: XrayTester (async+sync), SimpleTester, TelegramProxyVerifier

#### `utils/url_payload.py` - Where a Base64 Payload Stops
- `base64_payload(url)` - the URL up to its first `#` or `?`, whichever comes first
- `query_parameters(query)` - `parse_qs` with the parameter **names** folded, values untouched
- `decode_base64_token(token)` - one token, urlsafe alphabet tried first
- Used by every decoder of the base64 forms (`vmess://`, `ssr://`, the encoded `ss://`): `file_utils` (host/port, dedup key), `security_filter` (the vmess verdict, the SSR cipher), `protocol_parsers` and `vpn_config` (both outbound builders)
- Not for `vless://`/`trojan://`: there the `?` introduces the parameters that *are* the configuration. Only the base64 forms may be cut, because neither `#` nor `?` is in a base64 alphabet
- **Why it exists:** the decoders are the lenient kind — `b64decode` discards characters outside its alphabet instead of raising. A node name appended as `#remark` was therefore folded into the payload before the padding was computed, and the corrupted decode cost five different answers for one node: no host for the SNI whitelist, no outbound for the verifier, no cipher for the allowlist, no `allowInsecure` for the security filter, and a dedup key made from the raw blob. Which nodes broke depended on the length of the leftover characters, so it looked intermittent

#### `utils/url_stats.py` - URL Statistics & Auto-Cleanup
- `URLStats` class with persistent JSON storage (`data/url_stats.json`)
- `record_fetch()` - Track fetch success/failure per URL (thread-safe)
- `record_config_yield()` - Track raw/secure config counts per source
- `record_verified_yield()` - Track verified config counts per source (reverse mapping)
- `record_config_verification()` - Track per-config health for servers.txt
- `get_dead_urls()` - URLs with 3+ consecutive fetch failures
- `get_dead_configs()` - servers.txt configs with 3+ consecutive verification failures
- `remove_dead_from_urls_txt()` / `remove_dead_from_servers_txt()` - Auto-cleanup
- `print_report()` - Console report at end of pipeline

#### `utils/xray_tester.py` - Xray-Core Testing
- `test_batch()` - Concurrent config testing
- `create_single_outbound_config()` - Single config Xray JSON
- `create_chain_config()` - Proxy chain Xray JSON (dialerProxy)
- `start_xray_instance()` - Launch Xray process (60-line orchestrator, delegates to extracted lifecycle methods)
- `_write_xray_config_file()` - Write config to secure temp file (extracted from start_xray_instance)
- `_launch_xray_process()` - Launch xray subprocess (extracted)
- `_is_xray_spam()` - Filter xray log spam (extracted)
- `_cleanup_config_file()` - Remove temp config file (extracted)
- `test_through_socks()` - HTTP ping through SOCKS
- **Protocol parsers** (dispatched from `_url_to_outbound()` to `protocol_parsers.py`):
  - `parse_vless_to_outbound()` - Full support (TLS, Reality, WS, gRPC, HTTPUpgrade)
  - `parse_vmess_to_outbound()` - TLS, WS, gRPC, HTTPUpgrade, XHTTP through the shared builder (`net: websocket`/`splithttp` are the aliases xray resolves); no h2 branch — xray removed that transport — and `tls: reality` is declined, because the reality field names in a vmess object are not agreed on between clients
  - `parse_trojan_to_outbound()` - Full support (TLS, Reality, WS, gRPC, HTTPUpgrade)
  - `parse_shadowsocks_to_outbound()` - Full support (AEAD only, weak ciphers rejected)
  - `parse_ssr_to_outbound()` - Limited (converted to Shadowsocks)
  - `parse_hysteria2_to_outbound()` - Hysteria2, as xray documents it: protocol `hysteria`, `version: 2`, TLS, finalmask obfuscation
  - TUIC: no parser — xray has no TUIC implementation, so the typed `parse_url()` returns None. Use sing-box
- **Security validation**:
  - Cipher allowlist applied by the parsers through `is_xray_cipher()` in `security_filter.py`
  - Empty password validation (Shadowsocks/SSR)
  - Plugin rejection (Shadowsocks) — `plugin=` is not supported by xray
  - Reality rejection when `sni` or `publicKey` is missing (VLESS, Trojan, VMess via the shared helper). Note what this is NOT: an empty TLS `sni` is never rejected — it falls back to the hostname
  - Insecure TLS is not handled here at all: `security_filter.has_insecure_setting()` routes those configs to the unsecure outputs, and `xray_compat.py` refuses Hysteria2 nodes that need verification off
  - Proxy outbound `settings.address` is checked with `is_blocked_proxy_address()` before it is added: literal IPs use `destination_guard.is_blocked_address()` (loopback, RFC1918, link-local/metadata, NAT64/6to4, IPv4-mapped), and local hostnames (`localhost`, `*.localhost`, `*.local`, `*.internal`, `ip6-localhost`, `ip6-loopback`) are refused without DNS lookups
  - Batch `mixed` inbounds set `udp: false` (verification only pings HTTP/TCP)
- Platform-aware concurrency (Linux: 300, Windows: 50)

#### `utils/xray_batch.py` - BatchRunner
- `BatchRunner` class — orchestrates concurrent/single-config tests from an XrayTester instance
- `test_batch()` - Concurrent config testing via async wrapper (sync fallback)
- `test_single_config()` - Single config test with retry
- `_run_single_config_test()` - Extracted test loop with progress tracking (extracted from inner closure)
- `_test_batch_single()` - Sync fallback path with ThreadPoolExecutor
- `_test_batch_shared_xray()` - Shared-xray chunks: sequential when `XRAY_BATCH_PROCESSES=1`, async ping, latency-sorted progress callbacks, returns `working + failed`
- `_process_single_chunk()` - One shared xray per chunk with first/last inbound readiness and startup-failure recovery
- `_recover_failed_start()` - `xray run -test` poison isolation, recursive bisection, and single-config fallback for small slices
- Owns ETA tracking, progress bars, and result aggregation

#### `utils/xray_batch_ops.py` - Async Batch Ping & Poison Isolation
- `ping_ports()` - Async curl_cffi engine with semaphore, fallback to one shared `xray_batch_ping` executor
- `partition_poison_urls()` - O(log N) config-syntax search for outbounds xray rejects
- `iter_chunk_results()` - bounded chunk pool with per-chunk deadline; timeouts become failed results
- `chunk_timeout_ceiling()` - Scaled wall-time bound per chunk

#### `utils/xray_helpers.py` - Xray Pure Helpers
- `wait_for_port()` / `wait_for_ports()` - Poll TCP ports until listening or timeout
- `snapshot_busy_tcp_ports()` / `allocate_ports()` - Busy-port snapshot and monotonic allocation below the platform limit
- `validate_config_syntax()` - `xray run -test -config` config-load check (no listening sockets)

#### `utils/bypass_builder.py` - Bypass Config Verification
- `verify_config_file()` - Xray/TCP verification of configs with optional progress callback
- `write_progressive_bypass_files()` - Write bypass-N.txt files from working set and upload (called every 300 working configs)
- `verify_and_write_bypass()` - Xray verification + sorted output for bypass files (supports progressive upload via callback)
- `verify_and_write_bypass_unsecure()` - Same for unsecure bypass variant
- `create_working_config_files()` - Entry point: orchestrates secure + unsecure verification with progressive upload
- Consolidated from duplicated logic in config_processor.py

#### `utils/file_writer.py` - Config File Writing
- `_write_config_chunk()` - Parallel worker for writing config chunks
- `_write_numbered_file()` - Write numbered split files
- `_write_protocol_file()` - Write protocol-specific files
- Extracted from config_processor.py to reduce god-module size

#### `utils/github_handler.py` - GitHub API
- `_GitHubClient` abstract protocol + `_PyGithubClient` (real) / `FakeGitHubClient` (test adapter)
- `upload_multiple_files()` - Parallel file uploads
- `upload_file()` - Single file upload with conflict resolution (409 retry) and content comparison
- Conflict resolution with exponential backoff
- Content comparison to avoid unnecessary commits

#### `utils/git_updater.py` - Git Commands
- `commit_and_push_files()` - Git-based updates (Actions mode)
- `pull()` with rebase, fallback to `reset --hard` on unstaged changes
- Retry loop: `pull --rebase` on push conflict instead of blind sleep
- Operations timeout at 60s
- Auto-squash auto commits via `git_auto_cleaner.squash_auto_commits()` before staging

#### `utils/git_auto_cleaner.py` - Auto Commit Cleanup
- `squash_auto_commits()` - Walk back from HEAD, squash contiguous `auto: update ...` commits into index via `git reset --soft`
- Only activates when 2+ auto commits at tip (single auto commit is left alone)
- Called from `GitUpdater.commit_and_push_files()` before `stage_files()` — zero boilerplate for callers
- Never touches other commit types (`fix:`, `feat:`, `chore:`, `merge:`, or old formats like `Update bypass-`, `update configs`)
- **Requires `fetch-depth: 0`** in GitHub Actions (full history) — updated in `frequent_update.yml`
- Idempotent — safe to call multiple times, no-op when nothing to squash

---

## Security Filtering (`has_insecure_setting()`)

### VMess
- `insecure`, `allowInsecure` = true/1/'true'/'1'
- `security`/`scy` = 'none'
- `alterId`/`aid` > 0 — the node is on the deprecated MD5 id-cycle. xray's `VMessAccount` reads only `id`/`security`/`experiments` from JSON, so the verifier ignores the value and connects with zero alter IDs; the rule is a judgement about the deployment, not about what the test does
- **Parser validation**: TLS requires non-empty SNI, h2 host array properly formatted

### VLESS
- `allowInsecure`, `insecure` in URL params
- `security=none`, unless paired with native Encryption (`encryption=mlkem768x25519plus.*`, which encrypts without TLS)
- `encryption=none` (without TLS/REALITY)
- **Parser validation**: Reality requires non-empty `sni` AND `publicKey`

### Trojan
- `allowInsecure`, `insecure` params
- **Parser validation**: omitted `security` defaults to TLS; a valid `security=reality` requires a 43-character `pbk`; HTTPUpgrade emits `httpupgradeSettings{path,host}`

### Shadowsocks
- **Module-level cipher sets** in `security_filter.py` — single source of truth, read through `is_xray_cipher()` by `protocol_parsers.py`, `vpn_config.py` and `xray_compat.py` (`xray_tester.py` imports none of it; it delegates to the parsers)
  - `SS_XRAY_CIPHERS` — the methods xray's loader accepts, spelled as the `cipherFromString` switch in `infra/conf/shadowsocks.go` matches them: `aes-128-gcm`, `aes-256-gcm`, `chacha20-poly1305`/`chacha20-ietf-poly1305`, `xchacha20-poly1305`/`xchacha20-ietf-poly1305`, the four `aead_*` aliases, and the three `2022-blake3-*` methods. `none`/`plain` are NOT in the switch (v26.12.22)
  - `SS_SECURE_CIPHERS` — `SS_XRAY_CIPHERS` minus `SS_PLAINTEXT_CIPHERS`; the loadable-and-actually-encrypted set
  - `SS_WEAK_CIPHERS` — the stream/legacy names flagged insecure: `rc4`, `des`, `rc4-md5`, `aes-*-cfb`, `aes-*-cfb8`, `aes-*-cfb1`, `aes-*-cfb-fast`, `aes-*-cfb-simple`, `aes-*-ctr`, `bf-cfb`, `camellia-*-cfb`, `cast5-cfb`, `des-cfb`, `idea-cfb`, `rc2-cfb`, `seed-cfb`, `salsa20`, `chacha20`, `xsalsa20`, `xchacha20`
- Anything outside the allowlist is `unknown cipher method` at **config load**, so `xray_compat.py` refuses it before verification instead of taking the batch chunk down with it
- `none` / `plain` are refused by xray's loader and flagged insecure by the security filter; `ssr://` plaintext methods are flagged too
- Parsers emit the lowercased method: xray looks the 2022 names up case-sensitively in `shadowaead_2022.List`
- Empty passwords REJECTED
- Plugins NOT supported (the parser returns None; nothing is logged)
- **2022 key length validation**: `2022-blake3-aes-128-gcm` requires 16-byte base64 key, `2022-blake3-aes-256-gcm` and `2022-blake3-chacha20-poly1305` require 32-byte base64 key. Multi-key `key1:key2` is accepted for AES-128/256 (each segment validated) and rejected for chacha20-poly1305 (upstream rejects multi-key there); wrong-length or empty segments are rejected.

### ShadowsocksR
- Parse SSR format, check encryption method
- **Converted to basic Shadowsocks** (protocol/obfs features lost; no warning is logged)
- Same cipher allowlist as Shadowsocks, reached through `extract_ss_credentials()`. The payload is urlsafe base64, so it is decoded by `decode_base64_token()` — reading it with the standard alphabet drops `-` and `_` instead of failing, and 90 of 600 generated payloads lost their cipher verdict that way, every one of them hiding `aes-256-cfb`. `aes-256-cfb` is what ssserver defaulted to, so most SSR nodes are refused verification for that reason alone
- Empty passwords REJECTED

### Hysteria2
- Outbound protocol name: `"hysteria"` — xray registers no `"hysteria2"` outbound
- `version: 2` asserted in both `settings` and `hysteriaSettings`; `infra/conf/hysteria.go` rejects anything else
- Auth token in `hysteriaSettings.auth`, SNI in `tlsSettings.serverName` (xray errors "tls config is nil" without `security: "tls"`)
- `obfs=salamander&obfs-password=…` maps to `streamSettings.finalmask.udp`, not to a transport
- `insecure=1` is usable only with a valid 32-byte (64 hex, colons ignored) `pinSHA256`: `security_filter.py` accepts that pair, while `xray_compat.py` refuses `insecure=1` without a valid pin and refuses malformed pins (xray removed `allowInsecure` in favour of `pinnedPeerCertSha256`)

### Hysteria v1
- **NOT supported by Xray-core** — `infra/conf/hysteria.go` returns "version != 2" while building the outbound, so a v1 config fails at xray startup rather than timing out
- Refused by `filter_xray_compatible()` before verification, and no parser is registered for it: a failed config load in batch mode costs every other config sharing the xray process
- Still published in the raw and protocol-split files — the filter gates verification, not collection

### TUIC
- **NOT supported by Xray-core** (parser returns `None` immediately)
- Use sing-box for TUIC configs

### General
- `verify=0`, `verify=false`
- `insecure=1/true/yes/on`
- Every parameter above is matched at a query boundary — `?` or `&` before the name, `&`/`#`/end after the value. Text inside a node's remark is not a setting, in either direction: see `docs/development/security-system.md`, "General"/"Parameter names" for why the search still covers the whole string

---

## SNI/CIDR Filtering

**Purpose:** Bypass mobile whitelists (Russia and similar regimes)

**Process:**
1. Load domains from `whitelist-all.txt` (hundreds: Avito, Yandex, Mail.ru, etc.)
2. Load CIDR ranges from `cidrwhitelist.txt`
3. Extract host/port from config
4. Check against the domain whitelist on the **label boundary** — the host must be a
   listed domain or a subdomain of one. The automaton answers for substrings, and a
   substring is not a domain: `xmail.ru` and `mail.ru.vps.example.net` both contain
   `mail.ru`, and a phone whose whitelist allows that domain lets neither through
5. Check the CIDR whitelist when the host is a literal IP
6. Filter non-matching configs

An extraction failure is silent in the worst way: a config whose host cannot be read
is not in the bypass files, but it is still in every other file, so it looks filtered
rather than lost. `extract_host_port()` has to understand every address encoding the
verifier understands, which is why the encoded `ss://` blob form is tested against it.

What the filter checks is the **connection address**, not the SNI the node will
actually send. A `vless://…@server.example:443?sni=www.cloudflare.com` presents
`www.cloudflare.com` on the wire and is reachable through a whitelist that lists it, yet
the filter judges `server.example` and can never admit it — while the reverse shape
(`sni=some.random.host`, address whitelisted) is kept. In the committed bypass corpus 0
of 2700 nodes had a whitelisted address domain and 1101 had a whitelisted `sni`, so the
filter's SNI half decides nothing today. Unchanged so far: which field decides bypass
eligibility changes what the `bypass/` files mean and how large they are, so it is a
decision rather than a fix.

**Result:**
- `bypass/` - Secure configs (security + SNI/CIDR filtered)
- `bypass-unsecure/` - All configs (SNI/CIDR filtered only)

---

## Proxy Chain Support

**Architecture:** v2rayN-style dialerProxy chaining in SINGLE Xray instance

```
App → Xray (:socks_port) → VLESS hop1 → dialerProxy → VLESS hop2 → Internet
```

**Requirements:**
- Minimum 2 proxies in chain
- All hops MUST use WebSocket (ws) or HTTPUpgrade + TLS
- Reality protocol does NOT work with dialerProxy

**Usage:**
```bash
python main.py --proxy-chain="vless://hop1,vless://hop2,vless://hop3"
```

**Implementation:** `utils/xray_tester.py:create_chain_config()`
- Reverses hop order for correct dialerProxy routing
- Validates transport on each hop
- Monitors connection stability (background thread, 30s checks)

---

## Performance Optimizations

### Parallel Processing
- **ThreadPoolExecutor** for downloads (50 workers default, env MAX_WORKERS to tune)
- **Parallel file writes** via ThreadPoolExecutor (8 workers)
- **Shared-Xray batch verification** — one xray process serves up to `XRAY_BATCH_SIZE` configs through N SOCKS inbounds; chunks run sequentially when `XRAY_BATCH_PROCESSES=1`

### Batch Mode (Shared Xray)
Verification always runs through shared-Xray chunks. One xray process carries up to `XRAY_BATCH_SIZE` configs via N SOCKS inbounds — **v2rayN-style** — so 1000 configs mean 5 processes at the default of 200 instead of 1000 one-per-config processes. Ports in each chunk are allocated from one busy-port snapshot, and a failed start is isolated rather than discarding the chunk.

**Settings** (all env-overridable, see `source/config/settings.py`):
- `XRAY_BATCH_SIZE` — max configs per shared xray (default 200, range 50-2000).
- `XRAY_BATCH_PROCESSES` — concurrent xray processes (default 1, must be 1 for stable operation).
- `XRAY_BATCH_PING_CONCURRENCY` — async HTTP pings inside one chunk (default 200, range 10-1000).
- `XRAY_BATCH_STARTUP_DELAY_MS` — delay after xray start before pinging (default 200ms, range 50-5000).
- `XRAY_BATCH_PORT_RANGE_SIZE` — port range per chunk (default 2000, range 100-5000). Must be ≥ XRAY_BATCH_SIZE × 2.

**Architecture (shared chunks):**
1. Configs are chunked by `XRAY_BATCH_SIZE`
2. With `XRAY_BATCH_PROCESSES=1` chunks run in a sequential loop; larger values use ThreadPoolExecutor with a scaled chunk timeout
3. Each chunk builds ONE xray config with N SOCKS inbounds (`create_multi_config()`); outbounds start with `block`/`blackhole` (no `direct`/`freedom` fallback) and ports are allocated monotonically below the platform limit from one busy-port snapshot
4. Each chunk starts ONE xray with stdout/stderr redirected to a temp file; readiness waits for the first and last inbound ports
5. Each chunk pings its profiles asynchronously via `curl_cffi.AsyncSession` and `socks5h://` with a semaphore capped by `XRAY_BATCH_PING_CONCURRENCY`
6. If shared xray fails startup, `xray run -test` isolates schema-poison URLs in O(log N); the chunk is bisected and small slices fall back to single-config isolation
7. Each chunk kills its xray and removes temp files; results are aggregated as `working + failed`, working sorted by latency

### Caching
- **DNS cache** with 60s TTL (lock-free, aiodns resolver)
- **Host/port extraction cache** to avoid reparsing
- **Connection pooling** in curl_cffi sessions

### Network Optimizations
- **curl_cffi** instead of requests (2-3x faster, TLS fingerprinting, anti-bot bypass)
- **FetchResult** return type — never raises exceptions, always inspect `.success` first
- **SOCKS proxy format** `socks5h://` for remote DNS through the proxy
- **Remote DNS** via `socks5h://` to prevent DNS leaks
- **Environment proxy** support (HTTPS_PROXY/HTTP_PROXY/ALL_PROXY)

### Resource Management
- **Dynamic port allocation** (BASE_PORT=20000, ranges: batch 20k-22k, chains 22k-24k, persistent 24k-25k). In batch mode, ports are allocated per chunk: `base_port + chunk_idx * XRAY_BATCH_PORT_RANGE_SIZE` to prevent collisions across concurrent chunks.
- **Process cleanup** with signal handlers + atexit hooks + psutil fallback
- **ResourceMonitor** background thread for CPU/RAM/network sampling with end-of-run report
- **ProxyMonitor** background thread for proxy health checks (30s interval) with `_active_proxy_monitors` global registry
- **Signal handler ordering**: stop monitors first → cleanup Xray processes → exit (prevents race conditions on shutdown)
- **Aggressive spam filtering** for Xray logs
- **Secure temp files** with `tempfile.mkstemp()` + `chmod 0600`

---

## CLI Arguments

```bash
python main.py [OPTIONS]

Options:
  --dry-run                  Download and save locally, don't upload/commit
  --skip-xray                Skip Xray-core (no verification, raw configs only)
  --tcp-ping                 Use TCP ping instead of Xray-core (faster but less accurate). Implies --skip-xray.
  --use-git                  Use git commands instead of GitHub API (for GitHub Actions)
  --no-proxy-check           Skip proxy detection and IP protection verification
  --proxy=<url>              Single proxy URL to use (vless://, socks5://, etc.)
  --proxy-chain=<urls>       Comma-separated proxy chain (proxy1,proxy2) for chained routing
  --verbose                  Enable verbose logging (skipped config details, etc.)

Feature flag overrides (override config/settings.py values for this run):
  --enable-default-files     Override ENABLE_DEFAULT_FILES=True
  --disable-default-files    Override ENABLE_DEFAULT_FILES=False
  --enable-bypass-unsecure   Override ENABLE_BYPASS_UNSECURE=True
  --disable-bypass-unsecure  Override ENABLE_BYPASS_UNSECURE=False
  --enable-protocol-split    Override ENABLE_PROTOCOL_SPLIT=True
  --disable-protocol-split   Override ENABLE_PROTOCOL_SPLIT=False
  --enable-tg-proxy          Override ENABLE_TG_PROXY=True
  --disable-tg-proxy         Override ENABLE_TG_PROXY=False
  --publish-raw-files        Override PUBLISH_RAW_FILES=True
  --no-publish-raw-files     Override PUBLISH_RAW_FILES=False
```

---

## Testing

### Run Tests
```bash
cd source
uv pip install -r requirements-dev.txt

pytest                              # Run all tests (config lives in pyproject.toml)
pytest -v                           # Verbose output
pytest --cov=fetchers --cov=utils   # With coverage report
pytest -m unit                      # Unit tests only (fast, no network)
pytest -m integration               # Integration tests (require network)
pytest -n auto                      # Parallel execution
```

**Pytest config** (`pyproject.toml` `[tool.pytest.ini_options]`): markers (`unit`, `integration`), test paths, warning filters.
**Fixtures** (`source/tests/conftest.py`): sample VLESS/VMess/Trojan/SS configs, MTProto/SOCKS5 proxies, temp files, mock logger.

### Test Coverage
The full suite collects **1589 tests** across 46 test files (full run in ~60s). `docs/development/testing.md` holds the authoritative per-module counts, and
`tests/test_docs_figures.py` fails the suite when they drift. The list below is a
snapshot for orientation: its per-file numbers are not kept in step, so do not
correct a count here without correcting the guard's file too.
- `test_config_processor.py` - 86 processor tests
- `test_fetcher_unit.py` - 83 fetcher unit tests
- `test_file_utils.py` - 79 file utils tests (dedup, URL validation, the SNI/CIDR chunking)
- `test_extract_host_port.py` - 35 host/port tests, split out of the file-utils file: the scheme dispatch, the encoded vmess/ssr/`ss://` addresses, bracketed IPv6
- `test_fetch_guard_scope.py` - 70 destination-guard tests (refused ranges, the allowlist, the warning-filter walk)
- `test_fetch_posture.py` - 57 fetch-security tests (refusals, pre-request redirect validation, the token host set, the run conditions)
- `test_xray_tester.py` - 14 tester lifecycle tests (signals, fragment stage, process I/O, tail-truncated errors, proxy-address guards, batch UDP off, syntax validation)
- `test_protocol_parsers.py` - 48 URL-to-outbound tests, split out of the tester file
- `test_stream_settings_builders.py` - 25 `streamSettings` tests, split out of the parsers file: xray's own key names, the transport aliases, the fingerprint fallback, the shared vmess builder
- `test_vpn_config.py` - 35 VPNConfig typed dataclass tests
- `test_security_filter.py` - 99 security filter tests (all protocols and edge cases, parity/plaintext cipher rules, SS-2022 multi-key, native VLESS encryption, pinned Hysteria2, VMess outer-TLS context, the xray cipher allowlist, `extract_ss_credentials` across all four encodings)
- `test_ip_verifier.py` - 35 IP verifier tests
- `test_logger.py` - 30 logger tests
- `test_yaml_converter.py` - 33 YAML converter tests
- `test_smart_eta.py` - 27 SmartETA tests
- `test_git_updater.py` - 42 GitUpdater tests (init, pull incl. dirty-tree conflict recovery, commit, push, retry)
- `test_url_stats.py` - 25 URL stats tests
- `test_simple_tester.py` - 25 TCP ping tests (extract_host_port + SimpleTester)
- `test_process_registry.py` - 25 ProcessRegistry tests
- `test_git_auto_cleaner.py` - 24 auto-commit cleaner tests
- `test_health_check.py` - 27 health check tests (DNS fallback, disk, memory, the xray version report)
- `test_github_handler.py` - 22 GitHub handler tests (adapter pattern)
- `test_xray_batch.py` - 22 BatchRunner tests (shared-xray dispatch, poison bisection, chunk deadlines)
- `test_telegram_proxy_scraper.py` - 21 Telegram proxy scraper tests
- `test_proxy_monitor.py` - 19 proxy monitor tests
- `test_pipeline_e2e.py` - 19 offline pipeline harness tests
- `test_content_sniffing.py` - 9 base64 subscription-sniffing tests
- `test_content_sniffing.py` - 9 base64 subscription-sniffing tests (every scheme in `SUPPORTED_PROTOCOLS`)
- `test_config_tagger.py` - 18 ConfigTagger tests
- `test_executor_cache.py` - 17 ExecutorCache tests
- `test_managed_process.py` - 15 ManagedProcess lifecycle tests
- `test_telegram_proxy_verifier.py` - 14 Telegram proxy verifier tests
- `test_ip_checker.py` - 14 IP checker tests
- `test_scripts_import.py` - 12 script-import smoke tests
- `test_fetch_run_conditions.py` - 7 run-condition / non-evidence-outcome tests
- `test_docs_figures.py` - 7 documentation-drift guard tests
- `test_progress.py` - 6 progress bar tests
- `test_main.py` - 11 main entry point tests
- `test_module_size.py` - 4 module-size gate tests
- `test_telegram_proxy_processor.py` - 3 Telegram proxy processor tests
- `test_purge_stale_urls.py` - 3 purge script tests
- `test_remark_invariance.py` - 273 remark-invariance tests (every reader answers the same with and without a `#name`)
- `test_fetcher.py` - 1 fetcher test

### Utility Scripts
```bash
# Clean dead URLs from URLS.txt (dry run: add --apply to actually remove)
python scripts/purge_dead_urls.py
python scripts/purge_dead_urls.py --apply

# Remove stale URLs by git timestamp (GitHub URLs only)
python scripts/purge_stale_urls.py --days 60 --apply

# Benchmark configs (TCP ping or Xray)
python scripts/benchmark_configs.py --mode tcp --count 500
python scripts/benchmark_configs.py --mode xray --count 200

# Test Telegram proxies
python scripts/test_telegram_proxies.py
```

---

## Dependencies

### Core
- `curl_cffi>=0.15.0b3` - Fast HTTP client (2-3x faster than requests)
- `requests[socks]` - Fallback compatibility
- `PyGithub` - GitHub API interactions
- `PyYAML` - YAML config parsing (Clash/Surge)
- `PySocks>=1.7.1` - SOCKS proxy support
- `tqdm>=4.65.0` - Progress bars
- `pytdbot[tdjson]>=0.8.8` - Telegram bot API

### Optional (Performance)
- `aiodns>=3.0.0` - Async DNS resolution
- `dnspython>=2.3.0` - DNS utilities
- `psutil` - Process management (guaranteed cleanup)

### Development
- `pytest>=7.4.0` - Testing framework
- `pytest-cov>=4.1.0` - Coverage reporting
- `pytest-asyncio>=0.21.0` - Async test support
- `pytest-xdist>=3.5.0` - Parallel test execution
- `pytest-mock>=3.12.0` - Mocking utilities

---

## VPS Cron (Primary)

Pipeline runs on a VPS via cron every hour.

**Requirements:**
- Ubuntu/Debian VPS
- Git, Python 3.11+, Xray-core (auto-downloaded)
- GitHub token with repo access in `.env`

**Setup:**
```bash
# Run the setup script on a fresh VPS
bash source/scripts/setup-vps.sh
```

The script installs dependencies, configures the environment, and creates `/opt/rjsxrd/run.sh` (driven by the systemd timer/cron). The wrapper takes `/opt/rjsxrd/.rjsxrd.lock` with `flock`, loads `.env`, and in `PUSH_MODE=git` runs a pre-run `git fetch` + `pull --rebase` (aborting any crashed rebase and continuing with the existing local checkout if the pull fails). It then syncs `source/requirements.txt` into `venv` via a sha256 stamp, before running `python main.py --use-git --no-proxy-check`. Main skips its own initial `updater.pull()` when `RJXRD_PULLED_IN_WRAPPER=1`. The systemd unit sets `TimeoutStartSec=45min`.

## GitHub Actions (Fallback)

**Schedule:** Every 2 days at 00:00 UTC

**Workflow:** `.github/workflows/frequent_update.yml`
- Runs on Ubuntu latest
- 80-minute timeout
- Uses `--use-git --no-proxy-check` flags
- Concurrency group to prevent overlapping runs
- Manual trigger via `workflow_dispatch`
- **Requires `fetch-depth: 0`** (full history) — the auto-commit cleaner needs to walk past HEAD~1

---

## Common Tasks

### Add New Config Source
1. Edit `source/config/URLS.txt`
2. Add URL to appropriate section:
   - `# default` - Main configs
   - `# extra_bypass` - Additional bypass configs
   - `# yaml` - Clash/Surge YAML configs
   - `# telegram` - Telegram proxy sources
3. Test locally: `python main.py --dry-run`

### Add Manual Servers
1. Edit `source/config/servers.txt`
2. Add VPN configs one per line (any supported protocol)
3. Servers auto-merge with fetched configs on next run

### Add Manual Telegram Proxies
1. Edit `source/config/tg_proxies.txt`
2. Add proxies in any format:
   - `https://t.me/proxy?server=...&port=...&secret=...` (MTProto)
   - `https://t.me/socks?server=...&port=...&user=...&pass=...` (SOCKS5)
   - `tg://proxy?...` or `tg://socks?...`
3. Proxies auto-merge and verify on next run

### Config Validation Pipeline (processing order)

Configs pass through these filters in order before reaching Xray:

1. **Protocol/syntax validation** — `is_valid_vpn_config_url()` rejects malformed URLs
2. **SNI/CIDR filter** — `apply_sni_cidr_filter()` separates bypass configs
3. **Security filter** — `has_insecure_setting()` flags insecure configs for unsecure output files
4. **Xray compatibility filter** 🔒 — `filter_xray_compatible()` in `utils/xray_compat.py`
   Every rule below was read from xray-core's `infra/conf/*.go` at `RULES_VERIFIED_AGAINST`
   (`v26.12.22`); the health check logs when the binary a run actually uses is another release, since
   the installed binary is kept as-is by default and `XRAY_VERSION` pins a release. It removes configs that would
   **crash xray at startup** even though they parse successfully:
   - Hysteria v1 (`hysteria://`, `hy1://`) — xray's hysteria outbound rejects `version != 2`
   - Hysteria2 asking for verification off with nothing to check instead — xray removed
     `allowInsecure`, so such a node has no config shape. The flag is read through
     `_query_value` and any of `1`/`true`/`yes`/`on` counts, and an empty `pinSHA256=` is
     no pin rather than a malformed one; a name containing the text `insecure=1` is not a
     setting either, and used to refuse nodes xray can verify
   - Hysteria2 with a `pinSHA256` that is not 32 bytes of hex — the TLS builder strips colons, hex-decodes and requires exactly 32 bytes, so a short hash aborts the load
   - A `type=` xray's transport builder cannot resolve: `h2`, `h3`, `http`, `quic` return a removal error and any other unregistered spelling returns `unknown transport protocol`. `splithttp` is an accepted alias of `xhttp`, and `kcp`/`mkcp` still build, so all four are testable
   - An unknown stream `security=` on vless/trojan/vmess — only `tls`, `reality`, `none` load. Scoped to those schemes because `security=` on an `ss://` URL names the cipher. Parameter names are folded to lowercase by every reader (`query_parameters`), matching this rule's own case-insensitive matching, and `security`/`type`/`fp` values are folded where xray folds them
   - A non-empty `flow=` on a trojan URL — `trojan.go` returns a removed-feature error for any flow
   - A trojan URL with explicit `security` other than `tls`/`reality` (`none`, empty, any other value) — xray v26.12.22 rejects public trojan outbounds without TLS (`trojan without TLS is prohibited unless the server address is a private IP or domain`). Omitting `security` defaults to TLS in both parsers and stays accepted, as does `security=tls`; `security=reality` is accepted only with a valid 43-character `pbk` and refused when it is missing
   - A malformed trojan URL with a literal `#` before `@` — an unencoded `#` in the password breaks fragment splitting before the parser can read the address
   - A `flow=` on VLESS other than `xtls-rprx-vision` or its `-udp443` variant — `vless.go` switches on those and errors on the rest, which is why `xtls-rprx-direct*` and `xtls-rprx-splice*` are refused while `-udp443` is not
   - A Shadowsocks/SSR cipher outside `SS_XRAY_CIPHERS` — `cipherFromString` returns
     `CipherType_UNKNOWN` for anything it does not name, so `aes-256-cfb` (the ssserver
     default), `rc4-md5` and `aes-192-gcm` alike fail the load
   - A VLESS user id that is not a user id: URL-encoded garbage, non-hex text, a dashed form with the wrong segments. Not a load-failure guard — `common/uuid.ParseString` folds any 1-30 character string into a v5 UUID without error, so these load and then fail authentication; a 32-character dashless id is valid and is not refused
   - VLESS with garbage encryption values (`encryption=none=@...`)
   - Reality whose `pbk` is not 43 characters of raw-url base64 (xray requires the
     decoded key to be 32 bytes, so a standard-alphabet key with `+`, `/` or `=` fails),
     or whose `sid` is not 0-16 hex in whole bytes (it decodes into an 8-byte buffer;
     an empty shortId is legal and common). Scoped to `security=reality`: a `pbk=` on
     any other URL is text xray never reads
   - Reality over a transport `StreamConfig.Build()` rejects: only `raw`/`tcp`, `xhttp`/
     `splithttp` and `grpc` load with `security=reality`; over `ws`, `httpupgrade`,
     `kcp`/`mkcp` or `hysteria` it returns `REALITY only supports RAW, XHTTP and gRPC for
     now.` — a config-load failure, so one such URL would cost the whole batch chunk
     (`transport_internet.go:1777-1780` at v26.3.27). An absent `type=` is `tcp` and loads
   - Hysteria2 over any transport is still fine: what was removed above is the *transport*
     allowlist for reality only, not a return to refusing hysteria2
5. **Xray verification** — actual speed/latency testing

### Security Filtering (`has_insecure_setting()`)

> **Note:** The xray compat filter (step 4) is independent of the security filter (step 3).
> A config can be "secure" but xray-incompatible (bad UUID), or "insecure" but xray-compatible
> (`insecure=1` doesn't crash xray). Both are filtered at their respective stages.
- Add checks for new protocols
- Update docstring with new checks

### Modify Protocol Parsing (Xray testing)
Edit `utils/protocol_parsers.py` — the six parsers xray has a shape for, and `utils/xray_stream_settings.py` for the `streamSettings` blocks they share.
Edit `utils/xray_tester.py:_url_to_outbound()` — dispatch to the parsers.
When adding a new protocol: add parser to protocol_parsers.py, register in xray_tester's dispatch, add security check in security_filter.py.

### Adjust Concurrency & Timeouts
Edit `source/config/settings.py` or use env vars:
- `MAX_WORKERS` - Download concurrency (default: 50, env overridable)
- `XRAY_BATCH_SIZE` - Configs per shared xray chunk (default: 200, range 50-2000)
- `XRAY_BATCH_PING_CONCURRENCY` - Async HTTP pings per chunk (default: 200, range 10-1000)
- `XRAY_BATCH_STARTUP_DELAY_MS` - Delay before pinging after xray starts (default: 200ms, range 50-5000)
- `FETCH_TIMEOUT` - HTTP request timeout (default: 90s, env overridable; connect=10s, low-speed=5120 B/s over 15s)
- `FETCH_MAX_ATTEMPTS` - Retry attempts per URL (default: 3, env overridable)
- `ALLOW_TLS_DOWNGRADE` - Restores the historical ladder where attempt 2 skipped certificate verification and attempt 3 went over plaintext HTTP (default: off — every attempt is the same request over verified TLS)
- `VALIDATION_TCP_TIMEOUT` - TCP ping timeout (default: 3s)
- `VALIDATION_HTTP_TIMEOUT` - Xray HTTP test timeout (default: 5s)
- `TEST_PING_URLS` - Test URL(s) for Xray ping (default: gstatic/generate_204, comma-separated)
- `TLS_FINGERPRINT` - TLS fingerprint (default: chrome, options: firefox/safari/edge/randomized)
- `ENABLE_FRAGMENT` - TLS fragment stealth, emitted as a `finalmask.tcp` stage (default: true)
- `FRAGMENT_PACKETS` - Fragment packet type (default: tlshello)
- `FRAGMENT_LENGTH` - Fragment packet length range (default: 100-200)
- `FRAGMENT_INTERVAL` - Fragment pacing range; xray's field for it is `delay` (default: 10-20)
- `XRAY_STARTUP_TIMEOUT` - Max seconds to wait for xray to bind port (default: 3)
- Environment overrides: `FETCH_TIMEOUT=4 XRAY_BATCH_SIZE=200 python3 main.py`
- `XRAY_VERSION` — pins the xray-core release `download_xray.py` fetches. An installed binary is
  kept as-is by default (no auto-update); a missing binary installs the pinned version or
  `releases/latest`. `utils/xray_compat.py` rules were read at `v26.12.22`, and the startup
  health check logs when the binary differs.

### Change Update Frequency
Edit `.github/workflows/frequent_update.yml`:
```yaml
on:
  schedule:
    - cron: "0 0 */2 * *"  # Every 2 days at midnight UTC
```

---

## Troubleshooting

### Xray Testing Fails
- Check Xray binary exists: `source/xray/xray` or `source/xray/xray.exe`
- Install manually: run script (auto-downloads)
- Skip Xray: `python main.py --skip-xray` (TCP-only verification)

### GitHub Upload Fails
- Check token: `export MY_TOKEN=<token>` (repo permission required)
- Use git mode: `python main.py --use-git` (for GitHub Actions)
- Check rate limits: GitHub API limited to 5000 requests/hour

### Proxy Detection Fails
- Auto-detect checks ports: 10808, 2080, 7890, 7891, 1080, 8080
- Manual proxy: `python main.py --proxy="vless://..."`
- Skip check: `python main.py --no-proxy-check`

### Tests Fail
- Import errors: Run from `source/` directory
- Network tests: Skip with `pytest -m "not integration"`
- Async errors: Install `pytest-asyncio`

### Config Parsing Issues
- Base64 auto-detection enabled for all URLs
- Glued configs auto-split via regex
- Invalid configs logged and skipped

---

## Code Style & Conventions

### Naming
- Functions: `snake_case` (e.g., `has_insecure_setting()`)
- Classes: `PascalCase` (e.g., `XrayTester`)
- Constants: `UPPER_SNAKE_CASE` (e.g., `MAX_CONCURRENCY`)
- Files: `snake_case.py`

### Error Handling
- Log errors with `log()` from `utils/logger.py`
- Use try-except with specific exceptions
- Track error stats in `XrayTester._error_stats`
- Graceful degradation (fallback to TCP if Xray unavailable)

### Logging
- Thread-safe via `utils/logger.py:log()`
- Logs collected by file index for ordered output
- Immediate stdout printing with `flush=True`

### Concurrency
- Use `ThreadPoolExecutor` for I/O-bound tasks
- Use `ProcessPoolExecutor` for CPU-bound tasks
- Lock-free designs preferred (DNS cache)
- Platform-aware limits (Windows lower than Linux)

---

## Security Considerations

### Never Commit
- `.env` files (use `.env.example` as template)
- `MY_TOKEN` or GitHub tokens
- Credentials in code
- Personal proxy configs without permission

### Input Validation
- All URLs validated before fetching
- Config format checked before processing
- JSON/YAML parsed with error handling
- Malformed configs logged and skipped

### Network Security
- Remote DNS via `socks5h://` (prevent DNS leaks)
- TLS verification on every fetch attempt — the retry ladder no longer relaxes it (`ALLOW_TLS_DOWNGRADE=1` restores the old downgraded attempts, and SECURITY.md states what that risks)
- Insecure configs filtered from secure outputs
- Proxy chain validation (transport compatibility)

---

## Performance Benchmarks

### Typical Run Times (Ubuntu)

> Measured on a ~10k-config corpus. The current corpus is far larger — the URL statistics recorded ~410 000 raw configs across 315 sources — so read these figures as indicative of the *shape* of a run, not as a current measurement.

- **Fetch URLs:** 10-30s (parallel, 50 workers)
- **Create all.txt:** 5-10s (deduplication)
- **SNI/CIDR filter:** 5-15s (parallel, up to 32 chunks)
- **Per-source yield stats:** < 0.5s (batch filter_secure_configs)
- **Xray verification:** 60-180s (shared-Xray batch, 200 configs per chunk)
- **Protocol splitting:** 5-10s (parallel writes)
- **URL Health Report:** < 0.1s (in-memory)
- **Upload:** 20-40s (GitHub API, parallel)
- **TOTAL:** 2-5 minutes

### Optimization Tips
- Tune batch throughput with `XRAY_BATCH_SIZE` and `XRAY_BATCH_PING_CONCURRENCY` (watch RAM/CPU)
- Reduce fetch timeouts: `FETCH_TIMEOUT=4 FETCH_MAX_ATTEMPTS=1`
- Skip Xray for faster runs: `--skip-xray` or `--tcp-ping`
- Use git mode in Actions: `--use-git` (faster than API)
- Reduce daily repo lookback: edit `source/fetchers/daily_repo_fetcher.py` lookback_days
- Reduce batch size if system freezes: lower `XRAY_BATCH_SIZE` or `XRAY_BATCH_PING_CONCURRENCY`

---

### Module-Level Constants

```python
# utils/security_filter.py — one source of truth for every cipher verdict.
# Read through is_xray_cipher() by protocol_parsers.py, vpn_config.py and
# xray_compat.py; xray_tester.py imports none of it and delegates to the parsers.
SS_XRAY_CIPHERS = {...}  # the methods cipherFromString() in xray accepts (no none/plain)
SS_PLAINTEXT_CIPHERS = {"none", "plain"}  # refused by xray's switch; flagged insecure
SS_SECURE_CIPHERS = SS_XRAY_CIPHERS - SS_PLAINTEXT_CIPHERS  # loadable and encrypted
SS_WEAK_CIPHERS = {...}  # stream/legacy names, flagged insecure
```

---

## Key Design Decisions

### Why curl_cffi over requests?
- 2-3x faster performance
- TLS fingerprinting (bypass anti-bot systems)
- Better SOCKS proxy support
- Chrome impersonation (124)

### Why shared-Xray batch verification?
- **v2rayN-style** — one xray with N SOCKS inbounds handles N configs simultaneously
- **~50x less RAM**: one xray process carries up to `XRAY_BATCH_SIZE` configs instead of spawning one per config
- **Poison isolation** — a startup failure is bisected via `xray run -test` and small slices fall back to single-config isolation
- Always active; there is no per-run mode switch. See [Batch Mode](#batch-mode-shared-xray) section for full details

### Why two-tier file system (raw + verified)?
- Transparency (users see untested configs)
- Faster initial generation (verification is slowest step)
- Fallback if verification fails
- Debugging aid

### Why dialerProxy for chains?
- Single process (simpler than multi-process relay)
- Native Xray feature (maintained by Xray team)
- Same as v2rayN (battle-tested)
- End-to-end encrypted (each hop independent)

---

## Quick Reference

### Most Important Files
- `source/main.py` - Start here for entry point
- `source/processors/config_processor.py` - Pipeline logic
- `source/utils/file_utils.py` - Core utilities
- `source/utils/security_filter.py` - Security filtering (has_insecure_setting + cipher sets)
- `source/utils/protocol_parsers.py` - Protocol parsers for Xray testing
- `source/utils/xray_tester.py` - Xray testing
- `source/utils/system_specs.py` - Auto-detected resource caps
- `source/utils/url_stats.py` - URL statistics & auto-cleanup
- `source/utils/smart_eta.py` - Smart ETA estimator
- `source/utils/resource_monitor.py` - System resource tracking
- `source/utils/ip_verifier.py` - IP leak protection, proxy chains
- `source/config/settings.py` - Configuration
- `source/data/url_stats.json` - Persistent fetch stats

### Most Important Functions
- `process_all_configs()` - Main pipeline
- `has_insecure_setting()` - Security check (all protocols, in security_filter.py)
- `apply_sni_cidr_filter()` - SNI/CIDR filtering
- `test_batch()` - Concurrent Xray testing
- `download_all_configs()` - Parallel fetching
- `parse_vless_to_outbound()` - VLESS parser (in protocol_parsers.py)
- `parse_vmess_to_outbound()` - VMess parser (in protocol_parsers.py)
- `parse_trojan_to_outbound()` - Trojan parser (in protocol_parsers.py)
- `parse_shadowsocks_to_outbound()` - Shadowsocks parser (in protocol_parsers.py)
- `parse_hysteria2_to_outbound()` - Hysteria2 parser (in protocol_parsers.py)

### Configuration Files
- `source/config/URLS.txt` - Add/remove sources (auto-cleaned when dead)
- `source/config/servers.txt` - Manual servers (dead configs auto-removed)
- `source/config/tg_proxies.txt` - Manual Telegram proxies
- `source/config/whitelist-all.txt` - SNI domains
- `source/config/cidrwhitelist.txt` - CIDR ranges
- `source/data/url_stats.json` - Persistent fetch stats (gitignored)

### Test Commands
```bash
cd source
pytest -v                          # Run tests
pytest -m unit -v                  # Unit tests only
pytest --cov=fetchers --cov=utils  # Coverage
```

### Scripts
```bash
cd source
python scripts/purge_dead_urls.py              # dry run
python scripts/purge_dead_urls.py --apply       # remove dead URLs
python scripts/purge_stale_urls.py --days 60   # check stale GitHub URLs
python scripts/analyze_url_stats.py             # source performance report
python scripts/benchmark_configs.py --mode tcp --count 500  # TCP ping
python scripts/benchmark_configs.py --mode xray --count 200 # Xray test
python scripts/test_telegram_proxies.py         # TG proxy verification
```