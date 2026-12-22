"""Configuration settings for VPN config generator."""

import ipaddress
import os
import re
from pathlib import Path

from dotenv import find_dotenv, load_dotenv

# Load .env from project root (searches up from cwd)
# Must be before any os.environ.get() calls below
load_dotenv(find_dotenv(usecwd=True))

from utils.logger import log  # noqa: E402 - dotenv load must come first

# === Repository paths ===
# Everything that points at a file the pipeline reads or writes derives its
# path from this module's own location, never from the process working
# directory. The tool is launched from a cron entry, a systemd timer, a service
# wrapper, an IDE runner and the repository root, and the working directory of
# those launches has nothing to do with the checkout: the relative literals
# ("../githubmirror", "../source/config/...") wrote the generated tree next to
# whatever directory the process happened to start in, or pointed the uploader
# at a file that does not exist.
#
# This is the single definition of the repository root. utils/download_xray.py
# (the core binary) and utils/url_stats.py (the stats file) already derive their
# own paths this way; these constants generalise that to the rest of the tool.
_CONFIG_DIR = Path(__file__).resolve().parent
SOURCE_DIR = str(_CONFIG_DIR.parent)
REPO_ROOT = str(_CONFIG_DIR.parent.parent)
SOURCE_CONFIG_DIR = str(_CONFIG_DIR)
# Default output directory for the generated config tree.
GITHUBMIRROR_DIR = os.path.join(REPO_ROOT, "githubmirror")
# QR codes for the mobile import guide.
QR_CODES_DIR = os.path.join(REPO_ROOT, "qr-codes")

# Lazy-load caches for file-based configuration
_SNI_DOMAINS_CACHE = None
_MANUAL_SERVERS_CACHE = None


def _validate_int_env(var_name: str, default: int, min_val: int, max_val: int) -> int:
    """Validate integer environment variable with bounds checking.

    Args:
        var_name: Environment variable name
        default: Default value if not set or invalid
        min_val: Minimum allowed value
        max_val: Maximum allowed value

    Returns:
        Validated integer value within bounds
    """
    try:
        value = int(os.environ.get(var_name, str(default)))
        if value < min_val or value > max_val:
            log(f"Warning: {var_name}={value} out of range [{min_val}, {max_val}], using {default}")
            return default
        return value
    except ValueError:
        log(
            f"Warning: Invalid {var_name}='{os.environ.get(var_name, '')}', using default {default}"
        )
        return default


def _validate_github_token(token: str) -> str:
    """Validate GitHub token format.

    Args:
        token: GitHub token to validate

    Returns:
        Cleaned token or empty string if invalid
    """
    if not token:
        return ""

    # Strip whitespace
    token = token.strip()

    # Check for suspicious characters
    if "\n" in token or "\r" in token:
        log("Warning: GitHub token contains newline characters, cleaning...")
        token = token.replace("\n", "").replace("\r", "")

    # Basic format validation (GitHub tokens are alphanumeric with underscores/hyphens)
    if not re.match(r"^[a-zA-Z0-9_\-]+$", token):
        log("Warning: GitHub token has unexpected format (may contain invalid characters)")

    # Warn if token looks too short
    if len(token) < 10:
        log(f"Warning: GitHub token seems too short ({len(token)} chars)")

    return token


def _refuse_guard_disabling_allowlist(entries: list[str]) -> list[str]:
    """The allowlist as written, unless an entry switches the guard off.

    `FETCH_PRIVATE_ALLOWLIST` is written as a list of destinations, and one
    entry can be far more than that: a network whose prefix length is zero
    contains every address of its family, so as the sole entry it does not add
    an exception, it deletes the guard. What that buys is a run with no
    destination guard at all, whose only trace would be a line in output nobody
    has to read — which is why the entry is refused here instead of honoured,
    and why the refusal is a raise rather than a warning: a warning leaves the
    run that matters running unguarded, and the operator's own list cannot
    express "guard nothing" as a destination.

    The rule is the parsed network's prefix length, not a list of known-bad
    strings. `ip_network(..., strict=False)` normalises every spelling of it
    (`0.0.0.0/0`, `1.2.3.4/0`, `::/0`, `2001:db8::/0`) to the same zero-length
    prefix, so a new way of writing the same range cannot arrive as a new case
    nobody thought of. A range that is wide but not universal (`10.0.0.0/8`) is
    an operator's decision about a range and is left exactly as written; an
    entry that is not a network at all is left to the guard, which reads it as
    an entry that matches nothing.
    """
    for entry in entries:
        if "/" not in entry:
            continue
        try:
            network = ipaddress.ip_network(entry, strict=False)
        except ValueError:
            continue
        if network.prefixlen == 0:
            raise ValueError(
                f"FETCH_PRIVATE_ALLOWLIST contains {entry!r}, which covers every "
                f"IPv{network.version} address: it does not extend the fetch guard's "
                "exceptions, it switches the guard off. Remove it, or list the "
                "destinations the run may reach."
            )
    return entries


# Repository settings
GITHUB_TOKEN = _validate_github_token(
    os.environ.get("MY_TOKEN", "") or os.environ.get("GITHUB_TOKEN", "")
)
REPO_NAME = os.environ.get("REPO_NAME", "whoahaow/rjsxrd")

# Validate REPO_NAME format
if not re.match(r"^[a-zA-Z0-9_-]+/[a-zA-Z0-9_.-]+$", REPO_NAME):
    log(f"Warning: REPO_NAME '{REPO_NAME}' has unexpected format (expected owner/repo)")

# URL sources — lazy-loaded from URLS.txt on first access
_URLS_CONFIG = None


def get_urls_config() -> tuple[list[str], list[str], list[str], list[str]]:
    """Parse URLS.txt once and cache results. Returns (URLS, URLS_EXTRA_BYPASS, URLS_YAML, TELEGRAM_PROXY_URLS)."""
    global _URLS_CONFIG
    if _URLS_CONFIG is None:
        _URLS_CONFIG = parse_urls_file()
    return _URLS_CONFIG


def __getattr__(name) -> list[str]:
    if name in ("URLS", "URLS_EXTRA_BYPASS", "URLS_YAML", "TELEGRAM_PROXY_URLS"):
        (urls, extra, yaml, tg) = get_urls_config()
        mapping = {
            "URLS": urls,
            "URLS_EXTRA_BYPASS": extra,
            "URLS_YAML": yaml,
            "TELEGRAM_PROXY_URLS": tg,
        }
        return mapping[name]
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def parse_urls_file() -> tuple[list[str], list[str], list[str], list[str]]:
    """Parse URLS.txt file with section markers."""
    urls = []
    urls_extra_bypass = []
    urls_yaml = []
    telegram_proxy_urls = []

    config_dir = os.path.dirname(__file__)
    urls_file = os.path.join(config_dir, "URLS.txt")

    current_section = "default"  # Default section

    try:
        with open(urls_file, encoding="utf-8") as f:
            for line in f:
                line = line.strip()

                # Skip empty lines
                if not line:
                    continue

                # Check for section markers
                if line.startswith("# "):
                    section_name = line[2:].strip().lower()
                    if "yaml" in section_name:
                        current_section = "yaml"
                    elif "telegram" in section_name or "tg" in section_name:
                        current_section = "telegram"
                    elif "extra" in section_name or "bypass" in section_name:
                        current_section = "extra_bypass"
                    else:
                        current_section = "default"
                    continue

                # Skip pure comment lines (not section markers)
                if line.startswith("#"):
                    continue

                # Add URL to current section
                if current_section == "default":
                    urls.append(line)
                elif current_section == "extra_bypass":
                    urls_extra_bypass.append(line)
                elif current_section == "yaml":
                    urls_yaml.append(line)
                elif current_section == "telegram":
                    telegram_proxy_urls.append(line)

    except FileNotFoundError:
        log("URLS.txt file not found!")

    return urls, urls_extra_bypass, urls_yaml, telegram_proxy_urls


def get_manual_servers() -> list[str]:
    """Lazy-load manual server configs from servers.txt with caching."""
    global _MANUAL_SERVERS_CACHE
    if _MANUAL_SERVERS_CACHE is None:
        servers = []
        try:
            with open(
                os.path.join(os.path.dirname(__file__), "servers.txt"), encoding="utf-8"
            ) as f:
                servers = [line.strip() for line in f if line.strip()]
        except FileNotFoundError:
            log("servers.txt file not found!")
            servers = []
        _MANUAL_SERVERS_CACHE = servers
    return _MANUAL_SERVERS_CACHE


# Manual server configs from servers.txt — eager load for backward compat
MANUAL_SERVERS = get_manual_servers()

# Telegram proxy sources URLs — lazy-loaded via __getattr__ from URLS.txt (telegram section)


# SNI domains for filtering - Russian white-list bypass
def load_sni_domains() -> list[str]:
    """Load SNI domains from whitelist-all.txt file."""
    config_dir = os.path.dirname(__file__)  # Get the directory of the current file
    whitelist_path = os.path.join(config_dir, "whitelist-all.txt")
    try:
        with open(whitelist_path, encoding="utf-8") as f:
            return [line.strip() for line in f if line.strip()]
    except FileNotFoundError:
        log(f"whitelist-all.txt not found at {whitelist_path}, using empty list")
        return []


def get_sni_domains() -> list[str]:
    """Lazy-load SNI domains from whitelist-all.txt with caching."""
    global _SNI_DOMAINS_CACHE
    if _SNI_DOMAINS_CACHE is None:
        _SNI_DOMAINS_CACHE = load_sni_domains()
    return _SNI_DOMAINS_CACHE


SNI_DOMAINS = get_sni_domains()

# Other settings
DEFAULT_MAX_WORKERS = _validate_int_env("MAX_WORKERS", 50, 1, 200)
FETCH_TIMEOUT = _validate_int_env("FETCH_TIMEOUT", 90, 3, 300)
FETCH_CONNECT_TIMEOUT = _validate_int_env("FETCH_CONNECT_TIMEOUT", 10, 1, 60)
FETCH_LOW_SPEED_LIMIT = _validate_int_env("FETCH_LOW_SPEED_LIMIT", 5120, 0, 1_048_576)
FETCH_LOW_SPEED_TIME = _validate_int_env("FETCH_LOW_SPEED_TIME", 15, 1, 120)
FETCH_MAX_ATTEMPTS = _validate_int_env("FETCH_MAX_ATTEMPTS", 3, 1, 5)

# GitHub API fallback: when raw.githubusercontent.com or github.com URLs fail,
# reconstruct as api.github.com/repos/.../contents/... and fetch via API.
# Requires GITHUB_TOKEN for >60 req/hour (unauthenticated limit).
GITHUB_API_FALLBACK = os.environ.get("GITHUB_API_FALLBACK", "1") not in ("0", "false", "no")

# === Fetch security posture ===
# The retries the fetcher makes are verified ones: the same URL, sent as it is
# spelled, with the certificate checked when it is https. The ladder this
# replaces traded verification for reachability — attempt 2 skipped the
# certificate check and attempt 3 re-sent an https request in the clear — and on
# a network that actively interferes with TLS those two attempts do reach
# sources a verified request does not. What they
# cost is not just yield: anyone able to break TLS on the path decides what this
# pipeline fetches, and therefore what it publishes. The downgrades are off by
# default, so a source that answers only to an unverified or plaintext request
# is lost, ages out of URLS.txt like any unreachable one, and the run says
# nothing about it beyond the ordinary failure.
#
# ALLOW_TLS_DOWNGRADE=1 restores the old ladder and its reach. The threat, what
# each attempt sends and what it costs are in SECURITY.md. Either way the
# downgrades that remain are loud: every one is logged with its host, counted,
# and printed in the end-of-run report. Silence is the outcome that is never
# acceptable, and it is what the settings below exist to prevent.
ALLOW_TLS_DOWNGRADE = os.environ.get("ALLOW_TLS_DOWNGRADE", "0").lower() in ("1", "true", "yes")


# Destinations a fetch may still reach, comma-separated. An entry is an IP
# literal (`127.0.0.1`) or a CIDR (`192.168.1.5/32`), matched against the
# address the name resolved to; or a `host` / `host:port` (matched against the
# URL's own host), where a v6 host is bracketed as a URL writes it (`[::1]`,
# `[::1]:1080`) — a bare v6 address with a port is not expressible, because
# `::1:1080` parses as an address in its own right. Empty — the default —
# refuses every loopback, private, link-local and metadata
# destination, which is what the guard in fetchers/fetcher.py enforces. The
# list exists for a local mirror or a loopback proxy during development; an
# entry is an explicit decision by the operator, and there is no other bypass.
#
# The one decision this list cannot express, because it is not a decision about
# destinations: an entry that covers a whole address family (`0.0.0.0/0`,
# `::/0`, or any other spelling of a zero prefix length) does not widen the
# exceptions, it switches the guard off. That is refused at load —
# `_refuse_guard_disabling_allowlist`, above — so no run can begin with a
# disabled guard and nothing but a log line to say so.
FETCH_PRIVATE_ALLOWLIST = _refuse_guard_disabling_allowlist(
    [
        entry.strip()
        for entry in os.environ.get("FETCH_PRIVATE_ALLOWLIST", "").split(",")
        if entry.strip()
    ]
)

# Validation concurrency settings
VALIDATION_TCP_CONCURRENCY = _validate_int_env("VALIDATION_TCP_CONCURRENCY", 300, 10, 500)
VALIDATION_HTTP_CONCURRENCY = _validate_int_env("VALIDATION_HTTP_CONCURRENCY", 20, 5, 100)
VALIDATION_MAX_WORKERS = _validate_int_env("VALIDATION_MAX_WORKERS", 200, 50, 1000)

# Validation timeout settings (seconds)
VALIDATION_TCP_TIMEOUT = float(_validate_int_env("VALIDATION_TCP_TIMEOUT", 3, 1, 30))
VALIDATION_HTTP_TIMEOUT = float(_validate_int_env("VALIDATION_HTTP_TIMEOUT", 5, 2, 60))

# Test URL(s) for Xray ping verification.
# Comma-separated list. Default: single URL for speed.
# Other commonly-used test URLs (for reference):
#   https://www.google.com/generate_204
#   https://www.youtube.com/generate_204
#   https://cp.cloudflare.com/
#   http://www.msftconnecttest.com/connecttest.txt
_TEST_PING_URLS_RAW = os.environ.get("TEST_PING_URLS", "https://www.gstatic.com/generate_204")
TEST_PING_URLS = [u.strip() for u in _TEST_PING_URLS_RAW.split(",") if u.strip()]

# TLS fingerprint for Xray outbound connections.
# Options: chrome, firefox, safari, edge, randomized, iCloud, ...
TLS_FINGERPRINT = os.environ.get("TLS_FINGERPRINT", "chrome")

# TLS fragment (stealth) — splits TLS Client Hello into small TCP segments
# to evade Deep Packet Inspection. Enabled by default for better test reliability.
# TLS ClientHello fragmentation, emitted as a `finalmask.tcp` stage of type
# "fragment" on every outbound the verifier builds (skipped for hysteria, which
# is QUIC). xray has no `streamSettings.fragment` key and ignores fields it does
# not know, so the stage — not a `fragment` dict — is what makes the setting real.
# `FRAGMENT_INTERVAL` is the pacing between fragments; xray calls that field
# `delay`, and the name is kept because operators already set it.
ENABLE_FRAGMENT = os.environ.get("ENABLE_FRAGMENT", "true").lower() in ("true", "1", "yes")
FRAGMENT_PACKETS = os.environ.get("FRAGMENT_PACKETS", "tlshello")
FRAGMENT_LENGTH = os.environ.get("FRAGMENT_LENGTH", "100-200")
FRAGMENT_INTERVAL = os.environ.get("FRAGMENT_INTERVAL", "10-20")

CHROME_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/138.0.0.0 Safari/537.36"
)

# Daily date-rotating source patterns (used by daily_repo_fetcher)
# {YYYY}, {MM}, {DD}, {YYYYMMDD} are substituted with current/fallback dates
DAILY_DATE_PATTERNS = [
    # Original free-nodes repo
    "https://raw.githubusercontent.com/free-nodes/v2rayfree/refs/heads/main/v2{YYYYMMDD}1",
    "https://raw.githubusercontent.com/free-nodes/v2rayfree/refs/heads/main/v2{YYYYMMDD}2",
    # free.datiya.com — daily rotating subscriptions
    "https://free.datiya.com/uploads/{YYYYMMDD}-v2ray.txt",
    "https://free.datiya.com/uploads/{YYYYMMDD}-clash.yaml",
    # nodefree / oneclash — daily rotating Chinese sources
    "https://node.nodefree.me/{YYYY}/{MM}/{YYYYMMDD}.txt",
    "https://oss.oneclash.cc/{YYYY}/{MM}/{YYYYMMDD}.txt",
    # From Leon406 subpools dynamic section
    "https://nodefree.githubrowcontent.com/{YYYY}/{MM}/{YYYYMMDD}.txt",
    "https://v2rayshare.githubrowcontent.com/{YYYY}/{MM}/{YYYYMMDD}.txt",
    "https://node.freeclashnode.com/uploads/{YYYY}/{MM}/0-{YYYYMMDD}.txt",
    "https://node.freeclashnode.com/uploads/{YYYY}/{MM}/1-{YYYYMMDD}.txt",
    "https://node.freeclashnode.com/uploads/{YYYY}/{MM}/2-{YYYYMMDD}.txt",
    "https://node.freeclashnode.com/uploads/{YYYY}/{MM}/3-{YYYYMMDD}.txt",
    "https://node.freeclashnode.com/uploads/{YYYY}/{MM}/4-{YYYYMMDD}.txt",
    "https://a.nodeshare.xyz/uploads/{YYYY}/{M}/{YYYYMMDD}.txt",
]

# Async testing concurrency settings
# Windows has higher process overhead, so lower concurrency prevents system freeze
# Linux/WSL can handle higher concurrency but each xray process takes ~30-80MB RAM.
# 150 concurrent × 50MB ≈ 7.5GB peak. Use env vars to override:
#   ASYNC_CONCURRENCY_LINUX=100   YAML_HTTP_TIMEOUT=8   python3 main.py
ASYNC_CONCURRENCY_WIN32 = _validate_int_env("ASYNC_CONCURRENCY_WIN32", 50, 10, 500)
ASYNC_CONCURRENCY_LINUX = _validate_int_env("ASYNC_CONCURRENCY_LINUX", 300, 50, 1000)

# === Output generation flags ===
# Control which folders are created and uploaded.
# Set True to enable, False to skip.
ENABLE_DEFAULT_FILES = False  # default/ — 1.txt, 2.txt, all.txt, all-secure.txt
ENABLE_BYPASS_UNSECURE = False  # bypass-unsecure/ — configs without security filtering
ENABLE_PROTOCOL_SPLIT = False  # split-by-protocols/ — per-protocol files
ENABLE_TG_PROXY = False  # tg-proxy/ — Telegram proxies (disabled by default)
PUBLISH_RAW_FILES = False  # /raw/ subfolders — untested configs before verification

# === Source config cleanup flags ===
# Controls whether dead URLs from URLS.txt and dead configs from servers.txt
# are automatically pruned after failing consecutive pipeline runs.
# Default: False (disabled/off).
AUTO_REMOVE_DEAD_URLS = os.environ.get("AUTO_REMOVE_DEAD_URLS", "false").lower() in (
    "true",
    "1",
    "yes",
)
# Number of consecutive failures before auto-removing a dead URL or server (default: 3).
DEAD_URL_FAILURE_THRESHOLD = _validate_int_env("DEAD_URL_FAILURE_THRESHOLD", 3, 1, 100)


# === File size limits ===
MAX_FILE_SIZE_MB = 49.0  # Max per-file before splitting (GitHub ~50MB limit)
MAX_CONFIGS_PER_FILE = 300  # Max configs per numbered file
MAX_NUMBERED_DEFAULT_FILES = 26  # Cap on numbered default/ files (1.txt, 2.txt, ...). Was hardcoded in create_numbered_default_files before 2026-06-16.

# === Xray-core port ranges (env-overridable) ===
XRAY_PORTS = {
    "base": _validate_int_env("XRAY_BASE_PORT", 20000, 1024, 65535),
    "batch_end": _validate_int_env("XRAY_BATCH_PORT_END", 21999, 1024, 65535),
    "chain_start": _validate_int_env("XRAY_CHAIN_PORT_START", 22000, 1024, 65535),
    "chain_end": _validate_int_env("XRAY_CHAIN_PORT_END", 23999, 1024, 65535),
    "persistent_start": _validate_int_env("XRAY_PERSISTENT_PORT_START", 24000, 1024, 65535),
}
XRAY_BASE_PORT = XRAY_PORTS["base"]
XRAY_BATCH_PORT_END = XRAY_PORTS["batch_end"]
XRAY_CHAIN_PORT_START = XRAY_PORTS["chain_start"]
XRAY_CHAIN_PORT_END = XRAY_PORTS["chain_end"]
XRAY_PERSISTENT_PORT_START = XRAY_PORTS["persistent_start"]
XRAY_PORT_MAX_ATTEMPTS = _validate_int_env("XRAY_PORT_MAX_ATTEMPTS", 10, 1, 100)

# === Xray process lifecycle (env-overridable) ===
# XRAY_STARTUP_TIMEOUT: max seconds to wait for xray to bind SOCKS port (default 3)
XRAY_LIFECYCLE = {
    "startup_timeout": float(_validate_int_env("XRAY_STARTUP_TIMEOUT", 3, 1, 30)),
    "kill_timeout": _validate_int_env("XRAY_PROCESS_KILL_TIMEOUT", 3, 1, 30),
    "force_kill_timeout": _validate_int_env("XRAY_PROCESS_FORCE_KILL_TIMEOUT", 2, 1, 15),
}
XRAY_STARTUP_TIMEOUT = XRAY_LIFECYCLE["startup_timeout"]
XRAY_PROCESS_KILL_TIMEOUT = XRAY_LIFECYCLE["kill_timeout"]
XRAY_PROCESS_FORCE_KILL_TIMEOUT = XRAY_LIFECYCLE["force_kill_timeout"]

# Memory-per-xray estimate for auto-limiting (MB per process)
# xray-core takes ~15-30MB idle, spikes to ~50MB during TLS handshake
_ESTIMATED_MEM_PER_XRAY_MB = 50

# === Batch mode testing (shared xray, N inbounds per process) ===
# XRAY_BATCH_MODE controls how configs are tested:
#   "single" — one xray process per config (current default, max isolation)
#   "batch"  — one xray process handles N configs via N SOCKS inbounds
#             (v2rayN-style, far less RAM at high concurrency)
XRAY_BATCH_MODE = os.environ.get("XRAY_BATCH_MODE", "single")
if XRAY_BATCH_MODE not in ("single", "batch"):
    log(f"Warning: XRAY_BATCH_MODE='{XRAY_BATCH_MODE}' invalid, falling back to 'single'")
    XRAY_BATCH_MODE = "single"

# Max configs per shared xray instance (inbounds per config).
# 200 keeps a 1 GB VPS responsive; desktop runs can raise it (v2rayN uses 1000
# for curated subscriptions). Failed chunks are bisected, not dropped.
XRAY_BATCH_SIZE = _validate_int_env("XRAY_BATCH_SIZE", 200, 50, 2000)

# Concurrent HTTP pings inside one shared-xray chunk. Sized for lightweight
# async HTTP requests rather than 50 MB xray processes.
XRAY_BATCH_PING_CONCURRENCY = _validate_int_env("XRAY_BATCH_PING_CONCURRENCY", 200, 10, 1000)

# Max concurrent xray processes in batch mode. Set to 1 to match v2rayN
# exactly — one xray at a time, sequential batches. No port races.
XRAY_BATCH_PROCESSES = 1

# Delay (milliseconds) after starting xray before sending pings.
# v2rayN uses 1000ms — this is the documented safe value for xray to
# parse config, load geo files, and bind all inbounds. Lower values
# risk "connection refused" on loaded systems.
XRAY_BATCH_STARTUP_DELAY_MS = _validate_int_env("XRAY_BATCH_STARTUP_DELAY_MS", 1000, 50, 5000)

# Port range size per batch chunk. Must be >= XRAY_BATCH_SIZE * 2 to allow
# for port probing headroom. With batch_size=500, range=1000 gives 2x headroom.
XRAY_BATCH_PORT_RANGE_SIZE = _validate_int_env("XRAY_BATCH_PORT_RANGE_SIZE", 2000, 100, 5000)

# Module-level batch mode override (set by main.py after CLI parsing).
# None = use XRAY_BATCH_MODE as-is. "single" or "batch" = force this mode.
# This must be mutable (not a module constant) because main.py needs to
# override it after settings.py has already been imported.
BATCH_MODE_OVERRIDE: str | None = None

# === Validation concurrency ===
V2RAYN_MAX_CONCURRENCY = 1000  # Reference: v2rayN SpeedTestPageSize
MAX_SAFE_CONCURRENCY = 500  # Conservative cap to avoid resource exhaustion

# === Logging ===
LOG_TRUNCATE_LENGTH = 200
LOG_ERROR_SAMPLE_LENGTH = 1500
LOG_XRAY_ERROR_LENGTH = 3000
TEMP_FILE_PERMISSIONS = 0o600  # Owner read/write only

# === Proxy chain ===
MIN_CHAIN_HOPS = 2
CHAIN_TRANSPORT_WHITELIST = ["ws", "httpupgrade"]
CHAIN_SECURITY_REQUIRED = "tls"
