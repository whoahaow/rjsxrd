"""Utility functions extracted from xray_tester.py for Xray testing helpers.

Pure functions for error tracking, URL validation, TCP ping, and response
validation. These have no dependency on XrayTester instance state.
"""

import contextlib
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import threading
import time

from utils.logger import log

# Constants for Xray error compression
_XRAY_PORT_TIMEOUT = 0.05
_XRAY_PORT_CHECK_SLEEP = 0.05


def quick_validate_url(url: str) -> bool:
    """Quick pre-validation: check URL has protocol prefix."""
    if not url or not url.strip():
        return False
    return "://" in url


def validate_response(response: str, test_url: str = "") -> bool:
    """Basic validation that response looks like real HTTP content."""
    if not response:
        return False
    return len(response) >= 20


def tcp_ping(host: str, port: int, timeout: float = 3.0) -> tuple[bool, float]:
    """Simple TCP connect test to check if a port is reachable."""
    start_time = time.time()
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        sock.connect((host, port))
        sock.close()
        latency = (time.time() - start_time) * 1000
        return True, latency
    except (TimeoutError, OSError):
        return False, 0.0


def wait_for_port(host: str, port: int, timeout: float = 3.0) -> bool:
    """Wait for a TCP port to become reachable."""
    start = time.time()
    while time.time() - start < timeout:
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(min(0.5, timeout / 4))
            result = sock.connect_ex((host, port))
            sock.close()
            if result == 0:
                return True
        except OSError:
            pass
        time.sleep(0.1)
    return False


def wait_for_ports(ports: list[int], timeout: float | None = None) -> bool:
    """Wait for multiple ports to be listening with dynamic timeout.

    Dynamic timeout: 50ms per port, min 3s, max 30s.
    For 100 ports: 5s, for 200 ports: 10s.
    """
    if timeout is None:
        timeout = min(30.0, max(3.0, _XRAY_PORT_TIMEOUT * len(ports)))

    start = time.time()
    pending_ports = set(ports)

    while time.time() - start < timeout and pending_ports:
        for port in list(pending_ports):
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(_XRAY_PORT_CHECK_SLEEP)
                result = sock.connect_ex(("127.0.0.1", port))
                sock.close()
                if result == 0:
                    pending_ports.discard(port)
            except OSError:
                pass
        if pending_ports:
            time.sleep(_XRAY_PORT_CHECK_SLEEP)

    if pending_ports:
        log(f"WARNING: {len(pending_ports)}/{len(ports)} ports never opened after {timeout:.1f}s")
    return len(pending_ports) == 0


def snapshot_busy_tcp_ports() -> set[int] | None:
    """Return local TCP ports currently in use, or None when psutil cannot answer.

    One snapshot per chunk keeps port allocation monotonic instead of probing
    every candidate with a socket syscall. Platforms where psutil denies the
    connection table fall back to bind probing.
    """
    try:
        from utils.psutil_available import HAS_PSUTIL, psutil

        if not HAS_PSUTIL or psutil is None:
            return None
        return {conn.laddr.port for conn in psutil.net_connections(kind="tcp") if conn.laddr}
    except Exception:  # psutil's error hierarchy differs across platforms
        return None


def allocate_ports(
    base_port: int,
    count: int,
    port_limit: int,
    max_probe_attempts: int,
    busy_ports: set[int] | None = None,
) -> list[int]:
    """Allocate up to ``count`` ports monotonically below ``port_limit``.

    With a busy-port snapshot, candidates are skipped in memory across the full
    range and wrap back to ``XRAY_BASE_PORT`` when needed, so a long contiguous
    block of TIME_WAIT ports never stalls allocation. Without one, each
    candidate is bind-probed (no SO_REUSEADDR) so a port in TIME_WAIT is not
    handed to xray, which would fail to bind it.
    """
    allocated: list[int] = []
    if count <= 0:
        return allocated
    if busy_ports is not None:
        from config.settings import XRAY_BASE_PORT

        ranges = (
            (base_port, port_limit),
            (XRAY_BASE_PORT, min(base_port, port_limit)),
        )
        for start, end in ranges:
            for port in range(start, end):
                if port in busy_ports:
                    continue
                allocated.append(port)
                if len(allocated) >= count:
                    return allocated
        return allocated

    port = base_port
    scanned = 0
    scan_limit = count + max_probe_attempts
    while port < port_limit and len(allocated) < count and scanned < scan_limit:
        scanned += 1
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(0.1)
            sock.bind(("127.0.0.1", port))
            sock.close()
            allocated.append(port)
        except (OSError, OverflowError):
            pass
        port += 1
    return allocated


def validate_config_syntax(xray_path: str | None, config: dict) -> tuple[bool, str]:
    """Load ``config`` with ``xray run -test`` without opening listening sockets."""
    if not xray_path:
        return False, "Xray binary not found"
    try:
        payload = json.dumps(config, separators=(",", ":"))
    except (TypeError, ValueError) as e:
        return False, f"Invalid JSON config: {e}"

    fd, config_path = tempfile.mkstemp(suffix=".json", prefix="xray_test_")
    try:
        os.chmod(config_path, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(payload)
        cmd = [xray_path, "run", "-test", "-config", config_path]
        if sys.platform == "win32":
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=10,
                creationflags=subprocess.CREATE_NO_WINDOW,
            )
        else:
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
        detail = (result.stderr or result.stdout or "").strip()
        return result.returncode == 0, detail[:1000]
    except (OSError, subprocess.TimeoutExpired) as e:
        return False, str(e)
    finally:
        cleanup_file(config_path)


def create_output_file() -> str | None:
    """Create a private temp file for xray stdout/stderr redirection."""
    try:
        fd, path = tempfile.mkstemp(suffix=".log", prefix="xray_out_")
        os.chmod(path, 0o600)
        os.close(fd)
        return path
    except OSError:
        return None


def read_output_file(path: str | None) -> str:
    """Read captured xray output; missing or unreadable files are empty."""
    if not path:
        return ""
    try:
        with open(path, encoding="utf-8", errors="ignore") as f:
            return f.read()
    except OSError:
        return ""


def cleanup_file(path: str | None) -> None:
    """Remove a temp file if it exists."""
    if path and os.path.exists(path):
        with contextlib.suppress(OSError):
            os.unlink(path)


# Error tracking state (module-level, not tied to XrayTester)
_error_stats: dict[str, int] = {}
_error_samples: dict[str, list[str]] = {}
_error_stats_lock = threading.Lock()


def track_error(error_type: str) -> None:
    """Track error occurrence for stats."""
    with _error_stats_lock:
        _error_stats[error_type] = _error_stats.get(error_type, 0) + 1


def normalize_error(error_str: str) -> str:
    """Normalize the error string: extract the first meaningful line
    and remove precise numbers that change between runs.
    """
    lines = error_str.strip().split("\n")
    meaningful = [
        line
        for line in lines
        if line.strip() and "info" not in line.lower()[:20] and "warning" not in line.lower()[:20]
    ]
    text = meaningful[0] if meaningful else lines[0] if lines else error_str
    text = re.sub(r"\d+\.\d+", "X.X", text)
    text = re.sub(r"port\s+\d+", "port X", text, flags=re.IGNORECASE)
    return text[:120]


def print_error_summary() -> None:
    """Log the final error statistics."""
    with _error_stats_lock:
        if not _error_stats:
            return
        top = sorted(_error_stats.items(), key=lambda x: -x[1])[:5]
        total = sum(_error_stats.values())
        log(f"Error summary ({total} total, top {len(top)}):")
        for error_type, count in top:
            pct = count / total * 100
            log(f"  {error_type}: {count} ({pct:.1f}%)")
            if error_type in _error_samples:
                for sample in _error_samples[error_type][:2]:
                    log(f"    e.g.: {sample[:120]}")


_RE_FINGERPRINT = re.compile(r"^[a-z0-9]{2,32}$")

# `TLSConfig.Build()` returns `unknown "fingerprint"` for any value utls does not
# resolve, and the Reality client refuses `unsafe` and `hellogolang` on top of
# that. Both abort the config load, which in batch mode costs every other config
# sharing the process, so an unusable value falls back to the configured default
# instead of reaching xray. The utls name list lives in a third-party module and
# is deliberately not reproduced here: a node whose `fp=` is a typo is then tested
# with the default ClientHello rather than dropped, and `fp=` describes the test
# client anyway, not the node — the published URL keeps whatever it said.
_REJECTED_FINGERPRINTS = frozenset({"unsafe", "hellogolang"})


def xray_fingerprint(fp: str | None) -> str:
    """The ClientHello id to test with, in a spelling xray resolves."""
    from config.settings import TLS_FINGERPRINT

    value = (fp or "").strip().lower()
    if not _RE_FINGERPRINT.match(value) or value in _REJECTED_FINGERPRINTS:
        return TLS_FINGERPRINT
    return value
