"""Async ping engine and poison-config isolation for shared-Xray batch mode.

One Xray process carries many SOCKS inbounds, so each profile is pinged by an
HTTP request through its own port. The async path bounds concurrent requests
with a semaphore and resolves DNS remotely through ``socks5h``.
"""

from __future__ import annotations

import asyncio
import concurrent.futures
import math
import threading
import time
from collections import deque
from collections.abc import Callable, Iterator
from typing import Any

import requests

from utils.curl_import import CURL_CFFI_AVAILABLE, AsyncSession, CurlSession
from utils.executor_cache import ExecutorCache
from utils.logger import log

ValidateResponse = Callable[[str, str, int | None], bool]
_FALLBACK_SESSION = threading.local()


def proxy_url(socks_port: int) -> str:
    """SOCKS URL with remote DNS so test hostnames resolve through xray."""
    return f"socks5h://127.0.0.1:{socks_port}"


def _fallback_session() -> requests.Session:
    session = getattr(_FALLBACK_SESSION, "session", None)
    if not isinstance(session, requests.Session):
        session = requests.Session()
        _FALLBACK_SESSION.session = session
    return session


def ping_through_proxy_requests(
    socks_port: int,
    timeout: float,
    test_urls: list[str],
    validate: ValidateResponse,
    verbose: bool = False,
) -> tuple[bool, float]:
    """Sync HTTP ping through SOCKS5 with remote DNS (curl_cffi fallback)."""
    proxy = proxy_url(socks_port)
    proxies = {"http": proxy, "https": proxy}
    session = _fallback_session()
    for test_url in test_urls:
        try:
            start = time.perf_counter()
            response = session.get(
                test_url,
                proxies=proxies,
                timeout=(min(10.0, timeout), timeout),
                allow_redirects=True,
            )
            latency = (time.perf_counter() - start) * 1000
            if validate(test_url, response.text, response.status_code):
                if verbose:
                    log(f"Port {socks_port}: OK via {test_url[:40]} in {latency:.0f}ms")
                return True, latency
            break
        except (requests.RequestException, OSError, ValueError) as e:
            if verbose:
                log(
                    f"Port {socks_port}: {test_url[:40]} failed - {type(e).__name__}: {str(e)[:80]}"
                )
    if verbose:
        log(f"Port {socks_port}: All test URLs failed")
    return False, 0.0


def ping_through_proxy_curl(
    socks_port: int,
    timeout: float,
    test_urls: list[str],
    validate: ValidateResponse,
    verbose: bool = False,
) -> tuple[bool, float]:
    """Sync HTTP ping through SOCKS5 using curl_cffi (single-config path)."""
    if not CURL_CFFI_AVAILABLE:
        return ping_through_proxy_requests(socks_port, timeout, test_urls, validate, verbose)
    proxy = proxy_url(socks_port)
    for test_url in test_urls:
        try:
            start = time.perf_counter()
            with CurlSession() as session:
                response = session.get(
                    test_url,
                    proxy=proxy,
                    timeout=timeout,
                    allow_redirects=True,
                )
            latency = (time.perf_counter() - start) * 1000
            if validate(test_url, response.text, response.status_code):
                if verbose:
                    log(f"Port {socks_port}: OK via {test_url[:40]} in {latency:.0f}ms")
                return True, latency
            break
        except (requests.RequestException, OSError, ValueError) as e:
            if verbose:
                log(f"HTTP attempt failed: {type(e).__name__}: {str(e)[:80]}")
    if verbose:
        log(f"Port {socks_port}: All test URLs failed")
    return False, 0.0


async def ping_through_proxy_async(
    socks_port: int,
    timeout: float,
    test_urls: list[str],
    validate: ValidateResponse,
    verbose: bool = False,
) -> tuple[bool, float]:
    """Native curl_cffi async HTTP test through SOCKS5 proxy."""
    if not CURL_CFFI_AVAILABLE:
        return ping_through_proxy_requests(socks_port, timeout, test_urls, validate, verbose)
    proxy = proxy_url(socks_port)
    for test_url in test_urls:
        try:
            start = time.perf_counter()
            async with AsyncSession(impersonate="chrome124", trust_env=False) as session:
                response = await session.get(
                    test_url,
                    proxy=proxy,
                    timeout=timeout,
                    allow_redirects=True,
                )
            latency = (time.perf_counter() - start) * 1000
            if validate(test_url, response.text, response.status_code):
                if verbose:
                    log(f"Port {socks_port}: OK via {test_url[:40]} in {latency:.0f}ms")
                return True, latency
            break
        except Exception as e:
            if verbose:
                log(f"Port {socks_port}: {type(e).__name__}: {str(e)[:80]}")
    if verbose:
        log(f"Port {socks_port}: All test URLs failed")
    return False, 0.0


async def _ping_port_async(
    port: int,
    url: str,
    timeout: float,
    test_urls: list[str],
    validate: ValidateResponse,
    verbose: bool,
) -> tuple[str, bool, float]:
    try:
        tested, latency = await ping_through_proxy_async(
            port, timeout, test_urls, validate, verbose
        )
        return (url, tested, latency)
    except Exception as e:
        if verbose:
            log(f"Port {port} ({url[:60]}): {type(e).__name__}: {str(e)[:100]}")
        return (url, False, 0.0)


async def _ping_ports_async(
    port_map: dict[int, str],
    timeout: float,
    concurrency: int,
    test_urls: list[str],
    validate: ValidateResponse,
    verbose: bool,
) -> list[tuple[str, bool, float]]:
    semaphore = asyncio.Semaphore(max(1, concurrency))

    async def bounded(port: int, url: str) -> tuple[str, bool, float]:
        async with semaphore:
            return await _ping_port_async(port, url, timeout, test_urls, validate, verbose)

    return list(await asyncio.gather(*(bounded(port, url) for port, url in port_map.items())))


def _ping_port_sync(
    port: int,
    url: str,
    timeout: float,
    test_urls: list[str],
    validate: ValidateResponse,
    verbose: bool,
) -> tuple[str, bool, float]:
    try:
        tested, latency = ping_through_proxy_requests(port, timeout, test_urls, validate, verbose)
        return (url, tested, latency)
    except (requests.RequestException, OSError, ValueError) as e:
        if verbose:
            log(f"Port {port} ({url[:60]}): {type(e).__name__}: {str(e)[:100]}")
        return (url, False, 0.0)


def ping_ports(
    port_map: dict[int, str],
    timeout: float,
    concurrency: int,
    test_urls: list[str],
    validate: ValidateResponse,
    verbose: bool = False,
) -> list[tuple[str, bool, float]]:
    """Ping every port concurrently; async curl_cffi first, one shared pool fallback."""
    if not port_map:
        return []
    worker_count = max(1, min(concurrency, len(port_map)))
    if CURL_CFFI_AVAILABLE:
        return asyncio.run(
            _ping_ports_async(port_map, timeout, worker_count, test_urls, validate, verbose)
        )

    executor = ExecutorCache.get("xray_batch_ping", max_workers=max(1, concurrency))
    futures = {
        executor.submit(_ping_port_sync, port, url, timeout, test_urls, validate, verbose): (
            port,
            url,
        )
        for port, url in port_map.items()
    }
    results: list[tuple[str, bool, float]] = []
    for future in concurrent.futures.as_completed(futures):
        port, url = futures[future]
        try:
            results.append(future.result(timeout=timeout + 5))
        except (concurrent.futures.TimeoutError, RuntimeError, OSError, ValueError) as e:
            if verbose:
                log(f"Port {port} future exception: {type(e).__name__}: {str(e)[:100]}")
            results.append((url, False, 0.0))
    return results


def partition_poison_urls(
    candidates: list[tuple[str, dict[str, Any]]],
    validate_config: Callable[[dict], tuple[bool, str]],
) -> list[str]:
    """Find outbounds that make xray reject a config, in O(log N) validations."""
    if not candidates:
        return []
    ok, _ = validate_config({"outbounds": [outbound for _, outbound in candidates]})
    if ok:
        return []
    if len(candidates) == 1:
        return [candidates[0][0]]
    mid = len(candidates) // 2
    return partition_poison_urls(candidates[:mid], validate_config) + partition_poison_urls(
        candidates[mid:], validate_config
    )


def chunk_timeout_ceiling(
    startup_timeout: float,
    chunk_size: int,
    ping_concurrency: int,
    timeout: float,
    test_url_count: int,
) -> float:
    """Upper bound for a chunk: startup + request batches + margin."""
    batches = math.ceil(chunk_size / max(1, ping_concurrency))
    return startup_timeout + batches * timeout * max(1, test_url_count) + 30


def iter_chunk_results(
    chunks: list[list[str]],
    max_workers: int,
    ceiling: float,
    process: Callable[..., list[tuple[str, bool, float]]],
    process_args: tuple[Any, ...] = (),
) -> Iterator[
    tuple[
        list[str],
        int,
        list[tuple[str, bool, float]] | None,
        Exception | None,
        bool,
    ]
]:
    """Yield chunk results as they finish, enforcing a per-chunk deadline.

    A bounded number of chunks are submitted at once so a queued chunk's
    deadline starts when it actually starts. Timed-out chunks are reported
    rather than dropped; an unkillable worker is left to its own internal
    timeouts and the local pool is shut down without waiting on it.
    """
    queue = deque(enumerate(chunks))
    pending: dict[concurrent.futures.Future, tuple[list[str], int, float]] = {}
    workers = max(1, max_workers)
    executor = concurrent.futures.ThreadPoolExecutor(max_workers=workers)
    poll = min(0.25, max(0.01, ceiling / 4))

    def pump() -> None:
        while len(pending) < workers and queue:
            idx, chunk = queue.popleft()
            future = executor.submit(process, chunk, idx, *process_args)
            pending[future] = (chunk, idx, time.monotonic())

    try:
        pump()
        while pending:
            done, _ = concurrent.futures.wait(
                pending,
                timeout=poll,
                return_when=concurrent.futures.FIRST_COMPLETED,
            )
            now = time.monotonic()
            for future in list(pending):
                chunk, idx, started = pending[future]
                if future in done:
                    del pending[future]
                    try:
                        yield chunk, idx, future.result(), None, False
                    except Exception as exc:
                        yield chunk, idx, None, exc, False
                elif now - started >= ceiling:
                    del pending[future]
                    future.cancel()
                    yield chunk, idx, None, None, True
            pump()
    finally:
        executor.shutdown(wait=False, cancel_futures=True)
