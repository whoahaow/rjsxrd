"""Batch runner for Xray config testing.

Extracted from xray_tester.py. Handles concurrent batch testing of VPN
configs via Xray-core. Delegates process lifecycle and config building
to the parent XrayTester instance.
"""

import asyncio
import concurrent.futures
import contextlib
import sys
import threading
import time
from collections.abc import Callable
from typing import TYPE_CHECKING

from config.settings import (
    MAX_CONFIGS_PER_FILE,
    XRAY_BASE_PORT,
    XRAY_BATCH_PORT_RANGE_SIZE,
    XRAY_STARTUP_TIMEOUT,
)
from utils.executor_cache import ExecutorCache
from utils.logger import log
from utils.progress import get_async_pbar
from utils.progress import get_sync_pbar as _tqdm_sync
from utils.smart_eta import SmartETA
from utils.xray_batch_ops import (
    chunk_timeout_ceiling,
    partition_poison_urls,
    ping_ports,
    ping_through_proxy_async,
    ping_through_proxy_curl,
    ping_through_proxy_requests,
)

if TYPE_CHECKING:  # runtime import would be circular: xray_tester imports BatchRunner
    from utils.xray_tester import XrayTester

_BISECT_FALLBACK_SIZE = 8


class BatchRunner:
    """Orchestrates batch testing of VPN configs via an XrayTester instance.

    Takes an XrayTester and runs concurrent/single-config tests through it.
    Owns the batch loop logic, progress tracking, ETA estimation, and
    result aggregation. Process lifecycle (start/stop xray, config building)
    stays on the tester.
    """

    def __init__(self, tester: "XrayTester") -> None:
        self.tester = tester

    # ── Public API ──────────────────────────────────────────────────

    def test_through_socks(
        self, socks_port: int, timeout: float, verbose: bool = False
    ) -> tuple[bool, float]:
        """Test connection through SOCKS proxy - HTTP only (port already verified)."""
        return self._http_ping_through_proxy(socks_port, timeout, verbose)

    def test_single_config(
        self,
        url: str,
        timeout: float,
        verbose: bool = False,
        max_retries: int = 1,
        skip_tcp_ping: bool = False,
    ) -> tuple[str, bool, float, str]:
        """Test config through Xray HTTP test only."""
        last_error = "Unknown error"

        for attempt in range(max_retries):
            valid, error = self.tester._quick_validate_url(url)
            if not valid:
                self.tester._track_error(error)
                return (url, False, 0.0, error)

            socks_port = self.tester._get_next_port()
            config = self.tester.create_single_outbound_config(url, socks_port)
            if not config:
                last_error = "Failed to parse config"
                self.tester._track_error(last_error)
                return (url, False, 0.0, last_error)

            success, process, error_msg = self.tester.start_xray_instance(
                config, socks_port, verbose=verbose
            )
            # start_xray_instance returns a process only on success, so this
            # restates that contract rather than adding a new failure mode.
            if not success or process is None:
                self.tester._track_error(error_msg or "Xray failed to start")
                if attempt < max_retries - 1:
                    time.sleep(0.1)
                    continue
                return (url, False, 0.0, error_msg or "Xray failed to start")

            try:
                tested, latency = self.test_through_socks(socks_port, timeout)
                if tested:
                    return (url, tested, latency, "")

                last_error = "HTTP test failed (no response)"
                self.tester._track_error(last_error)

                if attempt < max_retries - 1:
                    time.sleep(0.1)
                    continue
                return (url, False, 0.0, last_error)
            finally:
                self.tester.stop_xray_process(process)

        return (url, False, 0.0, last_error)

    def _process_single_chunk(
        self,
        chunk_urls: list[str],
        chunk_idx: int,
        timeout: float,
        concurrency: int,
        verbose: bool,
        startup_delay: float,
    ) -> list[tuple[str, bool, float]]:
        """Process one chunk: build shared config, start xray, test, cleanup.

        Runs a single chunk end-to-end: creates one xray config with N
        SOCKS inbounds, starts xray, waits for port binding, tests all
        profiles concurrently, kills xray. Returns results for this chunk.

        Designed to run in a worker thread (parallel chunks).
        """
        from config.settings import XRAY_BATCH_PROCESSES

        # Cycle chunk port base within available space to prevent overflow
        # past 65535 and to stay below the OS ephemeral port range.
        # Ephemeral range: Linux ~32768, Windows ~49152.
        if sys.platform == "win32":
            _max_batch_port = 49000
        else:
            _max_batch_port = 32000
        _available = _max_batch_port - XRAY_BASE_PORT
        _slots = max(XRAY_BATCH_PROCESSES, _available // XRAY_BATCH_PORT_RANGE_SIZE)
        _cycled_idx = chunk_idx % _slots
        chunk_port_base = XRAY_BASE_PORT + _cycled_idx * XRAY_BATCH_PORT_RANGE_SIZE

        # Build one config with N inbounds
        config, port_map = self.tester.create_multi_config(chunk_urls, chunk_port_base)
        if not config or not port_map:
            # All configs in this chunk failed to parse
            return [(url, False, 0.0) for url in chunk_urls]

        # Track parse failures — URLs that create_multi_config couldn't handle
        tested_urls = set(port_map.values())
        failed_results = [(url, False, 0.0) for url in chunk_urls if url not in tested_urls]

        # Start xray — poll the first and last allocated inbound ports
        first_port = min(port_map.keys())
        last_port = max(port_map.keys())
        startup_timeout = max(XRAY_STARTUP_TIMEOUT, 3.0 + len(port_map) / 150.0)
        success, process, error = self.tester.start_xray_instance(
            config,
            first_port,
            startup_timeout=startup_timeout,
            extra_check_ports=[last_port] if last_port != first_port else None,
        )
        # Same contract as the single-config path above.
        if not success or process is None:
            log(
                f"Chunk {chunk_idx + 1}: xray failed to start on port {first_port}: {error or 'unknown'}"
            )
            return self._recover_failed_start(
                chunk_urls,
                chunk_idx,
                timeout,
                concurrency,
                verbose,
                startup_delay,
                error or "",
            )

        # Wait for port binding (port poll in start_xray_instance already waited,
        # this extra delay ensures all inbounds are registered in xray's event loop)
        if startup_delay > 0:
            time.sleep(startup_delay)

        try:
            chunk_workers = min(concurrency, max(len(port_map), 1))
            chunk_results = self._test_batch_concurrent(port_map, timeout, chunk_workers, verbose)
            return failed_results + chunk_results
        finally:
            self.tester.stop_xray_process(process)

    @staticmethod
    def _looks_like_config_error(error: str) -> bool:
        text = error.lower()
        if not text:
            return False
        if (
            "port in use" in text
            or "address already in use" in text
            or "port not listening" in text
        ):
            return False
        return any(
            marker in text
            for marker in (
                "failed to load config",
                "failed to build",
                "invalid config",
                "config_rejected",
                "config rejected",
                "infra/conf",
                "unsupported",
                "removed feature",
            )
        )

    def _isolate_poison_urls(self, chunk_urls: list[str]) -> list[str]:
        if not self.tester.xray_path:
            return []
        candidates = []
        for idx, url in enumerate(chunk_urls):
            outbound = self.tester._url_to_outbound(url, f"proxy{idx}")
            if not outbound:
                continue
            self.tester._apply_fragment(outbound)
            candidates.append((url, outbound))
        try:
            return partition_poison_urls(candidates, self.tester.validate_config_syntax)
        except (OSError, ValueError, TypeError, RuntimeError) as e:
            log(f"Syntax isolation skipped: {type(e).__name__}: {str(e)[:100]}")
            return []

    def _recover_failed_start(
        self,
        chunk_urls: list[str],
        chunk_idx: int,
        timeout: float,
        concurrency: int,
        verbose: bool,
        startup_delay: float,
        error: str,
    ) -> list[tuple[str, bool, float]]:
        """Salvage a chunk whose shared xray failed to start.

        Small slices isolate each URL with the single-config path. Larger
        chunks use ``xray run -test`` to find schema-poison URLs in O(log N)
        validations, then bisect recursively or fall back to per-URL tests.
        """
        if len(chunk_urls) <= _BISECT_FALLBACK_SIZE:
            results = []
            for url in chunk_urls:
                tested_url, ok, latency, _err = self.test_single_config(url, timeout, verbose)
                results.append((tested_url, ok, latency))
            return results

        poison = (
            self._isolate_poison_urls(chunk_urls) if self._looks_like_config_error(error) else []
        )
        if poison:
            self.tester._track_error(
                f"Batch poison isolated: {len(poison)} config(s)", category="batch_poison"
            )
            failed = [(url, False, 0.0) for url in poison]
            healthy = [url for url in chunk_urls if url not in set(poison)]
            if healthy:
                return failed + self._process_single_chunk(
                    healthy, chunk_idx, timeout, concurrency, verbose, startup_delay
                )
            return failed

        self.tester._track_error(
            f"Batch startup bisection: {error[:120]}", category="batch_bisection"
        )
        mid = len(chunk_urls) // 2
        left = self._process_single_chunk(
            chunk_urls[:mid], chunk_idx, timeout, concurrency, verbose, startup_delay
        )
        right = self._process_single_chunk(
            chunk_urls[mid:], chunk_idx, timeout, concurrency, verbose, startup_delay
        )
        return left + right

    def _test_batch_shared_xray(
        self,
        urls: list[str],
        concurrency: int | None = None,
        timeout: float | None = None,
        verbose: bool = False,
        progress_callback: Callable | None = None,
    ) -> list[tuple[str, bool, float]]:
        """Batch mode: shared xray per chunk (v2rayN-style).

        Chunks profiles by XRAY_BATCH_SIZE. Each chunk builds ONE xray config
        with N SOCKS inbounds, starts ONE xray, tests all profiles concurrently
        through their socks5h ports, and kills the xray. With
        XRAY_BATCH_PROCESSES=1 (the v2rayN design) chunks run sequentially; a
        larger value uses a small process pool with a scaled chunk ceiling.

        Returns:
            List of (url, success, latency): working first sorted by latency,
            followed by failed entries for every tested URL.
        """
        from config.settings import (
            VALIDATION_HTTP_TIMEOUT,
            XRAY_BATCH_PING_CONCURRENCY,
            XRAY_BATCH_PROCESSES,
            XRAY_BATCH_SIZE,
            XRAY_BATCH_STARTUP_DELAY_MS,
        )

        if not urls:
            return []

        default_timeout = timeout or VALIDATION_HTTP_TIMEOUT
        ping_concurrency = (
            XRAY_BATCH_PING_CONCURRENCY
            if concurrency is None
            else max(10, min(int(concurrency), 1000))
        )
        batch_size = XRAY_BATCH_SIZE
        max_processes = XRAY_BATCH_PROCESSES
        startup_delay = XRAY_BATCH_STARTUP_DELAY_MS / 1000.0
        per_chunk_concurrency = ping_concurrency

        log(
            f"Batch mode: {len(urls)} configs, batch_size={batch_size}, "
            f"processes={max_processes}, ping_concurrency={per_chunk_concurrency}, "
            f"startup_delay={startup_delay}s, timeout={default_timeout}s"
        )

        # Chunk urls — each chunk gets its own xray with N inbounds
        chunks = [urls[i : i + batch_size] for i in range(0, len(urls), batch_size)]
        num_chunks = len(chunks)

        log(f"Split into {num_chunks} chunk(s), processes={max_processes}")

        all_results: list[tuple[str, bool, float]] = []
        results_lock = threading.Lock()
        working_count = [0]
        last_callback_file = [0]

        # Single progress bar for all chunks (thread-safe via lock on updates)
        pbar = _tqdm_sync(
            total=len(urls),
            desc="Testing | Working: 0/0 (0%) ETA: ?s",
            unit="config",
            unit_scale=True,
            unit_divisor=1000,
            ncols=100,
            bar_format="{l_bar}{bar}| {n_fmt}/{total_fmt} [{elapsed}, {rate_fmt}]",
            mininterval=0.5,
            maxinterval=2.0,
            file=sys.stderr,
            delay=0,
            leave=True,
        )

        def _record_chunk(
            chunk_urls: list[str], chunk_results: list[tuple[str, bool, float]]
        ) -> None:
            with results_lock:
                all_results.extend(chunk_results)
                for _url, success, _latency in chunk_results:
                    if not success:
                        continue
                    working_count[0] += 1
                    if progress_callback:
                        wc = working_count[0]
                        if wc // MAX_CONFIGS_PER_FILE > last_callback_file[0]:
                            last_callback_file[0] = wc // MAX_CONFIGS_PER_FILE
                            sorted_working = [
                                u
                                for u, _s, _l in sorted(
                                    [r for r in all_results if r[1]], key=lambda x: x[2]
                                )
                            ]
                            progress_callback(sorted_working, len(all_results))
                wc = working_count[0]
                done = len(all_results)
                pbar.set_description(f"Testing | Working: {wc}/{done} ({wc / done * 100:.1f}%)")
                pbar.update(len(chunk_urls))

        if max_processes == 1:
            for idx, chunk in enumerate(chunks):
                try:
                    chunk_results = self._process_single_chunk(
                        chunk, idx, default_timeout, per_chunk_concurrency, verbose, startup_delay
                    )
                except Exception as e:
                    self.tester._track_error(f"Chunk {idx + 1} failed: {e}", category="batch_error")
                    log(f"Chunk {idx + 1}: failed: {e}")
                    chunk_results = [(url, False, 0.0) for url in chunk]
                _record_chunk(chunk, chunk_results)
        else:
            ceiling = chunk_timeout_ceiling(
                XRAY_STARTUP_TIMEOUT,
                batch_size,
                per_chunk_concurrency,
                default_timeout,
                len(self.tester.TEST_URLS),
            )
            with concurrent.futures.ThreadPoolExecutor(max_workers=max_processes) as executor:
                future_to_chunk = {
                    executor.submit(
                        self._process_single_chunk,
                        chunks[i],
                        i,
                        default_timeout,
                        per_chunk_concurrency,
                        verbose,
                        startup_delay,
                    ): (chunks[i], i)
                    for i in range(num_chunks)
                }
                for future in concurrent.futures.as_completed(future_to_chunk):
                    chunk_urls, idx = future_to_chunk[future]
                    try:
                        chunk_results = future.result(timeout=ceiling)
                    except concurrent.futures.TimeoutError:
                        self.tester._track_error(
                            f"Chunk {idx + 1} timed out", category="batch_timeout"
                        )
                        log(f"Chunk {idx + 1}: timed out after {ceiling:.1f}s")
                        chunk_results = [(url, False, 0.0) for url in chunk_urls]
                    except Exception as e:
                        self.tester._track_error(
                            f"Chunk {idx + 1} failed: {e}", category="batch_error"
                        )
                        log(f"Chunk {idx + 1}: failed: {e}")
                        chunk_results = [(url, False, 0.0) for url in chunk_urls]
                    _record_chunk(chunk_urls, chunk_results)

        pbar.close()

        # Sort final results: working first (by latency), failed last.
        # Element type spelled out so `working + failed` stays a concatenation.
        working: list[tuple[str, bool, float]] = [(url, s, lat) for url, s, lat in all_results if s]
        working.sort(key=lambda x: x[2])
        failed: list[tuple[str, bool, float]] = [
            (url, s, lat) for url, s, lat in all_results if not s
        ]
        sorted_results = working + failed

        success_rate = len(working) / len(urls) * 100 if urls else 0
        log(
            f"Batch mode complete: {len(working)}/{len(urls)} working "
            f"({success_rate:.1f}%) across {num_chunks} chunk(s)"
        )
        self.tester._print_error_summary()

        return sorted_results

    def test_batch(
        self,
        urls: list[str],
        concurrency: int | None = None,
        timeout: float | None = None,
        verbose: bool = False,
        progress_callback: Callable | None = None,
    ) -> list[tuple[str, bool, float]]:
        """Test configs through Xray with TCP+TLS fallback. Uses async on all platforms.

        Args:
            progress_callback: Called on each working config: fn(working_urls_sorted, total_tested)

        Returns:
            List of (url, success, latency) sorted by latency (working first).
        """
        if not urls:
            return []

        # Check batch mode — short-circuit to shared xray if enabled
        from config.settings import BATCH_MODE_OVERRIDE, XRAY_BATCH_MODE

        batch_mode = BATCH_MODE_OVERRIDE if BATCH_MODE_OVERRIDE is not None else XRAY_BATCH_MODE
        if batch_mode == "batch":
            return self._test_batch_shared_xray(
                urls, concurrency, timeout, verbose, progress_callback
            )

        try:
            from config.settings import (
                ASYNC_CONCURRENCY_LINUX,
                ASYNC_CONCURRENCY_WIN32,
                VALIDATION_HTTP_TIMEOUT,
            )

            default_timeout = VALIDATION_HTTP_TIMEOUT
            max_concurrency_win32 = ASYNC_CONCURRENCY_WIN32
            max_concurrency_linux = ASYNC_CONCURRENCY_LINUX
        except ImportError:
            default_timeout = 10.0
            max_concurrency_win32 = 50
            max_concurrency_linux = 300

        timeout = timeout or default_timeout
        if concurrency is None:
            from utils.system_specs import get_specs

            specs = get_specs()
            concurrency = specs.safe_xray_workers()
            log(f"Auto-detected xray concurrency: {concurrency} (system: {specs.summary()})")

        if sys.platform == "win32":
            concurrency = min(concurrency, max_concurrency_win32)
            log(
                f"Testing {len(urls)} configs (Windows, concurrency={concurrency}, timeout={timeout}s) - Progress bar enabled"
            )
        else:
            concurrency = min(concurrency, max_concurrency_linux)
            log(
                f"Testing {len(urls)} configs (Linux/WSL, concurrency={concurrency}, timeout={timeout}s) - Progress bar enabled"
            )

        # Try async first, fall back to sync if it fails.
        # We catch Exception broadly here because this is a fallback
        # pattern — any failure of the async wrapper should trigger
        # the sync fallback rather than crashing the test pipeline.
        try:
            return self._test_batch_async_wrapper(
                urls, concurrency, timeout, verbose, progress_callback
            )
        except Exception as e:
            log(
                f"Async testing failed ({type(e).__name__}: {str(e)[:100]}), falling back to sync mode"
            )
            return self._test_batch_single(urls, concurrency, timeout, verbose, progress_callback)

    # ── Async batch internals ───────────────────────────────────────

    def _test_batch_async_wrapper(
        self,
        urls: list[str],
        concurrency: int,
        timeout: float,
        verbose: bool,
        progress_callback: Callable | None = None,
    ) -> list[tuple[str, bool, float]]:
        """Simple async wrapper: Xray in threads, HTTP via requests (hybrid approach)."""
        executor = ExecutorCache.get("xray_worker", max_workers=min(concurrency, 300))

        try:
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            loop.set_default_executor(executor)

            results = loop.run_until_complete(
                self._test_batch_async(urls, concurrency, timeout, verbose, progress_callback)
            )

            time.sleep(0.5)

            working: list[tuple[str, bool, float]] = [(url, s, lat) for url, s, lat in results if s]
            working.sort(key=lambda x: x[2])

            success_rate = len(working) / len(urls) * 100 if urls else 0
            log(f"Async testing complete: {len(working)}/{len(urls)} working ({success_rate:.1f}%)")

            self.tester._print_error_summary()

            return working
        finally:
            loop.close()

    async def _test_batch_async(
        self,
        urls: list[str],
        concurrency: int,
        timeout: float,
        verbose: bool,
        progress_callback: Callable | None = None,
    ) -> list[tuple[str, bool, float]]:
        """Test configs with PIPELINED ASYNC (Xray startup overlaps with HTTP testing)."""
        eta_tracker = SmartETA(len(urls), concurrency, timeout)

        semaphore = asyncio.Semaphore(concurrency)
        results = []
        results_lock = asyncio.Lock()
        completed = [0]
        failed_count = [0]
        cleanup_futures: list = []

        pbar = get_async_pbar(
            total=len(urls),
            desc="Testing | Working: 0 (0%) ETA: ?s",
            unit="config",
            unit_scale=True,
            unit_divisor=1000,
            bar_format="{l_bar}{bar}| {n_fmt}/{total_fmt} [{elapsed}, {rate_fmt}]",
            mininterval=0.1,
            maxinterval=1.0,
            file=sys.stderr,
            delay=0,
            leave=True,
        )
        if pbar is not None:
            pbar.set_description("Testing | Working: 0 (0%) ETA: ?s")

        # Progressive upload tracking
        working_results: list = []
        last_callback_file = [0]

        async def test_with_semaphore(url: str) -> tuple[str, bool, float]:
            try:
                async with semaphore:
                    t0 = time.time()
                    try:
                        result = await self._test_single_config_pipelined_async(
                            url, timeout, verbose=False, cleanup_futures=cleanup_futures
                        )
                        duration = time.time() - t0
                        async with results_lock:
                            completed[0] += 1
                            count = completed[0]
                            if not result[1]:
                                failed_count[0] += 1
                            working_count = count - failed_count[0]
                            success_rate = (working_count / count * 100) if count > 0 else 0
                            if result[1]:
                                working_results.append((result[2], url))
                            # Atomic check+update prevents multiple coroutines
                            # from firing the same callback simultaneously
                            should_fire = False
                            if result[1] and progress_callback:
                                current_file = working_count // MAX_CONFIGS_PER_FILE
                                if current_file > last_callback_file[0]:
                                    should_fire = True
                                    last_callback_file[0] = current_file
                                    snapshot = [
                                        u for _, u in sorted(working_results, key=lambda x: x[0])
                                    ]

                        if should_fire and progress_callback is not None:
                            loop = asyncio.get_running_loop()
                            await loop.run_in_executor(None, progress_callback, snapshot, count)
                        eta_tracker.record_completion(duration)
                        if pbar:
                            pbar.update(1)
                            pbar.set_description(
                                f"Testing | ETA {eta_tracker.description} | Working: {working_count} ({success_rate:.1f}%)"
                            )
                        elif count % 50 == 0 or count == len(urls):
                            log(
                                f"Progress: {count}/{len(urls)} ({count / (time.time() - t0 + 0.01):.1f}/s, ETA: {eta_tracker.description}) - Working: {working_count} ({success_rate:.1f}%)"
                            )
                        return result
                    except (TimeoutError, OSError, RuntimeError) as e:
                        duration = time.time() - t0
                        if verbose:
                            log(
                                f"Async test failed for {url[:60]}: {type(e).__name__}: {str(e)[:100]}"
                            )
                        async with results_lock:
                            completed[0] += 1
                            failed_count[0] += 1
                            working_count = completed[0] - failed_count[0]
                            success_rate = (
                                (working_count / completed[0] * 100) if completed[0] > 0 else 0
                            )
                        eta_tracker.record_completion(duration)
                        if pbar:
                            pbar.update(1)
                            pbar.set_description(
                                f"Testing | ETA {eta_tracker.description} | Working: {working_count} ({success_rate:.1f}%)"
                            )
                        return (url, False, 0.0)
            finally:
                pass

        tasks = [test_with_semaphore(url) for url in urls]
        task_results = await asyncio.gather(*tasks, return_exceptions=True)

        if cleanup_futures:
            await asyncio.wait_for(
                asyncio.gather(*cleanup_futures, return_exceptions=True),
                timeout=120,
            )

        if pbar:
            with contextlib.suppress(RuntimeError, OSError):
                await asyncio.get_event_loop().run_in_executor(None, pbar.close)

        for i, result in enumerate(task_results):
            # `gather(return_exceptions=True)` can hand back a BaseException that
            # is not an Exception — `asyncio.CancelledError` has been one since
            # 3.8 — and every consumer unpacks these entries as
            # (url, ok, latency) tuples.
            if isinstance(result, BaseException):
                results.append((urls[i], False, 0.0))
            else:
                results.append(result)

        return results

    async def _test_single_config_pipelined_async(
        self, url: str, timeout: float, verbose: bool = False, cleanup_futures: "list | None" = None
    ) -> tuple[str, bool, float]:
        """Pipelined test: Xray in thread, curl_cffi async HTTP with socks5h://."""
        loop = asyncio.get_running_loop()

        socks_port = self.tester._get_next_port()
        config = self.tester.create_single_outbound_config(url, socks_port)

        if not config:
            self.tester._track_error("parse_error")
            return (url, False, 0.0)

        def start_xray_sync():
            success, process, error = self.tester.start_xray_instance(
                config, socks_port, verbose=False
            )
            return (process, success, error)

        try:
            process, success, error = await asyncio.wait_for(
                loop.run_in_executor(None, start_xray_sync),
                timeout=XRAY_STARTUP_TIMEOUT,
            )
        except TimeoutError:
            self.tester._track_error("xray_startup_timeout")
            if verbose:
                log(f"Xray startup timed out after {XRAY_STARTUP_TIMEOUT}s for {url[:60]}")
            return (url, False, 0.0)

        if not success:
            self.tester._track_error(error or "Xray_failed")
            return (url, False, 0.0)

        try:
            tested, latency = await self._http_ping_through_proxy_async(
                socks_port, timeout, verbose=verbose
            )
            if tested:
                return (url, True, latency)
            self.tester._track_error("HTTP_test_failed")
            return (url, False, 0.0)
        finally:
            cleanup_future = loop.run_in_executor(None, self.tester.stop_xray_process, process)
            if cleanup_futures is not None:
                cleanup_futures.append(cleanup_future)

    # ── HTTP ping methods ───────────────────────────────────────────

    def _http_ping_through_proxy(
        self, socks_port: int, timeout: float, verbose: bool = False
    ) -> tuple[bool, float]:
        """HTTP request through proxy using curl_cffi (requests fallback)."""
        return self._http_ping_through_proxy_curl(socks_port, timeout, verbose)

    def _http_ping_through_proxy_curl(
        self, socks_port: int, timeout: float, verbose: bool = False
    ) -> tuple[bool, float]:
        """HTTP request through proxy using curl_cffi (single Session)."""
        return ping_through_proxy_curl(
            socks_port, timeout, self.tester.TEST_URLS, self.tester._validate_response, verbose
        )

    def _http_ping_through_proxy_requests(
        self, socks_port: int, timeout: float, verbose: bool = False
    ) -> tuple[bool, float]:
        """HTTP request through proxy using requests with socks5h:// (remote DNS)."""
        return ping_through_proxy_requests(
            socks_port, timeout, self.tester.TEST_URLS, self.tester._validate_response, verbose
        )

    async def _http_ping_through_proxy_async(
        self, socks_port: int, timeout: float, verbose: bool = False
    ) -> tuple[bool, float]:
        """Native curl_cffi async HTTP test through SOCKS5 proxy."""
        return await ping_through_proxy_async(
            socks_port, timeout, self.tester.TEST_URLS, self.tester._validate_response, verbose
        )

    # ── Sync batch internals ────────────────────────────────────────

    def _run_single_config_test(
        self,
        url: str,
        timeout: float,
        eta_tracker: SmartETA,
        completed: list,
        failed_count: list,
        pbar,
        total_urls: int,
    ) -> tuple[str, bool, float]:
        """Test a single config and update progress tracking.

        Extracted from _test_batch_single's inner closure so it can be tested
        in isolation. Returns (url, success, latency) tuple.
        """
        t0 = time.time()
        try:
            result = self.test_single_config(
                url, timeout, verbose=False, max_retries=1, skip_tcp_ping=False
            )
            duration = time.time() - t0

            completed[0] += 1
            count = completed[0]
            if not result[1]:
                failed_count[0] += 1
            working_count = count - failed_count[0]
            success_rate = (working_count / count * 100) if count > 0 else 0
            eta_tracker.record_completion(duration)
            if pbar:
                pbar.update(1)
                pbar.set_description(
                    f"Testing | ETA {eta_tracker.description} | Working: {working_count} ({success_rate:.1f}%)"
                )
            elif count % 50 == 0 or count == total_urls:
                log(
                    f"Progress: {count}/{total_urls} ({count / (time.time() - t0 + 0.01):.1f}/s, ETA: {eta_tracker.description}) - Working: {working_count} ({success_rate:.1f}%)"
                )
            return (result[0], result[1], result[2])
        except (OSError, RuntimeError, ValueError) as e_test:
            duration = time.time() - t0
            log(f"_run_single_config_test: unexpected error testing {url}: {e_test}")
            completed[0] += 1
            working_count = completed[0] - failed_count[0]
            success_rate = (working_count / completed[0] * 100) if completed[0] > 0 else 0
            eta_tracker.record_completion(duration)
            if pbar:
                pbar.update(1)
                pbar.set_description(
                    f"Testing | ETA {eta_tracker.description} | Working: {working_count} ({success_rate:.1f}%)"
                )
            return (url, False, 0.0)

    def _test_batch_single(
        self,
        urls: list[str],
        concurrency: int,
        timeout: float,
        verbose: bool,
        progress_callback: Callable | None = None,
    ) -> list[tuple[str, bool, float]]:
        """Single-config mode: Test each config individually with fallback."""
        eta_tracker = SmartETA(len(urls), concurrency, timeout)
        start_time = time.time()
        results = []
        results_lock = threading.Lock()
        completed = [0]
        failed_count = [0]
        max_future_timeout = timeout * 3 + 10

        log(f"Starting single-config test with {concurrency} workers...")
        t = self.tester

        pbar = _tqdm_sync(
            total=len(urls),
            desc="Testing | Working: 0 (0%) ETA: ?s",
            unit="config",
            unit_scale=True,
            unit_divisor=1000,
            ncols=100,
            bar_format="{l_bar}{bar}| {n_fmt}/{total_fmt} [{elapsed}, {rate_fmt}]",
            mininterval=0.1,
            maxinterval=1.0,
            file=sys.stderr,
            delay=0,
            leave=True,
        )

        executor = ExecutorCache.get("xray_chain_test", max_workers=concurrency)
        # Progressive upload tracking (sync mode)
        working_results_sync = []
        last_callback_file = [0]
        futures = {
            executor.submit(
                self._run_single_config_test,
                url,
                timeout,
                eta_tracker,
                completed,
                failed_count,
                pbar,
                len(urls),
            ): url
            for url in urls
        }
        for future in concurrent.futures.as_completed(futures):
            try:
                result = future.result(timeout=max_future_timeout)
                with results_lock:
                    results.append(result)
                    if result[1]:
                        working_results_sync.append((result[2], futures[future]))
                    wc = len(working_results_sync)
                    if result[1] and progress_callback:
                        cf = wc // MAX_CONFIGS_PER_FILE
                        if cf > last_callback_file[0]:
                            sorted_w = [
                                u for _, u in sorted(working_results_sync, key=lambda x: x[0])
                            ]
                            last_callback_file[0] = cf
                        else:
                            sorted_w = None
                    else:
                        sorted_w = None
                if sorted_w is not None and progress_callback:
                    progress_callback(sorted_w, wc)
            except concurrent.futures.TimeoutError:
                url = futures[future]
                with results_lock:
                    results.append((url, False, 0.0))
                    completed[0] += 1
                    failed_count[0] += 1
            except (OSError, RuntimeError, ValueError) as e_result:
                url = futures[future]
                log(f"as_completed: unexpected error for {url}: {e_result}")
                with results_lock:
                    results.append((url, False, 0.0))

        if pbar:
            pbar.close()

        t.cleanup()

        working: list[tuple[str, bool, float]] = [(url, s, lat) for url, s, lat in results if s]
        working.sort(key=lambda x: x[2])

        elapsed = time.time() - start_time
        success_rate = len(working) / len(urls) * 100 if urls else 0
        log(
            f"Single-config complete: {len(working)}/{len(urls)} working ({success_rate:.1f}%) in {elapsed:.1f}s"
        )

        t._print_error_summary()

        return working

    def _test_batch_concurrent(
        self,
        port_map: dict[int, str],
        timeout: float,
        concurrency: int,
        verbose: bool = False,
        executor_name: str | None = None,
    ) -> list[tuple[str, bool, float]]:
        """Ping every port concurrently; ``executor_name`` kept for compatibility."""
        del executor_name
        return ping_ports(
            port_map,
            timeout,
            concurrency,
            self.tester.TEST_URLS,
            self.tester._validate_response,
            verbose,
        )
