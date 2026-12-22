"""Tests for BatchRunner — shared-xray batch mode dispatch and orchestration."""

import os
import threading
from unittest.mock import MagicMock
from unittest.mock import patch as mock_patch

import pytest

pytestmark = pytest.mark.unit


class TestBatchModeSwitch:
    """Test that test_batch() dispatches correctly based on XRAY_BATCH_MODE."""

    def _make_mock_tester(self):
        """Create a mock XrayTester with all methods BatchRunner calls."""
        from unittest.mock import MagicMock

        tester = MagicMock()
        tester.xray_path = "/fake/xray"
        tester._running_processes = []
        tester._config_files = {}
        tester._process_lock = threading.Lock()
        tester._port_counter = [20000]
        tester._port_lock = threading.Lock()
        tester._error_stats = {}
        tester._error_samples = {}
        tester._error_stats_lock = threading.Lock()
        tester._thread_local = threading.local()
        return tester

    def test_batch_mode_dispatches_to_shared_xray(self):
        """When XRAY_BATCH_MODE='batch', test_batch calls _test_batch_shared_xray."""
        from config.settings import BATCH_MODE_OVERRIDE
        from utils.xray_batch import BatchRunner

        # Save original override
        orig_override = BATCH_MODE_OVERRIDE

        try:
            # Force batch mode via override
            import config.settings as _settings

            _settings.BATCH_MODE_OVERRIDE = "batch"

            tester = self._make_mock_tester()
            runner = BatchRunner(tester)

            # Mock _test_batch_shared_xray to return known results
            expected = [("vless://a", True, 50.0), ("vless://b", False, 0.0)]
            with mock_patch.object(
                runner, "_test_batch_shared_xray", return_value=expected
            ) as mock_method:
                result = runner.test_batch(["vless://a", "vless://b"])

                assert mock_method.called, "_test_batch_shared_xray was not called"
                assert result == expected

        finally:
            # Restore override
            import config.settings as _settings

            _settings.BATCH_MODE_OVERRIDE = orig_override

    def test_single_mode_dispatches_to_async(self):
        """When XRAY_BATCH_MODE='single', test_batch uses existing async path."""
        from config.settings import BATCH_MODE_OVERRIDE
        from utils.xray_batch import BatchRunner

        orig_override = BATCH_MODE_OVERRIDE

        try:
            import config.settings as _settings

            _settings.BATCH_MODE_OVERRIDE = "single"

            tester = self._make_mock_tester()
            runner = BatchRunner(tester)

            # Mock _test_batch_async_wrapper to return known results
            expected = [("vless://a", True, 50.0)]
            with mock_patch.object(
                runner, "_test_batch_async_wrapper", return_value=expected
            ) as mock_method:
                result = runner.test_batch(["vless://a"])

                assert mock_method.called, "_test_batch_async_wrapper was not called"
                assert result == expected

        finally:
            import config.settings as _settings

            _settings.BATCH_MODE_OVERRIDE = orig_override

    def test_override_takes_precedence_over_env(self):
        """BATCH_MODE_OVERRIDE takes precedence over XRAY_BATCH_MODE env var."""
        from config.settings import BATCH_MODE_OVERRIDE
        from utils.xray_batch import BatchRunner

        orig_override = BATCH_MODE_OVERRIDE

        try:
            import config.settings as _settings

            # Set env to "single" but override to "batch"
            os.environ["XRAY_BATCH_MODE"] = "single"
            # Force-reload the module-level constant by patching
            _settings.BATCH_MODE_OVERRIDE = "batch"

            tester = self._make_mock_tester()
            runner = BatchRunner(tester)

            with (
                mock_patch.object(runner, "_test_batch_shared_xray", return_value=[]) as mock_batch,
                mock_patch.object(
                    runner, "_test_batch_async_wrapper", return_value=[]
                ) as mock_single,
            ):
                runner.test_batch(["vless://a"])

                assert mock_batch.called, (
                    "_test_batch_shared_xray should be called when override=batch"
                )
                assert not mock_single.called, "_test_batch_async_wrapper should NOT be called"

        finally:
            import config.settings as _settings

            _settings.BATCH_MODE_OVERRIDE = orig_override
            os.environ.pop("XRAY_BATCH_MODE", None)

    def test_empty_urls_returns_empty(self):
        """Empty URL list returns [] regardless of mode."""
        from utils.xray_batch import BatchRunner

        tester = self._make_mock_tester()
        runner = BatchRunner(tester)

        result = runner.test_batch([])
        assert result == []

    def test_shared_xray_empty_urls(self):
        """_test_batch_shared_xray with empty urls returns []."""
        from utils.xray_batch import BatchRunner

        tester = self._make_mock_tester()
        runner = BatchRunner(tester)

        result = runner._test_batch_shared_xray([])
        assert result == []


class TestBatchSharedXray:
    """Test the _test_batch_shared_xray orchestration with mocks."""

    def _make_tester_with_mocks(self):
        """Create BatchRunner with all xray methods mocked."""
        from unittest.mock import MagicMock

        from utils.xray_batch import BatchRunner

        tester = MagicMock()
        tester.xray_path = "/fake/xray"
        tester._running_processes = []
        tester._config_files = {}
        tester._process_lock = threading.Lock()
        tester._port_counter = [20000]
        tester._port_lock = threading.Lock()
        tester._error_stats = {}
        tester._error_samples = {}
        tester._error_stats_lock = threading.Lock()
        tester._thread_local = threading.local()
        tester._print_error_summary = MagicMock()

        runner = BatchRunner(tester)
        return runner, tester

    def test_single_chunk_all_working(self):
        """Single chunk where all configs work."""
        runner, tester = self._make_tester_with_mocks()

        urls = [f"vless://{i}@host.com" for i in range(3)]
        port_map = {20000: urls[0], 20001: urls[1], 20002: urls[2]}

        tester.create_multi_config.return_value = (
            {"log": {}, "inbounds": [], "outbounds": [], "routing": {}},
            port_map,
        )
        tester.start_xray_instance.return_value = (True, MagicMock(), "")
        runner._test_batch_concurrent = MagicMock(
            return_value=[(urls[0], True, 30.0), (urls[1], True, 50.0), (urls[2], True, 100.0)]
        )

        result = runner._test_batch_shared_xray(urls)

        assert len(result) == 3
        # Sorted by latency: 30, 50, 100
        assert result[0][2] <= result[1][2] <= result[2][2]
        assert all(s for _, s, _ in result)

        # Verify create_multi_config was called with the chunk
        tester.create_multi_config.assert_called_once()

        # Verify start_xray was called with first port
        tester.start_xray_instance.assert_called_once()
        args, _ = tester.start_xray_instance.call_args
        assert args[1] == 20000  # first port in port_map

        # Verify cleanup
        tester.stop_xray_process.assert_called_once()

    def test_multiple_chunks(self):
        """Multiple chunks each get their own xray process."""
        runner, tester = self._make_tester_with_mocks()

        # Create enough urls for 2 chunks (with small batch size via settings override)
        urls = [f"vless://{i}@host.com" for i in range(5)]

        # First chunk returns port_map with 3 ports, second with 2
        def make_multi_config_side_effect(chunk_urls, base_port):
            port_map = {base_port + i: url for i, url in enumerate(chunk_urls)}
            return ({"inbounds": list(port_map.keys()), "outbounds": [], "routing": {}}, port_map)

        tester.create_multi_config.side_effect = make_multi_config_side_effect
        tester.start_xray_instance.return_value = (True, MagicMock(), "")

        # Track concurrent calls
        chunk_results_map = {}

        def concurrent_side_effect(port_map, timeout, concurrency, verbose, **kwargs):
            chunk_results_map[len(chunk_results_map)] = list(port_map.values())
            return [(url, True, 50.0 + i * 10) for i, (url, _) in enumerate(port_map.items())]

        runner._test_batch_concurrent = MagicMock(side_effect=concurrent_side_effect)

        # Override batch size for test
        with mock_patch("config.settings.XRAY_BATCH_SIZE", 3):
            result = runner._test_batch_shared_xray(urls)

        assert len(result) == 5  # all urls have results
        assert tester.create_multi_config.call_count == 2  # 2 chunks
        assert tester.start_xray_instance.call_count == 2  # 2 xrays
        assert tester.stop_xray_process.call_count == 2  # 2 cleanups

    def test_chunk_with_parse_failures(self):
        """URLs that fail to parse are reported as failed, not dropped."""
        runner, tester = self._make_tester_with_mocks()

        urls = ["vless://good1@host.com", "invalid-url", "vless://good2@host.com"]
        port_map = {20000: urls[0], 20002: urls[2]}  # url[1] failed to parse

        tester.create_multi_config.return_value = (
            {"inbounds": [{}], "outbounds": [], "routing": {}},
            port_map,
        )
        tester.start_xray_instance.return_value = (True, MagicMock(), "")
        runner._test_batch_concurrent = MagicMock(
            return_value=[(urls[0], True, 40.0), (urls[2], True, 60.0)]
        )

        result = runner._test_batch_shared_xray(urls)

        assert len(result) == 3
        # The invalid URL should be failed
        failed = [(u, s, latency) for u, s, latency in result if not s]
        assert len(failed) == 1
        assert failed[0][0] == "invalid-url"

    def test_xray_startup_failure_isolates_small_chunk(self):
        """A small chunk falls back to per-URL isolation instead of dropping all."""
        runner, tester = self._make_tester_with_mocks()

        urls = ["vless://a@host.com", "vless://b@host.com"]
        port_map = {20000: urls[0], 20001: urls[1]}

        tester.create_multi_config.return_value = ({"inbounds": [{}]}, port_map)
        tester.start_xray_instance.return_value = (False, None, "Port in use")
        runner.test_single_config = MagicMock(
            side_effect=[(urls[0], True, 12.0, ""), (urls[1], False, 0.0, "dead")]
        )

        result = runner._test_batch_shared_xray(urls)

        assert result[0] == (urls[0], True, 12.0)
        assert result[1] == (urls[1], False, 0.0)

        # stop_xray should NOT be called (startup failed, nothing to stop)
        tester.stop_xray_process.assert_not_called()

    def test_create_multi_config_returns_none(self):
        """When create_multi_config returns None, chunk is skipped."""
        runner, tester = self._make_tester_with_mocks()

        urls = ["vless://a@host.com"]
        tester.create_multi_config.return_value = (None, {})

        result = runner._test_batch_shared_xray(urls)

        assert len(result) == 1
        assert result[0][1] is False  # failed

        # xray should NOT be started
        tester.start_xray_instance.assert_not_called()


class TestBatchRecoveryAndProgress:
    """Startup failures are salvaged and progress snapshots stay latency-sorted."""

    def _make_runner(self):
        return TestBatchSharedXray()._make_tester_with_mocks()

    def test_poison_config_isolated_by_syntax_bisection(self):
        runner, tester = self._make_runner()
        urls = [f"vless://u{i}@host.com" for i in range(20)]
        poison = urls[13]

        def make_config(chunk_urls, base_port):
            ports = {base_port + i: url for i, url in enumerate(chunk_urls)}
            return {"inbounds": [{} for _ in ports], "outbounds": []}, ports

        start_calls: list[int] = []

        def start_side_effect(config, port, **kwargs):
            start_calls.append(port)
            if len(start_calls) == 1:
                return False, None, "failed to load config: infra/conf"
            return True, MagicMock(), ""

        tester.create_multi_config.side_effect = make_config
        tester.start_xray_instance.side_effect = start_side_effect
        tester._url_to_outbound.side_effect = lambda url, tag: {"id": url}
        tester.validate_config_syntax.side_effect = lambda config: (
            (
                False,
                "failed to load config",
            )
            if any(o["id"] == poison for o in config["outbounds"])
            else (True, "Configuration OK.")
        )
        runner._test_batch_concurrent = MagicMock(
            side_effect=lambda port_map, timeout, concurrency, verbose: [
                (url, True, float(i + 1)) for i, url in enumerate(port_map.values())
            ]
        )

        with mock_patch("config.settings.XRAY_BATCH_STARTUP_DELAY_MS", 0):
            result = runner._test_batch_shared_xray(urls, timeout=1.0)

        assert len(result) == 20
        assert [u for u, ok, _ in result if not ok] == [poison]
        assert {u for u, ok, _ in result if ok} == set(urls) - {poison}
        assert len(start_calls) == 2
        assert any(
            call.kwargs.get("category") == "batch_poison"
            for call in tester._track_error.call_args_list
        )

    def test_non_schema_startup_failure_bisects_to_single_isolation(self):
        runner, tester = self._make_runner()
        urls = [f"vless://u{i}@host.com" for i in range(20)]
        bad = urls[7]

        def make_config(chunk_urls, base_port):
            ports = {base_port + i: url for i, url in enumerate(chunk_urls)}
            return {
                "inbounds": [{} for _ in ports],
                "outbounds": [],
                "urls": list(chunk_urls),
            }, ports

        def start_side_effect(config, port, **kwargs):
            if bad in config.get("urls", []):
                return False, None, "Port in use"
            return True, MagicMock(), ""

        tester.create_multi_config.side_effect = make_config
        tester.start_xray_instance.side_effect = start_side_effect
        runner._test_batch_concurrent = MagicMock(
            side_effect=lambda port_map, timeout, concurrency, verbose: [
                (url, True, 20.0) for url in port_map.values()
            ]
        )
        runner.test_single_config = MagicMock(
            side_effect=lambda url, timeout, verbose: (
                url,
                url != bad,
                0.0 if url == bad else 20.0,
                "",
            )
        )

        with mock_patch("config.settings.XRAY_BATCH_STARTUP_DELAY_MS", 0):
            result = runner._test_batch_shared_xray(urls, timeout=1.0)

        assert len(result) == 20
        assert [u for u, ok, _ in result if not ok] == [bad]
        assert len([u for u, ok, _ in result if ok]) == 19
        assert any(
            call.kwargs.get("category") == "batch_bisection"
            for call in tester._track_error.call_args_list
        )

    def test_progress_callback_sorts_working_urls_by_latency(self):
        runner, _tester = self._make_runner()
        urls = ["vless://u0", "vless://u1", "vless://u2"]
        latency = {urls[0]: 90.0, urls[1]: 10.0, urls[2]: 40.0}
        runner._process_single_chunk = MagicMock(
            side_effect=[
                [(urls[0], True, 90.0), (urls[1], True, 10.0)],
                [(urls[2], True, 40.0)],
            ]
        )
        reported = []

        with (
            mock_patch("config.settings.XRAY_BATCH_SIZE", 2),
            mock_patch("config.settings.XRAY_BATCH_STARTUP_DELAY_MS", 0),
            mock_patch("utils.xray_batch.MAX_CONFIGS_PER_FILE", 1),
            mock_patch("utils.xray_batch._tqdm_sync", MagicMock()),
        ):
            result = runner._test_batch_shared_xray(
                urls,
                timeout=1.0,
                progress_callback=lambda items, count: reported.append(list(items)),
            )

        assert len(result) == 3
        assert reported
        for snapshot in reported:
            assert snapshot == sorted(snapshot, key=lambda u: latency[u])
        assert reported[-1] == [urls[1], urls[2], urls[0]]

    def test_parallel_chunk_timeout_marks_failed_and_keeps_healthy(self):
        import time

        runner, tester = self._make_runner()
        urls = ["vless://slow", "vless://fast"]

        def fake_chunk(chunk, idx, timeout, concurrency, verbose, startup_delay):
            if chunk == ["vless://slow"]:
                time.sleep(0.3)
            return [(chunk[0], True, 5.0)]

        runner._process_single_chunk = MagicMock(side_effect=fake_chunk)
        with (
            mock_patch("config.settings.XRAY_BATCH_SIZE", 1),
            mock_patch("config.settings.XRAY_BATCH_PROCESSES", 2),
            mock_patch("config.settings.XRAY_BATCH_STARTUP_DELAY_MS", 0),
            mock_patch("utils.xray_batch.chunk_timeout_ceiling", return_value=0.05),
            mock_patch("utils.xray_batch._tqdm_sync", MagicMock()),
        ):
            result = runner._test_batch_shared_xray(urls, timeout=1.0)

        by_url = {url: ok for url, ok, _ in result}
        assert len(result) == 2
        assert by_url["vless://fast"] is True
        assert by_url["vless://slow"] is False
        assert any(
            call.kwargs.get("category") == "batch_timeout"
            for call in tester._track_error.call_args_list
        )

    def test_chunks_do_not_create_per_chunk_executors(self):
        from utils.executor_cache import ExecutorCache

        runner, _tester = self._make_runner()
        urls = [f"vless://u{i}" for i in range(10)]
        runner._process_single_chunk = MagicMock(
            side_effect=lambda chunk, idx, *args: [(u, True, 1.0) for u in chunk]
        )
        before = set(ExecutorCache._executors)

        with (
            mock_patch("config.settings.XRAY_BATCH_SIZE", 1),
            mock_patch("config.settings.XRAY_BATCH_STARTUP_DELAY_MS", 0),
            mock_patch("utils.xray_batch._tqdm_sync", MagicMock()),
        ):
            runner._test_batch_shared_xray(urls, timeout=1.0)

        new_names = set(ExecutorCache._executors) - before
        assert not [name for name in new_names if name.startswith("batch_chunk_")]


class TestBatchPingEngine:
    """socks5h DNS, status-aware validation, and one shared fallback pool."""

    def test_proxy_url_uses_remote_dns(self):
        from utils.xray_batch_ops import proxy_url

        assert proxy_url(12345) == "socks5h://127.0.0.1:12345"

    def test_curl_ping_uses_socks5h_and_rejects_empty_502(self, monkeypatch):
        import utils.xray_batch_ops as ops
        from utils.xray_tester import XrayTester

        captured = {}

        class FakeResponse:
            status_code = 502
            text = ""

        class FakeSession:
            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def get(self, url, **kwargs):
                captured["proxy"] = kwargs.get("proxy")
                return FakeResponse()

        monkeypatch.setattr(ops, "CURL_CFFI_AVAILABLE", True)
        monkeypatch.setattr(ops, "CurlSession", FakeSession)
        tester = XrayTester.__new__(XrayTester)

        ok, latency = ops.ping_through_proxy_curl(
            2080,
            5.0,
            ["https://www.gstatic.com/generate_204"],
            tester._validate_response,
        )

        assert ok is False
        assert latency == 0.0
        assert captured["proxy"] == "socks5h://127.0.0.1:2080"
        assert tester._validate_response("https://www.gstatic.com/generate_204", "", 204)
        assert not tester._validate_response("https://www.gstatic.com/generate_204", "", 502)

    def test_fallback_ping_reuses_one_named_executor(self, monkeypatch):
        import concurrent.futures

        import utils.xray_batch_ops as ops

        calls = []

        class FakeExecutor:
            def submit(self, fn, *args, **kwargs):
                future = concurrent.futures.Future()
                future.set_result((args[1], True, 1.0))
                return future

        def fake_get(cls, name, max_workers=None):
            calls.append((name, max_workers))
            return FakeExecutor()

        monkeypatch.setattr(ops, "CURL_CFFI_AVAILABLE", False)
        monkeypatch.setattr(ops.ExecutorCache, "get", classmethod(fake_get))

        results = ops.ping_ports({1: "a", 2: "b"}, 1.0, 5, ["u"], lambda *args: True)

        assert len(results) == 2
        assert calls == [("xray_batch_ping", 5)]
        assert not [name for name, _ in calls if name.startswith("batch_chunk_")]

    def test_async_ping_engine_runs_every_port(self, monkeypatch):
        import utils.xray_batch_ops as ops

        seen = []

        async def fake_ping(port, timeout, test_urls, validate, verbose=False):
            seen.append(port)
            return port == 1, 5.0

        monkeypatch.setattr(ops, "CURL_CFFI_AVAILABLE", True)
        monkeypatch.setattr(ops, "ping_through_proxy_async", fake_ping)

        results = ops.ping_ports({1: "a", 2: "b"}, 1.0, 1, ["u"], lambda *args: True)

        assert set(seen) == {1, 2}
        assert {(url, ok) for url, ok, _ in results} == {("a", True), ("b", False)}


class TestBatchSettings:
    """Test that batch mode settings validate correctly."""

    def test_xray_batch_mode_valid_values(self):
        """XRAY_BATCH_MODE accepts 'single' or 'batch'."""
        from config.settings import XRAY_BATCH_MODE

        assert XRAY_BATCH_MODE in ("single", "batch")

    def test_xray_batch_size_within_bounds(self):
        """XRAY_BATCH_SIZE is validated within [50, 2000]."""
        from config.settings import XRAY_BATCH_SIZE

        assert 50 <= XRAY_BATCH_SIZE <= 2000

    def test_xray_batch_processes_within_bounds(self):
        """XRAY_BATCH_PROCESSES is validated within [1, 16]."""
        from config.settings import XRAY_BATCH_PROCESSES

        assert 1 <= XRAY_BATCH_PROCESSES <= 16

    def test_xray_batch_startup_delay_within_bounds(self):
        """XRAY_BATCH_STARTUP_DELAY_MS is validated within [200, 5000]."""
        from config.settings import XRAY_BATCH_STARTUP_DELAY_MS

        assert 200 <= XRAY_BATCH_STARTUP_DELAY_MS <= 5000

    def test_xray_batch_port_range_size_within_bounds(self):
        """XRAY_BATCH_PORT_RANGE_SIZE is validated within [100, 5000]."""
        from config.settings import XRAY_BATCH_PORT_RANGE_SIZE

        assert 100 <= XRAY_BATCH_PORT_RANGE_SIZE <= 5000

    def test_xray_batch_ping_concurrency_within_bounds(self):
        """XRAY_BATCH_PING_CONCURRENCY is validated within [10, 1000]."""
        from config.settings import XRAY_BATCH_PING_CONCURRENCY

        assert 10 <= XRAY_BATCH_PING_CONCURRENCY <= 1000

    def test_batch_mode_override_default_none(self):
        """BATCH_MODE_OVERRIDE defaults to None."""
        from config.settings import BATCH_MODE_OVERRIDE

        assert BATCH_MODE_OVERRIDE is None

    def test_batch_mode_override_takes_string(self):
        """BATCH_MODE_OVERRIDE accepts string values."""
        from config.settings import BATCH_MODE_OVERRIDE

        saved = BATCH_MODE_OVERRIDE
        try:
            import config.settings as _settings

            _settings.BATCH_MODE_OVERRIDE = "batch"
            from config.settings import BATCH_MODE_OVERRIDE as OVERRIDE

            assert OVERRIDE == "batch"
        finally:
            import config.settings as _settings

            _settings.BATCH_MODE_OVERRIDE = saved

    def test_invalid_mode_env_falls_back_to_single(self, monkeypatch):
        """Setting an invalid env var causes fallback to 'single'."""
        # Simulate what happens at import: env var with invalid value
        monkeypatch.setenv("XRAY_BATCH_MODE", "invalid_mode_value")

        # Re-import the module to trigger the import-time validation
        # We need to reload the module
        import importlib

        import config.settings

        importlib.reload(config.settings)

        from config.settings import XRAY_BATCH_MODE

        assert XRAY_BATCH_MODE == "single"


class TestBatchSingleSyncPath:
    """The sync fallback path must attribute each working result to its own url.

    `_test_batch_single` builds `futures` as a future -> url mapping, so the url
    belonging to a completed future is `futures[future]`. Reading a bare `url`
    there is an unbound local: it raises on the first working config, and once
    any future has timed out the same name holds that other future's url, so
    the working entry is silently misattributed.
    """

    def _make_runner(self):
        from utils.xray_batch import BatchRunner

        tester = MagicMock()
        return BatchRunner(tester)

    def test_working_entry_carries_its_own_url(self):
        """Every working entry pairs a latency with the url that produced it."""
        import utils.xray_batch as xb

        runner = self._make_runner()
        urls = ["vless://one@host.com", "vless://two@host.com", "vless://three@host.com"]
        latency = {url: 10.0 * (i + 1) for i, url in enumerate(urls)}

        def fake_run(url, timeout, eta_tracker, completed, failed_count, pbar, total_urls):
            return (url, True, latency[url])

        reported = []

        with (
            mock_patch.object(runner, "_run_single_config_test", side_effect=fake_run),
            mock_patch.object(xb, "MAX_CONFIGS_PER_FILE", 1),
            mock_patch.object(xb, "_tqdm_sync", MagicMock()),
        ):
            working = runner._test_batch_single(
                urls,
                concurrency=3,
                timeout=1.0,
                verbose=False,
                progress_callback=lambda batch, count: reported.append(list(batch)),
            )

        assert sorted(url for url, _, _ in working) == sorted(urls)
        # The progressive-upload callback must see each config with its own url.
        # Each call reports the cumulative working list, so compare as a set.
        assert {u for batch in reported for u in batch} == set(urls)

    def test_timeout_does_not_misattribute_the_next_working_config(self):
        """A timed-out future must not lend its url to the next success."""
        import concurrent.futures

        import utils.xray_batch as xb

        runner = self._make_runner()
        timed_out_url = "vless://boom@host.com"
        working_url = "vless://good@host.com"

        def fake_run(url, timeout, eta_tracker, completed, failed_count, pbar, total_urls):
            if url == timed_out_url:
                raise concurrent.futures.TimeoutError()
            return (url, True, 25.0)

        reported = []

        with (
            mock_patch.object(runner, "_run_single_config_test", side_effect=fake_run),
            mock_patch.object(xb, "MAX_CONFIGS_PER_FILE", 1),
            mock_patch.object(xb, "_tqdm_sync", MagicMock()),
        ):
            working = runner._test_batch_single(
                [timed_out_url, working_url],
                concurrency=1,
                timeout=1.0,
                verbose=False,
                progress_callback=lambda batch, count: reported.append(list(batch)),
            )

        assert [url for url, _, _ in working] == [working_url]
        reported_urls = [u for batch in reported for u in batch]
        assert reported_urls == [working_url]
        assert timed_out_url not in reported_urls


class _Fatal(BaseException):
    """A BaseException that is not an Exception.

    `asyncio.gather(..., return_exceptions=True)` types its results as
    `T | BaseException`, and `asyncio.CancelledError` has been BaseException —
    not Exception — since 3.8. Narrowing those results against `Exception`
    leaves the non-Exception ones in the list untouched.
    """


class TestBatchAsyncGatherResults:
    """Every element of the returned list must be a (url, ok, latency) tuple.

    A raw exception slipping through is not cosmetic: each consumer unpacks the
    list as 3-tuples and would raise `cannot unpack non-sequence` on it.
    """

    def _make_runner(self):
        from utils.xray_batch import BatchRunner

        tester = MagicMock()
        tester.xray_path = "/fake/xray"
        tester._error_stats = {}
        tester._error_samples = {}
        tester._error_stats_lock = threading.Lock()
        return BatchRunner(tester)

    def test_non_exception_result_becomes_a_failure_entry(self):
        import asyncio

        import utils.xray_batch as xb

        runner = self._make_runner()
        fatal_url = "vless://fatal@host.com"
        good_url = "vless://good@host.com"

        async def fake_single(url, timeout, verbose=False, cleanup_futures=None):
            if url == fatal_url:
                raise _Fatal("boom")
            return (url, True, 12.0)

        with (
            mock_patch.object(
                runner, "_test_single_config_pipelined_async", side_effect=fake_single
            ),
            mock_patch.object(xb, "get_async_pbar", return_value=None),
        ):
            results = asyncio.run(runner._test_batch_async([good_url, fatal_url], 1, 1.0, False))

        assert all(isinstance(item, tuple) and len(item) == 3 for item in results), (
            f"a non-result leaked into the batch output: {results}"
        )
        assert (good_url, True, 12.0) in results
        assert (fatal_url, False, 0.0) in results
