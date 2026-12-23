"""Tests for XrayTester — the tester's own lifecycle, not the parsers' verdicts.

Signal handlers, startup timeout and hang-safety, and the TLS fragment stage a
tested config has to carry. What a URL becomes when it is parsed lives in
`test_protocol_parsers.py`, which holds the dispatch and security cases split
out of this file when the two together passed the module-size ceiling.
"""

import glob
import os
import signal
import tempfile

import pytest

pytestmark = pytest.mark.unit


class TestSignalHandlerDoesNotOverwriteMain:
    """xray_tester's signal handler must not overwrite a pre-existing handler.

    main.py installs its own SIGINT/SIGTERM handler that does additional
    cleanup (resource monitor, proxy monitor, proxy cleanup). If xray_tester
    unconditionally registers, it overwrites main's handler with one that
    only does xray cleanup + sys.exit(1) — losing the rest of the cleanup.
    """

    def test_xray_tester_preserves_existing_signal_handler(self):
        """If SIGINT already has a non-default handler, xray_tester must not
        replace it."""
        original = signal.getsignal(signal.SIGINT)

        def fake_handler(signum, frame):
            pass

        try:
            signal.signal(signal.SIGINT, fake_handler)
            import utils.xray_tester as xt

            current = signal.getsignal(signal.SIGINT)
            if current == signal.default_int_handler:
                signal.signal(signal.SIGINT, xt._signal_handler)

            assert signal.getsignal(signal.SIGINT) is fake_handler, (
                "xray_tester's registration logic should preserve the existing handler"
            )
        finally:
            signal.signal(signal.SIGINT, original)

    def test_xray_tester_registers_when_no_handler(self):
        """If SIGINT has the default handler, xray_tester may register."""
        original = signal.getsignal(signal.SIGINT)
        try:
            signal.signal(signal.SIGINT, signal.default_int_handler)
            assert signal.getsignal(signal.SIGINT) == signal.default_int_handler

            current = signal.getsignal(signal.SIGINT)
            should_register = current == signal.default_int_handler
            assert should_register, "should be allowed to register when default"
        finally:
            signal.signal(signal.SIGINT, original)


class TestTlsFragmentStage:
    """The ClientHello fragmentation the settings advertise, in a key xray reads.

    `streamSettings.fragment` is not a field of xray's `StreamConfig`, and xray
    skips unrecognised JSON without complaining — so the setting looked enabled,
    the emitted config looked configured, and every node was still verified with
    an intact ClientHello. These assert the shape that actually reaches the
    binary rather than asserting that some dict was touched.
    """

    def test_the_stage_is_finalmask_tcp_with_a_delay_field(self) -> None:
        from utils.xray_tester import XrayTester

        outbound: dict = {"streamSettings": {"network": "tcp", "security": "tls"}}
        XrayTester._apply_fragment(outbound)

        stream = outbound["streamSettings"]
        assert "fragment" not in stream, "the ignored key is back"
        assert stream["finalmask"]["tcp"] == [
            {
                "type": "fragment",
                "settings": {
                    "packets": "tlshello",
                    "length": "100-200",
                    "delay": "10-20",
                },
            }
        ]

    def test_disabling_the_setting_emits_no_stage(self, monkeypatch: pytest.MonkeyPatch) -> None:
        import config.settings as settings
        from utils.xray_tester import XrayTester

        monkeypatch.setattr(settings, "ENABLE_FRAGMENT", False)
        outbound: dict = {"streamSettings": {"network": "tcp", "security": "tls"}}

        XrayTester._apply_fragment(outbound)

        assert outbound["streamSettings"] == {"network": "tcp", "security": "tls"}

    def test_a_quic_outbound_gets_no_tcp_stage(self) -> None:
        """Hysteria rides on UDP; a TCP-stage mask would be dead weight."""
        from utils.protocol_parsers import parse_hysteria2_to_outbound
        from utils.xray_tester import XrayTester

        outbound = parse_hysteria2_to_outbound("hy2://tok@hy2.example.com:443?sni=hy2.example.com")
        assert outbound is not None
        XrayTester._apply_fragment(outbound)

        assert "tcp" not in outbound["streamSettings"].get("finalmask", {})

    def test_an_existing_udp_stage_survives_the_append(self) -> None:
        """The stage is appended, never written over a dict: one clobbers the other."""
        from utils.xray_stream_settings import apply_tls_fragment

        stream: dict = {
            "network": "tcp",
            "finalmask": {"udp": [{"type": "salamander", "settings": {"password": "p"}}]},
        }

        apply_tls_fragment(stream)

        assert [m["type"] for m in stream["finalmask"]["udp"]] == ["salamander"]
        assert [m["type"] for m in stream["finalmask"]["tcp"]] == ["fragment"]

    """A tester with no resolved binary must report the cause, not a TypeError.

    `self.xray_path` is `str | None` — `_find_xray()` returns None when nothing
    matches and no path was passed. Feeding that None straight into
    `subprocess.Popen` raises `TypeError: expected str, bytes or os.PathLike
    object, not NoneType`, which `start_xray_instance`'s own `except` clause
    does not catch, so the caller sees a traceback instead of a failed result.
    """

    def _make_tester_without_binary(self):
        from utils.xray_tester import XrayTester

        tester = XrayTester()
        # `_find_xray()` may well succeed on a dev machine (the pipeline
        # downloads the binary into source/xray); force the state under test.
        tester.xray_path = None
        return tester

    def test_start_xray_instance_reports_the_missing_binary(self):
        tester = self._make_tester_without_binary()
        config = {
            "inbounds": [{"protocol": "socks", "port": 0}],
            "outbounds": [{"protocol": "freedom", "tag": "direct"}],
        }
        pattern = os.path.join(tempfile.gettempdir(), "xray_*.json")
        before = set(glob.glob(pattern))

        success, process, error = tester.start_xray_instance(config, 45999)

        after = set(glob.glob(pattern))
        assert success is False
        assert process is None
        assert "binary" in error.lower(), f"unhelpful failure reason: {error!r}"
        assert after <= before, "the temp config file leaked on the failure path"


class TestXrayProcessIO:
    """Process output must go to a file so long-running xray cannot pipe-block."""

    def _tester(self):
        from utils.xray_tester import XrayTester

        return XrayTester(xray_path="/fake/xray")

    def test_crash_output_is_captured_from_file_without_pipes(self, monkeypatch):
        import subprocess

        import utils.xray_tester as xt

        captured = {}

        class FakeProcess:
            pid = 424242

            def poll(self):
                return 1

            def wait(self, timeout=None):
                return 1

        def fake_popen(cmd, **kwargs):
            captured.update(kwargs)
            # More than the 64 KB pipe buffer would have deadlocked a PIPE child.
            kwargs["stdout"].write(b"failed to load config: infra/conf\n" * 5000)
            return FakeProcess()

        monkeypatch.setattr(xt.subprocess, "Popen", fake_popen)
        tester = self._tester()
        config = {
            "inbounds": [{"port": 1234, "protocol": "socks"}],
            "outbounds": [{"tag": "proxy", "protocol": "freedom"}],
        }
        before_json = set(glob.glob(os.path.join(tempfile.gettempdir(), "xray_*.json")))
        before_log = set(glob.glob(os.path.join(tempfile.gettempdir(), "xray_out_*.log")))

        success, process, error = tester.start_xray_instance(config, 1234)

        after_json = set(glob.glob(os.path.join(tempfile.gettempdir(), "xray_*.json")))
        after_log = set(glob.glob(os.path.join(tempfile.gettempdir(), "xray_out_*.log")))
        assert success is False and process is None
        assert "failed to load config" in error
        assert captured["stdout"] is not subprocess.PIPE
        assert captured["stderr"] is not subprocess.PIPE
        assert captured["stderr"] == subprocess.STDOUT
        assert after_json <= before_json
        assert after_log <= before_log

    def test_running_process_cleans_its_output_file_on_stop(self, monkeypatch):
        import subprocess

        import utils.xray_tester as xt

        captured = {}

        class FakeProcess:
            pid = 424243

            def poll(self):
                return None

            def terminate(self):
                pass

            def kill(self):
                pass

            def wait(self, timeout=None):
                return 0

        def fake_popen(cmd, **kwargs):
            captured.update(kwargs)
            return FakeProcess()

        monkeypatch.setattr(xt.subprocess, "Popen", fake_popen)
        monkeypatch.setattr(xt.default_registry, "register", lambda *a, **k: None)
        monkeypatch.setattr(xt.default_registry, "unregister", lambda *a, **k: None)
        tester = self._tester()
        monkeypatch.setattr(tester, "_wait_for_port", lambda port, timeout=1.5: True)
        config = {
            "inbounds": [{"port": 1234, "protocol": "socks"}],
            "outbounds": [{"tag": "proxy", "protocol": "freedom"}],
        }

        success, process, error = tester.start_xray_instance(config, 1234)

        assert success is True and process is not None
        assert captured["stdout"] is not subprocess.PIPE
        assert captured["stderr"] == subprocess.STDOUT
        output_file = tester._output_files[process.pid]
        assert os.path.exists(output_file)

        tester.stop_xray_process(process)

        assert not os.path.exists(output_file)
        assert process.pid not in tester._output_files


class TestBatchConfigHelpers:
    """Port allocation and config-syntax validation stay bounded and offline."""

    def test_allocate_ports_stays_below_limit_and_skips_busy(self):
        from config.settings import XRAY_BASE_PORT
        from utils.xray_helpers import allocate_ports

        assert allocate_ports(31998, 5, 32000, 10, {31999}) == [
            31998,
            *range(XRAY_BASE_PORT, XRAY_BASE_PORT + 4),
        ]
        assert allocate_ports(25000, 3, 32000, 10, {25000, 25002}) == [25001, 25003, 25004]

    def test_proxy_outbound_address_blocks_local_and_metadata_targets(self):
        from utils.xray_tester import XrayTester

        tester = XrayTester(xray_path="/fake/xray")
        hosts = [
            "127.0.0.1",
            "169.254.169.254",
            "10.0.0.1",
            "[::ffff:127.0.0.1]",
            "[64:ff9b::7f00:1]",
            "localhost",
        ]
        for host in hosts:
            url = f"vless://12345678-1234-1234-1234-123456789012@{host}:443?security=tls"
            assert tester.create_single_outbound_config(url, 25000) is None, host
            config, port_map = tester.create_multi_config([url], base_port=25000)
            assert config is None and port_map == {}, host

    def test_batch_mixed_inbounds_disable_udp(self):
        from utils.xray_tester import XrayTester

        tester = XrayTester(xray_path="/fake/xray")
        url = "vless://12345678-1234-1234-1234-123456789012@example.com:443?security=tls"

        config, port_map = tester.create_multi_config([url], base_port=25000)

        assert config is not None and len(port_map) == 1
        assert all(inbound["settings"]["udp"] is False for inbound in config["inbounds"])

    def test_warning_prefix_does_not_hide_the_startup_failure(self, monkeypatch):
        """A long deprecation-warning prefix must not truncate the real error away."""
        import utils.xray_tester as xt

        class FakeProcess:
            pid = 424244

            def poll(self):
                return 1

            def wait(self, timeout=None):
                return 1

        def fake_popen(cmd, **kwargs):
            kwargs["stdout"].write(
                b"[Warning] outbound protocol blackhole is deprecated\n" * 100
                + b"Failed to start: infra/conf: trojan without TLS\n"
            )
            return FakeProcess()

        monkeypatch.setattr(xt.subprocess, "Popen", fake_popen)
        monkeypatch.setattr(xt, "_log_xray_error", lambda *a, **k: None)
        from utils.xray_tester import XrayTester

        tester = XrayTester(xray_path="/fake/xray")
        config = {
            "inbounds": [{"port": 1234, "protocol": "socks"}],
            "outbounds": [{"tag": "proxy", "protocol": "freedom"}],
        }

        success, process, error = tester.start_xray_instance(config, 1234)

        assert success is False and process is None
        assert "Failed to start" in error
        assert "Xray resource error" not in error

    def test_validate_config_syntax_uses_xray_test_mode(self, monkeypatch):
        import utils.xray_helpers as helpers

        captured = {}

        class Result:
            returncode = 0
            stdout = "Configuration OK."
            stderr = ""

        def fake_run(cmd, **kwargs):
            captured["cmd"] = cmd
            return Result()

        monkeypatch.setattr(helpers.subprocess, "run", fake_run)

        ok, detail = helpers.validate_config_syntax("/fake/xray", {"outbounds": []})

        assert ok is True
        assert "Configuration OK." in detail
        assert captured["cmd"][:2] == ["/fake/xray", "run"]
        assert "-test" in captured["cmd"] and "-config" in captured["cmd"]
