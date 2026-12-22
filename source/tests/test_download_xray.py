"""Xray binary pinning and the explicit-only auto-update policy."""

from pathlib import Path

import pytest

from utils import download_xray

pytestmark = pytest.mark.unit

PLATFORM = ("linux-64", "Xray-linux-64.zip", "xray")


def _install_dir(tmp_path: Path) -> Path:
    install_dir = tmp_path / "xray"
    install_dir.mkdir()
    (install_dir / "xray").write_text("installed")
    return install_dir


def _stub_download(monkeypatch, calls: list[str]) -> None:
    def fake_download(url: str, dest: Path, show_progress: bool = True) -> bool:
        calls.append(url)
        return True

    def fake_extract(archive: Path, extract_dir: Path) -> bool:
        (extract_dir / "xray").write_text("downloaded")
        return True

    monkeypatch.setattr(download_xray, "download_file", fake_download)
    monkeypatch.setattr(download_xray, "extract_archive", fake_extract)


@pytest.mark.parametrize("pin_source", ["arg", "env"])
def test_pinned_version_is_installed_instead_of_latest(monkeypatch, tmp_path, pin_source):
    install_dir = _install_dir(tmp_path)
    calls: list[str] = []
    latest_calls: list[int] = []
    _stub_download(monkeypatch, calls)
    monkeypatch.setattr(download_xray, "get_platform_info", lambda: PLATFORM)
    monkeypatch.setattr(download_xray, "get_current_xray_version", lambda path: "v26.11.9")
    monkeypatch.setattr(
        download_xray,
        "fetch_latest_xray_version",
        lambda: latest_calls.append(1) or "v26.99.0",
    )
    monkeypatch.setattr(download_xray, "XRAY_VERSION", "")
    monkeypatch.delenv("XRAY_VERSION", raising=False)
    pin = "v26.12.22" if pin_source == "arg" else None
    if pin is None:
        monkeypatch.setenv("XRAY_VERSION", "v26.12.22")

    result = download_xray.ensure_xray_installed(version=pin, xray_dir=install_dir)

    assert result == install_dir / "xray"
    assert calls == [
        "https://github.com/XTLS/Xray-core/releases/download/v26.12.22/Xray-linux-64.zip"
    ]
    assert latest_calls == []


def test_default_keeps_installed_binary_without_auto_update(monkeypatch, tmp_path):
    install_dir = _install_dir(tmp_path)
    latest_calls: list[int] = []
    monkeypatch.setattr(download_xray, "get_platform_info", lambda: PLATFORM)
    monkeypatch.setattr(download_xray, "XRAY_VERSION", "")
    monkeypatch.delenv("XRAY_VERSION", raising=False)
    monkeypatch.setattr(
        download_xray,
        "fetch_latest_xray_version",
        lambda: latest_calls.append(1) or "v26.99.0",
    )
    monkeypatch.setattr(
        download_xray,
        "download_file",
        lambda *args, **kwargs: pytest.fail("default must not download"),
    )

    assert download_xray.ensure_xray_installed(xray_dir=install_dir) == install_dir / "xray"
    assert latest_calls == []


def test_explicit_auto_update_downloads_latest(monkeypatch, tmp_path):
    install_dir = _install_dir(tmp_path)
    calls: list[str] = []
    _stub_download(monkeypatch, calls)
    monkeypatch.setattr(download_xray, "get_platform_info", lambda: PLATFORM)
    monkeypatch.setattr(download_xray, "get_current_xray_version", lambda path: "v26.11.9")
    monkeypatch.setattr(download_xray, "fetch_latest_xray_version", lambda: "v26.12.22")
    monkeypatch.setattr(download_xray, "XRAY_VERSION", "")
    monkeypatch.delenv("XRAY_VERSION", raising=False)

    result = download_xray.ensure_xray_installed(xray_dir=install_dir, auto_update=True)

    assert result == install_dir / "xray"
    assert calls == [
        "https://github.com/XTLS/Xray-core/releases/download/v26.12.22/Xray-linux-64.zip"
    ]


def test_matching_pin_reuses_installed_binary(monkeypatch, tmp_path):
    install_dir = _install_dir(tmp_path)
    monkeypatch.setattr(download_xray, "get_platform_info", lambda: PLATFORM)
    monkeypatch.setattr(download_xray, "get_current_xray_version", lambda path: "v26.12.22")
    monkeypatch.setattr(download_xray, "XRAY_VERSION", "")
    monkeypatch.delenv("XRAY_VERSION", raising=False)
    monkeypatch.setattr(
        download_xray,
        "download_file",
        lambda *args, **kwargs: pytest.fail("matching pin must not download"),
    )

    result = download_xray.ensure_xray_installed(version="v26.12.22", xray_dir=install_dir)

    assert result == install_dir / "xray"
