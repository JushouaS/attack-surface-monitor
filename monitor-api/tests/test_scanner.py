from __future__ import annotations

import ssl
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from app.models import Protocol
from app.scanner import (
    ScannerError,
    check_tls_expiry,
    parse_nmap_xml,
    run_nmap_scan,
    validate_host,
    validate_port_range,
)

FIXTURE_XML = Path(__file__).parent / "fixtures" / "sample_nmap.xml"


def test_parse_nmap_xml_extracts_only_open_ports() -> None:
    xml_text = FIXTURE_XML.read_text(encoding="utf-8")
    result = parse_nmap_xml(xml_text)

    assert len(result.ports) == 2
    assert result.raw_summary["nmap_version"] == "7.94"
    assert result.raw_summary["hosts_up"] == 1
    assert result.raw_summary["open_ports_count"] == 2

    by_port = {p.port: p for p in result.ports}
    assert by_port[80].protocol == Protocol.TCP
    assert by_port[80].service_name == "http"
    assert by_port[80].service_version == "nginx 1.27.3"

    assert by_port[2222].protocol == Protocol.TCP
    assert by_port[2222].service_name == "ssh"
    assert by_port[2222].service_version == "OpenSSH 9.7 protocol 2.0"


@pytest.mark.parametrize(
    "valid_host",
    ["lab-web", "lab-ssh", "127.0.0.1", "172.20.0.5", "app.internal.local", "::1"],
)
def test_validate_host_accepts_safe_hosts(valid_host: str) -> None:
    assert validate_host(valid_host) == valid_host


@pytest.mark.parametrize(
    "bad_host",
    [
        "",
        "   ",
        "--script=vuln",
        "-iL",
        "lab-web; rm -rf /",
        "lab-web && whoami",
        "http://lab-web",
        "lab_web/80",
    ],
)
def test_validate_host_rejects_unsafe_inputs(bad_host: str) -> None:
    with pytest.raises(ValueError):
        validate_host(bad_host)


@pytest.mark.parametrize(
    "bad_ports",
    ["", "0", "70000", "80;id", "100-50", "abc", "80,"],
)
def test_validate_port_range_rejects_invalid_specs(bad_ports: str) -> None:
    with pytest.raises(ValueError):
        validate_port_range(bad_ports)


def test_run_nmap_scan_invokes_subprocess_safely_with_list_args() -> None:
    xml_text = FIXTURE_XML.read_text(encoding="utf-8")
    mock_completed = subprocess.CompletedProcess(
        args=["nmap"], returncode=0, stdout=xml_text, stderr=""
    )

    with patch("app.scanner.subprocess.run", return_value=mock_completed) as mock_run:
        result = run_nmap_scan("lab-web", "80,2222", timeout=45)

    mock_run.assert_called_once_with(
        ["nmap", "-sV", "-T4", "-oX", "-", "lab-web", "-p", "80,2222"],
        shell=False,
        capture_output=True,
        text=True,
        timeout=45,
        check=False,
    )
    assert len(result.ports) == 2


def test_run_nmap_scan_raises_scanner_error_on_timeout() -> None:
    with patch(
        "app.scanner.subprocess.run",
        side_effect=subprocess.TimeoutExpired(cmd=["nmap"], timeout=10),
    ):
        with pytest.raises(ScannerError, match="timed out"):
            run_nmap_scan("lab-web", "80", timeout=10)


def test_check_tls_expiry_returns_days_remaining() -> None:
    future_dt = datetime.now(timezone.utc) + timedelta(days=20, hours=6)
    not_after = future_dt.strftime("%b %d %H:%M:%S %Y GMT")

    mock_ssock = MagicMock()
    mock_ssock.__enter__.return_value = mock_ssock
    mock_ssock.getpeercert.return_value = {"notAfter": not_after}

    mock_sock = MagicMock()
    mock_sock.__enter__.return_value = mock_sock

    mock_ctx = MagicMock()
    mock_ctx.wrap_socket.return_value = mock_ssock

    with (
        patch("app.scanner.socket.create_connection", return_value=mock_sock),
        patch("app.scanner.ssl.create_default_context", return_value=mock_ctx),
    ):
        days = check_tls_expiry("lab-web", 443)

    assert days == 20


def test_check_tls_expiry_returns_none_for_non_tls_service() -> None:
    mock_sock = MagicMock()
    mock_sock.__enter__.return_value = mock_sock

    mock_ctx = MagicMock()
    mock_ctx.wrap_socket.side_effect = ssl.SSLError("WRONG_VERSION_NUMBER")

    with (
        patch("app.scanner.socket.create_connection", return_value=mock_sock),
        patch("app.scanner.ssl.create_default_context", return_value=mock_ctx),
    ):
        assert check_tls_expiry("lab-web", 80) is None
