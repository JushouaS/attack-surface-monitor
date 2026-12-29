from __future__ import annotations

import ipaddress
import math
import re
import socket
import ssl
import subprocess
import time
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from typing import Any

from app.models import DEFAULT_PORT_RANGE, Protocol
from app.schemas import PortObservation

_HOSTNAME_LABEL_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")


class ScannerError(RuntimeError):
    """Raised when an Nmap scan fails, times out, or produces invalid output."""


@dataclass(slots=True)
class ParsedNmapResult:
    ports: list[PortObservation] = field(default_factory=list)
    raw_summary: dict[str, Any] = field(default_factory=dict)


def validate_host(host: str) -> str:
    """Strictly validate a target IP address or RFC-compliant hostname."""
    cleaned = host.strip()
    if not cleaned or len(cleaned) > 253 or cleaned.startswith("-"):
        raise ValueError(f"Invalid target host: {host!r}")

    # Accept valid IPv4 or IPv6 addresses
    try:
        ipaddress.ip_address(cleaned)
        return cleaned
    except ValueError:
        pass

    # Accept valid hostnames (no whitespace, shell metacharacters, or slashes)
    labels = cleaned.rstrip(".").split(".")
    if all(_HOSTNAME_LABEL_RE.match(label) for label in labels):
        return cleaned

    raise ValueError(f"Invalid target host: {host!r}")


def validate_port_range(port_range: str) -> str:
    """Strictly validate an Nmap port specification (e.g. '80,443,1-1024,2222')."""
    cleaned = port_range.strip()
    if not cleaned:
        raise ValueError("Port range must not be empty")

    normalized_tokens: list[str] = []
    for raw_token in cleaned.split(","):
        token = raw_token.strip()
        if not token:
            raise ValueError(f"Invalid port range token in: {port_range!r}")

        if "-" in token:
            parts = token.split("-")
            if len(parts) != 2 or not all(p.isdigit() for p in parts):
                raise ValueError(f"Invalid port range segment: {token!r}")
            start, end = int(parts[0]), int(parts[1])
            if not (1 <= start <= end <= 65535):
                raise ValueError(f"Port range out of bounds: {token!r}")
            normalized_tokens.append(f"{start}-{end}")
        else:
            if not token.isdigit():
                raise ValueError(f"Invalid port number: {token!r}")
            port = int(token)
            if not (1 <= port <= 65535):
                raise ValueError(f"Port out of bounds: {token!r}")
            normalized_tokens.append(str(port))

    return ",".join(normalized_tokens)


def parse_nmap_xml(xml_output: str) -> ParsedNmapResult:
    """Parse Nmap XML output into structured open port observations and summary metadata."""
    try:
        root = ET.fromstring(xml_output)
    except ET.ParseError as exc:
        raise ScannerError(f"Failed to parse Nmap XML output: {exc}") from exc

    if root.tag != "nmaprun":
        raise ScannerError(f"Unexpected XML root element: {root.tag!r}")

    ports: list[PortObservation] = []
    seen_keys: set[tuple[int, str]] = set()

    for host_el in root.findall("host"):
        ports_el = host_el.find("ports")
        if ports_el is None:
            continue

        for port_el in ports_el.findall("port"):
            state_el = port_el.find("state")
            if state_el is None or state_el.get("state") != "open":
                continue

            port_id_raw = port_el.get("portid")
            proto_raw = (port_el.get("protocol") or "tcp").lower()
            if not port_id_raw or not port_id_raw.isdigit():
                continue

            port_num = int(port_id_raw)
            protocol = Protocol.UDP if proto_raw == "udp" else Protocol.TCP

            key = (port_num, protocol.value)
            if key in seen_keys:
                continue
            seen_keys.add(key)

            service_el = port_el.find("service")
            service_name: str | None = None
            service_version: str | None = None
            if service_el is not None:
                service_name = service_el.get("name") or None
                version_parts = [
                    part.strip()
                    for part in (
                        service_el.get("product") or "",
                        service_el.get("version") or "",
                        service_el.get("extrainfo") or "",
                    )
                    if part and part.strip()
                ]
                service_version = " ".join(version_parts) if version_parts else None

            ports.append(
                PortObservation(
                    port=port_num,
                    protocol=protocol,
                    service_name=service_name,
                    service_version=service_version,
                )
            )

    runstats_el = root.find("runstats")
    finished_el = runstats_el.find("finished") if runstats_el is not None else None
    hosts_el = runstats_el.find("hosts") if runstats_el is not None else None

    raw_summary: dict[str, Any] = {
        "scanner": root.get("scanner", "nmap"),
        "nmap_version": root.get("version"),
        "args": root.get("args"),
        "elapsed": finished_el.get("elapsed") if finished_el is not None else None,
        "summary": finished_el.get("summary") if finished_el is not None else None,
        "hosts_up": int(hosts_el.get("up", "0")) if hosts_el is not None else 0,
        "open_ports_count": len(ports),
    }

    return ParsedNmapResult(ports=ports, raw_summary=raw_summary)


def run_nmap_scan(
    host: str,
    port_range: str = DEFAULT_PORT_RANGE,
    *,
    timeout: int = 120,
) -> ParsedNmapResult:
    """Run ``nmap -sV -T4 -oX - <host> -p <port_range>`` safely without a shell."""
    safe_host = validate_host(host)
    safe_ports = validate_port_range(port_range)

    cmd = ["nmap", "-sV", "-T4", "-oX", "-", safe_host, "-p", safe_ports]

    try:
        completed = subprocess.run(
            cmd,
            shell=False,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except FileNotFoundError as exc:
        raise ScannerError("nmap binary is not installed or not on PATH") from exc
    except subprocess.TimeoutExpired as exc:
        raise ScannerError(f"Nmap scan timed out after {timeout}s for host {safe_host}") from exc

    if completed.returncode != 0:
        stderr = (completed.stderr or "").strip()
        raise ScannerError(
            f"Nmap exited with code {completed.returncode} for {safe_host}: {stderr}"
        )

    if not completed.stdout.strip():
        raise ScannerError(f"Nmap produced empty output for host {safe_host}")

    return parse_nmap_xml(completed.stdout)


def check_tls_expiry(host: str, port: int, *, timeout: float = 5.0) -> int | None:
    """Return days remaining until TLS certificate expiry, or ``None`` if not TLS."""
    safe_host = validate_host(host)
    if not (1 <= int(port) <= 65535):
        raise ValueError(f"Invalid TLS port: {port!r}")

    context = ssl.create_default_context()
    try:
        with socket.create_connection((safe_host, int(port)), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=safe_host) as ssock:
                cert = ssock.getpeercert()
    except (ssl.SSLError, TimeoutError, OSError):
        return None

    if not cert:
        return None

    not_after = cert.get("notAfter")
    if not not_after or not isinstance(not_after, str):
        return None

    try:
        expiry_ts = ssl.cert_time_to_seconds(not_after)
    except ValueError:
        return None

    remaining_seconds = expiry_ts - time.time()
    return math.floor(remaining_seconds / 86400)
