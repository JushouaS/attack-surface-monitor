from __future__ import annotations

from collections.abc import Sequence
from typing import Protocol as TypingProtocol

from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from app.models import (
    DriftEvent,
    DriftEventType,
    OpenPort,
    Scan,
    ScanStatus,
    Severity,
    Target,
)
from app.schemas import DriftEventDraft

DEFAULT_TLS_WARNING_DAYS = 14


class PortLike(TypingProtocol):
    port: int
    protocol: str
    service_name: str | None
    service_version: str | None


def _normalize_protocol(proto: str) -> str:
    return proto.value.lower() if hasattr(proto, "value") else str(proto).lower()


def _normalize_str(value: str | None) -> str:
    return (value or "").strip()


def _deduplicate_ports(ports: Sequence[PortLike]) -> dict[tuple[int, str], PortLike]:
    """Index ports by (port, protocol), deduplicating repeated observations."""
    indexed: dict[tuple[int, str], PortLike] = {}
    for item in ports:
        key = (int(item.port), _normalize_protocol(item.protocol))
        if key not in indexed:
            indexed[key] = item
    return indexed


def compute_drift(
    *,
    host: str,
    current_ports: Sequence[PortLike],
    previous_ports: Sequence[PortLike] | None,
    tls_days_remaining: int | None = None,
    tls_warning_days: int = DEFAULT_TLS_WARNING_DAYS,
) -> list[DriftEventDraft]:
    """Compare a new scan's ports and TLS expiry against the previous OK scan.

    When ``previous_ports`` is ``None`` (first baseline scan), port drift events are
    suppressed to avoid baseline alert spam, while TLS expiry warnings are still evaluated.
    """
    events: list[DriftEventDraft] = []

    if previous_ports is not None:
        prev_map = _deduplicate_ports(previous_ports)
        curr_map = _deduplicate_ports(current_ports)

        # Newly opened ports
        for key in sorted(curr_map.keys() - prev_map.keys()):
            curr = curr_map[key]
            port, proto = key
            fingerprint = OpenPort.build_fingerprint(host, port, proto)
            service_label = _normalize_str(curr.service_name) or "unknown"
            version_label = _normalize_str(curr.service_version)
            service_desc = f"{service_label} {version_label}".strip()
            events.append(
                DriftEventDraft(
                    event_type=DriftEventType.PORT_OPENED,
                    severity=Severity.HIGH,
                    summary=f"New open port detected on {host}: {port}/{proto} ({service_desc})",
                    details={
                        "host": host,
                        "port": port,
                        "protocol": proto,
                        "fingerprint": fingerprint,
                        "service_name": curr.service_name,
                        "service_version": curr.service_version,
                    },
                )
            )

        # Closed ports
        for key in sorted(prev_map.keys() - curr_map.keys()):
            prev = prev_map[key]
            port, proto = key
            fingerprint = OpenPort.build_fingerprint(host, port, proto)
            events.append(
                DriftEventDraft(
                    event_type=DriftEventType.PORT_CLOSED,
                    severity=Severity.LOW,
                    summary=f"Previously open port closed on {host}: {port}/{proto}",
                    details={
                        "host": host,
                        "port": port,
                        "protocol": proto,
                        "fingerprint": fingerprint,
                        "previous_service_name": prev.service_name,
                        "previous_service_version": prev.service_version,
                    },
                )
            )

        # Service / version changes on ports that remained open
        for key in sorted(curr_map.keys() & prev_map.keys()):
            prev = prev_map[key]
            curr = curr_map[key]
            prev_service = _normalize_str(prev.service_name)
            curr_service = _normalize_str(curr.service_name)
            prev_version = _normalize_str(prev.service_version)
            curr_version = _normalize_str(curr.service_version)

            if (prev_service, prev_version) != (curr_service, curr_version):
                port, proto = key
                fingerprint = OpenPort.build_fingerprint(host, port, proto)
                prev_desc = f"{prev_service or 'unknown'} {prev_version}".strip()
                curr_desc = f"{curr_service or 'unknown'} {curr_version}".strip()
                events.append(
                    DriftEventDraft(
                        event_type=DriftEventType.VERSION_CHANGED,
                        severity=Severity.MEDIUM,
                        summary=(
                            f"Service changed on {host} port {port}/{proto}: "
                            f"{prev_desc} -> {curr_desc}"
                        ),
                        details={
                            "host": host,
                            "port": port,
                            "protocol": proto,
                            "fingerprint": fingerprint,
                            "previous_service_name": prev.service_name,
                            "previous_service_version": prev.service_version,
                            "current_service_name": curr.service_name,
                            "current_service_version": curr.service_version,
                        },
                    )
                )

    # TLS expiry check applies to both baseline and subsequent OK scans
    if tls_days_remaining is not None and tls_days_remaining <= tls_warning_days:
        severity = Severity.HIGH if tls_days_remaining <= 7 else Severity.MEDIUM
        events.append(
            DriftEventDraft(
                event_type=DriftEventType.TLS_EXPIRING,
                severity=severity,
                summary=(
                    f"TLS certificate for {host} expires in {tls_days_remaining} day(s) "
                    f"(threshold: <= {tls_warning_days} days)"
                ),
                details={
                    "host": host,
                    "tls_days_remaining": tls_days_remaining,
                    "threshold_days": tls_warning_days,
                },
            )
        )

    return events


def get_previous_ok_scan(db: Session, target_id, current_scan_id) -> Scan | None:
    """Return the most recent prior OK scan for ``target_id`` (with open ports loaded)."""
    stmt = (
        select(Scan)
        .options(selectinload(Scan.open_ports))
        .where(
            Scan.target_id == target_id,
            Scan.status == ScanStatus.OK.value,
            Scan.id != current_scan_id,
        )
        .order_by(Scan.scanned_at.desc(), Scan.id.desc())
        .limit(1)
    )
    return db.scalars(stmt).first()


def detect_drift_for_scan(
    db: Session,
    *,
    target: Target,
    current_scan: Scan,
    current_ports: Sequence[PortLike],
    tls_warning_days: int = DEFAULT_TLS_WARNING_DAYS,
) -> list[DriftEvent]:
    """Compare ``current_scan`` against the previous OK scan and return DriftEvent models."""
    if current_scan.status != ScanStatus.OK.value:
        return []

    previous_scan = get_previous_ok_scan(db, target.id, current_scan.id)
    previous_ports = previous_scan.open_ports if previous_scan is not None else None

    drafts = compute_drift(
        host=target.host,
        current_ports=current_ports,
        previous_ports=previous_ports,
        tls_days_remaining=current_scan.tls_days_remaining,
        tls_warning_days=tls_warning_days,
    )

    return [
        DriftEvent(
            target_id=target.id,
            scan_id=current_scan.id,
            event_type=draft.event_type.value,
            severity=draft.severity.value,
            summary=draft.summary,
            details=draft.details,
            alerted=False,
        )
        for draft in drafts
    ]
