from __future__ import annotations

import logging
import subprocess
from datetime import datetime, timedelta, timezone

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.alerter import DriftAlerter
from app.config import get_settings
from app.diff_engine import detect_drift_for_scan
from app.models import DEFAULT_PORT_RANGE, DriftEvent, OpenPort, Scan, ScanStatus, Target
from app.scanner import ScannerError, check_tls_expiry, run_nmap_scan
from app.schemas import (
    AlertSummaryRead,
    DriftEventRead,
    MetricsSummaryResponse,
    OpenPortRead,
    ScanExecutionResponse,
    ScanWithPortsRead,
    TargetRead,
)

logger = logging.getLogger(__name__)

DEFAULT_LAB_TARGETS: tuple[dict[str, object], ...] = (
    {
        "name": "lab-web",
        "host": "lab-web",
        "port_range": DEFAULT_PORT_RANGE,
        "enabled": True,
        "tls_check_port": None,
    },
    {
        "name": "lab-ssh",
        "host": "lab-ssh",
        "port_range": DEFAULT_PORT_RANGE,
        "enabled": True,
        "tls_check_port": None,
    },
)


def seed_default_targets(db: Session) -> list[Target]:
    """Seed lab-web and lab-ssh if the targets table is empty."""
    existing_count = db.scalar(select(func.count(Target.id))) or 0
    if existing_count > 0:
        return []

    seeded = [Target(**item) for item in DEFAULT_LAB_TARGETS]
    db.add_all(seeded)
    db.commit()
    for target in seeded:
        db.refresh(target)
    logger.info("Seeded %d default lab targets: %s", len(seeded), [t.name for t in seeded])
    return seeded


def get_nmap_version() -> str | None:
    """Return the installed nmap version line, or None if unavailable."""
    try:
        completed = subprocess.run(
            ["nmap", "--version"],
            shell=False,
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
        return None

    if completed.returncode != 0:
        return None

    for line in completed.stdout.splitlines():
        cleaned = line.strip()
        if cleaned:
            return cleaned
    return None


def execute_target_scan(
    db: Session,
    target: Target,
    alerter: DriftAlerter,
) -> ScanExecutionResponse:
    """Run an immediate scan for ``target``, persist results, detect drift, and alert."""
    settings = get_settings()

    try:
        parsed = run_nmap_scan(
            target.host,
            target.port_range,
            timeout=settings.nmap_timeout_seconds,
        )
    except (ScannerError, ValueError) as exc:
        logger.warning("Scan failed for target %s (%s): %s", target.name, target.host, exc)
        failed_scan = Scan(
            target_id=target.id,
            status=ScanStatus.ERROR.value,
            open_ports_count=0,
            tls_days_remaining=None,
            raw_summary={"error": str(exc)},
        )
        db.add(failed_scan)
        db.commit()
        db.refresh(failed_scan)

        scan_read = ScanWithPortsRead(
            id=failed_scan.id,
            target_id=failed_scan.target_id,
            status=ScanStatus(failed_scan.status),
            open_ports_count=failed_scan.open_ports_count,
            tls_days_remaining=failed_scan.tls_days_remaining,
            raw_summary=failed_scan.raw_summary,
            scanned_at=failed_scan.scanned_at,
            open_ports=[],
        )
        return ScanExecutionResponse(
            target=TargetRead.model_validate(target),
            scan=scan_read,
            drift_events=[],
            alert_summary=AlertSummaryRead(),
        )

    tls_days: int | None = None
    if target.tls_check_port is not None:
        tls_days = check_tls_expiry(target.host, target.tls_check_port)

    scan = Scan(
        target_id=target.id,
        status=ScanStatus.OK.value,
        open_ports_count=len(parsed.ports),
        tls_days_remaining=tls_days,
        raw_summary=parsed.raw_summary,
    )
    db.add(scan)
    db.flush()

    open_port_rows: list[OpenPort] = []
    seen_fps: set[str] = set()
    for obs in parsed.ports:
        proto = obs.protocol.value
        fp = OpenPort.build_fingerprint(target.host, obs.port, proto)
        if fp in seen_fps:
            continue
        seen_fps.add(fp)
        open_port_rows.append(
            OpenPort(
                scan_id=scan.id,
                target_id=target.id,
                port=obs.port,
                protocol=proto,
                service_name=obs.service_name,
                service_version=obs.service_version,
                fingerprint=fp,
            )
        )

    scan.open_ports_count = len(open_port_rows)
    db.add_all(open_port_rows)
    db.flush()

    drift_events = detect_drift_for_scan(
        db,
        target=target,
        current_scan=scan,
        current_ports=open_port_rows,
        tls_warning_days=settings.tls_expiry_warning_days,
    )
    db.add_all(drift_events)
    db.flush()

    delivery = alerter.send_alerts(
        drift_events,
        target_name=target.name,
        host=target.host,
    )
    if delivery.channels_sent:
        for event in drift_events:
            event.alerted = True

    db.commit()
    db.refresh(scan)
    for row in open_port_rows:
        db.refresh(row)
    for event in drift_events:
        db.refresh(event)

    scan_read = ScanWithPortsRead(
        id=scan.id,
        target_id=scan.target_id,
        status=ScanStatus(scan.status),
        open_ports_count=scan.open_ports_count,
        tls_days_remaining=scan.tls_days_remaining,
        raw_summary=scan.raw_summary,
        scanned_at=scan.scanned_at,
        open_ports=[OpenPortRead.model_validate(row) for row in open_port_rows],
    )

    return ScanExecutionResponse(
        target=TargetRead.model_validate(target),
        scan=scan_read,
        drift_events=[DriftEventRead.model_validate(ev) for ev in drift_events],
        alert_summary=AlertSummaryRead(
            sent_count=delivery.sent_count,
            suppressed_count=delivery.suppressed_count,
            channels_sent=delivery.channels_sent,
            dry_run=delivery.dry_run,
            errors=delivery.errors,
        ),
    )


def run_all_enabled_scans(
    db: Session,
    alerter: DriftAlerter,
) -> list[ScanExecutionResponse]:
    """Scan all enabled targets sequentially and return execution summaries."""
    enabled_targets = list(
        db.scalars(
            select(Target).where(Target.enabled.is_(True)).order_by(Target.created_at.asc())
        ).all()
    )
    return [execute_target_scan(db, target, alerter) for target in enabled_targets]


def compute_metrics_summary(db: Session) -> MetricsSummaryResponse:
    """Compute top-level dashboard metrics across all configured targets."""
    settings = get_settings()
    targets = list(db.scalars(select(Target)).all())
    total_targets = len(targets)
    enabled_targets = sum(1 for t in targets if t.enabled)

    total_open_ports = 0
    expiring_certs_count = 0

    for target in targets:
        latest_ok = db.scalars(
            select(Scan)
            .where(Scan.target_id == target.id, Scan.status == ScanStatus.OK.value)
            .order_by(Scan.scanned_at.desc(), Scan.id.desc())
            .limit(1)
        ).first()
        if latest_ok is not None:
            total_open_ports += latest_ok.open_ports_count
            if (
                latest_ok.tls_days_remaining is not None
                and latest_ok.tls_days_remaining <= settings.tls_expiry_warning_days
            ):
                expiring_certs_count += 1

    cutoff = datetime.now(timezone.utc) - timedelta(hours=24)
    drift_events_24h = (
        db.scalar(select(func.count(DriftEvent.id)).where(DriftEvent.detected_at >= cutoff)) or 0
    )

    return MetricsSummaryResponse(
        total_targets=total_targets,
        enabled_targets=enabled_targets,
        total_open_ports=total_open_ports,
        drift_events_24h=drift_events_24h,
        expiring_certs_count=expiring_certs_count,
    )
