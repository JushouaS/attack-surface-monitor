from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import create_engine
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, sessionmaker

from app.database import Base
from app.diff_engine import compute_drift, detect_drift_for_scan
from app.models import (
    DriftEventType,
    OpenPort,
    Protocol,
    Scan,
    ScanStatus,
    Severity,
    Target,
)
from app.schemas import PortObservation


@pytest.fixture()
def db_session() -> Session:
    engine = create_engine("sqlite:///:memory:", future=True)
    Base.metadata.create_all(bind=engine)
    TestingSessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False)
    session = TestingSessionLocal()
    try:
        yield session
    finally:
        session.close()
        engine.dispose()


def _port(
    port: int,
    protocol: Protocol = Protocol.TCP,
    service_name: str | None = None,
    service_version: str | None = None,
) -> PortObservation:
    return PortObservation(
        port=port,
        protocol=protocol,
        service_name=service_name,
        service_version=service_version,
    )


def test_first_baseline_scan_emits_no_port_drift_spam() -> None:
    events = compute_drift(
        host="lab-web",
        current_ports=[
            _port(80, Protocol.TCP, "http", "nginx 1.27.0"),
            _port(443, Protocol.TCP, "https", "nginx 1.27.0"),
        ],
        previous_ports=None,
        tls_days_remaining=60,
    )

    assert events == []


def test_newly_opened_port_detected() -> None:
    previous = [_port(80, Protocol.TCP, "http", "nginx 1.27.0")]
    current = [
        _port(80, Protocol.TCP, "http", "nginx 1.27.0"),
        _port(2222, Protocol.TCP, "ssh", "OpenSSH 9.7"),
    ]

    events = compute_drift(
        host="lab-web",
        current_ports=current,
        previous_ports=previous,
    )

    assert len(events) == 1
    event = events[0]
    assert event.event_type == DriftEventType.PORT_OPENED
    assert event.severity == Severity.HIGH
    assert event.details["port"] == 2222
    assert event.details["protocol"] == "tcp"
    assert event.details["fingerprint"] == "lab-web:2222/tcp"
    assert event.details["service_name"] == "ssh"
    assert event.details["service_version"] == "OpenSSH 9.7"


def test_closed_port_detected() -> None:
    previous = [
        _port(80, Protocol.TCP, "http", "nginx 1.27.0"),
        _port(8080, Protocol.TCP, "http-proxy", "uvicorn 0.32"),
    ]
    current = [_port(80, Protocol.TCP, "http", "nginx 1.27.0")]

    events = compute_drift(
        host="lab-web",
        current_ports=current,
        previous_ports=previous,
    )

    assert len(events) == 1
    event = events[0]
    assert event.event_type == DriftEventType.PORT_CLOSED
    assert event.severity == Severity.LOW
    assert event.details["port"] == 8080
    assert event.details["fingerprint"] == "lab-web:8080/tcp"
    assert event.details["previous_service_version"] == "uvicorn 0.32"


def test_service_version_change_detected() -> None:
    previous = [_port(2222, Protocol.TCP, "ssh", "OpenSSH 9.6")]
    current = [_port(2222, Protocol.TCP, "ssh", "OpenSSH 9.7p1")]

    events = compute_drift(
        host="lab-ssh",
        current_ports=current,
        previous_ports=previous,
    )

    assert len(events) == 1
    event = events[0]
    assert event.event_type == DriftEventType.VERSION_CHANGED
    assert event.severity == Severity.MEDIUM
    assert event.details["port"] == 2222
    assert event.details["previous_service_version"] == "OpenSSH 9.6"
    assert event.details["current_service_version"] == "OpenSSH 9.7p1"


def test_unchanged_scan_emits_zero_events_and_deduplicates_ports() -> None:
    previous = [
        _port(80, Protocol.TCP, "http", "nginx 1.27.0"),
        _port(2222, Protocol.TCP, "ssh", "OpenSSH 9.7"),
    ]
    # Duplicate port observation in current scan should be deduplicated cleanly
    current = [
        _port(80, Protocol.TCP, "http", "nginx 1.27.0"),
        _port(80, Protocol.TCP, "http", "nginx 1.27.0"),
        _port(2222, Protocol.TCP, "ssh", "OpenSSH 9.7"),
    ]

    events = compute_drift(
        host="lab-web",
        current_ports=current,
        previous_ports=previous,
        tls_days_remaining=45,
    )

    assert events == []


@pytest.mark.parametrize(
    ("days_remaining", "expected_severity"),
    [
        (14, Severity.MEDIUM),
        (8, Severity.MEDIUM),
        (7, Severity.HIGH),
        (0, Severity.HIGH),
    ],
)
def test_tls_expiry_warning_flagged_at_or_below_14_days(
    days_remaining: int, expected_severity: Severity
) -> None:
    events = compute_drift(
        host="lab-web",
        current_ports=[_port(443, Protocol.TCP, "https", "nginx 1.27.0")],
        previous_ports=[_port(443, Protocol.TCP, "https", "nginx 1.27.0")],
        tls_days_remaining=days_remaining,
    )

    assert len(events) == 1
    event = events[0]
    assert event.event_type == DriftEventType.TLS_EXPIRING
    assert event.severity == expected_severity
    assert event.details["tls_days_remaining"] == days_remaining
    assert event.details["threshold_days"] == 14


def test_tls_expiry_not_flagged_above_14_days() -> None:
    events = compute_drift(
        host="lab-web",
        current_ports=[_port(443, Protocol.TCP, "https", "nginx 1.27.0")],
        previous_ports=[_port(443, Protocol.TCP, "https", "nginx 1.27.0")],
        tls_days_remaining=15,
    )

    assert events == []


def test_db_drift_detection_uses_previous_ok_scan_and_skips_errors(db_session: Session) -> None:
    target = Target(name="lab-web", host="lab-web", tls_check_port=443)
    db_session.add(target)
    db_session.flush()

    t0 = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)

    # 1. Baseline OK scan
    scan_1 = Scan(
        target_id=target.id,
        status=ScanStatus.OK.value,
        open_ports_count=1,
        tls_days_remaining=30,
        raw_summary={"scanner": "nmap"},
        scanned_at=t0,
    )
    db_session.add(scan_1)
    db_session.flush()

    port_1 = OpenPort(
        scan_id=scan_1.id,
        target_id=target.id,
        port=80,
        protocol=Protocol.TCP.value,
        service_name="http",
        service_version="nginx 1.27.0",
        fingerprint=OpenPort.build_fingerprint(target.host, 80, Protocol.TCP.value),
    )
    db_session.add(port_1)
    db_session.flush()

    baseline_events = detect_drift_for_scan(
        db_session,
        target=target,
        current_scan=scan_1,
        current_ports=[port_1],
    )
    assert baseline_events == []

    # 2. Intervening ERROR scan should be ignored when finding the previous OK scan
    scan_error = Scan(
        target_id=target.id,
        status=ScanStatus.ERROR.value,
        open_ports_count=0,
        raw_summary={"error": "timeout"},
        scanned_at=t0 + timedelta(minutes=5),
    )
    db_session.add(scan_error)
    db_session.flush()

    assert (
        detect_drift_for_scan(
            db_session,
            target=target,
            current_scan=scan_error,
            current_ports=[],
        )
        == []
    )

    # 3. Next OK scan opens port 8080 and drops TLS days remaining to 10
    scan_2 = Scan(
        target_id=target.id,
        status=ScanStatus.OK.value,
        open_ports_count=2,
        tls_days_remaining=10,
        raw_summary={"scanner": "nmap"},
        scanned_at=t0 + timedelta(minutes=10),
    )
    db_session.add(scan_2)
    db_session.flush()

    scan_2_ports = [
        OpenPort(
            scan_id=scan_2.id,
            target_id=target.id,
            port=80,
            protocol=Protocol.TCP.value,
            service_name="http",
            service_version="nginx 1.27.0",
            fingerprint=OpenPort.build_fingerprint(target.host, 80, Protocol.TCP.value),
        ),
        OpenPort(
            scan_id=scan_2.id,
            target_id=target.id,
            port=8080,
            protocol=Protocol.TCP.value,
            service_name="http-alt",
            service_version="uvicorn 0.32",
            fingerprint=OpenPort.build_fingerprint(target.host, 8080, Protocol.TCP.value),
        ),
    ]
    db_session.add_all(scan_2_ports)
    db_session.flush()

    drift_events = detect_drift_for_scan(
        db_session,
        target=target,
        current_scan=scan_2,
        current_ports=scan_2_ports,
    )
    db_session.add_all(drift_events)
    db_session.commit()

    event_types = {e.event_type for e in drift_events}
    assert event_types == {
        DriftEventType.PORT_OPENED.value,
        DriftEventType.TLS_EXPIRING.value,
    }
    assert all(e.alerted is False for e in drift_events)


def test_open_port_fingerprint_unique_per_scan(db_session: Session) -> None:
    target = Target(name="lab-ssh", host="lab-ssh")
    db_session.add(target)
    db_session.flush()

    scan = Scan(target_id=target.id, status=ScanStatus.OK.value, open_ports_count=1)
    db_session.add(scan)
    db_session.flush()

    fp = OpenPort.build_fingerprint("lab-ssh", 2222, "tcp")
    db_session.add(
        OpenPort(
            scan_id=scan.id,
            target_id=target.id,
            port=2222,
            protocol="tcp",
            fingerprint=fp,
        )
    )
    db_session.flush()

    db_session.add(
        OpenPort(
            scan_id=scan.id,
            target_id=target.id,
            port=2222,
            protocol="tcp",
            fingerprint=fp,
        )
    )
    with pytest.raises(IntegrityError):
        db_session.flush()
