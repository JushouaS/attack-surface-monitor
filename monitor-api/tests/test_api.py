from __future__ import annotations

from collections.abc import Generator
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from app.alerter import DriftAlerter
from app.database import Base, get_db
from app.main import app, get_alerter
from app.models import Protocol
from app.scanner import ParsedNmapResult
from app.schemas import PortObservation
from app.services import seed_default_targets


@pytest.fixture()
def api_client() -> Generator[TestClient, None, None]:
    engine = create_engine(
        "sqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
        future=True,
    )
    Base.metadata.create_all(bind=engine)
    TestingSessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False)

    # Seed default targets (lab-web, lab-ssh)
    with TestingSessionLocal() as seed_session:
        seed_default_targets(seed_session)

    test_alerter = DriftAlerter(
        discord_webhook_url="",
        telegram_bot_token="",
        telegram_chat_id="",
        cooldown_seconds=3600,
    )

    def _override_get_db() -> Generator[Session, None, None]:
        db = TestingSessionLocal()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = _override_get_db
    app.dependency_overrides[get_alerter] = lambda: test_alerter

    client = TestClient(app)
    try:
        yield client
    finally:
        app.dependency_overrides.clear()
        engine.dispose()


def test_health_endpoint_checks_db_and_nmap(api_client: TestClient) -> None:
    with patch("app.main.get_nmap_version", return_value="Nmap version 7.94"):
        resp = api_client.get("/health")

    assert resp.status_code == 200
    body = resp.json()
    assert body == {
        "status": "ok",
        "database": "ok",
        "nmap_version": "Nmap version 7.94",
    }


def test_default_targets_seeded_and_crud_lifecycle(api_client: TestClient) -> None:
    resp = api_client.get("/api/targets")
    assert resp.status_code == 200
    names = [t["name"] for t in resp.json()]
    assert names == ["lab-web", "lab-ssh"]

    # Create a new target
    create_resp = api_client.post(
        "/api/targets",
        json={
            "name": "lab-tls",
            "host": "lab-tls",
            "port_range": "443,8443",
            "enabled": True,
            "tls_check_port": 443,
        },
    )
    assert create_resp.status_code == 201
    created = create_resp.json()
    target_id = created["id"]
    assert created["tls_check_port"] == 443

    # Reject duplicate name
    dup_resp = api_client.post(
        "/api/targets",
        json={"name": "lab-tls", "host": "lab-tls"},
    )
    assert dup_resp.status_code == 409

    # Reject unsafe host injection
    bad_resp = api_client.post(
        "/api/targets",
        json={"name": "bad", "host": "lab-web; rm -rf /"},
    )
    assert bad_resp.status_code == 422

    # Patch target
    patch_resp = api_client.patch(
        f"/api/targets/{target_id}",
        json={"enabled": False, "port_range": "443"},
    )
    assert patch_resp.status_code == 200
    assert patch_resp.json()["enabled"] is False
    assert patch_resp.json()["port_range"] == "443"

    # Delete target
    del_resp = api_client.delete(f"/api/targets/{target_id}")
    assert del_resp.status_code == 204
    assert api_client.delete(f"/api/targets/{target_id}").status_code == 404


def test_scan_workflow_drift_filters_and_metrics(api_client: TestClient) -> None:
    targets = api_client.get("/api/targets").json()
    lab_web = next(t for t in targets if t["name"] == "lab-web")
    lab_ssh = next(t for t in targets if t["name"] == "lab-ssh")

    # Enable TLS check on lab-web so we can test TLS_EXPIRING + expiring_certs_count
    api_client.patch(f"/api/targets/{lab_web['id']}", json={"tls_check_port": 443})

    baseline_result = ParsedNmapResult(
        ports=[PortObservation(port=80, protocol=Protocol.TCP, service_name="http", service_version="nginx 1.27")],
        raw_summary={"scanner": "nmap", "open_ports_count": 1},
    )
    drift_result = ParsedNmapResult(
        ports=[
            PortObservation(port=80, protocol=Protocol.TCP, service_name="http", service_version="nginx 1.27"),
            PortObservation(port=8080, protocol=Protocol.TCP, service_name="http-alt", service_version="uvicorn"),
        ],
        raw_summary={"scanner": "nmap", "open_ports_count": 2},
    )

    # 1. Baseline scan on lab-web -> zero drift events
    with (
        patch("app.services.run_nmap_scan", return_value=baseline_result),
        patch("app.services.check_tls_expiry", return_value=45),
    ):
        r1 = api_client.post(f"/api/targets/{lab_web['id']}/scan")

    assert r1.status_code == 200
    assert r1.json()["scan"]["status"] == "OK"
    assert r1.json()["scan"]["open_ports_count"] == 1
    assert r1.json()["drift_events"] == []

    # 2. Second scan on lab-web -> opens port 8080 + TLS expiring in 5 days
    with (
        patch("app.services.run_nmap_scan", return_value=drift_result),
        patch("app.services.check_tls_expiry", return_value=5),
    ):
        r2 = api_client.post(f"/api/targets/{lab_web['id']}/scan")

    assert r2.status_code == 200
    events = r2.json()["drift_events"]
    assert {e["event_type"] for e in events} == {"PORT_OPENED", "TLS_EXPIRING"}
    assert all(e["alerted"] is True for e in events)
    assert r2.json()["alert_summary"]["dry_run"] is True
    assert r2.json()["alert_summary"]["sent_count"] == 2

    # 3. Disable lab-ssh and run-all -> only lab-web is scanned
    api_client.patch(f"/api/targets/{lab_ssh['id']}", json={"enabled": False})
    with (
        patch("app.services.run_nmap_scan", return_value=drift_result),
        patch("app.services.check_tls_expiry", return_value=5),
    ):
        run_all = api_client.post("/api/scans/run-all")

    assert run_all.status_code == 200
    assert run_all.json()["targets_scanned"] == 1

    # 4. Filter scans by target_id
    web_scans = api_client.get(f"/api/scans?target_id={lab_web['id']}").json()
    ssh_scans = api_client.get(f"/api/scans?target_id={lab_ssh['id']}").json()
    assert len(web_scans) == 3
    assert len(ssh_scans) == 0

    # 5. Filter drift events by event_type, severity, and target_id
    opened_events = api_client.get(
        f"/api/drift-events?event_type=PORT_OPENED&severity=HIGH&target_id={lab_web['id']}"
    ).json()
    assert len(opened_events) == 1
    assert opened_events[0]["event_type"] == "PORT_OPENED"

    # 6. Metrics summary
    summary = api_client.get("/api/metrics/summary").json()
    assert summary["total_targets"] == 2
    assert summary["enabled_targets"] == 1
    assert summary["total_open_ports"] == 2
    assert summary["drift_events_24h"] >= 2
    assert summary["expiring_certs_count"] == 1


def test_cors_allows_vite_dev_origin(api_client: TestClient) -> None:
    resp = api_client.options(
        "/api/targets",
        headers={
            "Origin": "http://localhost:5173",
            "Access-Control-Request-Method": "GET",
        },
    )
    assert resp.status_code == 200
    assert resp.headers.get("access-control-allow-origin") == "http://localhost:5173"
