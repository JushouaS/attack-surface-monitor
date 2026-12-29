from __future__ import annotations

import uuid
from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI, HTTPException, Query, Response, status
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, selectinload

from app.alerter import DriftAlerter
from app.config import get_settings
from app.database import SessionLocal, get_db, init_db
from app.models import DriftEvent, DriftEventType, Scan, Severity, Target
from app.scheduler import create_scheduler
from app.schemas import (
    DriftEventRead,
    HealthResponse,
    MetricsSummaryResponse,
    RunAllScansResponse,
    ScanExecutionResponse,
    ScanWithPortsRead,
    TargetCreate,
    TargetRead,
    TargetUpdate,
)
from app.services import (
    compute_metrics_summary,
    execute_target_scan,
    get_nmap_version,
    run_all_enabled_scans,
    seed_default_targets,
)

settings = get_settings()
alerter = DriftAlerter()


def get_alerter() -> DriftAlerter:
    return alerter


@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_db()
    db = SessionLocal()
    try:
        seed_default_targets(db)
    finally:
        db.close()

    scheduler = create_scheduler(alerter)
    if settings.enable_scheduler and settings.scan_interval_minutes > 0:
        scheduler.start()
    try:
        yield
    finally:
        if scheduler.running:
            scheduler.shutdown(wait=False)


app = FastAPI(
    title="Attack Surface Monitor API",
    version="0.1.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origin_list,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/health", response_model=HealthResponse)
def health_check(db: Session = Depends(get_db)) -> HealthResponse:
    db_status = "ok"
    try:
        db.execute(text("SELECT 1"))
    except Exception:
        db_status = "error"

    nmap_version = get_nmap_version()
    overall = "ok" if db_status == "ok" and nmap_version is not None else "degraded"
    return HealthResponse(status=overall, database=db_status, nmap_version=nmap_version)


@app.get("/api/targets", response_model=list[TargetRead])
def list_targets(db: Session = Depends(get_db)) -> list[Target]:
    return list(db.scalars(select(Target).order_by(Target.created_at.asc())).all())


@app.post("/api/targets", response_model=TargetRead, status_code=status.HTTP_201_CREATED)
def create_target(payload: TargetCreate, db: Session = Depends(get_db)) -> Target:
    target = Target(**payload.model_dump())
    db.add(target)
    try:
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Target with name {payload.name!r} already exists",
        ) from exc
    db.refresh(target)
    return target


@app.patch("/api/targets/{target_id}", response_model=TargetRead)
def update_target(
    target_id: uuid.UUID,
    payload: TargetUpdate,
    db: Session = Depends(get_db),
) -> Target:
    target = db.get(Target, target_id)
    if target is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Target not found")

    updates = payload.model_dump(exclude_unset=True)
    for field_name, value in updates.items():
        setattr(target, field_name, value)

    try:
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Target name already exists",
        ) from exc
    db.refresh(target)
    return target


@app.delete("/api/targets/{target_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_target(target_id: uuid.UUID, db: Session = Depends(get_db)) -> Response:
    target = db.get(Target, target_id)
    if target is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Target not found")

    db.delete(target)
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@app.post("/api/targets/{target_id}/scan", response_model=ScanExecutionResponse)
def trigger_target_scan(
    target_id: uuid.UUID,
    db: Session = Depends(get_db),
    active_alerter: DriftAlerter = Depends(get_alerter),
) -> ScanExecutionResponse:
    target = db.get(Target, target_id)
    if target is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Target not found")
    return execute_target_scan(db, target, active_alerter)


@app.post("/api/scans/run-all", response_model=RunAllScansResponse)
def trigger_all_scans(
    db: Session = Depends(get_db),
    active_alerter: DriftAlerter = Depends(get_alerter),
) -> RunAllScansResponse:
    results = run_all_enabled_scans(db, active_alerter)
    return RunAllScansResponse(targets_scanned=len(results), results=results)


@app.get("/api/scans", response_model=list[ScanWithPortsRead])
def list_scans(
    target_id: uuid.UUID | None = None,
    limit: int = Query(default=50, ge=1, le=500),
    db: Session = Depends(get_db),
) -> list[Scan]:
    stmt = (
        select(Scan)
        .options(selectinload(Scan.open_ports))
        .order_by(Scan.scanned_at.desc(), Scan.id.desc())
        .limit(limit)
    )
    if target_id is not None:
        stmt = stmt.where(Scan.target_id == target_id)
    return list(db.scalars(stmt).all())


@app.get("/api/drift-events", response_model=list[DriftEventRead])
def list_drift_events(
    event_type: DriftEventType | None = None,
    severity: Severity | None = None,
    target_id: uuid.UUID | None = None,
    limit: int = Query(default=100, ge=1, le=500),
    db: Session = Depends(get_db),
) -> list[DriftEvent]:
    stmt = (
        select(DriftEvent)
        .order_by(DriftEvent.detected_at.desc(), DriftEvent.id.desc())
        .limit(limit)
    )
    if event_type is not None:
        stmt = stmt.where(DriftEvent.event_type == event_type.value)
    if severity is not None:
        stmt = stmt.where(DriftEvent.severity == severity.value)
    if target_id is not None:
        stmt = stmt.where(DriftEvent.target_id == target_id)
    return list(db.scalars(stmt).all())


@app.get("/api/metrics/summary", response_model=MetricsSummaryResponse)
def get_metrics_summary(db: Session = Depends(get_db)) -> MetricsSummaryResponse:
    return compute_metrics_summary(db)
