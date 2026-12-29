from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.models import DEFAULT_PORT_RANGE, DriftEventType, Protocol, ScanStatus, Severity


class TargetCreate(BaseModel):
    name: str = Field(..., min_length=1, max_length=255)
    host: str = Field(..., min_length=1, max_length=255)
    port_range: str = Field(default=DEFAULT_PORT_RANGE, min_length=1, max_length=255)
    enabled: bool = True
    tls_check_port: int | None = Field(default=None, ge=1, le=65535)

    @field_validator("host")
    @classmethod
    def _validate_host(cls, value: str) -> str:
        from app.scanner import validate_host

        return validate_host(value)

    @field_validator("port_range")
    @classmethod
    def _validate_port_range(cls, value: str) -> str:
        from app.scanner import validate_port_range

        return validate_port_range(value)


class TargetUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=255)
    host: str | None = Field(default=None, min_length=1, max_length=255)
    port_range: str | None = Field(default=None, min_length=1, max_length=255)
    enabled: bool | None = None
    tls_check_port: int | None = Field(default=None, ge=1, le=65535)

    @field_validator("host")
    @classmethod
    def _validate_host(cls, value: str | None) -> str | None:
        if value is None:
            return None
        from app.scanner import validate_host

        return validate_host(value)

    @field_validator("port_range")
    @classmethod
    def _validate_port_range(cls, value: str | None) -> str | None:
        if value is None:
            return None
        from app.scanner import validate_port_range

        return validate_port_range(value)


class TargetRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    name: str
    host: str
    port_range: str
    enabled: bool
    tls_check_port: int | None
    created_at: datetime


class PortObservation(BaseModel):
    port: int = Field(..., ge=1, le=65535)
    protocol: Protocol = Protocol.TCP
    service_name: str | None = None
    service_version: str | None = None


class OpenPortRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    scan_id: uuid.UUID
    target_id: uuid.UUID
    port: int
    protocol: Protocol
    service_name: str | None
    service_version: str | None
    fingerprint: str


class ScanRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    target_id: uuid.UUID
    status: ScanStatus
    open_ports_count: int
    tls_days_remaining: int | None
    raw_summary: dict[str, Any]
    scanned_at: datetime


class ScanWithPortsRead(ScanRead):
    open_ports: list[OpenPortRead] = Field(default_factory=list)


class DriftEventDraft(BaseModel):
    event_type: DriftEventType
    severity: Severity
    summary: str
    details: dict[str, Any] = Field(default_factory=dict)


class DriftEventRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    target_id: uuid.UUID
    scan_id: uuid.UUID
    event_type: DriftEventType
    severity: Severity
    summary: str
    details: dict[str, Any]
    alerted: bool
    detected_at: datetime


class AlertSummaryRead(BaseModel):
    sent_count: int = 0
    suppressed_count: int = 0
    channels_sent: list[str] = Field(default_factory=list)
    dry_run: bool = False
    errors: list[str] = Field(default_factory=list)


class ScanExecutionResponse(BaseModel):
    target: TargetRead
    scan: ScanWithPortsRead
    drift_events: list[DriftEventRead] = Field(default_factory=list)
    alert_summary: AlertSummaryRead = Field(default_factory=AlertSummaryRead)


class RunAllScansResponse(BaseModel):
    targets_scanned: int
    results: list[ScanExecutionResponse] = Field(default_factory=list)


class HealthResponse(BaseModel):
    status: str
    database: str
    nmap_version: str | None


class MetricsSummaryResponse(BaseModel):
    total_targets: int
    enabled_targets: int
    total_open_ports: int
    drift_events_24h: int
    expiring_certs_count: int
