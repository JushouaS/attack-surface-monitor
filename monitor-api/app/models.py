from __future__ import annotations

import enum
import uuid
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    ForeignKey,
    Integer,
    String,
    Text,
    UniqueConstraint,
    Uuid,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database import Base

# Native JSONB on PostgreSQL 16; falls back to JSON for SQLite unit tests.
JSONBType = JSON().with_variant(JSONB(), "postgresql")

DEFAULT_PORT_RANGE = "1-1024,2222,8000-8080"


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class ScanStatus(str, enum.Enum):
    OK = "OK"
    ERROR = "ERROR"


class Protocol(str, enum.Enum):
    TCP = "tcp"
    UDP = "udp"


class DriftEventType(str, enum.Enum):
    PORT_OPENED = "PORT_OPENED"
    PORT_CLOSED = "PORT_CLOSED"
    VERSION_CHANGED = "VERSION_CHANGED"
    TLS_EXPIRING = "TLS_EXPIRING"


class Severity(str, enum.Enum):
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"


class Target(Base):
    __tablename__ = "targets"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    name: Mapped[str] = mapped_column(String(255), nullable=False, unique=True, index=True)
    host: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    port_range: Mapped[str] = mapped_column(
        String(255), nullable=False, default=DEFAULT_PORT_RANGE
    )
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    tls_check_port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow
    )

    scans: Mapped[list[Scan]] = relationship(
        back_populates="target", cascade="all, delete-orphan"
    )
    open_ports: Mapped[list[OpenPort]] = relationship(
        back_populates="target", cascade="all, delete-orphan"
    )
    drift_events: Mapped[list[DriftEvent]] = relationship(
        back_populates="target", cascade="all, delete-orphan"
    )


class Scan(Base):
    __tablename__ = "scans"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    target_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("targets.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    status: Mapped[str] = mapped_column(String(16), nullable=False, default=ScanStatus.OK.value)
    open_ports_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    tls_days_remaining: Mapped[int | None] = mapped_column(Integer, nullable=True)
    raw_summary: Mapped[dict[str, Any]] = mapped_column(JSONBType, nullable=False, default=dict)
    scanned_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow, index=True
    )

    target: Mapped[Target] = relationship(back_populates="scans")
    open_ports: Mapped[list[OpenPort]] = relationship(
        back_populates="scan", cascade="all, delete-orphan"
    )
    drift_events: Mapped[list[DriftEvent]] = relationship(
        back_populates="scan", cascade="all, delete-orphan"
    )


class OpenPort(Base):
    __tablename__ = "open_ports"
    __table_args__ = (
        UniqueConstraint("scan_id", "fingerprint", name="uq_open_ports_scan_fingerprint"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    scan_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("scans.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    target_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("targets.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    port: Mapped[int] = mapped_column(Integer, nullable=False)
    protocol: Mapped[str] = mapped_column(String(8), nullable=False, default=Protocol.TCP.value)
    service_name: Mapped[str | None] = mapped_column(String(128), nullable=True)
    service_version: Mapped[str | None] = mapped_column(String(255), nullable=True)
    fingerprint: Mapped[str] = mapped_column(String(255), nullable=False)

    scan: Mapped[Scan] = relationship(back_populates="open_ports")
    target: Mapped[Target] = relationship(back_populates="open_ports")

    @staticmethod
    def build_fingerprint(host: str, port: int, protocol: str) -> str:
        return f"{host}:{port}/{protocol.lower()}"


class DriftEvent(Base):
    __tablename__ = "drift_events"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    target_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("targets.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    scan_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("scans.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    event_type: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    severity: Mapped[str] = mapped_column(String(16), nullable=False, index=True)
    summary: Mapped[str] = mapped_column(Text, nullable=False)
    details: Mapped[dict[str, Any]] = mapped_column(JSONBType, nullable=False, default=dict)
    alerted: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    detected_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow, index=True
    )

    target: Mapped[Target] = relationship(back_populates="drift_events")
    scan: Mapped[Scan] = relationship(back_populates="drift_events")
